//! Selection scope: which manifest entries and retired baselines a run covers.

use std::collections::{BTreeMap, BTreeSet};

use crate::codec::decode_baseline;
use crate::domain::{
    BaselineRecord, Cancel, Diagnostic, DiagnosticCode, DiagnosticSubject, ManifestFile, RelPath,
    Scope, StateKey, TargetSelector,
};

use super::manifest::Manifest;

/// How a run treats drift.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Policy {
    /// Converge pending changes and stop at drift (`status`, `diff`, `check`, `apply`).
    Converge,
    /// Also discard drift, backing it up first (`reset`).
    Force,
    /// Record or clear host-local drift ignores in existing compatible baselines (`ignore`).
    Ignore,
}

/// Persisted baselines partitioned into those owned by an active entry and retired orphans.
#[derive(Debug, Clone)]
pub struct BaselineIndex {
    active: BTreeMap<RelPath, BaselineRecord>,
    orphans: Vec<BaselineRecord>,
}

impl BaselineIndex {
    /// Partitions `baselines` by whether their path is managed by `manifest`, rejecting
    /// case-colliding keys and two baselines for one path.
    pub fn new(
        manifest: &Manifest,
        baselines: impl IntoIterator<Item = BaselineRecord>,
    ) -> Result<Self, Vec<Diagnostic>> {
        let managed: BTreeSet<&RelPath> =
            manifest.files().iter().map(|file| &file.rel_path).collect();
        let mut seen_keys = BTreeSet::new();
        let mut seen_paths = BTreeSet::new();
        let mut diagnostics = Vec::new();
        let mut active = BTreeMap::new();
        let mut orphans = Vec::new();
        for record in baselines {
            let mut valid = true;
            if !seen_keys.insert(record.state_key.lowercase_key()) {
                valid = false;
                diagnostics.push(baseline_error(
                    &record,
                    format!(
                        "case-colliding baseline stateKey `{}` in the state directory",
                        record.state_key.as_str()
                    ),
                ));
            }
            if !seen_paths.insert(record.rel_path.clone()) {
                valid = false;
                diagnostics.push(baseline_error(
                    &record,
                    format!(
                        "two baselines record relPath `{}`",
                        record.rel_path.as_str()
                    ),
                ));
            }
            if !valid {
                continue;
            }
            if managed.contains(&record.rel_path) {
                active.insert(record.rel_path.clone(), record);
            } else {
                orphans.push(record);
            }
        }
        if !diagnostics.is_empty() {
            return Err(diagnostics);
        }
        orphans.sort_by(|left, right| {
            (&left.rel_path, &left.state_key).cmp(&(&right.rel_path, &right.state_key))
        });
        Ok(Self { active, orphans })
    }

    /// Decodes raw persisted baseline texts and partitions them against `manifest`.
    pub fn from_raw(
        manifest: &Manifest,
        raw_baselines: &BTreeMap<StateKey, String>,
        cancel: &dyn Cancel,
    ) -> Result<Self, Vec<Diagnostic>> {
        let mut baselines = Vec::with_capacity(raw_baselines.len());
        for (state_key, raw_text) in raw_baselines {
            cancel
                .checkpoint()
                .map_err(|_| vec![Diagnostic::interrupted(DiagnosticSubject::Invocation)])?;
            let record = decode_baseline(state_key, raw_text).map_err(|error| {
                vec![Diagnostic::new(
                    DiagnosticCode::Baseline,
                    DiagnosticSubject::Baseline {
                        key: state_key.clone(),
                    },
                    error.to_string(),
                )]
            })?;
            baselines.push(record);
        }
        Self::new(manifest, baselines)
    }

    /// Returns the baseline recorded for active entry path `path`.
    #[must_use]
    pub fn active(&self, path: &RelPath) -> Option<&BaselineRecord> {
        self.active.get(path)
    }

    /// Returns retired baselines sorted by path, then key.
    #[must_use]
    pub fn orphans(&self) -> &[BaselineRecord] {
        &self.orphans
    }

    /// Returns retired whole-file baselines sorted by path, then key.
    pub fn whole_file_orphans(&self) -> impl Iterator<Item = &BaselineRecord> {
        self.orphans
            .iter()
            .filter(|record| record.domain.is_whole_file())
    }
}

/// Witness that a selection was resolved against a manifest and its baselines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedScope(ScopeSelection);

impl ResolvedScope {
    /// Returns `true` when active entry `file` is selected.
    #[must_use]
    pub fn selects_active(&self, file: &ManifestFile) -> bool {
        match &self.0 {
            ScopeSelection::All => true,
            ScopeSelection::Selected { active, .. } => active.contains(&file.rel_path),
        }
    }

    /// Returns `true` when retired baseline `record` is selected.
    #[must_use]
    pub fn selects_orphan(&self, record: &BaselineRecord) -> bool {
        match &self.0 {
            ScopeSelection::All => true,
            ScopeSelection::Selected { orphans, .. } => orphans.contains(&record.state_key),
        }
    }
}

/// Resolves `scope` under `policy`.
///
/// Partial-file orphans are ineligible for a selective `Force` run, and all retired orphans plus
/// targets lacking a matching baseline (same `format` and `aliasMode`) are ineligible under
/// `Ignore` (which also requires explicit selectors). Every selector must match at least one
/// eligible entry; `Converge` and `Force` reject selective runs that would write a `stateKey`
/// owned by an unselected baseline, whereas `Ignore` updates existing baseline records in place.
pub fn resolve_scope(
    manifest: &Manifest,
    index: &BaselineIndex,
    scope: &Scope,
    policy: Policy,
) -> Result<ResolvedScope, Vec<Diagnostic>> {
    let Scope::Selected(selectors) = scope else {
        if policy == Policy::Ignore {
            return Err(vec![Diagnostic::new(
                DiagnosticCode::Usage,
                DiagnosticSubject::Invocation,
                "ignore requires explicit target selectors (`-k`, `-g`, or `PATH`)",
            )]);
        }
        return Ok(ResolvedScope(ScopeSelection::All));
    };
    let (eligible_orphans, ineligible_orphans): (Vec<&BaselineRecord>, Vec<&BaselineRecord>) =
        index.orphans().iter().partition(|record| match policy {
            Policy::Converge => true,
            Policy::Force => record.domain.is_whole_file(),
            Policy::Ignore => false,
        });

    let mut diagnostics: Vec<Diagnostic> = selectors
        .as_slice()
        .iter()
        .filter_map(|selector| {
            unmatched_selector(
                selector,
                manifest,
                &eligible_orphans,
                &ineligible_orphans,
                policy,
            )
        })
        .collect();
    let resolved = ResolvedScope(ScopeSelection::Selected {
        active: manifest
            .files()
            .iter()
            .filter(|file| {
                selectors.matches_target(&file.rel_path, &file.state_key, file.group.as_ref())
            })
            .map(|file| file.rel_path.clone())
            .collect(),
        orphans: eligible_orphans
            .iter()
            .filter(|record| {
                selectors.matches_target(&record.rel_path, &record.state_key, record.group.as_ref())
            })
            .map(|record| record.state_key.clone())
            .collect(),
    });
    if policy == Policy::Ignore {
        diagnostics.extend(ineligible_ignore_targets(manifest, index, &resolved));
    } else {
        diagnostics.extend(unselected_key_overwrites(manifest, index, &resolved));
    }
    if diagnostics.is_empty() {
        Ok(resolved)
    } else {
        Err(diagnostics)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ScopeSelection {
    All,
    Selected {
        active: BTreeSet<RelPath>,
        orphans: BTreeSet<StateKey>,
    },
}

fn baseline_error(record: &BaselineRecord, message: String) -> Diagnostic {
    Diagnostic::new(
        DiagnosticCode::Baseline,
        DiagnosticSubject::Baseline {
            key: record.state_key.clone(),
        },
        message,
    )
}

fn unmatched_selector(
    selector: &TargetSelector,
    manifest: &Manifest,
    eligible_orphans: &[&BaselineRecord],
    ineligible_orphans: &[&BaselineRecord],
    policy: Policy,
) -> Option<Diagnostic> {
    let matches_record = |record: &&BaselineRecord| {
        selector.matches_target(&record.rel_path, &record.state_key, record.group.as_ref())
    };
    let matches_eligible =
        manifest.files().iter().any(|file| {
            selector.matches_target(&file.rel_path, &file.state_key, file.group.as_ref())
        }) || eligible_orphans.iter().any(matches_record);
    if matches_eligible {
        return None;
    }
    let subject = DiagnosticSubject::Selector(selector.clone());
    let label = selector.display_label();
    Some(if ineligible_orphans.iter().any(matches_record) {
        let message = if policy == Policy::Ignore {
            format!(
                "selector {label} matches only retired orphan baselines, which cannot be ignored"
            )
        } else {
            format!(
                "selector {label} matches only partial-file orphan baselines, whose live files are no longer owned and are ineligible under force policy"
            )
        };
        Diagnostic::new(DiagnosticCode::SelectorIneligible, subject, message)
    } else {
        Diagnostic::new(
            DiagnosticCode::SelectorUnmatched,
            subject,
            format!("selector {label} matches no manifest entry or retired baseline"),
        )
    })
}

fn ineligible_ignore_targets(
    manifest: &Manifest,
    index: &BaselineIndex,
    resolved: &ResolvedScope,
) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    for file in manifest.files() {
        if !resolved.selects_active(file) {
            continue;
        }
        let path = file.rel_path.as_str();
        let subject = DiagnosticSubject::Target {
            path: file.rel_path.clone(),
        };
        let Some(record) = index.active(&file.rel_path) else {
            diagnostics.push(Diagnostic::new(
                DiagnosticCode::SelectorIneligible,
                subject,
                format!("cannot ignore `{path}`: target has no existing baseline"),
            ));
            continue;
        };
        if !record.matches_codec(file.format, file.domain.alias_mode()) {
            let message = if record.format == file.format {
                format!(
                    "cannot ignore `{path}`: baseline aliasMode `{}` does not match manifest aliasMode `{}`",
                    record.domain.alias_mode().as_str(),
                    file.domain.alias_mode().as_str()
                )
            } else {
                format!(
                    "cannot ignore `{path}`: baseline format `{}` does not match manifest format `{}`",
                    record.format.as_str(),
                    file.format.as_str()
                )
            };
            diagnostics.push(Diagnostic::new(
                DiagnosticCode::SelectorIneligible,
                subject,
                message,
            ));
        }
    }
    diagnostics
}

fn unselected_key_overwrites(
    manifest: &Manifest,
    index: &BaselineIndex,
    resolved: &ResolvedScope,
) -> Vec<Diagnostic> {
    let unselected_owners: BTreeMap<String, &RelPath> = manifest
        .files()
        .iter()
        .filter(|file| !resolved.selects_active(file))
        .filter_map(|file| index.active(&file.rel_path))
        .chain(
            index
                .orphans()
                .iter()
                // Retired partial-file orphans hold only internal baseline metadata and never
                // touch live files, so an active target reclaiming their key safely supersedes them.
                .filter(|record| record.domain.is_whole_file() && !resolved.selects_orphan(record)),
        )
        .map(|record| (record.state_key.lowercase_key(), &record.rel_path))
        .collect();
    manifest
        .files()
        .iter()
        .filter(|file| resolved.selects_active(file))
        .filter_map(|file| {
            let owner = unselected_owners.get(&file.state_key.lowercase_key())?;
            debug_assert_ne!(*owner, &file.rel_path);
            Some(Diagnostic::new(
                DiagnosticCode::ScopeCollision,
                DiagnosticSubject::Target {
                    path: file.rel_path.clone(),
                },
                format!(
                    "selecting `{}` would overwrite the baseline stateKey `{}` still owned by unselected `{}`",
                    file.rel_path.as_str(),
                    file.state_key.as_str(),
                    owner.as_str()
                ),
            ))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::super::manifest::analyze_manifest;
    use super::*;
    use crate::domain::{
        AliasMode, ConfigFormat, GuardedPath, NonEmptySelectors, TargetDomain, Val,
    };

    const RETIRED_PATH: &str = "retired.json";

    fn manifest(raw: &str) -> Manifest {
        analyze_manifest(raw).into_manifest().unwrap()
    }

    fn two_files() -> Manifest {
        manifest(
            r#"{"version": 2, "files": [{"relPath": "a.json", "stateKey": "shared", "desiredSourcePath": "/a"}, {"relPath": "b.json", "stateKey": "other", "desiredSourcePath": "/b"}]}"#,
        )
    }

    fn retired(key: &str, guarded: &str) -> BaselineRecord {
        BaselineRecord {
            rel_path: RelPath::parse(RETIRED_PATH).unwrap(),
            state_key: StateKey::parse(key).unwrap(),
            group: None,
            format: ConfigFormat::Json,
            domain: TargetDomain::new(
                vec![GuardedPath::parse(guarded).unwrap()],
                Vec::new(),
                Vec::new(),
                AliasMode::None,
            )
            .unwrap(),
            base_projection: Val::Map(BTreeMap::new()),
            ignores: Vec::new(),
        }
    }

    fn select(selector: TargetSelector) -> Scope {
        Scope::Selected(NonEmptySelectors::from_vec(vec![selector]).unwrap())
    }

    fn first_code(result: Result<ResolvedScope, Vec<Diagnostic>>) -> DiagnosticCode {
        result.unwrap_err()[0].code
    }

    #[test]
    fn partial_orphan_is_selectable_when_converging_but_ineligible_for_targeted_force() {
        let manifest = two_files();
        let record = retired("retired", "/userSettings");
        let index = BaselineIndex::new(&manifest, [record.clone()]).unwrap();
        let scope = select(TargetSelector::Key(StateKey::parse("retired").unwrap()));

        assert!(
            resolve_scope(&manifest, &index, &scope, Policy::Converge)
                .unwrap()
                .selects_orphan(&record)
        );
        assert_eq!(
            first_code(resolve_scope(&manifest, &index, &scope, Policy::Force)),
            DiagnosticCode::SelectorIneligible
        );
    }

    #[test]
    fn unknown_selector_and_unselected_key_overwrite_fail_closed() {
        let manifest = two_files();
        let record = retired("shared", "");
        let index = BaselineIndex::new(&manifest, [record]).unwrap();
        let unknown = select(TargetSelector::Key(StateKey::parse("nope").unwrap()));
        let overwrite = select(TargetSelector::Exact(RelPath::parse("a.json").unwrap()));

        assert_eq!(
            first_code(resolve_scope(&manifest, &index, &unknown, Policy::Converge)),
            DiagnosticCode::SelectorUnmatched
        );
        assert_eq!(
            first_code(resolve_scope(&manifest, &index, &overwrite, Policy::Force)),
            DiagnosticCode::ScopeCollision
        );
    }

    #[test]
    fn baseline_index_reports_case_colliding_keys_and_duplicate_paths_independently() {
        let manifest = two_files();
        let lower = retired("app", "");
        let upper = retired("APP", "");
        let errors = BaselineIndex::new(&manifest, [lower, upper]).unwrap_err();
        assert_eq!(errors.len(), 2);
        assert_eq!(errors[0].code, DiagnosticCode::Baseline);
        assert_eq!(errors[1].code, DiagnosticCode::Baseline);
    }
}
