//! Manifest witness type and analysis: schema diagnostics from the codec plus every cross-entry rule.

use std::collections::BTreeSet;

use crate::codec::{
    FIELD_REL_PATH, FIELD_STATE_KEY, IndexedFile, manifest_entry_pointer, parse_manifest_draft,
};
use crate::domain::{
    BackupSuffix, Diagnostic, DiagnosticCode, DiagnosticSubject, GroupName, ManifestFile,
    ManifestSettings, RemediationArgv, RetireSymlinkPrefix, StateDirSpec,
};

use super::slots::{SlotOwner, path_slots, slot_collisions};

/// Collision-free `manifest.json` specification.
///
/// Constructible only inside `analysis::manifest` after verifying every schema and cross-entry
/// invariant (unique paths and keys, overlaps, backups, and `<stateDir>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    settings: ManifestSettings,
    files: Vec<ManifestFile>,
}

impl Manifest {
    /// Builds a validated manifest from typed parts for unit tests, enforcing every cross-entry rule.
    #[cfg(test)]
    pub fn validate_parts(
        settings: ManifestSettings,
        files: Vec<ManifestFile>,
    ) -> Result<Self, Vec<Diagnostic>> {
        let indexed: Vec<IndexedFile> = files
            .into_iter()
            .enumerate()
            .map(|(index, file)| IndexedFile { index, file })
            .collect();
        let mut diagnostics = state_key_collisions(&indexed);
        diagnostics.extend(lexical_slot_collisions(
            &indexed,
            Some(&settings.backup_suffix),
            settings.state_dir.as_ref(),
        ));
        if diagnostics.is_empty() {
            Ok(Self {
                settings,
                files: indexed.into_iter().map(|entry| entry.file).collect(),
            })
        } else {
            Err(diagnostics)
        }
    }

    /// Optional manifest-level state directory override.
    #[must_use]
    pub const fn state_dir(&self) -> Option<&StateDirSpec> {
        self.settings.state_dir.as_ref()
    }

    /// Filename suffix for forced drift backups.
    #[must_use]
    pub const fn backup_suffix(&self) -> &BackupSuffix {
        &self.settings.backup_suffix
    }

    /// Symlink prefixes eligible for atomic retirement.
    #[must_use]
    pub fn retire_symlink_prefixes(&self) -> &[RetireSymlinkPrefix] {
        &self.settings.retire_symlink_prefixes
    }

    /// Argv prefix shown in remediation hints.
    #[must_use]
    pub const fn remediation_command(&self) -> &RemediationArgv {
        &self.settings.remediation_command
    }

    /// Managed files in manifest order.
    #[must_use]
    pub fn files(&self) -> &[ManifestFile] {
        &self.files
    }
}

/// Owned entries and accumulated diagnostics extracted without cloning from [`ManifestAnalysis`].
pub(super) struct AnalyzedEntries {
    pub(super) entries: Vec<IndexedFile>,
    pub(super) diagnostics: Vec<Diagnostic>,
}

/// Outcome of analyzing manifest text: either a collision-free [`Manifest`] or every diagnostic
/// plus schema-valid entries still eligible for offline desired-source validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestAnalysis(ManifestAnalysisKind);

impl ManifestAnalysis {
    /// Returns the manifest, or every diagnostic when it is invalid.
    pub fn into_manifest(self) -> Result<Manifest, Vec<Diagnostic>> {
        match self.0 {
            ManifestAnalysisKind::Valid(manifest) => Ok(manifest),
            ManifestAnalysisKind::Invalid { diagnostics, .. } => Err(diagnostics),
        }
    }

    /// Moves all parsed entries and accumulated diagnostics out without cloning.
    pub(super) fn into_entries_and_diagnostics(self) -> AnalyzedEntries {
        match self.0 {
            ManifestAnalysisKind::Valid(manifest) => AnalyzedEntries {
                entries: manifest
                    .files
                    .into_iter()
                    .enumerate()
                    .map(|(index, file)| IndexedFile { index, file })
                    .collect(),
                diagnostics: Vec::new(),
            },
            ManifestAnalysisKind::Invalid {
                entries,
                diagnostics,
            } => AnalyzedEntries {
                entries,
                diagnostics,
            },
        }
    }
}

/// Returns sorted unique group names across `files`.
#[must_use]
pub(super) fn unique_groups<'file>(
    files: impl IntoIterator<Item = &'file ManifestFile>,
) -> Vec<GroupName> {
    files
        .into_iter()
        .filter_map(|file| file.group.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// Analyzes manifest text, accumulating schema, key, path, backup, and `<stateDir>` diagnostics.
///
/// Each cross-entry rule uses whichever root settings parsed cleanly, so an invalid
/// `remediationCommand` never suppresses backup-squatter or `<stateDir>` overlap diagnostics.
#[must_use]
pub fn analyze_manifest(raw: &str) -> ManifestAnalysis {
    let draft = parse_manifest_draft(raw);
    let key_issues = state_key_collisions(&draft.files);
    let slot_issues = lexical_slot_collisions(
        &draft.files,
        draft.backup_suffix.as_ref(),
        draft.state_dir.as_spec(),
    );
    let parts = draft.into_parts();
    let mut diagnostics = parts.diagnostics;
    diagnostics.extend(key_issues);
    diagnostics.extend(slot_issues);

    match parts.settings {
        Some(settings) if diagnostics.is_empty() => {
            ManifestAnalysis(ManifestAnalysisKind::Valid(Manifest {
                settings,
                files: parts.files.into_iter().map(|entry| entry.file).collect(),
            }))
        }
        _ => {
            debug_assert!(
                !diagnostics.is_empty(),
                "invalid manifest draft must carry at least one diagnostic"
            );
            ManifestAnalysis(ManifestAnalysisKind::Invalid {
                entries: parts.files,
                diagnostics,
            })
        }
    }
}

/// Rejects `stateKey` values that collide case-insensitively (protecting case-insensitive
/// filesystems such as APFS, where `<stateKey>.json` files would alias).
fn state_key_collisions(entries: &[IndexedFile]) -> Vec<Diagnostic> {
    let mut seen = BTreeSet::new();
    entries
        .iter()
        .filter(|entry| !seen.insert(entry.file.state_key.lowercase_key()))
        .map(|entry| {
            Diagnostic::new(
                DiagnosticCode::ManifestCollision,
                entry_subject(entry.index, &entry.file),
                format!(
                    "duplicate or case-colliding stateKey `{}`",
                    entry.file.state_key.as_str()
                ),
            )
            .at(manifest_entry_pointer(entry.index, FIELD_STATE_KEY))
        })
        .collect()
}

/// Applies the slot rule to lexical paths; backups and `<stateDir>` join independently whenever
/// their own root setting parsed cleanly.
fn lexical_slot_collisions(
    entries: &[IndexedFile],
    backup_suffix: Option<&BackupSuffix>,
    state_dir_spec: Option<&StateDirSpec>,
) -> Vec<Diagnostic> {
    let owners: Vec<SlotOwner> = entries
        .iter()
        .map(|entry| SlotOwner {
            path: entry.file.rel_path.clone(),
            subject: entry_subject(entry.index, &entry.file),
            pointer: Some(manifest_entry_pointer(entry.index, FIELD_REL_PATH)),
        })
        .collect();
    let state_dir = match state_dir_spec {
        Some(StateDirSpec::HomeRelative(relative)) => Some(relative),
        Some(StateDirSpec::Absolute(_)) | None => None,
    };
    let slots = path_slots(&owners, backup_suffix, |position| &owners[position].path);
    slot_collisions(&slots, state_dir, DiagnosticCode::ManifestCollision)
}

pub(super) fn entry_subject(index: usize, file: &ManifestFile) -> DiagnosticSubject {
    DiagnosticSubject::manifest_entry(
        index,
        Some(file.rel_path.clone()),
        Some(file.state_key.clone()),
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ManifestAnalysisKind {
    Valid(Manifest),
    Invalid {
        entries: Vec<IndexedFile>,
        diagnostics: Vec<Diagnostic>,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    fn codes(analysis: ManifestAnalysis) -> Vec<DiagnosticCode> {
        match analysis.into_manifest() {
            Ok(_) => Vec::new(),
            Err(diagnostics) => diagnostics
                .into_iter()
                .map(|diagnostic| diagnostic.code)
                .collect(),
        }
    }

    #[test]
    fn valid_manifest_builds_without_diagnostics() {
        let raw = r#"{"version": 2, "files": [{"relPath": "a.json", "stateKey": "a", "desiredSourcePath": "/a.json"}]}"#;
        assert!(analyze_manifest(raw).into_manifest().is_ok());
    }

    #[test]
    fn reports_duplicate_paths_case_colliding_keys_backup_squatters_and_state_dir_overlap() {
        let raw = r#"{"version": 2, "stateDir": ".local/state", "files": [{"relPath": "a.json", "stateKey": "dup", "desiredSourcePath": "/a.json"}, {"relPath": "a.json", "stateKey": "DUP", "desiredSourcePath": "/b.json"}, {"relPath": "a.json.cohabity-old", "stateKey": "squat", "desiredSourcePath": "/c.json"}, {"relPath": ".local/state/x.json", "stateKey": "state", "desiredSourcePath": "/d.json"}]}"#;
        let analysis = analyze_manifest(raw);

        assert_eq!(codes(analysis), vec![DiagnosticCode::ManifestCollision; 5]);
    }

    #[test]
    fn invalid_backup_suffix_skips_only_backup_rules_while_invalid_remediation_keeps_them() {
        let bad_suffix = r#"{"version": 2, "backupSuffix": "", "files": [{"relPath": "a.json", "stateKey": "a", "desiredSourcePath": "/a.json"}, {"relPath": "a.json.cohabity-old", "stateKey": "b", "desiredSourcePath": "/b.json"}]}"#;
        let bad_remediation = r#"{"version": 2, "remediationCommand": [], "files": [{"relPath": "a.json", "stateKey": "a", "desiredSourcePath": "/a.json"}, {"relPath": "a.json.cohabity-old", "stateKey": "b", "desiredSourcePath": "/b.json"}]}"#;

        assert_eq!(
            codes(analyze_manifest(bad_suffix)),
            vec![DiagnosticCode::ManifestSchema]
        );
        assert_eq!(
            codes(analyze_manifest(bad_remediation)),
            vec![
                DiagnosticCode::ManifestSchema,
                DiagnosticCode::ManifestCollision,
            ]
        );
    }
}
