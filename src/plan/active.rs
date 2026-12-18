//! Active manifest target 3-way reconciliation into semantic [`PlanItem`]s.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashSet};

use crate::analysis::BaselineIndex;
use crate::domain::{
    AliasMode, BaselineRecord, Diagnostic, DiagnosticCode, DiagnosticSubject, DriftIgnore,
    DriftIgnoreKind, ManifestFile, ObservedMode, Val, canonicalize_raw_rfc6901_pointer,
    cmp_rfc6901_pointers, decode_rfc6901_segments, format_pointer_label, parse_rfc6901_array_index,
    sorted_pointers_overlap, validate_rfc6901_pointer,
};
use crate::optic::{BaseCoverage, OverrideAction, OwnershipOptic, ValidatedDesired};

use super::PlanPolicy;
use super::model::{
    ActiveLiveState, ActiveTargetInput, BaselineAction, Change, ClassifiedOutcome, Condition,
    Drift, DriftPolicy, LiveProjection, PlanAction, PlanItem, TargetAction, TargetId,
    project_live_doc,
};
use super::reconcile::{
    Conflict, ConflictEntry, as_scalar_array, reconcile_active, values_semantically_equal,
};

/// Evaluates selected active manifest entries into command-free semantic [`PlanItem`]s.
pub(super) fn evaluate_active_targets(
    policy: PlanPolicy<'_>,
    inputs: Vec<ActiveTargetInput<'_>>,
    index: &BaselineIndex,
) -> Result<Vec<PlanItem>, Vec<Diagnostic>> {
    let drift_policy = match policy {
        PlanPolicy::Converge => DriftPolicy::Converge,
        PlanPolicy::Force => DriftPolicy::Force,
        PlanPolicy::Ignore { clear, pointers } => {
            return evaluate_ignore_targets(inputs, index, clear, pointers);
        }
    };
    Ok(inputs
        .into_iter()
        .map(|input| {
            let existing = index.active(&input.file.rel_path);
            evaluate_target(drift_policy, input, existing)
        })
        .collect())
}

fn evaluate_target(
    policy: DriftPolicy,
    input: ActiveTargetInput<'_>,
    existing_baseline: Option<&BaselineRecord>,
) -> PlanItem {
    let file = input.file;
    let validated = input.validated;
    let outcome = match input.live {
        ActiveLiveState::RetireSymlink => {
            let baseline = build_baseline_update(
                file,
                validated.projection().clone(),
                Vec::new(),
                existing_baseline,
            );
            ClassifiedOutcome::plain(
                Condition::Pending(Change::RetireSymlink),
                PlanAction::Target {
                    op: TargetAction::RetireSymlink {
                        tree: validated.tree().clone(),
                        mode: file.mode,
                    },
                    baseline: Some(baseline),
                },
            )
        }
        ActiveLiveState::Missing if file.create_if_missing => {
            let baseline = build_baseline_update(
                file,
                validated.projection().clone(),
                Vec::new(),
                existing_baseline,
            );
            ClassifiedOutcome::plain(
                Condition::Pending(Change::Create),
                PlanAction::Target {
                    op: TargetAction::Create {
                        tree: validated.tree().clone(),
                        mode: file.mode,
                    },
                    baseline: Some(baseline),
                },
            )
        }
        ActiveLiveState::Missing => {
            let action = existing_baseline.map_or(PlanAction::None, |record| {
                PlanAction::Baseline(BaselineAction::remove(record.state_key.clone()))
            });
            ClassifiedOutcome::plain(Condition::Converged, action)
        }
        ActiveLiveState::Regular { mode, doc } => {
            evaluate_regular(policy, file, &validated, existing_baseline, mode, doc)
        }
    };
    outcome.into_plan_item(active_target_id(file))
}

fn evaluate_regular(
    policy: DriftPolicy,
    file: &ManifestFile,
    validated: &ValidatedDesired,
    existing_baseline: Option<&BaselineRecord>,
    mode: ObservedMode,
    doc: Result<Val, String>,
) -> ClassifiedOutcome {
    let optic = validated.optic();
    let (live_tree, live_projection) = match project_live_doc(doc, optic) {
        LiveProjection::Ready { tree, projection } => (tree, projection),
        LiveProjection::Drifted { drift, tree } => {
            return drift_outcome(
                policy,
                file,
                validated,
                drift,
                tree.as_ref(),
                existing_baseline,
            );
        }
    };
    let set_paths = file.domain.canonical_set_pointers();
    let sorted_set_paths = sort_set_paths(&set_paths);
    let stored_ignores = compatible_stored_ignores(existing_baseline, file);
    let desired_projection = validated.projection();
    let projection = IgnoreProjection {
        optic,
        desired: desired_projection,
        live: &live_projection,
        set_paths: &sorted_set_paths,
    };
    let (resolved, backup_on_update) = if policy.is_force() {
        (
            ResolvedIgnores::default(),
            has_any_active_ignore(projection, stored_ignores),
        )
    } else {
        (resolve_active_ignores(projection, stored_ignores), false)
    };
    let effective = effective_projection(validated, &live_projection, &resolved.overrides);
    if values_semantically_equal(&effective, &live_projection, &set_paths) {
        return converged_regular_outcome(
            file,
            desired_projection,
            resolved.active,
            existing_baseline,
            mode,
        );
    }
    let base_coverage = build_base_coverage(existing_baseline, file, optic);
    match reconcile_active(&base_coverage, &effective, &live_projection, &set_paths) {
        Ok(patch) => match validated.put_with_overrides(&live_tree, &resolved.overrides) {
            Ok(grafted) => {
                let baseline = build_baseline_update(
                    file,
                    desired_projection.clone(),
                    resolved.active.clone(),
                    existing_baseline,
                );
                let op = TargetAction::ReplaceRegular {
                    tree: grafted,
                    mode: file.mode,
                    backup: backup_on_update,
                };
                ClassifiedOutcome::with_ignores(
                    Condition::Pending(Change::Update(patch)),
                    PlanAction::Target {
                        op,
                        baseline: Some(baseline),
                    },
                    resolved.active,
                )
            }
            Err(alias_conflict) => drift_outcome(
                policy,
                file,
                validated,
                Drift::AmbiguousAlias(alias_conflict),
                Some(&live_tree),
                existing_baseline,
            ),
        },
        Err(conflict) if policy.is_force() => drift_outcome(
            DriftPolicy::Force,
            file,
            validated,
            Drift::Structural(conflict),
            Some(&live_tree),
            existing_baseline,
        ),
        Err(conflict) => blocked_structural_outcome(
            conflict,
            resolved.active,
            existing_baseline,
            file,
            validated,
            &live_projection,
            &sorted_set_paths,
        ),
    }
}

fn blocked_structural_outcome(
    conflict: Conflict,
    active_ignores: Vec<DriftIgnore>,
    existing_baseline: Option<&BaselineRecord>,
    file: &ManifestFile,
    validated: &ValidatedDesired,
    live_projection: &Val,
    set_paths: &[&str],
) -> ClassifiedOutcome {
    let projection = IgnoreProjection {
        optic: validated.optic(),
        desired: validated.projection(),
        live: live_projection,
        set_paths,
    };
    let ignore_eligible = has_matching_baseline(existing_baseline, file)
        && conflict
            .as_slice()
            .iter()
            .all(|entry| is_ignorable_conflict(projection, file.rel_path.as_str(), entry));
    let mut outcome = ClassifiedOutcome::with_ignores(
        Condition::Drifted(Drift::Structural(conflict)),
        PlanAction::Blocked,
        active_ignores,
    );
    outcome.stored_ignore_count = existing_baseline.map_or(0, |record| record.ignores.len());
    outcome.ignore_eligible = ignore_eligible;
    outcome
}

fn converged_regular_outcome(
    file: &ManifestFile,
    desired_projection: &Val,
    active_ignores: Vec<DriftIgnore>,
    existing_baseline: Option<&BaselineRecord>,
    mode: ObservedMode,
) -> ClassifiedOutcome {
    let baseline =
        if baseline_needs_write(file, desired_projection, &active_ignores, existing_baseline) {
            Some(build_baseline_update(
                file,
                desired_projection.clone(),
                active_ignores.clone(),
                existing_baseline,
            ))
        } else {
            None
        };
    if !mode.matches(file.mode) {
        return ClassifiedOutcome::with_ignores(
            Condition::Pending(Change::Chmod {
                from: mode,
                to: file.mode,
            }),
            PlanAction::Target {
                op: TargetAction::ChmodRegular { mode: file.mode },
                baseline,
            },
            active_ignores,
        );
    }
    ClassifiedOutcome::with_ignores(
        Condition::Converged,
        baseline.map_or(PlanAction::None, PlanAction::Baseline),
        active_ignores,
    )
}

fn drift_outcome(
    policy: DriftPolicy,
    file: &ManifestFile,
    validated: &ValidatedDesired,
    drift: Drift,
    live_tree: Option<&Val>,
    existing_baseline: Option<&BaselineRecord>,
) -> ClassifiedOutcome {
    let action = if policy.is_force() {
        let tree = live_tree.map_or_else(
            || validated.tree().clone(),
            |live_doc| validated.put_for_reset(live_doc),
        );
        let baseline = build_baseline_update(
            file,
            validated.projection().clone(),
            Vec::new(),
            existing_baseline,
        );
        PlanAction::Target {
            op: TargetAction::ReplaceRegular {
                tree,
                mode: file.mode,
                backup: true,
            },
            baseline: Some(baseline),
        }
    } else {
        PlanAction::Blocked
    };
    let mut outcome = ClassifiedOutcome::plain(Condition::Drifted(drift), action);
    if !policy.is_force() {
        outcome.stored_ignore_count = existing_baseline.map_or(0, |record| record.ignores.len());
    }
    outcome
}

fn evaluate_ignore_targets(
    inputs: Vec<ActiveTargetInput<'_>>,
    index: &BaselineIndex,
    clear: bool,
    pointers: &[String],
) -> Result<Vec<PlanItem>, Vec<Diagnostic>> {
    let mut filter = PointerFilter::parse(pointers)?;
    let mut diagnostics = Vec::new();
    let mut items = Vec::with_capacity(inputs.len());
    for input in inputs {
        let file = input.file;
        let existing = index.active(&file.rel_path);
        let Some(record) = existing.filter(|_| has_matching_baseline(existing, file)) else {
            diagnostics.push(Diagnostic::new(
                DiagnosticCode::SelectorIneligible,
                DiagnosticSubject::Target {
                    path: file.rel_path.clone(),
                },
                format!(
                    "cannot ignore `{}`: target lacks a matching baseline",
                    file.rel_path.as_str()
                ),
            ));
            continue;
        };
        let set_paths = file.domain.canonical_set_pointers();
        let sorted_set_paths = sort_set_paths(&set_paths);
        let evaluation = IgnoreTarget {
            file,
            validated: &input.validated,
            record,
            set_paths: &set_paths,
            sorted_set_paths: &sorted_set_paths,
        };
        let outcome = if clear {
            Some(evaluate_ignore_clear(&evaluation, input.live, &mut filter))
        } else {
            evaluate_ignore_add(&evaluation, input.live, &mut filter, &mut diagnostics)
        };
        if let Some(outcome) = outcome {
            items.push(outcome.into_plan_item(active_target_id(file)));
        }
    }
    if diagnostics.is_empty() {
        filter.report_unmatched(clear, &mut diagnostics);
    }
    if diagnostics.is_empty() {
        Ok(items)
    } else {
        Err(diagnostics)
    }
}

struct IgnoreTarget<'a> {
    file: &'a ManifestFile,
    validated: &'a ValidatedDesired,
    record: &'a BaselineRecord,
    set_paths: &'a BTreeSet<String>,
    sorted_set_paths: &'a [&'a str],
}

struct IgnoreRegularContext<'a> {
    evaluation: &'a IgnoreTarget<'a>,
    base_coverage: BaseCoverage,
    live_projection: Val,
    mode: ObservedMode,
}

struct PointerFilter<'a> {
    raw: &'a [String],
    none_index: Option<BTreeMap<Cow<'a, str>, Vec<usize>>>,
    protojson_index: Option<BTreeMap<Cow<'a, str>, Vec<usize>>>,
    matched: HashSet<usize>,
}

impl<'a> PointerFilter<'a> {
    fn parse(raw: &'a [String]) -> Result<Self, Vec<Diagnostic>> {
        let mut diagnostics = Vec::new();
        for pointer in raw {
            if let Err(error) = validate_rfc6901_pointer(pointer) {
                diagnostics.push(
                    Diagnostic::new(
                        DiagnosticCode::Usage,
                        DiagnosticSubject::Invocation,
                        error.to_string(),
                    )
                    .at(pointer.clone()),
                );
            }
        }
        if !diagnostics.is_empty() {
            return Err(diagnostics);
        }
        Ok(Self {
            raw,
            none_index: None,
            protojson_index: None,
            matched: HashSet::new(),
        })
    }

    const fn is_empty(&self) -> bool {
        self.raw.is_empty()
    }

    fn match_pointer(&mut self, alias_mode: AliasMode, pointer: &str) -> bool {
        let raw = self.raw;
        let matched = &mut self.matched;
        let slot = match alias_mode {
            AliasMode::None => &mut self.none_index,
            AliasMode::Protojson => &mut self.protojson_index,
        };
        let index = slot.get_or_insert_with(|| {
            let mut mapped: BTreeMap<Cow<'a, str>, Vec<usize>> = BTreeMap::new();
            for (position, entry) in raw.iter().enumerate() {
                let canonical = canonicalize_raw_rfc6901_pointer(entry, alias_mode);
                mapped.entry(canonical).or_default().push(position);
            }
            mapped
        });
        let Some(indices) = index.get_mut(pointer) else {
            return false;
        };
        matched.extend(indices.drain(..));
        true
    }

    fn report_unmatched(&self, clear: bool, diagnostics: &mut Vec<Diagnostic>) {
        for (index, raw) in self.raw.iter().enumerate() {
            if self.matched.contains(&index) {
                continue;
            }
            let label = format_pointer_label(raw);
            let message = if clear {
                format!("pointer `{label}` matches no stored ignore on selected targets")
            } else {
                format!("pointer `{label}` matches no current structural drift on selected targets")
            };
            diagnostics.push(
                Diagnostic::new(
                    DiagnosticCode::SelectorUnmatched,
                    DiagnosticSubject::Invocation,
                    message,
                )
                .at(raw.clone()),
            );
        }
    }
}

fn evaluate_ignore_clear(
    evaluation: &IgnoreTarget<'_>,
    live: ActiveLiveState,
    filter: &mut PointerFilter<'_>,
) -> ClassifiedOutcome {
    let next_ignores = if filter.is_empty() {
        Vec::new()
    } else {
        let alias_mode = evaluation.file.domain.alias_mode();
        let mut kept = Vec::new();
        for ignore in &evaluation.record.ignores {
            if !filter.match_pointer(alias_mode, ignore.pointer()) {
                kept.push(ignore.clone());
            }
        }
        kept
    };
    let action = record_ignore_update(evaluation.record, &next_ignores);
    let mut outcome = match extract_regular_live(evaluation.file, live) {
        RegularLive::NonRegular(condition) => ClassifiedOutcome::plain(condition, action),
        RegularLive::Regular { mode, doc } => {
            let optic = evaluation.validated.optic();
            match project_live_doc(doc, optic) {
                LiveProjection::Drifted { drift, .. } => {
                    ClassifiedOutcome::plain(Condition::Drifted(drift), action)
                }
                LiveProjection::Ready { projection, .. } => {
                    let context = IgnoreRegularContext {
                        evaluation,
                        base_coverage: build_base_coverage(
                            Some(evaluation.record),
                            evaluation.file,
                            optic,
                        ),
                        live_projection: projection,
                        mode,
                    };
                    let resolved = resolve_for_context(&context, &next_ignores);
                    let condition = classify_resolved(&context, &resolved);
                    ClassifiedOutcome::with_ignores(condition, action, resolved.active)
                }
            }
        }
    };
    outcome.stored_ignore_count = next_ignores.len();
    outcome
}

fn evaluate_ignore_add(
    evaluation: &IgnoreTarget<'_>,
    live: ActiveLiveState,
    filter: &mut PointerFilter<'_>,
    diagnostics: &mut Vec<Diagnostic>,
) -> Option<ClassifiedOutcome> {
    let (mode, doc) = match extract_regular_live(evaluation.file, live) {
        RegularLive::NonRegular(condition) => {
            let mut outcome = ClassifiedOutcome::plain(condition, PlanAction::None);
            outcome.stored_ignore_count = evaluation.record.ignores.len();
            return Some(outcome);
        }
        RegularLive::Regular { mode, doc } => (mode, doc),
    };
    let optic = evaluation.validated.optic();
    let live_projection = match project_live_doc(doc, optic) {
        LiveProjection::Ready { projection, .. } => projection,
        LiveProjection::Drifted { drift, .. } => {
            diagnostics.push(selector_ineligible(
                evaluation.file,
                format!(
                    "cannot ignore `{}`: {}",
                    evaluation.file.rel_path.as_str(),
                    non_structural_reason(&drift)
                ),
                None,
            ));
            return None;
        }
    };
    let context = IgnoreRegularContext {
        evaluation,
        base_coverage: build_base_coverage(Some(evaluation.record), evaluation.file, optic),
        live_projection,
        mode,
    };
    let resolved = resolve_for_context(&context, &evaluation.record.ignores);
    let condition = classify_resolved(&context, &resolved);
    match condition {
        Condition::Drifted(Drift::Structural(conflict)) => Some(apply_ignore_conflicts(
            &context,
            resolved.active,
            &conflict,
            filter,
            diagnostics,
        )),
        other => {
            let action = record_ignore_update(evaluation.record, &resolved.active);
            Some(ClassifiedOutcome::with_ignores(
                other,
                action,
                resolved.active,
            ))
        }
    }
}

enum RegularLive {
    NonRegular(Condition),
    Regular {
        mode: ObservedMode,
        doc: Result<Val, String>,
    },
}

fn extract_regular_live(file: &ManifestFile, live: ActiveLiveState) -> RegularLive {
    match live {
        ActiveLiveState::RetireSymlink => {
            RegularLive::NonRegular(Condition::Pending(Change::RetireSymlink))
        }
        ActiveLiveState::Missing if file.create_if_missing => {
            RegularLive::NonRegular(Condition::Pending(Change::Create))
        }
        ActiveLiveState::Missing => RegularLive::NonRegular(Condition::Converged),
        ActiveLiveState::Regular { mode, doc } => RegularLive::Regular { mode, doc },
    }
}

fn apply_ignore_conflicts(
    context: &IgnoreRegularContext<'_>,
    mut next_ignores: Vec<DriftIgnore>,
    conflict: &Conflict,
    filter: &mut PointerFilter<'_>,
    diagnostics: &mut Vec<Diagnostic>,
) -> ClassifiedOutcome {
    let evaluation = context.evaluation;
    let alias_mode = evaluation.file.domain.alias_mode();
    let mut collector = NewIgnoreCollector {
        seen_sets: next_ignores
            .iter()
            .filter(|ignore| !matches!(ignore.kind(), DriftIgnoreKind::Value { .. }))
            .cloned()
            .collect(),
        added: Vec::new(),
    };
    for entry in conflict.as_slice() {
        let selected = filter.is_empty() || filter.match_pointer(alias_mode, entry.pointer());
        if selected {
            collect_new_ignores(context, entry, &mut collector, diagnostics);
        }
    }
    if !diagnostics.is_empty() {
        return ClassifiedOutcome::plain(Condition::Converged, PlanAction::None);
    }
    let mut new_value_pointers: Vec<&str> = collector
        .added
        .iter()
        .filter(|ignore| matches!(ignore.kind(), DriftIgnoreKind::Value { .. }))
        .map(DriftIgnore::pointer)
        .collect();
    if !new_value_pointers.is_empty() {
        new_value_pointers.sort_unstable_by(|left, right| cmp_rfc6901_pointers(left, right));
        next_ignores.retain(|ignore| {
            !matches!(ignore.kind(), DriftIgnoreKind::Value { .. })
                || !sorted_pointers_overlap(&new_value_pointers, ignore.pointer())
        });
    }
    next_ignores.extend(collector.added);
    let final_resolved = resolve_for_context(context, &next_ignores);
    let action = record_ignore_update(evaluation.record, &final_resolved.active);
    let condition = classify_resolved(context, &final_resolved);
    ClassifiedOutcome::with_ignores(condition, action, final_resolved.active)
}

struct NewIgnoreCollector {
    seen_sets: HashSet<DriftIgnore>,
    added: Vec<DriftIgnore>,
}

fn collect_new_ignores(
    context: &IgnoreRegularContext<'_>,
    entry: &ConflictEntry,
    collector: &mut NewIgnoreCollector,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let file = context.evaluation.file;
    match entry {
        ConflictEntry::Set {
            pointer,
            missing,
            extra,
            ..
        } => {
            for value in extra {
                push_new_set_ignore(
                    file,
                    pointer,
                    DriftIgnoreKind::SetAdd(value.clone()),
                    collector,
                    diagnostics,
                );
            }
            for value in missing {
                push_new_set_ignore(
                    file,
                    pointer,
                    DriftIgnoreKind::SetRemove(value.clone()),
                    collector,
                    diagnostics,
                );
            }
        }
        ConflictEntry::Value { pointer, live, .. } => {
            match validate_new_value_ignore(
                context_projection(context),
                file.rel_path.as_str(),
                pointer,
                live.as_ref(),
            ) {
                Ok(ignore) => collector.added.push(ignore),
                Err(message) => {
                    diagnostics.push(selector_ineligible(file, message, Some(pointer.clone())));
                }
            }
        }
    }
}

fn push_new_set_ignore(
    file: &ManifestFile,
    pointer: &str,
    kind: DriftIgnoreKind,
    collector: &mut NewIgnoreCollector,
    diagnostics: &mut Vec<Diagnostic>,
) {
    match DriftIgnore::new(pointer.to_owned(), kind) {
        Ok(ignore) => {
            if collector.seen_sets.insert(ignore.clone()) {
                collector.added.push(ignore);
            }
        }
        Err(error) => diagnostics.push(selector_ineligible(
            file,
            format!("cannot ignore `{}`: {error}", file.rel_path.as_str()),
            Some(pointer.to_owned()),
        )),
    }
}

fn selector_ineligible(
    file: &ManifestFile,
    message: String,
    pointer: Option<String>,
) -> Diagnostic {
    let diagnostic = Diagnostic::new(
        DiagnosticCode::SelectorIneligible,
        DiagnosticSubject::Target {
            path: file.rel_path.clone(),
        },
        message,
    );
    match pointer {
        Some(path) => diagnostic.at(path),
        None => diagnostic,
    }
}

#[derive(Default)]
struct ResolvedIgnores {
    active: Vec<DriftIgnore>,
    overrides: Vec<(Vec<String>, OverrideAction)>,
}

fn resolve_for_context(
    context: &IgnoreRegularContext<'_>,
    stored: &[DriftIgnore],
) -> ResolvedIgnores {
    resolve_active_ignores(context_projection(context), stored)
}

fn classify_resolved(context: &IgnoreRegularContext<'_>, resolved: &ResolvedIgnores) -> Condition {
    let evaluation = context.evaluation;
    let effective = effective_projection(
        evaluation.validated,
        &context.live_projection,
        &resolved.overrides,
    );
    if values_semantically_equal(&effective, &context.live_projection, evaluation.set_paths) {
        return clean_or_chmod(evaluation.file, context.mode);
    }
    match reconcile_active(
        &context.base_coverage,
        &effective,
        &context.live_projection,
        evaluation.set_paths,
    ) {
        Ok(patch) => Condition::Pending(Change::Update(patch)),
        Err(conflict) => Condition::Drifted(Drift::Structural(conflict)),
    }
}

fn record_ignore_update(record: &BaselineRecord, next_ignores: &[DriftIgnore]) -> PlanAction {
    if record.ignores == next_ignores {
        return PlanAction::None;
    }
    let mut updated = record.clone();
    updated.ignores = next_ignores.to_vec();
    PlanAction::Baseline(BaselineAction::upsert_or_migrate(updated, None))
}

fn build_baseline_update(
    file: &ManifestFile,
    base_projection: Val,
    ignores: Vec<DriftIgnore>,
    existing_baseline: Option<&BaselineRecord>,
) -> BaselineAction {
    let record = BaselineRecord {
        rel_path: file.rel_path.clone(),
        state_key: file.state_key.clone(),
        group: file.group.clone(),
        format: file.format,
        domain: file.domain.clone(),
        base_projection,
        ignores,
    };
    let remove = existing_baseline.map(|old| old.state_key.clone());
    BaselineAction::upsert_or_migrate(record, remove)
}

fn build_base_coverage(
    existing_baseline: Option<&BaselineRecord>,
    file: &ManifestFile,
    target_optic: &OwnershipOptic,
) -> BaseCoverage {
    let Some(base_record) = existing_baseline else {
        return target_optic.uncovered_base();
    };
    if base_record.format != file.format {
        return target_optic.uncovered_base();
    }
    if base_record.domain == file.domain {
        return target_optic.project_base(target_optic, &base_record.base_projection);
    }
    let base_optic = OwnershipOptic::from_domain(&base_record.domain);
    target_optic.project_base(&base_optic, &base_record.base_projection)
}

fn baseline_needs_write(
    file: &ManifestFile,
    desired_projection: &Val,
    active_ignores: &[DriftIgnore],
    existing_baseline: Option<&BaselineRecord>,
) -> bool {
    existing_baseline.is_none_or(|record| {
        let BaselineRecord {
            rel_path,
            state_key,
            group,
            format,
            domain,
            base_projection,
            ignores,
        } = record;
        *state_key != file.state_key
            || *rel_path != file.rel_path
            || *group != file.group
            || *format != file.format
            || *domain != file.domain
            || *base_projection != *desired_projection
            || ignores.as_slice() != active_ignores
    })
}

fn sort_set_paths(set_paths: &BTreeSet<String>) -> Vec<&str> {
    let mut sorted: Vec<&str> = set_paths.iter().map(String::as_str).collect();
    sorted.sort_unstable_by(|left, right| cmp_rfc6901_pointers(left, right));
    sorted
}

#[derive(Clone, Copy)]
struct IgnoreProjection<'a> {
    optic: &'a OwnershipOptic,
    desired: &'a Val,
    live: &'a Val,
    set_paths: &'a [&'a str],
}

const fn context_projection<'a>(context: &'a IgnoreRegularContext<'_>) -> IgnoreProjection<'a> {
    IgnoreProjection {
        optic: context.evaluation.validated.optic(),
        desired: context.evaluation.validated.projection(),
        live: &context.live_projection,
        set_paths: context.evaluation.sorted_set_paths,
    }
}

fn has_any_active_ignore(projection: IgnoreProjection<'_>, stored: &[DriftIgnore]) -> bool {
    let mut set_members = None;
    stored
        .iter()
        .any(|ignore| classify_stored_ignore(projection, ignore, &mut set_members).is_some())
}

fn resolve_active_ignores(
    projection: IgnoreProjection<'_>,
    stored: &[DriftIgnore],
) -> ResolvedIgnores {
    if stored.is_empty() {
        return ResolvedIgnores::default();
    }
    let mut set_members = None;
    let mut active = Vec::new();
    let mut overrides = Vec::new();
    let mut set_adds: BTreeMap<&str, Vec<&Val>> = BTreeMap::new();
    let mut set_removes: BTreeMap<&str, HashSet<&Val>> = BTreeMap::new();

    for ignore in stored {
        let Some(classified) = classify_stored_ignore(projection, ignore, &mut set_members) else {
            continue;
        };
        active.push(ignore.clone());
        match classified {
            ActiveIgnore::SetAdd(value) => {
                set_adds.entry(ignore.pointer()).or_default().push(value);
            }
            ActiveIgnore::SetRemove(value) => {
                set_removes
                    .entry(ignore.pointer())
                    .or_default()
                    .insert(value);
            }
            ActiveIgnore::Value(segments, action) => overrides.push((segments, action)),
        }
    }

    build_set_overrides(projection.desired, &set_adds, &set_removes, &mut overrides);
    ResolvedIgnores { active, overrides }
}

struct SetMembers<'a> {
    desired: HashSet<&'a Val>,
    live: HashSet<&'a Val>,
}

enum ActiveIgnore<'a> {
    SetAdd(&'a Val),
    SetRemove(&'a Val),
    Value(Vec<String>, OverrideAction),
}

fn classify_stored_ignore<'a, 'b>(
    projection: IgnoreProjection<'a>,
    ignore: &'b DriftIgnore,
    set_members: &mut Option<BTreeMap<&'a str, SetMembers<'a>>>,
) -> Option<ActiveIgnore<'b>> {
    let pointer = ignore.pointer();
    match ignore.kind() {
        DriftIgnoreKind::SetAdd(value) => {
            let members = set_members
                .get_or_insert_with(|| index_set_members(projection))
                .get(pointer)?;
            (!members.desired.contains(value) && members.live.contains(value))
                .then_some(ActiveIgnore::SetAdd(value))
        }
        DriftIgnoreKind::SetRemove(value) => {
            let members = set_members
                .get_or_insert_with(|| index_set_members(projection))
                .get(pointer)?;
            (members.desired.contains(value) && !members.live.contains(value))
                .then_some(ActiveIgnore::SetRemove(value))
        }
        DriftIgnoreKind::Value { desired, live } => {
            if sorted_pointers_overlap(projection.set_paths, pointer) {
                return None;
            }
            let segments = decode_rfc6901_segments(pointer).ok()?;
            let action = projection.optic.resolve_value_override(
                projection.desired,
                projection.live,
                &segments,
                desired.as_ref(),
                live.as_ref(),
            )?;
            Some(ActiveIgnore::Value(segments, action))
        }
    }
}

fn build_set_overrides(
    desired_projection: &Val,
    set_adds: &BTreeMap<&str, Vec<&Val>>,
    set_removes: &BTreeMap<&str, HashSet<&Val>>,
    overrides: &mut Vec<(Vec<String>, OverrideAction)>,
) {
    let pointers: BTreeSet<&str> = set_adds.keys().chain(set_removes.keys()).copied().collect();
    for pointer in pointers {
        let Ok(segments) = decode_rfc6901_segments(pointer) else {
            continue;
        };
        let Some(desired_items) =
            lookup_canonical_map_value(desired_projection, &segments).and_then(as_scalar_array)
        else {
            continue;
        };
        let removed = set_removes.get(pointer);
        let mut items: Vec<Val> = desired_items
            .iter()
            .filter(|item| removed.is_none_or(|drop| !drop.contains(item)))
            .cloned()
            .collect();
        if let Some(added) = set_adds.get(pointer) {
            items.extend(added.iter().map(|value| (*value).clone()));
        }
        overrides.push((segments, OverrideAction::Set(Val::Array(items))));
    }
}

fn index_set_members(projection: IgnoreProjection<'_>) -> BTreeMap<&'_ str, SetMembers<'_>> {
    let mut indexed = BTreeMap::new();
    for &pointer in projection.set_paths {
        let Ok(segments) = decode_rfc6901_segments(pointer) else {
            continue;
        };
        let Some(desired_items) =
            lookup_canonical_map_value(projection.desired, &segments).and_then(as_scalar_array)
        else {
            continue;
        };
        let Some(live_items) =
            lookup_canonical_map_value(projection.live, &segments).and_then(as_scalar_array)
        else {
            continue;
        };
        indexed.insert(
            pointer,
            SetMembers {
                desired: desired_items.iter().collect(),
                live: live_items.iter().collect(),
            },
        );
    }
    indexed
}

fn compatible_stored_ignores<'a>(
    existing_baseline: Option<&'a BaselineRecord>,
    file: &ManifestFile,
) -> &'a [DriftIgnore] {
    if has_matching_baseline(existing_baseline, file) {
        existing_baseline.map_or(&[], |record| record.ignores.as_slice())
    } else {
        &[]
    }
}

fn has_matching_baseline(existing_baseline: Option<&BaselineRecord>, file: &ManifestFile) -> bool {
    existing_baseline
        .is_some_and(|record| record.matches_codec(file.format, file.domain.alias_mode()))
}

fn is_ignorable_conflict(
    projection: IgnoreProjection<'_>,
    path: &str,
    entry: &ConflictEntry,
) -> bool {
    match entry {
        ConflictEntry::Set { pointer, .. } => validate_rfc6901_pointer(pointer).is_ok(),
        ConflictEntry::Value { pointer, live, .. } => {
            validate_new_value_ignore(projection, path, pointer, live.as_ref()).is_ok()
        }
    }
}

fn validate_new_value_ignore(
    projection: IgnoreProjection<'_>,
    path: &str,
    pointer: &str,
    live: Option<&Val>,
) -> Result<DriftIgnore, String> {
    let segments = decode_rfc6901_segments(pointer)
        .map_err(|error| format!("cannot ignore `{path}`: {error}"))?;
    if sorted_pointers_overlap(projection.set_paths, pointer) {
        return Err(format!(
            "cannot ignore `{path}`: conflict overlaps a setPaths entry and cannot be ignored as a strict value"
        ));
    }
    let desired = lookup_canonical_value(projection.desired, &segments);
    let ignore = DriftIgnore::new(
        pointer.to_owned(),
        DriftIgnoreKind::Value {
            desired: desired.cloned(),
            live: live.cloned(),
        },
    )
    .map_err(|error| format!("cannot ignore `{path}`: {error}"))?;
    if projection
        .optic
        .resolve_value_override(
            projection.desired,
            projection.live,
            &segments,
            desired,
            live,
        )
        .is_none()
    {
        return Err(format!(
            "cannot ignore `{path}`: conflict location cannot be spliced as a pinned value ignore"
        ));
    }
    Ok(ignore)
}

fn effective_projection<'a>(
    validated: &'a ValidatedDesired,
    live_projection: &Val,
    overrides: &[(Vec<String>, OverrideAction)],
) -> Cow<'a, Val> {
    if overrides.is_empty() {
        Cow::Borrowed(validated.projection())
    } else {
        Cow::Owned(validated.project_with_overrides(live_projection, overrides))
    }
}

fn lookup_canonical_map_value<'a>(root: &'a Val, segments: &[String]) -> Option<&'a Val> {
    let mut current = root;
    for segment in segments {
        let Val::Map(entries) = current else {
            return None;
        };
        current = entries.get(segment)?;
    }
    Some(current)
}

fn lookup_canonical_value<'a>(root: &'a Val, segments: &[String]) -> Option<&'a Val> {
    let mut current = root;
    for segment in segments {
        current = match current {
            Val::Map(entries) => entries.get(segment)?,
            Val::Array(items) => items.get(parse_rfc6901_array_index(segment)?)?,
            _ => return None,
        };
    }
    Some(current)
}

fn active_target_id(file: &ManifestFile) -> TargetId {
    TargetId {
        path: file.rel_path.clone(),
        key: file.state_key.clone(),
        group: file.group.clone(),
        retired: false,
    }
}

const fn clean_or_chmod(file: &ManifestFile, mode: ObservedMode) -> Condition {
    if mode.matches(file.mode) {
        Condition::Converged
    } else {
        Condition::Pending(Change::Chmod {
            from: mode,
            to: file.mode,
        })
    }
}

const fn non_structural_reason(drift: &Drift) -> &'static str {
    match drift {
        Drift::ParseError(_) => "live file failed to parse",
        Drift::AmbiguousAlias(_) => "live file contains an ambiguous protojson alias",
        Drift::NonMappingAncestor { .. } => "live file has a non-mapping routing ancestor",
        Drift::Structural(_) => "structural drift",
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::analysis::Manifest;
    use crate::domain::{
        AliasMode, ConfigFormat, DesiredSourcePath, FileMode, FiniteF64, GroupName, GuardedPath,
        IntVal, ManifestSettings, RelPath, RuntimePath, SetPath, StateKey, TargetDomain,
    };
    use crate::plan::{Plan, PlanPolicy, ReconcileInputs, Verdict, plan_reconciliation};

    const APP_PATH: &str = "app.json";
    const CONFIG_PATH: &str = "cfg.json";
    const APP_KEY: &str = "app";

    fn map_of(entries: Vec<(&str, Val)>) -> Val {
        Val::Map(
            entries
                .into_iter()
                .map(|(key, value)| (key.to_owned(), value))
                .collect(),
        )
    }

    fn make_domain(guarded: &[&str], runtime: &[&str], mode: AliasMode) -> TargetDomain {
        make_domain_with_sets(guarded, runtime, &[], mode)
    }

    fn make_domain_with_sets(
        guarded: &[&str],
        runtime: &[&str],
        sets: &[&str],
        mode: AliasMode,
    ) -> TargetDomain {
        TargetDomain::new(
            guarded
                .iter()
                .map(|raw| GuardedPath::parse(raw).unwrap())
                .collect(),
            runtime
                .iter()
                .map(|raw| RuntimePath::parse(raw).unwrap())
                .collect(),
            sets.iter()
                .map(|raw| SetPath::parse(raw).unwrap())
                .collect(),
            mode,
        )
        .unwrap()
    }

    fn manifest_with_entry(
        rel_path: &str,
        octal_mode: &str,
        create_if_missing: bool,
        domain: TargetDomain,
        group: Option<&str>,
    ) -> Manifest {
        let entry = ManifestFile {
            rel_path: RelPath::parse(rel_path).unwrap(),
            state_key: StateKey::parse(APP_KEY).unwrap(),
            group: group.map(|raw| GroupName::parse(raw).unwrap()),
            format: ConfigFormat::Json,
            mode: FileMode::from_octal_str(octal_mode).unwrap(),
            create_if_missing,
            domain,
            desired_source_path: DesiredSourcePath::parse("/desired.json").unwrap(),
        };
        Manifest::validate_parts(ManifestSettings::default(), vec![entry]).unwrap()
    }

    fn plan_single(
        manifest: &Manifest,
        policy: PlanPolicy<'_>,
        desired: Val,
        live: ActiveLiveState,
        baselines: Vec<BaselineRecord>,
    ) -> Plan {
        let index = BaselineIndex::new(manifest, baselines).unwrap();
        let file = &manifest.files()[0];
        let validated = OwnershipOptic::from_domain(&file.domain)
            .validate(desired)
            .unwrap();
        plan_reconciliation(
            policy,
            &index,
            ReconcileInputs {
                active: vec![ActiveTargetInput {
                    file,
                    validated,
                    live,
                }],
                orphans: Vec::new(),
            },
        )
        .unwrap()
    }

    #[test]
    fn numeric_equivalence_yields_converged_with_baseline_housekeeping_only() {
        let manifest = manifest_with_entry(
            APP_PATH,
            "0600",
            true,
            make_domain(&[""], &[], AliasMode::None),
            None,
        );
        let plan = plan_single(
            &manifest,
            PlanPolicy::Converge,
            map_of(vec![("count", Val::Int(IntVal::from_i64(0)))]),
            ActiveLiveState::Regular {
                mode: ObservedMode::from_raw(0o600),
                doc: Ok(map_of(vec![(
                    "count",
                    Val::Float(FiniteF64::new(0.0).unwrap()),
                )])),
            },
            Vec::new(),
        );

        assert_eq!(plan.summary().verdict, Verdict::Housekeeping);
        assert_eq!(plan.items[0].condition, Condition::Converged);
        assert!(matches!(plan.items[0].action, PlanAction::Baseline(_)));
    }

    #[test]
    fn drift_blocks_under_converge_and_preserves_conflict_under_force() {
        let manifest = manifest_with_entry(
            APP_PATH,
            "0600",
            true,
            make_domain(&[""], &[], AliasMode::None),
            None,
        );
        let desired = map_of(vec![("theme", Val::String("dark".to_owned()))]);
        let live = ActiveLiveState::Regular {
            mode: ObservedMode::from_raw(0o600),
            doc: Ok(map_of(vec![("theme", Val::String("light".to_owned()))])),
        };

        let converged = plan_single(
            &manifest,
            PlanPolicy::Converge,
            desired.clone(),
            live.clone(),
            Vec::new(),
        );
        let forced = plan_single(&manifest, PlanPolicy::Force, desired, live, Vec::new());

        assert!(!converged.is_committable());
        assert!(matches!(
            forced.items[0].condition,
            Condition::Drifted(Drift::Structural(_))
        ));
        assert!(forced.items[0].action.needs_backup());
        assert_eq!(forced.summary().verdict, Verdict::Pending);
    }

    #[test]
    fn partial_subtree_and_wildcard_holes_survive_clean_auto_update() {
        let domain = make_domain(
            &["/userSettings", "/profiles"],
            &["/profiles/*/selected"],
            AliasMode::None,
        );
        let manifest =
            manifest_with_entry(CONFIG_PATH, "0600", true, domain.clone(), Some("editors"));
        let optic = OwnershipOptic::from_domain(&domain);
        let base_tree = map_of(vec![
            (
                "userSettings",
                map_of(vec![("theme", Val::String("dark".to_owned()))]),
            ),
            (
                "profiles",
                Val::Array(vec![map_of(vec![("name", Val::String("base".to_owned()))])]),
            ),
        ]);
        let baseline = BaselineRecord {
            rel_path: RelPath::parse(CONFIG_PATH).unwrap(),
            state_key: StateKey::parse(APP_KEY).unwrap(),
            group: Some(GroupName::parse("editors").unwrap()),
            format: ConfigFormat::Json,
            domain,
            base_projection: optic.project(&base_tree).unwrap(),
            ignores: Vec::new(),
        };
        let desired = map_of(vec![
            (
                "userSettings",
                map_of(vec![("theme", Val::String("solarized".to_owned()))]),
            ),
            (
                "profiles",
                Val::Array(vec![map_of(vec![(
                    "name",
                    Val::String("updated".to_owned()),
                )])]),
            ),
        ]);
        let live = ActiveLiveState::Regular {
            mode: ObservedMode::from_raw(0o600),
            doc: Ok(map_of(vec![
                ("plugins", Val::Array(vec![Val::String("a".to_owned())])),
                (
                    "profiles",
                    Val::Array(vec![map_of(vec![
                        ("name", Val::String("base".to_owned())),
                        ("selected", Val::Bool(true)),
                    ])]),
                ),
                (
                    "userSettings",
                    map_of(vec![("theme", Val::String("dark".to_owned()))]),
                ),
            ])),
        };

        let plan = plan_single(
            &manifest,
            PlanPolicy::Converge,
            desired,
            live,
            vec![baseline],
        );
        let PlanAction::Target {
            op: TargetAction::ReplaceRegular { tree, .. },
            ..
        } = &plan.items[0].action
        else {
            panic!("expected ReplaceRegular");
        };
        let expected_tree = map_of(vec![
            ("plugins", Val::Array(vec![Val::String("a".to_owned())])),
            (
                "profiles",
                Val::Array(vec![map_of(vec![
                    ("name", Val::String("updated".to_owned())),
                    ("selected", Val::Bool(true)),
                ])]),
            ),
            (
                "userSettings",
                map_of(vec![("theme", Val::String("solarized".to_owned()))]),
            ),
        ]);

        assert!(matches!(
            plan.items[0].condition,
            Condition::Pending(Change::Update(_))
        ));
        assert_eq!(tree, &expected_tree);
    }

    #[test]
    fn domain_narrowing_reprojects_baseline_without_false_drift() {
        let old_domain = make_domain(&[""], &[], AliasMode::None);
        let new_domain = make_domain(
            &["/userSettings"],
            &["/userSettings/cache"],
            AliasMode::None,
        );
        let manifest = manifest_with_entry(CONFIG_PATH, "0600", true, new_domain, None);
        let baseline = BaselineRecord {
            rel_path: RelPath::parse(CONFIG_PATH).unwrap(),
            state_key: StateKey::parse(APP_KEY).unwrap(),
            group: None,
            format: ConfigFormat::Json,
            domain: old_domain,
            base_projection: map_of(vec![
                (
                    "userSettings",
                    map_of(vec![
                        ("theme", Val::String("dark".to_owned())),
                        ("cache", Val::String("c0".to_owned())),
                    ]),
                ),
                ("sibling", Val::String("v1".to_owned())),
            ]),
            ignores: Vec::new(),
        };
        let desired = map_of(vec![(
            "userSettings",
            map_of(vec![
                ("theme", Val::String("light".to_owned())),
                ("cache", Val::String("default".to_owned())),
            ]),
        )]);
        let live = ActiveLiveState::Regular {
            mode: ObservedMode::from_raw(0o600),
            doc: Ok(map_of(vec![
                ("sibling", Val::String("edited-by-user".to_owned())),
                (
                    "userSettings",
                    map_of(vec![
                        ("cache", Val::String("live-cache".to_owned())),
                        ("theme", Val::String("dark".to_owned())),
                    ]),
                ),
            ])),
        };

        let plan = plan_single(
            &manifest,
            PlanPolicy::Converge,
            desired,
            live,
            vec![baseline],
        );
        let PlanAction::Target {
            op: TargetAction::ReplaceRegular { tree, .. },
            ..
        } = &plan.items[0].action
        else {
            panic!("expected ReplaceRegular");
        };
        let expected_tree = map_of(vec![
            ("sibling", Val::String("edited-by-user".to_owned())),
            (
                "userSettings",
                map_of(vec![
                    ("cache", Val::String("live-cache".to_owned())),
                    ("theme", Val::String("light".to_owned())),
                ]),
            ),
        ]);

        assert!(matches!(
            plan.items[0].condition,
            Condition::Pending(Change::Update(_))
        ));
        assert_eq!(tree, &expected_tree);
    }

    #[test]
    fn chmod_only_clean_file_repairs_mode_without_rewriting_bytes() {
        let manifest = manifest_with_entry(
            APP_PATH,
            "0600",
            true,
            make_domain(&[""], &[], AliasMode::None),
            None,
        );
        let plan = plan_single(
            &manifest,
            PlanPolicy::Converge,
            map_of(vec![("a", Val::Int(IntVal::from_i64(1)))]),
            ActiveLiveState::Regular {
                mode: ObservedMode::from_raw(0o644),
                doc: Ok(map_of(vec![("a", Val::Int(IntVal::from_i64(1)))])),
            },
            Vec::new(),
        );

        assert_eq!(
            plan.items[0].condition,
            Condition::Pending(Change::Chmod {
                from: ObservedMode::from_raw(0o644),
                to: FileMode::default(),
            })
        );
        assert!(matches!(
            plan.items[0].action,
            PlanAction::Target {
                op: TargetAction::ChmodRegular { .. },
                ..
            }
        ));
    }

    #[test]
    fn optional_missing_target_drops_stale_baseline_as_housekeeping() {
        let domain = make_domain(&[""], &[], AliasMode::None);
        let manifest = manifest_with_entry(APP_PATH, "0600", false, domain.clone(), None);
        let baseline = BaselineRecord {
            rel_path: RelPath::parse(APP_PATH).unwrap(),
            state_key: StateKey::parse(APP_KEY).unwrap(),
            group: None,
            format: ConfigFormat::Json,
            domain,
            base_projection: Val::Map(BTreeMap::new()),
            ignores: Vec::new(),
        };

        let plan = plan_single(
            &manifest,
            PlanPolicy::Converge,
            Val::Map(BTreeMap::new()),
            ActiveLiveState::Missing,
            vec![baseline],
        );
        assert_eq!(plan.summary().verdict, Verdict::Housekeeping);
        assert_eq!(plan.items[0].condition, Condition::Converged);
        assert!(matches!(plan.items[0].action, PlanAction::Baseline(_)));
    }

    #[test]
    fn non_mapping_routing_ancestor_halts_and_resets_preserving_siblings() {
        let domain = make_domain(&["/a", "/u/b"], &[], AliasMode::None);
        let manifest = manifest_with_entry(CONFIG_PATH, "0600", true, domain, None);
        let desired = map_of(vec![
            ("a", Val::Int(IntVal::from_i64(1))),
            ("u", map_of(vec![("b", Val::Int(IntVal::from_i64(2)))])),
        ]);
        let live = ActiveLiveState::Regular {
            mode: ObservedMode::from_raw(0o600),
            doc: Ok(map_of(vec![
                ("a", Val::Int(IntVal::from_i64(1))),
                ("keep", Val::String("sibling".to_owned())),
                ("u", Val::String("SECRET".to_owned())),
            ])),
        };

        let blocked = plan_single(
            &manifest,
            PlanPolicy::Converge,
            desired.clone(),
            live.clone(),
            Vec::new(),
        );
        let forced = plan_single(&manifest, PlanPolicy::Force, desired, live, Vec::new());

        assert_eq!(
            blocked.items[0].condition,
            Condition::Drifted(Drift::NonMappingAncestor {
                pointer: "/u".to_owned(),
            })
        );
        assert!(!blocked.is_committable());
        assert!(forced.items[0].action.needs_backup());
        let PlanAction::Target {
            op: TargetAction::ReplaceRegular { tree, .. },
            ..
        } = &forced.items[0].action
        else {
            panic!("expected ReplaceRegular");
        };
        assert_eq!(
            tree,
            &map_of(vec![
                ("a", Val::Int(IntVal::from_i64(1))),
                ("keep", Val::String("sibling".to_owned())),
                ("u", map_of(vec![("b", Val::Int(IntVal::from_i64(2)))])),
            ])
        );
    }

    #[test]
    fn set_path_order_only_diff_writes_zero_bytes_and_sibling_write_reorders_to_desired() {
        let domain = make_domain_with_sets(&[""], &[], &["/allow"], AliasMode::None);
        let manifest = manifest_with_entry(CONFIG_PATH, "0600", true, domain.clone(), None);
        let base_doc = map_of(vec![
            (
                "allow",
                Val::Array(vec![
                    Val::String("a".to_owned()),
                    Val::String("b".to_owned()),
                ]),
            ),
            ("theme", Val::String("dark".to_owned())),
        ]);
        let baseline = BaselineRecord {
            rel_path: RelPath::parse(CONFIG_PATH).unwrap(),
            state_key: StateKey::parse(APP_KEY).unwrap(),
            group: None,
            format: ConfigFormat::Json,
            domain,
            base_projection: base_doc.clone(),
            ignores: Vec::new(),
        };
        let reordered_live = ActiveLiveState::Regular {
            mode: ObservedMode::from_raw(0o600),
            doc: Ok(map_of(vec![
                (
                    "allow",
                    Val::Array(vec![
                        Val::String("b".to_owned()),
                        Val::String("a".to_owned()),
                        Val::String("a".to_owned()),
                    ]),
                ),
                ("theme", Val::String("dark".to_owned())),
            ])),
        };
        let sibling_desired = map_of(vec![
            (
                "allow",
                Val::Array(vec![
                    Val::String("a".to_owned()),
                    Val::String("b".to_owned()),
                ]),
            ),
            ("theme", Val::String("light".to_owned())),
        ]);

        let order_only = plan_single(
            &manifest,
            PlanPolicy::Converge,
            base_doc,
            reordered_live.clone(),
            vec![baseline.clone()],
        );
        let with_sibling = plan_single(
            &manifest,
            PlanPolicy::Converge,
            sibling_desired.clone(),
            reordered_live,
            vec![baseline],
        );

        assert_eq!(order_only.items[0].action, PlanAction::None);
        assert!(matches!(
            with_sibling.items[0].action,
            PlanAction::Target {
                op: TargetAction::ReplaceRegular { ref tree, backup: false, .. },
                ..
            } if *tree == sibling_desired
        ));
    }

    #[test]
    fn set_path_upstream_reorder_updates_baseline_only_without_target_write() {
        let domain = make_domain_with_sets(&[""], &[], &["/allow"], AliasMode::None);
        let manifest = manifest_with_entry(CONFIG_PATH, "0600", true, domain.clone(), None);
        let initial = map_of(vec![(
            "allow",
            Val::Array(vec![
                Val::String("a".to_owned()),
                Val::String("b".to_owned()),
            ]),
        )]);
        let reordered = map_of(vec![(
            "allow",
            Val::Array(vec![
                Val::String("b".to_owned()),
                Val::String("a".to_owned()),
            ]),
        )]);
        let baseline = BaselineRecord {
            rel_path: RelPath::parse(CONFIG_PATH).unwrap(),
            state_key: StateKey::parse(APP_KEY).unwrap(),
            group: None,
            format: ConfigFormat::Json,
            domain,
            base_projection: initial.clone(),
            ignores: Vec::new(),
        };

        let plan = plan_single(
            &manifest,
            PlanPolicy::Converge,
            reordered,
            ActiveLiveState::Regular {
                mode: ObservedMode::from_raw(0o600),
                doc: Ok(initial),
            },
            vec![baseline],
        );

        assert_eq!(plan.summary().verdict, Verdict::Housekeeping);
        assert_eq!(plan.items[0].condition, Condition::Converged);
        assert!(matches!(plan.items[0].action, PlanAction::Baseline(_)));
    }

    #[test]
    fn blocked_outcomes_retain_stored_ignore_count_until_forced() {
        let domain = make_domain(&[""], &[], AliasMode::None);
        let manifest = manifest_with_entry(CONFIG_PATH, "0600", true, domain.clone(), None);
        let desired = map_of(vec![("theme", Val::String("dark".to_owned()))]);
        let baseline = BaselineRecord {
            rel_path: RelPath::parse(CONFIG_PATH).unwrap(),
            state_key: StateKey::parse(APP_KEY).unwrap(),
            group: None,
            format: ConfigFormat::Json,
            domain,
            base_projection: desired.clone(),
            ignores: vec![
                DriftIgnore::new(
                    "/theme".to_owned(),
                    DriftIgnoreKind::Value {
                        desired: Some(Val::String("dark".to_owned())),
                        live: Some(Val::String("light".to_owned())),
                    },
                )
                .unwrap(),
            ],
        };
        let structural = plan_single(
            &manifest,
            PlanPolicy::Converge,
            desired.clone(),
            ActiveLiveState::Regular {
                mode: ObservedMode::from_raw(0o600),
                doc: Ok(map_of(vec![("theme", Val::String("nord".to_owned()))])),
            },
            vec![baseline.clone()],
        );
        let parse_error = plan_single(
            &manifest,
            PlanPolicy::Converge,
            desired.clone(),
            ActiveLiveState::Regular {
                mode: ObservedMode::from_raw(0o600),
                doc: Err("bad json".to_owned()),
            },
            vec![baseline.clone()],
        );
        let forced = plan_single(
            &manifest,
            PlanPolicy::Force,
            desired,
            ActiveLiveState::Regular {
                mode: ObservedMode::from_raw(0o600),
                doc: Err("bad json".to_owned()),
            },
            vec![baseline],
        );

        assert_eq!(structural.items[0].stored_ignore_count, 1);
        assert_eq!(parse_error.items[0].stored_ignore_count, 1);
        assert_eq!(forced.items[0].stored_ignore_count, 0);
    }
}
