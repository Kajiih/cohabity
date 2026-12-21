//! Pure semantic 3-way reconciliation planner operating on pre-validated inputs without OS I/O
//! or format codecs.

omnicoach_arch::architecture_component!(Plan);

mod active;
mod model;
mod orphan;
mod reconcile;

#[cfg(test)]
pub use self::model::TargetOpKind;
pub use self::model::{
    ActiveLiveState, ActiveTargetInput, BaselineAction, BaselineActionKind, BaselineActionSummary,
    Change, Condition, Drift, DropReason, EntryResult, ExecutedAction, ExecutedItem, ExecutedPlan,
    ExecutionMode, OrphanLiveState, OrphanTargetInput, Plan, PlanAction, PlanCounts, PlanItem,
    PlanSummary, ReconcileInputs, TargetAction, TargetId, Verdict,
};
#[cfg(test)]
pub use self::reconcile::Conflict;
pub use self::reconcile::{BaseObservation, ConflictEntry};

use crate::analysis::BaselineIndex;
use crate::domain::Diagnostic;

use self::active::evaluate_active_targets;
use self::model::DriftPolicy;
use self::orphan::evaluate_orphans;

/// Policy governing how [`plan_reconciliation`] treats drift, keeping `ignore` options scoped to
/// the `Ignore` variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanPolicy<'a> {
    /// Converge pending changes and halt on drift (`status`, `diff`, `check`, `apply`).
    Converge,
    /// Clear active ignores and discard drift with `0600` backups (`reset`).
    Force,
    /// Record or clear host-local pinned drift ignores without writing target files (`ignore`).
    Ignore {
        /// Remove matching (or all) stored ignores instead of adding new ones.
        clear: bool,
        /// Optional RFC 6901 pointer filters (empty matches every conflict or stored ignore).
        pointers: &'a [String],
    },
}

/// Evaluates selected active manifest targets and retired baselines into a pure semantic [`Plan`].
pub fn plan_reconciliation(
    policy: PlanPolicy<'_>,
    index: &BaselineIndex,
    inputs: ReconcileInputs<'_>,
) -> Result<Plan, Vec<Diagnostic>> {
    let mut items = evaluate_active_targets(policy, inputs.active, index)?;
    match policy {
        PlanPolicy::Converge => {
            items.extend(evaluate_orphans(DriftPolicy::Converge, inputs.orphans));
        }
        PlanPolicy::Force => items.extend(evaluate_orphans(DriftPolicy::Force, inputs.orphans)),
        PlanPolicy::Ignore { .. } => {}
    }
    Ok(Plan { items })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::analysis::Manifest;
    use crate::domain::{
        AliasMode, BaselineRecord, ConfigFormat, DesiredSourcePath, FileMode, GuardedPath, IntVal,
        ManifestFile, ManifestSettings, ObservedMode, RelPath, StateKey, TargetDomain, Val,
    };
    use crate::optic::OwnershipOptic;

    const PATH_A: &str = "a.json";
    const PATH_B: &str = "b.json";

    fn map_of(entries: Vec<(&str, Val)>) -> Val {
        Val::Map(
            entries
                .into_iter()
                .map(|(key, value)| (key.to_owned(), value))
                .collect(),
        )
    }

    fn whole_domain() -> TargetDomain {
        TargetDomain::new(
            vec![GuardedPath::root()],
            Vec::new(),
            Vec::new(),
            AliasMode::None,
        )
        .unwrap()
    }

    fn manifest_file(rel: &str, key: &str, desired: &str, create_if_missing: bool) -> ManifestFile {
        ManifestFile {
            rel_path: RelPath::parse(rel).unwrap(),
            state_key: StateKey::parse(key).unwrap(),
            group: None,
            format: ConfigFormat::Json,
            mode: FileMode::default(),
            create_if_missing,
            domain: whole_domain(),
            desired_source_path: DesiredSourcePath::parse(desired).unwrap(),
        }
    }

    fn manifest_with_files(specs: Vec<(&str, &str, &str)>) -> Manifest {
        let files = specs
            .into_iter()
            .map(|(rel, key, desired)| manifest_file(rel, key, desired, true))
            .collect();
        Manifest::validate_parts(ManifestSettings::default(), files).unwrap()
    }

    fn baseline_record(path: &str, key: &str, projection: Val) -> BaselineRecord {
        BaselineRecord {
            rel_path: RelPath::parse(path).unwrap(),
            state_key: StateKey::parse(key).unwrap(),
            group: None,
            format: ConfigFormat::Json,
            domain: whole_domain(),
            base_projection: projection,
            ignores: Vec::new(),
        }
    }

    #[test]
    fn state_key_rename_migrates_baseline_without_rewriting_clean_live_file() {
        let manifest = manifest_with_files(vec![(PATH_A, "new_app", "/desired_a.json")]);
        let old_key = StateKey::parse("old_app").unwrap();
        let doc = map_of(vec![("k", Val::Int(IntVal::from_i64(1)))]);
        let baseline = BaselineRecord {
            rel_path: RelPath::parse(PATH_A).unwrap(),
            state_key: old_key.clone(),
            group: None,
            format: ConfigFormat::Json,
            domain: whole_domain(),
            base_projection: doc.clone(),
            ignores: Vec::new(),
        };
        let index = BaselineIndex::new(&manifest, [baseline]).unwrap();
        let file = &manifest.files()[0];
        let validated = OwnershipOptic::from_domain(&file.domain)
            .validate(doc.clone())
            .unwrap();

        let plan = plan_reconciliation(
            PlanPolicy::Converge,
            &index,
            ReconcileInputs {
                active: vec![ActiveTargetInput {
                    file,
                    validated,
                    live: ActiveLiveState::Regular {
                        mode: ObservedMode::from_raw(0o600),
                        doc: Ok(doc),
                    },
                }],
                orphans: Vec::new(),
            },
        )
        .unwrap();
        let PlanAction::Baseline(ref change) = plan.items[0].action else {
            panic!("expected Baseline action");
        };

        assert_eq!(plan.items[0].condition, Condition::Converged);
        assert!(matches!(
            change.kind(),
            BaselineActionKind::Migrate { upsert, remove }
                if upsert.state_key.as_str() == "new_app" && remove == &old_key
        ));
    }

    #[test]
    fn unapplied_drift_keys_expands_transitively_across_active_migration_chain() {
        let manifest = manifest_with_files(vec![
            (PATH_A, "k2", "/desired_a.json"),
            (PATH_B, "k1", "/desired_b.json"),
        ]);
        let doc_a = map_of(vec![("v", Val::Int(IntVal::from_i64(1)))]);
        let doc_b = map_of(vec![("v", Val::Int(IntVal::from_i64(2)))]);
        let drifted_b = map_of(vec![("v", Val::Int(IntVal::from_i64(99)))]);
        let baseline_a = BaselineRecord {
            rel_path: RelPath::parse(PATH_A).unwrap(),
            state_key: StateKey::parse("k1").unwrap(),
            group: None,
            format: ConfigFormat::Json,
            domain: whole_domain(),
            base_projection: doc_a.clone(),
            ignores: Vec::new(),
        };
        let index = BaselineIndex::new(&manifest, [baseline_a]).unwrap();
        let file_a = &manifest.files()[0];
        let file_b = &manifest.files()[1];
        let validated_a = OwnershipOptic::from_domain(&file_a.domain)
            .validate(doc_a.clone())
            .unwrap();
        let validated_b = OwnershipOptic::from_domain(&file_b.domain)
            .validate(doc_b)
            .unwrap();

        let executed = plan_reconciliation(
            PlanPolicy::Converge,
            &index,
            ReconcileInputs {
                active: vec![
                    ActiveTargetInput {
                        file: file_a,
                        validated: validated_a,
                        live: ActiveLiveState::Regular {
                            mode: ObservedMode::from_raw(0o600),
                            doc: Ok(doc_a),
                        },
                    },
                    ActiveTargetInput {
                        file: file_b,
                        validated: validated_b,
                        live: ActiveLiveState::Regular {
                            mode: ObservedMode::from_raw(0o600),
                            doc: Ok(drifted_b),
                        },
                    },
                ],
                orphans: Vec::new(),
            },
        )
        .unwrap()
        .into_executed_not_run(ExecutionMode::Execute);
        let keys: Vec<&str> = executed
            .unapplied_drift_keys()
            .into_iter()
            .map(StateKey::as_str)
            .collect();

        assert_eq!(keys, vec!["k1", "k2"]);
    }

    #[test]
    fn committed_projection_marks_mutations_applied_and_noops_not_attempted() {
        let manifest = manifest_with_files(vec![(PATH_A, "a", "/desired_a.json")]);
        let empty = Val::Map(BTreeMap::new());
        let baseline = BaselineRecord {
            rel_path: RelPath::parse(PATH_A).unwrap(),
            state_key: StateKey::parse("a").unwrap(),
            group: None,
            format: ConfigFormat::Json,
            domain: whole_domain(),
            base_projection: empty.clone(),
            ignores: Vec::new(),
        };
        let index = BaselineIndex::new(&manifest, [baseline]).unwrap();
        let file = &manifest.files()[0];
        let validated = OwnershipOptic::from_domain(&file.domain)
            .validate(empty.clone())
            .unwrap();

        let clean_executed = plan_reconciliation(
            PlanPolicy::Converge,
            &index,
            ReconcileInputs {
                active: vec![ActiveTargetInput {
                    file,
                    validated,
                    live: ActiveLiveState::Regular {
                        mode: ObservedMode::from_raw(0o600),
                        doc: Ok(empty),
                    },
                }],
                orphans: Vec::new(),
            },
        )
        .unwrap()
        .into_executed_committed(ExecutionMode::Execute);

        assert_eq!(clean_executed.summary().verdict, Verdict::Clean);
        assert_eq!(clean_executed.items[0].result, EntryResult::NotAttempted);
    }

    #[test]
    fn unapplied_drift_keys_expands_removed_optional_and_case_differing_whole_orphan_keys() {
        let manifest = Manifest::validate_parts(
            ManifestSettings::default(),
            vec![
                manifest_file(PATH_A, "k2", "/desired_a.json", false),
                manifest_file(PATH_B, "k1", "/desired_b.json", true),
                manifest_file("c.json", "app", "/desired_c.json", true),
            ],
        )
        .unwrap();
        let doc = map_of(vec![("v", Val::Int(IntVal::from_i64(1)))]);
        let drifted = map_of(vec![("v", Val::Int(IntVal::from_i64(99)))]);
        let index = BaselineIndex::new(
            &manifest,
            [
                baseline_record(PATH_A, "k1", doc.clone()),
                baseline_record("old.json", "App", doc.clone()),
            ],
        )
        .unwrap();
        let active_input = |file_index: usize, live: ActiveLiveState| ActiveTargetInput {
            file: &manifest.files()[file_index],
            validated: OwnershipOptic::from_domain(&manifest.files()[file_index].domain)
                .validate(doc.clone())
                .unwrap(),
            live,
        };

        let executed = plan_reconciliation(
            PlanPolicy::Converge,
            &index,
            ReconcileInputs {
                active: vec![
                    active_input(0, ActiveLiveState::Missing),
                    active_input(
                        1,
                        ActiveLiveState::Regular {
                            mode: ObservedMode::from_raw(0o600),
                            doc: Ok(drifted.clone()),
                        },
                    ),
                    active_input(
                        2,
                        ActiveLiveState::Regular {
                            mode: ObservedMode::from_raw(0o600),
                            doc: Ok(drifted),
                        },
                    ),
                ],
                orphans: vec![OrphanTargetInput {
                    record: &index.orphans()[0],
                    live: OrphanLiveState::Regular { doc: Ok(doc) },
                }],
            },
        )
        .unwrap()
        .into_executed_not_run(ExecutionMode::Execute);
        let keys: Vec<&str> = executed
            .unapplied_drift_keys()
            .into_iter()
            .map(StateKey::as_str)
            .collect();

        assert_eq!(keys, vec!["k1", "app", "k2", "App"]);
    }
}
