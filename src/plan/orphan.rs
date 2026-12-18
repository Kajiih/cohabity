//! Retired orphan baseline reconciliation into semantic [`PlanItem`]s.

use crate::analysis::Policy;
use crate::domain::{AliasMode, BaselineRecord};
use crate::optic::OwnershipOptic;

use super::model::{
    BaselineAction, Change, ClassifiedOutcome, Condition, Drift, DropReason, LiveProjection,
    OrphanLiveState, OrphanTargetInput, PlanAction, PlanItem, TargetAction, TargetId,
    project_live_doc,
};
use super::reconcile::reconcile_orphan;

/// Evaluates selected retired baselines into command-free semantic [`PlanItem`]s.
pub(super) fn evaluate_orphans(
    policy: Policy,
    inputs: Vec<OrphanTargetInput<'_>>,
) -> Vec<PlanItem> {
    inputs
        .into_iter()
        .map(|input| evaluate_single_orphan(policy, input))
        .collect()
}

fn evaluate_single_orphan(policy: Policy, input: OrphanTargetInput<'_>) -> PlanItem {
    let record = input.record;
    let outcome = classify_orphan(policy, record, input.live);
    PlanItem {
        target: TargetId {
            path: record.rel_path.clone(),
            key: record.state_key.clone(),
            group: record.group.clone(),
            retired: true,
        },
        condition: outcome.condition,
        action: outcome.action,
    }
}

fn classify_orphan(
    policy: Policy,
    record: &BaselineRecord,
    live: OrphanLiveState,
) -> ClassifiedOutcome {
    let doc = match live {
        OrphanLiveState::PartialOrphan => {
            return ClassifiedOutcome {
                condition: Condition::Pending(Change::DropBaseline(DropReason::PartialOrphan)),
                action: PlanAction::Baseline(BaselineAction::remove(record.state_key.clone())),
            };
        }
        OrphanLiveState::AbsentOrSymlink => {
            return ClassifiedOutcome {
                condition: Condition::Pending(Change::DropBaseline(DropReason::AbsentOrSymlink)),
                action: PlanAction::Baseline(BaselineAction::remove(record.state_key.clone())),
            };
        }
        OrphanLiveState::Regular { doc } => doc,
    };

    let optic = OwnershipOptic::from_domain(&record.domain);
    let live_projection = match project_live_doc(doc, &optic) {
        LiveProjection::Ready { projection, .. } => projection,
        LiveProjection::Drifted { drift, .. } => {
            return drifted_orphan(policy, record, drift);
        }
    };
    let canonical_base = match record.domain.alias_mode() {
        AliasMode::None => Some(record.base_projection.clone()),
        AliasMode::Protojson => optic.project(&record.base_projection).ok(),
    };

    let set_paths = record.domain.canonical_set_pointers();
    match reconcile_orphan(canonical_base.as_ref(), &live_projection, &set_paths) {
        Ok(()) => ClassifiedOutcome {
            condition: Condition::Pending(Change::Unlink),
            action: PlanAction::Target {
                op: TargetAction::UnlinkRegular { backup: false },
                baseline: Some(BaselineAction::remove(record.state_key.clone())),
            },
        },
        Err(conflict) => drifted_orphan(policy, record, Drift::Structural(conflict)),
    }
}

fn drifted_orphan(policy: Policy, record: &BaselineRecord, drift: Drift) -> ClassifiedOutcome {
    let action = match policy {
        Policy::Converge => PlanAction::Blocked,
        Policy::Force => PlanAction::Target {
            op: TargetAction::UnlinkRegular { backup: true },
            baseline: Some(BaselineAction::remove(record.state_key.clone())),
        },
    };
    ClassifiedOutcome {
        condition: Condition::Drifted(drift),
        action,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::analysis::{BaselineIndex, Manifest};
    use crate::domain::{
        AliasMode, ConfigFormat, GuardedPath, IntVal, ManifestSettings, RelPath, StateKey,
        TargetDomain, Val,
    };
    use crate::plan::{Plan, ReconcileInputs, Verdict, plan_reconciliation};

    const RETIRED_TOML: &str = "old.toml";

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

    fn baseline_record(
        rel: &str,
        key: &str,
        format: ConfigFormat,
        domain: TargetDomain,
        base_projection: Val,
    ) -> BaselineRecord {
        BaselineRecord {
            rel_path: RelPath::parse(rel).unwrap(),
            state_key: StateKey::parse(key).unwrap(),
            group: None,
            format,
            domain,
            base_projection,
        }
    }

    fn run_orphan(policy: Policy, record: &BaselineRecord, live: OrphanLiveState) -> Plan {
        let manifest = Manifest::validate_parts(ManifestSettings::default(), Vec::new()).unwrap();
        let index = BaselineIndex::new(&manifest, [record.clone()]).unwrap();
        plan_reconciliation(
            policy,
            &index,
            ReconcileInputs {
                active: Vec::new(),
                orphans: vec![OrphanTargetInput { record, live }],
            },
        )
    }

    #[test]
    fn partial_orphan_drops_metadata_only_as_housekeeping() {
        let partial_domain = TargetDomain::new(
            vec![GuardedPath::parse("/userSettings").unwrap()],
            Vec::new(),
            Vec::new(),
            AliasMode::None,
        )
        .unwrap();
        let record = baseline_record(
            "cfg.json",
            "retired-partial",
            ConfigFormat::Json,
            partial_domain,
            map_of(vec![(
                "userSettings",
                map_of(vec![("a", Val::Int(IntVal::from_i64(1)))]),
            )]),
        );

        let plan = run_orphan(Policy::Converge, &record, OrphanLiveState::PartialOrphan);
        assert_eq!(plan.summary().verdict, Verdict::Housekeeping);
        assert_eq!(
            plan.items[0].condition,
            Condition::Pending(Change::DropBaseline(DropReason::PartialOrphan))
        );
        assert!(matches!(plan.items[0].action, PlanAction::Baseline(_)));
    }

    #[test]
    fn absent_or_symlink_whole_file_orphan_drops_baseline_without_target_op() {
        let record = baseline_record(
            RETIRED_TOML,
            "retired-toml",
            ConfigFormat::Toml,
            whole_domain(),
            map_of(vec![("k", Val::Int(IntVal::from_i64(1)))]),
        );

        let plan = run_orphan(Policy::Converge, &record, OrphanLiveState::AbsentOrSymlink);
        assert_eq!(plan.summary().verdict, Verdict::Housekeeping);
        assert_eq!(
            plan.items[0].condition,
            Condition::Pending(Change::DropBaseline(DropReason::AbsentOrSymlink))
        );
        assert!(matches!(plan.items[0].action, PlanAction::Baseline(_)));
    }

    #[test]
    fn clean_whole_file_orphan_unlinks_without_backup_and_drifted_orphan_backs_up_on_force() {
        let base = map_of(vec![("k", Val::Int(IntVal::from_i64(1)))]);
        let record = baseline_record(
            RETIRED_TOML,
            "retired-toml",
            ConfigFormat::Toml,
            whole_domain(),
            base.clone(),
        );
        let drifted = map_of(vec![("k", Val::Int(IntVal::from_i64(2)))]);

        let clean = run_orphan(
            Policy::Converge,
            &record,
            OrphanLiveState::Regular { doc: Ok(base) },
        );
        let blocked = run_orphan(
            Policy::Converge,
            &record,
            OrphanLiveState::Regular {
                doc: Ok(drifted.clone()),
            },
        );
        let forced = run_orphan(
            Policy::Force,
            &record,
            OrphanLiveState::Regular { doc: Ok(drifted) },
        );

        assert_eq!(clean.items[0].condition, Condition::Pending(Change::Unlink));
        assert!(!clean.items[0].action.needs_backup());
        assert!(!blocked.is_committable());
        assert!(forced.items[0].action.needs_backup());
    }

    #[test]
    fn unparseable_whole_file_orphan_is_drifted_and_backs_up_on_force() {
        let record = baseline_record(
            RETIRED_TOML,
            "retired-toml",
            ConfigFormat::Toml,
            whole_domain(),
            Val::Map(BTreeMap::new()),
        );
        let broken = OrphanLiveState::Regular {
            doc: Err("invalid TOML".to_owned()),
        };

        let blocked = run_orphan(Policy::Converge, &record, broken.clone());
        let forced = run_orphan(Policy::Force, &record, broken);

        assert!(matches!(
            blocked.items[0].condition,
            Condition::Drifted(Drift::ParseError(_))
        ));
        assert!(!blocked.is_committable());
        assert!(forced.items[0].action.needs_backup());
    }
}
