//! Active manifest target 3-way reconciliation into semantic [`PlanItem`]s.

use crate::analysis::{BaselineIndex, Policy};
use crate::domain::{BaselineRecord, ManifestFile, ObservedMode, Val};
use crate::optic::{BaseCoverage, OwnershipOptic, ValidatedDesired};

use super::model::{
    ActiveLiveState, ActiveTargetInput, BaselineAction, Change, ClassifiedOutcome, Condition,
    Drift, LiveProjection, PlanAction, PlanItem, TargetAction, TargetId, project_live_doc,
};
use super::reconcile::{reconcile_active, values_semantically_equal};

/// Evaluates selected active manifest entries into command-free semantic [`PlanItem`]s.
pub(super) fn evaluate_active_targets(
    policy: Policy,
    inputs: Vec<ActiveTargetInput<'_>>,
    index: &BaselineIndex,
) -> Vec<PlanItem> {
    inputs
        .into_iter()
        .map(|input| {
            let existing_baseline = index.active(&input.file.rel_path);
            evaluate_target(policy, input, existing_baseline)
        })
        .collect()
}

fn evaluate_target(
    policy: Policy,
    input: ActiveTargetInput<'_>,
    existing_baseline: Option<&BaselineRecord>,
) -> PlanItem {
    let file = input.file;
    let validated = input.validated;
    let outcome = match input.live {
        ActiveLiveState::RetireSymlink => {
            let baseline =
                build_baseline_update(file, validated.projection().clone(), existing_baseline);
            ClassifiedOutcome {
                condition: Condition::Pending(Change::RetireSymlink),
                action: PlanAction::Target {
                    op: TargetAction::RetireSymlink {
                        tree: validated.tree().clone(),
                        mode: file.mode,
                    },
                    baseline: Some(baseline),
                },
            }
        }
        ActiveLiveState::Missing if file.create_if_missing => {
            let baseline =
                build_baseline_update(file, validated.projection().clone(), existing_baseline);
            ClassifiedOutcome {
                condition: Condition::Pending(Change::Create),
                action: PlanAction::Target {
                    op: TargetAction::Create {
                        tree: validated.tree().clone(),
                        mode: file.mode,
                    },
                    baseline: Some(baseline),
                },
            }
        }
        ActiveLiveState::Missing => {
            let action = existing_baseline.map_or(PlanAction::None, |record| {
                PlanAction::Baseline(BaselineAction::remove(record.state_key.clone()))
            });
            ClassifiedOutcome {
                condition: Condition::Converged,
                action,
            }
        }
        ActiveLiveState::Regular { mode, doc } => {
            evaluate_regular(policy, file, &validated, existing_baseline, mode, doc)
        }
    };
    PlanItem {
        target: TargetId {
            path: file.rel_path.clone(),
            key: file.state_key.clone(),
            group: file.group.clone(),
            retired: false,
        },
        condition: outcome.condition,
        action: outcome.action,
    }
}

fn evaluate_regular(
    policy: Policy,
    file: &ManifestFile,
    validated: &ValidatedDesired,
    existing_baseline: Option<&BaselineRecord>,
    mode: ObservedMode,
    doc: Result<Val, String>,
) -> ClassifiedOutcome {
    let optic = validated.optic();
    let desired_projection = validated.projection();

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
    if values_semantically_equal(desired_projection, &live_projection, &set_paths) {
        return converged_regular_outcome(file, desired_projection, existing_baseline, mode);
    }

    let base_coverage = build_base_coverage(existing_baseline, file, optic);
    match reconcile_active(
        &base_coverage,
        desired_projection,
        &live_projection,
        &set_paths,
    ) {
        Ok(patch) => {
            let grafted = match validated.put(&live_tree) {
                Ok(tree) => tree,
                Err(alias_conflict) => {
                    return drift_outcome(
                        policy,
                        file,
                        validated,
                        Drift::AmbiguousAlias(alias_conflict),
                        Some(&live_tree),
                        existing_baseline,
                    );
                }
            };
            let baseline =
                build_baseline_update(file, desired_projection.clone(), existing_baseline);
            ClassifiedOutcome {
                condition: Condition::Pending(Change::Update(patch)),
                action: PlanAction::Target {
                    op: TargetAction::ReplaceRegular {
                        tree: grafted,
                        mode: file.mode,
                        backup: false,
                    },
                    baseline: Some(baseline),
                },
            }
        }
        Err(conflict) => drift_outcome(
            policy,
            file,
            validated,
            Drift::Structural(conflict),
            Some(&live_tree),
            existing_baseline,
        ),
    }
}

fn converged_regular_outcome(
    file: &ManifestFile,
    desired_projection: &Val,
    existing_baseline: Option<&BaselineRecord>,
    mode: ObservedMode,
) -> ClassifiedOutcome {
    let baseline = if baseline_needs_write(file, desired_projection, existing_baseline) {
        Some(build_baseline_update(
            file,
            desired_projection.clone(),
            existing_baseline,
        ))
    } else {
        None
    };
    if !mode.matches(file.mode) {
        return ClassifiedOutcome {
            condition: Condition::Pending(Change::Chmod {
                from: mode,
                to: file.mode,
            }),
            action: PlanAction::Target {
                op: TargetAction::ChmodRegular { mode: file.mode },
                baseline,
            },
        };
    }
    ClassifiedOutcome {
        condition: Condition::Converged,
        action: baseline.map_or(PlanAction::None, PlanAction::Baseline),
    }
}

fn drift_outcome(
    policy: Policy,
    file: &ManifestFile,
    validated: &ValidatedDesired,
    drift: Drift,
    live_tree: Option<&Val>,
    existing_baseline: Option<&BaselineRecord>,
) -> ClassifiedOutcome {
    let action = match policy {
        Policy::Converge => PlanAction::Blocked,
        Policy::Force => {
            let tree = live_tree.map_or_else(
                || validated.tree().clone(),
                |live_doc| validated.put_for_reset(live_doc),
            );
            let baseline =
                build_baseline_update(file, validated.projection().clone(), existing_baseline);
            PlanAction::Target {
                op: TargetAction::ReplaceRegular {
                    tree,
                    mode: file.mode,
                    backup: true,
                },
                baseline: Some(baseline),
            }
        }
    };
    ClassifiedOutcome {
        condition: Condition::Drifted(drift),
        action,
    }
}

fn build_baseline_update(
    file: &ManifestFile,
    base_projection: Val,
    existing_baseline: Option<&BaselineRecord>,
) -> BaselineAction {
    let record = BaselineRecord {
        rel_path: file.rel_path.clone(),
        state_key: file.state_key.clone(),
        group: file.group.clone(),
        format: file.format,
        domain: file.domain.clone(),
        base_projection,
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
        } = record;
        *state_key != file.state_key
            || *rel_path != file.rel_path
            || *group != file.group
            || *format != file.format
            || *domain != file.domain
            || *base_projection != *desired_projection
    })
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
    use crate::plan::{Plan, ReconcileInputs, Verdict, plan_reconciliation};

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
        policy: Policy,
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
            Policy::Converge,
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
            Policy::Converge,
            desired.clone(),
            live.clone(),
            Vec::new(),
        );
        let forced = plan_single(&manifest, Policy::Force, desired, live, Vec::new());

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

        let plan = plan_single(&manifest, Policy::Converge, desired, live, vec![baseline]);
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

        let plan = plan_single(&manifest, Policy::Converge, desired, live, vec![baseline]);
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
            Policy::Converge,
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
        };

        let plan = plan_single(
            &manifest,
            Policy::Converge,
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
            Policy::Converge,
            desired.clone(),
            live.clone(),
            Vec::new(),
        );
        let forced = plan_single(&manifest, Policy::Force, desired, live, Vec::new());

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
            Policy::Converge,
            base_doc,
            reordered_live.clone(),
            vec![baseline.clone()],
        );
        let with_sibling = plan_single(
            &manifest,
            Policy::Converge,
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
        };

        let plan = plan_single(
            &manifest,
            Policy::Converge,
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
}
