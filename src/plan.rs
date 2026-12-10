//! Pure 3-way reconciliation planner operating on validated snapshots without OS I/O.

architecture_component!(Plan);

mod active;
mod batch;
mod model;
mod orphan;

pub use self::batch::validate_reset_targets;
pub use self::model::{
    CommandKind, DriftDetail, EvaluationReport, FileEvaluation, FileOutcome, LoadedSnapshot,
    NonEmptyRelPaths, OrphanEvaluation, OrphanOutcome, PlanCommand, PlanError, PlanOutcome,
    PlanRequest, ResetScope,
};

use crate::domain::{CommitBatch, ExitCode, Manifest};

use self::active::{evaluate_active_targets, validate_all_desired};
use self::batch::partition_and_validate_batch;
use self::orphan::evaluate_orphans;

/// Evaluates active targets and retired orphans upfront and stages commits only when permitted.
pub fn plan_reconciliation(
    manifest: &Manifest,
    request: &PlanRequest,
    snapshot: &LoadedSnapshot,
) -> Result<PlanOutcome, PlanError> {
    let partition = partition_and_validate_batch(manifest, request, snapshot)?;
    let prepared_entries = validate_all_desired(manifest, snapshot)?;

    let mut batch = CommitBatch::default();
    let active_batch = evaluate_active_targets(
        manifest,
        &request.command,
        &prepared_entries,
        snapshot,
        &partition.active_by_rel_path,
        &mut batch,
    )?;
    let orphan_batch = evaluate_orphans(
        manifest,
        &request.command,
        &partition.orphans,
        snapshot,
        &mut batch,
    )?;

    let saw_drift = active_batch.saw_drift || orphan_batch.saw_drift;
    let exit_code = match request.command {
        PlanCommand::Status => ExitCode::Clean,
        PlanCommand::Check | PlanCommand::Apply { .. } | PlanCommand::Reset { .. } => {
            if saw_drift {
                ExitCode::Drift
            } else {
                ExitCode::Clean
            }
        }
    };

    let report = EvaluationReport {
        command: request.command.command_kind(),
        exit_code,
        dry_run: request.command.is_dry_run(),
        home_dir: request.home_dir.clone(),
        state_dir: request.state_dir.clone(),
        remediation_command: manifest.remediation_command().to_owned(),
        files: active_batch.evaluations,
        orphans: orphan_batch.evaluations,
    };

    if request.command.is_read_only() {
        return Ok(PlanOutcome::ReadOnly(report));
    }
    if exit_code == ExitCode::Drift {
        return Ok(PlanOutcome::HaltedDrift(report));
    }
    Ok(PlanOutcome::Commit { report, batch })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    use super::*;
    use crate::codec;
    use crate::domain::{
        AliasMode, BackupSuffix, BaselineMutation, BaselineRecord, ConfigFormat, DesiredSourcePath,
        DevIno, FileMode, FileToken, GuardedPath, InspectedTarget, ManifestFile, ObservedMode,
        OrphanLiveTarget, PhysicalTargetKey, RelPath, ResolvedTargetLocation, StateKey,
        TargetDomain,
    };

    #[test]
    fn state_key_rename_migrates_baseline_without_rewriting_clean_live_file() {
        let manifest = manifest_with_files(vec![("a.json", "new_app", "/desired_a.json")]);
        let old_key = StateKey::parse("old_app").unwrap();
        let baseline = BaselineRecord {
            rel_path: RelPath::parse("a.json").unwrap(),
            state_key: old_key.clone(),
            format: ConfigFormat::Json,
            domain: whole_domain(),
            base_projection: codec::parse(ConfigFormat::Json, "{\"k\":1}").unwrap(),
        };
        let rel_a = RelPath::parse("a.json").unwrap();
        let snapshot = LoadedSnapshot {
            desired_sources: BTreeMap::from([(rel_a.clone(), "{\"k\":1}\n".to_owned())]),
            live_targets: BTreeMap::from([(
                rel_a.clone(),
                InspectedTarget::Regular {
                    bytes: b"{\"k\":1}\n".to_vec(),
                    mode: ObservedMode::from_raw(0o600),
                    token: FileToken {
                        dev_ino: DevIno { dev: 1, ino: 2 },
                        sha256: [1; 32],
                    },
                },
            )]),
            orphan_targets: BTreeMap::new(),
            target_locations: BTreeMap::from([(rel_a.clone(), synthetic_location(&rel_a))]),
            baselines: BTreeMap::from([(old_key.clone(), baseline)]),
            state_dir_under_home: None,
        };
        let req = PlanRequest {
            command: PlanCommand::Apply { dry_run: false },
            home_dir: PathBuf::from("/tmp/home"),
            state_dir: PathBuf::from("/tmp/state"),
        };

        let PlanOutcome::Commit { report, batch } =
            plan_reconciliation(&manifest, &req, &snapshot).unwrap()
        else {
            panic!("expected commit");
        };
        assert_eq!(report.files[0].outcome, FileOutcome::Clean);
        assert_eq!(batch.target_ops, Vec::new());
        assert!(matches!(
            &batch.baseline_mutations[0],
            BaselineMutation::Migrate { upsert, remove }
                if upsert.state_key.as_str() == "new_app" && *remove == old_key
        ));
    }

    #[test]
    fn targeted_reset_skips_unselected_drift_while_halting_on_unselected_invalid_desired() {
        let manifest = manifest_with_files(vec![
            ("a.json", "a", "/desired_a.json"),
            ("b.json", "b", "/desired_b.json"),
        ]);
        let rel_a = RelPath::parse("a.json").unwrap();
        let rel_b = RelPath::parse("b.json").unwrap();
        let rel_orphan = RelPath::parse("orphan.json").unwrap();
        let mut snapshot = LoadedSnapshot {
            desired_sources: BTreeMap::from([
                (rel_a.clone(), "{\"k\":1}\n".to_owned()),
                (rel_b.clone(), "{\"k\":2}\n".to_owned()),
            ]),
            live_targets: BTreeMap::from([
                (
                    rel_a.clone(),
                    InspectedTarget::Regular {
                        bytes: b"{\"k\":99}".to_vec(),
                        mode: ObservedMode::from_raw(0o600),
                        token: FileToken {
                            dev_ino: DevIno { dev: 1, ino: 10 },
                            sha256: [1; 32],
                        },
                    },
                ),
                (
                    rel_b.clone(),
                    InspectedTarget::Regular {
                        bytes: b"{\"k\":99}".to_vec(),
                        mode: ObservedMode::from_raw(0o600),
                        token: FileToken {
                            dev_ino: DevIno { dev: 1, ino: 11 },
                            sha256: [2; 32],
                        },
                    },
                ),
            ]),
            orphan_targets: BTreeMap::from([(
                rel_orphan.clone(),
                OrphanLiveTarget::Regular {
                    bytes: b"{\"old\":99}".to_vec(),
                    token: FileToken {
                        dev_ino: DevIno { dev: 1, ino: 12 },
                        sha256: [3; 32],
                    },
                },
            )]),
            target_locations: BTreeMap::from([
                (rel_a.clone(), synthetic_location(&rel_a)),
                (rel_b.clone(), synthetic_location(&rel_b)),
                (rel_orphan.clone(), synthetic_location(&rel_orphan)),
            ]),
            baselines: BTreeMap::from([(
                StateKey::parse("orphan").unwrap(),
                BaselineRecord {
                    rel_path: rel_orphan,
                    state_key: StateKey::parse("orphan").unwrap(),
                    format: ConfigFormat::Json,
                    domain: whole_domain(),
                    base_projection: codec::parse(ConfigFormat::Json, "{\"old\":1}").unwrap(),
                },
            )]),
            state_dir_under_home: None,
        };
        let req = PlanRequest {
            command: PlanCommand::Reset {
                dry_run: false,
                scope: ResetScope::Targets(NonEmptyRelPaths::from_vec(vec![rel_a]).unwrap()),
            },
            home_dir: PathBuf::from("/tmp/home"),
            state_dir: PathBuf::from("/tmp/state"),
        };

        let PlanOutcome::Commit { report, .. } =
            plan_reconciliation(&manifest, &req, &snapshot).unwrap()
        else {
            panic!("expected targeted reset to ignore unselected active/orphan drift");
        };
        snapshot
            .desired_sources
            .insert(rel_b, "{invalid".to_owned());
        let fatal = plan_reconciliation(&manifest, &req, &snapshot);

        assert_eq!(report.exit_code, ExitCode::Clean);
        assert_eq!(report.files.len(), 1);
        assert_eq!(report.orphans, Vec::new());
        assert!(fatal.is_err());
    }

    fn whole_domain() -> TargetDomain {
        TargetDomain::new(
            vec![GuardedPath::parse("").unwrap()],
            vec![],
            AliasMode::None,
        )
        .unwrap()
    }

    fn manifest_with_files(specs: Vec<(&str, &str, &str)>) -> Manifest {
        let files = specs
            .into_iter()
            .map(|(rel, key, desired)| ManifestFile {
                rel_path: RelPath::parse(rel).unwrap(),
                state_key: StateKey::parse(key).unwrap(),
                format: ConfigFormat::Json,
                mode: FileMode::from_octal_str("0600").unwrap(),
                create_if_missing: true,
                domain: whole_domain(),
                desired_source_path: DesiredSourcePath::parse(desired).unwrap(),
            })
            .collect();
        Manifest::new(
            None,
            BackupSuffix::default(),
            vec![],
            "cohabity reset".to_owned(),
            files,
        )
        .unwrap()
    }

    fn synthetic_location(rel: &RelPath) -> ResolvedTargetLocation {
        ResolvedTargetLocation {
            physical: PhysicalTargetKey {
                anchor: DevIno { dev: 1, ino: 1 },
                tail: rel.clone(),
            },
            resolved_rel: rel.clone(),
        }
    }
}
