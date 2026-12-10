//! Retired orphan baseline reconciliation (partial-file metadata drop and whole-file retirement).

use crate::diff::diff_trees;
use crate::domain::{
    BackupWrite, BaselineMutation, BaselineRecord, CommitBatch, Manifest, OrphanLiveTarget,
    TargetOp,
};
use crate::optic::OwnershipOptic;

use super::batch::{LiveProjection, parse_and_project_live};
use super::model::{
    DriftDetail, LoadedSnapshot, OrphanEvaluation, OrphanOutcome, PlanCommand, PlanError,
};

/// Result of evaluating all selected orphan baselines.
pub(super) struct OrphanEvaluationBatch {
    pub(super) evaluations: Vec<OrphanEvaluation>,
    pub(super) saw_drift: bool,
}

/// Evaluates retired baseline records cleanly (drops partial metadata; retires/resets whole files).
pub(super) fn evaluate_orphans(
    manifest: &Manifest,
    command: &PlanCommand,
    orphans: &[&BaselineRecord],
    snapshot: &LoadedSnapshot,
    batch: &mut CommitBatch,
) -> Result<OrphanEvaluationBatch, PlanError> {
    let is_reset = matches!(command, PlanCommand::Reset { .. });
    let mut evaluations = Vec::new();
    let mut saw_drift = false;

    for record in orphans {
        if !command.selects_rel_path(&record.rel_path) {
            continue;
        }
        let outcome = evaluate_single_orphan(manifest, is_reset, record, snapshot, batch)?;
        if matches!(outcome, OrphanOutcome::Drift(_)) {
            saw_drift = true;
        }
        evaluations.push(OrphanEvaluation {
            rel_path: record.rel_path.clone(),
            state_key: record.state_key.clone(),
            outcome,
        });
    }

    Ok(OrphanEvaluationBatch {
        evaluations,
        saw_drift,
    })
}

fn evaluate_single_orphan(
    manifest: &Manifest,
    is_reset: bool,
    record: &BaselineRecord,
    snapshot: &LoadedSnapshot,
    batch: &mut CommitBatch,
) -> Result<OrphanOutcome, PlanError> {
    if !record.domain.is_whole_file() {
        batch
            .baseline_mutations
            .push(BaselineMutation::Remove(record.state_key.clone()));
        return Ok(OrphanOutcome::PartialRetired);
    }

    let inspected = snapshot
        .orphan_targets
        .get(&record.rel_path)
        .ok_or_else(|| {
            PlanError::MissingSnapshotData(format!(
                "missing live inspection for retired whole-file target `{}`",
                record.rel_path.as_str()
            ))
        })?;

    let OrphanLiveTarget::Regular { bytes, token } = inspected else {
        batch
            .baseline_mutations
            .push(BaselineMutation::Remove(record.state_key.clone()));
        return Ok(OrphanOutcome::AbsentOrSymlink);
    };

    let optic = OwnershipOptic::from_domain(&record.domain);
    let live_projection = match parse_and_project_live(record.format, bytes, &optic) {
        LiveProjection::Ready { projection, .. } => projection,
        LiveProjection::Drift { detail, .. } => {
            return Ok(handle_drifted_orphan(
                manifest, is_reset, record, detail, bytes, token, batch,
            ));
        }
    };

    let base_projection = if record.domain.alias_mode() == crate::domain::AliasMode::Protojson {
        optic
            .get(&record.base_projection)
            .ok()
            .flatten()
            .unwrap_or_else(|| record.base_projection.clone())
    } else {
        record.base_projection.clone()
    };

    if live_projection == base_projection {
        batch.target_ops.push(TargetOp::UnlinkRegular {
            rel_path: record.rel_path.clone(),
            expected: token.clone(),
            backup: None,
        });
        batch
            .baseline_mutations
            .push(BaselineMutation::Remove(record.state_key.clone()));
        return Ok(if is_reset {
            OrphanOutcome::Reset { backed_up: false }
        } else {
            OrphanOutcome::CleanWholeFile
        });
    }

    let diffs = diff_trees(&record.base_projection, &live_projection);
    Ok(handle_drifted_orphan(
        manifest,
        is_reset,
        record,
        DriftDetail::Structural(diffs),
        bytes,
        token,
        batch,
    ))
}

fn handle_drifted_orphan(
    manifest: &Manifest,
    is_reset: bool,
    record: &BaselineRecord,
    detail: DriftDetail,
    live_bytes: &[u8],
    token: &crate::domain::FileToken,
    batch: &mut CommitBatch,
) -> OrphanOutcome {
    if !is_reset {
        return OrphanOutcome::Drift(detail);
    }
    batch.target_ops.push(TargetOp::UnlinkRegular {
        rel_path: record.rel_path.clone(),
        expected: token.clone(),
        backup: Some(BackupWrite {
            suffix: manifest.backup_suffix().clone(),
            content_bytes: live_bytes.to_vec(),
        }),
    });
    batch
        .baseline_mutations
        .push(BaselineMutation::Remove(record.state_key.clone()));
    OrphanOutcome::Reset { backed_up: true }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    use super::*;
    use crate::codec;
    use crate::domain::{
        AliasMode, BackupSuffix, ConfigFormat, DevIno, FileToken, GuardedPath, PhysicalTargetKey,
        RelPath, ResolvedTargetLocation, StateKey, TargetDomain,
    };
    use crate::plan::model::{NonEmptyRelPaths, PlanOutcome, PlanRequest, ResetScope};

    #[test]
    fn partial_orphan_drops_metadata_only_and_keeps_live_file_untouched() {
        let partial_domain = TargetDomain::new(
            vec![GuardedPath::parse("/userSettings").unwrap()],
            vec![],
            AliasMode::None,
        )
        .unwrap();
        let record = baseline_record(
            "cfg.json",
            "retired-partial",
            ConfigFormat::Json,
            partial_domain,
            r#"{"userSettings":{"a":1}}"#,
        );
        let mut snapshot = base_snapshot(record, None);
        snapshot.orphan_targets.clear();

        let PlanOutcome::Commit { report, batch } =
            crate::plan::plan_reconciliation(&empty_manifest(), &apply_req(), &snapshot).unwrap()
        else {
            panic!("expected commit outcome");
        };
        assert_eq!(report.orphans[0].outcome, OrphanOutcome::PartialRetired);
        assert_eq!(batch.target_ops, Vec::new());
        assert_eq!(
            batch.baseline_mutations,
            vec![BaselineMutation::Remove(
                StateKey::parse("retired-partial").unwrap()
            )]
        );
    }

    #[test]
    fn absent_or_symlink_whole_file_orphan_exits_zero_on_check_and_drops_baseline() {
        let record = baseline_record(
            "old.json",
            "old",
            ConfigFormat::Json,
            whole_domain(),
            r#"{"a":1}"#,
        );
        let snapshot = base_snapshot(record, Some(OrphanLiveTarget::AbsentOrSymlink));

        let PlanOutcome::ReadOnly(check_report) =
            crate::plan::plan_reconciliation(&empty_manifest(), &check_req(), &snapshot).unwrap()
        else {
            panic!("expected check read-only report");
        };
        let PlanOutcome::Commit { batch, .. } =
            crate::plan::plan_reconciliation(&empty_manifest(), &apply_req(), &snapshot).unwrap()
        else {
            panic!("expected apply commit");
        };

        assert_eq!(check_report.exit_code, crate::domain::ExitCode::Clean);
        assert_eq!(
            check_report.orphans[0].outcome,
            OrphanOutcome::AbsentOrSymlink
        );
        assert_eq!(batch.target_ops, Vec::new());
        assert_eq!(
            batch.baseline_mutations,
            vec![BaselineMutation::Remove(StateKey::parse("old").unwrap())]
        );
    }

    #[test]
    fn clean_whole_file_orphan_unlinks_and_drifted_or_zero_byte_requires_reset() {
        let record = baseline_record(
            "old.toml",
            "old-toml",
            ConfigFormat::Toml,
            whole_domain(),
            "k = 1\n",
        );
        let clean_snapshot = base_snapshot(
            record.clone(),
            Some(OrphanLiveTarget::Regular {
                bytes: b"k = 1\n".to_vec(),
                token: dummy_token(1),
            }),
        );
        let zero_snapshot = base_snapshot(
            record,
            Some(OrphanLiveTarget::Regular {
                bytes: Vec::new(),
                token: dummy_token(2),
            }),
        );

        let PlanOutcome::Commit {
            report: clean_report,
            batch: clean_batch,
        } = crate::plan::plan_reconciliation(&empty_manifest(), &apply_req(), &clean_snapshot)
            .unwrap()
        else {
            panic!("expected clean orphan unlink commit");
        };
        let PlanOutcome::HaltedDrift(halted) =
            crate::plan::plan_reconciliation(&empty_manifest(), &apply_req(), &zero_snapshot)
                .unwrap()
        else {
            panic!("expected 0-byte orphan drift halt");
        };
        let PlanOutcome::Commit {
            report: reset_report,
            batch: reset_batch,
        } = crate::plan::plan_reconciliation(
            &empty_manifest(),
            &targeted_reset_req("old.toml"),
            &zero_snapshot,
        )
        .unwrap()
        else {
            panic!("expected targeted orphan reset commit");
        };

        assert_eq!(
            clean_report.orphans[0].outcome,
            OrphanOutcome::CleanWholeFile
        );
        assert!(matches!(
            clean_batch.target_ops[0],
            TargetOp::UnlinkRegular { backup: None, .. }
        ));
        assert!(matches!(
            halted.orphans[0].outcome,
            OrphanOutcome::Drift(DriftDetail::Structural(_))
        ));
        assert!(matches!(
            (&reset_report.orphans[0].outcome, &reset_batch.target_ops[0]),
            (
                OrphanOutcome::Reset { backed_up: true },
                TargetOp::UnlinkRegular {
                    backup: Some(_),
                    ..
                }
            )
        ));
    }

    #[test]
    fn protojson_whole_file_orphan_respects_aliases_and_flags_ambiguity() {
        let domain = TargetDomain::new(
            vec![GuardedPath::parse("").unwrap()],
            vec![],
            AliasMode::Protojson,
        )
        .unwrap();
        let record = baseline_record(
            "cfg.json",
            "cfg",
            ConfigFormat::Json,
            domain,
            r#"{"autoCompact":false}"#,
        );
        let alias_clean = base_snapshot(
            record.clone(),
            Some(OrphanLiveTarget::Regular {
                bytes: br#"{"auto_compact":false}"#.to_vec(),
                token: dummy_token(3),
            }),
        );
        let alias_conflict = base_snapshot(
            record,
            Some(OrphanLiveTarget::Regular {
                bytes: br#"{"autoCompact":false,"auto_compact":true}"#.to_vec(),
                token: dummy_token(4),
            }),
        );

        let clean = crate::plan::plan_reconciliation(&empty_manifest(), &apply_req(), &alias_clean)
            .unwrap();
        let conflict =
            crate::plan::plan_reconciliation(&empty_manifest(), &apply_req(), &alias_conflict)
                .unwrap();

        assert!(matches!(
            clean,
            PlanOutcome::Commit { ref report, .. } if report.orphans[0].outcome == OrphanOutcome::CleanWholeFile
        ));
        assert!(matches!(
            conflict,
            PlanOutcome::HaltedDrift(ref report)
                if matches!(report.orphans[0].outcome, OrphanOutcome::Drift(DriftDetail::AmbiguousAlias(_)))
        ));
    }

    fn empty_manifest() -> Manifest {
        Manifest::new(
            None,
            BackupSuffix::default(),
            vec![],
            "cohabity reset".to_owned(),
            vec![],
        )
        .unwrap()
    }

    fn whole_domain() -> TargetDomain {
        TargetDomain::new(
            vec![GuardedPath::parse("").unwrap()],
            vec![],
            AliasMode::None,
        )
        .unwrap()
    }

    fn dummy_token(seed: u8) -> FileToken {
        FileToken {
            dev_ino: DevIno { dev: 1, ino: 2 },
            sha256: [seed; 32],
        }
    }

    fn baseline_record(
        rel: &str,
        key: &str,
        format: ConfigFormat,
        domain: TargetDomain,
        raw: &str,
    ) -> BaselineRecord {
        let base_projection = codec::parse(format, raw).unwrap();
        BaselineRecord {
            rel_path: RelPath::parse(rel).unwrap(),
            state_key: StateKey::parse(key).unwrap(),
            format,
            domain,
            base_projection,
        }
    }

    fn base_snapshot(record: BaselineRecord, live: Option<OrphanLiveTarget>) -> LoadedSnapshot {
        let rel = record.rel_path.clone();
        let key = record.state_key.clone();
        let mut orphan_targets = BTreeMap::new();
        if let Some(target) = live {
            orphan_targets.insert(rel.clone(), target);
        }
        let target_locations = BTreeMap::from([(
            rel.clone(),
            ResolvedTargetLocation {
                physical: PhysicalTargetKey {
                    anchor: DevIno { dev: 1, ino: 1 },
                    tail: rel.clone(),
                },
                resolved_rel: rel,
            },
        )]);
        LoadedSnapshot {
            desired_sources: BTreeMap::new(),
            live_targets: BTreeMap::new(),
            orphan_targets,
            target_locations,
            baselines: BTreeMap::from([(key, record)]),
            state_dir_under_home: None,
        }
    }

    fn apply_req() -> PlanRequest {
        PlanRequest {
            command: PlanCommand::Apply { dry_run: false },
            home_dir: PathBuf::from("/tmp/home"),
            state_dir: PathBuf::from("/tmp/state"),
        }
    }

    fn check_req() -> PlanRequest {
        PlanRequest {
            command: PlanCommand::Check,
            home_dir: PathBuf::from("/tmp/home"),
            state_dir: PathBuf::from("/tmp/state"),
        }
    }

    fn targeted_reset_req(target: &str) -> PlanRequest {
        PlanRequest {
            command: PlanCommand::Reset {
                dry_run: false,
                scope: ResetScope::Targets(
                    NonEmptyRelPaths::from_vec(vec![RelPath::parse(target).unwrap()]).unwrap(),
                ),
            },
            home_dir: PathBuf::from("/tmp/home"),
            state_dir: PathBuf::from("/tmp/state"),
        }
    }
}
