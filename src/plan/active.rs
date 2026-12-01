//! Active manifest target validation, 3-way reconciliation, and commit staging.

use std::collections::BTreeMap;

use crate::codec::{self, encode_baseline};
use crate::diff::diff_trees;
use crate::domain::{
    BackupWrite, BaselineRecord, BaselineWrite, CommitBatch, ConfigFormat, ExitCode, FileToken,
    InspectedTarget, Manifest, ManifestFile, RelPath, TargetOp, Val,
};
use crate::optic::OwnershipOptic;

use super::batch::{
    LiveProjection, parse_and_project_live, validate_manifest_collisions, validate_reset_selectors,
};
use super::model::{
    DriftDetail, EvaluationReport, FileEvaluation, FileOutcome, LoadedSnapshot, PlanCommand,
    PlanError, PlanOutcome, PlanRequest,
};

/// Evaluates every manifest entry upfront and stages atomic writes only when permitted.
pub fn plan_reconciliation(
    manifest: &Manifest,
    request: &PlanRequest,
    snapshot: &LoadedSnapshot,
) -> Result<PlanOutcome, PlanError> {
    validate_manifest_collisions(manifest)?;
    validate_reset_selectors(manifest, &request.command)?;
    let prepared_entries = validate_all_desired(manifest, snapshot)?;

    let by_rel_path: BTreeMap<&RelPath, &BaselineRecord> = snapshot
        .baselines
        .values()
        .map(|record| (&record.rel_path, record))
        .collect();

    let mut batch = CommitBatch::default();
    let mut evaluations = Vec::new();
    let mut saw_drift = false;
    let mut evaluator = ActiveEvaluator {
        manifest,
        is_reset: matches!(request.command, PlanCommand::Reset { .. }),
        batch: &mut batch,
    };

    for prepared in &prepared_entries {
        if !request.command.selects_rel_path(&prepared.file.rel_path) {
            continue;
        }
        let baseline_match = find_matching_baseline(prepared.file, snapshot, &by_rel_path);
        let evaluation = evaluator.evaluate_target(prepared, snapshot, baseline_match)?;
        if matches!(evaluation.outcome, FileOutcome::Drift(_)) {
            saw_drift = true;
        }
        evaluations.push(evaluation);
    }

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
        files: evaluations,
    };

    if request.command.is_read_only() {
        return Ok(PlanOutcome::ReadOnly(report));
    }
    if exit_code == ExitCode::Drift {
        return Ok(PlanOutcome::HaltedDrift(report));
    }
    Ok(PlanOutcome::Commit { report, batch })
}

struct ActiveEvaluator<'a> {
    manifest: &'a Manifest,
    is_reset: bool,
    batch: &'a mut CommitBatch,
}

#[derive(Clone, Copy)]
struct RegularLive<'a> {
    bytes: &'a [u8],
    raw_mode: u32,
    token: &'a FileToken,
    tree: Option<&'a Val>,
}

impl ActiveEvaluator<'_> {
    fn evaluate_target(
        &mut self,
        prepared: &PreparedDesired<'_>,
        snapshot: &LoadedSnapshot,
        existing_baseline: Option<&BaselineRecord>,
    ) -> Result<FileEvaluation, PlanError> {
        let file = prepared.file;
        let inspected = snapshot.live_targets.get(&file.rel_path).ok_or_else(|| {
            PlanError::MissingSnapshotData(format!(
                "missing live inspection for `{}`",
                file.rel_path.as_str()
            ))
        })?;

        let outcome = match inspected {
            InspectedTarget::RetireSymlink { link_target } => {
                let rendered_bytes = render_bytes(file.format, &prepared.desired_tree)?;
                self.batch.target_ops.push(TargetOp::RetireSymlink {
                    rel_path: file.rel_path.clone(),
                    expected_link: link_target.clone(),
                    mode: file.mode,
                    content_bytes: rendered_bytes,
                });
                self.stage_baseline_update(file, &prepared.desired_projection, existing_baseline)?;
                if self.is_reset {
                    FileOutcome::Reset { backed_up: false }
                } else {
                    FileOutcome::RetireSymlink
                }
            }
            InspectedTarget::Missing => {
                if file.create_if_missing {
                    let rendered_bytes = render_bytes(file.format, &prepared.desired_tree)?;
                    self.batch.target_ops.push(TargetOp::Create {
                        rel_path: file.rel_path.clone(),
                        mode: file.mode,
                        content_bytes: rendered_bytes,
                    });
                    self.stage_baseline_update(
                        file,
                        &prepared.desired_projection,
                        existing_baseline,
                    )?;
                    if self.is_reset {
                        FileOutcome::Reset { backed_up: false }
                    } else {
                        FileOutcome::Create
                    }
                } else {
                    if let Some(old_record) = existing_baseline {
                        self.batch
                            .baseline_removals
                            .push(old_record.state_key.clone());
                    }
                    FileOutcome::Clean
                }
            }
            InspectedTarget::Regular {
                bytes,
                raw_mode,
                token,
            } => self.evaluate_regular(
                prepared,
                existing_baseline,
                RegularLive {
                    bytes,
                    raw_mode: *raw_mode,
                    token,
                    tree: None,
                },
            )?,
        };

        Ok(FileEvaluation {
            rel_path: file.rel_path.clone(),
            state_key: file.state_key.clone(),
            outcome,
        })
    }

    fn evaluate_regular(
        &mut self,
        prepared: &PreparedDesired<'_>,
        existing_baseline: Option<&BaselineRecord>,
        live: RegularLive<'_>,
    ) -> Result<FileOutcome, PlanError> {
        let file = prepared.file;
        let compatible_base = compatible_base_projection(
            existing_baseline,
            file,
            &prepared.optic,
            &prepared.desired_projection,
        );
        let mut references = vec![&prepared.desired_projection];
        if let Some(base_projection) = &compatible_base {
            references.push(base_projection);
        }

        let (live_tree, live_projection) =
            match parse_and_project_live(file.format, live.bytes, &prepared.optic, &references) {
                LiveProjection::Ready { tree, projection } => (tree, projection),
                LiveProjection::Drift { detail, tree } => {
                    return self.handle_drift(
                        prepared,
                        detail,
                        RegularLive {
                            tree: tree.as_ref(),
                            ..live
                        },
                        existing_baseline,
                    );
                }
            };

        if live_projection == prepared.desired_projection {
            if baseline_needs_write(file, &prepared.desired_projection, existing_baseline) {
                self.stage_baseline_update(file, &prepared.desired_projection, existing_baseline)?;
            }
            if live.raw_mode != file.mode.bits() {
                self.batch.target_ops.push(TargetOp::ChmodRegular {
                    rel_path: file.rel_path.clone(),
                    expected: live.token.clone(),
                    mode: file.mode,
                });
                return Ok(if self.is_reset {
                    FileOutcome::Reset { backed_up: false }
                } else {
                    FileOutcome::Chmod {
                        target_mode: file.mode,
                    }
                });
            }
            return Ok(FileOutcome::Clean);
        }

        if compatible_base.as_ref() == Some(&live_projection) {
            let grafted = match prepared.optic.put(&prepared.desired_tree, Some(&live_tree)) {
                Ok(tree) => tree,
                Err(alias_conflict) => {
                    return self.handle_drift(
                        prepared,
                        DriftDetail::AmbiguousAlias(alias_conflict),
                        RegularLive {
                            tree: Some(&live_tree),
                            ..live
                        },
                        existing_baseline,
                    );
                }
            };
            let rendered_bytes = render_bytes(file.format, &grafted)?;
            self.batch.target_ops.push(TargetOp::ReplaceRegular {
                rel_path: file.rel_path.clone(),
                expected: live.token.clone(),
                backup: None,
                mode: file.mode,
                content_bytes: rendered_bytes,
            });
            self.stage_baseline_update(file, &prepared.desired_projection, existing_baseline)?;
            return Ok(if self.is_reset {
                FileOutcome::Reset { backed_up: false }
            } else {
                FileOutcome::Update
            });
        }

        let diffs = diff_trees(&prepared.desired_projection, &live_projection);
        self.handle_drift(
            prepared,
            DriftDetail::Structural(diffs),
            RegularLive {
                tree: Some(&live_tree),
                ..live
            },
            existing_baseline,
        )
    }

    fn handle_drift(
        &mut self,
        prepared: &PreparedDesired<'_>,
        detail: DriftDetail,
        live: RegularLive<'_>,
        existing_baseline: Option<&BaselineRecord>,
    ) -> Result<FileOutcome, PlanError> {
        if !self.is_reset {
            return Ok(FileOutcome::Drift(detail));
        }

        let file = prepared.file;
        let grafted = prepared
            .optic
            .put_for_reset(&prepared.desired_tree, live.tree);
        let rendered_bytes = render_bytes(file.format, &grafted)?;
        let backup = BackupWrite {
            suffix: self.manifest.backup_suffix().clone(),
            content_bytes: live.bytes.to_vec(),
        };
        self.batch.target_ops.push(TargetOp::ReplaceRegular {
            rel_path: file.rel_path.clone(),
            expected: live.token.clone(),
            backup: Some(backup),
            mode: file.mode,
            content_bytes: rendered_bytes,
        });
        self.stage_baseline_update(file, &prepared.desired_projection, existing_baseline)?;
        Ok(FileOutcome::Reset { backed_up: true })
    }

    fn stage_baseline_update(
        &mut self,
        file: &ManifestFile,
        desired_projection: &Val,
        existing_baseline: Option<&BaselineRecord>,
    ) -> Result<(), PlanError> {
        let record = BaselineRecord {
            rel_path: file.rel_path.clone(),
            state_key: file.state_key.clone(),
            format: file.format,
            domain: file.domain.clone(),
            base_projection: desired_projection.clone(),
        };
        let encoded_bytes = encode_baseline(&record).map_err(|error| {
            PlanError::Serialization(format!(
                "failed to encode baseline `{}`: {error}",
                file.state_key.as_str()
            ))
        })?;
        self.batch.baseline_upserts.push(BaselineWrite {
            state_key: file.state_key.clone(),
            encoded_bytes,
        });
        if let Some(old_record) = existing_baseline
            && old_record.state_key != file.state_key
        {
            self.batch
                .baseline_removals
                .push(old_record.state_key.clone());
        }
        Ok(())
    }
}

struct PreparedDesired<'manifest> {
    file: &'manifest ManifestFile,
    optic: OwnershipOptic,
    desired_tree: Val,
    desired_projection: Val,
}

fn validate_all_desired<'manifest>(
    manifest: &'manifest Manifest,
    snapshot: &LoadedSnapshot,
) -> Result<Vec<PreparedDesired<'manifest>>, PlanError> {
    let files = manifest.files();
    let mut prepared = Vec::with_capacity(files.len());
    for file in files {
        let label = file.rel_path.as_str();
        let desired_text = snapshot
            .desired_sources
            .get(&file.rel_path)
            .ok_or_else(|| {
                PlanError::MissingSnapshotData(format!(
                    "missing loaded desired source for `{label}`"
                ))
            })?;
        let desired_tree = codec::parse(file.format, desired_text).map_err(|error| {
            PlanError::InvalidDesired(format!("invalid desired config for `{label}`: {error}"))
        })?;
        let optic = OwnershipOptic::from_domain(&file.domain);
        optic.validate_desired(&desired_tree).map_err(|error| {
            PlanError::InvalidDesired(format!("desired config `{label}` violates I2: {error}"))
        })?;
        let desired_projection = optic.get(&desired_tree).map_err(|error| {
            PlanError::InvalidDesired(format!("invalid desired config for `{label}`: {error}"))
        })?;
        prepared.push(PreparedDesired {
            file,
            optic,
            desired_tree,
            desired_projection,
        });
    }
    Ok(prepared)
}

fn find_matching_baseline<'a>(
    file: &ManifestFile,
    snapshot: &'a LoadedSnapshot,
    by_rel_path: &BTreeMap<&RelPath, &'a BaselineRecord>,
) -> Option<&'a BaselineRecord> {
    snapshot
        .baselines
        .get(&file.state_key)
        .or_else(|| by_rel_path.get(&file.rel_path).copied())
}

fn compatible_base_projection(
    existing_baseline: Option<&BaselineRecord>,
    file: &ManifestFile,
    target_optic: &OwnershipOptic,
    desired_projection: &Val,
) -> Option<Val> {
    let base_record = existing_baseline?;
    if base_record.format != file.format {
        return None;
    }
    if base_record.domain == file.domain {
        return Some(base_record.base_projection.clone());
    }
    let base_optic = OwnershipOptic::from_domain(&base_record.domain);
    if !base_optic.subsumes(target_optic) {
        return None;
    }
    target_optic
        .get_with_references(&base_record.base_projection, &[desired_projection])
        .ok()
}

fn render_bytes(format: ConfigFormat, tree: &Val) -> Result<Vec<u8>, PlanError> {
    codec::emit(format, tree)
        .map(String::into_bytes)
        .map_err(|error| {
            PlanError::Serialization(format!("failed to emit canonical document: {error}"))
        })
}

fn baseline_needs_write(
    file: &ManifestFile,
    desired_projection: &Val,
    existing_baseline: Option<&BaselineRecord>,
) -> bool {
    existing_baseline.is_none_or(|record| {
        record.state_key != file.state_key
            || record.rel_path != file.rel_path
            || record.format != file.format
            || record.domain != file.domain
            || record.base_projection != *desired_projection
    })
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::domain::{
        AliasMode, BackupSuffix, DesiredSourcePath, FileMode, GuardedPath, RuntimePath, StateKey,
        TargetDomain,
    };
    use crate::plan::model::{CommandKind, ResetScope};

    fn test_manifest(rel_path: &str, octal_mode: &str, create_if_missing: bool) -> Manifest {
        let domain = TargetDomain::new(
            vec![GuardedPath::parse("").unwrap()],
            vec![],
            AliasMode::None,
        )
        .unwrap();
        let entry = ManifestFile {
            rel_path: RelPath::parse(rel_path).unwrap(),
            state_key: StateKey::parse("app").unwrap(),
            format: ConfigFormat::Json,
            mode: FileMode::from_octal_str(octal_mode).unwrap(),
            create_if_missing,
            domain,
            desired_source_path: DesiredSourcePath::parse("/desired.json").unwrap(),
        };
        Manifest::new(
            None,
            BackupSuffix::default(),
            vec![],
            "cohabity reset".to_owned(),
            vec![entry],
        )
        .unwrap()
    }

    fn test_snapshot(
        rel_path: &str,
        desired: &str,
        inspected: InspectedTarget,
        baselines: BTreeMap<StateKey, BaselineRecord>,
    ) -> LoadedSnapshot {
        let rel = RelPath::parse(rel_path).unwrap();
        LoadedSnapshot {
            desired_sources: BTreeMap::from([(rel.clone(), desired.to_owned())]),
            live_targets: BTreeMap::from([(rel, inspected)]),
            baselines,
        }
    }

    #[test]
    fn numeric_equivalence_zero_vs_point_zero_yields_clean_no_write() {
        let manifest = test_manifest("app.json", "0600", true);
        let bytes = br#"{"count": 0.0}"#.to_vec();
        let snapshot = test_snapshot(
            "app.json",
            "{\"count\": 0}\n",
            InspectedTarget::Regular {
                bytes,
                raw_mode: 0o600,
                token: FileToken {
                    dev: 1,
                    ino: 2,
                    sha256: [0; 32],
                },
            },
            BTreeMap::new(),
        );
        let request = PlanRequest {
            command: PlanCommand::Apply { dry_run: false },
            home_dir: PathBuf::from("/tmp/home"),
            state_dir: PathBuf::from("/tmp/state"),
        };

        let outcome = plan_reconciliation(&manifest, &request, &snapshot).unwrap();
        let PlanOutcome::Commit { report, batch } = outcome else {
            panic!("expected commit outcome");
        };
        assert_eq!(report.command, CommandKind::Apply);
        assert_eq!(report.files[0].outcome, FileOutcome::Clean);
        assert_eq!(batch.target_ops, Vec::new());
        assert_eq!(batch.baseline_upserts.len(), 1);
    }

    #[test]
    fn drifted_apply_halts_with_empty_batch() {
        let manifest = test_manifest("app.json", "0600", true);
        let snapshot = test_snapshot(
            "app.json",
            "{\"theme\": \"dark\"}\n",
            InspectedTarget::Regular {
                bytes: br#"{"theme":"light"}"#.to_vec(),
                raw_mode: 0o600,
                token: FileToken {
                    dev: 1,
                    ino: 2,
                    sha256: [7; 32],
                },
            },
            BTreeMap::new(),
        );
        let apply_req = PlanRequest {
            command: PlanCommand::Apply { dry_run: false },
            home_dir: PathBuf::from("/tmp/home"),
            state_dir: PathBuf::from("/tmp/state"),
        };

        let halted = plan_reconciliation(&manifest, &apply_req, &snapshot).unwrap();
        assert!(matches!(halted, PlanOutcome::HaltedDrift(_)));
    }

    #[test]
    fn drifted_reset_stages_backup_and_replacement() {
        let manifest = test_manifest("app.json", "0600", true);
        let snapshot = test_snapshot(
            "app.json",
            "{\"theme\": \"dark\"}\n",
            InspectedTarget::Regular {
                bytes: br#"{"theme":"light"}"#.to_vec(),
                raw_mode: 0o600,
                token: FileToken {
                    dev: 1,
                    ino: 2,
                    sha256: [7; 32],
                },
            },
            BTreeMap::new(),
        );
        let reset_req = PlanRequest {
            command: PlanCommand::Reset {
                dry_run: false,
                scope: ResetScope::All,
            },
            home_dir: PathBuf::from("/tmp/home"),
            state_dir: PathBuf::from("/tmp/state"),
        };

        let reset = plan_reconciliation(&manifest, &reset_req, &snapshot).unwrap();
        let PlanOutcome::Commit { report, batch } = reset else {
            panic!("expected reset commit");
        };
        assert_eq!(
            report.files[0].outcome,
            FileOutcome::Reset { backed_up: true }
        );
        assert_eq!(batch.target_ops.len(), 1);
    }

    fn manifest_with_domain(rel_path: &str, domain: TargetDomain) -> Manifest {
        let entry = ManifestFile {
            rel_path: RelPath::parse(rel_path).unwrap(),
            state_key: StateKey::parse("app").unwrap(),
            format: ConfigFormat::Json,
            mode: FileMode::from_octal_str("0600").unwrap(),
            create_if_missing: true,
            domain,
            desired_source_path: DesiredSourcePath::parse("/desired.json").unwrap(),
        };
        Manifest::new(
            None,
            BackupSuffix::default(),
            vec![],
            "cohabity reset".to_owned(),
            vec![entry],
        )
        .unwrap()
    }

    fn regular_target(bytes: Vec<u8>) -> InspectedTarget {
        InspectedTarget::Regular {
            bytes,
            raw_mode: 0o600,
            token: FileToken {
                dev: 1,
                ino: 2,
                sha256: [9; 32],
            },
        }
    }

    fn make_domain(guarded: &[&str], runtime: &[&str], mode: AliasMode) -> TargetDomain {
        TargetDomain::new(
            guarded
                .iter()
                .map(|raw| GuardedPath::parse(raw).unwrap())
                .collect(),
            runtime
                .iter()
                .map(|raw| RuntimePath::parse(raw).unwrap())
                .collect(),
            mode,
        )
        .unwrap()
    }

    #[test]
    fn partial_subtree_and_wildcard_holes_survive_clean_auto_update() {
        let domain = make_domain(
            &["/userSettings", "/profiles"],
            &["/profiles/*/selected"],
            AliasMode::None,
        );
        let manifest = manifest_with_domain("cfg.json", domain.clone());
        let key = StateKey::parse("app").unwrap();
        let optic = OwnershipOptic::from_domain(&domain);
        let base_tree = codec::parse(
            ConfigFormat::Json,
            r#"{"userSettings":{"theme":"dark"},"profiles":[{"name":"base"}]}"#,
        )
        .unwrap();
        let baselines = BTreeMap::from([(
            key.clone(),
            BaselineRecord {
                rel_path: RelPath::parse("cfg.json").unwrap(),
                state_key: key,
                format: ConfigFormat::Json,
                domain,
                base_projection: optic.get(&base_tree).unwrap(),
            },
        )]);
        let snapshot = test_snapshot(
            "cfg.json",
            r#"{"userSettings":{"theme":"solarized"},"profiles":[{"name":"updated"}]}"#,
            regular_target(
                br#"{"plugins":["a"],"profiles":[{"name":"base","selected":true}],"userSettings":{"theme":"dark"}}"#
                    .to_vec(),
            ),
            baselines,
        );
        let request = PlanRequest {
            command: PlanCommand::Apply { dry_run: false },
            home_dir: PathBuf::from("/tmp/home"),
            state_dir: PathBuf::from("/tmp/state"),
        };

        let PlanOutcome::Commit { report, batch } =
            plan_reconciliation(&manifest, &request, &snapshot).unwrap()
        else {
            panic!("expected commit update");
        };
        let TargetOp::ReplaceRegular { content_bytes, .. } = &batch.target_ops[0] else {
            panic!("expected ReplaceRegular");
        };
        let written = std::str::from_utf8(content_bytes).unwrap();
        assert_eq!(report.files[0].outcome, FileOutcome::Update);
        assert!(written.contains("\"plugins\""));
        assert!(written.contains("\"selected\": true"));
        assert!(written.contains("\"solarized\""));
    }

    #[test]
    fn domain_narrowing_reprojects_baseline_without_false_drift() {
        let old_domain = make_domain(&[""], &[], AliasMode::None);
        let new_domain = make_domain(
            &["/userSettings"],
            &["/userSettings/cache"],
            AliasMode::None,
        );
        let manifest = manifest_with_domain("cfg.json", new_domain);
        let key = StateKey::parse("app").unwrap();
        let old_base = codec::parse(
            ConfigFormat::Json,
            r#"{"userSettings":{"theme":"dark","cache":"c0"},"sibling":"v1"}"#,
        )
        .unwrap();
        let baselines = BTreeMap::from([(
            key.clone(),
            BaselineRecord {
                rel_path: RelPath::parse("cfg.json").unwrap(),
                state_key: key,
                format: ConfigFormat::Json,
                domain: old_domain,
                base_projection: old_base,
            },
        )]);
        let snapshot = test_snapshot(
            "cfg.json",
            r#"{"userSettings":{"theme":"light","cache":"default"}}"#,
            regular_target(
                br#"{"sibling":"edited-by-user","userSettings":{"cache":"live-cache","theme":"dark"}}"#
                    .to_vec(),
            ),
            baselines,
        );
        let request = PlanRequest {
            command: PlanCommand::Apply { dry_run: false },
            home_dir: PathBuf::from("/tmp/home"),
            state_dir: PathBuf::from("/tmp/state"),
        };

        let PlanOutcome::Commit { report, batch } =
            plan_reconciliation(&manifest, &request, &snapshot).unwrap()
        else {
            panic!("expected narrowed update commit");
        };
        let TargetOp::ReplaceRegular { content_bytes, .. } = &batch.target_ops[0] else {
            panic!("expected ReplaceRegular");
        };
        let written = std::str::from_utf8(content_bytes).unwrap();
        assert_eq!(report.files[0].outcome, FileOutcome::Update);
        assert!(written.contains("\"edited-by-user\""));
        assert!(written.contains("\"live-cache\""));
    }

    #[test]
    fn domain_widening_halts_when_newly_guarded_field_differs_and_heals_when_equal() {
        let old_domain = make_domain(&["/a"], &[], AliasMode::None);
        let new_domain = make_domain(&["/a", "/b"], &[], AliasMode::None);
        let manifest = manifest_with_domain("cfg.json", new_domain);
        let key = StateKey::parse("app").unwrap();
        let baselines = BTreeMap::from([(
            key.clone(),
            BaselineRecord {
                rel_path: RelPath::parse("cfg.json").unwrap(),
                state_key: key,
                format: ConfigFormat::Json,
                domain: old_domain,
                base_projection: codec::parse(ConfigFormat::Json, r#"{"a":1}"#).unwrap(),
            },
        )]);
        let request = PlanRequest {
            command: PlanCommand::Apply { dry_run: false },
            home_dir: PathBuf::from("/tmp/home"),
            state_dir: PathBuf::from("/tmp/state"),
        };
        let diverged_snapshot = test_snapshot(
            "cfg.json",
            r#"{"a":1,"b":2}"#,
            regular_target(br#"{"a":1,"b":9}"#.to_vec()),
            baselines.clone(),
        );
        let matching_snapshot = test_snapshot(
            "cfg.json",
            r#"{"a":1,"b":2}"#,
            regular_target(br#"{"a":1,"b":2}"#.to_vec()),
            baselines,
        );

        let halted = plan_reconciliation(&manifest, &request, &diverged_snapshot).unwrap();
        let healed = plan_reconciliation(&manifest, &request, &matching_snapshot).unwrap();
        assert!(matches!(halted, PlanOutcome::HaltedDrift(_)));
        assert!(matches!(healed, PlanOutcome::Commit { .. }));
    }

    #[test]
    fn protojson_snake_case_converges_clean_with_zero_target_writes() {
        let domain = make_domain(&["/userSettings"], &[], AliasMode::Protojson);
        let manifest = manifest_with_domain("cfg.json", domain);
        let snapshot = test_snapshot(
            "cfg.json",
            r#"{"userSettings":{"autoCompact":false}}"#,
            regular_target(br#"{"userSettings":{"auto_compact":false}}"#.to_vec()),
            BTreeMap::new(),
        );
        let request = PlanRequest {
            command: PlanCommand::Apply { dry_run: false },
            home_dir: PathBuf::from("/tmp/home"),
            state_dir: PathBuf::from("/tmp/state"),
        };

        let PlanOutcome::Commit { report, batch } =
            plan_reconciliation(&manifest, &request, &snapshot).unwrap()
        else {
            panic!("expected clean commit");
        };
        assert_eq!(report.files[0].outcome, FileOutcome::Clean);
        assert_eq!(batch.target_ops, Vec::new());
    }

    #[test]
    fn ambiguous_alias_halts_apply_and_resets_with_0600_backup() {
        let domain = make_domain(&["/userSettings"], &[], AliasMode::Protojson);
        let manifest = manifest_with_domain("cfg.json", domain);
        let snapshot = test_snapshot(
            "cfg.json",
            r#"{"userSettings":{"autoCompact":false}}"#,
            regular_target(
                br#"{"userSettings":{"autoCompact":false,"auto_compact":true}}"#.to_vec(),
            ),
            BTreeMap::new(),
        );
        let apply_req = PlanRequest {
            command: PlanCommand::Apply { dry_run: false },
            home_dir: PathBuf::from("/tmp/home"),
            state_dir: PathBuf::from("/tmp/state"),
        };
        let reset_req = PlanRequest {
            command: PlanCommand::Reset {
                dry_run: false,
                scope: ResetScope::All,
            },
            home_dir: PathBuf::from("/tmp/home"),
            state_dir: PathBuf::from("/tmp/state"),
        };

        let PlanOutcome::HaltedDrift(halted_report) =
            plan_reconciliation(&manifest, &apply_req, &snapshot).unwrap()
        else {
            panic!("expected drift halt");
        };
        let PlanOutcome::Commit {
            report: reset_report,
            batch,
        } = plan_reconciliation(&manifest, &reset_req, &snapshot).unwrap()
        else {
            panic!("expected reset commit");
        };
        assert!(matches!(
            halted_report.files[0].outcome,
            FileOutcome::Drift(DriftDetail::AmbiguousAlias(_))
        ));
        assert_eq!(
            reset_report.files[0].outcome,
            FileOutcome::Reset { backed_up: true }
        );
        assert_eq!(batch.target_ops.len(), 1);
    }
}
