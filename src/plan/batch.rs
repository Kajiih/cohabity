//! Cross-target manifest/physical collision checks, selector validation, and live projection parsing.

use std::collections::{BTreeMap, BTreeSet};

use crate::codec;
use crate::domain::{
    BackupSuffix, BaselineRecord, ConfigFormat, Manifest, PhysicalTargetKey, RelPath,
    ResolvedTargetLocation, Val,
};
use crate::optic::OwnershipOptic;

use super::model::{
    DriftDetail, LoadedSnapshot, NonEmptyRelPaths, PlanCommand, PlanError, PlanRequest, ResetScope,
};

/// Deterministic baseline partition distinguishing active entries (by `relPath`) from orphans.
#[derive(Debug)]
pub(super) struct BaselinePartition<'snap> {
    pub(super) active_by_rel_path: BTreeMap<&'snap RelPath, &'snap BaselineRecord>,
    pub(super) orphans: Vec<&'snap BaselineRecord>,
}

/// Validates that every targeted `reset` selector matches an active manifest entry or retired whole-file baseline.
pub fn validate_reset_targets<'a>(
    manifest: &Manifest,
    selected: &NonEmptyRelPaths,
    baselines: impl IntoIterator<Item = &'a BaselineRecord>,
) -> Result<(), PlanError> {
    let active_paths: BTreeSet<&RelPath> =
        manifest.files().iter().map(|file| &file.rel_path).collect();
    let whole_file_orphans: BTreeSet<&RelPath> = baselines
        .into_iter()
        .filter(|record| !active_paths.contains(&record.rel_path) && record.domain.is_whole_file())
        .map(|record| &record.rel_path)
        .collect();

    for selector in selected.as_slice() {
        if !active_paths.contains(selector) && !whole_file_orphans.contains(selector) {
            return Err(PlanError::UnknownResetTarget(format!(
                "unknown reset target `{}` (neither present in manifest nor a retired whole-file baseline)",
                selector.as_str()
            )));
        }
    }
    Ok(())
}

/// Validates batch invariants (selectors, collisions, `<stateDir>` safety) and partitions baselines.
pub(super) fn partition_and_validate_batch<'snap>(
    manifest: &Manifest,
    request: &PlanRequest,
    snapshot: &'snap LoadedSnapshot,
) -> Result<BaselinePartition<'snap>, PlanError> {
    let partition = partition_baselines(manifest, snapshot)?;
    if let PlanCommand::Reset {
        scope: ResetScope::Targets(selected),
        ..
    } = &request.command
    {
        validate_reset_targets(manifest, selected, partition.orphans.iter().copied())?;
    }
    let descriptors = collect_target_descriptors(manifest, &partition.orphans, snapshot)?;
    validate_state_dir_overlaps(&descriptors, snapshot.state_dir_under_home.as_ref())?;
    validate_target_and_backup_collisions(&descriptors)?;
    validate_targeted_reset_state_key_collisions(manifest, &request.command, snapshot)?;
    Ok(partition)
}

fn partition_baselines<'snap>(
    manifest: &Manifest,
    snapshot: &'snap LoadedSnapshot,
) -> Result<BaselinePartition<'snap>, PlanError> {
    let active_rel_paths: BTreeSet<&RelPath> =
        manifest.files().iter().map(|file| &file.rel_path).collect();
    let mut seen_rel_paths = BTreeSet::new();
    let mut seen_lowercase_keys = BTreeSet::new();
    let mut active_by_rel_path = BTreeMap::new();
    let mut orphans = Vec::new();

    for record in snapshot.baselines.values() {
        if !seen_lowercase_keys.insert(record.state_key.lowercase_key()) {
            return Err(PlanError::Collision(format!(
                "case-colliding baseline stateKey `{}` in state directory",
                record.state_key.as_str()
            )));
        }
        if !seen_rel_paths.insert(&record.rel_path) {
            return Err(PlanError::Collision(format!(
                "duplicate baseline records reference relPath `{}`",
                record.rel_path.as_str()
            )));
        }
        if active_rel_paths.contains(&record.rel_path) {
            active_by_rel_path.insert(&record.rel_path, record);
        } else {
            orphans.push(record);
        }
    }

    orphans.sort_by(|left, right| {
        left.rel_path
            .cmp(&right.rel_path)
            .then_with(|| left.state_key.cmp(&right.state_key))
    });
    Ok(BaselinePartition {
        active_by_rel_path,
        orphans,
    })
}

struct TargetDescriptor<'a> {
    rel_path: &'a RelPath,
    location: &'a ResolvedTargetLocation,
    raw_backup_rel: RelPath,
    resolved_backup_rel: RelPath,
    physical_backup: PhysicalTargetKey,
}

fn collect_target_descriptors<'a>(
    manifest: &'a Manifest,
    orphans: &[&'a BaselineRecord],
    snapshot: &'a LoadedSnapshot,
) -> Result<Vec<TargetDescriptor<'a>>, PlanError> {
    let mut paths: Vec<&'a RelPath> = manifest.files().iter().map(|file| &file.rel_path).collect();
    for orphan in orphans {
        if orphan.domain.is_whole_file() {
            paths.push(&orphan.rel_path);
        }
    }

    let mut descriptors = Vec::with_capacity(paths.len());
    for rel_path in paths {
        descriptors.push(build_target_descriptor(
            rel_path,
            manifest.backup_suffix(),
            snapshot,
        )?);
    }
    Ok(descriptors)
}

fn build_target_descriptor<'a>(
    rel_path: &'a RelPath,
    backup_suffix: &BackupSuffix,
    snapshot: &'a LoadedSnapshot,
) -> Result<TargetDescriptor<'a>, PlanError> {
    let location = snapshot.target_locations.get(rel_path).ok_or_else(|| {
        PlanError::MissingSnapshotData(format!(
            "missing resolved target location for `{}`",
            rel_path.as_str()
        ))
    })?;
    let raw_backup_rel = parse_backup_rel(rel_path, backup_suffix)?;
    let resolved_backup_rel = parse_backup_rel(&location.resolved_rel, backup_suffix)?;
    let physical_backup = location.physical.with_backup_suffix(backup_suffix);
    Ok(TargetDescriptor {
        rel_path,
        location,
        raw_backup_rel,
        resolved_backup_rel,
        physical_backup,
    })
}

fn parse_backup_rel(
    rel_path: &RelPath,
    backup_suffix: &BackupSuffix,
) -> Result<RelPath, PlanError> {
    let combined = backup_suffix.appended_to_rel_path(rel_path);
    RelPath::parse(&combined).map_err(|error| {
        PlanError::Collision(format!("invalid derived backup path `{combined}`: {error}"))
    })
}

fn validate_state_dir_overlaps(
    descriptors: &[TargetDescriptor<'_>],
    state_dir_under_home: Option<&RelPath>,
) -> Result<(), PlanError> {
    let Some(state_rel) = state_dir_under_home else {
        return Ok(());
    };
    for descriptor in descriptors {
        if descriptor.rel_path.overlaps(state_rel)
            || descriptor.location.resolved_rel.overlaps(state_rel)
            || descriptor.raw_backup_rel.overlaps(state_rel)
            || descriptor.resolved_backup_rel.overlaps(state_rel)
        {
            return Err(PlanError::Collision(format!(
                "managed target `{}` or its backup overlaps `<stateDir>` (`{}`)",
                descriptor.rel_path.as_str(),
                state_rel.as_str()
            )));
        }
    }
    Ok(())
}

fn validate_target_and_backup_collisions(
    descriptors: &[TargetDescriptor<'_>],
) -> Result<(), PlanError> {
    for (index_a, first) in descriptors.iter().enumerate() {
        for (index_b, second) in descriptors.iter().enumerate() {
            if index_a < index_b
                && (first.rel_path.overlaps(second.rel_path)
                    || first
                        .location
                        .resolved_rel
                        .overlaps(&second.location.resolved_rel)
                    || first.location.physical == second.location.physical)
            {
                return Err(PlanError::Collision(format!(
                    "managed targets `{}` and `{}` resolve to colliding paths on disk",
                    first.rel_path.as_str(),
                    second.rel_path.as_str()
                )));
            }
            if index_a != index_b
                && (first.raw_backup_rel.overlaps(second.rel_path)
                    || first
                        .resolved_backup_rel
                        .overlaps(&second.location.resolved_rel)
                    || first.physical_backup == second.location.physical)
            {
                return Err(PlanError::Collision(format!(
                    "backup path `{}` for `{}` collides with managed target `{}`",
                    first.raw_backup_rel.as_str(),
                    first.rel_path.as_str(),
                    second.rel_path.as_str()
                )));
            }
        }
    }
    Ok(())
}

fn validate_targeted_reset_state_key_collisions(
    manifest: &Manifest,
    command: &PlanCommand,
    snapshot: &LoadedSnapshot,
) -> Result<(), PlanError> {
    let PlanCommand::Reset {
        scope: ResetScope::Targets(selected),
        ..
    } = command
    else {
        return Ok(());
    };

    let unselected_keys: BTreeMap<String, &RelPath> = snapshot
        .baselines
        .values()
        .filter(|record| !selected.contains(&record.rel_path))
        .map(|record| (record.state_key.lowercase_key(), &record.rel_path))
        .collect();

    for file in manifest.files() {
        if !selected.contains(&file.rel_path) {
            continue;
        }
        if let Some(&owner_rel) = unselected_keys.get(&file.state_key.lowercase_key())
            && owner_rel != &file.rel_path
        {
            return Err(PlanError::Collision(format!(
                "targeted reset of `{}` with stateKey `{}` would overwrite unselected baseline for `{}`",
                file.rel_path.as_str(),
                file.state_key.as_str(),
                owner_rel.as_str()
            )));
        }
    }
    Ok(())
}

/// Parsed live document alongside its guarded optic projection, or a parse/alias drift failure.
pub(super) enum LiveProjection {
    Ready {
        tree: Val,
        projection: Val,
    },
    Drift {
        detail: DriftDetail,
        tree: Option<Val>,
    },
}

/// Parses raw target UTF-8 bytes and projects the guarded subset using `references`.
pub(super) fn parse_and_project_live(
    format: ConfigFormat,
    bytes: &[u8],
    optic: &OwnershipOptic,
    references: &[&Val],
) -> LiveProjection {
    let Ok(live_text) = std::str::from_utf8(bytes) else {
        return LiveProjection::Drift {
            detail: DriftDetail::ParseError("live file is not valid UTF-8".to_owned()),
            tree: None,
        };
    };
    let live_tree = match codec::parse(format, live_text) {
        Ok(tree) => tree,
        Err(error) => {
            return LiveProjection::Drift {
                detail: DriftDetail::ParseError(error.to_string()),
                tree: None,
            };
        }
    };
    match optic.get_with_references(&live_tree, references) {
        Ok(projection) => LiveProjection::Ready {
            tree: live_tree,
            projection,
        },
        Err(alias_conflict) => LiveProjection::Drift {
            detail: DriftDetail::AmbiguousAlias(alias_conflict),
            tree: Some(live_tree),
        },
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::domain::{
        AliasMode, ConfigFormat, DesiredSourcePath, FileMode, GuardedPath, InspectedTarget,
        ManifestFile, StateKey, TargetDomain, Val,
    };
    use crate::plan::model::NonEmptyRelPaths;

    #[test]
    fn physical_symlink_target_and_backup_collisions_fail_preflight() {
        let manifest = two_file_manifest("dir/a.json", "k1", "alias/a.json", "k2");
        let shared = PhysicalTargetKey {
            anchor_dev: 9,
            anchor_ino: 42,
            tail: "a.json".to_owned(),
        };
        let mut snapshot = empty_snapshot(None);
        snapshot.target_locations.insert(
            RelPath::parse("dir/a.json").unwrap(),
            ResolvedTargetLocation {
                physical: shared.clone(),
                resolved_rel: RelPath::parse("dir/a.json").unwrap(),
            },
        );
        snapshot.target_locations.insert(
            RelPath::parse("alias/a.json").unwrap(),
            ResolvedTargetLocation {
                physical: shared.clone(),
                resolved_rel: RelPath::parse("dir/a.json").unwrap(),
            },
        );

        let target_collision = partition_and_validate_batch(&manifest, &apply_request(), &snapshot)
            .unwrap_err()
            .to_string();
        let backup_manifest =
            two_file_manifest("dir/a.json", "k1", "alias/a.json.cohabity-old", "k2");
        snapshot
            .target_locations
            .remove(&RelPath::parse("alias/a.json").unwrap());
        snapshot.target_locations.insert(
            RelPath::parse("alias/a.json.cohabity-old").unwrap(),
            ResolvedTargetLocation {
                physical: shared.with_backup_suffix(&BackupSuffix::default()),
                resolved_rel: RelPath::parse("dir/a.json.cohabity-old").unwrap(),
            },
        );
        let backup_collision =
            partition_and_validate_batch(&backup_manifest, &apply_request(), &snapshot)
                .unwrap_err()
                .to_string();

        assert!(target_collision.contains("colliding"));
        assert!(backup_collision.contains("collides"));
    }

    #[test]
    fn under_home_state_dir_overlap_via_symlinked_resolved_path_is_rejected() {
        let manifest = two_file_manifest("cfg.json", "k1", "ok.json", "k2");
        let mut snapshot = empty_snapshot(Some(RelPath::parse(".local/state/cohabity").unwrap()));
        snapshot.target_locations.insert(
            RelPath::parse("cfg.json").unwrap(),
            ResolvedTargetLocation {
                physical: PhysicalTargetKey {
                    anchor_dev: 1,
                    anchor_ino: 5,
                    tail: "app.json".to_owned(),
                },
                resolved_rel: RelPath::parse(".local/state/cohabity/app.json").unwrap(),
            },
        );
        snapshot.target_locations.insert(
            RelPath::parse("ok.json").unwrap(),
            ResolvedTargetLocation {
                physical: PhysicalTargetKey {
                    anchor_dev: 1,
                    anchor_ino: 1,
                    tail: "ok.json".to_owned(),
                },
                resolved_rel: RelPath::parse("ok.json").unwrap(),
            },
        );

        let overlap_error = partition_and_validate_batch(&manifest, &apply_request(), &snapshot)
            .unwrap_err()
            .to_string();
        assert!(overlap_error.contains("<stateDir>"));
    }

    #[test]
    fn targeted_reset_rejects_state_key_collision_with_unselected_baseline() {
        let manifest = two_file_manifest("a.json", "shared", "b.json", "other");
        let mut snapshot = snapshot_with_locations(&["a.json", "b.json", "retired.json"]);
        snapshot.baselines.insert(
            StateKey::parse("shared").unwrap(),
            BaselineRecord {
                rel_path: RelPath::parse("retired.json").unwrap(),
                state_key: StateKey::parse("shared").unwrap(),
                format: ConfigFormat::Json,
                domain: whole_domain(),
                base_projection: Val::Map(BTreeMap::new()),
            },
        );
        let reset_req = PlanRequest {
            command: PlanCommand::Reset {
                dry_run: false,
                scope: ResetScope::Targets(
                    NonEmptyRelPaths::from_vec(vec![RelPath::parse("a.json").unwrap()]).unwrap(),
                ),
            },
            home_dir: PathBuf::from("/tmp/home"),
            state_dir: PathBuf::from("/tmp/state"),
        };

        let collision_error = partition_and_validate_batch(&manifest, &reset_req, &snapshot)
            .unwrap_err()
            .to_string();
        assert!(collision_error.contains("overwrite unselected baseline"));
    }

    fn apply_request() -> PlanRequest {
        PlanRequest {
            command: PlanCommand::Apply { dry_run: false },
            home_dir: PathBuf::from("/tmp/home"),
            state_dir: PathBuf::from("/tmp/state"),
        }
    }

    fn whole_domain() -> TargetDomain {
        TargetDomain::new(
            vec![GuardedPath::parse("").unwrap()],
            vec![],
            AliasMode::None,
        )
        .unwrap()
    }

    fn two_file_manifest(rel_a: &str, key_a: &str, rel_b: &str, key_b: &str) -> Manifest {
        let entry = |rel: &str, key: &str| ManifestFile {
            rel_path: RelPath::parse(rel).unwrap(),
            state_key: StateKey::parse(key).unwrap(),
            format: ConfigFormat::Json,
            mode: FileMode::from_octal_str("0600").unwrap(),
            create_if_missing: true,
            domain: whole_domain(),
            desired_source_path: DesiredSourcePath::parse("/desired.json").unwrap(),
        };
        Manifest::new(
            None,
            BackupSuffix::default(),
            vec![],
            "cohabity reset".to_owned(),
            vec![entry(rel_a, key_a), entry(rel_b, key_b)],
        )
        .unwrap()
    }

    fn snapshot_with_locations(rel_paths: &[&str]) -> LoadedSnapshot {
        let mut snapshot = empty_snapshot(None);
        for rel in rel_paths {
            let parsed = RelPath::parse(rel).unwrap();
            snapshot.target_locations.insert(
                parsed.clone(),
                ResolvedTargetLocation {
                    physical: PhysicalTargetKey {
                        anchor_dev: 1,
                        anchor_ino: 1,
                        tail: (*rel).to_owned(),
                    },
                    resolved_rel: parsed,
                },
            );
        }
        snapshot
    }

    fn empty_snapshot(state_dir_under_home: Option<RelPath>) -> LoadedSnapshot {
        LoadedSnapshot {
            desired_sources: BTreeMap::new(),
            live_targets: BTreeMap::<RelPath, InspectedTarget>::new(),
            orphan_targets: BTreeMap::new(),
            target_locations: BTreeMap::new(),
            baselines: BTreeMap::new(),
            state_dir_under_home,
        }
    }
}
