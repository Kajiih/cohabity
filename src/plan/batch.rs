//! Cross-target manifest collision checks, reset selector validation, and live projection parsing.

use std::collections::BTreeSet;

use crate::codec;
use crate::domain::{ConfigFormat, Manifest, Val};
use crate::optic::OwnershipOptic;

use super::model::{DriftDetail, PlanCommand, PlanError, ResetScope};

/// Validates manifest-wide target-vs-backup filename collisions before staging writes.
pub(super) fn validate_manifest_collisions(manifest: &Manifest) -> Result<(), PlanError> {
    let files = manifest.files();
    let active_paths: BTreeSet<&str> = files.iter().map(|file| file.rel_path.as_str()).collect();

    for file in files {
        let backup_rel = manifest
            .backup_suffix()
            .appended_to_rel_path(&file.rel_path);
        if active_paths.contains(backup_rel.as_str()) {
            return Err(PlanError::Collision(format!(
                "backup path `{backup_rel}` for `{}` collides with another managed relPath",
                file.rel_path.as_str()
            )));
        }
    }
    Ok(())
}

/// Validates targeted `reset` selectors against active manifest paths before staging writes.
pub(super) fn validate_reset_selectors(
    manifest: &Manifest,
    command: &PlanCommand,
) -> Result<(), PlanError> {
    let PlanCommand::Reset {
        scope: ResetScope::Targets(selected),
        ..
    } = command
    else {
        return Ok(());
    };
    for target in selected.as_slice() {
        if !manifest.files().iter().any(|file| file.rel_path == *target) {
            return Err(PlanError::UnknownResetTarget(format!(
                "unknown reset target `{}` (not present in manifest)",
                target.as_str()
            )));
        }
    }
    Ok(())
}

/// Parsed live document alongside its guarded optic projection, or a parse drift failure.
pub(super) enum LiveProjection {
    Ready { tree: Val, projection: Val },
    Drift(DriftDetail),
}

/// Parses raw target UTF-8 bytes and projects the guarded subset with `optic`.
pub(super) fn parse_and_project_live(
    format: ConfigFormat,
    bytes: &[u8],
    optic: &OwnershipOptic,
) -> LiveProjection {
    let Ok(live_text) = std::str::from_utf8(bytes) else {
        return LiveProjection::Drift(DriftDetail::ParseError(
            "live file is not valid UTF-8".to_owned(),
        ));
    };
    let live_tree = match codec::parse(format, live_text) {
        Ok(tree) => tree,
        Err(error) => return LiveProjection::Drift(DriftDetail::ParseError(error.to_string())),
    };
    let projection = optic.get(&live_tree);
    LiveProjection::Ready {
        tree: live_tree,
        projection,
    }
}
