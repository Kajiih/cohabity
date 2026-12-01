//! Two-phase atomic staging, RAII temp cleanup, `0600` backups, and tight per-target CAS commits.

use std::fs::File;
use std::io::Write as _;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fd::{AsFd, BorrowedFd, OwnedFd};
use rustix::fs::{AtFlags, Mode, OFlags, Stat, fstat, linkat, openat, renameat, unlinkat};

use crate::domain::{BackupWrite, FileToken, TargetOp, TargetToken};

use super::confinement::{
    ConfinedHome, TargetParentHandle, ensure_target_parent, traverse_existing_target_parent,
};
use super::io::{
    DevIno, PRIVATE_FILE_MODE, StoreError, fchmod_fd, fsync_fd, is_regular_stat, is_symlink_stat,
    read_capped_regular_fd_with_stat, read_capped_regular_file, readlink_target_string,
    rustix_mode, sha256_bytes, stat_dev_ino, statat_optional, verify_uid_when_root,
};

pub(super) const COHABITY_TMP_PREFIX: &str = ".cohabity-tmp-";
const MAX_TEMP_EEXIST_RETRIES: usize = 32;
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(1);

/// RAII guard removing an uncommitted `.cohabity-tmp-*` file on early error or drop.
pub(super) struct TempFileGuard {
    dir_fd: Rc<OwnedFd>,
    temp_name: String,
    armed: bool,
}

impl TempFileGuard {
    pub(super) const fn new(dir_fd: Rc<OwnedFd>, temp_name: String) -> Self {
        Self {
            dir_fd,
            temp_name,
            armed: true,
        }
    }

    pub(super) fn temp_name(&self) -> &str {
        &self.temp_name
    }

    pub(super) const fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = unlinkat(self.dir_fd.as_ref(), &self.temp_name, AtFlags::empty());
        }
    }
}

/// Generates a unique collision-free staging filename scoped by PID and atomic sequence number.
#[must_use]
pub(super) fn next_temp_filename(prefix: &str) -> String {
    let seq = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let pid = rustix::process::getpid().as_raw_nonzero();
    format!("{prefix}{pid}-{seq}")
}

/// Stages content bytes at `mode` (`O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC`) with `fchmod` + `fsync`.
pub(super) fn write_staged_temp_file(
    dir_fd: Rc<OwnedFd>,
    bytes: &[u8],
    mode: u32,
    label: &str,
) -> Result<TempFileGuard, StoreError> {
    let staged = open_exclusive_temp_fd(dir_fd.as_fd(), label)?;
    let guard = TempFileGuard::new(dir_fd, staged.temp_name);

    let mut file = File::from(staged.fd);
    file.write_all(bytes).map_err(|error| {
        StoreError::Fatal(format!("cannot write staged bytes for `{label}`: {error}"))
    })?;
    fchmod_fd(file.as_fd(), mode, label)?;
    fsync_fd(file.as_fd(), label)?;

    Ok(guard)
}

struct ExclusiveTempFd {
    temp_name: String,
    fd: OwnedFd,
}

fn open_exclusive_temp_fd(
    dir_fd: BorrowedFd<'_>,
    label: &str,
) -> Result<ExclusiveTempFd, StoreError> {
    open_exclusive_temp_fd_with_namer(dir_fd, label, || next_temp_filename(COHABITY_TMP_PREFIX))
}

fn open_exclusive_temp_fd_with_namer(
    dir_fd: BorrowedFd<'_>,
    label: &str,
    mut next_name: impl FnMut() -> String,
) -> Result<ExclusiveTempFd, StoreError> {
    for _ in 0..MAX_TEMP_EEXIST_RETRIES {
        let temp_name = next_name();
        match openat(
            dir_fd,
            &temp_name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            rustix_mode(PRIVATE_FILE_MODE),
        ) {
            Ok(fd) => return Ok(ExclusiveTempFd { temp_name, fd }),
            Err(rustix::io::Errno::EXIST) => {}
            Err(error) => {
                return Err(StoreError::Fatal(format!(
                    "cannot create staged temp file for `{label}`: {error}"
                )));
            }
        }
    }
    Err(StoreError::Fatal(format!(
        "exhausted {MAX_TEMP_EEXIST_RETRIES} retries allocating staged temp file for `{label}`"
    )))
}

/// Runs read-only CAS preflight, Phase-A temp/backup staging, interrupt check, and Phase-B CAS commits.
pub(super) fn stage_and_commit_target_ops(
    home: &ConfinedHome,
    ops: &[TargetOp],
    forbidden_state_dirs: &[DevIno],
    should_interrupt: &mut dyn FnMut() -> bool,
) -> Result<(), StoreError> {
    if ops.is_empty() {
        return Ok(());
    }

    let staged_ops = stage_all_ops(home, ops, forbidden_state_dirs, should_interrupt)?;
    if should_interrupt() {
        return Err(StoreError::Interrupted);
    }

    for staged in staged_ops {
        commit_staged_op(staged)?;
    }

    Ok(())
}

struct StagedOp<'op> {
    parent: TargetParentHandle,
    label: &'op str,
    kind: StagedKind<'op>,
}

enum StagedKind<'op> {
    Create {
        guard: TempFileGuard,
    },
    RetireSymlink {
        expected_link: &'op str,
        guard: TempFileGuard,
    },
    ReplaceRegular {
        expected: &'op FileToken,
        backup: Option<StagedBackup>,
        guard: TempFileGuard,
    },
    ChmodRegular {
        expected: &'op FileToken,
        mode_bits: u32,
    },
    UnlinkRegular {
        expected: &'op FileToken,
        backup: Option<StagedBackup>,
    },
}

struct StagedBackup {
    leaf_name: String,
    guard: TempFileGuard,
}

fn stage_all_ops<'op>(
    home: &ConfinedHome,
    ops: &'op [TargetOp],
    forbidden_state_dirs: &[DevIno],
    should_interrupt: &mut dyn FnMut() -> bool,
) -> Result<Vec<StagedOp<'op>>, StoreError> {
    let preflight = preflight_target_ops(home, ops, forbidden_state_dirs, should_interrupt)?;
    let mut staged_ops = Vec::with_capacity(preflight.len());
    for entry in preflight {
        if should_interrupt() {
            return Err(StoreError::Interrupted);
        }
        let (op, parent) = match entry {
            PreflightParent::ExistingParent { op, parent } => (op, parent),
            PreflightParent::MissingParent { op, new_dir_mode } => {
                let created = ensure_target_parent(home, op.rel_path(), new_dir_mode)?;
                verify_not_in_state_dir(&created, op.rel_path().as_str(), forbidden_state_dirs)?;
                verify_target_token_in_dir(
                    created.dir_fd.as_fd(),
                    &created.leaf_name,
                    &TargetToken::Missing,
                    op.rel_path().as_str(),
                )?;
                (op, created)
            }
        };
        staged_ops.push(stage_single_op(parent, op)?);
    }
    Ok(staged_ops)
}

enum PreflightParent<'op> {
    MissingParent {
        op: &'op TargetOp,
        new_dir_mode: u32,
    },
    ExistingParent {
        op: &'op TargetOp,
        parent: TargetParentHandle,
    },
}

fn preflight_target_ops<'op>(
    home: &ConfinedHome,
    ops: &'op [TargetOp],
    forbidden_state_dirs: &[DevIno],
    should_interrupt: &mut dyn FnMut() -> bool,
) -> Result<Vec<PreflightParent<'op>>, StoreError> {
    let mut preflight = Vec::with_capacity(ops.len());
    for op in ops {
        if should_interrupt() {
            return Err(StoreError::Interrupted);
        }
        let label = op.rel_path().as_str();
        let entry = match op {
            TargetOp::Create { rel_path, mode, .. } => {
                if let Some(parent) = traverse_existing_target_parent(home, rel_path)? {
                    verify_not_in_state_dir(&parent, label, forbidden_state_dirs)?;
                    verify_target_token_in_dir(
                        parent.dir_fd.as_fd(),
                        &parent.leaf_name,
                        &TargetToken::Missing,
                        label,
                    )?;
                    PreflightParent::ExistingParent { op, parent }
                } else {
                    PreflightParent::MissingParent {
                        op,
                        new_dir_mode: mode.parent_dir_mode(),
                    }
                }
            }
            TargetOp::RetireSymlink { rel_path, .. }
            | TargetOp::ReplaceRegular { rel_path, .. }
            | TargetOp::ChmodRegular { rel_path, .. }
            | TargetOp::UnlinkRegular { rel_path, .. } => {
                let parent = traverse_existing_target_parent(home, rel_path)?.ok_or_else(|| {
                    StoreError::Fatal(format!(
                        "concurrent modification removed parent directory of `{label}`"
                    ))
                })?;
                verify_not_in_state_dir(&parent, label, forbidden_state_dirs)?;
                verify_target_token_in_dir(
                    parent.dir_fd.as_fd(),
                    &parent.leaf_name,
                    &op.precondition(),
                    label,
                )?;
                if let TargetOp::ReplaceRegular {
                    backup: Some(backup_write),
                    ..
                }
                | TargetOp::UnlinkRegular {
                    backup: Some(backup_write),
                    ..
                } = op
                {
                    let backup_leaf = backup_write.suffix.backup_leaf(&parent.leaf_name);
                    ensure_safe_backup_slot(parent.dir_fd.as_fd(), &backup_leaf, label)?;
                }
                PreflightParent::ExistingParent { op, parent }
            }
        };
        preflight.push(entry);
    }
    Ok(preflight)
}

fn verify_not_in_state_dir(
    parent: &TargetParentHandle,
    label: &str,
    forbidden_state_dirs: &[DevIno],
) -> Result<(), StoreError> {
    if forbidden_state_dirs.is_empty() {
        return Ok(());
    }
    let parent_stat = fstat(parent.dir_fd.as_ref()).map_err(|error| {
        StoreError::Fatal(format!(
            "cannot fstat parent directory for `{label}`: {error}"
        ))
    })?;
    let parent_dev_ino = stat_dev_ino(&parent_stat);
    if forbidden_state_dirs.contains(&parent_dev_ino) {
        return Err(StoreError::Fatal(format!(
            "target `{label}` parent directory aliases `<stateDir>`"
        )));
    }
    Ok(())
}

fn stage_single_op(parent: TargetParentHandle, op: &TargetOp) -> Result<StagedOp<'_>, StoreError> {
    let label = op.rel_path().as_str();
    let kind = match op {
        TargetOp::Create {
            mode,
            content_bytes,
            ..
        } => {
            let guard = write_staged_temp_file(
                Rc::clone(&parent.dir_fd),
                content_bytes,
                mode.bits(),
                label,
            )?;
            StagedKind::Create { guard }
        }
        TargetOp::RetireSymlink {
            expected_link,
            mode,
            content_bytes,
            ..
        } => {
            let guard = write_staged_temp_file(
                Rc::clone(&parent.dir_fd),
                content_bytes,
                mode.bits(),
                label,
            )?;
            StagedKind::RetireSymlink {
                expected_link,
                guard,
            }
        }
        TargetOp::ReplaceRegular {
            expected,
            backup,
            mode,
            content_bytes,
            ..
        } => {
            let staged_backup = stage_optional_backup(
                Rc::clone(&parent.dir_fd),
                &parent.leaf_name,
                backup.as_ref(),
                label,
            )?;
            let guard = write_staged_temp_file(
                Rc::clone(&parent.dir_fd),
                content_bytes,
                mode.bits(),
                label,
            )?;
            StagedKind::ReplaceRegular {
                expected,
                backup: staged_backup,
                guard,
            }
        }
        TargetOp::ChmodRegular { expected, mode, .. } => StagedKind::ChmodRegular {
            expected,
            mode_bits: mode.bits(),
        },
        TargetOp::UnlinkRegular {
            expected, backup, ..
        } => {
            let staged_backup = stage_optional_backup(
                Rc::clone(&parent.dir_fd),
                &parent.leaf_name,
                backup.as_ref(),
                label,
            )?;
            StagedKind::UnlinkRegular {
                expected,
                backup: staged_backup,
            }
        }
    };

    Ok(StagedOp {
        parent,
        label,
        kind,
    })
}

fn stage_optional_backup(
    dir_fd: Rc<OwnedFd>,
    target_leaf: &str,
    backup: Option<&BackupWrite>,
    label: &str,
) -> Result<Option<StagedBackup>, StoreError> {
    let Some(backup_write) = backup else {
        return Ok(None);
    };
    let leaf_name = backup_write.suffix.backup_leaf(target_leaf);
    ensure_safe_backup_slot(dir_fd.as_fd(), &leaf_name, label)?;
    let guard = write_staged_temp_file(
        dir_fd,
        &backup_write.content_bytes,
        PRIVATE_FILE_MODE,
        &leaf_name,
    )?;
    Ok(Some(StagedBackup { leaf_name, guard }))
}

fn commit_staged_op(staged: StagedOp<'_>) -> Result<(), StoreError> {
    let StagedOp {
        parent,
        label,
        kind,
    } = staged;
    match kind {
        StagedKind::Create { guard } => commit_create(&parent, label, guard),
        StagedKind::RetireSymlink {
            expected_link,
            guard,
        } => commit_retire_symlink(&parent, label, expected_link, guard),
        StagedKind::ReplaceRegular {
            expected,
            backup,
            guard,
        } => commit_replace_regular(&parent, label, expected, backup, guard),
        StagedKind::ChmodRegular {
            expected,
            mode_bits,
        } => commit_chmod_regular(
            parent.dir_fd.as_fd(),
            &parent.leaf_name,
            expected,
            mode_bits,
            label,
        ),
        StagedKind::UnlinkRegular { expected, backup } => {
            commit_unlink_regular(&parent, label, expected, backup)
        }
    }
}

fn commit_create(
    parent: &TargetParentHandle,
    label: &str,
    mut guard: TempFileGuard,
) -> Result<(), StoreError> {
    verify_target_token_in_dir(
        parent.dir_fd.as_fd(),
        &parent.leaf_name,
        &TargetToken::Missing,
        label,
    )?;
    linkat(
        parent.dir_fd.as_ref(),
        guard.temp_name(),
        parent.dir_fd.as_ref(),
        &parent.leaf_name,
        AtFlags::empty(),
    )
    .map_err(|error| {
        StoreError::Fatal(format!(
            "concurrent creation conflict while creating `{label}`: {error}"
        ))
    })?;
    unlinkat(parent.dir_fd.as_ref(), guard.temp_name(), AtFlags::empty()).map_err(|error| {
        StoreError::Fatal(format!(
            "cannot remove staged link temp for `{label}`: {error}"
        ))
    })?;
    guard.disarm();
    fsync_fd(parent.dir_fd.as_fd(), label)
}

fn commit_retire_symlink(
    parent: &TargetParentHandle,
    label: &str,
    expected_link: &str,
    mut guard: TempFileGuard,
) -> Result<(), StoreError> {
    let expected = TargetToken::Symlink {
        link_target: expected_link.to_owned(),
    };
    verify_target_token_in_dir(parent.dir_fd.as_fd(), &parent.leaf_name, &expected, label)?;
    renameat(
        parent.dir_fd.as_ref(),
        guard.temp_name(),
        parent.dir_fd.as_ref(),
        &parent.leaf_name,
    )
    .map_err(|error| StoreError::Fatal(format!("cannot retire symlink `{label}`: {error}")))?;
    guard.disarm();
    fsync_fd(parent.dir_fd.as_fd(), label)
}

fn commit_replace_regular(
    parent: &TargetParentHandle,
    label: &str,
    expected: &FileToken,
    backup: Option<StagedBackup>,
    mut guard: TempFileGuard,
) -> Result<(), StoreError> {
    let expected_token = TargetToken::Regular(expected.clone());
    if let Some(staged_backup) = backup {
        commit_optional_backup(
            parent.dir_fd.as_fd(),
            &parent.leaf_name,
            &expected_token,
            staged_backup,
            label,
        )?;
    }

    verify_target_token_in_dir(
        parent.dir_fd.as_fd(),
        &parent.leaf_name,
        &expected_token,
        label,
    )?;
    renameat(
        parent.dir_fd.as_ref(),
        guard.temp_name(),
        parent.dir_fd.as_ref(),
        &parent.leaf_name,
    )
    .map_err(|error| StoreError::Fatal(format!("cannot atomically replace `{label}`: {error}")))?;
    guard.disarm();
    fsync_fd(parent.dir_fd.as_fd(), label)
}

fn commit_unlink_regular(
    parent: &TargetParentHandle,
    label: &str,
    expected: &FileToken,
    backup: Option<StagedBackup>,
) -> Result<(), StoreError> {
    let expected_token = TargetToken::Regular(expected.clone());
    if let Some(staged_backup) = backup {
        commit_optional_backup(
            parent.dir_fd.as_fd(),
            &parent.leaf_name,
            &expected_token,
            staged_backup,
            label,
        )?;
    }

    verify_target_token_in_dir(
        parent.dir_fd.as_fd(),
        &parent.leaf_name,
        &expected_token,
        label,
    )?;
    unlinkat(parent.dir_fd.as_ref(), &parent.leaf_name, AtFlags::empty())
        .map_err(|error| StoreError::Fatal(format!("cannot remove `{label}`: {error}")))?;
    fsync_fd(parent.dir_fd.as_fd(), label)
}

fn commit_optional_backup(
    dir_fd: BorrowedFd<'_>,
    leaf_name: &str,
    expected_token: &TargetToken,
    mut staged_backup: StagedBackup,
    label: &str,
) -> Result<(), StoreError> {
    ensure_safe_backup_slot(dir_fd, &staged_backup.leaf_name, label)?;
    verify_target_token_in_dir(dir_fd, leaf_name, expected_token, label)?;
    renameat(
        dir_fd,
        staged_backup.guard.temp_name(),
        dir_fd,
        &staged_backup.leaf_name,
    )
    .map_err(|error| {
        StoreError::Fatal(format!(
            "cannot write backup `{}`: {error}",
            staged_backup.leaf_name
        ))
    })?;
    staged_backup.guard.disarm();
    fsync_fd(dir_fd, &staged_backup.leaf_name)
}

fn ensure_safe_backup_slot(
    dir_fd: BorrowedFd<'_>,
    backup_leaf: &str,
    target_label: &str,
) -> Result<(), StoreError> {
    if let Some(stat) = statat_optional(dir_fd, backup_leaf, backup_leaf)? {
        if is_symlink_stat(&stat) || !is_regular_stat(&stat) {
            return Err(StoreError::Fatal(format!(
                "refusing to overwrite non-regular or symlinked backup `{backup_leaf}` for `{target_label}`"
            )));
        }
        verify_uid_when_root(stat.st_uid, &format!("backup file `{backup_leaf}`"))?;
    }
    Ok(())
}

fn commit_chmod_regular(
    dir_fd: BorrowedFd<'_>,
    leaf: &str,
    expected: &FileToken,
    mode_bits: u32,
    label: &str,
) -> Result<(), StoreError> {
    let Some(path_stat) = statat_optional(dir_fd, leaf, label)? else {
        return Err(StoreError::Fatal(format!(
            "concurrent modification removed `{label}` before chmod"
        )));
    };
    if is_symlink_stat(&path_stat) || !is_regular_stat(&path_stat) {
        return Err(StoreError::Fatal(format!(
            "concurrent replacement changed `{label}` to non-regular file"
        )));
    }
    verify_uid_when_root(path_stat.st_uid, label)?;

    let file_fd = openat(
        dir_fd,
        leaf,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| StoreError::Fatal(format!("cannot reopen `{label}` for chmod: {error}")))?;
    let open_stat = fstat(&file_fd)
        .map_err(|error| StoreError::Fatal(format!("cannot fstat `{label}` for chmod: {error}")))?;
    if !is_regular_stat(&open_stat) || stat_dev_ino(&open_stat) != stat_dev_ino(&path_stat) {
        return Err(StoreError::Fatal(format!(
            "concurrent modification swapped `{label}` during chmod"
        )));
    }
    verify_uid_when_root(open_stat.st_uid, label)?;

    let mut file = File::from(file_fd);
    verify_open_file_matches_token(&mut file, &open_stat, expected, label)?;
    fchmod_fd(file.as_fd(), mode_bits, label)?;
    fsync_fd(file.as_fd(), label)
}

fn verify_target_token_in_dir(
    dir_fd: BorrowedFd<'_>,
    leaf: &str,
    expected: &TargetToken,
    label: &str,
) -> Result<(), StoreError> {
    let maybe_stat = statat_optional(dir_fd, leaf, label)?;
    match expected {
        TargetToken::Missing => {
            if maybe_stat.is_some() {
                return Err(StoreError::Fatal(format!(
                    "concurrent modification created `{label}` before commit"
                )));
            }
            Ok(())
        }
        TargetToken::Symlink { link_target } => {
            let Some(stat) = maybe_stat else {
                return Err(StoreError::Fatal(format!(
                    "concurrent modification removed symlink `{label}` before commit"
                )));
            };
            if !is_symlink_stat(&stat) {
                return Err(StoreError::Fatal(format!(
                    "concurrent modification replaced symlink `{label}` before commit"
                )));
            }
            verify_uid_when_root(stat.st_uid, label)?;
            let current_target = readlink_target_string(dir_fd, leaf, label)?;
            if current_target != *link_target {
                return Err(StoreError::Fatal(format!(
                    "concurrent modification retargeted symlink `{label}` before commit"
                )));
            }
            Ok(())
        }
        TargetToken::Regular(expected_token) => {
            let Some(stat) = maybe_stat else {
                return Err(StoreError::Fatal(format!(
                    "concurrent modification removed `{label}` before commit"
                )));
            };
            if is_symlink_stat(&stat) || !is_regular_stat(&stat) {
                return Err(StoreError::Fatal(format!(
                    "concurrent modification replaced `{label}` with non-regular entry"
                )));
            }
            verify_uid_when_root(stat.st_uid, label)?;
            let file_fd = openat(
                dir_fd,
                leaf,
                OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|error| {
                StoreError::Fatal(format!("cannot reopen `{label}` for CAS: {error}"))
            })?;
            let open_stat = fstat(&file_fd)
                .map_err(|error| StoreError::Fatal(format!("cannot fstat `{label}`: {error}")))?;
            verify_regular_fd_matches_token(file_fd, &open_stat, expected_token, label)
        }
    }
}

fn verify_regular_fd_matches_token(
    owned_fd: OwnedFd,
    open_stat: &Stat,
    expected: &FileToken,
    label: &str,
) -> Result<(), StoreError> {
    verify_stat_matches_token(open_stat, expected, label)?;
    let current_bytes = read_capped_regular_fd_with_stat(owned_fd, open_stat, label)?;
    verify_digest_matches_token(&current_bytes, expected, label)
}

fn verify_open_file_matches_token(
    file: &mut File,
    open_stat: &Stat,
    expected: &FileToken,
    label: &str,
) -> Result<(), StoreError> {
    verify_stat_matches_token(open_stat, expected, label)?;
    let current_bytes = read_capped_regular_file(file, open_stat, label)?;
    verify_digest_matches_token(&current_bytes, expected, label)
}

fn verify_stat_matches_token(
    open_stat: &Stat,
    expected: &FileToken,
    label: &str,
) -> Result<(), StoreError> {
    if !is_regular_stat(open_stat) {
        return Err(StoreError::Fatal(format!(
            "`{label}` changed to non-regular entry before commit"
        )));
    }
    verify_uid_when_root(open_stat.st_uid, label)?;
    let DevIno { dev, ino } = stat_dev_ino(open_stat);
    if dev != expected.dev || ino != expected.ino {
        return Err(StoreError::Fatal(format!(
            "concurrent modification changed identity of `{label}` before commit"
        )));
    }
    Ok(())
}

fn verify_digest_matches_token(
    current_bytes: &[u8],
    expected: &FileToken,
    label: &str,
) -> Result<(), StoreError> {
    let current_hash = sha256_bytes(current_bytes);
    if current_hash != expected.sha256 {
        return Err(StoreError::Fatal(format!(
            "concurrent modification changed content of `{label}` before commit"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::AtomicUsize;

    use tempfile::tempdir;

    use super::*;
    use crate::domain::{BackupSuffix, FileMode, InspectedTarget, RelPath};
    use crate::store::confinement::{inspect_target_in_home, verify_home_dir};

    struct TestHome {
        _temp: tempfile::TempDir,
        home_dir: PathBuf,
        confined: ConfinedHome,
    }

    #[test]
    fn phase_a_failure_on_second_op_leaves_first_target_uncreated_and_cleans_temps() {
        let env = setup_home();
        fs::write(env.home_dir.join("second.json"), "{\"old\":1}\n").unwrap();
        symlink(
            env.home_dir.join("nowhere"),
            env.home_dir.join("second.json.cohabity-old"),
        )
        .unwrap();

        let second_token =
            inspect_regular_token(&env.confined, &RelPath::parse("second.json").unwrap());
        let ops = vec![
            TargetOp::Create {
                rel_path: RelPath::parse("missing_dir/first.json").unwrap(),
                mode: FileMode::from_u32(0o600).unwrap(),
                content_bytes: b"{}\n".to_vec(),
            },
            TargetOp::ReplaceRegular {
                rel_path: RelPath::parse("second.json").unwrap(),
                expected: second_token,
                backup: Some(BackupWrite {
                    suffix: BackupSuffix::default(),
                    content_bytes: b"{\"old\":1}\n".to_vec(),
                }),
                mode: FileMode::from_u32(0o600).unwrap(),
                content_bytes: b"{\"new\":2}\n".to_vec(),
            },
        ];

        assert!(stage_and_commit_target_ops(&env.confined, &ops, &[], &mut || false).is_err());
        assert!(!env.home_dir.join("missing_dir").exists());
        assert!(!has_temp_leftovers(&env.home_dir));
    }

    #[test]
    fn mid_write_external_edit_triggers_cas_failure_without_clobber() {
        let env = setup_home();
        let target_path = env.home_dir.join("cfg.json");
        fs::write(&target_path, "{\"v\":1}\n").unwrap();

        let rel = RelPath::parse("cfg.json").unwrap();
        let stale_token = inspect_regular_token(&env.confined, &rel);
        fs::write(&target_path, "{\"v\":\"external\"}\n").unwrap();

        let ops = vec![TargetOp::ReplaceRegular {
            rel_path: rel,
            expected: stale_token,
            backup: None,
            mode: FileMode::from_u32(0o600).unwrap(),
            content_bytes: b"{\"v\":2}\n".to_vec(),
        }];

        assert!(stage_and_commit_target_ops(&env.confined, &ops, &[], &mut || false).is_err());
        assert_eq!(
            fs::read_to_string(&target_path).unwrap(),
            "{\"v\":\"external\"}\n"
        );
    }

    #[test]
    fn replace_with_backup_writes_0600_backup_and_chmod_updates_mode_via_cas() {
        let env = setup_home();
        let replaced_path = env.home_dir.join("a.json");
        let chmod_path = env.home_dir.join("b.json");
        fs::write(&replaced_path, "raw-drift").unwrap();
        fs::write(&chmod_path, "{}\n").unwrap();
        fs::set_permissions(&chmod_path, fs::Permissions::from_mode(0o644)).unwrap();

        let token_a = inspect_regular_token(&env.confined, &RelPath::parse("a.json").unwrap());
        let token_b = inspect_regular_token(&env.confined, &RelPath::parse("b.json").unwrap());
        let ops = vec![
            TargetOp::ReplaceRegular {
                rel_path: RelPath::parse("a.json").unwrap(),
                expected: token_a,
                backup: Some(BackupWrite {
                    suffix: BackupSuffix::default(),
                    content_bytes: b"raw-drift".to_vec(),
                }),
                mode: FileMode::from_u32(0o644).unwrap(),
                content_bytes: b"{\"clean\":true}\n".to_vec(),
            },
            TargetOp::ChmodRegular {
                rel_path: RelPath::parse("b.json").unwrap(),
                expected: token_b,
                mode: FileMode::from_u32(0o600).unwrap(),
            },
        ];

        stage_and_commit_target_ops(&env.confined, &ops, &[], &mut || false).unwrap();
        assert_eq!(
            fs::read_to_string(env.home_dir.join("a.json.cohabity-old")).unwrap(),
            "raw-drift"
        );
        assert_eq!(
            fs::metadata(env.home_dir.join("a.json.cohabity-old"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(&chmod_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_ne!(fs::metadata(&chmod_path).unwrap().ino(), 0);
    }

    #[test]
    fn chmod_rejects_stale_content_token_via_cas() {
        let env = setup_home();
        let target_path = env.home_dir.join("b.json");
        fs::write(&target_path, "{\"v\":1}\n").unwrap();
        fs::set_permissions(&target_path, fs::Permissions::from_mode(0o644)).unwrap();

        let rel = RelPath::parse("b.json").unwrap();
        let stale_token = inspect_regular_token(&env.confined, &rel);
        fs::write(&target_path, "{\"v\":2}\n").unwrap();

        let ops = vec![TargetOp::ChmodRegular {
            rel_path: rel,
            expected: stale_token,
            mode: FileMode::from_u32(0o600).unwrap(),
        }];

        let outcome = stage_and_commit_target_ops(&env.confined, &ops, &[], &mut || false);
        assert!(matches!(outcome, Err(StoreError::Fatal(_))));
        assert_eq!(
            fs::metadata(&target_path).unwrap().permissions().mode() & 0o777,
            0o644
        );
    }

    #[test]
    fn interrupt_before_phase_b_aborts_with_zero_writes_and_zero_temp_leftovers() {
        let env = setup_home();
        let ops = vec![TargetOp::Create {
            rel_path: RelPath::parse("created.json").unwrap(),
            mode: FileMode::from_u32(0o600).unwrap(),
            content_bytes: b"{}\n".to_vec(),
        }];

        let polls = AtomicUsize::new(0);
        let result = stage_and_commit_target_ops(&env.confined, &ops, &[], &mut || {
            polls.fetch_add(1, Ordering::Relaxed) >= 1
        });
        assert_eq!(result, Err(StoreError::Interrupted));
        assert!(!env.home_dir.join("created.json").exists());
        assert!(!has_temp_leftovers(&env.home_dir));
    }

    #[test]
    fn deleted_parent_cas_failure_does_not_recreate_parent_directories() {
        let env = setup_home();
        let sub_dir = env.home_dir.join("sub");
        let target_path = sub_dir.join("cfg.json");
        fs::create_dir(&sub_dir).unwrap();
        fs::write(&target_path, "{}\n").unwrap();
        let token = inspect_regular_token(&env.confined, &RelPath::parse("sub/cfg.json").unwrap());
        fs::remove_dir_all(&sub_dir).unwrap();

        let ops = vec![TargetOp::ReplaceRegular {
            rel_path: RelPath::parse("sub/cfg.json").unwrap(),
            expected: token,
            backup: None,
            mode: FileMode::from_u32(0o600).unwrap(),
            content_bytes: b"{\"v\":2}\n".to_vec(),
        }];

        assert!(stage_and_commit_target_ops(&env.confined, &ops, &[], &mut || false).is_err());
        assert!(!sub_dir.exists());
    }

    #[test]
    fn open_exclusive_temp_fd_retries_eexist_and_exhausts_at_cap() {
        let env = setup_home();
        let colliding = "colliding-temp";
        fs::write(env.home_dir.join(colliding), "taken").unwrap();
        let parent =
            traverse_existing_target_parent(&env.confined, &RelPath::parse("target.json").unwrap())
                .unwrap()
                .unwrap();

        let mut attempt = 0usize;
        let recovered = open_exclusive_temp_fd_with_namer(parent.dir_fd.as_fd(), "test", || {
            attempt += 1;
            if attempt <= 2 {
                colliding.to_owned()
            } else {
                "recovered-temp".to_owned()
            }
        })
        .unwrap();
        let exhausted = open_exclusive_temp_fd_with_namer(parent.dir_fd.as_fd(), "test", || {
            colliding.to_owned()
        });

        assert_eq!(recovered.temp_name, "recovered-temp");
        assert!(exhausted.is_err());
    }

    #[test]
    fn sticky_bit_on_target_triggers_raw_mode_mismatch_and_repairs_via_chmod() {
        let env = setup_home();
        let target_path = env.home_dir.join("sticky.json");
        fs::write(&target_path, "{}\n").unwrap();
        fs::set_permissions(&target_path, fs::Permissions::from_mode(0o1600)).unwrap();

        let rel = RelPath::parse("sticky.json").unwrap();
        let InspectedTarget::Regular {
            raw_mode, token, ..
        } = inspect_target_in_home(&env.confined, &rel, &[])
            .unwrap()
            .target
        else {
            panic!("expected regular target");
        };
        let ops = vec![TargetOp::ChmodRegular {
            rel_path: rel,
            expected: token,
            mode: FileMode::from_u32(0o600).unwrap(),
        }];

        stage_and_commit_target_ops(&env.confined, &ops, &[], &mut || false).unwrap();
        assert_eq!(raw_mode, 0o1600);
        assert_eq!(
            fs::metadata(&target_path).unwrap().permissions().mode() & 0o7777,
            0o600
        );
    }

    #[test]
    fn unlink_regular_supports_clean_removal_and_zero_byte_0600_backup() {
        let env = setup_home();
        let clean_path = env.home_dir.join("clean.json");
        let empty_path = env.home_dir.join("empty.json");
        fs::write(&clean_path, "{}\n").unwrap();
        fs::write(&empty_path, b"").unwrap();

        let clean_rel = RelPath::parse("clean.json").unwrap();
        let empty_rel = RelPath::parse("empty.json").unwrap();
        let ops = vec![
            TargetOp::UnlinkRegular {
                rel_path: clean_rel.clone(),
                expected: inspect_regular_token(&env.confined, &clean_rel),
                backup: None,
            },
            TargetOp::UnlinkRegular {
                rel_path: empty_rel.clone(),
                expected: inspect_regular_token(&env.confined, &empty_rel),
                backup: Some(BackupWrite {
                    suffix: BackupSuffix::default(),
                    content_bytes: Vec::new(),
                }),
            },
        ];

        stage_and_commit_target_ops(&env.confined, &ops, &[], &mut || false).unwrap();
        assert!(!clean_path.exists());
        assert!(!empty_path.exists());
        assert_eq!(
            fs::read(env.home_dir.join("empty.json.cohabity-old")).unwrap(),
            b""
        );
        assert_eq!(
            fs::metadata(env.home_dir.join("empty.json.cohabity-old"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    #[test]
    fn unlink_regular_aborts_cleanly_on_stale_cas_token() {
        let env = setup_home();
        let target_path = env.home_dir.join("orphan.json");
        fs::write(&target_path, "{\"v\":1}\n").unwrap();
        let rel = RelPath::parse("orphan.json").unwrap();
        let stale_token = inspect_regular_token(&env.confined, &rel);
        fs::write(&target_path, "{\"v\":\"edited\"}\n").unwrap();

        let ops = vec![TargetOp::UnlinkRegular {
            rel_path: rel,
            expected: stale_token,
            backup: None,
        }];
        assert!(stage_and_commit_target_ops(&env.confined, &ops, &[], &mut || false).is_err());
        assert!(target_path.exists());
    }
    fn setup_home() -> TestHome {
        let temp = tempdir().unwrap();
        let home_dir = temp.path().join("home");
        fs::create_dir(&home_dir).unwrap();
        let confined = verify_home_dir(&home_dir).unwrap();
        TestHome {
            _temp: temp,
            home_dir,
            confined,
        }
    }

    fn inspect_regular_token(home: &ConfinedHome, rel: &RelPath) -> FileToken {
        match inspect_target_in_home(home, rel, &[]).unwrap().target {
            InspectedTarget::Regular { token, .. } => token,
            _ => panic!("expected regular target"),
        }
    }

    fn has_temp_leftovers(dir: &Path) -> bool {
        fs::read_dir(dir).unwrap().any(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(COHABITY_TMP_PREFIX)
        })
    }
}
