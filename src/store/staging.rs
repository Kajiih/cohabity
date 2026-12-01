//! Atomic staging, RAII temporary-file cleanup, `0600` backups, and tight per-target CAS commits.

use std::fs::File;
use std::io::Write as _;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fd::{AsFd, BorrowedFd, OwnedFd};
use rustix::fs::{AtFlags, Mode, OFlags, Stat, fstat, linkat, openat, renameat, unlinkat};

use crate::domain::{FileToken, TargetOp, TargetToken};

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
    for _ in 0..MAX_TEMP_EEXIST_RETRIES {
        let temp_name = next_temp_filename(COHABITY_TMP_PREFIX);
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

/// Executes read-only CAS/slot preflight, missing `Create` parent creation, tight CAS commits, and `fsync`.
pub(super) fn stage_and_commit_target_ops(
    home: &ConfinedHome,
    ops: &[TargetOp],
    forbidden_state_dirs: &[DevIno],
    should_interrupt: &mut dyn FnMut() -> bool,
) -> Result<(), StoreError> {
    if ops.is_empty() {
        return Ok(());
    }
    if should_interrupt() {
        return Err(StoreError::Interrupted);
    }

    let preflight = preflight_target_ops(home, ops, forbidden_state_dirs, should_interrupt)?;
    let mut resolved = Vec::with_capacity(preflight.len());
    for (op, maybe_parent) in preflight {
        if should_interrupt() {
            return Err(StoreError::Interrupted);
        }
        let parent = if let Some(existing) = maybe_parent {
            existing
        } else {
            let created = ensure_target_parent(home, op.rel_path(), create_dir_mode(op))?;
            verify_not_in_state_dir(&created, op.rel_path().as_str(), forbidden_state_dirs)?;
            verify_target_token_in_dir(
                created.dir_fd.as_fd(),
                &created.leaf_name,
                &TargetToken::Missing,
                op.rel_path().as_str(),
            )?;
            created
        };
        resolved.push((op, parent));
    }

    if should_interrupt() {
        return Err(StoreError::Interrupted);
    }

    for (op, parent) in &resolved {
        commit_single_target_op(parent, op)?;
    }

    Ok(())
}

fn preflight_target_ops<'op>(
    home: &ConfinedHome,
    ops: &'op [TargetOp],
    forbidden_state_dirs: &[DevIno],
    should_interrupt: &mut dyn FnMut() -> bool,
) -> Result<Vec<(&'op TargetOp, Option<TargetParentHandle>)>, StoreError> {
    let mut preflight = Vec::with_capacity(ops.len());
    for op in ops {
        if should_interrupt() {
            return Err(StoreError::Interrupted);
        }
        let label = op.rel_path().as_str();
        let maybe_parent = match op {
            TargetOp::Create { rel_path, .. } => {
                if let Some(parent) = traverse_existing_target_parent(home, rel_path)? {
                    verify_not_in_state_dir(&parent, label, forbidden_state_dirs)?;
                    verify_target_token_in_dir(
                        parent.dir_fd.as_fd(),
                        &parent.leaf_name,
                        &TargetToken::Missing,
                        label,
                    )?;
                    Some(parent)
                } else {
                    None
                }
            }
            TargetOp::RetireSymlink { rel_path, .. }
            | TargetOp::ReplaceRegular { rel_path, .. }
            | TargetOp::ChmodRegular { rel_path, .. } => {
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
                } = op
                {
                    let backup_leaf = backup_write.suffix.backup_leaf(&parent.leaf_name);
                    ensure_safe_backup_slot(parent.dir_fd.as_fd(), &backup_leaf, label)?;
                }
                Some(parent)
            }
        };
        preflight.push((op, maybe_parent));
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

const fn create_dir_mode(op: &TargetOp) -> u32 {
    match op {
        TargetOp::Create { mode, .. }
        | TargetOp::RetireSymlink { mode, .. }
        | TargetOp::ReplaceRegular { mode, .. }
        | TargetOp::ChmodRegular { mode, .. } => mode.parent_dir_mode(),
    }
}

fn commit_single_target_op(parent: &TargetParentHandle, op: &TargetOp) -> Result<(), StoreError> {
    let label = op.rel_path().as_str();
    match op {
        TargetOp::Create {
            mode,
            content_bytes,
            ..
        } => commit_create(parent, label, mode.bits(), content_bytes),
        TargetOp::RetireSymlink {
            expected_link,
            mode,
            content_bytes,
            ..
        } => commit_retire_symlink(parent, label, expected_link, mode.bits(), content_bytes),
        TargetOp::ReplaceRegular {
            expected,
            backup,
            mode,
            content_bytes,
            ..
        } => commit_replace_regular(
            parent,
            label,
            expected,
            backup.as_ref(),
            mode.bits(),
            content_bytes,
        ),
        TargetOp::ChmodRegular { expected, mode, .. } => commit_chmod_regular(
            parent.dir_fd.as_fd(),
            &parent.leaf_name,
            expected,
            mode.bits(),
            label,
        ),
    }
}

fn commit_create(
    parent: &TargetParentHandle,
    label: &str,
    mode_bits: u32,
    content_bytes: &[u8],
) -> Result<(), StoreError> {
    let mut guard =
        write_staged_temp_file(Rc::clone(&parent.dir_fd), content_bytes, mode_bits, label)?;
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
    mode_bits: u32,
    content_bytes: &[u8],
) -> Result<(), StoreError> {
    let mut guard =
        write_staged_temp_file(Rc::clone(&parent.dir_fd), content_bytes, mode_bits, label)?;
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
    backup: Option<&crate::domain::BackupWrite>,
    mode_bits: u32,
    content_bytes: &[u8],
) -> Result<(), StoreError> {
    let expected_token = TargetToken::Regular(expected.clone());
    verify_target_token_in_dir(
        parent.dir_fd.as_fd(),
        &parent.leaf_name,
        &expected_token,
        label,
    )?;
    if let Some(backup_write) = backup {
        let backup_leaf = backup_write.suffix.backup_leaf(&parent.leaf_name);
        ensure_safe_backup_slot(parent.dir_fd.as_fd(), &backup_leaf, label)?;
        let mut backup_guard = write_staged_temp_file(
            Rc::clone(&parent.dir_fd),
            &backup_write.content_bytes,
            PRIVATE_FILE_MODE,
            &backup_leaf,
        )?;
        verify_target_token_in_dir(
            parent.dir_fd.as_fd(),
            &parent.leaf_name,
            &expected_token,
            label,
        )?;
        renameat(
            parent.dir_fd.as_ref(),
            backup_guard.temp_name(),
            parent.dir_fd.as_ref(),
            &backup_leaf,
        )
        .map_err(|error| {
            StoreError::Fatal(format!("cannot write backup `{backup_leaf}`: {error}"))
        })?;
        backup_guard.disarm();
        fsync_fd(parent.dir_fd.as_fd(), &backup_leaf)?;
    }

    let mut temp_guard =
        write_staged_temp_file(Rc::clone(&parent.dir_fd), content_bytes, mode_bits, label)?;
    verify_target_token_in_dir(
        parent.dir_fd.as_fd(),
        &parent.leaf_name,
        &expected_token,
        label,
    )?;
    renameat(
        parent.dir_fd.as_ref(),
        temp_guard.temp_name(),
        parent.dir_fd.as_ref(),
        &parent.leaf_name,
    )
    .map_err(|error| StoreError::Fatal(format!("cannot atomically replace `{label}`: {error}")))?;
    temp_guard.disarm();
    fsync_fd(parent.dir_fd.as_fd(), label)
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
