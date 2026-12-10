//! Two-phase atomic staging, RAII temp cleanup, `0600` backups, and tight per-target CAS commits.

use std::fs::File;
use std::io::Write as _;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fd::{AsFd, BorrowedFd, OwnedFd};
use rustix::fs::{AtFlags, Mode, OFlags, fstat, linkat, openat, readlinkat, renameat, unlinkat};

use crate::domain::{Cancel, DevIno, RelPath};

use super::confinement::{
    ConfinedHome, TargetParentHandle, ensure_target_parent, traverse_existing_target_parent,
};
use super::io::{
    PRIVATE_FILE_MODE, ReadCappedError, fchmod_fd, fsync_fd, is_regular_stat, is_symlink_stat,
    read_capped_regular_file, rustix_mode, sha256_bytes, stat_dev_ino, statat_optional,
    verify_uid_when_root,
};
use super::txn::{
    BackupWrite, CommitFailure, FileToken, IoFault, TargetCommitFault, TargetFailureStage, TargetOp,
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

/// Staged temporary file paired with its pre-rename `(st_dev, st_ino)` identity.
pub(super) struct StagedTempFile {
    pub(super) guard: TempFileGuard,
    pub(super) dev_ino: DevIno,
}

/// Stages content bytes at `mode` (`O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC`) with `fchmod`,
/// `fsync`, and pre-rename `fstat` so callers never need a fallible post-rename lookup.
pub(super) fn write_staged_temp_file(
    dir_fd: Rc<OwnedFd>,
    bytes: &[u8],
    mode: u32,
    label: &str,
) -> Result<StagedTempFile, IoFault> {
    let staged = open_exclusive_temp_fd(dir_fd.as_fd(), label)?;
    let guard = TempFileGuard::new(dir_fd, staged.temp_name);

    let mut file = File::from(staged.fd);
    file.write_all(bytes).map_err(|error| {
        IoFault::new(format!("cannot write staged bytes for `{label}`: {error}"))
    })?;
    fchmod_fd(file.as_fd(), mode, label)?;
    fsync_fd(file.as_fd(), label)?;
    let stat = fstat(file.as_fd())
        .map_err(|error| IoFault::new(format!("cannot fstat staged `{label}`: {error}")))?;

    Ok(StagedTempFile {
        guard,
        dev_ino: stat_dev_ino(&stat),
    })
}

/// Runs read-only CAS preflight, Phase-A temp/backup staging, interrupt check, and Phase-B CAS commits.
///
/// On failure, reports how many leading `ops` were already committed and the failing target path.
pub(super) fn stage_and_commit_target_ops(
    home: &ConfinedHome,
    ops: &[TargetOp],
    forbidden_state_dirs: &[DevIno],
    cancel: &dyn Cancel,
) -> Result<(), CommitFailure> {
    if ops.is_empty() {
        return Ok(());
    }

    let staged_ops = stage_all_ops(home, ops, forbidden_state_dirs, cancel)?;
    cancel.checkpoint()?;

    for (committed, staged) in staged_ops.into_iter().enumerate() {
        let rel_path = staged.rel_path.clone();
        commit_staged_op(staged).map_err(|error| CommitFailure::Target {
            committed,
            rel_path,
            stage: error.stage,
            fault: error.fault,
        })?;
    }

    Ok(())
}

struct ExclusiveTempFd {
    temp_name: String,
    fd: OwnedFd,
}

fn open_exclusive_temp_fd(dir_fd: BorrowedFd<'_>, label: &str) -> Result<ExclusiveTempFd, IoFault> {
    open_exclusive_temp_fd_with_namer(dir_fd, label, || next_temp_filename(COHABITY_TMP_PREFIX))
}

fn open_exclusive_temp_fd_with_namer(
    dir_fd: BorrowedFd<'_>,
    label: &str,
    mut next_name: impl FnMut() -> String,
) -> Result<ExclusiveTempFd, IoFault> {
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
                return Err(IoFault::new(format!(
                    "cannot create staged temp file for `{label}`: {error}"
                )));
            }
        }
    }
    Err(IoFault::new(format!(
        "exhausted {MAX_TEMP_EEXIST_RETRIES} retries allocating staged temp file for `{label}`"
    )))
}

struct StagedOp<'op> {
    parent: TargetParentHandle,
    rel_path: &'op RelPath,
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
    cancel: &dyn Cancel,
) -> Result<Vec<StagedOp<'op>>, CommitFailure> {
    let preflight = preflight_target_ops(home, ops, forbidden_state_dirs, cancel)?;
    let mut staged_ops = Vec::with_capacity(preflight.len());
    for (index, entry) in preflight.into_iter().enumerate() {
        cancel.checkpoint()?;
        let rel_path = entry.rel_path().clone();
        let staged = stage_preflight_entry(home, entry, forbidden_state_dirs).map_err(|fault| {
            CommitFailure::Staging {
                target_index: index,
                rel_path,
                fault,
            }
        })?;
        staged_ops.push(staged);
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

impl<'op> PreflightParent<'op> {
    const fn rel_path(&self) -> &'op RelPath {
        match self {
            Self::MissingParent { op, .. } | Self::ExistingParent { op, .. } => op.rel_path(),
        }
    }
}

fn stage_preflight_entry<'op>(
    home: &ConfinedHome,
    entry: PreflightParent<'op>,
    forbidden_state_dirs: &[DevIno],
) -> Result<StagedOp<'op>, TargetCommitFault> {
    let (op, parent) = match entry {
        PreflightParent::ExistingParent { op, parent } => (op, parent),
        PreflightParent::MissingParent { op, new_dir_mode } => {
            let created = ensure_target_parent(home, op.rel_path(), new_dir_mode)?;
            verify_not_in_state_dir(&created, op.rel_path().as_str(), forbidden_state_dirs)?;
            verify_target_token_in_dir(
                created.dir_fd.as_fd(),
                &created.leaf_name,
                TargetTokenRef::Missing,
                op.rel_path().as_str(),
            )?;
            (op, created)
        }
    };
    stage_single_op(parent, op).map_err(TargetCommitFault::from)
}

fn preflight_target_ops<'op>(
    home: &ConfinedHome,
    ops: &'op [TargetOp],
    forbidden_state_dirs: &[DevIno],
    cancel: &dyn Cancel,
) -> Result<Vec<PreflightParent<'op>>, CommitFailure> {
    let mut preflight = Vec::with_capacity(ops.len());
    for (index, op) in ops.iter().enumerate() {
        cancel.checkpoint()?;
        let entry = preflight_single_op(home, op, forbidden_state_dirs).map_err(|fault| {
            CommitFailure::Staging {
                target_index: index,
                rel_path: op.rel_path().clone(),
                fault,
            }
        })?;
        preflight.push(entry);
    }
    Ok(preflight)
}

fn preflight_single_op<'op>(
    home: &ConfinedHome,
    op: &'op TargetOp,
    forbidden_state_dirs: &[DevIno],
) -> Result<PreflightParent<'op>, TargetCommitFault> {
    let label = op.rel_path().as_str();
    match op {
        TargetOp::Create { rel_path, mode, .. } => {
            if let Some(parent) = traverse_existing_target_parent(home, rel_path)? {
                verify_not_in_state_dir(&parent, label, forbidden_state_dirs)?;
                verify_target_token_in_dir(
                    parent.dir_fd.as_fd(),
                    &parent.leaf_name,
                    TargetTokenRef::Missing,
                    label,
                )?;
                Ok(PreflightParent::ExistingParent { op, parent })
            } else {
                Ok(PreflightParent::MissingParent {
                    op,
                    new_dir_mode: mode.parent_dir_mode(),
                })
            }
        }
        TargetOp::RetireSymlink { rel_path, .. }
        | TargetOp::ReplaceRegular { rel_path, .. }
        | TargetOp::ChmodRegular { rel_path, .. }
        | TargetOp::UnlinkRegular { rel_path, .. } => {
            let parent = traverse_existing_target_parent(home, rel_path)?.ok_or_else(|| {
                TargetCommitFault::conflict(format!(
                    "concurrent modification removed parent directory of `{label}`"
                ))
            })?;
            verify_not_in_state_dir(&parent, label, forbidden_state_dirs)?;
            verify_target_token_in_dir(
                parent.dir_fd.as_fd(),
                &parent.leaf_name,
                precondition_ref(op),
                label,
            )?;
            if let Some(backup_write) = op.backup() {
                let backup_leaf = backup_write.suffix.backup_leaf(&parent.leaf_name);
                ensure_safe_backup_slot(parent.dir_fd.as_fd(), &backup_leaf, label)?;
            }
            Ok(PreflightParent::ExistingParent { op, parent })
        }
    }
}

fn verify_not_in_state_dir(
    parent: &TargetParentHandle,
    label: &str,
    forbidden_state_dirs: &[DevIno],
) -> Result<(), IoFault> {
    if forbidden_state_dirs.is_empty() {
        return Ok(());
    }
    let parent_stat = fstat(parent.dir_fd.as_ref()).map_err(|error| {
        IoFault::new(format!(
            "cannot fstat parent directory for `{label}`: {error}"
        ))
    })?;
    let parent_dev_ino = stat_dev_ino(&parent_stat);
    if forbidden_state_dirs.contains(&parent_dev_ino) {
        return Err(IoFault::new(format!(
            "target `{label}` parent directory aliases `<stateDir>`"
        )));
    }
    Ok(())
}

fn stage_single_op(parent: TargetParentHandle, op: &TargetOp) -> Result<StagedOp<'_>, IoFault> {
    let label = op.rel_path().as_str();
    let kind = match op {
        TargetOp::Create {
            mode,
            content_bytes,
            ..
        } => {
            let staged = write_staged_temp_file(
                Rc::clone(&parent.dir_fd),
                content_bytes,
                mode.bits(),
                label,
            )?;
            StagedKind::Create {
                guard: staged.guard,
            }
        }
        TargetOp::RetireSymlink {
            expected_link,
            mode,
            content_bytes,
            ..
        } => {
            let staged = write_staged_temp_file(
                Rc::clone(&parent.dir_fd),
                content_bytes,
                mode.bits(),
                label,
            )?;
            StagedKind::RetireSymlink {
                expected_link,
                guard: staged.guard,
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
            let staged = write_staged_temp_file(
                Rc::clone(&parent.dir_fd),
                content_bytes,
                mode.bits(),
                label,
            )?;
            StagedKind::ReplaceRegular {
                expected,
                backup: staged_backup,
                guard: staged.guard,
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
        rel_path: op.rel_path(),
        kind,
    })
}

fn stage_optional_backup(
    dir_fd: Rc<OwnedFd>,
    target_leaf: &str,
    backup: Option<&BackupWrite>,
    label: &str,
) -> Result<Option<StagedBackup>, IoFault> {
    let Some(backup_write) = backup else {
        return Ok(None);
    };
    let leaf_name = backup_write.suffix.backup_leaf(target_leaf);
    ensure_safe_backup_slot(dir_fd.as_fd(), &leaf_name, label)?;
    let staged = write_staged_temp_file(
        dir_fd,
        &backup_write.content_bytes,
        PRIVATE_FILE_MODE,
        &leaf_name,
    )?;
    Ok(Some(StagedBackup {
        leaf_name,
        guard: staged.guard,
    }))
}

struct TargetCommitError {
    stage: TargetFailureStage,
    fault: TargetCommitFault,
}

impl TargetCommitError {
    const fn before_io(fault: IoFault) -> Self {
        Self::before(TargetCommitFault::Io(fault))
    }

    const fn before(fault: TargetCommitFault) -> Self {
        Self::at(TargetFailureStage::BeforeMutation, fault)
    }

    const fn after_io(fault: IoFault) -> Self {
        Self::at(
            TargetFailureStage::AfterMutation,
            TargetCommitFault::Io(fault),
        )
    }

    const fn at(stage: TargetFailureStage, fault: TargetCommitFault) -> Self {
        Self { stage, fault }
    }
}

fn commit_staged_op(staged: StagedOp<'_>) -> Result<(), TargetCommitError> {
    let StagedOp {
        parent,
        rel_path,
        kind,
    } = staged;
    let label = rel_path.as_str();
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
) -> Result<(), TargetCommitError> {
    verify_target_token_in_dir(
        parent.dir_fd.as_fd(),
        &parent.leaf_name,
        TargetTokenRef::Missing,
        label,
    )
    .map_err(TargetCommitError::before)?;
    linkat(
        parent.dir_fd.as_ref(),
        guard.temp_name(),
        parent.dir_fd.as_ref(),
        &parent.leaf_name,
        AtFlags::empty(),
    )
    .map_err(|error| {
        TargetCommitError::before(if error == rustix::io::Errno::EXIST {
            TargetCommitFault::conflict(format!(
                "concurrent creation conflict while creating `{label}`: {error}"
            ))
        } else {
            TargetCommitFault::io(format!("cannot link staged target `{label}`: {error}"))
        })
    })?;
    unlinkat(parent.dir_fd.as_ref(), guard.temp_name(), AtFlags::empty()).map_err(|error| {
        TargetCommitError::after_io(IoFault::new(format!(
            "cannot remove staged link temp for `{label}`: {error}"
        )))
    })?;
    guard.disarm();
    fsync_fd(parent.dir_fd.as_fd(), label).map_err(TargetCommitError::after_io)
}

fn commit_retire_symlink(
    parent: &TargetParentHandle,
    label: &str,
    expected_link: &str,
    mut guard: TempFileGuard,
) -> Result<(), TargetCommitError> {
    verify_target_token_in_dir(
        parent.dir_fd.as_fd(),
        &parent.leaf_name,
        TargetTokenRef::Symlink(expected_link),
        label,
    )
    .map_err(TargetCommitError::before)?;
    renameat(
        parent.dir_fd.as_ref(),
        guard.temp_name(),
        parent.dir_fd.as_ref(),
        &parent.leaf_name,
    )
    .map_err(|error| {
        TargetCommitError::before_io(IoFault::new(format!(
            "cannot retire symlink `{label}`: {error}"
        )))
    })?;
    guard.disarm();
    fsync_fd(parent.dir_fd.as_fd(), label).map_err(TargetCommitError::after_io)
}

fn commit_replace_regular(
    parent: &TargetParentHandle,
    label: &str,
    expected: &FileToken,
    backup: Option<StagedBackup>,
    mut guard: TempFileGuard,
) -> Result<(), TargetCommitError> {
    let stage = publish_backup_and_verify(
        parent.dir_fd.as_fd(),
        &parent.leaf_name,
        expected,
        backup,
        label,
    )?;
    renameat(
        parent.dir_fd.as_ref(),
        guard.temp_name(),
        parent.dir_fd.as_ref(),
        &parent.leaf_name,
    )
    .map_err(|error| {
        TargetCommitError::at(
            stage,
            TargetCommitFault::io(format!("cannot atomically replace `{label}`: {error}")),
        )
    })?;
    guard.disarm();
    fsync_fd(parent.dir_fd.as_fd(), label).map_err(TargetCommitError::after_io)
}

fn commit_unlink_regular(
    parent: &TargetParentHandle,
    label: &str,
    expected: &FileToken,
    backup: Option<StagedBackup>,
) -> Result<(), TargetCommitError> {
    let stage = publish_backup_and_verify(
        parent.dir_fd.as_fd(),
        &parent.leaf_name,
        expected,
        backup,
        label,
    )?;
    unlinkat(parent.dir_fd.as_ref(), &parent.leaf_name, AtFlags::empty()).map_err(|error| {
        let fault = if error == rustix::io::Errno::NOENT {
            TargetCommitFault::conflict(format!(
                "concurrent modification removed `{label}` before unlink"
            ))
        } else {
            TargetCommitFault::io(format!("cannot remove `{label}`: {error}"))
        };
        TargetCommitError::at(stage, fault)
    })?;
    fsync_fd(parent.dir_fd.as_fd(), label).map_err(TargetCommitError::after_io)
}

fn publish_backup_and_verify(
    dir_fd: BorrowedFd<'_>,
    leaf_name: &str,
    expected: &FileToken,
    backup: Option<StagedBackup>,
    label: &str,
) -> Result<TargetFailureStage, TargetCommitError> {
    let stage = if let Some(mut staged_backup) = backup {
        ensure_safe_backup_slot(dir_fd, &staged_backup.leaf_name, label)
            .map_err(TargetCommitError::before_io)?;
        let _ = open_verified_regular(dir_fd, leaf_name, expected, label)
            .map_err(TargetCommitError::before)?;
        renameat(
            dir_fd,
            staged_backup.guard.temp_name(),
            dir_fd,
            &staged_backup.leaf_name,
        )
        .map_err(|error| {
            TargetCommitError::before_io(IoFault::new(format!(
                "cannot write backup `{}`: {error}",
                staged_backup.leaf_name
            )))
        })?;
        staged_backup.guard.disarm();
        fsync_fd(dir_fd, &staged_backup.leaf_name).map_err(TargetCommitError::after_io)?;
        TargetFailureStage::AfterMutation
    } else {
        TargetFailureStage::BeforeMutation
    };

    let _ = open_verified_regular(dir_fd, leaf_name, expected, label)
        .map_err(|fault| TargetCommitError::at(stage, fault))?;
    Ok(stage)
}

fn commit_chmod_regular(
    dir_fd: BorrowedFd<'_>,
    leaf: &str,
    expected: &FileToken,
    mode_bits: u32,
    label: &str,
) -> Result<(), TargetCommitError> {
    let file =
        open_verified_regular(dir_fd, leaf, expected, label).map_err(TargetCommitError::before)?;
    fchmod_fd(file.as_fd(), mode_bits, label).map_err(TargetCommitError::before_io)?;
    fsync_fd(file.as_fd(), label).map_err(TargetCommitError::after_io)
}

fn ensure_safe_backup_slot(
    dir_fd: BorrowedFd<'_>,
    backup_leaf: &str,
    target_label: &str,
) -> Result<(), IoFault> {
    if let Some(stat) = statat_optional(dir_fd, backup_leaf, backup_leaf)? {
        if !is_regular_stat(&stat) {
            return Err(IoFault::new(format!(
                "refusing to overwrite non-regular or symlinked backup `{backup_leaf}` for `{target_label}`"
            )));
        }
        verify_uid_when_root(stat.st_uid, &format!("backup file `{backup_leaf}`"))?;
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum TargetTokenRef<'token> {
    Missing,
    Symlink(&'token str),
    Regular(&'token FileToken),
}

fn precondition_ref(op: &TargetOp) -> TargetTokenRef<'_> {
    match op {
        TargetOp::Create { .. } => TargetTokenRef::Missing,
        TargetOp::RetireSymlink { expected_link, .. } => TargetTokenRef::Symlink(expected_link),
        TargetOp::ReplaceRegular { expected, .. }
        | TargetOp::ChmodRegular { expected, .. }
        | TargetOp::UnlinkRegular { expected, .. } => TargetTokenRef::Regular(expected),
    }
}

fn verify_target_token_in_dir(
    dir_fd: BorrowedFd<'_>,
    leaf: &str,
    expected: TargetTokenRef<'_>,
    label: &str,
) -> Result<(), TargetCommitFault> {
    match expected {
        TargetTokenRef::Missing => {
            if statat_optional(dir_fd, leaf, label)?.is_some() {
                return Err(TargetCommitFault::conflict(format!(
                    "concurrent modification created `{label}` before commit"
                )));
            }
            Ok(())
        }
        TargetTokenRef::Symlink(link_target) => {
            let Some(stat) = statat_optional(dir_fd, leaf, label)? else {
                return Err(TargetCommitFault::conflict(format!(
                    "concurrent modification removed symlink `{label}` before commit"
                )));
            };
            if !is_symlink_stat(&stat) {
                return Err(TargetCommitFault::conflict(format!(
                    "concurrent modification replaced symlink `{label}` before commit"
                )));
            }
            verify_uid_when_root(stat.st_uid, label)?;
            let raw_target = readlinkat(dir_fd, leaf, Vec::new()).map_err(|error| {
                if matches!(error, rustix::io::Errno::NOENT | rustix::io::Errno::INVAL) {
                    TargetCommitFault::conflict(format!(
                        "concurrent modification changed symlink `{label}` before commit: {error}"
                    ))
                } else {
                    TargetCommitFault::io(format!("cannot read symlink `{label}`: {error}"))
                }
            })?;
            if raw_target.as_bytes() != link_target.as_bytes() {
                return Err(TargetCommitFault::conflict(format!(
                    "concurrent modification retargeted symlink `{label}` before commit"
                )));
            }
            Ok(())
        }
        TargetTokenRef::Regular(expected_token) => {
            let _ = open_verified_regular(dir_fd, leaf, expected_token, label)?;
            Ok(())
        }
    }
}

/// Opens `leaf` non-blocking without following symlinks and verifies `(dev, ino, sha256)`.
fn open_verified_regular(
    dir_fd: BorrowedFd<'_>,
    leaf: &str,
    expected: &FileToken,
    label: &str,
) -> Result<File, TargetCommitFault> {
    let Some(path_stat) = statat_optional(dir_fd, leaf, label)? else {
        return Err(TargetCommitFault::conflict(format!(
            "concurrent modification removed `{label}` before commit"
        )));
    };
    if !is_regular_stat(&path_stat) {
        return Err(TargetCommitFault::conflict(format!(
            "concurrent modification replaced `{label}` with non-regular entry"
        )));
    }
    verify_uid_when_root(path_stat.st_uid, label)?;

    let file_fd = openat(
        dir_fd,
        leaf,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| {
        if matches!(
            error,
            rustix::io::Errno::NOENT
                | rustix::io::Errno::LOOP
                | rustix::io::Errno::NXIO
                | rustix::io::Errno::OPNOTSUPP
        ) {
            TargetCommitFault::conflict(format!(
                "concurrent modification changed `{label}` during CAS: {error}"
            ))
        } else {
            TargetCommitFault::io(format!("cannot reopen `{label}` for CAS: {error}"))
        }
    })?;
    let open_stat = fstat(&file_fd)
        .map_err(|error| TargetCommitFault::io(format!("cannot fstat `{label}`: {error}")))?;
    if !is_regular_stat(&open_stat) {
        return Err(TargetCommitFault::conflict(format!(
            "`{label}` changed to non-regular entry before commit"
        )));
    }
    verify_uid_when_root(open_stat.st_uid, label)?;
    if stat_dev_ino(&open_stat) != expected.dev_ino {
        return Err(TargetCommitFault::conflict(format!(
            "concurrent modification changed identity of `{label}` before commit"
        )));
    }

    let mut file = File::from(file_fd);
    let current_bytes = read_capped_regular_file(&mut file, &open_stat, label)
        .map_err(ReadCappedError::into_cas_fault)?;
    if sha256_bytes(&current_bytes) != expected.sha256 {
        return Err(TargetCommitFault::conflict(format!(
            "concurrent modification changed content of `{label}` before commit"
        )));
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
    use std::path::{Path, PathBuf};

    use tempfile::tempdir;

    use super::*;
    use crate::domain::{
        AbsDir, BackupSuffix, CancelAfterPolls, FileMode, Interrupted, NeverCancel, RelPath,
    };
    use crate::store::io::MAX_FILE_BYTES;
    use crate::store::txn::InspectedTarget;

    struct TestHome {
        _temp: tempfile::TempDir,
        home_dir: PathBuf,
        confined: ConfinedHome,
    }

    fn run_ops(
        home: &ConfinedHome,
        ops: &[TargetOp],
        cancel: &dyn Cancel,
    ) -> Result<(), CommitFailure> {
        stage_and_commit_target_ops(home, ops, &[], cancel)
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
                mode: FileMode::default(),
                content_bytes: b"{}\n".to_vec(),
            },
            TargetOp::ReplaceRegular {
                rel_path: RelPath::parse("second.json").unwrap(),
                expected: second_token,
                backup: Some(BackupWrite {
                    suffix: BackupSuffix::default(),
                    content_bytes: b"{\"old\":1}\n".to_vec(),
                }),
                mode: FileMode::default(),
                content_bytes: b"{\"new\":2}\n".to_vec(),
            },
        ];

        assert!(run_ops(&env.confined, &ops, &NeverCancel).is_err());
        assert!(!env.home_dir.join("missing_dir").exists());
        assert!(!has_temp_leftovers(&env.home_dir));
    }

    #[test]
    fn mid_write_external_edit_and_oversized_growth_trigger_cas_conflict() {
        let env = setup_home();
        let target_path = env.home_dir.join("cfg.json");
        let grew_path = env.home_dir.join("grew.json");
        fs::write(&target_path, "{\"v\":1}\n").unwrap();
        fs::write(&grew_path, "{\"v\":1}\n").unwrap();

        let rel = RelPath::parse("cfg.json").unwrap();
        let grew_rel = RelPath::parse("grew.json").unwrap();
        let stale_token = inspect_regular_token(&env.confined, &rel);
        let grew_token = inspect_regular_token(&env.confined, &grew_rel);
        fs::write(&target_path, "{\"v\":\"external\"}\n").unwrap();
        fs::write(&grew_path, vec![b'x'; MAX_FILE_BYTES + 1]).unwrap();

        let edit_ops = vec![TargetOp::ReplaceRegular {
            rel_path: rel,
            expected: stale_token,
            backup: None,
            mode: FileMode::default(),
            content_bytes: b"{\"v\":2}\n".to_vec(),
        }];
        let grew_ops = vec![TargetOp::ReplaceRegular {
            rel_path: grew_rel,
            expected: grew_token,
            backup: None,
            mode: FileMode::default(),
            content_bytes: b"{\"v\":2}\n".to_vec(),
        }];

        assert!(run_ops(&env.confined, &edit_ops, &NeverCancel).is_err());
        assert_eq!(
            fs::read_to_string(&target_path).unwrap(),
            "{\"v\":\"external\"}\n"
        );
        assert!(matches!(
            run_ops(&env.confined, &grew_ops, &NeverCancel),
            Err(CommitFailure::Staging {
                fault: TargetCommitFault::Conflict(_),
                ..
            })
        ));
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
                mode: FileMode::default(),
            },
        ];

        run_ops(&env.confined, &ops, &NeverCancel).unwrap();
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
            mode: FileMode::default(),
        }];

        let failure = run_ops(&env.confined, &ops, &NeverCancel).unwrap_err();
        assert!(matches!(
            failure,
            CommitFailure::Staging {
                target_index: 0,
                fault: TargetCommitFault::Conflict(_),
                ..
            }
        ));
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
            mode: FileMode::default(),
            content_bytes: b"{}\n".to_vec(),
        }];

        let result = run_ops(&env.confined, &ops, &CancelAfterPolls::new(1));
        assert_eq!(
            result,
            Err(CommitFailure::InterruptedBeforeCommit(Interrupted))
        );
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
            mode: FileMode::default(),
            content_bytes: b"{\"v\":2}\n".to_vec(),
        }];

        assert!(run_ops(&env.confined, &ops, &NeverCancel).is_err());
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
        let InspectedTarget::Regular { mode, token, .. } =
            env.confined.inspect_target(&rel, &[]).unwrap().target
        else {
            panic!("expected regular target");
        };
        let ops = vec![TargetOp::ChmodRegular {
            rel_path: rel,
            expected: token,
            mode: FileMode::default(),
        }];

        run_ops(&env.confined, &ops, &NeverCancel).unwrap();
        assert_eq!(mode.bits(), 0o1600);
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

        run_ops(&env.confined, &ops, &NeverCancel).unwrap();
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
        assert!(run_ops(&env.confined, &ops, &NeverCancel).is_err());
        assert!(target_path.exists());
    }

    fn setup_home() -> TestHome {
        let temp = tempdir().unwrap();
        let home_dir = temp.path().join("home");
        fs::create_dir(&home_dir).unwrap();
        let confined = ConfinedHome::open(&AbsDir::parse(&home_dir).unwrap()).unwrap();
        TestHome {
            _temp: temp,
            home_dir,
            confined,
        }
    }

    fn inspect_regular_token(home: &ConfinedHome, rel: &RelPath) -> FileToken {
        match home.inspect_target(rel, &[]).unwrap().target {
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
