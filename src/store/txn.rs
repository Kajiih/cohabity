//! POSIX transaction preconditions, CAS tokens, commit batches, and typed storage faults.

use std::collections::{BTreeMap, BTreeSet};

use thiserror::Error;

use crate::domain::{BackupSuffix, DevIno, FileMode, Interrupted, ObservedMode, RelPath, StateKey};

/// Non-CAS storage, confinement, permission, or resource-limit failure.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{0}")]
pub struct IoFault(String);

impl IoFault {
    pub(super) fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }

    #[cfg(test)]
    pub(crate) fn for_test(message: impl Into<String>) -> Self {
        Self(message.into())
    }

    /// Returns the human-readable failure explanation.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.0
    }
}

/// Failure during CAS target preflight, staging, or commit.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TargetCommitFault {
    /// Storage, confinement, permission, or resource-limit failure.
    #[error(transparent)]
    Io(#[from] IoFault),
    /// Target changed concurrently between inspection and commit (retryable).
    #[error("{0}")]
    Conflict(String),
}

impl TargetCommitFault {
    pub(super) fn io(message: impl Into<String>) -> Self {
        Self::Io(IoFault::new(message))
    }

    pub(super) fn conflict(message: impl Into<String>) -> Self {
        Self::Conflict(message.into())
    }

    /// Returns the human-readable failure explanation.
    #[must_use]
    pub fn message(&self) -> &str {
        match self {
            Self::Io(fault) => fault.message(),
            Self::Conflict(message) => message,
        }
    }
}

/// Failure of a cancellable lock-acquisition step.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TxnError {
    /// Storage, confinement, or permission failure.
    #[error(transparent)]
    Fault(#[from] IoFault),
    /// Host signal cancelled the wait.
    #[error(transparent)]
    Interrupted(#[from] Interrupted),
}

/// Content-addressed POSIX identity token for a regular target file on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileToken {
    /// Backing device and inode identity (`st_dev`, `st_ino`).
    pub dev_ino: DevIno,
    /// SHA-256 digest of exact file bytes.
    pub sha256: [u8; 32],
}

/// Live filesystem inspection result for one managed target beneath the home directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InspectedTarget {
    /// Target path does not exist on disk.
    Missing,
    /// Target leaf is a symlink matching `retireSymlinkPrefixes` without `..` segments.
    RetireSymlink {
        /// Original symlink target string.
        link_target: String,
    },
    /// Target leaf is a regular file with captured bytes, observed mode bits, and CAS token.
    Regular {
        /// Exact raw file bytes read under `O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC`.
        bytes: Vec<u8>,
        /// Observed POSIX permission bits (`st_mode & 0o7777`).
        mode: ObservedMode,
        /// Captured CAS token.
        token: FileToken,
    },
}

/// Live filesystem inspection result for a retired whole-file baseline target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OrphanLiveTarget {
    /// Retired whole-file target is already absent or replaced by any leaf symlink.
    AbsentOrSymlink,
    /// Retired whole-file target is a regular file with raw bytes and CAS token.
    Regular {
        /// Exact raw file bytes read under `O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC`.
        bytes: Vec<u8>,
        /// Captured CAS token.
        token: FileToken,
    },
}

/// Exact `0600` pre-mutation backup payload written only when discarding real drift.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupWrite {
    /// Filename suffix appended to the target leaf.
    pub suffix: BackupSuffix,
    /// Exact raw pre-reset file bytes verified against CAS token.
    pub content_bytes: Vec<u8>,
}

/// Precondition-bound target mutation preventing impossible backup/token combinations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetOp {
    /// Create a previously absent target file (`createIfMissing = true`; never backs up).
    Create {
        /// Target path beneath the home directory.
        rel_path: RelPath,
        /// Desired file mode.
        mode: FileMode,
        /// Rendered canonical content bytes.
        content_bytes: Vec<u8>,
    },
    /// Atomically replace a store symlink matching `retireSymlinkPrefixes` (never backs up).
    RetireSymlink {
        /// Target path beneath the home directory.
        rel_path: RelPath,
        /// Expected symlink target verified immediately before `renameat`.
        expected_link: String,
        /// Desired file mode.
        mode: FileMode,
        /// Rendered canonical content bytes.
        content_bytes: Vec<u8>,
    },
    /// Replace an existing regular file verified by `expected`, optionally writing a `0600` backup.
    ReplaceRegular {
        /// Target path beneath the home directory.
        rel_path: RelPath,
        /// Expected `(dev, ino, sha256)` CAS precondition.
        expected: FileToken,
        /// Present only on forced drift replacement; always `None` on convergent writes.
        backup: Option<BackupWrite>,
        /// Desired file mode.
        mode: FileMode,
        /// Rendered canonical content bytes.
        content_bytes: Vec<u8>,
    },
    /// Update permissions on a clean regular file without touching file bytes or `mtime`.
    ChmodRegular {
        /// Target path beneath the home directory.
        rel_path: RelPath,
        /// Expected `(dev, ino, sha256)` CAS precondition verified on the opened `fd`.
        expected: FileToken,
        /// Desired file mode.
        mode: FileMode,
    },
    /// Remove a retired whole-file regular target verified by `expected`, backing up drift if present.
    UnlinkRegular {
        /// Target path beneath the home directory.
        rel_path: RelPath,
        /// Expected `(dev, ino, sha256)` CAS precondition.
        expected: FileToken,
        /// Present only on forced removal of drifted or unparseable orphans; always `None` when clean.
        backup: Option<BackupWrite>,
    },
}

impl TargetOp {
    /// Returns the managed target path affected by this operation.
    #[must_use]
    pub const fn rel_path(&self) -> &RelPath {
        match self {
            Self::Create { rel_path, .. }
            | Self::RetireSymlink { rel_path, .. }
            | Self::ReplaceRegular { rel_path, .. }
            | Self::ChmodRegular { rel_path, .. }
            | Self::UnlinkRegular { rel_path, .. } => rel_path,
        }
    }

    /// Returns the optional pre-reset backup payload carried by this operation.
    #[must_use]
    pub const fn backup(&self) -> Option<&BackupWrite> {
        match self {
            Self::ReplaceRegular { backup, .. } | Self::UnlinkRegular { backup, .. } => {
                backup.as_ref()
            }
            Self::Create { .. } | Self::RetireSymlink { .. } | Self::ChmodRegular { .. } => None,
        }
    }
}

/// Pre-serialized baseline write persisted under `<stateDir>/baselines/<stateKey>.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselineWrite {
    /// Baseline file stem `<stateKey>.json`.
    pub state_key: StateKey,
    /// Pretty canonical JSON bytes.
    pub encoded_bytes: Vec<u8>,
}

/// Semantic baseline mutation passed to [`super::LockedTxnStore::commit`], which orders chain
/// renames safely before renaming or unlinking any baseline file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BaselineMutation {
    /// Create or replace one baseline file.
    Upsert(BaselineWrite),
    /// Remove one stale or retired baseline file.
    Remove(StateKey),
    /// Persist a replacement baseline and remove a distinct superseded key (`remove != upsert.state_key`).
    Migrate {
        /// Replacement baseline record.
        upsert: BaselineWrite,
        /// Superseded baseline key.
        remove: StateKey,
    },
}

/// Owned commit batch executed under exclusive `flock` by [`super::LockedTxnStore::commit`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CommitBatch {
    /// Precondition-bound target operations.
    pub target_ops: Vec<TargetOp>,
    /// Semantic baseline upserts, removals, and migrations (ordered internally by the store).
    pub baseline_mutations: Vec<BaselineMutation>,
}

impl CommitBatch {
    /// Returns `true` when no target or baseline disk changes are staged.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.target_ops.is_empty() && self.baseline_mutations.is_empty()
    }
}

/// Whether a Phase-B target failure occurred before or after publishing any visible write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetFailureStage {
    /// Failed before publishing any backup or target mutation.
    BeforeMutation,
    /// Failed after a backup or target mutation was already visible on disk.
    AfterMutation,
}

/// Outcome of removing one superseded baseline record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemovalOutcome {
    /// `unlinkat` removed the baseline file from `<stateDir>/baselines`.
    Unlinked,
    /// Removal was skipped because the file was already absent or replaced by an upsert.
    Skipped,
}

/// Exact step where Phase-1 baseline upserts stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpsertFailurePoint {
    /// Staging or `renameat` failed while persisting `StateKey`'s replacement baseline.
    Key(StateKey),
    /// Post-upsert `fsync` on the baselines directory failed (every upsert was renamed in).
    DirFsync,
}

/// Exact step where Phase-2 baseline removals stopped (after upserts were durably `fsync`ed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoveFailurePoint {
    /// Inspection or `unlinkat` failed while removing superseded baseline `StateKey`.
    Key(StateKey),
    /// Post-removal `fsync` on the baselines directory failed.
    DirFsync,
}

/// Two-phase progress recorded before baseline persistence stopped, making out-of-phase states
/// unrepresentable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BaselineProgress {
    /// Failed during staging, upsert renames, or the post-upsert directory `fsync`.
    UpsertPhase {
        /// Baseline keys whose replacement files were renamed into place.
        upserted: BTreeSet<StateKey>,
        /// Failing upsert step.
        failed_at: UpsertFailurePoint,
    },
    /// Every upsert completed and was `fsync`ed; failed during removals or the post-removal `fsync`.
    RemovePhase {
        /// Baseline keys whose replacement files were durably persisted.
        upserted: BTreeSet<StateKey>,
        /// Baseline keys processed in the removal pass paired with whether `unlinkat` mutated disk.
        removals: BTreeMap<StateKey, RemovalOutcome>,
        /// Scheduled removal keys not yet completed when the removal pass stopped.
        pending_removals: BTreeSet<StateKey>,
        /// Failing removal step.
        failed_at: RemoveFailurePoint,
    },
}

/// Commit failure recording exact progress without impossible `(stage, error)` combinations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CommitFailure {
    /// Host signal cancelled preflight or staging before any target file was mutated.
    #[error(transparent)]
    InterruptedBeforeCommit(#[from] Interrupted),
    /// Preflight or temp/backup staging failed on `target_index` (`rel_path`) before any target changed.
    #[error("{fault}")]
    Staging {
        /// Zero-based index into `batch.target_ops` that failed.
        target_index: usize,
        /// Target path of the failing operation.
        rel_path: RelPath,
        /// Underlying storage or CAS fault.
        #[source]
        fault: TargetCommitFault,
    },
    /// Phase-B commit failed on target `committed` (`rel_path`) after `0..committed` committed on disk.
    #[error("{fault}")]
    Target {
        /// Number of leading target operations committed before this failure.
        committed: usize,
        /// Target path of the failing operation.
        rel_path: RelPath,
        /// Whether target `committed` failed before or after publishing any visible disk write.
        stage: TargetFailureStage,
        /// Underlying storage or CAS fault.
        #[source]
        fault: TargetCommitFault,
    },
    /// Every target op committed on disk, then baseline persistence failed.
    #[error("{fault}")]
    Baselines {
        /// Exact two-phase per-key baseline writes/removals completed prior to failure.
        progress: Box<BaselineProgress>,
        /// Underlying storage fault.
        #[source]
        fault: IoFault,
    },
}
