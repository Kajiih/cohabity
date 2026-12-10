//! Transaction preconditions, CAS tokens, precondition-bound operations, and exit codes.

use super::path::{BackupSuffix, DevIno, FileMode, ObservedMode, RelPath, StateKey};

/// Semantic CLI exit codes defined by the locked v1.0 contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ExitCode {
    /// Clean / converged / side-effect-free `status` success (`0`).
    #[default]
    Clean = 0,
    /// Unacknowledged drift detected on `check` or `apply` (`1`).
    Drift = 1,
    /// Invalid config, confinement violation, lock/IO failure, or CAS mismatch (`2`).
    Fatal = 2,
}

impl ExitCode {
    /// Converts into process `u8` status code.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Content-addressed POSIX identity token for a regular target file on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileToken {
    /// Backing device and inode identity (`st_dev`, `st_ino`).
    pub dev_ino: DevIno,
    /// SHA-256 digest of exact file bytes.
    pub sha256: [u8; 32],
}

/// Live filesystem inspection result for one managed target beneath `--home`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InspectedTarget {
    /// Target path does not exist on disk.
    Missing,
    /// Target leaf is a symlink matching `retireSymlinkPrefixes` without `..` segments.
    RetireSymlink {
        /// Original symlink target string.
        link_target: String,
    },
    /// Target leaf is a regular file with captured bytes, observed POSIX mode bits, and CAS token.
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

/// Exact `0600` pre-reset backup payload written only when discarding real drift.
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
        /// Target path beneath `--home`.
        rel_path: RelPath,
        /// Desired file mode.
        mode: FileMode,
        /// Rendered canonical content bytes.
        content_bytes: Vec<u8>,
    },
    /// Atomically replace a store symlink matching `retireSymlinkPrefixes` (never backs up).
    RetireSymlink {
        /// Target path beneath `--home`.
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
        /// Target path beneath `--home`.
        rel_path: RelPath,
        /// Expected `(dev, ino, sha256)` CAS precondition.
        expected: FileToken,
        /// Present only on drifted `reset`; always `None` on `update`.
        backup: Option<BackupWrite>,
        /// Desired file mode.
        mode: FileMode,
        /// Rendered canonical content bytes.
        content_bytes: Vec<u8>,
    },
    /// Update permissions on a clean regular file without touching file bytes or `mtime`.
    ChmodRegular {
        /// Target path beneath `--home`.
        rel_path: RelPath,
        /// Expected `(dev, ino, sha256)` CAS precondition verified on the opened `fd`.
        expected: FileToken,
        /// Desired file mode.
        mode: FileMode,
    },
    /// Remove a retired whole-file regular target verified by `expected`, backing up drift if present.
    UnlinkRegular {
        /// Target path beneath `--home`.
        rel_path: RelPath,
        /// Expected `(dev, ino, sha256)` CAS precondition.
        expected: FileToken,
        /// Present only on drifted or unparseable orphan `reset`; always `None` on clean `apply`.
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

    /// Returns the sibling backup payload attached to this operation, if any.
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

/// Pre-serialized baseline write so `Store` persists JSON without depending on `Codec`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselineWrite {
    /// Baseline file stem `<stateKey>.json`.
    pub state_key: StateKey,
    /// Pretty canonical JSON bytes produced by `codec::baseline`.
    pub encoded_bytes: Vec<u8>,
}

/// One persisted baseline mutation, preserving migration edges so `Store` can order chain renames.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BaselineMutation {
    /// Write or overwrite `<stateKey>.json` without superseding another key.
    Upsert(BaselineWrite),
    /// Remove retired `<stateKey>.json`.
    Remove(StateKey),
    /// Write replacement baseline `upsert` and then unlink superseded `remove`.
    Migrate {
        /// Replacement baseline file written in Phase B1.
        upsert: BaselineWrite,
        /// Superseded baseline key removed in Phase B2 after `upsert` is durable.
        remove: StateKey,
    },
}

/// Atomic commit batch executed under exclusive `flock` after successful planning.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CommitBatch {
    /// Precondition-bound target operations.
    pub target_ops: Vec<TargetOp>,
    /// Baseline upserts, removals, and migrations ordered internally by `Store`.
    pub baseline_mutations: Vec<BaselineMutation>,
}

impl CommitBatch {
    /// Returns `true` when no target or baseline disk changes are staged.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.target_ops.is_empty() && self.baseline_mutations.is_empty()
    }
}
