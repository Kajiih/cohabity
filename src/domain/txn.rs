//! Transaction preconditions, CAS tokens, precondition-bound operations, and exit codes.

use super::path::{BackupSuffix, FileMode, RelPath, StateKey};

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
    /// Backing device ID (`st_dev`).
    pub dev: u64,
    /// Backing inode number (`st_ino`).
    pub ino: u64,
    /// SHA-256 digest of exact file bytes.
    pub sha256: [u8; 32],
}

/// Precondition token re-verified before executing any staged filesystem mutation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetToken {
    /// Target did not exist at the start of planning.
    Missing,
    /// Target was a leaf symlink matching `retireSymlinkPrefixes` with exact target string.
    Symlink {
        /// Original symlink target string verified via `readlinkat`.
        link_target: String,
    },
    /// Target was a regular file matching an exact device, inode, and SHA-256 digest.
    Regular(FileToken),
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
    /// Target leaf is a regular file with captured bytes, raw POSIX mode bits, and CAS token.
    Regular {
        /// Exact raw file bytes read under `O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC`.
        bytes: Vec<u8>,
        /// Raw POSIX permission bits (`st_mode & 0o7777`).
        raw_mode: u32,
        /// Captured CAS token.
        token: FileToken,
    },
}

/// Canonical on-disk slot identity `(anchor_dev, anchor_ino, tail)` detecting symlinked aliases.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PhysicalTargetKey {
    /// Backing device ID (`st_dev`) of the deepest existing ancestor directory.
    pub anchor_dev: u64,
    /// Backing inode number (`st_ino`) of the deepest existing ancestor directory.
    pub anchor_ino: u64,
    /// Remaining relative path segments beneath the anchor directory.
    pub tail: String,
}

impl PhysicalTargetKey {
    /// Returns the physical slot key for this target's sibling backup (`<tail><backupSuffix>`).
    #[must_use]
    pub fn with_backup_suffix(&self, suffix: &BackupSuffix) -> Self {
        Self {
            anchor_dev: self.anchor_dev,
            anchor_ino: self.anchor_ino,
            tail: suffix.backup_leaf(&self.tail),
        }
    }
}

/// Both physical slot identity and symlink-resolved home-relative path of an inspected target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedTargetLocation {
    /// Physical anchor directory + remaining tail segments.
    pub physical: PhysicalTargetKey,
    /// Relative path beneath `--home` after resolving any intra-home ancestor symlinks.
    pub resolved_rel: RelPath,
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

    /// Derives the pre-stage CAS precondition token required by this operation.
    #[must_use]
    pub fn precondition(&self) -> TargetToken {
        match self {
            Self::Create { .. } => TargetToken::Missing,
            Self::RetireSymlink { expected_link, .. } => TargetToken::Symlink {
                link_target: expected_link.clone(),
            },
            Self::ReplaceRegular { expected, .. }
            | Self::ChmodRegular { expected, .. }
            | Self::UnlinkRegular { expected, .. } => TargetToken::Regular(expected.clone()),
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

/// Atomic commit batch executed under exclusive `flock` after successful planning.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CommitBatch {
    /// Precondition-bound target operations.
    pub target_ops: Vec<TargetOp>,
    /// New or updated baseline files persisted first in Step 4.
    pub baseline_upserts: Vec<BaselineWrite>,
    /// Superseded baseline keys unlinked after `baseline_upserts` (guarded by `(dev, ino)`).
    pub baseline_removals: Vec<StateKey>,
}

impl CommitBatch {
    /// Returns `true` when no target or baseline disk changes are staged.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.target_ops.is_empty()
            && self.baseline_upserts.is_empty()
            && self.baseline_removals.is_empty()
    }
}
