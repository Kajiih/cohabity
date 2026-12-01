//! Algebraic planning commands, snapshot inputs, outcome sum types, and evaluation reports.

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
use std::path::PathBuf;

use crate::diff::DiffEntry;
use crate::domain::{
    AmbiguousAlias, BaselineRecord, CommitBatch, ExitCode, FileMode, InspectedTarget,
    OrphanLiveTarget, RelPath, ResolvedTargetLocation, StateKey,
};

/// Subcommand discriminator used across planning, reporting, and fatal envelopes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandKind {
    /// Read-only inspection exiting `0` on valid config/IO even when drift is present.
    Status,
    /// Read-only preflight halting with `exit 1` on any unacknowledged drift.
    Check,
    /// Converges clean pending updates and self-heals baselines; halts (`exit 1`) on drift.
    Apply,
    /// Explicitly discards drift (saving `0600` backups first) for `--all` or `<target>...`.
    Reset,
}

impl CommandKind {
    /// Returns the canonical lowercase CLI/JSON subcommand name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Status => "status",
            Self::Check => "check",
            Self::Apply => "apply",
            Self::Reset => "reset",
        }
    }
}

/// Non-empty validated list of target selectors preventing empty `reset` scopes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NonEmptyRelPaths(Vec<RelPath>);

impl NonEmptyRelPaths {
    /// Wraps at least one resolved [`RelPath`].
    pub fn from_vec(paths: Vec<RelPath>) -> Result<Self, &'static str> {
        if paths.is_empty() {
            return Err("reset target selector list must contain at least one path");
        }
        Ok(Self(paths))
    }

    /// Returns `true` when `target` appears in this selector set.
    #[must_use]
    pub fn contains(&self, target: &RelPath) -> bool {
        self.0.contains(target)
    }
    /// Returns all normalized target selectors in preservation order.
    #[must_use]
    pub fn as_slice(&self) -> &[RelPath] {
        &self.0
    }
}

/// Scope discriminator for `reset`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResetScope {
    /// Resets every active managed target (`--all`).
    All,
    /// Resets only explicitly selected paths (`<target>...`).
    Targets(NonEmptyRelPaths),
}

/// Sum type making invalid `(command, dry_run, reset_scope)` combinations unrepresentable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanCommand {
    /// Read-only status summary (`exit 0` even on drift).
    Status,
    /// Read-only preflight check (`exit 1` on drift).
    Check,
    /// Reconcile clean changes (`dry_run = true` skips disk writes while still exiting `1` on drift).
    Apply {
        /// Whether to skip mutating disk state and locking.
        dry_run: bool,
    },
    /// Force-reconcile drifted targets (`dry_run = true` skips disk writes).
    Reset {
        /// Whether to skip mutating disk state and locking.
        dry_run: bool,
        /// Subset of targets eligible for reset.
        scope: ResetScope,
    },
}

impl PlanCommand {
    /// Returns the coarse [`CommandKind`].
    #[must_use]
    pub const fn command_kind(&self) -> CommandKind {
        match self {
            Self::Status => CommandKind::Status,
            Self::Check => CommandKind::Check,
            Self::Apply { .. } => CommandKind::Apply,
            Self::Reset { .. } => CommandKind::Reset,
        }
    }

    /// Returns `true` for `--dry-run` invocations on `apply` or `reset`.
    #[must_use]
    pub const fn is_dry_run(&self) -> bool {
        match self {
            Self::Status | Self::Check => false,
            Self::Apply { dry_run } | Self::Reset { dry_run, .. } => *dry_run,
        }
    }

    /// Returns `true` when execution must not create `<stateDir>` or acquire `flock`.
    #[must_use]
    pub const fn is_read_only(&self) -> bool {
        match self {
            Self::Status | Self::Check => true,
            Self::Apply { dry_run } | Self::Reset { dry_run, .. } => *dry_run,
        }
    }

    /// Returns `true` when `rel_path` falls inside the active command scope.
    #[must_use]
    pub fn selects_rel_path(&self, rel_path: &RelPath) -> bool {
        match self {
            Self::Status
            | Self::Check
            | Self::Apply { .. }
            | Self::Reset {
                scope: ResetScope::All,
                ..
            } => true,
            Self::Reset {
                scope: ResetScope::Targets(selected),
                ..
            } => selected.contains(rel_path),
        }
    }
}

/// Complete validated planning request handed from `Cli` to `Engine` and `Plan`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanRequest {
    /// Active CLI command and scope.
    pub command: PlanCommand,
    /// Home directory root path shown in reports and used for confinement.
    pub home_dir: PathBuf,
    /// Resolved state directory path shown in reports and used for baseline loading.
    pub state_dir: PathBuf,
}

/// Pure in-memory snapshot of desired texts, inspected live files, and decoded baselines.
#[derive(Debug, Clone)]
pub struct LoadedSnapshot {
    /// Raw desired configuration texts keyed by target [`RelPath`].
    pub desired_sources: BTreeMap<RelPath, String>,
    /// Live active target inspection results keyed by [`RelPath`].
    pub live_targets: BTreeMap<RelPath, InspectedTarget>,
    /// Live retired whole-file orphan inspection results keyed by [`RelPath`].
    pub orphan_targets: BTreeMap<RelPath, OrphanLiveTarget>,
    /// Resolved physical slots and symlink-expanded paths for active and whole-file orphan entries.
    pub target_locations: BTreeMap<RelPath, ResolvedTargetLocation>,
    /// Validated existing baseline records keyed by [`StateKey`].
    pub baselines: BTreeMap<StateKey, BaselineRecord>,
    /// Home-relative path to `<stateDir>` when `<stateDir>` resides beneath `--home`.
    pub state_dir_under_home: Option<RelPath>,
}

/// Typed root cause for non-clean drift outcomes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DriftDetail {
    /// Guarded live projection diverged structurally from both `Desired` and `Base`.
    Structural(Vec<DiffEntry>),
    /// Live target file contained invalid UTF-8 or syntax errors.
    ParseError(String),
    /// Single guarded mapping held both a canonical camelCase key and its `snake_case` alias.
    AmbiguousAlias(AmbiguousAlias),
}

/// Outcome classified for one active manifest entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileOutcome {
    /// Target already matches `Desired` semantics and mode (or optional file absent).
    Clean,
    /// Guarded content matches `Desired` cleanly, while POSIX permissions need adjustment.
    Chmod {
        /// Target manifest permissions.
        target_mode: FileMode,
    },
    /// Absent `createIfMissing = true` target queued for creation.
    Create,
    /// Clean live target matching `Base` queued for automatic update (`Graft(D, L)`).
    Update,
    /// Store symlink matching `retireSymlinkPrefixes` queued for atomic retirement.
    RetireSymlink,
    /// Unacknowledged local divergence halting `check`/`apply`.
    Drift(DriftDetail),
    /// Diverged or corrupted target queued for explicit `reset`.
    Reset {
        /// `true` when raw live bytes will be written to a `0600` backup first.
        backed_up: bool,
    },
}

/// Report item produced for one active manifest entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEvaluation {
    /// Managed path relative to `--home`.
    pub rel_path: RelPath,
    /// State key tracking this entry's baseline.
    pub state_key: StateKey,
    /// Evaluated lifecycle outcome.
    pub outcome: FileOutcome,
}

/// Outcome classified for one retired baseline entry no longer matched in `manifest.files`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OrphanOutcome {
    /// Partial-file orphan metadata dropped while leaving the live target intact.
    PartialRetired,
    /// Retired whole-file target was already missing or replaced by a symlink.
    AbsentOrSymlink,
    /// Retired whole-file regular target matched `Base` cleanly and was queued for removal.
    CleanWholeFile,
    /// Retired whole-file regular target diverged from `Base` or failed parsing.
    Drift(DriftDetail),
    /// Whole-file orphan queued for explicit `reset` removal (`0600` backup written if drifted).
    Reset {
        /// `true` when raw live bytes will be written to a `0600` backup first.
        backed_up: bool,
    },
}

/// Report item produced for one retired orphan baseline record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrphanEvaluation {
    /// Target path formerly tracked by this retired baseline.
    pub rel_path: RelPath,
    /// Baseline key retiring from `<stateDir>/baselines`.
    pub state_key: StateKey,
    /// Evaluated retirement outcome.
    pub outcome: OrphanOutcome,
}

/// Structured evaluation report rendered by `Report`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluationReport {
    /// Active CLI command.
    pub command: CommandKind,
    /// Resulting exit code (`0`, `1`, or `2`).
    pub exit_code: ExitCode,
    /// Whether this run was `--dry-run`.
    pub dry_run: bool,
    /// Home directory reported in plain and JSON outputs.
    pub home_dir: PathBuf,
    /// State directory reported in plain and JSON outputs.
    pub state_dir: PathBuf,
    /// Remediation prefix configured in the manifest.
    pub remediation_command: String,
    /// Evaluated active manifest entries in deterministic order.
    pub files: Vec<FileEvaluation>,
    /// Evaluated retired orphan baseline entries in deterministic order.
    pub orphans: Vec<OrphanEvaluation>,
}

/// Algebraic outcome guaranteeing zero disk mutation batch when read-only or halted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanOutcome {
    /// Side-effect-free inspection or `--dry-run` outcome.
    ReadOnly(EvaluationReport),
    /// Mutating `apply` halted by preflight drift (`exit 1`).
    HaltedDrift(EvaluationReport),
    /// Clean or explicit `reset` outcome paired with its transactional `CommitBatch`.
    Commit {
        /// Summary report to emit after commit.
        report: EvaluationReport,
        /// Staged filesystem and baseline operations.
        batch: CommitBatch,
    },
}

impl PlanOutcome {
    /// Unwraps the [`EvaluationReport`] after execution completes.
    #[must_use]
    pub fn into_report(self) -> EvaluationReport {
        match self {
            Self::ReadOnly(report) | Self::HaltedDrift(report) | Self::Commit { report, .. } => {
                report
            }
        }
    }
}

/// Typed validation and serialization failures surfaced during reconciliation planning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanError {
    /// Desired configuration failed parsing or violated Invariant I2.
    InvalidDesired(String),
    /// Manifest paths or backup suffixes collide across managed targets.
    Collision(String),
    /// Explicit reset selector did not match any managed manifest entry or retired whole-file baseline.
    UnknownResetTarget(String),
    /// Canonical document or baseline serialization failed.
    Serialization(String),
    /// Loaded snapshot omitted a required desired source or live inspection entry.
    MissingSnapshotData(String),
}

impl fmt::Display for PlanError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDesired(message)
            | Self::Collision(message)
            | Self::UnknownResetTarget(message)
            | Self::Serialization(message)
            | Self::MissingSnapshotData(message) => formatter.write_str(message),
        }
    }
}

impl Error for PlanError {}
