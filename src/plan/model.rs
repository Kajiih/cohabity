//! Pure semantic planning algebra: observed [`Condition`], semantic [`PlanAction`], and
//! payload-free [`ExecutedPlan`] views for reporting.

use std::collections::{BTreeMap, BTreeSet};

use crate::diff::Patch;
use crate::domain::{
    AmbiguousAlias, BaselineRecord, Diagnostic, DriftIgnore, FileMode, GroupName, ManifestFile,
    ObservedMode, RelPath, StateKey, Val,
};
use crate::optic::{OwnershipOptic, ProjectError, ValidatedDesired};

use super::reconcile::Conflict;

/// Parsed live state of one selected active target supplied to the planner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActiveLiveState {
    /// Target file does not exist on disk.
    Missing,
    /// Target leaf is a store symlink eligible for atomic retirement.
    RetireSymlink,
    /// Target leaf is a regular file with observed POSIX mode and decoded document (or parse error).
    Regular {
        /// Observed POSIX permission bits (`st_mode & 0o7777`).
        mode: ObservedMode,
        /// Parsed configuration tree, or a UTF-8/syntax error message.
        doc: Result<Val, String>,
    },
}

/// Validated desired document paired with its manifest entry and parsed live state.
#[derive(Debug, Clone)]
pub struct ActiveTargetInput<'manifest> {
    /// Manifest target definition.
    pub file: &'manifest ManifestFile,
    /// Desired document proven to satisfy Invariant `I2`.
    pub validated: ValidatedDesired,
    /// Parsed live state beneath the home directory.
    pub live: ActiveLiveState,
}

/// Parsed live state of one selected retired orphan baseline supplied to the planner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OrphanLiveState {
    /// Retired partial-file orphan whose live file is never touched.
    PartialOrphan,
    /// Retired whole-file orphan whose live file is absent or replaced by a leaf symlink.
    AbsentOrSymlink,
    /// Retired whole-file regular file with decoded document (or parse error).
    Regular {
        /// Parsed configuration tree, or a UTF-8/syntax error message.
        doc: Result<Val, String>,
    },
}

/// Selected retired baseline paired with its parsed live state.
#[derive(Debug, Clone)]
pub struct OrphanTargetInput<'base> {
    /// Persisted baseline record.
    pub record: &'base BaselineRecord,
    /// Parsed live state beneath the home directory.
    pub live: OrphanLiveState,
}

/// Complete, preflight-verified inputs for one pure reconciliation planning pass.
#[derive(Debug, Default)]
pub struct ReconcileInputs<'a> {
    /// Selected active targets in manifest order.
    pub active: Vec<ActiveTargetInput<'a>>,
    /// Selected retired baselines in `(rel_path, state_key)` order.
    pub orphans: Vec<OrphanTargetInput<'a>>,
}

/// Identity of a managed target or retired baseline inside a [`Plan`] or [`ExecutedPlan`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetId {
    /// Target path relative to the home directory.
    pub path: RelPath,
    /// Baseline `stateKey`.
    pub key: StateKey,
    /// Optional disjoint group identifier.
    pub group: Option<GroupName>,
    /// `true` when the entry comes from a retired baseline absent from `manifest.files`.
    pub retired: bool,
}

/// Why a retired baseline is dropped without modifying any live target file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    /// Retired partial-file baseline whose live file is preserved untouched.
    PartialOrphan,
    /// Retired whole-file baseline whose live file is already absent or replaced by a symlink.
    AbsentOrSymlink,
}

impl DropReason {
    /// Returns the canonical lowercase wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PartialOrphan => "partial_orphan",
            Self::AbsentOrSymlink => "absent_or_symlink",
        }
    }
}

/// Clean pending change observed on disk relative to the manifest and baseline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// Absent target with `createIfMissing: true`.
    Create,
    /// Leaf symlink matching `retireSymlinkPrefixes`.
    RetireSymlink,
    /// Clean regular file whose POSIX permission bits differ from `manifest.mode`.
    Chmod {
        /// Current observed permission bits (`st_mode & 0o7777`).
        from: ObservedMode,
        /// Desired file mode.
        to: FileMode,
    },
    /// Clean regular file whose guarded pointers converge cleanly to `desired`.
    Update(Patch),
    /// Retired whole-file regular target still matching its baseline.
    Unlink,
    /// Retired baseline dropped without modifying any live target file.
    DropBaseline(DropReason),
}

/// Unacknowledged drift observed on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Drift {
    /// Structural mismatch across `base`, `desired`, and `live`.
    Structural(Conflict),
    /// Live file is not valid UTF-8 or failed format parsing.
    ParseError(String),
    /// Live file has colliding `protojson` aliases in a guarded path or runtime hole.
    AmbiguousAlias(AmbiguousAlias),
    /// An unowned routing ancestor held a non-mapping value on disk (payload withheld).
    NonMappingAncestor {
        /// Canonical RFC 6901 pointer to the non-mapping ancestor (`""` for document root).
        pointer: String,
    },
}

/// Command-free classification of one target on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Condition {
    /// Live target matches the manifest (and optional baseline state is healthy or self-healed).
    Converged,
    /// Live target or retired baseline has a clean pending change.
    Pending(Change),
    /// Live target has unacknowledged drift.
    Drifted(Drift),
}

/// Discriminator for planned or executed target filesystem operations (free of byte payloads).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetOpKind {
    /// Create a previously absent target file.
    Create,
    /// Atomically replace a retired store symlink.
    RetireSymlink,
    /// Atomically replace an existing regular file.
    ReplaceRegular,
    /// Repair permissions on a clean regular file without touching bytes.
    ChmodRegular,
    /// Remove a retired whole-file regular target.
    UnlinkRegular,
}

impl TargetOpKind {
    /// Returns the canonical lowercase wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::RetireSymlink => "retire_symlink",
            Self::ReplaceRegular => "replace_regular",
            Self::ChmodRegular => "chmod_regular",
            Self::UnlinkRegular => "unlink_regular",
        }
    }
}

/// Semantic target file mutation produced by the planner before codec rendering or POSIX CAS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetAction {
    /// Create a previously absent target file (`createIfMissing = true`; never backs up).
    Create {
        /// Structured tree to encode and write.
        tree: Val,
        /// Desired file mode.
        mode: FileMode,
    },
    /// Atomically replace a retired store symlink (never backs up).
    RetireSymlink {
        /// Structured tree to encode and write.
        tree: Val,
        /// Desired file mode.
        mode: FileMode,
    },
    /// Atomically replace an existing regular file, optionally backing up live drift (`0600`).
    ReplaceRegular {
        /// Structured grafted/desired tree to encode and write.
        tree: Val,
        /// Desired file mode.
        mode: FileMode,
        /// `true` on forced drift override (`reset`) or `reset` updates carrying active ignores;
        /// `false` on convergent updates.
        backup: bool,
    },
    /// Repair permissions on a clean regular file without rewriting bytes.
    ChmodRegular {
        /// Desired file mode.
        mode: FileMode,
    },
    /// Remove a retired whole-file regular target, optionally backing up live drift (`0600`).
    UnlinkRegular {
        /// `true` on forced removal of drifted or unparseable orphans; `false` when clean.
        backup: bool,
    },
}

impl TargetAction {
    /// Returns the payload-free wire discriminator of this target operation.
    #[must_use]
    pub const fn kind(&self) -> TargetOpKind {
        match self {
            Self::Create { .. } => TargetOpKind::Create,
            Self::RetireSymlink { .. } => TargetOpKind::RetireSymlink,
            Self::ReplaceRegular { .. } => TargetOpKind::ReplaceRegular,
            Self::ChmodRegular { .. } => TargetOpKind::ChmodRegular,
            Self::UnlinkRegular { .. } => TargetOpKind::UnlinkRegular,
        }
    }

    /// Returns `true` when this target operation writes a `0600` pre-reset backup.
    #[must_use]
    pub const fn has_backup(&self) -> bool {
        match self {
            Self::ReplaceRegular { backup, .. } | Self::UnlinkRegular { backup } => *backup,
            Self::Create { .. } | Self::RetireSymlink { .. } | Self::ChmodRegular { .. } => false,
        }
    }
}

/// Borrowed view of a [`BaselineAction`] guaranteeing `remove != upsert.state_key` on migrations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BaselineActionKind<'action> {
    /// Create or update one baseline record.
    Upsert(&'action BaselineRecord),
    /// Remove one stale or retired baseline key.
    Remove(&'action StateKey),
    /// Persist a new baseline record and remove a distinct superseded key.
    Migrate {
        /// Replacement baseline record.
        upsert: &'action BaselineRecord,
        /// Superseded baseline key (`remove != upsert.state_key`).
        remove: &'action StateKey,
    },
}

/// Non-empty semantic baseline metadata mutation attached to a [`PlanItem`].
///
/// Migrations enforce `remove != upsert.state_key` at construction time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselineAction(BaselineActionInner);

impl BaselineAction {
    /// Builds a single baseline removal.
    #[must_use]
    pub const fn remove(key: StateKey) -> Self {
        Self(BaselineActionInner::Remove(key))
    }

    /// Builds `Upsert` when `remove` is absent or matches `upsert.state_key`, else `Migrate`.
    #[must_use]
    pub fn upsert_or_migrate(upsert: BaselineRecord, remove: Option<StateKey>) -> Self {
        match remove {
            Some(old_key) if old_key != upsert.state_key => Self(BaselineActionInner::Migrate {
                upsert,
                remove: old_key,
            }),
            _ => Self(BaselineActionInner::Upsert(upsert)),
        }
    }

    /// Returns the structured semantic kind of this baseline mutation.
    #[must_use]
    pub const fn kind(&self) -> BaselineActionKind<'_> {
        match &self.0 {
            BaselineActionInner::Upsert(record) => BaselineActionKind::Upsert(record),
            BaselineActionInner::Remove(key) => BaselineActionKind::Remove(key),
            BaselineActionInner::Migrate { upsert, remove } => {
                BaselineActionKind::Migrate { upsert, remove }
            }
        }
    }

    /// Projects into a payload-free summary for reporting and remediation expansion.
    #[must_use]
    pub fn summarize(&self) -> BaselineActionSummary {
        match &self.0 {
            BaselineActionInner::Upsert(_) => BaselineActionSummary::Upsert,
            BaselineActionInner::Remove(key) => BaselineActionSummary::Remove(key.clone()),
            BaselineActionInner::Migrate { upsert, remove } => BaselineActionSummary::Migrate {
                upsert: upsert.state_key.clone(),
                remove: remove.clone(),
            },
        }
    }
}

/// Policy-derived semantic action planned for one [`PlanItem`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanAction {
    /// Nothing to write to disk or `<stateDir>`.
    None,
    /// Non-empty baseline metadata write/removal only (no target file touched).
    Baseline(BaselineAction),
    /// Target file mutation paired with its optional baseline update.
    Target {
        /// Semantic target mutation.
        op: TargetAction,
        /// Optional baseline metadata update persisted after target commit.
        baseline: Option<BaselineAction>,
    },
    /// Blocked by unacknowledged drift under [`super::PlanPolicy::Converge`].
    Blocked,
}

impl PlanAction {
    /// Returns `true` when this action mutates a target file on disk.
    #[must_use]
    pub const fn is_target(&self) -> bool {
        matches!(self, Self::Target { .. })
    }

    /// Returns `true` when this action is blocked by drift.
    #[must_use]
    pub const fn is_blocked(&self) -> bool {
        matches!(self, Self::Blocked)
    }

    /// Returns `true` when this action performs at least one target or baseline mutation.
    #[must_use]
    pub const fn has_mutation(&self) -> bool {
        matches!(self, Self::Target { .. } | Self::Baseline(_))
    }

    /// Returns `true` when this action writes a `0600` backup to discard drift.
    #[cfg(test)]
    #[must_use]
    pub const fn needs_backup(&self) -> bool {
        matches!(self, Self::Target { op, .. } if op.has_backup())
    }

    /// Projects into a payload-free [`ExecutedAction`] dropping all structured trees and records.
    #[must_use]
    pub fn summarize(&self) -> ExecutedAction {
        match self {
            Self::None => ExecutedAction::None,
            Self::Baseline(baseline) => ExecutedAction::Baseline(baseline.summarize()),
            Self::Target { op, baseline } => ExecutedAction::Target {
                kind: op.kind(),
                backup: op.has_backup(),
                baseline: baseline.as_ref().map(BaselineAction::summarize),
            },
            Self::Blocked => ExecutedAction::Blocked,
        }
    }
}

/// Single evaluated manifest target or retired baseline inside a [`Plan`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanItem {
    /// Identity (`path`, `key`, `group`, `retired`).
    pub target: TargetId,
    /// Observed on-disk condition independent of the CLI verb.
    pub condition: Condition,
    /// Semantic action chosen under the requested policy.
    pub action: PlanAction,
    /// Currently active host-local drift ignores preserved for this target.
    pub active_ignores: Vec<DriftIgnore>,
    /// Total stored drift ignores retained in the target's baseline after this planned action.
    pub stored_ignore_count: usize,
    /// `true` when unapplied structural drift on this active target can be waived via `ignore`.
    pub ignore_eligible: bool,
}

/// Payload-free summary of a baseline mutation retained in [`ExecutedPlan`] for reporting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BaselineActionSummary {
    /// Create or update one baseline record.
    Upsert,
    /// Remove one stale or retired baseline key.
    Remove(StateKey),
    /// Persist replacement key `upsert` and remove superseded key `remove`.
    Migrate {
        /// Replacement baseline key.
        upsert: StateKey,
        /// Superseded baseline key.
        remove: StateKey,
    },
}

/// Payload-free action summary retained in [`ExecutedPlan`] for reporting (zero trees or byte buffers).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecutedAction {
    /// Nothing to write to disk or `<stateDir>`.
    None,
    /// Baseline metadata mutation only.
    Baseline(BaselineActionSummary),
    /// Target file mutation paired with its backup flag and optional baseline summary.
    Target {
        /// Target operation kind.
        kind: TargetOpKind,
        /// Whether a `0600` pre-reset backup is written.
        backup: bool,
        /// Optional baseline metadata update.
        baseline: Option<BaselineActionSummary>,
    },
    /// Blocked by unacknowledged drift under [`super::PlanPolicy::Converge`].
    Blocked,
}

impl ExecutedAction {
    /// Returns `true` when this action mutates a target file on disk.
    #[must_use]
    pub const fn is_target(&self) -> bool {
        matches!(self, Self::Target { .. })
    }

    /// Returns `true` when this action writes a `0600` backup to discard drift.
    #[must_use]
    pub const fn needs_backup(&self) -> bool {
        matches!(self, Self::Target { backup: true, .. })
    }
}

/// Coarse aggregate verdict folded from a [`Plan`] or [`ExecutedPlan`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Every item is converged and no baseline write is needed.
    Clean,
    /// Zero target file mutations, and at least one baseline metadata write/removal.
    Housekeeping,
    /// At least one target file mutation is planned and nothing is blocked by drift.
    Pending,
    /// At least one item is blocked by unacknowledged drift.
    Drift,
}

impl Verdict {
    /// Returns the canonical lowercase wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::Housekeeping => "housekeeping",
            Self::Pending => "pending",
            Self::Drift => "drift",
        }
    }
}

/// Exact item counts folded directly from items.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PlanCounts {
    /// Total evaluated entries (active + retired).
    pub total: usize,
    /// Entries with [`Condition::Converged`].
    pub converged: usize,
    /// Entries with [`Condition::Pending`].
    pub pending: usize,
    /// Entries with [`Condition::Drifted`].
    pub drifted: usize,
    /// Retired orphan baseline entries.
    pub retired: usize,
    /// Entries with a target file mutation.
    pub target_mutations: usize,
    /// Entries with baseline-only housekeeping.
    pub housekeeping: usize,
    /// Entries blocked by drift.
    pub blocked: usize,
}

/// Derived summary projection of a [`Plan`] or [`ExecutedPlan`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlanSummary {
    /// Aggregate verdict implied by [`Self::counts`].
    pub verdict: Verdict,
    /// Exact folded item counts.
    pub counts: PlanCounts,
}

/// How the shell ran a [`Plan`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionMode {
    /// Read-only inspection verb (`status`, `diff`, `check`).
    Inspect,
    /// Preview of a mutating verb (`apply --dry-run`, `reset --dry-run`, `ignore --dry-run`).
    DryRun,
    /// Live mutating verb (`apply`, `reset`, `ignore`).
    Execute,
}

impl ExecutionMode {
    /// Returns the canonical lowercase wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Inspect => "inspect",
            Self::DryRun => "dry_run",
            Self::Execute => "execute",
        }
    }
}

/// Per-entry execution status after running (or skipping) a commit.
///
/// Reflects the durability of each entry's own planned target and baseline steps (`NotAttempted`
/// → `Partial` → `Applied` monotonically; never reports an un-`fsync`ed baseline mutation as
/// `Applied`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryResult {
    /// Not executed (read-only, dry-run, blocked, no-op, or skipped after an earlier failure).
    NotAttempted,
    /// Every planned target and baseline operation for this entry completed durably.
    Applied,
    /// Part of this entry was published on disk (backup, target write, or baseline rename/unlink),
    /// while a later step on this entry or its directory `fsync` did not complete.
    Partial {
        /// Diagnostic when this entry's own post-mutation target or baseline step failed (`None`
        /// when skipped or waiting on an unfinished directory `fsync`).
        diagnostic: Option<Diagnostic>,
    },
    /// Failed before publishing any mutation for this entry's own planned operations.
    Failed(Diagnostic),
}

/// One payload-free planned entry paired with its execution [`EntryResult`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutedItem {
    /// Identity (`path`, `key`, `group`, `retired`).
    pub target: TargetId,
    /// Observed on-disk condition independent of the CLI verb.
    pub condition: Condition,
    /// Payload-free summary of the planned action.
    pub action: ExecutedAction,
    /// Observed commit result for this entry.
    pub result: EntryResult,
    /// Currently active host-local drift ignores preserved for this target.
    pub active_ignores: Vec<DriftIgnore>,
    /// Total stored drift ignores retained in the target's baseline after this planned action.
    pub stored_ignore_count: usize,
    /// `true` when unapplied structural drift on this active target can be waived via `ignore`.
    pub ignore_eligible: bool,
}

/// Pure reconciliation plan containing no invocation paths, CLI flags, byte payloads, or exit codes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    /// Active entries in manifest order followed by retired baselines sorted by `(path, key)`.
    pub items: Vec<PlanItem>,
}

impl Plan {
    /// Returns `true` when no item is [`PlanAction::Blocked`].
    #[must_use]
    pub fn is_committable(&self) -> bool {
        !self.items.iter().any(|item| item.action.is_blocked())
    }

    /// Returns `true` when the plan is committable and has at least one target or baseline write.
    #[must_use]
    pub fn has_committable_mutations(&self) -> bool {
        self.is_committable() && self.items.iter().any(|item| item.action.has_mutation())
    }

    /// Folds exact counts and aggregate [`Verdict`] across [`Self::items`].
    #[cfg(test)]
    #[must_use]
    pub fn summary(&self) -> PlanSummary {
        summarize_rows(self.items.iter().map(|item| SummaryRow {
            retired: item.target.retired,
            condition: &item.condition,
            action_bucket: match &item.action {
                PlanAction::None => ActionBucket::None,
                PlanAction::Baseline(_) => ActionBucket::Baseline,
                PlanAction::Target { .. } => ActionBucket::Target,
                PlanAction::Blocked => ActionBucket::Blocked,
            },
        }))
    }

    /// Projects this plan into a payload-free [`ExecutedPlan`] with every entry marked `NotAttempted`.
    #[must_use]
    pub fn into_executed_not_run(self, mode: ExecutionMode) -> ExecutedPlan {
        self.into_executed_with(mode, |_| EntryResult::NotAttempted)
    }

    /// Projects this plan into a payload-free [`ExecutedPlan`] after a full clean commit.
    #[must_use]
    pub fn into_executed_committed(self, mode: ExecutionMode) -> ExecutedPlan {
        self.into_executed_with(mode, |item| {
            if item.action.has_mutation() {
                EntryResult::Applied
            } else {
                EntryResult::NotAttempted
            }
        })
    }

    /// Projects this plan into a payload-free [`ExecutedPlan`] using `classify` per item.
    #[must_use]
    pub fn into_executed_with(
        self,
        mode: ExecutionMode,
        mut classify: impl FnMut(&PlanItem) -> EntryResult,
    ) -> ExecutedPlan {
        let items = self
            .items
            .into_iter()
            .map(|item| {
                let result = classify(&item);
                let action = item.action.summarize();
                ExecutedItem {
                    target: item.target,
                    condition: item.condition,
                    action,
                    result,
                    active_ignores: item.active_ignores,
                    stored_ignore_count: item.stored_ignore_count,
                    ignore_eligible: item.ignore_eligible,
                }
            })
            .collect();
        ExecutedPlan { items, mode }
    }
}

/// Payload-free execution-annotated plan passed from `Engine` through `Cli` into `Report`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutedPlan {
    /// Evaluated items paired with their execution results.
    pub items: Vec<ExecutedItem>,
    /// Execution mode requested for this run.
    pub mode: ExecutionMode,
}

impl ExecutedPlan {
    /// Folds exact counts and aggregate [`Verdict`] across [`Self::items`].
    #[must_use]
    pub fn summary(&self) -> PlanSummary {
        summarize_rows(self.items.iter().map(|item| SummaryRow {
            retired: item.target.retired,
            condition: &item.condition,
            action_bucket: match &item.action {
                ExecutedAction::None => ActionBucket::None,
                ExecutedAction::Baseline(_) => ActionBucket::Baseline,
                ExecutedAction::Target { .. } => ActionBucket::Target,
                ExecutedAction::Blocked => ActionBucket::Blocked,
            },
        }))
    }

    /// Returns deduplicated state keys needed to reset unapplied drifted entries, expanding through
    /// active baseline migrations and reset-eligible baseline removals so emitted `reset -k`
    /// commands never hit `scope_collision`.
    #[must_use]
    pub fn unapplied_drift_keys(&self) -> Vec<&StateKey> {
        let mut keys = Vec::new();
        let mut seen = BTreeSet::new();
        for executed in &self.items {
            if matches!(executed.condition, Condition::Drifted(_))
                && executed.result != EntryResult::Applied
            {
                let key = &executed.target.key;
                if seen.insert(key) {
                    keys.push(key);
                }
            }
        }
        if keys.is_empty() {
            return keys;
        }
        let releases: BTreeMap<String, &StateKey> = self
            .items
            .iter()
            .filter(|executed| {
                !matches!(
                    executed.condition,
                    Condition::Pending(Change::DropBaseline(DropReason::PartialOrphan))
                )
            })
            .filter_map(|executed| {
                let summary = match &executed.action {
                    ExecutedAction::Baseline(summary) => Some(summary),
                    ExecutedAction::Target { baseline, .. } => baseline.as_ref(),
                    ExecutedAction::None | ExecutedAction::Blocked => None,
                }?;
                match summary {
                    BaselineActionSummary::Migrate { remove, .. }
                    | BaselineActionSummary::Remove(remove) => {
                        Some((remove.lowercase_key(), &executed.target.key))
                    }
                    BaselineActionSummary::Upsert => None,
                }
            })
            .collect();
        let mut cursor = 0usize;
        while cursor < keys.len() {
            let current_lower = keys[cursor].lowercase_key();
            if let Some(&dependent_key) = releases.get(&current_lower)
                && seen.insert(dependent_key)
            {
                keys.push(dependent_key);
            }
            cursor += 1;
        }
        keys
    }

    /// Returns deduplicated state keys of active drifted entries eligible for `cohabity ignore`.
    #[must_use]
    pub fn unapplied_ignore_keys(&self) -> Vec<&StateKey> {
        let mut keys = Vec::new();
        let mut seen = BTreeSet::new();
        for executed in &self.items {
            if executed.ignore_eligible
                && matches!(executed.condition, Condition::Drifted(_))
                && executed.result != EntryResult::Applied
                && seen.insert(&executed.target.key)
            {
                keys.push(&executed.target.key);
            }
        }
        keys
    }
}

/// Two-variant drift policy shared by non-`ignore` active and orphan evaluators.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DriftPolicy {
    Converge,
    Force,
}

impl DriftPolicy {
    pub(super) const fn is_force(self) -> bool {
        matches!(self, Self::Force)
    }
}

/// Classified condition/action pair shared by active and orphan evaluators.
pub(super) struct ClassifiedOutcome {
    pub(super) condition: Condition,
    pub(super) action: PlanAction,
    pub(super) active_ignores: Vec<DriftIgnore>,
    pub(super) stored_ignore_count: usize,
    pub(super) ignore_eligible: bool,
}

impl ClassifiedOutcome {
    pub(super) const fn plain(condition: Condition, action: PlanAction) -> Self {
        Self {
            condition,
            action,
            active_ignores: Vec::new(),
            stored_ignore_count: 0,
            ignore_eligible: false,
        }
    }

    pub(super) const fn with_ignores(
        condition: Condition,
        action: PlanAction,
        active_ignores: Vec<DriftIgnore>,
    ) -> Self {
        let stored_ignore_count = active_ignores.len();
        Self {
            condition,
            action,
            active_ignores,
            stored_ignore_count,
            ignore_eligible: false,
        }
    }

    pub(super) fn into_plan_item(self, target: TargetId) -> PlanItem {
        PlanItem {
            target,
            condition: self.condition,
            action: self.action,
            active_ignores: self.active_ignores,
            stored_ignore_count: self.stored_ignore_count,
            ignore_eligible: self.ignore_eligible,
        }
    }
}

/// Projects a decoded live document through `optic` or converts parse/projection errors into [`Drift`].
pub(super) enum LiveProjection {
    Ready { tree: Val, projection: Val },
    Drifted { drift: Drift, tree: Option<Val> },
}

pub(super) fn project_live_doc(doc: Result<Val, String>, optic: &OwnershipOptic) -> LiveProjection {
    let live_tree = match doc {
        Ok(tree) => tree,
        Err(message) => {
            return LiveProjection::Drifted {
                drift: Drift::ParseError(message),
                tree: None,
            };
        }
    };
    match optic.project(&live_tree) {
        Ok(projection) => LiveProjection::Ready {
            tree: live_tree,
            projection,
        },
        Err(ProjectError::AmbiguousAlias(alias_conflict)) => LiveProjection::Drifted {
            drift: Drift::AmbiguousAlias(alias_conflict),
            tree: Some(live_tree),
        },
        Err(ProjectError::NonMappingAncestor { pointer }) => LiveProjection::Drifted {
            drift: Drift::NonMappingAncestor { pointer },
            tree: Some(live_tree),
        },
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum BaselineActionInner {
    Upsert(BaselineRecord),
    Remove(StateKey),
    Migrate {
        upsert: BaselineRecord,
        remove: StateKey,
    },
}

struct SummaryRow<'a> {
    retired: bool,
    condition: &'a Condition,
    action_bucket: ActionBucket,
}

#[derive(Clone, Copy)]
enum ActionBucket {
    None,
    Baseline,
    Target,
    Blocked,
}

fn summarize_rows<'a>(rows: impl Iterator<Item = SummaryRow<'a>>) -> PlanSummary {
    let mut counts = PlanCounts::default();
    for row in rows {
        counts.total += 1;
        if row.retired {
            counts.retired += 1;
        }
        match row.condition {
            Condition::Converged => counts.converged += 1,
            Condition::Pending(_) => counts.pending += 1,
            Condition::Drifted(_) => counts.drifted += 1,
        }
        match row.action_bucket {
            ActionBucket::None => {}
            ActionBucket::Baseline => counts.housekeeping += 1,
            ActionBucket::Target => counts.target_mutations += 1,
            ActionBucket::Blocked => counts.blocked += 1,
        }
    }
    let verdict = if counts.blocked > 0 {
        Verdict::Drift
    } else if counts.target_mutations > 0 {
        Verdict::Pending
    } else if counts.housekeeping > 0 {
        Verdict::Housekeeping
    } else {
        Verdict::Clean
    };
    PlanSummary { verdict, counts }
}
