//! Imperative shell coordinating confined home verification, baseline stores, codecs, and planning.

architecture_component!(Engine);

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;
use std::path::Path;

use crate::codec::{self, CodecError, decode_baseline};
use crate::domain::{AbsDir, BaselineRecord, Cancel, Interrupted, Manifest, RelPath, StateKey};
use crate::plan::{
    EvaluationReport, LoadedSnapshot, PlanCommand, PlanError, PlanOutcome, PlanRequest, ResetScope,
    plan_reconciliation, validate_reset_targets,
};
use crate::store::{
    CommitFailure, ConfinedHome, IoFault, LockedTxnStore, ReadOnlyStore, StateDirLocation,
    TxnError, read_external_text,
};

/// Verified `--home` handle paired with its loaded manifest so downstream execution reuses confinement state.
#[derive(Debug)]
pub struct VerifiedSession {
    home: ConfinedHome,
    manifest: Manifest,
}

impl VerifiedSession {
    /// Returns the loaded and validated manifest.
    #[must_use]
    pub const fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// Returns the lexically normalized `--home` path.
    #[must_use]
    pub fn raw_home(&self) -> &Path {
        self.home.raw_home()
    }

    /// Returns the canonicalized `--home` path.
    #[must_use]
    pub fn canonical_home(&self) -> &Path {
        self.home.canonical_home()
    }
}

/// Operational engine failures mapping onto exit codes `2` (`Fatal`) or `130` (`Interrupted`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineError {
    /// Non-recoverable verification, parse, confinement, lock, or CAS failure (`exit 2`).
    Fatal(String),
    /// Execution canceled via host signal callback (`exit 130`).
    Interrupted,
}

impl fmt::Display for EngineError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fatal(message) => formatter.write_str(message),
            Self::Interrupted => formatter.write_str("interrupted by signal"),
        }
    }
}

impl Error for EngineError {}

impl From<IoFault> for EngineError {
    fn from(error: IoFault) -> Self {
        Self::Fatal(error.to_string())
    }
}

impl From<TxnError> for EngineError {
    fn from(error: TxnError) -> Self {
        match error {
            TxnError::Fault(fault) => Self::Fatal(fault.to_string()),
            TxnError::Interrupted(_) => Self::Interrupted,
        }
    }
}

impl From<CommitFailure> for EngineError {
    fn from(error: CommitFailure) -> Self {
        match error {
            CommitFailure::InterruptedBeforeCommit(_) => Self::Interrupted,
            CommitFailure::Staging(fault) | CommitFailure::Target(fault) => {
                Self::Fatal(fault.to_string())
            }
            CommitFailure::Baselines(fault) => Self::Fatal(fault.to_string()),
        }
    }
}

impl From<Interrupted> for EngineError {
    fn from(_: Interrupted) -> Self {
        Self::Interrupted
    }
}

impl From<CodecError> for EngineError {
    fn from(error: CodecError) -> Self {
        Self::Fatal(error.to_string())
    }
}

impl From<PlanError> for EngineError {
    fn from(error: PlanError) -> Self {
        Self::Fatal(error.to_string())
    }
}

/// Verifies `--home` before safely reading and parsing `manifest.json` (`UID 0` safety first).
pub fn verify_home_and_load_manifest(
    home_dir: &Path,
    manifest_path: &Path,
) -> Result<VerifiedSession, EngineError> {
    let abs_home =
        AbsDir::parse(home_dir).map_err(|error| EngineError::Fatal(error.to_string()))?;
    let home = ConfinedHome::open(&abs_home)?;
    let raw_manifest = read_external_text(manifest_path)?;
    let manifest = codec::parse_manifest(&raw_manifest)?;
    Ok(VerifiedSession { home, manifest })
}

/// Executes a validated [`PlanRequest`] using capability-split storage and atomic commits.
pub fn execute(
    session: &VerifiedSession,
    request: &PlanRequest,
    cancel: &dyn Cancel,
) -> Result<EvaluationReport, EngineError> {
    cancel.checkpoint()?;

    let manifest = session.manifest();
    let home = &session.home;
    let abs_state_dir =
        AbsDir::parse(&request.state_dir).map_err(|error| EngineError::Fatal(error.to_string()))?;
    let state_location = home.classify_state_dir(&abs_state_dir)?;
    let state_dir_under_home = state_location.under_home().cloned();

    if request.command.is_read_only() {
        let ro_store = ReadOnlyStore::try_open(home, &state_location)?;
        let snapshot = build_snapshot(
            manifest,
            home,
            ro_store.raw_baselines(),
            state_dir_under_home,
            cancel,
        )?;
        let outcome = plan_reconciliation(manifest, request, &snapshot)?;
        return Ok(outcome.into_report());
    }

    validate_mutating_reset_targets(manifest, home, &state_location, &request.command, cancel)?;

    let txn_store = LockedTxnStore::acquire_locked(home, &state_location, cancel)?;
    let snapshot = build_snapshot(
        manifest,
        home,
        txn_store.raw_baselines(),
        state_dir_under_home,
        cancel,
    )?;
    let outcome = plan_reconciliation(manifest, request, &snapshot)?;

    match outcome {
        PlanOutcome::ReadOnly(report) | PlanOutcome::HaltedDrift(report) => Ok(report),
        PlanOutcome::Commit { report, batch } => {
            txn_store.commit(&batch, cancel)?;
            Ok(report)
        }
    }
}

fn validate_mutating_reset_targets(
    manifest: &Manifest,
    home: &ConfinedHome,
    state_location: &StateDirLocation,
    command: &PlanCommand,
    cancel: &dyn Cancel,
) -> Result<(), EngineError> {
    let PlanCommand::Reset {
        scope: ResetScope::Targets(selected),
        ..
    } = command
    else {
        return Ok(());
    };

    if validate_reset_targets(manifest, selected, []).is_ok() {
        return Ok(());
    }

    let ro_store = ReadOnlyStore::try_open(home, state_location)?;
    let baselines = decode_all_baselines(ro_store.raw_baselines(), cancel)?;
    validate_reset_targets(manifest, selected, baselines.values())?;
    Ok(())
}

fn build_snapshot(
    manifest: &Manifest,
    home: &ConfinedHome,
    raw_baselines: &BTreeMap<StateKey, String>,
    state_dir_under_home: Option<RelPath>,
    cancel: &dyn Cancel,
) -> Result<LoadedSnapshot, EngineError> {
    let baselines = decode_all_baselines(raw_baselines, cancel)?;
    let active_paths: BTreeSet<&RelPath> =
        manifest.files().iter().map(|file| &file.rel_path).collect();

    let mut desired_sources = BTreeMap::new();
    let mut live_targets = BTreeMap::new();
    let mut target_locations = BTreeMap::new();

    for file in manifest.files() {
        cancel.checkpoint()?;
        let desired_text = read_external_text(file.desired_source_path.as_path())?;
        let inspected = home.inspect_target(&file.rel_path, manifest.retire_symlink_prefixes())?;
        desired_sources.insert(file.rel_path.clone(), desired_text);
        live_targets.insert(file.rel_path.clone(), inspected.target);
        target_locations.insert(file.rel_path.clone(), inspected.location);
    }

    let mut orphan_targets = BTreeMap::new();
    for record in baselines.values() {
        cancel.checkpoint()?;
        if active_paths.contains(&record.rel_path) || !record.domain.is_whole_file() {
            continue;
        }
        if orphan_targets.contains_key(&record.rel_path) {
            continue;
        }
        let inspected = home.inspect_orphan(&record.rel_path)?;
        orphan_targets.insert(record.rel_path.clone(), inspected.target);
        target_locations.insert(record.rel_path.clone(), inspected.location);
    }

    Ok(LoadedSnapshot {
        desired_sources,
        live_targets,
        orphan_targets,
        target_locations,
        baselines,
        state_dir_under_home,
    })
}

fn decode_all_baselines(
    raw_baselines: &BTreeMap<StateKey, String>,
    cancel: &dyn Cancel,
) -> Result<BTreeMap<StateKey, BaselineRecord>, EngineError> {
    let mut baselines = BTreeMap::new();
    for (state_key, raw_text) in raw_baselines {
        cancel.checkpoint()?;
        let record = decode_baseline(state_key, raw_text)?;
        baselines.insert(state_key.clone(), record);
    }
    Ok(baselines)
}
