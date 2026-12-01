//! Imperative shell coordinating confined home verification, baseline stores, codecs, and planning.

architecture_component!(Engine);

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;
use std::path::Path;

use crate::codec::{self, CodecError, decode_baseline};
use crate::domain::{BaselineRecord, Manifest, RelPath, StateKey};
use crate::plan::{
    EvaluationReport, LoadedSnapshot, PlanCommand, PlanError, PlanOutcome, PlanRequest, ResetScope,
    plan_reconciliation, validate_reset_targets,
};
use crate::store::{
    ConfinedHome, LockedTxnStore, ReadOnlyStore, StateDirLocation, StoreError, classify_state_dir,
    inspect_orphan_target_in_home, inspect_target_in_home, read_external_text, verify_home_dir,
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

impl From<StoreError> for EngineError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::Fatal(message) => Self::Fatal(message),
            StoreError::Interrupted => Self::Interrupted,
        }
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
    let home = verify_home_dir(home_dir)?;
    let raw_manifest = read_external_text(manifest_path)?;
    let manifest = codec::parse_manifest(&raw_manifest)?;
    Ok(VerifiedSession { home, manifest })
}

/// Executes a validated [`PlanRequest`] using capability-split storage and atomic commits.
pub fn execute<F>(
    session: &VerifiedSession,
    request: &PlanRequest,
    mut should_interrupt: F,
) -> Result<EvaluationReport, EngineError>
where
    F: FnMut() -> bool,
{
    if should_interrupt() {
        return Err(EngineError::Interrupted);
    }

    let manifest = session.manifest();
    let home = &session.home;
    let state_location = classify_state_dir(home, &request.state_dir)?;
    let state_dir_under_home = match &state_location {
        StateDirLocation::UnderHome(rel_path) => Some(rel_path.clone()),
        StateDirLocation::External(_) => None,
    };

    if request.command.is_read_only() {
        let ro_store = ReadOnlyStore::try_open(home, &state_location)?;
        let snapshot = build_snapshot(
            manifest,
            home,
            ro_store.raw_baselines(),
            state_dir_under_home,
            &mut should_interrupt,
        )?;
        let outcome = plan_reconciliation(manifest, request, &snapshot)?;
        return Ok(outcome.into_report());
    }

    validate_mutating_reset_targets(
        manifest,
        home,
        &state_location,
        &request.command,
        &mut should_interrupt,
    )?;

    let txn_store = LockedTxnStore::acquire_locked(home, &state_location, &mut should_interrupt)?;
    let snapshot = build_snapshot(
        manifest,
        home,
        txn_store.raw_baselines(),
        state_dir_under_home,
        &mut should_interrupt,
    )?;
    let outcome = plan_reconciliation(manifest, request, &snapshot)?;

    match outcome {
        PlanOutcome::ReadOnly(report) | PlanOutcome::HaltedDrift(report) => Ok(report),
        PlanOutcome::Commit { report, batch } => {
            txn_store.commit(home, &batch, &mut should_interrupt)?;
            Ok(report)
        }
    }
}

fn validate_mutating_reset_targets(
    manifest: &Manifest,
    home: &ConfinedHome,
    state_location: &StateDirLocation,
    command: &PlanCommand,
    should_interrupt: &mut dyn FnMut() -> bool,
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
    let baselines = decode_all_baselines(ro_store.raw_baselines(), should_interrupt)?;
    validate_reset_targets(manifest, selected, baselines.values())?;
    Ok(())
}

fn build_snapshot(
    manifest: &Manifest,
    home: &ConfinedHome,
    raw_baselines: &BTreeMap<StateKey, String>,
    state_dir_under_home: Option<RelPath>,
    should_interrupt: &mut dyn FnMut() -> bool,
) -> Result<LoadedSnapshot, EngineError> {
    let baselines = decode_all_baselines(raw_baselines, should_interrupt)?;
    let active_paths: BTreeSet<&RelPath> =
        manifest.files().iter().map(|file| &file.rel_path).collect();

    let mut desired_sources = BTreeMap::new();
    let mut live_targets = BTreeMap::new();
    let mut target_locations = BTreeMap::new();

    for file in manifest.files() {
        if should_interrupt() {
            return Err(EngineError::Interrupted);
        }
        let desired_text = read_external_text(file.desired_source_path.as_path())?;
        let inspected =
            inspect_target_in_home(home, &file.rel_path, manifest.retire_symlink_prefixes())?;
        desired_sources.insert(file.rel_path.clone(), desired_text);
        live_targets.insert(file.rel_path.clone(), inspected.target);
        target_locations.insert(file.rel_path.clone(), inspected.location);
    }

    let mut orphan_targets = BTreeMap::new();
    for record in baselines.values() {
        if should_interrupt() {
            return Err(EngineError::Interrupted);
        }
        if active_paths.contains(&record.rel_path) || !record.domain.is_whole_file() {
            continue;
        }
        if orphan_targets.contains_key(&record.rel_path) {
            continue;
        }
        let inspected = inspect_orphan_target_in_home(home, &record.rel_path)?;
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
    should_interrupt: &mut dyn FnMut() -> bool,
) -> Result<BTreeMap<StateKey, BaselineRecord>, EngineError> {
    let mut baselines = BTreeMap::new();
    for (state_key, raw_text) in raw_baselines {
        if should_interrupt() {
            return Err(EngineError::Interrupted);
        }
        let record = decode_baseline(state_key, raw_text)?;
        baselines.insert(state_key.clone(), record);
    }
    Ok(baselines)
}
