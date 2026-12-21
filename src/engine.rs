//! Imperative use-case shell coordinating location resolution, confined POSIX storage,
//! format codecs, static analysis, reconciliation planning, and atomic commits.

omnicoach_arch::architecture_component!(Engine);

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use crate::analysis::{
    BaselineIndex, Discovery, DiscoveryOutcome, Manifest, ManifestDefect, ManifestSummary, Policy,
    ProbedStateDir, ResolvedScope, RuntimeTarget, StateDirHealth, Validation, analyze_desired,
    analyze_manifest, discovery_state_dir, lexical_state_dir_collisions, resolve_scope,
    runtime_collisions, validate as run_validation,
};
use crate::codec::{self, BaselineRecordRef, encode_baseline};
use crate::domain::{
    AbsDir, Cancel, ConfigFormat, Diagnostic, DiagnosticCode, DiagnosticSubject, GroupName,
    NonEmptySelectors, PathMatchMode, RelPath, RemediationArgv, Scope, StateKey, TargetSelector,
    Val,
};
use crate::locate::{
    EnvSnapshot, HostArgs, HostContext, Resolved, resolve_default_state_dir,
    resolve_explicit_state_dir, resolve_home, resolve_manifest, resolve_offline_manifest,
};
use crate::plan::{
    ActiveLiveState, ActiveTargetInput, BaselineAction, BaselineActionKind, EntryResult,
    ExecutedPlan, ExecutionMode, OrphanLiveState, OrphanTargetInput, Plan, PlanAction, PlanItem,
    PlanPolicy, ReconcileInputs, TargetAction, plan_reconciliation,
};
use crate::store::{
    BackupWrite, BaselineMutation, BaselineProgress, BaselineWrite, CommitBatch, CommitFailure,
    ConfinedHome, ExternalFileProbe, InspectedTarget, IoFault, LockedTxnStore, OrphanLiveTarget,
    ReadOnlyStore, RemovalOutcome, RemoveFailurePoint, StateDirLocation, StateDirProbe,
    TargetCommitFault, TargetFailureStage, TargetOp, TxnError, UpsertFailurePoint,
    probe_external_file, read_external_text,
};

/// Reconcile workflow mode making invalid `(Policy, ExecutionMode)` combinations unrepresentable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReconcileMode {
    /// Read-only inspection under convergence policy (`status`, `diff`, `check`).
    Inspect,
    /// Convergent reconciliation (`apply`, optionally `--dry-run`).
    Apply {
        /// Plan without acquiring locks or writing files.
        dry_run: bool,
    },
    /// Forced drift override with `0600` backups (`reset`, optionally `--dry-run`).
    Reset {
        /// Plan without acquiring locks or writing files.
        dry_run: bool,
    },
    /// Record or clear host-local pinned drift ignores (`ignore`, optionally `--dry-run`).
    Ignore {
        /// Plan without acquiring locks or writing baseline files.
        dry_run: bool,
        /// Remove matching (or all) stored ignores instead of adding new ones.
        clear: bool,
        /// Optional RFC 6901 pointer filters.
        pointers: Vec<String>,
    },
}

impl ReconcileMode {
    const fn policy(&self) -> Policy {
        match self {
            Self::Inspect | Self::Apply { .. } => Policy::Converge,
            Self::Reset { .. } => Policy::Force,
            Self::Ignore { .. } => Policy::Ignore,
        }
    }

    fn plan_policy(&self) -> PlanPolicy<'_> {
        match self {
            Self::Inspect | Self::Apply { .. } => PlanPolicy::Converge,
            Self::Reset { .. } => PlanPolicy::Force,
            Self::Ignore {
                clear, pointers, ..
            } => PlanPolicy::Ignore {
                clear: *clear,
                pointers,
            },
        }
    }

    const fn execution_mode(&self) -> ExecutionMode {
        match self {
            Self::Inspect => ExecutionMode::Inspect,
            Self::Apply { dry_run: true }
            | Self::Reset { dry_run: true }
            | Self::Ignore { dry_run: true, .. } => ExecutionMode::DryRun,
            Self::Apply { dry_run: false }
            | Self::Reset { dry_run: false }
            | Self::Ignore { dry_run: false, .. } => ExecutionMode::Execute,
        }
    }
}

/// Selector argument parsed at the CLI boundary prior to cwd and home-root containment checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelectorInput {
    /// Key selector (`-k` / `--key`).
    Key(StateKey),
    /// Group selector (`-g` / `--group`).
    Group(GroupName),
    /// Raw non-empty path selector (resolved against cwd and the home directory inside `Engine`).
    Path(OsString),
}

/// Parameters for one reconciliation invocation (`status`, `diff`, `check`, `apply`, `reset`, or
/// `ignore`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconcileRequest {
    /// Host-location overrides (`--home`, `--manifest`, `--state-dir`).
    pub host: HostArgs,
    /// Reconcile policy and execution mode.
    pub mode: ReconcileMode,
    /// Selector arguments (`empty` selects every active and retired entry).
    pub selectors: Vec<SelectorInput>,
}

/// Host paths and selection scope resolved so far for an invocation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InvocationContext {
    /// Resolved home, manifest, and `<stateDir>` locations.
    pub host: HostContext,
    /// Resolved selection scope once selectors pass home containment checks.
    pub scope: Option<Scope>,
}

/// Completed reconciliation invocation (read-only, dry-run, drift-halted, or committed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconcileOutcome {
    /// Fully populated host locations (`home`, `manifest`, `state_dir`).
    pub host: HostContext,
    /// Resolved selection scope.
    pub scope: Scope,
    /// Manifest remediation argv prefix for building `next_steps` in `Cli`.
    pub remediation_command: RemediationArgv,
    /// Payload-free execution-annotated reconciliation plan.
    pub executed: ExecutedPlan,
}

impl ReconcileOutcome {
    /// Returns deduplicated state keys needed to reset unapplied drifted entries, expanding
    /// transitively across active baseline migration chains.
    #[must_use]
    pub fn unapplied_drift_keys(&self) -> Vec<&StateKey> {
        self.executed.unapplied_drift_keys()
    }

    /// Returns deduplicated state keys of active drifted entries eligible for `cohabity ignore`.
    #[must_use]
    pub fn unapplied_ignore_keys(&self) -> Vec<&StateKey> {
        self.executed.unapplied_ignore_keys()
    }
}

/// Completed offline validation invocation (`cohabity validate`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationOutcome {
    /// Resolved manifest location (`home` and `state_dir` remain `None`).
    pub host: HostContext,
    /// Accumulated validation findings (`diagnostics` empty iff valid).
    pub validation: Validation,
}

/// Operational or signal failure preserving resolved context and any partial commit progress.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineFailure {
    /// Context resolved before the failure occurred.
    pub context: InvocationContext,
    /// Structured diagnostics explaining why execution stopped.
    pub diagnostics: Vec<Diagnostic>,
    /// Execution-annotated plan when failure occurred during staging or commit.
    pub partial: Option<ExecutedPlan>,
}

impl EngineFailure {
    const fn without_partial(context: InvocationContext, diagnostics: Vec<Diagnostic>) -> Self {
        Self {
            context,
            diagnostics,
            partial: None,
        }
    }
}

/// Result type returned by engine use-case entrypoints (`Err` boxed to keep stack frames small).
pub type EngineResult<T> = Result<T, Box<EngineFailure>>;

/// Captures process environment variables relevant to host-location resolution once at the shell edge.
#[must_use]
pub fn from_env() -> EnvSnapshot {
    EnvSnapshot::from_vars(
        std::env::var_os("HOME"),
        std::env::var_os("COHABITY_MANIFEST"),
        std::env::var_os("XDG_CONFIG_HOME"),
        std::env::var_os("XDG_STATE_HOME"),
    )
}

/// Performs strictly `O(1)` host discovery (`lstat` + manifest read only; zero `mkdir`/`flock`/`readdir`).
pub fn discover(
    args: &HostArgs,
    env: &EnvSnapshot,
    cancel: &dyn Cancel,
) -> EngineResult<Discovery> {
    let mut context = InvocationContext::default();
    discover_inner(args, env, &mut context, cancel)
        .map_err(|diagnostics| Box::new(EngineFailure::without_partial(context, diagnostics)))
}

/// Validates a manifest and every desired source offline without touching `$HOME` or `<stateDir>`.
pub fn validate(
    manifest_arg: Option<&Path>,
    env: &EnvSnapshot,
    cancel: &dyn Cancel,
) -> EngineResult<ValidationOutcome> {
    let mut context = InvocationContext::default();
    validate_inner(manifest_arg, env, &mut context, cancel)
        .map_err(|diagnostics| Box::new(EngineFailure::without_partial(context, diagnostics)))
}

/// Runs one complete reconciliation flow with progressive context capture and partial commit results.
pub fn reconcile(
    request: &ReconcileRequest,
    env: &EnvSnapshot,
    cancel: &dyn Cancel,
) -> EngineResult<ReconcileOutcome> {
    let mut context = InvocationContext::default();
    match reconcile_inner(request, env, &mut context, cancel) {
        Ok(outcome) => Ok(outcome),
        Err(StepFailure::Diagnostics(diagnostics)) => Err(Box::new(
            EngineFailure::without_partial(context, diagnostics),
        )),
        Err(StepFailure::Commit { plan, failure }) => {
            Err(commit_failure_to_engine(context, plan, failure))
        }
    }
}

fn discover_inner(
    args: &HostArgs,
    env: &EnvSnapshot,
    context: &mut InvocationContext,
    cancel: &dyn Cancel,
) -> Result<Discovery, Vec<Diagnostic>> {
    checkpoint(cancel)?;
    let opened = open_confined_home(args, env, context, cancel)?;
    let manifest_path = opened.manifest_resolved.value.as_path();
    let label = manifest_path.display();
    let probe = probe_external_file(manifest_path);
    checkpoint(cancel)?;

    let outcome = match probe {
        ExternalFileProbe::Missing => {
            let location =
                discovery_state_dir(opened.explicit_state_dir, None, &opened.home_resolved, env);
            let state_dir = probe_state_dir_entry(&opened.home, location);
            DiscoveryOutcome::Missing { state_dir }
        }
        ExternalFileProbe::BrokenSymlink => DiscoveryOutcome::DefectiveManifest {
            defect: ManifestDefect::BrokenSymlink,
            diagnostics: vec![Diagnostic::new(
                DiagnosticCode::ManifestIo,
                DiagnosticSubject::Manifest,
                format!("manifest path `{label}` is a broken symlink"),
            )],
            state_dir: opened
                .explicit_state_dir
                .map(|location| probe_state_dir_entry(&opened.home, location)),
        },
        ExternalFileProbe::NotRegularFile => DiscoveryOutcome::DefectiveManifest {
            defect: ManifestDefect::NotRegularFile,
            diagnostics: vec![Diagnostic::new(
                DiagnosticCode::ManifestIo,
                DiagnosticSubject::Manifest,
                format!("manifest path `{label}` is not a regular file"),
            )],
            state_dir: opened
                .explicit_state_dir
                .map(|location| probe_state_dir_entry(&opened.home, location)),
        },
        ExternalFileProbe::Unreadable(fault) => DiscoveryOutcome::DefectiveManifest {
            defect: ManifestDefect::Unreadable,
            diagnostics: vec![manifest_io_diagnostic(&fault)],
            state_dir: opened
                .explicit_state_dir
                .map(|location| probe_state_dir_entry(&opened.home, location)),
        },
        ExternalFileProbe::Readable(raw) => match analyze_manifest(&raw).into_manifest() {
            Ok(manifest) => {
                let summary = ManifestSummary::from_manifest(&manifest);
                let location = discovery_state_dir(
                    opened.explicit_state_dir,
                    summary.state_dir.as_ref(),
                    &opened.home_resolved,
                    env,
                );
                let state_dir = probe_state_dir_entry(&opened.home, location);
                DiscoveryOutcome::Valid { summary, state_dir }
            }
            Err(diagnostics) => DiscoveryOutcome::DefectiveManifest {
                defect: ManifestDefect::Invalid,
                diagnostics,
                state_dir: opened
                    .explicit_state_dir
                    .map(|location| probe_state_dir_entry(&opened.home, location)),
            },
        },
    };

    Ok(Discovery {
        home: opened.home_resolved,
        manifest: opened.manifest_resolved,
        outcome,
    })
}

fn probe_state_dir_entry(home: &ConfinedHome, location: Resolved<AbsDir>) -> ProbedStateDir {
    let health = match home.classify_state_dir(&location.value) {
        Err(fault) => {
            StateDirHealth::Unsafe(io_fault_diagnostic(&fault, DiagnosticSubject::StateDir))
        }
        Ok(classified) => match home.probe_state_dir(&classified) {
            StateDirProbe::Present => StateDirHealth::Present,
            StateDirProbe::Missing => StateDirHealth::Missing,
            StateDirProbe::Unsafe(fault) => {
                StateDirHealth::Unsafe(io_fault_diagnostic(&fault, DiagnosticSubject::StateDir))
            }
        },
    };
    ProbedStateDir { location, health }
}

fn validate_inner(
    manifest_arg: Option<&Path>,
    env: &EnvSnapshot,
    context: &mut InvocationContext,
    cancel: &dyn Cancel,
) -> Result<ValidationOutcome, Vec<Diagnostic>> {
    checkpoint(cancel)?;
    let manifest = resolve_offline_manifest(manifest_arg, env).map_err(|error| vec![error])?;
    context.host.manifest = Some(manifest.clone());

    let raw_manifest = match read_external_text(manifest.value.as_path()) {
        Ok(text) => text,
        Err(fault) => {
            return Ok(ValidationOutcome {
                host: context.host.clone(),
                validation: Validation::unreadable(manifest_io_diagnostic(&fault)),
            });
        }
    };
    checkpoint(cancel)?;

    let analysis = analyze_manifest(&raw_manifest);
    let validation = run_validation(analysis, cancel, |file| {
        read_external_text(file.desired_source_path.as_path())
    })
    .map_err(|_| vec![Diagnostic::interrupted(DiagnosticSubject::Invocation)])?;

    Ok(ValidationOutcome {
        host: context.host.clone(),
        validation,
    })
}

enum StepFailure {
    Diagnostics(Vec<Diagnostic>),
    Commit { plan: Plan, failure: CommitFailure },
}

impl From<Vec<Diagnostic>> for StepFailure {
    fn from(diagnostics: Vec<Diagnostic>) -> Self {
        Self::Diagnostics(diagnostics)
    }
}

fn reconcile_inner(
    request: &ReconcileRequest,
    env: &EnvSnapshot,
    context: &mut InvocationContext,
    cancel: &dyn Cancel,
) -> Result<ReconcileOutcome, StepFailure> {
    checkpoint(cancel)?;

    let policy = request.mode.policy();
    let plan_policy = request.mode.plan_policy();
    let execution_mode = request.mode.execution_mode();
    let session = open_verified_session(&request.host, env, context, cancel)?;
    let state_dir = match session.opened.explicit_state_dir {
        Some(ref resolved) => resolved.clone(),
        None => resolve_default_state_dir(
            session.manifest.state_dir(),
            &session.opened.home_resolved,
            env,
        ),
    };
    context.host.state_dir = Some(state_dir.clone());

    let scope = resolve_selector_inputs(&request.selectors, &session.opened.home)?;
    context.scope = Some(scope.clone());

    let state_location = session
        .opened
        .home
        .classify_state_dir(&state_dir.value)
        .map_err(|fault| vec![io_fault_diagnostic(&fault, DiagnosticSubject::StateDir)])?;
    let state_dir_under_home = state_location.under_home();
    check_lexical_state_dir_collisions(&session.manifest, state_dir_under_home)?;
    let remediation_command = session.manifest.remediation_command().clone();

    if execution_mode != ExecutionMode::Execute {
        let store = ReadOnlyStore::try_open(&session.opened.home, &state_location)
            .map_err(|fault| vec![io_fault_diagnostic(&fault, DiagnosticSubject::StateDir)])?;
        let index = BaselineIndex::from_raw(&session.manifest, store.raw_baselines(), cancel)?;
        let resolved_scope = resolve_scope(&session.manifest, &index, &scope, policy)?;
        let prepared = prepare_reconcile(
            &session,
            &resolved_scope,
            &index,
            state_dir_under_home,
            false,
            cancel,
        )?;
        let plan = plan_reconciliation(plan_policy, &index, prepared.inputs)?;
        return Ok(ReconcileOutcome {
            host: context.host.clone(),
            scope,
            remediation_command,
            executed: plan.into_executed_not_run(execution_mode),
        });
    }

    if matches!(scope, Scope::Selected(_)) || policy == Policy::Ignore {
        preflight_mutating_scope(&session, &state_location, &scope, policy, cancel)?;
    }
    preflight_active_runtime_collisions(&session, state_dir_under_home, cancel)?;

    let txn_store = LockedTxnStore::acquire_locked(&session.opened.home, &state_location, cancel)
        .map_err(|error| vec![txn_diagnostic(&error, DiagnosticSubject::StateDir)])?;
    let index = BaselineIndex::from_raw(&session.manifest, txn_store.raw_baselines(), cancel)?;
    let resolved_scope = resolve_scope(&session.manifest, &index, &scope, policy)?;
    let prepared = prepare_reconcile(
        &session,
        &resolved_scope,
        &index,
        state_dir_under_home,
        policy != Policy::Ignore,
        cancel,
    )?;
    let plan = plan_reconciliation(plan_policy, &index, prepared.inputs)?;

    if !plan.has_committable_mutations() {
        return Ok(ReconcileOutcome {
            host: context.host.clone(),
            scope,
            remediation_command,
            executed: plan.into_executed_not_run(ExecutionMode::Execute),
        });
    }

    let batch = lower_plan_to_batch(&plan, &session.manifest, prepared.live_cas)?;
    match txn_store.commit(&batch, cancel) {
        Ok(()) => Ok(ReconcileOutcome {
            host: context.host.clone(),
            scope,
            remediation_command,
            executed: plan.into_executed_committed(ExecutionMode::Execute),
        }),
        Err(failure) => Err(StepFailure::Commit { plan, failure }),
    }
}

struct VerifiedSession {
    opened: OpenedHome,
    manifest: Manifest,
}

fn open_verified_session(
    args: &HostArgs,
    env: &EnvSnapshot,
    context: &mut InvocationContext,
    cancel: &dyn Cancel,
) -> Result<VerifiedSession, Vec<Diagnostic>> {
    let opened = open_confined_home(args, env, context, cancel)?;
    let raw_manifest = read_external_text(opened.manifest_resolved.value.as_path())
        .map_err(|fault| vec![manifest_io_diagnostic(&fault)])?;
    let manifest = analyze_manifest(&raw_manifest).into_manifest()?;
    Ok(VerifiedSession { opened, manifest })
}

struct OpenedHome {
    home_resolved: Resolved<AbsDir>,
    manifest_resolved: Resolved<PathBuf>,
    explicit_state_dir: Option<Resolved<AbsDir>>,
    home: ConfinedHome,
}

fn open_confined_home(
    args: &HostArgs,
    env: &EnvSnapshot,
    context: &mut InvocationContext,
    cancel: &dyn Cancel,
) -> Result<OpenedHome, Vec<Diagnostic>> {
    let home_resolved = resolve_home(args.home.as_deref(), env).map_err(|error| vec![error])?;
    context.host.home = Some(home_resolved.clone());

    let manifest_resolved = resolve_manifest(args.manifest.as_deref(), &home_resolved, env)
        .map_err(|error| vec![error])?;
    context.host.manifest = Some(manifest_resolved.clone());

    let explicit_state_dir = args
        .state_dir
        .as_deref()
        .map(|raw| resolve_explicit_state_dir(raw, &home_resolved))
        .transpose()
        .map_err(|error| vec![error])?;
    if let Some(state_dir) = &explicit_state_dir {
        context.host.state_dir = Some(state_dir.clone());
    }

    let home = ConfinedHome::open(&home_resolved.value)
        .map_err(|fault| vec![io_fault_diagnostic(&fault, DiagnosticSubject::Home)])?;
    checkpoint(cancel)?;

    Ok(OpenedHome {
        home_resolved,
        manifest_resolved,
        explicit_state_dir,
        home,
    })
}

fn resolve_selector_inputs(
    inputs: &[SelectorInput],
    home: &ConfinedHome,
) -> Result<Scope, Vec<Diagnostic>> {
    if inputs.is_empty() {
        return Ok(Scope::All);
    }
    let mut selectors = Vec::with_capacity(inputs.len());
    let mut diagnostics = Vec::new();
    for input in inputs {
        match input {
            SelectorInput::Key(key) => selectors.push(TargetSelector::Key(key.clone())),
            SelectorInput::Group(group) => selectors.push(TargetSelector::Group(group.clone())),
            SelectorInput::Path(raw_path) => {
                let match_mode = if raw_path.as_encoded_bytes().ends_with(b"/") {
                    PathMatchMode::Descendants
                } else {
                    PathMatchMode::Exact
                };
                let absolute = match std::path::absolute(Path::new(raw_path)) {
                    Ok(path) => path,
                    Err(error) => {
                        diagnostics.push(Diagnostic::new(
                            DiagnosticCode::Location,
                            DiagnosticSubject::Invocation,
                            format!(
                                "cannot resolve target selector `{}` against the working directory: {error}",
                                Path::new(raw_path).display()
                            ),
                        ));
                        continue;
                    }
                };
                let normalized = match TargetSelector::normalize_absolute(&absolute) {
                    Ok(path) => path,
                    Err(error) => {
                        diagnostics.push(Diagnostic::new(
                            DiagnosticCode::Usage,
                            DiagnosticSubject::Invocation,
                            error.to_string(),
                        ));
                        continue;
                    }
                };
                match home.resolve_path_selector(&normalized, match_mode) {
                    Ok(selector) => selectors.push(selector),
                    Err(error) => diagnostics.push(Diagnostic::new(
                        DiagnosticCode::Usage,
                        DiagnosticSubject::Invocation,
                        error.to_string(),
                    )),
                }
            }
        }
    }
    if !diagnostics.is_empty() {
        return Err(diagnostics);
    }
    NonEmptySelectors::from_vec(selectors)
        .map(Scope::Selected)
        .map_err(|error| {
            vec![Diagnostic::new(
                DiagnosticCode::Usage,
                DiagnosticSubject::Invocation,
                error.to_string(),
            )]
        })
}

fn check_lexical_state_dir_collisions(
    manifest: &Manifest,
    state_dir_under_home: Option<&RelPath>,
) -> Result<(), Vec<Diagnostic>> {
    let Some(rel_state) = state_dir_under_home else {
        return Ok(());
    };
    let paths: Vec<&RelPath> = manifest.files().iter().map(|file| &file.rel_path).collect();
    let lexical = lexical_state_dir_collisions(&paths, manifest.backup_suffix(), rel_state);
    if !lexical.is_empty() {
        return Err(lexical);
    }
    Ok(())
}

/// Rejects active runtime target/backup collisions before creating or locking `<stateDir>`.
fn preflight_active_runtime_collisions(
    session: &VerifiedSession,
    state_dir_under_home: Option<&RelPath>,
    cancel: &dyn Cancel,
) -> Result<(), Vec<Diagnostic>> {
    let mut locations = Vec::with_capacity(session.manifest.files().len());
    for file in session.manifest.files() {
        checkpoint(cancel)?;
        let location = session
            .opened
            .home
            .resolve_target_location(&file.rel_path)
            .map_err(|fault| {
                vec![io_fault_diagnostic(
                    &fault,
                    DiagnosticSubject::Target {
                        path: file.rel_path.clone(),
                    },
                )]
            })?;
        locations.push(location);
    }
    let runtime_targets: Vec<RuntimeTarget<'_>> = session
        .manifest
        .files()
        .iter()
        .zip(&locations)
        .map(|(file, location)| RuntimeTarget {
            path: &file.rel_path,
            location,
        })
        .collect();
    let collisions = runtime_collisions(
        &runtime_targets,
        session.manifest.backup_suffix(),
        state_dir_under_home,
    );
    if !collisions.is_empty() {
        return Err(collisions);
    }
    Ok(())
}

fn preflight_mutating_scope(
    session: &VerifiedSession,
    state_location: &StateDirLocation,
    scope: &Scope,
    policy: Policy,
    cancel: &dyn Cancel,
) -> Result<(), Vec<Diagnostic>> {
    let store = ReadOnlyStore::try_open(&session.opened.home, state_location)
        .map_err(|fault| vec![io_fault_diagnostic(&fault, DiagnosticSubject::StateDir)])?;
    let index = match BaselineIndex::from_raw(&session.manifest, store.raw_baselines(), cancel) {
        Ok(index) => index,
        // An unlocked snapshot may observe a mid-flight baseline rename; defer baseline
        // corruption/collision errors to the authoritative locked check.
        Err(diagnostics)
            if diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == DiagnosticCode::Baseline) =>
        {
            return Ok(());
        }
        Err(diagnostics) => return Err(diagnostics),
    };
    let _ = resolve_scope(&session.manifest, &index, scope, policy)?;
    Ok(())
}

struct PreparedReconcile<'a> {
    inputs: ReconcileInputs<'a>,
    live_cas: InspectedLive,
}

fn prepare_reconcile<'a>(
    session: &'a VerifiedSession,
    scope: &ResolvedScope,
    index: &'a BaselineIndex,
    state_dir_under_home: Option<&RelPath>,
    keep_cas: bool,
    cancel: &dyn Cancel,
) -> Result<PreparedReconcile<'a>, Vec<Diagnostic>> {
    let mut home_walk = inspect_home_targets(
        session,
        scope,
        index,
        state_dir_under_home,
        keep_cas,
        cancel,
    )?;
    let active_inputs = load_active_inputs(
        &session.manifest,
        &mut home_walk.selected_active_live,
        cancel,
    )?;
    let orphan_inputs = build_orphan_inputs(index, scope, &mut home_walk.selected_orphan_live);

    Ok(PreparedReconcile {
        inputs: ReconcileInputs {
            active: active_inputs,
            orphans: orphan_inputs,
        },
        live_cas: home_walk.live_cas,
    })
}

struct HomeWalkResult {
    selected_active_live: BTreeMap<RelPath, ActiveLiveState>,
    selected_orphan_live: BTreeMap<RelPath, OrphanLiveState>,
    live_cas: InspectedLive,
}

#[derive(Default)]
struct InspectedLive {
    active: BTreeMap<RelPath, InspectedTarget>,
    orphans: BTreeMap<RelPath, OrphanLiveTarget>,
}

struct RegularLiveCas {
    bytes: Vec<u8>,
    token: crate::store::FileToken,
}

impl InspectedLive {
    fn take_active_symlink(&mut self, path: &RelPath) -> Result<String, Vec<Diagnostic>> {
        match self.active.remove(path) {
            Some(InspectedTarget::RetireSymlink { link_target }) => Ok(link_target),
            _ => Err(missing_live_cas_error(path)),
        }
    }

    fn take_active_regular(&mut self, path: &RelPath) -> Result<RegularLiveCas, Vec<Diagnostic>> {
        match self.active.remove(path) {
            Some(InspectedTarget::Regular { bytes, token, .. }) => {
                Ok(RegularLiveCas { bytes, token })
            }
            _ => Err(missing_live_cas_error(path)),
        }
    }

    fn take_orphan_regular(&mut self, path: &RelPath) -> Result<RegularLiveCas, Vec<Diagnostic>> {
        match self.orphans.remove(path) {
            Some(OrphanLiveTarget::Regular { bytes, token }) => Ok(RegularLiveCas { bytes, token }),
            _ => Err(missing_live_cas_error(path)),
        }
    }
}

fn inspect_home_targets(
    session: &VerifiedSession,
    scope: &ResolvedScope,
    index: &BaselineIndex,
    state_dir_under_home: Option<&RelPath>,
    keep_cas: bool,
    cancel: &dyn Cancel,
) -> Result<HomeWalkResult, Vec<Diagnostic>> {
    let home = &session.opened.home;
    let manifest = &session.manifest;
    let whole_orphans: Vec<_> = index.whole_file_orphans().collect();

    let mut locations = Vec::with_capacity(manifest.files().len() + whole_orphans.len());
    let mut selected_active_live = BTreeMap::new();
    let mut selected_orphan_live = BTreeMap::new();
    let mut live_cas = InspectedLive::default();

    for file in manifest.files() {
        checkpoint(cancel)?;
        let location = if scope.selects_active(file) {
            let inspected = home
                .inspect_target(&file.rel_path, manifest.retire_symlink_prefixes())
                .map_err(|fault| {
                    vec![io_fault_diagnostic(
                        &fault,
                        DiagnosticSubject::Target {
                            path: file.rel_path.clone(),
                        },
                    )]
                })?;
            let live_state = parse_active_live(file.format, &inspected.target);
            selected_active_live.insert(file.rel_path.clone(), live_state);
            if keep_cas {
                live_cas
                    .active
                    .insert(file.rel_path.clone(), inspected.target);
            }
            inspected.location
        } else {
            home.resolve_target_location(&file.rel_path)
                .map_err(|fault| {
                    vec![io_fault_diagnostic(
                        &fault,
                        DiagnosticSubject::Target {
                            path: file.rel_path.clone(),
                        },
                    )]
                })?
        };
        locations.push((&file.rel_path, location));
    }

    for record in &whole_orphans {
        checkpoint(cancel)?;
        let location = if scope.selects_orphan(record) {
            let inspected = home.inspect_orphan(&record.rel_path).map_err(|fault| {
                vec![io_fault_diagnostic(
                    &fault,
                    DiagnosticSubject::Target {
                        path: record.rel_path.clone(),
                    },
                )]
            })?;
            let live_state = parse_orphan_live(record.format, &inspected.target);
            selected_orphan_live.insert(record.rel_path.clone(), live_state);
            if keep_cas {
                live_cas
                    .orphans
                    .insert(record.rel_path.clone(), inspected.target);
            }
            inspected.location
        } else {
            home.resolve_target_location(&record.rel_path)
                .map_err(|fault| {
                    vec![io_fault_diagnostic(
                        &fault,
                        DiagnosticSubject::Target {
                            path: record.rel_path.clone(),
                        },
                    )]
                })?
        };
        locations.push((&record.rel_path, location));
    }

    let runtime_targets: Vec<RuntimeTarget<'_>> = locations
        .iter()
        .map(|(path, location)| RuntimeTarget { path, location })
        .collect();
    let collisions = runtime_collisions(
        &runtime_targets,
        manifest.backup_suffix(),
        state_dir_under_home,
    );
    if !collisions.is_empty() {
        return Err(collisions);
    }

    Ok(HomeWalkResult {
        selected_active_live,
        selected_orphan_live,
        live_cas,
    })
}

fn load_active_inputs<'manifest>(
    manifest: &'manifest Manifest,
    selected_active_live: &mut BTreeMap<RelPath, ActiveLiveState>,
    cancel: &dyn Cancel,
) -> Result<Vec<ActiveTargetInput<'manifest>>, Vec<Diagnostic>> {
    let mut active_inputs = Vec::with_capacity(selected_active_live.len());
    for file in manifest.files() {
        checkpoint(cancel)?;
        let desired_text =
            read_external_text(file.desired_source_path.as_path()).map_err(|fault| {
                vec![Diagnostic::new(
                    DiagnosticCode::DesiredIo,
                    DiagnosticSubject::Target {
                        path: file.rel_path.clone(),
                    },
                    fault.message(),
                )]
            })?;
        let subject = DiagnosticSubject::Target {
            path: file.rel_path.clone(),
        };
        let validated = analyze_desired(file, &subject, &desired_text)?;
        if let Some(live) = selected_active_live.remove(&file.rel_path) {
            active_inputs.push(ActiveTargetInput {
                file,
                validated,
                live,
            });
        }
    }
    Ok(active_inputs)
}

fn build_orphan_inputs<'base>(
    index: &'base BaselineIndex,
    scope: &ResolvedScope,
    selected_orphan_live: &mut BTreeMap<RelPath, OrphanLiveState>,
) -> Vec<OrphanTargetInput<'base>> {
    let mut orphan_inputs = Vec::new();
    for record in index.orphans() {
        if !scope.selects_orphan(record) {
            continue;
        }
        let live = if record.domain.is_whole_file() {
            selected_orphan_live
                .remove(&record.rel_path)
                .unwrap_or(OrphanLiveState::AbsentOrSymlink)
        } else {
            OrphanLiveState::PartialOrphan
        };
        orphan_inputs.push(OrphanTargetInput { record, live });
    }
    orphan_inputs
}

fn parse_active_live(format: ConfigFormat, target: &InspectedTarget) -> ActiveLiveState {
    match target {
        InspectedTarget::Missing => ActiveLiveState::Missing,
        InspectedTarget::RetireSymlink { .. } => ActiveLiveState::RetireSymlink,
        InspectedTarget::Regular { bytes, mode, .. } => ActiveLiveState::Regular {
            mode: *mode,
            doc: parse_live_bytes(format, bytes),
        },
    }
}

fn parse_orphan_live(format: ConfigFormat, target: &OrphanLiveTarget) -> OrphanLiveState {
    match target {
        OrphanLiveTarget::AbsentOrSymlink => OrphanLiveState::AbsentOrSymlink,
        OrphanLiveTarget::Regular { bytes, .. } => OrphanLiveState::Regular {
            doc: parse_live_bytes(format, bytes),
        },
    }
}

fn parse_live_bytes(format: ConfigFormat, bytes: &[u8]) -> Result<Val, String> {
    let text = std::str::from_utf8(bytes)
        .map_err(|error| format!("live file is not valid UTF-8: {error}"))?;
    codec::parse(format, text).map_err(|error| error.to_string())
}

fn lower_plan_to_batch(
    plan: &Plan,
    manifest: &Manifest,
    mut live_cas: InspectedLive,
) -> Result<CommitBatch, Vec<Diagnostic>> {
    let active_formats: BTreeMap<&RelPath, ConfigFormat> = manifest
        .files()
        .iter()
        .map(|file| (&file.rel_path, file.format))
        .collect();
    let backup_suffix = manifest.backup_suffix();
    let mut batch = CommitBatch::default();

    for item in &plan.items {
        match &item.action {
            PlanAction::None | PlanAction::Blocked => {}
            PlanAction::Baseline(baseline) => {
                batch
                    .baseline_mutations
                    .push(encode_baseline_action(baseline)?);
            }
            PlanAction::Target { op, baseline } => {
                let target_op = lower_target_action(
                    &item.target.path,
                    op,
                    active_formats.get(&item.target.path).copied(),
                    backup_suffix,
                    &mut live_cas,
                )?;
                batch.target_ops.push(target_op);
                if let Some(baseline_action) = baseline {
                    batch
                        .baseline_mutations
                        .push(encode_baseline_action(baseline_action)?);
                }
            }
        }
    }

    Ok(batch)
}

fn lower_target_action(
    rel_path: &RelPath,
    action: &TargetAction,
    format: Option<ConfigFormat>,
    backup_suffix: &crate::domain::BackupSuffix,
    live_cas: &mut InspectedLive,
) -> Result<TargetOp, Vec<Diagnostic>> {
    match action {
        TargetAction::Create { tree, mode } => {
            let content_bytes = emit_target_tree(rel_path, format, tree)?;
            Ok(TargetOp::Create {
                rel_path: rel_path.clone(),
                mode: *mode,
                content_bytes,
            })
        }
        TargetAction::RetireSymlink { tree, mode } => {
            let expected_link = live_cas.take_active_symlink(rel_path)?;
            let content_bytes = emit_target_tree(rel_path, format, tree)?;
            Ok(TargetOp::RetireSymlink {
                rel_path: rel_path.clone(),
                expected_link,
                mode: *mode,
                content_bytes,
            })
        }
        TargetAction::ReplaceRegular { tree, mode, backup } => {
            let live = live_cas.take_active_regular(rel_path)?;
            let content_bytes = emit_target_tree(rel_path, format, tree)?;
            let backup_write = backup.then(|| BackupWrite {
                suffix: backup_suffix.clone(),
                content_bytes: live.bytes,
            });
            Ok(TargetOp::ReplaceRegular {
                rel_path: rel_path.clone(),
                expected: live.token,
                backup: backup_write,
                mode: *mode,
                content_bytes,
            })
        }
        TargetAction::ChmodRegular { mode } => {
            let live = live_cas.take_active_regular(rel_path)?;
            Ok(TargetOp::ChmodRegular {
                rel_path: rel_path.clone(),
                expected: live.token,
                mode: *mode,
            })
        }
        TargetAction::UnlinkRegular { backup } => {
            let live = live_cas.take_orphan_regular(rel_path)?;
            let backup_write = backup.then(|| BackupWrite {
                suffix: backup_suffix.clone(),
                content_bytes: live.bytes,
            });
            Ok(TargetOp::UnlinkRegular {
                rel_path: rel_path.clone(),
                expected: live.token,
                backup: backup_write,
            })
        }
    }
}

fn emit_target_tree(
    rel_path: &RelPath,
    format: Option<ConfigFormat>,
    tree: &Val,
) -> Result<Vec<u8>, Vec<Diagnostic>> {
    let Some(target_format) = format else {
        return Err(missing_live_cas_error(rel_path));
    };
    codec::emit(target_format, tree)
        .map(String::into_bytes)
        .map_err(|error| {
            vec![Diagnostic::new(
                DiagnosticCode::DesiredSyntax,
                DiagnosticSubject::Target {
                    path: rel_path.clone(),
                },
                format!(
                    "`{}`: cannot serialize target document: {error}",
                    rel_path.as_str()
                ),
            )]
        })
}

fn encode_baseline_action(action: &BaselineAction) -> Result<BaselineMutation, Vec<Diagnostic>> {
    match action.kind() {
        BaselineActionKind::Upsert(record) => {
            Ok(BaselineMutation::Upsert(encode_baseline_write(record)?))
        }
        BaselineActionKind::Remove(key) => Ok(BaselineMutation::Remove(key.clone())),
        BaselineActionKind::Migrate { upsert, remove } => Ok(BaselineMutation::Migrate {
            upsert: encode_baseline_write(upsert)?,
            remove: remove.clone(),
        }),
    }
}

fn encode_baseline_write(
    record: &crate::domain::BaselineRecord,
) -> Result<BaselineWrite, Vec<Diagnostic>> {
    let encoded_bytes =
        encode_baseline(BaselineRecordRef::from_record(record)).map_err(|error| {
            vec![Diagnostic::new(
                DiagnosticCode::Baseline,
                DiagnosticSubject::Baseline {
                    key: record.state_key.clone(),
                },
                format!(
                    "cannot serialize baseline `{}`: {error}",
                    record.state_key.as_str()
                ),
            )]
        })?;
    Ok(BaselineWrite {
        state_key: record.state_key.clone(),
        encoded_bytes,
    })
}

fn commit_failure_to_engine(
    context: InvocationContext,
    plan: Plan,
    failure: CommitFailure,
) -> Box<EngineFailure> {
    let (diagnostic, partial) = match failure {
        CommitFailure::InterruptedBeforeCommit(_) => {
            return Box::new(EngineFailure::without_partial(
                context,
                vec![Diagnostic::interrupted(DiagnosticSubject::Invocation)],
            ));
        }
        CommitFailure::Staging {
            target_index,
            rel_path,
            fault,
        } => {
            let diagnostic =
                target_fault_diagnostic(&fault, DiagnosticSubject::Target { path: rel_path });
            let mut next_target_index = 0usize;
            let partial = plan.into_executed_with(ExecutionMode::Execute, |item| {
                classify_staging_failure(item, &mut next_target_index, target_index, &diagnostic)
            });
            (diagnostic, partial)
        }
        CommitFailure::Target {
            committed,
            rel_path,
            stage,
            fault,
        } => {
            let diagnostic =
                target_fault_diagnostic(&fault, DiagnosticSubject::Target { path: rel_path });
            let mut next_target_index = 0usize;
            let partial = plan.into_executed_with(ExecutionMode::Execute, |item| {
                classify_target_failure(item, &mut next_target_index, committed, stage, &diagnostic)
            });
            (diagnostic, partial)
        }
        CommitFailure::Baselines { progress, fault } => {
            let subject = baseline_failure_subject(&progress);
            let diagnostic = io_fault_diagnostic(&fault, subject);
            let partial = plan.into_executed_with(ExecutionMode::Execute, |item| {
                classify_baselines_phase_item(item, &progress, &diagnostic)
            });
            (diagnostic, partial)
        }
    };
    Box::new(EngineFailure {
        context,
        diagnostics: vec![diagnostic],
        partial: Some(partial),
    })
}

fn classify_staging_failure(
    item: &PlanItem,
    next_target_index: &mut usize,
    failed_target_index: usize,
    diagnostic: &Diagnostic,
) -> EntryResult {
    if !item.action.is_target() {
        return EntryResult::NotAttempted;
    }
    let current = *next_target_index;
    *next_target_index += 1;
    if current == failed_target_index {
        EntryResult::Failed(diagnostic.clone())
    } else {
        EntryResult::NotAttempted
    }
}

fn classify_target_failure(
    item: &PlanItem,
    next_target_index: &mut usize,
    committed: usize,
    stage: TargetFailureStage,
    diagnostic: &Diagnostic,
) -> EntryResult {
    let PlanAction::Target { baseline, .. } = &item.action else {
        return EntryResult::NotAttempted;
    };
    let current = *next_target_index;
    *next_target_index += 1;
    match current.cmp(&committed) {
        std::cmp::Ordering::Less => {
            if baseline.is_some() {
                EntryResult::Partial { diagnostic: None }
            } else {
                EntryResult::Applied
            }
        }
        std::cmp::Ordering::Equal => match stage {
            TargetFailureStage::BeforeMutation => EntryResult::Failed(diagnostic.clone()),
            TargetFailureStage::AfterMutation => EntryResult::Partial {
                diagnostic: Some(diagnostic.clone()),
            },
        },
        std::cmp::Ordering::Greater => EntryResult::NotAttempted,
    }
}

fn baseline_failure_subject(progress: &BaselineProgress) -> DiagnosticSubject {
    match progress {
        BaselineProgress::UpsertPhase {
            failed_at: UpsertFailurePoint::Key(key),
            ..
        }
        | BaselineProgress::RemovePhase {
            failed_at: RemoveFailurePoint::Key(key),
            ..
        } => DiagnosticSubject::Baseline { key: key.clone() },
        BaselineProgress::UpsertPhase {
            failed_at: UpsertFailurePoint::DirFsync,
            ..
        }
        | BaselineProgress::RemovePhase {
            failed_at: RemoveFailurePoint::DirFsync,
            ..
        } => DiagnosticSubject::StateDir,
    }
}

fn classify_baselines_phase_item(
    item: &PlanItem,
    progress: &BaselineProgress,
    diagnostic: &Diagnostic,
) -> EntryResult {
    match &item.action {
        PlanAction::None | PlanAction::Blocked => EntryResult::NotAttempted,
        PlanAction::Target { baseline: None, .. } => EntryResult::Applied,
        PlanAction::Target {
            baseline: Some(baseline),
            ..
        } => classify_baseline_action(baseline, true, progress, diagnostic),
        PlanAction::Baseline(baseline) => {
            classify_baseline_action(baseline, false, progress, diagnostic)
        }
    }
}

fn classify_baseline_action(
    baseline: &BaselineAction,
    had_target_mutation: bool,
    progress: &BaselineProgress,
    diagnostic: &Diagnostic,
) -> EntryResult {
    match progress {
        BaselineProgress::UpsertPhase {
            upserted,
            failed_at,
        } => match baseline.kind() {
            BaselineActionKind::Upsert(record)
            | BaselineActionKind::Migrate { upsert: record, .. } => {
                let key = &record.state_key;
                if matches!(failed_at, UpsertFailurePoint::Key(failed) if failed == key) {
                    failed_or_partial(had_target_mutation, diagnostic)
                } else if upserted.contains(key) || had_target_mutation {
                    EntryResult::Partial { diagnostic: None }
                } else {
                    EntryResult::NotAttempted
                }
            }
            BaselineActionKind::Remove(_) => not_attempted_or_partial(had_target_mutation),
        },
        BaselineProgress::RemovePhase {
            upserted,
            removals,
            pending_removals,
            failed_at,
        } => match baseline.kind() {
            BaselineActionKind::Upsert(record) => {
                if !upserted.contains(&record.state_key) {
                    return not_attempted_or_partial(had_target_mutation);
                }
                superseded_removal_result(
                    &record.state_key,
                    removals,
                    pending_removals,
                    failed_at,
                    diagnostic,
                )
                .unwrap_or(EntryResult::Applied)
            }
            BaselineActionKind::Remove(key) => {
                classify_remove_step(key, had_target_mutation, removals, failed_at, diagnostic)
            }
            BaselineActionKind::Migrate { upsert, remove } => {
                let primary = classify_remove_step(remove, true, removals, failed_at, diagnostic);
                if matches!(
                    primary,
                    EntryResult::Partial {
                        diagnostic: Some(_)
                    }
                ) {
                    return primary;
                }
                match superseded_removal_result(
                    &upsert.state_key,
                    removals,
                    pending_removals,
                    failed_at,
                    diagnostic,
                ) {
                    Some(
                        result @ EntryResult::Partial {
                            diagnostic: Some(_),
                        },
                    ) => result,
                    Some(result) if primary == EntryResult::Applied => result,
                    _ => primary,
                }
            }
        },
    }
}

fn superseded_removal_result(
    upsert_key: &StateKey,
    removals: &BTreeMap<StateKey, RemovalOutcome>,
    pending_removals: &BTreeSet<StateKey>,
    failed_at: &RemoveFailurePoint,
    diagnostic: &Diagnostic,
) -> Option<EntryResult> {
    let target_lower = upsert_key.lowercase_key();
    let matches_superseded =
        |candidate: &StateKey| candidate != upsert_key && candidate.lowercase_key() == target_lower;
    if matches!(failed_at, RemoveFailurePoint::Key(failed) if matches_superseded(failed)) {
        return Some(EntryResult::Partial {
            diagnostic: Some(diagnostic.clone()),
        });
    }
    if pending_removals.iter().any(matches_superseded)
        || removals
            .iter()
            .any(|(key, outcome)| matches_superseded(key) && *outcome == RemovalOutcome::Unlinked)
    {
        return Some(EntryResult::Partial { diagnostic: None });
    }
    None
}

fn classify_remove_step(
    key: &StateKey,
    had_prior_mutation: bool,
    removals: &BTreeMap<StateKey, RemovalOutcome>,
    failed_at: &RemoveFailurePoint,
    diagnostic: &Diagnostic,
) -> EntryResult {
    if matches!(failed_at, RemoveFailurePoint::Key(failed) if failed == key) {
        return failed_or_partial(had_prior_mutation, diagnostic);
    }
    match removals.get(key) {
        Some(RemovalOutcome::Skipped) => EntryResult::Applied,
        Some(RemovalOutcome::Unlinked) => EntryResult::Partial { diagnostic: None },
        None => not_attempted_or_partial(had_prior_mutation),
    }
}

fn failed_or_partial(had_prior_mutation: bool, diagnostic: &Diagnostic) -> EntryResult {
    if had_prior_mutation {
        EntryResult::Partial {
            diagnostic: Some(diagnostic.clone()),
        }
    } else {
        EntryResult::Failed(diagnostic.clone())
    }
}

const fn not_attempted_or_partial(had_prior_mutation: bool) -> EntryResult {
    if had_prior_mutation {
        EntryResult::Partial { diagnostic: None }
    } else {
        EntryResult::NotAttempted
    }
}

fn txn_diagnostic(error: &TxnError, subject: DiagnosticSubject) -> Diagnostic {
    match error {
        TxnError::Fault(fault) => io_fault_diagnostic(fault, subject),
        TxnError::Interrupted(_) => Diagnostic::interrupted(DiagnosticSubject::Invocation),
    }
}

fn checkpoint(cancel: &dyn Cancel) -> Result<(), Vec<Diagnostic>> {
    cancel
        .checkpoint()
        .map_err(|_| vec![Diagnostic::interrupted(DiagnosticSubject::Invocation)])
}

fn missing_live_cas_error(rel_path: &RelPath) -> Vec<Diagnostic> {
    vec![Diagnostic::new(
        DiagnosticCode::Io,
        DiagnosticSubject::Target {
            path: rel_path.clone(),
        },
        format!(
            "internal error: missing inspected live state for `{}`",
            rel_path.as_str()
        ),
    )]
}

fn manifest_io_diagnostic(fault: &IoFault) -> Diagnostic {
    Diagnostic::new(
        DiagnosticCode::ManifestIo,
        DiagnosticSubject::Manifest,
        fault.message(),
    )
}

fn io_fault_diagnostic(fault: &IoFault, subject: DiagnosticSubject) -> Diagnostic {
    Diagnostic::new(DiagnosticCode::Io, subject, fault.message())
}

fn target_fault_diagnostic(fault: &TargetCommitFault, subject: DiagnosticSubject) -> Diagnostic {
    let code = match fault {
        TargetCommitFault::Io(_) => DiagnosticCode::Io,
        TargetCommitFault::Conflict(_) => DiagnosticCode::Conflict,
    };
    Diagnostic::new(code, subject, fault.message())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{
        AliasMode, BaselineRecord, DesiredSourcePath, DevIno, FileMode, GuardedPath, IntVal,
        ManifestFile, ManifestSettings, ObservedMode, TargetDomain,
    };
    use crate::plan::{Change, Condition, TargetId};
    use crate::store::FileToken;

    fn whole_domain() -> TargetDomain {
        TargetDomain::new(
            vec![GuardedPath::root()],
            Vec::new(),
            Vec::new(),
            AliasMode::None,
        )
        .unwrap()
    }

    fn sample_record(path: &str, key: &str) -> BaselineRecord {
        BaselineRecord {
            rel_path: RelPath::parse(path).unwrap(),
            state_key: StateKey::parse(key).unwrap(),
            group: None,
            format: ConfigFormat::Json,
            domain: whole_domain(),
            base_projection: Val::Map(BTreeMap::new()),
            ignores: Vec::new(),
        }
    }

    fn target_id(path: &str, key: &str, retired: bool) -> TargetId {
        TargetId {
            path: RelPath::parse(path).unwrap(),
            key: StateKey::parse(key).unwrap(),
            group: None,
            retired,
        }
    }

    fn sample_manifest() -> Manifest {
        let files = vec![
            ManifestFile {
                rel_path: RelPath::parse("a.json").unwrap(),
                state_key: StateKey::parse("a").unwrap(),
                group: None,
                format: ConfigFormat::Json,
                mode: FileMode::from_u32(0o600).unwrap(),
                create_if_missing: true,
                domain: whole_domain(),
                desired_source_path: DesiredSourcePath::parse("/desired/a.json").unwrap(),
            },
            ManifestFile {
                rel_path: RelPath::parse("b.json").unwrap(),
                state_key: StateKey::parse("b").unwrap(),
                group: None,
                format: ConfigFormat::Json,
                mode: FileMode::from_u32(0o644).unwrap(),
                create_if_missing: true,
                domain: whole_domain(),
                desired_source_path: DesiredSourcePath::parse("/desired/b.json").unwrap(),
            },
        ];
        Manifest::validate_parts(ManifestSettings::default(), files).unwrap()
    }

    #[test]
    fn lower_plan_moves_backup_bytes_and_encodes_targets_and_baselines() {
        let manifest = sample_manifest();
        let raw_live = b"{\"live\":1}\n".to_vec();
        let token = FileToken {
            dev_ino: DevIno { dev: 7, ino: 42 },
            sha256: [3u8; 32],
        };
        let mut live_cas = InspectedLive::default();
        live_cas.active.insert(
            RelPath::parse("a.json").unwrap(),
            InspectedTarget::Regular {
                bytes: raw_live.clone(),
                mode: ObservedMode::from_raw(0o600),
                token: token.clone(),
            },
        );
        let plan = Plan {
            items: vec![
                PlanItem {
                    target: target_id("a.json", "a", false),
                    condition: Condition::Pending(Change::Create),
                    action: PlanAction::Target {
                        op: TargetAction::ReplaceRegular {
                            tree: Val::Map(BTreeMap::from([(
                                "k".to_owned(),
                                Val::Int(IntVal::from_i64(2)),
                            )])),
                            mode: FileMode::from_u32(0o600).unwrap(),
                            backup: true,
                        },
                        baseline: Some(BaselineAction::upsert_or_migrate(
                            sample_record("a.json", "a"),
                            None,
                        )),
                    },
                    active_ignores: Vec::new(),
                    stored_ignore_count: 0,
                    ignore_eligible: false,
                },
                PlanItem {
                    target: target_id("old.json", "old", true),
                    condition: Condition::Converged,
                    action: PlanAction::Baseline(BaselineAction::remove(
                        StateKey::parse("old").unwrap(),
                    )),
                    active_ignores: Vec::new(),
                    stored_ignore_count: 0,
                    ignore_eligible: false,
                },
            ],
        };

        let batch = lower_plan_to_batch(&plan, &manifest, live_cas).unwrap();
        let TargetOp::ReplaceRegular {
            expected, backup, ..
        } = &batch.target_ops[0]
        else {
            panic!("expected ReplaceRegular");
        };

        assert_eq!(batch.target_ops.len(), 1);
        assert_eq!(expected, &token);
        assert_eq!(backup.as_ref().unwrap().content_bytes, raw_live);
        assert_eq!(batch.baseline_mutations.len(), 2);
    }

    #[test]
    fn commit_failure_target_phase_marks_prior_current_and_later_entries() {
        let plan = Plan {
            items: vec![
                PlanItem {
                    target: target_id("a.json", "a", false),
                    condition: Condition::Pending(Change::Create),
                    action: PlanAction::Target {
                        op: TargetAction::ChmodRegular {
                            mode: FileMode::from_u32(0o600).unwrap(),
                        },
                        baseline: None,
                    },
                    active_ignores: Vec::new(),
                    stored_ignore_count: 0,
                    ignore_eligible: false,
                },
                PlanItem {
                    target: target_id("b.json", "b", false),
                    condition: Condition::Pending(Change::Create),
                    action: PlanAction::Target {
                        op: TargetAction::Create {
                            tree: Val::Map(BTreeMap::new()),
                            mode: FileMode::from_u32(0o600).unwrap(),
                        },
                        baseline: Some(BaselineAction::upsert_or_migrate(
                            sample_record("b.json", "b"),
                            None,
                        )),
                    },
                    active_ignores: Vec::new(),
                    stored_ignore_count: 0,
                    ignore_eligible: false,
                },
                PlanItem {
                    target: target_id("c.json", "c", false),
                    condition: Condition::Pending(Change::Create),
                    action: PlanAction::Target {
                        op: TargetAction::Create {
                            tree: Val::Map(BTreeMap::new()),
                            mode: FileMode::from_u32(0o600).unwrap(),
                        },
                        baseline: None,
                    },
                    active_ignores: Vec::new(),
                    stored_ignore_count: 0,
                    ignore_eligible: false,
                },
            ],
        };
        let failure = CommitFailure::Target {
            committed: 1,
            rel_path: RelPath::parse("b.json").unwrap(),
            stage: TargetFailureStage::AfterMutation,
            fault: TargetCommitFault::Conflict("changed concurrently".to_owned()),
        };

        let engine_error = commit_failure_to_engine(InvocationContext::default(), plan, failure);
        let items = &engine_error.partial.as_ref().unwrap().items;

        assert_eq!(engine_error.diagnostics[0].code, DiagnosticCode::Conflict);
        assert_eq!(items[0].result, EntryResult::Applied);
        assert!(matches!(
            items[1].result,
            EntryResult::Partial {
                diagnostic: Some(_)
            }
        ));
        assert_eq!(items[2].result, EntryResult::NotAttempted);
    }

    #[test]
    fn commit_failure_remove_phase_marks_fsynced_upserts_applied_and_unlinked_partial() {
        let key_a = StateKey::parse("a").unwrap();
        let key_b = StateKey::parse("b").unwrap();
        let key_old = StateKey::parse("old").unwrap();
        let key_upper_a = StateKey::parse("A").unwrap();
        let plan = Plan {
            items: vec![
                PlanItem {
                    target: target_id("a.json", "a", false),
                    condition: Condition::Pending(Change::Create),
                    action: PlanAction::Target {
                        op: TargetAction::Create {
                            tree: Val::Map(BTreeMap::new()),
                            mode: FileMode::from_u32(0o600).unwrap(),
                        },
                        baseline: Some(BaselineAction::upsert_or_migrate(
                            sample_record("a.json", "a"),
                            None,
                        )),
                    },
                    active_ignores: Vec::new(),
                    stored_ignore_count: 0,
                    ignore_eligible: false,
                },
                PlanItem {
                    target: target_id("b.json", "b", false),
                    condition: Condition::Converged,
                    action: PlanAction::Baseline(BaselineAction::upsert_or_migrate(
                        sample_record("b.json", "b"),
                        Some(key_old.clone()),
                    )),
                    active_ignores: Vec::new(),
                    stored_ignore_count: 0,
                    ignore_eligible: false,
                },
            ],
        };
        let failure = CommitFailure::Baselines {
            progress: Box::new(BaselineProgress::RemovePhase {
                upserted: BTreeSet::from([key_a.clone(), key_b.clone()]),
                removals: BTreeMap::from([(key_old.clone(), RemovalOutcome::Unlinked)]),
                pending_removals: BTreeSet::new(),
                failed_at: RemoveFailurePoint::DirFsync,
            }),
            fault: IoFault::for_test("fsync failed"),
        };
        let reclaimed_failure = CommitFailure::Baselines {
            progress: Box::new(BaselineProgress::RemovePhase {
                upserted: BTreeSet::from([key_a, key_b]),
                removals: BTreeMap::from([(key_old, RemovalOutcome::Skipped)]),
                pending_removals: BTreeSet::from([key_upper_a.clone()]),
                failed_at: RemoveFailurePoint::Key(key_upper_a),
            }),
            fault: IoFault::for_test("unlink failed"),
        };

        let engine_error =
            commit_failure_to_engine(InvocationContext::default(), plan.clone(), failure);
        let reclaimed_error =
            commit_failure_to_engine(InvocationContext::default(), plan, reclaimed_failure);
        let items = &engine_error.partial.as_ref().unwrap().items;
        let reclaimed_items = &reclaimed_error.partial.as_ref().unwrap().items;

        assert_eq!(
            engine_error.diagnostics[0].subject,
            DiagnosticSubject::StateDir
        );
        assert_eq!(items[0].result, EntryResult::Applied);
        assert_eq!(items[1].result, EntryResult::Partial { diagnostic: None });
        assert!(matches!(
            reclaimed_items[0].result,
            EntryResult::Partial {
                diagnostic: Some(_)
            }
        ));
    }

    #[test]
    fn commit_failure_migrate_preserves_diagnostic_when_reclaimed_key_fails_after_unlink() {
        let key_shared = StateKey::parse("shared").unwrap();
        let key_upper = StateKey::parse("Shared").unwrap();
        let key_old = StateKey::parse("old").unwrap();
        let plan = Plan {
            items: vec![PlanItem {
                target: target_id("app.json", "shared", false),
                condition: Condition::Converged,
                action: PlanAction::Baseline(BaselineAction::upsert_or_migrate(
                    sample_record("app.json", "shared"),
                    Some(key_old.clone()),
                )),
                active_ignores: Vec::new(),
                stored_ignore_count: 0,
                ignore_eligible: false,
            }],
        };
        let failure = CommitFailure::Baselines {
            progress: Box::new(BaselineProgress::RemovePhase {
                upserted: BTreeSet::from([key_shared]),
                removals: BTreeMap::from([(key_old, RemovalOutcome::Unlinked)]),
                pending_removals: BTreeSet::from([key_upper.clone()]),
                failed_at: RemoveFailurePoint::Key(key_upper),
            }),
            fault: IoFault::for_test("unlink failed"),
        };

        let engine_error = commit_failure_to_engine(InvocationContext::default(), plan, failure);
        let item = &engine_error.partial.as_ref().unwrap().items[0];

        assert!(matches!(
            item.result,
            EntryResult::Partial {
                diagnostic: Some(_)
            }
        ));
    }
}
