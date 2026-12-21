//! Plain-text, structured JSON (`schema_version: 2`), EPIPE-preserving stream reporting, and
//! centralized process exit-code policies.

omnicoach_arch::architecture_component!(Report);

mod io;
mod json;
mod plain;

pub use self::io::{StreamTarget, write_stream};

use crate::analysis::{Discovery, HostState, Validation};
use crate::domain::{Diagnostic, DiagnosticCode, DiagnosticSubject, Scope};
use crate::locate::HostContext;
use crate::plan::{ExecutedPlan, Verdict};

const CMD_INFO: &str = "info";
const CMD_VALIDATE: &str = "validate";

/// The complete set of process exit codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ExitCode {
    /// Success: nothing blocks convergence (`0`).
    #[default]
    Clean = 0,
    /// Unacknowledged drift blocks convergence (`1`).
    Drift = 1,
    /// Usage, configuration, confinement, I/O, or concurrent-modification failure (`2`).
    Fatal = 2,
    /// Pending target writes with zero drift, on verbs that report them (`3`).
    PendingWrites = 3,
    /// Cancelled by a host signal (`130`).
    Interrupted = 130,
}

impl ExitCode {
    /// Derives `Interrupted` (`130`) when any diagnostic carries [`DiagnosticCode::Interrupted`],
    /// and `Fatal` (`2`) otherwise.
    #[must_use]
    pub fn for_failure(diagnostics: &[Diagnostic]) -> Self {
        if diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == DiagnosticCode::Interrupted)
        {
            Self::Interrupted
        } else {
            Self::Fatal
        }
    }

    /// Converts into process `u8` status code.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// User-selectable report serialization format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    /// Human-readable status lines, diffs, and remediation instructions.
    Plain,
    /// Machine-readable single-document JSON envelope (`schema_version: 2`).
    Json,
}

/// Plain-text output verbosity (`-q` / default / `-v`); never alters JSON or exit codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Verbosity {
    /// Suppress routine clean/pending chatter while keeping drift diagnostics and errors.
    Quiet,
    /// Standard concise human output.
    #[default]
    Normal,
    /// Include converged and housekeeping entries in plain-text output.
    Verbose,
}

/// Reconciliation verbs whose outputs and exit codes are pure projections of one [`ExecutedPlan`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verb {
    /// Inspect managed targets without failing on drift (`exit 0`).
    Status,
    /// Show forward patches and 3-way conflicts (`exit 0` clean, `3` pending, `1` drift).
    Diff,
    /// Silent preflight gate when safe (`exit 0` clean/pending, `1` drift).
    Check,
    /// Converge clean updates and creations (`exit 1` on drift).
    Apply,
    /// Discard drift with `0600` backups (`exit 0`).
    Reset,
    /// Record or clear host-local pinned drift ignores (`exit 0`).
    Ignore,
}

impl Verb {
    /// Returns the canonical lowercase CLI/wire command name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Status => "status",
            Self::Diff => "diff",
            Self::Check => "check",
            Self::Apply => "apply",
            Self::Reset => "reset",
            Self::Ignore => "ignore",
        }
    }

    /// Total exit-code policy mapping `(verb, verdict)` to [`ExitCode`].
    #[must_use]
    pub const fn exit_code(self, verdict: Verdict) -> ExitCode {
        match (self, verdict) {
            (Self::Diff | Self::Check | Self::Apply, Verdict::Drift) => ExitCode::Drift,
            (Self::Diff, Verdict::Pending) => ExitCode::PendingWrites,
            (Self::Reset | Self::Ignore, Verdict::Drift) => {
                debug_assert!(false, "reset and ignore never produce Verdict::Drift");
                ExitCode::Clean
            }
            (Self::Status, _)
            | (Self::Diff, Verdict::Clean | Verdict::Housekeeping)
            | (
                Self::Check | Self::Apply | Self::Reset | Self::Ignore,
                Verdict::Clean | Verdict::Housekeeping | Verdict::Pending,
            ) => ExitCode::Clean,
        }
    }
}

/// Wire name for any top-level `cohabity` subcommand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandName {
    /// Reconciliation verb.
    Reconcile(Verb),
    /// Strictly `O(1)` host discovery (`info`).
    Info,
    /// Offline manifest and desired-source validation (`validate`).
    Validate,
}

impl CommandName {
    /// Canonical list of every top-level CLI subcommand.
    pub const ALL: [Self; 8] = [
        Self::Reconcile(Verb::Status),
        Self::Reconcile(Verb::Diff),
        Self::Reconcile(Verb::Check),
        Self::Reconcile(Verb::Apply),
        Self::Reconcile(Verb::Reset),
        Self::Reconcile(Verb::Ignore),
        Self::Info,
        Self::Validate,
    ];

    /// Parses a canonical lowercase CLI subcommand token.
    #[must_use]
    pub fn parse(token: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|command| command.as_str() == token)
    }

    /// Returns the canonical lowercase CLI/wire command name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Reconcile(verb) => verb.as_str(),
            Self::Info => CMD_INFO,
            Self::Validate => CMD_VALIDATE,
        }
    }
}

/// Action kind carried by a [`NextStep`] follow-up command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NextStepAction {
    /// Discard drift with a `0600` backup (`reset`).
    Reset,
    /// Record host-local pinned drift waivers (`ignore`).
    Ignore,
}

impl NextStepAction {
    /// Returns the canonical lowercase wire tag.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Reset => Verb::Reset.as_str(),
            Self::Ignore => Verb::Ignore.as_str(),
        }
    }
}

/// Structured copy-pasteable follow-up command constructed by `Cli`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NextStep {
    /// Action tag (`reset` or `ignore`).
    pub action: NextStepAction,
    /// Exact argument vector (manifest `remediationCommand` prefix for `reset` or
    /// `["cohabity", "ignore"]` for `ignore`, propagated CLI overrides, and `-k <stateKey>` pairs).
    pub argv: Vec<String>,
    /// POSIX-shell-quoted command line rendered from [`Self::argv`].
    pub command: String,
}

/// Borrowed inputs for rendering a completed reconciliation run.
#[derive(Debug, Clone, Copy)]
pub struct ReconcileView<'view> {
    /// Reconciliation verb whose exit policy and plain layout apply.
    pub verb: Verb,
    /// Resolved host paths (`home`, `manifest`, `state_dir`).
    pub host: &'view HostContext,
    /// Resolved selection scope.
    pub scope: &'view Scope,
    /// Execution-annotated reconciliation plan.
    pub executed: &'view ExecutedPlan,
    /// Follow-up commands (such as `cohabity reset -k <key>`), built by `Cli`.
    pub next_steps: &'view [NextStep],
}

/// Borrowed inputs for rendering a fatal, usage, or interrupted failure (with optional partial plan).
///
/// The exit code is derived from [`Self::diagnostics`] via [`ExitCode::for_failure`].
#[derive(Debug, Clone, Copy)]
pub struct FailureView<'view> {
    /// Subcommand being executed, when known.
    pub command: Option<CommandName>,
    /// Host paths resolved before the failure.
    pub host: &'view HostContext,
    /// Selection scope resolved before the failure.
    pub scope: Option<&'view Scope>,
    /// Structured diagnostics explaining the failure.
    pub diagnostics: &'view [Diagnostic],
    /// Partial execution plan when failure occurred during staging or commit.
    pub partial: Option<&'view ExecutedPlan>,
}

impl<'view> FailureView<'view> {
    /// Builds an invocation-level failure without a resolved scope or partial execution plan.
    #[must_use]
    pub const fn invocation(
        command: Option<CommandName>,
        host: &'view HostContext,
        diagnostics: &'view [Diagnostic],
    ) -> Self {
        Self {
            command,
            host,
            scope: None,
            diagnostics,
            partial: None,
        }
    }
}

/// Emits a reconciliation report, preserving the planned [`ExitCode`] on `BrokenPipe`.
#[must_use]
pub fn emit_reconcile(
    view: &ReconcileView<'_>,
    format: OutputFormat,
    verbosity: Verbosity,
) -> ExitCode {
    let summary = view.executed.summary();
    let planned_exit = view.verb.exit_code(summary.verdict);
    match format {
        OutputFormat::Plain => {
            let rendered = plain::render_reconcile(view, verbosity);
            write_stream(StreamTarget::Stdout, &rendered, planned_exit)
        }
        OutputFormat::Json => emit_json_or_fail(
            json::render_reconcile(view, &summary, planned_exit),
            planned_exit,
            Some(CommandName::Reconcile(view.verb)),
            view.host,
            Some(view.scope),
        ),
    }
}

/// Emits an `info` discovery report, preserving the planned [`ExitCode`] on `BrokenPipe`.
#[must_use]
pub fn emit_discovery(
    discovery: &Discovery,
    format: OutputFormat,
    verbosity: Verbosity,
) -> ExitCode {
    let planned_exit = discovery_exit_code(discovery.host_state());
    let diagnostics = discovery.diagnostics();
    match format {
        OutputFormat::Plain => {
            if planned_exit == ExitCode::Clean {
                let rendered = plain::render_discovery_ok(discovery, verbosity);
                write_stream(StreamTarget::Stdout, &rendered, planned_exit)
            } else {
                let rendered = plain::render_diagnostics(diagnostics.iter().copied());
                write_stream(StreamTarget::Stderr, &rendered, planned_exit)
            }
        }
        OutputFormat::Json => {
            let host = discovery.host_context();
            emit_json_or_fail(
                json::render_discovery(discovery, &host, &diagnostics, planned_exit),
                planned_exit,
                Some(CommandName::Info),
                &host,
                None,
            )
        }
    }
}

/// Emits an offline `validate` report, preserving the planned [`ExitCode`] on `BrokenPipe`.
#[must_use]
pub fn emit_validation(
    host: &HostContext,
    validation: &Validation,
    format: OutputFormat,
    verbosity: Verbosity,
) -> ExitCode {
    let planned_exit = validation_exit_code(validation);
    match format {
        OutputFormat::Plain => {
            if planned_exit == ExitCode::Clean {
                let rendered = plain::render_validation_ok(validation, verbosity);
                write_stream(StreamTarget::Stdout, &rendered, planned_exit)
            } else {
                let rendered = plain::render_diagnostics(&validation.diagnostics);
                write_stream(StreamTarget::Stderr, &rendered, planned_exit)
            }
        }
        OutputFormat::Json => emit_json_or_fail(
            json::render_validation(host, validation, planned_exit),
            planned_exit,
            Some(CommandName::Validate),
            host,
            None,
        ),
    }
}

/// Emits a fatal, usage, or interrupted failure (plain on stderr, JSON v2 on stdout).
#[must_use]
pub fn emit_failure(view: &FailureView<'_>, format: OutputFormat) -> ExitCode {
    let exit_code = ExitCode::for_failure(view.diagnostics);
    match format {
        OutputFormat::Plain => {
            if exit_code == ExitCode::Interrupted && view.partial.is_none() {
                return ExitCode::Interrupted;
            }
            let rendered = plain::render_failure(view);
            write_stream(StreamTarget::Stderr, &rendered, exit_code)
        }
        OutputFormat::Json => {
            let rendered = json::render_failure(view, exit_code);
            write_stream(StreamTarget::Stdout, &rendered, exit_code)
        }
    }
}

const fn discovery_exit_code(host_state: HostState) -> ExitCode {
    match host_state {
        HostState::InvalidManifest | HostState::InvalidStateDir => ExitCode::Fatal,
        HostState::Configured | HostState::Uninitialized | HostState::OrphanedState => {
            ExitCode::Clean
        }
    }
}

const fn validation_exit_code(validation: &Validation) -> ExitCode {
    if validation.diagnostics.is_empty() {
        ExitCode::Clean
    } else {
        ExitCode::Fatal
    }
}

fn emit_json_or_fail(
    rendered: Result<String, String>,
    planned_exit: ExitCode,
    command: Option<CommandName>,
    host: &HostContext,
    scope: Option<&Scope>,
) -> ExitCode {
    match rendered {
        Ok(text) => write_stream(StreamTarget::Stdout, &text, planned_exit),
        Err(message) => {
            let diagnostic =
                Diagnostic::new(DiagnosticCode::Io, DiagnosticSubject::Invocation, message);
            let diagnostics = [diagnostic];
            let failure = FailureView {
                command,
                host,
                scope,
                diagnostics: &diagnostics,
                partial: None,
            };
            emit_failure(&failure, OutputFormat::Json)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verb_and_host_exit_code_policies_are_centralized_and_total() {
        assert_eq!(Verb::Status.exit_code(Verdict::Drift), ExitCode::Clean);
        assert_eq!(
            Verb::Diff.exit_code(Verdict::Pending),
            ExitCode::PendingWrites
        );
        assert_eq!(Verb::Check.exit_code(Verdict::Drift), ExitCode::Drift);
        assert_eq!(
            discovery_exit_code(HostState::InvalidStateDir),
            ExitCode::Fatal
        );
    }

    #[test]
    fn failure_and_validation_exit_codes_distinguish_interrupted_from_fatal() {
        let interrupted = [Diagnostic::interrupted(DiagnosticSubject::Invocation)];
        let io_error = [Diagnostic::new(
            DiagnosticCode::Io,
            DiagnosticSubject::Invocation,
            "io failed",
        )];
        let clean_validation = Validation {
            target_count: 1,
            groups: Vec::new(),
            diagnostics: Vec::new(),
        };
        let invalid_validation = Validation::unreadable(io_error[0].clone());

        assert_eq!(ExitCode::for_failure(&interrupted), ExitCode::Interrupted);
        assert_eq!(ExitCode::for_failure(&io_error), ExitCode::Fatal);
        assert_eq!(validation_exit_code(&clean_validation), ExitCode::Clean);
        assert_eq!(validation_exit_code(&invalid_validation), ExitCode::Fatal);
    }
}
