//! Command-line argument parsing, `-k <stateKey>` next-step argv rendering, and EPIPE-safe dispatch.

omnicoach_arch::architecture_component!(Cli);

mod args;
mod prescan;
mod remediation;

use std::ffi::OsString;
use std::sync::atomic::{AtomicBool, Ordering};

use clap::{CommandFactory as _, Parser as _};

use crate::domain::{Cancel, Diagnostic, DiagnosticCode, DiagnosticSubject, NeverCancel};
use crate::engine::{self, EngineFailure, ReconcileMode, ReconcileRequest};
use crate::locate::{EnvSnapshot, HostContext};
use crate::report::{
    CommandName, ExitCode, FailureView, OutputFormat, ReconcileView, StreamTarget, Verb, Verbosity,
    emit_discovery, emit_failure, emit_reconcile, emit_validation, write_stream,
};

use self::args::{CliArgs, CliHostArgs, CliSubcommand, SelectorArgs};
use self::prescan::{ArgPrescan, prescan_args};
use self::remediation::build_next_steps;

/// Runs the `cohabity` CLI from `args` (where `args[0]` is the executable name, matching
/// [`std::env::args_os`]) and returns a process exit code.
#[must_use]
pub fn run_from_args<I, T>(args: I) -> u8
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
{
    run_with_cancel(args, &NeverCancel)
}

/// Runs the `cohabity` CLI from `args`, polling `should_interrupt` on long-running operations.
///
/// `args[0]` is the executable name (matching [`std::env::args_os`]). Host bindings (such as
/// native or Python `SIGINT`) can cancel cleanly via `should_interrupt`; once it returns `true`,
/// cancellation is latched atomically so subsequent polls return `true` without re-invoking it.
#[must_use]
pub fn run_from_args_with_interrupt<I, T, F>(args: I, should_interrupt: F) -> u8
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
    F: Fn() -> bool,
{
    let cancel = LatchedCancel::new(should_interrupt);
    run_with_cancel(args, &cancel)
}

fn run_with_cancel<I, T>(args: I, cancel: &dyn Cancel) -> u8
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
{
    let raw_args: Vec<OsString> = args.into_iter().map(Into::into).collect();

    if cancel.is_cancelled() {
        return emit_prestart_interrupt(prescan_args(&raw_args));
    }

    let parsed = match CliArgs::try_parse_from(&raw_args) {
        Ok(args) => args,
        Err(error) => return emit_clap_error(&error, prescan_args(&raw_args)),
    };

    let format = parsed.global.format.into_report_format();
    let Some(subcommand) = parsed.command else {
        if raw_args.len() <= 1 {
            return emit_root_help();
        }
        return emit_missing_subcommand(format);
    };

    let env = engine::from_env();
    let run_env = RunEnv {
        env: &env,
        format,
        verbosity: parsed.global.verbosity(),
        cancel,
    };

    dispatch(subcommand, &run_env).as_u8()
}

struct LatchedCancel<F> {
    latched: AtomicBool,
    check: F,
}

impl<F: Fn() -> bool> LatchedCancel<F> {
    const fn new(check: F) -> Self {
        Self {
            latched: AtomicBool::new(false),
            check,
        }
    }
}

impl<F: Fn() -> bool> Cancel for LatchedCancel<F> {
    fn is_cancelled(&self) -> bool {
        if self.latched.load(Ordering::Relaxed) {
            return true;
        }
        if (self.check)() {
            self.latched.store(true, Ordering::Relaxed);
            return true;
        }
        false
    }
}

struct RunEnv<'env> {
    env: &'env EnvSnapshot,
    format: OutputFormat,
    verbosity: Verbosity,
    cancel: &'env dyn Cancel,
}

fn emit_prestart_interrupt(prescan: ArgPrescan) -> u8 {
    let host = HostContext::default();
    let diagnostics = [Diagnostic::interrupted(DiagnosticSubject::Invocation)];
    emit_failure(
        &FailureView::invocation(prescan.command, &host, &diagnostics),
        prescan.format,
    )
    .as_u8()
}

fn emit_root_help() -> u8 {
    let mut command = CliArgs::command();
    let rendered = command.render_help().to_string();
    write_stream(StreamTarget::Stdout, &rendered, ExitCode::Clean).as_u8()
}

fn emit_missing_subcommand(format: OutputFormat) -> u8 {
    let host = HostContext::default();
    let diagnostics = [Diagnostic::new(
        DiagnosticCode::Usage,
        DiagnosticSubject::Invocation,
        "a subcommand is required (run `cohabity --help` for usage)",
    )];
    emit_failure(&FailureView::invocation(None, &host, &diagnostics), format).as_u8()
}

fn emit_clap_error(error: &clap::Error, prescan: ArgPrescan) -> u8 {
    if error.exit_code() == 0 {
        return write_stream(StreamTarget::Stdout, &error.to_string(), ExitCode::Clean).as_u8();
    }
    if prescan.format == OutputFormat::Json {
        let host = HostContext::default();
        let message = error.render().to_string().trim().to_owned();
        let diagnostics = [Diagnostic::new(
            DiagnosticCode::Usage,
            DiagnosticSubject::Invocation,
            message,
        )];
        return emit_failure(
            &FailureView::invocation(prescan.command, &host, &diagnostics),
            OutputFormat::Json,
        )
        .as_u8();
    }
    write_stream(StreamTarget::Stderr, &error.to_string(), ExitCode::Fatal).as_u8()
}

fn dispatch(subcommand: CliSubcommand, run_env: &RunEnv<'_>) -> ExitCode {
    match subcommand {
        CliSubcommand::Status(args) => dispatch_reconcile(
            Verb::Status,
            ReconcileMode::Inspect,
            &args.host,
            args.selectors,
            run_env,
        ),
        CliSubcommand::Diff(args) => dispatch_reconcile(
            Verb::Diff,
            ReconcileMode::Inspect,
            &args.host,
            args.selectors,
            run_env,
        ),
        CliSubcommand::Check(args) => dispatch_reconcile(
            Verb::Check,
            ReconcileMode::Inspect,
            &args.host,
            args.selectors,
            run_env,
        ),
        CliSubcommand::Apply(args) => dispatch_reconcile(
            Verb::Apply,
            ReconcileMode::Apply {
                dry_run: args.dry_run,
            },
            &args.host,
            args.selectors,
            run_env,
        ),
        CliSubcommand::Reset(args) => {
            debug_assert_eq!(args.all, args.selectors.is_empty());
            dispatch_reconcile(
                Verb::Reset,
                ReconcileMode::Reset {
                    dry_run: args.dry_run,
                },
                &args.host,
                args.selectors,
                run_env,
            )
        }
        CliSubcommand::Ignore(args) => dispatch_reconcile(
            Verb::Ignore,
            ReconcileMode::Ignore {
                dry_run: args.dry_run,
                clear: args.clear,
                pointers: args.pointers,
            },
            &args.host,
            args.selectors,
            run_env,
        ),
        CliSubcommand::Info { host } => {
            match engine::discover(&host.to_host_args(), run_env.env, run_env.cancel) {
                Ok(discovery) => emit_discovery(&discovery, run_env.format, run_env.verbosity),
                Err(failure) => emit_engine_failure(CommandName::Info, &failure, run_env.format),
            }
        }
        CliSubcommand::Validate { manifest } => {
            match engine::validate(manifest.as_deref(), run_env.env, run_env.cancel) {
                Ok(outcome) => emit_validation(
                    &outcome.host,
                    &outcome.validation,
                    run_env.format,
                    run_env.verbosity,
                ),
                Err(failure) => {
                    emit_engine_failure(CommandName::Validate, &failure, run_env.format)
                }
            }
        }
    }
}

fn dispatch_reconcile(
    verb: Verb,
    mode: ReconcileMode,
    host: &CliHostArgs,
    selectors: SelectorArgs,
    run_env: &RunEnv<'_>,
) -> ExitCode {
    let command = CommandName::Reconcile(verb);
    let request = ReconcileRequest {
        host: host.to_host_args(),
        mode,
        selectors: selectors.into_selector_inputs(),
    };
    match engine::reconcile(&request, run_env.env, run_env.cancel) {
        Ok(outcome) => {
            let next_steps = if verb == Verb::Ignore {
                Vec::new()
            } else {
                let reset_keys = outcome.unapplied_drift_keys();
                let ignore_keys = outcome.unapplied_ignore_keys();
                build_next_steps(
                    &outcome.remediation_command,
                    host,
                    &reset_keys,
                    &ignore_keys,
                )
            };
            emit_reconcile(
                &ReconcileView {
                    verb,
                    host: &outcome.host,
                    scope: &outcome.scope,
                    executed: &outcome.executed,
                    next_steps: &next_steps,
                },
                run_env.format,
                run_env.verbosity,
            )
        }
        Err(failure) => emit_engine_failure(command, &failure, run_env.format),
    }
}

fn emit_engine_failure(
    command: CommandName,
    failure: &EngineFailure,
    format: OutputFormat,
) -> ExitCode {
    emit_failure(
        &FailureView {
            command: Some(command),
            host: &failure.context.host,
            scope: failure.context.scope.as_ref(),
            diagnostics: &failure.diagnostics,
            partial: failure.partial.as_ref(),
        },
        format,
    )
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    const BIN: &str = "cohabity";

    #[test]
    fn latched_cancel_stops_polling_callback_after_first_interrupt() {
        let polls = AtomicUsize::new(0);
        let cancel = LatchedCancel::new(|| {
            polls.fetch_add(1, Ordering::Relaxed);
            true
        });

        assert!(cancel.is_cancelled());
        assert!(cancel.is_cancelled());
        assert_eq!(polls.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn run_from_args_handles_version_and_prestart_interrupt() {
        assert_eq!(run_from_args([BIN, "--version"]), ExitCode::Clean.as_u8());
        assert_eq!(
            run_from_args_with_interrupt([BIN, "status"], || true),
            ExitCode::Interrupted.as_u8()
        );
    }
}
