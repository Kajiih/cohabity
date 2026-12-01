//! Command-line interface parsing and EPIPE-safe dispatch.

architecture_component!(Cli);

use std::ffi::OsString;
use std::io::{self, Write as _};

use clap::Parser;

/// Runs the `cohabity` CLI from `args` and returns a process exit code.
#[must_use]
pub fn run_from_args<I, T>(args: I) -> u8
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    run_from_args_with_interrupt(args, || false)
}

/// Runs the `cohabity` CLI from `args`, polling `should_interrupt` on long-running
/// operations so host bindings (such as Python `SIGINT`) can cancel cleanly.
#[must_use]
pub fn run_from_args_with_interrupt<I, T, F>(args: I, mut should_interrupt: F) -> u8
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
    F: FnMut() -> bool,
{
    if should_interrupt() {
        return 130;
    }

    match CliArgs::try_parse_from(args) {
        Ok(_parsed) => 0,
        Err(error) => emit_clap_error(&error),
    }
}

#[derive(Debug, Parser)]
#[command(name = env!("CARGO_PKG_NAME"), bin_name = env!("CARGO_PKG_NAME"), version, about)]
struct CliArgs {}

fn emit_clap_error(error: &clap::Error) -> u8 {
    let rendered = error.to_string();
    let write_result = if error.use_stderr() {
        io::stderr().write_all(rendered.as_bytes())
    } else {
        io::stdout().write_all(rendered.as_bytes())
    };
    if let Err(io_error) = write_result {
        if io_error.kind() == io::ErrorKind::BrokenPipe {
            return 0;
        }
        return 1;
    }
    u8::try_from(error.exit_code()).unwrap_or(2)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_default_invocation_and_rejects_unknown_subcommand() {
        let unknown = run_from_args(["cohabity", "unknown-subcommand"]);
        assert_eq!(run_from_args(["cohabity"]), 0);
        assert_eq!(run_from_args(["cohabity", "--version"]), 0);
        assert_eq!(run_from_args(["cohabity", "--help"]), 0);
        assert_eq!(unknown, 2);
    }

    #[test]
    fn cli_returns_sigint_code_when_interrupted() {
        let code = run_from_args_with_interrupt(["cohabity"], || true);
        assert_eq!(code, 130);
    }
}
