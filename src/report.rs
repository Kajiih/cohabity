//! Plain-text, structured JSON (`schema_version: 1`), and EPIPE-safe stream reporting.

architecture_component!(Report);

mod io;
mod json;
mod plain;

pub use self::io::{StreamTarget, write_stream};

use std::path::Path;

use crate::domain::ExitCode;
use crate::plan::{CommandKind, EvaluationReport};

/// User-selectable report serialization format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    /// Human-readable status lines, diffs, and remediation instructions.
    Plain,
    /// Machine-readable single-document JSON envelope (`schema_version: 1`).
    Json,
}

/// Emits an [`EvaluationReport`] to stdout in `format`, mapping `BrokenPipe` cleanly to exit `0`.
#[must_use]
pub fn emit_report(report: &EvaluationReport, format: OutputFormat) -> ExitCode {
    let rendered = match format {
        OutputFormat::Plain => plain::render_plain(report),
        OutputFormat::Json => match json::render_json_report(report) {
            Ok(text) => text,
            Err(error) => {
                return emit_fatal_error(
                    format,
                    Some(report.command),
                    Some(report.home_dir.as_path()),
                    Some(report.state_dir.as_path()),
                    &error,
                );
            }
        },
    };
    write_stream(StreamTarget::Stdout, &rendered, report.exit_code)
}

/// Emits a fatal diagnostic (`exit 2`), using JSON on stdout or plain text on stderr.
#[must_use]
pub fn emit_fatal_error(
    format: OutputFormat,
    command: Option<CommandKind>,
    home_dir: Option<&Path>,
    state_dir: Option<&Path>,
    message: &str,
) -> ExitCode {
    match format {
        OutputFormat::Plain => {
            let line = format!("error: {message}\n");
            write_stream(StreamTarget::Stderr, &line, ExitCode::Fatal)
        }
        OutputFormat::Json => {
            let rendered = json::render_json_fatal(command, home_dir, state_dir, message);
            write_stream(StreamTarget::Stdout, &rendered, ExitCode::Fatal)
        }
    }
}
