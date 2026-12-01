//! Standalone `cohabity` command-line binary.

cohabity::architecture_component!(Bin);

use std::process::ExitCode;

fn main() -> ExitCode {
    ExitCode::from(cohabity::cli::run_from_args(std::env::args_os()))
}
