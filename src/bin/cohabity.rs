//! Standalone `cohabity` command-line binary.

omnicoach_arch::architecture_component!(cohabity::Bin);

use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use signal_hook::consts::SIGINT;

fn main() -> ExitCode {
    let interrupted = install_sigint_flag();
    ExitCode::from(cohabity::cli::run_from_args_with_interrupt(
        std::env::args_os(),
        || interrupted.load(Ordering::Relaxed),
    ))
}

fn install_sigint_flag() -> Arc<AtomicBool> {
    let interrupted = Arc::new(AtomicBool::new(false));
    // Register conditional default before setting the flag so a first `SIGINT` cancels
    // cooperatively (emitting JSON/plain exit 130 or finishing Phase-B baselines), while a
    // second `SIGINT` restores default termination if a filesystem syscall is stuck.
    let _ = signal_hook::flag::register_conditional_default(SIGINT, Arc::clone(&interrupted));
    let _ = signal_hook::flag::register(SIGINT, Arc::clone(&interrupted));
    interrupted
}
