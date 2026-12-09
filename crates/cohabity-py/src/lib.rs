//! `CPython` `abi3-py310` extension entrypoint delegating CLI execution to [`cohabity::cli`].

use std::ffi::OsString;
use std::sync::OnceLock;

use pyo3::exceptions::PyKeyboardInterrupt;
use pyo3::prelude::*;

/// Registers the internal `_cohabity` native extension module.
#[pymodule(name = "_cohabity")]
fn cohabity_module(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_function(wrap_pyfunction!(run_cli, module)?)?;
    Ok(())
}

/// Executes the `cohabity` CLI from `args`, releasing the Python GIL during execution
/// while polling pending Python signals on cooperative cancellation boundaries inside Rust.
///
/// `SIGINT` (`KeyboardInterrupt`) cancels cooperatively so Rust emits its structured interrupt
/// response and returns `130`, and late `KeyboardInterrupt` signals arriving after Rust commits
/// output are drained so Python never raises a traceback disagreeing with flushed output. Any
/// non-`KeyboardInterrupt` signal exception (for example from a caller's `SIGTERM` or `SIGALRM`
/// handler) cancels Rust cleanly and propagates back to Python.
#[pyfunction]
fn run_cli(py: Python<'_>, args: Vec<OsString>) -> PyResult<u8> {
    let mut interrupted = false;
    let signal_error = OnceLock::new();
    let exit_code = py.detach(|| {
        cohabity::cli::run_from_args_with_interrupt(args, || {
            if interrupted {
                return true;
            }
            interrupted = Python::attach(|attached_py| match attached_py.check_signals() {
                Ok(()) => false,
                Err(error) => {
                    if !error.is_instance_of::<PyKeyboardInterrupt>(attached_py) {
                        let _ = signal_error.set(error);
                    }
                    true
                }
            });
            interrupted
        })
    });
    if let Some(error) = signal_error.into_inner() {
        return Err(error);
    }
    match py.check_signals() {
        Ok(()) => Ok(exit_code),
        Err(error) if error.is_instance_of::<PyKeyboardInterrupt>(py) => Ok(exit_code),
        Err(error) => Err(error),
    }
}
