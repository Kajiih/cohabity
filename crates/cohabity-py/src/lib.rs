//! `CPython` `abi3-py310` extension entrypoint delegating CLI execution to [`cohabity::cli`].

use std::ffi::OsString;

use pyo3::prelude::*;

/// Registers the internal `_cohabity` native extension module.
#[pymodule(name = "_cohabity")]
fn cohabity_module(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_function(wrap_pyfunction!(run_cli, module)?)?;
    Ok(())
}

/// Executes the `cohabity` CLI from `args`, releasing the Python GIL during execution
/// while checking pending Python signals (such as `SIGINT` / `KeyboardInterrupt`) on cancellation
/// boundaries and on return.
#[pyfunction]
fn run_cli(py: Python<'_>, args: Vec<OsString>) -> PyResult<u8> {
    let mut pending_signal_error: Option<PyErr> = None;
    let exit_code = py.detach(|| {
        cohabity::cli::run_from_args_with_interrupt(args, || {
            if pending_signal_error.is_some() {
                return true;
            }
            Python::attach(|attached_py| match attached_py.check_signals() {
                Ok(()) => false,
                Err(error) => {
                    pending_signal_error = Some(error);
                    true
                }
            })
        })
    });
    if let Some(error) = pending_signal_error {
        return Err(error);
    }
    py.check_signals()?;
    Ok(exit_code)
}
