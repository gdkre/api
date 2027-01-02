//! Native extension for the `gdkre` distribution (imported as `gdk`).

mod backend;
mod ipc;
mod model;
mod scan;
mod session;
mod transaction;
mod view;

use std::path::PathBuf;

use pyo3::prelude::*;

use backend::{Backend, Input, options};
use model::{GdkError, Record, Symbol, unsupported};
use session::Session;
use transaction::Transaction;
use view::{Function, View};

#[pyfunction]
#[pyo3(signature = (path, mode="balanced", *, pdb=None, analyze=true))]
fn open(
    py: Python<'_>,
    path: PathBuf,
    mode: &str,
    pdb: Option<PathBuf>,
    analyze: bool,
) -> PyResult<Session> {
    let mode = options(mode)?;
    py.check_signals()?;
    let backend = py.detach(|| Backend::open(Input::Path(&path), mode, pdb.as_deref(), analyze))?;
    py.check_signals()?;
    Ok(Session::new(backend))
}

#[pyfunction]
#[pyo3(signature = (data, mode="balanced", *, pdb=None, analyze=true))]
fn from_bytes(
    py: Python<'_>,
    data: &[u8],
    mode: &str,
    pdb: Option<PathBuf>,
    analyze: bool,
) -> PyResult<Session> {
    let mode = options(mode)?;
    py.check_signals()?;
    let backend = py.detach(|| Backend::open(Input::Bytes(data), mode, pdb.as_deref(), analyze))?;
    py.check_signals()?;
    Ok(Session::new(backend))
}

#[pyfunction]
fn open_project(path: PathBuf) -> PyResult<Session> {
    let _ = path;
    Err(unsupported("Standalone project opening"))
}

#[pyfunction]
#[pyo3(signature = (target=None, *, addr=None, token=None))]
fn connect(
    py: Python<'_>,
    target: Option<&str>,
    addr: Option<String>,
    token: Option<String>,
) -> PyResult<Session> {
    py.check_signals()?;
    let connection = py.detach(|| ipc::connect(target, addr, token))?;
    py.check_signals()?;
    Ok(Session::new(Backend::Ipc(connection)))
}

#[pyfunction]
fn sessions(py: Python<'_>) -> PyResult<Vec<Record>> {
    py.check_signals()?;
    let sessions = py.detach(ipc::sessions)?;
    py.check_signals()?;
    Ok(sessions.into_iter().map(Record).collect())
}

#[pymodule]
fn _gdk(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add("__version__", env!("CARGO_PKG_VERSION"))?;
    module.add("GdkError", module.py().get_type::<GdkError>())?;
    module.add_class::<Session>()?;
    module.add_class::<Record>()?;
    module.add_class::<Symbol>()?;
    module.add_class::<Function>()?;
    module.add_class::<View>()?;
    module.add_class::<Transaction>()?;
    module.add_class::<session::SessionUi>()?;
    module.add_class::<session::SessionLog>()?;
    module.add_function(wrap_pyfunction!(open, module)?)?;
    module.add_function(wrap_pyfunction!(from_bytes, module)?)?;
    module.add_function(wrap_pyfunction!(open_project, module)?)?;
    module.add_function(wrap_pyfunction!(connect, module)?)?;
    module.add_function(wrap_pyfunction!(sessions, module)?)?;
    Ok(())
}
