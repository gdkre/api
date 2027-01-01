//! Native extension module for the `gdkre` Python distribution.
//!
//! The Python import name is `gdk`; this module is loaded as `gdk._gdk`.

use pyo3::prelude::*;

#[pymodule]
fn _gdk(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add("__version__", env!("CARGO_PKG_VERSION"))?;
    Ok(())
}
