//! Python sessions own a native image or a live connection, never both.

use std::sync::{Arc, Mutex};

use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyList};
use serde_json::{Value, json};

use crate::backend::{Backend, array};
use crate::model::{Record, error, parse_va, unsupported};
use crate::transaction::Transaction;
use crate::view::{Function, View, target};

const DECOMPILE_SIGNAL_INTERVAL: usize = 16;
const STRING_SIGNAL_INTERVAL: usize = 64 * 1024;

#[derive(Clone)]
pub(crate) struct Handle(Arc<Mutex<Option<Arc<Backend>>>>);

impl Handle {
    pub(crate) fn run<T: Send>(
        &self,
        py: Python<'_>,
        f: impl FnOnce(&Backend) -> PyResult<T> + Send,
    ) -> PyResult<T> {
        py.check_signals()?;
        let result = py.detach(|| {
            let backend = self
                .0
                .lock()
                .map_err(|_| error("native_error", "Session lock poisoned", None))?
                .clone()
                .ok_or_else(|| error("session_closed", "This session is closed", None))?;
            f(&backend)
        })?;
        py.check_signals()?;
        Ok(result)
    }
}

#[pyclass(module = "gdk._gdk", frozen)]
pub(crate) struct Session {
    handle: Handle,
    name: &'static str,
}

impl Session {
    pub(crate) fn new(backend: Backend) -> Self {
        let name = if backend.is_ipc() { "ipc" } else { "direct" };
        Self {
            handle: Handle(Arc::new(Mutex::new(Some(Arc::new(backend))))),
            name,
        }
    }

    fn view(&self, py: Python<'_>, kind: &'static str) -> PyResult<View> {
        let rows = self.handle.run(py, |backend| backend.view_rows(kind))?;
        Ok(View::new(self.handle.clone(), kind, rows))
    }

    fn number<const N: usize>(&self, py: Python<'_>, va: &Bound<'_, PyAny>) -> PyResult<[u8; N]> {
        self.read_data(py, target(va)?, N)?
            .try_into()
            .map_err(|_| error("short_read", "Read returned too few bytes", None))
    }

    fn read_data(&self, py: Python<'_>, target: String, n: usize) -> PyResult<Vec<u8>> {
        self.handle.run(py, |backend| backend.read(&target, n))
    }
}

#[pymethods]
impl Session {
    #[getter]
    fn backend(&self) -> &'static str {
        self.name
    }

    #[getter]
    fn closed(&self) -> bool {
        self.handle
            .0
            .lock()
            .map_or(true, |backend| backend.is_none())
    }

    fn close(&self, py: Python<'_>) -> PyResult<()> {
        // Taking the last reference may free an image. Do so without the GIL or the session lock.
        py.detach(|| {
            let backend = self
                .handle
                .0
                .lock()
                .map_err(|_| error("native_error", "Session lock poisoned", None))?
                .take();
            drop(backend);
            Ok(())
        })
    }

    fn __enter__(slf: PyRef<'_, Self>) -> PyResult<PyRef<'_, Self>> {
        if slf.closed() {
            return Err(error("session_closed", "This session is closed", None));
        }
        Ok(slf)
    }

    fn __exit__(
        &self,
        py: Python<'_>,
        _typ: &Bound<'_, PyAny>,
        _value: &Bound<'_, PyAny>,
        _tb: &Bound<'_, PyAny>,
    ) -> PyResult<()> {
        self.close(py)
    }

    fn __repr__(&self) -> String {
        format!("Session(backend={:?}, closed={})", self.name, self.closed())
    }

    fn info(&self, py: Python<'_>) -> PyResult<Record> {
        self.handle.run(py, |backend| backend.info().map(Record))
    }
    fn analyze(&self, py: Python<'_>) -> PyResult<()> {
        self.handle.run(py, Backend::analyze)
    }

    #[getter]
    fn functions(&self, py: Python<'_>) -> PyResult<View> {
        self.view(py, "functions")
    }
    #[getter]
    fn sections(&self, py: Python<'_>) -> PyResult<View> {
        self.view(py, "sections")
    }
    #[getter]
    fn strings(&self, py: Python<'_>) -> PyResult<View> {
        self.view(py, "strings")
    }
    #[getter]
    fn symbols(&self, py: Python<'_>) -> PyResult<View> {
        self.view(py, "symbols")
    }
    #[getter]
    fn imports(&self, py: Python<'_>) -> PyResult<View> {
        self.view(py, "imports")
    }
    #[getter]
    fn exports(&self, py: Python<'_>) -> PyResult<View> {
        self.view(py, "exports")
    }
    #[getter]
    fn types(&self, py: Python<'_>) -> PyResult<View> {
        self.view(py, "types")
    }
    #[getter]
    fn bookmarks(&self, py: Python<'_>) -> PyResult<View> {
        self.view(py, "bookmarks")
    }

    fn read<'py>(
        &self,
        py: Python<'py>,
        va: &Bound<'_, PyAny>,
        n: usize,
    ) -> PyResult<Bound<'py, PyBytes>> {
        Ok(PyBytes::new(py, &self.read_data(py, target(va)?, n)?))
    }

    fn u8(&self, py: Python<'_>, va: &Bound<'_, PyAny>) -> PyResult<u8> {
        Ok(u8::from_le_bytes(self.number(py, va)?))
    }
    fn u16(&self, py: Python<'_>, va: &Bound<'_, PyAny>) -> PyResult<u16> {
        Ok(u16::from_le_bytes(self.number(py, va)?))
    }
    fn u32(&self, py: Python<'_>, va: &Bound<'_, PyAny>) -> PyResult<u32> {
        Ok(u32::from_le_bytes(self.number(py, va)?))
    }
    fn u64(&self, py: Python<'_>, va: &Bound<'_, PyAny>) -> PyResult<u64> {
        Ok(u64::from_le_bytes(self.number(py, va)?))
    }
    fn i8(&self, py: Python<'_>, va: &Bound<'_, PyAny>) -> PyResult<i8> {
        Ok(i8::from_le_bytes(self.number(py, va)?))
    }
    fn i16(&self, py: Python<'_>, va: &Bound<'_, PyAny>) -> PyResult<i16> {
        Ok(i16::from_le_bytes(self.number(py, va)?))
    }
    fn i32(&self, py: Python<'_>, va: &Bound<'_, PyAny>) -> PyResult<i32> {
        Ok(i32::from_le_bytes(self.number(py, va)?))
    }
    fn i64(&self, py: Python<'_>, va: &Bound<'_, PyAny>) -> PyResult<i64> {
        Ok(i64::from_le_bytes(self.number(py, va)?))
    }

    fn ptr(&self, py: Python<'_>, va: &Bound<'_, PyAny>) -> PyResult<u64> {
        let target = target(va)?;
        self.handle.run(py, |backend| {
            let width = match backend.info()?["bitness"].as_u64() {
                Some(32) => 4,
                Some(64) => 8,
                _ => {
                    return Err(error(
                        "invalid_image",
                        "Expected a 32- or 64-bit image",
                        None,
                    ));
                }
            };
            let bytes = backend.read(&target, width)?;
            let mut value = [0; 8];
            value[..width].copy_from_slice(&bytes);
            Ok(u64::from_le_bytes(value))
        })
    }

    #[pyo3(signature = (va, max_length=4096))]
    fn cstr(&self, py: Python<'_>, va: &Bound<'_, PyAny>, max_length: usize) -> PyResult<String> {
        let target = target(va)?;
        self.handle.run(py, |backend| {
            let bytes = read_string(backend, &target, max_length, 1)?;
            String::from_utf8(bytes)
                .map_err(|_| error("decode_error", "C string is not valid UTF-8", None))
        })
    }

    #[pyo3(signature = (va, max_length=4096))]
    fn utf16(&self, py: Python<'_>, va: &Bound<'_, PyAny>, max_length: usize) -> PyResult<String> {
        let target = target(va)?;
        self.handle.run(py, |backend| {
            let bytes = read_string(backend, &target, max_length, 2)?;
            let units: Vec<_> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .copied()
                .map(u16::from_le_bytes)
                .collect();
            String::from_utf16(&units)
                .map_err(|_| error("decode_error", "String is not valid UTF-16LE", None))
        })
    }

    fn find_bytes(&self, py: Python<'_>, pattern: &str) -> PyResult<Vec<u64>> {
        let pattern = crate::scan::parse_pattern(pattern)?;
        self.handle
            .run(py, |backend| crate::scan::find_bytes(backend, &pattern))
    }

    fn patch(&self, py: Python<'_>, target_value: &Bound<'_, PyAny>, data: &[u8]) -> PyResult<()> {
        let target = target(target_value)?;
        let data = data.to_vec();
        self.handle.run(py, |backend| backend.patch(&target, &data))
    }

    #[pyo3(signature = (target, asm, *, available_size=4096))]
    fn assemble<'py>(
        &self,
        py: Python<'py>,
        target: &Bound<'_, PyAny>,
        asm: &str,
        available_size: usize,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let target = crate::view::target(target)?;
        let bytes = self
            .handle
            .run(py, |backend| backend.assemble(&target, asm, available_size))?;
        Ok(PyBytes::new(py, &bytes))
    }

    fn disasm(&self, py: Python<'_>, target: &Bound<'_, PyAny>) -> PyResult<Vec<Record>> {
        let target = crate::view::target(target)?;
        self.handle.run(py, |backend| {
            Ok(array(&mut backend.disasm(&target)?, "instructions")?
                .into_iter()
                .map(Record)
                .collect())
        })
    }

    #[pyo3(signature = (target, tier="c"))]
    fn decompile(&self, py: Python<'_>, target: &Bound<'_, PyAny>, tier: &str) -> PyResult<Record> {
        let target = crate::view::target(target)?;
        let tier = crate::backend::tier(tier)?;
        self.handle
            .run(py, |backend| backend.decompile(&target, tier).map(Record))
    }

    #[pyo3(signature = (targets, tier="c"))]
    fn decompile_many(
        &self,
        py: Python<'_>,
        targets: &Bound<'_, PyAny>,
        tier: &str,
    ) -> PyResult<Vec<Record>> {
        let targets = targets
            .try_iter()?
            .map(|value| target(&value?))
            .collect::<PyResult<Vec<_>>>()?;
        let tier = crate::backend::tier(tier)?;
        self.handle.run(py, |backend| {
            let mut results = Vec::with_capacity(targets.len());
            for (index, target) in targets.iter().enumerate() {
                if index != 0 && index % DECOMPILE_SIGNAL_INTERVAL == 0 {
                    Python::attach(|py| py.check_signals())?;
                }
                results.push(backend.decompile(target, tier).map(Record)?);
            }
            Ok(results)
        })
    }

    #[pyo3(signature = (target, direction="both", *, limit=200))]
    fn xrefs(
        &self,
        py: Python<'_>,
        target: &Bound<'_, PyAny>,
        direction: &str,
        limit: u32,
    ) -> PyResult<Vec<Record>> {
        let target = crate::view::target(target)?;
        Ok(self
            .handle
            .run(py, |backend| backend.xrefs(&target, direction, limit))?
            .into_iter()
            .map(Record)
            .collect())
    }

    #[pyo3(signature = (label=None))]
    fn transaction(&self, label: Option<String>) -> Transaction {
        Transaction::new(self.handle.clone(), label)
    }

    #[getter]
    fn ui(&self) -> SessionUi {
        SessionUi(self.handle.clone())
    }

    #[getter]
    fn log(&self) -> SessionLog {
        SessionLog(self.handle.clone())
    }

    fn tools(&self, py: Python<'_>) -> PyResult<Vec<Record>> {
        self.handle.run(py, |backend| {
            Ok(backend.tools()?.into_iter().map(Record).collect())
        })
    }

    #[pyo3(signature = (tool, /, **kwargs))]
    fn call_tool(
        &self,
        py: Python<'_>,
        tool: &str,
        kwargs: Option<&Bound<'_, PyDict>>,
    ) -> PyResult<Py<PyAny>> {
        let args = match kwargs {
            Some(dict) => to_json(dict.as_any(), 0)?,
            None => json!({}),
        };
        let result = self
            .handle
            .run(py, |backend| backend.call_tool(tool, args))?;
        crate::model::as_python(py, &result)
    }
}

fn to_json(value: &Bound<'_, PyAny>, depth: usize) -> PyResult<Value> {
    use pyo3::types::{PyBool, PyFloat, PyInt, PyString, PyTuple};

    if depth > 64 {
        return Err(error(
            "invalid_usage",
            "Tool arguments are nested too deeply",
            None,
        ));
    }
    if value.is_none() {
        return Ok(Value::Null);
    }
    if value.is_instance_of::<PyBool>() {
        return Ok(value.extract::<bool>()?.into());
    }
    if value.is_instance_of::<PyInt>() {
        if let Ok(integer) = value.extract::<i64>() {
            return Ok(Value::from(integer));
        }
        return value.extract::<u64>().map(Value::from).map_err(|_| {
            error(
                "invalid_usage",
                "Tool arguments must be 64-bit integers",
                None,
            )
        });
    }
    if value.is_instance_of::<PyFloat>() {
        return serde_json::Number::from_f64(value.extract()?)
            .map(Value::Number)
            .ok_or_else(|| {
                error(
                    "invalid_usage",
                    "Tool arguments must be finite JSON numbers",
                    None,
                )
            });
    }
    if value.is_instance_of::<PyString>() {
        return Ok(value.extract::<String>()?.into());
    }
    if let Ok(dict) = value.cast::<PyDict>() {
        let mut map = serde_json::Map::new();
        for (key, value) in dict.iter() {
            map.insert(key.extract::<String>()?, to_json(&value, depth + 1)?);
        }
        return Ok(Value::Object(map));
    }
    if value.is_instance_of::<PyList>() || value.is_instance_of::<PyTuple>() {
        return value
            .try_iter()?
            .map(|item| to_json(&item?, depth + 1))
            .collect::<PyResult<Vec<_>>>()
            .map(Value::Array);
    }
    Err(error(
        "invalid_usage",
        "Tool arguments must be JSON values",
        None,
    ))
}

fn read_string(
    backend: &Backend,
    target: &str,
    max_units: usize,
    width: usize,
) -> PyResult<Vec<u8>> {
    if max_units == 0 || max_units > 1024 * 1024 {
        return Err(error(
            "invalid_usage",
            "max_length must be between 1 and 1048576",
            None,
        ));
    }
    let va = backend.address(target)?;
    let sections = backend.rows("sections")?;
    let available = sections
        .iter()
        .filter_map(|section| {
            let delta = va.checked_sub(parse_va(&section["va"])?)?;
            section["raw_size"]
                .as_u64()?
                .checked_sub(delta)
                .filter(|&left| left > 0)
        })
        .next()
        .ok_or_else(|| error("not_found", "Unmapped string address", None))?;
    let length = available.min((max_units * width) as u64) as usize;
    let mut result = Vec::new();
    for offset in (0..(length - length % width)).step_by(256) {
        if offset != 0 && offset % STRING_SIGNAL_INTERVAL == 0 {
            Python::attach(|py| py.check_signals())?;
        }
        let address = va
            .checked_add(offset as u64)
            .ok_or_else(|| error("invalid_usage", "String address overflow", None))?;
        let bytes = backend.read(
            &format!("{address:#x}"),
            (length - length % width - offset).min(256),
        )?;
        for unit in bytes.chunks_exact(width) {
            if unit.iter().all(|&byte| byte == 0) {
                return Ok(result);
            }
            result.extend_from_slice(unit);
        }
    }
    Err(error(
        "unterminated_string",
        "No string terminator within the mapped read limit",
        None,
    ))
}

#[pyclass(module = "gdk._gdk", frozen)]
pub(crate) struct SessionUi(Handle);

#[pymethods]
impl SessionUi {
    #[getter]
    fn current_va(&self, py: Python<'_>) -> PyResult<Option<u64>> {
        self.0.run(py, |backend| {
            Ok(parse_va(
                &backend.rpc(json!({"op": "ui_current_va"}), true)?["value"],
            ))
        })
    }

    #[getter]
    fn selected_function(&self, py: Python<'_>) -> PyResult<Option<Function>> {
        self.0.run(py, |backend| {
            let response = backend.rpc(json!({"op": "ui_selected_function"}), true)?;
            let Some(address) = parse_va(&response["value"]) else {
                return Ok(None);
            };
            let rows = backend.rows("functions")?;
            Ok(rows
                .into_iter()
                .find(|row| crate::model::row_va(row) == Some(address))
                .map(|row| Function::new(self.0.clone(), row)))
        })
    }

    fn goto(&self, py: Python<'_>, target: &Bound<'_, PyAny>) -> PyResult<()> {
        let target = crate::view::target(target)?;
        self.0.run(py, |backend| {
            backend
                .rpc(json!({"op": "ui_goto", "target": target}), true)
                .map(drop)
        })
    }
}

#[pyclass(module = "gdk._gdk", frozen)]
pub(crate) struct SessionLog(Handle);

impl SessionLog {
    fn write(&self, py: Python<'_>, level: &'static str, message: &str) -> PyResult<()> {
        self.0.run(py, |backend| {
            if backend.is_ipc() {
                return backend
                    .rpc(
                        json!({"op": "log", "level": level, "message": message}),
                        true,
                    )
                    .map(drop);
            }
            Err(unsupported("session log"))
        })
    }
}

#[pymethods]
impl SessionLog {
    fn info(&self, py: Python<'_>, message: &str) -> PyResult<()> {
        self.write(py, "info", message)
    }
    fn warn(&self, py: Python<'_>, message: &str) -> PyResult<()> {
        self.write(py, "warn", message)
    }
    fn error(&self, py: Python<'_>, message: &str) -> PyResult<()> {
        self.write(py, "error", message)
    }
}
