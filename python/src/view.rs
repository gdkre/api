//! Lazy Python wrappers around immutable native slabs or IPC row snapshots.

use std::sync::Arc;

use gdk_api::{
    DataFindingKind, DataFindingRef, DataFindings, FunctionRef, Functions, SectionRef, Sections,
};
use pyo3::exceptions::{PyIndexError, PyKeyError, PyTypeError};
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyInt, PySlice, PyString, PyType};
use serde_json::{Value, json};

use crate::backend::array;
use crate::model::{Record, Symbol, as_python, hex_va, row_va, unsupported};
use crate::session::Handle;

const FINDING_SIGNAL_INTERVAL: usize = 16_384;
const SEARCH_SIGNAL_INTERVAL: usize = 16_384;

#[derive(Clone, Copy)]
pub(crate) enum FindingFilter {
    Strings,
    Imports,
    Exports,
    Symbols,
}

impl FindingFilter {
    pub(crate) fn for_kind(kind: &str) -> Option<Self> {
        match kind {
            "strings" => Some(Self::Strings),
            "imports" => Some(Self::Imports),
            "exports" => Some(Self::Exports),
            "symbols" => Some(Self::Symbols),
            _ => None,
        }
    }

    pub(crate) fn accepts(self, kind: DataFindingKind) -> bool {
        match self {
            Self::Strings => kind == DataFindingKind::String,
            Self::Imports => kind == DataFindingKind::Import,
            Self::Exports => kind == DataFindingKind::Export,
            Self::Symbols => matches!(kind, DataFindingKind::Import | DataFindingKind::Export),
        }
    }
}

pub(crate) enum Rows {
    Functions(Functions),
    Sections(Sections),
    Findings {
        slab: DataFindings,
        indices: Box<[usize]>,
    },
    Snapshot(Vec<Value>),
}

pub(crate) fn function_value(function: FunctionRef<'_>) -> Value {
    json!({
        "name": function.name,
        "address": function.address,
        "size": function.size,
        "is_entry_point": function.is_entry_point,
        "is_thunk": function.is_thunk(),
        "is_import": function.is_import(),
        "is_export": function.is_export(),
    })
}

pub(crate) fn section_value(section: SectionRef<'_>) -> Value {
    json!({
        "name": section.name,
        "va": section.va,
        "virtual_size": section.virtual_size,
        "raw_offset": section.raw_offset,
        "raw_size": section.raw_size,
        "read": section.read,
        "write": section.write,
        "execute": section.execute,
    })
}

pub(crate) fn finding_value(finding: DataFindingRef<'_>) -> Value {
    match finding.kind {
        DataFindingKind::String => json!({
            "address": finding.address,
            "size": finding.size,
            "encoding": finding.encoding,
            "value": finding.value,
        }),
        DataFindingKind::Import | DataFindingKind::Export => {
            let kind = if finding.kind == DataFindingKind::Import {
                "import"
            } else {
                "export"
            };
            let mut row = json!({
                "address": finding.address,
                "name": finding.name,
                "kind": kind,
            });
            if !finding.value.is_empty() {
                row["value"] = Value::String(finding.value.to_owned());
            }
            row
        }
        _ => json!({
            "address": finding.address,
            "size": finding.size,
            "kind": "other",
            "name": finding.name,
            "value": finding.value,
        }),
    }
}

impl Rows {
    pub(crate) fn findings(slab: DataFindings, filter: FindingFilter) -> PyResult<Self> {
        let mut indices = Vec::new();
        for (index, finding) in slab.iter().enumerate() {
            if index != 0 && index % FINDING_SIGNAL_INTERVAL == 0 {
                Python::attach(|py| py.check_signals())?;
            }
            if filter.accepts(finding.kind) {
                indices.push(index);
            }
        }
        Ok(Self::Findings {
            slab,
            indices: indices.into_boxed_slice(),
        })
    }

    fn len(&self) -> usize {
        match self {
            Self::Functions(rows) => rows.len(),
            Self::Sections(rows) => rows.len(),
            Self::Findings { indices, .. } => indices.len(),
            Self::Snapshot(rows) => rows.len(),
        }
    }

    fn row(&self, index: usize) -> Value {
        match self {
            Self::Functions(rows) => function_value(rows.get(index).expect("valid view index")),
            Self::Sections(rows) => section_value(rows.get(index).expect("valid view index")),
            Self::Findings { slab, indices } => {
                let raw = indices[index];
                finding_value(slab.get(raw).expect("validated finding index"))
            }
            Self::Snapshot(rows) => rows[index].clone(),
        }
    }

    fn matches(&self, index: usize, key: &Key) -> bool {
        match self {
            Self::Functions(rows) => {
                let row = rows.get(index).expect("valid view index");
                match key {
                    Key::Address(va) => *va == row.address,
                    Key::Name(name) => name == row.name,
                    Key::Search(query) => contains_ascii(row.name, query),
                }
            }
            Self::Sections(rows) => {
                let row = rows.get(index).expect("valid view index");
                match key {
                    Key::Address(va) => *va == row.va,
                    Key::Name(name) => name == row.name,
                    Key::Search(query) => contains_ascii(row.name, query),
                }
            }
            Self::Findings { slab, indices } => {
                let raw = indices[index];
                let row = slab.get(raw).expect("validated finding index");
                match key {
                    Key::Address(va) => *va == row.address,
                    Key::Name(name) => {
                        matches!(row.kind, DataFindingKind::Import | DataFindingKind::Export)
                            && row.name == name
                    }
                    Key::Search(query) => match row.kind {
                        DataFindingKind::String => contains_ascii(row.value, query),
                        DataFindingKind::Import | DataFindingKind::Export => {
                            contains_ascii(row.name, query) || contains_ascii(row.value, query)
                        }
                        _ => false,
                    },
                }
            }
            Self::Snapshot(rows) => {
                let row = &rows[index];
                match key {
                    Key::Address(va) => Some(*va) == row_va(row),
                    Key::Name(name) => ["name", "label", "id"]
                        .iter()
                        .any(|key| row[*key].as_str() == Some(name)),
                    Key::Search(query) => {
                        ["name", "label", "id", "value", "source"]
                            .iter()
                            .any(|key| {
                                row[*key]
                                    .as_str()
                                    .is_some_and(|field| contains_ascii(field, query))
                            })
                    }
                }
            }
        }
    }
}

fn contains_ascii(field: &str, query: &str) -> bool {
    query.is_empty()
        || field
            .as_bytes()
            .windows(query.len())
            .any(|window| window.eq_ignore_ascii_case(query.as_bytes()))
}

enum Key {
    Address(u64),
    Name(String),
    Search(String),
}

#[pyclass(module = "gdk._gdk", frozen, skip_from_py_object)]
#[derive(Clone)]
pub(crate) struct View {
    handle: Handle,
    kind: &'static str,
    rows: Arc<Rows>,
    selection: Option<Arc<[usize]>>,
}

impl View {
    pub(crate) fn new(handle: Handle, kind: &'static str, rows: Rows) -> Self {
        Self {
            handle,
            kind,
            rows: Arc::new(rows),
            selection: None,
        }
    }

    fn selected(&self, indices: impl IntoIterator<Item = usize>) -> Self {
        Self {
            selection: Some(indices.into_iter().collect()),
            ..self.clone()
        }
    }

    fn index(&self, index: usize) -> usize {
        self.selection
            .as_ref()
            .map_or(index, |selection| selection[index])
    }

    fn object(&self, py: Python<'_>, index: usize) -> PyResult<Py<PyAny>> {
        let row = self.rows.row(index);
        if self.kind == "functions" {
            Ok(Py::new(
                py,
                Function {
                    handle: self.handle.clone(),
                    row,
                },
            )?
            .into_any())
        } else if matches!(self.kind, "symbols" | "imports" | "exports") {
            Ok(Py::new(py, Symbol(row))?.into_any())
        } else {
            Ok(Py::new(py, Record(row))?.into_any())
        }
    }

    fn find(&self, key: &Key) -> PyResult<Option<usize>> {
        for ordinal in 0..self.__len__() {
            if ordinal != 0 && ordinal % SEARCH_SIGNAL_INTERVAL == 0 {
                Python::attach(|py| py.check_signals())?;
            }
            let index = self.index(ordinal);
            if self.rows.matches(index, key) {
                return Ok(Some(index));
            }
        }
        Ok(None)
    }
}

#[pymethods]
impl View {
    #[classmethod]
    fn __class_getitem__(cls: &Bound<'_, PyType>, item: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        Ok(cls
            .py()
            .import("types")?
            .getattr("GenericAlias")?
            .call1((cls, item))?
            .unbind())
    }

    fn __len__(&self) -> usize {
        self.selection
            .as_ref()
            .map_or_else(|| self.rows.len(), |selection| selection.len())
    }

    fn __repr__(&self) -> String {
        format!("View({}, {} rows)", self.kind, self.__len__())
    }

    fn __iter__(&self) -> ViewIterator {
        ViewIterator {
            view: self.clone(),
            index: 0,
        }
    }

    fn __getitem__(&self, py: Python<'_>, key: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        if let Ok(slice) = key.cast::<PySlice>() {
            let slice = slice.indices(self.__len__() as isize)?;
            let indices = (0..slice.slicelength)
                .map(|i| self.index((slice.start + i as isize * slice.step) as usize));
            return Ok(Py::new(py, self.selected(indices))?.into_any());
        }
        if key.is_instance_of::<PyInt>() {
            let len = self.__len__() as i128;
            let ordinal: i128 = key.extract()?;
            let ordinal = if ordinal < 0 { len + ordinal } else { ordinal };
            if (0..len).contains(&ordinal) {
                return self.object(py, self.index(ordinal as usize));
            }
            if let Ok(va) = key.extract::<u64>() {
                py.check_signals()?;
                if let Some(index) = py.detach(|| self.find(&Key::Address(va)))? {
                    return self.object(py, index);
                }
            }
            return Err(PyIndexError::new_err("No row at this index or address"));
        }
        if let Ok(text) = key.extract::<String>() {
            let key = hex_va(&text).map_or_else(|| Key::Name(text.clone()), Key::Address);
            py.check_signals()?;
            let index = py
                .detach(|| self.find(&key))?
                .ok_or_else(|| PyKeyError::new_err(text))?;
            return self.object(py, index);
        }
        Err(PyTypeError::new_err(
            "Expected an index, address, name, or slice",
        ))
    }

    fn __contains__(&self, py: Python<'_>, key: &Bound<'_, PyAny>) -> PyResult<bool> {
        let key = if let Ok(address) = key.extract::<u64>() {
            Key::Address(address)
        } else if let Ok(name) = key.extract::<String>() {
            hex_va(&name).map_or(Key::Name(name), Key::Address)
        } else if let Some(address) = object_va(key) {
            Key::Address(address)
        } else {
            return Ok(false);
        };
        py.check_signals()?;
        Ok(py.detach(|| self.find(&key))?.is_some())
    }

    fn at(&self, py: Python<'_>, va: u64) -> PyResult<Option<Py<PyAny>>> {
        py.check_signals()?;
        py.detach(|| self.find(&Key::Address(va)))?
            .map(|index| self.object(py, index))
            .transpose()
    }

    fn search(&self, py: Python<'_>, query: String) -> PyResult<Self> {
        py.check_signals()?;
        py.detach(|| {
            let key = Key::Search(query);
            let mut matches = Vec::new();
            for ordinal in 0..self.__len__() {
                if ordinal != 0 && ordinal % SEARCH_SIGNAL_INTERVAL == 0 {
                    Python::attach(|py| py.check_signals())?;
                }
                let index = self.index(ordinal);
                if self.rows.matches(index, &key) {
                    matches.push(index);
                }
            }
            Ok(self.selected(matches))
        })
    }
}

#[pyclass(module = "gdk._gdk")]
pub(crate) struct ViewIterator {
    view: View,
    index: usize,
}

#[pymethods]
impl ViewIterator {
    fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __next__(&mut self, py: Python<'_>) -> PyResult<Option<Py<PyAny>>> {
        if self.index == self.view.__len__() {
            return Ok(None);
        }
        let result = self.view.object(py, self.view.index(self.index))?;
        self.index += 1;
        Ok(Some(result))
    }
}

#[pyclass(module = "gdk._gdk", frozen)]
pub(crate) struct Function {
    handle: Handle,
    row: Value,
}

impl Function {
    pub(crate) fn new(handle: Handle, row: Value) -> Self {
        Self { handle, row }
    }

    fn target(&self) -> String {
        format!("0x{:x}", self.address())
    }

    fn disasm_value(&self, py: Python<'_>) -> PyResult<Value> {
        self.handle
            .run(py, |backend| backend.disasm(&self.target()))
    }

    fn cfg(&self, py: Python<'_>, kind: &str) -> PyResult<Vec<Record>> {
        let mut value = self.disasm_value(py)?;
        if value.get(kind).is_none() {
            return Err(unsupported(kind));
        }
        Ok(array(&mut value, kind)?.into_iter().map(Record).collect())
    }

    fn call_refs(&self, py: Python<'_>, direction: &str) -> PyResult<Vec<Record>> {
        self.handle.run(py, |backend| {
            Ok(backend
                .xrefs(&self.target(), direction, 200)?
                .into_iter()
                .filter(|row| row["kind"] == "call")
                .map(Record)
                .collect())
        })
    }
}

#[pymethods]
impl Function {
    #[getter]
    fn address(&self) -> u64 {
        row_va(&self.row).expect("validated function address")
    }

    #[getter]
    fn name(&self) -> &str {
        self.row["name"].as_str().unwrap_or("")
    }

    #[getter]
    fn size(&self) -> u64 {
        self.row["size"].as_u64().unwrap_or(0)
    }

    #[getter]
    fn is_entry_point(&self) -> bool {
        self.row["is_entry_point"].as_bool().unwrap_or(false)
    }

    #[getter]
    fn is_thunk(&self) -> bool {
        self.row["is_thunk"].as_bool().unwrap_or(false)
    }

    #[getter]
    fn is_import(&self) -> bool {
        self.row["is_import"].as_bool().unwrap_or(false)
    }

    #[getter]
    fn is_export(&self) -> bool {
        self.row["is_export"].as_bool().unwrap_or(false)
    }

    fn to_dict(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        as_python(py, &self.row)
    }

    fn to_json(&self) -> String {
        self.row.to_string()
    }

    fn __repr__(&self) -> String {
        format!("Function({:?}, {:#x})", self.name(), self.address())
    }

    fn disasm(&self, py: Python<'_>) -> PyResult<Vec<Record>> {
        Ok(array(&mut self.disasm_value(py)?, "instructions")?
            .into_iter()
            .map(Record)
            .collect())
    }

    #[getter]
    fn blocks(&self, py: Python<'_>) -> PyResult<Vec<Record>> {
        self.cfg(py, "blocks")
    }

    #[getter]
    fn edges(&self, py: Python<'_>) -> PyResult<Vec<Record>> {
        self.cfg(py, "edges")
    }

    #[pyo3(signature = (tier="c"))]
    fn decompile(&self, py: Python<'_>, tier: &str) -> PyResult<Record> {
        self.handle.run(py, |backend| {
            backend
                .decompile(&self.target(), crate::backend::tier(tier)?)
                .map(Record)
        })
    }

    fn llil(&self, py: Python<'_>) -> PyResult<Record> {
        self.decompile(py, "llil")
    }
    fn mlil(&self, py: Python<'_>) -> PyResult<Record> {
        self.decompile(py, "mlil")
    }
    fn hlil(&self, py: Python<'_>) -> PyResult<Record> {
        self.decompile(py, "hlil")
    }
    fn pseudo_c(&self, py: Python<'_>) -> PyResult<Record> {
        self.decompile(py, "c")
    }
    fn pseudo_cpp(&self, py: Python<'_>) -> PyResult<Record> {
        self.decompile(py, "cpp")
    }
    fn pseudo_rust(&self, py: Python<'_>) -> PyResult<Record> {
        self.decompile(py, "rust")
    }
    fn callers(&self, py: Python<'_>) -> PyResult<Vec<Record>> {
        self.call_refs(py, "to")
    }
    fn callees(&self, py: Python<'_>) -> PyResult<Vec<Record>> {
        self.call_refs(py, "from")
    }
}

fn object_va(value: &Bound<'_, PyAny>) -> Option<u64> {
    if let Ok(function) = value.cast::<Function>() {
        return Some(function.get().address());
    }
    if let Ok(symbol) = value.cast::<Symbol>() {
        return Some(symbol.get().address());
    }
    value
        .cast::<Record>()
        .ok()
        .and_then(|record| row_va(&record.get().0))
}

pub(crate) fn target(value: &Bound<'_, PyAny>) -> PyResult<String> {
    if let Ok(text) = value.cast::<PyString>() {
        let text = text.extract::<String>()?;
        if text.is_empty() || text.contains('\0') {
            return Err(pyo3::exceptions::PyValueError::new_err(
                "Target must be nonempty and cannot contain NUL",
            ));
        }
        if text.starts_with("0x") || text.starts_with("0X") {
            return hex_va(&text)
                .map(|va| format!("{va:#x}"))
                .ok_or_else(|| pyo3::exceptions::PyValueError::new_err("Invalid hex address"));
        }
        return Ok(text);
    }
    if value.is_instance_of::<PyBool>() {
        return Err(PyTypeError::new_err(
            "Expected a VA, hex string, name, or model with an address",
        ));
    }
    if value.is_instance_of::<PyInt>() {
        return Ok(format!("{:#x}", value.extract::<u64>()?));
    }
    object_va(value)
        .map(|va| format!("{va:#x}"))
        .ok_or_else(|| {
            PyTypeError::new_err("Expected a VA, hex string, name, or model with an address")
        })
}
