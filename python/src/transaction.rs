//! Build a single atomic edit request; never emulate a transaction with individual edits.

use pyo3::prelude::*;
use serde_json::{Value, json};

use crate::backend::hex;
use crate::model::error;
use crate::session::Handle;
use crate::view::target;

const MAX_EDITS: usize = 4096;

#[pyclass(module = "gdk._gdk")]
pub(crate) struct Transaction {
    handle: Handle,
    label: Option<String>,
    edits: Vec<Value>,
    state: State,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Fresh,
    Active,
    Finished,
}

impl Transaction {
    pub(crate) fn new(handle: Handle, label: Option<String>) -> Self {
        Self {
            handle,
            label,
            edits: Vec::new(),
            state: State::Fresh,
        }
    }

    fn state_error() -> PyErr {
        error(
            "transaction_state",
            "A transaction is a single-use context manager",
            None,
        )
    }

    fn add(&mut self, edit: Value) -> PyResult<()> {
        if self.state != State::Active {
            return Err(Self::state_error());
        }
        if self.edits.len() >= MAX_EDITS {
            return Err(error(
                "limit_exceeded",
                "A transaction supports at most 4096 edits",
                None,
            ));
        }
        self.edits.push(edit);
        Ok(())
    }
}

#[pymethods]
impl Transaction {
    fn __enter__(mut slf: PyRefMut<'_, Self>) -> PyResult<PyRefMut<'_, Self>> {
        if slf.state != State::Fresh {
            return Err(Self::state_error());
        }
        slf.state = State::Active;
        Ok(slf)
    }

    fn __exit__(
        &mut self,
        py: Python<'_>,
        typ: &Bound<'_, PyAny>,
        _value: &Bound<'_, PyAny>,
        _tb: &Bound<'_, PyAny>,
    ) -> PyResult<()> {
        if self.state != State::Active {
            return Err(Self::state_error());
        }
        self.state = State::Finished;
        let edits = std::mem::take(&mut self.edits);
        if !typ.is_none() || edits.is_empty() {
            return Ok(());
        }
        let request = json!({"op": "transaction", "label": self.label, "edits": edits});
        self.handle
            .run(py, |backend| backend.rpc(request, true).map(drop))
    }

    fn rename(&mut self, target_value: &Bound<'_, PyAny>, new_name: &str) -> PyResult<()> {
        self.add(json!({
            "op": "rename_symbol",
            "target": target(target_value)?,
            "new_name": new_name,
        }))
    }

    fn rename_local(
        &mut self,
        target_value: &Bound<'_, PyAny>,
        variable: &str,
        new_name: &str,
    ) -> PyResult<()> {
        self.add(json!({
            "op": "rename_local",
            "target": target(target_value)?,
            "variable": variable,
            "new_name": new_name,
        }))
    }

    #[pyo3(signature = (target, text, placement="above"))]
    fn comment(&mut self, target: &Bound<'_, PyAny>, text: &str, placement: &str) -> PyResult<()> {
        self.add(json!({
            "op": "set_comment",
            "target": crate::view::target(target)?,
            "text": text,
            "placement": placement,
        }))
    }

    fn signature(&mut self, target_value: &Bound<'_, PyAny>, signature: &str) -> PyResult<()> {
        self.add(json!({
            "op": "set_function_signature",
            "target": target(target_value)?,
            "signature": signature,
        }))
    }

    fn retype_local(
        &mut self,
        target_value: &Bound<'_, PyAny>,
        variable: &str,
        c_type: &str,
    ) -> PyResult<()> {
        self.add(json!({
            "op": "set_local_type",
            "target": target(target_value)?,
            "variable": variable,
            "c_type": c_type,
        }))
    }

    fn define_types(&mut self, source: &str) -> PyResult<()> {
        self.add(json!({"op": "define_types", "source": source}))
    }

    fn apply_type(&mut self, target_value: &Bound<'_, PyAny>, c_type: &str) -> PyResult<()> {
        self.add(json!({
            "op": "apply_type",
            "target": target(target_value)?,
            "c_type": c_type,
        }))
    }

    fn bookmark(&mut self, target_value: &Bound<'_, PyAny>, label: &str) -> PyResult<()> {
        self.add(json!({
            "op": "add_bookmark",
            "target": target(target_value)?,
            "label": label,
        }))
    }

    fn remove_bookmark(&mut self, target_value: &Bound<'_, PyAny>) -> PyResult<()> {
        self.add(json!({
            "op": "remove_bookmark",
            "target": target(target_value)?,
        }))
    }

    fn patch(&mut self, target_value: &Bound<'_, PyAny>, data: &[u8]) -> PyResult<()> {
        self.add(json!({
            "op": "patch_bytes",
            "target": target(target_value)?,
            "hex_bytes": hex(data),
        }))
    }

    #[pyo3(signature = (target_value, asm, *, available_size=4096))]
    fn assemble(
        &mut self,
        target_value: &Bound<'_, PyAny>,
        asm: &str,
        available_size: usize,
    ) -> PyResult<()> {
        self.add(json!({
            "op": "patch_instruction",
            "target": target(target_value)?,
            "assembly": asm,
            "available_size": available_size,
        }))
    }
}
