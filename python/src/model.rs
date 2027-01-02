use pyo3::exceptions::PyException;
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList};
use serde_json::Value;

pyo3::create_exception!(gdk._gdk, GdkError, PyException);

pub(crate) fn error(code: &str, message: impl Into<String>, remediation: Option<&str>) -> PyErr {
    let err = GdkError::new_err(message.into());
    Python::attach(|py| {
        let value = err.value(py);
        let _ = value.setattr("code", code);
        let _ = value.setattr("remediation", remediation);
    });
    err
}

pub(crate) fn native_error(err: gdk_api::Error) -> PyErr {
    let code = serde_json::to_value(err).unwrap_or(Value::Null);
    let remediation = match err {
        gdk_api::Error::BackendUnavailable => Some("Install or select a compatible GDK engine."),
        gdk_api::Error::LicenseRequired => Some("Activate the GDK engine before opening a binary."),
        _ => None,
    };
    error(
        code.as_str().unwrap_or("native_error"),
        err.to_string(),
        remediation,
    )
}

pub(crate) fn unsupported(operation: &str) -> PyErr {
    error(
        "unsupported",
        format!("{operation} is not supported by this backend"),
        None,
    )
}

pub(crate) fn protocol(message: impl Into<String>) -> PyErr {
    error("ipc_protocol", message, None)
}

pub(crate) fn as_python(py: Python<'_>, value: &Value) -> PyResult<Py<PyAny>> {
    match value {
        Value::Null => Ok(py.None()),
        Value::Bool(value) => Ok(value.into_pyobject(py)?.to_owned().into_any().unbind()),
        Value::Number(value) => {
            if let Some(value) = value.as_u64() {
                Ok(value.into_pyobject(py)?.into_any().unbind())
            } else if let Some(value) = value.as_i64() {
                Ok(value.into_pyobject(py)?.into_any().unbind())
            } else {
                Ok(value
                    .as_f64()
                    .expect("non-integer JSON number is finite")
                    .into_pyobject(py)?
                    .into_any()
                    .unbind())
            }
        }
        Value::String(value) => Ok(value.into_pyobject(py)?.into_any().unbind()),
        Value::Array(values) => {
            let list = PyList::empty(py);
            for value in values {
                list.append(as_python(py, value)?)?;
            }
            Ok(list.into_any().unbind())
        }
        Value::Object(values) => {
            let dict = PyDict::new(py);
            for (key, value) in values {
                dict.set_item(key, as_python(py, value)?)?;
            }
            Ok(dict.into_any().unbind())
        }
    }
}

pub(crate) fn parse_va(value: &Value) -> Option<u64> {
    value.as_u64().or_else(|| value.as_str().and_then(hex_va))
}

pub(crate) fn hex_va(value: &str) -> Option<u64> {
    let digits = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))?;
    u64::from_str_radix(digits, 16).ok()
}

pub(crate) fn normalize_addresses(value: &mut Value) {
    for key in [
        "va",
        "address",
        "function_address",
        "image_base",
        "entry_point",
        "source",
        "target",
        "containing_function",
    ] {
        if let Some(field) = value.get_mut(key)
            && let Some(va) = parse_va(field)
        {
            *field = va.into();
        }
    }
}

#[pyclass(module = "gdk._gdk", frozen)]
pub(crate) struct Record(pub Value);

#[pymethods]
impl Record {
    #[getter]
    fn address(&self) -> Option<u64> {
        row_va(&self.0)
    }

    #[getter]
    fn name(&self) -> Option<&str> {
        self.0["name"].as_str()
    }

    fn __getitem__(&self, py: Python<'_>, key: &str) -> PyResult<Py<PyAny>> {
        let value = self
            .0
            .get(key)
            .ok_or_else(|| pyo3::exceptions::PyKeyError::new_err(key.to_owned()))?;
        as_python(py, value)
    }

    fn to_dict(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        as_python(py, &self.0)
    }

    fn to_json(&self) -> String {
        self.0.to_string()
    }

    fn __repr__(&self) -> String {
        format!("Record({})", self.0)
    }
}

pub(crate) fn row_va(row: &Value) -> Option<u64> {
    parse_va(&row["address"]).or_else(|| parse_va(&row["va"]))
}

#[pyclass(module = "gdk._gdk", frozen)]
pub(crate) struct Symbol(pub Value);

#[pymethods]
impl Symbol {
    #[getter]
    pub(crate) fn address(&self) -> u64 {
        row_va(&self.0).expect("validated symbol address")
    }

    #[getter]
    fn name(&self) -> &str {
        self.0["name"].as_str().unwrap_or("")
    }

    #[getter]
    fn kind(&self) -> &str {
        self.0["kind"].as_str().unwrap_or("")
    }

    #[getter]
    fn value(&self) -> Option<&str> {
        self.0["value"].as_str()
    }

    fn to_dict(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        as_python(py, &self.0)
    }

    fn to_json(&self) -> String {
        self.0.to_string()
    }

    fn __repr__(&self) -> String {
        format!("Symbol({:?}, {:#x})", self.name(), self.address())
    }
}
