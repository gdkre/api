//! Canonical GDK data directories managed by the underlying `gdk-engine` (`gdk_backend`).

use std::path::{Path, PathBuf};
use std::ptr::NonNull;

use crate::{Error, Result, ffi, image::check, loader};

/// Designated GDK persistent storage directories.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DataDirKind {
    Root,
    Config,
    Projects,
    Licenses,
    Plugins,
    Symbols,
    Cache,
    Logs,
}

impl DataDirKind {
    pub(crate) fn to_raw(self) -> ffi::DataDirKindRaw {
        match self {
            Self::Root => ffi::DATA_DIR_ROOT,
            Self::Config => ffi::DATA_DIR_CONFIG,
            Self::Projects => ffi::DATA_DIR_PROJECTS,
            Self::Licenses => ffi::DATA_DIR_LICENSES,
            Self::Plugins => ffi::DATA_DIR_PLUGINS,
            Self::Symbols => ffi::DATA_DIR_SYMBOLS,
            Self::Cache => ffi::DATA_DIR_CACHE,
            Self::Logs => ffi::DATA_DIR_LOGS,
        }
    }
}

/// Returns true when `GDK_DATA_DIR` is set and non-empty.
pub fn is_env_overridden() -> bool {
    std::env::var_os("GDK_DATA_DIR").is_some_and(|v| !v.is_empty())
}

/// Ensure all canonical GDK data directories exist via the loaded engine.
pub fn ensure_layout() -> Result<()> {
    let vt = loader::load_default()?;
    let f = vt.ensure_data_layout.ok_or(Error::Unsupported)?;
    check(unsafe { f() })
}

/// Query a canonical GDK data directory from the loaded engine.
pub fn dir(kind: DataDirKind) -> Result<PathBuf> {
    let vt = loader::load_default()?;
    let f = vt.get_data_dir.ok_or(Error::Unsupported)?;
    let mut buf = std::ptr::null_mut();
    check(unsafe { f(kind.to_raw(), &mut buf) })?;
    let ptr = NonNull::new(buf).ok_or(Error::BackendUnavailable)?;
    let data = unsafe { (vt.buffer_data)(ptr.as_ptr()) };
    let slice = if data.length == 0 || data.data.is_null() {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(data.data, data.length) }
    };
    let s = String::from_utf8_lossy(slice).into_owned();
    unsafe { (vt.buffer_free)(ptr.as_ptr()) };
    Ok(PathBuf::from(s))
}

/// Persist and activate a custom GDK storage root directory in the loaded engine.
pub fn set_root_dir(path: impl AsRef<Path>) -> Result<PathBuf> {
    let vt = loader::load_default()?;
    let f = vt.set_data_dir.ok_or(Error::Unsupported)?;
    let path_str = path.as_ref().to_str().ok_or(Error::InvalidRequest)?;
    let mut buf = std::ptr::null_mut();
    check(unsafe { f(ffi::Bytes::new(path_str.as_bytes()), &mut buf) })?;
    let ptr = NonNull::new(buf).ok_or(Error::BackendUnavailable)?;
    let data = unsafe { (vt.buffer_data)(ptr.as_ptr()) };
    let slice = if data.length == 0 || data.data.is_null() {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(data.data, data.length) }
    };
    let s = String::from_utf8_lossy(slice).into_owned();
    unsafe { (vt.buffer_free)(ptr.as_ptr()) };
    Ok(PathBuf::from(s))
}

pub fn root_dir() -> Result<PathBuf> {
    dir(DataDirKind::Root)
}

pub fn config_dir() -> Result<PathBuf> {
    dir(DataDirKind::Config)
}

pub fn projects_dir() -> Result<PathBuf> {
    dir(DataDirKind::Projects)
}

pub fn licenses_dir() -> Result<PathBuf> {
    dir(DataDirKind::Licenses)
}

pub fn plugins_dir() -> Result<PathBuf> {
    dir(DataDirKind::Plugins)
}

pub fn symbols_dir() -> Result<PathBuf> {
    dir(DataDirKind::Symbols)
}

pub fn cache_dir() -> Result<PathBuf> {
    dir(DataDirKind::Cache)
}

pub fn logs_dir() -> Result<PathBuf> {
    dir(DataDirKind::Logs)
}
