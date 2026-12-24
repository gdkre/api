//! Error codes and result types for the GDK public debugger engine interface.

use serde::{Deserialize, Serialize};
use std::fmt;

/// Numeric C ABI status codes shared across native debugger engine plugins and GDK hosts.
pub mod status {
    pub const OK: i32 = 0;
    pub const INVALID_ARGUMENT: i32 = -1;
    pub const UNSUPPORTED: i32 = -2;
    pub const NOT_ATTACHED: i32 = -3;
    pub const ALREADY_ATTACHED: i32 = -4;
    pub const PERMISSION_DENIED: i32 = -5;
    pub const NOT_FOUND: i32 = -6;
    pub const TIMEOUT: i32 = -7;
    pub const TARGET_RUNNING: i32 = -8;
    pub const TARGET_EXITED: i32 = -9;
    pub const ENGINE_UNAVAILABLE: i32 = -10;
    pub const IO: i32 = -11;
    pub const INTERNAL: i32 = -12;
}

/// Structured error category returned by [`super::DebugEngine`] and [`super::DebugSession`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum DebugErrorCode {
    InvalidArgument,
    Unsupported,
    NotAttached,
    AlreadyAttached,
    PermissionDenied,
    NotFound,
    Timeout,
    TargetRunning,
    TargetExited,
    EngineUnavailable,
    Io,
    Internal,
}

impl DebugErrorCode {
    /// Convert this error code into its stable C ABI status integer.
    #[must_use]
    pub const fn to_status(self) -> i32 {
        match self {
            Self::InvalidArgument => status::INVALID_ARGUMENT,
            Self::Unsupported => status::UNSUPPORTED,
            Self::NotAttached => status::NOT_ATTACHED,
            Self::AlreadyAttached => status::ALREADY_ATTACHED,
            Self::PermissionDenied => status::PERMISSION_DENIED,
            Self::NotFound => status::NOT_FOUND,
            Self::Timeout => status::TIMEOUT,
            Self::TargetRunning => status::TARGET_RUNNING,
            Self::TargetExited => status::TARGET_EXITED,
            Self::EngineUnavailable => status::ENGINE_UNAVAILABLE,
            Self::Io => status::IO,
            Self::Internal => status::INTERNAL,
        }
    }

    /// Decode a C ABI status integer into a [`DebugErrorCode`].
    #[must_use]
    pub const fn from_status(code: i32) -> Self {
        match code {
            status::INVALID_ARGUMENT => Self::InvalidArgument,
            status::UNSUPPORTED => Self::Unsupported,
            status::NOT_ATTACHED => Self::NotAttached,
            status::ALREADY_ATTACHED => Self::AlreadyAttached,
            status::PERMISSION_DENIED => Self::PermissionDenied,
            status::NOT_FOUND => Self::NotFound,
            status::TIMEOUT => Self::Timeout,
            status::TARGET_RUNNING => Self::TargetRunning,
            status::TARGET_EXITED => Self::TargetExited,
            status::ENGINE_UNAVAILABLE => Self::EngineUnavailable,
            status::IO => Self::Io,
            _ => Self::Internal,
        }
    }
}

/// Rich error value returned by debugger engine plugins and sessions.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct DebugError {
    pub code: DebugErrorCode,
    pub message: String,
}

impl DebugError {
    #[must_use]
    pub fn new(code: DebugErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    #[must_use]
    pub fn invalid_argument(message: impl Into<String>) -> Self {
        Self::new(DebugErrorCode::InvalidArgument, message)
    }

    #[must_use]
    pub fn unsupported(operation: impl Into<String>) -> Self {
        Self::new(
            DebugErrorCode::Unsupported,
            format!(
                "Debugger operation `{}` is not supported by this engine",
                operation.into()
            ),
        )
    }

    #[must_use]
    pub fn not_attached() -> Self {
        Self::new(
            DebugErrorCode::NotAttached,
            "No target is attached to the debugger session",
        )
    }

    #[must_use]
    pub fn already_attached(message: impl Into<String>) -> Self {
        Self::new(DebugErrorCode::AlreadyAttached, message)
    }

    #[must_use]
    pub fn permission_denied(message: impl Into<String>) -> Self {
        Self::new(DebugErrorCode::PermissionDenied, message)
    }

    #[must_use]
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(DebugErrorCode::NotFound, message)
    }

    #[must_use]
    pub fn timeout(message: impl Into<String>) -> Self {
        Self::new(DebugErrorCode::Timeout, message)
    }

    #[must_use]
    pub fn target_running(message: impl Into<String>) -> Self {
        Self::new(DebugErrorCode::TargetRunning, message)
    }

    #[must_use]
    pub fn target_exited(message: impl Into<String>) -> Self {
        Self::new(DebugErrorCode::TargetExited, message)
    }

    #[must_use]
    pub fn engine_unavailable(message: impl Into<String>) -> Self {
        Self::new(DebugErrorCode::EngineUnavailable, message)
    }

    #[must_use]
    pub fn io(message: impl Into<String>) -> Self {
        Self::new(DebugErrorCode::Io, message)
    }

    #[must_use]
    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(DebugErrorCode::Internal, message)
    }
}

impl fmt::Display for DebugError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for DebugError {}

impl From<DebugError> for String {
    fn from(value: DebugError) -> Self {
        value.message
    }
}

/// Convenience result alias for debugger engine operations.
pub type DebugResult<T> = std::result::Result<T, DebugError>;
