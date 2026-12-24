//! Explicit license initialization and verification backed by `gdk_backend` (`gdk-engine`).
//!
//! All analysis and disassembly APIs require a valid, cryptographically verified license
//! loaded into the backend via [`load_from_file`], [`load_from_memory`], [`load_from_env`],
//! [`load_cached`], or [`import_file`].
//!
//! Plugins loaded by GDK inherit the host's authorization and do not need to call these
//! initialization functions.

use std::path::{Path, PathBuf};
use std::ptr::NonNull;

use serde::{Deserialize, Serialize};

use crate::{Error, Result, ffi, image::check, loader};

/// Synthetic email domain assigned to managed IAM users without a real email address.
const SYNTHETIC_IAM_EMAIL_SUFFIX: &str = "@iam.invalid";

fn is_synthetic_iam_email(email: &str) -> bool {
    let trimmed = email.trim();
    trimmed.len() >= SYNTHETIC_IAM_EMAIL_SUFFIX.len()
        && trimmed.as_bytes()[trimmed.len() - SYNTHETIC_IAM_EMAIL_SUFFIX.len()..]
            .eq_ignore_ascii_case(SYNTHETIC_IAM_EMAIL_SUFFIX.as_bytes())
}

/// Verified license metadata returned by the underlying `gdk-engine`.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct LicenseInfo {
    #[serde(default)]
    pub license_id: String,
    #[serde(default)]
    pub edition: String,
    #[serde(default)]
    pub registered_email: Option<String>,
    #[serde(default)]
    pub organization: Option<String>,
    #[serde(default)]
    pub plus_tier: Option<String>,
    #[serde(default)]
    pub plus_until: Option<String>,
    #[serde(default)]
    pub trial: bool,
    #[serde(default)]
    pub expires_at: Option<String>,
    #[serde(default)]
    pub offline_until: Option<String>,
    #[serde(default)]
    pub billing_interval: Option<String>,
    #[serde(default)]
    pub file_path: Option<PathBuf>,
}

impl LicenseInfo {
    /// Whether this license belongs to a team or organization.
    pub fn is_team_license(&self) -> bool {
        self.organization
            .as_deref()
            .is_some_and(|org| !org.trim().is_empty())
    }

    /// Registered email suitable for display (omits empty and synthetic `@iam.invalid` addresses).
    pub fn display_email(&self) -> Option<&str> {
        self.registered_email
            .as_deref()
            .map(str::trim)
            .filter(|email| !email.is_empty() && !is_synthetic_iam_email(email))
    }

    /// Display owner (organization if present, otherwise non-synthetic registered email).
    pub fn owner(&self) -> Option<&str> {
        self.organization
            .as_deref()
            .map(str::trim)
            .filter(|org| !org.is_empty())
            .or_else(|| self.display_email())
    }

    /// Date portion (`YYYY-MM-DD`) of `expires_at`, if present.
    pub fn expires_date(&self) -> Option<String> {
        self.expires_at
            .as_deref()
            .map(|s| s.split('T').next().unwrap_or(s).to_string())
    }
}

/// Load and verify an issuer-signed license file from disk into the backend.
pub fn load_from_file(path: impl AsRef<Path>) -> Result<()> {
    let vt = loader::load_default()?;
    let path = path.as_ref().to_str().ok_or(Error::InvalidRequest)?;
    check(unsafe { (vt.initialize_license)(ffi::Bytes::new(path.as_bytes())) })
}

/// Load and verify an issuer-signed license payload from memory into the backend.
/// Passing an empty slice clears the active in-memory authorization.
pub fn load_from_memory(bytes: &[u8]) -> Result<()> {
    if bytes.len() > 64 * 1024 {
        return Err(Error::InvalidRequest);
    }
    let vt = loader::load_default()?;
    // SAFETY: The ABI borrows this slice for the duration of the call and verifies its signature.
    check(unsafe { (vt.set_host_license)(ffi::Bytes::new(bytes)) })
}

/// Load and verify a license using backend environment variables
/// (`GDK_API_KEY`, `GDK_LICENSE_FILE`, `GDK_LICENSE_DATA`, or `GDK_LICENSE`).
pub fn load_from_env() -> Result<()> {
    let vt = loader::load_default()?;
    let f = vt.initialize_license_from_env.ok_or(Error::Unsupported)?;
    check(unsafe { f() })
}

/// Scan the engine's canonical `licenses` directory and load the first valid cached license.
pub fn load_cached() -> Result<()> {
    let vt = loader::load_default()?;
    let f = vt.load_cached_license.ok_or(Error::Unsupported)?;
    check(unsafe { f() })
}

/// Verify an issuer-signed license file, persist it into the engine's `licenses` directory,
/// activate it, and return its verified metadata.
pub fn import_file(path: impl AsRef<Path>) -> Result<LicenseInfo> {
    let vt = loader::load_default()?;
    let f = vt.import_license.ok_or(Error::Unsupported)?;
    let path_str = path.as_ref().to_str().ok_or(Error::InvalidRequest)?;
    check(unsafe { f(ffi::Bytes::new(path_str.as_bytes())) })?;
    info()
}

/// Verify whether the loaded backend currently has a valid, unexpired license.
pub fn check_license() -> Result<()> {
    let vt = loader::load_default()?;
    check(unsafe { (vt.check_license)() })
}

/// Return verified metadata for the currently active license in the backend.
pub fn info() -> Result<LicenseInfo> {
    let vt = loader::load_default()?;
    let f = vt.license_info.ok_or(Error::Unsupported)?;
    let mut buf = std::ptr::null_mut();
    check(unsafe { f(&mut buf) })?;
    let ptr = NonNull::new(buf).ok_or(Error::BackendUnavailable)?;
    let data = unsafe { (vt.buffer_data)(ptr.as_ptr()) };
    let slice = if data.length == 0 || data.data.is_null() {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(data.data, data.length) }
    };
    let parsed =
        serde_json::from_slice::<LicenseInfo>(slice).map_err(|_| Error::BackendUnavailable);
    unsafe { (vt.buffer_free)(ptr.as_ptr()) };
    parsed
}

/// Backwards-compatible alias for [`load_from_file`].
pub fn initialize(path: impl AsRef<Path>) -> Result<()> {
    load_from_file(path)
}

/// Backwards-compatible alias for [`load_from_memory`].
pub fn initialize_bytes(bytes: &[u8]) -> Result<()> {
    if bytes.is_empty() {
        return Err(Error::InvalidRequest);
    }
    load_from_memory(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn license_info_serde_supports_optional_offline_until() {
        let with_offline: LicenseInfo = serde_json::from_str(
            r#"{
                "license_id": "00000000-0000-4000-8000-000000000001",
                "edition": "gdk",
                "expires_at": "2027-10-01T00:00:00+00:00",
                "offline_until": "2026-10-15T00:00:00+00:00"
            }"#,
        )
        .unwrap();
        assert_eq!(
            with_offline.offline_until.as_deref(),
            Some("2026-10-15T00:00:00+00:00")
        );

        let without_offline: LicenseInfo = serde_json::from_str(
            r#"{
                "license_id": "00000000-0000-4000-8000-000000000001",
                "edition": "gdk"
            }"#,
        )
        .unwrap();
        assert_eq!(without_offline.offline_until, None);
    }

    #[test]
    fn owner_and_display_email_handle_teams_and_synthetic_iam_emails() {
        let team_iam = LicenseInfo {
            organization: Some("Example Corp".into()),
            registered_email: Some("12345@iam.invalid".into()),
            ..Default::default()
        };
        assert!(team_iam.is_team_license());
        assert_eq!(team_iam.display_email(), None);
        assert_eq!(team_iam.owner(), Some("Example Corp"));

        let team_real_email = LicenseInfo {
            organization: Some("Example Corp".into()),
            registered_email: Some("alice@example.com".into()),
            ..Default::default()
        };
        assert!(team_real_email.is_team_license());
        assert_eq!(team_real_email.display_email(), Some("alice@example.com"));
        assert_eq!(team_real_email.owner(), Some("Example Corp"));

        let iam_without_org = LicenseInfo {
            organization: None,
            registered_email: Some("employee@IAM.INVALID".into()),
            ..Default::default()
        };
        assert!(!iam_without_org.is_team_license());
        assert_eq!(iam_without_org.display_email(), None);
        assert_eq!(iam_without_org.owner(), None);

        let personal = LicenseInfo {
            organization: Some("   ".into()),
            registered_email: Some("dev@example.com".into()),
            ..Default::default()
        };
        assert!(!personal.is_team_license());
        assert_eq!(personal.display_email(), Some("dev@example.com"));
        assert_eq!(personal.owner(), Some("dev@example.com"));
    }
}
