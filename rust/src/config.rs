//! Process-wide runtime configuration and storage policy for embedding `gdk-engine`.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Controls whether and where `gdk-engine` may create directories or persist files on disk.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", content = "path", rename_all = "snake_case")]
pub enum StorageMode {
    /// Standard GDK Desktop storage layout (`%LOCALAPPDATA%\negative\gdk`,
    /// `~/Library/Application Support/negative/gdk`, or XDG directories; overridable
    /// via `GDK_DATA_DIR`).
    #[default]
    SystemDefault,
    /// Process-local storage root applied strictly in memory for the current process.
    ///
    /// Never reads or writes the global `storage_path.txt` pointer in the user's
    /// config directory.
    ProcessRoot(PathBuf),
    /// Strict zero-disk-write mode for standalone applications, services, and CI pipelines.
    ///
    /// Forbids creating data directories, writing configs/settings/state/caches,
    /// appending lift diagnostic logs (`undefined-operators.jsonl`), or persisting
    /// imported licenses to disk. Core binary loading, analysis, disassembly,
    /// decompilation, and in-memory licensing operate strictly in RAM.
    Ephemeral,
}

/// Process-wide runtime configuration applied to a loaded `gdk_backend`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct EngineConfig {
    /// Storage and persistence policy for the engine process.
    pub storage: StorageMode,
    /// Allow appending unsupported-opcode lifting diagnostics (`undefined-operators.jsonl`).
    ///
    /// Always disabled when `storage` is [`StorageMode::Ephemeral`].
    pub lift_diagnostics: bool,
    /// Allow staging temporary files in the OS temp directory when required by
    /// optional subsystems (such as in-memory `.NET` assemblies or byte-loaded
    /// native plugins).
    ///
    /// Defaults to `false` for [`EngineConfig::ephemeral`].
    pub allow_temp_staging: bool,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            storage: StorageMode::SystemDefault,
            lift_diagnostics: true,
            allow_temp_staging: true,
        }
    }
}

impl EngineConfig {
    /// Zero-disk-write configuration for standalone applications and services.
    ///
    /// Disables data directory creation, config/state persistence, lift diagnostics,
    /// and temporary file staging.
    #[must_use]
    pub fn ephemeral() -> Self {
        Self {
            storage: StorageMode::Ephemeral,
            lift_diagnostics: false,
            allow_temp_staging: false,
        }
    }

    /// Redirects all engine storage paths to `root` for this process only, without
    /// modifying the user's global `storage_path.txt` config pointer.
    #[must_use]
    pub fn with_process_root(root: impl Into<PathBuf>) -> Self {
        Self {
            storage: StorageMode::ProcessRoot(root.into()),
            lift_diagnostics: false,
            allow_temp_staging: true,
        }
    }

    /// Enable or disable unsupported-opcode lift diagnostic logs (`undefined-operators.jsonl`).
    #[must_use]
    pub const fn with_lift_diagnostics(mut self, enabled: bool) -> Self {
        self.lift_diagnostics = enabled;
        self
    }

    /// Enable or disable OS temp-directory staging for optional subsystems.
    #[must_use]
    pub const fn with_temp_staging(mut self, allowed: bool) -> Self {
        self.allow_temp_staging = allowed;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_config_presets_and_json_roundtrip() {
        let eph = EngineConfig::ephemeral();
        assert_eq!(eph.storage, StorageMode::Ephemeral);
        assert!(!eph.lift_diagnostics);
        assert!(!eph.allow_temp_staging);

        let raw = serde_json::to_string(&eph).unwrap();
        let parsed: EngineConfig = serde_json::from_str(&raw).unwrap();
        assert_eq!(parsed, eph);

        let proc_root = EngineConfig::with_process_root("/tmp/my-app-gdk")
            .with_lift_diagnostics(true)
            .with_temp_staging(false);
        assert_eq!(
            proc_root.storage,
            StorageMode::ProcessRoot(PathBuf::from("/tmp/my-app-gdk"))
        );
        assert!(proc_root.lift_diagnostics);
        assert!(!proc_root.allow_temp_staging);

        let raw2 = serde_json::to_string(&proc_root).unwrap();
        let parsed2: EngineConfig = serde_json::from_str(&raw2).unwrap();
        assert_eq!(parsed2, proc_root);
    }
}
