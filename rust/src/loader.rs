//! Runtime discovery and dynamic loading for `gdk_backend`.
//!
//! Under the default `native` feature, `gdk_backend.dll` (or `.so` / `.dylib`) is
//! resolved and loaded at runtime via `libloading` so open-source builds never
//! require closed-source libraries at compile time.

use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use crate::{Error, Result, ffi};

/// Resolved C ABI v2 function table for a loaded `gdk_backend` library.
pub(crate) struct BackendVTable {
    #[cfg(all(feature = "native", not(feature = "link-time")))]
    _library: libloading::Library,
    pub(crate) initialize: unsafe extern "C" fn() -> ffi::Status,
    pub(crate) check_license: unsafe extern "C" fn() -> ffi::Status,
    pub(crate) initialize_license: unsafe extern "C" fn(ffi::Bytes) -> ffi::Status,
    pub(crate) set_host_license: unsafe extern "C" fn(ffi::Bytes) -> ffi::Status,
    pub(crate) initialize_license_from_env: Option<unsafe extern "C" fn() -> ffi::Status>,
    pub(crate) import_license: Option<unsafe extern "C" fn(ffi::Bytes) -> ffi::Status>,
    pub(crate) load_cached_license: Option<unsafe extern "C" fn() -> ffi::Status>,
    pub(crate) license_info: Option<unsafe extern "C" fn(*mut *mut ffi::GdkBuffer) -> ffi::Status>,
    pub(crate) ensure_data_layout: Option<unsafe extern "C" fn() -> ffi::Status>,
    pub(crate) get_data_dir:
        Option<unsafe extern "C" fn(ffi::DataDirKindRaw, *mut *mut ffi::GdkBuffer) -> ffi::Status>,
    pub(crate) set_data_dir:
        Option<unsafe extern "C" fn(ffi::Bytes, *mut *mut ffi::GdkBuffer) -> ffi::Status>,
    pub(crate) configure: Option<unsafe extern "C" fn(ffi::Bytes) -> ffi::Status>,
    pub(crate) get_config: Option<unsafe extern "C" fn(*mut *mut ffi::GdkBuffer) -> ffi::Status>,

    pub(crate) image_open: unsafe extern "C" fn(ffi::Bytes, *mut *mut ffi::GdkImage) -> ffi::Status,
    pub(crate) image_from_memory:
        unsafe extern "C" fn(ffi::Bytes, *mut *mut ffi::GdkImage) -> ffi::Status,
    pub(crate) image_free: unsafe extern "C" fn(*mut ffi::GdkImage),
    pub(crate) image_analyze: unsafe extern "C" fn(
        *mut ffi::GdkImage,
        *const ffi::AnalysisOptionsRaw,
        ffi::ProgressCallback,
        *mut c_void,
    ) -> ffi::Status,
    pub(crate) image_summary:
        unsafe extern "C" fn(*const ffi::GdkImage, *mut ffi::ImageSummaryRaw) -> ffi::Status,

    pub(crate) image_sections:
        unsafe extern "C" fn(*const ffi::GdkImage, *mut *mut ffi::GdkSections) -> ffi::Status,
    pub(crate) sections_data: unsafe extern "C" fn(*const ffi::GdkSections) -> ffi::SectionsData,
    pub(crate) sections_free: unsafe extern "C" fn(*mut ffi::GdkSections),

    pub(crate) image_functions:
        unsafe extern "C" fn(*const ffi::GdkImage, *mut *mut ffi::GdkFunctions) -> ffi::Status,
    pub(crate) functions_data: unsafe extern "C" fn(*const ffi::GdkFunctions) -> ffi::FunctionsData,
    pub(crate) functions_free: unsafe extern "C" fn(*mut ffi::GdkFunctions),

    pub(crate) image_data_findings:
        unsafe extern "C" fn(*const ffi::GdkImage, *mut *mut ffi::GdkDataFindings) -> ffi::Status,
    pub(crate) data_findings_data:
        unsafe extern "C" fn(*const ffi::GdkDataFindings) -> ffi::DataFindingsData,
    pub(crate) data_findings_free: unsafe extern "C" fn(*mut ffi::GdkDataFindings),
    pub(crate) image_regenerate_strings:
        Option<unsafe extern "C" fn(*mut ffi::GdkImage, *mut u64) -> ffi::Status>,

    pub(crate) image_xrefs: unsafe extern "C" fn(
        *const ffi::GdkImage,
        u64,
        u32,
        *mut *mut ffi::GdkXrefs,
    ) -> ffi::Status,
    pub(crate) xrefs_data: unsafe extern "C" fn(*const ffi::GdkXrefs) -> ffi::XrefsData,
    pub(crate) xrefs_free: unsafe extern "C" fn(*mut ffi::GdkXrefs),

    pub(crate) image_disassemble_function: unsafe extern "C" fn(
        *const ffi::GdkImage,
        u64,
        *mut *mut ffi::GdkDisassembly,
    ) -> ffi::Status,
    pub(crate) disassembly_data:
        unsafe extern "C" fn(*const ffi::GdkDisassembly) -> ffi::DisassemblyData,
    pub(crate) disassembly_free: unsafe extern "C" fn(*mut ffi::GdkDisassembly),

    pub(crate) image_decompile_function: unsafe extern "C" fn(
        *const ffi::GdkImage,
        u64,
        ffi::ILTierRaw,
        *const ffi::DecompileOptionsRaw,
        *mut *mut ffi::GdkDecompilation,
    ) -> ffi::Status,
    pub(crate) image_high_il_snapshot: Option<
        unsafe extern "C" fn(
            *const ffi::GdkImage,
            u64,
            *const ffi::DecompileOptionsRaw,
            *mut *mut ffi::GdkBuffer,
        ) -> ffi::Status,
    >,
    pub(crate) decompilation_data:
        unsafe extern "C" fn(*const ffi::GdkDecompilation) -> ffi::DecompilationData,
    pub(crate) decompilation_cpp_navigation:
        Option<unsafe extern "C" fn(*const ffi::GdkDecompilation) -> ffi::CppNavigationData>,
    pub(crate) decompilation_variable_xrefs:
        Option<unsafe extern "C" fn(*const ffi::GdkDecompilation) -> ffi::VariableXrefsData>,
    pub(crate) decompilation_il_tokens:
        Option<unsafe extern "C" fn(*const ffi::GdkDecompilation) -> ffi::IlTokensData>,
    pub(crate) decompilation_type_occurrences:
        Option<unsafe extern "C" fn(*const ffi::GdkDecompilation) -> ffi::TypeOccurrencesData>,
    pub(crate) decompilation_anonymous_types_json: Option<
        unsafe extern "C" fn(*const ffi::GdkDecompilation, *mut *mut ffi::GdkBuffer) -> ffi::Status,
    >,
    pub(crate) decompilation_diagnostics: Option<
        unsafe extern "C" fn(*const ffi::GdkDecompilation, *mut *mut ffi::GdkBuffer) -> ffi::Status,
    >,
    pub(crate) image_set_function_overrides:
        Option<unsafe extern "C" fn(*mut ffi::GdkImage, u64, ffi::Bytes) -> ffi::Status>,
    pub(crate) image_set_type_definitions: Option<
        unsafe extern "C" fn(
            *mut ffi::GdkImage,
            ffi::Bytes,
            *mut *mut ffi::GdkBuffer,
        ) -> ffi::Status,
    >,
    pub(crate) image_promote_anonymous_type: Option<
        unsafe extern "C" fn(
            *mut ffi::GdkImage,
            ffi::Bytes,
            *mut *mut ffi::GdkBuffer,
        ) -> ffi::Status,
    >,
    pub(crate) decompilation_free: unsafe extern "C" fn(*mut ffi::GdkDecompilation),

    pub(crate) demangle: unsafe extern "C" fn(ffi::Bytes, *mut *mut ffi::GdkBuffer) -> ffi::Status,
    pub(crate) buffer_data: unsafe extern "C" fn(*const ffi::GdkBuffer) -> ffi::Bytes,
    pub(crate) buffer_free: unsafe extern "C" fn(*mut ffi::GdkBuffer),

    pub(crate) plugin_host_new: Option<
        unsafe extern "C" fn(ffi::Bytes, ffi::Bytes, *mut *mut ffi::GdkPluginHost) -> ffi::Status,
    >,
    pub(crate) plugin_host_free: Option<unsafe extern "C" fn(*mut ffi::GdkPluginHost)>,
    pub(crate) plugin_host_discover: Option<
        unsafe extern "C" fn(*mut ffi::GdkPluginHost, *mut *mut ffi::GdkBuffer) -> ffi::Status,
    >,
    pub(crate) plugin_host_load_dir: Option<
        unsafe extern "C" fn(
            *mut ffi::GdkPluginHost,
            ffi::Bytes,
            *mut *mut ffi::GdkBuffer,
        ) -> ffi::Status,
    >,
    pub(crate) plugin_host_load_manifest: Option<
        unsafe extern "C" fn(
            *mut ffi::GdkPluginHost,
            ffi::Bytes,
            *mut *mut ffi::GdkBuffer,
        ) -> ffi::Status,
    >,
    pub(crate) plugin_host_load_bytes: Option<
        unsafe extern "C" fn(
            *mut ffi::GdkPluginHost,
            ffi::Bytes,
            ffi::Bytes,
            *mut *mut ffi::GdkBuffer,
        ) -> ffi::Status,
    >,
    pub(crate) plugin_host_call: Option<
        unsafe extern "C" fn(
            *mut ffi::GdkPluginHost,
            ffi::Bytes,
            ffi::Bytes,
            ffi::Bytes,
            ffi::Bytes,
            *const ffi::GdkImage,
            *mut *mut ffi::GdkBuffer,
        ) -> ffi::Status,
    >,
    pub(crate) plugin_host_dispatch: Option<
        unsafe extern "C" fn(
            *mut ffi::GdkPluginHost,
            ffi::Bytes,
            ffi::Bytes,
            *mut *mut ffi::GdkBuffer,
        ) -> ffi::Status,
    >,
    pub(crate) plugin_host_dispatch_on_image: Option<
        unsafe extern "C" fn(
            *mut ffi::GdkPluginHost,
            ffi::Bytes,
            ffi::Bytes,
            *const ffi::GdkImage,
            *mut *mut ffi::GdkBuffer,
        ) -> ffi::Status,
    >,
    pub(crate) plugin_host_unload: Option<
        unsafe extern "C" fn(*mut ffi::GdkPluginHost, ffi::Bytes, ffi::Bytes) -> ffi::Status,
    >,
    pub(crate) plugin_host_state: Option<
        unsafe extern "C" fn(
            *mut ffi::GdkPluginHost,
            ffi::Bytes,
            *mut *mut ffi::GdkBuffer,
        ) -> ffi::Status,
    >,

    pub(crate) mcp_server_new:
        Option<unsafe extern "C" fn(ffi::Bytes, *mut *mut ffi::GdkMcpServer) -> ffi::Status>,
    pub(crate) mcp_server_free: Option<unsafe extern "C" fn(*mut ffi::GdkMcpServer)>,
    pub(crate) mcp_server_start:
        Option<unsafe extern "C" fn(*mut ffi::GdkMcpServer) -> ffi::Status>,
    pub(crate) mcp_server_stop: Option<unsafe extern "C" fn(*mut ffi::GdkMcpServer) -> ffi::Status>,
    pub(crate) mcp_server_update_settings:
        Option<unsafe extern "C" fn(*mut ffi::GdkMcpServer, ffi::Bytes) -> ffi::Status>,
    pub(crate) mcp_server_attach_plugin_host: Option<
        unsafe extern "C" fn(*mut ffi::GdkMcpServer, *mut ffi::GdkPluginHost) -> ffi::Status,
    >,
    pub(crate) mcp_server_set_workspace: Option<
        unsafe extern "C" fn(
            *mut ffi::GdkMcpServer,
            *const ffi::GdkImage,
            ffi::Bytes,
        ) -> ffi::Status,
    >,
    pub(crate) mcp_server_register_workspace_image: Option<
        unsafe extern "C" fn(
            *mut ffi::GdkMcpServer,
            *const ffi::GdkImage,
            *mut *mut ffi::GdkBuffer,
        ) -> ffi::Status,
    >,
    pub(crate) mcp_server_unregister_workspace_image:
        Option<unsafe extern "C" fn(*mut ffi::GdkMcpServer, ffi::Bytes) -> ffi::Status>,
    pub(crate) mcp_server_status: Option<
        unsafe extern "C" fn(*mut ffi::GdkMcpServer, *mut *mut ffi::GdkBuffer) -> ffi::Status,
    >,
    pub(crate) mcp_server_tools: Option<
        unsafe extern "C" fn(*mut ffi::GdkMcpServer, *mut *mut ffi::GdkBuffer) -> ffi::Status,
    >,
    pub(crate) mcp_server_call_log: Option<
        unsafe extern "C" fn(*mut ffi::GdkMcpServer, *mut *mut ffi::GdkBuffer) -> ffi::Status,
    >,
    pub(crate) mcp_server_call_tool: Option<
        unsafe extern "C" fn(
            *mut ffi::GdkMcpServer,
            ffi::Bytes,
            ffi::Bytes,
            *mut *mut ffi::GdkBuffer,
        ) -> ffi::Status,
    >,

    pub(crate) agent_runtime_new:
        Option<unsafe extern "C" fn(ffi::Bytes, *mut *mut ffi::GdkAgentRuntime) -> ffi::Status>,
    pub(crate) agent_runtime_free: Option<unsafe extern "C" fn(*mut ffi::GdkAgentRuntime)>,
    pub(crate) agent_attach_mcp_server: Option<
        unsafe extern "C" fn(*mut ffi::GdkAgentRuntime, *mut ffi::GdkMcpServer) -> ffi::Status,
    >,
    pub(crate) agent_set_workspace: Option<
        unsafe extern "C" fn(
            *mut ffi::GdkAgentRuntime,
            *const ffi::GdkImage,
            ffi::Bytes,
        ) -> ffi::Status,
    >,
    pub(crate) agent_get_preferences: Option<
        unsafe extern "C" fn(*mut ffi::GdkAgentRuntime, *mut *mut ffi::GdkBuffer) -> ffi::Status,
    >,
    pub(crate) agent_update_preferences: Option<
        unsafe extern "C" fn(
            *mut ffi::GdkAgentRuntime,
            ffi::Bytes,
            *mut *mut ffi::GdkBuffer,
        ) -> ffi::Status,
    >,
    pub(crate) agent_list_threads: Option<
        unsafe extern "C" fn(*mut ffi::GdkAgentRuntime, *mut *mut ffi::GdkBuffer) -> ffi::Status,
    >,
    pub(crate) agent_list_jobs: Option<
        unsafe extern "C" fn(*mut ffi::GdkAgentRuntime, *mut *mut ffi::GdkBuffer) -> ffi::Status,
    >,
    pub(crate) agent_launch_thread: Option<
        unsafe extern "C" fn(
            *mut ffi::GdkAgentRuntime,
            ffi::Bytes,
            *mut *mut ffi::GdkBuffer,
        ) -> ffi::Status,
    >,
    pub(crate) agent_send_prompt: Option<
        unsafe extern "C" fn(
            *mut ffi::GdkAgentRuntime,
            ffi::Bytes,
            *mut *mut ffi::GdkBuffer,
        ) -> ffi::Status,
    >,
    pub(crate) agent_thread_control:
        Option<unsafe extern "C" fn(*mut ffi::GdkAgentRuntime, ffi::Bytes) -> ffi::Status>,
    pub(crate) agent_poll_events: Option<
        unsafe extern "C" fn(
            *mut ffi::GdkAgentRuntime,
            u64,
            u32,
            *mut *mut ffi::GdkBuffer,
        ) -> ffi::Status,
    >,
    pub(crate) agent_review_call: Option<
        unsafe extern "C" fn(
            *mut ffi::GdkAgentRuntime,
            ffi::Bytes,
            ffi::Bytes,
            *mut *mut ffi::GdkBuffer,
        ) -> ffi::Status,
    >,
    pub(crate) swarm_launch: Option<
        unsafe extern "C" fn(
            *mut ffi::GdkAgentRuntime,
            ffi::Bytes,
            *mut *mut ffi::GdkBuffer,
        ) -> ffi::Status,
    >,
    pub(crate) swarm_list_runs: Option<
        unsafe extern "C" fn(*mut ffi::GdkAgentRuntime, *mut *mut ffi::GdkBuffer) -> ffi::Status,
    >,
    pub(crate) swarm_get_run: Option<
        unsafe extern "C" fn(
            *mut ffi::GdkAgentRuntime,
            ffi::Bytes,
            *mut *mut ffi::GdkBuffer,
        ) -> ffi::Status,
    >,
    pub(crate) swarm_cancel: Option<
        unsafe extern "C" fn(
            *mut ffi::GdkAgentRuntime,
            ffi::Bytes,
            *mut *mut ffi::GdkBuffer,
        ) -> ffi::Status,
    >,
    pub(crate) swarm_list_conflicts: Option<
        unsafe extern "C" fn(*mut ffi::GdkAgentRuntime, *mut *mut ffi::GdkBuffer) -> ffi::Status,
    >,
    pub(crate) swarm_resolve_conflict: Option<
        unsafe extern "C" fn(
            *mut ffi::GdkAgentRuntime,
            ffi::Bytes,
            *mut *mut ffi::GdkBuffer,
        ) -> ffi::Status,
    >,
    pub(crate) swarm_decide_edits: Option<
        unsafe extern "C" fn(
            *mut ffi::GdkAgentRuntime,
            ffi::Bytes,
            *mut *mut ffi::GdkBuffer,
        ) -> ffi::Status,
    >,
    pub(crate) swarm_list_patches: Option<
        unsafe extern "C" fn(
            *mut ffi::GdkAgentRuntime,
            ffi::Bytes,
            *mut *mut ffi::GdkBuffer,
        ) -> ffi::Status,
    >,

    pub(crate) runtime_call: Option<
        unsafe extern "C" fn(ffi::Bytes, ffi::Bytes, *mut *mut ffi::GdkBuffer) -> ffi::Status,
    >,
    pub(crate) runtime_read_memory:
        Option<unsafe extern "C" fn(u32, u64, usize, *mut *mut ffi::GdkBuffer) -> ffi::Status>,

    pub(crate) image_apply_external_symbols: Option<
        unsafe extern "C" fn(
            *mut ffi::GdkImage,
            ffi::Bytes,
            ffi::Bytes,
            *mut *mut ffi::GdkBuffer,
        ) -> ffi::Status,
    >,
    pub(crate) image_revert_external_symbols: Option<
        unsafe extern "C" fn(
            *mut ffi::GdkImage,
            ffi::Bytes,
            ffi::Bytes,
            *mut *mut ffi::GdkBuffer,
        ) -> ffi::Status,
    >,
    pub(crate) workspace_apply_external_symbols: Option<
        unsafe extern "C" fn(
            ffi::Bytes,
            ffi::Bytes,
            ffi::Bytes,
            *mut *mut ffi::GdkBuffer,
        ) -> ffi::Status,
    >,
    pub(crate) workspace_revert_external_symbols: Option<
        unsafe extern "C" fn(
            ffi::Bytes,
            ffi::Bytes,
            ffi::Bytes,
            *mut *mut ffi::GdkBuffer,
        ) -> ffi::Status,
    >,
    pub(crate) workspace_call: Option<
        unsafe extern "C" fn(ffi::Bytes, ffi::Bytes, *mut *mut ffi::GdkBuffer) -> ffi::Status,
    >,
    pub(crate) managed_call: Option<
        unsafe extern "C" fn(ffi::Bytes, ffi::Bytes, *mut *mut ffi::GdkBuffer) -> ffi::Status,
    >,
    pub(crate) diff_call: Option<
        unsafe extern "C" fn(ffi::Bytes, ffi::Bytes, *mut *mut ffi::GdkBuffer) -> ffi::Status,
    >,
    pub(crate) image_patch_call: Option<
        unsafe extern "C" fn(
            *mut ffi::GdkImage,
            ffi::Bytes,
            ffi::Bytes,
            *mut *mut ffi::GdkBuffer,
        ) -> ffi::Status,
    >,
    pub(crate) image_analyze_raw: Option<
        unsafe extern "C" fn(
            *mut ffi::GdkImage,
            ffi::Bytes,
            *const ffi::AnalysisOptionsRaw,
            ffi::ProgressCallback,
            *mut c_void,
        ) -> ffi::Status,
    >,
    pub(crate) image_rebase: Option<unsafe extern "C" fn(*mut ffi::GdkImage, u64) -> ffi::Status>,
    pub(crate) image_upsert_segment:
        Option<unsafe extern "C" fn(*mut ffi::GdkImage, ffi::Bytes) -> ffi::Status>,
    pub(crate) image_remove_segment:
        Option<unsafe extern "C" fn(*mut ffi::GdkImage, u64) -> ffi::Status>,
    pub(crate) image_disassemble_range: Option<
        unsafe extern "C" fn(
            *const ffi::GdkImage,
            u64,
            usize,
            usize,
            *mut *mut ffi::GdkDisassembly,
        ) -> ffi::Status,
    >,
    pub(crate) image_define_function: Option<
        unsafe extern "C" fn(*mut ffi::GdkImage, u64, u64, *mut *mut ffi::GdkBuffer) -> ffi::Status,
    >,
    pub(crate) image_undefine_function: Option<
        unsafe extern "C" fn(*mut ffi::GdkImage, u64, *mut *mut ffi::GdkBuffer) -> ffi::Status,
    >,
    pub(crate) image_resize_function: Option<
        unsafe extern "C" fn(*mut ffi::GdkImage, u64, u64, *mut *mut ffi::GdkBuffer) -> ffi::Status,
    >,
    pub(crate) image_split_function: Option<
        unsafe extern "C" fn(*mut ffi::GdkImage, u64, u64, *mut *mut ffi::GdkBuffer) -> ffi::Status,
    >,
    pub(crate) image_reanalyze_function: Option<
        unsafe extern "C" fn(*mut ffi::GdkImage, u64, *mut *mut ffi::GdkBuffer) -> ffi::Status,
    >,
    pub(crate) image_set_entry_point:
        Option<unsafe extern "C" fn(*mut ffi::GdkImage, u64) -> ffi::Status>,
    pub(crate) image_get_overrides:
        Option<unsafe extern "C" fn(*const ffi::GdkImage, *mut *mut ffi::GdkBuffer) -> ffi::Status>,
    pub(crate) image_set_overrides:
        Option<unsafe extern "C" fn(*mut ffi::GdkImage, ffi::Bytes) -> ffi::Status>,
    pub(crate) image_regenerate_strings_with_options:
        Option<unsafe extern "C" fn(*mut ffi::GdkImage, ffi::Bytes, *mut u64) -> ffi::Status>,
    pub(crate) image_list_external_symbol_layers:
        Option<unsafe extern "C" fn(*const ffi::GdkImage, *mut *mut ffi::GdkBuffer) -> ffi::Status>,
    pub(crate) image_set_external_symbol_layer_enabled: Option<
        unsafe extern "C" fn(
            *mut ffi::GdkImage,
            ffi::Bytes,
            u8,
            *mut *mut ffi::GdkBuffer,
        ) -> ffi::Status,
    >,
    pub(crate) list_architectures:
        Option<unsafe extern "C" fn(*mut *mut ffi::GdkBuffer) -> ffi::Status>,
    pub(crate) image_diff: Option<
        unsafe extern "C" fn(
            *const ffi::GdkImage,
            *const ffi::GdkImage,
            ffi::Bytes,
            *mut *mut ffi::GdkBuffer,
        ) -> ffi::Status,
    >,
    pub(crate) image_diff_function_cfg: Option<
        unsafe extern "C" fn(
            *const ffi::GdkImage,
            u64,
            bool,
            *const ffi::GdkImage,
            u64,
            bool,
            *mut *mut ffi::GdkBuffer,
        ) -> ffi::Status,
    >,
    pub(crate) image_signatures_op: Option<
        unsafe extern "C" fn(
            *const ffi::GdkImage,
            ffi::Bytes,
            *mut *mut ffi::GdkBuffer,
        ) -> ffi::Status,
    >,
    pub(crate) image_analyze_sections: Option<
        unsafe extern "C" fn(
            *mut ffi::GdkImage,
            ffi::Bytes,
            *const ffi::AnalysisOptionsRaw,
            ffi::ProgressCallback,
            *mut c_void,
        ) -> ffi::Status,
    >,
    pub(crate) image_analyze_section: Option<
        unsafe extern "C" fn(
            *mut ffi::GdkImage,
            ffi::Bytes,
            *const ffi::AnalysisOptionsRaw,
            ffi::ProgressCallback,
            *mut c_void,
        ) -> ffi::Status,
    >,
    pub(crate) collaboration_session_new: Option<
        unsafe extern "C" fn(ffi::Bytes, *mut *mut ffi::GdkCollaborationSession) -> ffi::Status,
    >,
    pub(crate) collaboration_session_free:
        Option<unsafe extern "C" fn(*mut ffi::GdkCollaborationSession)>,
    pub(crate) collaboration_status: Option<
        unsafe extern "C" fn(
            *mut ffi::GdkCollaborationSession,
            *mut *mut ffi::GdkBuffer,
        ) -> ffi::Status,
    >,
    pub(crate) collaboration_publish_edit: Option<
        unsafe extern "C" fn(
            *mut ffi::GdkCollaborationSession,
            ffi::Bytes,
            *mut *mut ffi::GdkBuffer,
        ) -> ffi::Status,
    >,
    pub(crate) collaboration_poll_events: Option<
        unsafe extern "C" fn(
            *mut ffi::GdkCollaborationSession,
            *mut *mut ffi::GdkBuffer,
        ) -> ffi::Status,
    >,
    pub(crate) collaboration_push_presence:
        Option<unsafe extern "C" fn(*mut ffi::GdkCollaborationSession, ffi::Bytes) -> ffi::Status>,
    pub(crate) collaboration_timeline: Option<
        unsafe extern "C" fn(
            *mut ffi::GdkCollaborationSession,
            u64,
            *mut *mut ffi::GdkBuffer,
        ) -> ffi::Status,
    >,
    pub(crate) collaboration_revert_operation: Option<
        unsafe extern "C" fn(
            *mut ffi::GdkCollaborationSession,
            ffi::Bytes,
            *mut *mut ffi::GdkBuffer,
        ) -> ffi::Status,
    >,
}

// SAFETY: The underlying dynamic library handle and C function pointers remain
// valid for the process lifetime once stored in the process-global `OnceLock`.
unsafe impl Send for BackendVTable {}
unsafe impl Sync for BackendVTable {}

static LOADED: OnceLock<BackendVTable> = OnceLock::new();

/// Platform filename for the licensed GDK backend shared library.
pub const fn library_filename() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        "gdk_backend.dll"
    }
    #[cfg(target_os = "macos")]
    {
        "libgdk_backend.dylib"
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        "libgdk_backend.so"
    }
}

/// Canonical directory storing versioned `gdk-engine` installs (`<data_dir>/engines`).
pub fn engines_dir() -> Option<PathBuf> {
    gdk_data_dir().map(|dir| dir.join("engines"))
}

fn sanitize_engine_version(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
    {
        return None;
    }
    Some(trimmed.to_string())
}

fn parse_active_engine_version(contents: &str) -> Option<String> {
    let trimmed = contents.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with('{') {
        let value: serde_json::Value = serde_json::from_str(trimmed).ok()?;
        let version = value.get("version")?.as_str()?;
        return sanitize_engine_version(version);
    }
    sanitize_engine_version(trimmed)
}

/// Returns the active engine version pinned by `GDK_ENGINE_VERSION` or
/// `<data_dir>/engines/active.json` (also accepting plain text `active.txt`).
pub fn active_engine_version() -> Option<String> {
    if let Some(env_ver) = std::env::var_os("GDK_ENGINE_VERSION")
        && let Some(ver) = env_ver.to_str().and_then(sanitize_engine_version)
    {
        return Some(ver);
    }
    let engines = engines_dir()?;
    for name in ["active.json", "active.txt"] {
        let path = engines.join(name);
        if let Ok(contents) = std::fs::read_to_string(&path)
            && let Some(ver) = parse_active_engine_version(&contents)
        {
            return Some(ver);
        }
    }
    None
}

/// Returns the directory containing the active `gdk-engine` installation, if any.
///
/// Useful for locating companion runtime libraries shipped alongside `gdk_backend`.
pub fn active_engine_dir() -> Option<PathBuf> {
    if let Some(explicit) = std::env::var_os("GDK_BACKEND_PATH")
        && !explicit.is_empty()
    {
        return PathBuf::from(explicit).parent().map(Path::to_path_buf);
    }
    if let Some(dir) = std::env::var_os("GDK_BACKEND_DIR")
        && !dir.is_empty()
    {
        return Some(PathBuf::from(dir));
    }
    if let Some(version) = active_engine_version() {
        if version.eq_ignore_ascii_case("velopack") {
            return velopack_engine_dir();
        }
        if let Some(engines) = engines_dir() {
            let dir = engines.join(version);
            if dir.is_dir() {
                return Some(dir);
            }
        }
    }
    velopack_engine_dir()
}

/// Ordered candidate filesystem paths searched by [`crate::Engine::load`].
pub fn candidate_paths() -> Vec<PathBuf> {
    let filename = library_filename();
    let mut paths = Vec::new();

    if let Some(explicit) = std::env::var_os("GDK_BACKEND_PATH")
        && !explicit.is_empty()
    {
        paths.push(PathBuf::from(explicit));
    }
    if let Some(dir) = std::env::var_os("GDK_BACKEND_DIR")
        && !dir.is_empty()
    {
        paths.push(PathBuf::from(dir).join(filename));
    }
    if let Some(version) = active_engine_version() {
        if version.eq_ignore_ascii_case("velopack") {
            if let Some(dir) = velopack_engine_dir() {
                paths.push(dir.join(filename));
            }
        } else if let Some(engines) = engines_dir() {
            paths.push(engines.join(version).join(filename));
        }
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(parent) = exe.parent()
    {
        paths.push(parent.join(filename));
    }
    if let Some(dir) = velopack_engine_dir() {
        let bundled = dir.join(filename);
        if !paths.contains(&bundled) {
            paths.push(bundled);
        }
    }
    if let Some(data_dir) = gdk_data_dir() {
        paths.push(data_dir.join(filename));
    }

    paths
}

fn velopack_engine_dir_in_root(root: &Path, filename: &str) -> Option<PathBuf> {
    [
        root.join("current"),
        root.join("Contents").join("MacOS"),
        root.join("Contents").join("Frameworks"),
        root.to_path_buf(),
    ]
    .into_iter()
    .find(|candidate| candidate.join(filename).is_file())
}

fn default_velopack_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    #[cfg(target_os = "windows")]
    {
        if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA")
            && !local_app_data.is_empty()
        {
            let base = PathBuf::from(local_app_data);
            roots.push(base.join("GDK"));
            roots.push(base.join("negative").join("GDK"));
        }
    }
    #[cfg(target_os = "macos")]
    {
        roots.push(PathBuf::from("/Applications/GDK.app"));
        if let Some(home) = std::env::var_os("HOME")
            && !home.is_empty()
        {
            roots.push(PathBuf::from(home).join("Applications").join("GDK.app"));
        }
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME")
            && !xdg.is_empty()
        {
            roots.push(PathBuf::from(xdg).join("GDK"));
        }
        if let Some(home) = std::env::var_os("HOME")
            && !home.is_empty()
        {
            let h = PathBuf::from(home);
            roots.push(h.join(".local").join("share").join("GDK"));
            roots.push(h.join("Applications").join("GDK"));
        }
        roots.push(PathBuf::from("/opt/GDK"));
    }
    roots
}

fn velopack_engine_dir() -> Option<PathBuf> {
    let filename = library_filename();
    if let Some(raw) = std::env::var_os("GDK_VELOPACK_DIR") {
        let s = raw.to_string_lossy();
        let trimmed = s.trim();
        if trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("none")
            || trimmed.eq_ignore_ascii_case("off")
            || trimmed == "0"
        {
            return None;
        }
        return velopack_engine_dir_in_root(Path::new(trimmed), filename);
    }

    if let Some(data_dir) = gdk_data_dir() {
        let desktops_dir = data_dir.join("desktops");
        if desktops_dir.is_dir() {
            for name in ["active.json", "active.txt"] {
                if let Ok(contents) = std::fs::read_to_string(desktops_dir.join(name))
                    && let Some(ver) = parse_active_engine_version(&contents)
                    && !ver.eq_ignore_ascii_case("velopack")
                    && let Some(dir) =
                        velopack_engine_dir_in_root(&desktops_dir.join(ver), filename)
                {
                    return Some(dir);
                }
            }
            if let Ok(entries) = std::fs::read_dir(&desktops_dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.is_dir()
                        && let Some(dir) = velopack_engine_dir_in_root(&path, filename)
                    {
                        return Some(dir);
                    }
                }
            }
        }
    }

    default_velopack_roots()
        .into_iter()
        .find_map(|root| velopack_engine_dir_in_root(&root, filename))
}

fn gdk_data_dir() -> Option<PathBuf> {
    if let Some(override_dir) = std::env::var_os("GDK_DATA_DIR")
        && !override_dir.is_empty()
    {
        return Some(PathBuf::from(override_dir));
    }
    #[cfg(target_os = "windows")]
    {
        std::env::var_os("LOCALAPPDATA")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .map(|p| p.join("negative").join("gdk"))
    }
    #[cfg(target_os = "macos")]
    {
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .map(|p| {
                p.join("Library")
                    .join("Application Support")
                    .join("negative")
                    .join("gdk")
            })
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME")
            && !xdg.is_empty()
        {
            return Some(PathBuf::from(xdg).join("negative").join("gdk"));
        }
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .map(|p| p.join(".local").join("share").join("negative").join("gdk"))
    }
}

/// Load (or return the already-loaded) backend using standard discovery paths.
pub(crate) fn load_default() -> Result<&'static BackendVTable> {
    if let Some(vt) = LOADED.get() {
        return Ok(vt);
    }

    #[cfg(feature = "link-time")]
    {
        let vt = link_time_vtable()?;
        let _ = LOADED.set(vt);
        return LOADED.get().ok_or(Error::BackendUnavailable);
    }

    #[cfg(all(feature = "native", not(feature = "link-time")))]
    {
        for candidate in candidate_paths() {
            if candidate.is_file() {
                return load_from(&candidate);
            }
        }
        load_from(Path::new(library_filename()))
    }
}

/// Load the backend from an explicit shared library path.
pub(crate) fn load_from(path: &Path) -> Result<&'static BackendVTable> {
    if let Some(vt) = LOADED.get() {
        return Ok(vt);
    }

    #[cfg(feature = "link-time")]
    {
        let _ = path;
        let vt = link_time_vtable()?;
        let _ = LOADED.set(vt);
        return LOADED.get().ok_or(Error::BackendUnavailable);
    }

    #[cfg(all(feature = "native", not(feature = "link-time")))]
    {
        let vt = load_dynamic_vtable(path)?;
        let _ = LOADED.set(vt);
        LOADED.get().ok_or(Error::BackendUnavailable)
    }
}

#[cfg(feature = "link-time")]
fn link_time_vtable() -> Result<BackendVTable> {
    if unsafe { ffi::gdk_backend_abi_version() } != ffi::ABI_VERSION {
        return Err(Error::Unsupported);
    }
    Ok(BackendVTable {
        initialize: ffi::gdk_backend_initialize,
        check_license: ffi::gdk_backend_check_license,
        initialize_license: ffi::gdk_backend_initialize_license,
        set_host_license: ffi::gdk_backend_set_host_license,
        initialize_license_from_env: Some(ffi::gdk_backend_initialize_license_from_env),
        import_license: Some(ffi::gdk_backend_import_license),
        load_cached_license: Some(ffi::gdk_backend_load_cached_license),
        license_info: Some(ffi::gdk_backend_license_info),
        ensure_data_layout: Some(ffi::gdk_backend_ensure_data_layout),
        get_data_dir: Some(ffi::gdk_backend_get_data_dir),
        set_data_dir: Some(ffi::gdk_backend_set_data_dir),
        configure: Some(ffi::gdk_backend_configure),
        get_config: Some(ffi::gdk_backend_get_config),
        image_open: ffi::gdk_image_open,
        image_from_memory: ffi::gdk_image_from_memory,
        image_free: ffi::gdk_image_free,
        image_analyze: ffi::gdk_image_analyze,
        image_summary: ffi::gdk_image_summary,
        image_sections: ffi::gdk_image_sections,
        sections_data: ffi::gdk_sections_data,
        sections_free: ffi::gdk_sections_free,
        image_functions: ffi::gdk_image_functions,
        functions_data: ffi::gdk_functions_data,
        functions_free: ffi::gdk_functions_free,
        image_data_findings: ffi::gdk_image_data_findings,
        data_findings_data: ffi::gdk_data_findings_data,
        data_findings_free: ffi::gdk_data_findings_free,
        image_regenerate_strings: Some(ffi::gdk_image_regenerate_strings),
        image_xrefs: ffi::gdk_image_xrefs,
        xrefs_data: ffi::gdk_xrefs_data,
        xrefs_free: ffi::gdk_xrefs_free,
        image_disassemble_function: ffi::gdk_image_disassemble_function,
        disassembly_data: ffi::gdk_disassembly_data,
        disassembly_free: ffi::gdk_disassembly_free,
        image_decompile_function: ffi::gdk_image_decompile_function,
        image_high_il_snapshot: Some(ffi::gdk_image_high_il_snapshot),
        decompilation_data: ffi::gdk_decompilation_data,
        decompilation_cpp_navigation: Some(ffi::gdk_decompilation_cpp_navigation),
        decompilation_variable_xrefs: Some(ffi::gdk_decompilation_variable_xrefs),
        decompilation_il_tokens: Some(ffi::gdk_decompilation_il_tokens),
        decompilation_type_occurrences: Some(ffi::gdk_decompilation_type_occurrences),
        decompilation_anonymous_types_json: Some(ffi::gdk_decompilation_anonymous_types_json),
        decompilation_diagnostics: Some(ffi::gdk_decompilation_diagnostics),
        image_set_function_overrides: Some(ffi::gdk_image_set_function_overrides),
        image_set_type_definitions: Some(ffi::gdk_image_set_type_definitions),
        image_promote_anonymous_type: Some(ffi::gdk_image_promote_anonymous_type),
        decompilation_free: ffi::gdk_decompilation_free,
        demangle: ffi::gdk_demangle,
        buffer_data: ffi::gdk_buffer_data,
        buffer_free: ffi::gdk_buffer_free,
        plugin_host_new: Some(ffi::gdk_plugin_host_new),
        plugin_host_free: Some(ffi::gdk_plugin_host_free),
        plugin_host_discover: Some(ffi::gdk_plugin_host_discover),
        plugin_host_load_dir: Some(ffi::gdk_plugin_host_load_dir),
        plugin_host_load_manifest: Some(ffi::gdk_plugin_host_load_manifest),
        plugin_host_load_bytes: Some(ffi::gdk_plugin_host_load_bytes),
        plugin_host_call: Some(ffi::gdk_plugin_host_call),
        plugin_host_dispatch: Some(ffi::gdk_plugin_host_dispatch),
        plugin_host_dispatch_on_image: Some(ffi::gdk_plugin_host_dispatch_on_image),
        plugin_host_unload: Some(ffi::gdk_plugin_host_unload),
        plugin_host_state: Some(ffi::gdk_plugin_host_state),
        mcp_server_new: Some(ffi::gdk_mcp_server_new),
        mcp_server_free: Some(ffi::gdk_mcp_server_free),
        mcp_server_start: Some(ffi::gdk_mcp_server_start),
        mcp_server_stop: Some(ffi::gdk_mcp_server_stop),
        mcp_server_update_settings: Some(ffi::gdk_mcp_server_update_settings),
        mcp_server_attach_plugin_host: Some(ffi::gdk_mcp_server_attach_plugin_host),
        mcp_server_set_workspace: Some(ffi::gdk_mcp_server_set_workspace),
        mcp_server_register_workspace_image: Some(ffi::gdk_mcp_server_register_workspace_image),
        mcp_server_unregister_workspace_image: Some(ffi::gdk_mcp_server_unregister_workspace_image),
        mcp_server_status: Some(ffi::gdk_mcp_server_status),
        mcp_server_tools: Some(ffi::gdk_mcp_server_tools),
        mcp_server_call_log: Some(ffi::gdk_mcp_server_call_log),
        mcp_server_call_tool: Some(ffi::gdk_mcp_server_call_tool),
        agent_runtime_new: Some(ffi::gdk_agent_runtime_new),
        agent_runtime_free: Some(ffi::gdk_agent_runtime_free),
        agent_attach_mcp_server: Some(ffi::gdk_agent_attach_mcp_server),
        agent_set_workspace: Some(ffi::gdk_agent_set_workspace),
        agent_get_preferences: Some(ffi::gdk_agent_get_preferences),
        agent_update_preferences: Some(ffi::gdk_agent_update_preferences),
        agent_list_threads: Some(ffi::gdk_agent_list_threads),
        agent_list_jobs: Some(ffi::gdk_agent_list_jobs),
        agent_launch_thread: Some(ffi::gdk_agent_launch_thread),
        agent_send_prompt: Some(ffi::gdk_agent_send_prompt),
        agent_thread_control: Some(ffi::gdk_agent_thread_control),
        agent_poll_events: Some(ffi::gdk_agent_poll_events),
        agent_review_call: Some(ffi::gdk_agent_review_call),
        swarm_launch: Some(ffi::gdk_swarm_launch),
        swarm_list_runs: Some(ffi::gdk_swarm_list_runs),
        swarm_get_run: Some(ffi::gdk_swarm_get_run),
        swarm_cancel: Some(ffi::gdk_swarm_cancel),
        swarm_list_conflicts: Some(ffi::gdk_swarm_list_conflicts),
        swarm_resolve_conflict: Some(ffi::gdk_swarm_resolve_conflict),
        swarm_decide_edits: Some(ffi::gdk_swarm_decide_edits),
        swarm_list_patches: Some(ffi::gdk_swarm_list_patches),
        runtime_call: Some(ffi::gdk_runtime_call),
        runtime_read_memory: Some(ffi::gdk_runtime_read_memory),
        image_apply_external_symbols: Some(ffi::gdk_image_apply_external_symbols),
        image_revert_external_symbols: Some(ffi::gdk_image_revert_external_symbols),
        workspace_apply_external_symbols: Some(ffi::gdk_workspace_apply_external_symbols),
        workspace_revert_external_symbols: Some(ffi::gdk_workspace_revert_external_symbols),
        workspace_call: Some(ffi::gdk_workspace_call),
        managed_call: Some(ffi::gdk_managed_call),
        diff_call: Some(ffi::gdk_diff_call),
        image_patch_call: Some(ffi::gdk_image_patch_call),
        image_analyze_raw: Some(ffi::gdk_image_analyze_raw),
        image_rebase: Some(ffi::gdk_image_rebase),
        image_upsert_segment: Some(ffi::gdk_image_upsert_segment),
        image_remove_segment: Some(ffi::gdk_image_remove_segment),
        image_disassemble_range: Some(ffi::gdk_image_disassemble_range),
        image_define_function: Some(ffi::gdk_image_define_function),
        image_undefine_function: Some(ffi::gdk_image_undefine_function),
        image_resize_function: Some(ffi::gdk_image_resize_function),
        image_split_function: Some(ffi::gdk_image_split_function),
        image_reanalyze_function: Some(ffi::gdk_image_reanalyze_function),
        image_set_entry_point: Some(ffi::gdk_image_set_entry_point),
        image_get_overrides: Some(ffi::gdk_image_get_overrides),
        image_set_overrides: Some(ffi::gdk_image_set_overrides),
        image_regenerate_strings_with_options: Some(ffi::gdk_image_regenerate_strings_with_options),
        image_list_external_symbol_layers: Some(ffi::gdk_image_list_external_symbol_layers),
        image_set_external_symbol_layer_enabled: Some(
            ffi::gdk_image_set_external_symbol_layer_enabled,
        ),
        list_architectures: Some(ffi::gdk_list_architectures),
        image_diff: Some(ffi::gdk_image_diff),
        image_diff_function_cfg: Some(ffi::gdk_image_diff_function_cfg),
        image_signatures_op: Some(ffi::gdk_image_signatures_op),
        image_analyze_sections: Some(ffi::gdk_image_analyze_sections),
        image_analyze_section: Some(ffi::gdk_image_analyze_section),
        collaboration_session_new: Some(ffi::gdk_collaboration_session_new),
        collaboration_session_free: Some(ffi::gdk_collaboration_session_free),
        collaboration_status: Some(ffi::gdk_collaboration_status),
        collaboration_publish_edit: Some(ffi::gdk_collaboration_publish_edit),
        collaboration_poll_events: Some(ffi::gdk_collaboration_poll_events),
        collaboration_push_presence: Some(ffi::gdk_collaboration_push_presence),
        collaboration_timeline: Some(ffi::gdk_collaboration_timeline),
        collaboration_revert_operation: Some(ffi::gdk_collaboration_revert_operation),
    })
}

#[cfg(all(feature = "native", not(feature = "link-time")))]
fn load_dynamic_vtable(path: &Path) -> Result<BackendVTable> {
    macro_rules! sym {
        ($lib:expr, $name:literal) => {
            *$lib.get($name).map_err(|_| Error::BackendUnavailable)?
        };
    }

    // SAFETY: Each symbol matches the exact `gdk_backend.h` ABI v2 signature,
    // and we validate `gdk_backend_abi_version()` before resolving anything else.
    unsafe {
        let library = libloading::Library::new(path).map_err(|_| Error::BackendUnavailable)?;
        let abi_version: unsafe extern "C" fn() -> u32 =
            sym!(library, b"gdk_backend_abi_version\0");
        if abi_version() != ffi::ABI_VERSION {
            return Err(Error::Unsupported);
        }

        Ok(BackendVTable {
            initialize: sym!(library, b"gdk_backend_initialize\0"),
            check_license: sym!(library, b"gdk_backend_check_license\0"),
            initialize_license: sym!(library, b"gdk_backend_initialize_license\0"),
            set_host_license: sym!(library, b"gdk_backend_set_host_license\0"),
            initialize_license_from_env: library
                .get(b"gdk_backend_initialize_license_from_env\0")
                .ok()
                .map(|s| *s),
            import_license: library
                .get(b"gdk_backend_import_license\0")
                .ok()
                .map(|s| *s),
            load_cached_license: library
                .get(b"gdk_backend_load_cached_license\0")
                .ok()
                .map(|s| *s),
            license_info: library.get(b"gdk_backend_license_info\0").ok().map(|s| *s),
            ensure_data_layout: library
                .get(b"gdk_backend_ensure_data_layout\0")
                .ok()
                .map(|s| *s),
            get_data_dir: library.get(b"gdk_backend_get_data_dir\0").ok().map(|s| *s),
            set_data_dir: library.get(b"gdk_backend_set_data_dir\0").ok().map(|s| *s),
            configure: library.get(b"gdk_backend_configure\0").ok().map(|s| *s),
            get_config: library.get(b"gdk_backend_get_config\0").ok().map(|s| *s),
            image_open: sym!(library, b"gdk_image_open\0"),
            image_from_memory: sym!(library, b"gdk_image_from_memory\0"),
            image_free: sym!(library, b"gdk_image_free\0"),
            image_analyze: sym!(library, b"gdk_image_analyze\0"),
            image_summary: sym!(library, b"gdk_image_summary\0"),
            image_sections: sym!(library, b"gdk_image_sections\0"),
            sections_data: sym!(library, b"gdk_sections_data\0"),
            sections_free: sym!(library, b"gdk_sections_free\0"),
            image_functions: sym!(library, b"gdk_image_functions\0"),
            functions_data: sym!(library, b"gdk_functions_data\0"),
            functions_free: sym!(library, b"gdk_functions_free\0"),
            image_data_findings: sym!(library, b"gdk_image_data_findings\0"),
            data_findings_data: sym!(library, b"gdk_data_findings_data\0"),
            data_findings_free: sym!(library, b"gdk_data_findings_free\0"),
            image_regenerate_strings: library
                .get(b"gdk_image_regenerate_strings\0")
                .ok()
                .map(|s| *s),
            image_xrefs: sym!(library, b"gdk_image_xrefs\0"),
            xrefs_data: sym!(library, b"gdk_xrefs_data\0"),
            xrefs_free: sym!(library, b"gdk_xrefs_free\0"),
            image_disassemble_function: sym!(library, b"gdk_image_disassemble_function\0"),
            disassembly_data: sym!(library, b"gdk_disassembly_data\0"),
            disassembly_free: sym!(library, b"gdk_disassembly_free\0"),
            image_decompile_function: sym!(library, b"gdk_image_decompile_function\0"),
            image_high_il_snapshot: library
                .get(b"gdk_image_high_il_snapshot\0")
                .ok()
                .map(|s| *s),
            decompilation_data: sym!(library, b"gdk_decompilation_data\0"),
            decompilation_cpp_navigation: library
                .get(b"gdk_decompilation_cpp_navigation\0")
                .ok()
                .map(|s| *s),
            decompilation_variable_xrefs: library
                .get(b"gdk_decompilation_variable_xrefs\0")
                .ok()
                .map(|s| *s),
            decompilation_il_tokens: library
                .get(b"gdk_decompilation_il_tokens\0")
                .ok()
                .map(|s| *s),
            decompilation_type_occurrences: library
                .get(b"gdk_decompilation_type_occurrences\0")
                .ok()
                .map(|s| *s),
            decompilation_anonymous_types_json: library
                .get(b"gdk_decompilation_anonymous_types_json\0")
                .ok()
                .map(|s| *s),
            decompilation_diagnostics: library
                .get(b"gdk_decompilation_diagnostics\0")
                .ok()
                .map(|s| *s),
            image_set_function_overrides: library
                .get(b"gdk_image_set_function_overrides\0")
                .ok()
                .map(|s| *s),
            image_set_type_definitions: library
                .get(b"gdk_image_set_type_definitions\0")
                .ok()
                .map(|s| *s),
            image_promote_anonymous_type: library
                .get(b"gdk_image_promote_anonymous_type\0")
                .ok()
                .map(|s| *s),
            decompilation_free: sym!(library, b"gdk_decompilation_free\0"),
            demangle: sym!(library, b"gdk_demangle\0"),
            buffer_data: sym!(library, b"gdk_buffer_data\0"),
            buffer_free: sym!(library, b"gdk_buffer_free\0"),
            plugin_host_new: library.get(b"gdk_plugin_host_new\0").ok().map(|s| *s),
            plugin_host_free: library.get(b"gdk_plugin_host_free\0").ok().map(|s| *s),
            plugin_host_discover: library.get(b"gdk_plugin_host_discover\0").ok().map(|s| *s),
            plugin_host_load_dir: library.get(b"gdk_plugin_host_load_dir\0").ok().map(|s| *s),
            plugin_host_load_manifest: library
                .get(b"gdk_plugin_host_load_manifest\0")
                .ok()
                .map(|s| *s),
            plugin_host_load_bytes: library
                .get(b"gdk_plugin_host_load_bytes\0")
                .ok()
                .map(|s| *s),
            plugin_host_call: library.get(b"gdk_plugin_host_call\0").ok().map(|s| *s),
            plugin_host_dispatch: library.get(b"gdk_plugin_host_dispatch\0").ok().map(|s| *s),
            plugin_host_dispatch_on_image: library
                .get(b"gdk_plugin_host_dispatch_on_image\0")
                .ok()
                .map(|s| *s),
            plugin_host_unload: library.get(b"gdk_plugin_host_unload\0").ok().map(|s| *s),
            plugin_host_state: library.get(b"gdk_plugin_host_state\0").ok().map(|s| *s),
            mcp_server_new: library.get(b"gdk_mcp_server_new\0").ok().map(|s| *s),
            mcp_server_free: library.get(b"gdk_mcp_server_free\0").ok().map(|s| *s),
            mcp_server_start: library.get(b"gdk_mcp_server_start\0").ok().map(|s| *s),
            mcp_server_stop: library.get(b"gdk_mcp_server_stop\0").ok().map(|s| *s),
            mcp_server_update_settings: library
                .get(b"gdk_mcp_server_update_settings\0")
                .ok()
                .map(|s| *s),
            mcp_server_attach_plugin_host: library
                .get(b"gdk_mcp_server_attach_plugin_host\0")
                .ok()
                .map(|s| *s),
            mcp_server_set_workspace: library
                .get(b"gdk_mcp_server_set_workspace\0")
                .ok()
                .map(|s| *s),
            mcp_server_register_workspace_image: library
                .get(b"gdk_mcp_server_register_workspace_image\0")
                .ok()
                .map(|s| *s),
            mcp_server_unregister_workspace_image: library
                .get(b"gdk_mcp_server_unregister_workspace_image\0")
                .ok()
                .map(|s| *s),
            mcp_server_status: library.get(b"gdk_mcp_server_status\0").ok().map(|s| *s),
            mcp_server_tools: library.get(b"gdk_mcp_server_tools\0").ok().map(|s| *s),
            mcp_server_call_log: library.get(b"gdk_mcp_server_call_log\0").ok().map(|s| *s),
            mcp_server_call_tool: library.get(b"gdk_mcp_server_call_tool\0").ok().map(|s| *s),
            agent_runtime_new: library.get(b"gdk_agent_runtime_new\0").ok().map(|s| *s),
            agent_runtime_free: library.get(b"gdk_agent_runtime_free\0").ok().map(|s| *s),
            agent_attach_mcp_server: library
                .get(b"gdk_agent_attach_mcp_server\0")
                .ok()
                .map(|s| *s),
            agent_set_workspace: library.get(b"gdk_agent_set_workspace\0").ok().map(|s| *s),
            agent_get_preferences: library.get(b"gdk_agent_get_preferences\0").ok().map(|s| *s),
            agent_update_preferences: library
                .get(b"gdk_agent_update_preferences\0")
                .ok()
                .map(|s| *s),
            agent_list_threads: library.get(b"gdk_agent_list_threads\0").ok().map(|s| *s),
            agent_list_jobs: library.get(b"gdk_agent_list_jobs\0").ok().map(|s| *s),
            agent_launch_thread: library.get(b"gdk_agent_launch_thread\0").ok().map(|s| *s),
            agent_send_prompt: library.get(b"gdk_agent_send_prompt\0").ok().map(|s| *s),
            agent_thread_control: library.get(b"gdk_agent_thread_control\0").ok().map(|s| *s),
            agent_poll_events: library.get(b"gdk_agent_poll_events\0").ok().map(|s| *s),
            agent_review_call: library.get(b"gdk_agent_review_call\0").ok().map(|s| *s),
            swarm_launch: library.get(b"gdk_swarm_launch\0").ok().map(|s| *s),
            swarm_list_runs: library.get(b"gdk_swarm_list_runs\0").ok().map(|s| *s),
            swarm_get_run: library.get(b"gdk_swarm_get_run\0").ok().map(|s| *s),
            swarm_cancel: library.get(b"gdk_swarm_cancel\0").ok().map(|s| *s),
            swarm_list_conflicts: library.get(b"gdk_swarm_list_conflicts\0").ok().map(|s| *s),
            swarm_resolve_conflict: library
                .get(b"gdk_swarm_resolve_conflict\0")
                .ok()
                .map(|s| *s),
            swarm_decide_edits: library.get(b"gdk_swarm_decide_edits\0").ok().map(|s| *s),
            swarm_list_patches: library.get(b"gdk_swarm_list_patches\0").ok().map(|s| *s),
            runtime_call: library.get(b"gdk_runtime_call\0").ok().map(|s| *s),
            runtime_read_memory: library.get(b"gdk_runtime_read_memory\0").ok().map(|s| *s),
            image_apply_external_symbols: library
                .get(b"gdk_image_apply_external_symbols\0")
                .ok()
                .map(|s| *s),
            image_revert_external_symbols: library
                .get(b"gdk_image_revert_external_symbols\0")
                .ok()
                .map(|s| *s),
            workspace_apply_external_symbols: library
                .get(b"gdk_workspace_apply_external_symbols\0")
                .ok()
                .map(|s| *s),
            workspace_revert_external_symbols: library
                .get(b"gdk_workspace_revert_external_symbols\0")
                .ok()
                .map(|s| *s),
            workspace_call: library.get(b"gdk_workspace_call\0").ok().map(|s| *s),
            managed_call: library.get(b"gdk_managed_call\0").ok().map(|s| *s),
            diff_call: library.get(b"gdk_diff_call\0").ok().map(|s| *s),
            image_patch_call: library.get(b"gdk_image_patch_call\0").ok().map(|s| *s),
            image_analyze_raw: library.get(b"gdk_image_analyze_raw\0").ok().map(|s| *s),
            image_rebase: library.get(b"gdk_image_rebase\0").ok().map(|s| *s),
            image_upsert_segment: library.get(b"gdk_image_upsert_segment\0").ok().map(|s| *s),
            image_remove_segment: library.get(b"gdk_image_remove_segment\0").ok().map(|s| *s),
            image_disassemble_range: library
                .get(b"gdk_image_disassemble_range\0")
                .ok()
                .map(|s| *s),
            image_define_function: library.get(b"gdk_image_define_function\0").ok().map(|s| *s),
            image_undefine_function: library
                .get(b"gdk_image_undefine_function\0")
                .ok()
                .map(|s| *s),
            image_resize_function: library.get(b"gdk_image_resize_function\0").ok().map(|s| *s),
            image_split_function: library.get(b"gdk_image_split_function\0").ok().map(|s| *s),
            image_reanalyze_function: library
                .get(b"gdk_image_reanalyze_function\0")
                .ok()
                .map(|s| *s),
            image_set_entry_point: library.get(b"gdk_image_set_entry_point\0").ok().map(|s| *s),
            image_get_overrides: library.get(b"gdk_image_get_overrides\0").ok().map(|s| *s),
            image_set_overrides: library.get(b"gdk_image_set_overrides\0").ok().map(|s| *s),
            image_regenerate_strings_with_options: library
                .get(b"gdk_image_regenerate_strings_with_options\0")
                .ok()
                .map(|s| *s),
            image_list_external_symbol_layers: library
                .get(b"gdk_image_list_external_symbol_layers\0")
                .ok()
                .map(|s| *s),
            image_set_external_symbol_layer_enabled: library
                .get(b"gdk_image_set_external_symbol_layer_enabled\0")
                .ok()
                .map(|s| *s),
            list_architectures: library.get(b"gdk_list_architectures\0").ok().map(|s| *s),
            image_diff: library.get(b"gdk_image_diff\0").ok().map(|s| *s),
            image_diff_function_cfg: library
                .get(b"gdk_image_diff_function_cfg\0")
                .ok()
                .map(|s| *s),
            image_signatures_op: library.get(b"gdk_image_signatures_op\0").ok().map(|s| *s),
            image_analyze_sections: library
                .get(b"gdk_image_analyze_sections\0")
                .ok()
                .map(|s| *s),
            image_analyze_section: library.get(b"gdk_image_analyze_section\0").ok().map(|s| *s),
            collaboration_session_new: library
                .get(b"gdk_collaboration_session_new\0")
                .ok()
                .map(|s| *s),
            collaboration_session_free: library
                .get(b"gdk_collaboration_session_free\0")
                .ok()
                .map(|s| *s),
            collaboration_status: library.get(b"gdk_collaboration_status\0").ok().map(|s| *s),
            collaboration_publish_edit: library
                .get(b"gdk_collaboration_publish_edit\0")
                .ok()
                .map(|s| *s),
            collaboration_poll_events: library
                .get(b"gdk_collaboration_poll_events\0")
                .ok()
                .map(|s| *s),
            collaboration_push_presence: library
                .get(b"gdk_collaboration_push_presence\0")
                .ok()
                .map(|s| *s),
            collaboration_timeline: library
                .get(b"gdk_collaboration_timeline\0")
                .ok()
                .map(|s| *s),
            collaboration_revert_operation: library
                .get(b"gdk_collaboration_revert_operation\0")
                .ok()
                .map(|s| *s),
            _library: library,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_active_engine_version_supports_json_and_plain_text() {
        assert_eq!(
            parse_active_engine_version(r#"{"version": "0.2.3"}"#).as_deref(),
            Some("0.2.3")
        );
        assert_eq!(
            parse_active_engine_version("  0.2.4-rc.1 \n").as_deref(),
            Some("0.2.4-rc.1")
        );
        assert_eq!(parse_active_engine_version(""), None);
        assert_eq!(parse_active_engine_version("."), None);
        assert_eq!(
            parse_active_engine_version(r#"{"version": "../evil"}"#),
            None
        );
        assert_eq!(parse_active_engine_version("0.2.3/nested"), None);
    }

    #[test]
    fn velopack_engine_dir_in_root_matches_standard_and_macos_frameworks_layouts() {
        let tmp =
            std::env::temp_dir().join(format!("gdk-api-velopack-root-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let frameworks = tmp.join("Contents").join("Frameworks");
        std::fs::create_dir_all(&frameworks).unwrap();
        let lib = library_filename();
        std::fs::write(frameworks.join(lib), b"stub").unwrap();
        assert_eq!(
            velopack_engine_dir_in_root(&tmp, lib).as_deref(),
            Some(frameworks.as_path())
        );

        let current = tmp.join("current");
        std::fs::create_dir_all(&current).unwrap();
        std::fs::write(current.join(lib), b"stub").unwrap();
        assert_eq!(
            velopack_engine_dir_in_root(&tmp, lib).as_deref(),
            Some(current.as_path())
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn candidate_paths_includes_versioned_engine_before_exe_and_data_dir_root() {
        let tmp = std::env::temp_dir().join(format!("gdk-api-loader-test-{}", std::process::id()));
        let engines = tmp.join("engines");
        let ver_dir = engines.join("0.2.9");
        std::fs::create_dir_all(&ver_dir).unwrap();
        std::fs::write(engines.join("active.json"), r#"{"version":"0.2.9"}"#).unwrap();

        // SAFETY: isolated test process for loader env lookup.
        unsafe {
            std::env::remove_var("GDK_BACKEND_PATH");
            std::env::remove_var("GDK_BACKEND_DIR");
            std::env::remove_var("GDK_ENGINE_VERSION");
            std::env::set_var("GDK_DATA_DIR", &tmp);
        }

        let paths = candidate_paths();
        let expected_versioned = ver_dir.join(library_filename());
        let expected_data_dir = tmp.join(library_filename());

        let pos_versioned = paths.iter().position(|p| p == &expected_versioned);
        let pos_data_dir = paths.iter().position(|p| p == &expected_data_dir);
        assert!(
            pos_versioned.is_some(),
            "expected versioned path in {paths:?}"
        );
        assert!(
            pos_data_dir.is_some(),
            "expected data-dir root path in {paths:?}"
        );
        assert!(pos_versioned.unwrap() < pos_data_dir.unwrap());
        assert_eq!(active_engine_dir().as_deref(), Some(ver_dir.as_path()));

        unsafe {
            std::env::remove_var("GDK_DATA_DIR");
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
