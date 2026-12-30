//! Plugin manifest, lifecycle events, native plugin trait, and FFI export macros.

pub use gdk_api::contracts::plugin::{
    AnalysisViewDefinition, McpCategoryDefinition, McpToolCliDefinition, McpToolDefinition,
    MenuItemDefinition, PluginCliDefinition, PluginTabDefinition,
};

use crate::analysis_output::{
    AnalysisOutputDescriptor, AnalysisOutputRequest, AnalysisOutputResponse,
};
use crate::contributions::{
    ContributionDescriptor, PluginCommandContribution, PluginSettingDescriptor,
};
use crate::lifecycle::{InstanceIdentity, RangeRequest, UiEvent, UiSchemaRange};
use crate::widgets::{Action, Context, Output};
use gdk_api::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum PluginKind {
    #[default]
    Plugin,
    Theme,
    Agent,
}

impl PluginKind {
    fn is_plugin(&self) -> bool { *self == Self::Plugin }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PluginRelease {
    pub version: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub changelog: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DissectorView {
    /// Widget ID in the plugin output.
    pub id: String,
    pub label: String,
    /// Restrict the view to CLI assemblies unless the user enables the override.
    #[serde(default)]
    pub managed_only: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Manifest {
    pub api_version: u32,
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "PluginKind::is_plugin")]
    pub kind: PluginKind,
    #[serde(default)]
    pub runtime: Runtime,
    #[serde(default)]
    pub entry: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub palette: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub style: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skills: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_servers: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suggested_prompts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keywords: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub homepage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub publisher: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub organization: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub changelog: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub releases: Vec<PluginRelease>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logo: Option<String>,
    #[serde(default)]
    pub capabilities: Vec<gdk_api::Capability>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub views: Vec<AnalysisViewDefinition>,
    /// Center-pane modes, separate from sidebar views.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dissector_views: Vec<DissectorView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tab: Option<PluginTabDefinition>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tabs: Vec<PluginTabDefinition>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub menu_items: Vec<MenuItemDefinition>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub widgets: Vec<crate::widgets::Widget>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mcp_tools: Vec<McpToolDefinition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_category: Option<McpCategoryDefinition>,
    /// Optional CLI namespace overrides for `gdk p <plugin> <method>` projection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cli: Option<PluginCliDefinition>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub symbol_servers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub debugger_engine: Option<gdk_api::debugger::DebuggerEngineProvider>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub architectures: Vec<crate::arch::ArchitectureManifest>,
    /// Negotiated desktop plugin UI schema version range (defaults to v1..=v2 if omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ui_schema: Option<UiSchemaRange>,
    /// Addressable workspace extension point contributions (views, tools, columns, actions, etc.).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub contributions: Vec<ContributionDescriptor>,
    /// Typed plugin settings rendered natively in Settings with search, validation, and inheritance.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub settings_schema: Vec<PluginSettingDescriptor>,
    /// Commands registered into the unified command palette, menus, and keybind system.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub commands: Vec<PluginCommandContribution>,
    /// First-class pseudocode languages, IL variants, and custom analysis output presentations.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub analysis_outputs: Vec<AnalysisOutputDescriptor>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum Runtime {
    Luau,
    Native,
    #[default]
    Declarative,
}

/// External MCP server configuration declared by an AI agent plugin (`mcp_config.json`).
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct AgentMcpServerConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub env: std::collections::BTreeMap<String, String>,
}

/// Container format for `mcp_config.json` referenced by `Manifest::mcp_servers`.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct AgentMcpConfigFile {
    #[serde(default)]
    pub mcp_servers: std::collections::BTreeMap<String, AgentMcpServerConfig>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum Event {
    Load,
    Render,
    Action,
    McpCall,
    ArchCall,
    Unload,
    Create,
    Activate,
    Move,
    Hide,
    Restore,
    Refresh,
    Suspend,
    Cancel,
    Dispose,
    SettingsChanged,
    SelectionChanged,
    AnalysisOutput,
    DataRange,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct McpCallRequest {
    pub name: String,
    #[serde(default)]
    pub arguments: Value,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Invocation {
    pub event: Event,
    pub context: Context,
    pub state: Value,
    pub action: Option<Action>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_call: Option<McpCallRequest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch_call: Option<crate::arch::ArchCallRequest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<InstanceIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ui_event: Option<UiEvent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub analysis_request: Option<AnalysisOutputRequest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub range_request: Option<RangeRequest>,
}

/// High-level trait for native GDK plugins exported via [`crate::export_plugin!`].
///
/// Durable state is passed in and returned via [`Output::state`].
pub trait NativePlugin: Default {
    /// Called once when the plugin is loaded. Return updated initial state.
    fn on_load(&mut self, _ctx: &Context, state: Value) -> Result<Value> {
        Ok(state)
    }

    /// Build the declarative UI tree for the plugin's tab or widgets.
    fn render(&mut self, ctx: &Context, state: &Value) -> Result<Output>;

    /// Handle a button click, menubar action, or form submission.
    fn on_action(&mut self, action: &Action, state: &mut Value) -> Result<Output> {
        self.render(&action.context, state)
    }

    /// Handle an optional MCP tool invocation declared in `plugin.json`.
    fn on_mcp_call(&mut self, _call: &McpCallRequest, _state: &mut Value) -> Result<Value> {
        Err(Error::Unsupported)
    }

    /// Disassemble bytes at a virtual address for a registered plugin architecture.
    fn on_disassemble(
        &mut self,
        _request: &crate::arch::DisasmRequest,
    ) -> Result<crate::arch::DisasmResponse> {
        Err(Error::Unsupported)
    }

    /// Assemble instruction source text at a virtual address for a registered plugin architecture.
    fn on_assemble(
        &mut self,
        _request: &crate::arch::AsmRequest,
    ) -> Result<crate::arch::AsmResponse> {
        Err(Error::Unsupported)
    }

    /// Lift machine code into GDK Low IL for a registered plugin architecture.
    fn on_lift(
        &mut self,
        _request: &crate::arch::LiftRequest,
    ) -> Result<crate::arch::LiftResponse> {
        Err(Error::Unsupported)
    }

    /// Dispatch a custom architecture engine request (defaults to `on_disassemble` / `on_assemble` / `on_lift`).
    fn on_arch_call(
        &mut self,
        request: &crate::arch::ArchCallRequest,
    ) -> Result<crate::arch::ArchCallResponse> {
        match request {
            crate::arch::ArchCallRequest::Disassemble(req) => self
                .on_disassemble(req)
                .map(crate::arch::ArchCallResponse::Disassemble),
            crate::arch::ArchCallRequest::Assemble(req) => self
                .on_assemble(req)
                .map(crate::arch::ArchCallResponse::Assemble),
            crate::arch::ArchCallRequest::Lift(req) => {
                self.on_lift(req).map(crate::arch::ArchCallResponse::Lift)
            }
        }
    }

    /// Called before the plugin is unloaded.
    fn on_unload(&mut self, _ctx: &Context, _state: &Value) -> Result<()> {
        Ok(())
    }

    /// Handle per-instance lifecycle transitions (`Create`, `Activate`, `Move`, `Hide`,
    /// `Restore`, `Refresh`, `Suspend`, `Cancel`, `Dispose`).
    fn on_lifecycle(
        &mut self,
        event: Event,
        ctx: &Context,
        state: &mut Value,
    ) -> Result<Output> {
        match event {
            Event::Create | Event::Activate | Event::Restore | Event::Refresh => {
                self.render(ctx, state)
            }
            Event::Move | Event::Hide | Event::Suspend | Event::Cancel | Event::Dispose => {
                Ok(Output::empty(state.clone()))
            }
            _ => self.render(ctx, state),
        }
    }

    /// Handle a strongly typed [`UiEvent`] addressed to a specific instance.
    fn on_ui_event(
        &mut self,
        _event: &UiEvent,
        ctx: &Context,
        state: &mut Value,
    ) -> Result<Output> {
        self.render(ctx, state)
    }

    /// Produce mapped pseudocode, IL, or custom presentation output for a dissector pane.
    fn on_analysis_output(
        &mut self,
        request: &AnalysisOutputRequest,
        _ctx: &Context,
        _state: &Value,
    ) -> Result<AnalysisOutputResponse> {
        Ok(AnalysisOutputResponse::unavailable(
            request,
            "analysis output not implemented by plugin",
        ))
    }

    /// Serve a visible range request for a virtualized table or listing.
    fn on_data_range(
        &mut self,
        _request: &RangeRequest,
        ctx: &Context,
        state: &mut Value,
    ) -> Result<Output> {
        self.render(ctx, state)
    }
}

/// Export a low-level native plugin callback: `fn(Invocation) -> Result<Output>`.
///
/// For most plugins, prefer implementing [`NativePlugin`] and calling [`crate::export_plugin!`].
#[macro_export]
macro_rules! export_native_plugin {
    ($callback:path) => {
        #[unsafe(no_mangle)]
        pub extern "C" fn gdk_plugin_abi_version() -> u32 {
            $crate::API_VERSION
        }

        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn gdk_plugin_set_license_v1(license: $crate::ffi::Bytes) -> u32 {
            unsafe { $crate::ffi::set_host_license(license) }
        }

        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn gdk_plugin_init_host_v1(
            host: *const $crate::ffi::PluginHostVTable,
        ) -> u32 {
            unsafe { $crate::host::install_host_vtable(host) }
        }

        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn gdk_plugin_call_v1(
            input: *const u8,
            length: usize,
            output: *mut u8,
            capacity: usize,
            output_length: *mut usize,
        ) -> i32 {
            unsafe {
                $crate::manifest::invoke_native(
                    input,
                    length,
                    output,
                    capacity,
                    output_length,
                    $callback,
                )
            }
        }
    };
}

/// Export a [`NativePlugin`] for a native `cdylib` plugin target.
#[macro_export]
macro_rules! export_plugin {
    ($plugin:ty) => {
        #[unsafe(no_mangle)]
        pub extern "C" fn gdk_plugin_abi_version() -> u32 {
            $crate::API_VERSION
        }

        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn gdk_plugin_set_license_v1(license: $crate::ffi::Bytes) -> u32 {
            unsafe { $crate::ffi::set_host_license(license) }
        }

        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn gdk_plugin_init_host_v1(
            host: *const $crate::ffi::PluginHostVTable,
        ) -> u32 {
            unsafe { $crate::host::install_host_vtable(host) }
        }

        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn gdk_plugin_call_v1(
            input: *const u8,
            length: usize,
            output: *mut u8,
            capacity: usize,
            output_length: *mut usize,
        ) -> i32 {
            unsafe {
                $crate::manifest::invoke_native(
                    input,
                    length,
                    output,
                    capacity,
                    output_length,
                    $crate::manifest::dispatch_native_plugin::<$plugin>,
                )
            }
        }
    };
}

/// Dispatch an [`Invocation`] into a [`NativePlugin`] implementation.
#[doc(hidden)]
pub fn dispatch_native_plugin<P: NativePlugin>(mut input: Invocation) -> Result<Output> {
    let mut plugin = P::default();
    match input.event {
        Event::Load => {
            let state = plugin.on_load(&input.context, input.state)?;
            plugin.render(&input.context, &state)
        }
        Event::Render => plugin.render(&input.context, &input.state),
        Event::Action => {
            let action = input.action.as_ref().ok_or(Error::InvalidRequest)?;
            plugin.on_action(action, &mut input.state)
        }
        Event::McpCall => {
            let call = input.mcp_call.as_ref().ok_or(Error::InvalidRequest)?;
            let result = plugin.on_mcp_call(call, &mut input.state)?;
            Ok(Output::empty(input.state).with_mcp_result(result))
        }
        Event::ArchCall => {
            let call = input.arch_call.as_ref().ok_or(Error::InvalidRequest)?;
            let result = plugin.on_arch_call(call)?;
            Ok(Output::empty(input.state).with_arch_result(result))
        }
        Event::Unload => {
            plugin.on_unload(&input.context, &input.state)?;
            Ok(Output::empty(input.state))
        }
        Event::Create
        | Event::Activate
        | Event::Move
        | Event::Hide
        | Event::Restore
        | Event::Refresh
        | Event::Suspend
        | Event::Cancel
        | Event::Dispose => plugin.on_lifecycle(input.event, &input.context, &mut input.state),
        Event::SettingsChanged | Event::SelectionChanged => {
            if let Some(ev) = input.ui_event.as_ref() {
                plugin.on_ui_event(ev, &input.context, &mut input.state)
            } else {
                plugin.render(&input.context, &input.state)
            }
        }
        Event::AnalysisOutput => {
            let req = input
                .analysis_request
                .as_ref()
                .ok_or(Error::InvalidRequest)?;
            let resp = plugin.on_analysis_output(req, &input.context, &input.state)?;
            let mut out = Output::empty(input.state).with_analysis_output(resp);
            out.revision = Some(req.revision);
            out.request_id = Some(req.request_id.clone());
            Ok(out)
        }
        Event::DataRange => {
            let req = input.range_request.as_ref().ok_or(Error::InvalidRequest)?;
            plugin.on_data_range(req, &input.context, &mut input.state)
        }
    }
}

/// Implementation for [`crate::export_native_plugin`] and [`crate::export_plugin!`].
///
/// # Safety
/// The host must provide valid, nonoverlapping input/output buffers and a writable
/// output length. No pointer is retained after the callback returns.
#[doc(hidden)]
pub unsafe fn invoke_native(
    input: *const u8,
    length: usize,
    output: *mut u8,
    capacity: usize,
    output_length: *mut usize,
    callback: fn(Invocation) -> Result<Output>,
) -> i32 {
    if output_length.is_null() {
        return 1;
    }
    unsafe {
        *output_length = 0;
    }
    if input.is_null()
        || output.is_null()
        || length > gdk_api::MAX_MESSAGE_BYTES
        || capacity > gdk_api::MAX_MESSAGE_BYTES
    {
        return 1;
    }
    let result = std::panic::catch_unwind(|| {
        let input = unsafe { std::slice::from_raw_parts(input, length) };
        let invocation = serde_json::from_slice(input).map_err(|_| Error::InvalidRequest)?;
        callback(invocation)
    });
    let result = result.unwrap_or(Err(Error::BackendUnavailable));
    let (status, bytes) = match result {
        Ok(output) => match serde_json::to_vec(&output) {
            Ok(bytes) => (0, bytes),
            Err(_) => return 1,
        },
        Err(error) => (1, error.to_string().into_bytes()),
    };
    if bytes.len() > capacity {
        return 1;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), output, bytes.len());
        *output_length = bytes.len();
    }
    status
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok_callback(_inv: Invocation) -> Result<Output> {
        Ok(Output::empty(serde_json::json!({"ok": true})))
    }

    fn panic_callback(_inv: Invocation) -> Result<Output> {
        panic!("boom");
    }

    #[test]
    fn invoke_native_c_abi_safety_guards() {
        let mut out_buf = [0u8; 256];
        let mut out_len = 99usize;
        let valid_inv = serde_json::to_vec(&Invocation {
            event: Event::Render,
            context: Context::default(),
            state: Value::Null,
            action: None,
            mcp_call: None,
            arch_call: None,
            analysis_request: None,
            range_request: None,
            identity: None,
            ui_event: None,
        })
        .unwrap();

        // Null output_length pointer
        assert_eq!(
            unsafe {
                invoke_native(
                    valid_inv.as_ptr(),
                    valid_inv.len(),
                    out_buf.as_mut_ptr(),
                    out_buf.len(),
                    std::ptr::null_mut(),
                    ok_callback,
                )
            },
            1
        );

        // Null input pointer resets out_len to 0
        assert_eq!(
            unsafe {
                invoke_native(
                    std::ptr::null(),
                    valid_inv.len(),
                    out_buf.as_mut_ptr(),
                    out_buf.len(),
                    &mut out_len,
                    ok_callback,
                )
            },
            1
        );
        assert_eq!(out_len, 0);

        // Oversized input length rejected
        assert_eq!(
            unsafe {
                invoke_native(
                    valid_inv.as_ptr(),
                    gdk_api::MAX_MESSAGE_BYTES + 1,
                    out_buf.as_mut_ptr(),
                    out_buf.len(),
                    &mut out_len,
                    ok_callback,
                )
            },
            1
        );

        // Output buffer too small rejected cleanly
        let mut tiny = [0u8; 2];
        assert_eq!(
            unsafe {
                invoke_native(
                    valid_inv.as_ptr(),
                    valid_inv.len(),
                    tiny.as_mut_ptr(),
                    tiny.len(),
                    &mut out_len,
                    ok_callback,
                )
            },
            1
        );
        assert_eq!(out_len, 0);

        // Panic inside callback is caught and mapped to error status 1
        assert_eq!(
            unsafe {
                invoke_native(
                    valid_inv.as_ptr(),
                    valid_inv.len(),
                    out_buf.as_mut_ptr(),
                    out_buf.len(),
                    &mut out_len,
                    panic_callback,
                )
            },
            1
        );
        assert!(out_len > 0);

        // Happy-path roundtrip returns status 0 with valid JSON Output
        assert_eq!(
            unsafe {
                invoke_native(
                    valid_inv.as_ptr(),
                    valid_inv.len(),
                    out_buf.as_mut_ptr(),
                    out_buf.len(),
                    &mut out_len,
                    ok_callback,
                )
            },
            0
        );
        let parsed: Output = serde_json::from_slice(&out_buf[..out_len]).unwrap();
        assert_eq!(parsed.state, serde_json::json!({"ok": true}));
    }
}
