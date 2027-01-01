//! Safe Rust bindings for the backend-hosted GDK agent runtime,
//! multi-agent binary swarm orchestrator, preferences, and real-time event streaming.
//!
//! All agent execution, hibernation/checkpoint persistence, LLM transport, RAP tool
//! dispatch, swarm partitioning, and conflict resolution live exclusively inside
//! `gdk_backend.dll`. Desktop and CLI frontends drive the entire lifecycle through
//! [`AgentRuntime`] and [`SwarmRunHandle`] without depending on internal backend crates.

use std::ptr::NonNull;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::image::check;
use crate::loader::BackendVTable;
use crate::mcp::{McpServer, McpWorkspaceAnnotations};
use crate::{Error, Image, Result, ffi};

/// Startup configuration for [`AgentRuntime`].
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct AgentRuntimeConfig {
    /// Directory where durable SQLite agent state (`agent-runtime.db`) and preferences are stored.
    /// Omit for an ephemeral in-memory store.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_dir: Option<String>,
    /// Default model ID (defaults to `"flint"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model_id: Option<String>,
    /// Optional system prompt override.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub system_prompt: Option<String>,
    /// Optional test-only in-process echo model mode for offline ABI contract tests.
    #[serde(default)]
    pub test_echo_model: bool,
}

/// Persisted agent preferences managed by the GDK agent runtime inside `gdk_backend`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct AgentPreferences {
    pub operator_model: String,
    pub agent_model: String,
    pub system_prompt: String,
    pub allowed_tools: Vec<String>,
    pub disabled_categories: Vec<String>,
    pub disabled_tools: Vec<String>,
}

impl Default for AgentPreferences {
    fn default() -> Self {
        Self {
            operator_model: "flint".into(),
            agent_model: "flint".into(),
            system_prompt: String::new(),
            allowed_tools: Vec::new(),
            disabled_categories: Vec::new(),
            disabled_tools: Vec::new(),
        }
    }
}

/// Partial update applied to [`AgentPreferences`].
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct AgentPreferencesUpdate {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operator_model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub system_prompt: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub all_tools: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_tools: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disabled_categories: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disabled_tools: Option<Vec<String>>,
}

/// Summary of a persisted agent root or child thread.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentThreadSummary {
    pub thread_id: String,
    pub parent_thread_id: Option<String>,
    pub root_thread_id: String,
    pub closed: bool,
    pub stopped: bool,
    pub message_count: usize,
}

/// Options for launching a new root agent thread.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ThreadLaunchOptions {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extra_system_prompt: Option<String>,
    /// Optional per-run permission mode. Omission uses the project's default mode.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub permission_mode: Option<AgentPermissionMode>,
    /// Host-supplied caller attribution and target scope for permission scoping.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<AgentRequestContext>,
}

/// Permission mode governing native agent and swarm writes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AgentPermissionMode {
    /// Stage proposed edits against a base revision for review.
    #[default]
    Review,
    /// Auto-apply reversible annotations; keep other writes in review.
    Trusted,
    /// Allow enabled tools for one run and its delegates, subject to policy and conflicts.
    Turbo,
}

impl AgentPermissionMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Review => "review",
            Self::Trusted => "trusted",
            Self::Turbo => "turbo",
        }
    }
}

/// Caller attribution and project/binary scope attached to an agent run request.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct AgentRequestContext {
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project_key: Option<String>,
}

/// Request to send a user prompt to an existing (or newly created) agent thread.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentPromptRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<String>,
    pub prompt: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extra_system_prompt: Option<String>,
    /// Optional per-run permission mode for the new turn group.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permission_mode: Option<AgentPermissionMode>,
    /// Host-supplied caller attribution and target scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<AgentRequestContext>,
}

/// Immediate acknowledgement returned when a prompt is accepted into an agent thread queue.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentPromptAck {
    pub thread_id: String,
    pub accepted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permission_mode: Option<AgentPermissionMode>,
}

/// Lifecycle control command targeting an agent thread.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ThreadControlAction {
    Pause,
    Resume,
    Cancel,
}

/// Deterministic binary partitioning strategy for launching a swarm run.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "strategy", rename_all = "camelCase")]
pub enum SwarmPartitionStrategy {
    #[default]
    CallGraphClusters,
    FunctionRanges,
    Sections,
    ImportsStrings,
    UserScoped {
        #[serde(default)]
        function_addresses: Vec<u64>,
        #[serde(default)]
        data_addresses: Vec<u64>,
        #[serde(default)]
        target_ids: Vec<String>,
    },
}

/// Policy governing whether conflict-free swarm edits auto-apply or stage for analyst review.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SwarmApplyPolicy {
    #[default]
    StageForReview,
    AutoApply,
}

/// Concurrency, turn, and token budget for a swarm run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SwarmBudget {
    pub max_workers: usize,
    pub max_jobs: usize,
    pub max_worker_turns: u32,
    pub max_total_turns: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_total_tokens: Option<u64>,
}

impl Default for SwarmBudget {
    fn default() -> Self {
        Self {
            max_workers: 4,
            max_jobs: 16,
            max_worker_turns: 8,
            max_total_turns: 64,
            max_total_tokens: None,
        }
    }
}

/// Request to launch a post-analysis multi-agent swarm run on the active workspace binary.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SwarmLaunchRequest {
    pub goal: String,
    #[serde(default)]
    pub strategy: SwarmPartitionStrategy,
    #[serde(default)]
    pub apply_policy: SwarmApplyPolicy,
    #[serde(default)]
    pub budget: SwarmBudget,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_by: Option<String>,
    /// When `true`, partitions the binary and creates the swarm run without starting workers.
    #[serde(default)]
    pub plan_only: bool,
    /// Optional permission mode for this swarm run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permission_mode: Option<AgentPermissionMode>,
    /// Host-supplied caller attribution and target scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<AgentRequestContext>,
}

/// Decision applied to staged proposed edits of a swarm job or run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "camelCase")]
pub enum ProposedEditDecision {
    Approve,
    Reject { reason: String },
}

/// Resolution choice for a detected swarm conflict.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SwarmConflictResolution {
    KeepExisting,
    AcceptIncoming,
    RebaseAndRetry,
}

/// Real-time backend-to-UI event emitted by [`AgentRuntime`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum AgentEvent {
    /// Thread lifecycle transition (started, active, hibernated, paused, resumed, cancelled, completed, failed).
    ThreadStatus {
        #[serde(rename = "threadId")]
        thread_id: String,
        status: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
    },
    /// Streaming assistant text or reasoning delta.
    AssistantDelta {
        #[serde(rename = "threadId")]
        thread_id: String,
        text: String,
        #[serde(default)]
        thinking: bool,
    },
    /// Completion round finished with optional provider token usage.
    CompletionFinished {
        #[serde(rename = "threadId")]
        thread_id: String,
        #[serde(rename = "inputTokens")]
        input_tokens: u64,
        #[serde(rename = "outputTokens")]
        output_tokens: u64,
    },
    /// Unified MCP / RAP tool execution trace (`started`, `finished`, `denied`).
    ToolTrace {
        #[serde(default, rename = "threadId", skip_serializing_if = "Option::is_none")]
        thread_id: Option<String>,
        #[serde(default, rename = "callId", skip_serializing_if = "Option::is_none")]
        call_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        output: Option<String>,
        kind: String,
        tool: String,
        source: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ok: Option<bool>,
        #[serde(default, rename = "elapsedMs", skip_serializing_if = "Option::is_none")]
        elapsed_ms: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        arguments: Option<Value>,
    },
    /// Snapshot update for an agent or swarm job.
    JobUpdated { job: Value },
    /// Snapshot update for a swarm run.
    SwarmUpdated { run: Value },
    /// Deterministic conflict detected between workers or between a human analyst and a worker.
    SwarmConflict { conflict: Value },
    /// Ordered `databaseUpdated` annotation patch committed with full provenance.
    DatabaseUpdated { patch: Value },
    /// Shared review, permission grant, proposal, or change-history state changed.
    ReviewChanged {
        #[serde(default)]
        reason: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        batch: Option<Value>,
    },
    /// Diagnostic or informational notice.
    Info {
        #[serde(default, rename = "threadId", skip_serializing_if = "Option::is_none")]
        thread_id: Option<String>,
        text: String,
    },
}

/// Sequenced envelope returned by [`AgentRuntime::poll_events`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentEventEnvelope {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub event: AgentEvent,
}

/// Batch of sequenced events returned by [`AgentRuntime::poll_events`].
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentEventBatch {
    pub events: Vec<AgentEventEnvelope>,
    pub next_seq: u64,
}

/// Error returned by a review or permission policy call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentReviewError {
    pub code: String,
    pub message: String,
}

impl std::fmt::Display for AgentReviewError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for AgentReviewError {}

struct AgentRuntimeInner {
    vtable: &'static BackendVTable,
    handle: NonNull<ffi::GdkAgentRuntime>,
}

// SAFETY: `GdkAgentRuntime` in `gdk_backend` is internally synchronized.
unsafe impl Send for AgentRuntimeInner {}
unsafe impl Sync for AgentRuntimeInner {}

impl Drop for AgentRuntimeInner {
    fn drop(&mut self) {
        if let Some(free_fn) = self.vtable.agent_runtime_free {
            unsafe { free_fn(self.handle.as_ptr()) };
        }
    }
}

/// Safe, thread-safe Rust handle to the backend-hosted GDK agent runtime
/// and multi-agent swarm orchestrator.
#[derive(Clone)]
pub struct AgentRuntime {
    inner: Arc<AgentRuntimeInner>,
}

impl AgentRuntime {
    pub(crate) fn new(vtable: &'static BackendVTable, config: AgentRuntimeConfig) -> Result<Self> {
        let new_fn = vtable.agent_runtime_new.ok_or(Error::Unsupported)?;
        let json = serde_json::to_vec(&config).map_err(|_| Error::InvalidRequest)?;
        let mut raw = std::ptr::null_mut();
        check(unsafe { new_fn(ffi::Bytes::new(&json), &mut raw) })?;
        let handle = NonNull::new(raw).ok_or(Error::BackendUnavailable)?;
        Ok(Self {
            inner: Arc::new(AgentRuntimeInner { vtable, handle }),
        })
    }

    fn vtable(&self) -> &'static BackendVTable {
        self.inner.vtable
    }

    fn ptr(&self) -> *mut ffi::GdkAgentRuntime {
        self.inner.handle.as_ptr()
    }

    /// Share an [`McpServer`]'s tool router, plugin tools, permissions, and `ToolEvent`
    /// telemetry with this agent runtime.
    pub fn attach_mcp_server(&self, server: &McpServer) -> Result<()> {
        let attach_fn = self
            .vtable()
            .agent_attach_mcp_server
            .ok_or(Error::Unsupported)?;
        check(unsafe { attach_fn(self.ptr(), server.raw_handle()) })
    }

    /// Push the active analyzed [`Image`] and workspace annotations into the agent runtime
    /// so agents and swarms operate on the loaded binary.
    pub fn set_workspace(
        &self,
        image: Option<&Image>,
        annotations: &McpWorkspaceAnnotations,
    ) -> Result<()> {
        let set_fn = self
            .vtable()
            .agent_set_workspace
            .ok_or(Error::Unsupported)?;
        let ann_json = serde_json::to_vec(annotations).map_err(|_| Error::InvalidRequest)?;
        let img_ptr = image.map_or(std::ptr::null(), Image::raw_handle);
        check(unsafe { set_fn(self.ptr(), img_ptr, ffi::Bytes::new(&ann_json)) })
    }

    /// Read current [`AgentPreferences`] from the backend.
    pub fn preferences(&self) -> Result<AgentPreferences> {
        let get_fn = self
            .vtable()
            .agent_get_preferences
            .ok_or(Error::Unsupported)?;
        let mut buf = std::ptr::null_mut();
        check(unsafe { get_fn(self.ptr(), &mut buf) })?;
        let bytes = take_buffer(self.vtable(), buf)?;
        serde_json::from_slice(&bytes).map_err(|_| Error::BackendUnavailable)
    }

    /// Apply a partial [`AgentPreferencesUpdate`] and return the updated [`AgentPreferences`].
    pub fn update_preferences(&self, update: &AgentPreferencesUpdate) -> Result<AgentPreferences> {
        let update_fn = self
            .vtable()
            .agent_update_preferences
            .ok_or(Error::Unsupported)?;
        let json = serde_json::to_vec(update).map_err(|_| Error::InvalidRequest)?;
        let mut buf = std::ptr::null_mut();
        check(unsafe { update_fn(self.ptr(), ffi::Bytes::new(&json), &mut buf) })?;
        let bytes = take_buffer(self.vtable(), buf)?;
        serde_json::from_slice(&bytes).map_err(|_| Error::BackendUnavailable)
    }

    /// List all persisted agent root and child threads.
    pub fn list_threads(&self) -> Result<Vec<AgentThreadSummary>> {
        let list_fn = self.vtable().agent_list_threads.ok_or(Error::Unsupported)?;
        let mut buf = std::ptr::null_mut();
        check(unsafe { list_fn(self.ptr(), &mut buf) })?;
        let bytes = take_buffer(self.vtable(), buf)?;
        serde_json::from_slice(&bytes).map_err(|_| Error::BackendUnavailable)
    }

    /// List all active and recent agent/swarm jobs.
    pub fn list_jobs(&self) -> Result<Vec<Value>> {
        let list_fn = self.vtable().agent_list_jobs.ok_or(Error::Unsupported)?;
        let mut buf = std::ptr::null_mut();
        check(unsafe { list_fn(self.ptr(), &mut buf) })?;
        let bytes = take_buffer(self.vtable(), buf)?;
        serde_json::from_slice(&bytes).map_err(|_| Error::BackendUnavailable)
    }

    /// Launch a new root agent thread and return its `thread_id`.
    pub fn launch_thread(&self, options: &ThreadLaunchOptions) -> Result<String> {
        let launch_fn = self
            .vtable()
            .agent_launch_thread
            .ok_or(Error::Unsupported)?;
        let json = serde_json::to_vec(options).map_err(|_| Error::InvalidRequest)?;
        let mut buf = std::ptr::null_mut();
        check(unsafe { launch_fn(self.ptr(), ffi::Bytes::new(&json), &mut buf) })?;
        let bytes = take_buffer(self.vtable(), buf)?;
        let val: Value = serde_json::from_slice(&bytes).map_err(|_| Error::BackendUnavailable)?;
        val["threadId"]
            .as_str()
            .map(str::to_owned)
            .ok_or(Error::BackendUnavailable)
    }

    /// Send a user prompt into an existing or newly created agent thread.
    pub fn send_prompt(&self, request: &AgentPromptRequest) -> Result<AgentPromptAck> {
        let send_fn = self.vtable().agent_send_prompt.ok_or(Error::Unsupported)?;
        let json = serde_json::to_vec(request).map_err(|_| Error::InvalidRequest)?;
        let mut buf = std::ptr::null_mut();
        check(unsafe { send_fn(self.ptr(), ffi::Bytes::new(&json), &mut buf) })?;
        let bytes = take_buffer(self.vtable(), buf)?;
        serde_json::from_slice(&bytes).map_err(|_| Error::BackendUnavailable)
    }

    /// Execute a typed review, permission, proposal-decision, or change-revert call
    /// in the backend-owned agent runtime. Policy errors preserve their message.
    pub fn review_call(
        &self,
        method: &str,
        args: Value,
    ) -> std::result::Result<Value, AgentReviewError> {
        let call_fn = self
            .vtable()
            .agent_review_call
            .ok_or_else(|| AgentReviewError {
                code: "unsupported".into(),
                message: "agent review interface is unsupported by this backend".into(),
            })?;
        let json = serde_json::to_vec(&args).map_err(|_| AgentReviewError {
            code: "invalid_usage".into(),
            message: "review arguments are not serializable".into(),
        })?;
        let mut buf = std::ptr::null_mut();
        let status = unsafe {
            call_fn(
                self.ptr(),
                ffi::Bytes::new(method.as_bytes()),
                ffi::Bytes::new(&json),
                &mut buf,
            )
        };
        if status != crate::ffi::OK {
            if !buf.is_null() {
                unsafe { (self.vtable().buffer_free)(buf) };
            }
            return Err(AgentReviewError {
                code: "backend_error".into(),
                message: format!("agent review call failed with status {status}"),
            });
        }
        let bytes = take_buffer(self.vtable(), buf).map_err(|e| AgentReviewError {
            code: "backend_error".into(),
            message: format!("failed to read agent review response: {e}"),
        })?;
        let value: Value = serde_json::from_slice(&bytes).map_err(|_| AgentReviewError {
            code: "backend_error".into(),
            message: "invalid agent review response JSON".into(),
        })?;
        if value.get("ok").and_then(Value::as_bool) == Some(false) {
            return Err(AgentReviewError {
                code: value
                    .get("code")
                    .and_then(Value::as_str)
                    .unwrap_or("invalid_usage")
                    .to_owned(),
                message: value
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("agent review call failed")
                    .to_owned(),
            });
        }
        Ok(value.get("result").cloned().unwrap_or(Value::Null))
    }

    /// Pause, resume, or cancel an agent thread.
    pub fn control_thread(&self, thread_id: &str, action: ThreadControlAction) -> Result<()> {
        let ctrl_fn = self
            .vtable()
            .agent_thread_control
            .ok_or(Error::Unsupported)?;
        let payload = serde_json::to_vec(&json!({
            "threadId": thread_id,
            "action": action,
        }))
        .map_err(|_| Error::InvalidRequest)?;
        check(unsafe { ctrl_fn(self.ptr(), ffi::Bytes::new(&payload)) })
    }

    /// Poll sequenced real-time backend-to-UI events emitted strictly after `after_seq`.
    pub fn poll_events(&self, after_seq: u64, limit: u32) -> Result<AgentEventBatch> {
        let poll_fn = self.vtable().agent_poll_events.ok_or(Error::Unsupported)?;
        let mut buf = std::ptr::null_mut();
        check(unsafe { poll_fn(self.ptr(), after_seq, limit, &mut buf) })?;
        let bytes = take_buffer(self.vtable(), buf)?;
        serde_json::from_slice(&bytes).map_err(|_| Error::BackendUnavailable)
    }

    /// Launch a post-analysis multi-agent swarm run and return a [`SwarmRunHandle`].
    pub fn launch_swarm(&self, request: &SwarmLaunchRequest) -> Result<SwarmRunHandle> {
        let launch_fn = self.vtable().swarm_launch.ok_or(Error::Unsupported)?;
        let json = serde_json::to_vec(request).map_err(|_| Error::InvalidRequest)?;
        let mut buf = std::ptr::null_mut();
        check(unsafe { launch_fn(self.ptr(), ffi::Bytes::new(&json), &mut buf) })?;
        let bytes = take_buffer(self.vtable(), buf)?;
        let run: Value = serde_json::from_slice(&bytes).map_err(|_| Error::BackendUnavailable)?;
        let swarm_id = run["id"]
            .as_str()
            .map(str::to_owned)
            .ok_or(Error::BackendUnavailable)?;
        Ok(SwarmRunHandle {
            runtime: self.clone(),
            swarm_id,
            initial_snapshot: run,
        })
    }

    /// List all swarm runs known to this runtime.
    pub fn list_swarms(&self) -> Result<Vec<Value>> {
        let list_fn = self.vtable().swarm_list_runs.ok_or(Error::Unsupported)?;
        let mut buf = std::ptr::null_mut();
        check(unsafe { list_fn(self.ptr(), &mut buf) })?;
        let bytes = take_buffer(self.vtable(), buf)?;
        serde_json::from_slice(&bytes).map_err(|_| Error::BackendUnavailable)
    }

    /// Fetch the latest snapshot for a swarm run by ID.
    pub fn get_swarm(&self, swarm_id: &str) -> Result<Value> {
        let get_fn = self.vtable().swarm_get_run.ok_or(Error::Unsupported)?;
        let mut buf = std::ptr::null_mut();
        check(unsafe { get_fn(self.ptr(), ffi::Bytes::new(swarm_id.as_bytes()), &mut buf) })?;
        let bytes = take_buffer(self.vtable(), buf)?;
        serde_json::from_slice(&bytes).map_err(|_| Error::BackendUnavailable)
    }

    /// Cancel an active or pending swarm run.
    pub fn cancel_swarm(&self, swarm_id: &str) -> Result<Value> {
        let cancel_fn = self.vtable().swarm_cancel.ok_or(Error::Unsupported)?;
        let mut buf = std::ptr::null_mut();
        check(unsafe { cancel_fn(self.ptr(), ffi::Bytes::new(swarm_id.as_bytes()), &mut buf) })?;
        let bytes = take_buffer(self.vtable(), buf)?;
        serde_json::from_slice(&bytes).map_err(|_| Error::BackendUnavailable)
    }

    /// List all recorded swarm conflicts.
    pub fn list_conflicts(&self) -> Result<Vec<Value>> {
        let list_fn = self
            .vtable()
            .swarm_list_conflicts
            .ok_or(Error::Unsupported)?;
        let mut buf = std::ptr::null_mut();
        check(unsafe { list_fn(self.ptr(), &mut buf) })?;
        let bytes = take_buffer(self.vtable(), buf)?;
        serde_json::from_slice(&bytes).map_err(|_| Error::BackendUnavailable)
    }

    /// Resolve a detected swarm conflict.
    pub fn resolve_conflict(
        &self,
        conflict_id: &str,
        resolution: SwarmConflictResolution,
    ) -> Result<Value> {
        let resolve_fn = self
            .vtable()
            .swarm_resolve_conflict
            .ok_or(Error::Unsupported)?;
        let payload = serde_json::to_vec(&json!({
            "conflictId": conflict_id,
            "resolution": resolution,
        }))
        .map_err(|_| Error::InvalidRequest)?;
        let mut buf = std::ptr::null_mut();
        check(unsafe { resolve_fn(self.ptr(), ffi::Bytes::new(&payload), &mut buf) })?;
        let bytes = take_buffer(self.vtable(), buf)?;
        serde_json::from_slice(&bytes).map_err(|_| Error::BackendUnavailable)
    }

    /// Approve or reject staged proposed edits for a swarm run or specific job.
    pub fn decide_edits(
        &self,
        swarm_id: &str,
        job_id: Option<&str>,
        decision: ProposedEditDecision,
    ) -> Result<Value> {
        let decide_fn = self.vtable().swarm_decide_edits.ok_or(Error::Unsupported)?;
        let payload = serde_json::to_vec(&json!({
            "swarmId": swarm_id,
            "jobId": job_id,
            "decision": decision,
        }))
        .map_err(|_| Error::InvalidRequest)?;
        let mut buf = std::ptr::null_mut();
        check(unsafe { decide_fn(self.ptr(), ffi::Bytes::new(&payload), &mut buf) })?;
        let bytes = take_buffer(self.vtable(), buf)?;
        serde_json::from_slice(&bytes).map_err(|_| Error::BackendUnavailable)
    }

    /// List ordered committed `databaseUpdated` patches for `swarm_id`.
    pub fn list_swarm_patches(&self, swarm_id: &str) -> Result<Vec<Value>> {
        let list_fn = self.vtable().swarm_list_patches.ok_or(Error::Unsupported)?;
        let mut buf = std::ptr::null_mut();
        check(unsafe { list_fn(self.ptr(), ffi::Bytes::new(swarm_id.as_bytes()), &mut buf) })?;
        let bytes = take_buffer(self.vtable(), buf)?;
        serde_json::from_slice(&bytes).map_err(|_| Error::BackendUnavailable)
    }
}

/// Ergonomic handle bound to a specific swarm run on [`AgentRuntime`].
#[derive(Clone)]
pub struct SwarmRunHandle {
    runtime: AgentRuntime,
    swarm_id: String,
    initial_snapshot: Value,
}

impl SwarmRunHandle {
    pub fn swarm_id(&self) -> &str {
        &self.swarm_id
    }

    /// Initial `SwarmRun` snapshot captured when the swarm was launched.
    pub fn initial_snapshot(&self) -> &Value {
        &self.initial_snapshot
    }

    /// Fetch the latest `SwarmRun` snapshot from the backend.
    pub fn refresh(&self) -> Result<Value> {
        self.runtime.get_swarm(&self.swarm_id)
    }

    /// Cancel this swarm run.
    pub fn cancel(&self) -> Result<Value> {
        self.runtime.cancel_swarm(&self.swarm_id)
    }

    /// Approve all staged edits across pending jobs in this swarm run.
    pub fn approve_all(&self) -> Result<Value> {
        self.runtime
            .decide_edits(&self.swarm_id, None, ProposedEditDecision::Approve)
    }

    /// Apply a [`ProposedEditDecision`] to a specific job in this swarm run.
    pub fn decide_job(&self, job_id: &str, decision: ProposedEditDecision) -> Result<Value> {
        self.runtime
            .decide_edits(&self.swarm_id, Some(job_id), decision)
    }

    /// List ordered committed `databaseUpdated` patches for this swarm run.
    pub fn patches(&self) -> Result<Vec<Value>> {
        self.runtime.list_swarm_patches(&self.swarm_id)
    }
}

fn take_buffer(vtable: &BackendVTable, buf: *mut ffi::GdkBuffer) -> Result<Vec<u8>> {
    let ptr = NonNull::new(buf).ok_or(Error::BackendUnavailable)?;
    let data = unsafe { (vtable.buffer_data)(ptr.as_ptr()) };
    let slice = if data.length == 0 || data.data.is_null() {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(data.data, data.length) }
    };
    let owned = slice.to_vec();
    unsafe { (vtable.buffer_free)(ptr.as_ptr()) };
    Ok(owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permission_modes_serialize_lowercase_and_default_to_review() {
        assert_eq!(AgentPermissionMode::default(), AgentPermissionMode::Review);
        for (mode, raw) in [
            (AgentPermissionMode::Review, "\"review\""),
            (AgentPermissionMode::Trusted, "\"trusted\""),
            (AgentPermissionMode::Turbo, "\"turbo\""),
        ] {
            assert_eq!(serde_json::to_string(&mode).unwrap(), raw);
            assert_eq!(
                serde_json::from_str::<AgentPermissionMode>(raw).unwrap(),
                mode
            );
        }
    }

    #[test]
    fn optional_permission_fields_are_omitted_when_unset() {
        let opts = ThreadLaunchOptions::default();
        let json = serde_json::to_value(&opts).unwrap();
        assert!(json.get("permissionMode").is_none());
        assert!(json.get("context").is_none());

        let opts: ThreadLaunchOptions = serde_json::from_value(serde_json::json!({
            "permissionMode": "turbo",
            "context": { "source": "desktop", "clientId": "client-1" }
        }))
        .unwrap();
        assert_eq!(opts.permission_mode, Some(AgentPermissionMode::Turbo));
        let ctx = opts.context.unwrap();
        assert_eq!(ctx.source, "desktop");
        assert_eq!(ctx.client_id.as_deref(), Some("client-1"));
    }

    #[test]
    fn review_changed_event_matches_tagged_wire_format() {
        let event = AgentEvent::ReviewChanged {
            reason: "proposal staged".into(),
            batch: Some(serde_json::json!({ "id": "change-1", "revision": 3 })),
        };
        let json = serde_json::to_value(&event).unwrap();
        assert_eq!(json["type"], "reviewChanged");
        assert_eq!(json["reason"], "proposal staged");
        let decoded: AgentEvent = serde_json::from_value(json).unwrap();
        assert_eq!(decoded, event);
    }
}
