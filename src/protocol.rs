//! 严格对齐 `testx/api/openapi/agent-bridge-v1.yaml` 与 `open-run-v1.yaml` (v1.1.0) 的协议 DTO。

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use pzproc_core::ShellKind;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const BRIDGE_PROTOCOL_VERSION: i32 = 3;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimpleAckResponse {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MachineResources {
    pub cpu_percent: Option<f64>,
    pub memory_percent: Option<f64>,
    pub disk_percent: Option<f64>,
    pub disk_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MachineRegisterRequest {
    pub machine_code: String,
    pub protocol_version: i32,
    pub agent_instance_id: String,
    pub agent_version: String,
    pub hostname: String,
    pub os_type: String,
    pub os_raw: String,
    pub arch: String,
    pub advertise_host: String,
    pub api_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac_address: Option<String>,
    #[serde(default)]
    pub mac_addresses: Vec<String>,
    #[serde(default)]
    pub rfb_available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub console_token: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MachineRegisterResponse {
    pub machine_code: String,
    pub config_version: i32,
    #[serde(default = "default_heartbeat_interval")]
    pub heartbeat_interval_seconds: u64,
}

fn default_heartbeat_interval() -> u64 {
    10
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MachineHeartbeatRequest {
    pub machine_code: String,
    pub protocol_version: i32,
    pub agent_instance_id: String,
    pub agent_sync_version: i64,
    pub execution_status: String,
    pub current_execution_id: Option<String>,
    pub current_task_id: Option<String>,
    pub screen_available: bool,
    pub screen_reason: Option<String>,
    pub hostname: String,
    pub advertise_host: String,
    pub api_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac_address: Option<String>,
    #[serde(default)]
    pub mac_addresses: Vec<String>,
    pub resources: MachineResources,
    #[serde(default)]
    pub rfb_available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub console_token: Option<String>,
    pub timestamp: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MachineHeartbeatResponse {
    pub ok: bool,
    #[serde(default)]
    pub cancel_execution_ids: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FrameworkCapabilities {
    #[serde(default)]
    pub case_results: bool,
    #[serde(default)]
    pub case_retry: bool,
    #[serde(default)]
    pub report_link: bool,
    #[serde(default)]
    pub case_queue_distributed: bool,
    #[serde(default)]
    pub shard_artifacts: bool,
    #[serde(default)]
    pub custom_coordinator: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetryTarget {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_id: Option<String>,
    pub case_key: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DispatchMode {
    #[default]
    Oneshot,
    BatchWorker,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchWorkerConfig {
    #[serde(default = "default_max_batch_size")]
    pub max_batch_size: u32,
    #[serde(default = "default_lease_seconds")]
    pub lease_seconds: u64,
    #[serde(default = "default_batch_heartbeat_seconds")]
    pub heartbeat_interval_seconds: u64,
    #[serde(default)]
    pub active_case_stall_seconds: u64,
    #[serde(default = "default_between_cases_stall_seconds")]
    pub between_cases_stall_seconds: u64,
    #[serde(default)]
    pub batch_timeout_seconds: u64,
    #[serde(default = "default_true")]
    pub continue_on_batch_failure: bool,
    #[serde(default)]
    pub fatal_exit_codes: Vec<i32>,
    #[serde(default = "default_max_collect_wait_seconds")]
    pub max_collect_wait_seconds: u64,
}

impl Default for BatchWorkerConfig {
    fn default() -> Self {
        Self {
            max_batch_size: default_max_batch_size(),
            lease_seconds: default_lease_seconds(),
            heartbeat_interval_seconds: default_batch_heartbeat_seconds(),
            active_case_stall_seconds: 0,
            between_cases_stall_seconds: default_between_cases_stall_seconds(),
            batch_timeout_seconds: 0,
            continue_on_batch_failure: true,
            fatal_exit_codes: Vec::new(),
            max_collect_wait_seconds: default_max_collect_wait_seconds(),
        }
    }
}

fn default_max_batch_size() -> u32 {
    10
}
fn default_lease_seconds() -> u64 {
    600
}
fn default_batch_heartbeat_seconds() -> u64 {
    30
}
fn default_between_cases_stall_seconds() -> u64 {
    180
}
fn default_max_collect_wait_seconds() -> u64 {
    600
}
fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpecProjectInfo {
    pub name: String,
    #[serde(default)]
    pub repository: Option<String>,
    #[serde(default)]
    pub branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_commit: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionSpecPayload {
    pub protocol_version: String,
    pub task_id: String,
    pub allocation_id: String,
    pub role: String,
    #[serde(default = "default_stage")]
    pub stage: String,
    #[serde(default = "default_batch_mode")]
    pub batch_mode: String,
    pub framework: String,
    #[serde(default)]
    pub capabilities: FrameworkCapabilities,
    pub project: SpecProjectInfo,
    #[serde(default)]
    pub params: HashMap<String, Value>,
    #[serde(default)]
    pub retry_targets: Vec<RetryTarget>,
}

fn default_stage() -> String {
    "standalone".to_owned()
}
fn default_batch_mode() -> String {
    "oneshot".to_owned()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeExecutionRequest {
    pub execution_id: String,
    pub task_id: String,
    pub role: String,
    #[serde(default)]
    pub dispatch_mode: DispatchMode,
    pub project: String,
    #[serde(default)]
    pub repository: Option<String>,
    #[serde(default)]
    pub branch: Option<String>,
    #[serde(default)]
    pub git_commit: Option<String>,
    #[serde(default = "default_workdir")]
    pub workdir: String,
    #[serde(default)]
    pub shell: ShellKind,
    #[serde(default)]
    pub setup_shell: Option<ShellKind>,
    #[serde(default)]
    pub collect_shell: Option<ShellKind>,
    #[serde(default)]
    pub run_shell: Option<ShellKind>,
    #[serde(default)]
    pub teardown_shell: Option<ShellKind>,
    #[serde(default)]
    pub setup_command: Option<String>,
    #[serde(default)]
    pub collect_command: Option<String>,
    pub run_command: String,
    #[serde(default)]
    pub teardown_command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shard_artifact_kind: Option<String>,
    #[serde(default)]
    pub batch_config: Option<BatchWorkerConfig>,
    #[serde(default = "default_timeout_seconds")]
    pub timeout_seconds: u64,
    #[serde(default = "default_graceful_cancel_seconds")]
    pub graceful_cancel_timeout_seconds: u64,
    pub open_api_base_url: String,
    pub run_token: String,
    #[serde(default)]
    pub env: HashMap<String, String>,
    #[serde(default)]
    pub setup_env: HashMap<String, String>,
    #[serde(default)]
    pub collect_env: HashMap<String, String>,
    #[serde(default)]
    pub run_env: HashMap<String, String>,
    #[serde(default)]
    pub teardown_env: HashMap<String, String>,
    pub spec: ExecutionSpecPayload,
}

fn default_workdir() -> String {
    ".".to_owned()
}
fn default_timeout_seconds() -> u64 {
    3600
}
fn default_graceful_cancel_seconds() -> u64 {
    15
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeExecutionAcceptedResponse {
    pub execution_id: String,
    pub task_id: String,
    pub status: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BridgeCancelRequest {
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionLifecycleRequest {
    pub task_id: String,
    pub machine_code: String,
    pub agent_instance_id: String,
    pub phase: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
    #[serde(default)]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batches_completed: Option<u32>,
    #[serde(default)]
    pub cancelled: bool,
    #[serde(default)]
    pub timed_out: bool,
    #[serde(default)]
    pub error_message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_commit: Option<String>,
    pub timestamp: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogItem {
    pub sequence: i64,
    pub stream: String,
    pub content: String,
    pub timestamp: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogBatchRequest {
    pub task_id: String,
    pub execution_id: String,
    pub machine_code: String,
    pub session_id: String,
    pub items: Vec<LogItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogBatchAckResponse {
    pub ack_sequence: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentHealthResponse {
    pub status: String,
    pub machine_code: String,
    pub agent_instance_id: String,
    pub agent_version: String,
    pub execution_status: String,
    pub current_execution_id: Option<String>,
    #[serde(default)]
    pub maintenance: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maintenance_reason: Option<String>,
    #[serde(default)]
    pub screen_available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screen_reason: Option<String>,
    #[serde(default)]
    pub rfb_available: bool,
}

// ============================================================================
// Open Run Protocol v1.1.0 CaseQueue 客户端 DTO（供 batch_worker 认领循环使用）
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchClaimRequest {
    pub max_batch_size: u32,
    pub lease_seconds: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaimedCaseItem {
    pub case_id: String,
    pub case_key: String,
    #[serde(default)]
    pub display_name: Option<String>,
    pub attempt: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchClaimResponse {
    pub task_id: String,
    pub state: String, // collecting / claimed / exhausted
    #[serde(default)]
    pub batch_id: Option<String>,
    #[serde(default)]
    pub lease_expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub cases: Vec<ClaimedCaseItem>,
    #[serde(default)]
    pub remaining_pending: u32,
    #[serde(default)]
    pub retry_after_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchHeartbeatRequest {
    pub extend_seconds: u64,
    #[serde(default)]
    pub active_case_stall_seconds: u64,
    #[serde(default)]
    pub between_cases_stall_seconds: u64,
    #[serde(default)]
    pub batch_hard_limit_seconds: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchHeartbeatResponse {
    pub batch_id: String,
    #[serde(default)]
    pub lease_expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub revoked: bool,
    #[serde(default)]
    pub revoke_reason: Option<String>,
    #[serde(default)]
    pub revoke_message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchSettleRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    #[serde(default)]
    pub killed_by_watchdog: bool,
    #[serde(default)]
    pub timed_out: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BatchSettleResponse {
    pub batch_id: String,
    #[serde(default)]
    pub errored_cases: u32,
    #[serde(default)]
    pub requeued_cases: u32,
    #[serde(default)]
    pub completed_cases: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchReleaseRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub only_unfinished: bool,
}
