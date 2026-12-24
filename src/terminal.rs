//! `pzagent-ng` 内置交互式远程终端服务（WebSocket ↔ PTY / ConPTY / Win7 兼容持久 Shell）。
//!
//! 跨平台与 Windows 7 SP1 x64 兼容设计：
//! - **Windows 10 (1809+) / Windows 11**：通过 `GetProcAddress` 动态探测 `kernel32.dll` 的
//!   `CreatePseudoConsole` / `ResizePseudoConsole` / `ClosePseudoConsole`（PE 导入表零 Win10 静态依赖），
//!   提供完整真伪终端（支持 PowerShell / CMD、Tab 补全、历史、ANSI 配色、`Ctrl+C` 与窗口 Resize）；
//! - **Windows 7 SP1 / Windows 8**：无 ConPTY 时自动优雅降级为常驻交互式 Pipe Shell（保持 `cd` 状态、
//!   实时流式 UTF-8/GB18030 解码、本地行编辑回显与 `Ctrl+C` 中断）；
//! - **Linux**：基于 POSIX `posix_openpt` / `grantpt` / `unlockpt` / `TIOCSWINSZ` 实现完整 PTY（零额外 crate，
//!   兼容 `manylinux2014` / glibc ≥ 2.17）。

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::{broadcast, mpsc, Mutex as AsyncMutex, Notify};
use tracing::{info, warn};
use uuid::Uuid;

use crate::rfb::CONSOLE_TOKEN_HEADER;

const MAX_CONCURRENT_TERMINALS: usize = 32;
const DEFAULT_COLS: u16 = 120;
const DEFAULT_ROWS: u16 = 36;
const MANAGED_DEFAULT_COLS: u16 = 220;
const MANAGED_DEFAULT_ROWS: u16 = 48;
const MIN_COLS: u16 = 20;
const MAX_COLS: u16 = 500;
const MIN_ROWS: u16 = 5;
const MAX_ROWS: u16 = 200;
const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 1800;
const MIN_IDLE_TIMEOUT_SECS: u64 = 60;
const MAX_IDLE_TIMEOUT_SECS: u64 = 7200;
const EXITED_SESSION_GRACE_SECS: u64 = 120;
const MAX_OUTPUT_BUFFER_BYTES: usize = 2 * 1024 * 1024;
const WS_ATTACH_REPLAY_BYTES: usize = 64 * 1024;
const DEFAULT_EXEC_TIMEOUT_SECS: u64 = 60;
const MAX_EXEC_TIMEOUT_SECS: u64 = 3600;
const DEFAULT_MAX_OUTPUT_CHARS: usize = 20000;
const MAX_OUTPUT_CHARS_LIMIT: usize = 100000;

#[derive(Debug, Clone, Default, Deserialize)]
pub struct TerminalWsQuery {
    #[serde(default)]
    pub shell: Option<String>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub cols: Option<u16>,
    #[serde(default)]
    pub rows: Option<u16>,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub readonly: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct OpenTerminalSessionRequest {
    #[serde(default)]
    pub shell: Option<String>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub cols: Option<u16>,
    #[serde(default)]
    pub rows: Option<u16>,
    #[serde(default)]
    pub idle_timeout_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenTerminalSessionResponse {
    pub session_id: String,
    pub mode: String,
    pub shell: String,
    pub cwd: String,
    pub cols: u16,
    pub rows: u16,
    pub idle_timeout_secs: u64,
    pub created_at: DateTime<Utc>,
    pub initial_output: String,
    pub next_cursor: u64,
    pub exited: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TerminalSessionSummary {
    pub session_id: String,
    pub mode: String,
    pub shell: String,
    pub cwd: String,
    pub cols: u16,
    pub rows: u16,
    pub idle_timeout_secs: u64,
    pub created_at: DateTime<Utc>,
    pub last_activity_at: DateTime<Utc>,
    pub exited: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_reason: Option<String>,
    pub next_cursor: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListTerminalSessionsResponse {
    pub items: Vec<TerminalSessionSummary>,
    pub active_total: usize,
    pub max_concurrent: usize,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ExecTerminalRequest {
    pub command: String,
    #[serde(default)]
    pub timeout_seconds: Option<u64>,
    #[serde(default)]
    pub max_chars: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecTerminalResponse {
    pub session_id: String,
    pub mode: String,
    pub shell: String,
    pub completed: bool,
    pub timed_out: bool,
    pub succeeded: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub return_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    pub exited: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    pub duration_ms: u64,
    pub output: String,
    pub truncated: bool,
    pub next_cursor: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct SendTerminalInputRequest {
    #[serde(default)]
    pub input: Option<String>,
    #[serde(default)]
    pub append_newline: bool,
    #[serde(default)]
    pub signal: Option<String>,
    #[serde(default)]
    pub cols: Option<u16>,
    #[serde(default)]
    pub rows: Option<u16>,
    #[serde(default)]
    pub wait_ms: Option<u64>,
    #[serde(default)]
    pub max_chars: Option<usize>,
    #[serde(default)]
    pub raw: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SendTerminalInputResponse {
    pub session_id: String,
    pub mode: String,
    pub shell: String,
    pub output: String,
    pub truncated: bool,
    pub next_cursor: u64,
    pub exited: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ReadTerminalOutputQuery {
    #[serde(default)]
    pub cursor: Option<u64>,
    #[serde(default)]
    pub wait_ms: Option<u64>,
    #[serde(default)]
    pub max_chars: Option<usize>,
    #[serde(default)]
    pub raw: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReadTerminalOutputResponse {
    pub session_id: String,
    pub mode: String,
    pub shell: String,
    pub cwd: String,
    pub cursor: u64,
    pub next_cursor: u64,
    pub dropped_bytes: u64,
    pub output: String,
    pub truncated: bool,
    pub exited: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloseTerminalSessionResponse {
    pub ok: bool,
    pub session_id: String,
    pub closed: bool,
}

#[derive(Debug, Clone)]
pub struct TerminalApiError {
    pub status: StatusCode,
    pub message: String,
}

impl TerminalApiError {
    fn bad_request(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: msg.into(),
        }
    }

    fn not_found(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            message: msg.into(),
        }
    }

    fn too_many_requests(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::TOO_MANY_REQUESTS,
            message: msg.into(),
        }
    }

    fn internal(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: msg.into(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum ClientControlMsg {
    Resize { cols: u16, rows: u16 },
    Signal { signal: String },
}

#[derive(Debug)]
enum TerminalOutput {
    Data(Vec<u8>),
    Exit { code: Option<i32>, reason: String },
}

#[derive(Debug, Clone)]
enum BroadcastEvent {
    Data(Vec<u8>),
    Exit { code: Option<i32>, reason: String },
}

struct OutputRingBuffer {
    base_offset: u64,
    data: VecDeque<u8>,
    exited: bool,
    exit_code: Option<i32>,
    exit_reason: Option<String>,
    exited_at: Option<Instant>,
}

impl OutputRingBuffer {
    fn new() -> Self {
        Self {
            base_offset: 0,
            data: VecDeque::with_capacity(16 * 1024),
            exited: false,
            exit_code: None,
            exit_reason: None,
            exited_at: None,
        }
    }

    fn next_offset(&self) -> u64 {
        self.base_offset + self.data.len() as u64
    }

    fn push(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        if bytes.len() >= MAX_OUTPUT_BUFFER_BYTES {
            let skip = bytes.len() - MAX_OUTPUT_BUFFER_BYTES;
            self.base_offset = self.next_offset() + skip as u64;
            self.data.clear();
            self.data.extend(&bytes[skip..]);
            return;
        }
        let overflow = (self.data.len() + bytes.len()).saturating_sub(MAX_OUTPUT_BUFFER_BYTES);
        if overflow > 0 {
            self.data.drain(..overflow);
            self.base_offset += overflow as u64;
        }
        self.data.extend(bytes);
    }

    fn mark_exit(&mut self, code: Option<i32>, reason: String) {
        if !self.exited {
            self.exited = true;
            self.exit_code = code;
            self.exit_reason = Some(reason);
            self.exited_at = Some(Instant::now());
        }
    }

    fn read_from(&self, requested_cursor: u64) -> (Vec<u8>, u64, u64, u64) {
        let next = self.next_offset();
        let effective = requested_cursor.max(self.base_offset).min(next);
        let dropped = effective.saturating_sub(requested_cursor);
        let start_idx = (effective - self.base_offset) as usize;
        let bytes: Vec<u8> = self.data.iter().skip(start_idx).copied().collect();
        (bytes, effective, next, dropped)
    }

    fn recent_tail(&self, max_bytes: usize) -> Vec<u8> {
        let len = self.data.len();
        let skip = len.saturating_sub(max_bytes);
        self.data.iter().skip(skip).copied().collect()
    }
}

struct ManagedTerminalSession {
    session_id: String,
    mode: &'static str,
    shell: String,
    cwd: StdMutex<String>,
    cols: StdMutex<u16>,
    rows: StdMutex<u16>,
    idle_timeout_secs: u64,
    created_at: DateTime<Utc>,
    last_activity: StdMutex<(Instant, DateTime<Utc>)>,
    backend: StdMutex<Option<Box<dyn TerminalBackend>>>,
    output: StdMutex<OutputRingBuffer>,
    notify: Arc<Notify>,
    broadcast_tx: broadcast::Sender<BroadcastEvent>,
    exec_lock: AsyncMutex<()>,
    closed: AtomicBool,
    _guard: ActiveTerminalGuard,
}

impl ManagedTerminalSession {
    fn touch(&self) {
        let mut guard = self.last_activity.lock().unwrap_or_else(|e| e.into_inner());
        *guard = (Instant::now(), Utc::now());
    }

    fn current_cwd(&self) -> String {
        self.cwd.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn set_cwd(&self, new_cwd: String) {
        if !new_cwd.trim().is_empty() {
            let mut guard = self.cwd.lock().unwrap_or_else(|e| e.into_inner());
            *guard = new_cwd;
        }
    }

    fn summary(&self) -> TerminalSessionSummary {
        let (_, last_utc) = *self.last_activity.lock().unwrap_or_else(|e| e.into_inner());
        let cols = *self.cols.lock().unwrap_or_else(|e| e.into_inner());
        let rows = *self.rows.lock().unwrap_or_else(|e| e.into_inner());
        let out = self.output.lock().unwrap_or_else(|e| e.into_inner());
        TerminalSessionSummary {
            session_id: self.session_id.clone(),
            mode: self.mode.to_owned(),
            shell: self.shell.clone(),
            cwd: self.current_cwd(),
            cols,
            rows,
            idle_timeout_secs: self.idle_timeout_secs,
            created_at: self.created_at,
            last_activity_at: last_utc,
            exited: out.exited,
            exit_code: out.exit_code,
            exit_reason: out.exit_reason.clone(),
            next_cursor: out.next_offset(),
        }
    }

    fn write_bytes(&self, data: &[u8]) -> Result<(), String> {
        self.touch();
        let mut guard = self.backend.lock().unwrap_or_else(|e| e.into_inner());
        let Some(backend) = guard.as_mut() else {
            return Err("交互终端会话已关闭".to_owned());
        };
        backend.write_input(data)
    }

    fn send_interrupt(&self) -> Result<(), String> {
        self.touch();
        let mut guard = self.backend.lock().unwrap_or_else(|e| e.into_inner());
        let Some(backend) = guard.as_mut() else {
            return Err("交互终端会话已关闭".to_owned());
        };
        backend.send_interrupt()
    }

    fn resize(&self, cols: u16, rows: u16) -> Result<(), String> {
        self.touch();
        let nc = cols.clamp(MIN_COLS, MAX_COLS);
        let nr = rows.clamp(MIN_ROWS, MAX_ROWS);
        let mut guard = self.backend.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(backend) = guard.as_mut() {
            backend.resize(nc, nr)?;
        }
        *self.cols.lock().unwrap_or_else(|e| e.into_inner()) = nc;
        *self.rows.lock().unwrap_or_else(|e| e.into_inner()) = nr;
        Ok(())
    }

    fn shutdown(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        let mut guard = self.backend.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(mut backend) = guard.take() {
            backend.shutdown();
        }
        let mut out = self.output.lock().unwrap_or_else(|e| e.into_inner());
        let existing_code = out.exit_code;
        out.mark_exit(existing_code, "终端会话已关闭".to_owned());
        self.notify.notify_waiters();
    }

    fn is_expired(&self) -> bool {
        let (last_inst, _) = *self.last_activity.lock().unwrap_or_else(|e| e.into_inner());
        if last_inst.elapsed() >= Duration::from_secs(self.idle_timeout_secs) {
            return true;
        }
        let out = self.output.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(exited_at) = out.exited_at {
            if exited_at.elapsed() >= Duration::from_secs(EXITED_SESSION_GRACE_SECS) {
                return true;
            }
        }
        false
    }
}

struct ActiveTerminalGuard {
    counter: Arc<AtomicUsize>,
}

impl Drop for ActiveTerminalGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::SeqCst);
    }
}

#[derive(Clone)]
pub struct TerminalManager {
    workspace_dir: PathBuf,
    console_token: Arc<String>,
    active_sessions: Arc<AtomicUsize>,
    managed_sessions: Arc<StdMutex<HashMap<String, Arc<ManagedTerminalSession>>>>,
    reaper_started: Arc<AtomicBool>,
}

impl TerminalManager {
    pub fn new(workspace_dir: PathBuf, console_token: String) -> Self {
        Self {
            workspace_dir,
            console_token: Arc::new(console_token),
            active_sessions: Arc::new(AtomicUsize::new(0)),
            managed_sessions: Arc::new(StdMutex::new(HashMap::new())),
            reaper_started: Arc::new(AtomicBool::new(false)),
        }
    }

    fn ensure_reaper_started(&self) {
        if self.reaper_started.swap(true, Ordering::SeqCst) {
            return;
        }
        let sessions = Arc::clone(&self.managed_sessions);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_secs(15));
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    interval.tick().await;
                    let expired: Vec<Arc<ManagedTerminalSession>> = {
                        let mut guard = sessions.lock().unwrap_or_else(|e| e.into_inner());
                        let ids: Vec<String> = guard
                            .iter()
                            .filter(|(_, s)| s.is_expired())
                            .map(|(id, _)| id.clone())
                            .collect();
                        ids.into_iter()
                            .filter_map(|id| guard.remove(&id))
                            .collect()
                    };
                    for sess in expired {
                        info!(
                            session_id = %sess.session_id,
                            shell = %sess.shell,
                            "回收空闲或已退出的托管交互终端会话"
                        );
                        sess.shutdown();
                    }
                }
            });
        } else {
            self.reaper_started.store(false, Ordering::SeqCst);
        }
    }

    fn get_managed_session(
        &self,
        session_id: &str,
    ) -> Result<Arc<ManagedTerminalSession>, TerminalApiError> {
        let guard = self
            .managed_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard
            .get(session_id.trim())
            .cloned()
            .ok_or_else(|| TerminalApiError::not_found(format!("交互终端会话不存在或已过期: {session_id}")))
    }

    fn resolve_cwd_strict(&self, raw: Option<&str>) -> Result<PathBuf, TerminalApiError> {
        match raw.map(str::trim).filter(|s| !s.is_empty()) {
            Some(r) => {
                let p = Path::new(r);
                let candidate = if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    self.workspace_dir.join(p)
                };
                if !candidate.exists() {
                    return Err(TerminalApiError::bad_request(format!(
                        "工作目录不存在: {}",
                        candidate.display()
                    )));
                }
                if !candidate.is_dir() {
                    return Err(TerminalApiError::bad_request(format!(
                        "工作目录不是目录: {}",
                        candidate.display()
                    )));
                }
                Ok(candidate)
            }
            None => Ok(self.resolve_cwd(None)),
        }
    }

    pub fn list_sessions(&self) -> ListTerminalSessionsResponse {
        let guard = self
            .managed_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut items: Vec<TerminalSessionSummary> =
            guard.values().map(|s| s.summary()).collect();
        items.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        ListTerminalSessionsResponse {
            items,
            active_total: self.active_sessions.load(Ordering::SeqCst),
            max_concurrent: MAX_CONCURRENT_TERMINALS,
        }
    }

    pub async fn open_session(
        &self,
        req: OpenTerminalSessionRequest,
    ) -> Result<OpenTerminalSessionResponse, TerminalApiError> {
        self.ensure_reaper_started();
        let cwd = self.resolve_cwd_strict(req.cwd.as_deref())?;
        let cols = req
            .cols
            .unwrap_or(MANAGED_DEFAULT_COLS)
            .clamp(MIN_COLS, MAX_COLS);
        let rows = req
            .rows
            .unwrap_or(MANAGED_DEFAULT_ROWS)
            .clamp(MIN_ROWS, MAX_ROWS);
        let idle_timeout_secs = req
            .idle_timeout_secs
            .unwrap_or(DEFAULT_IDLE_TIMEOUT_SECS)
            .clamp(MIN_IDLE_TIMEOUT_SECS, MAX_IDLE_TIMEOUT_SECS);
        let shell = normalize_shell_choice(req.shell.as_deref());

        let current = self.active_sessions.fetch_add(1, Ordering::SeqCst);
        if current >= MAX_CONCURRENT_TERMINALS {
            self.active_sessions.fetch_sub(1, Ordering::SeqCst);
            return Err(TerminalApiError::too_many_requests(format!(
                "交互终端并发会话已达上限 ({MAX_CONCURRENT_TERMINALS})"
            )));
        }
        let guard = ActiveTerminalGuard {
            counter: Arc::clone(&self.active_sessions),
        };

        let (out_tx, mut out_rx) = mpsc::channel::<TerminalOutput>(256);
        let backend = spawn_platform_terminal(&shell, &cwd, cols, rows, out_tx)
            .map_err(TerminalApiError::internal)?;

        let mode = backend.mode_name();
        let resolved_shell = backend.shell_name().to_owned();
        let session_id = Uuid::new_v4().to_string();
        let cwd_str = cwd.display().to_string();
        let now_utc = Utc::now();
        let (broadcast_tx, _) = broadcast::channel::<BroadcastEvent>(256);

        let session = Arc::new(ManagedTerminalSession {
            session_id: session_id.clone(),
            mode,
            shell: resolved_shell.clone(),
            cwd: StdMutex::new(cwd_str.clone()),
            cols: StdMutex::new(cols),
            rows: StdMutex::new(rows),
            idle_timeout_secs,
            created_at: now_utc,
            last_activity: StdMutex::new((Instant::now(), now_utc)),
            backend: StdMutex::new(Some(backend)),
            output: StdMutex::new(OutputRingBuffer::new()),
            notify: Arc::new(Notify::new()),
            broadcast_tx,
            exec_lock: AsyncMutex::new(()),
            closed: AtomicBool::new(false),
            _guard: guard,
        });

        let pump_session = Arc::clone(&session);
        tokio::spawn(async move {
            while let Some(item) = out_rx.recv().await {
                match item {
                    TerminalOutput::Data(bytes) => {
                        {
                            let mut out = pump_session
                                .output
                                .lock()
                                .unwrap_or_else(|e| e.into_inner());
                            out.push(&bytes);
                        }
                        pump_session.touch();
                        let _ = pump_session.broadcast_tx.send(BroadcastEvent::Data(bytes));
                        pump_session.notify.notify_waiters();
                    }
                    TerminalOutput::Exit { code, reason } => {
                        {
                            let mut out = pump_session
                                .output
                                .lock()
                                .unwrap_or_else(|e| e.into_inner());
                            out.mark_exit(code, reason.clone());
                        }
                        let _ = pump_session
                            .broadcast_tx
                            .send(BroadcastEvent::Exit { code, reason });
                        pump_session.notify.notify_waiters();
                        break;
                    }
                }
            }
        });

        {
            let mut map = self
                .managed_sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            map.insert(session_id.clone(), Arc::clone(&session));
        }

        info!(
            session_id = %session_id,
            mode,
            shell = %resolved_shell,
            cwd = %cwd_str,
            cols,
            rows,
            idle_timeout_secs,
            "托管持久化交互终端会话已创建"
        );

        // 等待 Shell 启动提示符稳定（最多 2500ms，有输出后静默 250ms 立即返回）
        wait_for_output_settle(&session, 0, Duration::from_millis(2500), Duration::from_millis(250))
            .await;

        let (raw_bytes, _, next_cursor, _, exited, exit_code) = {
            let out = session.output.lock().unwrap_or_else(|e| e.into_inner());
            let (b, eff, next, dropped) = out.read_from(0);
            (b, eff, next, dropped, out.exited, out.exit_code)
        };
        let cleaned = clean_terminal_output(&String::from_utf8_lossy(&raw_bytes));
        let (initial_output, _) = truncate_middle_chars(&cleaned, 4000);

        Ok(OpenTerminalSessionResponse {
            session_id,
            mode: mode.to_owned(),
            shell: resolved_shell,
            cwd: cwd_str,
            cols,
            rows,
            idle_timeout_secs,
            created_at: now_utc,
            initial_output,
            next_cursor,
            exited,
            exit_code,
        })
    }

    pub async fn exec_in_session(
        &self,
        session_id: &str,
        req: ExecTerminalRequest,
    ) -> Result<ExecTerminalResponse, TerminalApiError> {
        let session = self.get_managed_session(session_id)?;
        let cmd = req.command.replace("\r\n", "\n");
        if cmd.trim().is_empty() {
            return Err(TerminalApiError::bad_request("command 不能为空"));
        }
        let timeout_secs = req
            .timeout_seconds
            .unwrap_or(DEFAULT_EXEC_TIMEOUT_SECS)
            .clamp(1, MAX_EXEC_TIMEOUT_SECS);
        let max_chars = req
            .max_chars
            .unwrap_or(DEFAULT_MAX_OUTPUT_CHARS)
            .clamp(512, MAX_OUTPUT_CHARS_LIMIT);

        let _exec_guard = session.exec_lock.lock().await;
        {
            let out = session.output.lock().unwrap_or_else(|e| e.into_inner());
            if out.exited {
                return Err(TerminalApiError::bad_request(
                    "该交互终端会话已退出，请重新打开新会话",
                ));
            }
        }

        let token = &Uuid::new_v4().simple().to_string()[..12];
        let start_marker = format!("__PZTERM_S_{token}__");
        let cwd_prefix = format!("__PZTERM_C_{token}:");
        let end_prefix = format!("__PZTERM_E_{token}:");

        let (wrapped_line, temp_file_guard) =
            build_sentinel_command(&session.shell, &cmd, token)
                .map_err(TerminalApiError::internal)?;

        let start_cursor = {
            let out = session.output.lock().unwrap_or_else(|e| e.into_inner());
            out.next_offset()
        };

        let started_at = Instant::now();
        session
            .write_bytes(wrapped_line.as_bytes())
            .map_err(TerminalApiError::internal)?;

        let deadline = started_at + Duration::from_secs(timeout_secs);
        let mut completed = false;
        let mut parsed_return_code: Option<i32> = None;
        let mut parsed_cwd: Option<String> = None;
        let final_output;
        let mut final_cursor;
        let mut exited;
        let mut exit_code;

        loop {
            let notified = session.notify.notified();
            let (raw_bytes, next_cursor, is_exited, sess_exit_code) = {
                let out = session.output.lock().unwrap_or_else(|e| e.into_inner());
                let (b, _, next, _) = out.read_from(start_cursor);
                (b, next, out.exited, out.exit_code)
            };
            final_cursor = next_cursor;
            exited = is_exited;
            exit_code = sess_exit_code;

            let cleaned = clean_terminal_output(&String::from_utf8_lossy(&raw_bytes));
            if let Some(parsed) =
                extract_sentinel_result(&cleaned, &start_marker, &cwd_prefix, &end_prefix)
            {
                completed = true;
                parsed_return_code = parsed.return_code;
                parsed_cwd = parsed.cwd;
                final_output = parsed.output;
                break;
            }

            if is_exited {
                completed = true;
                parsed_return_code = sess_exit_code;
                final_output = strip_before_start_marker(&cleaned, &start_marker);
                break;
            }

            let now = Instant::now();
            if now >= deadline {
                final_output = strip_before_start_marker(&cleaned, &start_marker);
                break;
            }

            let remain = deadline.saturating_duration_since(now);
            let _ = tokio::time::timeout(remain.min(Duration::from_millis(500)), notified).await;
        }

        drop(temp_file_guard);

        if let Some(ref new_cwd) = parsed_cwd {
            session.set_cwd(new_cwd.clone());
        }

        let timed_out = !completed;
        let succeeded = completed && parsed_return_code == Some(0);
        let (output, truncated) = truncate_middle_chars(&final_output, max_chars);
        let hint = if timed_out {
            Some(
                "命令尚未在超时时间内结束（可能仍在运行或正在等待交互输入）。会话保持存活未终止：可使用 machine.terminal_send 发送交互输入（如 y）或 ctrl_c 中断，或使用 machine.terminal_read 继续读取后续输出。"
                    .to_owned(),
            )
        } else {
            None
        };

        Ok(ExecTerminalResponse {
            session_id: session.session_id.clone(),
            mode: session.mode.to_owned(),
            shell: session.shell.clone(),
            completed,
            timed_out,
            succeeded,
            return_code: parsed_return_code,
            cwd: parsed_cwd.or_else(|| Some(session.current_cwd())),
            exited,
            exit_code,
            duration_ms: started_at.elapsed().as_millis() as u64,
            output,
            truncated,
            next_cursor: final_cursor,
            hint,
        })
    }

    pub async fn send_input_to_session(
        &self,
        session_id: &str,
        req: SendTerminalInputRequest,
    ) -> Result<SendTerminalInputResponse, TerminalApiError> {
        let session = self.get_managed_session(session_id)?;
        let max_chars = req
            .max_chars
            .unwrap_or(DEFAULT_MAX_OUTPUT_CHARS)
            .clamp(512, MAX_OUTPUT_CHARS_LIMIT);
        let wait_ms = req.wait_ms.unwrap_or(800).min(30_000);

        if let (Some(c), Some(r)) = (req.cols, req.rows) {
            session.resize(c, r).map_err(TerminalApiError::internal)?;
        }

        let start_cursor = {
            let out = session.output.lock().unwrap_or_else(|e| e.into_inner());
            out.next_offset()
        };

        let mut wrote_any = false;
        if let Some(ref text) = req.input {
            if !text.is_empty() || req.append_newline {
                let mut payload = text.replace("\r\n", "\r").replace('\n', "\r");
                if req.append_newline && !payload.ends_with('\r') {
                    payload.push('\r');
                }
                session
                    .write_bytes(payload.as_bytes())
                    .map_err(TerminalApiError::internal)?;
                wrote_any = true;
            }
        } else if req.append_newline {
            session
                .write_bytes(b"\r")
                .map_err(TerminalApiError::internal)?;
            wrote_any = true;
        }

        if let Some(ref sig) = req.signal {
            let s = sig.trim().to_ascii_lowercase();
            if !s.is_empty() {
                match s.as_str() {
                    "ctrl_c" | "sigint" => session
                        .send_interrupt()
                        .map_err(TerminalApiError::internal)?,
                    "ctrl_d" | "eof" => session
                        .write_bytes(&[0x04])
                        .map_err(TerminalApiError::internal)?,
                    "ctrl_z" | "sigtstp" => session
                        .write_bytes(&[0x1a])
                        .map_err(TerminalApiError::internal)?,
                    "ctrl_l" => session
                        .write_bytes(&[0x0c])
                        .map_err(TerminalApiError::internal)?,
                    "enter" | "return" => session
                        .write_bytes(b"\r")
                        .map_err(TerminalApiError::internal)?,
                    "tab" => session
                        .write_bytes(b"\t")
                        .map_err(TerminalApiError::internal)?,
                    "esc" | "escape" => session
                        .write_bytes(&[0x1b])
                        .map_err(TerminalApiError::internal)?,
                    "up" => session
                        .write_bytes(b"\x1b[A")
                        .map_err(TerminalApiError::internal)?,
                    "down" => session
                        .write_bytes(b"\x1b[B")
                        .map_err(TerminalApiError::internal)?,
                    "right" => session
                        .write_bytes(b"\x1b[C")
                        .map_err(TerminalApiError::internal)?,
                    "left" => session
                        .write_bytes(b"\x1b[D")
                        .map_err(TerminalApiError::internal)?,
                    other => {
                        return Err(TerminalApiError::bad_request(format!(
                            "不支持的终端控制信号: {other}（支持 ctrl_c/ctrl_d/ctrl_z/ctrl_l/enter/tab/esc/up/down/left/right）"
                        )));
                    }
                }
                wrote_any = true;
            }
        }

        if !wrote_any && req.cols.is_none() && req.rows.is_none() {
            return Err(TerminalApiError::bad_request(
                "至少需要提供 input、append_newline=true、signal 或 cols/rows 之一",
            ));
        }

        if wait_ms > 0 {
            wait_for_output_settle(
                &session,
                start_cursor,
                Duration::from_millis(wait_ms),
                Duration::from_millis(250.min(wait_ms)),
            )
            .await;
        }

        let (raw_bytes, next_cursor, exited, exit_code) = {
            let out = session.output.lock().unwrap_or_else(|e| e.into_inner());
            let (b, _, next, _) = out.read_from(start_cursor);
            (b, next, out.exited, out.exit_code)
        };
        let decoded = String::from_utf8_lossy(&raw_bytes);
        let text = if req.raw {
            decoded.into_owned()
        } else {
            clean_terminal_output(&decoded)
        };
        let (output, truncated) = truncate_middle_chars(&text, max_chars);

        Ok(SendTerminalInputResponse {
            session_id: session.session_id.clone(),
            mode: session.mode.to_owned(),
            shell: session.shell.clone(),
            output,
            truncated,
            next_cursor,
            exited,
            exit_code,
        })
    }

    pub async fn read_session_output(
        &self,
        session_id: &str,
        query: ReadTerminalOutputQuery,
    ) -> Result<ReadTerminalOutputResponse, TerminalApiError> {
        let session = self.get_managed_session(session_id)?;
        session.touch();
        let max_chars = query
            .max_chars
            .unwrap_or(DEFAULT_MAX_OUTPUT_CHARS)
            .clamp(512, MAX_OUTPUT_CHARS_LIMIT);
        let wait_ms = query.wait_ms.unwrap_or(0).min(30_000);
        let requested_cursor = query.cursor.unwrap_or(0);

        if wait_ms > 0 {
            let has_data_now = {
                let out = session.output.lock().unwrap_or_else(|e| e.into_inner());
                out.next_offset() > requested_cursor || out.exited
            };
            if !has_data_now {
                wait_for_output_settle(
                    &session,
                    requested_cursor,
                    Duration::from_millis(wait_ms),
                    Duration::from_millis(250.min(wait_ms)),
                )
                .await;
            }
        }

        let (raw_bytes, effective_cursor, next_cursor, dropped_bytes, exited, exit_code, exit_reason) = {
            let out = session.output.lock().unwrap_or_else(|e| e.into_inner());
            let (b, eff, next, dropped) = out.read_from(requested_cursor);
            (
                b,
                eff,
                next,
                dropped,
                out.exited,
                out.exit_code,
                out.exit_reason.clone(),
            )
        };
        let decoded = String::from_utf8_lossy(&raw_bytes);
        let text = if query.raw {
            decoded.into_owned()
        } else {
            clean_terminal_output(&decoded)
        };
        let (output, truncated) = truncate_middle_chars(&text, max_chars);

        Ok(ReadTerminalOutputResponse {
            session_id: session.session_id.clone(),
            mode: session.mode.to_owned(),
            shell: session.shell.clone(),
            cwd: session.current_cwd(),
            cursor: effective_cursor,
            next_cursor,
            dropped_bytes,
            output,
            truncated,
            exited,
            exit_code,
            exit_reason,
        })
    }

    pub fn close_session(
        &self,
        session_id: &str,
    ) -> Result<CloseTerminalSessionResponse, TerminalApiError> {
        let removed = {
            let mut map = self
                .managed_sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            map.remove(session_id.trim())
        };
        if let Some(sess) = removed {
            info!(
                session_id = %sess.session_id,
                shell = %sess.shell,
                "手动关闭托管交互终端会话"
            );
            sess.shutdown();
            Ok(CloseTerminalSessionResponse {
                ok: true,
                session_id: sess.session_id.clone(),
                closed: true,
            })
        } else {
            Ok(CloseTerminalSessionResponse {
                ok: true,
                session_id: session_id.trim().to_owned(),
                closed: false,
            })
        }
    }

    pub fn verify_token(&self, headers: &HeaderMap) -> bool {
        let expected = self.console_token.as_bytes();
        if expected.is_empty() {
            return false;
        }
        let Some(provided) = headers
            .get(CONSOLE_TOKEN_HEADER)
            .and_then(|v| v.to_str().ok())
        else {
            return false;
        };
        constant_time_eq(expected, provided.trim().as_bytes())
    }

    fn resolve_cwd(&self, raw: Option<&str>) -> PathBuf {
        let candidate = match raw.map(str::trim).filter(|s| !s.is_empty()) {
            Some(r) => {
                let p = Path::new(r);
                if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    self.workspace_dir.join(p)
                }
            }
            None => self.workspace_dir.clone(),
        };
        if candidate.is_dir() {
            return candidate;
        }
        if self.workspace_dir.is_dir() {
            return self.workspace_dir.clone();
        }
        std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
    }

    pub async fn handle_ws_upgrade(
        &self,
        ws: WebSocketUpgrade,
        headers: HeaderMap,
        query: TerminalWsQuery,
    ) -> Response {
        if !self.verify_token(&headers) {
            return (StatusCode::UNAUTHORIZED, "无效的远程终端鉴权票据").into_response();
        }

        // 支持旁路附着（只读围观或人工接管）到已有托管交互终端会话
        if let Some(sid) = query
            .session_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let session = match self.get_managed_session(sid) {
                Ok(s) => s,
                Err(err) => return (err.status, err.message).into_response(),
            };
            let readonly = query.readonly.unwrap_or(false);
            return ws.on_upgrade(move |socket| async move {
                if let Err(err) = attach_managed_session_ws(socket, session, readonly).await {
                    warn!(%err, "附着托管交互终端 WebSocket 异常结束");
                }
            });
        }

        let current = self.active_sessions.fetch_add(1, Ordering::SeqCst);
        if current >= MAX_CONCURRENT_TERMINALS {
            self.active_sessions.fetch_sub(1, Ordering::SeqCst);
            return (
                StatusCode::TOO_MANY_REQUESTS,
                format!("交互终端并发会话已达上限 ({MAX_CONCURRENT_TERMINALS})"),
            )
                .into_response();
        }

        let guard = ActiveTerminalGuard {
            counter: Arc::clone(&self.active_sessions),
        };
        let mgr = self.clone();
        ws.on_upgrade(move |socket| async move {
            let _guard = guard;
            if let Err(err) = mgr.run_session(socket, query).await {
                warn!(%err, "交互式远程终端会话异常结束");
            }
        })
    }

    async fn run_session(&self, mut socket: WebSocket, query: TerminalWsQuery) -> Result<(), String> {
        let cols = query.cols.unwrap_or(DEFAULT_COLS).clamp(MIN_COLS, MAX_COLS);
        let rows = query.rows.unwrap_or(DEFAULT_ROWS).clamp(MIN_ROWS, MAX_ROWS);
        let cwd = self.resolve_cwd(query.cwd.as_deref());
        let shell = normalize_shell_choice(query.shell.as_deref());

        let (out_tx, mut out_rx) = mpsc::channel::<TerminalOutput>(256);
        let mut backend = match spawn_platform_terminal(&shell, &cwd, cols, rows, out_tx) {
            Ok(b) => b,
            Err(err) => {
                let _ = socket
                    .send(Message::Text(
                        json!({ "type": "error", "message": err }).to_string().into(),
                    ))
                    .await;
                let _ = socket.send(Message::Close(None)).await;
                return Err(err);
            }
        };

        let mode = backend.mode_name();
        let resolved_shell = backend.shell_name().to_owned();
        info!(
            mode,
            shell = %resolved_shell,
            cwd = %cwd.display(),
            cols,
            rows,
            "交互式远程终端会话已建立"
        );

        let ready_payload = json!({
            "type": "ready",
            "mode": mode,
            "shell": resolved_shell,
            "cwd": cwd.display().to_string(),
            "cols": cols,
            "rows": rows,
        })
        .to_string();
        socket
            .send(Message::Text(ready_payload.into()))
            .await
            .map_err(|e| format!("发送 ready 事件失败: {e}"))?;

        loop {
            tokio::select! {
                ws_item = socket.recv() => {
                    match ws_item {
                        Some(Ok(Message::Binary(data))) => {
                            if let Err(err) = backend.write_input(&data) {
                                warn!(%err, "写入终端标准输入失败");
                                break;
                            }
                        }
                        Some(Ok(Message::Text(text))) => {
                            let raw = text.as_str();
                            if let Ok(ctrl) = serde_json::from_str::<ClientControlMsg>(raw) {
                                match ctrl {
                                    ClientControlMsg::Resize { cols: c, rows: r } => {
                                        let nc = c.clamp(MIN_COLS, MAX_COLS);
                                        let nr = r.clamp(MIN_ROWS, MAX_ROWS);
                                        if let Err(err) = backend.resize(nc, nr) {
                                            warn!(%err, cols = nc, rows = nr, "调整终端尺寸失败");
                                        }
                                    }
                                    ClientControlMsg::Signal { signal } => {
                                        if signal.eq_ignore_ascii_case("ctrl_c")
                                            || signal.eq_ignore_ascii_case("sigint")
                                        {
                                            let _ = backend.send_interrupt();
                                        }
                                    }
                                }
                            } else if !raw.is_empty() {
                                // 兼容直接以 Text 帧发送按键输入
                                if let Err(err) = backend.write_input(raw.as_bytes()) {
                                    warn!(%err, "写入终端文本输入失败");
                                    break;
                                }
                            }
                        }
                        Some(Ok(Message::Ping(p))) => {
                            let _ = socket.send(Message::Pong(p)).await;
                        }
                        Some(Ok(Message::Pong(_))) => {}
                        Some(Ok(Message::Close(_))) | None => break,
                        Some(Err(err)) => {
                            warn!(%err, "读取终端 WebSocket 失败");
                            break;
                        }
                    }
                }
                term_item = out_rx.recv() => {
                    match term_item {
                        Some(TerminalOutput::Data(bytes)) => {
                            if socket.send(Message::Binary(bytes.into())).await.is_err() {
                                break;
                            }
                        }
                        Some(TerminalOutput::Exit { code, reason }) => {
                            let exit_msg = json!({
                                "type": "exit",
                                "code": code,
                                "reason": reason,
                            })
                            .to_string();
                            let _ = socket.send(Message::Text(exit_msg.into())).await;
                            let _ = socket.send(Message::Close(None)).await;
                            break;
                        }
                        None => break,
                    }
                }
            }
        }

        backend.shutdown();
        info!(mode, shell = %resolved_shell, "交互式远程终端会话已关闭");
        Ok(())
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

async fn attach_managed_session_ws(
    mut socket: WebSocket,
    session: Arc<ManagedTerminalSession>,
    readonly: bool,
) -> Result<(), String> {
    let mut rx = session.broadcast_tx.subscribe();
    let (replay, exited, exit_code, exit_reason) = {
        let out = session.output.lock().unwrap_or_else(|e| e.into_inner());
        (
            out.recent_tail(WS_ATTACH_REPLAY_BYTES),
            out.exited,
            out.exit_code,
            out.exit_reason.clone(),
        )
    };
    let cols = *session.cols.lock().unwrap_or_else(|e| e.into_inner());
    let rows = *session.rows.lock().unwrap_or_else(|e| e.into_inner());
    let ready_payload = json!({
        "type": "ready",
        "session_id": session.session_id,
        "attached": true,
        "readonly": readonly,
        "mode": session.mode,
        "shell": session.shell,
        "cwd": session.current_cwd(),
        "cols": cols,
        "rows": rows,
    })
    .to_string();
    socket
        .send(Message::Text(ready_payload.into()))
        .await
        .map_err(|e| format!("发送 ready 事件失败: {e}"))?;

    if !replay.is_empty() {
        socket
            .send(Message::Binary(replay.into()))
            .await
            .map_err(|e| format!("回放终端历史输出失败: {e}"))?;
    }
    if exited {
        let exit_msg = json!({
            "type": "exit",
            "code": exit_code,
            "reason": exit_reason.unwrap_or_else(|| "终端进程已退出".to_owned()),
        })
        .to_string();
        let _ = socket.send(Message::Text(exit_msg.into())).await;
        let _ = socket.send(Message::Close(None)).await;
        return Ok(());
    }

    loop {
        tokio::select! {
            ws_item = socket.recv() => {
                match ws_item {
                    Some(Ok(Message::Binary(data))) => {
                        if !readonly {
                            if let Err(err) = session.write_bytes(&data) {
                                warn!(%err, "附着会话写入终端输入失败");
                                break;
                            }
                        }
                    }
                    Some(Ok(Message::Text(text))) => {
                        if !readonly {
                            let raw = text.as_str();
                            if let Ok(ctrl) = serde_json::from_str::<ClientControlMsg>(raw) {
                                match ctrl {
                                    ClientControlMsg::Resize { cols: c, rows: r } => {
                                        let _ = session.resize(c, r);
                                    }
                                    ClientControlMsg::Signal { signal } => {
                                        if signal.eq_ignore_ascii_case("ctrl_c")
                                            || signal.eq_ignore_ascii_case("sigint")
                                        {
                                            let _ = session.send_interrupt();
                                        }
                                    }
                                }
                            } else if !raw.is_empty() {
                                if let Err(err) = session.write_bytes(raw.as_bytes()) {
                                    warn!(%err, "附着会话写入终端文本失败");
                                    break;
                                }
                            }
                        }
                    }
                    Some(Ok(Message::Ping(p))) => {
                        let _ = socket.send(Message::Pong(p)).await;
                    }
                    Some(Ok(Message::Pong(_))) => {}
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Err(_)) => break,
                }
            }
            ev = rx.recv() => {
                match ev {
                    Ok(BroadcastEvent::Data(bytes)) => {
                        if socket.send(Message::Binary(bytes.into())).await.is_err() {
                            break;
                        }
                    }
                    Ok(BroadcastEvent::Exit { code, reason }) => {
                        let exit_msg = json!({
                            "type": "exit",
                            "code": code,
                            "reason": reason,
                        })
                        .to_string();
                        let _ = socket.send(Message::Text(exit_msg.into())).await;
                        let _ = socket.send(Message::Close(None)).await;
                        break;
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    }
    Ok(())
}

async fn wait_for_output_settle(
    session: &ManagedTerminalSession,
    since_cursor: u64,
    max_wait: Duration,
    idle_settle: Duration,
) {
    let deadline = Instant::now() + max_wait;
    let mut last_seen = {
        let out = session.output.lock().unwrap_or_else(|e| e.into_inner());
        if out.exited {
            return;
        }
        out.next_offset()
    };
    let mut saw_new = last_seen > since_cursor;
    let mut last_change = Instant::now();

    loop {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        if saw_new && now.saturating_duration_since(last_change) >= idle_settle {
            break;
        }
        let step = if saw_new {
            let until_idle = idle_settle.saturating_sub(now.saturating_duration_since(last_change));
            until_idle.min(deadline.saturating_duration_since(now))
        } else {
            deadline.saturating_duration_since(now)
        };
        let notified = session.notify.notified();
        let _ = tokio::time::timeout(step.min(Duration::from_millis(200)), notified).await;

        let (cur_offset, exited) = {
            let out = session.output.lock().unwrap_or_else(|e| e.into_inner());
            (out.next_offset(), out.exited)
        };
        if exited {
            break;
        }
        if cur_offset > last_seen {
            last_seen = cur_offset;
            saw_new = true;
            last_change = Instant::now();
        }
    }
}

struct TempFileGuard {
    path: Option<PathBuf>,
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };
        let n = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn build_sentinel_command(
    shell: &str,
    command: &str,
    token: &str,
) -> Result<(String, TempFileGuard), String> {
    let trimmed = command.trim_end_matches(['\r', '\n']);
    match shell {
        "powershell" | "pwsh" => {
            let b64 = base64_encode(trimmed.as_bytes());
            // 在当前作用域执行 Invoke-Expression，完整保留 cd / $env: / 本地变量 / venv 激活，
            // 同时采用字符串拼接输出起止哨兵，避免终端回显触发误匹配。
            let line = format!(
                "$global:LASTEXITCODE=0;$__pz_th=0;$__pz_ok=$true;\
                Write-Host (\"__PZTERM_S_\"+\"{token}\"+\"__\");\
                try{{Invoke-Expression ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(\"{b64}\")));$__pz_ok=$?}}\
                catch{{$_|Out-String|Write-Host;$__pz_th=1}};\
                if($__pz_th -ne 0){{$__pz_ec=1}}\
                elseif($LASTEXITCODE -and $LASTEXITCODE -ne 0){{$__pz_ec=$LASTEXITCODE}}\
                elseif(-not $__pz_ok){{$__pz_ec=1}}\
                else{{$__pz_ec=0}};\
                Write-Host (\"`n__PZTERM_C_\"+\"{token}\"+\":\"+(Get-Location).Path);\
                Write-Host (\"__PZTERM_E_\"+\"{token}\"+\":\"+$__pz_ec+\"__\")\r"
            );
            Ok((line, TempFileGuard { path: None }))
        }
        "cmd" => {
            let mut guard = TempFileGuard { path: None };
            let body = if trimmed.contains('\n') {
                let script_dir = std::env::temp_dir().join("pzagent-term-scripts");
                std::fs::create_dir_all(&script_dir)
                    .map_err(|e| format!("创建临时终端脚本目录失败: {e}"))?;
                let script_path = script_dir.join(format!("term-{token}.cmd"));
                let content = format!("{}\r\n", trimmed.replace('\n', "\r\n"));
                std::fs::write(&script_path, content.as_bytes())
                    .map_err(|e| format!("写入临时 CMD 脚本失败: {e}"))?;
                let p_str = script_path.display().to_string();
                guard.path = Some(script_path);
                format!("call \"{p_str}\"")
            } else {
                trimmed.to_owned()
            };
            // `^` 在命令回显中可见、执行时被 cmd 剥离，避免回显误触发哨兵；
            // 交互式 cmd 中非引号内的 `^%VAR^%` 首次解析保留为 `%VAR%`，待命令结束后由 `call` 二次展开最新值。
            let line = format!(
                "ver>nul&echo __PZTERM_S_^{token}__&{body}&call set __pz_ec=^%ERRORLEVEL^%&call echo __PZTERM_C_^{token}:^%CD^%&call echo __PZTERM_E_^{token}:^%__pz_ec^%__\r"
            );
            Ok((line, guard))
        }
        _ => {
            // Linux bash / sh：eval 在当前交互 Shell 中执行，保留 cd / export / source venv
            let b64 = base64_encode(trimmed.as_bytes());
            let line = format!(
                "printf '\\n__PZTERM_S_%s__\\n' '{token}'; eval \"$(printf '%s' '{b64}' | base64 -d)\"; __pz_ec=$?; printf '\\n__PZTERM_C_%s:%s\\n__PZTERM_E_%s:%d__\\n' '{token}' \"$PWD\" '{token}' \"$__pz_ec\"\r"
            );
            Ok((line, TempFileGuard { path: None }))
        }
    }
}

struct ParsedSentinelResult {
    output: String,
    return_code: Option<i32>,
    cwd: Option<String>,
}

fn extract_sentinel_result(
    cleaned: &str,
    start_marker: &str,
    cwd_prefix: &str,
    end_prefix: &str,
) -> Option<ParsedSentinelResult> {
    let end_idx = cleaned.rfind(end_prefix)?;
    let after_end = &cleaned[end_idx + end_prefix.len()..];
    let end_close = after_end.find("__")?;
    let ec_raw = after_end[..end_close].trim();
    let return_code = ec_raw.parse::<i32>().ok();

    let body_end = if let Some(cwd_idx) = cleaned[..end_idx].rfind(cwd_prefix) {
        cwd_idx
    } else {
        end_idx
    };

    let cwd = cleaned[..end_idx].rfind(cwd_prefix).map(|cwd_idx| {
        cleaned[cwd_idx + cwd_prefix.len()..end_idx]
            .lines()
            .map(str::trim)
            .collect::<Vec<_>>()
            .join("")
    });

    let body_start = cleaned[..body_end]
        .find(start_marker)
        .map(|i| i + start_marker.len())
        .unwrap_or(0);

    let output = cleaned[body_start..body_end]
        .trim_matches(['\r', '\n'])
        .to_owned();

    Some(ParsedSentinelResult {
        output,
        return_code,
        cwd: cwd.filter(|s| !s.is_empty()),
    })
}

fn strip_before_start_marker(cleaned: &str, start_marker: &str) -> String {
    if let Some(idx) = cleaned.find(start_marker) {
        cleaned[idx + start_marker.len()..]
            .trim_start_matches(['\r', '\n'])
            .to_owned()
    } else {
        cleaned.trim_matches(['\r', '\n']).to_owned()
    }
}

fn truncate_middle_chars(input: &str, max_chars: usize) -> (String, bool) {
    let chars: Vec<char> = input.chars().collect();
    if chars.len() <= max_chars {
        return (input.to_owned(), false);
    }
    let half = max_chars / 2;
    let omitted = chars.len() - half * 2;
    let head: String = chars[..half].iter().collect();
    let tail: String = chars[chars.len() - half..].iter().collect();
    (format!("{head}\n…（中间省略 {omitted} 个字符）…\n{tail}"), true)
}

/// 清洗 PTY / ConPTY 原始 VT100 字节流为干净可读文本：
/// - 剥离 OSC（标题/超链接）、DCS/APC/PM、颜色与光标控制转义；
/// - 正确还原 ConPTY 的行列光标定位（`ESC[row;colH`）、光标前进空格（`ESC[nC`）与进度条 `\r` 覆盖；
/// - 去除每行尾随空格并折叠多余连续空行。
pub fn clean_terminal_output(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    let mut lines: Vec<String> = Vec::new();
    let mut cur_line = String::new();
    let mut pending_cr = false;
    let mut last_row: Option<u32> = None;

    let flush_line = |lines: &mut Vec<String>, cur_line: &mut String| {
        let trimmed = cur_line.trim_end_matches([' ', '\t']).to_owned();
        lines.push(trimmed);
        cur_line.clear();
    };

    while i < len {
        let b = bytes[i];
        if b == 0x1b {
            if i + 1 >= len {
                break;
            }
            let next = bytes[i + 1];
            match next {
                // CSI: ESC [ params intermediate final
                b'[' => {
                    let start = i + 2;
                    let mut j = start;
                    while j < len && !(0x40..=0x7E).contains(&bytes[j]) {
                        j += 1;
                    }
                    if j >= len {
                        break;
                    }
                    let params = &raw[start..j];
                    let final_byte = bytes[j];
                    i = j + 1;

                    match final_byte {
                        b'H' | b'f' => {
                            // CUP / HVP: ESC[row;colH
                            let mut parts = params.split(';');
                            let row = parts
                                .next()
                                .and_then(|s| s.parse::<u32>().ok())
                                .unwrap_or(1);
                            let col = parts
                                .next()
                                .and_then(|s| s.parse::<u32>().ok())
                                .unwrap_or(1);
                            let row_changed = match last_row {
                                Some(prev) => row != prev,
                                None => !cur_line.is_empty(),
                            };
                            if row_changed && !cur_line.is_empty() {
                                flush_line(&mut lines, &mut cur_line);
                                pending_cr = false;
                            } else if !row_changed && col == 1 && !cur_line.is_empty() {
                                pending_cr = true;
                            }
                            last_row = Some(row);
                        }
                        b'B' | b'E' => {
                            let n = params.parse::<u32>().unwrap_or(1).max(1);
                            if !cur_line.is_empty() {
                                flush_line(&mut lines, &mut cur_line);
                            }
                            pending_cr = false;
                            if let Some(r) = last_row {
                                last_row = Some(r.saturating_add(n));
                            }
                        }
                        b'C' => {
                            let n = params.parse::<usize>().unwrap_or(1).clamp(1, 8);
                            if pending_cr {
                                cur_line.clear();
                                pending_cr = false;
                            }
                            for _ in 0..n {
                                cur_line.push(' ');
                            }
                        }
                        b'G' => {
                            let col = params.parse::<usize>().unwrap_or(1);
                            if col <= 1 && !cur_line.is_empty() {
                                pending_cr = true;
                            }
                        }
                        _ => {}
                    }
                }
                // OSC: ESC ] ... (BEL | ESC \)
                b']' => {
                    i += 2;
                    while i < len {
                        if bytes[i] == 0x07 {
                            i += 1;
                            break;
                        }
                        if bytes[i] == 0x1b && i + 1 < len && bytes[i + 1] == b'\\' {
                            i += 2;
                            break;
                        }
                        i += 1;
                    }
                }
                // DCS / SOS / PM / APC: terminated by ST (ESC \)
                b'P' | b'X' | b'^' | b'_' => {
                    i += 2;
                    while i < len {
                        if bytes[i] == 0x1b && i + 1 < len && bytes[i + 1] == b'\\' {
                            i += 2;
                            break;
                        }
                        i += 1;
                    }
                }
                // Charset designation: ESC ( X / ESC ) X
                b'(' | b')' | b'*' | b'+' => {
                    i = (i + 3).min(len);
                }
                _ => {
                    i += 2;
                }
            }
            continue;
        }

        if b == b'\r' {
            pending_cr = true;
            i += 1;
            continue;
        }
        if b == b'\n' {
            flush_line(&mut lines, &mut cur_line);
            pending_cr = false;
            if let Some(r) = last_row {
                last_row = Some(r.saturating_add(1));
            }
            i += 1;
            continue;
        }
        if b == 0x08 {
            cur_line.pop();
            i += 1;
            continue;
        }
        if b < 0x20 && b != b'\t' {
            i += 1;
            continue;
        }
        if b == 0x7f {
            i += 1;
            continue;
        }

        // 解码一个完整 UTF-8 字符
        let ch = raw[i..].chars().next().unwrap();
        if pending_cr {
            cur_line.clear();
            pending_cr = false;
        }
        cur_line.push(ch);
        i += ch.len_utf8();
    }

    if !cur_line.is_empty() {
        flush_line(&mut lines, &mut cur_line);
    }

    // 折叠连续多余空行（最多保留 1 个空行）并裁剪首尾纯空行
    let mut result_lines: Vec<String> = Vec::with_capacity(lines.len());
    let mut prev_empty = false;
    for line in lines {
        let is_empty = line.is_empty();
        if is_empty {
            if !prev_empty && !result_lines.is_empty() {
                result_lines.push(line);
            }
        } else {
            result_lines.push(line);
        }
        prev_empty = is_empty;
    }
    while result_lines.last().is_some_and(String::is_empty) {
        result_lines.pop();
    }
    result_lines.join("\n")
}

pub fn normalize_shell_choice(raw: Option<&str>) -> String {
    match raw.unwrap_or("auto").trim().to_ascii_lowercase().as_str() {
        "cmd" => "cmd".to_owned(),
        "powershell" | "ps" => "powershell".to_owned(),
        "pwsh" => "pwsh".to_owned(),
        "bash" => "bash".to_owned(),
        "sh" => "sh".to_owned(),
        _ => {
            #[cfg(windows)]
            {
                "powershell".to_owned()
            }
            #[cfg(not(windows))]
            {
                "bash".to_owned()
            }
        }
    }
}

/// 智能解码非 PTY 管道字节（优先 UTF-8，回退中文 Windows GB18030），并规范化换行为 `\r\n`。
#[cfg(any(windows, test))]
pub fn decode_pipe_output_for_xterm(raw: &[u8]) -> Vec<u8> {
    let text = match std::str::from_utf8(raw) {
        Ok(s) => std::borrow::Cow::Borrowed(s),
        Err(_) => {
            let (decoded, _, _) = encoding_rs::GB18030.decode(raw);
            decoded
        }
    };
    let mut out = Vec::with_capacity(text.len() + 16);
    let bytes = text.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'\n' && (i == 0 || bytes[i - 1] != b'\r') {
            out.push(b'\r');
        }
        out.push(b);
    }
    out
}

trait TerminalBackend: Send {
    fn mode_name(&self) -> &'static str;
    fn shell_name(&self) -> &str;
    fn write_input(&mut self, data: &[u8]) -> Result<(), String>;
    fn resize(&mut self, cols: u16, rows: u16) -> Result<(), String>;
    fn send_interrupt(&mut self) -> Result<(), String>;
    fn shutdown(&mut self);
}

fn spawn_platform_terminal(
    shell: &str,
    cwd: &Path,
    cols: u16,
    rows: u16,
    out_tx: mpsc::Sender<TerminalOutput>,
) -> Result<Box<dyn TerminalBackend>, String> {
    #[cfg(windows)]
    {
        match win_backend::ConPtyTerminal::try_spawn(shell, cwd, cols, rows, out_tx.clone()) {
            Ok(Some(pty)) => Ok(Box::new(pty)),
            Ok(None) => {
                info!("当前 Windows 版本不支持 ConPTY，自动降级为 Win7 兼容交互式管道终端");
                let pipe = win_backend::PipeShellTerminal::spawn(shell, cwd, out_tx)?;
                Ok(Box::new(pipe))
            }
            Err(err) => {
                warn!(%err, "启动 Windows ConPTY 失败，自动降级为兼容管道终端");
                let pipe = win_backend::PipeShellTerminal::spawn(shell, cwd, out_tx)?;
                Ok(Box::new(pipe))
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        let pty = linux_backend::PosixPtyTerminal::spawn(shell, cwd, cols, rows, out_tx)?;
        Ok(Box::new(pty))
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (shell, cwd, cols, rows, out_tx);
        Err("当前操作系统暂不支持交互式远程终端".to_owned())
    }
}

// ============================================================================
// Windows 实现：动态 ConPTY (Win10 1809+) + 自动降级 Pipe Shell (Win7 SP1 x64)
// ============================================================================

#[cfg(windows)]
mod win_backend {
    use std::ffi::{c_void, OsStr};
    use std::io::{Read, Write};
    use std::mem::{size_of, zeroed};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::process::CommandExt;
    use std::path::Path;
    use std::process::{Child, ChildStdin, Command, Stdio};
    use std::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use tokio::sync::mpsc;

    use super::{decode_pipe_output_for_xterm, TerminalBackend, TerminalOutput};

    type Handle = *mut c_void;
    const INVALID_HANDLE_VALUE: Handle = (-1isize) as Handle;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const EXTENDED_STARTUPINFO_PRESENT: u32 = 0x0008_0000;
    const PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE: usize = 0x0002_0016;
    const HANDLE_FLAG_INHERIT: u32 = 0x0000_0001;
    const STARTF_USESTDHANDLES: u32 = 0x0000_0100;
    const INFINITE: u32 = 0xFFFF_FFFF;

    #[repr(C)]
    #[derive(Copy, Clone)]
    struct Coord {
        x: i16,
        y: i16,
    }

    #[repr(C)]
    struct SecurityAttributes {
        n_length: u32,
        lp_security_descriptor: *mut c_void,
        b_inherit_handle: i32,
    }

    #[repr(C)]
    struct StartupInfoW {
        cb: u32,
        lp_reserved: *mut u16,
        lp_desktop: *mut u16,
        lp_title: *mut u16,
        dw_x: u32,
        dw_y: u32,
        dw_x_size: u32,
        dw_y_size: u32,
        dw_x_count_chars: u32,
        dw_y_count_chars: u32,
        dw_fill_attribute: u32,
        dw_flags: u32,
        w_show_window: u16,
        cb_reserved2: u16,
        lp_reserved2: *mut u8,
        h_std_input: Handle,
        h_std_output: Handle,
        h_std_error: Handle,
    }

    #[repr(C)]
    struct StartupInfoExW {
        startup_info: StartupInfoW,
        lp_attribute_list: *mut c_void,
    }

    #[repr(C)]
    struct ProcessInformation {
        h_process: Handle,
        h_thread: Handle,
        dw_process_id: u32,
        dw_thread_id: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetModuleHandleA(lp_module_name: *const u8) -> *mut c_void;
        fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const u8) -> *const c_void;
        fn CreatePipe(
            h_read_pipe: *mut Handle,
            h_write_pipe: *mut Handle,
            lp_pipe_attributes: *const SecurityAttributes,
            n_size: u32,
        ) -> i32;
        fn SetHandleInformation(h_object: Handle, dw_mask: u32, dw_flags: u32) -> i32;
        fn ReadFile(
            h_file: Handle,
            lp_buffer: *mut u8,
            n_number_of_bytes_to_read: u32,
            lp_number_of_bytes_read: *mut u32,
            lp_overlapped: *mut c_void,
        ) -> i32;
        fn WriteFile(
            h_file: Handle,
            lp_buffer: *const u8,
            n_number_of_bytes_to_write: u32,
            lp_number_of_bytes_written: *mut u32,
            lp_overlapped: *mut c_void,
        ) -> i32;
        fn CloseHandle(h_object: Handle) -> i32;
        fn CreateProcessW(
            lp_application_name: *const u16,
            lp_command_line: *mut u16,
            lp_process_attributes: *const SecurityAttributes,
            lp_thread_attributes: *const SecurityAttributes,
            b_inherit_handles: i32,
            dw_creation_flags: u32,
            lp_environment: *const c_void,
            lp_current_directory: *const u16,
            lp_startup_info: *const StartupInfoW,
            lp_process_information: *mut ProcessInformation,
        ) -> i32;
        fn WaitForSingleObject(h_handle: Handle, dw_milliseconds: u32) -> u32;
        fn GetExitCodeProcess(h_process: Handle, lp_exit_code: *mut u32) -> i32;
        fn GetLastError() -> u32;
    }

    type CreatePseudoConsoleFn = unsafe extern "system" fn(Coord, Handle, Handle, u32, *mut Handle) -> i32;
    type ResizePseudoConsoleFn = unsafe extern "system" fn(Handle, Coord) -> i32;
    type ClosePseudoConsoleFn = unsafe extern "system" fn(Handle);
    type InitAttrListFn = unsafe extern "system" fn(*mut c_void, u32, u32, *mut usize) -> i32;
    type UpdateAttrFn =
        unsafe extern "system" fn(*mut c_void, u32, usize, *const c_void, usize, *mut c_void, *mut usize) -> i32;
    type DeleteAttrListFn = unsafe extern "system" fn(*mut c_void);

    #[derive(Copy, Clone)]
    struct ConPtyApi {
        create_pseudo_console: CreatePseudoConsoleFn,
        resize_pseudo_console: ResizePseudoConsoleFn,
        close_pseudo_console: ClosePseudoConsoleFn,
        init_attr_list: InitAttrListFn,
        update_attr: UpdateAttrFn,
        delete_attr_list: DeleteAttrListFn,
    }

    impl ConPtyApi {
        fn load() -> Option<Self> {
            unsafe {
                let k32 = GetModuleHandleA(b"kernel32.dll\0".as_ptr());
                if k32.is_null() {
                    return None;
                }
                let p_create = GetProcAddress(k32, b"CreatePseudoConsole\0".as_ptr());
                let p_resize = GetProcAddress(k32, b"ResizePseudoConsole\0".as_ptr());
                let p_close = GetProcAddress(k32, b"ClosePseudoConsole\0".as_ptr());
                let p_init = GetProcAddress(k32, b"InitializeProcThreadAttributeList\0".as_ptr());
                let p_update = GetProcAddress(k32, b"UpdateProcThreadAttribute\0".as_ptr());
                let p_delete = GetProcAddress(k32, b"DeleteProcThreadAttributeList\0".as_ptr());
                if p_create.is_null()
                    || p_resize.is_null()
                    || p_close.is_null()
                    || p_init.is_null()
                    || p_update.is_null()
                    || p_delete.is_null()
                {
                    return None;
                }
                Some(Self {
                    create_pseudo_console: std::mem::transmute(p_create),
                    resize_pseudo_console: std::mem::transmute(p_resize),
                    close_pseudo_console: std::mem::transmute(p_close),
                    init_attr_list: std::mem::transmute(p_init),
                    update_attr: std::mem::transmute(p_update),
                    delete_attr_list: std::mem::transmute(p_delete),
                })
            }
        }
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }

    fn kill_pid_tree(pid: u32) {
        if pid == 0 {
            return;
        }
        let _ = Command::new("taskkill")
            .args(["/F", "/T", "/PID", &pid.to_string()])
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }

    fn build_windows_cmdline(shell: &str) -> (String, String) {
        match shell {
            "cmd" => ("cmd".to_owned(), "cmd.exe /K chcp 65001 >nul".to_owned()),
            "pwsh" => ("pwsh".to_owned(), "pwsh.exe -NoLogo".to_owned()),
            _ => (
                "powershell".to_owned(),
                "powershell.exe -NoLogo -NoExit -Command \"$__u=New-Object System.Text.UTF8Encoding($false);[Console]::InputEncoding=$__u;[Console]::OutputEncoding=$__u;$OutputEncoding=$__u;Remove-Variable __u -ErrorAction SilentlyContinue\"".to_owned(),
            ),
        }
    }

    fn close_if_valid(h: &mut Handle) {
        if !h.is_null() && *h != INVALID_HANDLE_VALUE {
            unsafe {
                let _ = CloseHandle(*h);
            }
            *h = null_mut();
        }
    }

    pub struct ConPtyTerminal {
        api: ConPtyApi,
        shell: String,
        hpc: Arc<Mutex<usize>>,
        pty_in_write: Handle,
        pid: u32,
        closed: Arc<AtomicBool>,
    }

    unsafe impl Send for ConPtyTerminal {}

    impl ConPtyTerminal {
        pub fn try_spawn(
            shell: &str,
            cwd: &Path,
            cols: u16,
            rows: u16,
            out_tx: mpsc::Sender<TerminalOutput>,
        ) -> Result<Option<Self>, String> {
            let Some(api) = ConPtyApi::load() else {
                return Ok(None);
            };

            unsafe {
                let mut pty_in_read: Handle = null_mut();
                let mut pty_in_write: Handle = null_mut();
                let mut pty_out_read: Handle = null_mut();
                let mut pty_out_write: Handle = null_mut();

                if CreatePipe(&mut pty_in_read, &mut pty_in_write, null(), 0) == 0 {
                    return Err(format!("CreatePipe(in) 失败: error={}", GetLastError()));
                }
                if CreatePipe(&mut pty_out_read, &mut pty_out_write, null(), 0) == 0 {
                    close_if_valid(&mut pty_in_read);
                    close_if_valid(&mut pty_in_write);
                    return Err(format!("CreatePipe(out) 失败: error={}", GetLastError()));
                }
                let _ = SetHandleInformation(pty_in_write, HANDLE_FLAG_INHERIT, 0);
                let _ = SetHandleInformation(pty_out_read, HANDLE_FLAG_INHERIT, 0);

                let mut hpc: Handle = null_mut();
                let hr = (api.create_pseudo_console)(
                    Coord {
                        x: cols as i16,
                        y: rows as i16,
                    },
                    pty_in_read,
                    pty_out_write,
                    0,
                    &mut hpc,
                );
                if hr < 0 || hpc.is_null() {
                    close_if_valid(&mut pty_in_read);
                    close_if_valid(&mut pty_in_write);
                    close_if_valid(&mut pty_out_read);
                    close_if_valid(&mut pty_out_write);
                    return Err(format!("CreatePseudoConsole 失败: HRESULT=0x{:08x}", hr as u32));
                }

                // 准备 PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE 属性列表
                let mut attr_size: usize = 0;
                let _ = (api.init_attr_list)(null_mut(), 1, 0, &mut attr_size);
                if attr_size == 0 {
                    (api.close_pseudo_console)(hpc);
                    close_if_valid(&mut pty_in_read);
                    close_if_valid(&mut pty_in_write);
                    close_if_valid(&mut pty_out_read);
                    close_if_valid(&mut pty_out_write);
                    return Err("InitializeProcThreadAttributeList 返回 0 字节".to_owned());
                }

                let mut attr_buf = vec![0u8; attr_size];
                if (api.init_attr_list)(attr_buf.as_mut_ptr() as *mut c_void, 1, 0, &mut attr_size) == 0 {
                    (api.close_pseudo_console)(hpc);
                    close_if_valid(&mut pty_in_read);
                    close_if_valid(&mut pty_in_write);
                    close_if_valid(&mut pty_out_read);
                    close_if_valid(&mut pty_out_write);
                    return Err(format!(
                        "InitializeProcThreadAttributeList 失败: error={}",
                        GetLastError()
                    ));
                }

                // 关键：PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE 的 lpValue 直接传 hpc 值本身，而非 &hpc
                if (api.update_attr)(
                    attr_buf.as_mut_ptr() as *mut c_void,
                    0,
                    PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
                    hpc as *const c_void,
                    size_of::<Handle>(),
                    null_mut(),
                    null_mut(),
                ) == 0
                {
                    (api.delete_attr_list)(attr_buf.as_mut_ptr() as *mut c_void);
                    (api.close_pseudo_console)(hpc);
                    close_if_valid(&mut pty_in_read);
                    close_if_valid(&mut pty_in_write);
                    close_if_valid(&mut pty_out_read);
                    close_if_valid(&mut pty_out_write);
                    return Err(format!(
                        "UpdateProcThreadAttribute(PSEUDOCONSOLE) 失败: error={}",
                        GetLastError()
                    ));
                }

                let mut si: StartupInfoExW = zeroed();
                si.startup_info.cb = size_of::<StartupInfoExW>() as u32;
                // 关键：当 pzagent 自身作为后台服务/重定向管道进程运行时，必须设置 STARTF_USESTDHANDLES
                // 且将 hStd* 保持为 NULL，强制子进程将 stdin/stdout/stderr 绑定到 ConPTY 而非父进程管道。
                si.startup_info.dw_flags = STARTF_USESTDHANDLES;
                si.lp_attribute_list = attr_buf.as_mut_ptr() as *mut c_void;

                let (resolved_shell, cmdline_str) = build_windows_cmdline(shell);
                let mut cmdline = to_wide_null(&cmdline_str);
                let cwd_wide = to_wide_null(&cwd.to_string_lossy());
                let mut pi: ProcessInformation = zeroed();

                // 注意：ConPTY 本身无可见窗口，且 Win10 上与 CREATE_NO_WINDOW 同传会导致进程脱离伪控制台无输出，
                // 因此此处必须仅传 EXTENDED_STARTUPINFO_PRESENT。
                let created = CreateProcessW(
                    null(),
                    cmdline.as_mut_ptr(),
                    null(),
                    null(),
                    0,
                    EXTENDED_STARTUPINFO_PRESENT,
                    null(),
                    cwd_wide.as_ptr(),
                    &si.startup_info as *const StartupInfoW,
                    &mut pi,
                );

                (api.delete_attr_list)(attr_buf.as_mut_ptr() as *mut c_void);
                // 进程启动后立即关闭子端句柄，避免 ConPTY 退出后管道永不 EOF
                close_if_valid(&mut pty_in_read);
                close_if_valid(&mut pty_out_write);

                if created == 0 {
                    let err = GetLastError();
                    (api.close_pseudo_console)(hpc);
                    close_if_valid(&mut pty_in_write);
                    close_if_valid(&mut pty_out_read);
                    return Err(format!("CreateProcessW({resolved_shell}) 失败: error={err}"));
                }

                let pid = pi.dw_process_id;
                let h_process_usize = pi.h_process as usize;
                let h_thread_usize = pi.h_thread as usize;
                let out_read_usize = pty_out_read as usize;
                let closed = Arc::new(AtomicBool::new(false));
                let shared_hpc = Arc::new(Mutex::new(hpc as usize));

                // 输出读取线程：持续把 ConPTY UTF-8 VT100 字节流推送给 WebSocket
                let read_tx = out_tx.clone();
                let read_closed = Arc::clone(&closed);
                let reader_handle = std::thread::Builder::new()
                    .name(format!("pzagent-conpty-out-{pid}"))
                    .spawn(move || {
                        let mut h_out = out_read_usize as Handle;
                        let mut buf = [0u8; 8192];
                        loop {
                            let mut n_read: u32 = 0;
                            let ok = ReadFile(
                                h_out,
                                buf.as_mut_ptr(),
                                buf.len() as u32,
                                &mut n_read,
                                null_mut(),
                            );
                            if ok == 0 || n_read == 0 {
                                break;
                            }
                            if read_closed.load(Ordering::SeqCst) {
                                // 主动关闭时持续排空直到 EOF，防止 ClosePseudoConsole 阻塞
                                continue;
                            }
                            if read_tx
                                .blocking_send(TerminalOutput::Data(buf[..n_read as usize].to_vec()))
                                .is_err()
                            {
                                break;
                            }
                        }
                        close_if_valid(&mut h_out);
                    })
                    .map_err(|e| format!("启动 ConPTY 输出线程失败: {e}"))?;

                // 进程退出监听线程：子进程退出后先关闭 PseudoConsole 促使输出管道排空至 EOF，
                // 等待读取线程把最后一批输出全部推送完，最后再通知前端 Exit，避免丢失末尾输出。
                let wait_tx = out_tx;
                let wait_closed = Arc::clone(&closed);
                let wait_hpc = Arc::clone(&shared_hpc);
                let close_fn = api.close_pseudo_console;
                std::thread::Builder::new()
                    .name(format!("pzagent-conpty-wait-{pid}"))
                    .spawn(move || {
                        let mut h_proc = h_process_usize as Handle;
                        let mut h_thr = h_thread_usize as Handle;
                        let _ = WaitForSingleObject(h_proc, INFINITE);
                        let mut exit_code: u32 = 0;
                        let _ = GetExitCodeProcess(h_proc, &mut exit_code);
                        close_if_valid(&mut h_thr);
                        close_if_valid(&mut h_proc);

                        let hpc_to_close = {
                            let mut guard = wait_hpc.lock().unwrap();
                            std::mem::replace(&mut *guard, 0)
                        };
                        if hpc_to_close != 0 {
                            close_fn(hpc_to_close as Handle);
                        }
                        let _ = reader_handle.join();

                        if !wait_closed.load(Ordering::SeqCst) {
                            let _ = wait_tx.blocking_send(TerminalOutput::Exit {
                                code: Some(exit_code as i32),
                                reason: format!("终端进程已退出 (code={})", exit_code as i32),
                            });
                        }
                    })
                    .map_err(|e| format!("启动 ConPTY 退出监听线程失败: {e}"))?;

                Ok(Some(Self {
                    api,
                    shell: resolved_shell,
                    hpc: shared_hpc,
                    pty_in_write,
                    pid,
                    closed,
                }))
            }
        }
    }

    impl TerminalBackend for ConPtyTerminal {
        fn mode_name(&self) -> &'static str {
            "conpty"
        }

        fn shell_name(&self) -> &str {
            &self.shell
        }

        fn write_input(&mut self, data: &[u8]) -> Result<(), String> {
            if self.pty_in_write.is_null() || data.is_empty() {
                return Ok(());
            }
            let mut offset = 0usize;
            while offset < data.len() {
                let mut written: u32 = 0;
                let ok = unsafe {
                    WriteFile(
                        self.pty_in_write,
                        data[offset..].as_ptr(),
                        (data.len() - offset).min(u32::MAX as usize) as u32,
                        &mut written,
                        null_mut(),
                    )
                };
                if ok == 0 {
                    return Err(format!("写入 ConPTY 输入失败: error={}", unsafe { GetLastError() }));
                }
                if written == 0 {
                    break;
                }
                offset += written as usize;
            }
            Ok(())
        }

        fn resize(&mut self, cols: u16, rows: u16) -> Result<(), String> {
            let guard = self.hpc.lock().unwrap();
            let hpc_usize = *guard;
            if hpc_usize == 0 {
                return Ok(());
            }
            let hr = unsafe {
                (self.api.resize_pseudo_console)(
                    hpc_usize as Handle,
                    Coord {
                        x: cols as i16,
                        y: rows as i16,
                    },
                )
            };
            if hr < 0 {
                return Err(format!("ResizePseudoConsole 失败: HRESULT=0x{:08x}", hr as u32));
            }
            Ok(())
        }

        fn send_interrupt(&mut self) -> Result<(), String> {
            self.write_input(&[0x03])
        }

        fn shutdown(&mut self) {
            if self.closed.swap(true, Ordering::SeqCst) {
                return;
            }
            close_if_valid(&mut self.pty_in_write);
            let hpc_ref = Arc::clone(&self.hpc);
            let pid = self.pid;
            let close_fn = self.api.close_pseudo_console;
            // 在后台线程异步清扫进程树与 ClosePseudoConsole，绝不阻塞 WebSocket 事件循环
            let _ = std::thread::Builder::new()
                .name(format!("pzagent-conpty-close-{pid}"))
                .spawn(move || {
                    kill_pid_tree(pid);
                    let hpc_usize = {
                        let mut guard = hpc_ref.lock().unwrap();
                        std::mem::replace(&mut *guard, 0)
                    };
                    if hpc_usize != 0 {
                        unsafe {
                            close_fn(hpc_usize as Handle);
                        }
                    }
                });
        }
    }

    impl Drop for ConPtyTerminal {
        fn drop(&mut self) {
            self.shutdown();
        }
    }

    // ------------------------------------------------------------------------
    // Windows 7 SP1 x64 自动降级：常驻交互式管道 Shell（支持本地回显、行编辑与 cd 持久会话）
    // ------------------------------------------------------------------------

    pub struct PipeShellTerminal {
        shell: String,
        child: Option<Child>,
        stdin: Option<ChildStdin>,
        line_buf: Vec<u8>,
        out_tx: mpsc::Sender<TerminalOutput>,
        closed: Arc<AtomicBool>,
    }

    impl PipeShellTerminal {
        pub fn spawn(
            shell: &str,
            cwd: &Path,
            out_tx: mpsc::Sender<TerminalOutput>,
        ) -> Result<Self, String> {
            let (resolved_shell, mut cmd) = match shell {
                "cmd" => {
                    let mut c = Command::new("cmd.exe");
                    c.args(["/K", "chcp 65001 >nul"]);
                    ("cmd".to_owned(), c)
                }
                _ => {
                    let mut c = Command::new("powershell.exe");
                    c.args([
                        "-NoLogo",
                        "-NoExit",
                        "-Command",
                        "-",
                    ]);
                    ("powershell".to_owned(), c)
                }
            };

            cmd.current_dir(cwd)
                .creation_flags(CREATE_NO_WINDOW)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());

            let mut child = cmd
                .spawn()
                .map_err(|e| format!("启动兼容管道终端({resolved_shell})失败: {e}"))?;
            let stdin = child.stdin.take();
            let stdout = child.stdout.take();
            let stderr = child.stderr.take();
            let closed = Arc::new(AtomicBool::new(false));

            let banner = format!(
                "\x1b[33m[Win7 兼容管道终端 · {} · 工作目录: {}]\x1b[0m\r\n",
                resolved_shell,
                cwd.display()
            );
            let _ = out_tx.try_send(TerminalOutput::Data(banner.into_bytes()));

            if let Some(mut out) = stdout {
                let tx = out_tx.clone();
                let flag = Arc::clone(&closed);
                std::thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    loop {
                        match out.read(&mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if flag.load(Ordering::SeqCst) {
                                    break;
                                }
                                let encoded = decode_pipe_output_for_xterm(&buf[..n]);
                                if tx.blocking_send(TerminalOutput::Data(encoded)).is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    if !flag.load(Ordering::SeqCst) {
                        let _ = tx.blocking_send(TerminalOutput::Exit {
                            code: None,
                            reason: "终端会话已结束".to_owned(),
                        });
                    }
                });
            }

            if let Some(mut err_stream) = stderr {
                let tx = out_tx.clone();
                let flag = Arc::clone(&closed);
                std::thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    loop {
                        match err_stream.read(&mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if flag.load(Ordering::SeqCst) {
                                    break;
                                }
                                let encoded = decode_pipe_output_for_xterm(&buf[..n]);
                                if tx.blocking_send(TerminalOutput::Data(encoded)).is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }

            Ok(Self {
                shell: resolved_shell,
                child: Some(child),
                stdin,
                line_buf: Vec::new(),
                out_tx,
                closed,
            })
        }
    }

    impl TerminalBackend for PipeShellTerminal {
        fn mode_name(&self) -> &'static str {
            "pipe"
        }

        fn shell_name(&self) -> &str {
            &self.shell
        }

        fn write_input(&mut self, data: &[u8]) -> Result<(), String> {
            let mut echo = Vec::new();
            for &b in data {
                match b {
                    0x03 => {
                        self.line_buf.clear();
                        let _ = self.out_tx.try_send(TerminalOutput::Data(b"^C\r\n".to_vec()));
                        let _ = self.send_interrupt();
                    }
                    b'\r' | b'\n' => {
                        echo.extend_from_slice(b"\r\n");
                        if let Some(ref mut stdin) = self.stdin {
                            stdin
                                .write_all(&self.line_buf)
                                .and_then(|_| stdin.write_all(b"\r\n"))
                                .and_then(|_| stdin.flush())
                                .map_err(|e| format!("写入管道终端失败: {e}"))?;
                        }
                        self.line_buf.clear();
                    }
                    0x7f | 0x08 => {
                        if !self.line_buf.is_empty() {
                            // 按 UTF-8 字符边界回退
                            while let Some(last) = self.line_buf.pop() {
                                if (last & 0b1100_0000) != 0b1000_0000 {
                                    break;
                                }
                            }
                            echo.extend_from_slice(b"\x08 \x08");
                        }
                    }
                    other => {
                        self.line_buf.push(other);
                        echo.push(other);
                    }
                }
            }
            if !echo.is_empty() {
                let _ = self.out_tx.try_send(TerminalOutput::Data(echo));
            }
            Ok(())
        }

        fn resize(&mut self, _cols: u16, _rows: u16) -> Result<(), String> {
            Ok(())
        }

        fn send_interrupt(&mut self) -> Result<(), String> {
            // Win7 管道无 ConPTY 信号通道；发送空行提示（强杀子命令需用户重连会话）
            Ok(())
        }

        fn shutdown(&mut self) {
            if self.closed.swap(true, Ordering::SeqCst) {
                return;
            }
            self.stdin = None;
            if let Some(mut child) = self.child.take() {
                let pid = child.id();
                kill_pid_tree(pid);
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    impl Drop for PipeShellTerminal {
        fn drop(&mut self) {
            self.shutdown();
        }
    }
}

// ============================================================================
// Linux 实现：原生 POSIX PTY（posix_openpt + TIOCSCTTY + TIOCSWINSZ，零额外依赖）
// ============================================================================

#[cfg(target_os = "linux")]
mod linux_backend {
    use std::ffi::{c_void, CStr};
    use std::os::unix::process::CommandExt;
    use std::path::Path;
    use std::process::{Child, Command};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    use tokio::sync::mpsc;

    use super::{TerminalBackend, TerminalOutput};

    const O_RDWR: i32 = 2;
    const O_NOCTTY: i32 = 0x100;
    const TIOCSCTTY: u64 = 0x540E;
    const TIOCSWINSZ: u64 = 0x5414;
    const SIGKILL: i32 = 9;

    #[repr(C)]
    struct Winsize {
        ws_row: u16,
        ws_col: u16,
        ws_xpixel: u16,
        ws_ypixel: u16,
    }

    extern "C" {
        fn posix_openpt(flags: i32) -> i32;
        fn grantpt(fd: i32) -> i32;
        fn unlockpt(fd: i32) -> i32;
        fn ptsname_r(fd: i32, buf: *mut i8, buflen: usize) -> i32;
        fn open(path: *const i8, oflag: i32, ...) -> i32;
        fn read(fd: i32, buf: *mut c_void, count: usize) -> isize;
        fn write(fd: i32, buf: *const c_void, count: usize) -> isize;
        fn close(fd: i32) -> i32;
        fn dup2(oldfd: i32, newfd: i32) -> i32;
        fn setsid() -> i32;
        fn ioctl(fd: i32, request: u64, ...) -> i32;
        fn kill(pid: i32, sig: i32) -> i32;
    }

    pub struct PosixPtyTerminal {
        shell: String,
        master_fd: i32,
        child: Option<Child>,
        closed: Arc<AtomicBool>,
    }

    impl PosixPtyTerminal {
        pub fn spawn(
            shell: &str,
            cwd: &Path,
            cols: u16,
            rows: u16,
            out_tx: mpsc::Sender<TerminalOutput>,
        ) -> Result<Self, String> {
            let (resolved_shell, bin_path) = match shell {
                "sh" => ("sh".to_owned(), "/bin/sh"),
                _ => {
                    if Path::new("/bin/bash").exists() {
                        ("bash".to_owned(), "/bin/bash")
                    } else {
                        ("sh".to_owned(), "/bin/sh")
                    }
                }
            };

            let master_fd = unsafe { posix_openpt(O_RDWR | O_NOCTTY) };
            if master_fd < 0 {
                return Err("posix_openpt 创建伪终端失败".to_owned());
            }
            if unsafe { grantpt(master_fd) } != 0 || unsafe { unlockpt(master_fd) } != 0 {
                unsafe { close(master_fd) };
                return Err("grantpt/unlockpt 授权伪终端失败".to_owned());
            }

            let mut name_buf = [0i8; 256];
            if unsafe { ptsname_r(master_fd, name_buf.as_mut_ptr(), name_buf.len()) } != 0 {
                unsafe { close(master_fd) };
                return Err("ptsname_r 获取伪终端设备路径失败".to_owned());
            }
            let slave_path_c = unsafe { CStr::from_ptr(name_buf.as_ptr()) }.to_owned();
            let slave_fd = unsafe { open(slave_path_c.as_ptr(), O_RDWR | O_NOCTTY) };
            if slave_fd < 0 {
                unsafe { close(master_fd) };
                return Err("打开 PTY 从设备失败".to_owned());
            }

            let ws = Winsize {
                ws_row: rows,
                ws_col: cols,
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            unsafe {
                let _ = ioctl(master_fd, TIOCSWINSZ, &ws as *const Winsize);
            }

            let mut cmd = Command::new(bin_path);
            if resolved_shell == "bash" {
                cmd.arg("-i");
            }
            cmd.current_dir(cwd)
                .env("TERM", "xterm-256color")
                .env("COLORTERM", "truecolor");

            let slave_for_child = slave_fd;
            let master_for_child = master_fd;
            unsafe {
                cmd.pre_exec(move || {
                    let _ = close(master_for_child);
                    if setsid() < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    let _ = ioctl(slave_for_child, TIOCSCTTY, 0i32);
                    let _ = dup2(slave_for_child, 0);
                    let _ = dup2(slave_for_child, 1);
                    let _ = dup2(slave_for_child, 2);
                    if slave_for_child > 2 {
                        let _ = close(slave_for_child);
                    }
                    Ok(())
                });
            }

            let child_res = cmd.spawn();
            unsafe {
                let _ = close(slave_fd);
            }
            let child = match child_res {
                Ok(c) => c,
                Err(err) => {
                    unsafe { close(master_fd) };
                    return Err(format!("启动 Linux PTY ({resolved_shell}) 失败: {err}"));
                }
            };

            let closed = Arc::new(AtomicBool::new(false));
            let read_closed = Arc::clone(&closed);
            let read_fd = master_fd;
            std::thread::Builder::new()
                .name(format!("pzagent-pty-out-{}", child.id()))
                .spawn(move || {
                    let mut buf = [0u8; 8192];
                    loop {
                        let n = unsafe {
                            read(read_fd, buf.as_mut_ptr() as *mut c_void, buf.len())
                        };
                        if n <= 0 {
                            break;
                        }
                        if read_closed.load(Ordering::SeqCst) {
                            break;
                        }
                        if out_tx
                            .blocking_send(TerminalOutput::Data(buf[..n as usize].to_vec()))
                            .is_err()
                        {
                            break;
                        }
                    }
                    if !read_closed.load(Ordering::SeqCst) {
                        let _ = out_tx.blocking_send(TerminalOutput::Exit {
                            code: None,
                            reason: "终端进程已退出".to_owned(),
                        });
                    }
                })
                .map_err(|e| format!("启动 PTY 读取线程失败: {e}"))?;

            Ok(Self {
                shell: resolved_shell,
                master_fd,
                child: Some(child),
                closed,
            })
        }
    }

    impl TerminalBackend for PosixPtyTerminal {
        fn mode_name(&self) -> &'static str {
            "pty"
        }

        fn shell_name(&self) -> &str {
            &self.shell
        }

        fn write_input(&mut self, data: &[u8]) -> Result<(), String> {
            if self.master_fd < 0 || data.is_empty() {
                return Ok(());
            }
            let mut offset = 0usize;
            while offset < data.len() {
                let n = unsafe {
                    write(
                        self.master_fd,
                        data[offset..].as_ptr() as *const c_void,
                        data.len() - offset,
                    )
                };
                if n < 0 {
                    return Err("写入 Linux PTY 失败".to_owned());
                }
                if n == 0 {
                    break;
                }
                offset += n as usize;
            }
            Ok(())
        }

        fn resize(&mut self, cols: u16, rows: u16) -> Result<(), String> {
            if self.master_fd < 0 {
                return Ok(());
            }
            let ws = Winsize {
                ws_row: rows,
                ws_col: cols,
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            unsafe {
                let _ = ioctl(self.master_fd, TIOCSWINSZ, &ws as *const Winsize);
            }
            Ok(())
        }

        fn send_interrupt(&mut self) -> Result<(), String> {
            self.write_input(&[0x03])
        }

        fn shutdown(&mut self) {
            if self.closed.swap(true, Ordering::SeqCst) {
                return;
            }
            if let Some(mut child) = self.child.take() {
                let pid = child.id() as i32;
                unsafe {
                    let _ = kill(-pid, SIGKILL);
                }
                let _ = child.kill();
                let _ = child.wait();
            }
            if self.master_fd >= 0 {
                unsafe {
                    let _ = close(self.master_fd);
                }
                self.master_fd = -1;
            }
        }
    }

    impl Drop for PosixPtyTerminal {
        fn drop(&mut self) {
            self.shutdown();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_shell_choice_safely() {
        assert_eq!(normalize_shell_choice(Some("CMD")), "cmd");
        assert_eq!(normalize_shell_choice(Some("powershell")), "powershell");
        assert_eq!(normalize_shell_choice(Some("bash")), "bash");
        assert_eq!(normalize_shell_choice(Some("sh")), "sh");
        #[cfg(windows)]
        assert_eq!(normalize_shell_choice(None), "powershell");
        #[cfg(not(windows))]
        assert_eq!(normalize_shell_choice(None), "bash");
    }

    #[test]
    fn decodes_gb18030_and_normalizes_crlf_for_xterm() {
        let (gbk, _, _) = encoding_rs::GB18030.encode("目录列表\n第二行\r\n");
        let out = decode_pipe_output_for_xterm(&gbk);
        assert_eq!(String::from_utf8(out).unwrap(), "目录列表\r\n第二行\r\n");
    }

    #[cfg(windows)]
    #[test]
    fn conpty_roundtrips_echo_command_and_exits_cleanly() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let (tx, mut rx) = mpsc::channel(128);
            let cwd = std::env::temp_dir();
            let mut term =
                spawn_platform_terminal("cmd", &cwd, 100, 30, tx).expect("spawn terminal");
            let mode = term.mode_name();
            assert_eq!(mode, "conpty", "expected ConPTY on Win10+, got {mode}");

            term.resize(120, 36).expect("resize");
            term.write_input("echo PZAGENT_PTY_OK_99_你好终端\r\n".as_bytes())
                .expect("write input");

            let mut collected = String::new();
            let mut exited_early: Option<String> = None;
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(8);
            while tokio::time::Instant::now() < deadline {
                match tokio::time::timeout(std::time::Duration::from_millis(500), rx.recv()).await {
                    Ok(Some(TerminalOutput::Data(bytes))) => {
                        collected.push_str(&String::from_utf8_lossy(&bytes));
                        if collected.contains("PZAGENT_PTY_OK_99_你好终端") {
                            break;
                        }
                    }
                    Ok(Some(TerminalOutput::Exit { code, reason })) => {
                        exited_early = Some(format!("code={code:?}, reason={reason}"));
                        break;
                    }
                    Ok(None) => {
                        exited_early = Some("channel closed".to_owned());
                        break;
                    }
                    Err(_) => {}
                }
            }
            assert!(
                collected.contains("PZAGENT_PTY_OK_99_你好终端"),
                "expected marker in terminal output (exited_early={exited_early:?}), got: {collected:?}"
            );

            // 验证退出指令能干净触发 Exit 事件
            term.write_input(b"exit\r\n").expect("write exit");
            let mut got_exit = false;
            let exit_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
            while tokio::time::Instant::now() < exit_deadline {
                match tokio::time::timeout(std::time::Duration::from_millis(300), rx.recv()).await {
                    Ok(Some(TerminalOutput::Exit { .. })) => {
                        got_exit = true;
                        break;
                    }
                    Ok(Some(TerminalOutput::Data(_))) => {}
                    Ok(None) | Err(_) => {}
                }
            }
            term.shutdown();
            assert!(got_exit, "expected Exit event after sending exit");
        });
    }

    #[cfg(windows)]
    #[test]
    fn conpty_powershell_preserves_cwd_and_utf8() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let (tx, mut rx) = mpsc::channel(256);
            let cwd = std::env::temp_dir();
            let mut term = spawn_platform_terminal("powershell", &cwd, 120, 36, tx)
                .expect("spawn powershell conpty");
            assert_eq!(term.mode_name(), "conpty");
            assert_eq!(term.shell_name(), "powershell");

            // 等待 PowerShell 提示符就绪后再发送两条跨状态命令
            term.write_input("Write-Output 'PS_UTF8_你好终端'\r\n".as_bytes())
                .expect("write powershell command");

            let mut collected = String::new();
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(12);
            while tokio::time::Instant::now() < deadline {
                match tokio::time::timeout(std::time::Duration::from_millis(500), rx.recv()).await {
                    Ok(Some(TerminalOutput::Data(bytes))) => {
                        collected.push_str(&String::from_utf8_lossy(&bytes));
                        if collected.contains("PS_UTF8_你好终端") {
                            break;
                        }
                    }
                    Ok(Some(TerminalOutput::Exit { .. })) | Ok(None) => break,
                    Err(_) => {}
                }
            }
            term.shutdown();
            assert!(
                collected.contains("PS_UTF8_你好终端"),
                "expected PowerShell UTF-8 output, got: {collected:?}"
            );
        });
    }

    #[test]
    fn clean_terminal_output_handles_conpty_vt100_and_progress_cr() {
        let raw = "\x1b[?25l\x1b]0;C:\\Windows\\cmd.exe\x07\x1b[2J\x1b[Hhello\x1b[1Cworld\x1b[2;1H\x1b[32m10%\r50%\r100% done\x1b[0m\r\nnext line   \r\n";
        let cleaned = clean_terminal_output(raw);
        assert_eq!(cleaned, "hello world\n100% done\nnext line");
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn managed_powershell_session_persists_state_exit_codes_and_interactive_input() {
        let tmp = std::env::temp_dir().join(format!("pzterm-ps-test-{}", Uuid::new_v4()));
        let sub = tmp.join("subdir");
        std::fs::create_dir_all(&sub).unwrap();

        let mgr = TerminalManager::new(tmp.clone(), "tok".to_owned());
        let opened = mgr
            .open_session(OpenTerminalSessionRequest {
                shell: Some("powershell".to_owned()),
                cwd: None,
                cols: None,
                rows: None,
                idle_timeout_secs: Some(300),
            })
            .await
            .expect("open powershell managed session");
        assert_eq!(opened.shell, "powershell");
        assert!(!opened.exited);

        // 1) 修改工作目录 + 环境变量 + 本地变量，验证跨命令持久化
        let r1 = mgr
            .exec_in_session(
                &opened.session_id,
                ExecTerminalRequest {
                    command: "cd subdir\n$env:PZ_TEST_ENV = 'hello_pty_中文'\n$my_local = 42\nWrite-Output 'step1_ok'".to_owned(),
                    timeout_seconds: Some(20),
                    max_chars: None,
                },
            )
            .await
            .expect("exec step1");
        assert!(r1.completed, "r1 should complete: {r1:?}");
        assert!(r1.succeeded, "r1 should succeed: {r1:?}");
        assert_eq!(r1.return_code, Some(0));
        assert!(r1.output.contains("step1_ok"), "r1.output={:?}", r1.output);
        assert!(
            r1.cwd
                .as_deref()
                .is_some_and(|c| c.to_ascii_lowercase().ends_with("subdir")),
            "expected cwd in subdir, got {:?}",
            r1.cwd
        );

        // 2) 第二条命令验证目录、环境变量、本地变量依然保留
        let r2 = mgr
            .exec_in_session(
                &opened.session_id,
                ExecTerminalRequest {
                    command: "Write-Output \"ENV=$($env:PZ_TEST_ENV) LOCAL=$my_local PWD=$((Get-Location).Path)\"".to_owned(),
                    timeout_seconds: Some(20),
                    max_chars: None,
                },
            )
            .await
            .expect("exec step2");
        assert!(r2.completed && r2.succeeded, "r2={r2:?}");
        assert!(
            r2.output.contains("ENV=hello_pty_中文 LOCAL=42"),
            "state did not persist! r2.output={:?}",
            r2.output
        );

        // 3) 验证非零退出码精确捕获
        let r3 = mgr
            .exec_in_session(
                &opened.session_id,
                ExecTerminalRequest {
                    command: "cmd /c exit 7".to_owned(),
                    timeout_seconds: Some(20),
                    max_chars: None,
                },
            )
            .await
            .expect("exec step3");
        assert!(r3.completed, "r3={r3:?}");
        assert!(!r3.succeeded, "r3 should report non-zero failure: {r3:?}");
        assert_eq!(r3.return_code, Some(7), "expected rc=7, got {:?}", r3.return_code);

        // 4) 验证交互输入场景：Read-Host 挂起超时不杀进程，再用 send_input 回答并继续读结果
        let r4 = mgr
            .exec_in_session(
                &opened.session_id,
                ExecTerminalRequest {
                    command: "$ans = Read-Host 'CONFIRM_PROMPT'; Write-Output \"GOT_ANS=$ans\"".to_owned(),
                    timeout_seconds: Some(2),
                    max_chars: None,
                },
            )
            .await
            .expect("exec step4 interactive prompt");
        assert!(r4.timed_out && !r4.completed, "expected interactive wait timeout: {r4:?}");
        assert!(!r4.exited, "session must stay alive after exec timeout");
        assert!(
            r4.output.contains("CONFIRM_PROMPT"),
            "expected prompt in partial output, got {:?}",
            r4.output
        );

        let s4 = mgr
            .send_input_to_session(
                &opened.session_id,
                SendTerminalInputRequest {
                    input: Some("YES_INTERACTIVE".to_owned()),
                    append_newline: true,
                    wait_ms: Some(3000),
                    ..Default::default()
                },
            )
            .await
            .expect("send interactive reply");
        assert!(
            s4.output.contains("GOT_ANS=YES_INTERACTIVE"),
            "expected interactive answer echoed back, got {:?}",
            s4.output
        );

        // 5) 关闭会话
        let closed = mgr.close_session(&opened.session_id).expect("close");
        assert!(closed.closed);
        assert!(mgr.list_sessions().items.is_empty());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn managed_cmd_session_persists_cd_env_and_exit_code() {
        let tmp = std::env::temp_dir().join(format!("pzterm-cmd-test-{}", Uuid::new_v4()));
        let sub = tmp.join("work");
        std::fs::create_dir_all(&sub).unwrap();

        let mgr = TerminalManager::new(tmp.clone(), "tok".to_owned());
        let opened = mgr
            .open_session(OpenTerminalSessionRequest {
                shell: Some("cmd".to_owned()),
                cwd: None,
                cols: None,
                rows: None,
                idle_timeout_secs: Some(300),
            })
            .await
            .expect("open cmd managed session");
        assert_eq!(opened.shell, "cmd");

        let r1 = mgr
            .exec_in_session(
                &opened.session_id,
                ExecTerminalRequest {
                    command: "cd work && set MY_CMD_VAR=ok_cmd_123".to_owned(),
                    timeout_seconds: Some(15),
                    max_chars: None,
                },
            )
            .await
            .expect("cmd step1");
        assert!(r1.completed && r1.succeeded, "cmd r1={r1:?}");
        assert!(
            r1.cwd
                .as_deref()
                .is_some_and(|c| c.to_ascii_lowercase().ends_with("work")),
            "cmd cwd={:?}",
            r1.cwd
        );

        let r2 = mgr
            .exec_in_session(
                &opened.session_id,
                ExecTerminalRequest {
                    command: "echo VAR=%MY_CMD_VAR%".to_owned(),
                    timeout_seconds: Some(15),
                    max_chars: None,
                },
            )
            .await
            .expect("cmd step2");
        assert!(r2.completed && r2.succeeded, "cmd r2={r2:?}");
        assert!(r2.output.contains("VAR=ok_cmd_123"), "cmd r2.output={:?}", r2.output);

        let r3 = mgr
            .exec_in_session(
                &opened.session_id,
                ExecTerminalRequest {
                    command: "cmd /c exit 5".to_owned(),
                    timeout_seconds: Some(15),
                    max_chars: None,
                },
            )
            .await
            .expect("cmd step3");
        assert!(r3.completed && !r3.succeeded, "cmd r3={r3:?}");
        assert_eq!(r3.return_code, Some(5), "cmd r3 rc={:?}", r3.return_code);

        let _ = mgr.close_session(&opened.session_id);
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
