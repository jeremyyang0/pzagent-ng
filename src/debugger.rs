//! 远程命令调试执行器（复用 `pzproc-core` 跨平台进程树管控与 UTF-8/GB18030 流式解码，输出 NDJSON）。

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bytes::Bytes;
use chrono::Utc;
use pzproc_core::{
    CancelHandle, ProcessEvent, ProcessRunner, ShellKind, StreamKind, TimeoutPolicy,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::{mpsc, Mutex};
use tokio_stream::wrappers::ReceiverStream;
use tracing::{info, warn};
use uuid::Uuid;

use crate::script_runner::prepare_script_spec;

const DEFAULT_TIMEOUT_SECS: u64 = 60;
const MAX_TIMEOUT_SECS: u64 = 1800;

#[derive(Debug, Clone, Deserialize)]
pub struct DebugCommandRequest {
    pub command: String,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub shell: ShellKind,
    #[serde(default)]
    pub timeout_seconds: Option<u64>,
    #[serde(default)]
    pub env: HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DebugCancelResponse {
    pub ok: bool,
    pub execution_id: String,
    pub cancelled: bool,
}

/// 远程调试命令管理器（独立于测试执行槽位，互不阻塞）。
#[derive(Clone)]
pub struct CommandDebugger {
    workspace_dir: PathBuf,
    running: Arc<Mutex<HashMap<String, CancelHandle>>>,
}

impl CommandDebugger {
    pub fn new(workspace_dir: PathBuf) -> Self {
        Self {
            workspace_dir,
            running: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn resolve_cwd(&self, raw_cwd: Option<&str>) -> Result<PathBuf, String> {
        let candidate = match raw_cwd.map(str::trim).filter(|s| !s.is_empty()) {
            None => self.workspace_dir.clone(),
            Some(raw) => {
                let p = Path::new(raw);
                if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    self.workspace_dir.join(p)
                }
            }
        };
        if !candidate.exists() {
            return Err(format!("工作目录不存在: {}", candidate.display()));
        }
        if !candidate.is_dir() {
            return Err(format!("工作目录不是目录: {}", candidate.display()));
        }
        Ok(candidate)
    }

    pub async fn cancel(&self, execution_id: &str) -> bool {
        let guard = self.running.lock().await;
        if let Some(handle) = guard.get(execution_id) {
            handle.cancel();
            return true;
        }
        false
    }

    /// 异步启动命令并返回 NDJSON 事件流（`started` / `stdout` / `stderr` / `exit` / `error` / `done`）。
    pub fn stream_command(
        &self,
        req: DebugCommandRequest,
    ) -> ReceiverStream<Result<Bytes, std::io::Error>> {
        let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(128);
        let debugger = self.clone();

        tokio::spawn(async move {
            let cmd = req.command.replace("\r\n", "\n").trim().to_owned();
            if cmd.is_empty() {
                send_ndjson(&tx, json!({ "type": "error", "message": "command 不能为空" })).await;
                send_ndjson(
                    &tx,
                    json!({
                        "type": "done",
                        "timed_out": false,
                        "killed": false,
                        "finished_at": Utc::now().to_rfc3339(),
                    }),
                )
                .await;
                return;
            }

            let cwd = match debugger.resolve_cwd(req.cwd.as_deref()) {
                Ok(dir) => dir,
                Err(msg) => {
                    send_ndjson(&tx, json!({ "type": "error", "message": msg })).await;
                    send_ndjson(
                        &tx,
                        json!({
                            "type": "done",
                            "timed_out": false,
                            "killed": false,
                            "finished_at": Utc::now().to_rfc3339(),
                        }),
                    )
                    .await;
                    return;
                }
            };

            let timeout_secs = req
                .timeout_seconds
                .unwrap_or(DEFAULT_TIMEOUT_SECS)
                .clamp(1, MAX_TIMEOUT_SECS);
            let execution_id = Uuid::new_v4().to_string();
            let (cancel_handle, cancel_signal) = CancelHandle::new();
            {
                let mut guard = debugger.running.lock().await;
                guard.insert(execution_id.clone(), cancel_handle);
            }

            let script_dir = std::env::temp_dir().join("pzagent-debug-scripts");
            let prepared = match prepare_script_spec(
                req.shell,
                &cmd,
                &script_dir,
                "debug",
                &cwd,
                TimeoutPolicy {
                    total_timeout_secs: timeout_secs,
                    idle_timeout_secs: 0,
                    graceful_cancel_secs: 5,
                },
                req.env,
            )
            .await
            {
                Ok(p) => p,
                Err(msg) => {
                    {
                        let mut guard = debugger.running.lock().await;
                        guard.remove(&execution_id);
                    }
                    send_ndjson(&tx, json!({ "type": "error", "message": msg })).await;
                    send_ndjson(
                        &tx,
                        json!({
                            "type": "done",
                            "timed_out": false,
                            "killed": false,
                            "finished_at": Utc::now().to_rfc3339(),
                        }),
                    )
                    .await;
                    return;
                }
            };

            let command_line = prepared.command_line();
            let debug_banner = prepared.format_banner("debug");
            info!("{}", debug_banner.trim_end());

            let mut started_event = json!({
                "type": "started",
                "execution_id": execution_id,
                "cwd": cwd.display().to_string(),
                "command": command_line,
                "timeout_seconds": timeout_secs,
                "started_at": Utc::now().to_rfc3339(),
            });
            if let Some(path) = prepared.script_path() {
                started_event["script_path"] = json!(path.display().to_string());
            }
            if let Some(content) = prepared.script_content() {
                started_event["script_content"] = json!(content);
            }
            send_ndjson(&tx, started_event).await;

            let (event_tx, mut event_rx) = mpsc::channel::<ProcessEvent>(128);
            let tx_forward = tx.clone();
            let forward_task = tokio::spawn(async move {
                while let Some(event) = event_rx.recv().await {
                    if let ProcessEvent::Output { stream, data, .. } = event {
                        let event_type = match stream {
                            StreamKind::Stdout => "stdout",
                            StreamKind::Stderr => "stderr",
                        };
                        send_ndjson(
                            &tx_forward,
                            json!({
                                "type": event_type,
                                "data": data,
                            }),
                        )
                        .await;
                    }
                }
            });

            let runner = ProcessRunner::new();
            let result = runner.run(&prepared.spec, cancel_signal, Some(event_tx)).await;
            drop(prepared);
            let _ = forward_task.await;

            {
                let mut guard = debugger.running.lock().await;
                guard.remove(&execution_id);
            }

            match result {
                Ok(report) => {
                    if let Some(code) = report.exit_code {
                        send_ndjson(
                            &tx,
                            json!({
                                "type": "exit",
                                "return_code": code,
                                "duration_ms": report.duration_ms,
                            }),
                        )
                        .await;
                    }
                    send_ndjson(
                        &tx,
                        json!({
                            "type": "done",
                            "timed_out": report.timed_out || report.idle_timed_out,
                            "killed": report.cancelled || report.timed_out || report.idle_timed_out,
                            "finished_at": Utc::now().to_rfc3339(),
                        }),
                    )
                    .await;
                }
                Err(err) => {
                    warn!(%err, execution_id = %execution_id, "远程调试命令执行异常");
                    send_ndjson(&tx, json!({ "type": "error", "message": err.to_string() })).await;
                    send_ndjson(
                        &tx,
                        json!({
                            "type": "done",
                            "timed_out": false,
                            "killed": false,
                            "finished_at": Utc::now().to_rfc3339(),
                        }),
                    )
                    .await;
                }
            }
        });

        ReceiverStream::new(rx)
    }
}

async fn send_ndjson(tx: &mpsc::Sender<Result<Bytes, std::io::Error>>, value: serde_json::Value) {
    if let Ok(line) = serde_json::to_string(&value) {
        let _ = tx.send(Ok(Bytes::from(format!("{line}\n")))).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::StreamExt;

    #[tokio::test]
    async fn streams_ndjson_events_for_echo_command() {
        let tmp = std::env::temp_dir();
        let dbg = CommandDebugger::new(tmp);
        let mut stream = dbg.stream_command(DebugCommandRequest {
            command: "echo pzagent-debug-ok".to_owned(),
            cwd: None,
            shell: ShellKind::Auto,
            timeout_seconds: Some(15),
            env: HashMap::new(),
        });

        let mut events = Vec::new();
        while let Some(Ok(chunk)) = stream.next().await {
            let line = String::from_utf8_lossy(&chunk);
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(line.trim()) {
                events.push(v);
            }
        }
        let started = events
            .iter()
            .find(|e| e["type"] == "started")
            .expect("started event");
        assert!(started["command"]
            .as_str()
            .unwrap_or("")
            .contains("pzagent-debug-ok"));
        assert!(events.iter().any(|e| {
            e["type"] == "stdout"
                && e["data"]
                    .as_str()
                    .unwrap_or("")
                    .contains("pzagent-debug-ok")
        }));
        assert!(events
            .iter()
            .any(|e| e["type"] == "exit" && e["return_code"] == 0));
        assert!(events
            .iter()
            .any(|e| e["type"] == "done" && e["timed_out"] == false));
    }

    #[tokio::test]
    async fn reports_temp_script_content_in_started_event_for_multiline_debug_command() {
        let tmp = std::env::temp_dir();
        let dbg = CommandDebugger::new(tmp);
        let mut stream = dbg.stream_command(DebugCommandRequest {
            command: "echo debug-line-1\necho debug-line-2".to_owned(),
            cwd: None,
            shell: ShellKind::Auto,
            timeout_seconds: Some(15),
            env: HashMap::new(),
        });

        let mut events = Vec::new();
        while let Some(Ok(chunk)) = stream.next().await {
            let line = String::from_utf8_lossy(&chunk);
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(line.trim()) {
                events.push(v);
            }
        }
        let started = events
            .iter()
            .find(|e| e["type"] == "started")
            .expect("started event");
        assert!(started["script_path"].as_str().is_some_and(|s| !s.is_empty()));
        let content = started["script_content"].as_str().unwrap_or("");
        assert!(content.contains("debug-line-1"), "content={content}");
        assert!(content.contains("debug-line-2"), "content={content}");
        assert!(events
            .iter()
            .any(|e| e["type"] == "exit" && e["return_code"] == 0));
    }
}
