use std::sync::Arc;

use axum::body::Body;
use axum::extract::ws::WebSocketUpgrade;
use axum::extract::{DefaultBodyLimit, Multipart, Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use pzproc_core::CancelHandle;
use serde::Deserialize;
use tokio::sync::Notify;
use tokio_util::io::ReaderStream;

use crate::bridge::BridgeExecutor;
use crate::config::AgentConfig;
use crate::debugger::{CommandDebugger, DebugCancelResponse, DebugCommandRequest};
use crate::file_service::{
    FileEditRequest, FileEditResponse, FileError, FileGlobRequest, FileGlobResponse,
    FileGrepRequest, FileGrepResponse, FileListResponse, FileMkdirRequest, FileReadRequest,
    FileReadResponse, FileRenameRequest, FileRenameResponse, FileRootsResponse, FileService,
    FileUploadResponse, FileWriteRequest, FileWriteResponse,
};
use crate::machine::detect_screen_availability;
use crate::operation_gate::{MaintenanceStatus, OperationGate};
use crate::protocol::{
    AgentHealthResponse, BridgeCancelRequest, BridgeExecutionAcceptedResponse,
    BridgeExecutionRequest, SimpleAckResponse,
};
use crate::rfb::RfbManager;
use crate::screen_capture::{capture_screen, ScreenCaptureError};
use crate::state::{AcquireOutcome, AgentState};
use crate::terminal::{
    CloseTerminalSessionResponse, ExecTerminalRequest, ExecTerminalResponse,
    ListTerminalSessionsResponse, OpenTerminalSessionRequest, OpenTerminalSessionResponse,
    ReadTerminalOutputQuery, ReadTerminalOutputResponse, SendTerminalInputRequest,
    SendTerminalInputResponse, TerminalApiError, TerminalManager, TerminalWsQuery,
};
use crate::updater::{perform_self_update, SelfUpdateRequest, SelfUpdateResponse, UpdateError};

#[derive(Clone)]
pub struct ControlServerContext {
    pub config: Arc<AgentConfig>,
    pub state: Arc<AgentState>,
    pub executor: BridgeExecutor,
    pub gate: Arc<OperationGate>,
    pub debugger: CommandDebugger,
    pub files: FileService,
    pub rfb: RfbManager,
    pub terminal: TerminalManager,
    pub shutdown_notify: Arc<Notify>,
}

#[derive(Debug, Deserialize)]
struct MaintenanceRequest {
    enabled: bool,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PathQuery {
    #[serde(default)]
    path: Option<String>,
}

#[derive(Debug, Deserialize)]
struct UploadQuery {
    #[serde(default)]
    dir: Option<String>,
    #[serde(default)]
    filename: Option<String>,
    #[serde(default = "default_true")]
    overwrite: bool,
}

fn default_true() -> bool {
    true
}

/// 构造 PZAgent 本地控制面路由（对齐 `agent-bridge-v1.yaml` PlatformToAgent 与运维接口）。
pub fn build_router(ctx: ControlServerContext) -> Router {
    Router::new()
        .route("/api/v1/agent/health", get(health))
        .route("/api/v1/agent/executions", post(dispatch_execution))
        .route(
            "/api/v1/agent/executions/{execution_id}/cancel",
            post(cancel_execution),
        )
        // 维护准入闸门
        .route(
            "/api/v1/agent/maintenance",
            get(get_maintenance).post(set_maintenance),
        )
        // 远程命令调试（NDJSON 流式）
        .route("/api/v1/agent/debug/commands", post(run_debug_command))
        .route(
            "/api/v1/agent/debug/commands/{execution_id}/cancel",
            post(cancel_debug_command),
        )
        // 受控流式文件服务
        .route("/api/v1/agent/files/roots", get(list_file_roots))
        .route("/api/v1/agent/files/list", get(list_files))
        .route("/api/v1/agent/files/glob", get(glob_files))
        .route("/api/v1/agent/files/grep", get(grep_files))
        .route("/api/v1/agent/files/read", get(read_file_text))
        .route(
            "/api/v1/agent/files/write",
            post(write_file_text).layer(DefaultBodyLimit::max(12 * 1024 * 1024)),
        )
        .route(
            "/api/v1/agent/files/edit",
            post(edit_file_text).layer(DefaultBodyLimit::max(12 * 1024 * 1024)),
        )
        .route("/api/v1/agent/files/download", get(download_file))
        .route(
            "/api/v1/agent/files/upload",
            post(upload_file).layer(DefaultBodyLimit::max(256 * 1024 * 1024)),
        )
        .route("/api/v1/agent/files/mkdir", post(mkdir_file))
        .route("/api/v1/agent/files/rename", post(rename_file))
        .route("/api/v1/agent/files", delete(delete_file))
        // 桌面截屏（不占测试执行槽位）
        .route("/api/v1/agent/screen/capture", get(capture_agent_screen))
        // 内置 RFB 3.8 远程桌面 WebSocket（需携带平台鉴权票据，不占测试执行槽位）
        .route("/api/v1/agent/console/ws", get(console_ws))
        // 内置交互式远程终端 WebSocket（ConPTY / Win7 兼容 Pipe / Linux PTY，不占测试执行槽位）
        .route("/api/v1/agent/terminal/ws", get(terminal_ws))
        // 托管持久化交互终端 HTTP API（供平台/AI 像真人在终端里持续执行命令与实时交互）
        .route(
            "/api/v1/agent/terminal/sessions",
            get(list_terminal_sessions).post(open_terminal_session),
        )
        .route(
            "/api/v1/agent/terminal/sessions/{session_id}",
            delete(close_terminal_session),
        )
        .route(
            "/api/v1/agent/terminal/sessions/{session_id}/exec",
            post(exec_terminal_session),
        )
        .route(
            "/api/v1/agent/terminal/sessions/{session_id}/input",
            post(send_terminal_session_input),
        )
        .route(
            "/api/v1/agent/terminal/sessions/{session_id}/output",
            get(read_terminal_session_output),
        )
        // 单二进制原子自升级
        .route("/api/v1/agent/self-update", post(self_update))
        .with_state(ctx)
}

async fn health(State(ctx): State<ControlServerContext>) -> Json<AgentHealthResponse> {
    let snap = ctx.state.snapshot().await;
    let gate_status = ctx.gate.status().await;
    let (screen_available, screen_reason) = tokio::task::spawn_blocking(detect_screen_availability)
        .await
        .unwrap_or((false, Some("屏幕探测线程异常".to_owned())));
    let execution_status = if gate_status.maintenance && snap.current_execution_id.is_none() {
        "maintenance".to_owned()
    } else {
        snap.execution_status
    };

    Json(AgentHealthResponse {
        status: "ok".to_owned(),
        machine_code: ctx.config.machine_code.clone(),
        agent_instance_id: ctx.state.agent_instance_id.clone(),
        agent_version: env!("CARGO_PKG_VERSION").to_owned(),
        execution_status,
        current_execution_id: snap.current_execution_id,
        maintenance: gate_status.maintenance,
        maintenance_reason: gate_status.reason,
        screen_available,
        screen_reason,
        rfb_available: ctx.rfb.is_enabled(),
    })
}

async fn console_ws(
    State(ctx): State<ControlServerContext>,
    ws: WebSocketUpgrade,
    headers: HeaderMap,
) -> Response {
    ctx.rfb.handle_ws_upgrade(ws, headers).await
}

async fn terminal_ws(
    State(ctx): State<ControlServerContext>,
    ws: WebSocketUpgrade,
    headers: HeaderMap,
    Query(query): Query<TerminalWsQuery>,
) -> Response {
    ctx.terminal.handle_ws_upgrade(ws, headers, query).await
}

fn map_terminal_err(err: TerminalApiError) -> (StatusCode, Json<SimpleAckResponse>) {
    (
        err.status,
        Json(SimpleAckResponse {
            ok: false,
            message: Some(err.message),
        }),
    )
}

async fn list_terminal_sessions(
    State(ctx): State<ControlServerContext>,
) -> Json<ListTerminalSessionsResponse> {
    Json(ctx.terminal.list_sessions())
}

async fn open_terminal_session(
    State(ctx): State<ControlServerContext>,
    Json(req): Json<OpenTerminalSessionRequest>,
) -> Result<Json<OpenTerminalSessionResponse>, (StatusCode, Json<SimpleAckResponse>)> {
    ctx.terminal
        .open_session(req)
        .await
        .map(Json)
        .map_err(map_terminal_err)
}

async fn exec_terminal_session(
    State(ctx): State<ControlServerContext>,
    Path(session_id): Path<String>,
    Json(req): Json<ExecTerminalRequest>,
) -> Result<Json<ExecTerminalResponse>, (StatusCode, Json<SimpleAckResponse>)> {
    ctx.terminal
        .exec_in_session(&session_id, req)
        .await
        .map(Json)
        .map_err(map_terminal_err)
}

async fn send_terminal_session_input(
    State(ctx): State<ControlServerContext>,
    Path(session_id): Path<String>,
    Json(req): Json<SendTerminalInputRequest>,
) -> Result<Json<SendTerminalInputResponse>, (StatusCode, Json<SimpleAckResponse>)> {
    ctx.terminal
        .send_input_to_session(&session_id, req)
        .await
        .map(Json)
        .map_err(map_terminal_err)
}

async fn read_terminal_session_output(
    State(ctx): State<ControlServerContext>,
    Path(session_id): Path<String>,
    Query(query): Query<ReadTerminalOutputQuery>,
) -> Result<Json<ReadTerminalOutputResponse>, (StatusCode, Json<SimpleAckResponse>)> {
    ctx.terminal
        .read_session_output(&session_id, query)
        .await
        .map(Json)
        .map_err(map_terminal_err)
}

async fn close_terminal_session(
    State(ctx): State<ControlServerContext>,
    Path(session_id): Path<String>,
) -> Result<Json<CloseTerminalSessionResponse>, (StatusCode, Json<SimpleAckResponse>)> {
    ctx.terminal
        .close_session(&session_id)
        .map(Json)
        .map_err(map_terminal_err)
}

async fn dispatch_execution(
    State(ctx): State<ControlServerContext>,
    Json(req): Json<BridgeExecutionRequest>,
) -> Result<Json<BridgeExecutionAcceptedResponse>, (StatusCode, Json<SimpleAckResponse>)> {
    if req.execution_id.trim().is_empty()
        || req.task_id.trim().is_empty()
        || req.run_command.trim().is_empty()
        || req.run_token.trim().is_empty()
    {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(SimpleAckResponse {
                ok: false,
                message: Some(
                    "execution_id / task_id / run_command / run_token 不能为空".to_owned(),
                ),
            }),
        ));
    }

    // 先检查维护准入闸门：维护模式下拒绝新派发（503），避免更新与任务争抢
    let op_lease = match ctx.gate.try_enter().await {
        Ok(lease) => lease,
        Err(reason) => {
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                Json(SimpleAckResponse {
                    ok: false,
                    message: Some(format!("机器处于维护模式，拒绝新任务: {reason}")),
                }),
            ));
        }
    };

    let (cancel_handle, cancel_signal) = CancelHandle::new();
    match ctx
        .state
        .try_acquire(req.execution_id.clone(), req.task_id.clone(), cancel_handle)
        .await
    {
        AcquireOutcome::AlreadyRunningSameExecution => {
            drop(op_lease);
            Ok(Json(BridgeExecutionAcceptedResponse {
                execution_id: req.execution_id,
                task_id: req.task_id,
                status: "already_running".to_owned(),
            }))
        }
        AcquireOutcome::Busy {
            current_execution_id,
        } => {
            drop(op_lease);
            Err((
                StatusCode::SERVICE_UNAVAILABLE,
                Json(SimpleAckResponse {
                    ok: false,
                    message: Some(format!("机器忙碌，当前活动执行: {current_execution_id}")),
                }),
            ))
        }
        AcquireOutcome::Acquired => {
            let execution_id = req.execution_id.clone();
            let task_id = req.task_id.clone();
            let executor = ctx.executor.clone();
            tokio::spawn(async move {
                // 将 op_lease 移入异步执行任务，任务退出时自动释放维护计数
                let _lease = op_lease;
                executor.execute(req, cancel_signal).await;
            });
            Ok(Json(BridgeExecutionAcceptedResponse {
                execution_id,
                task_id,
                status: "accepted".to_owned(),
            }))
        }
    }
}

async fn cancel_execution(
    State(ctx): State<ControlServerContext>,
    Path(execution_id): Path<String>,
    body: Option<Json<BridgeCancelRequest>>,
) -> Json<SimpleAckResponse> {
    let reason = body
        .and_then(|b| b.0.reason)
        .unwrap_or_else(|| "cancelled_by_platform".to_owned());
    let triggered = ctx.state.cancel(&execution_id).await;
    Json(SimpleAckResponse {
        ok: true,
        message: Some(if triggered {
            format!("已触发取消: {reason}")
        } else {
            "执行已结束或不存在，幂等返回".to_owned()
        }),
    })
}

async fn get_maintenance(State(ctx): State<ControlServerContext>) -> Json<MaintenanceStatus> {
    Json(ctx.gate.status().await)
}

async fn set_maintenance(
    State(ctx): State<ControlServerContext>,
    Json(req): Json<MaintenanceRequest>,
) -> Json<MaintenanceStatus> {
    let status = if req.enabled {
        ctx.gate.enter_maintenance(req.reason).await
    } else {
        ctx.gate.exit_maintenance().await
    };
    Json(status)
}

async fn run_debug_command(
    State(ctx): State<ControlServerContext>,
    Json(req): Json<DebugCommandRequest>,
) -> Response {
    let stream = ctx.debugger.stream_command(req);
    let mut resp = Response::new(Body::from_stream(stream));
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-ndjson; charset=utf-8"),
    );
    resp
}

async fn cancel_debug_command(
    State(ctx): State<ControlServerContext>,
    Path(execution_id): Path<String>,
) -> Json<DebugCancelResponse> {
    let cancelled = ctx.debugger.cancel(&execution_id).await;
    Json(DebugCancelResponse {
        ok: true,
        execution_id,
        cancelled,
    })
}

fn map_file_err(err: FileError) -> (StatusCode, Json<SimpleAckResponse>) {
    (
        err.status,
        Json(SimpleAckResponse {
            ok: false,
            message: Some(err.message),
        }),
    )
}

async fn list_file_roots(State(ctx): State<ControlServerContext>) -> Json<FileRootsResponse> {
    Json(ctx.files.list_roots())
}

async fn list_files(
    State(ctx): State<ControlServerContext>,
    Query(query): Query<PathQuery>,
) -> Result<Json<FileListResponse>, (StatusCode, Json<SimpleAckResponse>)> {
    ctx.files
        .list_dir(query.path.as_deref())
        .await
        .map(Json)
        .map_err(map_file_err)
}

async fn glob_files(
    State(ctx): State<ControlServerContext>,
    Query(query): Query<FileGlobRequest>,
) -> Result<Json<FileGlobResponse>, (StatusCode, Json<SimpleAckResponse>)> {
    ctx.files
        .glob_files(&query)
        .await
        .map(Json)
        .map_err(map_file_err)
}

async fn grep_files(
    State(ctx): State<ControlServerContext>,
    Query(query): Query<FileGrepRequest>,
) -> Result<Json<FileGrepResponse>, (StatusCode, Json<SimpleAckResponse>)> {
    ctx.files
        .grep_files(&query)
        .await
        .map(Json)
        .map_err(map_file_err)
}

async fn read_file_text(
    State(ctx): State<ControlServerContext>,
    Query(query): Query<FileReadRequest>,
) -> Result<Json<FileReadResponse>, (StatusCode, Json<SimpleAckResponse>)> {
    ctx.files
        .read_text_slice(&query)
        .await
        .map(Json)
        .map_err(map_file_err)
}

async fn write_file_text(
    State(ctx): State<ControlServerContext>,
    Json(req): Json<FileWriteRequest>,
) -> Result<Json<FileWriteResponse>, (StatusCode, Json<SimpleAckResponse>)> {
    ctx.files
        .write_text_file(&req)
        .await
        .map(Json)
        .map_err(map_file_err)
}

async fn edit_file_text(
    State(ctx): State<ControlServerContext>,
    Json(req): Json<FileEditRequest>,
) -> Result<Json<FileEditResponse>, (StatusCode, Json<SimpleAckResponse>)> {
    ctx.files
        .edit_text_file(&req)
        .await
        .map(Json)
        .map_err(map_file_err)
}

async fn capture_agent_screen() -> Result<Response, (StatusCode, Json<SimpleAckResponse>)> {
    match capture_screen().await {
        Ok(cap) => {
            let mut resp = Response::new(Body::from(cap.png_bytes));
            let headers = resp.headers_mut();
            headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("image/png"));
            headers.insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("no-store"),
            );
            if let Ok(v) = HeaderValue::from_str(&cap.width.to_string()) {
                headers.insert("x-screen-width", v);
            }
            if let Ok(v) = HeaderValue::from_str(&cap.height.to_string()) {
                headers.insert("x-screen-height", v);
            }
            if let Ok(v) = HeaderValue::from_str(&cap.monitor_count.to_string()) {
                headers.insert("x-screen-monitors", v);
            }
            headers.insert(
                "x-screen-backend",
                HeaderValue::from_static(cap.backend),
            );
            Ok(resp)
        }
        Err(ScreenCaptureError::Unavailable(msg)) => Err((
            StatusCode::CONFLICT,
            Json(SimpleAckResponse {
                ok: false,
                message: Some(msg),
            }),
        )),
        Err(ScreenCaptureError::Internal(msg)) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(SimpleAckResponse {
                ok: false,
                message: Some(msg),
            }),
        )),
    }
}

async fn download_file(
    State(ctx): State<ControlServerContext>,
    Query(query): Query<PathQuery>,
) -> Result<Response, (StatusCode, Json<SimpleAckResponse>)> {
    let raw = query
        .path
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| map_file_err(FileError::bad_request("path 参数不能为空")))?;
    let path = ctx
        .files
        .resolve_path(Some(raw), true)
        .map_err(map_file_err)?;
    if !path.is_file() {
        return Err(map_file_err(FileError::bad_request("目标路径不是普通文件")));
    }
    let file = tokio::fs::File::open(&path)
        .await
        .map_err(|e| map_file_err(FileError::internal(format!("打开文件失败: {e}"))))?;
    let filename = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("download.bin")
        .replace('"', "_");
    let stream = ReaderStream::new(file);
    let mut resp = Response::new(Body::from_stream(stream));
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Ok(cd) = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\"")) {
        resp.headers_mut().insert(header::CONTENT_DISPOSITION, cd);
    }
    Ok(resp)
}

async fn upload_file(
    State(ctx): State<ControlServerContext>,
    Query(query): Query<UploadQuery>,
    mut multipart: Multipart,
) -> Result<Json<FileUploadResponse>, (StatusCode, Json<SimpleAckResponse>)> {
    let mut dir = query.dir;
    let mut filename = query.filename;
    let mut file_bytes: Option<Vec<u8>> = None;

    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| map_file_err(FileError::bad_request(format!("解析 multipart 失败: {e}"))))?
    {
        let field_name = field.name().unwrap_or_default().to_owned();
        if field_name == "dir" {
            if let Ok(text) = field.text().await {
                if !text.trim().is_empty() {
                    dir = Some(text);
                }
            }
        } else if field_name == "filename" {
            if let Ok(text) = field.text().await {
                if !text.trim().is_empty() {
                    filename = Some(text);
                }
            }
        } else if field_name == "file" {
            if filename.is_none() {
                filename = field.file_name().map(str::to_owned);
            }
            let bytes = field
                .bytes()
                .await
                .map_err(|e| map_file_err(FileError::bad_request(format!("读取上传文件内容失败: {e}"))))?;
            file_bytes = Some(bytes.to_vec());
        }
    }

    let data = file_bytes
        .ok_or_else(|| map_file_err(FileError::bad_request("multipart 缺少 file 字段")))?;
    let name = filename
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| map_file_err(FileError::bad_request("缺少上传文件名")))?;

    ctx.files
        .save_upload_bytes(dir.as_deref(), &name, query.overwrite, &data)
        .await
        .map(Json)
        .map_err(map_file_err)
}

async fn mkdir_file(
    State(ctx): State<ControlServerContext>,
    Json(req): Json<FileMkdirRequest>,
) -> Result<Json<SimpleAckResponse>, (StatusCode, Json<SimpleAckResponse>)> {
    let created = ctx.files.create_dir(&req.path).await.map_err(map_file_err)?;
    Ok(Json(SimpleAckResponse {
        ok: true,
        message: Some(created),
    }))
}

async fn rename_file(
    State(ctx): State<ControlServerContext>,
    Json(req): Json<FileRenameRequest>,
) -> Result<Json<FileRenameResponse>, (StatusCode, Json<SimpleAckResponse>)> {
    ctx.files
        .rename_path(&req)
        .await
        .map(Json)
        .map_err(map_file_err)
}

async fn delete_file(
    State(ctx): State<ControlServerContext>,
    Query(query): Query<PathQuery>,
) -> Result<Json<SimpleAckResponse>, (StatusCode, Json<SimpleAckResponse>)> {
    let raw = query
        .path
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| map_file_err(FileError::bad_request("path 参数不能为空")))?;
    let removed = ctx.files.delete_path(raw).await.map_err(map_file_err)?;
    Ok(Json(SimpleAckResponse {
        ok: true,
        message: Some(removed),
    }))
}

async fn self_update(
    State(ctx): State<ControlServerContext>,
    Json(req): Json<SelfUpdateRequest>,
) -> Result<Json<SelfUpdateResponse>, (StatusCode, Json<SimpleAckResponse>)> {
    match perform_self_update(
        req,
        &ctx.config.data_dir,
        &ctx.state,
        &ctx.gate,
        &ctx.shutdown_notify,
    )
    .await
    {
        Ok(resp) => Ok(Json(resp)),
        Err(UpdateError::BadRequest(msg)) => Err((
            StatusCode::BAD_REQUEST,
            Json(SimpleAckResponse {
                ok: false,
                message: Some(msg),
            }),
        )),
        Err(UpdateError::Conflict(msg)) => Err((
            StatusCode::CONFLICT,
            Json(SimpleAckResponse {
                ok: false,
                message: Some(msg),
            }),
        )),
        Err(UpdateError::Internal(msg)) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(SimpleAckResponse {
                ok: false,
                message: Some(msg),
            }),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    use crate::log_spool::LogSpool;
    use crate::platform_client::PlatformClient;

    fn build_test_router(tmp_root: &std::path::Path) -> Router {
        let workspace_dir = tmp_root.join("workspace");
        let data_dir = tmp_root.join("data");
        std::fs::create_dir_all(&workspace_dir).unwrap();
        std::fs::create_dir_all(&data_dir).unwrap();

        let config = Arc::new(AgentConfig {
            platform_url: "http://127.0.0.1:1".to_owned(),
            machine_code: "m-test-ops".to_owned(),
            bind_host: "127.0.0.1".to_owned(),
            api_port: 19700,
            advertise_host: Some("127.0.0.1".to_owned()),
            workspace_dir: workspace_dir.clone(),
            data_dir: data_dir.clone(),
            heartbeat_interval_secs: 10,
            pip_index_url: None,
            allow_full_disk_files: false,
            rfb_enabled: true,
            rfb_max_fps: 12,
            rfb_jpeg_quality: 75,
            rfb_upstream_tcp: None,
            console_token: Some("test-console-token".to_owned()),
        });
        let state = Arc::new(AgentState::new("inst-ops-test".to_owned()));
        let platform = PlatformClient::new(config.platform_url.clone()).unwrap();
        let spool = Arc::new(LogSpool::open(&data_dir.join("logs.sqlite3")).unwrap());
        let executor = BridgeExecutor::new(Arc::clone(&config), Arc::clone(&state), platform, spool);
        let rfb = RfbManager::new(crate::rfb::RfbConfig {
            enabled: true,
            max_fps: 12,
            jpeg_quality: 75,
            desktop_name: config.machine_code.clone(),
            console_token: "test-console-token".to_owned(),
            upstream_tcp: None,
        });

        let terminal = TerminalManager::new(workspace_dir.clone(), "test-console-token".to_owned());

        build_router(ControlServerContext {
            config,
            state,
            executor,
            gate: OperationGate::new(),
            debugger: CommandDebugger::new(workspace_dir.clone()),
            files: FileService::new(workspace_dir, false),
            rfb,
            terminal,
            shutdown_notify: Arc::new(Notify::new()),
        })
    }

    #[tokio::test]
    async fn maintenance_gate_blocks_dispatch_and_debug_files_work() {
        let tmp = std::env::temp_dir().join(format!("pzagent-http-test-{}", uuid::Uuid::new_v4()));
        let app = build_test_router(&tmp);

        // 1) 开启维护模式
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/agent/maintenance")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"enabled":true,"reason":"升级维护"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // 2) 健康检查反映 maintenance 状态
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/agent/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let health: AgentHealthResponse = serde_json::from_slice(&body).unwrap();
        assert!(health.maintenance);
        assert_eq!(health.execution_status, "maintenance");

        // 3) 维护模式下派发任务返回 503
        let exec_payload = serde_json::json!({
            "execution_id": "exec-maint-1",
            "task_id": "task-maint-1",
            "role": "standalone",
            "project": "demo",
            "run_command": "echo hi",
            "open_api_base_url": "http://127.0.0.1:1/api/v1/open",
            "run_token": "tok-1",
            "spec": {
                "protocol_version": "open_http_v1",
                "task_id": "task-maint-1",
                "allocation_id": "exec-maint-1",
                "role": "standalone",
                "framework": "pytest",
                "project": { "name": "demo" }
            }
        });
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/agent/executions")
                    .header("content-type", "application/json")
                    .body(Body::from(exec_payload.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);

        // 4) 远程调试命令在维护模式下仍可排障（返回 NDJSON 流）
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/agent/debug/commands")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"command":"echo ops-live-debug"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let ndjson = String::from_utf8_lossy(&resp.into_body().collect().await.unwrap().to_bytes()).to_string();
        assert!(ndjson.contains("ops-live-debug"), "ndjson={ndjson}");
        assert!(ndjson.contains(r#""type":"done""#));

        // 5) 文件接口：根目录清单 + 创建目录 + 重命名 + 列出
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/agent/files/roots")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/agent/files/mkdir")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"path":"diag"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/agent/files/rename")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"path":"diag","new_name":"diag-renamed"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/agent/files/list")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let list_txt = String::from_utf8_lossy(&resp.into_body().collect().await.unwrap().to_bytes()).to_string();
        assert!(list_txt.contains("diag-renamed"));

        // 5b) 文本写、分页读与 dry_run / 正式局部替换
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/agent/files/write")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"path":"diag-renamed/notes.txt","content":"alpha\nbeta\ngamma"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/agent/files/read?path=diag-renamed/notes.txt&offset_line=2&limit_lines=2")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let read_txt = String::from_utf8_lossy(&resp.into_body().collect().await.unwrap().to_bytes()).to_string();
        assert!(read_txt.contains("beta\\ngamma"), "read_txt={read_txt}");

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/agent/files/edit")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"path":"diag-renamed/notes.txt","old_text":"beta","new_text":"beta-v2"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let edit_txt = String::from_utf8_lossy(&resp.into_body().collect().await.unwrap().to_bytes()).to_string();
        assert!(edit_txt.contains("+beta-v2"), "edit_txt={edit_txt}");

        // 5c) 递归 glob 与 grep 接口路由校验
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/agent/files/glob?pattern=**/*.txt")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let glob_txt = String::from_utf8_lossy(&resp.into_body().collect().await.unwrap().to_bytes()).to_string();
        assert!(glob_txt.contains("diag-renamed/notes.txt"), "glob_txt={glob_txt}");

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/agent/files/grep?pattern=beta-v2&context_lines=1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let grep_txt = String::from_utf8_lossy(&resp.into_body().collect().await.unwrap().to_bytes()).to_string();
        assert!(grep_txt.contains("beta-v2") && grep_txt.contains("\"total_matches\":1"), "grep_txt={grep_txt}");

        // 6) 自升级非法 SHA-256 返回 400
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/agent/self-update")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"download_url":"http://127.0.0.1/bin","sha256":"bad"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        // 7) 托管持久化交互终端 HTTP 路由端到端验证
        let test_shell = if cfg!(windows) { "cmd" } else { "sh" };
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/agent/terminal/sessions")
                    .header("content-type", "application/json")
                    .body(Body::from(format!(r#"{{"shell":"{test_shell}"}}"#)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let opened: OpenTerminalSessionResponse =
            serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert!(!opened.session_id.is_empty());

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/agent/terminal/sessions/{}/exec", opened.session_id))
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"command":"echo http_term_ok","timeout_seconds":15}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let exec_res: ExecTerminalResponse =
            serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert!(exec_res.completed && exec_res.succeeded, "exec_res={exec_res:?}");
        assert!(exec_res.output.contains("http_term_ok"), "exec_res={exec_res:?}");

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/agent/terminal/sessions")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let list_res: ListTerminalSessionsResponse =
            serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(list_res.items.len(), 1);

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/api/v1/agent/terminal/sessions/{}/output?cursor=0",
                        opened.session_id
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let read_res: ReadTerminalOutputResponse =
            serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert!(read_res.output.contains("http_term_ok"));

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/api/v1/agent/terminal/sessions/{}", opened.session_id))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
