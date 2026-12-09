use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use pzproc_core::CancelHandle;

use crate::bridge::BridgeExecutor;
use crate::config::AgentConfig;
use crate::protocol::{
    AgentHealthResponse, BridgeCancelRequest, BridgeExecutionAcceptedResponse,
    BridgeExecutionRequest, SimpleAckResponse,
};
use crate::state::{AcquireOutcome, AgentState};

#[derive(Clone)]
pub struct ControlServerContext {
    pub config: Arc<AgentConfig>,
    pub state: Arc<AgentState>,
    pub executor: BridgeExecutor,
}

/// 构造 PZAgent 本地控制面路由（严格对齐 `agent-bridge-v1.yaml` PlatformToAgent 部分）。
pub fn build_router(ctx: ControlServerContext) -> Router {
    Router::new()
        .route("/api/v1/agent/health", get(health))
        .route("/api/v1/agent/executions", post(dispatch_execution))
        .route(
            "/api/v1/agent/executions/{execution_id}/cancel",
            post(cancel_execution),
        )
        .with_state(ctx)
}

async fn health(State(ctx): State<ControlServerContext>) -> Json<AgentHealthResponse> {
    let snap = ctx.state.snapshot().await;
    Json(AgentHealthResponse {
        status: "ok".to_owned(),
        machine_code: ctx.config.machine_code.clone(),
        agent_instance_id: ctx.state.agent_instance_id.clone(),
        execution_status: snap.execution_status,
        current_execution_id: snap.current_execution_id,
    })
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
                message: Some("execution_id / task_id / run_command / run_token 不能为空".to_owned()),
            }),
        ));
    }

    let (cancel_handle, cancel_signal) = CancelHandle::new();
    match ctx
        .state
        .try_acquire(req.execution_id.clone(), req.task_id.clone(), cancel_handle)
        .await
    {
        AcquireOutcome::AlreadyRunningSameExecution => Ok(Json(BridgeExecutionAcceptedResponse {
            execution_id: req.execution_id,
            task_id: req.task_id,
            status: "already_running".to_owned(),
        })),
        AcquireOutcome::Busy {
            current_execution_id,
        } => Err((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(SimpleAckResponse {
                ok: false,
                message: Some(format!("机器忙碌，当前活动执行: {current_execution_id}")),
            }),
        )),
        AcquireOutcome::Acquired => {
            let execution_id = req.execution_id.clone();
            let task_id = req.task_id.clone();
            let executor = ctx.executor.clone();
            tokio::spawn(async move {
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
