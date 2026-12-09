use std::sync::atomic::{AtomicI64, Ordering};

use pzproc_core::CancelHandle;
use tokio::sync::Mutex;

/// 单机当前活动执行槽位（严格保证同一时刻每台 Agent 最多只执行 1 个任务角色）。
#[derive(Debug, Clone)]
pub struct ActiveExecution {
    pub execution_id: String,
    pub task_id: String,
    pub phase: String,
    pub cancel_handle: CancelHandle,
}

/// Agent 运行时状态快照。
#[derive(Debug, Clone)]
pub struct ExecutionStatusSnapshot {
    pub execution_status: String,
    pub current_execution_id: Option<String>,
    pub current_task_id: Option<String>,
}

/// 单机排他执行状态机与心跳版本管理器。
pub struct AgentState {
    pub agent_instance_id: String,
    sync_version: AtomicI64,
    active: Mutex<Option<ActiveExecution>>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AcquireOutcome {
    Acquired,
    AlreadyRunningSameExecution,
    Busy { current_execution_id: String },
}

impl AgentState {
    pub fn new(agent_instance_id: String) -> Self {
        Self {
            agent_instance_id,
            sync_version: AtomicI64::new(0),
            active: Mutex::new(None),
        }
    }

    pub fn next_sync_version(&self) -> i64 {
        self.sync_version.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// 尝试占用本机唯一执行槽位（同 execution_id 幂等返回 AlreadyRunningSameExecution）。
    pub async fn try_acquire(
        &self,
        execution_id: String,
        task_id: String,
        cancel_handle: CancelHandle,
    ) -> AcquireOutcome {
        let mut guard = self.active.lock().await;
        if let Some(current) = guard.as_ref() {
            if current.execution_id == execution_id {
                return AcquireOutcome::AlreadyRunningSameExecution;
            }
            return AcquireOutcome::Busy {
                current_execution_id: current.execution_id.clone(),
            };
        }
        *guard = Some(ActiveExecution {
            execution_id,
            task_id,
            phase: "preparing".to_owned(),
            cancel_handle,
        });
        AcquireOutcome::Acquired
    }

    pub async fn set_phase(&self, execution_id: &str, phase: &str) {
        let mut guard = self.active.lock().await;
        if let Some(current) = guard.as_mut() {
            if current.execution_id == execution_id {
                current.phase = phase.to_owned();
            }
        }
    }

    /// 触发指定执行槽位的取消句柄；若该执行已结束则幂等返回 false。
    pub async fn cancel(&self, execution_id: &str) -> bool {
        let mut guard = self.active.lock().await;
        if let Some(current) = guard.as_mut() {
            if current.execution_id == execution_id {
                current.phase = "stopping".to_owned();
                current.cancel_handle.cancel();
                return true;
            }
        }
        false
    }

    /// 仅当 execution_id 匹配时释放槽位回到 idle。
    pub async fn release(&self, execution_id: &str) {
        let mut guard = self.active.lock().await;
        if let Some(current) = guard.as_ref() {
            if current.execution_id == execution_id {
                *guard = None;
            }
        }
    }

    pub async fn snapshot(&self) -> ExecutionStatusSnapshot {
        let guard = self.active.lock().await;
        match guard.as_ref() {
            Some(active) => ExecutionStatusSnapshot {
                execution_status: active.phase.clone(),
                current_execution_id: Some(active.execution_id.clone()),
                current_task_id: Some(active.task_id.clone()),
            },
            None => ExecutionStatusSnapshot {
                execution_status: "idle".to_owned(),
                current_execution_id: None,
                current_task_id: None,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn enforces_single_active_execution_and_idempotency() {
        let state = AgentState::new("inst-1".to_owned());
        let (c1, _) = CancelHandle::new();
        assert_eq!(
            state.try_acquire("exec-1".into(), "task-1".into(), c1.clone()).await,
            AcquireOutcome::Acquired
        );
        assert_eq!(
            state.try_acquire("exec-1".into(), "task-1".into(), c1).await,
            AcquireOutcome::AlreadyRunningSameExecution
        );

        let (c2, _) = CancelHandle::new();
        assert_eq!(
            state.try_acquire("exec-2".into(), "task-2".into(), c2).await,
            AcquireOutcome::Busy {
                current_execution_id: "exec-1".into()
            }
        );

        assert!(state.cancel("exec-1").await);
        assert_eq!(state.snapshot().await.execution_status, "stopping");
        state.release("exec-1").await;
        assert_eq!(state.snapshot().await.execution_status, "idle");
    }
}
