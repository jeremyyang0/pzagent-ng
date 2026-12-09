//! Agent 维护模式准入闸门（与测试执行槽位、远程调试相互解耦）。

use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, Notify};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MaintenanceStatus {
    pub maintenance: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub active_operations: usize,
}

#[derive(Debug, Default)]
struct GateInner {
    maintenance: bool,
    reason: Option<String>,
    active_operations: usize,
}

/// 维护模式准入闸门：开启维护后拒绝新任务派发（返回 503），并可等待既有受管操作优雅排空。
pub struct OperationGate {
    inner: Mutex<GateInner>,
    idle_notify: Notify,
}

/// 受管操作 RAII 租约，离开作用域自动扣减活动计数并在归零时唤醒等待者。
pub struct OperationLease {
    gate: Arc<OperationGate>,
}

impl Drop for OperationLease {
    fn drop(&mut self) {
        let decremented = {
            if let Ok(mut guard) = self.gate.inner.try_lock() {
                guard.active_operations = guard.active_operations.saturating_sub(1);
                if guard.active_operations == 0 {
                    self.gate.idle_notify.notify_waiters();
                }
                true
            } else {
                false
            }
        };
        if !decremented {
            let gate = Arc::clone(&self.gate);
            tokio::spawn(async move {
                let mut guard = gate.inner.lock().await;
                guard.active_operations = guard.active_operations.saturating_sub(1);
                if guard.active_operations == 0 {
                    gate.idle_notify.notify_waiters();
                }
            });
        }
    }
}

impl OperationGate {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(GateInner::default()),
            idle_notify: Notify::new(),
        })
    }

    pub async fn enter_maintenance(&self, reason: Option<String>) -> MaintenanceStatus {
        let mut guard = self.inner.lock().await;
        guard.maintenance = true;
        guard.reason = reason
            .map(|r| r.trim().to_owned())
            .filter(|r| !r.is_empty())
            .or_else(|| Some("Agent 已进入维护模式".to_owned()));
        MaintenanceStatus {
            maintenance: guard.maintenance,
            reason: guard.reason.clone(),
            active_operations: guard.active_operations,
        }
    }

    pub async fn exit_maintenance(&self) -> MaintenanceStatus {
        let mut guard = self.inner.lock().await;
        guard.maintenance = false;
        guard.reason = None;
        MaintenanceStatus {
            maintenance: false,
            reason: None,
            active_operations: guard.active_operations,
        }
    }

    pub async fn status(&self) -> MaintenanceStatus {
        let guard = self.inner.lock().await;
        MaintenanceStatus {
            maintenance: guard.maintenance,
            reason: guard.reason.clone(),
            active_operations: guard.active_operations,
        }
    }

    /// 尝试获取一次操作准入租约；维护模式下直接拒绝并返回原因。
    pub async fn try_enter(self: &Arc<Self>) -> Result<OperationLease, String> {
        let mut guard = self.inner.lock().await;
        if guard.maintenance {
            return Err(guard
                .reason
                .clone()
                .unwrap_or_else(|| "Agent 正在维护或等待更新".to_owned()));
        }
        guard.active_operations += 1;
        Ok(OperationLease {
            gate: Arc::clone(self),
        })
    }

    /// 等待所有活动操作排空归零；超时返回 false。
    pub async fn wait_until_idle(&self, timeout: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = {
                let guard = self.inner.lock().await;
                if guard.active_operations == 0 {
                    return true;
                }
                self.idle_notify.notified()
            };
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return false;
            }
            if tokio::time::timeout(deadline - now, notified).await.is_err() {
                let guard = self.inner.lock().await;
                return guard.active_operations == 0;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn blocks_new_operations_during_maintenance_and_waits_for_drain() {
        let gate = OperationGate::new();
        let lease = gate.try_enter().await.expect("idle gate allows entry");
        assert_eq!(gate.status().await.active_operations, 1);

        let st = gate
            .enter_maintenance(Some("self-update".to_owned()))
            .await;
        assert!(st.maintenance);
        assert!(gate.try_enter().await.is_err());

        let gate_wait = Arc::clone(&gate);
        let waiter = tokio::spawn(async move { gate_wait.wait_until_idle(Duration::from_secs(2)).await });
        tokio::time::sleep(Duration::from_millis(30)).await;
        drop(lease);

        assert!(waiter.await.unwrap());
        gate.exit_maintenance().await;
        assert!(gate.try_enter().await.is_ok());
    }
}
