//! 单二进制原子自升级器（支持强制 SHA-256 校验、可执行魔数校验、Windows 运行中原子换壳与优雅重启）。

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use tokio::sync::Notify;
use tracing::{info, warn};
use uuid::Uuid;

use crate::operation_gate::OperationGate;
use crate::state::AgentState;

#[derive(Debug, Clone, Deserialize)]
pub struct SelfUpdateRequest {
    pub download_url: String,
    /// 必填 64 位十六进制 SHA-256 摘要，校验失败绝不替换可执行文件。
    pub sha256: String,
    #[serde(default)]
    pub target_version: Option<String>,
    /// 进入维护态后等待既有操作排空的秒数（默认 0，若有执行中任务直接 409 拒绝）。
    #[serde(default)]
    pub wait_idle_seconds: u64,
    /// 替换成功后是否自动退出进程，交由 systemd / Windows Service 拉起新版（默认 true）。
    #[serde(default = "default_true")]
    pub auto_exit: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize)]
pub struct SelfUpdateResponse {
    pub ok: bool,
    pub previous_version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_version: Option<String>,
    pub sha256: String,
    pub restarted: bool,
    pub message: String,
}

#[derive(Debug, Clone)]
pub enum UpdateError {
    BadRequest(String),
    Conflict(String),
    Internal(String),
}

/// 启动时清理上次 Windows 自升级遗留的 `*.old` 备份文件。
pub fn cleanup_stale_backup_binary() {
    let Ok(current_exe) = std::env::current_exe() else {
        return;
    };
    let backup = backup_path_for(&current_exe);
    if backup.exists() {
        match std::fs::remove_file(&backup) {
            Ok(_) => info!(path = %backup.display(), "已清理历史自升级备份二进制"),
            Err(err) => warn!(%err, path = %backup.display(), "清理历史备份二进制失败（可忽略）"),
        }
    }
}

fn backup_path_for(target: &Path) -> PathBuf {
    let mut os = target.as_os_str().to_os_string();
    os.push(".old");
    PathBuf::from(os)
}

pub fn validate_sha256_hex(raw: &str) -> Result<String, UpdateError> {
    let cleaned = raw.trim().to_ascii_lowercase();
    if cleaned.len() != 64 || !cleaned.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(UpdateError::BadRequest(
            "sha256 必须为 64 位合法十六进制字符串".to_owned(),
        ));
    }
    Ok(cleaned)
}

pub fn verify_executable_magic(header: &[u8]) -> Result<(), UpdateError> {
    #[cfg(windows)]
    {
        if header.len() < 2 || &header[..2] != b"MZ" {
            return Err(UpdateError::BadRequest(
                "下载产物不是有效的 Windows PE 可执行文件（缺少 MZ 头）".to_owned(),
            ));
        }
    }
    #[cfg(target_os = "linux")]
    {
        if header.len() < 4 || &header[..4] != b"\x7fELF" {
            return Err(UpdateError::BadRequest(
                "下载产物不是有效的 Linux ELF 可执行文件".to_owned(),
            ));
        }
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        if header.is_empty() {
            return Err(UpdateError::BadRequest("下载产物为空".to_owned()));
        }
    }
    Ok(())
}

/// 将已校验的 `staged_new` 原子替换到 `target_exe`（Windows 下先把运行中旧 exe 改名为 `.old` 再移入新文件）。
pub fn swap_binary_at(target_exe: &Path, staged_new: &Path) -> Result<(), UpdateError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = std::fs::Permissions::from_mode(0o755);
        std::fs::set_permissions(staged_new, perms)
            .map_err(|e| UpdateError::Internal(format!("设置可执行权限失败: {e}")))?;
        std::fs::rename(staged_new, target_exe)
            .map_err(|e| UpdateError::Internal(format!("原子替换二进制失败: {e}")))?;
        Ok(())
    }

    #[cfg(windows)]
    {
        let backup = backup_path_for(target_exe);
        if backup.exists() {
            let _ = std::fs::remove_file(&backup);
        }
        std::fs::rename(target_exe, &backup)
            .map_err(|e| UpdateError::Internal(format!("备份运行中二进制失败: {e}")))?;

        if let Err(err) = std::fs::rename(staged_new, target_exe) {
            // 不同分区时 rename 可能返回 EXDEV，回退 copy + remove
            if let Err(copy_err) = std::fs::copy(staged_new, target_exe) {
                // 回滚旧二进制，确保主机不损坏
                let _ = std::fs::rename(&backup, target_exe);
                return Err(UpdateError::Internal(format!(
                    "落位新二进制失败（rename={err}, copy={copy_err}），已回滚旧版本"
                )));
            }
            let _ = std::fs::remove_file(staged_new);
        }
        Ok(())
    }
}

pub async fn perform_self_update(
    req: SelfUpdateRequest,
    data_dir: &Path,
    state: &Arc<AgentState>,
    gate: &Arc<OperationGate>,
    shutdown_notify: &Arc<Notify>,
) -> Result<SelfUpdateResponse, UpdateError> {
    let expected_sha = validate_sha256_hex(&req.sha256)?;
    let url = req.download_url.trim();
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err(UpdateError::BadRequest(
            "download_url 必须为 http:// 或 https:// 地址".to_owned(),
        ));
    }

    // 1. 先进入维护态阻止新任务进入，检查是否有进行中的测试任务
    gate.enter_maintenance(Some("正在执行单二进制自升级".to_owned()))
        .await;
    let snap = state.snapshot().await;
    if snap.current_execution_id.is_some() {
        gate.exit_maintenance().await;
        return Err(UpdateError::Conflict(format!(
            "当前存在运行中的测试执行 ({})，拒绝在线升级",
            snap.current_execution_id.unwrap_or_default()
        )));
    }
    if !gate
        .wait_until_idle(Duration::from_secs(req.wait_idle_seconds.min(300)))
        .await
    {
        gate.exit_maintenance().await;
        return Err(UpdateError::Conflict("等待活动操作排空超时，已退出维护态".to_owned()));
    }

    // 2. 流式下载并增量计算 SHA-256
    let updates_dir = data_dir.join("updates");
    if let Err(err) = tokio::fs::create_dir_all(&updates_dir).await {
        gate.exit_maintenance().await;
        return Err(UpdateError::Internal(format!("创建更新目录失败: {err}")));
    }
    let staged_path = updates_dir.join(format!("pzagent-update-{}.bin", Uuid::new_v4().simple()));

    let download_res = download_and_verify(url, &staged_path, &expected_sha).await;
    if let Err(err) = download_res {
        let _ = tokio::fs::remove_file(&staged_path).await;
        gate.exit_maintenance().await;
        return Err(err);
    }

    // 3. 原子替换当前可执行文件
    let current_exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(err) => {
            let _ = tokio::fs::remove_file(&staged_path).await;
            gate.exit_maintenance().await;
            return Err(UpdateError::Internal(format!("定位当前可执行文件失败: {err}")));
        }
    };
    if let Err(err) = swap_binary_at(&current_exe, &staged_path) {
        let _ = tokio::fs::remove_file(&staged_path).await;
        gate.exit_maintenance().await;
        return Err(err);
    }

    info!(
        target_version = ?req.target_version,
        sha256 = %expected_sha,
        exe = %current_exe.display(),
        "单二进制自升级替换成功"
    );

    if req.auto_exit {
        let notify = Arc::clone(shutdown_notify);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(500)).await;
            notify.notify_waiters();
        });
    } else {
        gate.exit_maintenance().await;
    }

    Ok(SelfUpdateResponse {
        ok: true,
        previous_version: env!("CARGO_PKG_VERSION").to_owned(),
        target_version: req.target_version,
        sha256: expected_sha,
        restarted: req.auto_exit,
        message: if req.auto_exit {
            "自升级替换完成，进程将在 500ms 后优雅退出以由服务管理器拉起新版".to_owned()
        } else {
            "自升级替换完成（auto_exit=false，请手动重启进程生效）".to_owned()
        },
    })
}

async fn download_and_verify(
    url: &str,
    staged_path: &Path,
    expected_sha: &str,
) -> Result<(), UpdateError> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(300))
        .build()
        .map_err(|e| UpdateError::Internal(format!("创建下载客户端失败: {e}")))?;

    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| UpdateError::Internal(format!("下载新版本失败: {e}")))?;
    if !resp.status().is_success() {
        return Err(UpdateError::Internal(format!(
            "下载新版本返回 HTTP {}",
            resp.status()
        )));
    }

    let mut file = tokio::fs::File::create(staged_path)
        .await
        .map_err(|e| UpdateError::Internal(format!("创建暂存文件失败: {e}")))?;
    let mut hasher = Sha256::new();
    let mut magic_buf = Vec::with_capacity(4);
    let mut stream = resp.bytes_stream();

    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res.map_err(|e| UpdateError::Internal(format!("读取下载流失败: {e}")))?;
        if magic_buf.len() < 4 {
            let need = (4 - magic_buf.len()).min(chunk.len());
            magic_buf.extend_from_slice(&chunk[..need]);
        }
        hasher.update(&chunk);
        file.write_all(&chunk)
            .await
            .map_err(|e| UpdateError::Internal(format!("写入暂存文件失败: {e}")))?;
    }
    file.flush()
        .await
        .map_err(|e| UpdateError::Internal(format!("刷盘暂存文件失败: {e}")))?;

    let actual_sha = hex::encode(hasher.finalize());
    if actual_sha != expected_sha {
        return Err(UpdateError::BadRequest(format!(
            "SHA-256 校验不匹配: expected={expected_sha}, actual={actual_sha}"
        )));
    }
    verify_executable_magic(&magic_buf)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_sha256_and_atomic_swap() {
        assert!(validate_sha256_hex("not-hex").is_err());
        let valid = "a".repeat(64);
        assert_eq!(validate_sha256_hex(&valid.to_uppercase()).unwrap(), valid);

        let dir = std::env::temp_dir().join(format!("pzagent-upd-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let cur = dir.join("pzagent.bin");
        let staged = dir.join("pzagent.new");
        std::fs::write(&cur, b"old-binary").unwrap();
        std::fs::write(&staged, b"new-binary").unwrap();

        swap_binary_at(&cur, &staged).unwrap();
        assert_eq!(std::fs::read(&cur).unwrap(), b"new-binary");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
