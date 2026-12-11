//! 统一跨平台单行/多行脚本准备器（供桥接执行流水线各阶段与远程终端调试共用）。
//!
//! - 单行命令（不含换行符且非 Windows PowerShell）直接复用 `RunSpec::shell`；
//! - 多行脚本或 Windows PowerShell 脚本自动落盘临时脚本文件（`.cmd` / `.ps1` / `.sh`），
//!   解决 Windows `cmd /c` 忽略换行后命令的问题，并统一输出 UTF-8 编码；
//! - 借助 `Drop` 在阶段结束后自动清理临时脚本文件。

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use pzproc_core::{RunSpec, ShellKind, TimeoutPolicy};
use uuid::Uuid;

/// 已准备好的阶段执行规格，离开作用域时自动清理可能生成的临时脚本文件。
pub struct PreparedScript {
    pub spec: RunSpec,
    cleanup_path: Option<PathBuf>,
}

impl Drop for PreparedScript {
    fn drop(&mut self) {
        if let Some(path) = self.cleanup_path.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// 按目标 Shell 与脚本形态构造 `RunSpec`（支持多行脚本落盘执行）。
pub async fn prepare_script_spec(
    shell: ShellKind,
    raw_script: &str,
    script_dir: &Path,
    stage_label: &str,
    cwd: &Path,
    timeouts: TimeoutPolicy,
    env: HashMap<String, String>,
) -> Result<PreparedScript, String> {
    let normalized = raw_script
        .replace("\r\n", "\n")
        .replace('\r', "\n")
        .trim()
        .to_owned();
    if normalized.is_empty() {
        return Err("脚本命令不能为空".to_owned());
    }

    let is_multiline = normalized.contains('\n');
    let use_script_file = is_multiline || (cfg!(windows) && matches!(shell, ShellKind::Powershell));

    let (mut spec, cleanup_path) = if !use_script_file {
        (RunSpec::shell(shell, &normalized), None)
    } else {
        tokio::fs::create_dir_all(script_dir)
            .await
            .map_err(|e| format!("创建脚本临时目录失败: {e}"))?;

        let safe_stage: String = stage_label
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect();
        let file_id = format!("{}-{}", safe_stage, Uuid::new_v4().simple());

        #[cfg(windows)]
        let (script_path, content_bytes, run_spec) = match shell {
            ShellKind::Powershell => {
                let path = script_dir.join(format!("{file_id}.ps1"));
                let body = format!(
                    "\u{FEFF}[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\r\n$OutputEncoding = [System.Text.Encoding]::UTF8\r\n{}\r\n",
                    normalized.replace('\n', "\r\n")
                );
                let run_spec = RunSpec::argv(
                    "powershell.exe",
                    vec![
                        "-NoProfile".to_owned(),
                        "-NonInteractive".to_owned(),
                        "-ExecutionPolicy".to_owned(),
                        "Bypass".to_owned(),
                        "-File".to_owned(),
                        path.to_string_lossy().into_owned(),
                    ],
                );
                (path, body.into_bytes(), run_spec)
            }
            ShellKind::Bash | ShellKind::Sh => {
                let path = script_dir.join(format!("{file_id}.sh"));
                let body = format!("{normalized}\n");
                let bin = if matches!(shell, ShellKind::Sh) {
                    "sh"
                } else {
                    "bash"
                };
                let run_spec = RunSpec::argv(bin, vec![path.to_string_lossy().into_owned()]);
                (path, body.into_bytes(), run_spec)
            }
            ShellKind::Auto | ShellKind::Cmd => {
                let path = script_dir.join(format!("{file_id}.cmd"));
                // cmd.exe 严禁带 UTF-8 BOM；通过 chcp 65001 确保多行脚本中文与日志按 UTF-8 输出。
                let body = format!(
                    "@echo off\r\nchcp 65001 >nul 2>&1\r\n{}\r\n",
                    normalized.replace('\n', "\r\n")
                );
                let run_spec = RunSpec::argv(
                    "cmd.exe",
                    vec![
                        "/D".to_owned(),
                        "/C".to_owned(),
                        path.to_string_lossy().into_owned(),
                    ],
                );
                (path, body.into_bytes(), run_spec)
            }
        };

        #[cfg(not(windows))]
        let (script_path, content_bytes, run_spec) = match shell {
            ShellKind::Powershell => {
                let path = script_dir.join(format!("{file_id}.ps1"));
                let body = format!("{normalized}\n");
                let run_spec = RunSpec::argv(
                    "pwsh",
                    vec![
                        "-NoProfile".to_owned(),
                        "-NonInteractive".to_owned(),
                        "-File".to_owned(),
                        path.to_string_lossy().into_owned(),
                    ],
                );
                (path, body.into_bytes(), run_spec)
            }
            ShellKind::Sh => {
                let path = script_dir.join(format!("{file_id}.sh"));
                let body = format!("{normalized}\n");
                let run_spec = RunSpec::argv("sh", vec![path.to_string_lossy().into_owned()]);
                (path, body.into_bytes(), run_spec)
            }
            ShellKind::Bash | ShellKind::Auto | ShellKind::Cmd => {
                let path = script_dir.join(format!("{file_id}.sh"));
                let body = format!("{normalized}\n");
                let bin = if matches!(shell, ShellKind::Bash) || Path::new("/bin/bash").exists() {
                    "bash"
                } else {
                    "sh"
                };
                let run_spec = RunSpec::argv(bin, vec![path.to_string_lossy().into_owned()]);
                (path, body.into_bytes(), run_spec)
            }
        };

        tokio::fs::write(&script_path, content_bytes)
            .await
            .map_err(|e| format!("写入临时脚本文件失败: {e}"))?;

        (run_spec, Some(script_path))
    };

    spec = spec.with_cwd(cwd).with_timeouts(timeouts);
    spec.env = env;

    Ok(PreparedScript { spec, cleanup_path })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pzproc_core::{CancelHandle, ProcessEvent, ProcessRunner};
    use tokio::sync::mpsc;

    #[tokio::test]
    async fn executes_multiline_script_and_cleans_up_temp_file() {
        let tmp = std::env::temp_dir().join(format!("pzagent-script-test-{}", Uuid::new_v4()));
        let cwd = tmp.join("ws");
        tokio::fs::create_dir_all(&cwd).await.unwrap();

        let script = if cfg!(windows) {
            "set STEP_A=alpha\necho %STEP_A%-line1\necho line2-ok"
        } else {
            "STEP_A=alpha\necho \"${STEP_A}-line1\"\necho line2-ok"
        };

        let prepared = prepare_script_spec(
            ShellKind::Auto,
            script,
            &tmp,
            "setup",
            &cwd,
            TimeoutPolicy {
                total_timeout_secs: 15,
                idle_timeout_secs: 0,
                graceful_cancel_secs: 2,
            },
            HashMap::new(),
        )
        .await
        .expect("prepare multiline script");

        let script_path = prepared
            .cleanup_path
            .clone()
            .expect("multiline script should create temp file");
        assert!(script_path.exists());

        let (tx, mut rx) = mpsc::channel(64);
        let (_h, cancel) = CancelHandle::new();
        let report = ProcessRunner::new()
            .run(&prepared.spec, cancel, Some(tx))
            .await
            .expect("run multiline script");
        drop(prepared);

        assert!(report.is_success(), "exit_code={:?}", report.exit_code);
        assert!(!script_path.exists(), "temp script file should be cleaned up on drop");

        let mut stdout = String::new();
        while let Ok(ev) = rx.try_recv() {
            if let ProcessEvent::Output { data, .. } = ev {
                stdout.push_str(&data);
            }
        }
        assert!(stdout.contains("alpha-line1"), "stdout={stdout:?}");
        assert!(stdout.contains("line2-ok"), "stdout={stdout:?}");

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
