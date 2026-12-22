//! 统一跨平台单行/多行脚本准备器（供桥接执行流水线各阶段与远程终端调试共用）。
//!
//! - 单行命令（不含换行符且非 Windows PowerShell）直接复用 `RunSpec::shell`；
//! - 多行脚本或 Windows PowerShell 脚本自动落盘临时脚本文件（`.cmd` / `.ps1` / `.sh`），
//!   解决 Windows `cmd /c` 忽略换行后命令的问题，并统一输出 UTF-8 编码；
//! - 借助 `Drop` 在阶段结束后自动清理临时脚本文件。

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use pzproc_core::shell::{is_windows_cmd_shell, resolve_command};
use pzproc_core::{CommandInput, RunSpec, ShellKind, TimeoutPolicy};
use uuid::Uuid;

/// 已准备好的阶段执行规格，离开作用域时自动清理可能生成的临时脚本文件。
pub struct PreparedScript {
    pub spec: RunSpec,
    pub stage_label: String,
    script_path: Option<PathBuf>,
    script_content: Option<String>,
}

impl PreparedScript {
    pub fn script_path(&self) -> Option<&Path> {
        self.script_path.as_deref()
    }

    pub fn script_content(&self) -> Option<&str> {
        self.script_content.as_deref()
    }

    /// 返回脱敏后的完整待执行命令行（含实际解析出的 Shell / 可执行程序与参数）。
    pub fn command_line(&self) -> String {
        format_command_for_display(&self.spec)
    }

    /// 构造用于终端/任务日志打印的完整执行说明（若为临时脚本则一并打印脚本路径与正文）。
    pub fn format_banner(&self, display_label: &str) -> String {
        let label = if display_label.trim().is_empty() {
            self.stage_label.as_str()
        } else {
            display_label.trim()
        };
        format_run_banner(
            label,
            &self.spec,
            self.script_path.as_deref(),
            self.script_content.as_deref(),
        )
    }
}

impl Drop for PreparedScript {
    fn drop(&mut self) {
        if let Some(path) = self.script_path.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// 对文本中形如 `http(s)://user:pass@host` / `ssh://...` 的 URL 凭据进行脱敏，防止日志泄露令牌或密码。
pub fn redact_url_credentials(input: &str) -> String {
    const SCHEMES: &[&str] = &["https://", "http://", "ssh://", "git://", "ftp://"];
    let mut out = String::with_capacity(input.len());
    let mut rest = input;

    while !rest.is_empty() {
        let mut next_match: Option<(usize, &str)> = None;
        for &scheme in SCHEMES {
            if let Some(idx) = rest.find(scheme) {
                if next_match.is_none_or(|(best, _)| idx < best) {
                    next_match = Some((idx, scheme));
                }
            }
        }
        let Some((idx, scheme)) = next_match else {
            out.push_str(rest);
            break;
        };

        out.push_str(&rest[..idx + scheme.len()]);
        let after_scheme = &rest[idx + scheme.len()..];
        let auth_end = after_scheme
            .find(|c: char| {
                c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\'' | ')' | ']' | '}' | ';')
            })
            .unwrap_or(after_scheme.len());
        let authority = &after_scheme[..auth_end];

        if let Some(at_pos) = authority.rfind('@') {
            out.push_str("***@");
            out.push_str(&authority[at_pos + 1..]);
        } else {
            out.push_str(authority);
        }
        rest = &after_scheme[auth_end..];
    }

    out
}

fn format_arg_token(raw: &str) -> String {
    let redacted = redact_url_credentials(raw);
    if redacted.is_empty() {
        return "\"\"".to_owned();
    }
    let needs_quote = redacted
        .chars()
        .any(|c| c.is_whitespace() || matches!(c, '"' | '\'' | ';' | '&' | '|' | '<' | '>'));
    if !needs_quote {
        return redacted;
    }
    if cfg!(windows) {
        format!("\"{}\"", redacted.replace('"', "\\\""))
    } else {
        format!("'{}'", redacted.replace('\'', "'\\''"))
    }
}

/// 将 `RunSpec` 格式化为可读、已脱敏的实际待执行命令行。
pub fn format_command_for_display(spec: &RunSpec) -> String {
    if let CommandInput::Shell { shell, script } = &spec.command {
        if is_windows_cmd_shell(*shell) {
            let comspec = std::env::var("COMSPEC").unwrap_or_else(|_| "cmd.exe".to_owned());
            let redacted_script = redact_url_credentials(script);
            return format!(
                "{} /S /C \"{}\"",
                format_arg_token(&comspec),
                redacted_script
            );
        }
    }

    match resolve_command(&spec.command) {
        Ok(resolved) => {
            let mut parts = Vec::with_capacity(resolved.args.len() + 1);
            parts.push(format_arg_token(&resolved.program));
            for arg in &resolved.args {
                parts.push(format_arg_token(arg));
            }
            parts.join(" ")
        }
        Err(_) => match &spec.command {
            CommandInput::Shell { script, .. } => redact_url_credentials(script),
            CommandInput::Argv { program, args } => {
                let mut parts = Vec::with_capacity(args.len() + 1);
                parts.push(format_arg_token(program));
                for arg in args {
                    parts.push(format_arg_token(arg));
                }
                parts.join(" ")
            }
        },
    }
}

/// 构造统一的执行前终端打印文本（包含阶段、工作目录、完整命令，以及可选临时脚本正文）。
pub fn format_run_banner(
    label: &str,
    spec: &RunSpec,
    script_path: Option<&Path>,
    script_content: Option<&str>,
) -> String {
    let mut out = String::new();
    match &spec.cwd {
        Some(cwd) => out.push_str(&format!(
            "[pzagent] 准备执行 [{label}] (cwd: {})\n",
            cwd.display()
        )),
        None => out.push_str(&format!("[pzagent] 准备执行 [{label}]\n")),
    }
    out.push_str(&format!("[pzagent] $ {}\n", format_command_for_display(spec)));

    if let (Some(path), Some(content)) = (script_path, script_content) {
        let cleaned = redact_url_credentials(content)
            .trim_start_matches('\u{FEFF}')
            .replace("\r\n", "\n")
            .replace('\r', "\n");
        let body = cleaned.trim_end_matches('\n');
        out.push_str(&format!("[pzagent] 临时脚本内容 ({}):\n", path.display()));
        out.push_str("----- BEGIN SCRIPT -----\n");
        if !body.is_empty() {
            out.push_str(body);
            out.push('\n');
        }
        out.push_str("----- END SCRIPT -----\n");
    }

    out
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

    let (mut spec, script_path, script_content) = if !use_script_file {
        (RunSpec::shell(shell, &normalized), None, None)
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
        let (script_path, content_text, run_spec) = match shell {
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
                (path, body, run_spec)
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
                (path, body, run_spec)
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
                (path, body, run_spec)
            }
        };

        #[cfg(not(windows))]
        let (script_path, content_text, run_spec) = match shell {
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
                (path, body, run_spec)
            }
            ShellKind::Sh => {
                let path = script_dir.join(format!("{file_id}.sh"));
                let body = format!("{normalized}\n");
                let run_spec = RunSpec::argv("sh", vec![path.to_string_lossy().into_owned()]);
                (path, body, run_spec)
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
                (path, body, run_spec)
            }
        };

        tokio::fs::write(&script_path, content_text.as_bytes())
            .await
            .map_err(|e| format!("写入临时脚本文件失败: {e}"))?;

        let display_content = content_text
            .trim_start_matches('\u{FEFF}')
            .replace("\r\n", "\n")
            .replace('\r', "\n");

        (run_spec, Some(script_path), Some(display_content))
    };

    spec = spec.with_cwd(cwd).with_timeouts(timeouts);
    spec.env = env;

    Ok(PreparedScript {
        spec,
        stage_label: stage_label.to_owned(),
        script_path,
        script_content,
    })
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
            .script_path
            .clone()
            .expect("multiline script should create temp file");
        assert!(script_path.exists());
        let banner = prepared.format_banner("setup");
        assert!(banner.contains("[pzagent] 准备执行 [setup]"), "banner={banner}");
        assert!(banner.contains("[pzagent] $ "), "banner={banner}");
        assert!(banner.contains("临时脚本内容"), "banner={banner}");
        assert!(banner.contains("----- BEGIN SCRIPT -----"), "banner={banner}");
        assert!(banner.contains("line2-ok"), "banner={banner}");
        assert!(banner.contains("----- END SCRIPT -----"), "banner={banner}");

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

    #[test]
    fn redacts_url_credentials_without_touching_normal_text() {
        assert_eq!(
            redact_url_credentials("git clone https://oauth2:glpat-secret@git.internal:8443/team/repo.git dir"),
            "git clone https://***@git.internal:8443/team/repo.git dir"
        );
        assert_eq!(
            redact_url_credentials("user@example.com http://plain.local/a https://u:p@host/b"),
            "user@example.com http://plain.local/a https://***@host/b"
        );
    }

    #[tokio::test]
    async fn single_line_banner_prints_command_without_temp_script_block() {
        let tmp = std::env::temp_dir().join(format!("pzagent-single-test-{}", Uuid::new_v4()));
        tokio::fs::create_dir_all(&tmp).await.unwrap();

        let prepared = prepare_script_spec(
            ShellKind::Auto,
            "echo hello-single",
            &tmp,
            "run",
            &tmp,
            TimeoutPolicy::default(),
            HashMap::new(),
        )
        .await
        .expect("prepare single-line script");

        assert!(prepared.script_path().is_none());
        let banner = prepared.format_banner("run");
        assert!(banner.contains("[pzagent] 准备执行 [run]"), "banner={banner}");
        assert!(banner.contains("echo hello-single"), "banner={banner}");
        assert!(!banner.contains("临时脚本内容"), "banner={banner}");

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
