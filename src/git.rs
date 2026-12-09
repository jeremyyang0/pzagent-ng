use std::path::Path;

use anyhow::{bail, Result};
use pzproc_core::{CancelSignal, ProcessEvent, ProcessRunner, RunSpec, TimeoutPolicy};
use tokio::sync::mpsc;

/// 调用宿主机 `git` CLI 同步测试仓库（避开 libgit2 凭据与交叉编译痛点，复用 pzproc 取消与日志流）。
pub async fn sync_repository(
    repo_dir: &Path,
    repository: &str,
    branch: Option<&str>,
    cancel: CancelSignal,
    events: Option<mpsc::Sender<ProcessEvent>>,
) -> Result<()> {
    let runner = ProcessRunner::new();
    let timeouts = TimeoutPolicy {
        total_timeout_secs: 600,
        idle_timeout_secs: 0,
        graceful_cancel_secs: 10,
    };

    if !repo_dir.join(".git").exists() {
        if let Some(parent) = repo_dir.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let mut args = vec!["clone".to_owned()];
        if let Some(b) = branch.filter(|s| !s.trim().is_empty()) {
            args.push("--branch".to_owned());
            args.push(b.trim().to_owned());
        }
        args.push(repository.to_owned());
        args.push(repo_dir.to_string_lossy().into_owned());

        let spec = RunSpec::argv("git", args).with_timeouts(timeouts);
        let report = runner.run(&spec, cancel, events).await?;
        if !report.is_success() {
            bail!("git clone 失败 (exit_code={:?})", report.exit_code);
        }
        return Ok(());
    }

    // 已有仓库：fetch -> force checkout -> reset -> clean
    let steps: Vec<Vec<String>> = if let Some(b) = branch.filter(|s| !s.trim().is_empty()) {
        let b = b.trim().to_owned();
        vec![
            vec!["fetch".into(), "--all".into(), "--prune".into()],
            vec!["checkout".into(), "--force".into(), "-B".into(), b.clone(), format!("origin/{b}")],
            vec!["reset".into(), "--hard".into(), format!("origin/{b}")],
            vec!["clean".into(), "-fdx".into()],
        ]
    } else {
        vec![
            vec!["fetch".into(), "--all".into(), "--prune".into()],
            vec!["reset".into(), "--hard".into(), "FETCH_HEAD".into()],
            vec!["clean".into(), "-fdx".into()],
        ]
    };

    for args in steps {
        let spec = RunSpec::argv("git", args.clone())
            .with_cwd(repo_dir)
            .with_timeouts(timeouts);
        let report = runner.run(&spec, cancel.clone(), events.clone()).await?;
        if !report.is_success() {
            bail!("git {:?} 失败 (exit_code={:?})", args, report.exit_code);
        }
    }

    Ok(())
}
