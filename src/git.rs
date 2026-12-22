use std::path::Path;

use anyhow::{bail, Result};
use chrono::Utc;
use pzproc_core::{CancelSignal, ProcessEvent, ProcessRunner, RunSpec, StreamKind, TimeoutPolicy};
use tokio::sync::mpsc;
use tracing::{info, warn};

use crate::script_runner::format_run_banner;

/// 调用宿主机 `git` CLI 同步测试仓库（避开 libgit2 凭据与交叉编译痛点，复用 pzproc 取消与日志流）。
///
/// 关键自愈策略：
/// 1. 绝不仅凭 `.git` 路径存在就执行 `fetch`——先以 `GIT_CEILING_DIRECTORIES` 阻断向上穿透，
///    通过 `git rev-parse --is-inside-work-tree` 严格校验目标目录是否为完整合法的 Git 工作区；
/// 2. 若目录已存在但不是合法 Git 仓库（如残缺/空 `.git`、上次 clone 中途强杀残留或脏文件），
///    自动递归解除只读属性并清理目录后重新 `git clone`；
/// 3. 已有合法仓库在 `fetch` 前先刷新 `origin` URL（兼容项目换仓与服务端动态凭据轮换），
///    且所有命令强制 `GIT_TERMINAL_PROMPT=0` 防止后台卡死，错误信息严禁泄露带凭据 URL。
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

    let valid_repo = is_valid_git_worktree(&runner, repo_dir, cancel.clone()).await;
    if !valid_repo {
        if repo_dir.exists() && dir_is_non_empty(repo_dir) {
            emit_agent_log(
                &events,
                StreamKind::Stdout,
                format!(
                    "[pzagent] 检测到项目目录 {} 不是有效的 Git 仓库（可能存在残缺 .git 或脏文件），正在清理并重新克隆\n",
                    repo_dir.display()
                ),
            )
            .await;
            warn!(
                repo_dir = %repo_dir.display(),
                "项目目录非有效 Git 仓库，清理后重新克隆"
            );
            remove_dir_all_force(repo_dir).await?;
        }
        return clone_fresh(&runner, repo_dir, repository, branch, timeouts, cancel, events).await;
    }

    // 已有合法仓库：先同步 origin URL（支持凭据轮换与仓库地址变更，不向日志打印含凭据的参数）
    ensure_origin_url(&runner, repo_dir, repository, cancel.clone()).await?;

    // 已有仓库：fetch -> force checkout -> reset -> clean
    let fetch_args: Vec<String> = vec!["fetch".into(), "--all".into(), "--prune".into()];
    let fetch_spec = git_spec(fetch_args.clone(), Some(repo_dir), timeouts);
    emit_git_command("git", &fetch_spec, &events).await;
    let fetch_report = runner
        .run(&fetch_spec, cancel.clone(), events.clone())
        .await?;
    if !fetch_report.is_success() {
        // 若 fetch 期间暴露出本地仓库元数据损坏且未取消，自动清理并重新克隆兜底一次
        if !fetch_report.cancelled
            && !is_valid_git_worktree(&runner, repo_dir, cancel.clone()).await
        {
            emit_agent_log(
                &events,
                StreamKind::Stdout,
                format!(
                    "[pzagent] 本地 Git 仓库状态异常，正在清理 {} 并重新克隆\n",
                    repo_dir.display()
                ),
            )
            .await;
            remove_dir_all_force(repo_dir).await?;
            return clone_fresh(&runner, repo_dir, repository, branch, timeouts, cancel, events)
                .await;
        }
        bail!(
            "git {:?} 失败 (exit_code={:?})",
            fetch_args,
            fetch_report.exit_code
        );
    }

    let steps: Vec<Vec<String>> = if let Some(b) = branch.filter(|s| !s.trim().is_empty()) {
        let b = b.trim().to_owned();
        vec![
            vec![
                "checkout".into(),
                "--force".into(),
                "-B".into(),
                b.clone(),
                format!("origin/{b}"),
            ],
            vec!["reset".into(), "--hard".into(), format!("origin/{b}")],
            vec!["clean".into(), "-fdx".into()],
        ]
    } else {
        let default_target = resolve_default_remote_target(&runner, repo_dir, cancel.clone())
            .await
            .unwrap_or_else(|| "FETCH_HEAD".to_owned());
        vec![
            vec!["reset".into(), "--hard".into(), default_target],
            vec!["clean".into(), "-fdx".into()],
        ]
    };

    for args in steps {
        let spec = git_spec(args.clone(), Some(repo_dir), timeouts);
        emit_git_command("git", &spec, &events).await;
        let report = runner.run(&spec, cancel.clone(), events.clone()).await?;
        if !report.is_success() {
            bail!("git {:?} 失败 (exit_code={:?})", args, report.exit_code);
        }
    }

    Ok(())
}

async fn clone_fresh(
    runner: &ProcessRunner,
    repo_dir: &Path,
    repository: &str,
    branch: Option<&str>,
    timeouts: TimeoutPolicy,
    cancel: CancelSignal,
    events: Option<mpsc::Sender<ProcessEvent>>,
) -> Result<()> {
    if repo_dir.exists() {
        remove_dir_all_force(repo_dir).await?;
    }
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

    let spec = git_spec(args, None, timeouts);
    emit_git_command("git", &spec, &events).await;
    let report = runner.run(&spec, cancel.clone(), events).await?;
    if !report.is_success() {
        // clone 中途失败/强杀可能遗留半残 .git 目录，顺手清理防止污染后续任务
        if repo_dir.exists() && !is_valid_git_worktree(runner, repo_dir, cancel).await {
            let _ = remove_dir_all_force(repo_dir).await;
        }
        bail!("git clone 失败 (exit_code={:?})", report.exit_code);
    }

    info!(repo_dir = %repo_dir.display(), "Git 仓库克隆完成");
    Ok(())
}

/// 严格判断 `repo_dir` 本身是否为完整合法的 Git 工作区（禁止向上穿越到父级仓库）。
async fn is_valid_git_worktree(
    runner: &ProcessRunner,
    repo_dir: &Path,
    cancel: CancelSignal,
) -> bool {
    let dot_git = repo_dir.join(".git");
    if !dot_git.exists() {
        return false;
    }

    // 快速过滤最常见的残缺 .git 目录（如空目录、缺失/0 字节 HEAD、缺失 objects 目录）
    if dot_git.is_dir() {
        let head = dot_git.join("HEAD");
        let objects = dot_git.join("objects");
        let head_ok = std::fs::metadata(&head)
            .map(|m| m.is_file() && m.len() > 0)
            .unwrap_or(false);
        if !head_ok || !objects.is_dir() {
            return false;
        }
    }

    let probe_timeout = TimeoutPolicy {
        total_timeout_secs: 15,
        idle_timeout_secs: 0,
        graceful_cancel_secs: 3,
    };
    let mut spec = git_spec(
        vec!["rev-parse".into(), "--is-inside-work-tree".into()],
        Some(repo_dir),
        probe_timeout,
    );
    if let Some(parent) = repo_dir.parent() {
        spec = spec.with_env(
            "GIT_CEILING_DIRECTORIES",
            parent.to_string_lossy().into_owned(),
        );
    }

    let (tx, mut rx) = mpsc::channel::<ProcessEvent>(32);
    let report = match runner.run(&spec, cancel, Some(tx)).await {
        Ok(r) => r,
        Err(_) => return false,
    };
    if !report.is_success() {
        return false;
    }

    let mut stdout = String::new();
    while let Ok(ev) = rx.try_recv() {
        if let ProcessEvent::Output {
            stream: StreamKind::Stdout,
            data,
            ..
        } = ev
        {
            stdout.push_str(&data);
        }
    }
    stdout.trim().eq_ignore_ascii_case("true")
}

async fn ensure_origin_url(
    runner: &ProcessRunner,
    repo_dir: &Path,
    repository: &str,
    cancel: CancelSignal,
) -> Result<()> {
    let short_timeout = TimeoutPolicy {
        total_timeout_secs: 30,
        idle_timeout_secs: 0,
        graceful_cancel_secs: 5,
    };
    let set_spec = git_spec(
        vec![
            "remote".into(),
            "set-url".into(),
            "origin".into(),
            repository.to_owned(),
        ],
        Some(repo_dir),
        short_timeout,
    );
    info!("{}", format_run_banner("git", &set_spec, None, None).trim_end());
    let set_report = runner.run(&set_spec, cancel.clone(), None).await?;
    if set_report.is_success() {
        return Ok(());
    }

    let add_spec = git_spec(
        vec![
            "remote".into(),
            "add".into(),
            "origin".into(),
            repository.to_owned(),
        ],
        Some(repo_dir),
        short_timeout,
    );
    info!("{}", format_run_banner("git", &add_spec, None, None).trim_end());
    let add_report = runner.run(&add_spec, cancel, None).await?;
    if !add_report.is_success() {
        bail!(
            "更新 Git remote origin 地址失败 (exit_code={:?})",
            add_report.exit_code
        );
    }
    Ok(())
}

async fn resolve_default_remote_target(
    runner: &ProcessRunner,
    repo_dir: &Path,
    cancel: CancelSignal,
) -> Option<String> {
    let short_timeout = TimeoutPolicy {
        total_timeout_secs: 15,
        idle_timeout_secs: 0,
        graceful_cancel_secs: 3,
    };
    let spec = git_spec(
        vec![
            "symbolic-ref".into(),
            "--quiet".into(),
            "--short".into(),
            "refs/remotes/origin/HEAD".into(),
        ],
        Some(repo_dir),
        short_timeout,
    );
    let (tx, mut rx) = mpsc::channel::<ProcessEvent>(16);
    let report = runner.run(&spec, cancel, Some(tx)).await.ok()?;
    if !report.is_success() {
        return None;
    }
    let mut out = String::new();
    while let Ok(ev) = rx.try_recv() {
        if let ProcessEvent::Output {
            stream: StreamKind::Stdout,
            data,
            ..
        } = ev
        {
            out.push_str(&data);
        }
    }
    let trimmed = out.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn git_spec(args: Vec<String>, cwd: Option<&Path>, timeouts: TimeoutPolicy) -> RunSpec {
    let mut spec = RunSpec::argv("git", args)
        .with_timeouts(timeouts)
        .with_env("GIT_TERMINAL_PROMPT", "0")
        .with_env("GIT_OPTIONAL_LOCKS", "0");
    if let Some(dir) = cwd {
        spec = spec.with_cwd(dir);
    }
    spec
}

fn dir_is_non_empty(dir: &Path) -> bool {
    std::fs::read_dir(dir)
        .ok()
        .and_then(|mut it| it.next())
        .is_some()
}

async fn emit_git_command(
    label: &str,
    spec: &RunSpec,
    events: &Option<mpsc::Sender<ProcessEvent>>,
) {
    let banner = format_run_banner(label, spec, None, None);
    info!("{}", banner.trim_end());
    emit_agent_log(events, StreamKind::Stdout, banner).await;
}

async fn emit_agent_log(
    events: &Option<mpsc::Sender<ProcessEvent>>,
    stream: StreamKind,
    data: String,
) {
    if let Some(tx) = events {
        let _ = tx
            .send(ProcessEvent::Output {
                stream,
                data,
                timestamp: Utc::now(),
            })
            .await;
    }
}

/// 强制递归删除目录（先清除只读位，避免 Windows 下 `.git/objects/pack/*` 只读属性导致删除失败）。
async fn remove_dir_all_force(path: &Path) -> Result<()> {
    let target = path.to_path_buf();
    tokio::task::spawn_blocking(move || remove_dir_all_force_sync(&target)).await??;
    Ok(())
}

fn remove_dir_all_force_sync(path: &Path) -> Result<()> {
    if !path.exists() {
        return Ok(());
    }
    clear_readonly_recursive(path);
    std::fs::remove_dir_all(path)?;
    Ok(())
}

fn clear_readonly_recursive(path: &Path) {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    let mut perms = meta.permissions();
    if perms.readonly() {
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        let _ = std::fs::set_permissions(path, perms);
    }
    if meta.is_dir() && !meta.file_type().is_symlink() {
        if let Ok(entries) = std::fs::read_dir(path) {
            for entry in entries.flatten() {
                clear_readonly_recursive(&entry.path());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pzproc_core::CancelHandle;
    use std::process::Command;
    use uuid::Uuid;

    fn run_git_ok(cwd: &Path, args: &[&str]) {
        let status = Command::new("git")
            .args(args)
            .current_dir(cwd)
            .status()
            .expect("spawn git");
        assert!(status.success(), "git {args:?} failed in {}", cwd.display());
    }

    fn init_sample_remote(root: &Path, name: &str, marker: &str) -> std::path::PathBuf {
        let remote = root.join(name);
        std::fs::create_dir_all(&remote).unwrap();
        run_git_ok(&remote, &["init", "-b", "main"]);
        run_git_ok(&remote, &["config", "user.email", "test@example.com"]);
        run_git_ok(&remote, &["config", "user.name", "Test"]);
        std::fs::write(remote.join("README.md"), marker).unwrap();
        run_git_ok(&remote, &["add", "README.md"]);
        run_git_ok(&remote, &["commit", "-m", "initial"]);

        run_git_ok(&remote, &["checkout", "-b", "dev"]);
        std::fs::write(remote.join("README.md"), format!("{marker}-dev")).unwrap();
        run_git_ok(&remote, &["add", "README.md"]);
        run_git_ok(&remote, &["commit", "-m", "dev commit"]);
        run_git_ok(&remote, &["checkout", "main"]);
        remote
    }

    #[tokio::test]
    async fn heals_corrupt_dot_git_and_non_empty_non_git_dir() {
        let tmp = std::env::temp_dir().join(format!("pzagent-git-heal-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).unwrap();

        let remote_a = init_sample_remote(&tmp, "remote-a", "hello-a");
        let remote_b = init_sample_remote(&tmp, "remote-b", "hello-b");
        let work_dir = tmp.join("ws").join("demo");

        // 场景 1：存在残缺的空 .git 目录（原实现会直接进 fetch 报 fatal: not a git repository）
        std::fs::create_dir_all(work_dir.join(".git")).unwrap();
        let (_h, cancel) = CancelHandle::new();
        sync_repository(
            &work_dir,
            &remote_a.to_string_lossy(),
            Some("main"),
            cancel.clone(),
            None,
        )
        .await
        .expect("should auto-heal empty .git dir and clone");
        assert_eq!(
            std::fs::read_to_string(work_dir.join("README.md")).unwrap(),
            "hello-a"
        );

        // 场景 2：已有仓库 .git/HEAD 被清空损坏 -> 自动清理并重新克隆
        std::fs::write(work_dir.join(".git").join("HEAD"), b"").unwrap();
        sync_repository(
            &work_dir,
            &remote_a.to_string_lossy(),
            Some("dev"),
            cancel.clone(),
            None,
        )
        .await
        .expect("should auto-heal 0-byte HEAD and clone dev branch");
        assert_eq!(
            std::fs::read_to_string(work_dir.join("README.md")).unwrap(),
            "hello-a-dev"
        );

        // 场景 3：已有合法仓库切换远端 URL 并切回 main -> 自动更新 origin URL 并同步新仓库
        sync_repository(
            &work_dir,
            &remote_b.to_string_lossy(),
            Some("main"),
            cancel.clone(),
            None,
        )
        .await
        .expect("should update origin remote url and sync remote-b");
        assert_eq!(
            std::fs::read_to_string(work_dir.join("README.md")).unwrap(),
            "hello-b"
        );

        // 场景 4：非空非 git 目录（无 .git 但有残留脏文件）-> 自动清理后克隆
        let dirty_dir = tmp.join("ws").join("dirty-proj");
        std::fs::create_dir_all(&dirty_dir).unwrap();
        std::fs::write(dirty_dir.join("stale.tmp"), "leftover").unwrap();
        sync_repository(
            &dirty_dir,
            &remote_a.to_string_lossy(),
            None,
            cancel,
            None,
        )
        .await
        .expect("should clean non-empty non-git dir and clone");
        assert_eq!(
            std::fs::read_to_string(dirty_dir.join("README.md")).unwrap(),
            "hello-a"
        );
        assert!(!dirty_dir.join("stale.tmp").exists());

        let _ = remove_dir_all_force_sync(&tmp);
    }

    #[tokio::test]
    async fn does_not_leak_parent_git_repo_when_child_dot_git_is_broken() {
        let tmp = std::env::temp_dir().join(format!("pzagent-git-ceil-{}", Uuid::new_v4()));
        let parent_repo = init_sample_remote(&tmp, "parent-repo", "parent");
        let child_dir = parent_repo.join("nested-ws").join("child");
        std::fs::create_dir_all(child_dir.join(".git")).unwrap();

        let runner = ProcessRunner::new();
        let (_h, cancel) = CancelHandle::new();
        assert!(
            !is_valid_git_worktree(&runner, &child_dir, cancel).await,
            "broken child .git must not inherit parent git repo"
        );

        let _ = remove_dir_all_force_sync(&tmp);
    }

    #[tokio::test]
    async fn emits_git_command_lines_to_event_stream() {
        let tmp = std::env::temp_dir().join(format!("pzagent-git-log-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).unwrap();

        let remote = init_sample_remote(&tmp, "remote-log", "log-body");
        let work_dir = tmp.join("ws").join("demo");
        let (tx, mut rx) = mpsc::channel::<ProcessEvent>(128);
        let (_h, cancel) = CancelHandle::new();

        sync_repository(
            &work_dir,
            &remote.to_string_lossy(),
            Some("main"),
            cancel,
            Some(tx),
        )
        .await
        .expect("git sync with event logging");

        let mut output = String::new();
        while let Ok(ev) = rx.try_recv() {
            if let ProcessEvent::Output { data, .. } = ev {
                output.push_str(&data);
            }
        }
        assert!(
            output.contains("[pzagent] 准备执行 [git]"),
            "output={output}"
        );
        assert!(
            output.contains("[pzagent] $ git clone"),
            "output={output}"
        );

        let _ = remove_dir_all_force_sync(&tmp);
    }
}
