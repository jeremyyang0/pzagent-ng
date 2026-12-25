use std::collections::HashMap;
use std::io::Write as _;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use pzproc_core::{
    CancelHandle, CancelSignal, ProcessEvent, ProcessRunner, StreamKind, TimeoutPolicy,
};
use tokio::sync::{mpsc, Mutex};
use tracing::{error, info, warn};
use uuid::Uuid;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use crate::config::AgentConfig;
use crate::git::sync_repository;
use crate::log_spool::LogSpool;
use crate::machine::detect_advertise_host;
use crate::open_run_client::{ClaimCallOutcome, OpenRunClient, ShardUploadOutcome};
use crate::platform_client::PlatformClient;
use crate::protocol::{
    BatchClaimRequest, BatchHeartbeatRequest, BatchSettleRequest, BatchWorkerConfig,
    BridgeExecutionRequest, DispatchMode, ExecutionLifecycleRequest, LogBatchRequest,
};
use crate::script_runner::{prepare_script_spec, PreparedScript};
use crate::state::AgentState;
use crate::workspace_guard::cleanup_project_dir_processes;

/// 单机纯桥接执行器（支持 `oneshot` 与平台原生 `xrun` 的 `batch_worker` 认领循环）。
#[derive(Clone)]
pub struct BridgeExecutor {
    config: Arc<AgentConfig>,
    state: Arc<AgentState>,
    platform: PlatformClient,
    log_spool: Arc<LogSpool>,
}

impl BridgeExecutor {
    pub fn new(
        config: Arc<AgentConfig>,
        state: Arc<AgentState>,
        platform: PlatformClient,
        log_spool: Arc<LogSpool>,
    ) -> Self {
        Self {
            config,
            state,
            platform,
            log_spool,
        }
    }

    /// 异步执行单次桥接任务：Git 同步 → 写 Spec/Retry 文件 → setup → 可选 collect → oneshot/batch_worker → 退出回报与清理。
    pub async fn execute(&self, req: BridgeExecutionRequest, cancel: CancelSignal) {
        let execution_id = req.execution_id.clone();
        let task_id = req.task_id.clone();
        let session_id = format!("ng-{}", Uuid::new_v4().simple());
        let seq = Arc::new(AtomicI64::new(0));

        info!(
            execution_id = %execution_id,
            task_id = %task_id,
            role = %req.role,
            dispatch_mode = ?req.dispatch_mode,
            project = %req.project,
            "开始桥接执行任务"
        );

        let (event_tx, event_rx) = mpsc::channel::<ProcessEvent>(256);
        let log_pump = self.spawn_log_pump(
            task_id.clone(),
            execution_id.clone(),
            session_id.clone(),
            Arc::clone(&seq),
            event_rx,
        );

        let mut synced_commit: Option<String> = req
            .git_commit
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let outcome = self
            .run_pipeline(&req, cancel, event_tx, &mut synced_commit)
            .await;

        let _ = log_pump.await;
        self.flush_logs_once(&task_id, &execution_id, &session_id).await;

        let lifecycle = ExecutionLifecycleRequest {
            task_id: task_id.clone(),
            machine_code: self.config.machine_code.clone(),
            agent_instance_id: self.state.agent_instance_id.clone(),
            phase: "exited".to_owned(),
            stage: Some(outcome.stage),
            exit_code: outcome.exit_code,
            batches_completed: outcome.batches_completed,
            cancelled: outcome.cancelled,
            timed_out: outcome.timed_out,
            error_message: outcome.error_message,
            git_commit: synced_commit,
            timestamp: Utc::now(),
        };

        if let Err(err) = self.platform.report_lifecycle(&execution_id, &lifecycle).await {
            error!(execution_id = %execution_id, %err, "上报退出生命周期失败");
        }

        self.state.release(&execution_id).await;
        info!(execution_id = %execution_id, task_id = %task_id, "桥接执行结束，机器已释放为 idle");
    }

    async fn run_pipeline(
        &self,
        req: &BridgeExecutionRequest,
        cancel: CancelSignal,
        event_tx: mpsc::Sender<ProcessEvent>,
        synced_commit: &mut Option<String>,
    ) -> PipelineOutcome {
        if let Err(err) = tokio::fs::create_dir_all(&self.config.workspace_dir).await {
            return PipelineOutcome::failed("git", format!("创建工作区根目录失败: {err}"));
        }
        let project_dir = self.config.workspace_dir.join(sanitize_project_dir(&req.project));
        let project_existed = project_dir.is_dir();

        // 0. 任务开始前先清理占用 workspace/<project> 的所有残留进程（排除自身及祖先），
        //    避免 git clean -fdx / 损坏仓库重建或 setup_command 重建 .venv 时遭遇文件占用锁。
        if project_existed {
            self.cleanup_project_processes(&project_dir, "任务准备前", &event_tx)
                .await;
        }

        let outcome = self
            .run_pipeline_stages(req, &project_dir, cancel, event_tx.clone(), synced_commit)
            .await;

        // 7. 任务收尾后兜底清理仍占用 workspace/<project> 的孤儿进程，保证机器以干净状态回归 idle。
        if project_dir.is_dir() {
            self.cleanup_project_processes(&project_dir, "任务收尾后", &event_tx)
                .await;
        }

        outcome
    }

    async fn cleanup_project_processes(
        &self,
        project_dir: &Path,
        phase_label: &str,
        event_tx: &mpsc::Sender<ProcessEvent>,
    ) {
        let ws_root = self.config.workspace_dir.clone();
        let target = project_dir.to_path_buf();
        let report = match tokio::task::spawn_blocking(move || {
            cleanup_project_dir_processes(&ws_root, &target)
        })
        .await
        {
            Ok(r) => r,
            Err(err) => {
                warn!(%err, phase = phase_label, "清理项目目录占用进程任务异常退出");
                return;
            }
        };

        if !report.killed.is_empty() {
            let msg = format!(
                "[pzagent] {phase_label}检测到 {} 个进程占用项目目录 ({})，已强制终止: {}\n",
                report.killed.len(),
                report.target_dir.display(),
                report.format_killed_summary()
            );
            let _ = event_tx
                .send(ProcessEvent::Output {
                    stream: StreamKind::Stdout,
                    data: msg,
                    timestamp: Utc::now(),
                })
                .await;
        }
        if !report.remaining_pids.is_empty() {
            let msg = format!(
                "[pzagent] 警告: {phase_label}仍有进程占用项目目录未能终止 (可能权限不足): {:?}\n",
                report.remaining_pids
            );
            let _ = event_tx
                .send(ProcessEvent::Output {
                    stream: StreamKind::Stderr,
                    data: msg,
                    timestamp: Utc::now(),
                })
                .await;
        }
    }

    async fn run_pipeline_stages(
        &self,
        req: &BridgeExecutionRequest,
        project_dir: &Path,
        cancel: CancelSignal,
        event_tx: mpsc::Sender<ProcessEvent>,
        synced_commit: &mut Option<String>,
    ) -> PipelineOutcome {
        // 1. Git 同步（可选）
        self.report_phase(&req.execution_id, &req.task_id, "preparing", Some("git"))
            .await;

        if let Some(repo) = req.repository.as_deref().filter(|s| !s.trim().is_empty()) {
            match sync_repository(
                project_dir,
                repo,
                req.branch.as_deref(),
                req.git_commit.as_deref(),
                cancel.clone(),
                Some(event_tx.clone()),
            )
            .await
            {
                Ok(head_commit) => {
                    if let Some(sha) = head_commit {
                        *synced_commit = Some(sha.clone());
                        self.report_phase_with_commit(
                            &req.execution_id,
                            &req.task_id,
                            "preparing",
                            Some("git"),
                            Some(sha.as_str()),
                        )
                        .await;
                    }
                }
                Err(err) => {
                    return PipelineOutcome::failed("git", format!("代码同步失败: {err}"));
                }
            }
        }
        if let Err(err) = tokio::fs::create_dir_all(project_dir).await {
            return PipelineOutcome::failed("git", format!("创建工作目录失败: {err}"));
        }

        // 2. 写入标准 Spec JSON 与重跑目标文件（结束后自动清理）
        let runtime_dir = self.config.data_dir.join("executions").join(&req.execution_id);
        if let Err(err) = tokio::fs::create_dir_all(&runtime_dir).await {
            return PipelineOutcome::failed("setup", format!("创建执行临时目录失败: {err}"));
        }
        let spec_file = runtime_dir.join("spec.json");
        let retry_file = runtime_dir.join("retry_targets.txt");

        let mut spec_to_write = req.spec.clone();
        if synced_commit.is_some() {
            spec_to_write.project.git_commit = synced_commit.clone();
        }
        let spec_json = match serde_json::to_string_pretty(&spec_to_write) {
            Ok(s) => s,
            Err(err) => {
                let _ = tokio::fs::remove_dir_all(&runtime_dir).await;
                return PipelineOutcome::failed("setup", format!("序列化 Spec JSON 失败: {err}"));
            }
        };
        if let Err(err) = tokio::fs::write(&spec_file, spec_json).await {
            let _ = tokio::fs::remove_dir_all(&runtime_dir).await;
            return PipelineOutcome::failed("setup", format!("写入 Spec 文件失败: {err}"));
        }

        let has_retry_targets = !req.spec.retry_targets.is_empty();
        if has_retry_targets {
            let lines: Vec<&str> = req
                .spec
                .retry_targets
                .iter()
                .map(|item| item.case_key.as_str())
                .collect();
            if let Err(err) = tokio::fs::write(&retry_file, lines.join("\n")).await {
                let _ = tokio::fs::remove_dir_all(&runtime_dir).await;
                return PipelineOutcome::failed("setup", format!("写入重跑目标文件失败: {err}"));
            }
        }

        let workdir = resolve_workdir(project_dir, &req.workdir);
        let env_map = self.build_injected_env(
            req,
            project_dir,
            &spec_file,
            has_retry_targets.then_some(retry_file.as_path()),
            synced_commit.as_deref(),
        );

        let runner = ProcessRunner::new();

        // 3. 可选 setup_command（平台任务级准备，整机只跑 1 次，支持多行脚本）
        if let Some(setup_cmd) = req.setup_command.as_deref().filter(|s| !s.trim().is_empty()) {
            self.report_phase(&req.execution_id, &req.task_id, "preparing", Some("setup"))
                .await;
            let setup_prepared = match prepare_script_spec(
                req.setup_shell.unwrap_or(req.shell),
                setup_cmd,
                &runtime_dir,
                "setup",
                &workdir,
                TimeoutPolicy {
                    total_timeout_secs: 1800,
                    idle_timeout_secs: 0,
                    graceful_cancel_secs: req.graceful_cancel_timeout_seconds.max(1),
                },
                merge_stage_env(&env_map, &req.setup_env),
            )
            .await
            {
                Ok(p) => p,
                Err(err) => {
                    self.run_teardown(req, &workdir, &runtime_dir, &env_map, event_tx.clone())
                        .await;
                    let _ = tokio::fs::remove_dir_all(&runtime_dir).await;
                    return PipelineOutcome::failed("setup", format!("准备 setup 脚本失败: {err}"));
                }
            };

            self.emit_prepared_command("setup", &setup_prepared, &event_tx)
                .await;

            match runner
                .run(&setup_prepared.spec, cancel.clone(), Some(event_tx.clone()))
                .await
            {
                Ok(report) if report.is_success() => {}
                Ok(report) => {
                    drop(setup_prepared);
                    self.run_teardown(req, &workdir, &runtime_dir, &env_map, event_tx.clone())
                        .await;
                    let _ = tokio::fs::remove_dir_all(&runtime_dir).await;
                    return PipelineOutcome {
                        stage: "setup".to_owned(),
                        exit_code: report.exit_code,
                        batches_completed: None,
                        cancelled: report.cancelled,
                        timed_out: report.timed_out || report.idle_timed_out,
                        error_message: Some(format!(
                            "环境准备命令执行失败 (exit_code={:?})",
                            report.exit_code
                        )),
                    };
                }
                Err(err) => {
                    drop(setup_prepared);
                    self.run_teardown(req, &workdir, &runtime_dir, &env_map, event_tx.clone())
                        .await;
                    let _ = tokio::fs::remove_dir_all(&runtime_dir).await;
                    return PipelineOutcome::failed("setup", format!("拉起 setup 命令失败: {err}"));
                }
            }
        }

        // 4. 可选首机 collect_command（t=0 并行预热：首机先收集入队再直接进入批次认领循环，支持多行脚本）
        if let Some(collect_cmd) = req.collect_command.as_deref().filter(|s| !s.trim().is_empty()) {
            self.state.set_phase(&req.execution_id, "running").await;
            self.report_phase(&req.execution_id, &req.task_id, "running", Some("collect"))
                .await;
            let collect_prepared = match prepare_script_spec(
                req.collect_shell.unwrap_or(req.shell),
                collect_cmd,
                &runtime_dir,
                "collect",
                &workdir,
                TimeoutPolicy {
                    total_timeout_secs: 600,
                    idle_timeout_secs: 0,
                    graceful_cancel_secs: req.graceful_cancel_timeout_seconds.max(1),
                },
                merge_stage_env(&env_map, &req.collect_env),
            )
            .await
            {
                Ok(p) => p,
                Err(err) => {
                    self.run_teardown(req, &workdir, &runtime_dir, &env_map, event_tx.clone())
                        .await;
                    let _ = tokio::fs::remove_dir_all(&runtime_dir).await;
                    return PipelineOutcome::failed("collect", format!("准备 collect 脚本失败: {err}"));
                }
            };

            self.emit_prepared_command("collect", &collect_prepared, &event_tx)
                .await;

            match runner
                .run(&collect_prepared.spec, cancel.clone(), Some(event_tx.clone()))
                .await
            {
                Ok(report) if report.is_success() => {}
                Ok(report) => {
                    drop(collect_prepared);
                    self.run_teardown(req, &workdir, &runtime_dir, &env_map, event_tx.clone())
                        .await;
                    let _ = tokio::fs::remove_dir_all(&runtime_dir).await;
                    return PipelineOutcome {
                        stage: "collect".to_owned(),
                        exit_code: report.exit_code,
                        batches_completed: Some(0),
                        cancelled: report.cancelled,
                        timed_out: report.timed_out || report.idle_timed_out,
                        error_message: Some(format!(
                            "用例收集命令执行失败 (exit_code={:?})",
                            report.exit_code
                        )),
                    };
                }
                Err(err) => {
                    drop(collect_prepared);
                    self.run_teardown(req, &workdir, &runtime_dir, &env_map, event_tx.clone())
                        .await;
                    let _ = tokio::fs::remove_dir_all(&runtime_dir).await;
                    return PipelineOutcome::failed("collect", format!("拉起 collect 命令失败: {err}"));
                }
            }
        }

        // 5. 核心执行阶段：按 dispatch_mode 分流 oneshot / batch_worker（叠加上阶段专属 run_env）
        self.state.set_phase(&req.execution_id, "running").await;
        self.report_phase(&req.execution_id, &req.task_id, "running", Some("run"))
            .await;

        let run_env_map = merge_stage_env(&env_map, &req.run_env);
        let outcome = match req.dispatch_mode {
            DispatchMode::Oneshot => {
                self.run_oneshot(req, &workdir, &runtime_dir, run_env_map, cancel, event_tx.clone())
                    .await
            }
            DispatchMode::BatchWorker => {
                self.run_batch_worker(req, &workdir, &runtime_dir, run_env_map, cancel, event_tx.clone())
                    .await
            }
        };

        // 6. 可选平台任务级 teardown_command（无论运行成功、失败或取消均尝试清理 1 次，使用独立信号避免被主取消跳过）
        self.run_teardown(req, &workdir, &runtime_dir, &env_map, event_tx)
            .await;

        let _ = tokio::fs::remove_dir_all(&runtime_dir).await;
        outcome
    }

    async fn run_teardown(
        &self,
        req: &BridgeExecutionRequest,
        workdir: &Path,
        runtime_dir: &Path,
        base_env: &HashMap<String, String>,
        event_tx: mpsc::Sender<ProcessEvent>,
    ) {
        let Some(teardown_cmd) = req.teardown_command.as_deref().filter(|s| !s.trim().is_empty()) else {
            return;
        };
        self.report_phase(&req.execution_id, &req.task_id, "releasing", Some("teardown"))
            .await;
        let teardown_prepared = match prepare_script_spec(
            req.teardown_shell.unwrap_or(req.shell),
            teardown_cmd,
            runtime_dir,
            "teardown",
            workdir,
            TimeoutPolicy {
                total_timeout_secs: 600,
                idle_timeout_secs: 0,
                graceful_cancel_secs: req.graceful_cancel_timeout_seconds.max(1),
            },
            merge_stage_env(base_env, &req.teardown_env),
        )
        .await
        {
            Ok(p) => p,
            Err(err) => {
                warn!(execution_id = %req.execution_id, %err, "准备平台任务级 teardown 脚本失败");
                return;
            }
        };
        self.emit_prepared_command("teardown", &teardown_prepared, &event_tx)
            .await;

        let runner = ProcessRunner::new();
        let (_td_handle, td_cancel) = CancelHandle::new();
        match runner.run(&teardown_prepared.spec, td_cancel, Some(event_tx)).await {
            Ok(report) if report.is_success() => {
                info!(execution_id = %req.execution_id, "平台任务级 teardown 执行完成");
            }
            Ok(report) => {
                warn!(
                    execution_id = %req.execution_id,
                    exit_code = ?report.exit_code,
                    timed_out = report.timed_out,
                    "平台任务级 teardown 返回非零退出码"
                );
            }
            Err(err) => {
                warn!(execution_id = %req.execution_id, %err, "启动平台任务级 teardown 命令失败");
            }
        }
    }

    async fn run_oneshot(
        &self,
        req: &BridgeExecutionRequest,
        workdir: &Path,
        runtime_dir: &Path,
        mut env_map: HashMap<String, String>,
        cancel: CancelSignal,
        event_tx: mpsc::Sender<ProcessEvent>,
    ) -> PipelineOutcome {
        let shard_kind = resolve_shard_artifact_kind(req);
        let shard_dir = if let Some(ref kind) = shard_kind {
            let dir = runtime_dir.join("shard-oneshot");
            if let Err(err) = tokio::fs::create_dir_all(&dir).await {
                return PipelineOutcome::failed("run", format!("创建产物分片目录失败: {err}"));
            }
            inject_shard_env(&mut env_map, &dir, kind);
            Some(dir)
        } else {
            None
        };

        let run_prepared = match prepare_script_spec(
            req.run_shell.unwrap_or(req.shell),
            &req.run_command,
            runtime_dir,
            "run",
            workdir,
            TimeoutPolicy {
                total_timeout_secs: req.timeout_seconds,
                idle_timeout_secs: 0,
                graceful_cancel_secs: req.graceful_cancel_timeout_seconds.max(1),
            },
            env_map,
        )
        .await
        {
            Ok(p) => p,
            Err(err) => {
                if let Some(ref dir) = shard_dir {
                    let _ = tokio::fs::remove_dir_all(dir).await;
                }
                return PipelineOutcome::failed("run", format!("准备框架执行脚本失败: {err}"));
            }
        };
        self.emit_prepared_command("run", &run_prepared, &event_tx)
            .await;

        let runner = ProcessRunner::new();

        match runner.run(&run_prepared.spec, cancel, Some(event_tx.clone())).await {
            Ok(report) => {
                if let (Some(ref kind), Some(ref dir)) = (&shard_kind, &shard_dir) {
                    if report.cancelled {
                        let _ = tokio::fs::remove_dir_all(dir).await;
                    } else if let Some(item) =
                        package_shard_dir(dir, runtime_dir, kind, None).await
                    {
                        match OpenRunClient::new(
                            req.open_api_base_url.clone(),
                            req.run_token.clone(),
                        ) {
                            Ok(open_client) => {
                                let mut pending = vec![item];
                                let (_h, mut upload_cancel) = CancelHandle::new();
                                drain_pending_shards_before_exit(
                                    &open_client,
                                    &req.task_id,
                                    &mut pending,
                                    &mut upload_cancel,
                                    &event_tx,
                                )
                                .await;
                            }
                            Err(err) => {
                                warn!(task_id = %req.task_id, %err, "初始化分片上传客户端失败");
                                let _ = tokio::fs::remove_file(&item.zip_path).await;
                            }
                        }
                    }
                }
                PipelineOutcome {
                    stage: "run".to_owned(),
                    exit_code: report.exit_code,
                    batches_completed: None,
                    cancelled: report.cancelled,
                    timed_out: report.timed_out || report.idle_timed_out,
                    error_message: if report.is_success() || report.cancelled {
                        None
                    } else if report.timed_out || report.idle_timed_out {
                        Some(format!("框架执行超时 ({}s)", req.timeout_seconds))
                    } else {
                        Some(format!("框架进程异常退出 (exit_code={:?})", report.exit_code))
                    },
                }
            }
            Err(err) => {
                if let Some(ref dir) = shard_dir {
                    let _ = tokio::fs::remove_dir_all(dir).await;
                }
                PipelineOutcome::failed("run", format!("启动框架命令失败: {err}"))
            }
        }
    }

    /// 平台原生 `xrun` 通用认领循环：循环调 `/batches:claim` → 写批次用例文件 → 跑 `run_command` → 自动打包上传产物分片 → 结算/续跑。
    async fn run_batch_worker(
        &self,
        req: &BridgeExecutionRequest,
        workdir: &Path,
        runtime_dir: &Path,
        base_env: HashMap<String, String>,
        mut cancel: CancelSignal,
        event_tx: mpsc::Sender<ProcessEvent>,
    ) -> PipelineOutcome {
        let cfg = req.batch_config.clone().unwrap_or_default();
        let open_client = match OpenRunClient::new(req.open_api_base_url.clone(), req.run_token.clone()) {
            Ok(c) => c,
            Err(err) => return PipelineOutcome::failed("run", format!("初始化 OpenRunClient 失败: {err}")),
        };
        let shard_kind = resolve_shard_artifact_kind(req);
        let mut pending_shards: Vec<PendingShard> = Vec::new();

        let runner = ProcessRunner::new();
        let loop_started = Instant::now();
        let mut collect_wait_started: Option<Instant> = None;
        let mut batches_completed: u32 = 0;

        loop {
            if !pending_shards.is_empty() {
                let revoked = flush_pending_shards(
                    &open_client,
                    &req.task_id,
                    &mut pending_shards,
                    &event_tx,
                )
                .await;
                if revoked {
                    return PipelineOutcome {
                        stage: "run".to_owned(),
                        exit_code: Some(0),
                        batches_completed: Some(batches_completed),
                        cancelled: true,
                        timed_out: false,
                        error_message: None,
                    };
                }
                if !pending_shards.is_empty() {
                    tokio::select! {
                        _ = cancel.cancelled() => {
                            cleanup_pending_shards(&mut pending_shards).await;
                            return PipelineOutcome {
                                stage: "run".to_owned(),
                                exit_code: None,
                                batches_completed: Some(batches_completed),
                                cancelled: true,
                                timed_out: false,
                                error_message: None,
                            };
                        }
                        _ = tokio::time::sleep(Duration::from_secs(2)) => continue,
                    }
                }
            }

            if req.timeout_seconds > 0 && loop_started.elapsed().as_secs() >= req.timeout_seconds {
                drain_pending_shards_before_exit(
                    &open_client,
                    &req.task_id,
                    &mut pending_shards,
                    &mut cancel,
                    &event_tx,
                )
                .await;
                return PipelineOutcome {
                    stage: "run".to_owned(),
                    exit_code: None,
                    batches_completed: Some(batches_completed),
                    cancelled: false,
                    timed_out: true,
                    error_message: Some(format!("批次执行总超时 ({}s)", req.timeout_seconds)),
                };
            }

            let claim_req = BatchClaimRequest {
                max_batch_size: cfg.max_batch_size.max(1),
                lease_seconds: cfg.lease_seconds.max(30),
            };
            let claim_res = tokio::select! {
                _ = cancel.cancelled() => {
                    cleanup_pending_shards(&mut pending_shards).await;
                    return PipelineOutcome {
                        stage: "run".to_owned(),
                        exit_code: None,
                        batches_completed: Some(batches_completed),
                        cancelled: true,
                        timed_out: false,
                        error_message: None,
                    };
                }
                res = open_client.claim_batch(&req.task_id, &claim_req) => res,
            };

            let resp = match claim_res {
                Ok(ClaimCallOutcome::TokenRevoked) => {
                    cleanup_pending_shards(&mut pending_shards).await;
                    info!(task_id = %req.task_id, "run_token 已吊销，优雅结束 batch_worker 循环");
                    return PipelineOutcome {
                        stage: "run".to_owned(),
                        exit_code: Some(0),
                        batches_completed: Some(batches_completed),
                        cancelled: true,
                        timed_out: false,
                        error_message: None,
                    };
                }
                Ok(ClaimCallOutcome::Response(r)) => r,
                Err(err) => {
                    warn!(task_id = %req.task_id, %err, "认领批次请求失败，2 秒后重试");
                    tokio::select! {
                        _ = cancel.cancelled() => {
                            cleanup_pending_shards(&mut pending_shards).await;
                            return PipelineOutcome {
                                stage: "run".to_owned(),
                                exit_code: None,
                                batches_completed: Some(batches_completed),
                                cancelled: true,
                                timed_out: false,
                                error_message: None,
                            };
                        }
                        _ = tokio::time::sleep(Duration::from_secs(2)) => continue,
                    }
                }
            };

            match resp.state.as_str() {
                "collecting" => {
                    let wait_start = collect_wait_started.get_or_insert_with(Instant::now);
                    if wait_start.elapsed().as_secs() >= cfg.max_collect_wait_seconds {
                        drain_pending_shards_before_exit(
                            &open_client,
                            &req.task_id,
                            &mut pending_shards,
                            &mut cancel,
                            &event_tx,
                        )
                        .await;
                        return PipelineOutcome {
                            stage: "collect".to_owned(),
                            exit_code: None,
                            batches_completed: Some(batches_completed),
                            cancelled: false,
                            timed_out: true,
                            error_message: Some(format!(
                                "等待首机用例收集超时 ({}s)",
                                cfg.max_collect_wait_seconds
                            )),
                        };
                    }
                    let wait_ms = resp.retry_after_ms.unwrap_or(1000).clamp(100, 10_000);
                    tokio::select! {
                        _ = cancel.cancelled() => {
                            cleanup_pending_shards(&mut pending_shards).await;
                            return PipelineOutcome {
                                stage: "collect".to_owned(),
                                exit_code: None,
                                batches_completed: Some(batches_completed),
                                cancelled: true,
                                timed_out: false,
                                error_message: None,
                            };
                        }
                        _ = tokio::time::sleep(Duration::from_millis(wait_ms)) => continue,
                    }
                }
                "exhausted" => {
                    drain_pending_shards_before_exit(
                        &open_client,
                        &req.task_id,
                        &mut pending_shards,
                        &mut cancel,
                        &event_tx,
                    )
                    .await;
                    return PipelineOutcome {
                        stage: "run".to_owned(),
                        exit_code: Some(0),
                        batches_completed: Some(batches_completed),
                        cancelled: false,
                        timed_out: false,
                        error_message: None,
                    };
                }
                "claimed" => {
                    collect_wait_started = None;
                    let batch_id = resp
                        .batch_id
                        .clone()
                        .unwrap_or_else(|| Uuid::new_v4().to_string());
                    if resp.cases.is_empty() {
                        continue;
                    }

                    let batch_file = runtime_dir.join(format!("batch-{batch_id}.json"));
                    let batch_cases_file = runtime_dir.join(format!("batch-{batch_id}.txt"));
                    let batch_json = serde_json::to_string_pretty(&resp).unwrap_or_default();
                    let batch_lines: Vec<&str> =
                        resp.cases.iter().map(|c| c.case_key.as_str()).collect();

                    if let Err(err) = tokio::fs::write(&batch_file, batch_json).await {
                        let _ = open_client
                            .release_batch(&req.task_id, &batch_id, "write_batch_json_failed")
                            .await;
                        drain_pending_shards_before_exit(
                            &open_client,
                            &req.task_id,
                            &mut pending_shards,
                            &mut cancel,
                            &event_tx,
                        )
                        .await;
                        return PipelineOutcome::failed_with_batches(
                            "run",
                            batches_completed,
                            format!("写入批次 JSON 文件失败: {err}"),
                        );
                    }
                    if let Err(err) =
                        tokio::fs::write(&batch_cases_file, batch_lines.join("\n")).await
                    {
                        let _ = open_client
                            .release_batch(&req.task_id, &batch_id, "write_batch_txt_failed")
                            .await;
                        drain_pending_shards_before_exit(
                            &open_client,
                            &req.task_id,
                            &mut pending_shards,
                            &mut cancel,
                            &event_tx,
                        )
                        .await;
                        return PipelineOutcome::failed_with_batches(
                            "run",
                            batches_completed,
                            format!("写入批次用例列表文件失败: {err}"),
                        );
                    }

                    let mut batch_env = base_env.clone();
                    batch_env.insert("TESTX_BATCH_ID".to_owned(), batch_id.clone());
                    batch_env.insert(
                        "TESTX_BATCH_FILE".to_owned(),
                        batch_file.to_string_lossy().into_owned(),
                    );
                    batch_env.insert(
                        "TESTX_BATCH_CASES_FILE".to_owned(),
                        batch_cases_file.to_string_lossy().into_owned(),
                    );

                    let batch_shard_dir = if let Some(ref kind) = shard_kind {
                        let dir = runtime_dir.join(format!("shard-{batch_id}"));
                        if let Err(err) = tokio::fs::create_dir_all(&dir).await {
                            let _ = tokio::fs::remove_file(&batch_file).await;
                            let _ = tokio::fs::remove_file(&batch_cases_file).await;
                            let _ = open_client
                                .release_batch(&req.task_id, &batch_id, "create_shard_dir_failed")
                                .await;
                            drain_pending_shards_before_exit(
                                &open_client,
                                &req.task_id,
                                &mut pending_shards,
                                &mut cancel,
                                &event_tx,
                            )
                            .await;
                            return PipelineOutcome::failed_with_batches(
                                "run",
                                batches_completed,
                                format!("创建批次产物目录失败: {err}"),
                            );
                        }
                        inject_shard_env(&mut batch_env, &dir, kind);
                        Some(dir)
                    } else {
                        None
                    };

                    // 批次取消句柄同时受「外部取消」与「服务端看门狗吊销心跳」驱动，二者严格区分处理。
                    let (batch_cancel_handle, batch_cancel_signal) = CancelHandle::new();
                    let parent_cancelled = Arc::new(AtomicBool::new(false));
                    let parent_cancelled_flag = Arc::clone(&parent_cancelled);
                    let mut parent_cancel_clone = cancel.clone();
                    let forward_handle = batch_cancel_handle.clone();
                    let cancel_bridge = tokio::spawn(async move {
                        parent_cancel_clone.cancelled().await;
                        parent_cancelled_flag.store(true, Ordering::SeqCst);
                        forward_handle.cancel();
                    });

                    let watchdog_revoke: Arc<Mutex<Option<(String, String)>>> =
                        Arc::new(Mutex::new(None));
                    let hb_handle = spawn_batch_heartbeat(
                        open_client.clone(),
                        req.task_id.clone(),
                        batch_id.clone(),
                        cfg.clone(),
                        batch_cancel_handle.clone(),
                        Arc::clone(&watchdog_revoke),
                    );

                    let effective_timeout = compute_batch_timeout(
                        cfg.batch_timeout_seconds,
                        req.timeout_seconds,
                        loop_started.elapsed().as_secs(),
                    );

                    let batch_prepared = match prepare_script_spec(
                        req.run_shell.unwrap_or(req.shell),
                        &req.run_command,
                        runtime_dir,
                        "batch",
                        workdir,
                        TimeoutPolicy {
                            total_timeout_secs: effective_timeout,
                            idle_timeout_secs: 0,
                            graceful_cancel_secs: req.graceful_cancel_timeout_seconds.max(1),
                        },
                        batch_env,
                    )
                    .await
                    {
                        Ok(p) => p,
                        Err(err) => {
                            hb_handle.abort();
                            cancel_bridge.abort();
                            let _ = tokio::fs::remove_file(&batch_file).await;
                            let _ = tokio::fs::remove_file(&batch_cases_file).await;
                            if let Some(ref dir) = batch_shard_dir {
                                let _ = tokio::fs::remove_dir_all(dir).await;
                            }
                            let _ = open_client
                                .release_batch(&req.task_id, &batch_id, "prepare_script_failed")
                                .await;
                            drain_pending_shards_before_exit(
                                &open_client,
                                &req.task_id,
                                &mut pending_shards,
                                &mut cancel,
                                &event_tx,
                            )
                            .await;
                            return PipelineOutcome::failed_with_batches(
                                "run",
                                batches_completed,
                                format!("准备批次 {batch_id} 脚本失败: {err}"),
                            );
                        }
                    };

                    let batch_label = format!("batch:{batch_id}");
                    self.emit_prepared_command(&batch_label, &batch_prepared, &event_tx)
                        .await;

                    let report_res = runner
                        .run(&batch_prepared.spec, batch_cancel_signal, Some(event_tx.clone()))
                        .await;
                    drop(batch_prepared);

                    hb_handle.abort();
                    cancel_bridge.abort();
                    let _ = tokio::fs::remove_file(&batch_file).await;
                    let _ = tokio::fs::remove_file(&batch_cases_file).await;

                    let was_parent_cancelled = parent_cancelled.load(Ordering::SeqCst);
                    let revoked_info = watchdog_revoke.lock().await.clone();

                    match report_res {
                        Ok(report) => {
                            if was_parent_cancelled {
                                if let Some(ref dir) = batch_shard_dir {
                                    let _ = tokio::fs::remove_dir_all(dir).await;
                                }
                                cleanup_pending_shards(&mut pending_shards).await;
                                let _ = open_client
                                    .release_batch(&req.task_id, &batch_id, "cancelled")
                                    .await;
                                return PipelineOutcome {
                                    stage: "run".to_owned(),
                                    exit_code: report.exit_code,
                                    batches_completed: Some(batches_completed),
                                    cancelled: true,
                                    timed_out: false,
                                    error_message: None,
                                };
                            }

                            if let Some((reason, message)) = revoked_info {
                                if reason == "task_terminal" {
                                    if let Some(ref dir) = batch_shard_dir {
                                        let _ = tokio::fs::remove_dir_all(dir).await;
                                    }
                                    cleanup_pending_shards(&mut pending_shards).await;
                                    return PipelineOutcome {
                                        stage: "run".to_owned(),
                                        exit_code: Some(0),
                                        batches_completed: Some(batches_completed),
                                        cancelled: false,
                                        timed_out: false,
                                        error_message: None,
                                    };
                                }
                                // 即使被看门狗强杀，也先打包上传本批已落盘的产物分片，避免前置已完成用例丢失
                                if let (Some(ref kind), Some(ref dir)) =
                                    (&shard_kind, &batch_shard_dir)
                                {
                                    if let Some(item) = package_shard_dir(
                                        dir,
                                        runtime_dir,
                                        kind,
                                        Some(&batch_id),
                                    )
                                    .await
                                    {
                                        pending_shards.push(item);
                                        let _ = flush_pending_shards(
                                            &open_client,
                                            &req.task_id,
                                            &mut pending_shards,
                                            &event_tx,
                                        )
                                        .await;
                                    }
                                }
                                warn!(
                                    task_id = %req.task_id,
                                    batch_id = %batch_id,
                                    %reason,
                                    %message,
                                    "批次被服务端看门狗强杀，调用 /settle 精准定责并继续认领剩余用例"
                                );
                                let _ = open_client
                                    .settle_batch(
                                        &req.task_id,
                                        &batch_id,
                                        &BatchSettleRequest {
                                            exit_code: report.exit_code,
                                            error_type: Some(reason),
                                            error_message: Some(message),
                                            killed_by_watchdog: true,
                                            timed_out: true,
                                        },
                                    )
                                    .await;
                                batches_completed += 1;
                                continue;
                            }

                            // 正常退出、os._exit 崩溃或单批超时：统一先打包上传产物分片，再调用 /settle
                            if let (Some(ref kind), Some(ref dir)) =
                                (&shard_kind, &batch_shard_dir)
                            {
                                if let Some(item) =
                                    package_shard_dir(dir, runtime_dir, kind, Some(&batch_id))
                                        .await
                                {
                                    pending_shards.push(item);
                                    let _ = flush_pending_shards(
                                        &open_client,
                                        &req.task_id,
                                        &mut pending_shards,
                                        &event_tx,
                                    )
                                    .await;
                                }
                            }

                            if report.timed_out || report.idle_timed_out {
                                let _ = open_client
                                    .settle_batch(
                                        &req.task_id,
                                        &batch_id,
                                        &BatchSettleRequest {
                                            exit_code: report.exit_code,
                                            error_type: Some("batch_timeout".to_owned()),
                                            error_message: Some(format!("批次 {batch_id} 执行超时")),
                                            killed_by_watchdog: false,
                                            timed_out: true,
                                        },
                                    )
                                    .await;
                                batches_completed += 1;
                                if cfg.continue_on_batch_failure {
                                    continue;
                                }
                                drain_pending_shards_before_exit(
                                    &open_client,
                                    &req.task_id,
                                    &mut pending_shards,
                                    &mut cancel,
                                    &event_tx,
                                )
                                .await;
                                return PipelineOutcome {
                                    stage: "run".to_owned(),
                                    exit_code: report.exit_code,
                                    batches_completed: Some(batches_completed),
                                    cancelled: false,
                                    timed_out: true,
                                    error_message: Some(format!("批次 {batch_id} 执行超时")),
                                };
                            }

                            // 每次批次正常或崩溃退出后统一调用 /settle：
                            // - 全部用例已终态：仅清理租约、零误判；
                            // - 中途 os._exit/segfault 崩溃：精准定责 running 用例为 error，释放未开始 pending 用例回队列续跑！
                            let err_msg = if report.is_success() {
                                None
                            } else {
                                Some(format!("批次进程异常退出 (exit_code={:?})", report.exit_code))
                            };
                            if let Err(err) = open_client
                                .settle_batch(
                                    &req.task_id,
                                    &batch_id,
                                    &BatchSettleRequest {
                                        exit_code: report.exit_code,
                                        error_type: Some("worker_process_failed".to_owned()),
                                        error_message: err_msg,
                                        killed_by_watchdog: false,
                                        timed_out: false,
                                    },
                                )
                                .await
                            {
                                warn!(task_id = %req.task_id, batch_id = %batch_id, %err, "调用批次 /settle 失败");
                            }

                            batches_completed += 1;

                            let hit_fatal = report
                                .exit_code
                                .map(|c| cfg.fatal_exit_codes.contains(&c))
                                .unwrap_or(false);
                            if hit_fatal || (!cfg.continue_on_batch_failure && !report.is_success()) {
                                drain_pending_shards_before_exit(
                                    &open_client,
                                    &req.task_id,
                                    &mut pending_shards,
                                    &mut cancel,
                                    &event_tx,
                                )
                                .await;
                                return PipelineOutcome {
                                    stage: "run".to_owned(),
                                    exit_code: report.exit_code,
                                    batches_completed: Some(batches_completed),
                                    cancelled: false,
                                    timed_out: false,
                                    error_message: Some(format!(
                                        "批次 {batch_id} 返回中止退出码 {:?}",
                                        report.exit_code
                                    )),
                                };
                            }
                        }
                        Err(err) => {
                            if let Some(ref dir) = batch_shard_dir {
                                let _ = tokio::fs::remove_dir_all(dir).await;
                            }
                            let _ = open_client
                                .release_batch(&req.task_id, &batch_id, "spawn_failed")
                                .await;
                            drain_pending_shards_before_exit(
                                &open_client,
                                &req.task_id,
                                &mut pending_shards,
                                &mut cancel,
                                &event_tx,
                            )
                            .await;
                            return PipelineOutcome::failed_with_batches(
                                "run",
                                batches_completed,
                                format!("启动批次 {batch_id} 命令失败: {err}"),
                            );
                        }
                    }
                }
                other => {
                    drain_pending_shards_before_exit(
                        &open_client,
                        &req.task_id,
                        &mut pending_shards,
                        &mut cancel,
                        &event_tx,
                    )
                    .await;
                    return PipelineOutcome::failed_with_batches(
                        "run",
                        batches_completed,
                        format!("平台返回未知认领状态: {other}"),
                    );
                }
            }
        }
    }

    fn build_injected_env(
        &self,
        req: &BridgeExecutionRequest,
        project_dir: &Path,
        spec_file: &Path,
        retry_file: Option<&Path>,
        synced_commit: Option<&str>,
    ) -> HashMap<String, String> {
        let mut env = req.env.clone();
        let advertise_host = detect_advertise_host(
            self.config.advertise_host.as_deref(),
            &self.config.platform_url,
        );

        // 标准环境变量契约（严禁在日志中输出 TESTX_RUN_TOKEN）
        env.insert("TESTX_API_URL".to_owned(), req.open_api_base_url.clone());
        env.insert("TESTX_RUN_TOKEN".to_owned(), req.run_token.clone());
        env.insert("TESTX_TASK_ID".to_owned(), req.task_id.clone());
        env.insert("TESTX_ALLOCATION_ID".to_owned(), req.execution_id.clone());
        env.insert(
            "TESTX_MACHINE_CODE".to_owned(),
            self.config.machine_code.clone(),
        );
        env.insert("TESTX_ROLE".to_owned(), req.role.clone());
        env.insert("TESTX_ADVERTISE_HOST".to_owned(), advertise_host);
        env.insert(
            "TESTX_WORKSPACE_DIR".to_owned(),
            project_dir.to_string_lossy().into_owned(),
        );
        env.insert(
            "TESTX_EXECUTION_SPEC_FILE".to_owned(),
            spec_file.to_string_lossy().into_owned(),
        );
        env.insert(
            "TESTX_SPEC_FILE".to_owned(),
            spec_file.to_string_lossy().into_owned(),
        );
        if let Some(rf) = retry_file {
            env.insert(
                "TESTX_RETRY_TARGETS_FILE".to_owned(),
                rf.to_string_lossy().into_owned(),
            );
        }
        if let Some(sha) = synced_commit.map(str::trim).filter(|s| !s.is_empty()) {
            env.insert("TESTX_GIT_COMMIT".to_owned(), sha.to_owned());
        }
        if let Some(pip_url) = &self.config.pip_index_url {
            env.insert("PZAGENT_PIP_INDEX_URL".to_owned(), pip_url.clone());
        }
        env
    }

    async fn emit_prepared_command(
        &self,
        label: &str,
        prepared: &PreparedScript,
        event_tx: &mpsc::Sender<ProcessEvent>,
    ) {
        let banner = prepared.format_banner(label);
        info!("{}", banner.trim_end());
        let _ = event_tx
            .send(ProcessEvent::Output {
                stream: StreamKind::Stdout,
                data: banner,
                timestamp: Utc::now(),
            })
            .await;
    }

    async fn report_phase(
        &self,
        execution_id: &str,
        task_id: &str,
        phase: &str,
        stage: Option<&str>,
    ) {
        self.report_phase_with_commit(execution_id, task_id, phase, stage, None)
            .await;
    }

    async fn report_phase_with_commit(
        &self,
        execution_id: &str,
        task_id: &str,
        phase: &str,
        stage: Option<&str>,
        git_commit: Option<&str>,
    ) {
        let req = ExecutionLifecycleRequest {
            task_id: task_id.to_owned(),
            machine_code: self.config.machine_code.clone(),
            agent_instance_id: self.state.agent_instance_id.clone(),
            phase: phase.to_owned(),
            stage: stage.map(ToOwned::to_owned),
            exit_code: None,
            batches_completed: None,
            cancelled: false,
            timed_out: false,
            error_message: None,
            git_commit: git_commit.map(ToOwned::to_owned),
            timestamp: Utc::now(),
        };
        if let Err(err) = self.platform.report_lifecycle(execution_id, &req).await {
            warn!(execution_id, phase, %err, "上报中间阶段生命周期失败");
        }
    }

    fn spawn_log_pump(
        &self,
        task_id: String,
        execution_id: String,
        session_id: String,
        seq: Arc<AtomicI64>,
        mut rx: mpsc::Receiver<ProcessEvent>,
    ) -> tokio::task::JoinHandle<()> {
        let spool = Arc::clone(&self.log_spool);
        let executor = self.clone();
        tokio::spawn(async move {
            let mut buffered = 0usize;
            let mut flush_tick = tokio::time::interval(Duration::from_secs(1));
            flush_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    maybe_event = rx.recv() => {
                        let Some(event) = maybe_event else {
                            break;
                        };
                        if let ProcessEvent::Output {
                            stream,
                            data,
                            timestamp,
                        } = event
                        {
                            let s = match stream {
                                StreamKind::Stdout => "stdout",
                                StreamKind::Stderr => "stderr",
                            };
                            let next_seq = seq.fetch_add(1, Ordering::SeqCst) + 1;
                            let spool_ref = Arc::clone(&spool);
                            let tid = task_id.clone();
                            let eid = execution_id.clone();
                            let sid = session_id.clone();
                            let append_res = tokio::task::spawn_blocking(move || {
                                spool_ref.append(&tid, &eid, &sid, next_seq, s, &data, timestamp)
                            })
                            .await;
                            match append_res {
                                Ok(Ok(())) => {
                                    buffered += 1;
                                    if buffered >= 20 {
                                        executor.flush_logs_once(&task_id, &execution_id, &session_id).await;
                                        buffered = 0;
                                    }
                                }
                                Ok(Err(err)) => {
                                    warn!(%err, "写入本地 SQLite 日志缓冲失败");
                                }
                                Err(err) => {
                                    warn!(%err, "本地 SQLite 日志写入阻塞任务异常");
                                }
                            }
                        }
                    }
                    _ = flush_tick.tick(), if buffered > 0 => {
                        executor.flush_logs_once(&task_id, &execution_id, &session_id).await;
                        buffered = 0;
                    }
                }
            }
        })
    }

    async fn flush_logs_once(&self, task_id: &str, execution_id: &str, session_id: &str) {
        let spool_read = Arc::clone(&self.log_spool);
        let sid_read = session_id.to_owned();
        let items = match tokio::task::spawn_blocking(move || spool_read.read_batch(&sid_read, 200))
            .await
        {
            Ok(Ok(items)) if !items.is_empty() => items,
            _ => return,
        };
        let batch = LogBatchRequest {
            task_id: task_id.to_owned(),
            execution_id: execution_id.to_owned(),
            machine_code: self.config.machine_code.clone(),
            session_id: session_id.to_owned(),
            items,
        };
        match self.platform.upload_log_batch(&batch).await {
            Ok(ack) => {
                let spool_ack = Arc::clone(&self.log_spool);
                let sid_ack = session_id.to_owned();
                let ack_seq = ack.ack_sequence;
                match tokio::task::spawn_blocking(move || spool_ack.ack_through(&sid_ack, ack_seq))
                    .await
                {
                    Ok(Ok(())) => {}
                    Ok(Err(err)) => warn!(%err, "清理已确认 SQLite 日志失败"),
                    Err(err) => warn!(%err, "清理已确认 SQLite 日志阻塞任务异常"),
                }
            }
            Err(err) => {
                warn!(%err, "批量上传执行日志失败，已保留在本地 WAL 等待补传");
            }
        }
    }
}

const MAX_PENDING_SHARD_RETRIES: u32 = 5;

struct PendingShard {
    kind: String,
    shard_name: String,
    batch_id: Option<String>,
    zip_path: PathBuf,
    file_count: usize,
    attempts: u32,
}

fn resolve_shard_artifact_kind(req: &BridgeExecutionRequest) -> Option<String> {
    if req.role.eq_ignore_ascii_case("aggregator") || req.role.eq_ignore_ascii_case("collector") {
        return None;
    }
    req.shard_artifact_kind
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn inject_shard_env(env: &mut HashMap<String, String>, shard_dir: &Path, kind: &str) {
    let dir_str = shard_dir.to_string_lossy().into_owned();
    #[cfg(windows)]
    {
        env.retain(|k, _| {
            !k.eq_ignore_ascii_case("TESTX_SHARD_DIR")
                && !k.eq_ignore_ascii_case("TESTX_SHARD_KIND")
                && !k.eq_ignore_ascii_case("TESTX_AGENT_MANAGED_SHARDS")
        });
    }
    env.insert("TESTX_SHARD_DIR".to_owned(), dir_str);
    env.insert("TESTX_SHARD_KIND".to_owned(), kind.to_owned());
    env.insert("TESTX_AGENT_MANAGED_SHARDS".to_owned(), "1".to_owned());
}

fn sanitize_shard_segment(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "shard".to_owned()
    } else {
        cleaned
    }
}

async fn package_shard_dir(
    shard_dir: &Path,
    runtime_dir: &Path,
    kind: &str,
    batch_id: Option<&str>,
) -> Option<PendingShard> {
    let dir_owned = shard_dir.to_path_buf();
    let zip_path = runtime_dir.join(format!("shard-upload-{}.zip", Uuid::new_v4().simple()));
    let zip_path_clone = zip_path.clone();

    let res = tokio::task::spawn_blocking(move || zip_shard_directory(&dir_owned, &zip_path_clone))
        .await;
    let _ = tokio::fs::remove_dir_all(shard_dir).await;

    match res {
        Ok(Ok(0)) => {
            let _ = tokio::fs::remove_file(&zip_path).await;
            None
        }
        Ok(Ok(file_count)) => {
            let prefix = batch_id
                .filter(|s| !s.trim().is_empty())
                .map(sanitize_shard_segment)
                .unwrap_or_else(|| "standalone".to_owned());
            let kind_seg = sanitize_shard_segment(kind);
            Some(PendingShard {
                kind: kind.to_owned(),
                shard_name: format!("{prefix}-{kind_seg}.zip"),
                batch_id: batch_id.map(ToOwned::to_owned),
                zip_path,
                file_count,
                attempts: 0,
            })
        }
        Ok(Err(err)) => {
            warn!(shard_dir = %shard_dir.display(), %err, "打包产物分片目录失败");
            let _ = tokio::fs::remove_file(&zip_path).await;
            None
        }
        Err(err) => {
            warn!(shard_dir = %shard_dir.display(), %err, "打包产物分片后台任务异常");
            let _ = tokio::fs::remove_file(&zip_path).await;
            None
        }
    }
}

fn zip_shard_directory(src_dir: &Path, zip_path: &Path) -> Result<usize, String> {
    if !src_dir.is_dir() {
        return Ok(0);
    }
    let mut files = Vec::new();
    collect_files_recursive(src_dir, &mut files)?;
    if files.is_empty() {
        return Ok(0);
    }
    files.sort();

    let out = std::fs::File::create(zip_path).map_err(|e| format!("创建分片压缩包失败: {e}"))?;
    let mut zw = ZipWriter::new(out);
    let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
    let mut count = 0usize;

    for file_path in files {
        let rel = file_path
            .strip_prefix(src_dir)
            .map_err(|e| format!("计算分片文件相对路径失败: {e}"))?;
        let arcname = path_to_forward_slash(rel);
        if arcname.is_empty() {
            continue;
        }
        zw.start_file(&arcname, opts)
            .map_err(|e| format!("写入分片压缩条目 {arcname} 失败: {e}"))?;
        let mut src = std::fs::File::open(&file_path)
            .map_err(|e| format!("打开分片文件 {arcname} 失败: {e}"))?;
        std::io::copy(&mut src, &mut zw)
            .map_err(|e| format!("压缩分片文件 {arcname} 失败: {e}"))?;
        count += 1;
    }

    let mut inner = zw.finish().map_err(|e| format!("完成分片压缩包失败: {e}"))?;
    inner.flush().map_err(|e| format!("刷新分片压缩包失败: {e}"))?;
    Ok(count)
}

fn collect_files_recursive(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = std::fs::read_dir(dir).map_err(|e| format!("读取产物目录失败: {e}"))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("遍历产物目录项失败: {e}"))?;
        let path = entry.path();
        if path.is_dir() {
            collect_files_recursive(&path, out)?;
        } else if path.is_file() {
            out.push(path);
        }
    }
    Ok(())
}

fn path_to_forward_slash(p: &Path) -> String {
    p.components()
        .filter_map(|c| match c {
            Component::Normal(os) => Some(os.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

async fn flush_pending_shards(
    open_client: &OpenRunClient,
    task_id: &str,
    pending: &mut Vec<PendingShard>,
    event_tx: &mpsc::Sender<ProcessEvent>,
) -> bool {
    if pending.is_empty() {
        return false;
    }
    let items = std::mem::take(pending);
    let mut remaining = Vec::new();
    let mut token_revoked = false;

    for mut item in items {
        if token_revoked {
            let _ = tokio::fs::remove_file(&item.zip_path).await;
            continue;
        }
        let zip_bytes = match tokio::fs::read(&item.zip_path).await {
            Ok(b) if !b.is_empty() => b,
            Ok(_) => {
                let _ = tokio::fs::remove_file(&item.zip_path).await;
                continue;
            }
            Err(err) => {
                warn!(task_id, shard = %item.shard_name, %err, "读取待补交分片压缩包失败，跳过");
                continue;
            }
        };
        let size_bytes = zip_bytes.len();
        match open_client
            .upload_shard(
                task_id,
                &item.kind,
                &item.shard_name,
                item.batch_id.as_deref(),
                zip_bytes,
            )
            .await
        {
            Ok(ShardUploadOutcome::Uploaded) => {
                let _ = tokio::fs::remove_file(&item.zip_path).await;
                info!(
                    task_id,
                    shard = %item.shard_name,
                    kind = %item.kind,
                    files = item.file_count,
                    bytes = size_bytes,
                    "已自动上传产物分片"
                );
                let _ = event_tx
                    .send(ProcessEvent::Output {
                        stream: StreamKind::Stdout,
                        data: format!(
                            "[pzagent] 已上传产物分片 {} ({} 个文件, {} bytes)\n",
                            item.shard_name, item.file_count, size_bytes
                        ),
                        timestamp: Utc::now(),
                    })
                    .await;
            }
            Ok(ShardUploadOutcome::TokenRevoked) => {
                let _ = tokio::fs::remove_file(&item.zip_path).await;
                warn!(task_id, shard = %item.shard_name, "run_token 已吊销，放弃后续分片补交");
                token_revoked = true;
            }
            Err(err) => {
                item.attempts += 1;
                if item.attempts >= MAX_PENDING_SHARD_RETRIES {
                    let _ = tokio::fs::remove_file(&item.zip_path).await;
                    warn!(
                        task_id,
                        shard = %item.shard_name,
                        attempts = item.attempts,
                        %err,
                        "产物分片连续补交失败达到上限，放弃补交以避免永久阻塞"
                    );
                    let _ = event_tx
                        .send(ProcessEvent::Output {
                            stream: StreamKind::Stderr,
                            data: format!(
                                "[pzagent] 警告: 产物分片 {} 连续上传失败 {} 次，已放弃: {}\n",
                                item.shard_name, item.attempts, err
                            ),
                            timestamp: Utc::now(),
                        })
                        .await;
                } else {
                    warn!(
                        task_id,
                        shard = %item.shard_name,
                        attempts = item.attempts,
                        %err,
                        "产物分片上传失败，已加入补交队列等待重试"
                    );
                    remaining.push(item);
                }
            }
        }
    }

    *pending = remaining;
    token_revoked
}

async fn drain_pending_shards_before_exit(
    open_client: &OpenRunClient,
    task_id: &str,
    pending: &mut Vec<PendingShard>,
    cancel: &mut CancelSignal,
    event_tx: &mpsc::Sender<ProcessEvent>,
) {
    while !pending.is_empty() {
        let revoked = flush_pending_shards(open_client, task_id, pending, event_tx).await;
        if revoked || pending.is_empty() {
            break;
        }
        tokio::select! {
            _ = cancel.cancelled() => {
                cleanup_pending_shards(pending).await;
                break;
            }
            _ = tokio::time::sleep(Duration::from_secs(2)) => {}
        }
    }
}

async fn cleanup_pending_shards(pending: &mut Vec<PendingShard>) {
    for item in pending.drain(..) {
        let _ = tokio::fs::remove_file(&item.zip_path).await;
    }
}

/// 合并基础环境变量与阶段专属环境变量：
/// 进程启动时默认继承测试机全部系统环境变量（`clear_env = false`），仅当键重名时按
/// 「系统环境变量 < 框架全局 env < 阶段专属 env」逐级覆盖（Windows 下按大小写不敏感去重）。
fn merge_stage_env(
    base: &HashMap<String, String>,
    stage_env: &HashMap<String, String>,
) -> HashMap<String, String> {
    let mut merged = base.clone();
    for (k, v) in stage_env {
        #[cfg(windows)]
        {
            merged.retain(|existing, _| !existing.eq_ignore_ascii_case(k));
        }
        merged.insert(k.clone(), v.clone());
    }
    merged
}

fn spawn_batch_heartbeat(
    client: OpenRunClient,
    task_id: String,
    batch_id: String,
    cfg: BatchWorkerConfig,
    cancel_handle: CancelHandle,
    revoke_slot: Arc<Mutex<Option<(String, String)>>>,
) -> tokio::task::JoinHandle<()> {
    let interval_secs = cfg.heartbeat_interval_seconds.max(1);
    let hb_req = BatchHeartbeatRequest {
        extend_seconds: cfg.lease_seconds.max(10),
        active_case_stall_seconds: cfg.active_case_stall_seconds,
        between_cases_stall_seconds: cfg.between_cases_stall_seconds,
        batch_hard_limit_seconds: cfg.batch_timeout_seconds,
    };
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
        ticker.tick().await; // 跳过 t=0 立即触发
        loop {
            ticker.tick().await;
            match client.heartbeat_batch(&task_id, &batch_id, &hb_req).await {
                Ok(resp) if resp.revoked => {
                    let reason = resp
                        .revoke_reason
                        .unwrap_or_else(|| "worker_watchdog_timeout".to_owned());
                    let msg = resp
                        .revoke_message
                        .unwrap_or_else(|| format!("批次 {batch_id} 被服务端看门狗终止 ({reason})"));
                    warn!(task_id, batch_id, %reason, %msg, "批次租约已被平台吊销，立即中止当前批次");
                    *revoke_slot.lock().await = Some((reason, msg));
                    cancel_handle.cancel();
                    break;
                }
                Ok(_) => {}
                Err(err) => {
                    warn!(task_id, batch_id, %err, "批次租约续期失败，稍后重试");
                }
            }
        }
    })
}

fn compute_batch_timeout(batch_limit: u64, total_limit: u64, elapsed: u64) -> u64 {
    let remaining_total = if total_limit > 0 {
        total_limit.saturating_sub(elapsed).max(1)
    } else {
        0
    };
    match (batch_limit > 0, remaining_total > 0) {
        (true, true) => batch_limit.min(remaining_total),
        (true, false) => batch_limit,
        (false, true) => remaining_total,
        (false, false) => 0,
    }
}

struct PipelineOutcome {
    stage: String,
    exit_code: Option<i32>,
    batches_completed: Option<u32>,
    cancelled: bool,
    timed_out: bool,
    error_message: Option<String>,
}

impl PipelineOutcome {
    fn failed(stage: &str, message: String) -> Self {
        Self {
            stage: stage.to_owned(),
            exit_code: None,
            batches_completed: None,
            cancelled: false,
            timed_out: false,
            error_message: Some(message),
        }
    }

    fn failed_with_batches(stage: &str, batches: u32, message: String) -> Self {
        Self {
            stage: stage.to_owned(),
            exit_code: None,
            batches_completed: Some(batches),
            cancelled: false,
            timed_out: false,
            error_message: Some(message),
        }
    }
}

fn sanitize_project_dir(name: &str) -> String {
    let cleaned: String = name
        .trim()
        .chars()
        .map(|c| {
            if c.is_control()
                || matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*')
            {
                '_'
            } else {
                c
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches(|c| c == '.' || c == ' ');
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        "default-project".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn resolve_workdir(project_dir: &Path, workdir: &str) -> PathBuf {
    let trimmed = workdir.trim();
    if trimmed.is_empty() || trimmed == "." {
        return project_dir.to_path_buf();
    }
    let candidate = PathBuf::from(trimmed);
    if candidate.is_absolute() {
        candidate
    } else {
        project_dir.join(candidate)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use axum::extract::State as AxumState;
    use axum::routing::post;
    use axum::{Json, Router};
    use pzproc_core::ShellKind;
    use tokio::sync::Mutex;

    use super::*;
    use crate::protocol::{
        BatchClaimResponse, ClaimedCaseItem, ExecutionSpecPayload, FrameworkCapabilities,
        LogBatchAckResponse, SimpleAckResponse, SpecProjectInfo,
    };

    struct MockPlatform {
        claim_calls: AtomicUsize,
        exited_lifecycle: Mutex<Option<ExecutionLifecycleRequest>>,
        uploaded_logs: Mutex<Vec<String>>,
    }

    #[tokio::test]
    async fn batch_worker_handles_collecting_and_continues_after_non_zero_batch() {
        let mock = Arc::new(MockPlatform {
            claim_calls: AtomicUsize::new(0),
            exited_lifecycle: Mutex::new(None),
            uploaded_logs: Mutex::new(Vec::new()),
        });

        let app = Router::new()
            .route(
                "/api/v1/open/runs/{task_id}/batches:claim",
                post(|AxumState(m): AxumState<Arc<MockPlatform>>| async move {
                    let n = m.claim_calls.fetch_add(1, Ordering::SeqCst);
                    let resp = match n {
                        0 => BatchClaimResponse {
                            task_id: "t-1".into(),
                            state: "collecting".into(),
                            batch_id: None,
                            lease_expires_at: None,
                            cases: vec![],
                            remaining_pending: 0,
                            retry_after_ms: Some(100),
                        },
                        1 => BatchClaimResponse {
                            task_id: "t-1".into(),
                            state: "claimed".into(),
                            batch_id: Some("b-1".into()),
                            lease_expires_at: None,
                            cases: vec![ClaimedCaseItem {
                                case_id: "c1".into(),
                                case_key: "tests/test_demo.py::test_fail".into(),
                                display_name: None,
                                attempt: 1,
                            }],
                            remaining_pending: 1,
                            retry_after_ms: None,
                        },
                        2 => BatchClaimResponse {
                            task_id: "t-1".into(),
                            state: "claimed".into(),
                            batch_id: Some("b-2".into()),
                            lease_expires_at: None,
                            cases: vec![ClaimedCaseItem {
                                case_id: "c2".into(),
                                case_key: "tests/test_demo.py::test_pass".into(),
                                display_name: None,
                                attempt: 1,
                            }],
                            remaining_pending: 0,
                            retry_after_ms: None,
                        },
                        _ => BatchClaimResponse {
                            task_id: "t-1".into(),
                            state: "exhausted".into(),
                            batch_id: None,
                            lease_expires_at: None,
                            cases: vec![],
                            remaining_pending: 0,
                            retry_after_ms: None,
                        },
                    };
                    Json(resp)
                }),
            )
            .route(
                "/api/v1/open/runs/{task_id}/batches/{batch_id}/settle",
                post(|| async move {
                    Json(crate::protocol::BatchSettleResponse {
                        batch_id: "b".into(),
                        errored_cases: 0,
                        requeued_cases: 0,
                        completed_cases: 1,
                    })
                }),
            )
            .route(
                "/api/v1/agent/executions/{exec_id}/lifecycle",
                post(
                    |AxumState(m): AxumState<Arc<MockPlatform>>,
                     Json(body): Json<ExecutionLifecycleRequest>| async move {
                        if body.phase == "exited" {
                            *m.exited_lifecycle.lock().await = Some(body);
                        }
                        Json(SimpleAckResponse {
                            ok: true,
                            message: None,
                        })
                    },
                ),
            )
            .route(
                "/api/v1/agent/logs/batch",
                post(
                    |AxumState(m): AxumState<Arc<MockPlatform>>,
                     Json(body): Json<LogBatchRequest>| async move {
                        let mut logs = m.uploaded_logs.lock().await;
                        for item in &body.items {
                            logs.push(item.content.clone());
                        }
                        let max_seq = body.items.last().map(|i| i.sequence).unwrap_or(0);
                        Json(LogBatchAckResponse {
                            ack_sequence: max_seq,
                        })
                    },
                ),
            )
            .with_state(Arc::clone(&mock));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let tmp = std::env::temp_dir().join(format!("pzagent-bw-test-{}", Uuid::new_v4()));
        let cfg = Arc::new(AgentConfig {
            platform_url: format!("http://{addr}"),
            machine_code: "m-test".into(),
            bind_host: "127.0.0.1".into(),
            api_port: 19700,
            advertise_host: Some("127.0.0.1".into()),
            workspace_dir: tmp.join("ws"),
            data_dir: tmp.join("data"),
            heartbeat_interval_secs: 10,
            pip_index_url: None,
            allow_full_disk_files: false,
            rfb_enabled: false,
            rfb_max_fps: 12,
            rfb_jpeg_quality: 75,
            rfb_upstream_tcp: None,
            console_token: None,
        });
        let state = Arc::new(AgentState::new("inst-test".into()));
        let platform = PlatformClient::new(cfg.platform_url.clone()).unwrap();
        let spool = Arc::new(LogSpool::open(&cfg.data_dir.join("logs.sqlite3")).unwrap());
        let executor = BridgeExecutor::new(cfg, Arc::clone(&state), platform, spool);

        // 模拟第 1 批返回退出码 1（用例失败），但 continue_on_batch_failure=true 应继续领第 2 批并最终完成 2 批。
        let run_cmd = if cfg!(windows) {
            "if \"%TESTX_BATCH_ID%\"==\"b-1\" (exit /b 1) else (type \"%TESTX_BATCH_CASES_FILE%\")"
        } else {
            "if [ \"$TESTX_BATCH_ID\" = \"b-1\" ]; then exit 1; else cat \"$TESTX_BATCH_CASES_FILE\"; fi"
        };

        let teardown_marker = tmp.join("teardown_env.txt");
        // 同时验证：继承系统 PATH（或 HOME/USERPROFILE）且重名键 STAGE_TAG 被阶段 env 覆盖
        let sys_probe = if cfg!(windows) { "%SYSTEMROOT%" } else { "$PATH" };
        let teardown_cmd = if cfg!(windows) {
            format!("echo %STAGE_TAG%^|{}> \"{}\"", sys_probe, teardown_marker.display())
        } else {
            format!("echo \"$STAGE_TAG|{}\" > \"{}\"", sys_probe, teardown_marker.display())
        };
        let mut global_env = HashMap::new();
        global_env.insert("STAGE_TAG".to_owned(), "global-should-be-overridden".to_owned());
        let mut teardown_env = HashMap::new();
        teardown_env.insert("STAGE_TAG".to_owned(), "teardown-ok".to_owned());

        let req = BridgeExecutionRequest {
            execution_id: "exec-bw-1".into(),
            task_id: "t-1".into(),
            role: "worker".into(),
            dispatch_mode: DispatchMode::BatchWorker,
            project: "demo".into(),
            repository: None,
            branch: None,
            git_commit: None,
            workdir: ".".into(),
            shell: ShellKind::Auto,
            setup_shell: None,
            collect_shell: None,
            run_shell: None,
            teardown_shell: None,
            setup_command: None,
            collect_command: None,
            run_command: run_cmd.into(),
            teardown_command: Some(teardown_cmd),
            shard_artifact_kind: None,
            batch_config: Some(BatchWorkerConfig {
                max_batch_size: 1,
                lease_seconds: 60,
                heartbeat_interval_seconds: 30,
                active_case_stall_seconds: 0,
                between_cases_stall_seconds: 180,
                batch_timeout_seconds: 30,
                continue_on_batch_failure: true,
                fatal_exit_codes: vec![3, 4],
                max_collect_wait_seconds: 10,
            }),
            timeout_seconds: 60,
            graceful_cancel_timeout_seconds: 2,
            open_api_base_url: format!("http://{addr}/api/v1/open"),
            run_token: "txr_test_token_1234567890".into(),
            env: global_env,
            setup_env: HashMap::new(),
            collect_env: HashMap::new(),
            run_env: HashMap::new(),
            teardown_env,
            spec: ExecutionSpecPayload {
                protocol_version: "open_http_v1".into(),
                task_id: "t-1".into(),
                allocation_id: "exec-bw-1".into(),
                role: "worker".into(),
                stage: "execute".into(),
                batch_mode: "agent_loop".into(),
                framework: "pytest".into(),
                capabilities: FrameworkCapabilities {
                    case_results: true,
                    case_queue_distributed: true,
                    ..Default::default()
                },
                project: SpecProjectInfo {
                    name: "demo".into(),
                    repository: None,
                    branch: None,
                    git_commit: None,
                },
                params: HashMap::new(),
                retry_targets: vec![],
            },
        };

        let (cancel_handle, cancel_signal) = CancelHandle::new();
        state
            .try_acquire("exec-bw-1".into(), "t-1".into(), cancel_handle)
            .await;

        executor.execute(req, cancel_signal).await;
        server_task.abort();

        let exited = mock.exited_lifecycle.lock().await.clone().expect("exited lifecycle reported");
        assert_eq!(exited.exit_code, Some(0));
        assert_eq!(exited.batches_completed, Some(2));
        assert!(!exited.cancelled);
        assert!(!exited.timed_out);
        assert_eq!(state.snapshot().await.execution_status, "idle");
        let td_content = std::fs::read_to_string(&teardown_marker).expect("teardown marker written");
        let td_trimmed = td_content.trim();
        let (stage_val, inherited_sys) = td_trimmed
            .split_once('|')
            .expect("expected stage_val|inherited_sys");
        assert_eq!(stage_val, "teardown-ok");
        assert!(!inherited_sys.trim().is_empty(), "应继承测试机系统环境变量");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn multiline_setup_run_teardown_default_cwd_in_unicode_project_workspace() {
        let mock = Arc::new(MockPlatform {
            claim_calls: AtomicUsize::new(0),
            exited_lifecycle: Mutex::new(None),
            uploaded_logs: Mutex::new(Vec::new()),
        });

        let app = Router::new()
            .route(
                "/api/v1/agent/executions/{exec_id}/lifecycle",
                post(
                    |AxumState(m): AxumState<Arc<MockPlatform>>,
                     Json(body): Json<ExecutionLifecycleRequest>| async move {
                        if body.phase == "exited" {
                            *m.exited_lifecycle.lock().await = Some(body);
                        }
                        Json(SimpleAckResponse {
                            ok: true,
                            message: None,
                        })
                    },
                ),
            )
            .route(
                "/api/v1/agent/logs/batch",
                post(
                    |AxumState(m): AxumState<Arc<MockPlatform>>,
                     Json(body): Json<LogBatchRequest>| async move {
                        let mut logs = m.uploaded_logs.lock().await;
                        for item in &body.items {
                            logs.push(item.content.clone());
                        }
                        let max_seq = body.items.last().map(|i| i.sequence).unwrap_or(0);
                        Json(LogBatchAckResponse {
                            ack_sequence: max_seq,
                        })
                    },
                ),
            )
            .with_state(Arc::clone(&mock));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let tmp = std::env::temp_dir().join(format!("pzagent-ml-test-{}", Uuid::new_v4()));
        let cfg = Arc::new(AgentConfig {
            platform_url: format!("http://{addr}"),
            machine_code: "m-ml".into(),
            bind_host: "127.0.0.1".into(),
            api_port: 19701,
            advertise_host: Some("127.0.0.1".into()),
            workspace_dir: tmp.join("workspace"),
            data_dir: tmp.join("data"),
            heartbeat_interval_secs: 10,
            pip_index_url: None,
            allow_full_disk_files: false,
            rfb_enabled: false,
            rfb_max_fps: 12,
            rfb_jpeg_quality: 75,
            rfb_upstream_tcp: None,
            console_token: None,
        });
        let expected_project_dir = cfg.workspace_dir.join("核心交易回归");
        let state = Arc::new(AgentState::new("inst-ml".into()));
        let platform = PlatformClient::new(cfg.platform_url.clone()).unwrap();
        let spool = Arc::new(LogSpool::open(&cfg.data_dir.join("logs.sqlite3")).unwrap());
        let executor = BridgeExecutor::new(cfg, Arc::clone(&state), platform, spool);

        // 三个阶段均为多行脚本，且直接向当前默认工作目录（workspace/<项目名>）写入标记文件
        let (setup_cmd, run_cmd, teardown_cmd) = if cfg!(windows) {
            (
                "echo setup-1> trace.txt\necho setup-env=%SETUP_VAR%>> trace.txt",
                "echo run-1>> trace.txt\necho run-env=%RUN_VAR%>> trace.txt",
                "echo teardown-1>> trace.txt\necho teardown-env=%TD_VAR%>> trace.txt",
            )
        } else {
            (
                "echo setup-1 > trace.txt\necho setup-env=$SETUP_VAR >> trace.txt",
                "echo run-1 >> trace.txt\necho run-env=$RUN_VAR >> trace.txt",
                "echo teardown-1 >> trace.txt\necho teardown-env=$TD_VAR >> trace.txt",
            )
        };

        let mut setup_env = HashMap::new();
        setup_env.insert("SETUP_VAR".to_owned(), "ok-s".to_owned());
        let mut run_env = HashMap::new();
        run_env.insert("RUN_VAR".to_owned(), "ok-r".to_owned());
        let mut teardown_env = HashMap::new();
        teardown_env.insert("TD_VAR".to_owned(), "ok-t".to_owned());

        let req = BridgeExecutionRequest {
            execution_id: "exec-ml-1".into(),
            task_id: "t-ml".into(),
            role: "standalone".into(),
            dispatch_mode: DispatchMode::Oneshot,
            project: "核心交易回归".into(),
            repository: None,
            branch: None,
            git_commit: None,
            workdir: ".".into(),
            shell: ShellKind::Auto,
            setup_shell: None,
            collect_shell: None,
            run_shell: None,
            teardown_shell: None,
            setup_command: Some(setup_cmd.into()),
            collect_command: None,
            run_command: run_cmd.into(),
            teardown_command: Some(teardown_cmd.into()),
            shard_artifact_kind: None,
            batch_config: None,
            timeout_seconds: 30,
            graceful_cancel_timeout_seconds: 2,
            open_api_base_url: format!("http://{addr}/api/v1/open"),
            run_token: "txr_ml_token_1234567890".into(),
            env: HashMap::new(),
            setup_env,
            collect_env: HashMap::new(),
            run_env,
            teardown_env,
            spec: ExecutionSpecPayload {
                protocol_version: "open_http_v1".into(),
                task_id: "t-ml".into(),
                allocation_id: "exec-ml-1".into(),
                role: "standalone".into(),
                stage: "standalone".into(),
                batch_mode: "oneshot".into(),
                framework: "pytest".into(),
                capabilities: FrameworkCapabilities::default(),
                project: SpecProjectInfo {
                    name: "核心交易回归".into(),
                    repository: None,
                    branch: None,
                    git_commit: None,
                },
                params: HashMap::new(),
                retry_targets: vec![],
            },
        };

        let (cancel_handle, cancel_signal) = CancelHandle::new();
        state
            .try_acquire("exec-ml-1".into(), "t-ml".into(), cancel_handle)
            .await;

        executor.execute(req, cancel_signal).await;
        server_task.abort();

        let exited = mock
            .exited_lifecycle
            .lock()
            .await
            .clone()
            .expect("exited lifecycle reported");
        assert_eq!(exited.exit_code, Some(0));

        let trace_path = expected_project_dir.join("trace.txt");
        let trace = std::fs::read_to_string(&trace_path)
            .expect("trace.txt should be written directly inside workspace/<项目名>");
        for expected_line in [
            "setup-1",
            "setup-env=ok-s",
            "run-1",
            "run-env=ok-r",
            "teardown-1",
            "teardown-env=ok-t",
        ] {
            assert!(
                trace.contains(expected_line),
                "missing {expected_line} in trace:\n{trace}"
            );
        }

        let combined_logs = mock.uploaded_logs.lock().await.join("");
        for expected_log in [
            "[pzagent] 准备执行 [setup]",
            "[pzagent] 准备执行 [run]",
            "[pzagent] 准备执行 [teardown]",
            "[pzagent] $ ",
            "[pzagent] 临时脚本内容 (",
            "----- BEGIN SCRIPT -----",
            "echo setup-1",
            "echo run-1",
            "echo teardown-1",
            "----- END SCRIPT -----",
        ] {
            assert!(
                combined_logs.contains(expected_log),
                "missing {expected_log:?} in uploaded logs:\n{combined_logs}"
            );
        }

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn batch_worker_uploads_shards_after_crash_and_retries_transient_failure() {
        use axum::extract::Multipart;
        use axum::http::StatusCode;
        use std::io::Read as _;

        #[derive(Clone)]
        struct UploadedShardRecord {
            kind: String,
            shard_name: String,
            batch_id: String,
            zip_bytes: Vec<u8>,
        }

        struct ShardMockState {
            claim_calls: AtomicUsize,
            shard_attempts: AtomicUsize,
            uploaded_shards: Mutex<Vec<UploadedShardRecord>>,
            settled_batches: Mutex<Vec<String>>,
            exited_lifecycle: Mutex<Option<ExecutionLifecycleRequest>>,
        }

        let mock = Arc::new(ShardMockState {
            claim_calls: AtomicUsize::new(0),
            shard_attempts: AtomicUsize::new(0),
            uploaded_shards: Mutex::new(Vec::new()),
            settled_batches: Mutex::new(Vec::new()),
            exited_lifecycle: Mutex::new(None),
        });

        let app = Router::new()
            .route(
                "/api/v1/open/runs/{task_id}/batches:claim",
                post(|AxumState(m): AxumState<Arc<ShardMockState>>| async move {
                    let n = m.claim_calls.fetch_add(1, Ordering::SeqCst);
                    let resp = match n {
                        0 => BatchClaimResponse {
                            task_id: "t-shard".into(),
                            state: "claimed".into(),
                            batch_id: Some("b-crash".into()),
                            lease_expires_at: None,
                            cases: vec![ClaimedCaseItem {
                                case_id: "c1".into(),
                                case_key: "suite/a::case_1".into(),
                                display_name: None,
                                attempt: 1,
                            }],
                            remaining_pending: 1,
                            retry_after_ms: None,
                        },
                        1 => BatchClaimResponse {
                            task_id: "t-shard".into(),
                            state: "claimed".into(),
                            batch_id: Some("b-ok".into()),
                            lease_expires_at: None,
                            cases: vec![ClaimedCaseItem {
                                case_id: "c2".into(),
                                case_key: "suite/a::case_2".into(),
                                display_name: None,
                                attempt: 1,
                            }],
                            remaining_pending: 0,
                            retry_after_ms: None,
                        },
                        _ => BatchClaimResponse {
                            task_id: "t-shard".into(),
                            state: "exhausted".into(),
                            batch_id: None,
                            lease_expires_at: None,
                            cases: vec![],
                            remaining_pending: 0,
                            retry_after_ms: None,
                        },
                    };
                    Json(resp)
                }),
            )
            .route(
                "/api/v1/open/runs/{task_id}/batches/{batch_id}/settle",
                post(
                    |AxumState(m): AxumState<Arc<ShardMockState>>,
                     axum::extract::Path((_task_id, batch_id)): axum::extract::Path<(
                        String,
                        String,
                    )>| async move {
                        m.settled_batches.lock().await.push(batch_id);
                        Json(SimpleAckResponse {
                            ok: true,
                            message: None,
                        })
                    },
                ),
            )
            .route(
                "/api/v1/open/runs/{task_id}/shards",
                post(
                    |AxumState(m): AxumState<Arc<ShardMockState>>, mut mp: Multipart| async move {
                        let attempt = m.shard_attempts.fetch_add(1, Ordering::SeqCst);
                        let mut kind = String::new();
                        let mut shard_name = String::new();
                        let mut batch_id = String::new();
                        let mut zip_bytes = Vec::new();
                        while let Ok(Some(field)) = mp.next_field().await {
                            match field.name() {
                                Some("kind") => kind = field.text().await.unwrap_or_default(),
                                Some("shard_name") => {
                                    shard_name = field.text().await.unwrap_or_default()
                                }
                                Some("batch_id") => {
                                    batch_id = field.text().await.unwrap_or_default()
                                }
                                Some("file") => {
                                    zip_bytes = field.bytes().await.unwrap_or_default().to_vec()
                                }
                                _ => {}
                            }
                        }
                        if attempt == 0 {
                            return (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                Json(SimpleAckResponse {
                                    ok: false,
                                    message: Some("simulated transient failure".into()),
                                }),
                            );
                        }
                        m.uploaded_shards.lock().await.push(UploadedShardRecord {
                            kind,
                            shard_name,
                            batch_id,
                            zip_bytes,
                        });
                        (
                            StatusCode::OK,
                            Json(SimpleAckResponse {
                                ok: true,
                                message: None,
                            }),
                        )
                    },
                ),
            )
            .route(
                "/api/v1/agent/executions/{exec_id}/lifecycle",
                post(
                    |AxumState(m): AxumState<Arc<ShardMockState>>,
                     Json(body): Json<ExecutionLifecycleRequest>| async move {
                        if body.phase == "exited" {
                            *m.exited_lifecycle.lock().await = Some(body);
                        }
                        Json(SimpleAckResponse {
                            ok: true,
                            message: None,
                        })
                    },
                ),
            )
            .route(
                "/api/v1/agent/logs/batch",
                post(|Json(body): Json<LogBatchRequest>| async move {
                    let max_seq = body.items.last().map(|i| i.sequence).unwrap_or(0);
                    Json(LogBatchAckResponse {
                        ack_sequence: max_seq,
                    })
                }),
            )
            .with_state(Arc::clone(&mock));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let tmp = std::env::temp_dir().join(format!("pzagent-shard-bw-{}", Uuid::new_v4()));
        let cfg = Arc::new(AgentConfig {
            platform_url: format!("http://{addr}"),
            machine_code: "m-shard".into(),
            bind_host: "127.0.0.1".into(),
            api_port: 19702,
            advertise_host: Some("127.0.0.1".into()),
            workspace_dir: tmp.join("workspace"),
            data_dir: tmp.join("data"),
            heartbeat_interval_secs: 10,
            pip_index_url: None,
            allow_full_disk_files: false,
            rfb_enabled: false,
            rfb_max_fps: 12,
            rfb_jpeg_quality: 75,
            rfb_upstream_tcp: None,
            console_token: None,
        });
        let state = Arc::new(AgentState::new("inst-shard".into()));
        let platform = PlatformClient::new(cfg.platform_url.clone()).unwrap();
        let spool = Arc::new(LogSpool::open(&cfg.data_dir.join("logs.sqlite3")).unwrap());
        let executor = BridgeExecutor::new(cfg, Arc::clone(&state), platform, spool);

        let run_cmd = if cfg!(windows) {
            "if not \"%TESTX_AGENT_MANAGED_SHARDS%\"==\"1\" exit /b 99\n\
             if not \"%TESTX_SHARD_KIND%\"==\"test_results\" exit /b 98\n\
             echo batch=%TESTX_BATCH_ID% > \"%TESTX_SHARD_DIR%\\marker-%TESTX_BATCH_ID%.json\"\n\
             if \"%TESTX_BATCH_ID%\"==\"b-crash\" exit /b 1\n\
             exit /b 0"
        } else {
            "[ \"$TESTX_AGENT_MANAGED_SHARDS\" = \"1\" ] || exit 99\n\
             [ \"$TESTX_SHARD_KIND\" = \"test_results\" ] || exit 98\n\
             printf 'batch=%s\\n' \"$TESTX_BATCH_ID\" > \"$TESTX_SHARD_DIR/marker-$TESTX_BATCH_ID.json\"\n\
             if [ \"$TESTX_BATCH_ID\" = \"b-crash\" ]; then exit 1; fi\n\
             exit 0"
        };

        let req = BridgeExecutionRequest {
            execution_id: "exec-shard-bw".into(),
            task_id: "t-shard".into(),
            role: "worker".into(),
            dispatch_mode: DispatchMode::BatchWorker,
            project: "shard-proj".into(),
            repository: None,
            branch: None,
            git_commit: None,
            workdir: ".".into(),
            shell: ShellKind::Auto,
            setup_shell: None,
            collect_shell: None,
            run_shell: None,
            teardown_shell: None,
            setup_command: None,
            collect_command: None,
            run_command: run_cmd.into(),
            teardown_command: None,
            shard_artifact_kind: Some("test_results".into()),
            batch_config: Some(crate::protocol::BatchWorkerConfig {
                max_batch_size: 2,
                lease_seconds: 60,
                batch_timeout_seconds: 30,
                continue_on_batch_failure: true,
                fatal_exit_codes: vec![],
                ..Default::default()
            }),
            timeout_seconds: 30,
            graceful_cancel_timeout_seconds: 2,
            open_api_base_url: format!("http://{addr}/api/v1/open"),
            run_token: "txr_shard_token".into(),
            env: HashMap::new(),
            setup_env: HashMap::new(),
            collect_env: HashMap::new(),
            run_env: HashMap::new(),
            teardown_env: HashMap::new(),
            spec: ExecutionSpecPayload {
                protocol_version: "open_http_v1".into(),
                task_id: "t-shard".into(),
                allocation_id: "exec-shard-bw".into(),
                role: "worker".into(),
                stage: "worker".into(),
                batch_mode: "agent_loop".into(),
                framework: "generic".into(),
                capabilities: FrameworkCapabilities::default(),
                project: SpecProjectInfo {
                    name: "shard-proj".into(),
                    repository: None,
                    branch: None,
                    git_commit: None,
                },
                params: HashMap::new(),
                retry_targets: vec![],
            },
        };

        let (cancel_handle, cancel_signal) = CancelHandle::new();
        state
            .try_acquire("exec-shard-bw".into(), "t-shard".into(), cancel_handle)
            .await;

        executor.execute(req, cancel_signal).await;
        server_task.abort();

        let exited = mock
            .exited_lifecycle
            .lock()
            .await
            .clone()
            .expect("exited lifecycle reported");
        assert_eq!(exited.exit_code, Some(0));
        assert_eq!(exited.batches_completed, Some(2));
        assert_eq!(mock.shard_attempts.load(Ordering::SeqCst), 3);

        let uploaded = mock.uploaded_shards.lock().await.clone();
        assert_eq!(uploaded.len(), 2, "both crashed and ok batches must upload shards");
        for (expected_batch, rec) in [("b-crash", &uploaded[0]), ("b-ok", &uploaded[1])] {
            assert_eq!(rec.kind, "test_results");
            assert_eq!(rec.batch_id, expected_batch);
            assert!(rec.shard_name.contains(expected_batch));
            let mut archive = zip::ZipArchive::new(std::io::Cursor::new(&rec.zip_bytes))
                .expect("uploaded shard must be valid zip");
            let expected_entry = format!("marker-{expected_batch}.json");
            let mut file = archive
                .by_name(&expected_entry)
                .expect("expected marker file inside shard zip");
            let mut content = String::new();
            file.read_to_string(&mut content).unwrap();
            assert!(content.contains(&format!("batch={expected_batch}")));
        }
        assert_eq!(
            *mock.settled_batches.lock().await,
            vec!["b-crash".to_string(), "b-ok".to_string()]
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn oneshot_uploads_shard_even_on_nonzero_exit_and_skips_collector_role() {
        use axum::extract::Multipart;
        use axum::http::StatusCode;

        struct OneshotMockState {
            uploaded: Mutex<Vec<(String, Vec<u8>)>>,
            exited: Mutex<Option<ExecutionLifecycleRequest>>,
        }

        let mock = Arc::new(OneshotMockState {
            uploaded: Mutex::new(Vec::new()),
            exited: Mutex::new(None),
        });

        let app = Router::new()
            .route(
                "/api/v1/open/runs/{task_id}/shards",
                post(
                    |AxumState(m): AxumState<Arc<OneshotMockState>>, mut mp: Multipart| async move {
                        let mut kind = String::new();
                        let mut zip_bytes = Vec::new();
                        while let Ok(Some(field)) = mp.next_field().await {
                            match field.name() {
                                Some("kind") => kind = field.text().await.unwrap_or_default(),
                                Some("file") => {
                                    zip_bytes = field.bytes().await.unwrap_or_default().to_vec()
                                }
                                _ => {}
                            }
                        }
                        m.uploaded.lock().await.push((kind, zip_bytes));
                        (
                            StatusCode::OK,
                            Json(SimpleAckResponse {
                                ok: true,
                                message: None,
                            }),
                        )
                    },
                ),
            )
            .route(
                "/api/v1/agent/executions/{exec_id}/lifecycle",
                post(
                    |AxumState(m): AxumState<Arc<OneshotMockState>>,
                     Json(body): Json<ExecutionLifecycleRequest>| async move {
                        if body.phase == "exited" {
                            assert!(
                                !m.uploaded.lock().await.is_empty(),
                                "shard must be uploaded before exited lifecycle is reported"
                            );
                            *m.exited.lock().await = Some(body);
                        }
                        Json(SimpleAckResponse {
                            ok: true,
                            message: None,
                        })
                    },
                ),
            )
            .route(
                "/api/v1/agent/logs/batch",
                post(|Json(body): Json<LogBatchRequest>| async move {
                    let max_seq = body.items.last().map(|i| i.sequence).unwrap_or(0);
                    Json(LogBatchAckResponse {
                        ack_sequence: max_seq,
                    })
                }),
            )
            .with_state(Arc::clone(&mock));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let tmp = std::env::temp_dir().join(format!("pzagent-shard-one-{}", Uuid::new_v4()));
        let cfg = Arc::new(AgentConfig {
            platform_url: format!("http://{addr}"),
            machine_code: "m-one".into(),
            bind_host: "127.0.0.1".into(),
            api_port: 19703,
            advertise_host: Some("127.0.0.1".into()),
            workspace_dir: tmp.join("workspace"),
            data_dir: tmp.join("data"),
            heartbeat_interval_secs: 10,
            pip_index_url: None,
            allow_full_disk_files: false,
            rfb_enabled: false,
            rfb_max_fps: 12,
            rfb_jpeg_quality: 75,
            rfb_upstream_tcp: None,
            console_token: None,
        });
        let state = Arc::new(AgentState::new("inst-one".into()));
        let platform = PlatformClient::new(cfg.platform_url.clone()).unwrap();
        let spool = Arc::new(LogSpool::open(&cfg.data_dir.join("logs.sqlite3")).unwrap());
        let executor = BridgeExecutor::new(cfg, Arc::clone(&state), platform, spool);

        let run_cmd = if cfg!(windows) {
            "echo partial-ok > \"%TESTX_SHARD_DIR%\\out.json\"\nexit /b 1"
        } else {
            "echo partial-ok > \"$TESTX_SHARD_DIR/out.json\"\nexit 1"
        };

        let mut req = BridgeExecutionRequest {
            execution_id: "exec-shard-one".into(),
            task_id: "t-one".into(),
            role: "standalone".into(),
            dispatch_mode: DispatchMode::Oneshot,
            project: "one-proj".into(),
            repository: None,
            branch: None,
            git_commit: None,
            workdir: ".".into(),
            shell: ShellKind::Auto,
            setup_shell: None,
            collect_shell: None,
            run_shell: None,
            teardown_shell: None,
            setup_command: None,
            collect_command: None,
            run_command: run_cmd.into(),
            teardown_command: None,
            shard_artifact_kind: Some("bundle_out".into()),
            batch_config: None,
            timeout_seconds: 30,
            graceful_cancel_timeout_seconds: 2,
            open_api_base_url: format!("http://{addr}/api/v1/open"),
            run_token: "txr_one_token".into(),
            env: HashMap::new(),
            setup_env: HashMap::new(),
            collect_env: HashMap::new(),
            run_env: HashMap::new(),
            teardown_env: HashMap::new(),
            spec: ExecutionSpecPayload {
                protocol_version: "open_http_v1".into(),
                task_id: "t-one".into(),
                allocation_id: "exec-shard-one".into(),
                role: "standalone".into(),
                stage: "standalone".into(),
                batch_mode: "oneshot".into(),
                framework: "generic".into(),
                capabilities: FrameworkCapabilities::default(),
                project: SpecProjectInfo {
                    name: "one-proj".into(),
                    repository: None,
                    branch: None,
                    git_commit: None,
                },
                params: HashMap::new(),
                retry_targets: vec![],
            },
        };

        // collector/aggregator 角色不得开启分片目录托管
        req.role = "collector".into();
        assert_eq!(resolve_shard_artifact_kind(&req), None);
        req.role = "aggregator".into();
        assert_eq!(resolve_shard_artifact_kind(&req), None);
        req.role = "standalone".into();
        assert_eq!(
            resolve_shard_artifact_kind(&req).as_deref(),
            Some("bundle_out")
        );

        let (cancel_handle, cancel_signal) = CancelHandle::new();
        state
            .try_acquire("exec-shard-one".into(), "t-one".into(), cancel_handle)
            .await;

        executor.execute(req, cancel_signal).await;
        server_task.abort();

        let exited = mock.exited.lock().await.clone().expect("exited reported");
        assert_eq!(exited.exit_code, Some(1));
        let uploaded = mock.uploaded.lock().await.clone();
        assert_eq!(uploaded.len(), 1);
        assert_eq!(uploaded[0].0, "bundle_out");
        let mut archive = zip::ZipArchive::new(std::io::Cursor::new(&uploaded[0].1))
            .expect("valid zip uploaded");
        assert!(archive.by_name("out.json").is_ok());

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
