use std::collections::HashMap;
use std::path::{Path, PathBuf};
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

use crate::config::AgentConfig;
use crate::git::sync_repository;
use crate::log_spool::LogSpool;
use crate::machine::detect_advertise_host;
use crate::open_run_client::{ClaimCallOutcome, OpenRunClient};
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

        let outcome = self.run_pipeline(&req, cancel, event_tx).await;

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
            .run_pipeline_stages(req, &project_dir, cancel, event_tx.clone())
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
    ) -> PipelineOutcome {
        // 1. Git 同步（可选）
        self.report_phase(&req.execution_id, &req.task_id, "preparing", Some("git"))
            .await;

        if let Some(repo) = req.repository.as_deref().filter(|s| !s.trim().is_empty()) {
            if let Err(err) = sync_repository(
                project_dir,
                repo,
                req.branch.as_deref(),
                cancel.clone(),
                Some(event_tx.clone()),
            )
            .await
            {
                return PipelineOutcome::failed("git", format!("代码同步失败: {err}"));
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

        let spec_json = match serde_json::to_string_pretty(&req.spec) {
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
        env_map: HashMap<String, String>,
        cancel: CancelSignal,
        event_tx: mpsc::Sender<ProcessEvent>,
    ) -> PipelineOutcome {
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
            Err(err) => return PipelineOutcome::failed("run", format!("准备框架执行脚本失败: {err}")),
        };
        self.emit_prepared_command("run", &run_prepared, &event_tx)
            .await;

        let runner = ProcessRunner::new();

        match runner.run(&run_prepared.spec, cancel, Some(event_tx)).await {
            Ok(report) => PipelineOutcome {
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
            },
            Err(err) => PipelineOutcome::failed("run", format!("启动框架命令失败: {err}")),
        }
    }

    /// 平台原生 `xrun` 通用认领循环：循环调 `/batches:claim` → 写批次用例文件 → 跑 `run_command` → 续期/归还。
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

        let runner = ProcessRunner::new();
        let loop_started = Instant::now();
        let mut collect_wait_started: Option<Instant> = None;
        let mut batches_completed: u32 = 0;

        loop {
            if req.timeout_seconds > 0 && loop_started.elapsed().as_secs() >= req.timeout_seconds {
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
                            let _ = open_client
                                .release_batch(&req.task_id, &batch_id, "prepare_script_failed")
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
                                    return PipelineOutcome {
                                        stage: "run".to_owned(),
                                        exit_code: Some(0),
                                        batches_completed: Some(batches_completed),
                                        cancelled: false,
                                        timed_out: false,
                                        error_message: None,
                                    };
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
                            let _ = open_client
                                .release_batch(&req.task_id, &batch_id, "spawn_failed")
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
}
