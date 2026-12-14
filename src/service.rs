//! 跨平台自启动服务托管（Windows 7/10/11 交互桌面计划任务 + Linux systemd user/system）
//! 与彻底清理运行态/临时文件的卸载引擎。

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{anyhow, Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

use crate::config::{
    path_is_same_or_ancestor, paths_equal_case_aware, resolve_abs_path, user_home_dir, AgentPaths,
    StoredConfig,
};

#[cfg(windows)]
pub const DEFAULT_SERVICE_NAME: &str = "PZAgent";
#[cfg(not(windows))]
pub const DEFAULT_SERVICE_NAME: &str = "pzagent";

#[cfg(windows)]
const LEGACY_WINDOWS_TASK_NAMES: &[&str] = &["PzAgentNG", "PZAgent Bootstrap"];
#[cfg(not(windows))]
const LEGACY_LINUX_UNIT_NAME: &str = "pzagent-bootstrap.service";

const LOG_MAX_BYTES: u64 = 10 * 1024 * 1024; // 10 MiB
const LOG_BACKUP_COUNT: usize = 5;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
#[cfg(windows)]
const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
#[cfg(windows)]
const DETACHED_PROCESS: u32 = 0x0000_0008;

#[derive(Debug, Clone, Default)]
pub struct ServiceInstallOptions {
    pub home: Option<PathBuf>,
    pub platform_url: Option<String>,
    pub machine_code: Option<String>,
    pub bind_host: Option<String>,
    pub api_port: Option<u16>,
    pub advertise_host: Option<String>,
    pub workspace_dir: Option<PathBuf>,
    pub data_dir: Option<PathBuf>,
    pub heartbeat_interval_secs: Option<u64>,
    pub pip_index_url: Option<String>,
    pub allow_full_disk_files: Option<bool>,
    pub service_name: Option<String>,
    pub system: bool,
    #[cfg_attr(not(windows), allow(dead_code))]
    pub elevated: bool,
    pub start_now: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ServiceUninstallOptions {
    pub home: Option<PathBuf>,
    pub service_name: Option<String>,
    pub system: bool,
    pub purge_workspace: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ServiceControlOptions {
    pub home: Option<PathBuf>,
    pub service_name: Option<String>,
    pub system: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceRuntimeState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supervisor_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child_pid: Option<u32>,
    pub exe_path: String,
    pub home_dir: String,
    pub config_file: String,
    pub started_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceStatusReport {
    pub installed: bool,
    pub running: bool,
    pub version: String,
    pub service_name: String,
    pub service_scope: String,
    pub home_dir: String,
    pub config_file: String,
    pub data_dir: String,
    pub workspace_dir: String,
    pub platform_url: String,
    pub api_port: u16,
    pub log_file: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exe_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supervisor_pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub child_pid: Option<u32>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UninstallReport {
    pub stopped_pids: Vec<u32>,
    pub removed_startup_entries: Vec<String>,
    pub removed_paths: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preserved_workspace: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub purged_workspace: Option<String>,
    pub warnings: Vec<String>,
}

// ============================================================================
// 公共服务管理入口：install / uninstall / start / stop / restart / status
// ============================================================================

pub fn install_service(opts: ServiceInstallOptions) -> Result<ServiceStatusReport> {
    let paths = AgentPaths::resolve(opts.home.as_deref());
    fs::create_dir_all(&paths.home_dir)
        .with_context(|| format!("创建服务目录失败: {}", paths.home_dir.display()))?;
    fs::create_dir_all(&paths.logs_dir)?;
    fs::create_dir_all(&paths.state_dir)?;

    let mut cfg = StoredConfig::load_from(&paths.config_file, &paths.home_dir)?;

    // 合并 CLI 参数与环境变量覆盖
    if let Some(url) = opts
        .platform_url
        .or_else(|| non_empty_env("PZAGENT_PLATFORM_URL"))
    {
        cfg.platform_url = url;
    }
    if let Some(code) = opts
        .machine_code
        .or_else(|| non_empty_env("PZAGENT_MACHINE_CODE"))
    {
        cfg.machine_code = Some(code);
    }
    if let Some(bind) = opts
        .bind_host
        .or_else(|| non_empty_env("PZAGENT_BIND_HOST"))
    {
        cfg.bind_host = bind;
    }
    if let Some(port) = opts.api_port.or_else(|| {
        non_empty_env("PZAGENT_API_PORT").and_then(|v| v.parse::<u16>().ok())
    }) {
        cfg.api_port = port;
    }
    if let Some(adv) = opts
        .advertise_host
        .or_else(|| non_empty_env("PZAGENT_ADVERTISE_HOST"))
    {
        cfg.advertise_host = Some(adv);
    }
    if let Some(ws) = opts
        .workspace_dir
        .or_else(|| non_empty_env("PZAGENT_WORKSPACE_DIR").map(PathBuf::from))
    {
        cfg.workspace_dir = resolve_abs_path(&ws).to_string_lossy().into_owned();
    }
    if let Some(data) = opts
        .data_dir
        .or_else(|| non_empty_env("PZAGENT_DATA_DIR").map(PathBuf::from))
    {
        cfg.data_dir = resolve_abs_path(&data).to_string_lossy().into_owned();
    }
    if let Some(hb) = opts.heartbeat_interval_secs.or_else(|| {
        non_empty_env("PZAGENT_HEARTBEAT_INTERVAL_SECS").and_then(|v| v.parse::<u64>().ok())
    }) {
        cfg.heartbeat_interval_secs = hb;
    }
    if let Some(pip) = opts
        .pip_index_url
        .or_else(|| non_empty_env("PZAGENT_PIP_INDEX_URL"))
    {
        cfg.pip_index_url = Some(pip);
    }
    if let Some(allow) = opts.allow_full_disk_files {
        cfg.allow_full_disk_files = allow;
    }

    let service_name = normalize_service_name(opts.service_name.as_deref(), &cfg);
    let service_scope = if opts.system { "system" } else { "user" }.to_owned();
    cfg.auto_start_on_logon = true;
    cfg.service_name = Some(service_name.clone());
    cfg.service_scope = Some(service_scope.clone());
    cfg.normalize(&paths.home_dir);

    // 确保存储路径均为绝对路径，避免系统开机拉起时 cwd 漂移
    cfg.workspace_dir = resolve_abs_path(Path::new(&cfg.workspace_dir))
        .to_string_lossy()
        .into_owned();
    cfg.data_dir = resolve_abs_path(Path::new(&cfg.data_dir))
        .to_string_lossy()
        .into_owned();

    fs::create_dir_all(&cfg.workspace_dir)
        .with_context(|| format!("创建工作区目录失败: {}", cfg.workspace_dir))?;
    fs::create_dir_all(&cfg.data_dir)
        .with_context(|| format!("创建数据目录失败: {}", cfg.data_dir))?;

    cfg.save_to(&paths.config_file)?;

    let exe_path = current_canonical_exe()?;
    #[cfg(windows)]
    {
        install_windows_startup(&paths, &exe_path, &service_name, opts.elevated)?;
    }
    #[cfg(not(windows))]
    {
        install_linux_startup(&paths, &exe_path, &service_name, opts.system)?;
    }

    if opts.start_now {
        start_service(ServiceControlOptions {
            home: Some(paths.home_dir.clone()),
            service_name: Some(service_name.clone()),
            system: opts.system,
        })?;
    }

    build_status(ServiceControlOptions {
        home: Some(paths.home_dir),
        service_name: Some(service_name),
        system: opts.system,
    })
}

pub fn uninstall_service(opts: ServiceUninstallOptions) -> Result<UninstallReport> {
    let paths = AgentPaths::resolve(opts.home.as_deref());
    let cfg = StoredConfig::load_from(&paths.config_file, &paths.home_dir)
        .unwrap_or_else(|_| StoredConfig::default_for_home(&paths.home_dir));

    let service_name = normalize_service_name(opts.service_name.as_deref(), &cfg);
    let is_system = opts.system || cfg.service_scope.as_deref() == Some("system");
    let data_dir = resolve_abs_path(Path::new(&cfg.data_dir));
    let workspace_dir = resolve_abs_path(Path::new(&cfg.workspace_dir));

    let mut report = UninstallReport::default();

    // 收集可能存在 .old 备份的可执行文件路径
    let mut exe_paths = Vec::new();
    if let Ok(cur) = current_canonical_exe() {
        exe_paths.push(cur);
    }
    if let Some(rt) = load_runtime_state(&paths) {
        let p = PathBuf::from(&rt.exe_path);
        if !exe_paths.iter().any(|e| paths_equal_case_aware(e, &p)) {
            exe_paths.push(p);
        }
    }

    // 1. 卸载系统自启动项并停止托管服务
    #[cfg(windows)]
    {
        uninstall_windows_startup(&paths, &service_name, &mut report);
    }
    #[cfg(not(windows))]
    {
        uninstall_linux_startup(&paths, &service_name, is_system, &mut report);
    }

    // 2. 彻底终止仍在运行中的 pzagent 守护进程与业务进程（释放文件句柄）
    let stopped = stop_local_processes(&paths, &data_dir, &exe_paths);
    report.stopped_pids = stopped;

    // 3. 清理全部临时文件与 runtime（默认严格保留 workspace）
    let debug_scripts_dir = std::env::temp_dir().join("pzagent-debug-scripts");
    cleanup_runtime_and_temp_files(
        &paths,
        &data_dir,
        &workspace_dir,
        &exe_paths,
        &debug_scripts_dir,
        opts.purge_workspace,
        &mut report,
    );

    #[cfg(windows)]
    {
        let _ = is_system; // Windows 无 system/user systemd 区分
    }

    Ok(report)
}

pub fn start_service(opts: ServiceControlOptions) -> Result<ServiceStatusReport> {
    let paths = AgentPaths::resolve(opts.home.as_deref());
    let cfg = StoredConfig::load_from(&paths.config_file, &paths.home_dir)?;
    let service_name = normalize_service_name(opts.service_name.as_deref(), &cfg);
    let is_system = opts.system || cfg.service_scope.as_deref() == Some("system");

    fs::create_dir_all(&paths.logs_dir)?;
    fs::create_dir_all(&paths.state_dir)?;
    fs::create_dir_all(&cfg.data_dir)?;
    fs::create_dir_all(&cfg.workspace_dir)?;

    #[cfg(not(windows))]
    {
        if linux_unit_file(&service_name, is_system).is_file() && has_systemctl() {
            run_systemctl(is_system, &["start", &linux_unit_name(&service_name)], true)?;
            return build_status(ServiceControlOptions {
                home: Some(paths.home_dir),
                service_name: Some(service_name),
                system: is_system,
            });
        }
    }

    // Windows 后台隐形启动（或无 systemd Linux 回退守护模式）
    let status = build_status(ServiceControlOptions {
        home: Some(paths.home_dir.clone()),
        service_name: Some(service_name.clone()),
        system: is_system,
    })?;
    if status.running {
        return Ok(status);
    }

    let stop_flag = stop_flag_path(&paths);
    let _ = fs::remove_file(&stop_flag);

    let exe_path = current_canonical_exe()?;
    spawn_detached_supervisor(&exe_path, &paths)?;

    // 等待守护进程写入 PID 状态（最多 4 秒）
    let deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < deadline {
        if let Some(rt) = load_runtime_state(&paths) {
            if rt
                .supervisor_pid
                .map(|pid| is_pzagent_pid_alive(pid))
                .unwrap_or(false)
            {
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(150));
    }

    build_status(ServiceControlOptions {
        home: Some(paths.home_dir),
        service_name: Some(service_name),
        system: is_system,
    })
}

pub fn stop_service(opts: ServiceControlOptions) -> Result<Vec<u32>> {
    let paths = AgentPaths::resolve(opts.home.as_deref());
    let cfg = StoredConfig::load_from(&paths.config_file, &paths.home_dir)
        .unwrap_or_else(|_| StoredConfig::default_for_home(&paths.home_dir));
    let service_name = normalize_service_name(opts.service_name.as_deref(), &cfg);
    let is_system = opts.system || cfg.service_scope.as_deref() == Some("system");

    #[cfg(not(windows))]
    {
        if linux_unit_file(&service_name, is_system).is_file() && has_systemctl() {
            let _ = run_systemctl(is_system, &["stop", &linux_unit_name(&service_name)], false);
        }
    }

    #[cfg(windows)]
    {
        let _ = (service_name, is_system);
    }

    let data_dir = resolve_abs_path(Path::new(&cfg.data_dir));
    let mut exe_paths = Vec::new();
    if let Ok(cur) = current_canonical_exe() {
        exe_paths.push(cur);
    }
    if let Some(rt) = load_runtime_state(&paths) {
        exe_paths.push(PathBuf::from(rt.exe_path));
    }

    let stopped = stop_local_processes(&paths, &data_dir, &exe_paths);
    let _ = fs::remove_file(runtime_state_path(&paths));
    let _ = fs::remove_file(stop_flag_path(&paths));
    Ok(stopped)
}

pub fn restart_service(opts: ServiceControlOptions) -> Result<ServiceStatusReport> {
    let paths = AgentPaths::resolve(opts.home.as_deref());
    let cfg = StoredConfig::load_from(&paths.config_file, &paths.home_dir)?;
    let service_name = normalize_service_name(opts.service_name.as_deref(), &cfg);
    let is_system = opts.system || cfg.service_scope.as_deref() == Some("system");

    #[cfg(not(windows))]
    {
        if linux_unit_file(&service_name, is_system).is_file() && has_systemctl() {
            run_systemctl(
                is_system,
                &["restart", &linux_unit_name(&service_name)],
                true,
            )?;
            return build_status(ServiceControlOptions {
                home: Some(paths.home_dir),
                service_name: Some(service_name),
                system: is_system,
            });
        }
    }

    let _ = stop_service(opts.clone())?;
    std::thread::sleep(Duration::from_millis(300));
    start_service(ServiceControlOptions {
        home: Some(paths.home_dir),
        service_name: Some(service_name),
        system: is_system,
    })
}

pub fn build_status(opts: ServiceControlOptions) -> Result<ServiceStatusReport> {
    let paths = AgentPaths::resolve(opts.home.as_deref());
    let cfg = StoredConfig::load_from(&paths.config_file, &paths.home_dir)
        .unwrap_or_else(|_| StoredConfig::default_for_home(&paths.home_dir));
    let service_name = normalize_service_name(opts.service_name.as_deref(), &cfg);
    let is_system = opts.system || cfg.service_scope.as_deref() == Some("system");
    let service_scope = if is_system { "system" } else { "user" }.to_owned();

    #[cfg(windows)]
    let installed = is_windows_task_installed(&service_name);
    #[cfg(not(windows))]
    let installed = linux_unit_file(&service_name, is_system).is_file();

    let rt = load_runtime_state(&paths);
    let supervisor_pid = rt
        .as_ref()
        .and_then(|s| s.supervisor_pid)
        .filter(|pid| is_pzagent_pid_alive(*pid));
    #[cfg(not(windows))]
    let mut child_pid = rt
        .as_ref()
        .and_then(|s| s.child_pid)
        .filter(|pid| is_pzagent_pid_alive(*pid));
    #[cfg(windows)]
    let child_pid = rt
        .as_ref()
        .and_then(|s| s.child_pid)
        .filter(|pid| is_pzagent_pid_alive(*pid));

    #[cfg(not(windows))]
    let mut running = supervisor_pid.is_some() || child_pid.is_some();
    #[cfg(windows)]
    let running = supervisor_pid.is_some() || child_pid.is_some();

    #[cfg(not(windows))]
    if !running && installed && has_systemctl() {
        if let Some(pid) = query_systemd_main_pid(is_system, &linux_unit_name(&service_name)) {
            child_pid = Some(pid);
            running = true;
        }
    }

    if supervisor_pid.is_none() && child_pid.is_none() && rt.is_some() {
        // 清理陈旧状态文件（防止 PID 被系统复用后产生误判）
        let _ = fs::remove_file(runtime_state_path(&paths));
    }

    Ok(ServiceStatusReport {
        installed,
        running,
        version: env!("CARGO_PKG_VERSION").to_owned(),
        service_name,
        service_scope,
        home_dir: paths.home_dir.to_string_lossy().into_owned(),
        config_file: paths.config_file.to_string_lossy().into_owned(),
        data_dir: cfg.data_dir,
        workspace_dir: cfg.workspace_dir,
        platform_url: cfg.platform_url,
        api_port: cfg.api_port,
        log_file: paths.logs_dir.join("pzagent.log").to_string_lossy().into_owned(),
        exe_path: rt.map(|s| s.exe_path),
        supervisor_pid,
        child_pid,
    })
}

// ============================================================================
// 内置常驻守护循环（pzagent service supervise）
// ============================================================================

/// 轻量常驻监督进程：
/// - 负责在 Windows 交互桌面无黑窗拉起 `pzagent run`；
/// - 捕获子进程 stdout/stderr 并轮转写入 `<home>/logs/pzagent.log`；
/// - 兼容在线单二进制自升级（子进程替换可执行文件并优雅退出后自动拉起新版）。
pub fn run_supervisor(explicit_home: Option<&Path>) -> Result<()> {
    let paths = AgentPaths::resolve(explicit_home);
    fs::create_dir_all(&paths.home_dir)?;
    fs::create_dir_all(&paths.logs_dir)?;
    fs::create_dir_all(&paths.state_dir)?;

    let stop_flag = stop_flag_path(&paths);
    let my_pid = std::process::id();

    // 若已有另一存活的同目录 supervisor，则直接退出保持单实例
    if let Some(existing) = load_runtime_state(&paths) {
        if let Some(pid) = existing.supervisor_pid {
            if pid != my_pid && is_pzagent_pid_alive(pid) {
                return Ok(());
            }
        }
    }

    // 清除启动前遗留的旧 stop.flag
    let _ = fs::remove_file(&stop_flag);
    let started_at_sys = SystemTime::now();
    let started_at = Utc::now().to_rfc3339();

    // 定位原始二进制路径（剥离 Windows 自升级可能改名的 .old 后缀，确保重启加载新版）
    let exe_path = strip_old_suffix(&current_canonical_exe()?);
    let log_writer = Arc::new(Mutex::new(RotatingLogFile::new(
        paths.logs_dir.join("pzagent.log"),
        LOG_MAX_BYTES,
        LOG_BACKUP_COUNT,
    )));
    log_supervisor(
        &log_writer,
        &format!(
            "supervisor started (pid={my_pid}, exe={}, home={})",
            exe_path.display(),
            paths.home_dir.display()
        ),
    );

    let stop_requested = Arc::new(AtomicBool::new(false));

    // 注册 Ctrl+C 捕获（同步信号线程，无额外依赖）
    #[cfg(unix)]
    {
        let flag = Arc::clone(&stop_requested);
        std::thread::spawn(move || {
            if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                rt.block_on(async {
                    let _ = tokio::signal::ctrl_c().await;
                    flag.store(true, Ordering::SeqCst);
                });
            }
        });
    }

    loop {
        if stop_requested.load(Ordering::SeqCst) || is_stop_flag_triggered(&stop_flag, started_at_sys) {
            log_supervisor(&log_writer, "stop requested before spawn, exiting supervisor");
            break;
        }

        let mut cmd = Command::new(&exe_path);
        cmd.arg("run")
            .current_dir(&paths.home_dir)
            .env("PZAGENT_HOME", &paths.home_dir)
            .env("PZAGENT_CONFIG_FILE", &paths.config_file)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(err) => {
                log_supervisor(&log_writer, &format!("failed to spawn child agent: {err}"));
                if sleep_or_stop(Duration::from_secs(3), &stop_flag, started_at_sys, &stop_requested) {
                    break;
                }
                continue;
            }
        };

        let child_pid = child.id();
        save_runtime_state(
            &paths,
            &ServiceRuntimeState {
                supervisor_pid: Some(my_pid),
                child_pid: Some(child_pid),
                exe_path: exe_path.to_string_lossy().into_owned(),
                home_dir: paths.home_dir.to_string_lossy().into_owned(),
                config_file: paths.config_file.to_string_lossy().into_owned(),
                started_at: started_at.clone(),
                updated_at: Utc::now().to_rfc3339(),
            },
        );
        log_supervisor(&log_writer, &format!("spawned child agent (pid={child_pid})"));

        let out_handle = child.stdout.take().map(|out| {
            let lw = Arc::clone(&log_writer);
            std::thread::spawn(move || forward_stream(out, lw))
        });
        let err_handle = child.stderr.take().map(|err| {
            let lw = Arc::clone(&log_writer);
            std::thread::spawn(move || forward_stream(err, lw))
        });

        let exit_status = wait_child_with_stop_watch(
            &mut child,
            &stop_flag,
            started_at_sys,
            &stop_requested,
            &log_writer,
        );

        if let Some(h) = out_handle {
            let _ = h.join();
        }
        if let Some(h) = err_handle {
            let _ = h.join();
        }

        log_supervisor(
            &log_writer,
            &format!("child agent (pid={child_pid}) exited: {exit_status:?}"),
        );

        if stop_requested.load(Ordering::SeqCst) || is_stop_flag_triggered(&stop_flag, started_at_sys) {
            log_supervisor(&log_writer, "stop flag detected after child exit, stopping supervisor");
            break;
        }

        // 正常退出（如自升级换壳）或异常崩溃后，等待 2 秒自动拉起新版/恢复服务
        if sleep_or_stop(Duration::from_secs(2), &stop_flag, started_at_sys, &stop_requested) {
            break;
        }
    }

    let _ = fs::remove_file(runtime_state_path(&paths));
    let _ = fs::remove_file(&stop_flag);
    Ok(())
}

fn wait_child_with_stop_watch(
    child: &mut Child,
    stop_flag: &Path,
    started_at: SystemTime,
    stop_requested: &AtomicBool,
    log_writer: &Arc<Mutex<RotatingLogFile>>,
) -> Option<i32> {
    loop {
        if stop_requested.load(Ordering::SeqCst) || is_stop_flag_triggered(stop_flag, started_at) {
            let pid = child.id();
            log_supervisor(
                log_writer,
                &format!("stopping child agent process tree (pid={pid})"),
            );
            terminate_process_tree(pid);
            let _ = child.kill();
            return child.wait().ok().and_then(|s| s.code());
        }
        match child.try_wait() {
            Ok(Some(status)) => return status.code(),
            Ok(None) => std::thread::sleep(Duration::from_millis(250)),
            Err(_) => return None,
        }
    }
}

fn sleep_or_stop(
    total: Duration,
    stop_flag: &Path,
    started_at: SystemTime,
    stop_requested: &AtomicBool,
) -> bool {
    let deadline = Instant::now() + total;
    while Instant::now() < deadline {
        if stop_requested.load(Ordering::SeqCst) || is_stop_flag_triggered(stop_flag, started_at) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    false
}

fn is_stop_flag_triggered(stop_flag: &Path, started_at: SystemTime) -> bool {
    let Ok(meta) = fs::metadata(stop_flag) else {
        return false;
    };
    // 只要 stop.flag 存在且不是明显早于当前进程启动的陈旧文件，即视为触发停止
    match meta.modified() {
        Ok(mtime) => {
            mtime + Duration::from_secs(1) >= started_at
        }
        Err(_) => true,
    }
}

// ============================================================================
// 彻底清理运行态与临时文件（核心卸载逻辑，默认保留 workspace）
// ============================================================================

pub fn cleanup_runtime_and_temp_files(
    paths: &AgentPaths,
    data_dir: &Path,
    workspace_dir: &Path,
    exe_paths: &[PathBuf],
    debug_scripts_dir: &Path,
    purge_workspace: bool,
    report: &mut UninstallReport,
) {
    let protected_ws = if purge_workspace {
        None
    } else {
        Some(workspace_dir)
    };

    // 1. 清理 data_dir 下的全部运行态与临时文件
    let data_dirs_to_remove = [
        data_dir.join("executions"),
        data_dir.join("updates"),
        data_dir.join("runtime"),
    ];
    for dir in &data_dirs_to_remove {
        safe_remove_dir(dir, protected_ws, report);
    }

    let data_files_to_remove = [
        data_dir.join("logs.sqlite3"),
        data_dir.join("logs.sqlite3-wal"),
        data_dir.join("logs.sqlite3-shm"),
        data_dir.join("machine_code"),
        data_dir.join("config.json"),
    ];
    for file in &data_files_to_remove {
        safe_remove_file(file, protected_ws, report);
    }

    // 2. 清理 home_dir 下的 runtime / state / logs / config.json
    let home_dirs_to_remove = [
        paths.runtime_dir.clone(),
        paths.state_dir.clone(),
        paths.logs_dir.clone(),
    ];
    for dir in &home_dirs_to_remove {
        safe_remove_dir(dir, protected_ws, report);
    }

    safe_remove_file(&paths.config_file, protected_ws, report);
    let default_cfg_in_home = paths.home_dir.join("config.json");
    if !paths_equal_case_aware(&default_cfg_in_home, &paths.config_file) {
        safe_remove_file(&default_cfg_in_home, protected_ws, report);
    }

    // 3. 清理远程调试临时脚本目录与自升级遗留 .old 备份
    safe_remove_dir(debug_scripts_dir, protected_ws, report);
    for exe in exe_paths {
        let backup = backup_path_for(exe);
        safe_remove_file(&backup, protected_ws, report);
    }

    // 4. 清理旧版 Windows 启动项 VBS 残留
    #[cfg(windows)]
    if paths.is_default_home {
        if let Some(vbs) = legacy_windows_startup_vbs() {
            safe_remove_file(&vbs, protected_ws, report);
        }
    }

    // 5. 若 data_dir / home_dir 已清空且不是 workspace 或其祖先，则移除空目录
    remove_if_empty_dir(data_dir, protected_ws, report);
    remove_if_empty_dir(&paths.home_dir, protected_ws, report);

    // 6. 处理 workspace：默认保留，仅当显式 --purge-workspace 时安全删除
    if purge_workspace {
        if is_safe_to_purge_workspace(workspace_dir) {
            if workspace_dir.exists() {
                if let Err(err) = remove_dir_with_retry(workspace_dir) {
                    report.warnings.push(format!(
                        "清理工作区目录失败 ({}): {err}",
                        workspace_dir.display()
                    ));
                } else {
                    let s = workspace_dir.to_string_lossy().into_owned();
                    report.removed_paths.push(s.clone());
                    report.purged_workspace = Some(s);
                }
            }
        } else {
            report.warnings.push(format!(
                "跳过清理受保护的工作区路径（防止误删根/用户主目录）: {}",
                workspace_dir.display()
            ));
        }
    } else if workspace_dir.exists() {
        report.preserved_workspace = Some(workspace_dir.to_string_lossy().into_owned());
    }
}

fn safe_remove_dir(target: &Path, protected_ws: Option<&Path>, report: &mut UninstallReport) {
    if !target.exists() {
        return;
    }
    if let Some(ws) = protected_ws {
        if path_is_same_or_ancestor(target, ws) {
            report.warnings.push(format!(
                "跳过目录 {}（包含受保护的工作区 {}）",
                target.display(),
                ws.display()
            ));
            return;
        }
    }
    match remove_dir_with_retry(target) {
        Ok(()) => report
            .removed_paths
            .push(target.to_string_lossy().into_owned()),
        Err(err) => report
            .warnings
            .push(format!("清理目录失败 ({}): {err}", target.display())),
    }
}

fn safe_remove_file(target: &Path, protected_ws: Option<&Path>, report: &mut UninstallReport) {
    if !target.exists() {
        return;
    }
    if let Some(ws) = protected_ws {
        if path_is_same_or_ancestor(ws, target) {
            return;
        }
    }
    match remove_file_with_retry(target) {
        Ok(()) => report
            .removed_paths
            .push(target.to_string_lossy().into_owned()),
        Err(err) => report
            .warnings
            .push(format!("清理文件失败 ({}): {err}", target.display())),
    }
}

fn remove_if_empty_dir(target: &Path, protected_ws: Option<&Path>, report: &mut UninstallReport) {
    if !target.is_dir() {
        return;
    }
    if let Some(ws) = protected_ws {
        if path_is_same_or_ancestor(target, ws) {
            return;
        }
    }
    if fs::read_dir(target)
        .map(|mut rd| rd.next().is_none())
        .unwrap_or(false)
        && fs::remove_dir(target).is_ok()
    {
        report
            .removed_paths
            .push(target.to_string_lossy().into_owned());
    }
}

fn remove_dir_with_retry(path: &Path) -> std::io::Result<()> {
    let mut last_err = None;
    for _ in 0..10 {
        match fs::remove_dir_all(path) {
            Ok(()) => return Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) => {
                last_err = Some(err);
                std::thread::sleep(Duration::from_millis(150));
            }
        }
    }
    Err(last_err.unwrap_or_else(|| std::io::Error::other("remove_dir_all failed")))
}

fn remove_file_with_retry(path: &Path) -> std::io::Result<()> {
    let mut last_err = None;
    for _ in 0..10 {
        match fs::remove_file(path) {
            Ok(()) => return Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) => {
                last_err = Some(err);
                std::thread::sleep(Duration::from_millis(150));
            }
        }
    }
    Err(last_err.unwrap_or_else(|| std::io::Error::other("remove_file failed")))
}

fn is_safe_to_purge_workspace(ws: &Path) -> bool {
    let abs = resolve_abs_path(ws);
    if abs.parent().is_none() {
        return false;
    }
    let home = user_home_dir();
    if paths_equal_case_aware(&abs, &home) {
        return false;
    }
    let text = abs.to_string_lossy();
    let trimmed = text.trim_end_matches(['\\', '/']);
    if trimmed.len() <= 3 {
        return false;
    }
    true
}

// ============================================================================
// Windows 计划任务与无黑窗 VBS 启动器
// ============================================================================

#[cfg(windows)]
fn install_windows_startup(
    paths: &AgentPaths,
    exe_path: &Path,
    task_name: &str,
    elevated: bool,
) -> Result<()> {
    let vbs_path = paths.state_dir.join("launch-pzagent.vbs");
    write_hidden_vbs_launcher(&vbs_path, exe_path, &paths.home_dir)?;

    let task_command = format!("wscript.exe \"{}\"", vbs_path.display());
    let run_level = if elevated { "HIGHEST" } else { "LIMITED" };

    let mut base_args = vec![
        "/Create".to_owned(),
        "/SC".to_owned(),
        "ONLOGON".to_owned(),
        "/TN".to_owned(),
        task_name.to_owned(),
        "/TR".to_owned(),
        task_command,
        "/F".to_owned(),
        "/RL".to_owned(),
        run_level.to_owned(),
        "/IT".to_owned(),
    ];

    let mut candidates = vec![base_args.clone()];
    for user in build_windows_run_as_users() {
        let mut with_ru = base_args.clone();
        with_ru.push("/RU".to_owned());
        with_ru.push(user);
        candidates.push(with_ru);
    }
    // 兼容部分极老或受限环境不支持 /IT 的情况
    base_args.pop();
    candidates.push(base_args);

    let mut last_err = String::new();
    for args in candidates {
        match run_schtasks(&args) {
            Ok(_) => {
                if paths.is_default_home {
                    if let Some(vbs) = legacy_windows_startup_vbs() {
                        let _ = fs::remove_file(vbs);
                    }
                }
                return Ok(());
            }
            Err(err) => last_err = err,
        }
    }

    Err(anyhow!("创建 Windows 登录自启计划任务失败: {last_err}"))
}

#[cfg(windows)]
fn uninstall_windows_startup(paths: &AgentPaths, task_name: &str, report: &mut UninstallReport) {
    let mut tasks = vec![task_name.to_owned()];
    if paths.is_default_home && task_name.eq_ignore_ascii_case(DEFAULT_SERVICE_NAME) {
        for legacy in LEGACY_WINDOWS_TASK_NAMES {
            if !tasks.iter().any(|t| t.eq_ignore_ascii_case(legacy)) {
                tasks.push((*legacy).to_owned());
            }
        }
    }

    for tn in tasks {
        if is_windows_task_installed(&tn) {
            match run_schtasks(&["/Delete".into(), "/TN".into(), tn.clone(), "/F".into()]) {
                Ok(_) => report
                    .removed_startup_entries
                    .push(format!("Windows Task Scheduler: {tn}")),
                Err(err) => report
                    .warnings
                    .push(format!("删除计划任务 '{tn}' 失败: {err}")),
            }
        }
    }
}

#[cfg(windows)]
fn is_windows_task_installed(task_name: &str) -> bool {
    run_schtasks(&["/Query".into(), "/TN".into(), task_name.to_owned()]).is_ok()
}

#[cfg(windows)]
fn run_schtasks(args: &[String]) -> std::result::Result<String, String> {
    use std::os::windows::process::CommandExt;
    let out = Command::new("schtasks")
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("无法调用 schtasks: {e}"))?;

    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
    if out.status.success() {
        Ok(stdout)
    } else {
        let code = out.status.code().unwrap_or(-1);
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        Err(format!("exit={code} {detail}"))
    }
}

#[cfg(windows)]
fn build_windows_run_as_users() -> Vec<String> {
    let mut out = Vec::new();
    let username = non_empty_env("USERNAME").unwrap_or_default();
    let domain = non_empty_env("USERDOMAIN").unwrap_or_default();
    let computer = non_empty_env("COMPUTERNAME").unwrap_or_default();
    if !username.is_empty() {
        out.push(username.clone());
        if !domain.is_empty() {
            out.push(format!("{domain}\\{username}"));
        }
        if !computer.is_empty() && !computer.eq_ignore_ascii_case(&domain) {
            out.push(format!("{computer}\\{username}"));
        }
    }
    out
}

#[cfg(windows)]
fn legacy_windows_startup_vbs() -> Option<PathBuf> {
    non_empty_env("APPDATA").map(|appdata| {
        PathBuf::from(appdata)
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
            .join("Startup")
            .join("start_pzagent.vbs")
    })
}

/// 生成 UTF-16LE (带 BOM) 隐形 VBS 包装器，兼容 Windows 7/10/11 中文路径且登录不闪现黑窗。
#[cfg_attr(not(windows), allow(dead_code))]
pub fn write_hidden_vbs_launcher(vbs_path: &Path, exe_path: &Path, home_dir: &Path) -> Result<()> {
    if let Some(parent) = vbs_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let cmd = format!(
        "\"{}\" service supervise --home \"{}\"",
        exe_path.display(),
        home_dir.display()
    );
    let escaped = cmd.replace('"', "\"\"");
    let script = format!(
        "Set shell = CreateObject(\"WScript.Shell\")\r\nshell.Run \"{escaped}\", 0, False\r\n"
    );
    let mut bytes = Vec::with_capacity(2 + script.len() * 2);
    bytes.extend_from_slice(&[0xFF, 0xFE]); // UTF-16LE BOM
    for unit in script.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    fs::write(vbs_path, bytes)
        .with_context(|| format!("写入 VBS 启动器失败: {}", vbs_path.display()))?;
    Ok(())
}

// ============================================================================
// Linux systemd user / system 服务管理
// ============================================================================

#[cfg(not(windows))]
fn linux_unit_name(service_name: &str) -> String {
    if service_name.ends_with(".service") {
        service_name.to_owned()
    } else {
        format!("{service_name}.service")
    }
}

#[cfg(not(windows))]
fn linux_unit_file(service_name: &str, system: bool) -> PathBuf {
    let unit = linux_unit_name(service_name);
    if system {
        PathBuf::from("/etc/systemd/system").join(unit)
    } else {
        let cfg_home = non_empty_env("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| user_home_dir().join(".config"));
        cfg_home.join("systemd").join("user").join(unit)
    }
}

#[cfg(not(windows))]
pub fn render_linux_systemd_unit(paths: &AgentPaths, exe_path: &Path, system: bool) -> String {
    let quoted_exe = quote_systemd_arg(&exe_path.to_string_lossy());
    let env_home = quote_systemd_arg(&format!("PZAGENT_HOME={}", paths.home_dir.display()));
    let env_cfg = quote_systemd_arg(&format!("PZAGENT_CONFIG_FILE={}", paths.config_file.display()));

    if system {
        format!(
            "[Unit]\n\
             Description=PzAuto NG Single-Machine Bridge Agent (pzagent)\n\
             After=network-online.target\n\
             Wants=network-online.target\n\n\
             [Service]\n\
             Type=simple\n\
             WorkingDirectory={}\n\
             Environment={env_home}\n\
             Environment={env_cfg}\n\
             ExecStart={quoted_exe} run\n\
             Restart=always\n\
             RestartSec=3\n\
             LimitNOFILE=65535\n\n\
             [Install]\n\
             WantedBy=multi-user.target\n",
            paths.home_dir.display()
        )
    } else {
        format!(
            "[Unit]\n\
             Description=PzAuto NG Single-Machine Bridge Agent (pzagent)\n\
             After=network-online.target graphical-session.target\n\
             Wants=network-online.target\n\n\
             [Service]\n\
             Type=simple\n\
             WorkingDirectory={}\n\
             Environment={env_home}\n\
             Environment={env_cfg}\n\
             PassEnvironment=DISPLAY WAYLAND_DISPLAY XAUTHORITY XDG_RUNTIME_DIR XDG_SESSION_ID XDG_SESSION_TYPE DBUS_SESSION_BUS_ADDRESS\n\
             ExecStart={quoted_exe} run\n\
             Restart=always\n\
             RestartSec=3\n\
             LimitNOFILE=65535\n\n\
             [Install]\n\
             WantedBy=default.target\n",
            paths.home_dir.display()
        )
    }
}

#[cfg(not(windows))]
fn install_linux_startup(
    paths: &AgentPaths,
    exe_path: &Path,
    service_name: &str,
    system: bool,
) -> Result<()> {
    if !has_systemctl() {
        return Err(anyhow!(
            "未找到 systemctl，无法安装 Linux systemd 自启动服务（可手动使用 `pzagent service start` 后台守护运行）"
        ));
    }
    let unit_path = linux_unit_file(service_name, system);
    if let Some(parent) = unit_path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("创建 systemd unit 目录失败: {}", parent.display()))?;
    }
    let content = render_linux_systemd_unit(paths, exe_path, system);
    fs::write(&unit_path, content)
        .with_context(|| format!("写入 systemd unit 失败: {}", unit_path.display()))?;

    let unit_name = linux_unit_name(service_name);
    run_systemctl(system, &["daemon-reload"], true)?;
    run_systemctl(system, &["enable", &unit_name], true)?;
    Ok(())
}

#[cfg(not(windows))]
fn uninstall_linux_startup(
    paths: &AgentPaths,
    service_name: &str,
    is_system: bool,
    report: &mut UninstallReport,
) {
    let unit_name = linux_unit_name(service_name);
    let mut targets: Vec<(bool, String)> = vec![(is_system, unit_name.clone())];
    // 默认卸载时也一并检查另一 scope 与旧版 bootstrap unit，防止残留
    if is_system {
        targets.push((false, unit_name));
    } else if linux_unit_file(service_name, true).is_file() {
        targets.push((true, unit_name));
    }
    if paths.is_default_home && service_name == DEFAULT_SERVICE_NAME {
        targets.push((false, LEGACY_LINUX_UNIT_NAME.to_owned()));
    }

    for (sys_scope, uname) in targets {
        let ufile = linux_unit_file(&uname, sys_scope);
        if !ufile.is_file() {
            continue;
        }
        if has_systemctl() {
            let _ = run_systemctl(sys_scope, &["disable", "--now", &uname], false);
        }
        match fs::remove_file(&ufile) {
            Ok(()) => {
                report.removed_startup_entries.push(format!(
                    "systemd ({}): {}",
                    if sys_scope { "system" } else { "user" },
                    ufile.display()
                ));
            }
            Err(err) => {
                report.warnings.push(format!(
                    "删除 systemd unit 失败 ({}): {err}",
                    ufile.display()
                ));
            }
        }
        if has_systemctl() {
            let _ = run_systemctl(sys_scope, &["daemon-reload"], false);
            let _ = run_systemctl(sys_scope, &["reset-failed", &uname], false);
        }
    }
}

#[cfg(not(windows))]
fn has_systemctl() -> bool {
    Command::new("systemctl")
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(not(windows))]
fn run_systemctl(system: bool, args: &[&str], check: bool) -> Result<String> {
    let mut cmd = Command::new("systemctl");
    if !system {
        cmd.arg("--user");
    }
    cmd.args(args);
    let out = cmd
        .output()
        .with_context(|| format!("执行 systemctl {:?} 失败", args))?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
    if check && !out.status.success() {
        let mode = if system { "systemctl" } else { "systemctl --user" };
        let detail = if !stderr.is_empty() { &stderr } else { &stdout };
        return Err(anyhow!(
            "{mode} {} 失败 (exit={}): {}",
            args.join(" "),
            out.status.code().unwrap_or(-1),
            if detail.is_empty() {
                "请确认当前用户已激活 systemd user session，或改用 --system"
            } else {
                detail
            }
        ));
    }
    Ok(stdout)
}

#[cfg(not(windows))]
fn query_systemd_main_pid(system: bool, unit_name: &str) -> Option<u32> {
    let out = run_systemctl(
        system,
        &["show", "-p", "MainPID", "--value", unit_name],
        false,
    )
    .ok()?;
    let pid = out.trim().parse::<u32>().ok()?;
    if pid > 0 {
        Some(pid)
    } else {
        None
    }
}

#[cfg(not(windows))]
fn quote_systemd_arg(value: &str) -> String {
    let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

// ============================================================================
// 进程管理与通用辅助工具
// ============================================================================

#[cfg(windows)]
fn spawn_detached_supervisor(exe_path: &Path, paths: &AgentPaths) -> Result<()> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError};
    use windows_sys::Win32::System::Threading::{
        CreateProcessW, PROCESS_INFORMATION, STARTUPINFOW,
    };

    fn to_wide_null(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    fn quote_win_arg(arg: &str) -> String {
        if !arg.is_empty() && !arg.chars().any(|c| c == ' ' || c == '\t' || c == '"') {
            return arg.to_owned();
        }
        let mut out = String::from("\"");
        let mut backslashes = 0usize;
        for ch in arg.chars() {
            if ch == '\\' {
                backslashes += 1;
            } else if ch == '"' {
                out.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            } else {
                out.extend(std::iter::repeat_n('\\', backslashes));
                backslashes = 0;
                out.push(ch);
            }
        }
        out.extend(std::iter::repeat_n('\\', backslashes * 2));
        out.push('"');
        out
    }

    let cmdline = format!(
        "{} service supervise --home {}",
        quote_win_arg(&exe_path.to_string_lossy()),
        quote_win_arg(&paths.home_dir.to_string_lossy()),
    );
    let app_wide = to_wide_null(exe_path.as_os_str());
    let mut cmd_wide = to_wide_null(OsStr::new(&cmdline));
    let cwd_wide = to_wide_null(paths.home_dir.as_os_str());

    let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
    si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

    // 关键：显式传入 bInheritHandles = 0 (FALSE)，防止后台守护进程继承调用方的 stdout/stderr 管道，
    // 否则 PowerShell / Python subprocess / SSH 捕获输出时会被永久阻塞。
    let ok = unsafe {
        CreateProcessW(
            app_wide.as_ptr(),
            cmd_wide.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0, // FALSE: do NOT inherit caller handles
            CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS,
            std::ptr::null(),
            cwd_wide.as_ptr(),
            &si,
            &mut pi,
        )
    };
    if ok == 0 {
        let code = unsafe { GetLastError() };
        return Err(anyhow!(
            "启动 pzagent 后台守护进程失败 (CreateProcessW error={code}): {}",
            exe_path.display()
        ));
    }
    unsafe {
        let _ = CloseHandle(pi.hThread);
        let _ = CloseHandle(pi.hProcess);
    }
    Ok(())
}

#[cfg(not(windows))]
fn spawn_detached_supervisor(exe_path: &Path, paths: &AgentPaths) -> Result<()> {
    let mut cmd = Command::new(exe_path);
    cmd.args(["service", "supervise", "--home"])
        .arg(&paths.home_dir)
        .current_dir(&paths.home_dir)
        .env("PZAGENT_HOME", &paths.home_dir)
        .env("PZAGENT_CONFIG_FILE", &paths.config_file)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    cmd.spawn()
        .with_context(|| format!("启动 pzagent 后台守护进程失败: {}", exe_path.display()))?;
    Ok(())
}

fn stop_local_processes(paths: &AgentPaths, data_dir: &Path, exe_paths: &[PathBuf]) -> Vec<u32> {
    let my_pid = std::process::id();

    // 1. 先落盘 stop.flag 阻止 supervisor 在终止 child 期间拉起新进程
    if paths.state_dir.is_dir() {
        let _ = fs::write(stop_flag_path(paths), Utc::now().to_rfc3339());
    }

    let mut targets: Vec<u32> = Vec::new();
    if let Some(rt) = load_runtime_state(paths) {
        if let Some(pid) = rt.supervisor_pid {
            if pid != my_pid && is_pzagent_pid_alive(pid) {
                targets.push(pid);
            }
        }
        if let Some(pid) = rt.child_pid {
            if pid != my_pid && !targets.contains(&pid) && is_pzagent_pid_alive(pid) {
                targets.push(pid);
            }
        }
    }

    // 2. 扫描 sysinfo 捕获未记录到 service.json 的同目录/同二进制残留 pzagent 进程
    let mut sys = System::new();
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing()
            .with_cmd(UpdateKind::Always)
            .with_exe(UpdateKind::Always),
    );
    let home_str = paths.home_dir.to_string_lossy().to_ascii_lowercase();
    let data_str = data_dir.to_string_lossy().to_ascii_lowercase();

    for (pid, proc_) in sys.processes() {
        let pid_u32 = pid.as_u32();
        if pid_u32 == my_pid || targets.contains(&pid_u32) {
            continue;
        }
        if !looks_like_pzagent_process(proc_) {
            continue;
        }
        let cmdline = proc_
            .cmd()
            .iter()
            .map(|s| s.to_string_lossy().to_ascii_lowercase())
            .collect::<Vec<_>>()
            .join(" ");
        let same_exe = proc_
            .exe()
            .map(|e| exe_paths.iter().any(|x| paths_equal_case_aware(e, x)))
            .unwrap_or(false);
        let matches_home = cmdline.contains(&home_str)
            || cmdline.contains(&data_str)
            || (paths.is_default_home
                && same_exe
                && (cmdline.contains(" run")
                    || cmdline.contains(" supervise")
                    || proc_.cmd().len() <= 1));
        if matches_home {
            targets.push(pid_u32);
        }
    }

    let mut stopped = Vec::new();
    for pid in targets {
        terminate_process_tree(pid);
        stopped.push(pid);
    }

    // 3. 等待进程真正退出并释放 SQLite/日志句柄（最多 5 秒）
    if !stopped.is_empty() {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if stopped.iter().all(|p| !is_pzagent_pid_alive(*p)) {
                break;
            }
            std::thread::sleep(Duration::from_millis(150));
        }
    }

    stopped
}

fn is_pzagent_pid_alive(pid: u32) -> bool {
    let mut sys = System::new();
    let target = Pid::from_u32(pid);
    sys.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[target]),
        true,
        ProcessRefreshKind::nothing()
            .with_cmd(UpdateKind::Always)
            .with_exe(UpdateKind::Always),
    );
    sys.process(target)
        .map(looks_like_pzagent_process)
        .unwrap_or(false)
}

fn looks_like_pzagent_process(proc_: &sysinfo::Process) -> bool {
    let name = proc_.name().to_string_lossy().to_ascii_lowercase();
    if name.contains("pzagent") {
        return true;
    }
    if let Some(exe) = proc_.exe() {
        if exe
            .file_name()
            .map(|f| f.to_string_lossy().to_ascii_lowercase().contains("pzagent"))
            .unwrap_or(false)
        {
            return true;
        }
    }
    proc_
        .cmd()
        .first()
        .map(|s| s.to_string_lossy().to_ascii_lowercase().contains("pzagent"))
        .unwrap_or(false)
}

fn terminate_process_tree(pid: u32) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let _ = Command::new("taskkill")
            .args(["/F", "/T", "/PID", &pid.to_string()])
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(not(windows))]
    {
        let mut sys = System::new();
        let target = Pid::from_u32(pid);
        sys.refresh_processes_specifics(
            ProcessesToUpdate::Some(&[target]),
            true,
            ProcessRefreshKind::nothing(),
        );
        if let Some(p) = sys.process(target) {
            let _ = p.kill_with(sysinfo::Signal::Term);
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            sys.refresh_processes_specifics(
                ProcessesToUpdate::Some(&[target]),
                true,
                ProcessRefreshKind::nothing(),
            );
            if sys.process(target).is_none() {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        if let Some(p) = sys.process(target) {
            let _ = p.kill();
        }
    }
}

fn runtime_state_path(paths: &AgentPaths) -> PathBuf {
    paths.state_dir.join("service.json")
}

fn stop_flag_path(paths: &AgentPaths) -> PathBuf {
    paths.state_dir.join("stop.flag")
}

fn load_runtime_state(paths: &AgentPaths) -> Option<ServiceRuntimeState> {
    let raw = fs::read_to_string(runtime_state_path(paths)).ok()?;
    serde_json::from_str(&raw).ok()
}

fn save_runtime_state(paths: &AgentPaths, state: &ServiceRuntimeState) {
    let path = runtime_state_path(paths);
    if let Ok(body) = serde_json::to_string_pretty(state) {
        let _ = fs::write(path, body);
    }
}

fn normalize_service_name(explicit: Option<&str>, cfg: &StoredConfig) -> String {
    explicit
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            cfg.service_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .unwrap_or(DEFAULT_SERVICE_NAME)
        .to_owned()
}

fn current_canonical_exe() -> Result<PathBuf> {
    let cur = std::env::current_exe().context("定位当前 pzagent 可执行文件失败")?;
    Ok(strip_old_suffix(&cur))
}

fn strip_old_suffix(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(stripped) = s.strip_suffix(".old") {
        PathBuf::from(stripped)
    } else {
        path.to_path_buf()
    }
}

fn backup_path_for(target: &Path) -> PathBuf {
    let mut os = target.as_os_str().to_os_string();
    os.push(".old");
    PathBuf::from(os)
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

// ============================================================================
// 简单无依赖轮转日志写入器（供 supervise 收集子进程输出）
// ============================================================================

struct RotatingLogFile {
    path: PathBuf,
    max_bytes: u64,
    backup_count: usize,
}

impl RotatingLogFile {
    fn new(path: PathBuf, max_bytes: u64, backup_count: usize) -> Self {
        Self {
            path,
            max_bytes,
            backup_count,
        }
    }

    fn write_line(&mut self, line: &str) {
        if let Some(parent) = self.path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(meta) = fs::metadata(&self.path) {
            if meta.len() >= self.max_bytes {
                self.rotate();
            }
        }
        if let Ok(mut file) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
        {
            let _ = writeln!(file, "{line}");
        }
    }

    fn rotate(&self) {
        for idx in (1..=self.backup_count).rev() {
            let dst = rotated_path(&self.path, idx);
            if idx == self.backup_count {
                let _ = fs::remove_file(&dst);
            }
            if idx > 1 {
                let src = rotated_path(&self.path, idx - 1);
                if src.exists() {
                    let _ = fs::rename(&src, &dst);
                }
            }
        }
        if self.path.exists() {
            let _ = fs::rename(&self.path, rotated_path(&self.path, 1));
        }
    }
}

fn rotated_path(base: &Path, index: usize) -> PathBuf {
    let mut os = base.as_os_str().to_os_string();
    os.push(format!(".{index}"));
    PathBuf::from(os)
}

fn log_supervisor(writer: &Arc<Mutex<RotatingLogFile>>, msg: &str) {
    if let Ok(mut guard) = writer.lock() {
        guard.write_line(&format!("{} [supervisor] {msg}", Utc::now().to_rfc3339()));
    }
}

fn forward_stream<R: std::io::Read>(reader: R, writer: Arc<Mutex<RotatingLogFile>>) {
    let mut buf = BufReader::new(reader);
    let mut raw = Vec::new();
    loop {
        raw.clear();
        match buf.read_until(b'\n', &mut raw) {
            Ok(0) | Err(_) => break,
            Ok(_) => {
                while matches!(raw.last(), Some(b'\n' | b'\r')) {
                    raw.pop();
                }
                let line = String::from_utf8_lossy(&raw);
                if let Ok(mut guard) = writer.lock() {
                    guard.write_line(&line);
                }
            }
        }
    }
}

#[allow(dead_code)]
fn _touch_file_type(_: File) {}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn uninstall_cleanup_removes_all_temp_and_runtime_while_preserving_workspace() {
        let root = std::env::temp_dir().join(format!("pzagent-uninstall-test-{}", Uuid::new_v4()));
        let home_dir = root.join("home");
        let data_dir = home_dir.join("data");
        let workspace_dir = root.join("workspace");
        let debug_dir = root.join("debug-scripts");
        let fake_exe = root.join("pzagent.exe");
        let fake_exe_old = backup_path_for(&fake_exe);

        // 构造所有运行态与临时产物 + 受保护工作区文件
        fs::create_dir_all(data_dir.join("executions").join("exec-1")).unwrap();
        fs::write(data_dir.join("executions").join("exec-1").join("spec.json"), "{}").unwrap();
        fs::create_dir_all(data_dir.join("updates")).unwrap();
        fs::write(data_dir.join("updates").join("staged.bin"), "bin").unwrap();
        fs::create_dir_all(data_dir.join("runtime").join("releases")).unwrap();
        fs::write(data_dir.join("logs.sqlite3"), "db").unwrap();
        fs::write(data_dir.join("logs.sqlite3-wal"), "wal").unwrap();
        fs::write(data_dir.join("logs.sqlite3-shm"), "shm").unwrap();
        fs::write(data_dir.join("machine_code"), "ng-123456").unwrap();

        fs::create_dir_all(home_dir.join("runtime").join("releases").join("v0")).unwrap();
        fs::write(home_dir.join("runtime").join("current.json"), "{}").unwrap();
        fs::create_dir_all(home_dir.join("state")).unwrap();
        fs::write(home_dir.join("state").join("launch-pzagent.vbs"), "vbs").unwrap();
        fs::write(home_dir.join("state").join("service.json"), "{}").unwrap();
        fs::create_dir_all(home_dir.join("logs")).unwrap();
        fs::write(home_dir.join("logs").join("pzagent.log"), "log").unwrap();
        fs::write(home_dir.join("config.json"), "{}").unwrap();

        fs::create_dir_all(&debug_dir).unwrap();
        fs::write(debug_dir.join("debug-1.ps1"), "echo hi").unwrap();
        fs::write(&fake_exe, "exe").unwrap();
        fs::write(&fake_exe_old, "old-exe").unwrap();

        fs::create_dir_all(workspace_dir.join("my-repo")).unwrap();
        let ws_keep_file = workspace_dir.join("my-repo").join("test_a.py");
        fs::write(&ws_keep_file, "def test_ok(): pass").unwrap();

        let paths = AgentPaths {
            config_file: home_dir.join("config.json"),
            logs_dir: home_dir.join("logs"),
            state_dir: home_dir.join("state"),
            runtime_dir: home_dir.join("runtime"),
            home_dir: home_dir.clone(),
            is_default_home: false,
        };

        let mut report = UninstallReport::default();
        cleanup_runtime_and_temp_files(
            &paths,
            &data_dir,
            &workspace_dir,
            std::slice::from_ref(&fake_exe),
            &debug_dir,
            false,
            &mut report,
        );

        // 验证全部临时与 runtime 均被清除
        assert!(!data_dir.exists(), "data_dir should be fully cleaned");
        assert!(!home_dir.exists(), "empty home_dir should be cleaned");
        assert!(!debug_dir.exists(), "debug_scripts_dir should be cleaned");
        assert!(!fake_exe_old.exists(), ".old backup binary should be cleaned");
        assert!(fake_exe.exists(), "current binary itself must remain intact");

        // 验证 workspace 默认完整保留
        assert!(ws_keep_file.is_file(), "workspace must be preserved by default");
        assert!(report.preserved_workspace.is_some());
        assert!(report.purged_workspace.is_none());

        // 若显式传入 purge_workspace=true，则一并删除 workspace
        let mut purge_report = UninstallReport::default();
        cleanup_runtime_and_temp_files(
            &paths,
            &data_dir,
            &workspace_dir,
            std::slice::from_ref(&fake_exe),
            &debug_dir,
            true,
            &mut purge_report,
        );
        assert!(!workspace_dir.exists(), "workspace should be removed when purge_workspace=true");
        assert!(purge_report.purged_workspace.is_some());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn uninstall_preserves_workspace_even_when_nested_inside_home_dir() {
        let root = std::env::temp_dir().join(format!("pzagent-nested-ws-{}", Uuid::new_v4()));
        let home_dir = root.join("PZAgent");
        let data_dir = home_dir.join("data");
        let workspace_dir = home_dir.join("workspace");
        let debug_dir = root.join("debug");

        fs::create_dir_all(home_dir.join("runtime")).unwrap();
        fs::create_dir_all(data_dir.join("executions")).unwrap();
        fs::create_dir_all(&workspace_dir).unwrap();
        let keep = workspace_dir.join("keep.txt");
        fs::write(&keep, "important").unwrap();

        let paths = AgentPaths {
            config_file: home_dir.join("config.json"),
            logs_dir: home_dir.join("logs"),
            state_dir: home_dir.join("state"),
            runtime_dir: home_dir.join("runtime"),
            home_dir: home_dir.clone(),
            is_default_home: false,
        };

        let mut report = UninstallReport::default();
        cleanup_runtime_and_temp_files(
            &paths,
            &data_dir,
            &workspace_dir,
            &[],
            &debug_dir,
            false,
            &mut report,
        );

        assert!(!home_dir.join("runtime").exists());
        assert!(!data_dir.exists());
        assert!(keep.is_file(), "nested workspace must remain untouched!");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn hidden_vbs_launcher_writes_utf16le_bom_and_escaped_command() {
        let dir = std::env::temp_dir().join(format!("pzagent-vbs-test-{}", Uuid::new_v4()));
        let vbs = dir.join("launch.vbs");
        let exe = PathBuf::from(r"C:\测试 目录\pzagent.exe");
        let home = PathBuf::from(r"C:\Users\测试\AppData\Local\PZAgent");

        write_hidden_vbs_launcher(&vbs, &exe, &home).unwrap();
        let bytes = fs::read(&vbs).unwrap();
        assert_eq!(&bytes[..2], &[0xFF, 0xFE]);
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let decoded = String::from_utf16(&units).unwrap();
        assert!(decoded.contains("WScript.Shell"));
        assert!(decoded.contains("service supervise --home"));
        assert!(decoded.contains("C:\\测试 目录\\pzagent.exe"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(not(windows))]
    #[test]
    fn linux_systemd_unit_renders_user_and_system_modes() {
        let paths = AgentPaths {
            home_dir: PathBuf::from("/home/qa/.local/share/PZAgent"),
            config_file: PathBuf::from("/home/qa/.local/share/PZAgent/config.json"),
            logs_dir: PathBuf::from("/home/qa/.local/share/PZAgent/logs"),
            state_dir: PathBuf::from("/home/qa/.local/share/PZAgent/state"),
            runtime_dir: PathBuf::from("/home/qa/.local/share/PZAgent/runtime"),
            is_default_home: true,
        };
        let user_unit = render_linux_systemd_unit(&paths, Path::new("/usr/local/bin/pzagent"), false);
        assert!(user_unit.contains("PassEnvironment=DISPLAY"));
        assert!(user_unit.contains("WantedBy=default.target"));
        assert!(user_unit.contains("ExecStart=\"/usr/local/bin/pzagent\" run"));

        let sys_unit = render_linux_systemd_unit(&paths, Path::new("/usr/local/bin/pzagent"), true);
        assert!(sys_unit.contains("WantedBy=multi-user.target"));
        assert!(!sys_unit.contains("PassEnvironment="));
    }
}
