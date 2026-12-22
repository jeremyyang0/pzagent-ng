mod bridge;
mod config;
mod control_server;
mod debugger;
mod file_service;
mod git;
mod log_spool;
mod machine;
mod open_run_client;
mod operation_gate;
mod platform_client;
mod protocol;
mod rfb;
mod screen_capture;
mod script_runner;
mod service;
mod state;
mod terminal;
mod updater;
mod workspace_guard;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use chrono::Utc;
use clap::{Parser, Subcommand};
use tokio::sync::Notify;
use tracing::{error, info, warn};
use uuid::Uuid;

use crate::bridge::BridgeExecutor;
use crate::config::{AgentConfig, AgentPaths, StoredConfig};
use crate::control_server::{build_router, ControlServerContext};
use crate::debugger::CommandDebugger;
use crate::file_service::FileService;
use crate::log_spool::LogSpool;
use crate::machine::{MachineInfo, TelemetryCache};
use crate::operation_gate::OperationGate;
use crate::platform_client::{PlatformClient, PlatformConflictError};
use crate::protocol::{
    MachineHeartbeatRequest, MachineRegisterRequest, BRIDGE_PROTOCOL_VERSION,
};
use crate::rfb::{RfbConfig, RfbManager};
use crate::service::{
    build_status, install_service, restart_service, run_supervisor, start_service, stop_service,
    uninstall_service, ServiceControlOptions, ServiceInstallOptions, ServiceUninstallOptions,
};
use crate::state::AgentState;
use crate::terminal::TerminalManager;
use crate::updater::cleanup_stale_backup_binary;

#[derive(Debug, Parser)]
#[command(name = "pzagent", version, about = "TestX NG 纯桥接单机执行端（Rust）")]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// 启动 Agent 控制面与平台心跳循环（前台运行）
    Run,
    /// 打印版本、协议与当前本机指纹信息
    Version,
    /// 本地配置文件管理（init / show / set）
    Config {
        #[command(subcommand)]
        action: ConfigCommands,
    },
    /// 系统自启动与后台服务管理（install / uninstall / start / stop / restart / status）
    Service {
        #[command(subcommand)]
        action: ServiceCommands,
    },
}

#[derive(Debug, Subcommand)]
enum ConfigCommands {
    /// 初始化本地配置文件（config.json）
    Init {
        /// 自定义服务根目录（默认 %LOCALAPPDATA%\PZAgent 或 ~/.local/share/PZAgent）
        #[arg(long)]
        home: Option<PathBuf>,
    },
    /// 查看当前本地配置
    Show {
        /// 自定义服务根目录
        #[arg(long)]
        home: Option<PathBuf>,
    },
    /// 修改单个本地配置项（如 platform_url、workspace_dir、api_port）
    Set {
        /// 配置键名（支持 platform_url, machine_code, bind_host, api_port, advertise_host, workspace_dir, data_dir, heartbeat_interval_secs, pip_index_url, allow_full_disk_files）
        key: String,
        /// 配置值
        value: String,
        /// 自定义服务根目录
        #[arg(long)]
        home: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum ServiceCommands {
    /// 安装开机/登录后自启动服务（Windows 交互桌面计划任务 / Linux systemd）
    Install {
        /// TestX 平台地址（如 http://192.168.1.10:18090）
        #[arg(long)]
        platform_url: Option<String>,
        /// 控制面监听端口（默认 19700）
        #[arg(long)]
        api_port: Option<u16>,
        /// 控制面绑定网卡（默认 0.0.0.0）
        #[arg(long)]
        bind_host: Option<String>,
        /// 显式对外回连地址（留空自动探测）
        #[arg(long)]
        advertise_host: Option<String>,
        /// 显式固定机器码（留空基于物理网卡 MAC 自动稳定生成）
        #[arg(long)]
        machine_code: Option<String>,
        /// 测试项目工作区目录（默认 ~/PZAgent/workspace）
        #[arg(long)]
        workspace_dir: Option<PathBuf>,
        /// 运行数据与临时目录（默认 <home>/data）
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// 心跳间隔秒数（默认 10）
        #[arg(long)]
        heartbeat_interval: Option<u64>,
        /// 可选内网 pip 包源地址
        #[arg(long)]
        pip_index_url: Option<String>,
        /// 是否允许远程文件服务访问全盘（true/false）
        #[arg(long)]
        allow_full_disk_files: Option<bool>,
        /// 自定义服务根目录
        #[arg(long)]
        home: Option<PathBuf>,
        /// 自定义计划任务名（Windows 默认 PZAgent）或 systemd 服务名（Linux 默认 pzagent）
        #[arg(long)]
        service_name: Option<String>,
        /// [Linux] 安装为系统级 systemd 服务（/etc/systemd/system/），默认安装为用户级服务
        #[arg(long)]
        system: bool,
        /// [Windows] 以最高权限（/RL HIGHEST）注册登录计划任务
        #[arg(long)]
        elevated: bool,
        /// 安装完成后立即在后台启动服务
        #[arg(long)]
        start: bool,
    },
    /// 停止服务、卸载自启动项并彻底清理所有临时文件与 runtime（默认保留 workspace）
    Uninstall {
        /// 自定义服务根目录
        #[arg(long)]
        home: Option<PathBuf>,
        /// 指定待卸载的服务名/计划任务名
        #[arg(long)]
        service_name: Option<String>,
        /// [Linux] 卸载系统级 systemd 服务
        #[arg(long)]
        system: bool,
        /// 同时删除 workspace 工作区目录（默认保留 workspace）
        #[arg(long)]
        purge_workspace: bool,
    },
    /// 后台启动服务
    Start {
        #[arg(long)]
        home: Option<PathBuf>,
        #[arg(long)]
        service_name: Option<String>,
        #[arg(long)]
        system: bool,
    },
    /// 停止后台运行中的服务
    Stop {
        #[arg(long)]
        home: Option<PathBuf>,
        #[arg(long)]
        service_name: Option<String>,
        #[arg(long)]
        system: bool,
    },
    /// 重启服务
    Restart {
        #[arg(long)]
        home: Option<PathBuf>,
        #[arg(long)]
        service_name: Option<String>,
        #[arg(long)]
        system: bool,
    },
    /// 查看服务安装与运行状态（JSON 输出）
    Status {
        #[arg(long)]
        home: Option<PathBuf>,
        #[arg(long)]
        service_name: Option<String>,
        #[arg(long)]
        system: bool,
    },
    /// 内部后台守护循环（供计划任务/后台启动调用）
    #[command(hide = true)]
    Supervise {
        #[arg(long)]
        home: Option<PathBuf>,
    },
}

fn main() -> Result<()> {
    // 必须在任何 Win32 UI / GDI 调用前声明进程 DPI 感知，确保高分屏抓屏与鼠标注入 1:1 对齐
    screen_capture::ensure_windows_dpi_awareness();
    let cli = Cli::parse();
    match cli.command.unwrap_or(Commands::Run) {
        Commands::Version => {
            println!(
                "pzagent {} (bridge_protocol=v{})",
                env!("CARGO_PKG_VERSION"),
                BRIDGE_PROTOCOL_VERSION
            );
            Ok(())
        }
        Commands::Config { action } => handle_config_command(action),
        Commands::Service { action } => handle_service_command(action),
        Commands::Run => {
            tracing_subscriber::fmt()
                .with_env_filter(
                    tracing_subscriber::EnvFilter::try_from_default_env()
                        .unwrap_or_else(|_| "pzagent=info,pzproc_core=info".into()),
                )
                .init();
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            rt.block_on(run_agent())
        }
    }
}

fn handle_config_command(action: ConfigCommands) -> Result<()> {
    match action {
        ConfigCommands::Init { home } => {
            let paths = AgentPaths::resolve(home.as_deref());
            let mut cfg = StoredConfig::load_from(&paths.config_file, &paths.home_dir)?;
            cfg.normalize(&paths.home_dir);
            cfg.save_to(&paths.config_file)?;
            println!("配置已初始化: {}", paths.config_file.display());
            Ok(())
        }
        ConfigCommands::Show { home } => {
            let paths = AgentPaths::resolve(home.as_deref());
            let cfg = StoredConfig::load_from(&paths.config_file, &paths.home_dir)?;
            let out = serde_json::json!({
                "home_dir": paths.home_dir.to_string_lossy(),
                "config_file": paths.config_file.to_string_lossy(),
                "exists": paths.config_file.is_file(),
                "config": cfg,
            });
            println!("{}", serde_json::to_string_pretty(&out)?);
            Ok(())
        }
        ConfigCommands::Set { key, value, home } => {
            let paths = AgentPaths::resolve(home.as_deref());
            let mut cfg = StoredConfig::load_from(&paths.config_file, &paths.home_dir)?;
            cfg.set_field(&key, &value)?;
            cfg.normalize(&paths.home_dir);
            cfg.save_to(&paths.config_file)?;
            println!("{key} 已更新 ({})", paths.config_file.display());
            Ok(())
        }
    }
}

fn handle_service_command(action: ServiceCommands) -> Result<()> {
    match action {
        ServiceCommands::Install {
            platform_url,
            api_port,
            bind_host,
            advertise_host,
            machine_code,
            workspace_dir,
            data_dir,
            heartbeat_interval,
            pip_index_url,
            allow_full_disk_files,
            home,
            service_name,
            system,
            elevated,
            start,
        } => {
            let status = install_service(ServiceInstallOptions {
                home,
                platform_url,
                machine_code,
                bind_host,
                api_port,
                advertise_host,
                workspace_dir,
                data_dir,
                heartbeat_interval_secs: heartbeat_interval,
                pip_index_url,
                allow_full_disk_files,
                service_name,
                system,
                elevated,
                start_now: start,
            })?;
            println!(
                "已安装自启动服务 '{}'（scope={}，config={}）",
                status.service_name, status.service_scope, status.config_file
            );
            if status.running {
                println!(
                    "服务已启动并运行中（platform={}，port={}，log={}）",
                    status.platform_url, status.api_port, status.log_file
                );
            } else {
                println!("如需立即后台启动可执行: pzagent service start");
            }
            Ok(())
        }
        ServiceCommands::Uninstall {
            home,
            service_name,
            system,
            purge_workspace,
        } => {
            let report = uninstall_service(ServiceUninstallOptions {
                home,
                service_name,
                system,
                purge_workspace,
            })?;
            println!("已卸载 pzagent 自启动服务并清理临时文件与 runtime：");
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
        ServiceCommands::Start {
            home,
            service_name,
            system,
        } => {
            let status = start_service(ServiceControlOptions {
                home,
                service_name,
                system,
            })?;
            println!(
                "pzagent 服务已启动（running={}，supervisor_pid={:?}，child_pid={:?}，log={}）",
                status.running, status.supervisor_pid, status.child_pid, status.log_file
            );
            Ok(())
        }
        ServiceCommands::Stop {
            home,
            service_name,
            system,
        } => {
            let stopped = stop_service(ServiceControlOptions {
                home,
                service_name,
                system,
            })?;
            if stopped.is_empty() {
                println!("pzagent 服务已停止（未检测到运行中的实例）");
            } else {
                println!("pzagent 服务已停止（已终止 PID: {:?}）", stopped);
            }
            Ok(())
        }
        ServiceCommands::Restart {
            home,
            service_name,
            system,
        } => {
            let status = restart_service(ServiceControlOptions {
                home,
                service_name,
                system,
            })?;
            println!(
                "pzagent 服务已重启（running={}，supervisor_pid={:?}，child_pid={:?}）",
                status.running, status.supervisor_pid, status.child_pid
            );
            Ok(())
        }
        ServiceCommands::Status {
            home,
            service_name,
            system,
        } => {
            let status = build_status(ServiceControlOptions {
                home,
                service_name,
                system,
            })?;
            println!("{}", serde_json::to_string_pretty(&status)?);
            Ok(())
        }
        ServiceCommands::Supervise { home } => run_supervisor(home.as_deref()),
    }
}

async fn run_agent() -> Result<()> {
    // 清理上次 Windows 原子自升级遗留的 .old 备份文件
    cleanup_stale_backup_binary();

    let config = Arc::new(AgentConfig::from_env());
    tokio::fs::create_dir_all(&config.workspace_dir).await?;
    tokio::fs::create_dir_all(&config.data_dir).await?;

    let agent_instance_id = Uuid::new_v4().to_string();
    let state = Arc::new(AgentState::new(agent_instance_id.clone()));
    let gate = OperationGate::new();
    let shutdown_notify = Arc::new(Notify::new());
    let platform = PlatformClient::new(config.platform_url.clone())?;
    let log_spool = Arc::new(LogSpool::open(&config.data_dir.join("logs.sqlite3"))?);

    let executor = BridgeExecutor::new(
        Arc::clone(&config),
        Arc::clone(&state),
        platform.clone(),
        Arc::clone(&log_spool),
    );
    let debugger = CommandDebugger::new(config.workspace_dir.clone());
    let files = FileService::new(config.workspace_dir.clone(), config.allow_full_disk_files);

    let initial_info = MachineInfo::collect(&config.platform_url);
    let initial_hostname = initial_info.hostname.clone();
    let telemetry = Arc::new(TelemetryCache::start(
        initial_info,
        config.platform_url.clone(),
        config.advertise_host.clone(),
        config.workspace_dir.clone(),
        Duration::from_secs(config.heartbeat_interval_secs),
    ));
    let console_token = config.console_token.clone().unwrap_or_else(|| {
        format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
    });
    let terminal = TerminalManager::new(config.workspace_dir.clone(), console_token.clone());
    let rfb = RfbManager::new(RfbConfig {
        enabled: config.rfb_enabled,
        max_fps: config.rfb_max_fps,
        jpeg_quality: config.rfb_jpeg_quality,
        desktop_name: format!("{} ({})", initial_hostname, config.machine_code),
        console_token,
        upstream_tcp: config.rfb_upstream_tcp.clone(),
    });

    let router = build_router(ControlServerContext {
        config: Arc::clone(&config),
        state: Arc::clone(&state),
        executor,
        gate: Arc::clone(&gate),
        debugger,
        files,
        rfb: rfb.clone(),
        terminal,
        shutdown_notify: Arc::clone(&shutdown_notify),
    });

    let bind_addr: SocketAddr = format!("{}:{}", config.bind_host, config.api_port).parse()?;
    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    info!(
        machine_code = %config.machine_code,
        agent_instance_id = %agent_instance_id,
        %bind_addr,
        platform_url = %config.platform_url,
        "pzagent 控制面已启动"
    );

    // 启动周期心跳循环（零阻塞读取后台遥测缓存，内建首次注册、IP/主机名变更自愈与失败快速退避重试）
    let hb_cfg = Arc::clone(&config);
    let hb_state = Arc::clone(&state);
    let hb_gate = Arc::clone(&gate);
    let hb_platform = platform.clone();
    let hb_telemetry = Arc::clone(&telemetry);
    let hb_rfb = rfb.clone();
    tokio::spawn(async move {
        let mut interval =
            tokio::time::interval(Duration::from_secs(hb_cfg.heartbeat_interval_secs));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut registered_identity: Option<(String, String)> = None;

        loop {
            interval.tick().await;
            let tele = hb_telemetry.current();
            let current_identity = (tele.advertise_host.clone(), tele.hostname.clone());

            // 首次启动未注册成功，或检测到 DHCP IP / 主机名变更时自动向平台重注册自愈
            if registered_identity.as_ref() != Some(&current_identity) {
                let reg_req = MachineRegisterRequest {
                    machine_code: hb_cfg.machine_code.clone(),
                    protocol_version: BRIDGE_PROTOCOL_VERSION,
                    agent_instance_id: hb_state.agent_instance_id.clone(),
                    agent_version: env!("CARGO_PKG_VERSION").to_owned(),
                    hostname: tele.hostname.clone(),
                    os_type: tele.os_type.clone(),
                    os_raw: tele.os_raw.clone(),
                    arch: tele.arch.clone(),
                    advertise_host: tele.advertise_host.clone(),
                    api_port: hb_cfg.api_port,
                    mac_address: tele.mac_address.clone(),
                    mac_addresses: tele.mac_addresses.clone(),
                    rfb_available: hb_rfb.is_enabled(),
                    console_token: hb_rfb
                        .is_enabled()
                        .then(|| hb_rfb.console_token().to_owned()),
                };
                match hb_platform.register(&reg_req).await {
                    Ok(_) => {
                        if registered_identity.is_some() {
                            info!(
                                advertise_host = %tele.advertise_host,
                                hostname = %tele.hostname,
                                "检测到机器网络或主机名变更，已自动向平台重注册自愈"
                            );
                        } else {
                            info!(
                                advertise_host = %tele.advertise_host,
                                mac = ?tele.mac_address,
                                os_type = %tele.os_type,
                                "向平台注册成功"
                            );
                        }
                        registered_identity = Some(current_identity);
                    }
                    Err(err) => {
                        if err.is::<PlatformConflictError>() {
                            error!(
                                %err,
                                machine_code = %hb_cfg.machine_code,
                                "向平台注册被拒绝（machine_code / MAC 冲突），请检查克隆机或重复机器码配置"
                            );
                        } else {
                            warn!(%err, "向平台注册失败，将继续发送心跳并在下一周期重试");
                        }
                    }
                }
            }

            // 失败时最多执行 2 次快速重试（每次间隔 2s），避免瞬时网络抖动打穿平台超时窗口
            let max_attempts = if hb_cfg.heartbeat_interval_secs >= 6 {
                3
            } else {
                2
            };
            for attempt in 1..=max_attempts {
                let fresh_tele = if attempt == 1 {
                    tele.clone()
                } else {
                    hb_telemetry.current()
                };
                let snap = hb_state.snapshot().await;
                let gate_status = hb_gate.status().await;
                let execution_status =
                    if gate_status.maintenance && snap.current_execution_id.is_none() {
                        "maintenance".to_owned()
                    } else {
                        snap.execution_status
                    };

                let req = MachineHeartbeatRequest {
                    machine_code: hb_cfg.machine_code.clone(),
                    protocol_version: BRIDGE_PROTOCOL_VERSION,
                    agent_instance_id: hb_state.agent_instance_id.clone(),
                    agent_sync_version: hb_state.next_sync_version(),
                    execution_status,
                    current_execution_id: snap.current_execution_id,
                    current_task_id: snap.current_task_id,
                    screen_available: fresh_tele.screen_available,
                    screen_reason: fresh_tele.screen_reason,
                    hostname: fresh_tele.hostname,
                    advertise_host: fresh_tele.advertise_host,
                    api_port: hb_cfg.api_port,
                    mac_address: fresh_tele.mac_address,
                    mac_addresses: fresh_tele.mac_addresses,
                    resources: fresh_tele.resources,
                    rfb_available: hb_rfb.is_enabled(),
                    console_token: hb_rfb
                        .is_enabled()
                        .then(|| hb_rfb.console_token().to_owned()),
                    timestamp: Utc::now(),
                };

                match hb_platform.heartbeat(&req).await {
                    Ok(resp) => {
                        for cancel_id in resp.cancel_execution_ids {
                            warn!(execution_id = %cancel_id, "收到平台心跳下发的僵尸执行回收指令");
                            hb_state.cancel(&cancel_id).await;
                        }
                        break;
                    }
                    Err(err) => {
                        if err.is::<PlatformConflictError>() {
                            error!(
                                %err,
                                machine_code = %hb_cfg.machine_code,
                                "心跳被平台 409 拒绝（machine_code / MAC 冲突），请检查克隆机或重复机器码配置"
                            );
                            break;
                        }
                        if attempt < max_attempts {
                            warn!(
                                %err,
                                attempt,
                                max_attempts,
                                "心跳上报失败，2 秒后快速重试"
                            );
                            tokio::time::sleep(Duration::from_secs(2)).await;
                        } else {
                            warn!(%err, attempt, "心跳上报失败，等待下一心跳周期");
                        }
                    }
                }
            }
        }
    });

    let shutdown_for_server = Arc::clone(&shutdown_notify);
    axum::serve(listener, router)
        .with_graceful_shutdown(async move {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {
                    info!("收到 Ctrl+C 停止信号，正在关闭 pzagent");
                }
                _ = shutdown_for_server.notified() => {
                    info!("收到自升级优雅退出信号，正在关闭 pzagent 以拉起新版本");
                }
            }
        })
        .await?;

    telemetry.stop();
    Ok(())
}
