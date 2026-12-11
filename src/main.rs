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
mod script_runner;
mod state;
mod updater;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use chrono::Utc;
use clap::{Parser, Subcommand};
use tokio::sync::Notify;
use tracing::{info, warn};
use uuid::Uuid;

use crate::bridge::BridgeExecutor;
use crate::config::AgentConfig;
use crate::control_server::{build_router, ControlServerContext};
use crate::debugger::CommandDebugger;
use crate::file_service::FileService;
use crate::log_spool::LogSpool;
use crate::machine::{
    detect_advertise_host, detect_screen_availability, MachineInfo, ResourceSampler,
};
use crate::operation_gate::OperationGate;
use crate::platform_client::PlatformClient;
use crate::protocol::{
    MachineHeartbeatRequest, MachineRegisterRequest, BRIDGE_PROTOCOL_VERSION,
};
use crate::state::AgentState;
use crate::updater::cleanup_stale_backup_binary;

#[derive(Debug, Parser)]
#[command(name = "pzagent", version, about = "TestX NG 纯桥接单机执行端（Rust）")]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// 启动 Agent 控制面与平台心跳循环
    Run,
    /// 打印版本、协议与当前本机指纹信息
    Version,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "pzagent=info,pzproc_core=info".into()),
        )
        .init();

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
        Commands::Run => run_agent().await,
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
    let sampler = Arc::new(ResourceSampler::new());

    let executor = BridgeExecutor::new(
        Arc::clone(&config),
        Arc::clone(&state),
        platform.clone(),
        Arc::clone(&log_spool),
    );
    let debugger = CommandDebugger::new(config.workspace_dir.clone());
    let files = FileService::new(config.workspace_dir.clone(), config.allow_full_disk_files);

    let router = build_router(ControlServerContext {
        config: Arc::clone(&config),
        state: Arc::clone(&state),
        executor,
        gate: Arc::clone(&gate),
        debugger,
        files,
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

    // 启动周期心跳循环（内建首次注册与 IP/主机名变更自愈重注册）
    let hb_cfg = Arc::clone(&config);
    let hb_state = Arc::clone(&state);
    let hb_gate = Arc::clone(&gate);
    let hb_platform = platform.clone();
    let hb_sampler = Arc::clone(&sampler);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(hb_cfg.heartbeat_interval_secs));
        let mut registered_identity: Option<(String, String)> = None;

        loop {
            interval.tick().await;
            let info = MachineInfo::collect(&hb_cfg.platform_url);
            let advertise_host =
                detect_advertise_host(hb_cfg.advertise_host.as_deref(), &hb_cfg.platform_url);
            let current_identity = (advertise_host.clone(), info.hostname.clone());

            // 首次启动未注册成功，或检测到 DHCP IP / 主机名变更时自动向平台重注册自愈
            if registered_identity.as_ref() != Some(&current_identity) {
                let reg_req = MachineRegisterRequest {
                    machine_code: hb_cfg.machine_code.clone(),
                    protocol_version: BRIDGE_PROTOCOL_VERSION,
                    agent_instance_id: hb_state.agent_instance_id.clone(),
                    agent_version: env!("CARGO_PKG_VERSION").to_owned(),
                    hostname: info.hostname.clone(),
                    os_type: info.os_type.clone(),
                    os_raw: info.os_raw.clone(),
                    arch: info.arch.clone(),
                    advertise_host: advertise_host.clone(),
                    api_port: hb_cfg.api_port,
                    mac_address: info.mac_address.clone(),
                    mac_addresses: info.mac_addresses.clone(),
                };
                match hb_platform.register(&reg_req).await {
                    Ok(_) => {
                        if registered_identity.is_some() {
                            info!(
                                advertise_host = %advertise_host,
                                hostname = %info.hostname,
                                "检测到机器网络或主机名变更，已自动向平台重注册自愈"
                            );
                        } else {
                            info!(
                                advertise_host = %advertise_host,
                                mac = ?info.mac_address,
                                os_type = %info.os_type,
                                "向平台注册成功"
                            );
                        }
                        registered_identity = Some(current_identity);
                    }
                    Err(err) => {
                        warn!(%err, "向平台注册失败，将在下一心跳周期继续重试");
                    }
                }
            }

            let snap = hb_state.snapshot().await;
            let gate_status = hb_gate.status().await;
            let execution_status =
                if gate_status.maintenance && snap.current_execution_id.is_none() {
                    "maintenance".to_owned()
                } else {
                    snap.execution_status
                };
            let (screen_available, screen_reason) = detect_screen_availability();
            let resources = hb_sampler.sample(&hb_cfg.workspace_dir);

            let req = MachineHeartbeatRequest {
                machine_code: hb_cfg.machine_code.clone(),
                protocol_version: BRIDGE_PROTOCOL_VERSION,
                agent_instance_id: hb_state.agent_instance_id.clone(),
                agent_sync_version: hb_state.next_sync_version(),
                execution_status,
                current_execution_id: snap.current_execution_id,
                current_task_id: snap.current_task_id,
                screen_available,
                screen_reason,
                hostname: info.hostname,
                advertise_host,
                api_port: hb_cfg.api_port,
                resources,
                timestamp: Utc::now(),
            };

            match hb_platform.heartbeat(&req).await {
                Ok(resp) => {
                    for cancel_id in resp.cancel_execution_ids {
                        warn!(execution_id = %cancel_id, "收到平台心跳下发的僵尸执行回收指令");
                        hb_state.cancel(&cancel_id).await;
                    }
                }
                Err(err) => {
                    warn!(%err, "心跳上报失败");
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

    Ok(())
}
