mod bridge;
mod config;
mod control_server;
mod git;
mod log_spool;
mod machine;
mod open_run_client;
mod platform_client;
mod protocol;
mod state;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use chrono::Utc;
use clap::{Parser, Subcommand};
use tracing::{info, warn};
use uuid::Uuid;

use crate::bridge::BridgeExecutor;
use crate::config::AgentConfig;
use crate::control_server::{build_router, ControlServerContext};
use crate::log_spool::LogSpool;
use crate::machine::{
    detect_advertise_host, detect_screen_availability, sample_resources, MachineInfo,
};
use crate::platform_client::PlatformClient;
use crate::protocol::{
    MachineHeartbeatRequest, MachineRegisterRequest, BRIDGE_PROTOCOL_VERSION,
};
use crate::state::AgentState;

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
    /// 打印版本与协议信息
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
    let config = Arc::new(AgentConfig::from_env());
    tokio::fs::create_dir_all(&config.workspace_dir).await?;
    tokio::fs::create_dir_all(&config.data_dir).await?;

    let agent_instance_id = Uuid::new_v4().to_string();
    let state = Arc::new(AgentState::new(agent_instance_id.clone()));
    let platform = PlatformClient::new(config.platform_url.clone())?;
    let log_spool = Arc::new(LogSpool::open(&config.data_dir.join("logs.sqlite3"))?);

    let executor = BridgeExecutor::new(
        Arc::clone(&config),
        Arc::clone(&state),
        platform.clone(),
        Arc::clone(&log_spool),
    );

    let router = build_router(ControlServerContext {
        config: Arc::clone(&config),
        state: Arc::clone(&state),
        executor,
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

    // 异步向平台注册（平台未就绪时不阻塞本地控制面启动，心跳循环将持续重试）
    let reg_cfg = Arc::clone(&config);
    let reg_state = Arc::clone(&state);
    let reg_platform = platform.clone();
    tokio::spawn(async move {
        let info = MachineInfo::collect();
        let advertise_host =
            detect_advertise_host(reg_cfg.advertise_host.as_deref(), &reg_cfg.platform_url);
        let req = MachineRegisterRequest {
            machine_code: reg_cfg.machine_code.clone(),
            protocol_version: BRIDGE_PROTOCOL_VERSION,
            agent_instance_id: reg_state.agent_instance_id.clone(),
            agent_version: env!("CARGO_PKG_VERSION").to_owned(),
            hostname: info.hostname,
            os_type: info.os_type,
            os_raw: info.os_raw,
            arch: info.arch,
            advertise_host,
            api_port: reg_cfg.api_port,
            mac_address: None,
            mac_addresses: Vec::new(),
        };
        if let Err(err) = reg_platform.register(&req).await {
            warn!(%err, "首次向平台注册失败，后续由心跳保活继续接入");
        } else {
            info!("向平台注册成功");
        }
    });

    // 启动周期心跳循环
    let hb_cfg = Arc::clone(&config);
    let hb_state = Arc::clone(&state);
    let hb_platform = platform.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(hb_cfg.heartbeat_interval_secs));
        loop {
            interval.tick().await;
            let snap = hb_state.snapshot().await;
            let (screen_available, screen_reason) = detect_screen_availability();
            let info = MachineInfo::collect();
            let advertise_host =
                detect_advertise_host(hb_cfg.advertise_host.as_deref(), &hb_cfg.platform_url);
            let resources = sample_resources(&hb_cfg.workspace_dir);

            let req = MachineHeartbeatRequest {
                machine_code: hb_cfg.machine_code.clone(),
                protocol_version: BRIDGE_PROTOCOL_VERSION,
                agent_instance_id: hb_state.agent_instance_id.clone(),
                agent_sync_version: hb_state.next_sync_version(),
                execution_status: snap.execution_status,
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

    axum::serve(listener, router)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
            info!("收到停止信号，正在关闭 pzagent");
        })
        .await?;

    Ok(())
}
