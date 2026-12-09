use std::path::PathBuf;

use crate::machine::resolve_stable_machine_code;

/// PZAgent 运行配置（仅包含 Agent 基础设施参数，严禁混入具体测试框架配置）。
#[derive(Debug, Clone)]
pub struct AgentConfig {
    pub platform_url: String,
    pub machine_code: String,
    pub bind_host: String,
    pub api_port: u16,
    pub advertise_host: Option<String>,
    pub workspace_dir: PathBuf,
    pub data_dir: PathBuf,
    pub heartbeat_interval_secs: u64,
    /// 可选透传给框架脚本的内网包源地址（Agent 本身不执行任何语言包安装）。
    pub pip_index_url: Option<String>,
    /// 远程文件服务访问范围：`true` 允许访问本机全盘（排除系统保护路径删除），`false` 仅限工作区目录。
    pub allow_full_disk_files: bool,
}

impl AgentConfig {
    pub fn from_env() -> Self {
        let platform_url = std::env::var("PZAGENT_PLATFORM_URL")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "http://127.0.0.1:8080".to_owned())
            .trim_end_matches('/')
            .to_owned();

        let data_dir = std::env::var("PZAGENT_DATA_DIR")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("./data"));

        let explicit_machine_code = std::env::var("PZAGENT_MACHINE_CODE")
            .ok()
            .filter(|v| !v.trim().is_empty());
        let machine_code =
            resolve_stable_machine_code(explicit_machine_code.as_deref(), &data_dir, &platform_url);

        let bind_host = std::env::var("PZAGENT_BIND_HOST")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "0.0.0.0".to_owned());

        let api_port = std::env::var("PZAGENT_API_PORT")
            .ok()
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(19700);

        let advertise_host = std::env::var("PZAGENT_ADVERTISE_HOST")
            .ok()
            .filter(|v| !v.trim().is_empty());

        let workspace_dir = std::env::var("PZAGENT_WORKSPACE_DIR")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("./workspace"));

        let heartbeat_interval_secs = std::env::var("PZAGENT_HEARTBEAT_INTERVAL_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(10)
            .max(2);

        let pip_index_url = std::env::var("PZAGENT_PIP_INDEX_URL")
            .ok()
            .filter(|v| !v.trim().is_empty());

        let allow_full_disk_files = std::env::var("PZAGENT_ALLOW_FULL_DISK_FILES")
            .ok()
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(true);

        Self {
            platform_url,
            machine_code,
            bind_host,
            api_port,
            advertise_host,
            workspace_dir,
            data_dir,
            heartbeat_interval_secs,
            pip_index_url,
            allow_full_disk_files,
        }
    }
}
