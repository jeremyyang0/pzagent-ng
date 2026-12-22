use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::machine::resolve_stable_machine_code;

pub const APP_NAME: &str = "PZAgent";
pub const DEFAULT_PLATFORM_URL: &str = "http://127.0.0.1:8080";
pub const DEFAULT_BIND_HOST: &str = "0.0.0.0";
pub const DEFAULT_API_PORT: u16 = 19700;
pub const DEFAULT_HEARTBEAT_INTERVAL_SECS: u64 = 10;
pub const DEFAULT_RFB_MAX_FPS: u8 = 12;
pub const DEFAULT_RFB_JPEG_QUALITY: u8 = 75;

/// 持久化到本地 `config.json` 的 Agent 配置（供 `pzagent config` 与 `pzagent service` 读写）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredConfig {
    #[serde(default = "default_platform_url")]
    pub platform_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_code: Option<String>,
    #[serde(default = "default_bind_host")]
    pub bind_host: String,
    #[serde(default = "default_api_port")]
    pub api_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advertise_host: Option<String>,
    #[serde(default)]
    pub workspace_dir: String,
    #[serde(default)]
    pub data_dir: String,
    #[serde(default = "default_heartbeat_interval")]
    pub heartbeat_interval_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pip_index_url: Option<String>,
    #[serde(default = "default_true")]
    pub allow_full_disk_files: bool,
    #[serde(default = "default_true")]
    pub rfb_enabled: bool,
    #[serde(default = "default_rfb_max_fps")]
    pub rfb_max_fps: u8,
    #[serde(default = "default_rfb_jpeg_quality")]
    pub rfb_jpeg_quality: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rfb_upstream_tcp: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub console_token: Option<String>,
    #[serde(default)]
    pub auto_start_on_logon: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_scope: Option<String>,
}

fn default_platform_url() -> String {
    DEFAULT_PLATFORM_URL.to_owned()
}
fn default_bind_host() -> String {
    DEFAULT_BIND_HOST.to_owned()
}
fn default_api_port() -> u16 {
    DEFAULT_API_PORT
}
fn default_heartbeat_interval() -> u64 {
    DEFAULT_HEARTBEAT_INTERVAL_SECS
}
fn default_true() -> bool {
    true
}
fn default_rfb_max_fps() -> u8 {
    DEFAULT_RFB_MAX_FPS
}
fn default_rfb_jpeg_quality() -> u8 {
    DEFAULT_RFB_JPEG_QUALITY
}

impl StoredConfig {
    pub fn default_for_home(home_dir: &Path) -> Self {
        Self {
            platform_url: default_platform_url(),
            machine_code: None,
            bind_host: default_bind_host(),
            api_port: default_api_port(),
            advertise_host: None,
            workspace_dir: default_workspace_dir().to_string_lossy().into_owned(),
            data_dir: home_dir.join("data").to_string_lossy().into_owned(),
            heartbeat_interval_secs: default_heartbeat_interval(),
            pip_index_url: None,
            allow_full_disk_files: true,
            rfb_enabled: true,
            rfb_max_fps: default_rfb_max_fps(),
            rfb_jpeg_quality: default_rfb_jpeg_quality(),
            rfb_upstream_tcp: None,
            console_token: None,
            auto_start_on_logon: false,
            service_name: None,
            service_scope: None,
        }
    }

    pub fn load_from(path: &Path, home_dir: &Path) -> Result<Self> {
        if !path.is_file() {
            return Ok(Self::default_for_home(home_dir));
        }
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("读取配置文件失败: {}", path.display()))?;
        let mut cfg: StoredConfig = serde_json::from_str(&raw)
            .with_context(|| format!("解析配置文件 JSON 失败: {}", path.display()))?;
        cfg.normalize(home_dir);
        Ok(cfg)
    }

    pub fn save_to(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("创建配置目录失败: {}", parent.display()))?;
        }
        let body = serde_json::to_string_pretty(self)?;
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, body)
            .with_context(|| format!("写入临时配置文件失败: {}", tmp.display()))?;
        if path.exists() {
            let _ = std::fs::remove_file(path);
        }
        std::fs::rename(&tmp, path)
            .with_context(|| format!("保存配置文件失败: {}", path.display()))?;
        Ok(())
    }

    pub fn normalize(&mut self, home_dir: &Path) {
        self.platform_url = self.platform_url.trim().trim_end_matches('/').to_owned();
        if self.platform_url.is_empty() {
            self.platform_url = default_platform_url();
        }
        self.bind_host = self.bind_host.trim().to_owned();
        if self.bind_host.is_empty() {
            self.bind_host = default_bind_host();
        }
        if self.api_port == 0 {
            self.api_port = default_api_port();
        }
        self.heartbeat_interval_secs = self.heartbeat_interval_secs.max(2);
        self.machine_code = self
            .machine_code
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        self.advertise_host = self
            .advertise_host
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        self.pip_index_url = self
            .pip_index_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        self.rfb_max_fps = self.rfb_max_fps.clamp(1, 30);
        self.rfb_jpeg_quality = self.rfb_jpeg_quality.clamp(30, 95);
        self.rfb_upstream_tcp = self
            .rfb_upstream_tcp
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        self.console_token = self
            .console_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        if self.data_dir.trim().is_empty() {
            self.data_dir = home_dir.join("data").to_string_lossy().into_owned();
        }
        if self.workspace_dir.trim().is_empty() {
            self.workspace_dir = default_workspace_dir().to_string_lossy().into_owned();
        }
    }

    /// 按字段名设置配置值（兼容旧版 `agent_api_port` / `agent_api_host` / `heartbeat_interval` 别名）。
    pub fn set_field(&mut self, key: &str, value: &str) -> Result<()> {
        let trimmed = value.trim();
        match key.trim() {
            "platform_url" => {
                if trimmed.is_empty() {
                    return Err(anyhow!("platform_url 不能为空"));
                }
                self.platform_url = trimmed.trim_end_matches('/').to_owned();
            }
            "machine_code" => {
                self.machine_code = if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_owned())
                };
            }
            "bind_host" => {
                self.bind_host = if trimmed.is_empty() {
                    default_bind_host()
                } else {
                    trimmed.to_owned()
                };
            }
            "api_port" | "agent_api_port" => {
                let port = trimmed
                    .parse::<u16>()
                    .with_context(|| format!("无效端口号: {trimmed}"))?;
                if port == 0 {
                    return Err(anyhow!("端口号必须大于 0"));
                }
                self.api_port = port;
            }
            "advertise_host" | "agent_api_host" => {
                self.advertise_host = if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_owned())
                };
            }
            "workspace_dir" => {
                if trimmed.is_empty() {
                    return Err(anyhow!("workspace_dir 不能为空"));
                }
                self.workspace_dir = resolve_abs_path(Path::new(trimmed))
                    .to_string_lossy()
                    .into_owned();
            }
            "data_dir" => {
                if trimmed.is_empty() {
                    return Err(anyhow!("data_dir 不能为空"));
                }
                self.data_dir = resolve_abs_path(Path::new(trimmed))
                    .to_string_lossy()
                    .into_owned();
            }
            "heartbeat_interval_secs" | "heartbeat_interval" => {
                let secs = trimmed
                    .parse::<u64>()
                    .with_context(|| format!("无效心跳间隔: {trimmed}"))?;
                self.heartbeat_interval_secs = secs.max(2);
            }
            "pip_index_url" | "agent_index_url" => {
                self.pip_index_url = if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_owned())
                };
            }
            "allow_full_disk_files" => {
                self.allow_full_disk_files = parse_bool(trimmed)?;
            }
            "rfb_enabled" => {
                self.rfb_enabled = parse_bool(trimmed)?;
            }
            "rfb_max_fps" => {
                let fps = trimmed
                    .parse::<u8>()
                    .with_context(|| format!("无效帧率上限: {trimmed}"))?;
                self.rfb_max_fps = fps.clamp(1, 30);
            }
            "rfb_jpeg_quality" => {
                let q = trimmed
                    .parse::<u8>()
                    .with_context(|| format!("无效 JPEG 质量: {trimmed}"))?;
                self.rfb_jpeg_quality = q.clamp(30, 95);
            }
            "rfb_upstream_tcp" => {
                self.rfb_upstream_tcp = if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_owned())
                };
            }
            "console_token" => {
                self.console_token = if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_owned())
                };
            }
            other => {
                return Err(anyhow!(
                    "未知配置项: {other}（支持: platform_url, machine_code, bind_host, api_port, advertise_host, workspace_dir, data_dir, heartbeat_interval_secs, pip_index_url, allow_full_disk_files, rfb_enabled, rfb_max_fps, rfb_jpeg_quality, rfb_upstream_tcp, console_token）"
                ));
            }
        }
        Ok(())
    }
}

fn parse_bool(raw: &str) -> Result<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(anyhow!("无效布尔值: {raw}（请使用 true/false）")),
    }
}

/// PZAgent 标准本地目录集合（与旧版 `%LOCALAPPDATA%\PZAgent` / `~/.local/share/PZAgent` 布局对齐）。
#[derive(Debug, Clone)]
pub struct AgentPaths {
    pub home_dir: PathBuf,
    pub config_file: PathBuf,
    pub logs_dir: PathBuf,
    pub state_dir: PathBuf,
    pub runtime_dir: PathBuf,
    pub is_default_home: bool,
}

impl AgentPaths {
    pub fn resolve(explicit_home: Option<&Path>) -> Self {
        let default_home = default_home_dir();
        let (home_dir, is_default_home) = if let Some(h) = explicit_home {
            let abs = resolve_abs_path(h);
            let same = paths_equal_case_aware(&abs, &default_home);
            (abs, same)
        } else if let Some(env_home) = non_empty_env("PZAGENT_HOME") {
            let abs = resolve_abs_path(Path::new(&env_home));
            let same = paths_equal_case_aware(&abs, &default_home);
            (abs, same)
        } else {
            (default_home, true)
        };

        let config_file = non_empty_env("PZAGENT_CONFIG_FILE")
            .filter(|_| explicit_home.is_none())
            .map(|p| resolve_abs_path(Path::new(&p)))
            .unwrap_or_else(|| home_dir.join("config.json"));

        Self {
            logs_dir: home_dir.join("logs"),
            state_dir: home_dir.join("state"),
            runtime_dir: home_dir.join("runtime"),
            config_file,
            home_dir,
            is_default_home,
        }
    }
}

pub fn user_home_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(p) = non_empty_env("USERPROFILE") {
            return PathBuf::from(p);
        }
        if let (Some(drive), Some(path)) = (non_empty_env("HOMEDRIVE"), non_empty_env("HOMEPATH")) {
            return PathBuf::from(format!("{drive}{path}"));
        }
    }
    if let Some(p) = non_empty_env("HOME") {
        return PathBuf::from(p);
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

pub fn default_home_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(local) = non_empty_env("LOCALAPPDATA") {
            return PathBuf::from(local).join(APP_NAME);
        }
        return user_home_dir().join("AppData").join("Local").join(APP_NAME);
    }
    #[cfg(not(windows))]
    {
        if let Some(xdg) = non_empty_env("XDG_DATA_HOME") {
            return PathBuf::from(xdg).join(APP_NAME);
        }
        user_home_dir().join(".local").join("share").join(APP_NAME)
    }
}

pub fn default_workspace_dir() -> PathBuf {
    user_home_dir().join(APP_NAME).join("workspace")
}

pub fn resolve_abs_path(path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    }
}

pub fn paths_equal_case_aware(a: &Path, b: &Path) -> bool {
    let na = normalize_path_for_compare(a);
    let nb = normalize_path_for_compare(b);
    #[cfg(windows)]
    {
        na.eq_ignore_ascii_case(&nb)
    }
    #[cfg(not(windows))]
    {
        na == nb
    }
}

pub fn path_is_same_or_ancestor(candidate_ancestor: &Path, target: &Path) -> bool {
    let anc = normalize_path_for_compare(candidate_ancestor);
    let tgt = normalize_path_for_compare(target);
    #[cfg(windows)]
    {
        let anc_l = anc.to_ascii_lowercase();
        let tgt_l = tgt.to_ascii_lowercase();
        if anc_l == tgt_l {
            return true;
        }
        let prefix = if anc_l.ends_with('\\') {
            anc_l
        } else {
            format!("{anc_l}\\")
        };
        tgt_l.starts_with(&prefix)
    }
    #[cfg(not(windows))]
    {
        if anc == tgt {
            return true;
        }
        let prefix = if anc.ends_with('/') {
            anc
        } else {
            format!("{anc}/")
        };
        tgt.starts_with(&prefix)
    }
}

fn normalize_path_for_compare(p: &Path) -> String {
    let abs = resolve_abs_path(p);
    let resolved = std::fs::canonicalize(&abs).unwrap_or(abs);
    let s = resolved.to_string_lossy().into_owned();
    let trimmed = s.strip_prefix(r"\\?\").unwrap_or(&s);
    #[cfg(windows)]
    {
        let normalized = trimmed.replace('/', "\\");
        if normalized.len() > 3 {
            normalized.trim_end_matches('\\').to_owned()
        } else {
            normalized
        }
    }
    #[cfg(not(windows))]
    {
        if trimmed.len() > 1 {
            trimmed.trim_end_matches('/').to_owned()
        } else {
            trimmed.to_owned()
        }
    }
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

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
    /// 是否启用内置 RFB-over-WebSocket 远程桌面服务。
    pub rfb_enabled: bool,
    /// 内置 RFB 抓屏最大帧率（1..=30，默认 12）。
    pub rfb_max_fps: u8,
    /// 内置 RFB Tight-JPEG 画质（30..=95，默认 75）。
    pub rfb_jpeg_quality: u8,
    /// 可选外部 VNC TCP 上游（如 `127.0.0.1:5900`），配置后自动转为 TCP↔WS 透传模式。
    pub rfb_upstream_tcp: Option<String>,
    /// 可选显式远程控制台鉴权密钥；留空时由 Agent 启动时自动生成 256-bit 随机密钥并随注册/心跳同步给平台。
    pub console_token: Option<String>,
}

impl AgentConfig {
    /// 加载运行配置：优先级 `PZAGENT_* 环境变量` > `config.json` > 默认值。
    ///
    /// 若通过 `PZAGENT_MACHINE_CODE` 显式启动独立多实例（且未指定 `PZAGENT_CONFIG_FILE` / `PZAGENT_HOME`），
    /// 则跳过默认用户目录 `config.json`，避免与主服务配置互相污染。
    pub fn from_env() -> Self {
        let explicit_config_file = non_empty_env("PZAGENT_CONFIG_FILE");
        let explicit_home = non_empty_env("PZAGENT_HOME");
        let explicit_machine_code = non_empty_env("PZAGENT_MACHINE_CODE");

        let paths = AgentPaths::resolve(None);
        let should_read_file = explicit_config_file.is_some()
            || explicit_home.is_some()
            || explicit_machine_code.is_none();

        let file_cfg = if should_read_file && paths.config_file.is_file() {
            match StoredConfig::load_from(&paths.config_file, &paths.home_dir) {
                Ok(cfg) => Some(cfg),
                Err(err) => {
                    warn!(%err, path = %paths.config_file.display(), "读取本地 config.json 失败，将回退环境变量与默认值");
                    None
                }
            }
        } else {
            None
        };

        let platform_url = non_empty_env("PZAGENT_PLATFORM_URL")
            .or_else(|| file_cfg.as_ref().map(|c| c.platform_url.clone()))
            .unwrap_or_else(default_platform_url)
            .trim_end_matches('/')
            .to_owned();

        let data_dir = non_empty_env("PZAGENT_DATA_DIR")
            .map(PathBuf::from)
            .or_else(|| {
                file_cfg
                    .as_ref()
                    .filter(|c| !c.data_dir.trim().is_empty())
                    .map(|c| PathBuf::from(&c.data_dir))
            })
            .unwrap_or_else(|| PathBuf::from("./data"));

        let configured_machine_code = explicit_machine_code
            .or_else(|| file_cfg.as_ref().and_then(|c| c.machine_code.clone()));
        let machine_code = resolve_stable_machine_code(
            configured_machine_code.as_deref(),
            &data_dir,
            &platform_url,
        );

        let bind_host = non_empty_env("PZAGENT_BIND_HOST")
            .or_else(|| file_cfg.as_ref().map(|c| c.bind_host.clone()))
            .unwrap_or_else(default_bind_host);

        let api_port = non_empty_env("PZAGENT_API_PORT")
            .and_then(|v| v.parse::<u16>().ok())
            .or_else(|| file_cfg.as_ref().map(|c| c.api_port))
            .unwrap_or(DEFAULT_API_PORT);

        let advertise_host = non_empty_env("PZAGENT_ADVERTISE_HOST")
            .or_else(|| file_cfg.as_ref().and_then(|c| c.advertise_host.clone()));

        let workspace_dir = non_empty_env("PZAGENT_WORKSPACE_DIR")
            .map(PathBuf::from)
            .or_else(|| {
                file_cfg
                    .as_ref()
                    .filter(|c| !c.workspace_dir.trim().is_empty())
                    .map(|c| PathBuf::from(&c.workspace_dir))
            })
            .unwrap_or_else(|| PathBuf::from("./workspace"));

        let heartbeat_interval_secs = non_empty_env("PZAGENT_HEARTBEAT_INTERVAL_SECS")
            .and_then(|v| v.parse::<u64>().ok())
            .or_else(|| file_cfg.as_ref().map(|c| c.heartbeat_interval_secs))
            .unwrap_or(DEFAULT_HEARTBEAT_INTERVAL_SECS)
            .max(2);

        let pip_index_url = non_empty_env("PZAGENT_PIP_INDEX_URL")
            .or_else(|| file_cfg.as_ref().and_then(|c| c.pip_index_url.clone()));

        let allow_full_disk_files = non_empty_env("PZAGENT_ALLOW_FULL_DISK_FILES")
            .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
            .or_else(|| file_cfg.as_ref().map(|c| c.allow_full_disk_files))
            .unwrap_or(true);

        let rfb_enabled = non_empty_env("PZAGENT_RFB_ENABLED")
            .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
            .or_else(|| file_cfg.as_ref().map(|c| c.rfb_enabled))
            .unwrap_or(true);

        let rfb_max_fps = non_empty_env("PZAGENT_RFB_MAX_FPS")
            .and_then(|v| v.parse::<u8>().ok())
            .or_else(|| file_cfg.as_ref().map(|c| c.rfb_max_fps))
            .unwrap_or(DEFAULT_RFB_MAX_FPS)
            .clamp(1, 30);

        let rfb_jpeg_quality = non_empty_env("PZAGENT_RFB_JPEG_QUALITY")
            .and_then(|v| v.parse::<u8>().ok())
            .or_else(|| file_cfg.as_ref().map(|c| c.rfb_jpeg_quality))
            .unwrap_or(DEFAULT_RFB_JPEG_QUALITY)
            .clamp(30, 95);

        let rfb_upstream_tcp = non_empty_env("PZAGENT_RFB_UPSTREAM_TCP")
            .or_else(|| file_cfg.as_ref().and_then(|c| c.rfb_upstream_tcp.clone()));

        let console_token = non_empty_env("PZAGENT_CONSOLE_TOKEN")
            .or_else(|| file_cfg.as_ref().and_then(|c| c.console_token.clone()));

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
            rfb_enabled,
            rfb_max_fps,
            rfb_jpeg_quality,
            rfb_upstream_tcp,
            console_token,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn stored_config_roundtrip_and_set_field_aliases() {
        let dir = std::env::temp_dir().join(format!("pzagent-cfg-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");

        let mut cfg = StoredConfig::default_for_home(&dir);
        cfg.set_field("platform_url", "http://192.168.1.20:18090/")
            .unwrap();
        cfg.set_field("agent_api_port", "19755").unwrap();
        cfg.set_field("heartbeat_interval", "15").unwrap();
        cfg.set_field("allow_full_disk_files", "false").unwrap();
        cfg.save_to(&cfg_path).unwrap();

        let loaded = StoredConfig::load_from(&cfg_path, &dir).unwrap();
        assert_eq!(loaded.platform_url, "http://192.168.1.20:18090");
        assert_eq!(loaded.api_port, 19755);
        assert_eq!(loaded.heartbeat_interval_secs, 15);
        assert!(!loaded.allow_full_disk_files);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ancestor_guard_prevents_deleting_workspace_parent() {
        let root = std::env::temp_dir().join(format!("pzagent-anc-test-{}", Uuid::new_v4()));
        let ws = root.join("workspace");
        let data = root.join("data");
        assert!(path_is_same_or_ancestor(&root, &ws));
        assert!(path_is_same_or_ancestor(&ws, &ws));
        assert!(!path_is_same_or_ancestor(&data, &ws));
    }
}
