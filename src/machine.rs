use std::net::UdpSocket;
use std::path::Path;

use sysinfo::{Disks, System};

use crate::protocol::MachineResources;

/// 采集机器基础身份信息与系统资源采样。
pub struct MachineInfo {
    pub hostname: String,
    pub os_type: String,
    pub os_raw: String,
    pub arch: String,
}

impl MachineInfo {
    pub fn collect() -> Self {
        let hostname = System::host_name().unwrap_or_else(|| "unknown-host".to_owned());
        let os_name = System::name().unwrap_or_else(|| std::env::consts::OS.to_owned());
        let os_ver = System::os_version().unwrap_or_default();
        let os_raw = format!("{os_name} {os_ver}").trim().to_owned();
        let os_type = normalize_os_type(&os_name, &os_ver);
        let arch = std::env::consts::ARCH.to_owned();

        Self {
            hostname,
            os_type,
            os_raw,
            arch,
        }
    }
}

fn normalize_os_type(os_name: &str, os_ver: &str) -> String {
    let lower = format!("{os_name} {os_ver}").to_lowercase();
    if cfg!(windows) || lower.contains("windows") {
        if lower.contains("11") {
            "Win11".to_owned()
        } else {
            "Win10".to_owned()
        }
    } else if lower.contains("kylin") || lower.contains("麒麟") {
        format!("麒麟({})", std::env::consts::ARCH)
    } else if lower.contains("uos") || lower.contains("uniontech") {
        format!("统信UOS({})", std::env::consts::ARCH)
    } else if lower.contains("ubuntu") {
        "Ubuntu".to_owned()
    } else {
        std::env::consts::OS.to_owned()
    }
}

/// 通过无发包 UDP connect 探测面向 `platform_url` 的本机出向 IP。
pub fn detect_advertise_host(configured: Option<&str>, platform_url: &str) -> String {
    if let Some(host) = configured {
        let trimmed = host.trim();
        if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
    }
    let target = extract_host_port(platform_url).unwrap_or_else(|| ("10.0.0.1".to_owned(), 80));
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
        if sock.connect((target.0.as_str(), target.1)).is_ok() {
            if let Ok(addr) = sock.local_addr() {
                let ip = addr.ip().to_string();
                if ip != "0.0.0.0" {
                    return ip;
                }
            }
        }
    }
    "127.0.0.1".to_owned()
}

fn extract_host_port(url: &str) -> Option<(String, u16)> {
    let without_scheme = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
        .unwrap_or(url);
    let authority = without_scheme.split('/').next()?;
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().ok()?),
        None => (authority, if url.starts_with("https://") { 443 } else { 80 }),
    };
    if host.is_empty() {
        return None;
    }
    Some((host.to_owned(), port))
}

/// 采样 CPU / 内存 / 工作目录所在分区磁盘使用率。
pub fn sample_resources(workspace_dir: &Path) -> MachineResources {
    let mut sys = System::new();
    sys.refresh_cpu_usage();
    sys.refresh_memory();

    let cpu_percent = Some(sys.global_cpu_usage() as f64);
    let total_mem = sys.total_memory();
    let memory_percent = if total_mem > 0 {
        Some((sys.used_memory() as f64 / total_mem as f64) * 100.0)
    } else {
        None
    };

    let disks = Disks::new_with_refreshed_list();
    let target_str = workspace_dir.to_string_lossy().to_string();
    let best_disk = disks
        .list()
        .iter()
        .filter(|d| {
            let mp = d.mount_point().to_string_lossy();
            target_str.starts_with(mp.as_ref()) || mp == "/"
        })
        .max_by_key(|d| d.mount_point().to_string_lossy().len())
        .or_else(|| disks.list().first());

    let disk_percent = best_disk.and_then(|d| {
        let total = d.total_space();
        if total == 0 {
            return None;
        }
        let used = total.saturating_sub(d.available_space());
        Some((used as f64 / total as f64) * 100.0)
    });

    MachineResources {
        cpu_percent,
        memory_percent,
        disk_percent,
        disk_path: Some(target_str),
    }
}

/// 屏幕可用性探测骨架（后续按 OS 接入 Win32 OpenInputDesktop / Linux X11/Wayland 探测）。
pub fn detect_screen_availability() -> (bool, Option<String>) {
    (true, None)
}
