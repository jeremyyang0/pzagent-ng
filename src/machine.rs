use std::collections::HashSet;
use std::net::{IpAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use sha2::{Digest, Sha256};
#[cfg(not(any(windows, unix)))]
use sysinfo::Disks;
use sysinfo::{Networks, System};
use tracing::warn;
use uuid::Uuid;

use crate::protocol::MachineResources;

const VIRTUAL_IFACE_PREFIXES: &[&str] = &[
    "lo", "docker", "veth", "br-", "virbr", "lxcbr", "cni", "flannel", "kube", "calico",
    "vboxnet", "vmnet", "tun", "tap", "utun", "wg", "zt", "tailscale", "ham",
];

const VIRTUAL_IFACE_SUBSTRINGS: &[&str] = &[
    "loopback",
    "vmware",
    "virtualbox",
    "vboxnet",
    "hyper-v",
    "vethernet (wsl",
    "vethernet (default switch",
    "wsl",
    "teredo",
    "isatap",
    "bluetooth",
    "蓝牙",
    "wan miniport",
    "ras async",
    "tailscale",
    "wireguard",
    "zerotier",
    "npcap",
    "tunnel",
];

/// 采集机器基础身份信息与网络指纹。
#[derive(Debug, Clone)]
pub struct MachineInfo {
    pub hostname: String,
    pub os_type: String,
    pub os_raw: String,
    pub arch: String,
    pub mac_address: Option<String>,
    pub mac_addresses: Vec<String>,
}

impl MachineInfo {
    pub fn collect(platform_url: &str) -> Self {
        let hostname = std::env::var("PZAGENT_HOSTNAME")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .or_else(System::host_name)
            .unwrap_or_else(|| "unknown-host".to_owned());

        let os_name = System::name().unwrap_or_else(|| std::env::consts::OS.to_owned());
        let os_ver = System::os_version().unwrap_or_default();
        let kernel_ver = System::kernel_version().unwrap_or_default();
        let os_raw = format!("{os_name} {os_ver}").trim().to_owned();
        let os_type = std::env::var("PZAGENT_OS_TYPE")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| normalize_os_type(&os_name, &os_ver, &kernel_ver));
        let arch = std::env::consts::ARCH.to_owned();
        let mac_addresses = collect_mac_addresses(platform_url);
        let mac_address = mac_addresses.first().cloned();

        Self {
            hostname,
            os_type,
            os_raw,
            arch,
            mac_address,
            mac_addresses,
        }
    }
}

/// 基于归一化 MAC 计算 `pzagent-ng` 标准机器码（`ng-` + SHA-256 前 16 位小写十六进制）。
pub fn derive_machine_code_from_mac(mac: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(mac.as_bytes());
    let digest = hex::encode(hasher.finalize());
    format!("ng-{}", &digest[..16])
}

fn is_auto_generated_machine_code(code: &str) -> bool {
    let Some(rest) = code.strip_prefix("ng-") else {
        return false;
    };
    (rest.len() == 16 || rest.len() == 32)
        && rest.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// 解析并持久化稳定 `machine_code`：
/// 1. 优先使用显式环境变量 `PZAGENT_MACHINE_CODE` 或 `config.json` 中的 `machine_code`（支持同宿主机多实例）；
/// 2. 其次读取 `<data_dir>/machine_code` 持久化文件，并校验该自动生成 ID 是否仍属于本机任一有效网卡 MAC：
///    - 若本机任一有效网卡匹配，继续沿用（防止改主机名、换 DHCP IP 或新增副网卡后身份漂移）；
///    - 若本机存在有效网卡但均不匹配（典型场景：超融合虚拟机克隆、更换虚拟网卡，或首次无网卡回退 UUID 后网卡就绪），
///      则基于当前主物理网卡 MAC 重新生成并覆写 `<data_dir>/machine_code`；
/// 3. 首次启动基于主物理网卡 MAC 的 SHA-256 前 16 位生成确定性 ID（无有效网卡时回退 UUID v4），并落盘。
pub fn resolve_stable_machine_code(
    configured: Option<&str>,
    data_dir: &Path,
    platform_url: &str,
) -> String {
    if let Some(code) = configured.map(str::trim).filter(|v| !v.is_empty()) {
        return code.to_owned();
    }

    let (primary_macs, all_host_macs) = collect_mac_candidates(platform_url);
    resolve_stable_machine_code_with_macs(None, data_dir, &primary_macs, &all_host_macs)
}

fn resolve_stable_machine_code_with_macs(
    configured: Option<&str>,
    data_dir: &Path,
    primary_macs: &[String],
    all_host_macs: &[String],
) -> String {
    if let Some(code) = configured.map(str::trim).filter(|v| !v.is_empty()) {
        return code.to_owned();
    }

    let id_file = data_dir.join("machine_code");
    let existing = std::fs::read_to_string(&id_file)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    if let Some(ref persisted) = existing {
        if all_host_macs.is_empty() || !is_auto_generated_machine_code(persisted) {
            return persisted.clone();
        }
        let matches_host = all_host_macs
            .iter()
            .any(|mac| derive_machine_code_from_mac(mac) == *persisted);
        if matches_host {
            return persisted.clone();
        }
    }

    let generated = primary_macs
        .first()
        .or_else(|| all_host_macs.first())
        .map(|mac| derive_machine_code_from_mac(mac))
        .unwrap_or_else(|| format!("ng-{}", Uuid::new_v4().simple()));

    if let Some(ref old_code) = existing {
        warn!(
            old_machine_code = %old_code,
            new_machine_code = %generated,
            current_macs = ?all_host_macs,
            path = %id_file.display(),
            "检测到宿主机网卡 MAC 集合与持久化 machine_code 不匹配（可能为虚拟机克隆或更换网卡），自动重新生成 machine_code"
        );
    }

    if let Err(err) =
        std::fs::create_dir_all(data_dir).and_then(|_| std::fs::write(&id_file, &generated))
    {
        warn!(%err, path = %id_file.display(), "持久化 machine_code 失败，将继续在内存中使用");
    }
    generated
}

fn normalize_arch_short(arch: &str) -> &'static str {
    let lower = arch.to_lowercase();
    if matches!(lower.as_str(), "x86_64" | "amd64" | "x64" | "x86" | "i686") {
        "x86"
    } else if lower.contains("aarch64") || lower.contains("arm") {
        "arm"
    } else if lower.contains("loongarch") {
        "loongarch"
    } else if lower.contains("mips") {
        "mips"
    } else {
        "unknown"
    }
}

pub fn normalize_os_type(os_name: &str, os_ver: &str, kernel_ver: &str) -> String {
    let lower = format!("{os_name} {os_ver} {kernel_ver}").to_lowercase();
    let is_windows = lower.contains("windows") || (os_name.trim().is_empty() && cfg!(windows));
    if is_windows {
        if lower.contains("server") {
            return format!("Windows Server {}", os_ver.trim()).trim().to_owned();
        }
        // sysinfo 在 Windows 上可能返回 "11 (22631)" 或 "10 (19045)" 或 "7 (7601)"
        let build = extract_windows_build(os_ver).or_else(|| extract_windows_build(kernel_ver));
        if let Some(b) = build {
            if b >= 22000 {
                return "Win11".to_owned();
            }
            if b >= 10240 {
                return "Win10".to_owned();
            }
            if b >= 9600 {
                return "Win8.1".to_owned();
            }
            if b >= 9200 {
                return "Win8".to_owned();
            }
            if (7600..=7601).contains(&b) {
                return "Win7".to_owned();
            }
        }
        if os_ver.contains("11") || lower.contains("windows 11") {
            "Win11".to_owned()
        } else if os_ver.starts_with("7") || lower.contains("windows 7") || lower.contains("6.1") {
            "Win7".to_owned()
        } else if os_ver.starts_with("8.1") {
            "Win8.1".to_owned()
        } else if os_ver.starts_with("8") {
            "Win8".to_owned()
        } else {
            "Win10".to_owned()
        }
    } else if lower.contains("kylin") || lower.contains("麒麟") {
        format!("麒麟({})", normalize_arch_short(std::env::consts::ARCH))
    } else if lower.contains("uos") || lower.contains("uniontech") || lower.contains("统信") {
        format!("统信UOS({})", normalize_arch_short(std::env::consts::ARCH))
    } else if lower.contains("ubuntu") {
        let ver = os_ver.trim();
        if ver.is_empty() {
            "Ubuntu".to_owned()
        } else {
            format!("Ubuntu {ver}")
        }
    } else if !os_name.trim().is_empty() {
        format!("{} {}", os_name.trim(), os_ver.trim()).trim().to_owned()
    } else {
        std::env::consts::OS.to_owned()
    }
}

fn extract_windows_build(text: &str) -> Option<u32> {
    // 提取形如 "10 (22631)"、"10.0.19045"、"7601" 中的 Windows build 号
    for token in text.split(|c: char| !c.is_ascii_digit()) {
        if token.len() >= 4 && token.len() <= 5 {
            if let Ok(num) = token.parse::<u32>() {
                if num >= 6000 {
                    return Some(num);
                }
            }
        }
    }
    None
}

/// 归一化 MAC 地址为 `aa:bb:cc:dd:ee:ff`，非法/全零/广播返回 None。
pub fn normalize_mac(raw: &str) -> Option<String> {
    let hex_only: String = raw
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if hex_only.len() != 12 {
        return None;
    }
    let normalized = format!(
        "{}:{}:{}:{}:{}:{}",
        &hex_only[0..2],
        &hex_only[2..4],
        &hex_only[4..6],
        &hex_only[6..8],
        &hex_only[8..10],
        &hex_only[10..12]
    );
    if normalized == "00:00:00:00:00:00" || normalized == "ff:ff:ff:ff:ff:ff" {
        return None;
    }
    Some(normalized)
}

fn is_virtual_interface(name: &str) -> bool {
    let lower = name.trim().to_lowercase();
    if lower.is_empty() || lower == "lo" {
        return true;
    }
    for prefix in VIRTUAL_IFACE_PREFIXES {
        if lower == *prefix || lower.starts_with(prefix) {
            if *prefix == "lo" && !lower.starts_with("loop") && lower != "lo" {
                continue;
            }
            return true;
        }
    }
    VIRTUAL_IFACE_SUBSTRINGS.iter().any(|marker| lower.contains(marker))
}

/// 采集本机有效网卡的归一化 MAC 列表，优先将面向平台的出向路由网卡 MAC 排在首位。
pub fn collect_mac_addresses(platform_url: &str) -> Vec<String> {
    collect_mac_candidates(platform_url).0
}

/// 返回 `(面向平台优先排序的主 MAC 列表, 本机全部有效非回环网卡 MAC 集合)`。
fn collect_mac_candidates(platform_url: &str) -> (Vec<String>, Vec<String>) {
    let route_ip = detect_route_local_ip(platform_url);
    collect_mac_candidates_with_route(route_ip)
}

fn collect_mac_candidates_with_route(route_ip: Option<IpAddr>) -> (Vec<String>, Vec<String>) {
    let networks = Networks::new_with_refreshed_list();

    let mut route_macs = Vec::new();
    let mut physical_macs = Vec::new();
    let mut fallback_macs = Vec::new();

    for (iface_name, data) in &networks {
        let mac_str = data.mac_address().to_string();
        let Some(norm_mac) = normalize_mac(&mac_str) else {
            continue;
        };
        let matches_route = route_ip.is_some_and(|rip| {
            data.ip_networks().iter().any(|ip_net| ip_net.addr == rip)
        });
        let virtual_iface = is_virtual_interface(iface_name);

        if matches_route {
            route_macs.push(norm_mac);
        } else if !virtual_iface {
            physical_macs.push(norm_mac);
        } else if iface_name.trim().to_lowercase() != "lo" {
            fallback_macs.push(norm_mac);
        }
    }

    physical_macs.sort();
    fallback_macs.sort();

    let mut ordered = route_macs.clone();
    ordered.extend(physical_macs.iter().cloned());
    if ordered.is_empty() {
        ordered = fallback_macs.clone();
    }

    let mut seen_ordered = HashSet::new();
    let primary: Vec<String> = ordered
        .into_iter()
        .filter(|m| seen_ordered.insert(m.clone()))
        .collect();

    let mut seen_all = HashSet::new();
    let all: Vec<String> = route_macs
        .into_iter()
        .chain(physical_macs)
        .chain(fallback_macs)
        .filter(|m| seen_all.insert(m.clone()))
        .collect();

    (primary, all)
}

fn detect_route_local_ip(platform_url: &str) -> Option<IpAddr> {
    let target = extract_host_port(platform_url).unwrap_or_else(|| ("10.0.0.1".to_owned(), 80));
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect((target.0.as_str(), target.1)).ok()?;
    let ip = sock.local_addr().ok()?.ip();
    if ip.is_unspecified() {
        None
    } else {
        Some(ip)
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
    detect_route_local_ip(platform_url)
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "127.0.0.1".to_owned())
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

fn is_loopback_platform_url(platform_url: &str) -> bool {
    let Some((host, _)) = extract_host_port(platform_url) else {
        return false;
    };
    let lower = host.trim().to_ascii_lowercase();
    lower == "localhost" || lower == "127.0.0.1" || lower == "::1" || lower == "[::1]"
}

/// 持久化系统资源采样器（保持跨心跳的 `System` 实例以计算真实增量 CPU 占用率）。
pub struct ResourceSampler {
    sys: Mutex<System>,
}

impl ResourceSampler {
    pub fn new() -> Self {
        let mut sys = System::new();
        sys.refresh_cpu_usage();
        sys.refresh_memory();
        Self {
            sys: Mutex::new(sys),
        }
    }

    /// 采样 CPU / 内存 / 工作目录所在单卷磁盘使用率（严禁枚举全盘挂载点，避免失联 SMB/NFS 卡死）。
    pub fn sample(&self, workspace_dir: &Path) -> MachineResources {
        let (cpu_percent, memory_percent) = {
            let mut sys = self.sys.lock().unwrap_or_else(|e| e.into_inner());
            sys.refresh_cpu_usage();
            sys.refresh_memory();
            let cpu = Some((sys.global_cpu_usage() as f64 * 10.0).round() / 10.0);
            let total_mem = sys.total_memory();
            let mem = if total_mem > 0 {
                let pct = (sys.used_memory() as f64 / total_mem as f64) * 100.0;
                Some((pct * 10.0).round() / 10.0)
            } else {
                None
            };
            (cpu, mem)
        };

        let (disk_percent, disk_path) = sample_workspace_disk_usage(workspace_dir);

        MachineResources {
            cpu_percent,
            memory_percent,
            disk_percent,
            disk_path: Some(disk_path),
        }
    }
}

fn existing_ancestor_for_disk_probe(path: &Path) -> PathBuf {
    let mut cur = path.to_path_buf();
    while !cur.exists() {
        let Some(parent) = cur.parent() else {
            break;
        };
        if parent == cur {
            break;
        }
        cur = parent.to_path_buf();
    }
    cur
}

fn sample_workspace_disk_usage(workspace_dir: &Path) -> (Option<f64>, String) {
    let probe_path = existing_ancestor_for_disk_probe(workspace_dir);
    let canonical = std::fs::canonicalize(&probe_path).unwrap_or_else(|_| probe_path.clone());
    let target_str = canonical
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .to_string();

    let disk_percent = query_single_volume_disk_percent(&probe_path);
    (disk_percent, target_str)
}

#[cfg(windows)]
fn query_single_volume_disk_percent(path: &Path) -> Option<f64> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    wide.push(0);

    let mut free_available: u64 = 0;
    let mut total_bytes: u64 = 0;
    let mut total_free: u64 = 0;
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut free_available,
            &mut total_bytes,
            &mut total_free,
        )
    };
    if ok == 0 || total_bytes == 0 {
        return None;
    }
    let used = total_bytes.saturating_sub(free_available);
    let pct = (used as f64 / total_bytes as f64) * 100.0;
    Some((pct * 10.0).round() / 10.0)
}

#[cfg(unix)]
fn query_single_volume_disk_percent(path: &Path) -> Option<f64> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) } != 0 {
        return None;
    }
    let frsize = if stat.f_frsize > 0 {
        stat.f_frsize as u128
    } else {
        stat.f_bsize as u128
    };
    let total = (stat.f_blocks as u128).saturating_mul(frsize);
    if total == 0 {
        return None;
    }
    let avail = (stat.f_bavail as u128).saturating_mul(frsize);
    let used = total.saturating_sub(avail);
    let pct = (used as f64 / total as f64) * 100.0;
    Some((pct * 10.0).round() / 10.0)
}

#[cfg(not(any(windows, unix)))]
fn query_single_volume_disk_percent(path: &Path) -> Option<f64> {
    let disks = Disks::new_with_refreshed_list();
    let target_lower = path.to_string_lossy().to_lowercase();
    let best_disk = disks
        .list()
        .iter()
        .filter(|d| {
            let mp = d.mount_point().to_string_lossy().to_lowercase();
            target_lower.starts_with(&mp) || mp == "/"
        })
        .max_by_key(|d| d.mount_point().to_string_lossy().len())
        .or_else(|| disks.list().first());

    best_disk.and_then(|d| {
        let total = d.total_space();
        if total == 0 {
            return None;
        }
        let used = total.saturating_sub(d.available_space());
        let pct = (used as f64 / total as f64) * 100.0;
        Some((pct * 10.0).round() / 10.0)
    })
}

/// 异步心跳循环直接读取的机器遥测快照（由独立后台 OS 线程周期刷新，零阻塞心跳协程）。
#[derive(Debug, Clone)]
pub struct TelemetrySnapshot {
    pub hostname: String,
    pub os_type: String,
    pub os_raw: String,
    pub arch: String,
    pub advertise_host: String,
    pub mac_address: Option<String>,
    pub mac_addresses: Vec<String>,
    pub screen_available: bool,
    pub screen_reason: Option<String>,
    pub resources: MachineResources,
}

/// 独立低开销 OS 后台遥测采集器：
/// 将磁盘/网卡/DNS/屏幕/CPU 采样与心跳网络协程彻底解耦，任何系统调用卡顿均不影响心跳按时发送。
pub struct TelemetryCache {
    snapshot: Arc<RwLock<TelemetrySnapshot>>,
    stop: Arc<AtomicBool>,
}

impl TelemetryCache {
    pub fn start(
        initial_info: MachineInfo,
        platform_url: String,
        configured_advertise_host: Option<String>,
        workspace_dir: PathBuf,
        refresh_interval: Duration,
    ) -> Self {
        let sampler = ResourceSampler::new();
        let initial_route = detect_route_local_ip(&platform_url);
        let initial_adv = configured_advertise_host
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| initial_route.map(|ip| ip.to_string()))
            .unwrap_or_else(|| "127.0.0.1".to_owned());
        let (screen_available, screen_reason) = detect_screen_availability();
        let resources = sampler.sample(&workspace_dir);

        let initial_snapshot = TelemetrySnapshot {
            hostname: initial_info.hostname,
            os_type: initial_info.os_type.clone(),
            os_raw: initial_info.os_raw.clone(),
            arch: initial_info.arch.clone(),
            advertise_host: initial_adv.clone(),
            mac_address: initial_info.mac_address,
            mac_addresses: initial_info.mac_addresses,
            screen_available,
            screen_reason,
            resources,
        };

        let snapshot = Arc::new(RwLock::new(initial_snapshot));
        let stop = Arc::new(AtomicBool::new(false));
        let snapshot_bg = Arc::clone(&snapshot);
        let stop_bg = Arc::clone(&stop);
        let interval = refresh_interval.clamp(Duration::from_secs(2), Duration::from_secs(30));
        let allow_loopback_adv = is_loopback_platform_url(&platform_url);

        let _ = std::thread::Builder::new()
            .name("pzagent-telemetry".to_owned())
            .spawn(move || {
                let mut last_valid_adv = initial_adv;
                let static_os_type = initial_info.os_type;
                let static_os_raw = initial_info.os_raw;
                let static_arch = initial_info.arch;

                while !stop_bg.load(Ordering::Relaxed) {
                    // 按 250ms 步进休眠，确保优雅退出时快速收敛线程
                    let mut slept = Duration::ZERO;
                    while slept < interval && !stop_bg.load(Ordering::Relaxed) {
                        let step = (interval - slept).min(Duration::from_millis(250));
                        std::thread::sleep(step);
                        slept += step;
                    }
                    if stop_bg.load(Ordering::Relaxed) {
                        break;
                    }

                    let hostname = std::env::var("PZAGENT_HOSTNAME")
                        .ok()
                        .filter(|v| !v.trim().is_empty())
                        .or_else(System::host_name)
                        .unwrap_or_else(|| "unknown-host".to_owned());

                    let route_ip = detect_route_local_ip(&platform_url);
                    let advertise_host = if let Some(explicit) = configured_advertise_host
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        explicit.to_owned()
                    } else if let Some(ip) = route_ip {
                        let ip_str = ip.to_string();
                        if !ip.is_loopback() || allow_loopback_adv {
                            last_valid_adv = ip_str.clone();
                        }
                        ip_str
                    } else if !last_valid_adv.is_empty()
                        && (last_valid_adv != "127.0.0.1" || allow_loopback_adv)
                    {
                        // 路由瞬断时不回退为 127.0.0.1，防止心跳身份抖动触发误重注册
                        last_valid_adv.clone()
                    } else {
                        "127.0.0.1".to_owned()
                    };

                    let (mac_addresses, _) = collect_mac_candidates_with_route(route_ip);
                    let mac_address = mac_addresses.first().cloned();
                    let (screen_available, screen_reason) = detect_screen_availability();
                    let resources = sampler.sample(&workspace_dir);

                    let next = TelemetrySnapshot {
                        hostname,
                        os_type: static_os_type.clone(),
                        os_raw: static_os_raw.clone(),
                        arch: static_arch.clone(),
                        advertise_host,
                        mac_address,
                        mac_addresses,
                        screen_available,
                        screen_reason,
                        resources,
                    };
                    if let Ok(mut guard) = snapshot_bg.write() {
                        *guard = next;
                    }
                }
            });

        Self { snapshot, stop }
    }

    pub fn current(&self) -> TelemetrySnapshot {
        self.snapshot
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

impl Drop for TelemetryCache {
    fn drop(&mut self) {
        self.stop();
    }
}

/// 跨平台可交互屏幕可用性真实探测（Windows Win32 / Linux X11 & Wayland）。
pub fn detect_screen_availability() -> (bool, Option<String>) {
    #[cfg(windows)]
    {
        detect_screen_windows()
    }
    #[cfg(target_os = "linux")]
    {
        detect_screen_linux()
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        (true, Some("非 Windows/Linux 平台默认放行".to_owned()))
    }
}

#[cfg(windows)]
fn detect_screen_windows() -> (bool, Option<String>) {
    use windows_sys::Win32::System::StationsAndDesktops::{CloseDesktop, OpenInputDesktop};
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_CMONITORS};

    // DESKTOP_SWITCHDESKTOP (0x0100) — Win2000/Win7 原生常量，可准确识别锁屏/安全桌面/非交互服务会话
    const DESKTOP_SWITCHDESKTOP: u32 = 0x0100;

    unsafe {
        let monitor_count = GetSystemMetrics(SM_CMONITORS);
        if monitor_count <= 0 {
            return (false, Some("未检测到活动显示器".to_owned()));
        }
        let desktop = OpenInputDesktop(0, 0, DESKTOP_SWITCHDESKTOP);
        if desktop.is_null() {
            return (
                false,
                Some("当前没有可访问的交互桌面（可能已锁屏或运行在非交互会话）".to_owned()),
            );
        }
        CloseDesktop(desktop);
        (true, Some(format!("交互桌面可用 (monitors:{monitor_count})")))
    }
}

#[cfg(target_os = "linux")]
fn detect_screen_linux() -> (bool, Option<String>) {
    use std::os::unix::net::UnixStream;
    use std::path::PathBuf;

    let wayland = std::env::var("WAYLAND_DISPLAY").unwrap_or_default();
    let display = std::env::var("DISPLAY").unwrap_or_default();
    let xdg_runtime = std::env::var("XDG_RUNTIME_DIR").unwrap_or_default();
    let session_id = std::env::var("XDG_SESSION_ID").unwrap_or_default();

    // 若存在 XDG_SESSION_ID 且安装了 loginctl，先排除已锁屏或非活动会话（严格限时 1.5s，避免 D-Bus 卡顿阻塞）
    if !session_id.trim().is_empty() {
        if let Some(text) = run_command_stdout_with_timeout(
            "loginctl",
            &[
                "show-session",
                session_id.trim(),
                "--property=Active",
                "--property=LockedHint",
                "--property=State",
            ],
            Duration::from_millis(1500),
        ) {
            let lower = text.to_lowercase();
            if lower.contains("lockedhint=yes") {
                return (false, Some(format!("Linux 图形会话已锁定: {session_id}")));
            }
            if lower.contains("active=no") || lower.contains("state=closing") {
                return (false, Some(format!("Linux 图形会话非活动: {session_id}")));
            }
        }
    }

    if !wayland.trim().is_empty() {
        let sock_path = if wayland.starts_with('/') {
            PathBuf::from(wayland.trim())
        } else if !xdg_runtime.trim().is_empty() {
            PathBuf::from(xdg_runtime.trim()).join(wayland.trim())
        } else {
            return (false, Some("Wayland 缺少 XDG_RUNTIME_DIR".to_owned()));
        };
        if UnixStream::connect(&sock_path).is_ok() {
            return (true, Some(format!("Wayland 图形会话可用 ({wayland})")));
        }
        return (
            false,
            Some(format!("Wayland socket 不可连接: {}", sock_path.display())),
        );
    }

    if !display.trim().is_empty() {
        let trimmed = display.trim();
        if let Some(num) = trimmed
            .strip_prefix("unix:")
            .or_else(|| trimmed.strip_prefix(':'))
            .and_then(|s| s.split('.').next())
            .filter(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit()))
        {
            let sock = PathBuf::from(format!("/tmp/.X11-unix/X{num}"));
            if UnixStream::connect(&sock).is_ok() {
                return (true, Some(format!("X11 图形会话可用 ({trimmed})")));
            }
        }
        return (false, Some(format!("X11 显示不可用: {trimmed}")));
    }

    (false, Some("未发现 DISPLAY 或 WAYLAND_DISPLAY".to_owned()))
}

#[cfg(target_os = "linux")]
fn run_command_stdout_with_timeout(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> Option<String> {
    use std::io::Read;
    use std::process::{Command, Stdio};
    use std::time::Instant;

    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    return None;
                }
                let mut out = String::new();
                if let Some(mut stdout) = child.stdout.take() {
                    let _ = stdout.read_to_string(&mut out);
                }
                return Some(out);
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_windows_and_linux_os_types() {
        assert_eq!(normalize_os_type("Windows", "11 (22631)", "22631"), "Win11");
        assert_eq!(normalize_os_type("Windows", "10 (19045)", "19045"), "Win10");
        assert_eq!(normalize_os_type("Windows", "7 (7601)", "7601"), "Win7");
        assert_eq!(normalize_os_type("Windows", "6.1.7601", ""), "Win7");
        assert_eq!(normalize_os_type("Kylin", "V10", ""), format!("麒麟({})", normalize_arch_short(std::env::consts::ARCH)));
        assert_eq!(normalize_os_type("UnionTech OS", "20", ""), format!("统信UOS({})", normalize_arch_short(std::env::consts::ARCH)));
    }

    #[test]
    fn normalizes_and_filters_macs() {
        assert_eq!(
            normalize_mac("AA-BB-CC-11-22-33").as_deref(),
            Some("aa:bb:cc:11:22:33")
        );
        assert_eq!(normalize_mac("00:00:00:00:00:00"), None);
        assert_eq!(normalize_mac("ff:ff:ff:ff:ff:ff"), None);
        assert_eq!(normalize_mac("not-a-mac"), None);
        assert!(is_virtual_interface("docker0"));
        assert!(is_virtual_interface("vEthernet (WSL)"));
        assert!(!is_virtual_interface("Ethernet"));
        assert!(!is_virtual_interface("ens33"));
    }

    #[test]
    fn persists_stable_machine_code() {
        let dir = std::env::temp_dir().join(format!("pzagent-id-test-{}", Uuid::new_v4()));
        let first = resolve_stable_machine_code(None, &dir, "http://127.0.0.1:8080");
        let second = resolve_stable_machine_code(None, &dir, "http://127.0.0.1:8080");
        assert_eq!(first, second);
        assert!(first.starts_with("ng-"));
        assert_eq!(
            resolve_stable_machine_code(Some("explicit-01"), &dir, "http://127.0.0.1:8080"),
            "explicit-01"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn regenerates_machine_code_when_vm_cloned_with_new_mac() {
        let dir = std::env::temp_dir().join(format!("pzagent-clone-id-test-{}", Uuid::new_v4()));
        let tpl_mac = "00:11:22:33:44:01".to_owned();
        let extra_mac = "00:11:22:33:44:02".to_owned();
        let clone_mac = "00:11:22:33:44:99".to_owned();

        // 1. 模板机首次启动：生成并持久化基于模板 MAC 的 machine_code
        let tpl_code = resolve_stable_machine_code_with_macs(
            None,
            &dir,
            std::slice::from_ref(&tpl_mac),
            std::slice::from_ref(&tpl_mac),
        );
        assert_eq!(tpl_code, derive_machine_code_from_mac(&tpl_mac));

        // 2. 模板机新增副网卡或主路由网卡顺序变化时，只要任一网卡匹配即保持原 machine_code 稳定
        let multi_nic = vec![extra_mac.clone(), tpl_mac.clone()];
        let kept = resolve_stable_machine_code_with_macs(None, &dir, &multi_nic, &multi_nic);
        assert_eq!(kept, tpl_code);

        // 3. 启动瞬间暂未采集到任何网卡时，保留磁盘中既有 machine_code
        let kept_no_nic = resolve_stable_machine_code_with_macs(None, &dir, &[], &[]);
        assert_eq!(kept_no_nic, tpl_code);

        // 4. 虚拟机克隆后磁盘仍带着模板机的 machine_code，但本机 MAC 已变为新网卡 -> 必须重新生成并覆写落盘
        let clone_code = resolve_stable_machine_code_with_macs(
            None,
            &dir,
            std::slice::from_ref(&clone_mac),
            std::slice::from_ref(&clone_mac),
        );
        assert_eq!(clone_code, derive_machine_code_from_mac(&clone_mac));
        assert_ne!(clone_code, tpl_code);
        assert_eq!(
            std::fs::read_to_string(dir.join("machine_code"))
                .unwrap()
                .trim(),
            clone_code
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn upgrades_uuid_fallback_and_respects_custom_machine_code() {
        let dir = std::env::temp_dir().join(format!("pzagent-uuid-id-test-{}", Uuid::new_v4()));
        // 首次启动无网卡，回退生成 ng-<32hex> UUID
        let uuid_code = resolve_stable_machine_code_with_macs(None, &dir, &[], &[]);
        assert!(is_auto_generated_machine_code(&uuid_code));
        assert_eq!(uuid_code.len(), 3 + 32);

        // 后续网卡就绪后自动收敛为基于真实 MAC 的 ng-<16hex>
        let mac = "aa:bb:cc:dd:ee:01".to_owned();
        let converged = resolve_stable_machine_code_with_macs(
            None,
            &dir,
            std::slice::from_ref(&mac),
            std::slice::from_ref(&mac),
        );
        assert_eq!(converged, derive_machine_code_from_mac(&mac));

        // 显式指定或手工写入的非 ng- 自定义 ID 保持不变
        std::fs::write(dir.join("machine_code"), "custom-lab-node-01").unwrap();
        let kept_custom = resolve_stable_machine_code_with_macs(
            None,
            &dir,
            std::slice::from_ref(&mac),
            std::slice::from_ref(&mac),
        );
        assert_eq!(kept_custom, "custom-lab-node-01");
        assert_eq!(
            resolve_stable_machine_code_with_macs(
                Some("explicit-override"),
                &dir,
                std::slice::from_ref(&mac),
                std::slice::from_ref(&mac),
            ),
            "explicit-override"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn samples_single_volume_disk_and_telemetry_cache() {
        let dir = std::env::temp_dir().join(format!("pzagent-tele-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        let sampler = ResourceSampler::new();
        let res = sampler.sample(&dir.join("not-created-yet"));
        let disk = res.disk_percent.expect("single-volume disk usage should succeed");
        assert!((0.0..=100.0).contains(&disk), "disk={disk}");

        let info = MachineInfo::collect("http://127.0.0.1:18090");
        let cache = TelemetryCache::start(
            info,
            "http://127.0.0.1:18090".to_owned(),
            Some("127.0.0.1".to_owned()),
            dir.clone(),
            Duration::from_secs(2),
        );
        let snap = cache.current();
        assert_eq!(snap.advertise_host, "127.0.0.1");
        assert!(snap.resources.disk_percent.is_some());
        cache.stop();

        let _ = std::fs::remove_dir_all(&dir);
    }
}
