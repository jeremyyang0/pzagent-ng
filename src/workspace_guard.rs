//! 项目工作目录（`workspace/<project>`）进程占用检测与强杀保护。
//!
//! 跨平台支持 Windows 7+ 与 Linux：
//! - 通过 `sysinfo` 检测可执行文件（`exe`）、工作目录（`cwd`）、命令行参数（`cmd`）落在项目目录内的进程；
//! - Windows 额外通过 `CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32)` 检测加载了项目目录内 `.dll`/`.pyd` 的进程；
//! - Linux 额外扫描 `/proc/<pid>/fd` 与 `/proc/<pid>/maps` 检测打开文件句柄或映射 `.so` 的进程；
//! - 自动展开命中进程的全部子孙进程树，严格排除当前 `pzagent` 自身、全部祖先进程及系统核心 PID；
//! - 终止后轮询等待进程退出并额外留出内核释放句柄时间，确保后续 `git clean` / 删除重建 `.venv` 稳定成功。

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

use sysinfo::{Pid, ProcessRefreshKind, ProcessStatus, ProcessesToUpdate, System, UpdateKind};
use tracing::{debug, info, warn};

use crate::config::{path_is_same_or_ancestor, paths_equal_case_aware, resolve_abs_path};

const MAX_CLEANUP_PASSES: usize = 2;
const MAX_ANCESTOR_DEPTH: usize = 64;

#[derive(Debug, Clone)]
pub struct KilledProcessInfo {
    pub pid: u32,
    pub name: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default)]
pub struct WorkspaceCleanupReport {
    pub target_dir: PathBuf,
    pub killed: Vec<KilledProcessInfo>,
    pub remaining_pids: Vec<u32>,
}

impl WorkspaceCleanupReport {
    pub fn format_killed_summary(&self) -> String {
        self.killed
            .iter()
            .map(|p| format!("{}({})[{}]", p.pid, p.name, p.reason))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// 清理占用指定项目工作目录的所有进程（排除当前进程、全部祖先进程及系统进程）。
///
/// `workspace_root` 用于额外安全校验：禁止对 `workspace_root` 本身或其祖先执行清理。
/// 本函数为同步阻塞操作（会短暂轮询等待退出），异步上下文请在 `tokio::task::spawn_blocking` 中调用。
pub fn cleanup_project_dir_processes(
    workspace_root: &Path,
    project_dir: &Path,
) -> WorkspaceCleanupReport {
    let mut report = WorkspaceCleanupReport {
        target_dir: project_dir.to_path_buf(),
        killed: Vec::new(),
        remaining_pids: Vec::new(),
    };

    if !is_safe_project_cleanup_target(workspace_root, project_dir) {
        warn!(
            workspace = %workspace_root.display(),
            project_dir = %project_dir.display(),
            "跳过项目目录进程清理：目标目录不存在或未通过路径安全校验"
        );
        return report;
    }

    let norm_target = normalize_dir_for_matching(project_dir);
    let mut killed_by_pid: BTreeMap<u32, KilledProcessInfo> = BTreeMap::new();
    let mut last_remaining: Vec<u32> = Vec::new();

    for pass in 1..=MAX_CLEANUP_PASSES {
        let mut sys = System::new();
        sys.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing()
                .with_exe(UpdateKind::Always)
                .with_cwd(UpdateKind::Always)
                .with_cmd(UpdateKind::Always),
        );

        let excluded = collect_excluded_pids(&sys);
        let direct_matches = find_direct_occupants(&sys, project_dir, &norm_target, &excluded);
        if direct_matches.is_empty() {
            last_remaining.clear();
            break;
        }

        let victims = expand_descendants(&sys, direct_matches, &excluded);
        if victims.is_empty() {
            last_remaining.clear();
            break;
        }

        info!(
            pass,
            target_dir = %project_dir.display(),
            count = victims.len(),
            "检测到项目工作目录被进程占用，准备强制终止"
        );

        for victim in &victims {
            killed_by_pid
                .entry(victim.pid)
                .or_insert_with(|| victim.clone());
        }

        let victim_pids: Vec<u32> = victims.iter().map(|v| v.pid).collect();
        last_remaining = terminate_and_wait(&victim_pids);

        // 留出短暂缓冲让 OS/NTFS 完成已关闭句柄的延迟释放
        let settle_ms = if cfg!(windows) { 250 } else { 100 };
        std::thread::sleep(Duration::from_millis(settle_ms));

        if !last_remaining.is_empty() && pass == MAX_CLEANUP_PASSES {
            warn!(
                target_dir = %project_dir.display(),
                remaining = ?last_remaining,
                "部分占用项目目录的进程未能终止（可能权限不足或受系统保护）"
            );
        }
    }

    // 过滤出确实已退出的作为 killed，未退出的保留在 remaining_pids
    let remaining_set: HashSet<u32> = last_remaining.iter().copied().collect();
    report.killed = killed_by_pid
        .into_values()
        .filter(|item| !remaining_set.contains(&item.pid))
        .collect();
    report.remaining_pids = last_remaining;

    if !report.killed.is_empty() {
        info!(
            target_dir = %project_dir.display(),
            killed = %report.format_killed_summary(),
            "项目工作目录占用进程清理完成"
        );
    } else {
        debug!(target_dir = %project_dir.display(), "项目工作目录无占用进程");
    }

    report
}

/// 路径安全守卫：
/// 1. `project_dir` 必须已存在且为目录；
/// 2. `project_dir` 必须严格位于 `workspace_root` 之下（不能等于 `workspace_root` 或其祖先）；
/// 3. 规范化后的路径至少包含 2 个普通目录段，防止误扫根目录或顶层系统目录。
pub fn is_safe_project_cleanup_target(workspace_root: &Path, project_dir: &Path) -> bool {
    if !project_dir.is_dir() {
        return false;
    }
    if paths_equal_case_aware(workspace_root, project_dir) {
        return false;
    }
    if !path_is_same_or_ancestor(workspace_root, project_dir) {
        return false;
    }

    let resolved = std::fs::canonicalize(project_dir).unwrap_or_else(|_| resolve_abs_path(project_dir));
    let raw = resolved.to_string_lossy();
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    let normal_segments = Path::new(stripped)
        .components()
        .filter(|c| matches!(c, Component::Normal(_)))
        .count();
    normal_segments >= 2
}

/// 构造不可终止的 PID 集合：系统核心 PID + 当前 `pzagent` 自身 + 全部祖先进程链。
fn collect_excluded_pids(sys: &System) -> HashSet<u32> {
    let mut excluded = HashSet::new();
    excluded.insert(0);
    excluded.insert(1);
    #[cfg(windows)]
    excluded.insert(4);

    let mut cursor = Some(std::process::id());
    for _ in 0..MAX_ANCESTOR_DEPTH {
        let Some(pid) = cursor else {
            break;
        };
        if !excluded.insert(pid) {
            break;
        }
        cursor = sys
            .process(Pid::from_u32(pid))
            .and_then(|p| p.parent())
            .map(|p| p.as_u32());
    }
    excluded
}

fn find_direct_occupants(
    sys: &System,
    project_dir: &Path,
    norm_target: &str,
    excluded: &HashSet<u32>,
) -> Vec<KilledProcessInfo> {
    let mut matched = Vec::new();

    for (pid, proc_) in sys.processes() {
        let pid_u32 = pid.as_u32();
        if excluded.contains(&pid_u32) || !is_process_alive(proc_) {
            continue;
        }

        let reason = if proc_
            .exe()
            .is_some_and(|exe| path_is_same_or_ancestor(project_dir, exe))
        {
            Some("exe")
        } else if proc_
            .cwd()
            .is_some_and(|cwd| path_is_same_or_ancestor(project_dir, cwd))
        {
            Some("cwd")
        } else if proc_
            .cmd()
            .iter()
            .any(|arg| arg_references_dir(&arg.to_string_lossy(), project_dir, norm_target))
        {
            Some("cmd")
        } else {
            platform_extra_occupant_reason(pid_u32, project_dir)
        };

        if let Some(reason) = reason {
            matched.push(KilledProcessInfo {
                pid: pid_u32,
                name: proc_.name().to_string_lossy().into_owned(),
                reason: reason.to_owned(),
            });
        }
    }

    matched
}

fn expand_descendants(
    sys: &System,
    direct: Vec<KilledProcessInfo>,
    excluded: &HashSet<u32>,
) -> Vec<KilledProcessInfo> {
    let mut children_map: HashMap<u32, Vec<u32>> = HashMap::new();
    for (pid, proc_) in sys.processes() {
        if let Some(parent) = proc_.parent() {
            children_map
                .entry(parent.as_u32())
                .or_default()
                .push(pid.as_u32());
        }
    }

    let mut by_pid: BTreeMap<u32, KilledProcessInfo> = BTreeMap::new();
    let mut queue = VecDeque::new();
    for item in direct {
        if !excluded.contains(&item.pid) {
            queue.push_back(item.pid);
            by_pid.insert(item.pid, item);
        }
    }

    while let Some(parent_pid) = queue.pop_front() {
        if let Some(children) = children_map.get(&parent_pid) {
            for &child_pid in children {
                if excluded.contains(&child_pid) || by_pid.contains_key(&child_pid) {
                    continue;
                }
                let name = sys
                    .process(Pid::from_u32(child_pid))
                    .map(|p| p.name().to_string_lossy().into_owned())
                    .unwrap_or_else(|| "unknown".to_owned());
                by_pid.insert(
                    child_pid,
                    KilledProcessInfo {
                        pid: child_pid,
                        name,
                        reason: "child".to_owned(),
                    },
                );
                queue.push_back(child_pid);
            }
        }
    }

    by_pid.into_values().collect()
}

fn normalize_dir_for_matching(dir: &Path) -> String {
    let abs = resolve_abs_path(dir);
    let resolved = std::fs::canonicalize(&abs).unwrap_or(abs);
    let raw = resolved.to_string_lossy();
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    #[cfg(windows)]
    {
        let replaced = stripped.replace('/', "\\").to_ascii_lowercase();
        if replaced.len() > 3 {
            replaced.trim_end_matches('\\').to_owned()
        } else {
            replaced
        }
    }
    #[cfg(not(windows))]
    {
        if stripped.len() > 1 {
            stripped.trim_end_matches('/').to_owned()
        } else {
            stripped.to_owned()
        }
    }
}

/// 判断单条命令行参数是否引用了目标目录（严格校验路径边界，避免 `demo` 误命中 `demo-2`）。
pub fn arg_references_dir(arg: &str, target_dir: &Path, norm_target: &str) -> bool {
    let trimmed = arg.trim().trim_matches(|c| c == '"' || c == '\'');
    if trimmed.is_empty() || norm_target.is_empty() {
        return false;
    }

    // 1. 直接作为路径判断（以及 `--flag=<path>` 的等号右值）
    if Path::new(trimmed).is_absolute() && path_is_same_or_ancestor(target_dir, Path::new(trimmed))
    {
        return true;
    }
    if let Some((_, rhs)) = trimmed.split_once('=') {
        let rhs_clean = rhs.trim().trim_matches(|c| c == '"' || c == '\'');
        if Path::new(rhs_clean).is_absolute()
            && path_is_same_or_ancestor(target_dir, Path::new(rhs_clean))
        {
            return true;
        }
    }

    // 2. 复合脚本/命令字符串内按路径分隔符与定界符精准匹配（例如 `cmd /c "... C:\ws\proj\.venv\..."`）
    #[cfg(windows)]
    let haystack = trimmed.replace('/', "\\").to_ascii_lowercase();
    #[cfg(not(windows))]
    let haystack = trimmed.to_owned();

    let sep = if cfg!(windows) { '\\' } else { '/' };
    let mut search_from = 0usize;
    while let Some(rel_idx) = haystack[search_from..].find(norm_target) {
        let start = search_from + rel_idx;
        let end = start + norm_target.len();

        let left_ok = if start == 0 {
            true
        } else {
            haystack[..start]
                .chars()
                .next_back()
                .is_some_and(|c| {
                    c.is_whitespace() || matches!(c, '"' | '\'' | '=' | ',' | ';' | '(' | ':' | '`')
                })
        };

        let right_ok = if end >= haystack.len() {
            true
        } else {
            haystack[end..].chars().next().is_some_and(|c| {
                c == sep
                    || c.is_whitespace()
                    || matches!(c, '"' | '\'' | ',' | ';' | ')' | '`' | '&' | '|')
            })
        };

        if left_ok && right_ok {
            return true;
        }
        search_from = start + 1;
        while search_from < haystack.len() && !haystack.is_char_boundary(search_from) {
            search_from += 1;
        }
    }

    false
}

#[cfg(windows)]
fn platform_extra_occupant_reason(pid: u32, project_dir: &Path) -> Option<&'static str> {
    if process_has_module_in_dir(pid, project_dir) {
        Some("module")
    } else {
        None
    }
}

#[cfg(windows)]
fn process_has_module_in_dir(pid: u32, project_dir: &Path) -> bool {
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_BAD_LENGTH, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, MODULEENTRY32W,
        TH32CS_SNAPMODULE, TH32CS_SNAPMODULE32,
    };

    // MSDN 建议：目标进程正在初始化模块列表时可能返回 ERROR_BAD_LENGTH，短暂重试最多 3 次。
    let mut snapshot = INVALID_HANDLE_VALUE;
    for _ in 0..3 {
        snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid) };
        if snapshot != INVALID_HANDLE_VALUE {
            break;
        }
        if unsafe { GetLastError() } != ERROR_BAD_LENGTH {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    if snapshot == INVALID_HANDLE_VALUE {
        return false;
    }

    let mut found = false;
    let mut entry = MODULEENTRY32W {
        dwSize: std::mem::size_of::<MODULEENTRY32W>() as u32,
        ..Default::default()
    };

    unsafe {
        if Module32FirstW(snapshot, &mut entry) != 0 {
            loop {
                let len = entry
                    .szExePath
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExePath.len());
                if len > 0 {
                    let mod_path = String::from_utf16_lossy(&entry.szExePath[..len]);
                    if path_is_same_or_ancestor(project_dir, Path::new(&mod_path)) {
                        found = true;
                        break;
                    }
                }
                if Module32NextW(snapshot, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snapshot);
    }

    found
}

#[cfg(target_os = "linux")]
fn platform_extra_occupant_reason(pid: u32, project_dir: &Path) -> Option<&'static str> {
    let fd_dir = format!("/proc/{pid}/fd");
    if let Ok(entries) = std::fs::read_dir(&fd_dir) {
        for entry in entries.flatten() {
            if let Ok(target) = std::fs::read_link(entry.path()) {
                // 内核已删除但仍持有句柄的文件路径后缀可能带 " (deleted)"
                let raw = target.to_string_lossy();
                let cleaned = raw.strip_suffix(" (deleted)").unwrap_or(&raw);
                if cleaned.starts_with('/') && path_is_same_or_ancestor(project_dir, Path::new(cleaned)) {
                    return Some("fd");
                }
            }
        }
    }

    let maps_path = format!("/proc/{pid}/maps");
    if let Ok(content) = std::fs::read_to_string(&maps_path) {
        for line in content.lines() {
            if let Some(mapped) = line.split_whitespace().nth(5) {
                let cleaned = mapped.strip_suffix(" (deleted)").unwrap_or(mapped);
                if cleaned.starts_with('/') && path_is_same_or_ancestor(project_dir, Path::new(cleaned)) {
                    return Some("maps");
                }
            }
        }
    }

    None
}

#[cfg(not(any(windows, target_os = "linux")))]
fn platform_extra_occupant_reason(_pid: u32, _project_dir: &Path) -> Option<&'static str> {
    None
}

/// 终止指定 PID 列表并等待其退出，返回仍存活的 PID 列表。
fn terminate_and_wait(pids: &[u32]) -> Vec<u32> {
    if pids.is_empty() {
        return Vec::new();
    }

    #[cfg(windows)]
    {
        for &pid in pids {
            if !terminate_pid_windows(pid) {
                taskkill_tree_windows(pid);
            }
        }

        let remaining = wait_for_pids_exit(pids, Duration::from_secs(2));
        if remaining.is_empty() {
            return Vec::new();
        }

        // 兜底对仍未退出的 PID 补发 taskkill /F /T
        for &pid in &remaining {
            taskkill_tree_windows(pid);
        }
        wait_for_pids_exit(&remaining, Duration::from_secs(3))
    }

    #[cfg(not(windows))]
    {
        let target_pids: Vec<Pid> = pids.iter().map(|&p| Pid::from_u32(p)).collect();
        let mut sys = System::new();
        sys.refresh_processes_specifics(
            ProcessesToUpdate::Some(&target_pids),
            true,
            ProcessRefreshKind::nothing(),
        );
        for &pid in &target_pids {
            if let Some(proc_) = sys.process(pid) {
                let _ = proc_.kill_with(sysinfo::Signal::Term);
            }
        }

        let remaining = wait_for_pids_exit(pids, Duration::from_secs(2));
        if remaining.is_empty() {
            return Vec::new();
        }

        let rem_pids: Vec<Pid> = remaining.iter().map(|&p| Pid::from_u32(p)).collect();
        sys.refresh_processes_specifics(
            ProcessesToUpdate::Some(&rem_pids),
            true,
            ProcessRefreshKind::nothing(),
        );
        for &pid in &rem_pids {
            if let Some(proc_) = sys.process(pid) {
                let _ = proc_.kill();
            }
        }
        wait_for_pids_exit(&remaining, Duration::from_secs(3))
    }
}

#[cfg(windows)]
fn terminate_pid_windows(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, TerminateProcess, PROCESS_TERMINATE,
    };

    unsafe {
        let handle = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if handle.is_null() {
            return false;
        }
        let ok = TerminateProcess(handle, 1) != 0;
        CloseHandle(handle);
        ok
    }
}

#[cfg(windows)]
fn taskkill_tree_windows(pid: u32) {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let _ = Command::new("taskkill")
        .args(["/F", "/T", "/PID", &pid.to_string()])
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

fn wait_for_pids_exit(pids: &[u32], timeout: Duration) -> Vec<u32> {
    let target_pids: Vec<Pid> = pids.iter().map(|&p| Pid::from_u32(p)).collect();
    let mut sys = System::new();
    let deadline = Instant::now() + timeout;

    loop {
        sys.refresh_processes_specifics(
            ProcessesToUpdate::Some(&target_pids),
            true,
            ProcessRefreshKind::nothing(),
        );
        let alive: Vec<u32> = pids
            .iter()
            .copied()
            .filter(|&p| sys.process(Pid::from_u32(p)).is_some_and(is_process_alive))
            .collect();
        if alive.is_empty() || Instant::now() >= deadline {
            return alive;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn is_process_alive(proc_: &sysinfo::Process) -> bool {
    !matches!(proc_.status(), ProcessStatus::Zombie | ProcessStatus::Dead)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};
    use uuid::Uuid;

    #[test]
    fn safety_guard_rejects_workspace_root_and_shallow_paths() {
        let base = std::env::temp_dir().join(format!("pzagent-guard-safe-{}", Uuid::new_v4()));
        let ws = base.join("workspace");
        let proj = ws.join("demo");
        std::fs::create_dir_all(&proj).unwrap();

        assert!(is_safe_project_cleanup_target(&ws, &proj));
        assert!(!is_safe_project_cleanup_target(&ws, &ws));
        assert!(!is_safe_project_cleanup_target(&ws, &base));
        assert!(!is_safe_project_cleanup_target(&ws, &ws.join("missing")));

        #[cfg(windows)]
        {
            assert!(!is_safe_project_cleanup_target(Path::new(r"C:\"), Path::new(r"C:\Windows")));
        }
        #[cfg(not(windows))]
        {
            assert!(!is_safe_project_cleanup_target(Path::new("/"), Path::new("/tmp")));
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn arg_matcher_respects_directory_boundaries() {
        let base = std::env::temp_dir().join(format!("pzagent-guard-arg-{}", Uuid::new_v4()));
        let proj = base.join("demo");
        let sibling = base.join("demo-2");
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::create_dir_all(&sibling).unwrap();

        let norm = normalize_dir_for_matching(&proj);
        let proj_str = proj.to_string_lossy();
        let sibling_str = sibling.to_string_lossy();

        assert!(arg_references_dir(&proj_str, &proj, &norm));
        assert!(arg_references_dir(
            &proj.join(".venv").join("python").to_string_lossy(),
            &proj,
            &norm
        ));
        assert!(arg_references_dir(
            &format!("--rootdir={proj_str}"),
            &proj,
            &norm
        ));
        assert!(arg_references_dir(
            &format!("echo \"{proj_str}\" && ls"),
            &proj,
            &norm
        ));

        assert!(!arg_references_dir(&sibling_str, &proj, &norm));
        assert!(!arg_references_dir(
            &sibling.join(".venv").to_string_lossy(),
            &proj,
            &norm
        ));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn excludes_current_process_and_parent() {
        let mut sys = System::new();
        sys.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing(),
        );
        let excluded = collect_excluded_pids(&sys);
        let my_pid = std::process::id();
        assert!(excluded.contains(&my_pid));
        if let Some(parent) = sys.process(Pid::from_u32(my_pid)).and_then(|p| p.parent()) {
            assert!(excluded.contains(&parent.as_u32()));
        }
    }

    #[test]
    fn kills_processes_occupying_project_dir_without_touching_sibling_project() {
        let base = std::env::temp_dir().join(format!("pzagent-guard-live-{}", Uuid::new_v4()));
        let ws = base.join("workspace");
        let proj = ws.join("proj-a");
        let venv = proj.join(".venv");
        let sibling = ws.join("proj-a-other");
        std::fs::create_dir_all(&venv).unwrap();
        std::fs::create_dir_all(&sibling).unwrap();

        // 1. 启动一个 cwd 落在 proj-a/.venv 内的占用进程
        let mut occupant = spawn_sleeper(&venv);
        let occupant_pid = occupant.id();

        // 2. 启动一个 cwd 落在兄弟项目 proj-a-other 内的无关进程（严禁误杀）
        let mut bystander = spawn_sleeper(&sibling);
        let bystander_pid = bystander.id();

        // 等待子进程完成初始化并生效 cwd
        std::thread::sleep(Duration::from_millis(300));

        let report = cleanup_project_dir_processes(&ws, &proj);
        assert!(
            report.killed.iter().any(|k| k.pid == occupant_pid),
            "expected occupant pid {occupant_pid} to be killed, report={report:?}"
        );
        assert!(
            !report.killed.iter().any(|k| k.pid == bystander_pid),
            "bystander pid {bystander_pid} in sibling project must NOT be killed, report={report:?}"
        );
        assert!(report.remaining_pids.is_empty());

        // 回收已终止的占用进程，并验证可以立即删除 .venv
        let _ = occupant.wait();
        std::fs::remove_dir_all(&venv).expect("deleting .venv after process cleanup should succeed");

        // 验证兄弟项目进程仍然存活，最后由测试自行清理
        assert!(
            bystander.try_wait().unwrap().is_none(),
            "bystander process should still be running"
        );
        let _ = bystander.kill();
        let _ = bystander.wait();
        let _ = std::fs::remove_dir_all(&base);
    }

    fn spawn_sleeper(cwd: &Path) -> std::process::Child {
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            Command::new("powershell.exe")
                .args(["-NoProfile", "-Command", "Start-Sleep -Seconds 60"])
                .current_dir(cwd)
                .creation_flags(CREATE_NO_WINDOW)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn windows sleeper")
        }
        #[cfg(not(windows))]
        {
            Command::new("sleep")
                .arg("60")
                .current_dir(cwd)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn unix sleeper")
        }
    }
}
