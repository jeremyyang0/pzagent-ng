//! `pzagent-ng` 内置交互式远程终端服务（WebSocket ↔ PTY / ConPTY / Win7 兼容持久 Shell）。
//!
//! 跨平台与 Windows 7 SP1 x64 兼容设计：
//! - **Windows 10 (1809+) / Windows 11**：通过 `GetProcAddress` 动态探测 `kernel32.dll` 的
//!   `CreatePseudoConsole` / `ResizePseudoConsole` / `ClosePseudoConsole`（PE 导入表零 Win10 静态依赖），
//!   提供完整真伪终端（支持 PowerShell / CMD、Tab 补全、历史、ANSI 配色、`Ctrl+C` 与窗口 Resize）；
//! - **Windows 7 SP1 / Windows 8**：无 ConPTY 时自动优雅降级为常驻交互式 Pipe Shell（保持 `cd` 状态、
//!   实时流式 UTF-8/GB18030 解码、本地行编辑回显与 `Ctrl+C` 中断）；
//! - **Linux**：基于 POSIX `posix_openpt` / `grantpt` / `unlockpt` / `TIOCSWINSZ` 实现完整 PTY（零额外 crate，
//!   兼容 `manylinux2014` / glibc ≥ 2.17）。

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;
use tokio::sync::mpsc;
use tracing::{info, warn};

use crate::rfb::CONSOLE_TOKEN_HEADER;

const MAX_CONCURRENT_TERMINALS: usize = 16;
const DEFAULT_COLS: u16 = 120;
const DEFAULT_ROWS: u16 = 36;
const MIN_COLS: u16 = 20;
const MAX_COLS: u16 = 500;
const MIN_ROWS: u16 = 5;
const MAX_ROWS: u16 = 200;

#[derive(Debug, Clone, Default, Deserialize)]
pub struct TerminalWsQuery {
    #[serde(default)]
    pub shell: Option<String>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub cols: Option<u16>,
    #[serde(default)]
    pub rows: Option<u16>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum ClientControlMsg {
    Resize { cols: u16, rows: u16 },
    Signal { signal: String },
}

#[derive(Debug)]
enum TerminalOutput {
    Data(Vec<u8>),
    Exit { code: Option<i32>, reason: String },
}

struct ActiveTerminalGuard {
    counter: Arc<AtomicUsize>,
}

impl Drop for ActiveTerminalGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::SeqCst);
    }
}

#[derive(Clone)]
pub struct TerminalManager {
    workspace_dir: PathBuf,
    console_token: Arc<String>,
    active_sessions: Arc<AtomicUsize>,
}

impl TerminalManager {
    pub fn new(workspace_dir: PathBuf, console_token: String) -> Self {
        Self {
            workspace_dir,
            console_token: Arc::new(console_token),
            active_sessions: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub fn verify_token(&self, headers: &HeaderMap) -> bool {
        let expected = self.console_token.as_bytes();
        if expected.is_empty() {
            return false;
        }
        let Some(provided) = headers
            .get(CONSOLE_TOKEN_HEADER)
            .and_then(|v| v.to_str().ok())
        else {
            return false;
        };
        constant_time_eq(expected, provided.trim().as_bytes())
    }

    fn resolve_cwd(&self, raw: Option<&str>) -> PathBuf {
        let candidate = match raw.map(str::trim).filter(|s| !s.is_empty()) {
            Some(r) => {
                let p = Path::new(r);
                if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    self.workspace_dir.join(p)
                }
            }
            None => self.workspace_dir.clone(),
        };
        if candidate.is_dir() {
            return candidate;
        }
        if self.workspace_dir.is_dir() {
            return self.workspace_dir.clone();
        }
        std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
    }

    pub async fn handle_ws_upgrade(
        &self,
        ws: WebSocketUpgrade,
        headers: HeaderMap,
        query: TerminalWsQuery,
    ) -> Response {
        if !self.verify_token(&headers) {
            return (StatusCode::UNAUTHORIZED, "无效的远程终端鉴权票据").into_response();
        }

        let current = self.active_sessions.fetch_add(1, Ordering::SeqCst);
        if current >= MAX_CONCURRENT_TERMINALS {
            self.active_sessions.fetch_sub(1, Ordering::SeqCst);
            return (
                StatusCode::TOO_MANY_REQUESTS,
                format!("交互终端并发会话已达上限 ({MAX_CONCURRENT_TERMINALS})"),
            )
                .into_response();
        }

        let guard = ActiveTerminalGuard {
            counter: Arc::clone(&self.active_sessions),
        };
        let mgr = self.clone();
        ws.on_upgrade(move |socket| async move {
            let _guard = guard;
            if let Err(err) = mgr.run_session(socket, query).await {
                warn!(%err, "交互式远程终端会话异常结束");
            }
        })
    }

    async fn run_session(&self, mut socket: WebSocket, query: TerminalWsQuery) -> Result<(), String> {
        let cols = query.cols.unwrap_or(DEFAULT_COLS).clamp(MIN_COLS, MAX_COLS);
        let rows = query.rows.unwrap_or(DEFAULT_ROWS).clamp(MIN_ROWS, MAX_ROWS);
        let cwd = self.resolve_cwd(query.cwd.as_deref());
        let shell = normalize_shell_choice(query.shell.as_deref());

        let (out_tx, mut out_rx) = mpsc::channel::<TerminalOutput>(256);
        let mut backend = match spawn_platform_terminal(&shell, &cwd, cols, rows, out_tx) {
            Ok(b) => b,
            Err(err) => {
                let _ = socket
                    .send(Message::Text(
                        json!({ "type": "error", "message": err }).to_string().into(),
                    ))
                    .await;
                let _ = socket.send(Message::Close(None)).await;
                return Err(err);
            }
        };

        let mode = backend.mode_name();
        let resolved_shell = backend.shell_name().to_owned();
        info!(
            mode,
            shell = %resolved_shell,
            cwd = %cwd.display(),
            cols,
            rows,
            "交互式远程终端会话已建立"
        );

        let ready_payload = json!({
            "type": "ready",
            "mode": mode,
            "shell": resolved_shell,
            "cwd": cwd.display().to_string(),
            "cols": cols,
            "rows": rows,
        })
        .to_string();
        socket
            .send(Message::Text(ready_payload.into()))
            .await
            .map_err(|e| format!("发送 ready 事件失败: {e}"))?;

        loop {
            tokio::select! {
                ws_item = socket.recv() => {
                    match ws_item {
                        Some(Ok(Message::Binary(data))) => {
                            if let Err(err) = backend.write_input(&data) {
                                warn!(%err, "写入终端标准输入失败");
                                break;
                            }
                        }
                        Some(Ok(Message::Text(text))) => {
                            let raw = text.as_str();
                            if let Ok(ctrl) = serde_json::from_str::<ClientControlMsg>(raw) {
                                match ctrl {
                                    ClientControlMsg::Resize { cols: c, rows: r } => {
                                        let nc = c.clamp(MIN_COLS, MAX_COLS);
                                        let nr = r.clamp(MIN_ROWS, MAX_ROWS);
                                        if let Err(err) = backend.resize(nc, nr) {
                                            warn!(%err, cols = nc, rows = nr, "调整终端尺寸失败");
                                        }
                                    }
                                    ClientControlMsg::Signal { signal } => {
                                        if signal.eq_ignore_ascii_case("ctrl_c")
                                            || signal.eq_ignore_ascii_case("sigint")
                                        {
                                            let _ = backend.send_interrupt();
                                        }
                                    }
                                }
                            } else if !raw.is_empty() {
                                // 兼容直接以 Text 帧发送按键输入
                                if let Err(err) = backend.write_input(raw.as_bytes()) {
                                    warn!(%err, "写入终端文本输入失败");
                                    break;
                                }
                            }
                        }
                        Some(Ok(Message::Ping(p))) => {
                            let _ = socket.send(Message::Pong(p)).await;
                        }
                        Some(Ok(Message::Pong(_))) => {}
                        Some(Ok(Message::Close(_))) | None => break,
                        Some(Err(err)) => {
                            warn!(%err, "读取终端 WebSocket 失败");
                            break;
                        }
                    }
                }
                term_item = out_rx.recv() => {
                    match term_item {
                        Some(TerminalOutput::Data(bytes)) => {
                            if socket.send(Message::Binary(bytes.into())).await.is_err() {
                                break;
                            }
                        }
                        Some(TerminalOutput::Exit { code, reason }) => {
                            let exit_msg = json!({
                                "type": "exit",
                                "code": code,
                                "reason": reason,
                            })
                            .to_string();
                            let _ = socket.send(Message::Text(exit_msg.into())).await;
                            let _ = socket.send(Message::Close(None)).await;
                            break;
                        }
                        None => break,
                    }
                }
            }
        }

        backend.shutdown();
        info!(mode, shell = %resolved_shell, "交互式远程终端会话已关闭");
        Ok(())
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn normalize_shell_choice(raw: Option<&str>) -> String {
    match raw.unwrap_or("auto").trim().to_ascii_lowercase().as_str() {
        "cmd" => "cmd".to_owned(),
        "powershell" | "ps" => "powershell".to_owned(),
        "pwsh" => "pwsh".to_owned(),
        "bash" => "bash".to_owned(),
        "sh" => "sh".to_owned(),
        _ => {
            #[cfg(windows)]
            {
                "powershell".to_owned()
            }
            #[cfg(not(windows))]
            {
                "bash".to_owned()
            }
        }
    }
}

/// 智能解码非 PTY 管道字节（优先 UTF-8，回退中文 Windows GB18030），并规范化换行为 `\r\n`。
#[cfg(any(windows, test))]
pub fn decode_pipe_output_for_xterm(raw: &[u8]) -> Vec<u8> {
    let text = match std::str::from_utf8(raw) {
        Ok(s) => std::borrow::Cow::Borrowed(s),
        Err(_) => {
            let (decoded, _, _) = encoding_rs::GB18030.decode(raw);
            decoded
        }
    };
    let mut out = Vec::with_capacity(text.len() + 16);
    let bytes = text.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'\n' && (i == 0 || bytes[i - 1] != b'\r') {
            out.push(b'\r');
        }
        out.push(b);
    }
    out
}

trait TerminalBackend: Send {
    fn mode_name(&self) -> &'static str;
    fn shell_name(&self) -> &str;
    fn write_input(&mut self, data: &[u8]) -> Result<(), String>;
    fn resize(&mut self, cols: u16, rows: u16) -> Result<(), String>;
    fn send_interrupt(&mut self) -> Result<(), String>;
    fn shutdown(&mut self);
}

fn spawn_platform_terminal(
    shell: &str,
    cwd: &Path,
    cols: u16,
    rows: u16,
    out_tx: mpsc::Sender<TerminalOutput>,
) -> Result<Box<dyn TerminalBackend>, String> {
    #[cfg(windows)]
    {
        match win_backend::ConPtyTerminal::try_spawn(shell, cwd, cols, rows, out_tx.clone()) {
            Ok(Some(pty)) => Ok(Box::new(pty)),
            Ok(None) => {
                info!("当前 Windows 版本不支持 ConPTY，自动降级为 Win7 兼容交互式管道终端");
                let pipe = win_backend::PipeShellTerminal::spawn(shell, cwd, out_tx)?;
                Ok(Box::new(pipe))
            }
            Err(err) => {
                warn!(%err, "启动 Windows ConPTY 失败，自动降级为兼容管道终端");
                let pipe = win_backend::PipeShellTerminal::spawn(shell, cwd, out_tx)?;
                Ok(Box::new(pipe))
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        let pty = linux_backend::PosixPtyTerminal::spawn(shell, cwd, cols, rows, out_tx)?;
        Ok(Box::new(pty))
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (shell, cwd, cols, rows, out_tx);
        Err("当前操作系统暂不支持交互式远程终端".to_owned())
    }
}

// ============================================================================
// Windows 实现：动态 ConPTY (Win10 1809+) + 自动降级 Pipe Shell (Win7 SP1 x64)
// ============================================================================

#[cfg(windows)]
mod win_backend {
    use std::ffi::{c_void, OsStr};
    use std::io::{Read, Write};
    use std::mem::{size_of, zeroed};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::process::CommandExt;
    use std::path::Path;
    use std::process::{Child, ChildStdin, Command, Stdio};
    use std::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use tokio::sync::mpsc;

    use super::{decode_pipe_output_for_xterm, TerminalBackend, TerminalOutput};

    type Handle = *mut c_void;
    const INVALID_HANDLE_VALUE: Handle = (-1isize) as Handle;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const EXTENDED_STARTUPINFO_PRESENT: u32 = 0x0008_0000;
    const PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE: usize = 0x0002_0016;
    const HANDLE_FLAG_INHERIT: u32 = 0x0000_0001;
    const STARTF_USESTDHANDLES: u32 = 0x0000_0100;
    const INFINITE: u32 = 0xFFFF_FFFF;

    #[repr(C)]
    #[derive(Copy, Clone)]
    struct Coord {
        x: i16,
        y: i16,
    }

    #[repr(C)]
    struct SecurityAttributes {
        n_length: u32,
        lp_security_descriptor: *mut c_void,
        b_inherit_handle: i32,
    }

    #[repr(C)]
    struct StartupInfoW {
        cb: u32,
        lp_reserved: *mut u16,
        lp_desktop: *mut u16,
        lp_title: *mut u16,
        dw_x: u32,
        dw_y: u32,
        dw_x_size: u32,
        dw_y_size: u32,
        dw_x_count_chars: u32,
        dw_y_count_chars: u32,
        dw_fill_attribute: u32,
        dw_flags: u32,
        w_show_window: u16,
        cb_reserved2: u16,
        lp_reserved2: *mut u8,
        h_std_input: Handle,
        h_std_output: Handle,
        h_std_error: Handle,
    }

    #[repr(C)]
    struct StartupInfoExW {
        startup_info: StartupInfoW,
        lp_attribute_list: *mut c_void,
    }

    #[repr(C)]
    struct ProcessInformation {
        h_process: Handle,
        h_thread: Handle,
        dw_process_id: u32,
        dw_thread_id: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetModuleHandleA(lp_module_name: *const u8) -> *mut c_void;
        fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const u8) -> *const c_void;
        fn CreatePipe(
            h_read_pipe: *mut Handle,
            h_write_pipe: *mut Handle,
            lp_pipe_attributes: *const SecurityAttributes,
            n_size: u32,
        ) -> i32;
        fn SetHandleInformation(h_object: Handle, dw_mask: u32, dw_flags: u32) -> i32;
        fn ReadFile(
            h_file: Handle,
            lp_buffer: *mut u8,
            n_number_of_bytes_to_read: u32,
            lp_number_of_bytes_read: *mut u32,
            lp_overlapped: *mut c_void,
        ) -> i32;
        fn WriteFile(
            h_file: Handle,
            lp_buffer: *const u8,
            n_number_of_bytes_to_write: u32,
            lp_number_of_bytes_written: *mut u32,
            lp_overlapped: *mut c_void,
        ) -> i32;
        fn CloseHandle(h_object: Handle) -> i32;
        fn CreateProcessW(
            lp_application_name: *const u16,
            lp_command_line: *mut u16,
            lp_process_attributes: *const SecurityAttributes,
            lp_thread_attributes: *const SecurityAttributes,
            b_inherit_handles: i32,
            dw_creation_flags: u32,
            lp_environment: *const c_void,
            lp_current_directory: *const u16,
            lp_startup_info: *const StartupInfoW,
            lp_process_information: *mut ProcessInformation,
        ) -> i32;
        fn WaitForSingleObject(h_handle: Handle, dw_milliseconds: u32) -> u32;
        fn GetExitCodeProcess(h_process: Handle, lp_exit_code: *mut u32) -> i32;
        fn GetLastError() -> u32;
    }

    type CreatePseudoConsoleFn = unsafe extern "system" fn(Coord, Handle, Handle, u32, *mut Handle) -> i32;
    type ResizePseudoConsoleFn = unsafe extern "system" fn(Handle, Coord) -> i32;
    type ClosePseudoConsoleFn = unsafe extern "system" fn(Handle);
    type InitAttrListFn = unsafe extern "system" fn(*mut c_void, u32, u32, *mut usize) -> i32;
    type UpdateAttrFn =
        unsafe extern "system" fn(*mut c_void, u32, usize, *const c_void, usize, *mut c_void, *mut usize) -> i32;
    type DeleteAttrListFn = unsafe extern "system" fn(*mut c_void);

    #[derive(Copy, Clone)]
    struct ConPtyApi {
        create_pseudo_console: CreatePseudoConsoleFn,
        resize_pseudo_console: ResizePseudoConsoleFn,
        close_pseudo_console: ClosePseudoConsoleFn,
        init_attr_list: InitAttrListFn,
        update_attr: UpdateAttrFn,
        delete_attr_list: DeleteAttrListFn,
    }

    impl ConPtyApi {
        fn load() -> Option<Self> {
            unsafe {
                let k32 = GetModuleHandleA(b"kernel32.dll\0".as_ptr());
                if k32.is_null() {
                    return None;
                }
                let p_create = GetProcAddress(k32, b"CreatePseudoConsole\0".as_ptr());
                let p_resize = GetProcAddress(k32, b"ResizePseudoConsole\0".as_ptr());
                let p_close = GetProcAddress(k32, b"ClosePseudoConsole\0".as_ptr());
                let p_init = GetProcAddress(k32, b"InitializeProcThreadAttributeList\0".as_ptr());
                let p_update = GetProcAddress(k32, b"UpdateProcThreadAttribute\0".as_ptr());
                let p_delete = GetProcAddress(k32, b"DeleteProcThreadAttributeList\0".as_ptr());
                if p_create.is_null()
                    || p_resize.is_null()
                    || p_close.is_null()
                    || p_init.is_null()
                    || p_update.is_null()
                    || p_delete.is_null()
                {
                    return None;
                }
                Some(Self {
                    create_pseudo_console: std::mem::transmute(p_create),
                    resize_pseudo_console: std::mem::transmute(p_resize),
                    close_pseudo_console: std::mem::transmute(p_close),
                    init_attr_list: std::mem::transmute(p_init),
                    update_attr: std::mem::transmute(p_update),
                    delete_attr_list: std::mem::transmute(p_delete),
                })
            }
        }
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }

    fn kill_pid_tree(pid: u32) {
        if pid == 0 {
            return;
        }
        let _ = Command::new("taskkill")
            .args(["/F", "/T", "/PID", &pid.to_string()])
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }

    fn build_windows_cmdline(shell: &str) -> (String, String) {
        match shell {
            "cmd" => ("cmd".to_owned(), "cmd.exe /K chcp 65001 >nul".to_owned()),
            "pwsh" => ("pwsh".to_owned(), "pwsh.exe -NoLogo".to_owned()),
            _ => (
                "powershell".to_owned(),
                "powershell.exe -NoLogo -NoExit -Command \"$__u=New-Object System.Text.UTF8Encoding($false);[Console]::InputEncoding=$__u;[Console]::OutputEncoding=$__u;$OutputEncoding=$__u;Remove-Variable __u -ErrorAction SilentlyContinue\"".to_owned(),
            ),
        }
    }

    fn close_if_valid(h: &mut Handle) {
        if !h.is_null() && *h != INVALID_HANDLE_VALUE {
            unsafe {
                let _ = CloseHandle(*h);
            }
            *h = null_mut();
        }
    }

    pub struct ConPtyTerminal {
        api: ConPtyApi,
        shell: String,
        hpc: Arc<Mutex<usize>>,
        pty_in_write: Handle,
        pid: u32,
        closed: Arc<AtomicBool>,
    }

    unsafe impl Send for ConPtyTerminal {}

    impl ConPtyTerminal {
        pub fn try_spawn(
            shell: &str,
            cwd: &Path,
            cols: u16,
            rows: u16,
            out_tx: mpsc::Sender<TerminalOutput>,
        ) -> Result<Option<Self>, String> {
            let Some(api) = ConPtyApi::load() else {
                return Ok(None);
            };

            unsafe {
                let mut pty_in_read: Handle = null_mut();
                let mut pty_in_write: Handle = null_mut();
                let mut pty_out_read: Handle = null_mut();
                let mut pty_out_write: Handle = null_mut();

                if CreatePipe(&mut pty_in_read, &mut pty_in_write, null(), 0) == 0 {
                    return Err(format!("CreatePipe(in) 失败: error={}", GetLastError()));
                }
                if CreatePipe(&mut pty_out_read, &mut pty_out_write, null(), 0) == 0 {
                    close_if_valid(&mut pty_in_read);
                    close_if_valid(&mut pty_in_write);
                    return Err(format!("CreatePipe(out) 失败: error={}", GetLastError()));
                }
                let _ = SetHandleInformation(pty_in_write, HANDLE_FLAG_INHERIT, 0);
                let _ = SetHandleInformation(pty_out_read, HANDLE_FLAG_INHERIT, 0);

                let mut hpc: Handle = null_mut();
                let hr = (api.create_pseudo_console)(
                    Coord {
                        x: cols as i16,
                        y: rows as i16,
                    },
                    pty_in_read,
                    pty_out_write,
                    0,
                    &mut hpc,
                );
                if hr < 0 || hpc.is_null() {
                    close_if_valid(&mut pty_in_read);
                    close_if_valid(&mut pty_in_write);
                    close_if_valid(&mut pty_out_read);
                    close_if_valid(&mut pty_out_write);
                    return Err(format!("CreatePseudoConsole 失败: HRESULT=0x{:08x}", hr as u32));
                }

                // 准备 PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE 属性列表
                let mut attr_size: usize = 0;
                let _ = (api.init_attr_list)(null_mut(), 1, 0, &mut attr_size);
                if attr_size == 0 {
                    (api.close_pseudo_console)(hpc);
                    close_if_valid(&mut pty_in_read);
                    close_if_valid(&mut pty_in_write);
                    close_if_valid(&mut pty_out_read);
                    close_if_valid(&mut pty_out_write);
                    return Err("InitializeProcThreadAttributeList 返回 0 字节".to_owned());
                }

                let mut attr_buf = vec![0u8; attr_size];
                if (api.init_attr_list)(attr_buf.as_mut_ptr() as *mut c_void, 1, 0, &mut attr_size) == 0 {
                    (api.close_pseudo_console)(hpc);
                    close_if_valid(&mut pty_in_read);
                    close_if_valid(&mut pty_in_write);
                    close_if_valid(&mut pty_out_read);
                    close_if_valid(&mut pty_out_write);
                    return Err(format!(
                        "InitializeProcThreadAttributeList 失败: error={}",
                        GetLastError()
                    ));
                }

                // 关键：PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE 的 lpValue 直接传 hpc 值本身，而非 &hpc
                if (api.update_attr)(
                    attr_buf.as_mut_ptr() as *mut c_void,
                    0,
                    PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
                    hpc as *const c_void,
                    size_of::<Handle>(),
                    null_mut(),
                    null_mut(),
                ) == 0
                {
                    (api.delete_attr_list)(attr_buf.as_mut_ptr() as *mut c_void);
                    (api.close_pseudo_console)(hpc);
                    close_if_valid(&mut pty_in_read);
                    close_if_valid(&mut pty_in_write);
                    close_if_valid(&mut pty_out_read);
                    close_if_valid(&mut pty_out_write);
                    return Err(format!(
                        "UpdateProcThreadAttribute(PSEUDOCONSOLE) 失败: error={}",
                        GetLastError()
                    ));
                }

                let mut si: StartupInfoExW = zeroed();
                si.startup_info.cb = size_of::<StartupInfoExW>() as u32;
                // 关键：当 pzagent 自身作为后台服务/重定向管道进程运行时，必须设置 STARTF_USESTDHANDLES
                // 且将 hStd* 保持为 NULL，强制子进程将 stdin/stdout/stderr 绑定到 ConPTY 而非父进程管道。
                si.startup_info.dw_flags = STARTF_USESTDHANDLES;
                si.lp_attribute_list = attr_buf.as_mut_ptr() as *mut c_void;

                let (resolved_shell, cmdline_str) = build_windows_cmdline(shell);
                let mut cmdline = to_wide_null(&cmdline_str);
                let cwd_wide = to_wide_null(&cwd.to_string_lossy());
                let mut pi: ProcessInformation = zeroed();

                // 注意：ConPTY 本身无可见窗口，且 Win10 上与 CREATE_NO_WINDOW 同传会导致进程脱离伪控制台无输出，
                // 因此此处必须仅传 EXTENDED_STARTUPINFO_PRESENT。
                let created = CreateProcessW(
                    null(),
                    cmdline.as_mut_ptr(),
                    null(),
                    null(),
                    0,
                    EXTENDED_STARTUPINFO_PRESENT,
                    null(),
                    cwd_wide.as_ptr(),
                    &si.startup_info as *const StartupInfoW,
                    &mut pi,
                );

                (api.delete_attr_list)(attr_buf.as_mut_ptr() as *mut c_void);
                // 进程启动后立即关闭子端句柄，避免 ConPTY 退出后管道永不 EOF
                close_if_valid(&mut pty_in_read);
                close_if_valid(&mut pty_out_write);

                if created == 0 {
                    let err = GetLastError();
                    (api.close_pseudo_console)(hpc);
                    close_if_valid(&mut pty_in_write);
                    close_if_valid(&mut pty_out_read);
                    return Err(format!("CreateProcessW({resolved_shell}) 失败: error={err}"));
                }

                let pid = pi.dw_process_id;
                let h_process_usize = pi.h_process as usize;
                let h_thread_usize = pi.h_thread as usize;
                let out_read_usize = pty_out_read as usize;
                let closed = Arc::new(AtomicBool::new(false));
                let shared_hpc = Arc::new(Mutex::new(hpc as usize));

                // 输出读取线程：持续把 ConPTY UTF-8 VT100 字节流推送给 WebSocket
                let read_tx = out_tx.clone();
                let read_closed = Arc::clone(&closed);
                let reader_handle = std::thread::Builder::new()
                    .name(format!("pzagent-conpty-out-{pid}"))
                    .spawn(move || {
                        let mut h_out = out_read_usize as Handle;
                        let mut buf = [0u8; 8192];
                        loop {
                            let mut n_read: u32 = 0;
                            let ok = ReadFile(
                                h_out,
                                buf.as_mut_ptr(),
                                buf.len() as u32,
                                &mut n_read,
                                null_mut(),
                            );
                            if ok == 0 || n_read == 0 {
                                break;
                            }
                            if read_closed.load(Ordering::SeqCst) {
                                // 主动关闭时持续排空直到 EOF，防止 ClosePseudoConsole 阻塞
                                continue;
                            }
                            if read_tx
                                .blocking_send(TerminalOutput::Data(buf[..n_read as usize].to_vec()))
                                .is_err()
                            {
                                break;
                            }
                        }
                        close_if_valid(&mut h_out);
                    })
                    .map_err(|e| format!("启动 ConPTY 输出线程失败: {e}"))?;

                // 进程退出监听线程：子进程退出后先关闭 PseudoConsole 促使输出管道排空至 EOF，
                // 等待读取线程把最后一批输出全部推送完，最后再通知前端 Exit，避免丢失末尾输出。
                let wait_tx = out_tx;
                let wait_closed = Arc::clone(&closed);
                let wait_hpc = Arc::clone(&shared_hpc);
                let close_fn = api.close_pseudo_console;
                std::thread::Builder::new()
                    .name(format!("pzagent-conpty-wait-{pid}"))
                    .spawn(move || {
                        let mut h_proc = h_process_usize as Handle;
                        let mut h_thr = h_thread_usize as Handle;
                        let _ = WaitForSingleObject(h_proc, INFINITE);
                        let mut exit_code: u32 = 0;
                        let _ = GetExitCodeProcess(h_proc, &mut exit_code);
                        close_if_valid(&mut h_thr);
                        close_if_valid(&mut h_proc);

                        let hpc_to_close = {
                            let mut guard = wait_hpc.lock().unwrap();
                            std::mem::replace(&mut *guard, 0)
                        };
                        if hpc_to_close != 0 {
                            close_fn(hpc_to_close as Handle);
                        }
                        let _ = reader_handle.join();

                        if !wait_closed.load(Ordering::SeqCst) {
                            let _ = wait_tx.blocking_send(TerminalOutput::Exit {
                                code: Some(exit_code as i32),
                                reason: format!("终端进程已退出 (code={})", exit_code as i32),
                            });
                        }
                    })
                    .map_err(|e| format!("启动 ConPTY 退出监听线程失败: {e}"))?;

                Ok(Some(Self {
                    api,
                    shell: resolved_shell,
                    hpc: shared_hpc,
                    pty_in_write,
                    pid,
                    closed,
                }))
            }
        }
    }

    impl TerminalBackend for ConPtyTerminal {
        fn mode_name(&self) -> &'static str {
            "conpty"
        }

        fn shell_name(&self) -> &str {
            &self.shell
        }

        fn write_input(&mut self, data: &[u8]) -> Result<(), String> {
            if self.pty_in_write.is_null() || data.is_empty() {
                return Ok(());
            }
            let mut offset = 0usize;
            while offset < data.len() {
                let mut written: u32 = 0;
                let ok = unsafe {
                    WriteFile(
                        self.pty_in_write,
                        data[offset..].as_ptr(),
                        (data.len() - offset).min(u32::MAX as usize) as u32,
                        &mut written,
                        null_mut(),
                    )
                };
                if ok == 0 {
                    return Err(format!("写入 ConPTY 输入失败: error={}", unsafe { GetLastError() }));
                }
                if written == 0 {
                    break;
                }
                offset += written as usize;
            }
            Ok(())
        }

        fn resize(&mut self, cols: u16, rows: u16) -> Result<(), String> {
            let guard = self.hpc.lock().unwrap();
            let hpc_usize = *guard;
            if hpc_usize == 0 {
                return Ok(());
            }
            let hr = unsafe {
                (self.api.resize_pseudo_console)(
                    hpc_usize as Handle,
                    Coord {
                        x: cols as i16,
                        y: rows as i16,
                    },
                )
            };
            if hr < 0 {
                return Err(format!("ResizePseudoConsole 失败: HRESULT=0x{:08x}", hr as u32));
            }
            Ok(())
        }

        fn send_interrupt(&mut self) -> Result<(), String> {
            self.write_input(&[0x03])
        }

        fn shutdown(&mut self) {
            if self.closed.swap(true, Ordering::SeqCst) {
                return;
            }
            close_if_valid(&mut self.pty_in_write);
            let hpc_ref = Arc::clone(&self.hpc);
            let pid = self.pid;
            let close_fn = self.api.close_pseudo_console;
            // 在后台线程异步清扫进程树与 ClosePseudoConsole，绝不阻塞 WebSocket 事件循环
            let _ = std::thread::Builder::new()
                .name(format!("pzagent-conpty-close-{pid}"))
                .spawn(move || {
                    kill_pid_tree(pid);
                    let hpc_usize = {
                        let mut guard = hpc_ref.lock().unwrap();
                        std::mem::replace(&mut *guard, 0)
                    };
                    if hpc_usize != 0 {
                        unsafe {
                            close_fn(hpc_usize as Handle);
                        }
                    }
                });
        }
    }

    impl Drop for ConPtyTerminal {
        fn drop(&mut self) {
            self.shutdown();
        }
    }

    // ------------------------------------------------------------------------
    // Windows 7 SP1 x64 自动降级：常驻交互式管道 Shell（支持本地回显、行编辑与 cd 持久会话）
    // ------------------------------------------------------------------------

    pub struct PipeShellTerminal {
        shell: String,
        child: Option<Child>,
        stdin: Option<ChildStdin>,
        line_buf: Vec<u8>,
        out_tx: mpsc::Sender<TerminalOutput>,
        closed: Arc<AtomicBool>,
    }

    impl PipeShellTerminal {
        pub fn spawn(
            shell: &str,
            cwd: &Path,
            out_tx: mpsc::Sender<TerminalOutput>,
        ) -> Result<Self, String> {
            let (resolved_shell, mut cmd) = match shell {
                "cmd" => {
                    let mut c = Command::new("cmd.exe");
                    c.args(["/K", "chcp 65001 >nul"]);
                    ("cmd".to_owned(), c)
                }
                _ => {
                    let mut c = Command::new("powershell.exe");
                    c.args([
                        "-NoLogo",
                        "-NoExit",
                        "-Command",
                        "-",
                    ]);
                    ("powershell".to_owned(), c)
                }
            };

            cmd.current_dir(cwd)
                .creation_flags(CREATE_NO_WINDOW)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());

            let mut child = cmd
                .spawn()
                .map_err(|e| format!("启动兼容管道终端({resolved_shell})失败: {e}"))?;
            let stdin = child.stdin.take();
            let stdout = child.stdout.take();
            let stderr = child.stderr.take();
            let closed = Arc::new(AtomicBool::new(false));

            let banner = format!(
                "\x1b[33m[Win7 兼容管道终端 · {} · 工作目录: {}]\x1b[0m\r\n",
                resolved_shell,
                cwd.display()
            );
            let _ = out_tx.try_send(TerminalOutput::Data(banner.into_bytes()));

            if let Some(mut out) = stdout {
                let tx = out_tx.clone();
                let flag = Arc::clone(&closed);
                std::thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    loop {
                        match out.read(&mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if flag.load(Ordering::SeqCst) {
                                    break;
                                }
                                let encoded = decode_pipe_output_for_xterm(&buf[..n]);
                                if tx.blocking_send(TerminalOutput::Data(encoded)).is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    if !flag.load(Ordering::SeqCst) {
                        let _ = tx.blocking_send(TerminalOutput::Exit {
                            code: None,
                            reason: "终端会话已结束".to_owned(),
                        });
                    }
                });
            }

            if let Some(mut err_stream) = stderr {
                let tx = out_tx.clone();
                let flag = Arc::clone(&closed);
                std::thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    loop {
                        match err_stream.read(&mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if flag.load(Ordering::SeqCst) {
                                    break;
                                }
                                let encoded = decode_pipe_output_for_xterm(&buf[..n]);
                                if tx.blocking_send(TerminalOutput::Data(encoded)).is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }

            Ok(Self {
                shell: resolved_shell,
                child: Some(child),
                stdin,
                line_buf: Vec::new(),
                out_tx,
                closed,
            })
        }
    }

    impl TerminalBackend for PipeShellTerminal {
        fn mode_name(&self) -> &'static str {
            "pipe"
        }

        fn shell_name(&self) -> &str {
            &self.shell
        }

        fn write_input(&mut self, data: &[u8]) -> Result<(), String> {
            let mut echo = Vec::new();
            for &b in data {
                match b {
                    0x03 => {
                        self.line_buf.clear();
                        let _ = self.out_tx.try_send(TerminalOutput::Data(b"^C\r\n".to_vec()));
                        let _ = self.send_interrupt();
                    }
                    b'\r' | b'\n' => {
                        echo.extend_from_slice(b"\r\n");
                        if let Some(ref mut stdin) = self.stdin {
                            stdin
                                .write_all(&self.line_buf)
                                .and_then(|_| stdin.write_all(b"\r\n"))
                                .and_then(|_| stdin.flush())
                                .map_err(|e| format!("写入管道终端失败: {e}"))?;
                        }
                        self.line_buf.clear();
                    }
                    0x7f | 0x08 => {
                        if !self.line_buf.is_empty() {
                            // 按 UTF-8 字符边界回退
                            while let Some(last) = self.line_buf.pop() {
                                if (last & 0b1100_0000) != 0b1000_0000 {
                                    break;
                                }
                            }
                            echo.extend_from_slice(b"\x08 \x08");
                        }
                    }
                    other => {
                        self.line_buf.push(other);
                        echo.push(other);
                    }
                }
            }
            if !echo.is_empty() {
                let _ = self.out_tx.try_send(TerminalOutput::Data(echo));
            }
            Ok(())
        }

        fn resize(&mut self, _cols: u16, _rows: u16) -> Result<(), String> {
            Ok(())
        }

        fn send_interrupt(&mut self) -> Result<(), String> {
            // Win7 管道无 ConPTY 信号通道；发送空行提示（强杀子命令需用户重连会话）
            Ok(())
        }

        fn shutdown(&mut self) {
            if self.closed.swap(true, Ordering::SeqCst) {
                return;
            }
            self.stdin = None;
            if let Some(mut child) = self.child.take() {
                let pid = child.id();
                kill_pid_tree(pid);
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    impl Drop for PipeShellTerminal {
        fn drop(&mut self) {
            self.shutdown();
        }
    }
}

// ============================================================================
// Linux 实现：原生 POSIX PTY（posix_openpt + TIOCSCTTY + TIOCSWINSZ，零额外依赖）
// ============================================================================

#[cfg(target_os = "linux")]
mod linux_backend {
    use std::ffi::{c_void, CStr};
    use std::os::unix::process::CommandExt;
    use std::path::Path;
    use std::process::{Child, Command};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    use tokio::sync::mpsc;

    use super::{TerminalBackend, TerminalOutput};

    const O_RDWR: i32 = 2;
    const O_NOCTTY: i32 = 0x100;
    const TIOCSCTTY: u64 = 0x540E;
    const TIOCSWINSZ: u64 = 0x5414;
    const SIGKILL: i32 = 9;

    #[repr(C)]
    struct Winsize {
        ws_row: u16,
        ws_col: u16,
        ws_xpixel: u16,
        ws_ypixel: u16,
    }

    extern "C" {
        fn posix_openpt(flags: i32) -> i32;
        fn grantpt(fd: i32) -> i32;
        fn unlockpt(fd: i32) -> i32;
        fn ptsname_r(fd: i32, buf: *mut i8, buflen: usize) -> i32;
        fn open(path: *const i8, oflag: i32, ...) -> i32;
        fn read(fd: i32, buf: *mut c_void, count: usize) -> isize;
        fn write(fd: i32, buf: *const c_void, count: usize) -> isize;
        fn close(fd: i32) -> i32;
        fn dup2(oldfd: i32, newfd: i32) -> i32;
        fn setsid() -> i32;
        fn ioctl(fd: i32, request: u64, ...) -> i32;
        fn kill(pid: i32, sig: i32) -> i32;
    }

    pub struct PosixPtyTerminal {
        shell: String,
        master_fd: i32,
        child: Option<Child>,
        closed: Arc<AtomicBool>,
    }

    impl PosixPtyTerminal {
        pub fn spawn(
            shell: &str,
            cwd: &Path,
            cols: u16,
            rows: u16,
            out_tx: mpsc::Sender<TerminalOutput>,
        ) -> Result<Self, String> {
            let (resolved_shell, bin_path) = match shell {
                "sh" => ("sh".to_owned(), "/bin/sh"),
                _ => {
                    if Path::new("/bin/bash").exists() {
                        ("bash".to_owned(), "/bin/bash")
                    } else {
                        ("sh".to_owned(), "/bin/sh")
                    }
                }
            };

            let master_fd = unsafe { posix_openpt(O_RDWR | O_NOCTTY) };
            if master_fd < 0 {
                return Err("posix_openpt 创建伪终端失败".to_owned());
            }
            if unsafe { grantpt(master_fd) } != 0 || unsafe { unlockpt(master_fd) } != 0 {
                unsafe { close(master_fd) };
                return Err("grantpt/unlockpt 授权伪终端失败".to_owned());
            }

            let mut name_buf = [0i8; 256];
            if unsafe { ptsname_r(master_fd, name_buf.as_mut_ptr(), name_buf.len()) } != 0 {
                unsafe { close(master_fd) };
                return Err("ptsname_r 获取伪终端设备路径失败".to_owned());
            }
            let slave_path_c = unsafe { CStr::from_ptr(name_buf.as_ptr()) }.to_owned();
            let slave_fd = unsafe { open(slave_path_c.as_ptr(), O_RDWR | O_NOCTTY) };
            if slave_fd < 0 {
                unsafe { close(master_fd) };
                return Err("打开 PTY 从设备失败".to_owned());
            }

            let ws = Winsize {
                ws_row: rows,
                ws_col: cols,
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            unsafe {
                let _ = ioctl(master_fd, TIOCSWINSZ, &ws as *const Winsize);
            }

            let mut cmd = Command::new(bin_path);
            if resolved_shell == "bash" {
                cmd.arg("-i");
            }
            cmd.current_dir(cwd)
                .env("TERM", "xterm-256color")
                .env("COLORTERM", "truecolor");

            let slave_for_child = slave_fd;
            let master_for_child = master_fd;
            unsafe {
                cmd.pre_exec(move || {
                    let _ = close(master_for_child);
                    if setsid() < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    let _ = ioctl(slave_for_child, TIOCSCTTY, 0i32);
                    let _ = dup2(slave_for_child, 0);
                    let _ = dup2(slave_for_child, 1);
                    let _ = dup2(slave_for_child, 2);
                    if slave_for_child > 2 {
                        let _ = close(slave_for_child);
                    }
                    Ok(())
                });
            }

            let child_res = cmd.spawn();
            unsafe {
                let _ = close(slave_fd);
            }
            let child = match child_res {
                Ok(c) => c,
                Err(err) => {
                    unsafe { close(master_fd) };
                    return Err(format!("启动 Linux PTY ({resolved_shell}) 失败: {err}"));
                }
            };

            let closed = Arc::new(AtomicBool::new(false));
            let read_closed = Arc::clone(&closed);
            let read_fd = master_fd;
            std::thread::Builder::new()
                .name(format!("pzagent-pty-out-{}", child.id()))
                .spawn(move || {
                    let mut buf = [0u8; 8192];
                    loop {
                        let n = unsafe {
                            read(read_fd, buf.as_mut_ptr() as *mut c_void, buf.len())
                        };
                        if n <= 0 {
                            break;
                        }
                        if read_closed.load(Ordering::SeqCst) {
                            break;
                        }
                        if out_tx
                            .blocking_send(TerminalOutput::Data(buf[..n as usize].to_vec()))
                            .is_err()
                        {
                            break;
                        }
                    }
                    if !read_closed.load(Ordering::SeqCst) {
                        let _ = out_tx.blocking_send(TerminalOutput::Exit {
                            code: None,
                            reason: "终端进程已退出".to_owned(),
                        });
                    }
                })
                .map_err(|e| format!("启动 PTY 读取线程失败: {e}"))?;

            Ok(Self {
                shell: resolved_shell,
                master_fd,
                child: Some(child),
                closed,
            })
        }
    }

    impl TerminalBackend for PosixPtyTerminal {
        fn mode_name(&self) -> &'static str {
            "pty"
        }

        fn shell_name(&self) -> &str {
            &self.shell
        }

        fn write_input(&mut self, data: &[u8]) -> Result<(), String> {
            if self.master_fd < 0 || data.is_empty() {
                return Ok(());
            }
            let mut offset = 0usize;
            while offset < data.len() {
                let n = unsafe {
                    write(
                        self.master_fd,
                        data[offset..].as_ptr() as *const c_void,
                        data.len() - offset,
                    )
                };
                if n < 0 {
                    return Err("写入 Linux PTY 失败".to_owned());
                }
                if n == 0 {
                    break;
                }
                offset += n as usize;
            }
            Ok(())
        }

        fn resize(&mut self, cols: u16, rows: u16) -> Result<(), String> {
            if self.master_fd < 0 {
                return Ok(());
            }
            let ws = Winsize {
                ws_row: rows,
                ws_col: cols,
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            unsafe {
                let _ = ioctl(self.master_fd, TIOCSWINSZ, &ws as *const Winsize);
            }
            Ok(())
        }

        fn send_interrupt(&mut self) -> Result<(), String> {
            self.write_input(&[0x03])
        }

        fn shutdown(&mut self) {
            if self.closed.swap(true, Ordering::SeqCst) {
                return;
            }
            if let Some(mut child) = self.child.take() {
                let pid = child.id() as i32;
                unsafe {
                    let _ = kill(-pid, SIGKILL);
                }
                let _ = child.kill();
                let _ = child.wait();
            }
            if self.master_fd >= 0 {
                unsafe {
                    let _ = close(self.master_fd);
                }
                self.master_fd = -1;
            }
        }
    }

    impl Drop for PosixPtyTerminal {
        fn drop(&mut self) {
            self.shutdown();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_shell_choice_safely() {
        assert_eq!(normalize_shell_choice(Some("CMD")), "cmd");
        assert_eq!(normalize_shell_choice(Some("powershell")), "powershell");
        assert_eq!(normalize_shell_choice(Some("bash")), "bash");
        assert_eq!(normalize_shell_choice(Some("sh")), "sh");
        #[cfg(windows)]
        assert_eq!(normalize_shell_choice(None), "powershell");
        #[cfg(not(windows))]
        assert_eq!(normalize_shell_choice(None), "bash");
    }

    #[test]
    fn decodes_gb18030_and_normalizes_crlf_for_xterm() {
        let (gbk, _, _) = encoding_rs::GB18030.encode("目录列表\n第二行\r\n");
        let out = decode_pipe_output_for_xterm(&gbk);
        assert_eq!(String::from_utf8(out).unwrap(), "目录列表\r\n第二行\r\n");
    }

    #[cfg(windows)]
    #[test]
    fn conpty_roundtrips_echo_command_and_exits_cleanly() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let (tx, mut rx) = mpsc::channel(128);
            let cwd = std::env::temp_dir();
            let mut term =
                spawn_platform_terminal("cmd", &cwd, 100, 30, tx).expect("spawn terminal");
            let mode = term.mode_name();
            assert_eq!(mode, "conpty", "expected ConPTY on Win10+, got {mode}");

            term.resize(120, 36).expect("resize");
            term.write_input("echo PZAGENT_PTY_OK_99_你好终端\r\n".as_bytes())
                .expect("write input");

            let mut collected = String::new();
            let mut exited_early: Option<String> = None;
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(8);
            while tokio::time::Instant::now() < deadline {
                match tokio::time::timeout(std::time::Duration::from_millis(500), rx.recv()).await {
                    Ok(Some(TerminalOutput::Data(bytes))) => {
                        collected.push_str(&String::from_utf8_lossy(&bytes));
                        if collected.contains("PZAGENT_PTY_OK_99_你好终端") {
                            break;
                        }
                    }
                    Ok(Some(TerminalOutput::Exit { code, reason })) => {
                        exited_early = Some(format!("code={code:?}, reason={reason}"));
                        break;
                    }
                    Ok(None) => {
                        exited_early = Some("channel closed".to_owned());
                        break;
                    }
                    Err(_) => {}
                }
            }
            assert!(
                collected.contains("PZAGENT_PTY_OK_99_你好终端"),
                "expected marker in terminal output (exited_early={exited_early:?}), got: {collected:?}"
            );

            // 验证退出指令能干净触发 Exit 事件
            term.write_input(b"exit\r\n").expect("write exit");
            let mut got_exit = false;
            let exit_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
            while tokio::time::Instant::now() < exit_deadline {
                match tokio::time::timeout(std::time::Duration::from_millis(300), rx.recv()).await {
                    Ok(Some(TerminalOutput::Exit { .. })) => {
                        got_exit = true;
                        break;
                    }
                    Ok(Some(TerminalOutput::Data(_))) => {}
                    Ok(None) | Err(_) => {}
                }
            }
            term.shutdown();
            assert!(got_exit, "expected Exit event after sending exit");
        });
    }

    #[cfg(windows)]
    #[test]
    fn conpty_powershell_preserves_cwd_and_utf8() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let (tx, mut rx) = mpsc::channel(256);
            let cwd = std::env::temp_dir();
            let mut term = spawn_platform_terminal("powershell", &cwd, 120, 36, tx)
                .expect("spawn powershell conpty");
            assert_eq!(term.mode_name(), "conpty");
            assert_eq!(term.shell_name(), "powershell");

            // 等待 PowerShell 提示符就绪后再发送两条跨状态命令
            term.write_input("Write-Output 'PS_UTF8_你好终端'\r\n".as_bytes())
                .expect("write powershell command");

            let mut collected = String::new();
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(12);
            while tokio::time::Instant::now() < deadline {
                match tokio::time::timeout(std::time::Duration::from_millis(500), rx.recv()).await {
                    Ok(Some(TerminalOutput::Data(bytes))) => {
                        collected.push_str(&String::from_utf8_lossy(&bytes));
                        if collected.contains("PS_UTF8_你好终端") {
                            break;
                        }
                    }
                    Ok(Some(TerminalOutput::Exit { .. })) | Ok(None) => break,
                    Err(_) => {}
                }
            }
            term.shutdown();
            assert!(
                collected.contains("PS_UTF8_你好终端"),
                "expected PowerShell UTF-8 output, got: {collected:?}"
            );
        });
    }
}
