//! 跨平台测试机桌面截屏模块。
//!
//! 严格遵守 `NG/AGENTS.md` 兼容红线：
//! - Windows 仅使用 Win2000/Win7 原生 GDI (`user32.dll` / `gdi32.dll`)，零 DXGI / Win8+ 导入符号；
//! - Linux 优先使用纯 Rust `x11rb` 直连 X11 socket（零 `libX11.so` 动态库依赖），Wayland 回退 `grim`/`scrot`/`import`；
//! - 截屏前先通过 `detect_screen_availability()` 校验桌面可用性，锁屏或非交互服务会话明确返回 409，避免产出纯黑误导图。

use crate::machine::detect_screen_availability;

/// 启用 Windows DPI 感知（高分屏 125%/150%/200% 缩放下使 GDI 抓屏分辨率与 `SendInput`
/// 物理虚拟桌面坐标 1:1 对齐，避免高 DPI 下仅截取左上角子区域且鼠标落点按缩放比偏移）。
///
/// 严格遵守 Windows 7 SP1 x64 兼容红线：完全通过 `GetModuleHandleA` / `LoadLibraryA` +
/// `GetProcAddress` 动态探测 `user32.dll` 导出符号，PE 导入表零 Win8+/Win10+ 静态依赖：
/// 1. 优先尝试 Win10 1703+ `SetProcessDpiAwarenessContext(PER_MONITOR_AWARE_V2 = -4)`；
/// 2. 回退至 WinVista/Win7+ `SetProcessDPIAware()`。
pub fn ensure_windows_dpi_awareness() {
    #[cfg(windows)]
    {
        use std::ffi::c_void;
        use std::sync::Once;

        static INIT: Once = Once::new();
        INIT.call_once(|| {
            #[link(name = "kernel32")]
            extern "system" {
                fn GetModuleHandleA(lp_module_name: *const u8) -> *mut c_void;
                fn LoadLibraryA(lp_lib_file_name: *const u8) -> *mut c_void;
                fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const u8) -> *const c_void;
            }

            type SetProcessDpiAwarenessContextFn = unsafe extern "system" fn(isize) -> i32;
            type SetProcessDpiAwareFn = unsafe extern "system" fn() -> i32;
            const DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2: isize = -4;

            unsafe {
                let mut user32 = GetModuleHandleA(b"user32.dll\0".as_ptr());
                if user32.is_null() {
                    user32 = LoadLibraryA(b"user32.dll\0".as_ptr());
                }
                if user32.is_null() {
                    return;
                }
                let ctx_proc = GetProcAddress(user32, b"SetProcessDpiAwarenessContext\0".as_ptr());
                if !ctx_proc.is_null() {
                    let func: SetProcessDpiAwarenessContextFn = std::mem::transmute(ctx_proc);
                    if func(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) != 0 {
                        return;
                    }
                }
                let aware_proc = GetProcAddress(user32, b"SetProcessDPIAware\0".as_ptr());
                if !aware_proc.is_null() {
                    let func: SetProcessDpiAwareFn = std::mem::transmute(aware_proc);
                    let _ = func();
                }
            }
        });
    }
}

#[derive(Debug, Clone)]
pub struct ScreenCapture {
    pub png_bytes: Vec<u8>,
    pub width: u32,
    pub height: u32,
    pub monitor_count: u32,
    pub backend: &'static str,
}

#[derive(Debug, Clone)]
pub enum ScreenCaptureError {
    Unavailable(String),
    Internal(String),
}

pub async fn capture_screen() -> Result<ScreenCapture, ScreenCaptureError> {
    tokio::task::spawn_blocking(capture_screen_blocking)
        .await
        .map_err(|e| ScreenCaptureError::Internal(format!("截屏任务执行异常: {e}")))?
}

fn capture_screen_blocking() -> Result<ScreenCapture, ScreenCaptureError> {
    let (available, reason) = detect_screen_availability();
    if !available {
        return Err(ScreenCaptureError::Unavailable(
            reason.unwrap_or_else(|| "当前机器没有可用的交互式图形桌面".to_owned()),
        ));
    }

    #[cfg(windows)]
    {
        capture_windows_gdi()
    }
    #[cfg(target_os = "linux")]
    {
        capture_linux()
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Err(ScreenCaptureError::Unavailable(
            "当前操作系统暂不支持远程截屏".to_owned(),
        ))
    }
}

fn encode_rgb_png(rgb: &[u8], width: u32, height: u32) -> Result<Vec<u8>, ScreenCaptureError> {
    if width == 0 || height == 0 {
        return Err(ScreenCaptureError::Internal("屏幕尺寸无效 (0x0)".to_owned()));
    }
    let expected = (width as usize)
        .saturating_mul(height as usize)
        .saturating_mul(3);
    if rgb.len() != expected {
        return Err(ScreenCaptureError::Internal(format!(
            "像素缓冲大小不匹配: got {}, expected {}",
            rgb.len(),
            expected
        )));
    }

    let mut out = Vec::with_capacity((expected / 4).max(16 * 1024));
    {
        let mut encoder = png::Encoder::new(&mut out, width, height);
        encoder.set_color(png::ColorType::Rgb);
        encoder.set_depth(png::BitDepth::Eight);
        encoder.set_compression(png::Compression::Fast);
        encoder.set_filter(png::FilterType::Sub);
        let mut writer = encoder
            .write_header()
            .map_err(|e| ScreenCaptureError::Internal(format!("写入 PNG 头失败: {e}")))?;
        writer
            .write_image_data(rgb)
            .map_err(|e| ScreenCaptureError::Internal(format!("编码 PNG 数据失败: {e}")))?;
    }
    Ok(out)
}

#[cfg(windows)]
fn capture_windows_gdi() -> Result<ScreenCapture, ScreenCaptureError> {
    ensure_windows_dpi_awareness();
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::ptr::null_mut;

    use windows_sys::Win32::Graphics::Gdi::{
        BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, DeleteObject, GetDC,
        GetDIBits, ReleaseDC, SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS,
        HBITMAP, HDC, HGDIOBJ, SRCCOPY,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetSystemMetrics, SM_CMONITORS, SM_CXSCREEN, SM_CXVIRTUALSCREEN, SM_CYSCREEN,
        SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN,
    };

    struct ScreenDcGuard(HDC);
    impl Drop for ScreenDcGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    ReleaseDC(null_mut(), self.0);
                }
            }
        }
    }

    struct MemDcGuard(HDC);
    impl Drop for MemDcGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    DeleteDC(self.0);
                }
            }
        }
    }

    struct BitmapGuard(HBITMAP);
    impl Drop for BitmapGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    DeleteObject(self.0 as HGDIOBJ);
                }
            }
        }
    }

    unsafe {
        let monitor_count = GetSystemMetrics(SM_CMONITORS).max(1) as u32;
        let mut vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
        let mut vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
        let mut vw = GetSystemMetrics(SM_CXVIRTUALSCREEN);
        let mut vh = GetSystemMetrics(SM_CYVIRTUALSCREEN);
        if vw <= 0 || vh <= 0 {
            vx = 0;
            vy = 0;
            vw = GetSystemMetrics(SM_CXSCREEN);
            vh = GetSystemMetrics(SM_CYSCREEN);
        }
        if vw <= 0 || vh <= 0 {
            return Err(ScreenCaptureError::Unavailable(
                "无法获取有效的 Windows 屏幕分辨率".to_owned(),
            ));
        }

        let width = vw as u32;
        let height = vh as u32;

        let screen_dc = ScreenDcGuard(GetDC(null_mut()));
        if screen_dc.0.is_null() {
            return Err(ScreenCaptureError::Unavailable(
                "获取 Windows 桌面 DC 失败（可能处于非交互会话）".to_owned(),
            ));
        }

        let mem_dc = MemDcGuard(CreateCompatibleDC(screen_dc.0));
        if mem_dc.0.is_null() {
            return Err(ScreenCaptureError::Internal(
                "CreateCompatibleDC 失败".to_owned(),
            ));
        }

        let bitmap = BitmapGuard(CreateCompatibleBitmap(screen_dc.0, vw, vh));
        if bitmap.0.is_null() {
            return Err(ScreenCaptureError::Internal(
                "CreateCompatibleBitmap 失败".to_owned(),
            ));
        }

        let prev_obj = SelectObject(mem_dc.0, bitmap.0 as HGDIOBJ);
        let blt_ok = BitBlt(mem_dc.0, 0, 0, vw, vh, screen_dc.0, vx, vy, SRCCOPY);
        SelectObject(mem_dc.0, prev_obj);
        if blt_ok == 0 {
            return Err(ScreenCaptureError::Unavailable(
                "BitBlt 抓取桌面失败（桌面可能已锁屏或被安全桌面阻断）".to_owned(),
            ));
        }

        let mut bmi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: vw,
                // 负高度表示自顶向下扫描行，避免上下翻转
                biHeight: -vh,
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB,
                biSizeImage: 0,
                biXPelsPerMeter: 0,
                biYPelsPerMeter: 0,
                biClrUsed: 0,
                biClrImportant: 0,
            },
            bmiColors: [std::mem::zeroed(); 1],
        };

        let pixel_count = (width as usize).saturating_mul(height as usize);
        let mut bgra = vec![0u8; pixel_count.saturating_mul(4)];
        let lines = GetDIBits(
            mem_dc.0,
            bitmap.0,
            0,
            height,
            bgra.as_mut_ptr() as *mut c_void,
            &mut bmi,
            DIB_RGB_COLORS,
        );
        if lines == 0 {
            return Err(ScreenCaptureError::Internal(
                "GetDIBits 读取像素缓冲失败".to_owned(),
            ));
        }

        let mut rgb = Vec::with_capacity(pixel_count.saturating_mul(3));
        for px in bgra.chunks_exact(4) {
            rgb.push(px[2]); // R
            rgb.push(px[1]); // G
            rgb.push(px[0]); // B
        }

        let png_bytes = encode_rgb_png(&rgb, width, height)?;
        Ok(ScreenCapture {
            png_bytes,
            width,
            height,
            monitor_count,
            backend: "win32_gdi",
        })
    }
}

#[cfg(target_os = "linux")]
fn capture_linux() -> Result<ScreenCapture, ScreenCaptureError> {
    let wayland = std::env::var("WAYLAND_DISPLAY").unwrap_or_default();
    if !wayland.trim().is_empty() {
        if let Ok(cap) = capture_linux_cli("grim", &["-"], "wayland_grim") {
            return Ok(cap);
        }
    }

    if let Ok(cap) = capture_linux_x11rb() {
        return Ok(cap);
    }

    for (cmd, args, backend) in [
        ("scrot", vec!["-o", "__OUT__"], "x11_scrot"),
        ("import", vec!["-window", "root", "__OUT__"], "x11_import"),
        ("gnome-screenshot", vec!["-f", "__OUT__"], "linux_gnome"),
    ] {
        if let Ok(cap) = capture_linux_cli_file(cmd, &args, backend) {
            return Ok(cap);
        }
    }

    Err(ScreenCaptureError::Unavailable(
        "Linux 桌面截屏失败：X11 直连与系统截屏工具（grim/scrot/import）均不可用".to_owned(),
    ))
}

#[cfg(target_os = "linux")]
fn capture_linux_x11rb() -> Result<ScreenCapture, ScreenCaptureError> {
    use x11rb::connection::Connection;
    use x11rb::protocol::xproto::{ConnectionExt, ImageFormat};

    let (conn, screen_num) = x11rb::connect(None)
        .map_err(|e| ScreenCaptureError::Unavailable(format!("连接 X11 失败: {e}")))?;
    let screen = conn
        .setup()
        .roots
        .get(screen_num)
        .ok_or_else(|| ScreenCaptureError::Unavailable("未找到默认 X11 屏幕".to_owned()))?;
    let root = screen.root;
    let width = u32::from(screen.width_in_pixels);
    let height = u32::from(screen.height_in_pixels);
    let reply = conn
        .get_image(
            ImageFormat::Z_PIXMAP,
            root,
            0,
            0,
            screen.width_in_pixels,
            screen.height_in_pixels,
            !0u32,
        )
        .map_err(|e| ScreenCaptureError::Internal(format!("X11 GetImage 请求失败: {e}")))?
        .reply()
        .map_err(|e| ScreenCaptureError::Internal(format!("X11 GetImage 响应失败: {e}")))?;

    let pixel_count = (width as usize).saturating_mul(height as usize);
    let mut rgb = Vec::with_capacity(pixel_count.saturating_mul(3));
    if reply.data.len() >= pixel_count * 4 {
        for px in reply.data[..pixel_count * 4].chunks_exact(4) {
            rgb.push(px[2]); // R (LSB BGRX)
            rgb.push(px[1]); // G
            rgb.push(px[0]); // B
        }
    } else if reply.data.len() >= pixel_count * 3 {
        for px in reply.data[..pixel_count * 3].chunks_exact(3) {
            rgb.push(px[2]);
            rgb.push(px[1]);
            rgb.push(px[0]);
        }
    } else {
        return Err(ScreenCaptureError::Internal(
            "X11 返回像素数据长度不足".to_owned(),
        ));
    }

    let png_bytes = encode_rgb_png(&rgb, width, height)?;
    Ok(ScreenCapture {
        png_bytes,
        width,
        height,
        monitor_count: 1,
        backend: "x11rb",
    })
}

#[cfg(target_os = "linux")]
fn parse_png_dimensions(png_bytes: &[u8]) -> Result<(u32, u32), ScreenCaptureError> {
    let decoder = png::Decoder::new(std::io::Cursor::new(png_bytes));
    let reader = decoder
        .read_info()
        .map_err(|e| ScreenCaptureError::Internal(format!("解析 PNG 尺寸失败: {e}")))?;
    let info = reader.info();
    Ok((info.width, info.height))
}

#[cfg(target_os = "linux")]
fn capture_linux_cli(
    cmd: &str,
    args: &[&str],
    backend: &'static str,
) -> Result<ScreenCapture, ScreenCaptureError> {
    let out = std::process::Command::new(cmd)
        .args(args)
        .output()
        .map_err(|e| ScreenCaptureError::Unavailable(format!("{cmd} 不可用: {e}")))?;
    if !out.status.success() || out.stdout.is_empty() {
        return Err(ScreenCaptureError::Internal(format!("{cmd} 执行失败")));
    }
    let (width, height) = parse_png_dimensions(&out.stdout)?;
    Ok(ScreenCapture {
        png_bytes: out.stdout,
        width,
        height,
        monitor_count: 1,
        backend,
    })
}

#[cfg(target_os = "linux")]
fn capture_linux_cli_file(
    cmd: &str,
    args: &[&str],
    backend: &'static str,
) -> Result<ScreenCapture, ScreenCaptureError> {
    let tmp = std::env::temp_dir().join(format!("pzagent-shot-{}.png", uuid::Uuid::new_v4()));
    let tmp_str = tmp.to_string_lossy().to_string();
    let replaced: Vec<String> = args
        .iter()
        .map(|a| if *a == "__OUT__" { tmp_str.clone() } else { (*a).to_owned() })
        .collect();
    let status = std::process::Command::new(cmd)
        .args(&replaced)
        .status()
        .map_err(|e| ScreenCaptureError::Unavailable(format!("{cmd} 不可用: {e}")))?;
    let bytes = std::fs::read(&tmp);
    let _ = std::fs::remove_file(&tmp);
    if !status.success() {
        return Err(ScreenCaptureError::Internal(format!("{cmd} 截屏返回非零状态")));
    }
    let png_bytes =
        bytes.map_err(|e| ScreenCaptureError::Internal(format!("读取截屏临时文件失败: {e}")))?;
    let (width, height) = parse_png_dimensions(&png_bytes)?;
    Ok(ScreenCapture {
        png_bytes,
        width,
        height,
        monitor_count: 1,
        backend,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_valid_rgb_png() {
        let rgb = vec![255, 0, 0, 0, 255, 0, 0, 0, 255, 255, 255, 255];
        let png = encode_rgb_png(&rgb, 2, 2).expect("png encode");
        assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));
        let decoder = png::Decoder::new(std::io::Cursor::new(&png));
        let reader = decoder.read_info().expect("png decode");
        assert_eq!(reader.info().width, 2);
        assert_eq!(reader.info().height, 2);
    }
}
