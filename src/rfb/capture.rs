//! RFB 跨平台持续抓屏后端（Windows 7+ 原生 GDI 资源复用 + 光标绘制 / Linux 纯 Rust X11）。
//!
//! 严格遵守 `NG/AGENTS.md` 兼容红线：
//! - Windows 仅使用 Win2000/Win7 原生 `user32.dll` / `gdi32.dll` / `kernel32.dll`，零 DXGI 或 Win8+ 符号；
//! - Linux 使用纯 Rust `x11rb` 持久连接，零 `libX11.so` 动态库依赖。

use crate::machine::detect_screen_availability;

/// 单帧原生 BGRX 桌面缓冲（每像素 4 字节 `[B, G, R, X]`，自顶向下行优先）。
#[derive(Debug, Clone)]
pub struct RawFrame {
    pub width: u16,
    pub height: u16,
    #[allow(dead_code)]
    pub origin_x: i32,
    #[allow(dead_code)]
    pub origin_y: i32,
    pub bgrx: Vec<u8>,
    pub seq: u64,
}

/// 可替换的抓屏接口（生产使用平台后端，单元测试可注入模拟帧源）。
pub trait ScreenCapturer: Send {
    fn capture(&mut self, seq: u64) -> Result<RawFrame, String>;
}

/// 降低当前抓屏线程优先级，保证远程观摩不与被测软件或自动化框架争抢 CPU。
pub fn lower_current_thread_priority() {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::System::Threading::{
            GetCurrentThread, SetThreadPriority, THREAD_PRIORITY_BELOW_NORMAL,
        };
        SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
    }
}

/// 构造当前操作系统的默认持续抓屏器。
pub fn create_platform_capturer() -> Result<Box<dyn ScreenCapturer>, String> {
    #[cfg(windows)]
    {
        Ok(Box::new(WinGdiCapturer::new()))
    }
    #[cfg(target_os = "linux")]
    {
        Ok(Box::new(X11Capturer::new()))
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Err("当前操作系统暂不支持内置 RFB 抓屏".to_owned())
    }
}

#[cfg(windows)]
struct WinGdiCapturer {
    mem_dc: windows_sys::Win32::Graphics::Gdi::HDC,
    bitmap: windows_sys::Win32::Graphics::Gdi::HBITMAP,
    cached_w: i32,
    cached_h: i32,
}

#[cfg(windows)]
unsafe impl Send for WinGdiCapturer {}

#[cfg(windows)]
impl WinGdiCapturer {
    fn new() -> Self {
        crate::screen_capture::ensure_windows_dpi_awareness();
        Self {
            mem_dc: std::ptr::null_mut(),
            bitmap: std::ptr::null_mut(),
            cached_w: 0,
            cached_h: 0,
        }
    }

    fn release_cached(&mut self) {
        use windows_sys::Win32::Graphics::Gdi::{DeleteDC, DeleteObject, HGDIOBJ};
        unsafe {
            if !self.bitmap.is_null() {
                DeleteObject(self.bitmap as HGDIOBJ);
                self.bitmap = std::ptr::null_mut();
            }
            if !self.mem_dc.is_null() {
                DeleteDC(self.mem_dc);
                self.mem_dc = std::ptr::null_mut();
            }
        }
        self.cached_w = 0;
        self.cached_h = 0;
    }

    fn ensure_resources(
        &mut self,
        screen_dc: windows_sys::Win32::Graphics::Gdi::HDC,
        vw: i32,
        vh: i32,
    ) -> Result<(), String> {
        use windows_sys::Win32::Graphics::Gdi::{CreateCompatibleBitmap, CreateCompatibleDC};
        if !self.mem_dc.is_null()
            && !self.bitmap.is_null()
            && self.cached_w == vw
            && self.cached_h == vh
        {
            return Ok(());
        }
        self.release_cached();
        unsafe {
            let mem_dc = CreateCompatibleDC(screen_dc);
            if mem_dc.is_null() {
                return Err("CreateCompatibleDC 失败".to_owned());
            }
            let bitmap = CreateCompatibleBitmap(screen_dc, vw, vh);
            if bitmap.is_null() {
                windows_sys::Win32::Graphics::Gdi::DeleteDC(mem_dc);
                return Err("CreateCompatibleBitmap 失败".to_owned());
            }
            self.mem_dc = mem_dc;
            self.bitmap = bitmap;
            self.cached_w = vw;
            self.cached_h = vh;
        }
        Ok(())
    }
}

#[cfg(windows)]
impl Drop for WinGdiCapturer {
    fn drop(&mut self) {
        self.release_cached();
    }
}

#[cfg(windows)]
impl ScreenCapturer for WinGdiCapturer {
    fn capture(&mut self, seq: u64) -> Result<RawFrame, String> {
        use std::ffi::c_void;
        use std::mem::size_of;
        use std::ptr::null_mut;

        use windows_sys::Win32::Graphics::Gdi::{
            BitBlt, DeleteObject, GetDC, GetDIBits, ReleaseDC, SelectObject, BITMAPINFO,
            BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, HDC, HGDIOBJ, SRCCOPY,
        };
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            DrawIconEx, GetCursorInfo, GetIconInfo, GetSystemMetrics, CURSORINFO, CURSOR_SHOWING,
            DI_NORMAL, ICONINFO, SM_CXSCREEN, SM_CXVIRTUALSCREEN, SM_CYSCREEN, SM_CYVIRTUALSCREEN,
            SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN,
        };

        let (available, reason) = detect_screen_availability();
        if !available {
            return Err(reason.unwrap_or_else(|| "Windows 交互桌面当前不可用（可能已锁屏）".to_owned()));
        }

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

        unsafe {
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
            if vw <= 0 || vh <= 0 || vw > u16::MAX as i32 || vh > u16::MAX as i32 {
                return Err(format!("无效的 Windows 虚拟屏幕尺寸: {vw}x{vh}"));
            }

            let screen_dc = ScreenDcGuard(GetDC(null_mut()));
            if screen_dc.0.is_null() {
                return Err("获取 Windows 桌面 DC 失败".to_owned());
            }

            self.ensure_resources(screen_dc.0, vw, vh)?;

            let prev_obj = SelectObject(self.mem_dc, self.bitmap as HGDIOBJ);
            let blt_ok = BitBlt(self.mem_dc, 0, 0, vw, vh, screen_dc.0, vx, vy, SRCCOPY);
            if blt_ok == 0 {
                SelectObject(self.mem_dc, prev_obj);
                return Err("BitBlt 抓取桌面失败（可能已锁屏或处于安全桌面）".to_owned());
            }

            // 将当前系统鼠标光标绘制到内存 DC，保证远端看到真实指针形态（文本/手型/箭头）
            let mut ci: CURSORINFO = std::mem::zeroed();
            ci.cbSize = size_of::<CURSORINFO>() as u32;
            if GetCursorInfo(&mut ci) != 0
                && (ci.flags & CURSOR_SHOWING) != 0
                && !ci.hCursor.is_null()
            {
                let mut hx = 0i32;
                let mut hy = 0i32;
                let mut icon_info: ICONINFO = std::mem::zeroed();
                if GetIconInfo(ci.hCursor, &mut icon_info) != 0 {
                    hx = icon_info.xHotspot as i32;
                    hy = icon_info.yHotspot as i32;
                    if !icon_info.hbmMask.is_null() {
                        DeleteObject(icon_info.hbmMask as HGDIOBJ);
                    }
                    if !icon_info.hbmColor.is_null() {
                        DeleteObject(icon_info.hbmColor as HGDIOBJ);
                    }
                }
                let cx = ci.ptScreenPos.x - vx - hx;
                let cy = ci.ptScreenPos.y - vy - hy;
                let _ = DrawIconEx(
                    self.mem_dc,
                    cx,
                    cy,
                    ci.hCursor,
                    0,
                    0,
                    0,
                    null_mut(),
                    DI_NORMAL,
                );
            }

            SelectObject(self.mem_dc, prev_obj);

            let mut bmi = BITMAPINFO {
                bmiHeader: BITMAPINFOHEADER {
                    biSize: size_of::<BITMAPINFOHEADER>() as u32,
                    biWidth: vw,
                    biHeight: -vh, // 负高度：自顶向下扫描行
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

            let width = vw as u16;
            let height = vh as u16;
            let pixel_bytes = (width as usize) * (height as usize) * 4;
            let mut bgrx = vec![0u8; pixel_bytes];
            let lines = GetDIBits(
                self.mem_dc,
                self.bitmap,
                0,
                height as u32,
                bgrx.as_mut_ptr() as *mut c_void,
                &mut bmi,
                DIB_RGB_COLORS,
            );
            if lines == 0 {
                return Err("GetDIBits 读取像素数据失败".to_owned());
            }

            Ok(RawFrame {
                width,
                height,
                origin_x: vx,
                origin_y: vy,
                bgrx,
                seq,
            })
        }
    }
}

#[cfg(target_os = "linux")]
struct X11Capturer {
    conn: Option<(x11rb::rust_connection::RustConnection, usize)>,
}

#[cfg(target_os = "linux")]
impl X11Capturer {
    fn new() -> Self {
        Self { conn: None }
    }

    fn ensure_conn(&mut self) -> Result<&(x11rb::rust_connection::RustConnection, usize), String> {
        if self.conn.is_none() {
            let pair = x11rb::connect(None).map_err(|e| format!("连接 X11 失败: {e}"))?;
            self.conn = Some(pair);
        }
        Ok(self.conn.as_ref().unwrap())
    }
}

#[cfg(target_os = "linux")]
impl ScreenCapturer for X11Capturer {
    fn capture(&mut self, seq: u64) -> Result<RawFrame, String> {
        use x11rb::connection::Connection;
        use x11rb::protocol::xproto::{ConnectionExt, ImageFormat};

        let (available, reason) = detect_screen_availability();
        if !available {
            return Err(reason.unwrap_or_else(|| "Linux 图形桌面当前不可用".to_owned()));
        }

        let res = (|| -> Result<RawFrame, String> {
            let (conn, screen_num) = self.ensure_conn()?;
            let screen = conn
                .setup()
                .roots
                .get(*screen_num)
                .ok_or_else(|| "未找到默认 X11 屏幕".to_owned())?;
            let root = screen.root;
            let geom = conn
                .get_geometry(root)
                .map_err(|e| format!("X11 GetGeometry 请求失败: {e}"))?
                .reply()
                .map_err(|e| format!("X11 GetGeometry 响应失败: {e}"))?;
            let width = geom.width;
            let height = geom.height;
            if width == 0 || height == 0 {
                return Err("X11 屏幕尺寸无效 (0x0)".to_owned());
            }

            let reply = conn
                .get_image(ImageFormat::Z_PIXMAP, root, 0, 0, width, height, !0u32)
                .map_err(|e| format!("X11 GetImage 请求失败: {e}"))?
                .reply()
                .map_err(|e| format!("X11 GetImage 响应失败: {e}"))?;

            let pixel_count = (width as usize) * (height as usize);
            let bgrx = if reply.data.len() >= pixel_count * 4 {
                reply.data[..pixel_count * 4].to_vec()
            } else if reply.data.len() >= pixel_count * 3 {
                let mut out = Vec::with_capacity(pixel_count * 4);
                for px in reply.data[..pixel_count * 3].chunks_exact(3) {
                    out.extend_from_slice(&[px[0], px[1], px[2], 0]);
                }
                out
            } else {
                return Err("X11 GetImage 返回像素数据长度不足".to_owned());
            };

            Ok(RawFrame {
                width,
                height,
                origin_x: 0,
                origin_y: 0,
                bgrx,
                seq,
            })
        })();

        if res.is_err() {
            // 连接异常时重置，下一帧自动重连
            self.conn = None;
        }
        res
    }
}
