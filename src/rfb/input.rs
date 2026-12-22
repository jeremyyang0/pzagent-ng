//! RFB 跨平台键鼠与剪贴板注入后端（Windows SendInput / Linux X11 XTEST）。
//!
//! 关键安全特性：
//! - 记录所有按下的键盘按键与鼠标按键，会话断开时自动调用 `release_all()` 防止目标机卡键；
//! - 严格遵守 Windows 7 SP1 x64 兼容红线，仅使用 `user32.dll` / `kernel32.dll` 原生 API。

/// 跨平台输入注入接口（单元测试可注入 Mock 校验事件序列）。
pub trait InputInjector: Send {
    fn pointer_event(&mut self, button_mask: u8, x: u16, y: u16, fb_w: u16, fb_h: u16);
    fn key_event(&mut self, down: bool, keysym: u32);
    fn set_clipboard(&mut self, text: &str);
    fn release_all(&mut self);
}

pub fn create_platform_input() -> Box<dyn InputInjector> {
    #[cfg(windows)]
    {
        Box::new(WinInputInjector::new())
    }
    #[cfg(target_os = "linux")]
    {
        Box::new(X11InputInjector::new())
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Box::new(NoopInputInjector)
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
struct NoopInputInjector;

#[cfg(not(any(windows, target_os = "linux")))]
impl InputInjector for NoopInputInjector {
    fn pointer_event(&mut self, _button_mask: u8, _x: u16, _y: u16, _fb_w: u16, _fb_h: u16) {}
    fn key_event(&mut self, _down: bool, _keysym: u32) {}
    fn set_clipboard(&mut self, _text: &str) {}
    fn release_all(&mut self) {}
}

/// 将 RFB 帧缓冲像素坐标 `coord ∈ [0, span - 1]` 映射到 Win32 `SendInput` 绝对虚拟桌面坐标
/// `[0, 65535]` 的像素中心位置，避免整数截断导致的 1px 落点偏差。
#[cfg(any(windows, test))]
pub fn pixel_to_win32_abs(coord: u16, span: u16) -> i32 {
    let s = (span as i64).max(1);
    let c = (coord as i64).clamp(0, s - 1);
    (((c * 2 + 1) * 65536) / (2 * s)).clamp(0, 65535) as i32
}

/// 将 X11 KeySym 解码为 Unicode 字符（涵盖 ASCII 可打印字符、Latin-1 与 0x01000000+ Unicode 映射）。
#[cfg(any(windows, test))]
pub fn keysym_to_unicode(keysym: u32) -> Option<char> {
    if (0x0020..=0x007E).contains(&keysym) || (0x00A0..=0x00FF).contains(&keysym) {
        return char::from_u32(keysym);
    }
    if (0x0100_0000..=0x0110_FFFF).contains(&keysym) {
        return char::from_u32(keysym - 0x0100_0000);
    }
    None
}

// ============================================================================
// Windows SendInput + Clipboard 实现（Win2000 / Win7 / Win10 / Win11）
// ============================================================================

#[cfg(windows)]
mod win_impl {
    use std::collections::HashSet;
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::ptr::null_mut;

    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
    };
    use windows_sys::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        MapVirtualKeyW, SendInput, VkKeyScanW, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE,
        KEYBDINPUT, KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP, KEYEVENTF_UNICODE, MAPVK_VK_TO_VSC,
        MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_HWHEEL, MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP,
        MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP, MOUSEEVENTF_MOVE, MOUSEEVENTF_RIGHTDOWN,
        MOUSEEVENTF_RIGHTUP, MOUSEEVENTF_VIRTUALDESK, MOUSEEVENTF_WHEEL, MOUSEINPUT, VK_ADD,
        VK_APPS, VK_BACK, VK_CAPITAL, VK_CLEAR, VK_DECIMAL, VK_DELETE, VK_DIVIDE, VK_DOWN, VK_END,
        VK_ESCAPE, VK_F1, VK_F10, VK_F11, VK_F12, VK_F2, VK_F3, VK_F4, VK_F5, VK_F6, VK_F7, VK_F8,
        VK_F9, VK_HOME, VK_INSERT, VK_LCONTROL, VK_LEFT, VK_LMENU, VK_LSHIFT, VK_LWIN, VK_MULTIPLY,
        VK_NEXT, VK_NUMLOCK, VK_NUMPAD0, VK_NUMPAD1, VK_NUMPAD2, VK_NUMPAD3, VK_NUMPAD4,
        VK_NUMPAD5, VK_NUMPAD6, VK_NUMPAD7, VK_NUMPAD8, VK_NUMPAD9, VK_PAUSE, VK_PRIOR,
        VK_RCONTROL, VK_RETURN, VK_RIGHT, VK_RMENU, VK_RSHIFT, VK_RWIN, VK_SCROLL, VK_SNAPSHOT,
        VK_SPACE, VK_SUBTRACT, VK_TAB, VK_UP,
    };

    use super::{keysym_to_unicode, pixel_to_win32_abs, InputInjector};

    const CF_UNICODETEXT: u32 = 13;
    const WHEEL_DELTA: i32 = 120;

    pub struct WinInputInjector {
        last_buttons: u8,
        last_abs_pos: Option<(i32, i32)>,
        pressed_vks: HashSet<(u16, bool)>,
        ctrl_down: bool,
        alt_down: bool,
        win_down: bool,
    }

    impl WinInputInjector {
        pub fn new() -> Self {
            Self {
                last_buttons: 0,
                last_abs_pos: None,
                pressed_vks: HashSet::new(),
                ctrl_down: false,
                alt_down: false,
                win_down: false,
            }
        }

        fn send_inputs(inputs: &[INPUT]) {
            if inputs.is_empty() {
                return;
            }
            unsafe {
                SendInput(
                    inputs.len() as u32,
                    inputs.as_ptr(),
                    size_of::<INPUT>() as i32,
                );
            }
        }

        fn make_vk_input(vk: u16, extended: bool, down: bool) -> INPUT {
            let scan = unsafe { MapVirtualKeyW(vk as u32, MAPVK_VK_TO_VSC) as u16 };
            let mut flags = 0u32;
            if extended {
                flags |= KEYEVENTF_EXTENDEDKEY;
            }
            if !down {
                flags |= KEYEVENTF_KEYUP;
            }
            INPUT {
                r#type: INPUT_KEYBOARD,
                Anonymous: INPUT_0 {
                    ki: KEYBDINPUT {
                        wVk: vk,
                        wScan: scan,
                        dwFlags: flags,
                        time: 0,
                        dwExtraInfo: 0,
                    },
                },
            }
        }

        fn send_vk(&mut self, vk: u16, extended: bool, down: bool) {
            if down {
                self.pressed_vks.insert((vk, extended));
            } else {
                self.pressed_vks.remove(&(vk, extended));
            }
            let input = Self::make_vk_input(vk, extended, down);
            Self::send_inputs(&[input]);
        }

        fn send_unicode_char(ch: char, down: bool) {
            let mut utf16 = [0u16; 2];
            let slice = ch.encode_utf16(&mut utf16);
            let mut inputs = Vec::with_capacity(slice.len());
            let flags = KEYEVENTF_UNICODE | if down { 0 } else { KEYEVENTF_KEYUP };
            for &unit in slice.iter() {
                inputs.push(INPUT {
                    r#type: INPUT_KEYBOARD,
                    Anonymous: INPUT_0 {
                        ki: KEYBDINPUT {
                            wVk: 0,
                            wScan: unit,
                            dwFlags: flags,
                            time: 0,
                            dwExtraInfo: 0,
                        },
                    },
                });
            }
            Self::send_inputs(&inputs);
        }

        fn update_modifier_state(&mut self, vk: u16, down: bool) {
            match vk {
                VK_LCONTROL | VK_RCONTROL => self.ctrl_down = down,
                VK_LMENU | VK_RMENU => self.alt_down = down,
                VK_LWIN | VK_RWIN => self.win_down = down,
                _ => {}
            }
        }
    }

    impl Drop for WinInputInjector {
        fn drop(&mut self) {
            self.release_all();
        }
    }

    /// 构造 Win32 `SendInput` 鼠标事件序列：
    /// 1. 严格拆分「绝对坐标移动」与「按键按下/松开」为独立 `INPUT`（避免两者合并在同一事件里导致部分应用漏收拖拽前后的 `WM_MOUSEMOVE`）；
    /// 2. 坐标未变化且非新按下按键时不发送冗余 `MOUSEEVENTF_MOVE`，避免破坏双击/拖拽阈值追踪。
    pub(super) fn build_win_mouse_inputs(
        prev_buttons: u8,
        button_mask: u8,
        last_abs_pos: Option<(i32, i32)>,
        nx: i32,
        ny: i32,
    ) -> Vec<INPUT> {
        let changed = prev_buttons ^ button_mask;
        let moved = last_abs_pos != Some((nx, ny));
        let any_pressed_down = (changed & button_mask & 0x07) != 0;

        let mut inputs = Vec::with_capacity(4);

        // 1) 坐标有变化或即将按下鼠标键时，先发送纯绝对移动事件让目标窗口准确命中目标位置
        if moved || any_pressed_down {
            inputs.push(INPUT {
                r#type: INPUT_MOUSE,
                Anonymous: INPUT_0 {
                    mi: MOUSEINPUT {
                        dx: nx,
                        dy: ny,
                        mouseData: 0,
                        dwFlags: MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                        time: 0,
                        dwExtraInfo: 0,
                    },
                },
            });
        }

        // 2) 按键状态变化独立成一条 BUTTON INPUT，确保拖拽起点/终点先到位再触发 DOWN/UP
        let mut btn_flags = 0u32;
        if (changed & 0x01) != 0 {
            btn_flags |= if (button_mask & 0x01) != 0 {
                MOUSEEVENTF_LEFTDOWN
            } else {
                MOUSEEVENTF_LEFTUP
            };
        }
        if (changed & 0x02) != 0 {
            btn_flags |= if (button_mask & 0x02) != 0 {
                MOUSEEVENTF_MIDDLEDOWN
            } else {
                MOUSEEVENTF_MIDDLEUP
            };
        }
        if (changed & 0x04) != 0 {
            btn_flags |= if (button_mask & 0x04) != 0 {
                MOUSEEVENTF_RIGHTDOWN
            } else {
                MOUSEEVENTF_RIGHTUP
            };
        }
        if btn_flags != 0 {
            inputs.push(INPUT {
                r#type: INPUT_MOUSE,
                Anonymous: INPUT_0 {
                    mi: MOUSEINPUT {
                        dx: 0,
                        dy: 0,
                        mouseData: 0,
                        dwFlags: btn_flags,
                        time: 0,
                        dwExtraInfo: 0,
                    },
                },
            });
        }

        // 3) 垂直滚轮：bit 3 (0x08) 上滚，bit 4 (0x10) 下滚（仅在按下边沿触发）
        if (button_mask & 0x08) != 0 && (prev_buttons & 0x08) == 0 {
            inputs.push(INPUT {
                r#type: INPUT_MOUSE,
                Anonymous: INPUT_0 {
                    mi: MOUSEINPUT {
                        dx: 0,
                        dy: 0,
                        mouseData: WHEEL_DELTA as u32,
                        dwFlags: MOUSEEVENTF_WHEEL,
                        time: 0,
                        dwExtraInfo: 0,
                    },
                },
            });
        }
        if (button_mask & 0x10) != 0 && (prev_buttons & 0x10) == 0 {
            inputs.push(INPUT {
                r#type: INPUT_MOUSE,
                Anonymous: INPUT_0 {
                    mi: MOUSEINPUT {
                        dx: 0,
                        dy: 0,
                        mouseData: (-WHEEL_DELTA) as u32,
                        dwFlags: MOUSEEVENTF_WHEEL,
                        time: 0,
                        dwExtraInfo: 0,
                    },
                },
            });
        }
        // 4) 水平滚轮：bit 5 (0x20) 左滚，bit 6 (0x40) 右滚
        if (button_mask & 0x20) != 0 && (prev_buttons & 0x20) == 0 {
            inputs.push(INPUT {
                r#type: INPUT_MOUSE,
                Anonymous: INPUT_0 {
                    mi: MOUSEINPUT {
                        dx: 0,
                        dy: 0,
                        mouseData: (-WHEEL_DELTA) as u32,
                        dwFlags: MOUSEEVENTF_HWHEEL,
                        time: 0,
                        dwExtraInfo: 0,
                    },
                },
            });
        }
        if (button_mask & 0x40) != 0 && (prev_buttons & 0x40) == 0 {
            inputs.push(INPUT {
                r#type: INPUT_MOUSE,
                Anonymous: INPUT_0 {
                    mi: MOUSEINPUT {
                        dx: 0,
                        dy: 0,
                        mouseData: WHEEL_DELTA as u32,
                        dwFlags: MOUSEEVENTF_HWHEEL,
                        time: 0,
                        dwExtraInfo: 0,
                    },
                },
            });
        }

        inputs
    }

    impl InputInjector for WinInputInjector {
        fn pointer_event(&mut self, button_mask: u8, x: u16, y: u16, fb_w: u16, fb_h: u16) {
            let nx = pixel_to_win32_abs(x, fb_w);
            let ny = pixel_to_win32_abs(y, fb_h);
            let inputs = build_win_mouse_inputs(
                self.last_buttons,
                button_mask,
                self.last_abs_pos,
                nx,
                ny,
            );
            self.last_buttons = button_mask;
            self.last_abs_pos = Some((nx, ny));
            Self::send_inputs(&inputs);
        }

        fn key_event(&mut self, down: bool, keysym: u32) {
            // 1) 功能键 / 导航键 / 修饰键 / 小键盘 / 空格：始终走 VK + ScanCode
            if let Some((vk, ext)) = special_keysym_to_vk(keysym) {
                self.update_modifier_state(vk, down);
                self.send_vk(vk, ext, down);
                return;
            }

            // 2) 当按住 Ctrl / Alt / Win 修饰键时，ASCII 字符必须走 VK 码以确保快捷键（如 Ctrl+C/V、Win+R）生效
            if (self.ctrl_down || self.alt_down || self.win_down) && (0x0021..=0x007E).contains(&keysym) {
                if let Some(vk) = ascii_shortcut_vk(keysym as u8) {
                    self.send_vk(vk, false, down);
                    return;
                }
            }

            // 3) 常规字符输入（字母、数字、标点、Unicode）：走 KEYEVENTF_UNICODE，免疫大小写/布局错位
            if let Some(ch) = keysym_to_unicode(keysym) {
                Self::send_unicode_char(ch, down);
            }
        }

        fn set_clipboard(&mut self, text: &str) {
            let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
            let byte_len = wide.len() * size_of::<u16>();
            unsafe {
                if OpenClipboard(null_mut()) == 0 {
                    return;
                }
                let _ = EmptyClipboard();
                let hmem = GlobalAlloc(GMEM_MOVEABLE, byte_len);
                if !hmem.is_null() {
                    let ptr = GlobalLock(hmem) as *mut u16;
                    if !ptr.is_null() {
                        std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
                        GlobalUnlock(hmem);
                        let _ = SetClipboardData(CF_UNICODETEXT, hmem as *mut c_void);
                    }
                }
                CloseClipboard();
            }
        }

        fn release_all(&mut self) {
            let mut inputs = Vec::new();
            for (vk, ext) in self.pressed_vks.drain() {
                inputs.push(Self::make_vk_input(vk, ext, false));
            }
            if (self.last_buttons & 0x07) != 0 {
                let mut flags = 0u32;
                if (self.last_buttons & 0x01) != 0 {
                    flags |= MOUSEEVENTF_LEFTUP;
                }
                if (self.last_buttons & 0x02) != 0 {
                    flags |= MOUSEEVENTF_MIDDLEUP;
                }
                if (self.last_buttons & 0x04) != 0 {
                    flags |= MOUSEEVENTF_RIGHTUP;
                }
                inputs.push(INPUT {
                    r#type: INPUT_MOUSE,
                    Anonymous: INPUT_0 {
                        mi: MOUSEINPUT {
                            dx: 0,
                            dy: 0,
                            mouseData: 0,
                            dwFlags: flags,
                            time: 0,
                            dwExtraInfo: 0,
                        },
                    },
                });
            }
            self.last_buttons = 0;
            self.last_abs_pos = None;
            self.ctrl_down = false;
            self.alt_down = false;
            self.win_down = false;
            Self::send_inputs(&inputs);
        }
    }

    fn ascii_shortcut_vk(ch: u8) -> Option<u16> {
        match ch {
            b'a'..=b'z' => Some((ch - b'a' + b'A') as u16),
            b'A'..=b'Z' | b'0'..=b'9' => Some(ch as u16),
            _ => {
                let packed = unsafe { VkKeyScanW(ch as u16) };
                if packed == -1 {
                    None
                } else {
                    Some((packed & 0xFF) as u16)
                }
            }
        }
    }

    pub(super) fn special_keysym_to_vk(keysym: u32) -> Option<(u16, bool)> {
        let pair = match keysym {
            0x0020 => (VK_SPACE, false),
            0xFF08 => (VK_BACK, false),
            0xFF09 | 0xFE20 => (VK_TAB, false), // Tab / ISO_Left_Tab
            0xFF0B => (VK_CLEAR, false),
            0xFF0D => (VK_RETURN, false),
            0xFF13 => (VK_PAUSE, false),
            0xFF14 => (VK_SCROLL, false),
            0xFF1B => (VK_ESCAPE, false),
            0xFF50 => (VK_HOME, true),
            0xFF51 => (VK_LEFT, true),
            0xFF52 => (VK_UP, true),
            0xFF53 => (VK_RIGHT, true),
            0xFF54 => (VK_DOWN, true),
            0xFF55 => (VK_PRIOR, true), // Page_Up
            0xFF56 => (VK_NEXT, true),  // Page_Down
            0xFF57 => (VK_END, true),
            0xFF61 => (VK_SNAPSHOT, true), // Print
            0xFF63 => (VK_INSERT, true),
            0xFF67 => (VK_APPS, true), // Menu
            0xFF7F => (VK_NUMLOCK, true),
            0xFF8D => (VK_RETURN, true), // KP_Enter
            0xFF95 => (VK_HOME, false),
            0xFF96 => (VK_LEFT, false),
            0xFF97 => (VK_UP, false),
            0xFF98 => (VK_RIGHT, false),
            0xFF99 => (VK_DOWN, false),
            0xFF9A => (VK_PRIOR, false),
            0xFF9B => (VK_NEXT, false),
            0xFF9C => (VK_END, false),
            0xFF9E => (VK_INSERT, false),
            0xFF9F => (VK_DELETE, false),
            0xFFAA => (VK_MULTIPLY, false),
            0xFFAB => (VK_ADD, false),
            0xFFAD => (VK_SUBTRACT, false),
            0xFFAE => (VK_DECIMAL, false),
            0xFFAF => (VK_DIVIDE, true),
            0xFFB0 => (VK_NUMPAD0, false),
            0xFFB1 => (VK_NUMPAD1, false),
            0xFFB2 => (VK_NUMPAD2, false),
            0xFFB3 => (VK_NUMPAD3, false),
            0xFFB4 => (VK_NUMPAD4, false),
            0xFFB5 => (VK_NUMPAD5, false),
            0xFFB6 => (VK_NUMPAD6, false),
            0xFFB7 => (VK_NUMPAD7, false),
            0xFFB8 => (VK_NUMPAD8, false),
            0xFFB9 => (VK_NUMPAD9, false),
            0xFFBE => (VK_F1, false),
            0xFFBF => (VK_F2, false),
            0xFFC0 => (VK_F3, false),
            0xFFC1 => (VK_F4, false),
            0xFFC2 => (VK_F5, false),
            0xFFC3 => (VK_F6, false),
            0xFFC4 => (VK_F7, false),
            0xFFC5 => (VK_F8, false),
            0xFFC6 => (VK_F9, false),
            0xFFC7 => (VK_F10, false),
            0xFFC8 => (VK_F11, false),
            0xFFC9 => (VK_F12, false),
            0xFFE1 => (VK_LSHIFT, false),
            0xFFE2 => (VK_RSHIFT, true),
            0xFFE3 => (VK_LCONTROL, false),
            0xFFE4 => (VK_RCONTROL, true),
            0xFFE5 => (VK_CAPITAL, false),
            0xFFE7 | 0xFFE9 => (VK_LMENU, false), // Meta_L / Alt_L
            0xFFE8 | 0xFFEA | 0xFE03 => (VK_RMENU, true), // Meta_R / Alt_R / ISO_Level3_Shift
            0xFFEB => (VK_LWIN, true),           // Super_L
            0xFFEC => (VK_RWIN, true),           // Super_R
            0xFFFF => (VK_DELETE, true),
            _ => return None,
        };
        Some(pair)
    }
}

#[cfg(windows)]
use win_impl::WinInputInjector;

// ============================================================================
// Linux X11 XTEST 实现（纯 Rust x11rb，零 libX11.so 依赖）
// ============================================================================

#[cfg(target_os = "linux")]
mod linux_impl {
    use std::collections::{HashMap, HashSet};

    use x11rb::connection::Connection;
    use x11rb::protocol::xproto::{
        ConnectionExt as XprotoExt, BUTTON_PRESS_EVENT, BUTTON_RELEASE_EVENT, KEY_PRESS_EVENT,
        KEY_RELEASE_EVENT, MOTION_NOTIFY_EVENT,
    };
    use x11rb::protocol::xtest::ConnectionExt as XtestExt;

    use super::InputInjector;

    pub struct X11InputInjector {
        conn: Option<(x11rb::rust_connection::RustConnection, usize)>,
        keymap: HashMap<u32, u8>,
        last_buttons: u8,
        pressed_keycodes: HashSet<u8>,
    }

    impl X11InputInjector {
        pub fn new() -> Self {
            Self {
                conn: None,
                keymap: HashMap::new(),
                last_buttons: 0,
                pressed_keycodes: HashSet::new(),
            }
        }

        fn ensure_ready(&mut self) -> bool {
            if self.conn.is_some() {
                return true;
            }
            let Ok((conn, screen_num)) = x11rb::connect(None) else {
                return false;
            };
            let setup = conn.setup();
            let min_kc = setup.min_keycode;
            let max_kc = setup.max_keycode;
            let count = max_kc.saturating_sub(min_kc).saturating_add(1);
            let mut map = HashMap::new();
            if let Ok(cookie) = conn.get_keyboard_mapping(min_kc, count) {
                if let Ok(reply) = cookie.reply() {
                    let per = reply.keysyms_per_keycode as usize;
                    if per > 0 {
                        for idx in 0..count as usize {
                            let kc = min_kc.wrapping_add(idx as u8);
                            let base = idx * per;
                            if base >= reply.keysyms.len() {
                                break;
                            }
                            let ks0 = reply.keysyms[base];
                            if ks0 != 0 {
                                map.entry(ks0).or_insert(kc);
                            }
                            if per > 1 && base + 1 < reply.keysyms.len() {
                                let ks1 = reply.keysyms[base + 1];
                                if ks1 != 0 && ks1 != ks0 {
                                    map.entry(ks1).or_insert(kc);
                                }
                            }
                        }
                    }
                }
            }
            self.keymap = map;
            self.conn = Some((conn, screen_num));
            true
        }
    }

    impl Drop for X11InputInjector {
        fn drop(&mut self) {
            self.release_all();
        }
    }

    impl InputInjector for X11InputInjector {
        fn pointer_event(&mut self, button_mask: u8, x: u16, y: u16, _fb_w: u16, _fb_h: u16) {
            if !self.ensure_ready() {
                return;
            }
            let Some((ref conn, screen_num)) = self.conn else {
                return;
            };
            let Some(screen) = conn.setup().roots.get(screen_num) else {
                return;
            };
            let root = screen.root;
            let _ = conn.xtest_fake_input(
                MOTION_NOTIFY_EVENT,
                0,
                0,
                root,
                x as i16,
                y as i16,
                0,
            );

            let prev = self.last_buttons;
            for bit in 0..7u8 {
                let mask = 1u8 << bit;
                let was = (prev & mask) != 0;
                let now = (button_mask & mask) != 0;
                if was != now {
                    let ev = if now {
                        BUTTON_PRESS_EVENT
                    } else {
                        BUTTON_RELEASE_EVENT
                    };
                    let _ = conn.xtest_fake_input(ev, bit + 1, 0, root, 0, 0, 0);
                }
            }
            let _ = conn.flush();
            self.last_buttons = button_mask;
        }

        fn key_event(&mut self, down: bool, keysym: u32) {
            if !self.ensure_ready() {
                return;
            }
            let Some(&keycode) = self.keymap.get(&keysym) else {
                return;
            };
            let Some((ref conn, screen_num)) = self.conn else {
                return;
            };
            let Some(screen) = conn.setup().roots.get(screen_num) else {
                return;
            };
            let root = screen.root;
            let ev = if down {
                KEY_PRESS_EVENT
            } else {
                KEY_RELEASE_EVENT
            };
            if down {
                self.pressed_keycodes.insert(keycode);
            } else {
                self.pressed_keycodes.remove(&keycode);
            }
            let _ = conn.xtest_fake_input(ev, keycode, 0, root, 0, 0, 0);
            let _ = conn.flush();
        }

        fn set_clipboard(&mut self, _text: &str) {
            // Linux 下如需剪贴板可通过 xclip/xsel 扩展，基础版先保持零外部依赖
        }

        fn release_all(&mut self) {
            let Some((ref conn, screen_num)) = self.conn else {
                self.pressed_keycodes.clear();
                self.last_buttons = 0;
                return;
            };
            let Some(screen) = conn.setup().roots.get(screen_num) else {
                return;
            };
            let root = screen.root;
            for kc in self.pressed_keycodes.drain() {
                let _ = conn.xtest_fake_input(KEY_RELEASE_EVENT, kc, 0, root, 0, 0, 0);
            }
            for bit in 0..3u8 {
                if (self.last_buttons & (1u8 << bit)) != 0 {
                    let _ = conn.xtest_fake_input(BUTTON_RELEASE_EVENT, bit + 1, 0, root, 0, 0, 0);
                }
            }
            let _ = conn.flush();
            self.last_buttons = 0;
        }
    }
}

#[cfg(target_os = "linux")]
use linux_impl::X11InputInjector;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_keysyms_to_unicode() {
        assert_eq!(keysym_to_unicode(0x0041), Some('A'));
        assert_eq!(keysym_to_unicode(0x007E), Some('~'));
        assert_eq!(keysym_to_unicode(0x0100_4E2D), Some('中'));
        assert_eq!(keysym_to_unicode(0xFF0D), None);
    }

    #[test]
    fn win32_abs_pointer_maps_every_pixel_accurately() {
        for span in [1024u16, 1920, 2560, 3840, 5760] {
            for coord in [0u16, 1, 2, span / 4, span / 2, span - 2, span - 1] {
                let abs = pixel_to_win32_abs(coord, span);
                assert!((0..=65535).contains(&abs));
                let reconstructed = ((abs as i64) * (span as i64)) / 65536;
                assert_eq!(
                    reconstructed, coord as i64,
                    "span={span} coord={coord} abs={abs}"
                );
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn maps_windows_special_keysyms() {
        assert!(win_impl::special_keysym_to_vk(0xFF0D).is_some()); // Enter
        assert!(win_impl::special_keysym_to_vk(0xFFE3).is_some()); // Control_L
        assert!(win_impl::special_keysym_to_vk(0xFF52).is_some()); // Up
        assert!(win_impl::special_keysym_to_vk(0xFFFF).is_some()); // Delete
    }

    #[cfg(windows)]
    #[test]
    fn win32_drag_sequence_separates_move_and_button_transitions() {
        use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
            MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MOVE,
            MOUSEEVENTF_VIRTUALDESK,
        };
        let move_flags = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK;

        // 1) 按下左键：必须拆为 [MOVE, LEFTDOWN] 两条独立 INPUT
        let down = win_impl::build_win_mouse_inputs(0, 1, Some((1000, 1000)), 1000, 1000);
        assert_eq!(down.len(), 2);
        unsafe {
            assert_eq!(down[0].Anonymous.mi.dwFlags, move_flags);
            assert_eq!(down[1].Anonymous.mi.dwFlags, MOUSEEVENTF_LEFTDOWN);
        }

        // 2) 拖拽移动：仅发送纯 MOVE（保持左键按住状态，不重复发 LEFTDOWN）
        let drag = win_impl::build_win_mouse_inputs(1, 1, Some((1000, 1000)), 3000, 2500);
        assert_eq!(drag.len(), 1);
        unsafe {
            assert_eq!(drag[0].Anonymous.mi.dwFlags, move_flags);
            assert_eq!(drag[0].Anonymous.mi.dx, 3000);
            assert_eq!(drag[0].Anonymous.mi.dy, 2500);
        }

        // 3) 拖拽终点抬起（同坐标）：仅发送纯 LEFTUP，不发多余 MOVE
        let up_same = win_impl::build_win_mouse_inputs(1, 0, Some((3000, 2500)), 3000, 2500);
        assert_eq!(up_same.len(), 1);
        unsafe {
            assert_eq!(up_same[0].Anonymous.mi.dwFlags, MOUSEEVENTF_LEFTUP);
        }

        // 4) 拖拽终点抬起（带最终位移）：先 MOVE 到终点再 LEFTUP
        let up_moved = win_impl::build_win_mouse_inputs(1, 0, Some((3000, 2500)), 3400, 2700);
        assert_eq!(up_moved.len(), 2);
        unsafe {
            assert_eq!(up_moved[0].Anonymous.mi.dwFlags, move_flags);
            assert_eq!(up_moved[0].Anonymous.mi.dx, 3400);
            assert_eq!(up_moved[1].Anonymous.mi.dwFlags, MOUSEEVENTF_LEFTUP);
        }
    }
}
