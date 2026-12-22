//! RFC 6143 RFB 3.8 协议数据类型、握手常量与 Client-to-Server 流式解码器。

use std::collections::HashSet;

pub const RFB_VERSION_3_8: &[u8; 12] = b"RFB 003.008\n";

pub const SECURITY_NONE: u8 = 1;

// 标准与扩展编码 ID（RFC 6143 + TightVNC / noVNC）
pub const ENCODING_RAW: i32 = 0;
pub const ENCODING_ZLIB: i32 = 6;
pub const ENCODING_TIGHT: i32 = 7;
pub const PSEUDO_DESKTOP_SIZE: i32 = -223;
pub const PSEUDO_COMPRESS_LEVEL_0: i32 = -256;
pub const PSEUDO_COMPRESS_LEVEL_9: i32 = -247;
pub const PSEUDO_QUALITY_LEVEL_0: i32 = -32;
pub const PSEUDO_QUALITY_LEVEL_9: i32 = -23;

/// ClientCutText 允许的最大字节长度（4 MiB），防止恶意超长剪贴板导致内存耗尽。
const MAX_CUT_TEXT_BYTES: usize = 4 * 1024 * 1024;
/// SetEncodings 允许的最大编码数量。
const MAX_ENCODINGS_COUNT: usize = 1024;

/// RFB 16 字节 PixelFormat。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PixelFormat {
    pub bits_per_pixel: u8,
    pub depth: u8,
    pub big_endian: bool,
    pub true_colour: bool,
    pub red_max: u16,
    pub green_max: u16,
    pub blue_max: u16,
    pub red_shift: u8,
    pub green_shift: u8,
    pub blue_shift: u8,
}

impl PixelFormat {
    /// 原生 32bpp little-endian BGRX（`[B, G, R, 0]`），与 Windows GDI / Linux X11 零拷贝对齐。
    pub const fn native_bgrx() -> Self {
        Self {
            bits_per_pixel: 32,
            depth: 24,
            big_endian: false,
            true_colour: true,
            red_max: 255,
            green_max: 255,
            blue_max: 255,
            red_shift: 16,
            green_shift: 8,
            blue_shift: 0,
        }
    }

    pub fn is_native_bgrx(&self) -> bool {
        *self == Self::native_bgrx()
    }

    /// 判断当前 PixelFormat 是否满足 Tight 24-bit TPIXEL (`[R, G, B]`) 规范要求。
    pub fn supports_tight_tpixel(&self) -> bool {
        self.bits_per_pixel == 32
            && self.depth == 24
            && self.true_colour
            && self.red_max == 255
            && self.green_max == 255
            && self.blue_max == 255
    }

    pub fn bytes_per_pixel(&self) -> usize {
        match self.bits_per_pixel {
            8 => 1,
            16 => 2,
            32 => 4,
            other => (other as usize / 8).max(1),
        }
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        out.push(self.bits_per_pixel);
        out.push(self.depth);
        out.push(if self.big_endian { 1 } else { 0 });
        out.push(if self.true_colour { 1 } else { 0 });
        out.extend_from_slice(&self.red_max.to_be_bytes());
        out.extend_from_slice(&self.green_max.to_be_bytes());
        out.extend_from_slice(&self.blue_max.to_be_bytes());
        out.push(self.red_shift);
        out.push(self.green_shift);
        out.push(self.blue_shift);
        out.extend_from_slice(&[0, 0, 0]);
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 16 {
            return None;
        }
        let bpp = bytes[0];
        if !matches!(bpp, 8 | 16 | 32) {
            return None;
        }
        Some(Self {
            bits_per_pixel: bpp,
            depth: bytes[1],
            big_endian: bytes[2] != 0,
            true_colour: bytes[3] != 0,
            red_max: u16::from_be_bytes([bytes[4], bytes[5]]),
            green_max: u16::from_be_bytes([bytes[6], bytes[7]]),
            blue_max: u16::from_be_bytes([bytes[8], bytes[9]]),
            red_shift: bytes[10],
            green_shift: bytes[11],
            blue_shift: bytes[12],
        })
    }

    /// 将单个 BGRX 像素（`b, g, r`）按当前 PixelFormat 编码写入 `out`。
    #[inline]
    pub fn write_pixel(&self, b: u8, g: u8, r: u8, out: &mut Vec<u8>) {
        if self.is_native_bgrx() {
            out.extend_from_slice(&[b, g, r, 0]);
            return;
        }
        let rv = scale_channel(r, self.red_max);
        let gv = scale_channel(g, self.green_max);
        let bv = scale_channel(b, self.blue_max);
        let packed = (rv << (self.red_shift as u32 & 31))
            | (gv << (self.green_shift as u32 & 31))
            | (bv << (self.blue_shift as u32 & 31));
        match self.bits_per_pixel {
            32 => {
                let bytes = if self.big_endian {
                    packed.to_be_bytes()
                } else {
                    packed.to_le_bytes()
                };
                out.extend_from_slice(&bytes);
            }
            16 => {
                let v = packed as u16;
                let bytes = if self.big_endian {
                    v.to_be_bytes()
                } else {
                    v.to_le_bytes()
                };
                out.extend_from_slice(&bytes);
            }
            8 => out.push(packed as u8),
            _ => out.extend_from_slice(&[b, g, r, 0]),
        }
    }
}

#[inline]
fn scale_channel(v: u8, max_val: u16) -> u32 {
    if max_val == 255 {
        v as u32
    } else if max_val == 0 {
        0
    } else {
        ((v as u32) * (max_val as u32) + 127) / 255
    }
}

/// 客户端通过 `SetEncodings` 声明的编码能力与质量档位。
#[derive(Debug, Clone, Default)]
pub struct ClientEncodings {
    pub zlib: bool,
    pub tight: bool,
    pub desktop_size: bool,
    /// 0..=9，来自 Tight/Zlib 伪编码 `-256..-247`（0 表示无压缩，1 为默认最快档）。
    pub compression_level: Option<u8>,
    /// 0..=9，来自 Tight JPEG 伪编码 `-32..-23`。
    pub quality_level: Option<u8>,
}

impl ClientEncodings {
    pub fn from_list(encodings: &[i32]) -> Self {
        let mut set = HashSet::with_capacity(encodings.len());
        let mut compression_level = None;
        let mut quality_level = None;
        for &enc in encodings {
            set.insert(enc);
            if (PSEUDO_COMPRESS_LEVEL_0..=PSEUDO_COMPRESS_LEVEL_9).contains(&enc) {
                compression_level = Some((enc - PSEUDO_COMPRESS_LEVEL_0) as u8);
            } else if (PSEUDO_QUALITY_LEVEL_0..=PSEUDO_QUALITY_LEVEL_9).contains(&enc) {
                quality_level = Some((enc - PSEUDO_QUALITY_LEVEL_0) as u8);
            }
        }
        Self {
            zlib: set.contains(&ENCODING_ZLIB),
            tight: set.contains(&ENCODING_TIGHT),
            desktop_size: set.contains(&PSEUDO_DESKTOP_SIZE),
            compression_level,
            quality_level,
        }
    }

    /// 将 RFB 0..=9 质量档位映射为 JPEG 质量（30..=92）。
    pub fn effective_jpeg_quality(&self, default_quality: u8) -> u8 {
        match self.quality_level {
            Some(lvl) => match lvl {
                0 => 30,
                1 => 40,
                2 => 50,
                3 => 58,
                4 => 65,
                5 => 72,
                6 => 78,
                7 => 83,
                8 => 88,
                _ => 92,
            },
            None => default_quality.clamp(30, 95),
        }
    }
}

/// 解析后的 Client-to-Server RFB 消息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientMessage {
    SetPixelFormat(PixelFormat),
    SetEncodings(Vec<i32>),
    FramebufferUpdateRequest {
        incremental: bool,
        x: u16,
        y: u16,
        width: u16,
        height: u16,
    },
    KeyEvent {
        down: bool,
        keysym: u32,
    },
    PointerEvent {
        button_mask: u8,
        x: u16,
        y: u16,
    },
    ClientCutText(Vec<u8>),
}

/// 解析客户端发来的 12 字节版本字符串，返回 `(major, minor)`。
pub fn parse_client_version(buf: &[u8]) -> Option<(u16, u16)> {
    if buf.len() < 12 || !buf.starts_with(b"RFB ") || buf[7] != b'.' || buf[11] != b'\n' {
        return None;
    }
    let major = std::str::from_utf8(&buf[4..7]).ok()?.parse::<u16>().ok()?;
    let minor = std::str::from_utf8(&buf[8..11]).ok()?.parse::<u16>().ok()?;
    Some((major, minor))
}

/// 构造 `ServerInit` 消息体。
pub fn encode_server_init(
    width: u16,
    height: u16,
    pf: &PixelFormat,
    desktop_name: &str,
) -> Vec<u8> {
    let name_bytes = desktop_name.as_bytes();
    let mut out = Vec::with_capacity(24 + name_bytes.len());
    out.extend_from_slice(&width.to_be_bytes());
    out.extend_from_slice(&height.to_be_bytes());
    pf.encode(&mut out);
    out.extend_from_slice(&(name_bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(name_bytes);
    out
}

/// 将 ClientCutText 字节转为 UTF-8 字符串（优先按 UTF-8 解析，失败回退 ISO-8859-1）。
pub fn decode_cut_text(raw: &[u8]) -> String {
    if let Ok(s) = std::str::from_utf8(raw) {
        return s.to_owned();
    }
    raw.iter().map(|&b| b as char).collect()
}

/// 尝试从累积缓冲 `buf` 头部消费一条完整的 Client-to-Server RFB 消息。
///
/// 返回：
/// - `Ok(Some(msg))`：成功消费并从 `buf` 移除对应字节；
/// - `Ok(None)`：数据尚不完整，等待更多字节；
/// - `Err(reason)`：非法消息类型或超限长度。
pub fn try_decode_client_message(buf: &mut Vec<u8>) -> Result<Option<ClientMessage>, String> {
    if buf.is_empty() {
        return Ok(None);
    }
    match buf[0] {
        // SetPixelFormat (20 bytes)
        0 => {
            if buf.len() < 20 {
                return Ok(None);
            }
            let pf = PixelFormat::decode(&buf[4..20])
                .ok_or_else(|| format!("不支持的 PixelFormat (bpp={})", buf[4]))?;
            buf.drain(..20);
            Ok(Some(ClientMessage::SetPixelFormat(pf)))
        }
        // SetEncodings (4 + 4*n bytes)
        2 => {
            if buf.len() < 4 {
                return Ok(None);
            }
            let count = u16::from_be_bytes([buf[2], buf[3]]) as usize;
            if count > MAX_ENCODINGS_COUNT {
                return Err(format!("SetEncodings 编码数量超限: {count}"));
            }
            let total = 4 + count * 4;
            if buf.len() < total {
                return Ok(None);
            }
            let mut encodings = Vec::with_capacity(count);
            for i in 0..count {
                let off = 4 + i * 4;
                encodings.push(i32::from_be_bytes([
                    buf[off],
                    buf[off + 1],
                    buf[off + 2],
                    buf[off + 3],
                ]));
            }
            buf.drain(..total);
            Ok(Some(ClientMessage::SetEncodings(encodings)))
        }
        // FramebufferUpdateRequest (10 bytes)
        3 => {
            if buf.len() < 10 {
                return Ok(None);
            }
            let msg = ClientMessage::FramebufferUpdateRequest {
                incremental: buf[1] != 0,
                x: u16::from_be_bytes([buf[2], buf[3]]),
                y: u16::from_be_bytes([buf[4], buf[5]]),
                width: u16::from_be_bytes([buf[6], buf[7]]),
                height: u16::from_be_bytes([buf[8], buf[9]]),
            };
            buf.drain(..10);
            Ok(Some(msg))
        }
        // KeyEvent (8 bytes)
        4 => {
            if buf.len() < 8 {
                return Ok(None);
            }
            let msg = ClientMessage::KeyEvent {
                down: buf[1] != 0,
                keysym: u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]),
            };
            buf.drain(..8);
            Ok(Some(msg))
        }
        // PointerEvent (6 bytes)
        5 => {
            if buf.len() < 6 {
                return Ok(None);
            }
            let msg = ClientMessage::PointerEvent {
                button_mask: buf[1],
                x: u16::from_be_bytes([buf[2], buf[3]]),
                y: u16::from_be_bytes([buf[4], buf[5]]),
            };
            buf.drain(..6);
            Ok(Some(msg))
        }
        // ClientCutText (8 + len bytes)
        6 => {
            if buf.len() < 8 {
                return Ok(None);
            }
            let len = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]) as usize;
            if len > MAX_CUT_TEXT_BYTES {
                return Err(format!("ClientCutText 长度超限: {len}"));
            }
            let total = 8 + len;
            if buf.len() < total {
                return Ok(None);
            }
            let data = buf[8..total].to_vec();
            buf.drain(..total);
            Ok(Some(ClientMessage::ClientCutText(data)))
        }
        other => Err(format!("未知的 RFB 客户端消息类型: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_version_and_server_init() {
        assert_eq!(parse_client_version(b"RFB 003.008\n"), Some((3, 8)));
        assert_eq!(parse_client_version(b"RFB 003.007\n"), Some((3, 7)));
        assert_eq!(parse_client_version(b"HTTP/1.1 200"), None);

        let pf = PixelFormat::native_bgrx();
        let init = encode_server_init(1920, 1080, &pf, "win10-box");
        assert_eq!(init.len(), 24 + "win10-box".len());
        assert_eq!(u16::from_be_bytes([init[0], init[1]]), 1920);
        assert_eq!(u16::from_be_bytes([init[2], init[3]]), 1080);
        assert_eq!(PixelFormat::decode(&init[4..20]), Some(pf));
    }

    #[test]
    fn decodes_fragmented_and_coalesced_client_messages() {
        let mut buf = Vec::new();
        // SetEncodings: Tight + Zlib + DesktopSize + Quality 7
        buf.extend_from_slice(&[2, 0, 0, 4]);
        buf.extend_from_slice(&ENCODING_TIGHT.to_be_bytes());
        buf.extend_from_slice(&ENCODING_ZLIB.to_be_bytes());
        buf.extend_from_slice(&PSEUDO_DESKTOP_SIZE.to_be_bytes());
        buf.extend_from_slice(&(PSEUDO_QUALITY_LEVEL_0 + 7).to_be_bytes());
        // FramebufferUpdateRequest (partial first, then complete)
        let fbur = [3, 1, 0, 0, 0, 0, 0x07, 0x80, 0x04, 0x38];
        buf.extend_from_slice(&fbur[..5]);

        let m1 = try_decode_client_message(&mut buf).unwrap().unwrap();
        match m1 {
            ClientMessage::SetEncodings(list) => {
                let enc = ClientEncodings::from_list(&list);
                assert!(enc.tight && enc.zlib && enc.desktop_size);
                assert_eq!(enc.quality_level, Some(7));
            }
            _ => panic!("expected SetEncodings"),
        }
        // 半包返回 None 且不丢字节
        assert_eq!(try_decode_client_message(&mut buf).unwrap(), None);
        assert_eq!(buf.len(), 5);

        buf.extend_from_slice(&fbur[5..]);
        let m2 = try_decode_client_message(&mut buf).unwrap().unwrap();
        assert_eq!(
            m2,
            ClientMessage::FramebufferUpdateRequest {
                incremental: true,
                x: 0,
                y: 0,
                width: 1920,
                height: 1080,
            }
        );
        assert!(buf.is_empty());
    }
}
