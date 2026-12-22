//! RFB 帧差检测（64×64 分块脏矩形合并）与编码引擎（Tight Fill/Basic-Zlib/JPEG + Zlib + Raw）。
//!
//! 全部基于纯 Rust 实现（`flate2` rust_backend + `jpeg-encoder`），零 C 依赖，兼容 Win7 SP1 x64。

use flate2::{Compress, Compression, FlushCompress, Status};
use jpeg_encoder::{ColorType as JpegColorType, Encoder as JpegEncoder};

use super::protocol::{
    ClientEncodings, PixelFormat, ENCODING_RAW, ENCODING_TIGHT, ENCODING_ZLIB, PSEUDO_DESKTOP_SIZE,
};

const TILE_SIZE: usize = 64;
/// Tight 规范约束单个矩形最大宽度 2048 像素。
const MAX_RECT_WIDTH: u16 = 2048;
/// 单块最大高度，防止巨型脏块降低局部编码效率和并发响应速度。
const MAX_RECT_HEIGHT: u16 = 512;
/// Tight 启用 JPEG 的最小面积阈值（像素数）。
const TIGHT_JPEG_MIN_PIXELS: usize = 64 * 64;
/// Tight 采样不同颜色数超过该阈值时认为属于照片/渐变区域，切换为 JPEG 编码。
const TIGHT_JPEG_COLOR_THRESHOLD: usize = 48;
/// Tight Basic 低于 12 字节直接发未压缩数据（符合 RFB Tight 规范）。
const TIGHT_MIN_TO_COMPRESS: usize = 12;
/// Tight compact length 最大表达长度（2^22 - 1）。
const TIGHT_MAX_COMPACT_LEN: usize = 4_194_303;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rect {
    pub x: u16,
    pub y: u16,
    pub w: u16,
    pub h: u16,
}

impl Rect {
    pub fn clamp_to(&self, max_w: u16, max_h: u16) -> Option<Self> {
        if self.x >= max_w || self.y >= max_h || self.w == 0 || self.h == 0 {
            return None;
        }
        let w = self.w.min(max_w - self.x);
        let h = self.h.min(max_h - self.y);
        if w == 0 || h == 0 {
            return None;
        }
        Some(Self {
            x: self.x,
            y: self.y,
            w,
            h,
        })
    }
}

/// 每个客户端会话独享的持久化帧编码器（持有该连接的 Zlib / Tight 4 路压缩流与上一帧缓存）。
pub struct RfbEncoder {
    zlib_stream: Compress,
    zlib_level: u8,
    tight_streams: [Compress; 4],
    tight_level: u8,
    tight_reset_pending: bool,
    default_jpeg_quality: u8,
    /// 可复用工作缓冲，避免高频编码反复堆分配。
    scratch_rgb: Vec<u8>,
    scratch_pixels: Vec<u8>,
    scratch_comp: Vec<u8>,
}

impl RfbEncoder {
    pub fn new(default_jpeg_quality: u8) -> Self {
        let default_level = 1u8;
        let level = Compression::new(u32::from(default_level)); // level 1，低 CPU 高吞吐
        Self {
            zlib_stream: Compress::new(level, true),
            zlib_level: default_level,
            tight_streams: [
                Compress::new(level, true),
                Compress::new(level, true),
                Compress::new(level, true),
                Compress::new(level, true),
            ],
            tight_level: default_level,
            tight_reset_pending: false,
            default_jpeg_quality: default_jpeg_quality.clamp(30, 95),
            scratch_rgb: Vec::new(),
            scratch_pixels: Vec::new(),
            scratch_comp: Vec::new(),
        }
    }

    fn apply_compression_level(&mut self, requested: Option<u8>) {
        let target = requested.unwrap_or(1).min(9);
        if target != self.zlib_level && self.zlib_stream.total_in() == 0 {
            self.zlib_stream = Compress::new(Compression::new(u32::from(target)), true);
            self.zlib_level = target;
        }
        if target != self.tight_level {
            let had_data = self.tight_streams[0].total_in() > 0;
            self.tight_streams[0] = Compress::new(Compression::new(u32::from(target)), true);
            self.tight_level = target;
            if had_data {
                // 通过 Tight comp_ctl bit 0 通知客户端重置 stream 0
                self.tight_reset_pending = true;
            }
        }
    }

    /// 构造分辨率变更通知（`DesktopSize` 伪编码）。
    pub fn encode_desktop_size_update(width: u16, height: u16) -> Vec<u8> {
        let mut out = Vec::with_capacity(16);
        out.extend_from_slice(&[0, 0, 0, 1]); // FramebufferUpdate, 1 rect
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&width.to_be_bytes());
        out.extend_from_slice(&height.to_be_bytes());
        out.extend_from_slice(&PSEUDO_DESKTOP_SIZE.to_be_bytes());
        out
    }

    /// 将给定脏矩形列表编码为一条完整的 `FramebufferUpdate` RFB 消息。
    pub fn encode_rects(
        &mut self,
        bgrx: &[u8],
        frame_w: u16,
        frame_h: u16,
        rects: &[Rect],
        pf: &PixelFormat,
        enc: &ClientEncodings,
    ) -> Option<Vec<u8>> {
        if rects.is_empty() || frame_w == 0 || frame_h == 0 {
            return None;
        }

        // 先按最大宽高切分矩形（确保不超过 Tight 的 2048px 限制与 65535 矩形数上限）
        let mut split_rects = Vec::with_capacity(rects.len());
        for r in rects {
            let Some(clamped) = r.clamp_to(frame_w, frame_h) else {
                continue;
            };
            split_rect_bounded(clamped, MAX_RECT_WIDTH, MAX_RECT_HEIGHT, &mut split_rects);
        }
        if split_rects.is_empty() {
            return None;
        }
        if split_rects.len() > u16::MAX as usize {
            split_rects.truncate(u16::MAX as usize);
        }

        let use_tight = enc.tight && pf.supports_tight_tpixel();
        let jpeg_quality = enc.effective_jpeg_quality(self.default_jpeg_quality);
        self.apply_compression_level(enc.compression_level);

        let mut out = Vec::with_capacity(64 * 1024);
        out.extend_from_slice(&[0, 0]); // message-type = 0 (FramebufferUpdate), padding = 0
        out.extend_from_slice(&(split_rects.len() as u16).to_be_bytes());

        for rect in split_rects {
            if use_tight {
                if self.write_tight_rect(bgrx, frame_w, rect, jpeg_quality, &mut out) {
                    continue;
                }
            }
            if enc.zlib {
                if self.write_zlib_rect(bgrx, frame_w, rect, pf, &mut out) {
                    continue;
                }
            }
            self.write_raw_rect(bgrx, frame_w, rect, pf, &mut out);
        }

        Some(out)
    }

    fn write_rect_header(rect: Rect, encoding: i32, out: &mut Vec<u8>) {
        out.extend_from_slice(&rect.x.to_be_bytes());
        out.extend_from_slice(&rect.y.to_be_bytes());
        out.extend_from_slice(&rect.w.to_be_bytes());
        out.extend_from_slice(&rect.h.to_be_bytes());
        out.extend_from_slice(&encoding.to_be_bytes());
    }

    fn write_raw_rect(
        &mut self,
        bgrx: &[u8],
        frame_w: u16,
        rect: Rect,
        pf: &PixelFormat,
        out: &mut Vec<u8>,
    ) {
        Self::write_rect_header(rect, ENCODING_RAW, out);
        extract_rect_pixels(bgrx, frame_w, rect, pf, out);
    }

    fn write_zlib_rect(
        &mut self,
        bgrx: &[u8],
        frame_w: u16,
        rect: Rect,
        pf: &PixelFormat,
        out: &mut Vec<u8>,
    ) -> bool {
        self.scratch_pixels.clear();
        extract_rect_pixels(bgrx, frame_w, rect, pf, &mut self.scratch_pixels);

        self.scratch_comp.clear();
        if zlib_compress_sync(
            &mut self.zlib_stream,
            &self.scratch_pixels,
            &mut self.scratch_comp,
        )
        .is_err()
        {
            return false;
        }

        Self::write_rect_header(rect, ENCODING_ZLIB, out);
        out.extend_from_slice(&(self.scratch_comp.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.scratch_comp);
        true
    }

    fn write_tight_rect(
        &mut self,
        bgrx: &[u8],
        frame_w: u16,
        rect: Rect,
        jpeg_quality: u8,
        out: &mut Vec<u8>,
    ) -> bool {
        // 1) 快速检测纯色矩形 -> Tight Fill (4 bytes payload)
        if let Some((r, g, b)) = detect_solid_color_rgb(bgrx, frame_w, rect) {
            Self::write_rect_header(rect, ENCODING_TIGHT, out);
            out.push(0x80); // FillCompression, no stream resets
            out.extend_from_slice(&[r, g, b]);
            return true;
        }

        // 提取 RGB24 (TPIXEL)
        let pixel_count = (rect.w as usize) * (rect.h as usize);
        self.scratch_rgb.clear();
        self.scratch_rgb.reserve(pixel_count * 3);
        extract_rect_rgb24(bgrx, frame_w, rect, &mut self.scratch_rgb);

        // 2) 高色大面积矩形 -> Tight JPEG (0x90)
        if pixel_count >= TIGHT_JPEG_MIN_PIXELS
            && estimate_color_complexity(&self.scratch_rgb) > TIGHT_JPEG_COLOR_THRESHOLD
        {
            self.scratch_comp.clear();
            let encoder = JpegEncoder::new(&mut self.scratch_comp, jpeg_quality);
            if encoder
                .encode(&self.scratch_rgb, rect.w, rect.h, JpegColorType::Rgb)
                .is_ok()
                && self.scratch_comp.len() <= TIGHT_MAX_COMPACT_LEN
            {
                Self::write_rect_header(rect, ENCODING_TIGHT, out);
                out.push(0x90); // JpegCompression
                write_tight_compact_len(self.scratch_comp.len(), out);
                out.extend_from_slice(&self.scratch_comp);
                return true;
            }
        }

        // 3) 文本/UI 锐利无损 -> Tight Basic Compression (stream 0, CopyFilter 隐含)
        if self.scratch_rgb.len() < TIGHT_MIN_TO_COMPRESS {
            Self::write_rect_header(rect, ENCODING_TIGHT, out);
            out.push(0x00); // BasicCompression, stream 0, no filter byte
            out.extend_from_slice(&self.scratch_rgb);
            return true;
        }

        self.scratch_comp.clear();
        if zlib_compress_sync(
            &mut self.tight_streams[0],
            &self.scratch_rgb,
            &mut self.scratch_comp,
        )
        .is_err()
            || self.scratch_comp.len() > TIGHT_MAX_COMPACT_LEN
        {
            // 若压缩失败或超过 Tight 紧凑长度上限，必须重置流并标记下一次 Tight 矩形通知客户端 reset，
            // 防止回退 Zlib/Raw 后导致持久 zlib 字典失步。
            self.tight_streams[0] =
                Compress::new(Compression::new(u32::from(self.tight_level)), true);
            self.tight_reset_pending = true;
            return false;
        }

        Self::write_rect_header(rect, ENCODING_TIGHT, out);
        let comp_ctl = if self.tight_reset_pending {
            self.tight_reset_pending = false;
            0x01 // BasicCompression, stream 0, reset stream 0
        } else {
            0x00 // BasicCompression, stream 0, CopyFilter
        };
        out.push(comp_ctl);
        write_tight_compact_len(self.scratch_comp.len(), out);
        out.extend_from_slice(&self.scratch_comp);
        true
    }
}

/// 64×64 分块帧差检测：对比 `curr` 与 `prev` 的 BGRX 缓冲，输出合并后的脏矩形列表。
pub fn diff_dirty_rects(
    prev: &[u8],
    curr: &[u8],
    width: u16,
    height: u16,
    clip: Option<Rect>,
) -> Vec<Rect> {
    let w = width as usize;
    let h = height as usize;
    let expected = w * h * 4;
    if expected == 0 || curr.len() < expected {
        return Vec::new();
    }
    let bounds = clip
        .and_then(|c| c.clamp_to(width, height))
        .unwrap_or(Rect {
            x: 0,
            y: 0,
            w: width,
            h: height,
        });
    if prev.len() != expected {
        return vec![bounds];
    }

    let x0 = bounds.x as usize;
    let y0 = bounds.y as usize;
    let x1 = x0 + bounds.w as usize;
    let y1 = y0 + bounds.h as usize;

    let tx_start = x0 / TILE_SIZE;
    let tx_end = x1.div_ceil(TILE_SIZE);
    let ty_start = y0 / TILE_SIZE;
    let ty_end = y1.div_ceil(TILE_SIZE);
    let cols = tx_end - tx_start;
    let rows = ty_end - ty_start;
    if cols == 0 || rows == 0 {
        return Vec::new();
    }

    let stride = w * 4;
    let mut dirty = vec![false; cols * rows];
    let mut any_dirty = false;

    for r in 0..rows {
        let ty = ty_start + r;
        let py0 = (ty * TILE_SIZE).max(y0);
        let py1 = ((ty + 1) * TILE_SIZE).min(y1);
        for c in 0..cols {
            let tx = tx_start + c;
            let px0 = (tx * TILE_SIZE).max(x0);
            let px1 = ((tx + 1) * TILE_SIZE).min(x1);
            let row_bytes_start = px0 * 4;
            let row_bytes_end = px1 * 4;

            let mut changed = false;
            for py in py0..py1 {
                let off = py * stride;
                if curr[off + row_bytes_start..off + row_bytes_end]
                    != prev[off + row_bytes_start..off + row_bytes_end]
                {
                    changed = true;
                    break;
                }
            }
            if changed {
                dirty[r * cols + c] = true;
                any_dirty = true;
            }
        }
    }

    if !any_dirty {
        return Vec::new();
    }

    // 贪心合并：先同行横向扩展，再同宽纵向合并
    let mut merged = Vec::new();
    for r in 0..rows {
        let mut c = 0;
        while c < cols {
            if !dirty[r * cols + c] {
                c += 1;
                continue;
            }
            let c_start = c;
            while c < cols && dirty[r * cols + c] {
                c += 1;
            }
            let c_end = c;

            // 向下合并完全覆盖 [c_start..c_end) 的相邻脏行
            let mut r_end = r + 1;
            while r_end < rows && (r_end - r) * TILE_SIZE < MAX_RECT_HEIGHT as usize {
                let full_row_dirty = (c_start..c_end).all(|cc| dirty[r_end * cols + cc]);
                if !full_row_dirty {
                    break;
                }
                for cc in c_start..c_end {
                    dirty[r_end * cols + cc] = false;
                }
                r_end += 1;
            }

            let rx0 = ((tx_start + c_start) * TILE_SIZE).max(x0);
            let ry0 = ((ty_start + r) * TILE_SIZE).max(y0);
            let rx1 = ((tx_start + c_end) * TILE_SIZE).min(x1);
            let ry1 = ((ty_start + r_end) * TILE_SIZE).min(y1);
            if rx1 > rx0 && ry1 > ry0 {
                merged.push(Rect {
                    x: rx0 as u16,
                    y: ry0 as u16,
                    w: (rx1 - rx0) as u16,
                    h: (ry1 - ry0) as u16,
                });
            }
        }
    }

    merged
}

fn split_rect_bounded(rect: Rect, max_w: u16, max_h: u16, out: &mut Vec<Rect>) {
    let mut y = rect.y;
    let y_end = rect.y.saturating_add(rect.h);
    while y < y_end {
        let h = max_h.min(y_end - y);
        let mut x = rect.x;
        let x_end = rect.x.saturating_add(rect.w);
        while x < x_end {
            let w = max_w.min(x_end - x);
            out.push(Rect { x, y, w, h });
            x = x.saturating_add(w);
        }
        y = y.saturating_add(h);
    }
}

fn extract_rect_pixels(
    bgrx: &[u8],
    frame_w: u16,
    rect: Rect,
    pf: &PixelFormat,
    out: &mut Vec<u8>,
) {
    let stride = (frame_w as usize) * 4;
    let row_start = (rect.x as usize) * 4;
    let row_len = (rect.w as usize) * 4;
    let pixel_count = (rect.w as usize) * (rect.h as usize);
    out.reserve(pixel_count * pf.bytes_per_pixel());

    if pf.is_native_bgrx() {
        for dy in 0..rect.h as usize {
            let off = (rect.y as usize + dy) * stride + row_start;
            out.extend_from_slice(&bgrx[off..off + row_len]);
        }
        return;
    }

    for dy in 0..rect.h as usize {
        let off = (rect.y as usize + dy) * stride + row_start;
        for px in bgrx[off..off + row_len].chunks_exact(4) {
            pf.write_pixel(px[0], px[1], px[2], out);
        }
    }
}

fn extract_rect_rgb24(bgrx: &[u8], frame_w: u16, rect: Rect, out: &mut Vec<u8>) {
    let stride = (frame_w as usize) * 4;
    let row_start = (rect.x as usize) * 4;
    let row_len = (rect.w as usize) * 4;
    for dy in 0..rect.h as usize {
        let off = (rect.y as usize + dy) * stride + row_start;
        for px in bgrx[off..off + row_len].chunks_exact(4) {
            out.push(px[2]); // R
            out.push(px[1]); // G
            out.push(px[0]); // B
        }
    }
}

fn detect_solid_color_rgb(bgrx: &[u8], frame_w: u16, rect: Rect) -> Option<(u8, u8, u8)> {
    let stride = (frame_w as usize) * 4;
    let row_start = (rect.x as usize) * 4;
    let row_len = (rect.w as usize) * 4;
    let first_off = (rect.y as usize) * stride + row_start;
    let b0 = bgrx[first_off];
    let g0 = bgrx[first_off + 1];
    let r0 = bgrx[first_off + 2];

    for dy in 0..rect.h as usize {
        let off = (rect.y as usize + dy) * stride + row_start;
        for px in bgrx[off..off + row_len].chunks_exact(4) {
            if px[0] != b0 || px[1] != g0 || px[2] != r0 {
                return None;
            }
        }
    }
    Some((r0, g0, b0))
}

/// 在 RGB24 缓冲中等步长采样最多 256 个像素，统计不同量化颜色数以区分 UI 文字与照片区域。
fn estimate_color_complexity(rgb: &[u8]) -> usize {
    let total_px = rgb.len() / 3;
    if total_px == 0 {
        return 0;
    }
    let step = (total_px / 256).max(1);
    let mut seen = [0u32; 64];
    let mut count = 0usize;
    let mut idx = 0usize;
    while idx < total_px {
        let off = idx * 3;
        // 量化到 5-bit/通道，避免细微抖动噪点误判
        let key = (((rgb[off] >> 3) as u32) << 10)
            | (((rgb[off + 1] >> 3) as u32) << 5)
            | ((rgb[off + 2] >> 3) as u32);
        let mut exists = false;
        for &s in &seen[..count] {
            if s == key {
                exists = true;
                break;
            }
        }
        if !exists {
            if count < seen.len() {
                seen[count] = key;
                count += 1;
            } else {
                return count + 1;
            }
        }
        idx += step;
    }
    count
}

fn write_tight_compact_len(len: usize, out: &mut Vec<u8>) {
    let b0 = (len & 0x7f) as u8;
    if len <= 0x7f {
        out.push(b0);
    } else if len <= 0x3fff {
        out.push(b0 | 0x80);
        out.push(((len >> 7) & 0x7f) as u8);
    } else {
        out.push(b0 | 0x80);
        out.push((((len >> 7) & 0x7f) as u8) | 0x80);
        out.push(((len >> 14) & 0xff) as u8);
    }
}

fn zlib_compress_sync(stream: &mut Compress, input: &[u8], out: &mut Vec<u8>) -> Result<(), ()> {
    out.clear();
    let mut in_pos = 0usize;
    let mut chunk = [0u8; 32 * 1024];

    // 阶段 1：使用 FlushCompress::None 完整喂入全部输入字节，同时持续排空输出缓冲
    while in_pos < input.len() {
        let before_in = stream.total_in();
        let before_out = stream.total_out();
        let status = stream
            .compress(&input[in_pos..], &mut chunk, FlushCompress::None)
            .map_err(|_| ())?;
        let consumed = (stream.total_in() - before_in) as usize;
        let produced = (stream.total_out() - before_out) as usize;
        in_pos += consumed;
        if produced > 0 {
            out.extend_from_slice(&chunk[..produced]);
        }
        if status == Status::StreamEnd {
            break;
        }
        if consumed == 0 && produced == 0 {
            return Err(());
        }
    }

    // 阶段 2：执行 Z_SYNC_FLUSH 直到完整吐出内部缓冲与 4 字节同步尾 [0x00, 0x00, 0xFF, 0xFF]。
    // 不可仅凭 produced < chunk.len() 提前退出：miniz_oxide 在首次 Sync 调用时可能先吐出上一块数据
    // 而尚未写出同步尾，导致 noVNC (pako) 单次 inflate 抛出 "Incomplete zlib block"。
    loop {
        let before_out = stream.total_out();
        let status = stream
            .compress(&[], &mut chunk, FlushCompress::Sync)
            .map_err(|_| ())?;
        let produced = (stream.total_out() - before_out) as usize;
        if produced > 0 {
            out.extend_from_slice(&chunk[..produced]);
        }
        if status == Status::StreamEnd {
            break;
        }
        if out.ends_with(&[0x00, 0x00, 0xFF, 0xFF]) && produced < chunk.len() {
            break;
        }
        if produced == 0 {
            if out.ends_with(&[0x00, 0x00, 0xFF, 0xFF]) {
                break;
            }
            return Err(());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Decompress, FlushDecompress};

    fn make_solid_bgrx(w: u16, h: u16, b: u8, g: u8, r: u8) -> Vec<u8> {
        let mut buf = Vec::with_capacity(w as usize * h as usize * 4);
        for _ in 0..(w as usize * h as usize) {
            buf.extend_from_slice(&[b, g, r, 0]);
        }
        buf
    }

    #[test]
    fn dirty_rect_diff_merges_adjacent_tiles_and_skips_unchanged() {
        let w = 256u16;
        let h = 192u16;
        let prev = make_solid_bgrx(w, h, 10, 20, 30);
        let mut curr = prev.clone();

        assert!(diff_dirty_rects(&prev, &curr, w, h, None).is_empty());

        // 修改 (64..192, 64..128) 两个水平相邻的 64x64 tile
        for y in 70..120 {
            for x in 70..180 {
                let off = (y * w as usize + x) * 4;
                curr[off] = 200;
            }
        }
        let rects = diff_dirty_rects(&prev, &curr, w, h, None);
        assert_eq!(
            rects,
            vec![Rect {
                x: 64,
                y: 64,
                w: 128,
                h: 64
            }]
        );
    }

    #[test]
    fn encodes_tight_fill_basic_zlib_and_jpeg() {
        let mut enc = RfbEncoder::new(75);
        let pf = PixelFormat::native_bgrx();
        let caps = ClientEncodings::from_list(&[ENCODING_TIGHT, ENCODING_ZLIB, ENCODING_RAW]);

        // 1) Solid fill
        let solid = make_solid_bgrx(128, 64, 0x11, 0x22, 0x33);
        let msg = enc
            .encode_rects(
                &solid,
                128,
                64,
                &[Rect {
                    x: 0,
                    y: 0,
                    w: 128,
                    h: 64,
                }],
                &pf,
                &caps,
            )
            .unwrap();
        // 4B FBU header + 12B rect header + 1B comp_ctl(0x80) + 3B RGB
        assert_eq!(msg.len(), 20);
        assert_eq!(msg[16], 0x80);
        assert_eq!(&msg[17..20], &[0x33, 0x22, 0x11]);

        // 2) Two-color text-like pattern -> Tight Basic Zlib (0x00)
        let mut ui = make_solid_bgrx(64, 64, 255, 255, 255);
        for i in 0..64 {
            let off = (i * 64 + i) * 4;
            ui[off..off + 4].copy_from_slice(&[0, 0, 0, 0]);
        }
        let msg2 = enc
            .encode_rects(
                &ui,
                64,
                64,
                &[Rect {
                    x: 0,
                    y: 0,
                    w: 64,
                    h: 64,
                }],
                &pf,
                &caps,
            )
            .unwrap();
        assert_eq!(msg2[16], 0x00);

        // 3) High-color gradient -> Tight JPEG (0x90)
        let mut photo = vec![0u8; 128 * 128 * 4];
        for y in 0..128usize {
            for x in 0..128usize {
                let off = (y * 128 + x) * 4;
                photo[off] = ((x * 2) & 0xff) as u8;
                photo[off + 1] = ((y * 2) & 0xff) as u8;
                photo[off + 2] = (((x + y) * 3) & 0xff) as u8;
            }
        }
        let msg3 = enc
            .encode_rects(
                &photo,
                128,
                128,
                &[Rect {
                    x: 0,
                    y: 0,
                    w: 128,
                    h: 128,
                }],
                &pf,
                &caps,
            )
            .unwrap();
        assert_eq!(msg3[16], 0x90);
    }

    #[test]
    fn encodes_persistent_zlib_stream_roundtrip() {
        let mut enc = RfbEncoder::new(75);
        let pf = PixelFormat::native_bgrx();
        let caps = ClientEncodings::from_list(&[ENCODING_ZLIB, ENCODING_RAW]);

        let frame1 = make_solid_bgrx(32, 32, 10, 20, 30);
        let frame2 = make_solid_bgrx(32, 32, 40, 50, 60);
        let rect = [Rect {
            x: 0,
            y: 0,
            w: 32,
            h: 32,
        }];

        let msg1 = enc.encode_rects(&frame1, 32, 32, &rect, &pf, &caps).unwrap();
        let msg2 = enc.encode_rects(&frame2, 32, 32, &rect, &pf, &caps).unwrap();

        let mut decomp = Decompress::new(true);
        for (msg, expected) in [(msg1, frame1), (msg2, frame2)] {
            assert_eq!(
                i32::from_be_bytes([msg[12], msg[13], msg[14], msg[15]]),
                ENCODING_ZLIB
            );
            let comp_len = u32::from_be_bytes([msg[16], msg[17], msg[18], msg[19]]) as usize;
            let payload = &msg[20..20 + comp_len];
            let mut decoded = vec![0u8; expected.len()];
            let before_out = decomp.total_out();
            decomp
                .decompress(payload, &mut decoded, FlushDecompress::Sync)
                .unwrap();
            assert_eq!((decomp.total_out() - before_out) as usize, expected.len());
            assert_eq!(decoded, expected);
        }
    }

    #[test]
    fn zlib_compress_sync_handles_large_multi_chunk_payloads_for_novnc_pako() {
        let mut comp = Compress::new(Compression::new(1), true);
        let mut decomp = Decompress::new(true);
        let mut out = Vec::new();

        // 模拟 4K 桌面大尺寸 UI/文本矩形（输入 12KB ~ 3MB，压缩后超过 16KB chunk 边界）
        let sizes = [
            12 * 1024usize,
            64 * 1024,
            192 * 1024,
            512 * 1024,
            2048 * 512 * 3, // 最大 Tight 块 3 MiB
        ];
        let mut seed = 0x1234_5678_9abc_def0u64;
        for (idx, &size) in sizes.iter().enumerate() {
            let mut input = vec![0u8; size];
            for (i, b) in input.iter_mut().enumerate() {
                if idx % 2 == 0 {
                    // 半结构化 UI + 高熵噪点，触发多轮压缩输出缓冲
                    seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                    *b = if (i % 17) < 5 {
                        (seed >> 32) as u8
                    } else {
                        ((i / 3) & 0xff) as u8
                    };
                } else {
                    // 高熵接近不可压缩数据，压缩后远超 16KB/32KB 缓冲
                    seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                    *b = (seed >> 24) as u8;
                }
            }

            zlib_compress_sync(&mut comp, &input, &mut out).expect("zlib_compress_sync failed");
            assert!(
                out.ends_with(&[0x00, 0x00, 0xFF, 0xFF]),
                "size={size} 缺少 Z_SYNC_FLUSH 同步尾, tail={:?}",
                &out[out.len().saturating_sub(8)..]
            );

            // 模拟 noVNC Inflator.inflate(expected)：单次 FlushDecompress::None 必须一次性解出全部字节
            let mut decoded = vec![0u8; size];
            let before_out = decomp.total_out();
            decomp
                .decompress(&out, &mut decoded, FlushDecompress::None)
                .expect("pako-style single inflate failed");
            let produced = (decomp.total_out() - before_out) as usize;
            assert_eq!(
                produced, size,
                "Incomplete zlib block! expected={size} got={produced} compressed_len={}",
                out.len()
            );
            assert_eq!(decoded, input);
        }
    }
}
