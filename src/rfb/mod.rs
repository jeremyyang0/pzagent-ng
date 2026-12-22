//! `pzagent-ng` 内置 RFB 3.8 (VNC-over-WebSocket) 远程桌面服务。
//!
//! 架构特性：
//! - **按需零开销**：无客户端连接时不启动抓屏线程、不分配帧缓冲；
//! - **多观摩共享抓屏**：多路连接共享同一个低优先级抓屏线程，断开即自动销毁；
//! - **静态降频退避**：画面连续 2 秒无变化且无键鼠输入时自动降至 3 FPS，有交互立即恢复满帧；
//! - **协议级鉴权**：强制校验 `X-PZAgent-Console-Token`（与启动随机密钥或显式配置密钥做恒定时间比对）；
//! - **可选外部 VNC 透传**：配置 `rfb_upstream_tcp`（如 `127.0.0.1:5900`）时无缝切换为 TCP↔WS 桥接。

pub mod capture;
pub mod encoder;
pub mod input;
pub mod protocol;

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use futures_util::stream::SplitSink;
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tracing::{debug, info, warn};

use self::capture::{
    create_platform_capturer, lower_current_thread_priority, RawFrame, ScreenCapturer,
};
use self::encoder::{diff_dirty_rects, Rect, RfbEncoder};
use self::input::{create_platform_input, InputInjector};
use self::protocol::{
    decode_cut_text, encode_server_init, parse_client_version, try_decode_client_message,
    ClientEncodings, ClientMessage, PixelFormat, RFB_VERSION_3_8, SECURITY_NONE,
};

pub const CONSOLE_TOKEN_HEADER: &str = "x-pzagent-console-token";

const IDLE_BACKOFF_AFTER: Duration = Duration::from_secs(2);
const IDLE_POLL_INTERVAL: Duration = Duration::from_millis(333); // 静态 3 FPS
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const FIRST_FRAME_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CONCURRENT_VIEWERS: usize = 8;

#[derive(Debug, Clone)]
pub struct RfbConfig {
    pub enabled: bool,
    pub max_fps: u8,
    pub jpeg_quality: u8,
    pub desktop_name: String,
    pub console_token: String,
    /// 可选外部本地 VNC TCP 上游（如 `127.0.0.1:5900`）；为空时使用内置 RFB 引擎。
    pub upstream_tcp: Option<String>,
}

type CapturerFactory = Arc<dyn Fn() -> Result<Box<dyn ScreenCapturer>, String> + Send + Sync>;
type InputFactory = Arc<dyn Fn() -> Box<dyn InputInjector> + Send + Sync>;

struct HubShared {
    active_viewers: usize,
    frame_tx: Option<watch::Sender<Option<Arc<RawFrame>>>>,
    stop_flag: Option<Arc<AtomicBool>>,
    last_activity: Instant,
}

struct CaptureHub {
    state: Mutex<HubShared>,
    wake_cv: Condvar,
    max_fps: u8,
    capturer_factory: CapturerFactory,
}

struct ViewerSubscription {
    hub: Arc<CaptureHub>,
    rx: watch::Receiver<Option<Arc<RawFrame>>>,
}

impl Drop for ViewerSubscription {
    fn drop(&mut self) {
        self.hub.unsubscribe();
    }
}

impl CaptureHub {
    fn new(max_fps: u8, capturer_factory: CapturerFactory) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(HubShared {
                active_viewers: 0,
                frame_tx: None,
                stop_flag: None,
                last_activity: Instant::now(),
            }),
            wake_cv: Condvar::new(),
            max_fps: max_fps.clamp(1, 30),
            capturer_factory,
        })
    }

    fn notify_activity(&self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.last_activity = Instant::now();
            self.wake_cv.notify_all();
        }
    }

    fn subscribe(self: &Arc<Self>) -> Result<ViewerSubscription, String> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.active_viewers >= MAX_CONCURRENT_VIEWERS {
            return Err(format!("远程桌面并发连接数已达上限 ({MAX_CONCURRENT_VIEWERS})"));
        }

        let rx = if let Some(ref tx) = guard.frame_tx {
            tx.subscribe()
        } else {
            let (tx, rx) = watch::channel::<Option<Arc<RawFrame>>>(None);
            let stop_flag = Arc::new(AtomicBool::new(false));
            guard.frame_tx = Some(tx.clone());
            guard.stop_flag = Some(Arc::clone(&stop_flag));
            guard.last_activity = Instant::now();

            let hub = Arc::clone(self);
            let factory = Arc::clone(&self.capturer_factory);
            let max_fps = self.max_fps;
            std::thread::Builder::new()
                .name("pzagent-rfb-capture".to_owned())
                .spawn(move || {
                    capture_loop(hub, factory, tx, stop_flag, max_fps);
                })
                .map_err(|e| format!("启动抓屏线程失败: {e}"))?;
            rx
        };

        guard.active_viewers += 1;
        guard.last_activity = Instant::now();
        self.wake_cv.notify_all();
        Ok(ViewerSubscription {
            hub: Arc::clone(self),
            rx,
        })
    }

    fn unsubscribe(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.active_viewers = guard.active_viewers.saturating_sub(1);
        if guard.active_viewers == 0 {
            if let Some(flag) = guard.stop_flag.take() {
                flag.store(true, Ordering::SeqCst);
            }
            guard.frame_tx = None;
            self.wake_cv.notify_all();
            info!("所有 RFB 远程桌面连接已关闭，已释放抓屏线程与帧缓冲");
        }
    }
}

fn capture_loop(
    hub: Arc<CaptureHub>,
    factory: CapturerFactory,
    tx: watch::Sender<Option<Arc<RawFrame>>>,
    stop_flag: Arc<AtomicBool>,
    max_fps: u8,
) {
    lower_current_thread_priority();

    let mut capturer = match (factory)() {
        Ok(c) => c,
        Err(err) => {
            warn!(%err, "初始化 RFB 抓屏后端失败");
            return;
        }
    };

    let active_interval = Duration::from_millis((1000 / u64::from(max_fps.max(1))).max(33));
    let mut seq = 0u64;
    let mut prev_dim: Option<(u16, u16)> = None;
    let mut prev_hash: Option<u64> = None;
    let mut last_visual_change = Instant::now();

    info!(max_fps, "RFB 共享抓屏循环已启动");

    while !stop_flag.load(Ordering::SeqCst) {
        let loop_start = Instant::now();
        seq = seq.wrapping_add(1).max(1);

        let had_error = match capturer.capture(seq) {
            Ok(frame) => {
                let dim = (frame.width, frame.height);
                let hash = fast_frame_fingerprint(&frame.bgrx);
                let visual_changed = prev_dim != Some(dim) || prev_hash != Some(hash);
                if visual_changed || seq == 1 {
                    prev_dim = Some(dim);
                    prev_hash = Some(hash);
                    last_visual_change = Instant::now();
                    let _ = tx.send(Some(Arc::new(frame)));
                }
                false
            }
            Err(err) => {
                debug!(%err, "RFB 抓屏暂不可用，等待恢复");
                true
            }
        };

        if stop_flag.load(Ordering::SeqCst) {
            break;
        }

        let target_interval = if had_error {
            Duration::from_millis(500)
        } else {
            let last_input = hub
                .state
                .lock()
                .map(|g| g.last_activity)
                .unwrap_or(last_visual_change);
            let idle_for = last_visual_change.elapsed().min(last_input.elapsed());
            if idle_for >= IDLE_BACKOFF_AFTER {
                IDLE_POLL_INTERVAL
            } else {
                active_interval
            }
        };

        let elapsed = loop_start.elapsed();
        if let Some(remaining) = target_interval.checked_sub(elapsed) {
            let guard = hub.state.lock().unwrap_or_else(|e| e.into_inner());
            if !stop_flag.load(Ordering::SeqCst) {
                let _ = hub.wake_cv.wait_timeout(guard, remaining);
            }
        }
    }

    debug!("RFB 共享抓屏循环已退出");
}

/// 快速全帧 FNV-1a 64-bit 步进指纹（按 8 字节块扫描，1080p 耗时 < 0.8ms，用于判断画面静态退避）。
fn fast_frame_fingerprint(bgrx: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for chunk in bgrx.chunks_exact(8) {
        let word = u64::from_le_bytes([
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
        ]);
        hash ^= word;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    for &b in bgrx.chunks_exact(8).remainder() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// 挂载在 `ControlServerContext` 中的 RFB 远程桌面管理器。
#[derive(Clone)]
pub struct RfbManager {
    config: Arc<RfbConfig>,
    hub: Arc<CaptureHub>,
    input_factory: InputFactory,
}

impl RfbManager {
    pub fn new(config: RfbConfig) -> Self {
        let hub = CaptureHub::new(config.max_fps, Arc::new(create_platform_capturer));
        Self {
            config: Arc::new(config),
            hub,
            input_factory: Arc::new(create_platform_input),
        }
    }

    #[cfg(test)]
    pub fn new_with_factories(
        config: RfbConfig,
        capturer_factory: CapturerFactory,
        input_factory: InputFactory,
    ) -> Self {
        let hub = CaptureHub::new(config.max_fps, capturer_factory);
        Self {
            config: Arc::new(config),
            hub,
            input_factory,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    pub fn console_token(&self) -> &str {
        &self.config.console_token
    }

    fn verify_token(&self, headers: &HeaderMap) -> bool {
        let expected = self.config.console_token.as_bytes();
        if expected.is_empty() {
            return false;
        }
        let Some(provided) = headers
            .get(CONSOLE_TOKEN_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
        else {
            return false;
        };
        constant_time_eq(expected, provided.as_bytes())
    }

    /// 处理 `/api/v1/agent/console/ws` 的 WebSocket 升级与 RFB 会话。
    pub async fn handle_ws_upgrade(&self, ws: WebSocketUpgrade, headers: HeaderMap) -> Response {
        if !self.config.enabled {
            return (StatusCode::FORBIDDEN, "目标机已禁用内置 RFB 远程桌面").into_response();
        }
        if !self.verify_token(&headers) {
            return (StatusCode::UNAUTHORIZED, "无效的远程控制台鉴权票据").into_response();
        }

        // 若客户端声明支持 `binary` 子协议（noVNC 默认携带），显式回签保持兼容
        let wants_binary = headers
            .get("sec-websocket-protocol")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|raw| {
                raw.split(',')
                    .any(|p| p.trim().eq_ignore_ascii_case("binary"))
            });
        let ws = if wants_binary {
            ws.protocols(["binary"])
        } else {
            ws
        };

        let mgr = self.clone();
        ws.on_upgrade(move |socket| async move {
            if let Some(ref tcp_addr) = mgr.config.upstream_tcp {
                if let Err(err) = relay_tcp_vnc(socket, tcp_addr).await {
                    warn!(%err, upstream = %tcp_addr, "外部 VNC TCP 透传会话结束");
                }
            } else if let Err(err) = mgr.run_builtin_session(socket).await {
                warn!(%err, "内置 RFB 远程桌面会话结束");
            }
        })
    }

    async fn run_builtin_session(&self, mut socket: WebSocket) -> Result<(), String> {
        let mut sub = self.hub.subscribe()?;
        let mut rx_buf = Vec::<u8>::with_capacity(1024);

        // 1) RFB 3.8 握手
        ws_send_bin(&mut socket, RFB_VERSION_3_8.to_vec()).await?;
        let client_ver_bytes =
            read_exact_from_ws(&mut socket, &mut rx_buf, 12, HANDSHAKE_TIMEOUT).await?;
        let (_major, minor) = parse_client_version(&client_ver_bytes)
            .ok_or_else(|| "客户端 RFB 版本握手格式非法".to_owned())?;

        if minor >= 7 {
            // 仅提供 SecurityType::None (1)，传输安全与身份鉴权由 TestX 代理 + Token 保证
            ws_send_bin(&mut socket, vec![1, SECURITY_NONE]).await?;
            let chosen = read_exact_from_ws(&mut socket, &mut rx_buf, 1, HANDSHAKE_TIMEOUT).await?;
            if chosen[0] != SECURITY_NONE {
                return Err(format!("客户端选择了不支持的安全类型: {}", chosen[0]));
            }
            if minor >= 8 {
                ws_send_bin(&mut socket, vec![0, 0, 0, 0]).await?;
            }
        } else {
            // RFB 3.3 兼容
            ws_send_bin(&mut socket, vec![0, 0, 0, SECURITY_NONE]).await?;
        }

        // ClientInit (1 byte shared-flag)
        let _client_init =
            read_exact_from_ws(&mut socket, &mut rx_buf, 1, HANDSHAKE_TIMEOUT).await?;

        // 2) 等待首帧就绪以获知桌面分辨率
        let initial_frame = wait_for_initial_frame(&mut sub.rx, FIRST_FRAME_TIMEOUT).await?;
        let mut client_w = initial_frame.width;
        let mut client_h = initial_frame.height;
        let mut pixel_format = PixelFormat::native_bgrx();
        let mut encodings = ClientEncodings::default();

        let server_init = encode_server_init(
            client_w,
            client_h,
            &pixel_format,
            &self.config.desktop_name,
        );
        ws_send_bin(&mut socket, server_init).await?;
        info!(
            width = client_w,
            height = client_h,
            desktop = %self.config.desktop_name,
            "内置 RFB 3.8 会话握手完成"
        );

        let mut encoder = Some(RfbEncoder::new(self.config.jpeg_quality));
        let mut last_sent_frame: Option<Arc<RawFrame>> = None;
        let mut pending_fbur: Option<PendingFbur> = None;
        let mut input = (self.input_factory)();

        // 握手完成后拆分 WebSocket 读写双通道：
        // - 读协程专注消费键鼠/剪贴板事件并立即注入（< 1ms），绝不被 4K 编码/发送阻塞，保障拖拽选择顺滑；
        // - 写协程独立处理脏矩形压缩与帧推送。
        let (mut ws_tx, mut ws_rx) = socket.split();
        let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<FrameControl>(64);
        let shared_dims = Arc::new(AtomicU32::new(pack_dims(client_w, client_h)));

        // 先处理握手尾随粘包消息（部分客户端会把 ClientInit 与 SetEncodings 合并在同一帧）
        if !rx_buf.is_empty() {
            if let Err(err) = dispatch_client_messages(
                &mut rx_buf,
                &ctrl_tx,
                input.as_mut(),
                &self.hub,
                &shared_dims,
            )
            .await
            {
                input.release_all();
                return Err(err);
            }
        }

        let hub_for_reader = Arc::clone(&self.hub);
        let dims_for_reader = Arc::clone(&shared_dims);
        let reader_fut = async move {
            let mut input_guard = InputReleaseGuard(input);
            let res: Result<(), String> = loop {
                match ws_rx.next().await {
                    Some(Ok(Message::Binary(data))) => {
                        rx_buf.extend_from_slice(&data);
                        if let Err(err) = dispatch_client_messages(
                            &mut rx_buf,
                            &ctrl_tx,
                            input_guard.0.as_mut(),
                            &hub_for_reader,
                            &dims_for_reader,
                        )
                        .await
                        {
                            break Err(err);
                        }
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        if ctrl_tx.send(FrameControl::Pong(payload)).await.is_err() {
                            break Ok(());
                        }
                    }
                    Some(Ok(Message::Pong(_))) | Some(Ok(Message::Text(_))) => {}
                    Some(Ok(Message::Close(_))) | None => break Ok(()),
                    Some(Err(err)) => break Err(format!("WebSocket 读取失败: {err}")),
                }
            };
            drop(input_guard);
            res
        };

        let dims_for_writer = Arc::clone(&shared_dims);
        let writer_fut = async move {
            loop {
                tokio::select! {
                    biased;
                    ctrl_item = ctrl_rx.recv() => {
                        match ctrl_item {
                            Some(FrameControl::SetPixelFormat(pf)) => {
                                pixel_format = pf;
                                last_sent_frame = None;
                            }
                            Some(FrameControl::SetEncodings(enc)) => {
                                encodings = enc;
                            }
                            Some(FrameControl::FramebufferUpdateRequest(req)) => {
                                merge_pending_fbur(&mut pending_fbur, req);
                                try_flush_frame(
                                    &mut ws_tx,
                                    &sub.rx,
                                    &mut encoder,
                                    &mut last_sent_frame,
                                    &mut pending_fbur,
                                    &mut client_w,
                                    &mut client_h,
                                    &dims_for_writer,
                                    &pixel_format,
                                    &encodings,
                                )
                                .await?;
                            }
                            Some(FrameControl::Pong(payload)) => {
                                let _ = ws_tx.send(Message::Pong(payload)).await;
                            }
                            None => break,
                        }
                    }
                    changed = sub.rx.changed(), if pending_fbur.is_some() => {
                        if changed.is_err() {
                            break;
                        }
                        try_flush_frame(
                            &mut ws_tx,
                            &sub.rx,
                            &mut encoder,
                            &mut last_sent_frame,
                            &mut pending_fbur,
                            &mut client_w,
                            &mut client_h,
                            &dims_for_writer,
                            &pixel_format,
                            &encodings,
                        )
                        .await?;
                    }
                }
            }
            Ok::<(), String>(())
        };

        tokio::select! {
            r = reader_fut => r,
            w = writer_fut => w,
        }
    }
}

struct InputReleaseGuard(Box<dyn InputInjector>);

impl Drop for InputReleaseGuard {
    fn drop(&mut self) {
        self.0.release_all();
    }
}

fn pack_dims(w: u16, h: u16) -> u32 {
    ((w as u32) << 16) | (h as u32)
}

fn unpack_dims(packed: u32) -> (u16, u16) {
    ((packed >> 16) as u16, (packed & 0xFFFF) as u16)
}

#[derive(Debug, Clone, Copy)]
struct PendingFbur {
    incremental: bool,
    rect: Rect,
}

enum FrameControl {
    SetPixelFormat(PixelFormat),
    SetEncodings(ClientEncodings),
    FramebufferUpdateRequest(PendingFbur),
    Pong(Bytes),
}

fn merge_pending_fbur(pending_fbur: &mut Option<PendingFbur>, req: PendingFbur) {
    match pending_fbur {
        Some(existing) => {
            if !req.incremental {
                existing.incremental = false;
                existing.rect = req.rect;
            } else {
                let nx0 = existing.rect.x.min(req.rect.x);
                let ny0 = existing.rect.y.min(req.rect.y);
                let nx1 = existing
                    .rect
                    .x
                    .saturating_add(existing.rect.w)
                    .max(req.rect.x.saturating_add(req.rect.w));
                let ny1 = existing
                    .rect
                    .y
                    .saturating_add(existing.rect.h)
                    .max(req.rect.y.saturating_add(req.rect.h));
                existing.rect = Rect {
                    x: nx0,
                    y: ny0,
                    w: nx1.saturating_sub(nx0),
                    h: ny1.saturating_sub(ny0),
                };
            }
        }
        None => {
            *pending_fbur = Some(req);
        }
    }
}

async fn dispatch_client_messages(
    rx_buf: &mut Vec<u8>,
    ctrl_tx: &mpsc::Sender<FrameControl>,
    input: &mut dyn InputInjector,
    hub: &CaptureHub,
    shared_dims: &AtomicU32,
) -> Result<(), String> {
    while let Some(msg) = try_decode_client_message(rx_buf)? {
        match msg {
            ClientMessage::SetPixelFormat(pf) => {
                let _ = ctrl_tx.send(FrameControl::SetPixelFormat(pf)).await;
            }
            ClientMessage::SetEncodings(list) => {
                let _ = ctrl_tx
                    .send(FrameControl::SetEncodings(ClientEncodings::from_list(&list)))
                    .await;
            }
            ClientMessage::FramebufferUpdateRequest {
                incremental,
                x,
                y,
                width,
                height,
            } => {
                let _ = ctrl_tx
                    .send(FrameControl::FramebufferUpdateRequest(PendingFbur {
                        incremental,
                        rect: Rect {
                            x,
                            y,
                            w: width,
                            h: height,
                        },
                    }))
                    .await;
            }
            ClientMessage::KeyEvent { down, keysym } => {
                hub.notify_activity();
                input.key_event(down, keysym);
            }
            ClientMessage::PointerEvent { button_mask, x, y } => {
                hub.notify_activity();
                let (w, h) = unpack_dims(shared_dims.load(Ordering::Relaxed));
                input.pointer_event(button_mask, x, y, w, h);
            }
            ClientMessage::ClientCutText(raw) => {
                let text = decode_cut_text(&raw);
                input.set_clipboard(&text);
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn try_flush_frame(
    ws_tx: &mut SplitSink<WebSocket, Message>,
    rx: &watch::Receiver<Option<Arc<RawFrame>>>,
    encoder_slot: &mut Option<RfbEncoder>,
    last_sent_frame: &mut Option<Arc<RawFrame>>,
    pending_fbur: &mut Option<PendingFbur>,
    client_w: &mut u16,
    client_h: &mut u16,
    shared_dims: &AtomicU32,
    pixel_format: &PixelFormat,
    encodings: &ClientEncodings,
) -> Result<(), String> {
    let Some(fbur) = *pending_fbur else {
        return Ok(());
    };
    let Some(frame) = rx.borrow().clone() else {
        return Ok(());
    };

    // 1) 屏幕分辨率变更处理
    if frame.width != *client_w || frame.height != *client_h {
        if encodings.desktop_size {
            let msg = RfbEncoder::encode_desktop_size_update(frame.width, frame.height);
            ws_sink_send_bin(ws_tx, msg).await?;
            *client_w = frame.width;
            *client_h = frame.height;
            shared_dims.store(pack_dims(*client_w, *client_h), Ordering::Relaxed);
            *last_sent_frame = None;
            *pending_fbur = None;
            return Ok(());
        }
        return Err("桌面分辨率变化且客户端不支持 DesktopSize 伪编码".to_owned());
    }

    // 2) 增量模式下若帧序号未前进，继续等待下一次画布变更
    if fbur.incremental {
        if let Some(ref prev) = last_sent_frame {
            if prev.seq == frame.seq {
                return Ok(());
            }
        }
    }

    let Some(mut encoder) = encoder_slot.take() else {
        return Err("RFB 编码器状态异常".to_owned());
    };
    let prev_opt = if fbur.incremental {
        last_sent_frame.clone()
    } else {
        None
    };
    let frame_for_enc = Arc::clone(&frame);
    let pf_copy = *pixel_format;
    let enc_copy = encodings.clone();

    // 在阻塞线程池中完成脏矩形 diff 与 Zlib/JPEG 压缩，绝不阻塞 Tokio 控制面与心跳协程
    let (returned_encoder, encoded_opt) = tokio::task::spawn_blocking(move || {
        let rects = match prev_opt {
            Some(ref prev) if prev.width == frame_for_enc.width && prev.height == frame_for_enc.height => {
                diff_dirty_rects(
                    &prev.bgrx,
                    &frame_for_enc.bgrx,
                    frame_for_enc.width,
                    frame_for_enc.height,
                    Some(fbur.rect),
                )
            }
            _ => match fbur.rect.clamp_to(frame_for_enc.width, frame_for_enc.height) {
                Some(r) => vec![r],
                None => vec![Rect {
                    x: 0,
                    y: 0,
                    w: frame_for_enc.width,
                    h: frame_for_enc.height,
                }],
            },
        };
        let encoded = if rects.is_empty() {
            None
        } else {
            encoder.encode_rects(
                &frame_for_enc.bgrx,
                frame_for_enc.width,
                frame_for_enc.height,
                &rects,
                &pf_copy,
                &enc_copy,
            )
        };
        (encoder, encoded)
    })
    .await
    .map_err(|e| format!("RFB 编码任务异常: {e}"))?;

    *encoder_slot = Some(returned_encoder);
    *last_sent_frame = Some(frame);

    if let Some(payload) = encoded_opt {
        ws_sink_send_bin(ws_tx, payload).await?;
        *pending_fbur = None;
    }
    Ok(())
}

async fn wait_for_initial_frame(
    rx: &mut watch::Receiver<Option<Arc<RawFrame>>>,
    timeout: Duration,
) -> Result<Arc<RawFrame>, String> {
    if let Some(frame) = rx.borrow().clone() {
        return Ok(frame);
    }
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err("等待桌面首帧超时（可能处于锁屏或无交互桌面会话）".to_owned());
        }
        match tokio::time::timeout(remaining, rx.changed()).await {
            Ok(Ok(())) => {
                if let Some(frame) = rx.borrow().clone() {
                    return Ok(frame);
                }
            }
            Ok(Err(_)) => return Err("抓屏线程已意外停止".to_owned()),
            Err(_) => {
                return Err("等待桌面首帧超时（可能处于锁屏或无交互桌面会话）".to_owned());
            }
        }
    }
}

async fn ws_send_bin(socket: &mut WebSocket, data: Vec<u8>) -> Result<(), String> {
    socket
        .send(Message::Binary(data.into()))
        .await
        .map_err(|e| format!("发送 WebSocket 二进制帧失败: {e}"))
}

async fn ws_sink_send_bin(
    ws_tx: &mut SplitSink<WebSocket, Message>,
    data: Vec<u8>,
) -> Result<(), String> {
    ws_tx
        .send(Message::Binary(data.into()))
        .await
        .map_err(|e| format!("发送 WebSocket 二进制帧失败: {e}"))
}

async fn read_exact_from_ws(
    socket: &mut WebSocket,
    buf: &mut Vec<u8>,
    n: usize,
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    let deadline = tokio::time::Instant::now() + timeout;
    while buf.len() < n {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err("RFB 握手超时".to_owned());
        }
        match tokio::time::timeout(remaining, socket.recv()).await {
            Ok(Some(Ok(Message::Binary(chunk)))) => buf.extend_from_slice(&chunk),
            Ok(Some(Ok(Message::Ping(p)))) => {
                let _ = socket.send(Message::Pong(p)).await;
            }
            Ok(Some(Ok(Message::Pong(_)))) | Ok(Some(Ok(Message::Text(_)))) => {}
            Ok(Some(Ok(Message::Close(_)))) | Ok(None) => {
                return Err("握手期间客户端断开连接".to_owned());
            }
            Ok(Some(Err(err))) => return Err(format!("握手期间读取 WebSocket 失败: {err}")),
            Err(_) => return Err("RFB 握手超时".to_owned()),
        }
    }
    Ok(buf.drain(..n).collect())
}

/// 可选外部 VNC TCP↔WS 双向透明代理（当配置了 `rfb_upstream_tcp` 如 `127.0.0.1:5900` 时启用）。
async fn relay_tcp_vnc(socket: WebSocket, upstream_addr: &str) -> Result<(), String> {
    let stream = TcpStream::connect(upstream_addr)
        .await
        .map_err(|e| format!("连接本地 VNC 上游 {upstream_addr} 失败: {e}"))?;
    let _ = stream.set_nodelay(true);
    let (mut tcp_r, mut tcp_w) = stream.into_split();
    let (mut ws_tx, mut ws_rx) = socket.split();

    let ws_to_tcp = async move {
        while let Some(Ok(msg)) = ws_rx.next().await {
            match msg {
                Message::Binary(data) => {
                    if tcp_w.write_all(&data).await.is_err() {
                        break;
                    }
                }
                Message::Close(_) => break,
                _ => {}
            }
        }
        let _ = tcp_w.shutdown().await;
    };

    let tcp_to_ws = async move {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match tcp_r.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if ws_tx
                        .send(Message::Binary(buf[..n].to_vec().into()))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
        let _ = ws_tx.send(Message::Close(None)).await;
    };

    tokio::select! {
        _ = ws_to_tcp => {}
        _ = tcp_to_ws => {}
    }
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::State;
    use axum::routing::get;
    use axum::Router;
    use std::sync::atomic::AtomicUsize;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    use tokio_tungstenite::tungstenite::Message as TungMsg;

    struct MockCapturer {
        counter: Arc<AtomicUsize>,
    }

    impl ScreenCapturer for MockCapturer {
        fn capture(&mut self, seq: u64) -> Result<RawFrame, String> {
            let n = self.counter.fetch_add(1, Ordering::SeqCst);
            let w = 128u16;
            let h = 64u16;
            let mut bgrx = vec![0u8; w as usize * h as usize * 4];
            let color = if n == 0 { 0x10 } else { 0x80 };
            for px in bgrx.chunks_exact_mut(4) {
                px[0] = color;
                px[1] = 0x20;
                px[2] = 0x40;
                px[3] = 0;
            }
            Ok(RawFrame {
                width: w,
                height: h,
                origin_x: 0,
                origin_y: 0,
                bgrx,
                seq,
            })
        }
    }

    #[derive(Default)]
    struct MockInputLog {
        keys: Vec<(bool, u32)>,
        pointers: Vec<(u8, u16, u16)>,
        clipboards: Vec<String>,
        released: usize,
    }

    struct MockInput(Arc<Mutex<MockInputLog>>);

    impl InputInjector for MockInput {
        fn pointer_event(&mut self, button_mask: u8, x: u16, y: u16, _fb_w: u16, _fb_h: u16) {
            self.0.lock().unwrap().pointers.push((button_mask, x, y));
        }
        fn key_event(&mut self, down: bool, keysym: u32) {
            self.0.lock().unwrap().keys.push((down, keysym));
        }
        fn set_clipboard(&mut self, text: &str) {
            self.0.lock().unwrap().clipboards.push(text.to_owned());
        }
        fn release_all(&mut self) {
            self.0.lock().unwrap().released += 1;
        }
    }

    #[tokio::test]
    async fn full_rfb_ws_handshake_frame_and_input_roundtrip() {
        let cap_counter = Arc::new(AtomicUsize::new(0));
        let input_log = Arc::new(Mutex::new(MockInputLog::default()));
        let cc = Arc::clone(&cap_counter);
        let il = Arc::clone(&input_log);

        let mgr = RfbManager::new_with_factories(
            RfbConfig {
                enabled: true,
                max_fps: 15,
                jpeg_quality: 75,
                desktop_name: "test-host".to_owned(),
                console_token: "secret-tok-123".to_owned(),
                upstream_tcp: None,
            },
            Arc::new(move || Ok(Box::new(MockCapturer { counter: Arc::clone(&cc) }))),
            Arc::new(move || Box::new(MockInput(Arc::clone(&il)))),
        );

        let app = Router::new()
            .route(
                "/api/v1/agent/console/ws",
                get(
                    |State(m): State<RfbManager>, ws: WebSocketUpgrade, headers: HeaderMap| async move {
                        m.handle_ws_upgrade(ws, headers).await
                    },
                ),
            )
            .with_state(mgr);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let ws_url = format!("ws://{addr}/api/v1/agent/console/ws");

        // 1) 未携带正确 token 必须被拒绝 (401)
        let bad_req = ws_url.as_str().into_client_request().unwrap();
        let bad_res = tokio_tungstenite::connect_async(bad_req).await;
        assert!(bad_res.is_err(), "未带 console token 应当拒绝升级");

        // 2) 携带正确 token 正常完成 RFB 3.8 握手与帧传输
        let mut req = ws_url.as_str().into_client_request().unwrap();
        req.headers_mut()
            .insert(CONSOLE_TOKEN_HEADER, "secret-tok-123".parse().unwrap());
        req.headers_mut()
            .insert("Sec-WebSocket-Protocol", "binary".parse().unwrap());
        let (mut ws, resp) = tokio_tungstenite::connect_async(req).await.unwrap();
        assert_eq!(
            resp.headers()
                .get("sec-websocket-protocol")
                .and_then(|v| v.to_str().ok()),
            Some("binary")
        );

        // Server version
        let ver = match ws.next().await.unwrap().unwrap() {
            TungMsg::Binary(b) => b,
            other => panic!("expected binary version, got {other:?}"),
        };
        assert_eq!(&ver[..], RFB_VERSION_3_8);

        // Client version -> SecurityTypes -> Select None -> SecurityResult OK
        ws.send(TungMsg::Binary(RFB_VERSION_3_8.to_vec().into()))
            .await
            .unwrap();
        let sec_types = match ws.next().await.unwrap().unwrap() {
            TungMsg::Binary(b) => b,
            other => panic!("expected sec types, got {other:?}"),
        };
        assert_eq!(&sec_types[..], &[1, SECURITY_NONE]);
        ws.send(TungMsg::Binary(vec![SECURITY_NONE].into()))
            .await
            .unwrap();
        let sec_res = match ws.next().await.unwrap().unwrap() {
            TungMsg::Binary(b) => b,
            other => panic!("expected sec result, got {other:?}"),
        };
        assert_eq!(&sec_res[..], &[0, 0, 0, 0]);

        // ClientInit -> ServerInit
        ws.send(TungMsg::Binary(vec![1].into())).await.unwrap();
        let server_init = match ws.next().await.unwrap().unwrap() {
            TungMsg::Binary(b) => b,
            other => panic!("expected ServerInit, got {other:?}"),
        };
        assert_eq!(u16::from_be_bytes([server_init[0], server_init[1]]), 128);
        assert_eq!(u16::from_be_bytes([server_init[2], server_init[3]]), 64);

        // SetEncodings (Tight + Zlib + DesktopSize) + 全屏 FBUR
        let mut msg = vec![2, 0, 0, 3];
        msg.extend_from_slice(&protocol::ENCODING_TIGHT.to_be_bytes());
        msg.extend_from_slice(&protocol::ENCODING_ZLIB.to_be_bytes());
        msg.extend_from_slice(&protocol::PSEUDO_DESKTOP_SIZE.to_be_bytes());
        msg.extend_from_slice(&[3, 0, 0, 0, 0, 0, 0, 128, 0, 64]);
        ws.send(TungMsg::Binary(msg.into())).await.unwrap();

        let fbu = match ws.next().await.unwrap().unwrap() {
            TungMsg::Binary(b) => b,
            other => panic!("expected FramebufferUpdate, got {other:?}"),
        };
        assert_eq!(fbu[0], 0); // FramebufferUpdate
        assert_eq!(u16::from_be_bytes([fbu[2], fbu[3]]), 1); // 1 rect (Tight Fill)
        assert_eq!(fbu[16], 0x80); // Tight Fill

        // 发送键鼠（含完整拖拽选择序列）与剪贴板事件
        let mut input_pkt = Vec::new();
        input_pkt.extend_from_slice(&[4, 1, 0, 0, 0, 0, 0, b'a']); // KeyEvent down 'a'
        input_pkt.extend_from_slice(&[5, 1, 0, 50, 0, 20]); // PointerEvent left down (50,20)
        input_pkt.extend_from_slice(&[5, 1, 0, 80, 0, 35]); // PointerEvent drag (80,35)
        input_pkt.extend_from_slice(&[5, 0, 0, 80, 0, 35]); // PointerEvent left up (80,35)
        input_pkt.extend_from_slice(&[6, 0, 0, 0, 0, 0, 0, 5]);
        input_pkt.extend_from_slice(b"hello");
        ws.send(TungMsg::Binary(input_pkt.into())).await.unwrap();

        // 关闭连接，验证事件全部落位且触发 release_all 防卡键
        let _ = ws.close(None).await;
        tokio::time::sleep(Duration::from_millis(80)).await;

        let log = input_log.lock().unwrap();
        assert_eq!(log.keys, vec![(true, b'a' as u32)]);
        assert_eq!(log.pointers, vec![(1, 50, 20), (1, 80, 35), (0, 80, 35)]);
        assert_eq!(log.clipboards, vec!["hello".to_owned()]);
        assert!(log.released >= 1, "断连后必须调用 release_all 防止目标机卡键");

        server_task.abort();
    }
}
