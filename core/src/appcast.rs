//! Android 17 AppCast (`AppCastService`) wire protocol, encrypted control/touch channels,
//! and FlatBuffers codecs.
//!
//! Verified directly from `com.google.ambient.streaming` (`kry.java`, `kov.java`, `kdk.java`,
//! `kdl.java`, `kud.java`, `kdh.java`, `kdi.java`, `kdp.java`, `kdq.java`, `ktk.java`, `kty.java`,
//! `kuc.java`, `kat.java`, `kku.java`, `jvm.java`, `kiw.java`, `mkj.java`, `mlj.java`).

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use prost::Message;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, Mutex};

// ---------------------------------------------------------------------------
// AppCastService & MultideviceSyncSetupService Protobufs
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq, Message)]
pub struct GetAppListRequest {}

#[derive(Clone, PartialEq, Message)]
pub struct GetAppListResponse {
    #[prost(message, repeated, tag = "1")]
    pub apps: Vec<AppCastAppInfo>,
}

#[derive(Clone, PartialEq, Serialize, Deserialize, Message)]
pub struct AppCastAppInfo {
    #[prost(string, optional, tag = "1")]
    pub package_name: Option<String>,
    #[prost(string, optional, tag = "2")]
    pub label: Option<String>,
}

#[derive(Clone, PartialEq, Message)]
pub struct GetIconRequest {
    #[prost(string, optional, tag = "1")]
    pub package_name: Option<String>,
}

#[derive(Clone, PartialEq, Message)]
pub struct GetIconResponse {
    #[prost(bytes = "vec", optional, tag = "1")]
    pub icon_png: Option<Vec<u8>>,
    #[prost(bool, optional, tag = "2")]
    pub is_adaptive: Option<bool>,
}

/// `kud.java`: encrypted socket endpoint descriptor (`1` = UDP touch, `2` = TCP control).
#[derive(Clone, PartialEq, Message)]
pub struct SocketEndpointInfo {
    #[prost(int32, optional, tag = "1")]
    pub socket_type: Option<i32>,
    #[prost(string, optional, tag = "2")]
    pub ip_address: Option<String>,
    #[prost(int32, optional, tag = "3")]
    pub port: Option<i32>,
    #[prost(bytes = "vec", optional, tag = "4")]
    pub aes256_key: Option<Vec<u8>>,
}

pub const SOCKET_TYPE_UDP: i32 = 1;
pub const SOCKET_TYPE_TCP: i32 = 2;

/// `kdk.java`: `AppCastService.EstablishOpenScreenConnection` request.
#[derive(Clone, PartialEq, Message)]
pub struct EstablishOpenScreenRequest {
    #[prost(string, optional, tag = "1")]
    pub receiver_ip: Option<String>,
    #[prost(int32, optional, tag = "2")]
    pub receiver_udp_port: Option<i32>,
    #[prost(int32, optional, tag = "3")]
    pub width: Option<i32>,
    #[prost(int32, optional, tag = "4")]
    pub height: Option<i32>,
    #[prost(int32, optional, tag = "5")]
    pub dpi: Option<i32>,
    #[prost(string, repeated, tag = "6")]
    pub supported_video_codecs: Vec<String>,
    #[prost(message, optional, tag = "7")]
    pub control_socket: Option<SocketEndpointInfo>,
    #[prost(message, optional, tag = "8")]
    pub touch_socket: Option<SocketEndpointInfo>,
    #[prost(string, repeated, tag = "9")]
    pub extra: Vec<String>,
}

/// `kdl.java`: `AppCastService.EstablishOpenScreenConnection` response.
#[derive(Clone, PartialEq, Message)]
pub struct EstablishOpenScreenResponse {
    #[prost(string, optional, tag = "1")]
    pub sender_ip: Option<String>,
    #[prost(int32, optional, tag = "2")]
    pub sender_udp_port: Option<i32>,
    #[prost(int32, optional, tag = "3")]
    pub base_ssrc: Option<i32>,
    #[prost(string, optional, tag = "4")]
    pub selected_codec: Option<String>,
    #[prost(string, repeated, tag = "5")]
    pub extra: Vec<String>,
}

/// `mlj.java`: `MultideviceSyncSetupService.TriggerSetupFlow` request (`feature = 0` for `APP_CAST`).
#[derive(Clone, PartialEq, Message)]
pub struct TriggerSetupFlowRequest {
    #[prost(int32, optional, tag = "1")]
    pub feature: Option<i32>,
}

pub const SETUP_FEATURE_APP_CAST: i32 = 0;

// ---------------------------------------------------------------------------
// Encrypted TCP Control Channel (`ktf.java` / `ktk.java` / `kuc.java`)
// ---------------------------------------------------------------------------

pub struct AppCastControlServer {
    listener: TcpListener,
    pub local_port: u16,
    pub key: [u8; 32],
}

impl AppCastControlServer {
    pub async fn bind(local_ip: IpAddr) -> Result<Self, String> {
        let listener = TcpListener::bind((local_ip, 0))
            .await
            .map_err(|e| format!("bind AppCast TCP control on {local_ip}: {e}"))?;
        let local_port = listener
            .local_addr()
            .map_err(|e| format!("local_addr: {e}"))?
            .port();
        let mut key = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut key);
        Ok(Self {
            listener,
            local_port,
            key,
        })
    }

    pub fn endpoint_info(&self, local_ip: &str) -> SocketEndpointInfo {
        SocketEndpointInfo {
            socket_type: Some(SOCKET_TYPE_TCP),
            ip_address: Some(local_ip.to_string()),
            port: Some(self.local_port as i32),
            aes256_key: Some(self.key.to_vec()),
        }
    }

    pub async fn accept(self) -> Result<AppCastControlConn, String> {
        let (stream, _peer) = tokio::time::timeout(
            std::time::Duration::from_secs(12),
            self.listener.accept(),
        )
        .await
        .map_err(|_| "Timed out waiting for phone to connect AppCast TCP control".to_string())?
        .map_err(|e| format!("accept AppCast TCP control: {e}"))?;
        let _ = stream.set_nodelay(true);
        let (read_half, write_half) = stream.into_split();
        Ok(AppCastControlConn {
            cipher: Aes256Gcm::new_from_slice(&self.key).expect("32-byte key"),
            writer: Arc::new(Mutex::new((write_half, 0u64))),
            reader: read_half,
            rx_seq: 0,
        })
    }
}

pub struct AppCastControlConn {
    cipher: Aes256Gcm,
    writer: Arc<Mutex<(tokio::net::tcp::OwnedWriteHalf, u64)>>,
    reader: tokio::net::tcp::OwnedReadHalf,
    rx_seq: u64,
}

#[derive(Debug, Clone)]
pub enum RemoteControlEvent {
    ActivityChanged {
        package_name: String,
        class_name: String,
        is_root: bool,
    },
    ClipboardChanged {
        items: Vec<String>,
    },
    SessionEnded,
}

impl AppCastControlConn {
    pub fn tx_handle(&self) -> AppCastControlTx {
        AppCastControlTx {
            cipher: self.cipher.clone(),
            writer: self.writer.clone(),
        }
    }

    pub async fn recv_event(&mut self) -> Result<Option<RemoteControlEvent>, String> {
        let mut len_buf = [0u8; 4];
        self.reader
            .read_exact(&mut len_buf)
            .await
            .map_err(|e| format!("control TCP read len: {e}"))?;
        let frame_len = u32::from_be_bytes(len_buf) as usize;
        if !(28..=1_048_576).contains(&frame_len) {
            return Err(format!("invalid control frame size: {frame_len}"));
        }
        let mut buf = vec![0u8; frame_len];
        self.reader
            .read_exact(&mut buf)
            .await
            .map_err(|e| format!("control TCP read body: {e}"))?;

        // Receiver is server (z = true): RX direction byte m = 1 (`ktk.java:46,163`)
        let mut aad = [0u8; 13];
        aad[0..4].copy_from_slice(&(frame_len as u32).to_be_bytes());
        aad[4..12].copy_from_slice(&self.rx_seq.to_be_bytes());
        aad[12] = 1u8;

        let nonce = Nonce::from_slice(&buf[..12]);
        let plain = self
            .cipher
            .decrypt(
                nonce,
                Payload {
                    msg: &buf[12..],
                    aad: &aad,
                },
            )
            .map_err(|_| "AppCast control TCP AES-GCM decrypt failed".to_string())?;
        self.rx_seq += 1;

        Ok(parse_remote_control_event(&plain))
    }
}

#[derive(Clone)]
pub struct AppCastControlTx {
    cipher: Aes256Gcm,
    writer: Arc<Mutex<(tokio::net::tcp::OwnedWriteHalf, u64)>>,
}

impl AppCastControlTx {
    pub async fn send_plaintext(&self, plaintext: &[u8]) -> Result<(), String> {
        let mut guard = self.writer.lock().await;
        let (ref mut w, ref mut seq) = *guard;
        let frame_len = (plaintext.len() + 28) as u32;
        // Receiver is server (z = true): TX direction byte d = 0 (`ktk.java:45`)
        let mut aad = [0u8; 13];
        aad[0..4].copy_from_slice(&frame_len.to_be_bytes());
        aad[4..12].copy_from_slice(&(*seq).to_be_bytes());
        aad[12] = 0u8;

        let mut nonce_bytes = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ct = self
            .cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| "AppCast control AES-GCM encrypt failed".to_string())?;

        w.write_all(&frame_len.to_be_bytes())
            .await
            .map_err(|e| format!("control TCP write len: {e}"))?;
        w.write_all(&nonce_bytes)
            .await
            .map_err(|e| format!("control TCP write nonce: {e}"))?;
        w.write_all(&ct)
            .await
            .map_err(|e| format!("control TCP write ct: {e}"))?;
        w.flush()
            .await
            .map_err(|e| format!("control TCP flush: {e}"))?;
        *seq += 1;
        Ok(())
    }

    pub async fn launch_app(&self, package_name: &str) -> Result<(), String> {
        self.send_plaintext(&build_launch_app_cmd(package_name)).await
    }

    pub async fn launch_notification(
        &self,
        notification_key: &str,
        action_index: i32,
    ) -> Result<(), String> {
        self.send_plaintext(&build_launch_notification_cmd(notification_key, action_index))
            .await
    }

    pub async fn resize_display(&self, width: i32, height: i32, dpi: i32) -> Result<(), String> {
        self.send_plaintext(&build_resize_display_cmd(width, height, dpi))
            .await
    }

    pub async fn send_key_event(&self, android_keycode: i32, action: i32) -> Result<(), String> {
        self.send_plaintext(&build_key_event_cmd(android_keycode, action))
            .await
    }

    pub async fn send_back(&self) -> Result<(), String> {
        self.send_plaintext(&build_back_cmd()).await
    }

    pub async fn send_clipboard(&self, text: &str) -> Result<(), String> {
        self.send_plaintext(&build_clipboard_cmd(text, None)).await
    }

    /// Gracefully send TCP FIN on the control channel so the phone immediately exits `ktk`
    /// and tears down its `VirtualDisplay` cleanly before any subsequent session starts.
    pub async fn close(&self) {
        let mut guard = self.writer.lock().await;
        let _ = guard.0.shutdown().await;
    }
}

// ---------------------------------------------------------------------------
// Encrypted UDP Touch Channel (`kts.java` / `kty.java` / `kuc.java`)
// ---------------------------------------------------------------------------

const UDP_EMISSARY: &[u8] = b"UDP_EMISSARY";

pub struct AppCastTouchChannel {
    socket: Arc<UdpSocket>,
    pub local_port: u16,
    pub key: [u8; 32],
    cipher: Aes256Gcm,
    tx_seq: Arc<AtomicU64>,
    peer_addr: Arc<Mutex<Option<SocketAddr>>>,
}

impl AppCastTouchChannel {
    pub async fn bind(local_ip: IpAddr) -> Result<Self, String> {
        let socket = UdpSocket::bind((local_ip, 0))
            .await
            .map_err(|e| format!("bind AppCast UDP touch on {local_ip}: {e}"))?;
        let local_port = socket
            .local_addr()
            .map_err(|e| format!("udp local_addr: {e}"))?
            .port();
        let mut key = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut key);
        let cipher = Aes256Gcm::new_from_slice(&key).expect("32-byte key");
        Ok(Self {
            socket: Arc::new(socket),
            local_port,
            key,
            cipher,
            tx_seq: Arc::new(AtomicU64::new(0)),
            peer_addr: Arc::new(Mutex::new(None)),
        })
    }

    pub fn endpoint_info(&self, local_ip: &str) -> SocketEndpointInfo {
        SocketEndpointInfo {
            socket_type: Some(SOCKET_TYPE_UDP),
            ip_address: Some(local_ip.to_string()),
            port: Some(self.local_port as i32),
            aes256_key: Some(self.key.to_vec()),
        }
    }

    /// Wait for phone's encrypted `"UDP_EMISSARY"` probe and reply with encrypted `"UDP_EMISSARY"`.
    pub async fn wait_handshake(&self) -> Result<SocketAddr, String> {
        let mut buf = [0u8; 2048];
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(12);
        loop {
            let rem = deadline
                .checked_duration_since(tokio::time::Instant::now())
                .ok_or_else(|| "Timed out waiting for UDP_EMISSARY handshake".to_string())?;
            let (n, from) = tokio::time::timeout(rem, self.socket.recv_from(&mut buf))
                .await
                .map_err(|_| "Timed out waiting for UDP_EMISSARY handshake".to_string())?
                .map_err(|e| format!("UDP touch recv: {e}"))?;
            if n < 36 {
                continue;
            }
            let seq = u64::from_be_bytes(buf[0..8].try_into().unwrap());
            let mut aad = [0u8; 9];
            aad[0..8].copy_from_slice(&seq.to_be_bytes());
            aad[8] = 1u8; // Receiver is server: RX dir o = 1 (`kty.java:57,182`)
            let nonce = Nonce::from_slice(&buf[8..20]);
            if let Ok(plain) = self.cipher.decrypt(
                nonce,
                Payload {
                    msg: &buf[20..n],
                    aad: &aad,
                },
            ) {
                if plain == UDP_EMISSARY {
                    *self.peer_addr.lock().await = Some(from);
                    self.send_raw_to(from, UDP_EMISSARY).await?;
                    return Ok(from);
                }
            }
        }
    }

    async fn send_raw_to(&self, addr: SocketAddr, plaintext: &[u8]) -> Result<(), String> {
        let seq = self.tx_seq.fetch_add(1, Ordering::Relaxed);
        let mut aad = [0u8; 9];
        aad[0..8].copy_from_slice(&seq.to_be_bytes());
        aad[8] = 0u8; // Receiver is server: TX dir e = 0 (`kty.java:56,218`)
        let mut nonce_bytes = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
        let ct = self
            .cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| "UDP touch encrypt failed".to_string())?;
        let mut pkt = Vec::with_capacity(8 + 12 + ct.len());
        pkt.extend_from_slice(&seq.to_be_bytes());
        pkt.extend_from_slice(&nonce_bytes);
        pkt.extend_from_slice(&ct);
        self.socket
            .send_to(&pkt, addr)
            .await
            .map_err(|e| format!("UDP touch send: {e}"))?;
        Ok(())
    }

    pub async fn send_touch_flatbuf(&self, fb: &[u8]) -> Result<(), String> {
        let Some(addr) = *self.peer_addr.lock().await else {
            return Err("UDP touch channel handshake not completed yet".into());
        };
        self.send_raw_to(addr, fb).await
    }
}

// ---------------------------------------------------------------------------
// Minimal Pure-Rust FlatBuffers Builder & Reader
// (100% binary-compatible with Google FlatBuffers `uir.java` / `uit.java`)
// ---------------------------------------------------------------------------

struct FbBuilder {
    /// Bytes written right-to-left (stored in reverse order, then reversed on `finish`).
    buf: Vec<u8>,
    min_align: usize,
    vtables: Vec<usize>,
    /// Current table slot offsets (each slot holds offset from end of buffer, 0 = absent).
    slots: Vec<usize>,
    table_start: usize,
}

impl FbBuilder {
    fn new() -> Self {
        Self {
            buf: Vec::with_capacity(256),
            min_align: 1,
            vtables: Vec::new(),
            slots: Vec::new(),
            table_start: 0,
        }
    }

    fn offset(&self) -> usize {
        self.buf.len()
    }

    fn prep(&mut self, size: usize, additional_bytes: usize) {
        if size > self.min_align {
            self.min_align = size;
        }
        let align_size = (!(self.buf.len() + additional_bytes)).wrapping_add(1) & (size - 1);
        for _ in 0..align_size {
            self.buf.push(0);
        }
    }

    fn push_bytes_rev(&mut self, bytes: &[u8]) {
        for &b in bytes.iter().rev() {
            self.buf.push(b);
        }
    }

    fn push_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    fn push_u16(&mut self, v: u16) {
        self.push_bytes_rev(&v.to_le_bytes());
    }

    fn push_i32(&mut self, v: i32) {
        self.push_bytes_rev(&v.to_le_bytes());
    }

    fn push_u32(&mut self, v: u32) {
        self.push_bytes_rev(&v.to_le_bytes());
    }

    fn push_f32(&mut self, v: f32) {
        self.push_bytes_rev(&v.to_le_bytes());
    }

    fn push_i64(&mut self, v: i64) {
        self.push_bytes_rev(&v.to_le_bytes());
    }

    fn create_string(&mut self, s: &str) -> usize {
        let bytes = s.as_bytes();
        self.prep(4, bytes.len() + 1);
        self.push_u8(0); // NUL terminator
        self.push_bytes_rev(bytes);
        self.push_u32(bytes.len() as u32);
        self.offset()
    }

    fn start_vector(&mut self, elem_size: usize, num_elems: usize, alignment: usize) {
        self.prep(4, elem_size * num_elems);
        self.prep(alignment, elem_size * num_elems);
    }

    fn end_vector(&mut self, num_elems: usize) -> usize {
        self.push_u32(num_elems as u32);
        self.offset()
    }

    fn push_offset(&mut self, target_off: usize) {
        self.prep(4, 0);
        let rel = (self.offset() + 4 - target_off) as u32;
        self.push_u32(rel);
    }

    fn start_table(&mut self, num_fields: usize) {
        self.slots.clear();
        self.slots.resize(num_fields, 0);
        self.table_start = self.offset();
    }

    fn add_slot_u8(&mut self, slot: usize, val: u8, default: u8) {
        if val != default {
            self.prep(1, 0);
            self.push_u8(val);
            self.slots[slot] = self.offset();
        }
    }

    fn add_slot_i32(&mut self, slot: usize, val: i32, default: i32) {
        if val != default {
            self.prep(4, 0);
            self.push_i32(val);
            self.slots[slot] = self.offset();
        }
    }

    fn add_slot_f32(&mut self, slot: usize, val: f32, default: f32) {
        if val != default {
            self.prep(4, 0);
            self.push_f32(val);
            self.slots[slot] = self.offset();
        }
    }

    fn add_slot_i64(&mut self, slot: usize, val: i64, default: i64) {
        if val != default {
            self.prep(8, 0);
            self.push_i64(val);
            self.slots[slot] = self.offset();
        }
    }

    fn add_slot_offset(&mut self, slot: usize, off: usize) {
        if off != 0 {
            self.push_offset(off);
            self.slots[slot] = self.offset();
        }
    }

    fn end_table(&mut self) -> usize {
        // Reserve 4 bytes for signed vtable offset (soffset_t)
        self.prep(4, 0);
        self.push_i32(0);
        let table_off = self.offset();

        // Trim trailing empty slots
        let mut active = self.slots.len();
        while active > 0 && self.slots[active - 1] == 0 {
            active -= 1;
        }
        // Write vtable entries right-to-left
        for i in (0..active).rev() {
            let field_rel = if self.slots[i] != 0 {
                (table_off - self.slots[i]) as u16
            } else {
                0u16
            };
            self.push_u16(field_rel);
        }
        let object_size = (table_off - self.table_start) as u16;
        let vtable_size = (4 + active * 2) as u16;
        self.push_u16(object_size);
        self.push_u16(vtable_size);
        let vtable_off = self.offset();

        // Patch soffset_t at table_off (points backwards from table to vtable: positive = vtable_off - table_off)
        let soff = (vtable_off - table_off) as i32;
        let patch_start = table_off - 4;
        for (i, b) in soff.to_le_bytes().iter().rev().enumerate() {
            self.buf[patch_start + i] = *b;
        }
        self.vtables.push(vtable_off);
        table_off
    }

    fn finish(mut self, root_table: usize) -> Vec<u8> {
        self.prep(self.min_align, 4);
        self.push_offset(root_table);
        self.buf.reverse();
        self.buf
    }
}

/// Wrap an inner union table in a 2-field AppCast command root table `{ type: u8, payload: table }`.
fn wrap_union_command(cmd_type: u8, mut fb: FbBuilder, inner_table: usize) -> Vec<u8> {
    fb.start_table(2);
    fb.add_slot_u8(0, cmd_type, 0);
    fb.add_slot_offset(1, inner_table);
    let root = fb.end_table();
    fb.finish(root)
}

/// Command type 1: LaunchApp `{ package_name: string }` (`kat.java:68-89`).
pub fn build_launch_app_cmd(package_name: &str) -> Vec<u8> {
    let mut fb = FbBuilder::new();
    let pkg = fb.create_string(package_name);
    fb.start_table(1);
    fb.add_slot_offset(0, pkg);
    let inner = fb.end_table();
    wrap_union_command(1, fb, inner)
}

/// Command type 2: ResizeDisplay `{ height: i32, width: i32, dpi: i32 }` (`kat.java:94-99`).
/// NOTE: slot 0 (vtable 4) is HEIGHT, slot 1 (vtable 6) is WIDTH, slot 2 (vtable 8) is DPI!
pub fn build_resize_display_cmd(width: i32, height: i32, dpi: i32) -> Vec<u8> {
    let mut fb = FbBuilder::new();
    fb.start_table(3);
    fb.add_slot_i32(0, height, 0);
    fb.add_slot_i32(1, width, 0);
    fb.add_slot_i32(2, dpi, 0);
    let inner = fb.end_table();
    wrap_union_command(2, fb, inner)
}

/// Command type 3: KeyEvent `{ android_keycode: i32, action: i32 (0=DOWN, 1=UP) }` (`kat.java:145-170`).
pub fn build_key_event_cmd(android_keycode: i32, action: i32) -> Vec<u8> {
    let mut fb = FbBuilder::new();
    fb.start_table(2);
    fb.add_slot_i32(0, android_keycode, 0);
    fb.add_slot_i32(1, action, 0);
    let inner = fb.end_table();
    wrap_union_command(3, fb, inner)
}

/// Command type 4: Clipboard `{ items: vector<ClipItemUnion> }` (`kat.java:180`, `jvm.java:94-124`).
pub fn build_clipboard_cmd(text: &str, html: Option<&str>) -> Vec<u8> {
    let mut fb = FbBuilder::new();
    let txt_off = fb.create_string(text);
    let html_off = html.map(|h| fb.create_string(h));
    fb.start_table(2);
    fb.add_slot_offset(0, txt_off);
    if let Some(ho) = html_off {
        fb.add_slot_offset(1, ho);
    }
    let text_item = fb.end_table();

    fb.start_table(2);
    fb.add_slot_u8(0, 1, 0); // union type 1 = TextItem
    fb.add_slot_offset(1, text_item);
    let clip_item = fb.end_table();

    fb.start_vector(4, 1, 4);
    fb.push_offset(clip_item);
    let vec_off = fb.end_vector(1);

    fb.start_table(1);
    fb.add_slot_offset(0, vec_off);
    let inner = fb.end_table();
    wrap_union_command(4, fb, inner)
}

/// Command type 5: LaunchNotification `{ key: string, action_index: i32 }` (`kat.java:195-239`).
/// Passing `action_index = -1` (default) launches `notification.contentIntent` (the notification body).
pub fn build_launch_notification_cmd(notification_key: &str, action_index: i32) -> Vec<u8> {
    let mut fb = FbBuilder::new();
    let key = fb.create_string(notification_key);
    fb.start_table(2);
    fb.add_slot_offset(0, key);
    fb.add_slot_i32(1, action_index, -1);
    let inner = fb.end_table();
    wrap_union_command(5, fb, inner)
}

/// Command type 6: Back `{}` (`kat.java:171-180`).
pub fn build_back_cmd() -> Vec<u8> {
    let mut fb = FbBuilder::new();
    fb.start_table(0);
    let inner = fb.end_table();
    wrap_union_command(6, fb, inner)
}

#[derive(Debug, Clone)]
pub struct TouchPointer {
    pub stream_id: i32,
    pub pointer_id: i32,
    pub tool_type: i32, // 1 = FINGER, 3 = MOUSE
    pub button_state: i32,
    pub x: f32,
    pub y: f32,
    pub pressure: f32,
    pub down_x: f32,
    pub down_y: f32,
}

#[derive(Debug, Clone)]
pub struct TouchTombstone {
    pub stream_id: i32,
    pub pointer_id: i32,
    pub x: f32,
    pub y: f32,
}

/// Build an AppCast UDP Touch/Scroll Input FlatBuffer frame matching `kiw.java:84-217` & `kbb.java`.
///
/// Verified root table layout (`kbb.java` / `kiw.java`):
/// - slot 0 (vtable 4): `version: u8 = 1`
/// - slot 1 (vtable 6): `seq: i64` (strictly increasing per session)
/// - slot 2 (vtable 8): `scroll_x: f32` (MUST be `0.0` for normal touch events!)
/// - slot 3 (vtable 10): `scroll_y: f32` (MUST be `0.0` for normal touch events!)
/// - slot 4 (vtable 12): `last_click_id: i64` (`0` when unused)
/// - slot 5 (vtable 14): `pointers: vector<PointerStruct(36B)>`
/// - slot 6 (vtable 16): `tombstones: vector<TombstoneStruct(16B)>`
/// - slot 7 (vtable 18): `clicks: vector<ClickStruct(24B)>`
/// - slot 8 (vtable 20): `scroll_pos_x: f32` (optional, default `-1.0`)
/// - slot 9 (vtable 22): `scroll_pos_y: f32` (optional, default `-1.0`)
pub fn build_touch_frame(
    seq: i64,
    scroll_x: f32,
    scroll_y: f32,
    last_click_id: i64,
    pointers: &[TouchPointer],
    tombstones: &[TouchTombstone],
    scroll_pos: Option<(f32, f32)>,
) -> Vec<u8> {
    let mut fb = FbBuilder::new();

    // Vector of 36-byte pointer structs (field 5)
    // Layout in memory (`kiw.java:128-138`, `uis.java`):
    //   [0..4] stream_id: i32
    //   [4..8] pointer_id: i32
    //   [8..12] tool_type: i32
    //   [12..16] button_state: i32
    //   [16..20] x: f32
    //   [20..24] y: f32
    //   [24..28] pressure: f32
    //   [28..32] down_x: f32
    //   [32..36] down_y: f32
    fb.start_vector(36, pointers.len(), 4);
    for p in pointers.iter().rev() {
        fb.prep(4, 36);
        fb.push_f32(p.down_y);
        fb.push_f32(p.down_x);
        fb.push_f32(p.pressure);
        fb.push_f32(p.y);
        fb.push_f32(p.x);
        fb.push_i32(p.button_state);
        fb.push_i32(p.tool_type);
        fb.push_i32(p.pointer_id);
        fb.push_i32(p.stream_id);
    }
    let pointers_vec = fb.end_vector(pointers.len());

    // Vector of 16-byte tombstone structs (field 6)
    // Layout (`kiw.java:165-170`): [0..4] stream_id, [4..8] pointer_id, [8..12] x, [12..16] y
    fb.start_vector(16, tombstones.len(), 4);
    for t in tombstones.iter().rev() {
        fb.prep(4, 16);
        fb.push_f32(t.y);
        fb.push_f32(t.x);
        fb.push_i32(t.pointer_id);
        fb.push_i32(t.stream_id);
    }
    let tombstones_vec = fb.end_vector(tombstones.len());

    // Empty vector of 24-byte click structs (field 7)
    fb.start_vector(24, 0, 8);
    let clicks_vec = fb.end_vector(0);

    // 10-field root table (`kiw.java:202-215`)
    fb.start_table(10);
    fb.add_slot_u8(0, 1, 0); // version = 1
    fb.add_slot_i64(1, seq, 0);
    fb.add_slot_f32(2, scroll_x, 0.0);
    fb.add_slot_f32(3, scroll_y, 0.0);
    fb.add_slot_i64(4, last_click_id, 0);
    fb.add_slot_offset(5, pointers_vec);
    fb.add_slot_offset(6, tombstones_vec);
    fb.add_slot_offset(7, clicks_vec);
    if let Some((sx, sy)) = scroll_pos {
        if sx >= 0.0 && sy >= 0.0 {
            fb.add_slot_f32(8, sx, -1.0);
            fb.add_slot_f32(9, sy, -1.0);
        }
    }
    let root = fb.end_table();
    fb.finish(root)
}

// ---------------------------------------------------------------------------
// FlatBuffers Reader for Phone -> Mac Remote Control Events (`kku.java`)
// ---------------------------------------------------------------------------

fn fb_read_u16(buf: &[u8], pos: usize) -> Option<u16> {
    Some(u16::from_le_bytes(buf.get(pos..pos + 2)?.try_into().ok()?))
}

fn fb_read_u32(buf: &[u8], pos: usize) -> Option<u32> {
    Some(u32::from_le_bytes(buf.get(pos..pos + 4)?.try_into().ok()?))
}

fn fb_read_i32(buf: &[u8], pos: usize) -> Option<i32> {
    Some(i32::from_le_bytes(buf.get(pos..pos + 4)?.try_into().ok()?))
}

fn fb_field_pos(buf: &[u8], table: usize, vtable_offset: usize) -> Option<usize> {
    let soff = fb_read_i32(buf, table)?;
    let vtable = (table as i64 - soff as i64) as usize;
    let vlen = fb_read_u16(buf, vtable)? as usize;
    if vtable_offset >= vlen {
        return None;
    }
    let rel = fb_read_u16(buf, vtable + vtable_offset)? as usize;
    if rel == 0 {
        return None;
    }
    Some(table + rel)
}

fn fb_read_table(buf: &[u8], pos: usize) -> Option<usize> {
    let off = fb_read_u32(buf, pos)? as usize;
    Some(pos + off)
}

fn fb_read_string(buf: &[u8], pos: usize) -> Option<String> {
    let str_pos = pos + fb_read_u32(buf, pos)? as usize;
    let len = fb_read_u32(buf, str_pos)? as usize;
    let bytes = buf.get(str_pos + 4..str_pos + 4 + len)?;
    String::from_utf8(bytes.to_vec()).ok()
}

/// Parse Phone -> Mac FlatBuffer event (`kku.java`):
/// - `1`: ActivityChanged `{ package, class, is_root }`
/// - `2`: ClipboardChanged `{ items }`
/// - `3`: SessionEnded
pub fn parse_remote_control_event(buf: &[u8]) -> Option<RemoteControlEvent> {
    let root = fb_read_u32(buf, 0)? as usize;
    let ev_type = fb_field_pos(buf, root, 4)
        .and_then(|p| buf.get(p).copied())
        .unwrap_or(0);
    match ev_type {
        1 => {
            let sub = fb_read_table(buf, fb_field_pos(buf, root, 6)?)?;
            let package_name = fb_field_pos(buf, sub, 4)
                .and_then(|p| fb_read_string(buf, p))
                .unwrap_or_default();
            let class_name = fb_field_pos(buf, sub, 6)
                .and_then(|p| fb_read_string(buf, p))
                .unwrap_or_default();
            let is_root = fb_field_pos(buf, sub, 8)
                .and_then(|p| buf.get(p).copied())
                .unwrap_or(0)
                != 0;
            Some(RemoteControlEvent::ActivityChanged {
                package_name,
                class_name,
                is_root,
            })
        }
        2 => {
            let sub = fb_read_table(buf, fb_field_pos(buf, root, 6)?)?;
            let mut items = Vec::new();
            if let Some(vp) = fb_field_pos(buf, sub, 4) {
                let vec_start = vp + fb_read_u32(buf, vp)? as usize;
                let count = fb_read_u32(buf, vec_start)? as usize;
                for i in 0..count {
                    let elem_pos = vec_start + 4 + i * 4;
                    if let Some(item_tbl) = fb_read_table(buf, elem_pos) {
                        let itype = fb_field_pos(buf, item_tbl, 4)
                            .and_then(|p| buf.get(p).copied())
                            .unwrap_or(0);
                        if itype == 1 {
                            if let Some(text_tbl) =
                                fb_field_pos(buf, item_tbl, 6).and_then(|p| fb_read_table(buf, p))
                            {
                                if let Some(s) = fb_field_pos(buf, text_tbl, 4)
                                    .and_then(|p| fb_read_string(buf, p))
                                {
                                    items.push(s);
                                }
                            }
                        }
                    }
                }
            }
            Some(RemoteControlEvent::ClipboardChanged { items })
        }
        3 => Some(RemoteControlEvent::SessionEnded),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Local Video Stream Bridge (Daemon -> Relay.app VideoToolbox window)
// ---------------------------------------------------------------------------

/// Detect the local IPv4 address used to reach the peer on the LAN.
pub fn local_lan_ipv4(peer_hint: Option<SocketAddr>) -> IpAddr {
    if let Ok(sock) = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) {
        let target = peer_hint.unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 80));
        if sock.connect(target).is_ok() {
            if let Ok(local) = sock.local_addr() {
                if !local.ip().is_loopback() && !local.ip().is_unspecified() {
                    return local.ip();
                }
            }
        }
    }
    IpAddr::V4(Ipv4Addr::LOCALHOST)
}

/// Spawn a loopback TCP video stream server that pushes framed Annex-B H.264/HEVC frames
/// to `Relay.app`:
/// `[codec_flags: u8][width: u16 BE][height: u16 BE][csd_len: u32 BE][payload_len: u32 BE][csd][payload]`
/// where `codec_flags`: bit 0 = is_keyframe, bit 1 = is_hevc (0=H.264, 1=HEVC),
/// bit 2 = is_audio (48 kHz stereo raw Opus frame in `payload`).
pub async fn spawn_local_video_bridge(
    is_hevc: bool,
    mut video_rx: mpsc::Receiver<crate::openscreen::AppCastVideoFrame>,
    mut audio_rx: mpsc::Receiver<crate::openscreen::AppCastAudioFrame>,
) -> Result<(u16, tokio::task::JoinHandle<()>), String> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .map_err(|e| format!("bind local video bridge: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("local video bridge addr: {e}"))?
        .port();

    let handle = tokio::spawn(async move {
        let mut client: Option<TcpStream> = None;
        let mut last_keyframe: Option<crate::openscreen::AppCastVideoFrame> = None;

        async fn write_frame(
            s: &mut TcpStream,
            is_hevc: bool,
            f: &crate::openscreen::AppCastVideoFrame,
        ) -> bool {
            let mut flags = if f.is_keyframe { 1u8 } else { 0u8 };
            if is_hevc {
                flags |= 2;
            }
            let mut hdr = [0u8; 13];
            hdr[0] = flags;
            hdr[1..3].copy_from_slice(&(f.width as u16).to_be_bytes());
            hdr[3..5].copy_from_slice(&(f.height as u16).to_be_bytes());
            hdr[5..9].copy_from_slice(&(f.csd.len() as u32).to_be_bytes());
            hdr[9..13].copy_from_slice(&(f.payload.len() as u32).to_be_bytes());
            if s.write_all(&hdr).await.is_err() {
                return false;
            }
            if !f.csd.is_empty() && s.write_all(&f.csd).await.is_err() {
                return false;
            }
            if !f.payload.is_empty() && s.write_all(&f.payload).await.is_err() {
                return false;
            }
            s.flush().await.is_ok()
        }

        async fn write_audio_frame(
            s: &mut TcpStream,
            a: &crate::openscreen::AppCastAudioFrame,
        ) -> bool {
            let mut hdr = [0u8; 13];
            hdr[0] = 4u8; // bit 2 = Opus 48kHz stereo audio frame
            hdr[9..13].copy_from_slice(&(a.opus_payload.len() as u32).to_be_bytes());
            if s.write_all(&hdr).await.is_err() {
                return false;
            }
            if !a.opus_payload.is_empty() && s.write_all(&a.opus_payload).await.is_err() {
                return false;
            }
            s.flush().await.is_ok()
        }

        let mut audio_open = true;
        loop {
            tokio::select! {
                acc = listener.accept() => {
                    if let Ok((mut s, _)) = acc {
                        let _ = s.set_nodelay(true);
                        if let Some(ref kf) = last_keyframe {
                            let _ = write_frame(&mut s, is_hevc, kf).await;
                        }
                        client = Some(s);
                    }
                }
                maybe_frame = video_rx.recv() => {
                    let Some(frame) = maybe_frame else { break };
                    if frame.is_keyframe {
                        last_keyframe = Some(frame.clone());
                    }
                    if let Some(ref mut s) = client {
                        if !write_frame(s, is_hevc, &frame).await {
                            client = None;
                        }
                    }
                }
                maybe_audio = audio_rx.recv(), if audio_open => {
                    match maybe_audio {
                        Some(audio) => {
                            if let Some(ref mut s) = client {
                                if !write_audio_frame(s, &audio).await {
                                    client = None;
                                }
                            }
                        }
                        None => {
                            audio_open = false;
                        }
                    }
                }
            }
        }
    });

    Ok((port, handle))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flatbuffers_launch_resize_key_clipboard_and_touch_roundtrip() {
        // LaunchApp
        let launch = build_launch_app_cmd("com.android.chrome");
        let root = fb_read_u32(&launch, 0).unwrap() as usize;
        assert_eq!(launch[fb_field_pos(&launch, root, 4).unwrap()], 1);
        let sub = fb_read_table(&launch, fb_field_pos(&launch, root, 6).unwrap()).unwrap();
        let pkg = fb_read_string(&launch, fb_field_pos(&launch, sub, 4).unwrap()).unwrap();
        assert_eq!(pkg, "com.android.chrome");

        // LaunchNotification (body click: action_index = -1 default omitted)
        let ln = build_launch_notification_cmd("0|com.whatsapp|42|null|10234", -1);
        let root = fb_read_u32(&ln, 0).unwrap() as usize;
        assert_eq!(ln[fb_field_pos(&ln, root, 4).unwrap()], 5);
        let sub = fb_read_table(&ln, fb_field_pos(&ln, root, 6).unwrap()).unwrap();
        let key = fb_read_string(&ln, fb_field_pos(&ln, sub, 4).unwrap()).unwrap();
        assert_eq!(key, "0|com.whatsapp|42|null|10234");
        assert!(fb_field_pos(&ln, sub, 6).is_none());

        // LaunchNotification (explicit action_index = 1)
        let ln_act = build_launch_notification_cmd("0|com.whatsapp|42|null|10234", 1);
        let root = fb_read_u32(&ln_act, 0).unwrap() as usize;
        let sub = fb_read_table(&ln_act, fb_field_pos(&ln_act, root, 6).unwrap()).unwrap();
        assert_eq!(fb_read_i32(&ln_act, fb_field_pos(&ln_act, sub, 6).unwrap()).unwrap(), 1);

        // ResizeDisplay: slot 0 = height, slot 1 = width, slot 2 = dpi (`kat.java:94-99`)
        let resize = build_resize_display_cmd(540, 960, 240);
        let root = fb_read_u32(&resize, 0).unwrap() as usize;
        assert_eq!(resize[fb_field_pos(&resize, root, 4).unwrap()], 2);
        let sub = fb_read_table(&resize, fb_field_pos(&resize, root, 6).unwrap()).unwrap();
        assert_eq!(fb_read_i32(&resize, fb_field_pos(&resize, sub, 4).unwrap()).unwrap(), 960);
        assert_eq!(fb_read_i32(&resize, fb_field_pos(&resize, sub, 6).unwrap()).unwrap(), 540);
        assert_eq!(fb_read_i32(&resize, fb_field_pos(&resize, sub, 8).unwrap()).unwrap(), 240);

        // KeyEvent
        let key = build_key_event_cmd(66, 1); // ENTER UP
        let root = fb_read_u32(&key, 0).unwrap() as usize;
        assert_eq!(key[fb_field_pos(&key, root, 4).unwrap()], 3);
        let sub = fb_read_table(&key, fb_field_pos(&key, root, 6).unwrap()).unwrap();
        assert_eq!(fb_read_i32(&key, fb_field_pos(&key, sub, 4).unwrap()).unwrap(), 66);
        assert_eq!(fb_read_i32(&key, fb_field_pos(&key, sub, 6).unwrap()).unwrap(), 1);

        // Clipboard (same schema for Phone -> Mac event type=2 and Mac -> Phone command type=4!)
        let mut clip = build_clipboard_cmd("hello from mac", None);
        // Flip union tag from 4 to 2 to verify our parser reads the exact same nested structure
        let root = fb_read_u32(&clip, 0).unwrap() as usize;
        let tpos = fb_field_pos(&clip, root, 4).unwrap();
        assert_eq!(clip[tpos], 4);
        clip[tpos] = 2;
        match parse_remote_control_event(&clip) {
            Some(RemoteControlEvent::ClipboardChanged { items }) => {
                assert_eq!(items, vec!["hello from mac".to_string()]);
            }
            other => panic!("unexpected parsed event: {other:?}"),
        }

        // Touch frame (scroll_x=0, scroll_y=0 -> vtable slots 2 & 3 omitted so kbb does NOT treat as scroll)
        let touch = build_touch_frame(
            7,
            0.0,
            0.0,
            0,
            &[TouchPointer {
                stream_id: 1,
                pointer_id: 0,
                tool_type: 1,
                button_state: 1,
                x: 200.0,
                y: 300.0,
                pressure: 1.0,
                down_x: 200.0,
                down_y: 300.0,
            }],
            &[],
            None,
        );
        let root = fb_read_u32(&touch, 0).unwrap() as usize;
        assert_eq!(touch[fb_field_pos(&touch, root, 4).unwrap()], 1);
        assert!(fb_field_pos(&touch, root, 8).is_none()); // scroll_x == 0
        assert!(fb_field_pos(&touch, root, 10).is_none()); // scroll_y == 0

        // Empty ActivityChanged (`onDisplayEmpty` -> kay.java sends inner table with no strings)
        let mut fb = FbBuilder::new();
        fb.start_table(3);
        let inner = fb.end_table();
        let empty_act = wrap_union_command(1, fb, inner);
        match parse_remote_control_event(&empty_act) {
            Some(RemoteControlEvent::ActivityChanged {
                package_name,
                class_name,
                ..
            }) => {
                assert!(package_name.is_empty());
                assert!(class_name.is_empty());
            }
            other => panic!("unexpected empty activity event: {other:?}"),
        }
    }
}
