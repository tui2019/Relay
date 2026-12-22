use crate::protocol::log_msg;
use prost::Message;
use relay_core::hotspot::{
    build_availability_request, build_connect_tethering_request,
    build_disconnect_tethering_request, connect_response_code_name, decode_tether_envelope,
    DecodedTetherMessage, DeviceStatus, InstantHotspotStatusCode, NEARBY_WIFI_STATUS_AVAILABLE,
};
use relay_core::nearby_connections::{
    build_authentication_message, build_authentication_result, build_bytes_payload_frames,
    build_connection_response, build_keep_alive, build_presence_connection_request, OfflineFrame,
    SERVICE_ID_SHARED_CONNECTIVITY,
};
use relay_core::presence::{
    build_one_way_presence_auth_message, decrypt_presence_advertisement, DerivedPresenceKey,
};
use relay_core::ukey2::{D2DConnectionContext, Ukey2Initiator};
use relay_core::weave::{
    build_ble_v2_ack, build_ble_v2_data, build_ble_v2_introduction, service_id_hash,
    SocketControlFrame, WeaveFramer, WeaveRxEvent,
};
use std::collections::{HashMap, VecDeque};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

// ---------------------------------------------------------------------------
// Low-level framed TCP & BLE Weave helpers
// ---------------------------------------------------------------------------

pub(crate) async fn write_framed_half(stream: &mut OwnedWriteHalf, payload: &[u8]) -> Result<(), String> {
    let len = (payload.len() as u32).to_be_bytes();
    stream
        .write_all(&len)
        .await
        .map_err(|e| format!("TCP write len: {e}"))?;
    stream
        .write_all(payload)
        .await
        .map_err(|e| format!("TCP write body: {e}"))?;
    stream.flush().await.map_err(|e| format!("TCP flush: {e}"))
}

pub(crate) async fn read_framed_half(stream: &mut OwnedReadHalf) -> Result<Vec<u8>, String> {
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| format!("TCP read len: {e}"))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > 8 * 1024 * 1024 {
        return Err(format!("TCP frame too large: {len}"));
    }
    let mut buf = vec![0u8; len];
    stream
        .read_exact(&mut buf)
        .await
        .map_err(|e| format!("TCP read body: {e}"))?;
    Ok(buf)
}

pub(crate) async fn write_framed(stream: &mut TcpStream, payload: &[u8]) -> Result<(), String> {
    let len = (payload.len() as u32).to_be_bytes();
    stream
        .write_all(&len)
        .await
        .map_err(|e| format!("TCP write len: {e}"))?;
    stream
        .write_all(payload)
        .await
        .map_err(|e| format!("TCP write body: {e}"))?;
    stream.flush().await.map_err(|e| format!("TCP flush: {e}"))
}

pub(crate) async fn read_framed(stream: &mut TcpStream) -> Result<Vec<u8>, String> {
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| format!("TCP read len: {e}"))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > 8 * 1024 * 1024 {
        return Err(format!("TCP frame too large: {len}"));
    }
    let mut buf = vec![0u8; len];
    stream
        .read_exact(&mut buf)
        .await
        .map_err(|e| format!("TCP read body: {e}"))?;
    Ok(buf)
}

pub(crate) struct BleWeaveConn {
    pub(crate) child: Child,
    pub(crate) stdin: ChildStdin,
    pub(crate) lines: tokio::io::Lines<BufReader<ChildStdout>>,
    pub(crate) framer: WeaveFramer,
    pub(crate) pending_rx: VecDeque<Vec<u8>>,
    pub(crate) rx_ble_buf: Vec<u8>,
    pub(crate) shash: [u8; 3],
    pub(crate) d2d: D2DConnectionContext,
    pub(crate) ep_id: String,
}

impl BleWeaveConn {
    async fn next_mac_event(
        lines: &mut tokio::io::Lines<BufReader<ChildStdout>>,
    ) -> Result<serde_json::Value, String> {
        match tokio::time::timeout(Duration::from_secs(22), lines.next_line()).await {
            Ok(Ok(Some(line))) => {
                serde_json::from_str(&line).map_err(|e| format!("bad mac JSON: {e}"))
            }
            Ok(Ok(None)) => Err("RelayBridge closed stdout".into()),
            Ok(Err(e)) => Err(format!("RelayBridge read error: {e}")),
            Err(_) => Err("BLE Weave timeout".into()),
        }
    }

    async fn send_gatt_packet(
        stdin: &mut ChildStdin,
        lines: &mut tokio::io::Lines<BufReader<ChildStdout>>,
        framer: &mut WeaveFramer,
        pending_rx: &mut VecDeque<Vec<u8>>,
        got_confirm: &mut bool,
        pkt: &[u8],
    ) -> Result<(), String> {
        let cmd = format!("write {}\n", hex::encode(pkt));
        stdin
            .write_all(cmd.as_bytes())
            .await
            .map_err(|e| format!("weave_tx write: {e}"))?;
        stdin.flush().await.map_err(|e| e.to_string())?;
        loop {
            let ev = Self::next_mac_event(lines).await?;
            match ev.get("event").and_then(|v| v.as_str()) {
                Some("weave_tx_ack") => {
                    let err = ev.get("error").and_then(|e| e.as_str()).unwrap_or("");
                    if !err.is_empty() {
                        return Err(format!("GATT write error: {err}"));
                    }
                    return Ok(());
                }
                Some("weave_tx_error") => return Err(format!("weave_tx_error: {ev}")),
                Some("weave_rx") => {
                    let hx = ev.get("value_hex").and_then(|v| v.as_str()).unwrap_or("");
                    if let Ok(raw) = hex::decode(hx) {
                        match framer.feed_rx(&raw) {
                            Ok(WeaveRxEvent::DataMessage(msg)) => pending_rx.push_back(msg),
                            Ok(WeaveRxEvent::ConnectionConfirm { .. }) => *got_confirm = true,
                            _ => {}
                        }
                    }
                }
                Some("ble_disconnected") => return Err("BLE disconnected during TX".into()),
                _ => {}
            }
        }
    }

    pub(crate) async fn send_weave_msg(&mut self, payload: &[u8]) -> Result<(), String> {
        let mut dummy_confirm = true;
        for pkt in self.framer.packetize_data(payload) {
            Self::send_gatt_packet(
                &mut self.stdin,
                &mut self.lines,
                &mut self.framer,
                &mut self.pending_rx,
                &mut dummy_confirm,
                &pkt,
            )
            .await?;
        }
        Ok(())
    }

    pub(crate) async fn recv_ble_frame(&mut self) -> Result<Vec<u8>, String> {
        loop {
            if self.rx_ble_buf.len() >= 4 {
                let len = u32::from_be_bytes([
                    self.rx_ble_buf[0],
                    self.rx_ble_buf[1],
                    self.rx_ble_buf[2],
                    self.rx_ble_buf[3],
                ]) as usize;
                if self.rx_ble_buf.len() >= 4 + len {
                    let frame = self.rx_ble_buf[4..4 + len].to_vec();
                    self.rx_ble_buf.drain(..4 + len);
                    return Ok(frame);
                }
            }
            let raw_weave = if let Some(m) = self.pending_rx.pop_front() {
                m
            } else {
                loop {
                    let ev = Self::next_mac_event(&mut self.lines).await?;
                    match ev.get("event").and_then(|e| e.as_str()) {
                        Some("weave_rx") => {
                            let hx = ev.get("value_hex").and_then(|v| v.as_str()).unwrap_or("");
                            let raw = hex::decode(hx).map_err(|e| e.to_string())?;
                            match self.framer.feed_rx(&raw).map_err(|e| e.to_string())? {
                                WeaveRxEvent::DataMessage(msg) => break msg,
                                WeaveRxEvent::Incomplete
                                | WeaveRxEvent::ConnectionConfirm { .. } => continue,
                            }
                        }
                        Some("ble_disconnected") => return Err("BLE disconnected".into()),
                        _ => continue,
                    }
                }
            };
            if raw_weave.len() < 3 {
                continue;
            }
            if &raw_weave[..3] == b"\x00\x00\x00" {
                if let Ok(ctrl) = SocketControlFrame::decode(&raw_weave[3..]) {
                    if ctrl.r#type == Some(2) {
                        return Err(format!(
                            "Peer disconnected BLE service {}",
                            hex::encode(self.shash)
                        ));
                    }
                }
                continue;
            }
            if raw_weave[..3] == self.shash {
                let chunk = &raw_weave[3..];
                self.rx_ble_buf.extend_from_slice(chunk);
                let ack = build_ble_v2_ack(self.shash, chunk.len() as i32);
                let _ = self.send_weave_msg(&ack).await;
            }
        }
    }

    pub(crate) async fn connect(
        mac_bridge: &str,
        peripheral_id: &str,
        service_id: &str,
        device_id: &str,
        device_name: &str,
        peer_key_seed: [u8; 32],
    ) -> Result<Self, String> {
        tokio::time::timeout(
            Duration::from_secs(15),
            Self::connect_inner(
                mac_bridge,
                peripheral_id,
                service_id,
                device_id,
                device_name,
                peer_key_seed,
            ),
        )
        .await
        .map_err(|_| "BLE Weave connect timeout (15s)".to_string())?
    }

    async fn connect_inner(
        mac_bridge: &str,
        peripheral_id: &str,
        service_id: &str,
        device_id: &str,
        device_name: &str,
        peer_key_seed: [u8; 32],
    ) -> Result<Self, String> {
        let mut child = Command::new(mac_bridge)
            .arg("weave")
            .arg(peripheral_id)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| format!("Failed to spawn RelayBridge weave: {e}"))?;

        let mut stdin = child.stdin.take().ok_or("no stdin")?;
        let stdout = child.stdout.take().ok_or("no stdout")?;
        let mut lines = BufReader::new(stdout).lines();
        let mut framer = WeaveFramer::new(20);
        let mut pending_rx = VecDeque::new();
        let rx_ble_buf = Vec::new();
        let shash = service_id_hash(service_id);

        let max_write_len: u16;
        loop {
            let ev = Self::next_mac_event(&mut lines).await?;
            match ev.get("event").and_then(|e| e.as_str()) {
                Some("weave_ready") => {
                    max_write_len = ev
                        .get("max_write_len")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(512)
                        .min(512) as u16;
                    break;
                }
                Some("ble_connect_failed")
                | Some("ble_disconnected")
                | Some("weave_subscribe_error") => {
                    let _ = child.kill().await;
                    return Err(format!("BLE connect failed: {ev}"));
                }
                Some("bluetooth_state") => {
                    let st = ev.get("state").and_then(|s| s.as_i64()).unwrap_or(-1);
                    if st == 3 || st == 4 {
                        let _ = child.kill().await;
                        return Err(format!("Bluetooth unavailable (state={st})"));
                    }
                }
                _ => {}
            }
        }

        let mut got_confirm = false;
        let conn_req = framer.build_connection_request(max_write_len);
        Self::send_gatt_packet(
            &mut stdin,
            &mut lines,
            &mut framer,
            &mut pending_rx,
            &mut got_confirm,
            &conn_req,
        )
        .await?;

        while !got_confirm {
            let ev = Self::next_mac_event(&mut lines).await?;
            match ev.get("event").and_then(|e| e.as_str()) {
                Some("weave_rx") => {
                    let hx = ev.get("value_hex").and_then(|v| v.as_str()).unwrap_or("");
                    let raw = hex::decode(hx).map_err(|e| e.to_string())?;
                    if let WeaveRxEvent::ConnectionConfirm { .. } =
                        framer.feed_rx(&raw).map_err(|e| e.to_string())?
                    {
                        got_confirm = true;
                    }
                }
                Some("ble_disconnected") | Some("ble_connect_failed") => {
                    let _ = child.kill().await;
                    return Err("BLE disconnected before Weave confirm".into());
                }
                _ => {}
            }
        }

        // BLE v2 introduction
        let intro = build_ble_v2_introduction(shash);
        for pkt in framer.packetize_data(&intro) {
            Self::send_gatt_packet(
                &mut stdin,
                &mut lines,
                &mut framer,
                &mut pending_rx,
                &mut got_confirm,
                &pkt,
            )
            .await?;
        }

        // Presence CONNECTION_REQUEST (use a fresh random 4-char endpoint_id per session so
        // rapid reconnects never collide with a stale NearbyConnections endpoint slot!)
        let ep_id: String = (0..4)
            .map(|_| {
                let idx = (rand::random::<u8>() % 36) as usize;
                b"abcdefghijklmnopqrstuvwxyz0123456789"[idx] as char
            })
            .collect();
        let numeric_id: i64 = device_id.parse().unwrap_or(1_234_567_890);
        let nc_req =
            build_presence_connection_request(&ep_id, numeric_id, device_name, rand::random());
        let nc_req_ble = build_ble_v2_data(shash, &nc_req.encode_to_vec());
        for pkt in framer.packetize_data(&nc_req_ble) {
            Self::send_gatt_packet(
                &mut stdin,
                &mut lines,
                &mut framer,
                &mut pending_rx,
                &mut got_confirm,
                &pkt,
            )
            .await?;
        }

        // UKEY2 CLIENT_INIT
        let (initiator, client_init) = Ukey2Initiator::start();
        let ci_ble = build_ble_v2_data(shash, &client_init);
        for pkt in framer.packetize_data(&ci_ble) {
            Self::send_gatt_packet(
                &mut stdin,
                &mut lines,
                &mut framer,
                &mut pending_rx,
                &mut got_confirm,
                &pkt,
            )
            .await?;
        }

        // Temporary struct for clean recv_ble_frame during UKEY2/Presence auth
        let dummy_d2d = {
            // Read SERVER_INIT
            let mut conn_pre = BlePreAuth {
                stdin,
                lines,
                framer,
                pending_rx,
                rx_ble_buf,
                shash,
            };
            let server_init = conn_pre.recv_ble_frame().await?;
            let (client_finish, d2d) = initiator
                .handle_server_init(&server_init)
                .map_err(|e| format!("UKEY2 SERVER_INIT: {e}"))?;
            let cf_ble = build_ble_v2_data(shash, &client_finish);
            conn_pre.send_weave_msg(&cf_ble).await?;

            // Presence one-way authentication (plaintext before encryption)
            let auth_payload = build_one_way_presence_auth_message(&d2d.auth_string, &peer_key_seed);
            let auth_ble = build_ble_v2_data(shash, &build_authentication_message(auth_payload).encode_to_vec());
            conn_pre.send_weave_msg(&auth_ble).await?;

            let peer_auth_raw = conn_pre.recv_ble_frame().await?;
            let peer_auth = OfflineFrame::decode(peer_auth_raw.as_slice())
                .map_err(|e| format!("decode peer auth: {e}"))?;
            if peer_auth.v1.as_ref().and_then(|v| v.r#type) != Some(8) {
                let _ = child.kill().await;
                return Err(format!("Peer rejected Presence auth: {peer_auth:?}"));
            }
            let res_ble = build_ble_v2_data(shash, &build_authentication_result(1).encode_to_vec());
            conn_pre.send_weave_msg(&res_ble).await?;
            let peer_res_raw = conn_pre.recv_ble_frame().await?;
            let peer_res = OfflineFrame::decode(peer_res_raw.as_slice())
                .map_err(|e| format!("decode peer auth result: {e}"))?;
            let st = peer_res
                .v1
                .as_ref()
                .and_then(|v| v.authentication_result.as_ref())
                .and_then(|r| r.result)
                .unwrap_or(-1);
            if st != 1 && st != 0 {
                let _ = child.kill().await;
                return Err(format!("Peer Presence auth status={st}"));
            }

            // Plaintext CONNECTION_RESPONSE(ACCEPT)
            let acc_ble = build_ble_v2_data(shash, &build_connection_response(true).encode_to_vec());
            conn_pre.send_weave_msg(&acc_ble).await?;
            loop {
                let pr = conn_pre.recv_ble_frame().await?;
                let pf = OfflineFrame::decode(pr.as_slice()).map_err(|e| e.to_string())?;
                match pf.v1.as_ref().and_then(|v| v.r#type) {
                    Some(2) => break,
                    Some(5) => {
                        let ka = pf.v1.as_ref().and_then(|v| v.keep_alive.as_ref());
                        if !ka.and_then(|k| k.ack).unwrap_or(false) {
                            let ack = build_keep_alive(true, ka.and_then(|k| k.seq_num));
                            conn_pre
                                .send_weave_msg(&build_ble_v2_data(shash, &ack.encode_to_vec()))
                                .await?;
                        }
                    }
                    Some(6) => {
                        let _ = child.kill().await;
                        return Err("Peer disconnected before CONNECTION_RESPONSE".into());
                    }
                    _ => {}
                }
            }
            (conn_pre, d2d)
        };

        let (pre, d2d) = dummy_d2d;
        Ok(Self {
            child,
            stdin: pre.stdin,
            lines: pre.lines,
            framer: pre.framer,
            pending_rx: pre.pending_rx,
            rx_ble_buf: pre.rx_ble_buf,
            shash: pre.shash,
            d2d,
            ep_id,
        })
    }

    pub(crate) async fn close(mut self) {
        // Send encrypted DISCONNECTION frame so GMS NearbyHostWrapper releases the peer cleanly!
        let disc = OfflineFrame {
            version: Some(1),
            v1: Some(relay_core::nearby_connections::V1Frame {
                r#type: Some(6),
                disconnection: Some(relay_core::nearby_connections::DisconnectionFrame {
                    request_safe_to_disconnect: Some(false),
                }),
                ..Default::default()
            }),
        };
        let disc_enc = self.d2d.encrypt_message(&disc.encode_to_vec());
        let _ = tokio::time::timeout(
            Duration::from_millis(800),
            self.send_weave_msg(&build_ble_v2_data(self.shash, &disc_enc)),
        )
        .await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let _ = self.child.kill().await;
    }
}

pub(crate) struct BlePreAuth {
    pub(crate) stdin: ChildStdin,
    pub(crate) lines: tokio::io::Lines<BufReader<ChildStdout>>,
    pub(crate) framer: WeaveFramer,
    pub(crate) pending_rx: VecDeque<Vec<u8>>,
    pub(crate) rx_ble_buf: Vec<u8>,
    pub(crate) shash: [u8; 3],
}

impl BlePreAuth {
    pub(crate) async fn send_weave_msg(&mut self, payload: &[u8]) -> Result<(), String> {
        let mut dummy_confirm = true;
        for pkt in self.framer.packetize_data(payload) {
            BleWeaveConn::send_gatt_packet(
                &mut self.stdin,
                &mut self.lines,
                &mut self.framer,
                &mut self.pending_rx,
                &mut dummy_confirm,
                &pkt,
            )
            .await?;
        }
        Ok(())
    }

    pub(crate) async fn recv_ble_frame(&mut self) -> Result<Vec<u8>, String> {
        loop {
            if self.rx_ble_buf.len() >= 4 {
                let len = u32::from_be_bytes([
                    self.rx_ble_buf[0],
                    self.rx_ble_buf[1],
                    self.rx_ble_buf[2],
                    self.rx_ble_buf[3],
                ]) as usize;
                if self.rx_ble_buf.len() >= 4 + len {
                    let frame = self.rx_ble_buf[4..4 + len].to_vec();
                    self.rx_ble_buf.drain(..4 + len);
                    return Ok(frame);
                }
            }
            let raw_weave = if let Some(m) = self.pending_rx.pop_front() {
                m
            } else {
                loop {
                    let ev = BleWeaveConn::next_mac_event(&mut self.lines).await?;
                    match ev.get("event").and_then(|e| e.as_str()) {
                        Some("weave_rx") => {
                            let hx = ev.get("value_hex").and_then(|v| v.as_str()).unwrap_or("");
                            let raw = hex::decode(hx).map_err(|e| e.to_string())?;
                            match self.framer.feed_rx(&raw).map_err(|e| e.to_string())? {
                                WeaveRxEvent::DataMessage(msg) => break msg,
                                WeaveRxEvent::Incomplete
                                | WeaveRxEvent::ConnectionConfirm { .. } => continue,
                            }
                        }
                        Some("ble_disconnected") => return Err("BLE disconnected".into()),
                        _ => continue,
                    }
                }
            };
            if raw_weave.len() < 3 {
                continue;
            }
            if &raw_weave[..3] == b"\x00\x00\x00" {
                if let Ok(ctrl) = SocketControlFrame::decode(&raw_weave[3..]) {
                    if ctrl.r#type == Some(2) {
                        return Err(format!(
                            "Peer disconnected BLE service {}",
                            hex::encode(self.shash)
                        ));
                    }
                }
                continue;
            }
            if raw_weave[..3] == self.shash {
                let chunk = &raw_weave[3..];
                self.rx_ble_buf.extend_from_slice(chunk);
                let ack = build_ble_v2_ack(self.shash, chunk.len() as i32);
                let _ = self.send_weave_msg(&ack).await;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// BLE Scan once to find Android phone
// ---------------------------------------------------------------------------

pub(crate) struct FoundPeer {
    pub(crate) peripheral_id: String,
    pub(crate) device_name: String,
    pub(crate) device_id: String,
    pub(crate) device_type: i32,
    pub(crate) key_seed: [u8; 32],
    pub(crate) rssi: i32,
    pub(crate) instant_hotspot_available: bool,
}

pub(crate) async fn scan_for_phone(
    mac_bridge: &str,
    keys: &[DerivedPresenceKey],
    timeout_secs: u64,
    preferred_device: Option<&str>,
) -> Option<FoundPeer> {
    let mut child = Command::new(mac_bridge)
        .arg("scan")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .ok()?;
    let stdout = child.stdout.take()?;
    let mut lines = BufReader::new(stdout).lines();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_secs);
    let mut found = None;
    let mut fallback_non_phone: Option<FoundPeer> = None;
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(600), lines.next_line()).await {
            Ok(Ok(Some(line))) => {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) {
                    if v.get("event").and_then(|e| e.as_str()) == Some("bluetooth_state") {
                        let st = v.get("state").and_then(|s| s.as_i64()).unwrap_or(-1);
                        if st == 3 {
                            log_msg("macOS Bluetooth permission denied (CBManagerStateUnauthorized): allow Relay in System Settings -> Privacy & Security -> Bluetooth");
                            break;
                        }
                    }
                    if v.get("cmd").and_then(|c| c.as_str()) == Some("ble_presence_adv") {
                        let pid = v
                            .get("peripheral_id")
                            .and_then(|s| s.as_str())
                            .unwrap_or("")
                            .to_string();
                        let rssi = v.get("rssi").and_then(|r| r.as_i64()).unwrap_or(-65) as i32;
                        let hx = v
                            .get("service_data_hex")
                            .and_then(|s| s.as_str())
                            .unwrap_or("");
                        if let Ok(raw) = hex::decode(hx) {
                            if let Ok(m) = decrypt_presence_advertisement(&raw, keys) {
                                if let Some(dk) = keys.iter().find(|k| k.device_id == m.device_id) {
                                    let candidate = FoundPeer {
                                        peripheral_id: pid,
                                        device_name: m.device_name,
                                        device_id: m.device_id,
                                        device_type: m.device_type,
                                        key_seed: dk.authenticity_key,
                                        rssi,
                                        instant_hotspot_available: m.instant_hotspot_available,
                                    };
                                    // If user explicitly chose a target device in Settings, only connect to that device.
                                    if let Some(target) = preferred_device {
                                        if candidate.device_name == target {
                                            found = Some(candidate);
                                            break;
                                        }
                                        continue;
                                    }
                                    // Automatic mode: Nearby Presence DeviceType 1 = PHONE, 2 = TABLET, 0 = legacy/unknown.
                                    // Always return immediately for a phone (or legacy unknown); defer tablets/other
                                    // devices as fallback until the scan window completes so a nearby phone wins.
                                    if candidate.device_type == 1 || candidate.device_type == 0 {
                                        found = Some(candidate);
                                        break;
                                    } else {
                                        if fallback_non_phone.is_none() {
                                            log_msg(format!(
                                                "BLE saw non-phone device '{}' (device_type={}); continuing scan to prefer phone",
                                                candidate.device_name, candidate.device_type
                                            ));
                                        }
                                        fallback_non_phone = Some(candidate);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            Ok(Ok(None)) | Ok(Err(_)) => break,
            Err(_) => continue,
        }
    }
    let _ = child.kill().await;
    found.or(fallback_non_phone)
}

// ---------------------------------------------------------------------------
// Instant Hotspot & Instant Wi-Fi over BLE (`nearby.sharedconnectivity`)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum TetherMode {
    Probe,
    StartHotspot,
    StopHotspot,
}

pub(crate) struct TetherResult {
    pub(crate) battery_percent: Option<i32>,
    pub(crate) cell_provider: Option<String>,
    pub(crate) is_wifi_connected: Option<bool>,
    pub(crate) hotspot_available: bool,
    pub(crate) hotspot_active: bool,
    pub(crate) hotspot_ssid: Option<String>,
    pub(crate) hotspot_password: Option<String>,
    pub(crate) wifi_share_available: bool,
    pub(crate) wifi_share_ssid: Option<String>,
    pub(crate) wifi_share_password: Option<String>,
    pub(crate) error: Option<String>,
}

pub(crate) async fn run_tether_ble(
    mac_bridge: &str,
    peripheral_id: &str,
    device_id: &str,
    device_name: &str,
    peer_key_seed: [u8; 32],
    mode: TetherMode,
) -> Result<TetherResult, String> {
    let mut conn = BleWeaveConn::connect(
        mac_bridge,
        peripheral_id,
        SERVICE_ID_SHARED_CONNECTIVITY,
        device_id,
        device_name,
        peer_key_seed,
    )
    .await?;

    let mut res = TetherResult {
        battery_percent: None,
        cell_provider: None,
        is_wifi_connected: None,
        hotspot_available: false,
        hotspot_active: false,
        hotspot_ssid: None,
        hotspot_password: None,
        wifi_share_available: false,
        wifi_share_ssid: None,
        wifi_share_password: None,
        error: None,
    };

    // Send the target magictether message directly:
    // - Probe: TetherAvailabilityRequest (type=1)
    // - StartHotspot: ConnectTetheringRequest (type=3) directly — skips type=1 roundtrip (~1.5s faster!)
    // - StopHotspot: DisconnectTetheringRequest (type=5, one-way — dhah.java removes client & calls dham.b())
    let first_req = match mode {
        TetherMode::Probe => build_availability_request(),
        TetherMode::StartHotspot => build_connect_tethering_request(),
        TetherMode::StopHotspot => build_disconnect_tethering_request(),
    };
    for f in build_bytes_payload_frames(1, &first_req) {
        let enc = conn.d2d.encrypt_message(&f.encode_to_vec());
        conn.send_weave_msg(&build_ble_v2_data(conn.shash, &enc))
            .await?;
    }

    if mode == TetherMode::StopHotspot {
        // DisconnectTetheringRequest is one-way (`dhah.java:83-98`); allow time for delivery & processing.
        tokio::time::sleep(Duration::from_millis(700)).await;
        conn.close().await;
        return Ok(res);
    }

    let mut payload_bufs: HashMap<i64, Vec<u8>> = HashMap::new();

    for _ in 0..40 {
        let enc = match conn.recv_ble_frame().await {
            Ok(b) => b,
            Err(e) => {
                if res.hotspot_ssid.is_some()
                    || (mode == TetherMode::Probe && res.battery_percent.is_some())
                {
                    break;
                }
                conn.close().await;
                return Err(e);
            }
        };
        let plain = conn
            .d2d
            .decrypt_message(&enc)
            .map_err(|e| format!("tether decrypt: {e}"))?;
        let Ok(frame) = OfflineFrame::decode(plain.as_slice()) else {
            continue;
        };
        let Some(v1) = frame.v1 else { continue };
        if v1.r#type == Some(5) {
            if let Some(ka) = v1.keep_alive {
                if !ka.ack.unwrap_or(false) {
                    let ack_enc = conn
                        .d2d
                        .encrypt_message(&build_keep_alive(true, ka.seq_num).encode_to_vec());
                    let _ = conn
                        .send_weave_msg(&build_ble_v2_data(conn.shash, &ack_enc))
                        .await;
                }
            }
            continue;
        }
        if v1.r#type == Some(6) {
            break;
        }
        if let Some(pt) = v1.payload_transfer {
            let pid = pt.payload_header.and_then(|h| h.id).unwrap_or(0);
            if let Some(ch) = pt.payload_chunk {
                let entry = payload_bufs.entry(pid).or_default();
                if let Some(body) = ch.body {
                    entry.extend_from_slice(&body);
                }
                if (ch.flags.unwrap_or(0) & 1) != 0 && !entry.is_empty() {
                    let full = std::mem::take(entry);
                    if let Ok(decoded) = decode_tether_envelope(&full) {
                        match decoded {
                            DecodedTetherMessage::AvailabilityResponse(resp) => {
                                let code = resp.response_code.unwrap_or(0);
                                res.hotspot_available = code == 1 || code == 7 || code == 9;
                                if let Some(ds_raw) = resp.device_status_raw {
                                    if let Ok(ds) = DeviceStatus::decode(ds_raw.as_slice()) {
                                        res.battery_percent = ds.battery_percentage;
                                        res.cell_provider = ds.cell_provider.clone();
                                        res.is_wifi_connected = ds.is_wifi_connected();
                                    }
                                }
                                if let Some(ihs) = resp.instant_hotspot_status {
                                    match ihs.status_code {
                                        Some(c) if c == InstantHotspotStatusCode::HotspotActive as i32 => {
                                            res.hotspot_active = true;
                                            res.hotspot_available = true;
                                            res.hotspot_ssid = ihs
                                                .ssid
                                                .map(|s| s.trim_matches('"').to_string())
                                                .filter(|s| !s.is_empty());
                                        }
                                        Some(c) if c == InstantHotspotStatusCode::HotspotAvailable as i32 => {
                                            res.hotspot_available = true;
                                        }
                                        Some(c)
                                            if c == InstantHotspotStatusCode::FeatureDisabled as i32
                                                || c == InstantHotspotStatusCode::HotspotUnavailable as i32 =>
                                        {
                                            res.hotspot_available = false;
                                        }
                                        _ => {}
                                    }
                                }
                                if let Some(ws) = resp.nearby_wifi_status {
                                    if ws.status_code == Some(NEARBY_WIFI_STATUS_AVAILABLE) {
                                        let ssid = ws
                                            .ssid
                                            .map(|s| s.trim_matches('"').to_string())
                                            .filter(|s| !s.is_empty());
                                        if ssid.is_some() {
                                            res.wifi_share_available = true;
                                            res.wifi_share_ssid = ssid;
                                            res.wifi_share_password =
                                                ws.password.map(|s| s.trim_matches('"').to_string());
                                        }
                                    }
                                }
                                break;
                            }
                            DecodedTetherMessage::ConnectResponse(resp) => {
                                if let Some(ds_raw) = resp.device_status_raw {
                                    if let Ok(ds) = DeviceStatus::decode(ds_raw.as_slice()) {
                                        res.battery_percent = ds.battery_percentage;
                                        res.cell_provider = ds.cell_provider.clone();
                                        res.is_wifi_connected = ds.is_wifi_connected();
                                    }
                                }
                                let code = resp.response_code.unwrap_or(0);
                                if code == 1 {
                                    res.hotspot_available = true;
                                    res.hotspot_active = true;
                                    res.hotspot_ssid = resp
                                        .instant_hotspot_status
                                        .as_ref()
                                        .and_then(|h| h.ssid.clone())
                                        .or(resp.legacy_ssid)
                                        .map(|s| s.trim_matches('"').to_string());
                                    res.hotspot_password = resp
                                        .instant_hotspot_status
                                        .as_ref()
                                        .and_then(|h| h.password.clone())
                                        .or(resp.legacy_password)
                                        .map(|s| s.trim_matches('"').to_string());
                                } else {
                                    res.error = Some(format!(
                                        "ConnectTethering failed: {}",
                                        connect_response_code_name(code)
                                    ));
                                }
                                break;
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
    }

    conn.close().await;
    Ok(res)
}

pub(crate) async fn detect_wifi_device() -> String {
    if let Ok(out) = Command::new("/usr/sbin/networksetup")
        .arg("-listallhardwareports")
        .output()
        .await
    {
        let s = String::from_utf8_lossy(&out.stdout);
        let mut saw_wifi = false;
        for line in s.lines() {
            if line.contains("Wi-Fi") || line.contains("AirPort") {
                saw_wifi = true;
            } else if saw_wifi && line.trim_start().starts_with("Device:") {
                if let Some(dev) = line.split(':').nth(1) {
                    let dev = dev.trim();
                    if !dev.is_empty() {
                        return dev.to_string();
                    }
                }
            }
        }
    }
    "en0".to_string()
}

pub(crate) async fn join_wifi_via_corewlan(
    mac_bridge: &str,
    ssid: &str,
    password: &str,
) -> Result<(), String> {
    let iface = detect_wifi_device().await;
    // Start trying almost immediately (500ms) once ConnectTetheringResponse arrives — the SoftAP
    // is usually already beaconing by the time the phone sends SUCCESS — with fast 1s retries.
    for attempt in 0..6 {
        tokio::time::sleep(Duration::from_millis(if attempt == 0 { 500 } else { 1000 })).await;
        let ns = Command::new("/usr/sbin/networksetup")
            .arg("-setairportnetwork")
            .arg(&iface)
            .arg(ssid)
            .arg(password)
            .output()
            .await;
        if let Ok(out) = ns {
            let combined = format!(
                "{} {}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            if out.status.success()
                && !combined.to_ascii_lowercase().contains("error")
                && !combined.contains("Could not find")
            {
                return Ok(());
            }
            log_msg(format!(
                "networksetup attempt {} for {ssid}: {}",
                attempt + 1,
                combined.trim()
            ));
        }
        if attempt >= 2 {
            if let Ok(out) = Command::new(mac_bridge)
                .arg("join-wifi")
                .arg(ssid)
                .arg(password)
                .output()
                .await
            {
                if out.status.success() {
                    return Ok(());
                }
            }
        }
    }
    Err(format!(
        "Failed to join Wi-Fi {ssid} via networksetup/CoreWLAN"
    ))
}

