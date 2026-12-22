use crate::ble::{
    read_framed, read_framed_half, run_tether_ble, scan_for_phone, write_framed, write_framed_half,
    BleWeaveConn, TetherMode,
};
use crate::keybox_sync::{default_data_dir, format_keybox_summary};
use crate::protocol::{
    emit_json, log_msg, AppCastRpc, DaemonEvent, NotifAction, PendingAppCastRpc, PendingQaRpc,
    SharedState,
};
use prost::Message;
use relay_core::appcast::{
    EstablishOpenScreenResponse, GetAppListRequest, GetAppListResponse, GetIconRequest,
    GetIconResponse, TriggerSetupFlowRequest, SETUP_FEATURE_APP_CAST,
};
use relay_core::attestation::Keybox;
use relay_core::cdm::{CdmEvent, CdmSecureChannel};
use relay_core::devicelink::{
    CanFormCompanionTransportResponse, CompanionTransportBoolMsg, CompanionTransportCapabilities,
    CompanionTransportDataChunk, DeviceLinkChunkReassembler, DeviceLinkEvent, DeviceLinkSession,
    CAN_FORM_RESULT_SUPPORTED, CAPABILITY_APP_CAST, CAPABILITY_CLIPBOARD_SYNC, CAPABILITY_DND_SYNC,
    CAPABILITY_TASK_HANDOFF, SERVICE_APP_CAST, SERVICE_COMPANION_TRANSPORT,
    SERVICE_MULTIDEVICE_SYNC_SETUP, SERVICE_NOTIFICATION_SYNC, SERVICE_QUICK_ACCESS,
};
use relay_core::dtdi::{
    build_app_channel_message, build_channel_message_typed, build_devicelink_wakeup_message,
    decode_dtdi_message, dtdi_message, unwrap_channel_payload, PACKAGE_AMBIENT_STREAMING,
};
use relay_core::nearby_connections::{
    build_bwu_client_introduction, build_bwu_event, build_bytes_payload_frames, build_keep_alive,
    OfflineFrame,
};
use relay_core::notifications::{build_dismiss, build_quick_reply, NotificationSyncEvent};
use relay_core::presence::DerivedPresenceKey;
use relay_core::quickaccess::{
    build_create_request, build_move_request, build_path_request, build_rename_request,
    build_thumbnail_request, build_write_stream_messages, DocumentMutationResponse,
    GetDocumentResponse, GetThumbnailResponse, OpenDocumentChunk, QuickAccessDocument,
    SimpleBoolResponse,
};
use relay_core::ukey2::D2DConnectionContext;
use relay_core::weave::{build_ble_v2_data, SERVICE_ID_DTDI};
use relay_core::webdav::QuickAccessRpc;
use std::collections::HashMap;
use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Mutex, RwLock};

// ---------------------------------------------------------------------------
// Persistent DTDI -> Wi-Fi LAN TCP -> DeviceLink (Notifications + QuickAccess)
// ---------------------------------------------------------------------------

pub(crate) async fn run_devicelink_session(
    mac_bridge: &str,
    peripheral_id: &str,
    device_id: &str,
    device_name: &str,
    peer_key_seed: [u8; 32],
    state: Arc<Mutex<SharedState>>,
    dl_connected: Arc<AtomicBool>,
    ble_lock: Arc<Mutex<()>>,
    derived_keys: Arc<RwLock<Vec<DerivedPresenceKey>>>,
    keybox_slot: Arc<RwLock<Option<Arc<Keybox>>>>,
    qa_rx: &mut mpsc::Receiver<QuickAccessRpc>,
    notif_rx: &mut mpsc::Receiver<NotifAction>,
    appcast_rpc_rx: &mut mpsc::Receiver<AppCastRpc>,
    cdm_clip_rx: &mut mpsc::Receiver<String>,
    cdm_dnd_rx: &mut mpsc::Receiver<bool>,
    cancel_rx: &mut mpsc::Receiver<()>,
    did_connect_tcp: &mut bool,
) -> Result<(), String> {
    let ble_guard = tokio::select! {
        _ = cancel_rx.recv() => return Ok(()),
        g = ble_lock.lock() => g,
    };
    log_msg(format!("Connecting DTDI over BLE ({peripheral_id})..."));
    let mut conn = tokio::select! {
        _ = cancel_rx.recv() => {
            drop(ble_guard);
            return Ok(());
        }
        r = BleWeaveConn::connect(
            mac_bridge,
            peripheral_id,
            SERVICE_ID_DTDI,
            device_id,
            device_name,
            peer_key_seed,
        ) => r?,
    };
    log_msg("DTDI BLE UKEY2 + PresenceAuth connected; sending wakeup...");

    let dtdi_channel_uuid = uuid::Uuid::new_v4().to_string();
    let req_id = uuid::Uuid::new_v4().to_string();
    let wakeup = build_devicelink_wakeup_message(&dtdi_channel_uuid, &req_id, false);
    let mut next_payload_id: i64 = 100;
    for f in build_bytes_payload_frames(next_payload_id, &wakeup) {
        let enc = conn.d2d.encrypt_message(&f.encode_to_vec());
        conn.send_weave_msg(&build_ble_v2_data(conn.shash, &enc))
            .await?;
    }
    log_msg("DTDI wakeup sent; waiting for Wi-Fi LAN upgrade...");

    // Wait for BLE -> Wi-Fi LAN TCP bandwidth upgrade (medium = 5) with bounded 10s deadline
    // so ble_lock is never held hostage if the phone is on a different network.
    let mut tcp: Option<TcpStream> = None;
    let bwu_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    for _ in 0..30 {
        let now = tokio::time::Instant::now();
        if now >= bwu_deadline {
            break;
        }
        let rem = bwu_deadline - now;
        let enc = tokio::select! {
            _ = cancel_rx.recv() => {
                conn.close().await;
                drop(ble_guard);
                return Ok(());
            }
            r = tokio::time::timeout(rem, conn.recv_ble_frame()) => {
                match r {
                    Ok(Ok(b)) => b,
                    Ok(Err(e)) => {
                        conn.close().await;
                        drop(ble_guard);
                        return Err(e);
                    }
                    Err(_) => break,
                }
            }
        };
        let plain = conn
            .d2d
            .decrypt_message(&enc)
            .map_err(|e| format!("dtdi ble decrypt: {e}"))?;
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
            conn.close().await;
            return Err("Peer disconnected during DTDI BWU".into());
        }
        if v1.r#type == Some(4) {
            if let Some(bwu) = v1.bandwidth_upgrade_negotiation {
                if bwu.event_type == Some(1) {
                    if let Some(info) = bwu.upgrade_path_info {
                        log_msg(format!("Received BWU UPGRADE_PATH_AVAILABLE: medium={:?}", info.medium));
                        let target_addr: Option<(std::net::IpAddr, u16)> = if info.medium == Some(5)
                        {
                            info.wifi_lan_socket.and_then(|sock| {
                                let ip = match sock.ip_address.as_deref() {
                                    Some(b) if b.len() == 4 => Some(std::net::IpAddr::V4(
                                        std::net::Ipv4Addr::new(b[0], b[1], b[2], b[3]),
                                    )),
                                    Some(b) if b.len() == 16 => {
                                        let arr: [u8; 16] = b.try_into().unwrap();
                                        Some(std::net::IpAddr::V6(std::net::Ipv6Addr::from(arr)))
                                    }
                                    _ => None,
                                };
                                let port = sock.wifi_port.unwrap_or(0) as u16;
                                ip.filter(|_| port > 0).map(|i| (i, port))
                            })
                        } else if info.medium == Some(3) {
                            // WIFI_HOTSPOT upgrade (e.g. Pixel SoftAP ap_br_wlan2 gateway:port!)
                            info.wifi_hotspot_credentials.and_then(|hc| {
                                log_msg(format!(
                                    "WIFI_HOTSPOT upgrade creds: ssid={:?} gateway={:?} port={:?}",
                                    hc.ssid, hc.gateway, hc.port
                                ));
                                let ip = hc
                                    .gateway
                                    .as_deref()
                                    .and_then(|g| g.parse::<std::net::IpAddr>().ok());
                                let port = hc.port.unwrap_or(0) as u16;
                                ip.filter(|_| port > 0).map(|i| (i, port))
                            })
                        } else {
                            None
                        };

                        if let Some((ip, port)) = target_addr {
                            let mut stream = tokio::time::timeout(
                                Duration::from_secs(6),
                                TcpStream::connect((ip, port)),
                            )
                            .await
                            .map_err(|_| format!("TCP connect {ip}:{port} timeout"))?
                            .map_err(|e| format!("TCP connect {ip}:{port}: {e}"))?;

                            // 1. Plaintext CLIENT_INTRODUCTION -> CLIENT_INTRODUCTION_ACK on TCP
                            write_framed(
                                &mut stream,
                                &build_bwu_client_introduction(&conn.ep_id).encode_to_vec(),
                            )
                            .await?;
                            let _ack = tokio::time::timeout(
                                Duration::from_secs(5),
                                read_framed(&mut stream),
                            )
                            .await
                            .map_err(|_| "CLIENT_INTRODUCTION_ACK timeout")??;

                            // 2. Encrypted LAST_WRITE + SAFE_TO_CLOSE on BLE (keeps D2D seq in lockstep)
                            let last_enc = conn
                                .d2d
                                .encrypt_message(&build_bwu_event(2).encode_to_vec());
                            conn.send_weave_msg(&build_ble_v2_data(conn.shash, &last_enc))
                                .await?;
                            let mut saw_last = false;
                            let mut saw_safe = false;
                            let mut sent_safe = false;
                            while !(saw_last && saw_safe) {
                                let benc = conn.recv_ble_frame().await?;
                                let bplain = conn
                                    .d2d
                                    .decrypt_message(&benc)
                                    .map_err(|e| format!("bwu drain decrypt: {e}"))?;
                                if let Ok(bf) = OfflineFrame::decode(bplain.as_slice()) {
                                    let ev = bf
                                        .v1
                                        .and_then(|v| v.bandwidth_upgrade_negotiation)
                                        .and_then(|b| b.event_type);
                                    if ev == Some(2) {
                                        saw_last = true;
                                        if !sent_safe {
                                            sent_safe = true;
                                            let safe_enc = conn
                                                .d2d
                                                .encrypt_message(&build_bwu_event(3).encode_to_vec());
                                            conn.send_weave_msg(&build_ble_v2_data(
                                                conn.shash, &safe_enc,
                                            ))
                                            .await?;
                                        }
                                    } else if ev == Some(3) {
                                        saw_safe = true;
                                    }
                                }
                            }
                            // 3. Plaintext DISCONNECTION on BLE & close BLE child!
                            let disc = OfflineFrame {
                                version: Some(1),
                                v1: Some(relay_core::nearby_connections::V1Frame {
                                    r#type: Some(6),
                                    disconnection: Some(
                                        relay_core::nearby_connections::DisconnectionFrame {
                                            request_safe_to_disconnect: Some(false),
                                        },
                                    ),
                                    ..Default::default()
                                }),
                            };
                            let _ = conn
                                .send_weave_msg(&build_ble_v2_data(
                                    conn.shash,
                                    &disc.encode_to_vec(),
                                ))
                                .await;
                            let _ = tokio::time::timeout(
                                Duration::from_millis(150),
                                conn.recv_ble_frame(),
                            )
                            .await;
                            tcp = Some(stream);
                            break;
                        }
                    }
                }
            }
        }
    }

    let mut d2d = conn.d2d;
    let _ = conn.child.kill().await; // BLE is now 100% free!
    drop(ble_guard);
    let tcp = tcp.ok_or("No WIFI_LAN upgrade received (phone not on same Wi-Fi LAN?)")?;
    let _ = tcp.set_nodelay(true);
    let peer_lan_addr = tcp.peer_addr().ok();
    *did_connect_tcp = true;

    // Split TCP into dedicated cancel-safe reader task + writer half!
    // (Calling `read_exact` directly inside `tokio::select!` is NOT cancel-safe and corrupts framing.)
    let (mut tcp_read, mut tcp_write) = tcp.into_split();
    let (tcp_frame_tx, mut tcp_frame_rx) = mpsc::channel::<Result<Vec<u8>, String>>(128);
    let reader_task = tokio::spawn(async move {
        loop {
            match read_framed_half(&mut tcp_read).await {
                Ok(frame) => {
                    if tcp_frame_tx.send(Ok(frame)).await.is_err() {
                        break;
                    }
                }
                Err(e) => {
                    let _ = tcp_frame_tx.send(Err(e)).await;
                    break;
                }
            }
        }
    });

    // Send DeviceLink desktop handshake over fast Wi-Fi LAN TCP
    let mut dl_session = DeviceLinkSession::new();
    let mut dl_reassembler = DeviceLinkChunkReassembler::default();
    let send_dl = |d2d: &mut D2DConnectionContext,
                   next_pid: &mut i64,
                   pkt: relay_core::devicelink::DeviceLinkPacket|
     -> Vec<Vec<u8>> {
        let wrapped = build_app_channel_message(
            PACKAGE_AMBIENT_STREAMING,
            &dtdi_channel_uuid,
            2, // SENDER_INCOMING_CHANNEL
            pkt.encode_to_vec(),
        );
        *next_pid += 1;
        build_bytes_payload_frames(*next_pid, &wrapped)
            .into_iter()
            .map(|cf| d2d.encrypt_message(&cf.encode_to_vec()))
            .collect()
    };

    for pkt in DeviceLinkSession::build_desktop_handshake(device_id, "macOS") {
        for enc in send_dl(&mut d2d, &mut next_payload_id, pkt) {
            write_framed_half(&mut tcp_write, &enc).await?;
        }
    }

    {
        let mut st = state.lock().await;
        st.devicelink_connected = true;
        st.lan_connecting = false;
        st.phone_wifi_connected = Some(true);
        st.attestation_sent = false;
        st.appcast_available = false;
        st.peer_lan_addr = peer_lan_addr;
        st.emit_status();
    }
    log_msg("DeviceLink connected over Wi-Fi LAN TCP; waiting for remote services...");

    let mut payload_bufs: HashMap<i64, Vec<u8>> = HashMap::new();
    let mut notif_req_id: Option<i64> = None;
    let mut auto_apps_req_id: Option<i64> = None;
    let mut cdm_started = false;
    let mut cdm_can_form_req_id: Option<i64> = None;
    let mut cdm_caps_req_id: Option<i64> = None;
    let mut cdm_data_req_id: Option<i64> = None;
    let mut cdm_channel: Option<CdmSecureChannel> = None;
    let mut qa_pending: HashMap<i64, PendingQaRpc> = HashMap::new();
    let mut appcast_pending: HashMap<i64, PendingAppCastRpc> = HashMap::new();
    let mut keepalive_tick = tokio::time::interval_at(
        tokio::time::Instant::now() + Duration::from_secs(5),
        Duration::from_secs(5),
    );
    let mut ka_seq: u32 = 1;
    let mut last_rx_at = tokio::time::Instant::now();
    let mut last_rx_wall = std::time::SystemTime::now();
    let ble_pid_slot = Arc::new(Mutex::new(peripheral_id.to_string()));
    let mut last_ble_battery_probe = std::time::Instant::now();
    let ble_probe_in_flight = Arc::new(AtomicBool::new(false));

    let result: Result<(), String> = loop {
        tokio::select! {
            _ = cancel_rx.recv() => {
                break Ok(());
            }
            _ = keepalive_tick.tick() => {
                // Detect silently dropped / half-open Wi-Fi LAN TCP connections quickly (~5-12s)
                // when the phone turns off Wi-Fi or leaves the LAN without sending a TCP FIN
                // (including after macOS sleep where monotonic `Instant` pauses).
                let wall_elapsed = last_rx_wall.elapsed().unwrap_or_default();
                if last_rx_at.elapsed() > Duration::from_secs(12) || wall_elapsed > Duration::from_secs(16) {
                    break Err("DeviceLink TCP keepalive timeout (peer stopped responding)".into());
                }
                // On personal WPA2/WPA3 Wi-Fi, Android keeps BLE SharedConnectivity active alongside
                // Wi-Fi LAN TCP (`TetherChimeraService.java:189-205`). Refresh battery % over idle BLE
                // every 5 minutes (skipping during AppCast streaming) and handle Android's 15-minute
                // BLE RPA rotation via a single fast fallback scan if the cached peripheral UUID fails.
                let should_probe_ble = {
                    let mut st = state.lock().await;
                    if st.battery_percent.is_some()
                        && st
                            .battery_updated_at
                            .map(|t| t.elapsed() > Duration::from_secs(660))
                            .unwrap_or(true)
                    {
                        st.battery_percent = None;
                        st.battery_updated_at = None;
                        st.cell_provider = None;
                        st.emit_status();
                    }
                    st.instant_hotspot_flag
                        && !st.appcast_active
                        && last_ble_battery_probe.elapsed() >= Duration::from_secs(300)
                };
                if should_probe_ble && !ble_probe_in_flight.swap(true, Ordering::Relaxed) {
                    last_ble_battery_probe = std::time::Instant::now();
                    let mb = mac_bridge.to_string();
                    let pid_slot = ble_pid_slot.clone();
                    let did = device_id.to_string();
                    let dname = device_name.to_string();
                    let st_bg = state.clone();
                    let ble_bg = ble_lock.clone();
                    let keys_bg = derived_keys.clone();
                    let flag_bg = ble_probe_in_flight.clone();
                    tokio::spawn(async move {
                        if let Ok(_guard) = ble_bg.try_lock() {
                            let cur_pid = pid_slot.lock().await.clone();
                            let mut probe_res = tokio::time::timeout(
                                Duration::from_secs(15),
                                run_tether_ble(&mb, &cur_pid, &did, &dname, peer_key_seed, TetherMode::Probe),
                            )
                            .await
                            .ok()
                            .and_then(|r| r.ok());

                            // If cached peripheral UUID failed (e.g. 15-min Android BLE RPA rotation),
                            // do one quick 4s BLE scan to grab the rotated UUID and retry once.
                            if probe_res.is_none() {
                                let keys = keys_bg.read().await.clone();
                                let pref = st_bg.lock().await.preferred_device.clone();
                                if let Some(fresh) = scan_for_phone(&mb, &keys, 4, pref.as_deref()).await {
                                    *pid_slot.lock().await = fresh.peripheral_id.clone();
                                    if fresh.instant_hotspot_available {
                                        probe_res = tokio::time::timeout(
                                            Duration::from_secs(15),
                                            run_tether_ble(
                                                &mb,
                                                &fresh.peripheral_id,
                                                &did,
                                                &dname,
                                                fresh.key_seed,
                                                TetherMode::Probe,
                                            ),
                                        )
                                        .await
                                        .ok()
                                        .and_then(|r| r.ok());
                                    } else {
                                        // Phone moved to enterprise/non-shareable Wi-Fi -> stop polling
                                        let mut st = st_bg.lock().await;
                                        st.instant_hotspot_flag = false;
                                        if st.battery_percent.is_some() {
                                            st.battery_percent = None;
                                            st.battery_updated_at = None;
                                            st.cell_provider = None;
                                            st.emit_status();
                                        }
                                    }
                                }
                            }

                            if let Some(tr) = probe_res {
                                let mut st = st_bg.lock().await;
                                if tr.battery_percent.is_some() {
                                    st.battery_percent = tr.battery_percent;
                                    st.battery_updated_at = Some(std::time::Instant::now());
                                }
                                if tr.cell_provider.is_some() {
                                    st.cell_provider = tr.cell_provider;
                                }
                                st.emit_status();
                            }
                        }
                        flag_bg.store(false, Ordering::Relaxed);
                    });
                }
                ka_seq = ka_seq.wrapping_add(1);
                let ka_enc = d2d.encrypt_message(&build_keep_alive(false, Some(ka_seq)).encode_to_vec());
                match tokio::time::timeout(Duration::from_secs(4), write_framed_half(&mut tcp_write, &ka_enc)).await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => break Err(format!("TCP keepalive failed: {e}")),
                    Err(_) => break Err("TCP keepalive write timed out".into()),
                }
            }
            Some(qa_cmd) = qa_rx.recv() => {
                match qa_cmd {
                    QuickAccessRpc::GetDocument { path, reply } => {
                        let (rid, pkt) = dl_session.build_unary_request(
                            SERVICE_QUICK_ACCESS,
                            "GetDocument",
                            build_path_request(&path),
                        );
                        qa_pending.insert(rid, PendingQaRpc::GetDoc(reply));
                        for enc in send_dl(&mut d2d, &mut next_payload_id, pkt) {
                            if write_framed_half(&mut tcp_write, &enc).await.is_err() {
                                break;
                            }
                        }
                    }
                    QuickAccessRpc::GetChildDocuments { path, reply } => {
                        let (rid, pkt) = dl_session.build_unary_request(
                            SERVICE_QUICK_ACCESS,
                            "GetChildDocuments",
                            build_path_request(&path),
                        );
                        qa_pending.insert(rid, PendingQaRpc::GetChildren(Vec::new(), reply));
                        for enc in send_dl(&mut d2d, &mut next_payload_id, pkt) {
                            if write_framed_half(&mut tcp_write, &enc).await.is_err() {
                                break;
                            }
                        }
                    }
                    QuickAccessRpc::OpenDocument { path, chunks } => {
                        let (rid, pkt) = dl_session.build_unary_request(
                            SERVICE_QUICK_ACCESS,
                            "OpenDocument",
                            build_path_request(&path),
                        );
                        qa_pending.insert(rid, PendingQaRpc::OpenDoc(chunks));
                        for enc in send_dl(&mut d2d, &mut next_payload_id, pkt) {
                            if write_framed_half(&mut tcp_write, &enc).await.is_err() {
                                break;
                            }
                        }
                    }
                    QuickAccessRpc::GetThumbnail {
                        path,
                        width,
                        height,
                        reply,
                    } => {
                        let (rid, pkt) = dl_session.build_unary_request(
                            SERVICE_QUICK_ACCESS,
                            "GetThumbnail",
                            build_thumbnail_request(&path, width, height),
                        );
                        qa_pending.insert(rid, PendingQaRpc::GetThumbnail(reply));
                        for enc in send_dl(&mut d2d, &mut next_payload_id, pkt) {
                            if write_framed_half(&mut tcp_write, &enc).await.is_err() {
                                break;
                            }
                        }
                    }
                    QuickAccessRpc::CreateDocument {
                        parent_path,
                        display_name,
                        mime_type,
                        reply,
                    } => {
                        let (rid, pkt) = dl_session.build_unary_request(
                            SERVICE_QUICK_ACCESS,
                            "CreateDocument",
                            build_create_request(&parent_path, &display_name, &mime_type),
                        );
                        qa_pending.insert(rid, PendingQaRpc::DocMutation(reply));
                        for enc in send_dl(&mut d2d, &mut next_payload_id, pkt) {
                            if write_framed_half(&mut tcp_write, &enc).await.is_err() {
                                break;
                            }
                        }
                    }
                    QuickAccessRpc::WriteDocument { path, data, reply } => {
                        let (rid, start_pkt) =
                            dl_session.build_stream_start(SERVICE_QUICK_ACCESS, "WriteDocument");
                        qa_pending.insert(rid, PendingQaRpc::BoolMutation(reply));
                        let mut ok = true;
                        for enc in send_dl(&mut d2d, &mut next_payload_id, start_pkt) {
                            if write_framed_half(&mut tcp_write, &enc).await.is_err() {
                                ok = false;
                                break;
                            }
                        }
                        if ok {
                            for msg in build_write_stream_messages(&path, &data) {
                                let dpkt = DeviceLinkSession::build_stream_data(
                                    rid,
                                    SERVICE_QUICK_ACCESS,
                                    msg,
                                );
                                for enc in send_dl(&mut d2d, &mut next_payload_id, dpkt) {
                                    if write_framed_half(&mut tcp_write, &enc).await.is_err() {
                                        ok = false;
                                        break;
                                    }
                                }
                                if !ok {
                                    break;
                                }
                            }
                        }
                        if ok {
                            let end_pkt =
                                DeviceLinkSession::build_stream_end(rid, SERVICE_QUICK_ACCESS);
                            for enc in send_dl(&mut d2d, &mut next_payload_id, end_pkt) {
                                if write_framed_half(&mut tcp_write, &enc).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    QuickAccessRpc::DeleteDocument { path, reply } => {
                        let (rid, pkt) = dl_session.build_unary_request(
                            SERVICE_QUICK_ACCESS,
                            "DeleteDocument",
                            build_path_request(&path),
                        );
                        qa_pending.insert(rid, PendingQaRpc::BoolMutation(reply));
                        for enc in send_dl(&mut d2d, &mut next_payload_id, pkt) {
                            if write_framed_half(&mut tcp_write, &enc).await.is_err() {
                                break;
                            }
                        }
                    }
                    QuickAccessRpc::RenameDocument {
                        path,
                        new_name,
                        reply,
                    } => {
                        let (rid, pkt) = dl_session.build_unary_request(
                            SERVICE_QUICK_ACCESS,
                            "RenameDocument",
                            build_rename_request(&path, &new_name),
                        );
                        qa_pending.insert(rid, PendingQaRpc::DocMutation(reply));
                        for enc in send_dl(&mut d2d, &mut next_payload_id, pkt) {
                            if write_framed_half(&mut tcp_write, &enc).await.is_err() {
                                break;
                            }
                        }
                    }
                    QuickAccessRpc::MoveDocument {
                        path,
                        dest_parent_path,
                        reply,
                    } => {
                        let (rid, pkt) = dl_session.build_unary_request(
                            SERVICE_QUICK_ACCESS,
                            "MoveDocument",
                            build_move_request(&path, &dest_parent_path),
                        );
                        qa_pending.insert(rid, PendingQaRpc::BoolMutation(reply));
                        for enc in send_dl(&mut d2d, &mut next_payload_id, pkt) {
                            if write_framed_half(&mut tcp_write, &enc).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            }
            Some(ac_rpc) = appcast_rpc_rx.recv() => {
                match ac_rpc {
                    AppCastRpc::TriggerSetup { reply } => {
                        let req = TriggerSetupFlowRequest {
                            feature: Some(SETUP_FEATURE_APP_CAST),
                        };
                        let (rid, pkt) = dl_session.build_unary_request(
                            SERVICE_MULTIDEVICE_SYNC_SETUP,
                            "TriggerSetupFlow",
                            req.encode_to_vec(),
                        );
                        appcast_pending.insert(rid, PendingAppCastRpc::TriggerSetup(reply));
                        for enc in send_dl(&mut d2d, &mut next_payload_id, pkt) {
                            if write_framed_half(&mut tcp_write, &enc).await.is_err() {
                                break;
                            }
                        }
                    }
                    AppCastRpc::GetAppList { reply } => {
                        let (rid, pkt) = dl_session.build_unary_request(
                            SERVICE_APP_CAST,
                            "GetAppList",
                            GetAppListRequest {}.encode_to_vec(),
                        );
                        appcast_pending.insert(rid, PendingAppCastRpc::GetAppList(reply));
                        for enc in send_dl(&mut d2d, &mut next_payload_id, pkt) {
                            if write_framed_half(&mut tcp_write, &enc).await.is_err() {
                                break;
                            }
                        }
                    }
                    AppCastRpc::GetIcon { package_name, reply } => {
                        let req = GetIconRequest {
                            package_name: Some(package_name),
                        };
                        let (rid, pkt) = dl_session.build_unary_request(
                            SERVICE_APP_CAST,
                            "GetIcon",
                            req.encode_to_vec(),
                        );
                        appcast_pending.insert(rid, PendingAppCastRpc::GetIcon(reply));
                        for enc in send_dl(&mut d2d, &mut next_payload_id, pkt) {
                            if write_framed_half(&mut tcp_write, &enc).await.is_err() {
                                break;
                            }
                        }
                    }
                    AppCastRpc::EstablishOpenScreen { req, reply } => {
                        let (rid, pkt) = dl_session.build_unary_request(
                            SERVICE_APP_CAST,
                            "EstablishOpenScreenConnection",
                            req.encode_to_vec(),
                        );
                        appcast_pending.insert(rid, PendingAppCastRpc::EstablishOpenScreen(reply));
                        for enc in send_dl(&mut d2d, &mut next_payload_id, pkt) {
                            if write_framed_half(&mut tcp_write, &enc).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            }
            Some(clip_text) = cdm_clip_rx.recv() => {
                if let (Some(ch), Some(data_rid)) = (&mut cdm_channel, cdm_data_req_id) {
                    if ch.is_secured() {
                        match ch.send_clipboard_text(device_id, device_name, &clip_text) {
                            Ok(()) => {
                                for raw_chunk in ch.take_outbound() {
                                    let msg = CompanionTransportDataChunk {
                                        data: Some(raw_chunk),
                                    };
                                    let dpkt = DeviceLinkSession::build_stream_data(
                                        data_rid,
                                        SERVICE_COMPANION_TRANSPORT,
                                        msg.encode_to_vec(),
                                    );
                                    for enc in send_dl(&mut d2d, &mut next_payload_id, dpkt) {
                                        if write_framed_half(&mut tcp_write, &enc).await.is_err() {
                                            break;
                                        }
                                    }
                                }
                                log_msg(format!(
                                    "Sent Universal Clipboard ({} chars) to phone",
                                    clip_text.len()
                                ));
                            }
                            Err(e) => {
                                log_msg(format!("Failed sending Universal Clipboard: {e}"));
                            }
                        }
                    }
                }
            }
            Some(dnd_active) = cdm_dnd_rx.recv() => {
                if let (Some(ch), Some(data_rid)) = (&mut cdm_channel, cdm_data_req_id) {
                    if ch.is_secured() {
                        match ch.send_dnd_state(dnd_active) {
                            Ok(()) => {
                                for raw_chunk in ch.take_outbound() {
                                    let msg = CompanionTransportDataChunk {
                                        data: Some(raw_chunk),
                                    };
                                    let dpkt = DeviceLinkSession::build_stream_data(
                                        data_rid,
                                        SERVICE_COMPANION_TRANSPORT,
                                        msg.encode_to_vec(),
                                    );
                                    for enc in send_dl(&mut d2d, &mut next_payload_id, dpkt) {
                                        if write_framed_half(&mut tcp_write, &enc).await.is_err() {
                                            break;
                                        }
                                    }
                                }
                                log_msg(format!(
                                    "Sent Do Not Disturb state (active={dnd_active}) to phone"
                                ));
                            }
                            Err(e) => {
                                log_msg(format!("Failed sending Do Not Disturb state: {e}"));
                            }
                        }
                    }
                }
            }
            Some(act) = notif_rx.recv() => {
                let inner = match act {
                    NotifAction::Dismiss { key } => build_dismiss(&key),
                    NotifAction::Reply { key, action_index, text } => build_quick_reply(&key, action_index, &text),
                };
                let (_, pkt) = dl_session.build_unary_request(
                    SERVICE_NOTIFICATION_SYNC,
                    "ExecuteRemoteAction",
                    inner,
                );
                for enc in send_dl(&mut d2d, &mut next_payload_id, pkt) {
                    if let Err(e) = write_framed_half(&mut tcp_write, &enc).await {
                        log_msg(format!("Failed sending notification action: {e}"));
                        break;
                    }
                }
            }
            maybe_frame = tcp_frame_rx.recv() => {
                let enc = match maybe_frame {
                    Some(Ok(b)) => {
                        last_rx_at = tokio::time::Instant::now();
                        last_rx_wall = std::time::SystemTime::now();
                        b
                    }
                    Some(Err(e)) => break Err(e),
                    None => break Err("TCP reader closed".into()),
                };
                let plain = match d2d.decrypt_message(&enc) {
                    Ok(p) => p,
                    Err(e) => break Err(format!("TCP decrypt error: {e}")),
                };
                let Ok(frame) = OfflineFrame::decode(plain.as_slice()) else { continue };
                let Some(v1) = frame.v1 else { continue };
                if v1.r#type == Some(5) {
                    if let Some(ka) = v1.keep_alive {
                        if !ka.ack.unwrap_or(false) {
                            let ack_enc = d2d.encrypt_message(&build_keep_alive(true, ka.seq_num).encode_to_vec());
                            let _ = write_framed_half(&mut tcp_write, &ack_enc).await;
                        }
                    }
                    continue;
                }
                if v1.r#type == Some(6) {
                    break Err("Peer disconnected DeviceLink TCP".into());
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
                            let Ok(dmsg) = decode_dtdi_message(&full) else { continue };
                            let cid = dmsg.channel_id.unwrap_or_default();
                            if cid.app_package_name != PACKAGE_AMBIENT_STREAMING {
                                continue;
                            }
                            let Some(dtdi_message::Content::Payload(payload)) = dmsg.content else {
                                continue;
                            };
                            let inner_dl = match dl_reassembler.push_with_flow_control(&payload) {
                                Ok((maybe_full, _, maybe_grant)) => {
                                    if let Some(grant_wire) = maybe_grant {
                                        let wrapped = build_channel_message_typed(
                                            PACKAGE_AMBIENT_STREAMING,
                                            &dtdi_channel_uuid,
                                            2,
                                            grant_wire,
                                        );
                                        next_payload_id += 1;
                                        for frame in build_bytes_payload_frames(next_payload_id, &wrapped) {
                                            let enc = d2d.encrypt_message(&frame.encode_to_vec());
                                            let _ = write_framed_half(&mut tcp_write, &enc).await;
                                        }
                                    }
                                    match maybe_full {
                                        Some(full_dl) => full_dl,
                                        None => continue,
                                    }
                                }
                                Err(_) => unwrap_channel_payload(&payload).unwrap_or(payload),
                            };
                            let Ok(Some(ev)) = dl_session.handle_incoming(&inner_dl) else {
                                continue;
                            };
                            match ev {
                                DeviceLinkEvent::RemoteMetadata(meta) => {
                                    log_msg(format!(
                                        "Remote DeviceMetadata: id={:?} type={:?} os={:?} challenge_len={}",
                                        meta.device_id,
                                        meta.device_type,
                                        meta.os_version,
                                        meta.attestation_challenge.as_ref().map(|c| c.len()).unwrap_or(0)
                                    ));
                                    if let Some(challenge) = meta.attestation_challenge.filter(|c| !c.is_empty()) {
                                        let kb_opt = keybox_slot.read().await.clone();
                                        if let Some(kb) = kb_opt {
                                            if kb.is_expired() {
                                                let dt = kb.summary().not_after_date.as_deref().unwrap_or("unknown date");
                                                log_msg(format!(
                                                    "Attestation keybox expired on {dt} — skipping DeviceLink attestation (replace keybox.xml in Settings)"
                                                ));
                                                let mut st = state.lock().await;
                                                st.keybox_expired = true;
                                                st.keybox_summary = Some(format_keybox_summary(&kb));
                                                st.attestation_sent = false;
                                                st.emit_status();
                                            } else {
                                            match kb.mint_attestation_chain(&challenge) {
                                                Ok(chain) => {
                                                    let n = chain.len();
                                                    let att_pkt = DeviceLinkSession::build_attestation_info(chain);
                                                    let mut ok = true;
                                                    for enc in send_dl(&mut d2d, &mut next_payload_id, att_pkt) {
                                                        if let Err(e) = write_framed_half(&mut tcp_write, &enc).await {
                                                            log_msg(format!("Failed sending AttestationInfo: {e}"));
                                                            ok = false;
                                                            break;
                                                        }
                                                    }
                                                    if ok {
                                                        log_msg(format!(
                                                            "Sent Android Key Attestation chain ({n} certs, {}) for {}-byte challenge",
                                                            format_keybox_summary(&kb),
                                                            challenge.len()
                                                        ));
                                                        let mut st = state.lock().await;
                                                        st.keybox_expired = false;
                                                        st.attestation_sent = true;
                                                        st.emit_status();
                                                    }
                                                }
                                                Err(e) => {
                                                    log_msg(format!("Keybox attestation minting failed: {e}"));
                                                }
                                            }
                                            }
                                        } else {
                                            log_msg("Phone sent attestation challenge, but no keybox.xml is loaded (import one to unlock AppCastService)");
                                        }
                                    }
                                }
                                DeviceLinkEvent::RemoteServices(svcs) => {
                                    let has_qa = svcs.iter().any(|s| s == SERVICE_QUICK_ACCESS);
                                    let has_appcast = svcs.iter().any(|s| s == SERVICE_APP_CAST);
                                    dl_connected.store(has_qa, Ordering::Relaxed);
                                    log_msg(format!(
                                        "Remote DeviceLink services: {:?} (quick_access={has_qa}, appcast={has_appcast})",
                                        svcs
                                    ));
                                    {
                                        let mut st = state.lock().await;
                                        if st.appcast_available != has_appcast {
                                            st.appcast_available = has_appcast;
                                            st.emit_status();
                                        }
                                    }
                                    if has_appcast && auto_apps_req_id.is_none() {
                                        let (rid, pkt) = dl_session.build_unary_request(
                                            SERVICE_APP_CAST,
                                            "GetAppList",
                                            GetAppListRequest {}.encode_to_vec(),
                                        );
                                        auto_apps_req_id = Some(rid);
                                        for enc in send_dl(&mut d2d, &mut next_payload_id, pkt) {
                                            let _ = write_framed_half(&mut tcp_write, &enc).await;
                                        }
                                    }
                                    if svcs.iter().any(|s| s == SERVICE_NOTIFICATION_SYNC) && notif_req_id.is_none() {
                                        let (rid, pkt) = dl_session.build_unary_request(
                                            SERVICE_NOTIFICATION_SYNC,
                                            "ReadNotificationShadeEvents",
                                            Vec::new(),
                                        );
                                        notif_req_id = Some(rid);
                                        for enc in send_dl(&mut d2d, &mut next_payload_id, pkt) {
                                            let _ = write_framed_half(&mut tcp_write, &enc).await;
                                        }
                                        log_msg("Subscribed to live Notification Sync");
                                    }
                                    if svcs.iter().any(|s| s == SERVICE_COMPANION_TRANSPORT) && !cdm_started {
                                        if keybox_slot.read().await.is_some() {
                                            cdm_started = true;
                                            let req = CompanionTransportBoolMsg { value: Some(false) };
                                            let (rid, pkt) = dl_session.build_unary_request(
                                                SERVICE_COMPANION_TRANSPORT,
                                                "CanFormCompanionTransportWithDevice",
                                                req.encode_to_vec(),
                                            );
                                            cdm_can_form_req_id = Some(rid);
                                            for enc in send_dl(&mut d2d, &mut next_payload_id, pkt) {
                                                let _ = write_framed_half(&mut tcp_write, &enc).await;
                                            }
                                            log_msg("Probing CompanionTransportService.CanFormCompanionTransportWithDevice...");
                                        }
                                    }
                                }
                                DeviceLinkEvent::IncomingUnaryCall {
                                    request_id,
                                    service,
                                    method,
                                    payload,
                                } => {
                                    if service == SERVICE_COMPANION_TRANSPORT
                                        && method == "CanFormCompanionTransportWithDevice"
                                    {
                                        let remote_dbg = CompanionTransportBoolMsg::decode(payload.as_slice())
                                            .ok()
                                            .and_then(|m| m.value)
                                            .unwrap_or(false);
                                        let res_code = if !remote_dbg {
                                            CAN_FORM_RESULT_SUPPORTED
                                        } else {
                                            2
                                        };
                                        let resp = CanFormCompanionTransportResponse {
                                            result: Some(res_code),
                                        };
                                        let pkt = DeviceLinkSession::build_unary_response(
                                            request_id,
                                            resp.encode_to_vec(),
                                        );
                                        for enc in send_dl(&mut d2d, &mut next_payload_id, pkt) {
                                            let _ = write_framed_half(&mut tcp_write, &enc).await;
                                        }
                                    }
                                }
                                DeviceLinkEvent::Cancelled { request_id, reason } => {
                                    log_msg(format!("DeviceLink RPC {request_id} cancelled: {reason}"));
                                    if let Some(pending) = appcast_pending.remove(&request_id) {
                                        let err = format!("DeviceLink cancelled: {reason}");
                                        match pending {
                                            PendingAppCastRpc::TriggerSetup(tx) => {
                                                let _ = tx.send(Err(err));
                                            }
                                            PendingAppCastRpc::GetAppList(tx) => {
                                                let _ = tx.send(Err(err));
                                            }
                                            PendingAppCastRpc::GetIcon(tx) => {
                                                let _ = tx.send(Err(err));
                                            }
                                            PendingAppCastRpc::EstablishOpenScreen(tx) => {
                                                let _ = tx.send(Err(err));
                                            }
                                        }
                                    }
                                    if let Some(pending) = qa_pending.remove(&request_id) {
                                        let err = format!("DeviceLink cancelled: {reason}");
                                        log_msg(format!("QuickAccess RPC {request_id} cancelled by phone: {reason}"));
                                        match pending {
                                            PendingQaRpc::GetDoc(tx)
                                            | PendingQaRpc::DocMutation(tx) => {
                                                let _ = tx.send(Err(err));
                                            }
                                            PendingQaRpc::GetChildren(_, tx) => {
                                                let _ = tx.send(Err(err));
                                            }
                                            PendingQaRpc::OpenDoc(tx) => {
                                                let _ = tx.try_send(Err(err));
                                            }
                                            PendingQaRpc::GetThumbnail(tx) => {
                                                let _ = tx.send(Err(err));
                                            }
                                            PendingQaRpc::BoolMutation(tx) => {
                                                let _ = tx.send(Err(err));
                                            }
                                        }
                                    }
                                }
                                DeviceLinkEvent::ResponsePayload { request_id, data, is_stream_end } => {
                                    if Some(request_id) == cdm_can_form_req_id {
                                        cdm_can_form_req_id = None;
                                        let res = CanFormCompanionTransportResponse::decode(data.as_slice())
                                            .ok()
                                            .and_then(|r| r.result)
                                            .unwrap_or(0);
                                        log_msg(format!(
                                            "CompanionTransportService.CanFormCompanionTransportWithDevice -> result={res}"
                                        ));
                                        if res == CAN_FORM_RESULT_SUPPORTED {
                                            if let Some(kb) = keybox_slot.read().await.clone() {
                                                if kb.is_expired() {
                                                    let dt = kb.summary().not_after_date.as_deref().unwrap_or("unknown date");
                                                    log_msg(format!(
                                                        "Attestation keybox expired on {dt} — skipping CDM SecureChannel until replaced"
                                                    ));
                                                } else {
                                                // 1. ExchangeCapabilities bidi stream (enables CLIPBOARD_SYNC=8, DND_SYNC=4, etc.)
                                                let (caps_rid, caps_start) = dl_session.build_stream_start(
                                                    SERVICE_COMPANION_TRANSPORT,
                                                    "ExchangeCapabilities",
                                                );
                                                cdm_caps_req_id = Some(caps_rid);
                                                for enc in send_dl(&mut d2d, &mut next_payload_id, caps_start) {
                                                    let _ = write_framed_half(&mut tcp_write, &enc).await;
                                                }
                                                let caps_msg = CompanionTransportCapabilities {
                                                    capabilities: vec![
                                                        CAPABILITY_DND_SYNC,
                                                        CAPABILITY_CLIPBOARD_SYNC,
                                                        CAPABILITY_TASK_HANDOFF,
                                                        CAPABILITY_APP_CAST,
                                                    ],
                                                };
                                                let caps_data = DeviceLinkSession::build_stream_data(
                                                    caps_rid,
                                                    SERVICE_COMPANION_TRANSPORT,
                                                    caps_msg.encode_to_vec(),
                                                );
                                                for enc in send_dl(&mut d2d, &mut next_payload_id, caps_data) {
                                                    let _ = write_framed_half(&mut tcp_write, &enc).await;
                                                }

                                                // 2. StartDataTransfer bidi stream -> CDM SecureChannel
                                                let (data_rid, data_start) = dl_session.build_stream_start(
                                                    SERVICE_COMPANION_TRANSPORT,
                                                    "StartDataTransfer",
                                                );
                                                cdm_data_req_id = Some(data_rid);
                                                for enc in send_dl(&mut d2d, &mut next_payload_id, data_start) {
                                                    let _ = write_framed_half(&mut tcp_write, &enc).await;
                                                }
                                                let ch = CdmSecureChannel::start_responder(kb);
                                                cdm_channel = Some(ch);
                                                log_msg("Started CompanionTransportService ExchangeCapabilities + StartDataTransfer (CDM SecureChannel responder)");
                                                }
                                            }
                                        }
                                    } else if Some(request_id) == cdm_caps_req_id {
                                        if !data.is_empty() {
                                            if let Ok(caps) = CompanionTransportCapabilities::decode(data.as_slice()) {
                                                log_msg(format!(
                                                    "CompanionTransportService remote capabilities: {:?}",
                                                    caps.capabilities
                                                ));
                                            }
                                        }
                                        if is_stream_end {
                                            cdm_caps_req_id = None;
                                        }
                                    } else if Some(request_id) == cdm_data_req_id {
                                        if !data.is_empty() {
                                            match CompanionTransportDataChunk::decode(data.as_slice()) {
                                                Ok(chunk) => {
                                                    let bytes = chunk.data.unwrap_or_default();
                                                    if !bytes.is_empty() {
                                                        if let Some(ch) = cdm_channel.as_mut() {
                                                            match ch.feed_bytes(&bytes) {
                                                                Ok(events) => {
                                                                    for raw_out in ch.take_outbound() {
                                                                        let msg = CompanionTransportDataChunk {
                                                                            data: Some(raw_out),
                                                                        };
                                                                        let dpkt = DeviceLinkSession::build_stream_data(
                                                                            request_id,
                                                                            SERVICE_COMPANION_TRANSPORT,
                                                                            msg.encode_to_vec(),
                                                                        );
                                                                        for enc in send_dl(&mut d2d, &mut next_payload_id, dpkt) {
                                                                            let _ = write_framed_half(&mut tcp_write, &enc).await;
                                                                        }
                                                                    }
                                                                    for cev in events {
                                                                        match cev {
                                                                            CdmEvent::Trace(t) => {
                                                                                log_msg(format!("CDM trace: {t}"));
                                                                            }
                                                                            CdmEvent::Secured { role } => {
                                                                            log_msg(format!(
                                                                                "CDM SecureChannel established (role={role:?}, mutual keybox attestation passed!)"
                                                                            ));
                                                                        }
                                                                        CdmEvent::RemoteMetadata(raw) => {
                                                                            let preview = String::from_utf8_lossy(&raw[..raw.len().min(256)]);
                                                                            log_msg(format!(
                                                                                "CDM DataSyncProcessor remote metadata ({} bytes): {:?}",
                                                                                raw.len(),
                                                                                preview
                                                                            ));
                                                                        }
                                                                        CdmEvent::ClipboardReceived {
                                                                            text,
                                                                            html_text: _,
                                                                            uri,
                                                                            is_sensitive,
                                                                            timestamp_ms,
                                                                        } => {
                                                                            if let Some(txt) = text.or(uri).filter(|s| !s.is_empty()) {
                                                                                log_msg(format!(
                                                                                    "Received Universal Clipboard from phone ({} chars, sensitive={is_sensitive}, ts={timestamp_ms})",
                                                                                    txt.len()
                                                                                ));
                                                                                emit_json(&DaemonEvent::ClipboardReceived { text: txt });
                                                                            }
                                                                        }
                                                                        CdmEvent::DndStateReceived { active } => {
                                                                            log_msg(format!(
                                                                                "Received Do Not Disturb state from phone: active={active}"
                                                                            ));
                                                                            emit_json(&DaemonEvent::DndReceived { active });
                                                                        }
                                                                        CdmEvent::OnewayMessage { .. } => {}
                                                                        CdmEvent::ResponseReceived { .. } => {}
                                                                    }
                                                                }
                                                            }
                                                                Err(e) => {
                                                                    log_msg(format!("CDM SecureChannel error: {e}"));
                                                                    cdm_channel = None;
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                                Err(e) => {
                                                    log_msg(format!(
                                                        "CDM StartDataTransfer decode err ({}B): {e}",
                                                        data.len()
                                                    ));
                                                }
                                            }
                                        }
                                        if is_stream_end {
                                            log_msg("CompanionTransportService.StartDataTransfer stream ended by peer");
                                            cdm_data_req_id = None;
                                            cdm_channel = None;
                                        }
                                    } else if Some(request_id) == auto_apps_req_id && !data.is_empty() {
                                        if let Ok(resp) = GetAppListResponse::decode(data.as_slice()) {
                                            let mut apps = resp.apps;
                                            apps.sort_by(|a, b| {
                                                a.label
                                                    .as_deref()
                                                    .unwrap_or("")
                                                    .to_ascii_lowercase()
                                                    .cmp(&b.label.as_deref().unwrap_or("").to_ascii_lowercase())
                                            });
                                            log_msg(format!("AppCastService.GetAppList returned {} apps", apps.len()));
                                            emit_json(&DaemonEvent::AppList { apps });
                                        }
                                    } else if let Some(pending) = appcast_pending.remove(&request_id) {
                                        match pending {
                                            PendingAppCastRpc::TriggerSetup(tx) => {
                                                let _ = tx.send(Ok(()));
                                            }
                                            PendingAppCastRpc::GetAppList(tx) => {
                                                match GetAppListResponse::decode(data.as_slice()) {
                                                    Ok(resp) => {
                                                        let mut apps = resp.apps;
                                                        apps.sort_by(|a, b| {
                                                            a.label
                                                                .as_deref()
                                                                .unwrap_or("")
                                                                .to_ascii_lowercase()
                                                                .cmp(
                                                                    &b.label
                                                                        .as_deref()
                                                                        .unwrap_or("")
                                                                        .to_ascii_lowercase(),
                                                                )
                                                        });
                                                        let _ = tx.send(Ok(apps));
                                                    }
                                                    Err(e) => {
                                                        let _ = tx.send(Err(format!("GetAppList decode: {e}")));
                                                    }
                                                }
                                            }
                                            PendingAppCastRpc::GetIcon(tx) => {
                                                match GetIconResponse::decode(data.as_slice()) {
                                                    Ok(resp) => {
                                                        let _ = tx.send(Ok(resp.icon_png.unwrap_or_default()));
                                                    }
                                                    Err(e) => {
                                                        let _ = tx.send(Err(format!("GetIcon decode: {e}")));
                                                    }
                                                }
                                            }
                                            PendingAppCastRpc::EstablishOpenScreen(tx) => {
                                                match EstablishOpenScreenResponse::decode(data.as_slice()) {
                                                    Ok(resp) => {
                                                        let _ = tx.send(Ok(resp));
                                                    }
                                                    Err(e) => {
                                                        let _ = tx.send(Err(format!("EstablishOpenScreen decode: {e}")));
                                                    }
                                                }
                                            }
                                        }
                                    } else if Some(request_id) == notif_req_id && !data.is_empty() {
                                        if let Ok(ns) = NotificationSyncEvent::decode(data.as_slice()) {
                                            match ns.event {
                                                Some(relay_core::notifications::notification_sync_event::Event::Initial(p)) => {
                                                    emit_notifications(p.notifications, true);
                                                }
                                                Some(relay_core::notifications::notification_sync_event::Event::Posted(p)) => {
                                                    emit_notifications(p.notifications, false);
                                                }
                                                Some(relay_core::notifications::notification_sync_event::Event::Removed(r)) => {
                                                    emit_json(&DaemonEvent::NotificationRemoved { keys: r.keys });
                                                }
                                                _ => {}
                                            }
                                        }
                                    } else if let Some(pending) = qa_pending.remove(&request_id) {
                                        match pending {
                                            PendingQaRpc::GetDoc(tx) => {
                                                if data.is_empty() && !is_stream_end {
                                                    qa_pending.insert(request_id, PendingQaRpc::GetDoc(tx));
                                                } else {
                                                    match GetDocumentResponse::decode(data.as_slice()) {
                                                        Ok(resp) => {
                                                            if let Some(doc) = resp.document {
                                                                let _ = tx.send(Ok(doc));
                                                            } else {
                                                                let _ = tx.send(Err("Not found".into()));
                                                            }
                                                        }
                                                        Err(e) => {
                                                            let _ = tx.send(Err(format!("GetDocument decode: {e}")));
                                                        }
                                                    }
                                                }
                                            }
                                            PendingQaRpc::GetChildren(mut list, tx) => {
                                                if !data.is_empty() {
                                                    if let Ok(doc) = QuickAccessDocument::decode(data.as_slice()) {
                                                        list.push(doc);
                                                    }
                                                }
                                                if is_stream_end {
                                                    let _ = tx.send(Ok(list));
                                                } else {
                                                    qa_pending.insert(request_id, PendingQaRpc::GetChildren(list, tx));
                                                }
                                            }
                                            PendingQaRpc::OpenDoc(tx) => {
                                                let mut stream_alive = true;
                                                if !data.is_empty() {
                                                    if let Ok(ch) = OpenDocumentChunk::decode(data.as_slice()) {
                                                        if let Some(c) = ch.chunk.and_then(|c| c.data) {
                                                            if !c.is_empty() {
                                                                match tx.try_send(Ok(c)) {
                                                                    Ok(()) => {}
                                                                    Err(mpsc::error::TrySendError::Full(val)) => {
                                                                        if tokio::time::timeout(
                                                                            Duration::from_secs(5),
                                                                            tx.send(val),
                                                                        )
                                                                        .await
                                                                        .is_err()
                                                                        {
                                                                            stream_alive = false;
                                                                        }
                                                                    }
                                                                    Err(mpsc::error::TrySendError::Closed(_)) => {
                                                                        stream_alive = false;
                                                                    }
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                                if !stream_alive {
                                                    if !is_stream_end {
                                                        let cancel_pkt = DeviceLinkSession::build_cancel(
                                                            request_id,
                                                            "client cancelled",
                                                        );
                                                        for enc in send_dl(&mut d2d, &mut next_payload_id, cancel_pkt) {
                                                            if write_framed_half(&mut tcp_write, &enc).await.is_err() {
                                                                break;
                                                            }
                                                        }
                                                    }
                                                } else if !is_stream_end {
                                                    qa_pending.insert(request_id, PendingQaRpc::OpenDoc(tx));
                                                }
                                            }
                                            PendingQaRpc::GetThumbnail(tx) => {
                                                if data.is_empty() && !is_stream_end {
                                                    qa_pending.insert(request_id, PendingQaRpc::GetThumbnail(tx));
                                                } else {
                                                    match GetThumbnailResponse::decode(data.as_slice()) {
                                                        Ok(resp) => {
                                                            let _ = tx.send(Ok(resp.thumbnail.unwrap_or_default()));
                                                        }
                                                        Err(e) => {
                                                            let _ = tx.send(Err(format!("GetThumbnail decode: {e}")));
                                                        }
                                                    }
                                                }
                                            }
                                            PendingQaRpc::DocMutation(tx) => {
                                                match DocumentMutationResponse::decode(data.as_slice()) {
                                                    Ok(resp) if resp.success == Some(true) => {
                                                        if let Some(doc) = resp.document {
                                                            let _ = tx.send(Ok(doc));
                                                        } else {
                                                            let _ = tx.send(Err("Missing document in response".into()));
                                                        }
                                                    }
                                                    Ok(_) => {
                                                        let _ = tx.send(Err("Operation failed on phone".into()));
                                                    }
                                                    Err(e) => {
                                                        let _ = tx.send(Err(format!("DocMutation decode: {e}")));
                                                    }
                                                }
                                            }
                                            PendingQaRpc::BoolMutation(tx) => {
                                                match SimpleBoolResponse::decode(data.as_slice()) {
                                                    Ok(resp) if resp.success == Some(true) => {
                                                        let _ = tx.send(Ok(()));
                                                    }
                                                    Ok(_) => {
                                                        let _ = tx.send(Err("Operation failed on phone".into()));
                                                    }
                                                    Err(e) => {
                                                        let _ = tx.send(Err(format!("BoolMutation decode: {e}")));
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
        }
    };

    reader_task.abort();
    dl_connected.store(false, Ordering::Relaxed);
    // Fail any in-flight WebDAV/FileProvider RPCs cleanly
    for (_, pending) in qa_pending {
        match pending {
            PendingQaRpc::GetDoc(tx) | PendingQaRpc::DocMutation(tx) => {
                let _ = tx.send(Err("DeviceLink disconnected".into()));
            }
            PendingQaRpc::GetChildren(_, tx) => {
                let _ = tx.send(Err("DeviceLink disconnected".into()));
            }
            PendingQaRpc::OpenDoc(tx) => {
                let _ = tx.try_send(Err("DeviceLink disconnected".into()));
            }
            PendingQaRpc::GetThumbnail(tx) => {
                let _ = tx.send(Err("DeviceLink disconnected".into()));
            }
            PendingQaRpc::BoolMutation(tx) => {
                let _ = tx.send(Err("DeviceLink disconnected".into()));
            }
        }
    }

    for (_, pending) in appcast_pending {
        match pending {
            PendingAppCastRpc::TriggerSetup(tx) => {
                let _ = tx.send(Err("DeviceLink disconnected".into()));
            }
            PendingAppCastRpc::GetAppList(tx) => {
                let _ = tx.send(Err("DeviceLink disconnected".into()));
            }
            PendingAppCastRpc::GetIcon(tx) => {
                let _ = tx.send(Err("DeviceLink disconnected".into()));
            }
            PendingAppCastRpc::EstablishOpenScreen(tx) => {
                let _ = tx.send(Err("DeviceLink disconnected".into()));
            }
        }
    }

    {
        let mut st = state.lock().await;
        st.devicelink_connected = false;
        st.lan_connecting = false;
        st.attestation_sent = false;
        st.appcast_available = false;
        st.peer_lan_addr = None;
        st.emit_status();
    }
    result
}

fn detect_image_ext(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() < 12 {
        return None;
    }
    if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        Some("png")
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some("jpg")
    } else if &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some("webp")
    } else {
        None
    }
}

fn save_notification_icon(bytes: Option<&[u8]>, prefix: &str) -> Option<String> {
    let data = bytes?;
    let ext = detect_image_ext(data)?;
    // Content-addressed FNV-1a 64-bit hash so repeated notifications reuse the same file.
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in data {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    let dir = default_data_dir().join("notif_icons");
    let _ = fs::create_dir_all(&dir);
    let path = dir.join(format!("{prefix}_{hash:016x}.{ext}"));
    if !path.exists() {
        let _ = fs::write(&path, data);
    }
    Some(path.to_string_lossy().to_string())
}

fn emit_notifications(
    notifications: Vec<relay_core::notifications::SyncedNotification>,
    is_initial: bool,
) {
    for n in notifications {
        // Filter out ongoing system banners (e.g. "USB debugging", "Hotspot active") & group summaries
        if n.is_ongoing == Some(true) || n.is_group_summary == Some(true) {
            continue;
        }
        let mut title = n
            .basic_content
            .as_ref()
            .and_then(|b| b.title.clone())
            .unwrap_or_default();
        let mut text = n
            .basic_content
            .as_ref()
            .and_then(|b| b.text.clone())
            .unwrap_or_default();
        if let Some(bt) = &n.big_text_content {
            if let Some(t) = &bt.big_title {
                if !t.is_empty() {
                    title = t.clone();
                }
            }
            if let Some(b) = &bt.big_text {
                if !b.is_empty() {
                    text = b.clone();
                }
            }
        }
        let can_reply = n.messaging_content.is_some();
        if text.is_empty() {
            if let Some(msg) = &n.messaging_content {
                if let Some(ct) = &msg.conversation_title {
                    if !ct.is_empty() {
                        title = ct.clone();
                    }
                }
                if let Some(last) = msg.messages.last() {
                    let sender = last
                        .sender
                        .as_ref()
                        .and_then(|s| s.name.as_deref())
                        .unwrap_or("");
                    let body = last.text.as_deref().unwrap_or("");
                    text = if sender.is_empty() {
                        body.to_string()
                    } else {
                        format!("{sender}: {body}")
                    };
                }
            }
        }
        if title.is_empty() && text.is_empty() {
            continue;
        }
        let large_icon_path = save_notification_icon(n.large_icon_png.as_deref(), "large");
        let small_icon_path = save_notification_icon(n.small_icon_png.as_deref(), "small");
        emit_json(&DaemonEvent::NotificationPosted {
            key: n.key.unwrap_or_default(),
            package_name: n.package_name.unwrap_or_default(),
            app_name: n.app_name.unwrap_or_default(),
            title,
            text,
            can_reply,
            reply_action_index: 0,
            is_initial,
            large_icon_path,
            small_icon_path,
        });
    }
}

