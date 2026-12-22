//! `relay-daemon`: Persistent cross-device daemon for `Relay.app`.
//!
//! Coordinates:
//! 1. BLE Nearby Presence (`0xFCF1`) scanning via `RelayBridge scan`
//! 2. Instant Hotspot & Instant Wi-Fi (`nearby.sharedconnectivity`) probe + trigger + `CoreWLAN` join
//! 3. Persistent Wi-Fi LAN `DeviceLink` (`com.google.android.gms.dtdi`) for Notification Sync,
//!    QuickAccess `/sdcard` FileProvider, AppCast mirroring, and CDM Universal Clipboard / DND Sync.

#[path = "relay_daemon/ble.rs"]
mod ble;
#[path = "relay_daemon/devicelink_session.rs"]
mod devicelink_session;
#[path = "relay_daemon/keybox_sync.rs"]
mod keybox_sync;
#[path = "relay_daemon/protocol.rs"]
mod protocol;

use ble::{join_wifi_via_corewlan, run_tether_ble, scan_for_phone, TetherMode, TetherResult};
use devicelink_session::run_devicelink_session;
use keybox_sync::{
    default_data_dir, format_keybox_summary, local_mac_display_name, perform_cloud_sync_and_reload,
    perform_keybox_update_check,
};
use protocol::{
    emit_json, init_log_file, log_msg, ActiveAppCast, AppCastRpc, AvailableDeviceInfo,
    CredentialsFile, DaemonCommand, DaemonEvent, NotifAction, RelayConfig, SharedState,
};

use relay_core::appcast::{
    build_touch_frame, local_lan_ipv4, spawn_local_video_bridge, AppCastControlServer,
    AppCastTouchChannel, EstablishOpenScreenRequest, EstablishOpenScreenResponse,
    RemoteControlEvent, TouchPointer, TouchTombstone,
};
use relay_core::attestation::Keybox;
use relay_core::google_auth::{
    exchange_oauth_token, generate_android_id, write_secret_file, GoogleAccountSession,
};
use relay_core::openscreen::{run_openscreen_receiver, AppCastAudioFrame, AppCastVideoFrame};
use relay_core::presence::DerivedPresenceKey;
use relay_core::webdav::{serve_webdav, QuickAccessClient, QuickAccessRpc};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::{mpsc, oneshot, Mutex, RwLock};

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let fallback_creds_path = args
        .windows(2)
        .find(|w| w[0] == "--credentials")
        .map(|w| PathBuf::from(&w[1]));
    let data_dir = args
        .windows(2)
        .find(|w| w[0] == "--data-dir")
        .map(|w| PathBuf::from(&w[1]))
        .unwrap_or_else(default_data_dir);
    init_log_file(&data_dir);
    let mac_bridge = args
        .windows(2)
        .find(|w| w[0] == "--mac-bridge")
        .map(|w| w[1].clone())
        .unwrap_or_else(|| "./RelayBridge".to_string());
    let webdav_port: u16 = args
        .windows(2)
        .find(|w| w[0] == "--webdav-port")
        .and_then(|w| w[1].parse().ok())
        .unwrap_or(48921);
    let cli_keybox_path = args
        .windows(2)
        .find(|w| w[0] == "--keybox")
        .map(|w| PathBuf::from(&w[1]));
    let defer_ble = args.iter().any(|a| a == "--defer-ble");
    let ble_enabled = Arc::new(AtomicBool::new(!defer_ble));
    let ble_enable_notify = Arc::new(tokio::sync::Notify::new());
    let paused = Arc::new(AtomicBool::new(false));
    let pause_notify = Arc::new(tokio::sync::Notify::new());
    let fw_probe_task: Arc<Mutex<Option<tokio::task::JoinHandle<()>>>> = Arc::new(Mutex::new(None));

    let account_path = data_dir.join("account.json");
    let synced_creds_path = data_dir.join("credentials.json");
    let stored_keybox_path = data_dir.join("keybox.xml");
    let config_path = data_dir.join("config.json");

    let initial_config: RelayConfig = fs::read_to_string(&config_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();

    let initial_keybox: Option<Arc<Keybox>> = cli_keybox_path
        .as_ref()
        .and_then(|p| match Keybox::from_file(p) {
            Ok(kb) => {
                log_msg(format!(
                    "Loaded attestation keybox from {}: {}",
                    p.display(),
                    format_keybox_summary(&kb)
                ));
                Some(Arc::new(kb))
            }
            Err(e) => {
                log_msg(format!("Failed loading --keybox {}: {e}", p.display()));
                None
            }
        })
        .or_else(|| {
            if stored_keybox_path.exists() {
                match Keybox::from_file(&stored_keybox_path) {
                    Ok(kb) => {
                        log_msg(format!(
                            "Loaded stored attestation keybox: {}",
                            format_keybox_summary(&kb)
                        ));
                        Some(Arc::new(kb))
                    }
                    Err(e) => {
                        log_msg(format!(
                            "Failed loading stored keybox {}: {e}",
                            stored_keybox_path.display()
                        ));
                        None
                    }
                }
            } else {
                None
            }
        });
    let initial_kb_summary = initial_keybox.as_ref().map(|kb| format_keybox_summary(kb));
    let initial_kb_expired = initial_keybox.as_ref().map(|kb| kb.is_expired()).unwrap_or(false);
    let initial_kb_expires_at = initial_keybox
        .as_ref()
        .and_then(|kb| kb.summary().not_after_date.clone());
    if initial_kb_expired {
        log_msg(format!(
            "WARNING: Loaded attestation keybox is EXPIRED (expired {}). Replace keybox.xml in Settings.",
            initial_kb_expires_at.as_deref().unwrap_or("unknown date")
        ));
    }
    let keybox_slot = Arc::new(RwLock::new(initial_keybox));

    let initial_account: Option<GoogleAccountSession> = fs::read_to_string(&account_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok());

    // Load initial credentials from synced data_dir first, then optional --credentials fallback
    let load_creds = |p: &PathBuf| -> Option<CredentialsFile> {
        fs::read_to_string(p)
            .ok()
            .and_then(|s| serde_json::from_str::<CredentialsFile>(&s).ok())
    };
    let initial_cfg = load_creds(&synced_creds_path).or_else(|| {
        fallback_creds_path
            .as_ref()
            .and_then(load_creds)
    });

    let mac_name = local_mac_display_name();
    let (init_device_id, init_device_name, init_keys): (String, String, Vec<DerivedPresenceKey>) =
        if let Some(cfg) = initial_cfg {
            let keys: Vec<DerivedPresenceKey> = cfg
                .shared_credentials
                .iter()
                .filter_map(|c| c.derive_keys().ok())
                .collect();
            (cfg.device_id, cfg.device_name, keys)
        } else {
            let fallback_id = initial_account
                .as_ref()
                .and_then(|a| a.dusi.clone().or_else(|| Some(a.android_id.clone())))
                .unwrap_or_else(generate_android_id);
            (fallback_id, mac_name, Vec::new())
        };

    let init_key_count = init_keys.len();
    let derived_keys = Arc::new(RwLock::new(init_keys));
    let local_identity = Arc::new(RwLock::new((init_device_id, init_device_name)));
    let account_slot = Arc::new(Mutex::new(initial_account.clone()));

    let state = Arc::new(Mutex::new(SharedState {
        device_name: initial_config
            .preferred_device
            .clone()
            .unwrap_or_else(|| "Android Phone".into()),
        webdav_url: format!("http://127.0.0.1:{webdav_port}/"),
        signed_in: initial_account.is_some(),
        account_email: initial_account.as_ref().map(|a| a.email.clone()),
        credential_count: init_key_count,
        last_sync_unix: initial_account.as_ref().and_then(|a| a.last_sync_unix_secs),
        keybox_loaded: initial_kb_summary.is_some(),
        keybox_summary: initial_kb_summary,
        keybox_expired: initial_kb_expired,
        keybox_revoked: false,
        keybox_expires_at: initial_kb_expires_at,
        keybox_auto_update: initial_config.keybox_auto_update,
        preferred_device: initial_config.preferred_device,
        ..Default::default()
    }));
    state.lock().await.emit_status();

    // Start loopback FileProvider API + WebDAV server immediately on 127.0.0.1:<webdav_port>
    let dl_connected = Arc::new(AtomicBool::new(false));
    let just_joined_hotspot = Arc::new(AtomicBool::new(false));
    let (qa_tx, mut qa_rx) = mpsc::channel::<QuickAccessRpc>(64);
    let webdav_client = QuickAccessClient::new(qa_tx, dl_connected.clone());
    tokio::spawn(async move {
        if let Err(e) = serve_webdav(webdav_port, webdav_client).await {
            log_msg(format!("WebDAV server error: {e}"));
        }
    });
    log_msg(format!("FileProvider/WebDAV API listening on http://127.0.0.1:{webdav_port}/"));

    // Channels for UI commands
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<DaemonCommand>(64);
    let (notif_tx, mut notif_rx) = mpsc::channel::<NotifAction>(32);
    let (appcast_rpc_tx, mut appcast_rpc_rx) = mpsc::channel::<AppCastRpc>(16);
    let (cdm_clip_tx, mut cdm_clip_rx) = mpsc::channel::<String>(16);
    let (cdm_dnd_tx, mut cdm_dnd_rx) = mpsc::channel::<bool>(16);
    let (cancel_dl_tx, mut cancel_dl_rx) = mpsc::channel::<()>(4);
    let (kb_wake_tx, mut kb_wake_rx) = mpsc::channel::<()>(4);
    let crl_cache: Arc<Mutex<Option<(std::time::SystemTime, std::collections::HashSet<String>)>>> =
        Arc::new(Mutex::new(None));
    let active_appcast: Arc<Mutex<Option<ActiveAppCast>>> = Arc::new(Mutex::new(None));

    // Optional automatic keybox updater (only runs when user opts in via Settings toggle):
    // - Checks Google's passive public CRL every 6h (wall-clock, sleep-resilient)
    // - Only downloads from `evoker.qzz.io` when no keybox is installed, the current keybox
    //   expires in < 48h (or is expired), or any serial in the current chain is CRL-revoked.
    {
        let keybox_slot = keybox_slot.clone();
        let stored_keybox_path = stored_keybox_path.clone();
        let state = state.clone();
        let cancel_dl_tx = cancel_dl_tx.clone();
        let crl_cache = crl_cache.clone();
        tokio::spawn(async move {
            let mut last_check_wall: Option<std::time::SystemTime> = None;
            let _ = tokio::time::timeout(Duration::from_secs(6), kb_wake_rx.recv()).await;
            loop {
                let enabled = state.lock().await.keybox_auto_update;
                if enabled {
                    let due = last_check_wall
                        .and_then(|t| t.elapsed().ok())
                        .map(|d| d >= Duration::from_secs(6 * 3600))
                        .unwrap_or(true);
                    if due {
                        last_check_wall = Some(std::time::SystemTime::now());
                        match perform_keybox_update_check(
                            false,
                            &keybox_slot,
                            &stored_keybox_path,
                            &state,
                            &cancel_dl_tx,
                            &crl_cache,
                        )
                        .await
                        {
                            Ok(Some(msg)) => log_msg(format!("Auto keybox update: {msg}")),
                            Ok(None) => {}
                            Err(e) => {
                                log_msg(format!("Auto keybox check failed: {e}"));
                                // Retry sooner (30 min) on transient network errors
                                last_check_wall = std::time::SystemTime::now()
                                    .checked_sub(Duration::from_secs(5 * 3600 + 30 * 60));
                            }
                        }
                    }
                    // Poll wall-clock every 10 min (or wake immediately on toggle)
                    if tokio::time::timeout(Duration::from_secs(10 * 60), kb_wake_rx.recv())
                        .await
                        .is_ok()
                    {
                        last_check_wall = None;
                    }
                } else {
                    last_check_wall = None;
                    if kb_wake_rx.recv().await.is_none() {
                        break;
                    }
                }
            }
        });
    }

    // Periodic Google Cloud credential auto-refresh task (immediately on startup if signed in,
    // then whenever wall-clock age >= 12h — resilient across MacBook lid-closed sleep and well
    // before Google's 5-day SharedCredential expiration!)
    {
        let acct_slot = account_slot.clone();
        let account_path = account_path.clone();
        let synced_creds_path = synced_creds_path.clone();
        let derived_keys = derived_keys.clone();
        let local_identity = local_identity.clone();
        let state = state.clone();
        let cancel_dl_tx = cancel_dl_tx.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let mut first_run = true;
            loop {
                let acct_opt = acct_slot.lock().await.clone();
                if let Some(acct) = acct_opt {
                    let now_secs = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    let last_sync = acct.last_sync_unix_secs.unwrap_or(0);
                    let due = first_run || now_secs.saturating_sub(last_sync) >= 12 * 3600;
                    if due {
                        first_run = false;
                        let had_keys = !derived_keys.read().await.is_empty();
                        match perform_cloud_sync_and_reload(
                            &acct_slot,
                            &account_path,
                            &synced_creds_path,
                            &derived_keys,
                            &local_identity,
                            &state,
                        )
                        .await
                        {
                            Ok(_) => {
                                if !had_keys {
                                    let _ = cancel_dl_tx.try_send(());
                                }
                            }
                            Err(e) => {
                                log_msg(format!("Background Google credential sync failed: {e}"));
                                tokio::time::sleep(Duration::from_secs(30 * 60)).await;
                                continue;
                            }
                        }
                    }
                    // Poll wall-clock every 10 min so waking from long sleep triggers sync promptly
                    tokio::time::sleep(Duration::from_secs(10 * 60)).await;
                } else {
                    first_run = true;
                    tokio::time::sleep(Duration::from_secs(60)).await;
                }
            }
        });
    }

    // Stdin JSON command reader
    tokio::spawn(async move {
        let mut lines = BufReader::new(tokio::io::stdin()).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(cmd) = serde_json::from_str::<DaemonCommand>(trimmed) {
                let _ = cmd_tx.send(cmd).await;
            }
        }
        std::process::exit(0);
    });

    // BLE mutex so only one RelayBridge BLE session runs at a time
    let ble_lock = Arc::new(Mutex::new(()));

    // Spawn command handler (GoogleLogin, SyncCredentials, GoogleSignOut, Hotspot, Wi-Fi, Probe, Notif, Reconnect)
    {
        let state = state.clone();
        let ble_lock = ble_lock.clone();
        let mac_bridge = mac_bridge.clone();
        let local_identity = local_identity.clone();
        let keys_lock = derived_keys.clone();
        let acct_slot = account_slot.clone();
        let account_path = account_path.clone();
        let synced_creds_path = synced_creds_path.clone();
        let stored_keybox_path = stored_keybox_path.clone();
        let config_path = config_path.clone();
        let keybox_slot = keybox_slot.clone();
        let notif_tx = notif_tx.clone();
        let appcast_rpc_tx = appcast_rpc_tx.clone();
        let cdm_clip_tx = cdm_clip_tx.clone();
        let cdm_dnd_tx = cdm_dnd_tx.clone();
        let active_appcast = active_appcast.clone();
        let cancel_dl_tx = cancel_dl_tx.clone();
        let dl_connected = dl_connected.clone();
        let just_joined_hotspot = just_joined_hotspot.clone();
        let ble_enabled = ble_enabled.clone();
        let ble_enable_notify = ble_enable_notify.clone();
        let paused = paused.clone();
        let pause_notify = pause_notify.clone();
        tokio::spawn(async move {
            while let Some(cmd) = cmd_rx.recv().await {
                match cmd {
                    DaemonCommand::GoogleLogin { oauth_token } => {
                        {
                            let mut st = state.lock().await;
                            st.busy_action = Some("Signing in to Google...".into());
                            st.emit_status();
                        }
                        let android_id = generate_android_id();
                        let res = match exchange_oauth_token(&oauth_token, &android_id).await {
                            Ok(acct) => {
                                {
                                    let mut guard = acct_slot.lock().await;
                                    *guard = Some(acct);
                                }
                                perform_cloud_sync_and_reload(
                                    &acct_slot,
                                    &account_path,
                                    &synced_creds_path,
                                    &keys_lock,
                                    &local_identity,
                                    &state,
                                )
                                .await
                            }
                            Err(e) => Err(e),
                        };
                        {
                            let mut st = state.lock().await;
                            st.busy_action = None;
                            st.emit_status();
                        }
                        match res {
                            Ok((email, count)) => {
                                let _ = cancel_dl_tx.try_send(());
                                emit_json(&DaemonEvent::ActionResult {
                                    action: "google_login".into(),
                                    ok: true,
                                    message: format!("Signed in as {email} ({count} keys synced)"),
                                });
                            }
                            Err(e) => {
                                log_msg(format!("Google Sign-In failed: {e}"));
                                emit_json(&DaemonEvent::ActionResult {
                                    action: "google_login".into(),
                                    ok: false,
                                    message: e,
                                });
                            }
                        }
                    }
                    DaemonCommand::SyncCredentials => {
                        {
                            let mut st = state.lock().await;
                            st.busy_action = Some("Syncing Google credentials...".into());
                            st.emit_status();
                        }
                        let res = perform_cloud_sync_and_reload(
                            &acct_slot,
                            &account_path,
                            &synced_creds_path,
                            &keys_lock,
                            &local_identity,
                            &state,
                        )
                        .await;
                        {
                            let mut st = state.lock().await;
                            st.busy_action = None;
                            st.emit_status();
                        }
                        match res {
                            Ok((email, count)) => {
                                let _ = cancel_dl_tx.try_send(());
                                emit_json(&DaemonEvent::ActionResult {
                                    action: "sync_credentials".into(),
                                    ok: true,
                                    message: format!("Synced {count} keys for {email}"),
                                });
                            }
                            Err(e) => {
                                emit_json(&DaemonEvent::ActionResult {
                                    action: "sync_credentials".into(),
                                    ok: false,
                                    message: e,
                                });
                            }
                        }
                    }
                    DaemonCommand::GoogleSignOut => {
                        {
                            let mut guard = acct_slot.lock().await;
                            *guard = None;
                        }
                        let _ = fs::remove_file(&account_path);
                        let _ = fs::remove_file(&synced_creds_path);
                        let _ = fs::remove_file(&config_path);
                        {
                            let mut dk = keys_lock.write().await;
                            dk.clear();
                        }
                        {
                            let mut st = state.lock().await;
                            st.signed_in = false;
                            st.account_email = None;
                            st.credential_count = 0;
                            st.last_sync_unix = None;
                            st.available_devices.clear();
                            st.preferred_device = None;
                            st.ble_nearby = false;
                            st.devicelink_connected = false;
                            st.rssi = None;
                            st.battery_percent = None;
                            st.cell_provider = None;
                            st.hotspot_available = false;
                            st.hotspot_active = false;
                            st.hotspot_ssid = None;
                            st.wifi_share_available = false;
                            st.wifi_share_ssid = None;
                            st.wifi_share_password = None;
                            st.peripheral_id = None;
                            st.peer_key_seed = None;
                            st.emit_status();
                        }
                        let _ = cancel_dl_tx.try_send(());
                        log_msg("Signed out of Google Account and cleared local credentials");
                        emit_json(&DaemonEvent::ActionResult {
                            action: "google_sign_out".into(),
                            ok: true,
                            message: "Signed out of Google Account".into(),
                        });
                    }
                    DaemonCommand::DismissNotification { key } => {
                        let _ = notif_tx.send(NotifAction::Dismiss { key }).await;
                    }
                    DaemonCommand::ReplyNotification {
                        key,
                        action_index,
                        text,
                    } => {
                        let _ = notif_tx
                            .send(NotifAction::Reply {
                                key,
                                action_index: action_index.unwrap_or(0),
                                text,
                            })
                            .await;
                    }
                    DaemonCommand::Reconnect => {
                        if paused.load(Ordering::SeqCst) {
                            continue;
                        }
                        state.lock().await.peripheral_id = None;
                        let _ = cancel_dl_tx.try_send(());
                    }
                    DaemonCommand::ImportKeybox { path } => {
                        let res = fs::read_to_string(&path)
                            .map_err(|e| format!("Failed to read {path}: {e}"))
                            .and_then(|xml| {
                                let kb = Keybox::from_xml(&xml)
                                    .map_err(|e| format!("Invalid keybox XML: {e}"))?;
                                write_secret_file(&stored_keybox_path, xml.as_bytes())?;
                                Ok(kb)
                            });
                        match res {
                            Ok(kb) => {
                                let summary = format_keybox_summary(&kb);
                                let expired = kb.is_expired();
                                let expires_at = kb.summary().not_after_date.clone();
                                let key_ok = kb.summary().key_matches_cert0;
                                *keybox_slot.write().await = Some(Arc::new(kb));
                                {
                                    let mut st = state.lock().await;
                                    st.keybox_loaded = true;
                                    st.keybox_summary = Some(summary.clone());
                                    st.keybox_expired = expired;
                                    st.keybox_revoked = false;
                                    st.keybox_expires_at = expires_at.clone();
                                    if expired {
                                        st.attestation_sent = false;
                                    }
                                    st.emit_status();
                                }
                                if expired {
                                    log_msg(format!(
                                        "Imported attestation keybox is EXPIRED ({summary})"
                                    ));
                                } else if !key_ok {
                                    log_msg(format!(
                                        "Imported attestation keybox private key does not match cert0 ({summary})"
                                    ));
                                } else {
                                    log_msg(format!(
                                        "Imported attestation keybox ({summary}); reconnecting DeviceLink..."
                                    ));
                                }
                                let _ = cancel_dl_tx.try_send(());
                                emit_json(&DaemonEvent::ActionResult {
                                    action: "import_keybox".into(),
                                    ok: !expired && key_ok,
                                    message: if expired {
                                        format!(
                                            "Keybox expired on {}",
                                            expires_at.as_deref().unwrap_or("unknown date")
                                        )
                                    } else if !key_ok {
                                        "Keybox private key does not match certificate".into()
                                    } else {
                                        format!("Keybox loaded: {summary}")
                                    },
                                });
                            }
                            Err(e) => {
                                log_msg(format!("Import keybox failed: {e}"));
                                emit_json(&DaemonEvent::ActionResult {
                                    action: "import_keybox".into(),
                                    ok: false,
                                    message: e,
                                });
                            }
                        }
                    }
                    DaemonCommand::ClearKeybox => {
                        let _ = fs::remove_file(&stored_keybox_path);
                        *keybox_slot.write().await = None;
                        if let Some(ac) = active_appcast.lock().await.take() {
                            ac.shutdown().await;
                        }
                        {
                            let mut st = state.lock().await;
                            st.keybox_loaded = false;
                            st.keybox_summary = None;
                            st.keybox_expired = false;
                            st.keybox_revoked = false;
                            st.keybox_expires_at = None;
                            st.attestation_sent = false;
                            st.appcast_available = false;
                            st.appcast_active = false;
                            st.emit_status();
                        }
                        let _ = cancel_dl_tx.try_send(());
                        emit_json(&DaemonEvent::ActionResult {
                            action: "clear_keybox".into(),
                            ok: true,
                            message: "Removed attestation keybox".into(),
                        });
                    }
                    DaemonCommand::SetKeyboxAutoUpdate { enabled } => {
                        let pref = {
                            let mut st = state.lock().await;
                            st.keybox_auto_update = enabled;
                            st.emit_status();
                            st.preferred_device.clone()
                        };
                        let cfg = RelayConfig {
                            preferred_device: pref,
                            keybox_auto_update: enabled,
                        };
                        if let Ok(bytes) = serde_json::to_vec_pretty(&cfg) {
                            let _ = write_secret_file(&config_path, &bytes);
                        }
                        log_msg(format!(
                            "Automatic keybox updates {}",
                            if enabled { "enabled" } else { "disabled" }
                        ));
                        if enabled {
                            let _ = kb_wake_tx.try_send(());
                        }
                    }
                    DaemonCommand::UpdateKeyboxNow => {
                        let keybox_slot = keybox_slot.clone();
                        let stored_keybox_path = stored_keybox_path.clone();
                        let state = state.clone();
                        let cancel_dl_tx = cancel_dl_tx.clone();
                        let crl_cache = crl_cache.clone();
                        tokio::spawn(async move {
                            {
                                let mut st = state.lock().await;
                                st.busy_action = Some("Checking for keybox update…".into());
                                st.emit_status();
                            }
                            let res = perform_keybox_update_check(
                                true,
                                &keybox_slot,
                                &stored_keybox_path,
                                &state,
                                &cancel_dl_tx,
                                &crl_cache,
                            )
                            .await;
                            {
                                let mut st = state.lock().await;
                                st.busy_action = None;
                                st.emit_status();
                            }
                            match res {
                                Ok(Some(msg)) => {
                                    log_msg(format!("Manual keybox update: {msg}"));
                                    emit_json(&DaemonEvent::ActionResult {
                                        action: "update_keybox".into(),
                                        ok: true,
                                        message: msg,
                                    });
                                }
                                Ok(None) => {
                                    emit_json(&DaemonEvent::ActionResult {
                                        action: "update_keybox".into(),
                                        ok: true,
                                        message: "Keybox is already up to date".into(),
                                    });
                                }
                                Err(e) => {
                                    log_msg(format!("Manual keybox update failed: {e}"));
                                    emit_json(&DaemonEvent::ActionResult {
                                        action: "update_keybox".into(),
                                        ok: false,
                                        message: e,
                                    });
                                }
                            }
                        });
                    }
                    DaemonCommand::EnableBle => {
                        if !ble_enabled.swap(true, Ordering::SeqCst) {
                            log_msg("Bluetooth authorized; enabling BLE discovery");
                            ble_enable_notify.notify_waiters();
                        }
                    }
                    DaemonCommand::SetPaused { paused: should_pause } => {
                        let prev = paused.swap(should_pause, Ordering::SeqCst);
                        if should_pause && !prev {
                            log_msg("Pausing daemon (Mac sleeping or locked)");
                            if let Some(ac) = active_appcast.lock().await.take() {
                                ac.shutdown().await;
                            }
                            let _ = cancel_dl_tx.try_send(());
                            let mut st = state.lock().await;
                            st.ble_nearby = false;
                            st.devicelink_connected = false;
                            st.lan_connecting = false;
                            st.appcast_active = false;
                            st.emit_status();
                        } else if !should_pause && prev {
                            log_msg("Resuming daemon (Mac awake and unlocked)");
                            state.lock().await.peripheral_id = None;
                            pause_notify.notify_waiters();
                        }
                    }
                    DaemonCommand::ProbeFirewall => {
                        let fw_slot = fw_probe_task.clone();
                        let mut guard = fw_slot.lock().await;
                        if let Some(prev) = guard.take() {
                            prev.abort();
                        }
                        let handle = tokio::spawn(async move {
                            // Bind real non-loopback TCP + UDP sockets (matching AppCast's LAN bind)
                            // and hold them open for up to 30s (or until StopFirewallProbe) so macOS
                            // Application Firewall presents and keeps its native "Allow incoming
                            // network connections" dialog on screen until the user clicks Allow.
                            let bind_ip = local_lan_ipv4(None);
                            let tcp = tokio::net::TcpListener::bind((bind_ip, 0)).await.ok();
                            let udp = tokio::net::UdpSocket::bind((bind_ip, 0)).await.ok();
                            if let Some(ref listener) = tcp {
                                if let Ok(addr) = listener.local_addr() {
                                    // Trigger an actual incoming connect to the non-loopback address
                                    // so ALF evaluates the process even if listen() alone is deferred.
                                    tokio::spawn(async move {
                                        let _ = tokio::time::timeout(
                                            Duration::from_secs(2),
                                            tokio::net::TcpStream::connect(addr),
                                        )
                                        .await;
                                    });
                                }
                            }
                            log_msg(format!(
                                "Firewall probe listening on {bind_ip} (tcp={} udp={})",
                                tcp.is_some(),
                                udp.is_some()
                            ));
                            tokio::time::sleep(Duration::from_secs(30)).await;
                            drop(tcp);
                            drop(udp);
                        });
                        *guard = Some(handle);
                    }
                    DaemonCommand::StopFirewallProbe => {
                        if let Some(prev) = fw_probe_task.lock().await.take() {
                            prev.abort();
                        }
                    }
                    DaemonCommand::TriggerAppcastSetup => {
                        let (tx, rx) = oneshot::channel();
                        if appcast_rpc_tx
                            .send(AppCastRpc::TriggerSetup { reply: tx })
                            .await
                            .is_ok()
                        {
                            match tokio::time::timeout(Duration::from_secs(15), rx).await {
                                Ok(Ok(Ok(()))) => emit_json(&DaemonEvent::ActionResult {
                                    action: "trigger_appcast_setup".into(),
                                    ok: true,
                                    message: "Check your Android phone to approve App Mirroring setup".into(),
                                }),
                                Ok(Ok(Err(e))) => emit_json(&DaemonEvent::ActionResult {
                                    action: "trigger_appcast_setup".into(),
                                    ok: false,
                                    message: e,
                                }),
                                _ => emit_json(&DaemonEvent::ActionResult {
                                    action: "trigger_appcast_setup".into(),
                                    ok: false,
                                    message: "Timed out triggering AppCast setup on phone".into(),
                                }),
                            }
                        }
                    }
                    DaemonCommand::ListApps => {
                        let (tx, rx) = oneshot::channel();
                        if appcast_rpc_tx
                            .send(AppCastRpc::GetAppList { reply: tx })
                            .await
                            .is_ok()
                        {
                            match tokio::time::timeout(Duration::from_secs(15), rx).await {
                                Ok(Ok(Ok(apps))) => {
                                    log_msg(format!("Listed {} apps from AppCastService", apps.len()));
                                    emit_json(&DaemonEvent::AppList { apps });
                                }
                                Ok(Ok(Err(e))) => emit_json(&DaemonEvent::ActionResult {
                                    action: "list_apps".into(),
                                    ok: false,
                                    message: e,
                                }),
                                _ => emit_json(&DaemonEvent::ActionResult {
                                    action: "list_apps".into(),
                                    ok: false,
                                    message: "Timed out fetching app list (is DeviceLink + keybox connected?)".into(),
                                }),
                            }
                        }
                    }
                    DaemonCommand::FetchIcons { packages } => {
                        let rpc_tx = appcast_rpc_tx.clone();
                        let icons_dir = data_dir.join("icons");
                        let st_clone = state.clone();
                        tokio::spawn(async move {
                            let _ = fs::create_dir_all(&icons_dir);
                            for pkg in packages {
                                if !st_clone.lock().await.appcast_available {
                                    break;
                                }
                                let safe_name: String = pkg
                                    .chars()
                                    .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '_' || *c == '-')
                                    .collect();
                                if safe_name.is_empty() {
                                    continue;
                                }
                                let dest = icons_dir.join(format!("{safe_name}.png"));
                                if dest.metadata().map(|m| m.len() > 64).unwrap_or(false) {
                                    emit_json(&DaemonEvent::AppIcon {
                                        package_name: pkg,
                                        path: dest.to_string_lossy().into_owned(),
                                    });
                                    continue;
                                }
                                let (tx, rx) = oneshot::channel();
                                if rpc_tx
                                    .send(AppCastRpc::GetIcon {
                                        package_name: pkg.clone(),
                                        reply: tx,
                                    })
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                                match tokio::time::timeout(Duration::from_secs(5), rx).await {
                                    Ok(Ok(Ok(bytes))) => {
                                        if bytes.len() > 64 && fs::write(&dest, &bytes).is_ok() {
                                            log_msg(format!("GetIcon({pkg}) ok: {} bytes", bytes.len()));
                                            emit_json(&DaemonEvent::AppIcon {
                                                package_name: pkg,
                                                path: dest.to_string_lossy().into_owned(),
                                            });
                                        } else {
                                            log_msg(format!("GetIcon({pkg}) empty/short: {} bytes", bytes.len()));
                                        }
                                    }
                                    Ok(Ok(Err(e))) => {
                                        log_msg(format!("GetIcon({pkg}) err: {e}"));
                                    }
                                    Ok(Err(_)) => {
                                        log_msg(format!("GetIcon({pkg}) channel closed"));
                                        break;
                                    }
                                    Err(_) => {
                                        log_msg(format!("GetIcon({pkg}) timed out (5s)"));
                                    }
                                }
                                tokio::time::sleep(Duration::from_millis(15)).await;
                            }
                        });
                    }
                    DaemonCommand::StartAppcast {
                        package_name,
                        notification_key,
                        width,
                        height,
                        dpi,
                    } => {
                        let notif_key = notification_key.filter(|k| !k.is_empty());
                        // Fast path: if an AppCast session is ALREADY active, switch apps/notifications
                        // directly on the existing encrypted TCP control channel (instant, zero teardown race!).
                        let reuse_tx = active_appcast
                            .lock()
                            .await
                            .as_ref()
                            .map(|ac| ac.control_tx.clone());
                        if let Some(ctrl_tx) = reuse_tx {
                            let send_res = if let Some(ref nk) = notif_key {
                                ctrl_tx.launch_notification(nk, -1).await
                            } else {
                                ctrl_tx.launch_app(&package_name).await
                            };
                            if send_res.is_ok() {
                                if let Some(ref nk) = notif_key {
                                    log_msg(format!(
                                        "Switched active AppCast session to notification ({nk}) via LaunchNotification"
                                    ));
                                } else {
                                    log_msg(format!(
                                        "Switched active AppCast session to {package_name} via LaunchApp"
                                    ));
                                }
                                continue;
                            }
                        }

                        // Wait briefly if DeviceLink is mid-reconnect so we never fire
                        // EstablishOpenScreenConnection before AppCastService unlocks!
                        let wait_deadline = tokio::time::Instant::now() + Duration::from_secs(12);
                        while !state.lock().await.appcast_available {
                            if tokio::time::Instant::now() >= wait_deadline {
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(200)).await;
                        }
                        if !state.lock().await.appcast_available {
                            let msg = "AppCastService not ready yet (DeviceLink reconnecting)".to_string();
                            log_msg(format!("StartAppcast skipped: {msg}"));
                            emit_json(&DaemonEvent::ActionResult {
                                action: "start_appcast".into(),
                                ok: false,
                                message: msg,
                            });
                            continue;
                        }

                        // Tear down any stale AppCast session cleanly (explicit TCP FIN + await task drop)
                        let had_prev = active_appcast.lock().await.take();
                        if let Some(prev) = had_prev {
                            prev.shutdown().await;
                            {
                                let mut st = state.lock().await;
                                st.appcast_active = false;
                                st.emit_status();
                            }
                            tokio::time::sleep(Duration::from_millis(250)).await;
                        }

                        let req_w = width.unwrap_or(864).max(240);
                        let req_h = height.unwrap_or(1920).max(320);
                        let req_dpi = dpi.unwrap_or(360).max(120);
                        let peer_hint = state.lock().await.peer_lan_addr;
                        let local_ip = local_lan_ipv4(peer_hint);
                        let local_ip_str = local_ip.to_string();

                        let setup_res: Result<(u16, String, ActiveAppCast), String> = async {
                            let video_udp = tokio::net::UdpSocket::bind((local_ip, 0))
                                .await
                                .map_err(|e| format!("bind OpenScreen UDP on {local_ip}: {e}"))?;
                            let video_udp_port = video_udp
                                .local_addr()
                                .map_err(|e| format!("video_udp local_addr: {e}"))?
                                .port();
                            let ctrl_srv = AppCastControlServer::bind(local_ip).await?;
                            let touch_chan = Arc::new(AppCastTouchChannel::bind(local_ip).await?);

                            let est_req = EstablishOpenScreenRequest {
                                receiver_ip: Some(local_ip_str.clone()),
                                receiver_udp_port: Some(video_udp_port as i32),
                                width: Some(req_w),
                                height: Some(req_h),
                                dpi: Some(req_dpi),
                                supported_video_codecs: vec![
                                    "video/avc".to_string(),
                                    "video/hevc".to_string(),
                                ],
                                control_socket: Some(ctrl_srv.endpoint_info(&local_ip_str)),
                                touch_socket: Some(touch_chan.endpoint_info(&local_ip_str)),
                                extra: Vec::new(),
                            };

                            log_msg(format!(
                                "Starting AppCast listeners on {local_ip_str} (video_udp={video_udp_port}, ctrl_tcp={}, touch_udp={})",
                                ctrl_srv.local_port, touch_chan.local_port
                            ));

                            let (rpc_tx, rpc_rx) = oneshot::channel();
                            appcast_rpc_tx
                                .send(AppCastRpc::EstablishOpenScreen {
                                    req: est_req,
                                    reply: rpc_tx,
                                })
                                .await
                                .map_err(|_| "DeviceLink RPC channel closed".to_string())?;

                            // IMPORTANT (`ktf.java:36`, `kts.java:24`): The phone connects to our
                            // TCP control socket and completes the UDP_EMISSARY handshake *during*
                            // EstablishOpenScreenConnection before returning the RPC response!
                            // Validate non-empty response inside `rpc_fut` so an immediate empty `kdl`
                            // failure from the phone cancels `accept()` immediately instead of timing out.
                            let rpc_fut = async {
                                let resp = tokio::time::timeout(Duration::from_secs(15), rpc_rx)
                                    .await
                                    .map_err(|_| "Timed out waiting for EstablishOpenScreenConnection".to_string())?
                                    .map_err(|_| "EstablishOpenScreenConnection dropped".to_string())??;
                                let sip = resp.sender_ip.as_deref().unwrap_or("");
                                let sport = resp.sender_udp_port.unwrap_or(0);
                                if sip.is_empty() || sport <= 0 {
                                    return Err(
                                        "Phone returned empty OpenScreen sender endpoint (check firewall or approve App Mirroring setup on phone)".into(),
                                    );
                                }
                                log_msg(format!(
                                    "EstablishOpenScreenConnection RPC returned {sip}:{sport}"
                                ));
                                Ok::<EstablishOpenScreenResponse, String>(resp)
                            };

                            let ctrl_fut = async {
                                let conn = ctrl_srv.accept().await?;
                                log_msg("AppCast control TCP accepted from phone");
                                Ok::<_, String>(conn)
                            };

                            let touch_fut = async {
                                let peer = touch_chan.wait_handshake().await?;
                                log_msg(format!("AppCast UDP_EMISSARY handshake ok ({peer})"));
                                Ok::<_, String>(peer)
                            };

                            let (resp, mut ctrl_conn, touch_peer) = tokio::try_join!(
                                rpc_fut,
                                ctrl_fut,
                                touch_fut,
                            )?;

                            let sender_ip_str = resp.sender_ip.unwrap_or_default();
                            let sender_port = resp.sender_udp_port.unwrap_or(0) as u16;
                            let base_ssrc = resp.base_ssrc.unwrap_or(0) as u32;
                            let selected_codec = resp
                                .selected_codec
                                .filter(|s| !s.is_empty())
                                .unwrap_or_else(|| "video/avc".to_string());
                            let sender_ip: std::net::IpAddr = sender_ip_str
                                .parse()
                                .map_err(|e| format!("Invalid sender IP {sender_ip_str}: {e}"))?;
                            let sender_addr = std::net::SocketAddr::new(sender_ip, sender_port);
                            log_msg(format!(
                                "OpenScreen established: sender={sender_addr} base_ssrc={base_ssrc} codec={selected_codec} local={local_ip_str}:{video_udp_port} touch_peer={touch_peer}"
                            ));

                            let ctrl_tx = ctrl_conn.tx_handle();
                            if let Some(ref nk) = notif_key {
                                ctrl_tx.launch_notification(nk, -1).await?;
                                log_msg(format!("Sent LaunchNotification({nk}, -1) over AppCast control channel"));
                            } else {
                                ctrl_tx.launch_app(&package_name).await?;
                                log_msg(format!("Sent LaunchApp({package_name}) over AppCast control channel"));
                            }

                            let (video_tx, video_rx) = mpsc::channel::<AppCastVideoFrame>(64);
                            let (audio_tx, audio_rx) = mpsc::channel::<AppCastAudioFrame>(128);
                            let (_pli_tx, pli_rx) = mpsc::channel::<()>(8);
                            let (stop_tx, stop_rx) = oneshot::channel::<()>();
                            let is_hevc = selected_codec.contains("hevc");
                            let (bridge_port, video_bridge_task) =
                                spawn_local_video_bridge(is_hevc, video_rx, audio_rx).await?;

                            let openscreen_task = tokio::spawn(run_openscreen_receiver(
                                Arc::new(video_udp),
                                sender_addr,
                                base_ssrc,
                                video_tx,
                                audio_tx,
                                pli_rx,
                                stop_rx,
                            ));

                            let state_for_ctrl = state.clone();
                            let active_for_ctrl = active_appcast.clone();
                            let control_rx_task = tokio::spawn(async move {
                                // Matches Googlebook client `kku.java:62-68`:
                                // Android sends an empty ActivityChanged once on startup before the
                                // first activity appears, then sends an empty ActivityChanged again
                                // when `VirtualDeviceManager.ActivityListener.onDisplayEmpty` fires
                                // (e.g. pressing Back from the root activity). Closing the session
                                // on empty-after-active prevents getting stuck on a black screen.
                                let mut has_seen_activity = false;
                                loop {
                                    match ctrl_conn.recv_event().await {
                                        Ok(Some(RemoteControlEvent::ActivityChanged {
                                            package_name,
                                            class_name,
                                            ..
                                        })) => {
                                            if !package_name.is_empty() && !class_name.is_empty() {
                                                has_seen_activity = true;
                                                emit_json(&DaemonEvent::AppcastActivity {
                                                    package_name,
                                                    class_name,
                                                });
                                            } else if has_seen_activity {
                                                log_msg("AppCast display became empty (app closed); ending session");
                                                {
                                                    let mut st = state_for_ctrl.lock().await;
                                                    st.appcast_active = false;
                                                    st.emit_status();
                                                }
                                                emit_json(&DaemonEvent::AppcastStopped {
                                                    reason: "App closed on phone".into(),
                                                });
                                                if let Some(ac) = active_for_ctrl.lock().await.take() {
                                                    ac.shutdown_from_control_rx().await;
                                                }
                                                break;
                                            }
                                        }
                                        Ok(Some(RemoteControlEvent::ClipboardChanged { items })) => {
                                            if let Some(first) = items.into_iter().next() {
                                                if !first.is_empty() {
                                                    emit_json(&DaemonEvent::AppcastClipboard {
                                                        text: first,
                                                    });
                                                }
                                            }
                                        }
                                        Ok(Some(RemoteControlEvent::SessionEnded)) => {
                                            log_msg("Phone ended AppCast session");
                                            {
                                                let mut st = state_for_ctrl.lock().await;
                                                st.appcast_active = false;
                                                st.emit_status();
                                            }
                                            emit_json(&DaemonEvent::AppcastStopped {
                                                reason: "Session ended on phone".into(),
                                            });
                                            if let Some(ac) = active_for_ctrl.lock().await.take() {
                                                ac.shutdown_from_control_rx().await;
                                            }
                                            break;
                                        }
                                        Ok(None) => {}
                                        Err(e) => {
                                            log_msg(format!("AppCast control channel closed: {e}"));
                                            {
                                                let mut st = state_for_ctrl.lock().await;
                                                st.appcast_active = false;
                                                st.emit_status();
                                            }
                                            emit_json(&DaemonEvent::AppcastStopped {
                                                reason: "Control connection closed".into(),
                                            });
                                            if let Some(ac) = active_for_ctrl.lock().await.take() {
                                                ac.shutdown_from_control_rx().await;
                                            }
                                            break;
                                        }
                                    }
                                }
                            });

                            Ok((
                                bridge_port,
                                selected_codec,
                                ActiveAppCast {
                                    control_tx: ctrl_tx,
                                    touch: touch_chan,
                                    stop_openscreen: Some(stop_tx),
                                    video_bridge_task,
                                    control_rx_task,
                                    openscreen_task,
                                    touch_seq: 0,
                                    next_stream_id: 1,
                                    active_pointer: None,
                                },
                            ))
                        }
                        .await;

                        match setup_res {
                            Ok((video_port, codec, runtime)) => {
                                *active_appcast.lock().await = Some(runtime);
                                {
                                    let mut st = state.lock().await;
                                    st.appcast_active = true;
                                    st.emit_status();
                                }
                                emit_json(&DaemonEvent::AppcastStarted {
                                    package_name,
                                    video_port,
                                    codec,
                                    width: req_w,
                                    height: req_h,
                                });
                            }
                            Err(e) => {
                                log_msg(format!("StartAppcast failed: {e}"));
                                if e.contains("Timed out") {
                                    log_msg("AppCast connection timed out; recycling stale DeviceLink...");
                                    let _ = cancel_dl_tx.try_send(());
                                }
                                emit_json(&DaemonEvent::ActionResult {
                                    action: "start_appcast".into(),
                                    ok: false,
                                    message: e,
                                });
                            }
                        }
                    }
                    DaemonCommand::StopAppcast => {
                        if let Some(ac) = active_appcast.lock().await.take() {
                            log_msg("Stopping active AppCast session (sending TCP FIN)...");
                            ac.shutdown().await;
                        }
                        {
                            let mut st = state.lock().await;
                            st.appcast_active = false;
                            st.emit_status();
                        }
                        emit_json(&DaemonEvent::AppcastStopped {
                            reason: "Stopped by user".into(),
                        });
                    }
                    DaemonCommand::AppcastTouch {
                        action,
                        x,
                        y,
                        view_width: _,
                        view_height: _,
                    } => {
                        let mut guard = active_appcast.lock().await;
                        if let Some(ref mut ac) = *guard {
                            ac.touch_seq += 1;
                            let seq = ac.touch_seq;
                            let mut pointers = Vec::new();
                            let mut tombstones = Vec::new();
                            match action.as_str() {
                                "down" => {
                                    let sid = ac.next_stream_id;
                                    ac.next_stream_id = ac.next_stream_id.wrapping_add(1).max(1);
                                    ac.active_pointer = Some((sid, x, y));
                                    pointers.push(TouchPointer {
                                        stream_id: sid,
                                        pointer_id: 0,
                                        tool_type: 1,
                                        button_state: 1,
                                        x,
                                        y,
                                        pressure: 1.0,
                                        down_x: x,
                                        down_y: y,
                                    });
                                }
                                "move" => {
                                    if let Some((sid, dx, dy)) = ac.active_pointer {
                                        pointers.push(TouchPointer {
                                            stream_id: sid,
                                            pointer_id: 0,
                                            tool_type: 1,
                                            button_state: 1,
                                            x,
                                            y,
                                            pressure: 1.0,
                                            down_x: dx,
                                            down_y: dy,
                                        });
                                    }
                                }
                                _ => {
                                    // "up" / "cancel"
                                    if let Some((sid, _, _)) = ac.active_pointer.take() {
                                        tombstones.push(TouchTombstone {
                                            stream_id: sid,
                                            pointer_id: 0,
                                            x,
                                            y,
                                        });
                                    }
                                }
                            }
                            // IMPORTANT (`kbb.java:238-293`): slots 2 & 3 are scroll_x/scroll_y
                            // and MUST be 0.0 for touch events!
                            let fb = build_touch_frame(
                                seq,
                                0.0,
                                0.0,
                                0,
                                &pointers,
                                &tombstones,
                                None,
                            );
                            let touch = ac.touch.clone();
                            drop(guard);
                            let _ = touch.send_touch_flatbuf(&fb).await;
                        }
                    }
                    DaemonCommand::AppcastScroll {
                        delta_x,
                        delta_y,
                        x,
                        y,
                    } => {
                        let mut guard = active_appcast.lock().await;
                        if let Some(ref mut ac) = *guard {
                            ac.touch_seq += 1;
                            let seq = ac.touch_seq;
                            let fb = build_touch_frame(
                                seq,
                                delta_x,
                                delta_y,
                                0,
                                &[],
                                &[],
                                Some((x, y)),
                            );
                            let touch = ac.touch.clone();
                            drop(guard);
                            let _ = touch.send_touch_flatbuf(&fb).await;
                        }
                    }
                    DaemonCommand::AppcastKey { keycode, action } => {
                        let tx_opt = active_appcast
                            .lock()
                            .await
                            .as_ref()
                            .map(|ac| ac.control_tx.clone());
                        if let Some(tx) = tx_opt {
                            let _ = tx.send_key_event(keycode, action).await;
                        }
                    }
                    DaemonCommand::AppcastBack => {
                        let tx_opt = active_appcast
                            .lock()
                            .await
                            .as_ref()
                            .map(|ac| ac.control_tx.clone());
                        if let Some(tx) = tx_opt {
                            let _ = tx.send_back().await;
                        }
                    }
                    DaemonCommand::AppcastResize { width, height, dpi } => {
                        let tx_opt = active_appcast
                            .lock()
                            .await
                            .as_ref()
                            .map(|ac| ac.control_tx.clone());
                        if let Some(tx) = tx_opt {
                            let _ = tx.resize_display(width, height, dpi).await;
                        }
                    }
                    DaemonCommand::AppcastClipboard { text } => {
                        let tx_opt = active_appcast
                            .lock()
                            .await
                            .as_ref()
                            .map(|ac| ac.control_tx.clone());
                        if let Some(tx) = tx_opt {
                            let _ = tx.send_clipboard(&text).await;
                        }
                    }
                    DaemonCommand::SendClipboard { text } => {
                        if !text.is_empty() && text.len() <= 256 * 1024 {
                            let _ = cdm_clip_tx.try_send(text);
                        }
                    }
                    DaemonCommand::SendDnd { active } => {
                        let _ = cdm_dnd_tx.try_send(active);
                    }
                    DaemonCommand::SelectDevice { device_name } => {
                        let cleaned = device_name
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty());
                        let auto_upd = state.lock().await.keybox_auto_update;
                        let cfg = RelayConfig {
                            preferred_device: cleaned.clone(),
                            keybox_auto_update: auto_upd,
                        };
                        if let Ok(bytes) = serde_json::to_vec_pretty(&cfg) {
                            let _ = write_secret_file(&config_path, &bytes);
                        }
                        {
                            let mut st = state.lock().await;
                            st.preferred_device = cleaned.clone();
                            st.peripheral_id = None;
                            st.peer_key_seed = None;
                            st.ble_nearby = false;
                            st.devicelink_connected = false;
                            if let Some(ref name) = cleaned {
                                st.device_name = name.clone();
                            } else {
                                st.device_name = st
                                    .available_devices
                                    .iter()
                                    .find(|d| d.form_factor == "phone")
                                    .map(|d| d.name.clone())
                                    .unwrap_or_else(|| "Android Phone".into());
                            }
                            st.emit_status();
                        }
                        log_msg(format!(
                            "Target device selection updated to: {}",
                            cleaned.as_deref().unwrap_or("Automatic (Prefer Phone)")
                        ));
                        let _ = cancel_dl_tx.try_send(());
                    }
                    DaemonCommand::ConnectPhoneWifi => {
                        let (ssid_opt, pass_opt) = {
                            let mut st = state.lock().await;
                            st.busy_action = Some("Connecting to phone Wi-Fi...".into());
                            st.emit_status();
                            (st.wifi_share_ssid.clone(), st.wifi_share_password.clone())
                        };
                        let res = match (ssid_opt, pass_opt) {
                            (Some(ssid), Some(pass)) => {
                                join_wifi_via_corewlan(&mac_bridge, &ssid, &pass)
                                    .await
                                    .map(|()| format!("Connected to {ssid}"))
                            }
                            _ => Err("No shared Wi-Fi credentials cached".into()),
                        };
                        {
                            let mut st = state.lock().await;
                            st.busy_action = None;
                            st.emit_status();
                        }
                        match res {
                            Ok(m) => emit_json(&DaemonEvent::ActionResult {
                                action: "connect_phone_wifi".into(),
                                ok: true,
                                message: m,
                            }),
                            Err(e) => emit_json(&DaemonEvent::ActionResult {
                                action: "connect_phone_wifi".into(),
                                ok: false,
                                message: e,
                            }),
                        }
                    }
                    DaemonCommand::ProbeTether
                    | DaemonCommand::StartHotspot
                    | DaemonCommand::StopHotspot => {
                        let mode = match cmd {
                            DaemonCommand::StartHotspot => TetherMode::StartHotspot,
                            DaemonCommand::StopHotspot => TetherMode::StopHotspot,
                            _ => TetherMode::Probe,
                        };
                        let keys = keys_lock.read().await.clone();
                        let (device_id, device_name) = local_identity.read().await.clone();
                        let _guard = ble_lock.lock().await;
                        {
                            let mut st = state.lock().await;
                            st.busy_action = Some(match mode {
                                TetherMode::StartHotspot => "Starting Instant Hotspot...".into(),
                                TetherMode::StopHotspot => "Stopping Instant Hotspot...".into(),
                                TetherMode::Probe => "Refreshing phone status...".into(),
                            });
                            st.emit_status();
                        }

                        // For StartHotspot / StopHotspot, try the cached BLE peripheral first to
                        // skip the ~1.5-2s BLE scan! Fall back to a fresh scan if RPA rotated.
                        let cached_target = if mode != TetherMode::Probe {
                            let st = state.lock().await;
                            match (&st.peripheral_id, st.peer_key_seed) {
                                (Some(pid), Some(ks)) => Some((pid.clone(), ks)),
                                _ => None,
                            }
                        } else {
                            None
                        };

                        let tether_outcome: Result<TetherResult, String> =
                            if let Some((pid, ks)) = cached_target {
                                match run_tether_ble(
                                    &mac_bridge,
                                    &pid,
                                    &device_id,
                                    &device_name,
                                    ks,
                                    mode,
                                )
                                .await
                                {
                                    Ok(tr) => Ok(tr),
                                    Err(first_err) => {
                                        log_msg(format!(
                                            "Cached BLE tether failed ({first_err}); rescanning..."
                                        ));
                                        let pref = state.lock().await.preferred_device.clone();
                                        if let Some(peer) =
                                            scan_for_phone(&mac_bridge, &keys, 5, pref.as_deref()).await
                                        {
                                            {
                                                let mut st = state.lock().await;
                                                st.peripheral_id =
                                                    Some(peer.peripheral_id.clone());
                                                st.device_name = peer.device_name.clone();
                                                st.peer_device_id = peer.device_id.clone();
                                                st.peer_key_seed = Some(peer.key_seed);
                                                st.ble_nearby = true;
                                                st.rssi = Some(peer.rssi);
                                                st.instant_hotspot_flag =
                                                    peer.instant_hotspot_available;
                                            }
                                            run_tether_ble(
                                                &mac_bridge,
                                                &peer.peripheral_id,
                                                &device_id,
                                                &device_name,
                                                peer.key_seed,
                                                mode,
                                            )
                                            .await
                                        } else {
                                            Err("Phone not found over BLE".into())
                                        }
                                    }
                                }
                            } else if let Some(peer) = {
                                let pref = state.lock().await.preferred_device.clone();
                                scan_for_phone(&mac_bridge, &keys, 5, pref.as_deref()).await
                            } {
                                {
                                    let mut st = state.lock().await;
                                    st.peripheral_id = Some(peer.peripheral_id.clone());
                                    st.device_name = peer.device_name.clone();
                                    st.peer_device_id = peer.device_id.clone();
                                    st.peer_key_seed = Some(peer.key_seed);
                                    st.ble_nearby = true;
                                    st.rssi = Some(peer.rssi);
                                    st.instant_hotspot_flag = peer.instant_hotspot_available;
                                }
                                if mode == TetherMode::Probe && !peer.instant_hotspot_available {
                                    let mut st = state.lock().await;
                                    st.hotspot_available = false;
                                    st.hotspot_active = false;
                                    st.hotspot_ssid = None;
                                    st.wifi_share_available = false;
                                    st.wifi_share_ssid = None;
                                    st.wifi_share_password = None;
                                    st.battery_percent = None;
                                    st.battery_updated_at = None;
                                    st.cell_provider = None;
                                    log_msg("Phone not advertising Instant Hotspot/Wi-Fi right now");
                                    Err("__SKIP_PROBE__".into())
                                } else {
                                    run_tether_ble(
                                        &mac_bridge,
                                        &peer.peripheral_id,
                                        &device_id,
                                        &device_name,
                                        peer.key_seed,
                                        mode,
                                    )
                                    .await
                                }
                            } else {
                                Err("Phone not found over BLE".into())
                            };

                        let action_res = match tether_outcome {
                            Err(e) if e == "__SKIP_PROBE__" => {
                                Ok("Status updated".into())
                            }
                            Ok(tr) => {
                                if mode == TetherMode::StopHotspot {
                                    {
                                        let mut st = state.lock().await;
                                        st.hotspot_active = false;
                                        st.hotspot_ssid = None;
                                    }
                                    log_msg("Sent DisconnectTetheringRequest (type=5) to phone");
                                    Ok("Instant Hotspot stopped".into())
                                } else {
                                    {
                                        let mut st = state.lock().await;
                                        if tr.battery_percent.is_some() {
                                            st.battery_percent = tr.battery_percent;
                                            st.battery_updated_at = Some(std::time::Instant::now());
                                        }
                                        if tr.cell_provider.is_some() {
                                            st.cell_provider = tr.cell_provider.clone();
                                        }
                                        st.hotspot_available = tr.hotspot_available;
                                        st.hotspot_active = tr.hotspot_active;
                                        if tr.is_wifi_connected.is_some() {
                                            st.phone_wifi_connected = tr.is_wifi_connected;
                                        }
                                        if tr.hotspot_ssid.is_some() {
                                            st.hotspot_ssid = tr.hotspot_ssid.clone();
                                        } else if !tr.hotspot_active {
                                            st.hotspot_ssid = None;
                                        }
                                        st.wifi_share_available = tr.wifi_share_available;
                                        st.wifi_share_ssid = tr.wifi_share_ssid.clone();
                                        st.wifi_share_password = tr.wifi_share_password.clone();
                                    }
                                    if tr.is_wifi_connected == Some(false)
                                        && dl_connected.load(Ordering::Relaxed)
                                    {
                                        log_msg("Phone reported Wi-Fi off over BLE; closing stale DeviceLink...");
                                        let _ = cancel_dl_tx.try_send(());
                                    }
                                    if mode == TetherMode::StartHotspot {
                                        if let (Some(ssid), Some(pass)) =
                                            (tr.hotspot_ssid, tr.hotspot_password)
                                        {
                                            log_msg(format!(
                                                "Instant Hotspot enabled ({ssid}); joining Wi-Fi..."
                                            ));
                                            match join_wifi_via_corewlan(&mac_bridge, &ssid, &pass)
                                                .await
                                            {
                                                Ok(()) => {
                                                    {
                                                        let mut st = state.lock().await;
                                                        st.hotspot_active = true;
                                                        st.hotspot_ssid = Some(ssid.clone());
                                                    }
                                                    just_joined_hotspot
                                                        .store(true, Ordering::Relaxed);
                                                    let _ = cancel_dl_tx.try_send(());
                                                    Ok(format!(
                                                        "Connected to Instant Hotspot {ssid}"
                                                    ))
                                                }
                                                Err(e) => Err(format!(
                                                    "Hotspot {ssid} enabled, but Wi-Fi join failed: {e}"
                                                )),
                                            }
                                        } else {
                                            Err(tr.error.unwrap_or_else(|| {
                                                "Hotspot did not return credentials".into()
                                            }))
                                        }
                                    } else {
                                        Ok("Phone status updated".into())
                                    }
                                }
                            }
                            Err(e) => Err(e),
                        };

                        {
                            let mut st = state.lock().await;
                            st.busy_action = None;
                            st.emit_status();
                        }
                        if mode == TetherMode::StartHotspot || mode == TetherMode::StopHotspot {
                            let action_name = if mode == TetherMode::StartHotspot {
                                "start_hotspot"
                            } else {
                                "stop_hotspot"
                            };
                            match action_res {
                                Ok(m) => emit_json(&DaemonEvent::ActionResult {
                                    action: action_name.into(),
                                    ok: true,
                                    message: m,
                                }),
                                Err(e) => emit_json(&DaemonEvent::ActionResult {
                                    action: action_name.into(),
                                    ok: false,
                                    message: e,
                                }),
                            }
                        }
                    }
                }
            }
        });
    }

    // Main connection supervisor loop (wait for BLE auth & keys -> scan -> optional tether probe -> DeviceLink Wi-Fi LAN)
    let mut dl_fail_streak: u32 = 0;
    let mut cellular_wait_streak: u32 = 0;
    loop {
        if paused.load(Ordering::SeqCst) {
            pause_notify.notified().await;
            while cancel_dl_rx.try_recv().is_ok() {}
            dl_fail_streak = 0;
            cellular_wait_streak = 0;
            continue;
        }
        if !ble_enabled.load(Ordering::SeqCst) {
            ble_enable_notify.notified().await;
            continue;
        }
        let keys = derived_keys.read().await.clone();
        if keys.is_empty() {
            let _ = tokio::time::timeout(Duration::from_secs(5), cancel_dl_rx.recv()).await;
            continue;
        }
        let (device_id, device_name) = local_identity.read().await.clone();

        let preferred_device = state.lock().await.preferred_device.clone();
        let mut scan_cancelled = false;
        let peer_opt = {
            let _guard = ble_lock.lock().await;
            tokio::select! {
                p = scan_for_phone(&mac_bridge, &keys, 8, preferred_device.as_deref()) => p,
                _ = cancel_dl_rx.recv() => {
                    scan_cancelled = true;
                    dl_fail_streak = 0;
                    cellular_wait_streak = 0;
                    None
                }
            }
        };
        if scan_cancelled || paused.load(Ordering::SeqCst) {
            continue;
        }

        let Some(peer) = peer_opt else {
            {
                let mut st = state.lock().await;
                st.ble_nearby = false;
                st.devicelink_connected = false;
                st.peripheral_id = None;
                st.battery_percent = None;
                st.battery_updated_at = None;
                st.cell_provider = None;
                st.emit_status();
            }
            let _ = tokio::time::timeout(Duration::from_secs(3), cancel_dl_rx.recv()).await;
            continue;
        };

        log_msg(format!(
            "BLE discovered '{}' (device_type={}, rssi={}, hotspot={})",
            peer.device_name, peer.device_type, peer.rssi, peer.instant_hotspot_available
        ));
        {
            let mut st = state.lock().await;
            let ff = if peer.device_type == 2 { "tablet" } else { "phone" };
            if !peer.device_name.is_empty()
                && !st.available_devices.iter().any(|d| d.name == peer.device_name)
            {
                st.available_devices.push(AvailableDeviceInfo {
                    name: peer.device_name.clone(),
                    form_factor: ff.to_string(),
                });
            }
            st.peripheral_id = Some(peer.peripheral_id.clone());
            st.device_name = peer.device_name.clone();
            st.peer_device_id = peer.device_id.clone();
            st.peer_key_seed = Some(peer.key_seed);
            st.ble_nearby = true;
            if st.phone_wifi_connected != Some(false) {
                st.lan_connecting = true;
            }
            st.rssi = Some(peer.rssi);
            st.instant_hotspot_flag = peer.instant_hotspot_available;
            st.emit_status();
        }

        // If Pixel advertises Instant Hotspot / Instant Wi-Fi availability bit, quickly grab
        // battery percentage, carrier, hotspot active state, and shareable Wi-Fi over BLE!
        let mut phone_on_cellular_only = false;
        let mut tether_probe_failed = false;
        if peer.instant_hotspot_available {
            let _guard = ble_lock.lock().await;
            let probe_res = tokio::select! {
                _ = cancel_dl_rx.recv() => {
                    tether_probe_failed = true;
                    Err("Cancelled by reconnect".to_string())
                }
                r = tokio::time::timeout(
                    Duration::from_secs(18),
                    run_tether_ble(
                        &mac_bridge,
                        &peer.peripheral_id,
                        &device_id,
                        &device_name,
                        peer.key_seed,
                        TetherMode::Probe,
                    ),
                ) => match r {
                    Ok(inner) => inner,
                    Err(_) => Err("Tether probe timeout (18s)".to_string()),
                }
            };
            match probe_res
            {
                Ok(tr) => {
                    if tr.is_wifi_connected == Some(false) {
                        phone_on_cellular_only = true;
                    }
                    let mut st = state.lock().await;
                    if tr.battery_percent.is_some() {
                        st.battery_percent = tr.battery_percent;
                        st.battery_updated_at = Some(std::time::Instant::now());
                    }
                    if tr.cell_provider.is_some() {
                        st.cell_provider = tr.cell_provider;
                    }
                    st.hotspot_available = tr.hotspot_available;
                    st.hotspot_active = tr.hotspot_active;
                    st.phone_wifi_connected = tr.is_wifi_connected;
                    if tr.hotspot_ssid.is_some() {
                        st.hotspot_ssid = tr.hotspot_ssid;
                    } else if !tr.hotspot_active {
                        st.hotspot_ssid = None;
                    }
                    st.wifi_share_available = tr.wifi_share_available;
                    st.wifi_share_ssid = tr.wifi_share_ssid;
                    st.wifi_share_password = tr.wifi_share_password;
                    st.emit_status();
                    log_msg(format!(
                        "Tether probe ok: battery={:?}% hotspot_avail={} hotspot_active={} wifi_connected={:?} wifi_share={}",
                        st.battery_percent, st.hotspot_available, st.hotspot_active, tr.is_wifi_connected, st.wifi_share_available
                    ));
                }
                Err(e) => {
                    tether_probe_failed = true;
                    log_msg(format!("Tether probe failed: {e}"));
                }
            }
            if tether_probe_failed {
                // Peripheral UUID likely went stale (e.g. across macOS sleep or BLE RPA rotation).
                // Clear it and start a fresh BLE scan instead of hammering the dead UUID!
                let mut st = state.lock().await;
                st.peripheral_id = None;
                st.lan_connecting = false;
                st.emit_status();
                drop(st);
                tokio::time::sleep(Duration::from_millis(500)).await;
                continue;
            }
            tokio::time::sleep(Duration::from_millis(600)).await;
        } else {
            {
                let mut st = state.lock().await;
                if st.hotspot_available
                    || st.hotspot_active
                    || st.wifi_share_available
                    || st.phone_wifi_connected == Some(false)
                    || st.battery_percent.is_some()
                {
                    st.hotspot_available = false;
                    st.hotspot_active = false;
                    st.hotspot_ssid = None;
                    st.wifi_share_available = false;
                    st.wifi_share_ssid = None;
                    st.wifi_share_password = None;
                    st.phone_wifi_connected = None;
                    st.battery_percent = None;
                    st.battery_updated_at = None;
                    st.cell_provider = None;
                    st.emit_status();
                }
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }

        // Verified on Android phone logcat: GMS DTDI only upgrades over STA Wi-Fi LAN (`wlan0`),
        // never over cellular or SoftAP (`ap_br_wlan2`). When phone has no Wi-Fi STA connection,
        // keep BLE free so Start/Stop Instant Hotspot execute immediately, backing off re-probes.
        let _ = just_joined_hotspot.swap(false, Ordering::Relaxed);
        if phone_on_cellular_only {
            {
                let mut st = state.lock().await;
                st.lan_connecting = false;
                st.emit_status();
            }
            cellular_wait_streak = cellular_wait_streak.saturating_add(1);
            let wait_secs = match cellular_wait_streak {
                1 => 10,
                2 => 20,
                _ => 30,
            };
            if tokio::time::timeout(Duration::from_secs(wait_secs), cancel_dl_rx.recv())
                .await
                .is_ok()
            {
                cellular_wait_streak = 0;
            }
            continue;
        }
        cellular_wait_streak = 0;

        if paused.load(Ordering::SeqCst) {
            continue;
        }

        // Now establish persistent DeviceLink over Wi-Fi LAN TCP (BLE is freed right after upgrade!)
        while cancel_dl_rx.try_recv().is_ok() {}
        {
            let mut st = state.lock().await;
            st.lan_connecting = true;
            st.emit_status();
        }
        let mut did_connect_tcp = false;
        let dl_res = run_devicelink_session(
            &mac_bridge,
            &peer.peripheral_id,
            &device_id,
            &device_name,
            peer.key_seed,
            state.clone(),
            dl_connected.clone(),
            ble_lock.clone(),
            derived_keys.clone(),
            keybox_slot.clone(),
            &mut qa_rx,
            &mut notif_rx,
            &mut appcast_rpc_rx,
            &mut cdm_clip_rx,
            &mut cdm_dnd_rx,
            &mut cancel_dl_rx,
            &mut did_connect_tcp,
        )
        .await;
        {
            let mut st = state.lock().await;
            if st.lan_connecting {
                st.lan_connecting = false;
                st.emit_status();
            }
        }

        if did_connect_tcp {
            dl_fail_streak = 0;
        } else {
            // Clear cached BLE peripheral_id so rotated Android RPA addresses are re-discovered cleanly
            state.lock().await.peripheral_id = None;
        }
        let wait_secs: u64 = match dl_res {
            Ok(()) => {
                // Manual Reconnect requested
                dl_fail_streak = 0;
                1
            }
            Err(e) => {
                log_msg(format!("DeviceLink ended (tcp_ok={did_connect_tcp}): {e}"));
                if did_connect_tcp {
                    5
                } else {
                    // Exponential backoff when Wi-Fi LAN upgrade fails (e.g. different Wi-Fi
                    // networks) so we don't repeatedly trigger DtdiIncomingConnectionWakeupActivity!
                    dl_fail_streak = dl_fail_streak.saturating_add(1);
                    match dl_fail_streak {
                        1 => 10,
                        2 => 30,
                        3 => 60,
                        _ => 180,
                    }
                }
            }
        };
        if wait_secs > 1 {
            log_msg(format!("Next DeviceLink retry in {wait_secs}s (or immediately on Reconnect)"));
        }
        if tokio::time::timeout(Duration::from_secs(wait_secs), cancel_dl_rx.recv())
            .await
            .is_ok()
        {
            // Manual Reconnect woke us up early — reset backoff immediately
            dl_fail_streak = 0;
        }
    }
}
