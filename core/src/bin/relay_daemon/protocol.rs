use relay_core::appcast::{
    AppCastAppInfo, AppCastControlTx, AppCastTouchChannel, EstablishOpenScreenRequest,
    EstablishOpenScreenResponse,
};
use relay_core::presence::SharedCredential;
use relay_core::quickaccess::QuickAccessDocument;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct CredentialsFile {
    pub(crate) device_id: String,
    pub(crate) device_name: String,
    pub(crate) shared_credentials: Vec<SharedCredential>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub(crate) enum DaemonCommand {
    StartHotspot,
    StopHotspot,
    ConnectPhoneWifi,
    ProbeTether,
    DismissNotification {
        key: String,
    },
    ReplyNotification {
        key: String,
        action_index: Option<i32>,
        text: String,
    },
    Reconnect,
    GoogleLogin {
        oauth_token: String,
    },
    SyncCredentials,
    GoogleSignOut,
    ImportKeybox {
        path: String,
    },
    ClearKeybox,
    SetKeyboxAutoUpdate {
        enabled: bool,
    },
    UpdateKeyboxNow,
    EnableBle,
    SetPaused {
        paused: bool,
    },
    ProbeFirewall,
    StopFirewallProbe,
    TriggerAppcastSetup,
    ListApps,
    FetchIcons {
        packages: Vec<String>,
    },
    StartAppcast {
        package_name: String,
        #[serde(default)]
        notification_key: Option<String>,
        width: Option<i32>,
        height: Option<i32>,
        dpi: Option<i32>,
    },
    StopAppcast,
    AppcastTouch {
        action: String,
        x: f32,
        y: f32,
        #[allow(dead_code)]
        #[serde(default)]
        view_width: f32,
        #[allow(dead_code)]
        #[serde(default)]
        view_height: f32,
    },
    AppcastScroll {
        delta_x: f32,
        delta_y: f32,
        x: f32,
        y: f32,
    },
    AppcastKey {
        keycode: i32,
        action: i32,
    },
    AppcastBack,
    AppcastResize {
        width: i32,
        height: i32,
        dpi: i32,
    },
    AppcastClipboard {
        text: String,
    },
    SendClipboard {
        text: String,
    },
    SendDnd {
        active: bool,
    },
    SelectDevice {
        device_name: Option<String>,
    },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct RelayConfig {
    #[serde(default)]
    pub(crate) preferred_device: Option<String>,
    #[serde(default)]
    pub(crate) keybox_auto_update: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub(crate) struct AvailableDeviceInfo {
    pub(crate) name: String,
    /// "phone" or "tablet"
    pub(crate) form_factor: String,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct StatusSnapshot {
    pub(crate) event: &'static str,
    pub(crate) device_name: String,
    pub(crate) ble_nearby: bool,
    pub(crate) devicelink_connected: bool,
    pub(crate) lan_connecting: bool,
    pub(crate) phone_wifi_connected: Option<bool>,
    pub(crate) rssi: Option<i32>,
    pub(crate) battery_percent: Option<i32>,
    pub(crate) cell_provider: Option<String>,
    pub(crate) hotspot_available: bool,
    pub(crate) hotspot_active: bool,
    pub(crate) hotspot_ssid: Option<String>,
    pub(crate) wifi_share_available: bool,
    pub(crate) wifi_share_ssid: Option<String>,
    pub(crate) webdav_url: String,
    pub(crate) busy_action: Option<String>,
    pub(crate) signed_in: bool,
    pub(crate) account_email: Option<String>,
    pub(crate) credential_count: usize,
    pub(crate) last_sync_unix: Option<u64>,
    pub(crate) keybox_loaded: bool,
    pub(crate) keybox_summary: Option<String>,
    pub(crate) keybox_expired: bool,
    pub(crate) keybox_revoked: bool,
    pub(crate) keybox_expires_at: Option<String>,
    pub(crate) keybox_auto_update: bool,
    pub(crate) attestation_sent: bool,
    pub(crate) appcast_available: bool,
    pub(crate) appcast_active: bool,
    pub(crate) available_devices: Vec<AvailableDeviceInfo>,
    pub(crate) preferred_device: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub(crate) enum DaemonEvent {
    NotificationPosted {
        key: String,
        package_name: String,
        app_name: String,
        title: String,
        text: String,
        can_reply: bool,
        reply_action_index: i32,
        is_initial: bool,
        large_icon_path: Option<String>,
        small_icon_path: Option<String>,
    },
    NotificationRemoved {
        keys: Vec<String>,
    },
    AppList {
        apps: Vec<AppCastAppInfo>,
    },
    AppIcon {
        package_name: String,
        path: String,
    },
    AppcastStarted {
        package_name: String,
        video_port: u16,
        codec: String,
        width: i32,
        height: i32,
    },
    AppcastStopped {
        reason: String,
    },
    AppcastActivity {
        package_name: String,
        class_name: String,
    },
    AppcastClipboard {
        text: String,
    },
    ClipboardReceived {
        text: String,
    },
    DndReceived {
        active: bool,
    },
    ActionResult {
        action: String,
        ok: bool,
        message: String,
    },
    Log {
        message: String,
    },
}

pub(crate) fn emit_json<T: Serialize>(v: &T) {
    if let Ok(s) = serde_json::to_string(v) {
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "{s}");
        let _ = out.flush();
    }
}

static LOG_FILE: std::sync::OnceLock<std::sync::Mutex<fs::File>> = std::sync::OnceLock::new();

pub(crate) fn init_log_file(data_dir: &std::path::Path) {
    let _ = fs::create_dir_all(data_dir);
    let path = data_dir.join("relay.log");
    if let Ok(f) = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)
    {
        let _ = LOG_FILE.set(std::sync::Mutex::new(f));
    }
}

pub(crate) fn log_msg(msg: impl Into<String>) {
    let s = msg.into();
    if let Some(lock) = LOG_FILE.get() {
        if let Ok(mut f) = lock.lock() {
            let ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let _ = writeln!(f, "[{ts}] {s}");
            let _ = f.flush();
        }
    }
    emit_json(&DaemonEvent::Log { message: s });
}

#[derive(Default)]
pub(crate) struct SharedState {
    pub(crate) device_name: String,
    pub(crate) peer_device_id: String,
    pub(crate) peer_key_seed: Option<[u8; 32]>,
    pub(crate) peripheral_id: Option<String>,
    pub(crate) ble_nearby: bool,
    pub(crate) devicelink_connected: bool,
    pub(crate) lan_connecting: bool,
    pub(crate) phone_wifi_connected: Option<bool>,
    pub(crate) rssi: Option<i32>,
    pub(crate) instant_hotspot_flag: bool,
    pub(crate) battery_percent: Option<i32>,
    pub(crate) battery_updated_at: Option<std::time::Instant>,
    pub(crate) cell_provider: Option<String>,
    pub(crate) hotspot_available: bool,
    pub(crate) hotspot_active: bool,
    pub(crate) hotspot_ssid: Option<String>,
    pub(crate) wifi_share_available: bool,
    pub(crate) wifi_share_ssid: Option<String>,
    pub(crate) wifi_share_password: Option<String>,
    pub(crate) webdav_url: String,
    pub(crate) busy_action: Option<String>,
    pub(crate) signed_in: bool,
    pub(crate) account_email: Option<String>,
    pub(crate) credential_count: usize,
    pub(crate) last_sync_unix: Option<u64>,
    pub(crate) keybox_loaded: bool,
    pub(crate) keybox_summary: Option<String>,
    pub(crate) keybox_expired: bool,
    pub(crate) keybox_revoked: bool,
    pub(crate) keybox_expires_at: Option<String>,
    pub(crate) keybox_auto_update: bool,
    pub(crate) attestation_sent: bool,
    pub(crate) appcast_available: bool,
    pub(crate) appcast_active: bool,
    pub(crate) available_devices: Vec<AvailableDeviceInfo>,
    pub(crate) preferred_device: Option<String>,
    pub(crate) peer_lan_addr: Option<std::net::SocketAddr>,
}

impl SharedState {
    pub(crate) fn emit_status(&self) {
        emit_json(&StatusSnapshot {
            event: "status",
            device_name: if self.device_name.is_empty() {
                "Android Phone".into()
            } else {
                self.device_name.clone()
            },
            ble_nearby: self.ble_nearby,
            devicelink_connected: self.devicelink_connected,
            lan_connecting: self.lan_connecting,
            phone_wifi_connected: self.phone_wifi_connected,
            rssi: self.rssi,
            battery_percent: self.battery_percent,
            cell_provider: self.cell_provider.clone(),
            hotspot_available: self.hotspot_available,
            hotspot_active: self.hotspot_active,
            hotspot_ssid: self.hotspot_ssid.clone(),
            wifi_share_available: self.wifi_share_available,
            wifi_share_ssid: self.wifi_share_ssid.clone(),
            webdav_url: self.webdav_url.clone(),
            busy_action: self.busy_action.clone(),
            signed_in: self.signed_in,
            account_email: self.account_email.clone(),
            credential_count: self.credential_count,
            last_sync_unix: self.last_sync_unix,
            keybox_loaded: self.keybox_loaded,
            keybox_summary: self.keybox_summary.clone(),
            keybox_expired: self.keybox_expired,
            keybox_revoked: self.keybox_revoked,
            keybox_expires_at: self.keybox_expires_at.clone(),
            keybox_auto_update: self.keybox_auto_update,
            attestation_sent: self.attestation_sent,
            appcast_available: self.appcast_available,
            appcast_active: self.appcast_active,
            available_devices: self.available_devices.clone(),
            preferred_device: self.preferred_device.clone(),
        });
    }
}

pub(crate) enum AppCastRpc {
    TriggerSetup {
        reply: oneshot::Sender<Result<(), String>>,
    },
    GetAppList {
        reply: oneshot::Sender<Result<Vec<AppCastAppInfo>, String>>,
    },
    GetIcon {
        package_name: String,
        reply: oneshot::Sender<Result<Vec<u8>, String>>,
    },
    EstablishOpenScreen {
        req: EstablishOpenScreenRequest,
        reply: oneshot::Sender<Result<EstablishOpenScreenResponse, String>>,
    },
}

pub(crate) enum PendingAppCastRpc {
    TriggerSetup(oneshot::Sender<Result<(), String>>),
    GetAppList(oneshot::Sender<Result<Vec<AppCastAppInfo>, String>>),
    GetIcon(oneshot::Sender<Result<Vec<u8>, String>>),
    EstablishOpenScreen(oneshot::Sender<Result<EstablishOpenScreenResponse, String>>),
}

pub(crate) struct ActiveAppCast {
    pub(crate) control_tx: AppCastControlTx,
    pub(crate) touch: Arc<AppCastTouchChannel>,
    pub(crate) stop_openscreen: Option<oneshot::Sender<()>>,
    pub(crate) video_bridge_task: tokio::task::JoinHandle<()>,
    pub(crate) control_rx_task: tokio::task::JoinHandle<()>,
    pub(crate) openscreen_task: tokio::task::JoinHandle<()>,
    pub(crate) touch_seq: i64,
    pub(crate) next_stream_id: i32,
    pub(crate) active_pointer: Option<(i32, f32, f32)>, // (stream_id, down_x, down_y)
}

impl ActiveAppCast {
    pub(crate) async fn shutdown(mut self) {
        self.control_tx.close().await;
        if let Some(tx) = self.stop_openscreen.take() {
            let _ = tx.send(());
        }
        self.openscreen_task.abort();
        self.video_bridge_task.abort();
        self.control_rx_task.abort();
        let _ = tokio::time::timeout(Duration::from_millis(300), &mut self.control_rx_task).await;
    }

    /// Clean up media/control resources when called from inside `control_rx_task` itself
    /// (must NOT abort/await `self.control_rx_task`, which would cancel the caller mid-cleanup!).
    pub(crate) async fn shutdown_from_control_rx(mut self) {
        self.control_tx.close().await;
        if let Some(tx) = self.stop_openscreen.take() {
            let _ = tx.send(());
        }
        self.openscreen_task.abort();
        self.video_bridge_task.abort();
    }
}


pub(crate) enum NotifAction {
    Dismiss {
        key: String,
    },
    Reply {
        key: String,
        action_index: i32,
        text: String,
    },
}

pub(crate) enum PendingQaRpc {
    GetDoc(oneshot::Sender<Result<QuickAccessDocument, String>>),
    GetChildren(
        Vec<QuickAccessDocument>,
        oneshot::Sender<Result<Vec<QuickAccessDocument>, String>>,
    ),
    OpenDoc(mpsc::Sender<Result<Vec<u8>, String>>),
    GetThumbnail(oneshot::Sender<Result<Vec<u8>, String>>),
    DocMutation(oneshot::Sender<Result<QuickAccessDocument, String>>),
    BoolMutation(oneshot::Sender<Result<(), String>>),
}

