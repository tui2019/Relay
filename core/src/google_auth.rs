//! Pure-Rust Google Account OAuth + `location.nearby.presence.v1.NearbyPresenceService` HTTP/2 gRPC client.
//!
//! Flow (verified end-to-end against Google production endpoints):
//! 1. Native `WKWebView` sign-in (`https://accounts.google.com/EmbeddedSetup`) yields an `oauth_token` cookie.
//! 2. `exchange_oauth_token` exchanges `oauth_token` via `https://android.clients.google.com/auth`
//!    for a long-lived AAS master token (`aas_et/...`) + account email.
//! 3. `mint_nearby_presence_token` exchanges `aas_token` for a short-lived `ya29...` OAuth2 Bearer
//!    token scoped to `https://www.googleapis.com/auth/nearbypresence-pa`.
//! 4. Standard HTTP/2 gRPC calls to `https://nearbypresence-pa.googleapis.com:443`:
//!    - `FindMyDusi`: discover this login's server-assigned DUSI
//!    - `UploadNearbyDevice`: register/update this Mac as a Googlebook-class laptop
//!      (`status = DEVICE_STATUS_OPTED_IN (2)`, `form_factor = COMPUTER (2)`, `os_type = ANDROID (2)`)
//!    - `ListMyDevices`: list the account's Cross-Device Services devices
//!    - `ListSharedCredentials`: fetch live Nearby Presence v3 `SharedCredential`s
//!
//! Security: raw tokens and key_seeds are NEVER logged; local session files are stored `0600`.

use crate::presence::{
    derive_hmac_key_from_authenticity_key, DeviceIdentityMetadataProto, SharedCredential,
};
use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use base64::Engine;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use prost::Message;
use rand::RngCore;
use reqwest::header::{HeaderMap, HeaderValue, CONTENT_TYPE, USER_AGENT};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const ANDROID_AUTH_URL: &str = "https://android.clients.google.com/auth";
const NEARBY_PRESENCE_BASE: &str =
    "https://nearbypresence-pa.googleapis.com/location.nearby.presence.v1.NearbyPresenceService";
const GMS_APP: &str = "com.google.android.gms";
const GMS_SIG: &str = "38918a453d07199354f8b19af05ec6562ced5788";
const NEARBY_PRESENCE_SCOPE: &str = "oauth2:https://www.googleapis.com/auth/nearbypresence-pa";

/// Persisted Google Account session (saved with `chmod 0600`, never printed to logs).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoogleAccountSession {
    pub email: String,
    pub android_id: String,
    pub aas_token: String,
    #[serde(default)]
    pub dusi: Option<String>,
    #[serde(default)]
    pub last_sync_unix_secs: Option<u64>,
    /// Persisted local Nearby Presence v3 `SharedCredentialProto` entries (protobuf wire bytes,
    /// base64-encoded) uploaded in `UploadNearbyDevice` so remote Android phones running GMS 26.50+
    /// see a non-empty peer credential set instead of marking the account "solo" and suppressing
    /// private `0xFCF1` broadcasts.
    #[serde(default)]
    pub local_shared_credentials_b64: Vec<String>,
}

/// Summary of one device in the user's Cross-Device Services group (`ListMyDevices`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NearbyDeviceSummary {
    pub dusi: String,
    pub display_name: String,
    pub status: i32,
    pub form_factor: i32,
    pub os_type: i32,
    #[serde(default)]
    pub last_active_timestamp: i64,
}

/// Result of a full cloud Nearby Presence sync.
#[derive(Debug, Clone)]
pub struct SyncedPresenceData {
    pub dusi: String,
    pub primary_phone_name: Option<String>,
    pub devices: Vec<NearbyDeviceSummary>,
    pub shared_credentials: Vec<SharedCredential>,
    pub server_credential_count: usize,
    pub synced_at_unix_secs: u64,
}

// ---------------------------------------------------------------------------
// Wire-exact protobufs for `location.nearby.presence.v1.NearbyPresenceService`
// Decompiled from Googlebook OS `PrebuiltGmsCoreVic.apk` (`itxo`–`ityw`)
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq, Message)]
struct EmptyProto {}

#[derive(Clone, PartialEq, Message)]
struct FindMyDusiResponse {
    #[prost(string, tag = "1")]
    dusi: String,
}

#[derive(Clone, PartialEq, Message)]
struct DeviceTypeProto {
    /// 0 = PHONE/UNKNOWN, 2 = COMPUTER, 5 = TABLET
    #[prost(int32, tag = "1")]
    form_factor: i32,
    /// 2 = ANDROID (used by Googlebook OS too), 9 = MAC_OS, 10 = CHROME_OS, 28 = ALUMINIUM
    #[prost(int32, tag = "2")]
    os_type: i32,
}

#[derive(Clone, PartialEq, Message)]
struct NearbyDeviceProto {
    #[prost(string, tag = "1")]
    dusi: String,
    #[prost(string, tag = "2")]
    display_name: String,
    #[prost(int64, tag = "3")]
    last_active_timestamp: i64,
    /// 2 = DEVICE_STATUS_OPTED_IN, 3 = DEVICE_STATUS_DEFAULT_OPTED_IN
    #[prost(int32, tag = "4")]
    status: i32,
    #[prost(message, optional, tag = "5")]
    device_type: Option<DeviceTypeProto>,
    #[prost(int32, tag = "6")]
    extra_flag: i32,
    #[prost(int32, repeated, tag = "8")]
    capabilities: Vec<i32>,
}

#[derive(Clone, PartialEq, Message)]
struct ListMyDevicesResponse {
    #[prost(message, repeated, tag = "1")]
    devices: Vec<NearbyDeviceProto>,
}

#[derive(Clone, PartialEq, Message)]
struct ListSharedCredentialsRequest {
    #[prost(string, tag = "1")]
    dusi: String,
}

#[derive(Clone, PartialEq, Message)]
struct SharedCredentialProto {
    #[prost(int64, tag = "1")]
    id: i64,
    #[prost(bytes = "vec", tag = "2")]
    key_seed: Vec<u8>,
    #[prost(int64, tag = "3")]
    start_time_millis: i64,
    #[prost(int64, tag = "4")]
    end_time_millis: i64,
    #[prost(bytes = "vec", tag = "5")]
    encrypted_metadata_bytes_v0: Vec<u8>,
    #[prost(bytes = "vec", tag = "6")]
    metadata_encryption_key_tag_v0: Vec<u8>,
    #[prost(bytes = "vec", tag = "7")]
    authenticity_public_key: Vec<u8>,
    #[prost(int32, tag = "9")]
    identity_type: i32,
    #[prost(bytes = "vec", tag = "12")]
    encrypted_metadata_bytes_v1: Vec<u8>,
    #[prost(bytes = "vec", tag = "13")]
    metadata_encryption_key_tag_v1_mic_short: Vec<u8>,
    #[prost(string, tag = "15")]
    key_algorithm: String,
    #[prost(bytes = "vec", tag = "16")]
    metadata_encryption_key_tag_v1_mic_ext: Vec<u8>,
    #[prost(bytes = "vec", tag = "17")]
    metadata_encryption_key_tag_v1_sig: Vec<u8>,
    #[prost(int64, tag = "18")]
    version: i64,
    #[prost(bytes = "vec", tag = "19")]
    encrypted_metadata_bytes_v0_rust: Vec<u8>,
    #[prost(string, tag = "20")]
    provider_name: String,
}

#[derive(Clone, PartialEq, Message)]
struct ListSharedCredentialsResponse {
    #[prost(message, repeated, tag = "1")]
    credentials: Vec<SharedCredentialProto>,
}

#[derive(Clone, PartialEq, Message)]
struct NearbyDeviceUploadData {
    #[prost(message, optional, tag = "1")]
    device: Option<NearbyDeviceProto>,
    #[prost(message, repeated, tag = "2")]
    credentials: Vec<SharedCredentialProto>,
}

#[derive(Clone, PartialEq, Message)]
struct UploadNearbyDeviceRequest {
    #[prost(message, optional, tag = "1")]
    data: Option<NearbyDeviceUploadData>,
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

pub fn generate_android_id() -> String {
    let mut buf = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn unix_now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn parse_auth_kv(body: &str) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    for line in body.lines() {
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    map
}

fn build_auth_http_client() -> Result<reqwest::Client, String> {
    // HTTP/1.1 TLS client for `android.clients.google.com/auth`
    reqwest::Client::builder()
        .http1_only()
        .timeout(Duration::from_secs(20))
        .build()
        .map_err(|e| format!("Failed to build auth HTTP client: {e}"))
}

fn build_grpc_http2_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .http2_prior_knowledge()
        .timeout(Duration::from_secs(20))
        .build()
        .map_err(|e| format!("Failed to build gRPC HTTP/2 client: {e}"))
}

fn build_grpc_alpn_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()
        .map_err(|e| format!("Failed to build gRPC TLS client: {e}"))
}

/// Write a file atomically with `0600` owner-only permissions on Unix.
pub fn write_secret_file(path: &Path, content: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, content).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod 0600 {}: {e}", tmp.display()))?;
    }
    fs::rename(&tmp, path).map_err(|e| format!("rename {}: {e}", path.display()))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Google OAuth (`android.clients.google.com/auth`)
// ---------------------------------------------------------------------------

/// Exchange a one-time `oauth_token` cookie captured from `accounts.google.com/EmbeddedSetup`
/// for a long-lived AAS master token (`aas_et/...`) + account email.
pub async fn exchange_oauth_token(
    oauth_token: &str,
    android_id: &str,
) -> Result<GoogleAccountSession, String> {
    let client = build_auth_http_client()?;
    let params = [
        ("accountType", "HOSTED_OR_GOOGLE"),
        ("Email", ""),
        ("has_permission", "1"),
        ("add_account", "1"),
        ("ACCESS_TOKEN", "1"),
        ("Token", oauth_token.trim()),
        ("service", "ac2dm"),
        ("source", "android"),
        ("androidId", android_id),
        ("device_country", "us"),
        ("operatorCountry", "us"),
        ("lang", "en"),
        ("sdk_version", "17"),
        ("google_play_services_version", "240913000"),
        ("client_sig", GMS_SIG),
        ("callerSig", GMS_SIG),
        ("droidguard_results", "dummy123"),
    ];

    let resp = client
        .post(ANDROID_AUTH_URL)
        .header(USER_AGENT, "GoogleAuth/1.4")
        .header("Accept-Encoding", "identity")
        .header("device", android_id)
        .form(&params)
        .send()
        .await
        .map_err(|e| format!("Google token exchange network error: {e}"))?;

    let status = resp.status();
    let text = resp
        .text()
        .await
        .map_err(|e| format!("Google token exchange read error: {e}"))?;
    let kv = parse_auth_kv(&text);

    if !status.is_success() {
        let err = kv
            .get("Error")
            .cloned()
            .unwrap_or_else(|| format!("HTTP {}", status.as_u16()));
        return Err(format!("Google token exchange failed: {err}"));
    }

    let aas_token = kv
        .get("Token")
        .filter(|s| !s.is_empty())
        .cloned()
        .ok_or_else(|| {
            let err = kv.get("Error").cloned().unwrap_or_else(|| "missing Token".into());
            format!("Google token exchange missing AAS token: {err}")
        })?;
    let email = kv.get("Email").cloned().unwrap_or_default();

    Ok(GoogleAccountSession {
        email,
        android_id: android_id.to_string(),
        aas_token,
        dusi: None,
        last_sync_unix_secs: None,
        local_shared_credentials_b64: Vec::new(),
    })
}

/// Mint a short-lived `ya29...` OAuth2 Bearer access token for `nearbypresence-pa`.
pub async fn mint_nearby_presence_token(acct: &GoogleAccountSession) -> Result<String, String> {
    let client = build_auth_http_client()?;
    let params = [
        ("accountType", "HOSTED_OR_GOOGLE"),
        ("Email", acct.email.as_str()),
        ("has_permission", "1"),
        ("EncryptedPasswd", acct.aas_token.as_str()),
        ("service", NEARBY_PRESENCE_SCOPE),
        ("source", "android"),
        ("androidId", acct.android_id.as_str()),
        ("app", GMS_APP),
        ("client_sig", GMS_SIG),
        ("device_country", "us"),
        ("operatorCountry", "us"),
        ("lang", "en"),
        ("sdk_version", "17"),
        ("google_play_services_version", "240913000"),
    ];

    let resp = client
        .post(ANDROID_AUTH_URL)
        .header(USER_AGENT, "GoogleAuth/1.4")
        .header("Accept-Encoding", "identity")
        .header("device", acct.android_id.as_str())
        .form(&params)
        .send()
        .await
        .map_err(|e| format!("Google OAuth mint network error: {e}"))?;

    let status = resp.status();
    let text = resp
        .text()
        .await
        .map_err(|e| format!("Google OAuth mint read error: {e}"))?;
    let kv = parse_auth_kv(&text);

    if !status.is_success() {
        let err = kv
            .get("Error")
            .cloned()
            .unwrap_or_else(|| format!("HTTP {}", status.as_u16()));
        return Err(format!("Google OAuth mint failed: {err}"));
    }

    kv.get("Auth")
        .filter(|s| !s.is_empty())
        .cloned()
        .ok_or_else(|| {
            let err = kv.get("Error").cloned().unwrap_or_else(|| "missing Auth".into());
            format!("Google OAuth mint missing Auth token: {err}")
        })
}

// ---------------------------------------------------------------------------
// HTTP/2 gRPC Framing + `NearbyPresenceService` RPCs
// ---------------------------------------------------------------------------

fn grpc_frame_encode<M: Message>(msg: &M) -> Vec<u8> {
    let payload = msg.encode_to_vec();
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(0u8); // uncompressed
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(&payload);
    out
}

fn grpc_frame_decode<M: Message + Default>(raw: &[u8]) -> Result<M, String> {
    if raw.is_empty() {
        return Ok(M::default());
    }
    if raw.len() < 5 {
        return Err(format!("gRPC frame truncated ({} bytes)", raw.len()));
    }
    let compressed = raw[0];
    if compressed != 0 {
        return Err(format!("unexpected gRPC compression flag: {compressed}"));
    }
    let len = u32::from_be_bytes([raw[1], raw[2], raw[3], raw[4]]) as usize;
    if raw.len() < 5 + len {
        return Err(format!(
            "gRPC payload truncated: expected {len} bytes, got {}",
            raw.len() - 5
        ));
    }
    M::decode(&raw[5..5 + len]).map_err(|e| format!("protobuf decode error: {e}"))
}

async fn grpc_unary<Req: Message, Resp: Message + Default>(
    client: &reqwest::Client,
    method: &str,
    req: &Req,
    bearer: &str,
) -> Result<Resp, String> {
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/grpc"));
    headers.insert("te", HeaderValue::from_static("trailers"));
    headers.insert(USER_AGENT, HeaderValue::from_static("grpc-java-cronet/1.64.0"));
    let auth_val = HeaderValue::from_str(&format!("Bearer {bearer}"))
        .map_err(|e| format!("invalid bearer header: {e}"))?;
    headers.insert(reqwest::header::AUTHORIZATION, auth_val);

    let url = format!("{NEARBY_PRESENCE_BASE}/{method}");
    let body = grpc_frame_encode(req);
    let resp = client
        .post(&url)
        .headers(headers)
        .body(body)
        .send()
        .await
        .map_err(|e| format!("gRPC {method} network error: {e}"))?;

    let http_status = resp.status();
    let grpc_status = resp
        .headers()
        .get("grpc-status")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let grpc_message = resp
        .headers()
        .get("grpc-message")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();

    let raw = resp
        .bytes()
        .await
        .map_err(|e| format!("gRPC {method} body read error: {e}"))?;

    if !http_status.is_success() {
        return Err(format!(
            "gRPC {method} HTTP {} (grpc-status={grpc_status} msg={grpc_message})",
            http_status.as_u16()
        ));
    }
    if !grpc_status.is_empty() && grpc_status != "0" {
        return Err(format!(
            "gRPC {method} failed: status={grpc_status} msg={grpc_message}"
        ));
    }

    grpc_frame_decode(&raw)
}

/// Full cloud sync:
/// 1. Mint `nearbypresence-pa` Bearer token from stored `aas_token`
/// 2. `FindMyDusi`
/// 3. `UploadNearbyDevice` (register/update this Mac with `display_name`, `status = OPTED_IN (2)`,
///    `form_factor = COMPUTER (2)`, `os_type = ANDROID (2)` — Googlebook laptop icon)
/// 4. `ListMyDevices`
/// 5. `ListSharedCredentials(dusi)` → converts valid v3 credentials into `SharedCredential`s
pub async fn sync_nearby_presence(
    acct: &mut GoogleAccountSession,
    local_display_name: &str,
) -> Result<SyncedPresenceData, String> {
    let bearer = mint_nearby_presence_token(acct).await?;
    // Use ALPN TLS client (negotiates HTTP/2 automatically over TLS ALPN `h2`)
    let client = build_grpc_alpn_client().or_else(|_| build_grpc_http2_client())?;

    // 1. FindMyDusi
    let dusi_resp: FindMyDusiResponse =
        grpc_unary(&client, "FindMyDusi", &EmptyProto {}, &bearer).await?;
    if dusi_resp.dusi.is_empty() {
        return Err("FindMyDusi returned empty DUSI".into());
    }
    let dusi = dusi_resp.dusi;
    acct.dusi = Some(dusi.clone());

    // 2. Ensure this Mac has 6 rolling 5-day Nearby Presence v3 SharedCredentials (covering 30 days)
    //    and upload them via `UploadNearbyDevice`.
    //    CRITICAL (GMS 26.50+ `esfd.java` / `ermo.java:707-793`): Android phones call
    //    `ListSharedCredentials(phone_dusi)` and mark the account "solo" (blocking ALL private
    //    `0xFCF1` BLE broadcasts!) whenever Google returns 0 remote peer credentials. Uploading
    //    valid Mac credentials also triggers a Google Chime push that immediately wakes up the
    //    phone to exit solo mode and resume private `0xFCF1` advertising.
    let clean_name = if local_display_name.trim().is_empty() {
        "Mac".to_string()
    } else {
        local_display_name.trim().to_string()
    };
    let now_ms = unix_now_millis();
    let local_creds = ensure_local_shared_credentials(acct, &clean_name, now_ms);
    let upload_req = UploadNearbyDeviceRequest {
        data: Some(NearbyDeviceUploadData {
            device: Some(NearbyDeviceProto {
                dusi: dusi.clone(),
                display_name: clean_name,
                last_active_timestamp: now_ms,
                status: 2, // DEVICE_STATUS_OPTED_IN
                device_type: Some(DeviceTypeProto {
                    form_factor: 2, // COMPUTER (laptop icon)
                    os_type: 2,     // ANDROID (matches Googlebook OS)
                }),
                extra_flag: 0,
                capabilities: Vec::new(),
            }),
            credentials: local_creds,
        }),
    };
    // Best-effort: if UploadNearbyDevice fails transiently, log and still proceed to fetch credentials
    if let Err(e) =
        grpc_unary::<_, EmptyProto>(&client, "UploadNearbyDevice", &upload_req, &bearer).await
    {
        eprintln!("UploadNearbyDevice warning: {e}");
    }

    // 3. ListMyDevices
    let devices_resp: ListMyDevicesResponse =
        grpc_unary(&client, "ListMyDevices", &EmptyProto {}, &bearer).await?;
    let devices: Vec<NearbyDeviceSummary> = devices_resp
        .devices
        .into_iter()
        .map(|d| {
            let (ff, os) = d
                .device_type
                .map(|dt| (dt.form_factor, dt.os_type))
                .unwrap_or((0, 0));
            NearbyDeviceSummary {
                dusi: d.dusi,
                display_name: d.display_name,
                status: d.status,
                form_factor: ff,
                os_type: os,
                last_active_timestamp: d.last_active_timestamp,
            }
        })
        .collect();

    // Pick the most recently active opted-in Android phone (NearbyPresenceService form_factor:
    // 4 = PHONE [verified live on Pixel 9 Pro], 1 = legacy PHONE, 0 = UNKNOWN; NEVER fall back
    // to TABLET=5, COMPUTER=2, TV=8, or WATCH=10).
    let mut candidates: Vec<&NearbyDeviceSummary> = devices
        .iter()
        .filter(|d| {
            d.dusi != dusi
                && d.status >= 2
                && !d.display_name.is_empty()
                && (d.form_factor == 4 || d.form_factor == 1 || d.form_factor == 0)
        })
        .collect();
    candidates.sort_by(|a, b| {
        let rank = |ff: i32| -> u8 {
            match ff {
                4 | 1 => 0, // PHONE
                _ => 1,     // UNKNOWN
            }
        };
        rank(a.form_factor)
            .cmp(&rank(b.form_factor))
            .then_with(|| b.last_active_timestamp.cmp(&a.last_active_timestamp))
    });
    let primary_phone_name = candidates.first().map(|d| d.display_name.clone());

    // 4. ListSharedCredentials
    let creds_resp: ListSharedCredentialsResponse = grpc_unary(
        &client,
        "ListSharedCredentials",
        &ListSharedCredentialsRequest { dusi: dusi.clone() },
        &bearer,
    )
    .await?;

    let b64 = base64::engine::general_purpose::STANDARD;
    let fallback_name = primary_phone_name
        .clone()
        .unwrap_or_else(|| "Android Phone".to_string());

    let mut shared_credentials = Vec::new();
    let total_server_creds = creds_resp.credentials.len();
    let mut skipped_creds = 0usize;
    for c in creds_resp.credentials {
        if c.key_seed.len() != 32 || c.metadata_encryption_key_tag_v0.len() != 32 {
            skipped_creds += 1;
            continue;
        }
        shared_credentials.push(SharedCredential {
            device_name: fallback_name.clone(),
            device_id: c.id.to_string(),
            secret_id_b64: String::new(),
            authenticity_key_b64: b64.encode(&c.key_seed),
            metadata_encryption_key_b64: None,
            metadata_encryption_key_tag_v0_b64: Some(b64.encode(&c.metadata_encryption_key_tag_v0)),
            encrypted_metadata_bytes_v0_b64: if c.encrypted_metadata_bytes_v0.is_empty() {
                None
            } else {
                Some(b64.encode(&c.encrypted_metadata_bytes_v0))
            },
            ldt_key_b64: None,
        });
    }
    if skipped_creds > 0 {
        eprintln!(
            "ListSharedCredentials: server returned {total_server_creds}, skipped {skipped_creds} non-v0 credentials"
        );
    }

    let now_secs = unix_now_secs();
    acct.last_sync_unix_secs = Some(now_secs);

    Ok(SyncedPresenceData {
        dusi,
        primary_phone_name,
        devices,
        shared_credentials,
        server_credential_count: total_server_creds,
        synced_at_unix_secs: now_secs,
    })
}

/// Number of consecutive 5-day local credentials to maintain (matches GMS `ermo.f()`).
const LOCAL_CREDENTIAL_COUNT: usize = 6;
/// Validity duration of each local credential window (5 days, matching GMS `TidepoolIdentityProvider`).
const LOCAL_CREDENTIAL_WINDOW_MS: i64 = 5 * 24 * 60 * 60 * 1000;
/// Grace buffer so the first credential is active immediately even with slight clock skew.
const LOCAL_CREDENTIAL_START_BUFFER_MS: i64 = 30 * 60 * 1000;

fn derive_tag_with_label(key_seed: &[u8; 32], label: &[u8], mek: &[u8]) -> Vec<u8> {
    let mut hmac_key = [0u8; 32];
    Hkdf::<Sha256>::new(Some(b"Google Nearby"), key_seed)
        .expand(label, &mut hmac_key)
        .expect("32 bytes is valid HKDF-SHA256 length");
    type HmacSha256 = Hmac<Sha256>;
    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(&hmac_key).expect("HMAC accepts any key length");
    mac.update(mek);
    mac.finalize().into_bytes().to_vec()
}

fn encrypt_metadata_aes_gcm(meta_bytes: &[u8], mek: &[u8], key_seed: &[u8; 32]) -> Vec<u8> {
    let zero_salt = [0u8; 32];
    let mut aes_key = [0u8; 32];
    Hkdf::<Sha256>::new(Some(&zero_salt), mek)
        .expand(&[], &mut aes_key)
        .expect("32 bytes is valid HKDF-SHA256 length");
    let mut iv = [0u8; 12];
    Hkdf::<Sha256>::new(Some(&zero_salt), key_seed)
        .expand(&[], &mut iv)
        .expect("12 bytes is valid HKDF-SHA256 length");
    Aes256Gcm::new_from_slice(&aes_key)
        .expect("32-byte AES-256 key")
        .encrypt(Nonce::from_slice(&iv), meta_bytes)
        .expect("AES-256-GCM encryption cannot fail")
}

/// Generate one wire-exact Nearby Presence v3 `SharedCredentialProto` (matching GMS `dsvw.p`/`r`
/// and `erms.r`) for this Mac to upload in `UploadNearbyDevice`.
fn generate_local_shared_credential(
    display_name: &str,
    start_time_millis: i64,
    end_time_millis: i64,
) -> SharedCredentialProto {
    let mut rng = rand::thread_rng();
    let mut key_seed = [0u8; 32];
    let mut mek_v0 = [0u8; 14];
    let mut mek_v1 = [0u8; 16];
    let mut pub_key = [0u8; 32];
    rng.fill_bytes(&mut key_seed);
    rng.fill_bytes(&mut mek_v0);
    rng.fill_bytes(&mut mek_v1);
    rng.fill_bytes(&mut pub_key);

    // GMS `dsvx.a(dsvx.h(key_seed))`: positive 63-bit ID from first 8 big-endian bytes of SHA-256(key_seed).
    let digest = Sha256::digest(key_seed);
    let raw_id = i64::from_be_bytes(digest[..8].try_into().unwrap());
    let id = if raw_id == i64::MIN {
        i64::MAX
    } else {
        raw_id.abs()
    };

    let meta_bytes = DeviceIdentityMetadataProto {
        device_type: 4, // DEVICE_TYPE_LAPTOP
        device_name: display_name.to_string(),
        field3_raw: Vec::new(),
        device_model_name: "Mac".to_string(),
    }
    .encode_to_vec();

    let encrypted_metadata_bytes_v0 = encrypt_metadata_aes_gcm(&meta_bytes, &mek_v0, &key_seed);
    let encrypted_metadata_bytes_v1 = encrypt_metadata_aes_gcm(&meta_bytes, &mek_v1, &key_seed);

    let v0_hmac_key = derive_hmac_key_from_authenticity_key(&key_seed);
    type HmacSha256 = Hmac<Sha256>;
    let mut v0_mac =
        <HmacSha256 as Mac>::new_from_slice(&v0_hmac_key).expect("HMAC accepts any key length");
    v0_mac.update(&mek_v0);
    let metadata_encryption_key_tag_v0 = v0_mac.finalize().into_bytes().to_vec();

    let metadata_encryption_key_tag_v1_mic_short = derive_tag_with_label(
        &key_seed,
        b"MIC Section short salt identity token HMAC key",
        &mek_v1,
    );
    let metadata_encryption_key_tag_v1_mic_ext = derive_tag_with_label(
        &key_seed,
        b"MIC Section extended salt identity token HMAC key",
        &mek_v1,
    );
    let metadata_encryption_key_tag_v1_sig = derive_tag_with_label(
        &key_seed,
        b"Signature Section identity token HMAC key",
        &mek_v1,
    );

    SharedCredentialProto {
        id,
        key_seed: key_seed.to_vec(),
        start_time_millis,
        end_time_millis,
        encrypted_metadata_bytes_v0: encrypted_metadata_bytes_v0.clone(),
        metadata_encryption_key_tag_v0,
        authenticity_public_key: pub_key.to_vec(),
        identity_type: 1, // IDENTITY_TYPE_PRIVATE_GROUP
        encrypted_metadata_bytes_v1,
        metadata_encryption_key_tag_v1_mic_short,
        key_algorithm: "Ed25519".to_string(),
        metadata_encryption_key_tag_v1_mic_ext,
        metadata_encryption_key_tag_v1_sig,
        version: 3,
        encrypted_metadata_bytes_v0_rust: encrypted_metadata_bytes_v0,
        provider_name: String::new(),
    }
}

/// Keep 6 rolling, non-expired 5-day `SharedCredentialProto` entries persisted on `acct`.
fn ensure_local_shared_credentials(
    acct: &mut GoogleAccountSession,
    display_name: &str,
    now_ms: i64,
) -> Vec<SharedCredentialProto> {
    let b64 = base64::engine::general_purpose::STANDARD;
    let mut creds: Vec<SharedCredentialProto> = acct
        .local_shared_credentials_b64
        .iter()
        .filter_map(|s| b64.decode(s.trim()).ok())
        .filter_map(|raw| SharedCredentialProto::decode(raw.as_slice()).ok())
        .filter(|c| {
            c.end_time_millis > now_ms + LOCAL_CREDENTIAL_START_BUFFER_MS
                && c.key_seed.len() == 32
                && c.metadata_encryption_key_tag_v0.len() == 32
        })
        .collect();
    creds.sort_by_key(|c| c.start_time_millis);

    let mut next_start = creds
        .last()
        .map(|c| c.end_time_millis)
        .unwrap_or(now_ms - LOCAL_CREDENTIAL_START_BUFFER_MS);
    while creds.len() < LOCAL_CREDENTIAL_COUNT {
        let end = next_start + LOCAL_CREDENTIAL_WINDOW_MS;
        creds.push(generate_local_shared_credential(display_name, next_start, end));
        next_start = end;
    }
    if creds.len() > LOCAL_CREDENTIAL_COUNT {
        creds.truncate(LOCAL_CREDENTIAL_COUNT);
    }

    acct.local_shared_credentials_b64 = creds
        .iter()
        .map(|c| b64.encode(c.encode_to_vec()))
        .collect();
    creds
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::presence::decrypt_v0_metadata;

    #[test]
    fn grpc_frame_roundtrip() {
        let req = ListSharedCredentialsRequest {
            dusi: "test-dusi-12345".into(),
        };
        let framed = grpc_frame_encode(&req);
        assert_eq!(framed[0], 0);
        let decoded: ListSharedCredentialsRequest = grpc_frame_decode(&framed).unwrap();
        assert_eq!(decoded, req);
    }

    #[test]
    fn parse_auth_kv_lines() {
        let sample = "SID=abc\nEmail=user@example.com\nToken=aas_et/test123\n";
        let kv = parse_auth_kv(sample);
        assert_eq!(kv.get("Email").map(String::as_str), Some("user@example.com"));
        assert_eq!(kv.get("Token").map(String::as_str), Some("aas_et/test123"));
    }

    #[test]
    fn local_shared_credentials_generate_persist_and_rotate() {
        let mut acct = GoogleAccountSession {
            email: "test@example.com".into(),
            android_id: "0123456789abcdef".into(),
            aas_token: "dummy".into(),
            dusi: None,
            last_sync_unix_secs: None,
            local_shared_credentials_b64: Vec::new(),
        };
        let now_ms = 1_797_720_000_000i64;
        let creds = ensure_local_shared_credentials(&mut acct, "Test MacBook", now_ms);
        assert_eq!(creds.len(), LOCAL_CREDENTIAL_COUNT);
        assert_eq!(acct.local_shared_credentials_b64.len(), LOCAL_CREDENTIAL_COUNT);
        assert!(creds[0].start_time_millis <= now_ms && creds[0].end_time_millis > now_ms);
        assert_eq!(creds[0].identity_type, 1);
        assert_eq!(creds[0].version, 3);
        assert_eq!(creds[0].key_algorithm, "Ed25519");
        assert_eq!(creds[0].key_seed.len(), 32);
        assert_eq!(creds[0].metadata_encryption_key_tag_v0.len(), 32);
        assert_eq!(creds[0].metadata_encryption_key_tag_v1_mic_short.len(), 32);
        assert_eq!(creds[0].metadata_encryption_key_tag_v1_mic_ext.len(), 32);
        assert_eq!(creds[0].metadata_encryption_key_tag_v1_sig.len(), 32);
        assert!(!creds[0].encrypted_metadata_bytes_v0.is_empty());

        // Calling again within the window reuses the exact same 6 credentials
        let creds_again = ensure_local_shared_credentials(&mut acct, "Test MacBook", now_ms + 60_000);
        assert_eq!(creds_again, creds);

        // Advancing 6 days drops the first expired slot and generates a fresh 6th slot
        let creds_rotated = ensure_local_shared_credentials(
            &mut acct,
            "Test MacBook",
            now_ms + 6 * 24 * 60 * 60 * 1000,
        );
        assert_eq!(creds_rotated.len(), LOCAL_CREDENTIAL_COUNT);
        assert_eq!(creds_rotated[0].id, creds[1].id);
        assert_ne!(creds_rotated[5].id, creds[5].id);

        // Verify metadata encryption roundtrip using presence::decrypt_v0_metadata
        let ks: [u8; 32] = [0x5Au8; 32];
        let mek = [0x33u8; 14];
        let meta = DeviceIdentityMetadataProto {
            device_type: 4,
            device_name: "Test MacBook".into(),
            field3_raw: Vec::new(),
            device_model_name: "Mac".into(),
        }
        .encode_to_vec();
        let enc = encrypt_metadata_aes_gcm(&meta, &mek, &ks);
        let dec = decrypt_v0_metadata(&enc, &mek, &ks).expect("metadata decrypt");
        assert_eq!(dec.device_type, 4);
        assert_eq!(dec.device_name, "Test MacBook");
    }
}
