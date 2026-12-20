use crate::protocol::{log_msg, AvailableDeviceInfo, CredentialsFile, SharedState};
use relay_core::attestation::{
    fetch_and_verify_best_keybox, fetch_google_crl, is_keybox_revoked, Keybox,
};
use relay_core::google_auth::{sync_nearby_presence, write_secret_file, GoogleAccountSession};
use relay_core::presence::DerivedPresenceKey;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, Mutex, RwLock};

pub(crate) fn format_keybox_summary(kb: &Keybox) -> String {
    let s = kb.summary();
    let root_tag = if s.has_google_root {
        "Google Root"
    } else {
        "Custom Root"
    };
    let mut parts = vec![format!("{} ({} certs, {})", s.algorithm, s.cert_count, root_tag)];
    if !s.key_matches_cert0 {
        parts.push("Key Mismatch".to_string());
    }
    if let Some(ref dt) = s.not_after_date {
        if kb.is_expired() {
            parts.push(format!("Expired {dt}"));
        } else {
            parts.push(format!("Valid until {dt}"));
        }
    }
    parts.join(" · ")
}

/// Threshold below which an otherwise valid, unrevoked keybox is proactively rotated (48 hours).
const KEYBOX_ROTATE_BEFORE_EXPIRY_SECS: i64 = 48 * 3600;

pub(crate) async fn perform_keybox_update_check(
    force_check: bool,
    keybox_slot: &Arc<RwLock<Option<Arc<Keybox>>>>,
    stored_keybox_path: &PathBuf,
    state: &Arc<Mutex<SharedState>>,
    cancel_dl_tx: &mpsc::Sender<()>,
    crl_cache: &Arc<Mutex<Option<(std::time::SystemTime, std::collections::HashSet<String>)>>>,
) -> Result<Option<String>, String> {
    let client = reqwest::Client::builder()
        .user_agent("Relay/1.0")
        .build()
        .map_err(|e| format!("HTTP client error: {e}"))?;

    // 1. Fetch (or reuse 6h-cached) Google passive public CRL — never sends any user keybox data.
    let cached_crl = if !force_check {
        let guard = crl_cache.lock().await;
        guard
            .as_ref()
            .filter(|(ts, _)| {
                ts.elapsed()
                    .map(|d| d < Duration::from_secs(6 * 3600))
                    .unwrap_or(false)
            })
            .map(|(_, set)| set.clone())
    } else {
        None
    };

    let revoked_serials = match cached_crl {
        Some(set) => set,
        None => {
            let fresh = fetch_google_crl(&client).await?;
            *crl_cache.lock().await = Some((std::time::SystemTime::now(), fresh.clone()));
            fresh
        }
    };

    // 2. Inspect currently loaded keybox against expiry (< 48h) and Google's CRL.
    let current_kb = keybox_slot.read().await.clone();
    let (needs_update, cur_not_after, cur_expired, cur_revoked) = match &current_kb {
        None => (true, None, false, false),
        Some(kb) => {
            let expired = kb.is_expired();
            let revoked = is_keybox_revoked(kb, &revoked_serials);
            let expiring_soon = kb
                .seconds_until_expiry()
                .map(|rem| rem < KEYBOX_ROTATE_BEFORE_EXPIRY_SECS)
                .unwrap_or(false);
            let bad_key = !kb.summary().key_matches_cert0 || !kb.summary().has_google_root;
            (
                expired || revoked || expiring_soon || bad_key,
                kb.summary().not_after_unix,
                expired,
                revoked,
            )
        }
    };

    // Reflect live CRL revocation / expiry state in UI even before (or if) catalog download fails.
    {
        let mut st = state.lock().await;
        if st.keybox_expired != cur_expired || st.keybox_revoked != cur_revoked {
            st.keybox_expired = cur_expired;
            st.keybox_revoked = cur_revoked;
            st.emit_status();
        }
    }

    if !needs_update && !force_check {
        return Ok(None);
    }

    // 3. Fetch, SHA-256 verify, parse, and locally validate best candidate from `evoker.qzz.io`.
    let (xml, new_kb, source_label) = fetch_and_verify_best_keybox(&client, &revoked_serials).await?;

    // If current keybox is still valid & unrevoked (>48h left) and user clicked manual check,
    // only replace when the catalog offers a strictly longer expiry — never downgrade!
    if !needs_update {
        let new_na = new_kb.summary().not_after_unix.unwrap_or(0);
        let old_na = cur_not_after.unwrap_or(0);
        if new_na <= old_na {
            return Ok(None);
        }
    }

    // 4. Atomic swap with backup of the previous keybox (`keybox.xml.bak`).
    if stored_keybox_path.exists() {
        let bak_path = stored_keybox_path.with_extension("xml.bak");
        let _ = fs::copy(stored_keybox_path, &bak_path);
    }
    let tmp_path = stored_keybox_path.with_extension("xml.tmp");
    write_secret_file(&tmp_path, xml.as_bytes())
        .map_err(|e| format!("Failed writing temp keybox: {e}"))?;
    fs::rename(&tmp_path, stored_keybox_path)
        .map_err(|e| format!("Failed swapping keybox.xml: {e}"))?;

    let summary = format_keybox_summary(&new_kb);
    let expires_at = new_kb.summary().not_after_date.clone();
    *keybox_slot.write().await = Some(Arc::new(new_kb));
    {
        let mut st = state.lock().await;
        st.keybox_loaded = true;
        st.keybox_summary = Some(summary.clone());
        st.keybox_expired = false;
        st.keybox_revoked = false;
        st.keybox_expires_at = expires_at.clone();
        st.emit_status();
    }
    let _ = cancel_dl_tx.try_send(());

    let exp_str = expires_at.as_deref().unwrap_or("unknown");
    Ok(Some(format!(
        "Updated keybox ({source_label}, valid until {exp_str})"
    )))
}


// ---------------------------------------------------------------------------
// Main daemon orchestration
// ---------------------------------------------------------------------------

pub(crate) fn default_data_dir() -> PathBuf {
    if let Ok(home) = std::env::var("HOME") {
        PathBuf::from(home)
            .join("Library")
            .join("Application Support")
            .join("Relay")
    } else {
        PathBuf::from(".")
    }
}

pub(crate) fn local_mac_display_name() -> String {
    if let Ok(out) = std::process::Command::new("/usr/sbin/scutil")
        .args(["--get", "ComputerName"])
        .output()
    {
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !s.is_empty() {
                return s;
            }
        }
    }
    if let Ok(out) = std::process::Command::new("/bin/hostname").output() {
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout)
                .trim()
                .trim_end_matches(".local")
                .to_string();
            if !s.is_empty() {
                return s;
            }
        }
    }
    "Mac".to_string()
}

pub(crate) async fn perform_cloud_sync_and_reload(
    acct_slot: &Arc<Mutex<Option<GoogleAccountSession>>>,
    account_path: &PathBuf,
    synced_creds_path: &PathBuf,
    derived_keys: &Arc<RwLock<Vec<DerivedPresenceKey>>>,
    local_identity: &Arc<RwLock<(String, String)>>,
    state: &Arc<Mutex<SharedState>>,
) -> Result<(String, usize), String> {
    let mut acct = {
        let guard = acct_slot.lock().await;
        guard
            .clone()
            .ok_or_else(|| "Not signed in to a Google Account".to_string())?
    };

    let mac_name = local_mac_display_name();
    let synced = sync_nearby_presence(&mut acct, &mac_name).await?;

    // Save updated account session (`0600`)
    let acct_json = serde_json::to_vec_pretty(&acct).map_err(|e| e.to_string())?;
    write_secret_file(account_path, &acct_json)?;

    // Save synced Nearby Presence credentials (`0600`)
    let local_id = acct
        .dusi
        .clone()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| acct.android_id.clone());
    let creds_file = CredentialsFile {
        device_id: local_id.clone(),
        device_name: mac_name.clone(),
        shared_credentials: synced.shared_credentials.clone(),
    };
    let creds_json = serde_json::to_vec_pretty(&creds_file).map_err(|e| e.to_string())?;
    write_secret_file(synced_creds_path, &creds_json)?;

    // Hot-reload derived presence keys & local identity in memory!
    let with_enc_meta = synced
        .shared_credentials
        .iter()
        .filter(|c| c.encrypted_metadata_bytes_v0_b64.is_some())
        .count();
    let new_derived: Vec<DerivedPresenceKey> = synced
        .shared_credentials
        .iter()
        .filter_map(|c| c.derive_keys().ok())
        .collect();
    let count = new_derived.len();
    {
        let mut dk = derived_keys.write().await;
        *dk = new_derived;
    }
    {
        let mut id = local_identity.write().await;
        *id = (local_id, mac_name);
    }
    {
        let mut guard = acct_slot.lock().await;
        *guard = Some(acct.clone());
    }
    let primary_name_log = synced
        .primary_phone_name
        .as_deref()
        .unwrap_or("<none>")
        .to_string();
    let devices_summary: Vec<String> = synced
        .devices
        .iter()
        .map(|d| {
            format!(
                "'{}'(ff={},os={},st={},ts={})",
                d.display_name, d.form_factor, d.os_type, d.status, d.last_active_timestamp
            )
        })
        .collect();
    let mut cloud_devices: Vec<AvailableDeviceInfo> = Vec::new();
    for d in &synced.devices {
        if d.dusi == synced.dusi || d.status < 2 || d.display_name.trim().is_empty() {
            continue;
        }
        let ff = match d.form_factor {
            4 | 1 | 0 => "phone",
            5 => "tablet",
            _ => continue,
        };
        if !cloud_devices.iter().any(|x| x.name == d.display_name) {
            cloud_devices.push(AvailableDeviceInfo {
                name: d.display_name.clone(),
                form_factor: ff.to_string(),
            });
        }
    }
    {
        let mut st = state.lock().await;
        st.signed_in = true;
        st.account_email = Some(acct.email.clone());
        st.credential_count = count;
        st.last_sync_unix = Some(synced.synced_at_unix_secs);
        for dev in cloud_devices {
            if !st.available_devices.iter().any(|x| x.name == dev.name) {
                st.available_devices.push(dev);
            }
        }
        if let Some(ref pref) = st.preferred_device.clone() {
            if !st.ble_nearby {
                st.device_name = pref.clone();
            }
        } else if let Some(phone_name) = synced.primary_phone_name {
            if st.device_name.is_empty() || st.device_name == "Android Phone" || !st.ble_nearby {
                st.device_name = phone_name;
            }
        }
        st.emit_status();
    }

    log_msg(format!(
        "Google cloud sync ok for {}: {}/{} credentials ({} with v0 encrypted metadata), primary='{}', devices=[{}]",
        acct.email,
        count,
        synced.server_credential_count,
        with_enc_meta,
        primary_name_log,
        devices_summary.join(", ")
    ));
    Ok((acct.email, count))
}

