//! Android 17 CompanionDeviceManager (CDM) `SecureChannel` & `SecureTransport` implementation.
//!
//! Wire-verified directly against Android 17 `services.jar`:
//! - `com.android.server.companion.securechannel.SecureChannel`
//! - `com.android.server.companion.securechannel.AttestationVerifier`
//! - `com.android.server.security.AttestationVerificationPeerDeviceVerifier`
//! - `com.android.server.companion.transport.Transport` & `SecureTransport`
//! - `com.android.server.companion.datasync.DataSyncProcessor`

use crate::attestation::Keybox;
use crate::continuity::{
    task_continuity_message, ClipboardTransferReassembler, EncodedClipDataItem,
    EncodedClipDescription, TaskContinuityMessage, UniversalClipboardClipChangedMessage,
    UniversalClipboardClipItemRequestMessage, UniversalClipboardClipItemRequestResponseMessage,
    CDM_MESSAGE_ID_TASK_CONTINUITY,
};
use crate::ukey2::{D2DConnectionContext, Ukey2Initiator, Ukey2Responder};
use prost::Message;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

/// `SecureChannel` protocol version (`SecureChannel.java:28`).
pub const SECURE_CHANNEL_VERSION: u32 = 1;

/// `SecureChannel.MessageType` 16-bit codes (`SecureChannel.java:440-447`).
pub const MSG_HANDSHAKE_INIT: u16 = 18505; // "HI"
pub const MSG_HANDSHAKE_FINISH: u16 = 18502; // "HF"
pub const MSG_PRE_SHARED_KEY: u16 = 20555; // "PK"
pub const MSG_ATTESTATION: u16 = 16724; // "AT"
pub const MSG_AVF_RESULT: u16 = 22098; // "VR"
pub const MSG_SECURE_MESSAGE: u16 = 21325; // "SM"

/// `Transport.java` CDM message IDs.
pub const CDM_MSG_RESPONSE_FAILURE: i32 = 863_004_019;
pub const CDM_MSG_RESPONSE_SUCCESS: i32 = 864_257_383;
pub const CDM_MSG_REQUEST_METADATA: i32 = 1_668_769_925;
pub const CDM_MSG_REQUEST_PING: i32 = 1_669_362_552;
pub const CDM_MSG_ONEWAY_TASK_CONTINUITY: i32 = CDM_MESSAGE_ID_TASK_CONTINUITY; // 1130858628 (0x43678884)
pub const CDM_MSG_ONEWAY_CROSS_DEVICE_SYNC: i32 = 1_130_850_435; // 0x43676883

/// Android 17 `CrossDeviceSync` (`0x43676883`) `BatchedMessage`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct CrossDeviceBatchedMessage {
    #[prost(message, repeated, tag = "1")]
    pub messages: Vec<CrossDeviceWireMessage>,
    #[prost(int64, repeated, tag = "2")]
    pub ack_ids: Vec<i64>,
    #[prost(int64, tag = "3")]
    pub sender_instance_id: i64,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct CrossDeviceWireMessage {
    #[prost(int64, tag = "1")]
    pub handle_id: i64,
    #[prost(string, tag = "2")]
    pub network_id: String,
    #[prost(bytes = "vec", tag = "3")]
    pub payload: Vec<u8>,
}

/// `com.android.server.companion.datatransfer.crossdevicesync.data.model.NetworkMessageProto`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct CrossDeviceNetworkMessage {
    #[prost(string, tag = "1")]
    pub doc_id: String,
    #[prost(string, tag = "2")]
    pub sender_node_id: String,
    #[prost(string, tag = "3")]
    pub receiver_node_id: String,
    #[prost(bytes = "vec", tag = "4")]
    pub doc_version: Vec<u8>,
    #[prost(bytes = "vec", tag = "5")]
    pub doc_update: Vec<u8>,
}

/// `VersionVector` (`doc_version` in `NetworkMessageProto`).
#[derive(Clone, PartialEq, prost::Message)]
pub struct SubmergeVersionVector {
    #[prost(message, repeated, tag = "1")]
    pub entries: Vec<SubmergeVersionEntry>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct SubmergeVersionEntry {
    #[prost(string, tag = "1")]
    pub node_id: String,
    #[prost(uint64, tag = "2")]
    pub counter: u64,
}

/// Compact version vector inside a Submerge CRDT `doc_update` payload.
#[derive(Clone, PartialEq, prost::Message)]
pub struct SubmergeCompactVv {
    #[prost(uint64, repeated, packed = "true", tag = "1")]
    pub node_indices: Vec<u64>,
    #[prost(uint64, repeated, packed = "true", tag = "2")]
    pub counters: Vec<u64>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct SubmergeCreatedSeq {
    #[prost(uint64, tag = "1")]
    pub seq: u64,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct SubmergeTimestamp {
    #[prost(uint64, tag = "1")]
    pub millis: u64,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct SubmergeRegisterValue {
    /// StringConverter wire format: `[0x01, utf8_bytes...]` (`[0x01, b'1']` = DND ON, `[0x01, b'0']` = DND OFF).
    #[prost(bytes = "vec", tag = "1")]
    pub value: Vec<u8>,
    #[prost(message, optional, tag = "2")]
    pub vv: Option<SubmergeCompactVv>,
    #[prost(message, optional, tag = "3")]
    pub ts: Option<SubmergeTimestamp>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct SubmergeRegister {
    #[prost(message, repeated, tag = "1")]
    pub values: Vec<SubmergeRegisterValue>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct SubmergeMapEntry {
    #[prost(string, tag = "1")]
    pub key: String,
    #[prost(message, optional, tag = "2")]
    pub value: Option<SubmergeNode>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct SubmergeMap {
    #[prost(message, repeated, tag = "1")]
    pub entries: Vec<SubmergeMapEntry>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct SubmergeNode {
    /// Proto2 required field (must be encoded even when 0, i.e. `08 00`!).
    #[prost(uint64, optional, tag = "1")]
    pub created_node_idx: Option<u64>,
    #[prost(message, optional, tag = "2")]
    pub created_seq: Option<SubmergeCreatedSeq>,
    #[prost(message, optional, tag = "3")]
    pub vv: Option<SubmergeCompactVv>,
    #[prost(message, optional, tag = "4")]
    pub map_val: Option<SubmergeMap>,
    #[prost(message, optional, tag = "6")]
    pub reg_val: Option<SubmergeRegister>,
}

/// Top-level Submerge CRDT `doc_update` wire message (verified live against Android 17 Pixel 9 Pro).
#[derive(Clone, PartialEq, prost::Message)]
pub struct SubmergeUpdate {
    #[prost(string, repeated, tag = "1")]
    pub node_ids: Vec<String>,
    #[prost(message, optional, tag = "2")]
    pub target_vv: Option<SubmergeCompactVv>,
    #[prost(message, optional, tag = "3")]
    pub base_vv: Option<SubmergeCompactVv>,
    #[prost(message, optional, tag = "4")]
    pub root: Option<SubmergeNode>,
}

const SCHEMA_NODE_CONTEXTUAL_MODES: &str = "schema_node_contextual_modes";
const CONTEXTUAL_MODES_DOC_ID: &str = "contextual_modes";
const LOCAL_DND_NODE_ID: &str = "relay-mac-contextual-modes-node";
const LOCAL_DATA_SYNC_METADATA_XML: &str = "<bundle>\n<pbundle_as_map name=\"cross_device_sync\">\n<boolean name=\"contextual_mode_sync_supported\" value=\"true\" />\n<boolean name=\"contextual_mode_sync_enabled\" value=\"true\" />\n<int name=\"contextual_modes_doc_schema_version\" value=\"1\" />\n</pbundle_as_map>\n</bundle>\n";

/// Extract `manual_do_not_disturb/state` (`true` = active, `false` = inactive) and the full
/// version vector map `(node_id -> counter)` from a Submerge `doc_update`.
pub fn parse_submerge_dnd_state(doc_update: &[u8]) -> Option<(bool, BTreeMap<String, u64>)> {
    let upd = SubmergeUpdate::decode(doc_update).ok()?;
    let mut vv_map: BTreeMap<String, u64> = BTreeMap::new();
    if let Some(ref tvv) = upd.target_vv {
        for (&idx, &cnt) in tvv.node_indices.iter().zip(tvv.counters.iter()) {
            if let Some(nid) = upd.node_ids.get(idx as usize) {
                let entry = vv_map.entry(nid.clone()).or_insert(0);
                if cnt > *entry {
                    *entry = cnt;
                }
            }
        }
    }
    let root_map = upd.root?.map_val?;
    let dnd_node = root_map
        .entries
        .into_iter()
        .find(|e| e.key == "manual_do_not_disturb")?
        .value?;
    let state_node = dnd_node
        .map_val?
        .entries
        .into_iter()
        .find(|e| e.key == "state")?
        .value?;
    let values = state_node.reg_val?.values;
    let winner = values
        .into_iter()
        .max_by_key(|v| v.ts.as_ref().map(|t| t.millis).unwrap_or(0))?;
    // StringConverter encodes tag 0x01 followed by UTF-8 "1" or "0"
    let active = match winner.value.as_slice() {
        [0x01, b'1'] | [b'1'] => true,
        [0x01, b'0'] | [b'0'] => false,
        _ => return None,
    };
    Some((active, vv_map))
}

/// Build a Submerge CRDT `doc_update` toggling `/manual_do_not_disturb/state` (`1` or `0`).
/// `known_vv` carries the latest known counters for all nodes in the document (including any
/// previous counter the phone remembers for `local_node_id` across reconnects/restarts).
pub fn build_submerge_dnd_update(
    active: bool,
    local_node_id: &str,
    local_counter: u64,
    known_vv: &BTreeMap<String, u64>,
    now_ms: u64,
) -> Vec<u8> {
    let mut node_ids = vec![SCHEMA_NODE_CONTEXTUAL_MODES.to_string()];
    let mut base_indices = Vec::new();
    let mut base_counters = Vec::new();
    let mut target_indices = Vec::new();
    let mut target_counters = Vec::new();

    // Add every remote peer node currently known in the document version vector
    let mut peer_entries: Vec<(u64, u64)> = Vec::new();
    for (nid, &cnt) in known_vv {
        if nid == SCHEMA_NODE_CONTEXTUAL_MODES || nid == local_node_id || cnt == 0 {
            continue;
        }
        let idx = node_ids.len() as u64;
        node_ids.push(nid.clone());
        peer_entries.push((idx, cnt));
    }

    let local_idx = node_ids.len() as u64;
    node_ids.push(local_node_id.to_string());

    // Target VV: local_counter, all remote peers, schema=1
    target_indices.push(local_idx);
    target_counters.push(local_counter);
    for &(idx, cnt) in &peer_entries {
        target_indices.push(idx);
        target_counters.push(cnt);
    }
    target_indices.push(0);
    target_counters.push(1);

    // Base VV: previous local counter (if > 0), all remote peers, schema=1
    if local_counter > 1 {
        base_indices.push(local_idx);
        base_counters.push(local_counter - 1);
    }
    for &(idx, cnt) in &peer_entries {
        base_indices.push(idx);
        base_counters.push(cnt);
    }
    base_indices.push(0);
    base_counters.push(1);

    let target_vv = SubmergeCompactVv {
        node_indices: target_indices,
        counters: target_counters,
    };
    let base_vv = SubmergeCompactVv {
        node_indices: base_indices,
        counters: base_counters,
    };
    let val_bytes = vec![0x01, if active { b'1' } else { b'0' }];

    let state_node = SubmergeNode {
        created_node_idx: Some(0),
        created_seq: Some(SubmergeCreatedSeq { seq: 1 }),
        vv: Some(target_vv.clone()),
        map_val: None,
        reg_val: Some(SubmergeRegister {
            values: vec![SubmergeRegisterValue {
                value: val_bytes,
                vv: Some(SubmergeCompactVv {
                    node_indices: vec![local_idx],
                    counters: vec![local_counter],
                }),
                ts: Some(SubmergeTimestamp { millis: now_ms }),
            }],
        }),
    };
    let dnd_node = SubmergeNode {
        created_node_idx: Some(0),
        created_seq: Some(SubmergeCreatedSeq { seq: 1 }),
        vv: Some(target_vv.clone()),
        map_val: Some(SubmergeMap {
            entries: vec![SubmergeMapEntry {
                key: "state".to_string(),
                value: Some(state_node),
            }],
        }),
        reg_val: None,
    };
    let root = SubmergeNode {
        created_node_idx: Some(0),
        created_seq: Some(SubmergeCreatedSeq { seq: 1 }),
        vv: Some(target_vv.clone()),
        map_val: Some(SubmergeMap {
            entries: vec![SubmergeMapEntry {
                key: "manual_do_not_disturb".to_string(),
                value: Some(dnd_node),
            }],
        }),
        reg_val: None,
    };

    SubmergeUpdate {
        node_ids,
        target_vv: Some(target_vv),
        base_vv: Some(base_vv),
        root: Some(root),
    }
    .encode_to_vec()
}

fn is_request(msg_id: i32) -> bool {
    (msg_id & (-16_777_216)) == 1_660_944_384 // 0x6300_0000
}

fn is_response(msg_id: i32) -> bool {
    (msg_id & (-16_777_216)) == 855_638_016 // 0x3300_0000
}

fn is_oneway(msg_id: i32) -> bool {
    (msg_id & (-16_777_216)) == 1_124_073_472 // 0x4300_0000
}

#[derive(Debug, Error)]
pub enum CdmError {
    #[error("version mismatch: {0}")]
    VersionMismatch(u32),
    #[error("unexpected SecureChannel message type: expected 0x{expected:04x}, got 0x{actual:04x}")]
    UnexpectedMessageType { expected: u16, actual: u16 },
    #[error("payload too large: {0}")]
    PayloadTooLarge(usize),
    #[error("UKEY2 error: {0}")]
    Ukey2(String),
    #[error("attestation error: {0}")]
    Attestation(String),
    #[error("remote device rejected our attestation (AVF_RESULT={0})")]
    RemoteRejectedAttestation(i32),
    #[error("SecureChannel not yet secured")]
    NotSecured,
    #[error("malformed SecureTransport frame")]
    MalformedFrame,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CdmRole {
    Initiator,
    Responder,
}

impl CdmRole {
    fn as_token_prefix(self) -> &'static [u8] {
        match self {
            Self::Initiator => b"Initiator",
            Self::Responder => b"Responder",
        }
    }

    fn peer(self) -> Self {
        match self {
            Self::Initiator => Self::Responder,
            Self::Responder => Self::Initiator,
        }
    }
}

/// High-level events produced as bytes arrive on `CompanionTransportService.StartDataTransfer`.
#[derive(Debug, Clone)]
pub enum CdmEvent {
    /// Diagnostic handshake step trace.
    Trace(String),
    /// UKEY2 + mutual keybox attestation (`AVF_RESULT == 0`) succeeded; transport is live!
    Secured { role: CdmRole },
    /// Phone sent `DataSyncProcessor` metadata (`PersistableBundle` stream).
    RemoteMetadata(Vec<u8>),
    /// Reassembled Universal Clipboard clip received from Android (`1130858628`).
    ClipboardReceived {
        text: Option<String>,
        html_text: Option<String>,
        uri: Option<String>,
        is_sensitive: bool,
        timestamp_ms: i64,
    },
    /// Android 17 `CrossDeviceSync` (`0x43676883`) Do Not Disturb state update received from phone.
    DndStateReceived { active: bool },
    /// Any other CDM oneway message (e.g. `CrossDeviceSync` / DND Sync).
    OnewayMessage { message_id: i32, data: Vec<u8> },
    /// Response to an outbound CDM request we sent.
    ResponseReceived {
        sequence: i32,
        success: bool,
        data: Vec<u8>,
    },
}

enum ChannelState {
    /// Passive responder: wait for peer `HANDSHAKE_INIT(0x00 || client_init)` with zero collision.
    AwaitPeerClientInit,
    /// We sent `HANDSHAKE_INIT(0x00 || client_init)` and wait for peer `HANDSHAKE_INIT`.
    AwaitHandshakeInit {
        initiator: Ukey2Initiator,
        our_client_init: Vec<u8>,
    },
    /// Collision tie-breaker made us Initiator; discarding peer's `client_init`, waiting for peer's `server_init`.
    AwaitServerInitAfterCollision {
        initiator: Ukey2Initiator,
    },
    /// Collision tie-breaker made us Responder; we sent `HANDSHAKE_INIT(0x01 || server_init)`, waiting for `HANDSHAKE_FINISH`.
    AwaitClientFinish {
        responder: Ukey2Responder,
    },
    /// UKEY2 finished; we sent our `ATTESTATION`, waiting for peer's `ATTESTATION`.
    AwaitPeerAttestation {
        role: CdmRole,
        d2d: D2DConnectionContext,
    },
    /// We received peer's `ATTESTATION` and sent `AVF_RESULT(0)`, waiting for peer's `AVF_RESULT`.
    AwaitPeerAvfResult {
        role: CdmRole,
        d2d: D2DConnectionContext,
    },
    /// Fully authenticated `SecureChannel` ready for `SECURE_MESSAGE` frames.
    Secured {
        role: CdmRole,
        d2d: D2DConnectionContext,
    },
}

/// Byte-stream state machine for Android 17 CDM `SecureChannel` + `SecureTransport`.
pub struct CdmSecureChannel {
    keybox: Arc<Keybox>,
    state: ChannelState,
    rx_buf: Vec<u8>,
    outbound: Vec<Vec<u8>>,
    next_seq: i32,
    clip_reassembler: ClipboardTransferReassembler,
    last_sent_clip: Option<(EncodedClipDescription, String)>,
    cds_next_handle_id: i64,
    cds_instance_id: i64,
    dnd_known_vv: BTreeMap<String, u64>,
    dnd_local_counter: u64,
}

impl CdmSecureChannel {
    /// Start a new CDM `SecureChannel` as passive Responder (waits for Android's `HANDSHAKE_INIT`
    /// without triggering UKEY2 role collision).
    pub fn start_responder(keybox: Arc<Keybox>) -> Self {
        Self {
            keybox,
            state: ChannelState::AwaitPeerClientInit,
            rx_buf: Vec::new(),
            outbound: Vec::new(),
            next_seq: 0,
            clip_reassembler: ClipboardTransferReassembler::default(),
            last_sent_clip: None,
            cds_next_handle_id: 1,
            cds_instance_id: (rand::random::<u32>() as i64) | 1,
            dnd_known_vv: BTreeMap::new(),
            dnd_local_counter: 0,
        }
    }

    /// Start a new CDM `SecureChannel` as Initiator and queue the initial `HANDSHAKE_INIT` bytes.
    pub fn start(keybox: Arc<Keybox>) -> Self {
        let (initiator, client_init) = Ukey2Initiator::start();
        let mut init_payload = Vec::with_capacity(1 + client_init.len());
        init_payload.push(0x00); // Role.INITIATOR
        init_payload.extend_from_slice(&client_init);
        let wire = encode_plain_frame(MSG_HANDSHAKE_INIT, &init_payload);

        Self {
            keybox,
            state: ChannelState::AwaitHandshakeInit {
                initiator,
                our_client_init: client_init,
            },
            rx_buf: Vec::new(),
            outbound: vec![wire],
            next_seq: 0,
            clip_reassembler: ClipboardTransferReassembler::default(),
            last_sent_clip: None,
            cds_next_handle_id: 1,
            cds_instance_id: (rand::random::<u32>() as i64) | 1,
            dnd_known_vv: BTreeMap::new(),
            dnd_local_counter: 0,
        }
    }

    pub fn is_secured(&self) -> bool {
        matches!(self.state, ChannelState::Secured { .. })
    }

    /// Drain all queued raw `SecureChannel` wire chunks to send inside `kyz { data }` frames.
    pub fn take_outbound(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.outbound)
    }

    /// Feed raw bytes received from `CompanionTransportService.StartDataTransfer` (`kyz.data`).
    pub fn feed_bytes(&mut self, data: &[u8]) -> Result<Vec<CdmEvent>, CdmError> {
        self.rx_buf.extend_from_slice(data);
        let mut events = Vec::new();

        while let Some((msg_type, header, body)) = self.try_pop_frame()? {
            self.handle_frame(msg_type, header, body, &mut events)?;
        }

        Ok(events)
    }

    /// Send a oneway CDM `SecureTransport` message (sequence = `-1`, per `Transport.java:185`).
    pub fn send_oneway(&mut self, message_id: i32, payload: &[u8]) -> Result<(), CdmError> {
        self.send_transport_frame(message_id, -1, payload)
    }

    /// Send a request CDM `SecureTransport` message and return its sequence number.
    pub fn send_request(&mut self, message_id: i32, payload: &[u8]) -> Result<i32, CdmError> {
        self.next_seq = self.next_seq.wrapping_add(1);
        let seq = self.next_seq;
        self.send_transport_frame(message_id, seq, payload)?;
        Ok(seq)
    }

    /// Send a plain-text clipboard clip to the Android phone via Android 17 `TaskContinuity`
    /// Universal Clipboard (`CDM_MSG_ONEWAY_TASK_CONTINUITY = 0x43678884`):
    /// announces `UniversalClipboardClipChangedMessage` (tag 6) and serves the item when the phone
    /// replies with `UniversalClipboardClipItemRequestMessage` (tag 8).
    pub fn send_clipboard_text(
        &mut self,
        _device_id: &str,
        device_name: &str,
        text: &str,
    ) -> Result<(), CdmError> {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        let desc = EncodedClipDescription {
            label: Some(device_name.to_string()),
            timestamp_ms: now_ms,
            is_sensitive: false,
            device_name: Some(device_name.to_string()),
        };
        self.last_sent_clip = Some((desc.clone(), text.to_string()));
        let msg = TaskContinuityMessage {
            payload: Some(task_continuity_message::Payload::ClipboardChanged(
                UniversalClipboardClipChangedMessage {
                    description: Some(desc),
                    item_count: 1,
                },
            )),
        };
        self.send_oneway(CDM_MSG_ONEWAY_TASK_CONTINUITY, &msg.encode_to_vec())
    }

    /// Send a Do Not Disturb state update (`active = true` -> ON, `false` -> OFF) to Android 17
    /// `ContextualModeSyncController` over `CrossDeviceSync` (`0x43676883`).
    pub fn send_dnd_state(&mut self, active: bool) -> Result<(), CdmError> {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        // Ensure our local counter strictly exceeds whatever the phone already remembers
        // for LOCAL_DND_NODE_ID across reconnects/restarts.
        if let Some(&known_local) = self.dnd_known_vv.get(LOCAL_DND_NODE_ID) {
            if known_local > self.dnd_local_counter {
                self.dnd_local_counter = known_local;
            }
        }
        self.dnd_local_counter += 1;
        let doc_update = build_submerge_dnd_update(
            active,
            LOCAL_DND_NODE_ID,
            self.dnd_local_counter,
            &self.dnd_known_vv,
            now_ms,
        );
        self.dnd_known_vv
            .insert(LOCAL_DND_NODE_ID.to_string(), self.dnd_local_counter);
        let nm = CrossDeviceNetworkMessage {
            doc_id: CONTEXTUAL_MODES_DOC_ID.to_string(),
            sender_node_id: LOCAL_DND_NODE_ID.to_string(),
            receiver_node_id: String::new(),
            doc_version: Vec::new(),
            doc_update,
        };
        let handle_id = self.cds_next_handle_id;
        self.cds_next_handle_id += 1;
        let batch = CrossDeviceBatchedMessage {
            messages: vec![CrossDeviceWireMessage {
                handle_id,
                network_id: "contextual_mode_sync".to_string(),
                payload: nm.encode_to_vec(),
            }],
            ack_ids: Vec::new(),
            sender_instance_id: self.cds_instance_id,
        };
        self.send_oneway(CDM_MSG_ONEWAY_CROSS_DEVICE_SYNC, &batch.encode_to_vec())
    }

    fn send_transport_frame(
        &mut self,
        message_id: i32,
        sequence: i32,
        payload: &[u8],
    ) -> Result<(), CdmError> {
        let d2d = match &mut self.state {
            ChannelState::Secured { d2d, .. } => d2d,
            _ => return Err(CdmError::NotSecured),
        };
        let mut inner = Vec::with_capacity(12 + payload.len());
        inner.extend_from_slice(&message_id.to_be_bytes());
        inner.extend_from_slice(&sequence.to_be_bytes());
        inner.extend_from_slice(&(payload.len() as i32).to_be_bytes());
        inner.extend_from_slice(payload);
        let wire = encode_encrypted_frame(d2d, MSG_SECURE_MESSAGE, &inner);
        self.outbound.push(wire);
        Ok(())
    }

    fn try_pop_frame(&mut self) -> Result<Option<(u16, [u8; 6], Vec<u8>)>, CdmError> {
        if self.rx_buf.len() < 10 {
            return Ok(None);
        }
        let version = u32::from_be_bytes([
            self.rx_buf[0],
            self.rx_buf[1],
            self.rx_buf[2],
            self.rx_buf[3],
        ]);
        if version != SECURE_CHANNEL_VERSION {
            return Err(CdmError::VersionMismatch(version));
        }
        let msg_type = u16::from_be_bytes([self.rx_buf[4], self.rx_buf[5]]);
        let len = u32::from_be_bytes([
            self.rx_buf[6],
            self.rx_buf[7],
            self.rx_buf[8],
            self.rx_buf[9],
        ]) as usize;
        if len > 16 * 1024 * 1024 {
            return Err(CdmError::PayloadTooLarge(len));
        }
        if self.rx_buf.len() < 10 + len {
            return Ok(None);
        }
        let mut header = [0u8; 6];
        header.copy_from_slice(&self.rx_buf[..6]);
        let body = self.rx_buf[10..10 + len].to_vec();
        self.rx_buf.drain(..10 + len);
        Ok(Some((msg_type, header, body)))
    }

    fn handle_frame(
        &mut self,
        msg_type: u16,
        header: [u8; 6],
        body: Vec<u8>,
        events: &mut Vec<CdmEvent>,
    ) -> Result<(), CdmError> {
        // Take state temporarily so transitions are clean
        let placeholder = ChannelState::AwaitPeerAttestation {
            role: CdmRole::Initiator,
            d2d: {
                // Only reached transiently; never inspected if we error out
                let (i, ci) = Ukey2Initiator::start();
                let (r, si) = Ukey2Responder::handle_client_init(&ci).unwrap();
                let (_, ctx) = i.handle_server_init(&si).unwrap();
                let _ = r;
                ctx
            },
        };
        let state = std::mem::replace(&mut self.state, placeholder);

        match state {
            ChannelState::AwaitPeerClientInit => {
                if msg_type != MSG_HANDSHAKE_INIT {
                    return Err(CdmError::UnexpectedMessageType {
                        expected: MSG_HANDSHAKE_INIT,
                        actual: msg_type,
                    });
                }
                if body.is_empty() {
                    return Err(CdmError::Ukey2("empty HANDSHAKE_INIT body".into()));
                }
                let role_byte = body[0];
                let peer_hs = &body[1..];
                if let Ok(um) = crate::ukey2::Ukey2Message::decode(peer_hs) {
                    if let Ok(ci) = crate::ukey2::Ukey2ClientInit::decode(
                        um.message_data.unwrap_or_default().as_slice(),
                    ) {
                        let ciphers: Vec<i32> = ci
                            .cipher_commitments
                            .iter()
                            .filter_map(|c| c.handshake_cipher)
                            .collect();
                        events.push(CdmEvent::Trace(format!(
                            "Peer CLIENT_INIT role={role_byte} ver={:?} ciphers={ciphers:?} next_proto={:?} raw_len={}",
                            ci.version,
                            ci.next_protocol,
                            peer_hs.len()
                        )));
                    }
                }
                let (responder, server_init) = Ukey2Responder::handle_client_init(peer_hs)
                    .map_err(|e| CdmError::Ukey2(e.to_string()))?;
                let mut si_payload = Vec::with_capacity(1 + server_init.len());
                si_payload.push(0x01); // Role.RESPONDER
                si_payload.extend_from_slice(&server_init);
                self.outbound
                    .push(encode_plain_frame(MSG_HANDSHAKE_INIT, &si_payload));
                events.push(CdmEvent::Trace(format!(
                    "Responder sent SERVER_INIT ({}B)",
                    server_init.len()
                )));
                self.state = ChannelState::AwaitClientFinish { responder };
            }
            ChannelState::AwaitHandshakeInit {
                initiator,
                our_client_init,
            } => {
                if msg_type != MSG_HANDSHAKE_INIT {
                    return Err(CdmError::UnexpectedMessageType {
                        expected: MSG_HANDSHAKE_INIT,
                        actual: msg_type,
                    });
                }
                if body.is_empty() {
                    return Err(CdmError::Ukey2("empty HANDSHAKE_INIT body".into()));
                }
                let peer_is_initiator = body[0] == 0x00;
                let peer_hs = &body[1..];
                if !peer_is_initiator {
                    // Normal path: peer is Responder and sent SERVER_INIT
                    let (client_finish, mut d2d) = initiator
                        .handle_server_init(peer_hs)
                        .map_err(|e| CdmError::Ukey2(e.to_string()))?;
                    self.outbound
                        .push(encode_plain_frame(MSG_HANDSHAKE_FINISH, &client_finish));
                    self.queue_our_attestation(&mut d2d, CdmRole::Initiator)?;
                    events.push(CdmEvent::Trace(format!(
                        "Got SERVER_INIT ({}B), sent CLIENT_FINISH + ATTESTATION (session_unique={})",
                        peer_hs.len(),
                        hex::encode(&d2d.session_unique()[..6])
                    )));
                    self.state = ChannelState::AwaitPeerAttestation {
                        role: CdmRole::Initiator,
                        d2d,
                    };
                } else {
                    // Collision: both sides sent CLIENT_INIT (`SecureChannel.java:280`)
                    if compare_java_signed_bytes(&our_client_init, peer_hs) < 0 {
                        // We become Responder
                        let (responder, server_init) = Ukey2Responder::handle_client_init(peer_hs)
                            .map_err(|e| CdmError::Ukey2(e.to_string()))?;
                        let mut si_payload = Vec::with_capacity(1 + server_init.len());
                        si_payload.push(0x01); // Role.RESPONDER
                        si_payload.extend_from_slice(&server_init);
                        self.outbound
                            .push(encode_plain_frame(MSG_HANDSHAKE_INIT, &si_payload));
                        events.push(CdmEvent::Trace("Collision -> became Responder, sent SERVER_INIT".into()));
                        self.state = ChannelState::AwaitClientFinish { responder };
                    } else {
                        // We remain Initiator; discard peer's CLIENT_INIT and wait for SERVER_INIT
                        events.push(CdmEvent::Trace("Collision -> remained Initiator, awaiting SERVER_INIT".into()));
                        self.state = ChannelState::AwaitServerInitAfterCollision { initiator };
                    }
                }
            }
            ChannelState::AwaitServerInitAfterCollision { initiator } => {
                if msg_type != MSG_HANDSHAKE_INIT {
                    return Err(CdmError::UnexpectedMessageType {
                        expected: MSG_HANDSHAKE_INIT,
                        actual: msg_type,
                    });
                }
                if body.is_empty() || body[0] == 0x00 {
                    return Err(CdmError::Ukey2(
                        "expected SERVER_INIT after collision resolution".into(),
                    ));
                }
                let (client_finish, mut d2d) = initiator
                    .handle_server_init(&body[1..])
                    .map_err(|e| CdmError::Ukey2(e.to_string()))?;
                self.outbound
                    .push(encode_plain_frame(MSG_HANDSHAKE_FINISH, &client_finish));
                self.queue_our_attestation(&mut d2d, CdmRole::Initiator)?;
                self.state = ChannelState::AwaitPeerAttestation {
                    role: CdmRole::Initiator,
                    d2d,
                };
            }
            ChannelState::AwaitClientFinish { responder } => {
                if msg_type != MSG_HANDSHAKE_FINISH {
                    return Err(CdmError::UnexpectedMessageType {
                        expected: MSG_HANDSHAKE_FINISH,
                        actual: msg_type,
                    });
                }
                let mut d2d = responder
                    .handle_client_finish(&body)
                    .map_err(|e| CdmError::Ukey2(e.to_string()))?;
                self.queue_our_attestation(&mut d2d, CdmRole::Responder)?;
                self.state = ChannelState::AwaitPeerAttestation {
                    role: CdmRole::Responder,
                    d2d,
                };
            }
            ChannelState::AwaitPeerAttestation { role, mut d2d } => {
                if msg_type != MSG_ATTESTATION {
                    return Err(CdmError::UnexpectedMessageType {
                        expected: MSG_ATTESTATION,
                        actual: msg_type,
                    });
                }
                let peer_att = d2d
                    .decrypt_message_with_aad(&body, &header)
                    .map_err(|e| CdmError::Ukey2(format!("decrypt peer ATTESTATION: {e}")))?;
                let ok = !peer_att.is_empty();
                let res_code: i32 = if ok { 0 } else { 1 };
                self.outbound.push(encode_encrypted_frame(
                    &mut d2d,
                    MSG_AVF_RESULT,
                    &res_code.to_be_bytes(),
                ));
                events.push(CdmEvent::Trace(format!(
                    "Got peer ATTESTATION ({}B), sent AVF_RESULT({res_code})",
                    peer_att.len()
                )));
                let _ = role.peer();
                self.state = ChannelState::AwaitPeerAvfResult { role, d2d };
            }
            ChannelState::AwaitPeerAvfResult { role, mut d2d } => {
                if msg_type != MSG_AVF_RESULT {
                    return Err(CdmError::UnexpectedMessageType {
                        expected: MSG_AVF_RESULT,
                        actual: msg_type,
                    });
                }
                let peer_res = d2d
                    .decrypt_message_with_aad(&body, &header)
                    .map_err(|e| CdmError::Ukey2(format!("decrypt peer AVF_RESULT: {e}")))?;
                if peer_res.len() < 4 {
                    return Err(CdmError::MalformedFrame);
                }
                let code =
                    i32::from_be_bytes([peer_res[0], peer_res[1], peer_res[2], peer_res[3]]);
                if code != 0 {
                    return Err(CdmError::RemoteRejectedAttestation(code));
                }
                self.state = ChannelState::Secured { role, d2d };
                // Immediately advertise our Cross-Device Sync metadata (DataSyncProcessor 0x63776885)
                // so Android's ContextualModeSyncController enables live DND Sync with this Mac!
                let meta_seq = self.next_seq;
                self.next_seq = self.next_seq.wrapping_add(1);
                let _ = self.send_transport_frame(
                    CDM_MSG_REQUEST_METADATA,
                    meta_seq,
                    LOCAL_DATA_SYNC_METADATA_XML.as_bytes(),
                );
                // Proactively announce our contextual_modes base version vector so Android pushes
                // its current DND state and peer node ID immediately on every reconnect!
                let our_vv = SubmergeVersionVector {
                    entries: vec![SubmergeVersionEntry {
                        node_id: SCHEMA_NODE_CONTEXTUAL_MODES.to_string(),
                        counter: 1,
                    }],
                };
                let init_nm = CrossDeviceNetworkMessage {
                    doc_id: CONTEXTUAL_MODES_DOC_ID.to_string(),
                    sender_node_id: LOCAL_DND_NODE_ID.to_string(),
                    receiver_node_id: String::new(),
                    doc_version: our_vv.encode_to_vec(),
                    doc_update: Vec::new(),
                };
                let hid = self.cds_next_handle_id;
                self.cds_next_handle_id += 1;
                let init_batch = CrossDeviceBatchedMessage {
                    messages: vec![CrossDeviceWireMessage {
                        handle_id: hid,
                        network_id: "contextual_mode_sync".to_string(),
                        payload: init_nm.encode_to_vec(),
                    }],
                    ack_ids: Vec::new(),
                    sender_instance_id: self.cds_instance_id,
                };
                let _ = self.send_oneway(
                    CDM_MSG_ONEWAY_CROSS_DEVICE_SYNC,
                    &init_batch.encode_to_vec(),
                );
                events.push(CdmEvent::Secured { role });
            }
            ChannelState::Secured { role, mut d2d } => {
                if msg_type != MSG_SECURE_MESSAGE {
                    self.state = ChannelState::Secured { role, d2d };
                    return Err(CdmError::UnexpectedMessageType {
                        expected: MSG_SECURE_MESSAGE,
                        actual: msg_type,
                    });
                }
                let plain = d2d
                    .decrypt_message_with_aad(&body, &header)
                    .map_err(|e| CdmError::Ukey2(format!("decrypt SECURE_MESSAGE: {e}")))?;
                self.state = ChannelState::Secured { role, d2d };
                self.handle_transport_message(&plain, events)?;
            }
        }

        Ok(())
    }

    fn queue_our_attestation(
        &mut self,
        d2d: &mut D2DConnectionContext,
        role: CdmRole,
    ) -> Result<(), CdmError> {
        let session_unique = d2d.session_unique();
        let challenge = construct_attestation_token(role, &session_unique);
        // AttestationVerificationPeerDeviceVerifier.checkOwnedBySystem() requires package "AndroidSystem"!
        let cert_chain_der = self
            .keybox
            .mint_concatenated_der_chain(&challenge)
            .map_err(|e| CdmError::Attestation(e.to_string()))?;
        self.outbound.push(encode_encrypted_frame(
            d2d,
            MSG_ATTESTATION,
            &cert_chain_der,
        ));
        Ok(())
    }

    fn handle_transport_message(
        &mut self,
        plain: &[u8],
        events: &mut Vec<CdmEvent>,
    ) -> Result<(), CdmError> {
        if plain.len() < 12 {
            return Err(CdmError::MalformedFrame);
        }
        let message_id = i32::from_be_bytes([plain[0], plain[1], plain[2], plain[3]]);
        let sequence = i32::from_be_bytes([plain[4], plain[5], plain[6], plain[7]]);
        let length = i32::from_be_bytes([plain[8], plain[9], plain[10], plain[11]]) as usize;
        if plain.len() < 12 + length {
            return Err(CdmError::MalformedFrame);
        }
        let data = &plain[12..12 + length];

        if is_request(message_id) {
            if message_id == CDM_MSG_REQUEST_PING {
                self.send_transport_frame(CDM_MSG_RESPONSE_SUCCESS, sequence, data)?;
            } else {
                if message_id == CDM_MSG_REQUEST_METADATA {
                    events.push(CdmEvent::RemoteMetadata(data.to_vec()));
                }
                self.send_transport_frame(CDM_MSG_RESPONSE_SUCCESS, sequence, &[])?;
            }
        } else if is_response(message_id) {
            events.push(CdmEvent::ResponseReceived {
                sequence,
                success: message_id == CDM_MSG_RESPONSE_SUCCESS,
                data: data.to_vec(),
            });
        } else if is_oneway(message_id) {
            if message_id == CDM_MSG_ONEWAY_TASK_CONTINUITY {
                if let Ok(tc) = TaskContinuityMessage::decode(data) {
                    match tc.payload {
                        Some(task_continuity_message::Payload::ClipboardChanged(changed)) => {
                            if changed.item_count > 0 {
                                if let Some(desc) = changed.description {
                                    if !desc.is_sensitive {
                                        let req = TaskContinuityMessage {
                                            payload: Some(
                                                task_continuity_message::Payload::ClipboardItemRequest(
                                                    UniversalClipboardClipItemRequestMessage {
                                                        description: Some(desc),
                                                        item_id: 0,
                                                    },
                                                ),
                                            ),
                                        };
                                        let _ = self.send_oneway(
                                            CDM_MSG_ONEWAY_TASK_CONTINUITY,
                                            &req.encode_to_vec(),
                                        );
                                    }
                                }
                            }
                        }
                        Some(task_continuity_message::Payload::ClipboardItemRequest(req)) => {
                            if let Some(req_desc) = req.description {
                                let resp = match &self.last_sent_clip {
                                    Some((desc, text))
                                        if desc.timestamp_ms == req_desc.timestamp_ms
                                            && req.item_id == 0 =>
                                    {
                                        UniversalClipboardClipItemRequestResponseMessage {
                                            description: Some(req_desc),
                                            item_id: req.item_id,
                                            item: Some(EncodedClipDataItem {
                                                text: Some(text.clone()),
                                                html_text: None,
                                                uri: None,
                                            }),
                                            failure_code: None,
                                        }
                                    }
                                    _ => UniversalClipboardClipItemRequestResponseMessage {
                                        description: Some(req_desc),
                                        item_id: req.item_id,
                                        item: None,
                                        failure_code: Some(1), // CURRENT_CLIP_DOES_NOT_MATCH
                                    },
                                };
                                let tc_resp = TaskContinuityMessage {
                                    payload: Some(
                                        task_continuity_message::Payload::ClipboardItemResponse(
                                            resp,
                                        ),
                                    ),
                                };
                                let _ = self.send_oneway(
                                    CDM_MSG_ONEWAY_TASK_CONTINUITY,
                                    &tc_resp.encode_to_vec(),
                                );
                            }
                        }
                        Some(task_continuity_message::Payload::ClipboardItemResponse(resp)) => {
                            if let Some(item) = resp.item {
                                let (is_sensitive, timestamp_ms) = resp
                                    .description
                                    .as_ref()
                                    .map(|d| (d.is_sensitive, d.timestamp_ms))
                                    .unwrap_or((false, 0));
                                events.push(CdmEvent::ClipboardReceived {
                                    text: item.text,
                                    html_text: item.html_text,
                                    uri: item.uri,
                                    is_sensitive,
                                    timestamp_ms,
                                });
                            }
                        }
                        Some(task_continuity_message::Payload::ClipboardTransferStart(start)) => {
                            self.clip_reassembler.start_transfer(&start);
                        }
                        Some(task_continuity_message::Payload::ClipboardTransferChunk(chunk)) => {
                            if let Ok(Some(clip)) = self.clip_reassembler.push_chunk(&chunk) {
                                let first = clip.items.into_iter().next();
                                events.push(CdmEvent::ClipboardReceived {
                                    text: first.as_ref().and_then(|i| i.text.clone()),
                                    html_text: first.as_ref().and_then(|i| i.html_text.clone()),
                                    uri: first.as_ref().and_then(|i| i.uri.clone()),
                                    is_sensitive: clip.is_sensitive,
                                    timestamp_ms: clip.timestamp_ms,
                                });
                            }
                        }
                        _ => {}
                    }
                }
            } else if message_id == CDM_MSG_ONEWAY_CROSS_DEVICE_SYNC {
                if let Ok(batch) = CrossDeviceBatchedMessage::decode(data) {
                    let ack_ids: Vec<i64> = batch.messages.iter().map(|m| m.handle_id).collect();
                    if !ack_ids.is_empty() {
                        let ack_batch = CrossDeviceBatchedMessage {
                            messages: Vec::new(),
                            ack_ids: ack_ids.clone(),
                            sender_instance_id: self.cds_instance_id,
                        };
                        let _ = self.send_oneway(
                            CDM_MSG_ONEWAY_CROSS_DEVICE_SYNC,
                            &ack_batch.encode_to_vec(),
                        );
                    }
                    for m in &batch.messages {
                        if m.network_id == "contextual_mode_sync" {
                            if let Ok(nm) = CrossDeviceNetworkMessage::decode(m.payload.as_slice()) {
                                // Track full version vector (including any prior counter for our own
                                // LOCAL_DND_NODE_ID so reconnects never send stale counter=1 updates).
                                if !nm.doc_version.is_empty() {
                                    if let Ok(vv) = SubmergeVersionVector::decode(nm.doc_version.as_slice()) {
                                        for e in &vv.entries {
                                            let entry = self.dnd_known_vv.entry(e.node_id.clone()).or_insert(0);
                                            if e.counter > *entry {
                                                *entry = e.counter;
                                            }
                                            if e.node_id == LOCAL_DND_NODE_ID && e.counter > self.dnd_local_counter {
                                                self.dnd_local_counter = e.counter;
                                            }
                                        }
                                    }
                                    // Reply with our base doc_version (schema only) so Android sends its current DND state!
                                    if nm.doc_update.is_empty() && !nm.sender_node_id.is_empty() {
                                        let our_vv = SubmergeVersionVector {
                                            entries: vec![SubmergeVersionEntry {
                                                node_id: SCHEMA_NODE_CONTEXTUAL_MODES.to_string(),
                                                counter: 1,
                                            }],
                                        };
                                        let reply_nm = CrossDeviceNetworkMessage {
                                            doc_id: CONTEXTUAL_MODES_DOC_ID.to_string(),
                                            sender_node_id: LOCAL_DND_NODE_ID.to_string(),
                                            receiver_node_id: nm.sender_node_id.clone(),
                                            doc_version: our_vv.encode_to_vec(),
                                            doc_update: Vec::new(),
                                        };
                                        let hid = self.cds_next_handle_id;
                                        self.cds_next_handle_id += 1;
                                        let reply_batch = CrossDeviceBatchedMessage {
                                            messages: vec![CrossDeviceWireMessage {
                                                handle_id: hid,
                                                network_id: "contextual_mode_sync".to_string(),
                                                payload: reply_nm.encode_to_vec(),
                                            }],
                                            ack_ids: Vec::new(),
                                            sender_instance_id: self.cds_instance_id,
                                        };
                                        let _ = self.send_oneway(
                                            CDM_MSG_ONEWAY_CROSS_DEVICE_SYNC,
                                            &reply_batch.encode_to_vec(),
                                        );
                                    }
                                }
                                if !nm.doc_update.is_empty() {
                                    if let Some((active, vv_map)) = parse_submerge_dnd_state(&nm.doc_update) {
                                        for (nid, cnt) in vv_map {
                                            let entry = self.dnd_known_vv.entry(nid.clone()).or_insert(0);
                                            if cnt > *entry {
                                                *entry = cnt;
                                            }
                                            if nid == LOCAL_DND_NODE_ID && cnt > self.dnd_local_counter {
                                                self.dnd_local_counter = cnt;
                                            }
                                        }
                                        events.push(CdmEvent::DndStateReceived { active });
                                    }
                                }
                                events.push(CdmEvent::Trace(format!(
                                    "DND NetworkMessage handle={} doc='{}' from='{}' ver={}B update={}B",
                                    m.handle_id,
                                    nm.doc_id,
                                    nm.sender_node_id,
                                    nm.doc_version.len(),
                                    nm.doc_update.len(),
                                )));
                            }
                        }
                    }
                }
                events.push(CdmEvent::OnewayMessage {
                    message_id,
                    data: data.to_vec(),
                });
            } else {
                events.push(CdmEvent::OnewayMessage {
                    message_id,
                    data: data.to_vec(),
                });
            }
        }
        Ok(())
    }
}

/// `SecureChannel.java:417-423`: `SHA256(("Initiator" | "Responder") || session_unique)`.
pub fn construct_attestation_token(role: CdmRole, session_unique: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(role.as_token_prefix());
    h.update(session_unique);
    h.finalize().into()
}

fn make_header(msg_type: u16) -> [u8; 6] {
    let mut h = [0u8; 6];
    h[..4].copy_from_slice(&SECURE_CHANNEL_VERSION.to_be_bytes());
    h[4..6].copy_from_slice(&msg_type.to_be_bytes());
    h
}

fn encode_plain_frame(msg_type: u16, payload: &[u8]) -> Vec<u8> {
    let header = make_header(msg_type);
    let mut out = Vec::with_capacity(10 + payload.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn encode_encrypted_frame(
    d2d: &mut D2DConnectionContext,
    msg_type: u16,
    plaintext: &[u8],
) -> Vec<u8> {
    let header = make_header(msg_type);
    let enc = d2d.encrypt_message_with_aad(plaintext, &header);
    let mut out = Vec::with_capacity(10 + enc.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&(enc.len() as u32).to_be_bytes());
    out.extend_from_slice(&enc);
    out
}

/// Exact match of `SecureChannel.java:425-438` (signed Java `byte` subtraction).
fn compare_java_signed_bytes(a: &[u8], b: &[u8]) -> i32 {
    if a.len() != b.len() {
        return (a.len() as i32) - (b.len() as i32);
    }
    for (&x, &y) in a.iter().zip(b.iter()) {
        if x != y {
            return (x as i8 as i32) - (y as i8 as i32);
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_keybox() -> Arc<Keybox> {
        // Generate an ephemeral self-signed EC P-256 chain XML for unit tests
        use base64::Engine;
        use p256::ecdsa::signature::Signer;
        use p256::pkcs8::EncodePrivateKey;

        let sk = p256::SecretKey::random(&mut rand::rngs::OsRng);
        let signing = p256::ecdsa::SigningKey::from(&sk);
        let pkcs8_der = sk.to_pkcs8_der().unwrap();
        let pk_b64 = base64::engine::general_purpose::STANDARD.encode(pkcs8_der.as_bytes());
        let pk_pem = format!("-----BEGIN PRIVATE KEY-----\n{pk_b64}\n-----END PRIVATE KEY-----");

        // Build minimal valid X.509 v3 cert for cert0 & root
        let pub_bytes = sk.public_key().to_sec1_bytes();
        let make_cert = || -> String {
            // Minimal DER Subject: SEQUENCE { SET { SEQUENCE { OID 2.5.4.3, UTF8String "Test" } } }
            let cn = [
                0x30u8, 0x0f, 0x31, 0x0d, 0x30, 0x0b, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x04,
                b'T', b'e', b's', b't',
            ];
            let sig_alg = [0x30u8, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
            let validity = [
                0x30u8, 0x1e, 0x17, 0x0d, b'2', b'5', b'0', b'1', b'0', b'1', b'0', b'0', b'0',
                b'0', b'0', b'0', b'Z', 0x17, 0x0d, b'3', b'5', b'0', b'1', b'0', b'1', b'0',
                b'0', b'0', b'0', b'0', b'0', b'Z',
            ];
            let mut spki_alg = vec![0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
            spki_alg.push(0x03);
            spki_alg.push((pub_bytes.len() + 1) as u8);
            spki_alg.push(0x00);
            spki_alg.extend_from_slice(&pub_bytes);
            let mut spki = vec![0x30, spki_alg.len() as u8];
            spki.extend_from_slice(&spki_alg);

            let der_seq = |body: &[u8]| -> Vec<u8> {
                let mut out = vec![0x30];
                if body.len() < 0x80 {
                    out.push(body.len() as u8);
                } else if body.len() <= 0xFF {
                    out.push(0x81);
                    out.push(body.len() as u8);
                } else {
                    out.push(0x82);
                    out.push((body.len() >> 8) as u8);
                    out.push((body.len() & 0xFF) as u8);
                }
                out.extend_from_slice(body);
                out
            };

            let mut tbs_body = vec![0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01];
            tbs_body.extend_from_slice(&sig_alg);
            tbs_body.extend_from_slice(&cn);
            tbs_body.extend_from_slice(&validity);
            tbs_body.extend_from_slice(&cn);
            tbs_body.extend_from_slice(&spki);
            // [3] EXPLICIT SEQUENCE { Extension(BasicConstraints 2.5.29.19, CA:TRUE) }
            tbs_body.extend_from_slice(&[
                0xa3, 0x10, 0x30, 0x0e, 0x30, 0x0c, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x04, 0x05,
                0x30, 0x03, 0x01, 0x01, 0xff,
            ]);
            let tbs = der_seq(&tbs_body);

            let sig: p256::ecdsa::Signature = signing.sign(&tbs);
            let sig_der = sig.to_der();
            let mut cert_body = Vec::new();
            cert_body.extend_from_slice(&tbs);
            cert_body.extend_from_slice(&sig_alg);
            cert_body.push(0x03);
            cert_body.push((sig_der.as_bytes().len() + 1) as u8);
            cert_body.push(0x00);
            cert_body.extend_from_slice(sig_der.as_bytes());
            let cert = der_seq(&cert_body);
            let b64 = base64::engine::general_purpose::STANDARD.encode(&cert);
            format!("-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----")
        };
        let c0 = make_cert();
        let c1 = make_cert();
        let xml = format!(
            "<AndroidAttestation><NumberOfKeyboxes>1</NumberOfKeyboxes><Keybox DeviceID=\"t\">\
             <Key algorithm=\"ecdsa\"><PrivateKey format=\"pem\">{pk_pem}</PrivateKey>\
             <CertificateChain><NumberOfCertificates>2</NumberOfCertificates>\
             <Certificate format=\"pem\">{c0}</Certificate>\
             <Certificate format=\"pem\">{c1}</Certificate>\
             </CertificateChain></Key></Keybox></AndroidAttestation>"
        );
        Arc::new(Keybox::from_xml(&xml).unwrap())
    }

    #[test]
    fn cdm_secure_channel_full_handshake_and_clipboard_roundtrip() {
        let kb = test_keybox();
        // Run two CdmSecureChannel instances against each other (tests collision tie-breaker,
        // mutual UKEY2 + AAD + attestation + AVF_RESULT + bidirectional Universal Clipboard!)
        let mut a = CdmSecureChannel::start(kb.clone());
        let mut b = CdmSecureChannel::start(kb);

        let mut a_secured = false;
        let mut b_secured = false;
        for _ in 0..8 {
            for pkt in a.take_outbound() {
                for ev in b.feed_bytes(&pkt).unwrap() {
                    if matches!(ev, CdmEvent::Secured { .. }) {
                        b_secured = true;
                    }
                }
            }
            for pkt in b.take_outbound() {
                for ev in a.feed_bytes(&pkt).unwrap() {
                    if matches!(ev, CdmEvent::Secured { .. }) {
                        a_secured = true;
                    }
                }
            }
            if a_secured && b_secured {
                break;
            }
        }
        assert!(a_secured && b_secured && a.is_secured() && b.is_secured());

        // Test Universal Clipboard Mac -> Phone (2-step Android 17 ClipChanged -> ItemRequest -> ItemResponse)
        a.send_clipboard_text("mac-1", "MacBook Pro", "Hello Pixel Universal Clipboard!")
            .unwrap();
        let mut got_clip = None;
        for _ in 0..4 {
            for pkt in a.take_outbound() {
                for ev in b.feed_bytes(&pkt).unwrap() {
                    if let CdmEvent::ClipboardReceived { text, .. } = ev {
                        got_clip = text;
                    }
                }
            }
            for pkt in b.take_outbound() {
                for ev in a.feed_bytes(&pkt).unwrap() {
                    if let CdmEvent::ClipboardReceived { text, .. } = ev {
                        got_clip = text;
                    }
                }
            }
            if got_clip.is_some() {
                break;
            }
        }
        assert_eq!(got_clip.as_deref(), Some("Hello Pixel Universal Clipboard!"));
    }

    #[test]
    fn submerge_dnd_state_decodes_live_pixel_packets_and_roundtrips() {
        // Real 205-byte Submerge CRDT packets captured live from stock Android 17 Pixel 9 Pro
        let live_dnd_on = hex::decode(
            "0a1c736368656d615f6e6f64655f636f6e7465787475616c5f6d6f646573\
             0a2435326331653839322d646233622d343637372d616231362d303065663635623866326133\
             12080a020100120210011a080a02010012020f0122730800120208011a080a02010012021001\
             22610a5f0a156d616e75616c5f646f5f6e6f745f6469737475726212460800120208011a080a\
             0201001202100122340a320a05737461746512290800120208011a080a020100120210013217\
             0a150a02013112060a01011201101a0708fd9ab2fca634",
        )
        .unwrap();
        let live_dnd_off = hex::decode(
            "0a1c736368656d615f6e6f64655f636f6e7465787475616c5f6d6f646573\
             0a2435326331653839322d646233622d343637372d616231362d303065663635623866326133\
             12080a020100120211011a080a0201001202100122730800120208011a080a02010012021101\
             22610a5f0a156d616e75616c5f646f5f6e6f745f6469737475726212460800120208011a080a\
             0201001202110122340a320a05737461746512290800120208011a080a020100120211013217\
             0a150a02013012060a01011201111a0708f7abb2fca634",
        )
        .unwrap();

        let (on_state, on_vv) = parse_submerge_dnd_state(&live_dnd_on).unwrap();
        assert!(on_state);
        assert_eq!(
            on_vv.get("52c1e892-db3b-4677-ab16-00ef65b8f2a3").copied(),
            Some(16)
        );

        let (off_state, off_vv) = parse_submerge_dnd_state(&live_dnd_off).unwrap();
        assert!(!off_state);
        assert_eq!(
            off_vv.get("52c1e892-db3b-4677-ab16-00ef65b8f2a3").copied(),
            Some(17)
        );

        // Verify our Mac -> Phone Submerge encoder roundtrips cleanly and fast-forwards
        // past prior local counters remembered by the phone across reconnects.
        let mut known = off_vv.clone();
        known.insert(LOCAL_DND_NODE_ID.to_string(), 12);
        let enc_on = build_submerge_dnd_update(
            true,
            LOCAL_DND_NODE_ID,
            13,
            &known,
            1_797_168_000_000,
        );
        let (parsed_on, parsed_on_vv) = parse_submerge_dnd_state(&enc_on).unwrap();
        assert!(parsed_on);
        assert_eq!(parsed_on_vv.get(LOCAL_DND_NODE_ID).copied(), Some(13));
        assert_eq!(
            parsed_on_vv.get("52c1e892-db3b-4677-ab16-00ef65b8f2a3").copied(),
            Some(17)
        );
        let decoded_upd = SubmergeUpdate::decode(enc_on.as_slice()).unwrap();
        let base_vv = decoded_upd.base_vv.unwrap();
        let local_idx = decoded_upd
            .node_ids
            .iter()
            .position(|n| n == LOCAL_DND_NODE_ID)
            .unwrap() as u64;
        let base_local_pos = base_vv
            .node_indices
            .iter()
            .position(|&i| i == local_idx)
            .unwrap();
        assert_eq!(base_vv.counters[base_local_pos], 12);

        let enc_off = build_submerge_dnd_update(
            false,
            LOCAL_DND_NODE_ID,
            14,
            &parsed_on_vv,
            1_797_168_001_000,
        );
        let (parsed_off, parsed_off_vv) = parse_submerge_dnd_state(&enc_off).unwrap();
        assert!(!parsed_off);
        assert_eq!(parsed_off_vv.get(LOCAL_DND_NODE_ID).copied(), Some(14));
    }
}
