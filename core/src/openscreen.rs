//! OpenScreen Cast Streaming v1 UDP Receiver for Android AppCast (`libappcast_openscreen_jni.so`).
//!
//! Verified directly from `libappcast_openscreen_jni.so` (Chromium `third_party/openscreen/cast/streaming`)
//! and `JniOpenScreenReceiver.java` / `jxy.java`:
//! - Audio SSRC: `sender = base_ssrc`, `receiver = base_ssrc + 1`, PT=96 (Opus 48kHz stereo)
//! - Video SSRC: `sender = base_ssrc + 2`, `receiver = base_ssrc + 3`, PT=101 (H.264) / 102 (HEVC) / 100 (VP8) / 103 (VP9) / 104 (AV1)
//! - Frame encryption: AES-128-CTR with `key = [0; 16]`, `iv_mask = [0; 16]`,
//!   `nonce = [0..8 = 0, 8..12 = (frame_id as u32).to_be_bytes(), 12..16 = 0]`
//! - AppCast video frame header (`jxy.java`):
//!   - Keyframe (`byte[1] == 1`): `[1, 1, width:i32be, height:i32be, csd_len:i32be, seq:i64be, delay:i32be, enc_ms:i32be, csd[csd_len], annex_b_idr]`
//!   - Delta (`byte[1] == 0`): `[1, 0, seq:i64be, delay:i32be, enc_ms:i32be, annex_b_slice]`

use aes::cipher::{KeyIvInit, StreamCipher};
use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

type Aes128Ctr = ctr::Ctr128BE<aes::Aes128>;

#[derive(Debug, Clone)]
pub struct AppCastVideoFrame {
    pub frame_id: u32,
    pub is_keyframe: bool,
    pub width: u32,
    pub height: u32,
    pub csd: Vec<u8>,
    pub payload: Vec<u8>,
    pub seq: i64,
}

#[derive(Debug, Clone)]
pub struct AppCastAudioFrame {
    pub frame_id: u32,
    pub opus_payload: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct CastRtpPacket<'a> {
    pub payload_type: u8,
    pub marker: bool,
    pub rtp_seq: u16,
    pub rtp_timestamp: u32,
    pub ssrc: u32,
    pub is_keyframe: bool,
    pub truncated_frame_id: u8,
    pub packet_id: u16,
    pub max_packet_id: u16,
    pub payload: &'a [u8],
}

/// Parse an OpenScreen Cast Streaming v1 RTP packet.
pub fn parse_cast_rtp_packet(data: &[u8]) -> Option<CastRtpPacket<'_>> {
    if data.len() < 18 {
        return None;
    }
    let v = data[0] >> 6;
    if v != 2 {
        return None;
    }
    let has_padding = (data[0] & 0x20) != 0;
    let has_rtp_ext = (data[0] & 0x10) != 0;
    let csrc_count = (data[0] & 0x0F) as usize;
    let marker = (data[1] & 0x80) != 0;
    let payload_type = data[1] & 0x7F;
    // RTCP packets share the same UDP socket and have PT in 200..=207 (byte1 200..207)
    if (200..=207).contains(&data[1]) {
        return None;
    }

    let rtp_seq = u16::from_be_bytes([data[2], data[3]]);
    let rtp_timestamp = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
    let ssrc = u32::from_be_bytes([data[8], data[9], data[10], data[11]]);

    let mut pos = 12 + csrc_count * 4;
    if has_rtp_ext {
        if pos + 4 > data.len() {
            return None;
        }
        let ext_words = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
        pos += 4 + ext_words * 4;
    }

    // Cast RTP header (minimum 6 bytes)
    if pos + 6 > data.len() {
        return None;
    }
    let flags = data[pos];
    let is_keyframe = (flags & 0x80) != 0;
    let has_ref_frame = (flags & 0x40) != 0;
    let ext_count = (flags & 0x3F) as usize;
    let truncated_frame_id = data[pos + 1];
    let packet_id = u16::from_be_bytes([data[pos + 2], data[pos + 3]]);
    let max_packet_id = u16::from_be_bytes([data[pos + 4], data[pos + 5]]);
    pos += 6;

    if has_ref_frame {
        if pos + 1 > data.len() {
            return None;
        }
        pos += 1;
    }

    for _ in 0..ext_count {
        if pos + 2 > data.len() {
            return None;
        }
        let ext_hdr = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let ext_len = (ext_hdr & 0x03FF) as usize;
        pos += 2 + ext_len;
    }

    let mut end = data.len();
    if has_padding && end > pos {
        let pad_len = data[end - 1] as usize;
        if pad_len <= end - pos {
            end -= pad_len;
        }
    }
    if pos > end || packet_id > max_packet_id {
        return None;
    }

    Some(CastRtpPacket {
        payload_type,
        marker,
        rtp_seq,
        rtp_timestamp,
        ssrc,
        is_keyframe,
        truncated_frame_id,
        packet_id,
        max_packet_id,
        payload: &data[pos..end],
    })
}

/// Decrypt an OpenScreen Cast Streaming frame payload using AES-128-CTR
/// (`key = [0; 16]`, `iv_mask = [0; 16]`, `nonce[8..12] = frame_id.to_be_bytes()`).
pub fn decrypt_openscreen_frame(frame_id: u32, data: &mut [u8]) {
    let key = [0u8; 16];
    let mut iv = [0u8; 16];
    iv[8..12].copy_from_slice(&frame_id.to_be_bytes());
    let mut cipher = Aes128Ctr::new(&key.into(), &iv.into());
    cipher.apply_keystream(data);
}

/// Parse the AppCast video frame header written by `jxy.java` (`JniOpenScreenReceiver.java`).
pub fn parse_appcast_video_frame(
    frame_id: u32,
    decrypted: &[u8],
    last_width: u32,
    last_height: u32,
) -> Option<AppCastVideoFrame> {
    if decrypted.len() < 18 {
        return None;
    }
    let _version = decrypted[0];
    let is_keyframe = decrypted[1] == 1;
    if is_keyframe {
        if decrypted.len() < 26 {
            return None;
        }
        let width = i32::from_be_bytes(decrypted[2..6].try_into().ok()?).max(0) as u32;
        let height = i32::from_be_bytes(decrypted[6..10].try_into().ok()?).max(0) as u32;
        let csd_len = i32::from_be_bytes(decrypted[10..14].try_into().ok()?).max(0) as usize;
        let seq = i64::from_be_bytes(decrypted[14..22].try_into().ok()?);
        // [22..26] host_delay, [26..30] enc_ms — wait: check jxy.java!
        // jxy.java:
        //   0: version (1B)
        //   1: keyframe=1 (1B)
        //   2..6: width (4B)
        //   6..10: height (4B)
        //   10..14: csd_len (4B)
        //   14..22: seq (8B)
        //   22..26: host_delay (4B)
        //   26..30: enc_ms (4B)
        //   30..30+csd_len: csd
        //   30+csd_len..: Annex-B IDR payload
        if decrypted.len() < 30 + csd_len {
            return None;
        }
        let csd = decrypted[30..30 + csd_len].to_vec();
        let payload = decrypted[30 + csd_len..].to_vec();
        Some(AppCastVideoFrame {
            frame_id,
            is_keyframe: true,
            width,
            height,
            csd,
            payload,
            seq,
        })
    } else {
        // jxy.java delta frame:
        //   0: version (1B)
        //   1: keyframe=0 (1B)
        //   2..10: seq (8B)
        //   10..14: host_delay (4B)
        //   14..18: enc_ms (4B)
        //   18..: Annex-B slice payload
        let seq = i64::from_be_bytes(decrypted[2..10].try_into().ok()?);
        let payload = decrypted[18..].to_vec();
        Some(AppCastVideoFrame {
            frame_id,
            is_keyframe: false,
            width: last_width,
            height: last_height,
            csd: Vec::new(),
            payload,
            seq,
        })
    }
}

/// Build an OpenScreen Compound RTCP packet: Receiver Report (PT=201) + Cast Feedback (PT=206, FMT=15)
/// + optional PLI (PT=206, FMT=1) to request an immediate keyframe.
pub fn build_cast_rtcp_feedback(
    receiver_ssrc: u32,
    sender_ssrc: u32,
    checkpoint_frame_id: u32,
    playout_delay_ms: u16,
    nacks: &[(u8, u16, u8)],
    last_sr_ntp_mid32: Option<(u32, Instant)>,
    include_pli: bool,
) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(96);

    // 1. RTCP Receiver Report (PT = 201)
    if let Some((lsr, sr_time)) = last_sr_ntp_mid32 {
        // RC = 1 -> 8 + 24 = 32 bytes -> length = 7 words
        pkt.push(0x81);
        pkt.push(201);
        pkt.extend_from_slice(&7u16.to_be_bytes());
        pkt.extend_from_slice(&receiver_ssrc.to_be_bytes());
        // Report block (24 bytes)
        pkt.extend_from_slice(&sender_ssrc.to_be_bytes());
        pkt.extend_from_slice(&0u32.to_be_bytes()); // fraction lost + cumulative lost
        pkt.extend_from_slice(&0u32.to_be_bytes()); // extended highest seq
        pkt.extend_from_slice(&0u32.to_be_bytes()); // jitter
        pkt.extend_from_slice(&lsr.to_be_bytes()); // LSR
        let dlsr = ((sr_time.elapsed().as_secs_f64() * 65536.0) as u64).min(u32::MAX as u64) as u32;
        pkt.extend_from_slice(&dlsr.to_be_bytes());
    } else {
        // RC = 0 -> 8 bytes -> length = 1 word
        pkt.push(0x80);
        pkt.push(201);
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&receiver_ssrc.to_be_bytes());
    }

    // 2. Cast Feedback (PSFB PT=206, FMT=15)
    let nack_count = nacks.len().min(60);
    // Header = 12 bytes (common 4 + sender_ssrc 4 + media_ssrc 4)
    // Body = 4 ("CAST") + 1 (checkpoint) + 1 (loss_count) + 2 (delay) + 4*nack_count
    let cast_body_bytes = 8 + 4 * nack_count;
    let cast_total_bytes = 12 + cast_body_bytes;
    let cast_length_words = ((cast_total_bytes / 4) - 1) as u16;
    pkt.push(0x8F); // V=2, P=0, FMT=15
    pkt.push(206);
    pkt.extend_from_slice(&cast_length_words.to_be_bytes());
    pkt.extend_from_slice(&receiver_ssrc.to_be_bytes());
    pkt.extend_from_slice(&sender_ssrc.to_be_bytes());
    pkt.extend_from_slice(b"CAST");
    pkt.push((checkpoint_frame_id & 0xFF) as u8);
    pkt.push(nack_count as u8);
    pkt.extend_from_slice(&playout_delay_ms.to_be_bytes());
    for &(fid_low, pkt_id, mask) in nacks.iter().take(nack_count) {
        pkt.push(fid_low);
        pkt.extend_from_slice(&pkt_id.to_be_bytes());
        pkt.push(mask);
    }

    // 3. Optional Picture Loss Indication (PSFB PT=206, FMT=1)
    if include_pli {
        pkt.push(0x81); // V=2, P=0, FMT=1
        pkt.push(206);
        pkt.extend_from_slice(&2u16.to_be_bytes());
        pkt.extend_from_slice(&receiver_ssrc.to_be_bytes());
        pkt.extend_from_slice(&sender_ssrc.to_be_bytes());
    }

    pkt
}

/// Extract (sender_ssrc, middle_32_bits_ntp) if `data` starts with an RTCP Sender Report (PT=200).
fn parse_rtcp_sender_report(data: &[u8]) -> Option<(u32, u32)> {
    if data.len() < 20 {
        return None;
    }
    if (data[0] >> 6) != 2 || data[1] != 200 {
        return None;
    }
    let ssrc = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
    // NTP timestamp is at bytes 8..16; LSR is middle 32 bits = bytes 10..14
    let ntp_mid32 = u32::from_be_bytes([data[10], data[11], data[12], data[13]]);
    Some((ssrc, ntp_mid32))
}

struct FrameAssembly {
    max_packet_id: u16,
    packets: HashMap<u16, Vec<u8>>,
    first_seen: Instant,
}

impl FrameAssembly {
    fn is_complete(&self) -> bool {
        self.packets.len() == (self.max_packet_id as usize) + 1
    }

    fn assemble(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for i in 0..=self.max_packet_id {
            if let Some(chunk) = self.packets.get(&i) {
                out.extend_from_slice(chunk);
            }
        }
        out
    }

    fn missing_nacks(&self, frame_id: u32) -> Vec<(u8, u16, u8)> {
        let mut out = Vec::new();
        let fid_low = (frame_id & 0xFF) as u8;
        let mut i = 0u32;
        let max = self.max_packet_id as u32;
        while i <= max {
            if !self.packets.contains_key(&(i as u16)) {
                let pkt_id = i as u16;
                let mut mask = 0u8;
                for bit in 0..8u32 {
                    let next = i + 1 + bit;
                    if next <= max && !self.packets.contains_key(&(next as u16)) {
                        mask |= 1 << bit;
                    }
                }
                out.push((fid_low, pkt_id, mask));
                i += 9;
            } else {
                i += 1;
            }
        }
        out
    }
}

/// Expand 8-bit truncated frame ID relative to the current checkpoint (`checkpoint_id`).
fn expand_frame_id(checkpoint_id: u32, trunc: u8) -> u32 {
    let base = checkpoint_id.wrapping_add(1);
    let diff = trunc.wrapping_sub((base & 0xFF) as u8) as i8 as i32;
    (base as i64 + diff as i64).max(0) as u32
}

struct StreamCollector {
    sender_ssrc: u32,
    receiver_ssrc: u32,
    has_checkpoint: bool,
    checkpoint_frame_id: u32,
    pending: BTreeMap<u32, FrameAssembly>,
    last_sr: Option<(u32, Instant)>,
}

impl StreamCollector {
    fn new(sender_ssrc: u32, receiver_ssrc: u32) -> Self {
        Self {
            sender_ssrc,
            receiver_ssrc,
            has_checkpoint: false,
            checkpoint_frame_id: 0,
            pending: BTreeMap::new(),
            last_sr: None,
        }
    }

    /// Insert a Cast RTP packet and return all newly completed in-order `(frame_id, decrypted_bytes)` frames.
    fn push_packet(&mut self, pkt: &CastRtpPacket<'_>) -> Vec<(u32, Vec<u8>)> {
        let frame_id = if !self.has_checkpoint {
            pkt.truncated_frame_id as u32
        } else {
            expand_frame_id(self.checkpoint_frame_id, pkt.truncated_frame_id)
        };

        if self.has_checkpoint && frame_id <= self.checkpoint_frame_id {
            return Vec::new();
        }

        let entry = self
            .pending
            .entry(frame_id)
            .or_insert_with(|| FrameAssembly {
                max_packet_id: pkt.max_packet_id,
                packets: HashMap::new(),
                first_seen: Instant::now(),
            });
        entry.max_packet_id = entry.max_packet_id.max(pkt.max_packet_id);
        entry.packets.entry(pkt.packet_id).or_insert_with(|| pkt.payload.to_vec());

        let mut ready = Vec::new();
        // If we haven't established a checkpoint yet, accept the first completed frame!
        if !self.has_checkpoint {
            let first_complete = self
                .pending
                .iter()
                .find(|(_, f)| f.is_complete())
                .map(|(&fid, _)| fid);
            if let Some(fid) = first_complete {
                // Drop anything older than the first complete frame
                let stale: Vec<u32> = self.pending.keys().copied().filter(|&k| k < fid).collect();
                for k in stale {
                    self.pending.remove(&k);
                }
                if let Some(asm) = self.pending.remove(&fid) {
                    let mut bytes = asm.assemble();
                    decrypt_openscreen_frame(fid, &mut bytes);
                    self.has_checkpoint = true;
                    self.checkpoint_frame_id = fid;
                    ready.push((fid, bytes));
                }
            }
        }

        // Advance checkpoint through contiguous completed frames
        if self.has_checkpoint {
            loop {
                let next_fid = self.checkpoint_frame_id + 1;
                let complete = self
                    .pending
                    .get(&next_fid)
                    .map(|f| f.is_complete())
                    .unwrap_or(false);
                if complete {
                    let asm = self.pending.remove(&next_fid).unwrap();
                    let mut bytes = asm.assemble();
                    decrypt_openscreen_frame(next_fid, &mut bytes);
                    self.checkpoint_frame_id = next_fid;
                    ready.push((next_fid, bytes));
                } else {
                    break;
                }
            }
        }

        // Prevent unbounded buildup if a frame is permanently lost (> 250ms old while newer complete frames exist)
        if self.pending.len() > 8 {
            let newest_complete = self
                .pending
                .iter()
                .rev()
                .find(|(_, f)| f.is_complete())
                .map(|(&fid, _)| fid);
            if let Some(jump_fid) = newest_complete {
                let oldest_stuck = self
                    .pending
                    .values()
                    .next()
                    .map(|f| f.first_seen.elapsed() > Duration::from_millis(250))
                    .unwrap_or(false);
                if oldest_stuck {
                    let stale: Vec<u32> = self
                        .pending
                        .keys()
                        .copied()
                        .filter(|&k| k < jump_fid)
                        .collect();
                    for k in stale {
                        self.pending.remove(&k);
                    }
                    if let Some(asm) = self.pending.remove(&jump_fid) {
                        let mut bytes = asm.assemble();
                        decrypt_openscreen_frame(jump_fid, &mut bytes);
                        self.has_checkpoint = true;
                        self.checkpoint_frame_id = jump_fid;
                        ready.push((jump_fid, bytes));
                    }
                }
            }
        }

        ready
    }

    fn build_feedback(&self, include_pli: bool) -> Vec<u8> {
        let mut nacks = Vec::new();
        if self.has_checkpoint {
            for (&fid, asm) in &self.pending {
                if fid > self.checkpoint_frame_id && asm.first_seen.elapsed() > Duration::from_millis(15) {
                    nacks.extend(asm.missing_nacks(fid));
                }
            }
        }
        build_cast_rtcp_feedback(
            self.receiver_ssrc,
            self.sender_ssrc,
            self.checkpoint_frame_id,
            100,
            &nacks,
            self.last_sr,
            include_pli,
        )
    }
}

/// Run the OpenScreen Cast Streaming v1 UDP receiver loop until `stop_rx` closes or triggers.
pub async fn run_openscreen_receiver(
    socket: Arc<UdpSocket>,
    sender_addr: SocketAddr,
    base_ssrc: u32,
    video_tx: mpsc::Sender<AppCastVideoFrame>,
    audio_tx: mpsc::Sender<AppCastAudioFrame>,
    mut pli_rx: mpsc::Receiver<()>,
    mut stop_rx: tokio::sync::oneshot::Receiver<()>,
) {
    let mut audio = StreamCollector::new(base_ssrc, base_ssrc.wrapping_add(1));
    let mut video = StreamCollector::new(base_ssrc.wrapping_add(2), base_ssrc.wrapping_add(3));
    let mut last_width = 0u32;
    let mut last_height = 0u32;
    let mut got_keyframe = false;

    // Immediately kick off feedback + PLI so the phone sends its initial keyframe & CSD!
    let _ = socket.send_to(&video.build_feedback(true), sender_addr).await;
    let _ = socket.send_to(&audio.build_feedback(false), sender_addr).await;

    let mut buf = vec![0u8; 65535];
    let mut rtcp_tick = tokio::time::interval(Duration::from_millis(40));
    let mut pli_tick = tokio::time::interval(Duration::from_millis(1500));

    loop {
        tokio::select! {
            _ = &mut stop_rx => break,
            Some(()) = pli_rx.recv() => {
                let fb = video.build_feedback(true);
                let _ = socket.send_to(&fb, sender_addr).await;
            }
            _ = pli_tick.tick() => {
                if !got_keyframe {
                    let fb = video.build_feedback(true);
                    let _ = socket.send_to(&fb, sender_addr).await;
                }
            }
            _ = rtcp_tick.tick() => {
                if video.has_checkpoint || video.last_sr.is_some() {
                    let fb = video.build_feedback(false);
                    let _ = socket.send_to(&fb, sender_addr).await;
                }
                if audio.has_checkpoint || audio.last_sr.is_some() {
                    let fb = audio.build_feedback(false);
                    let _ = socket.send_to(&fb, sender_addr).await;
                }
            }
            recv = socket.recv_from(&mut buf) => {
                let Ok((n, _from)) = recv else { continue };
                let raw = &buf[..n];

                // Check for RTCP Sender Report
                if let Some((sr_ssrc, ntp_mid)) = parse_rtcp_sender_report(raw) {
                    if sr_ssrc == video.sender_ssrc {
                        video.last_sr = Some((ntp_mid, Instant::now()));
                    } else if sr_ssrc == audio.sender_ssrc {
                        audio.last_sr = Some((ntp_mid, Instant::now()));
                    }
                    continue;
                }

                let Some(pkt) = parse_cast_rtp_packet(raw) else { continue };
                if pkt.ssrc == video.sender_ssrc {
                    let completed = video.push_packet(&pkt);
                    if !completed.is_empty() {
                        for (fid, plain) in completed {
                            if let Some(frame) = parse_appcast_video_frame(fid, &plain, last_width, last_height) {
                                if frame.is_keyframe {
                                    got_keyframe = true;
                                    if frame.width > 0 && frame.height > 0 {
                                        last_width = frame.width;
                                        last_height = frame.height;
                                    }
                                }
                                if video_tx.try_send(frame).is_err() && video_tx.is_closed() {
                                    return;
                                }
                            }
                        }
                        let fb = video.build_feedback(false);
                        let _ = socket.send_to(&fb, sender_addr).await;
                    }
                } else if pkt.ssrc == audio.sender_ssrc {
                    let completed = audio.push_packet(&pkt);
                    if !completed.is_empty() {
                        for (fid, plain) in completed {
                            // Android's Opus MediaCodec encoder occasionally emits a 19-byte "OpusHead"
                            // header packet on stream start (`jxc.java:231-244` ignores it).
                            if plain.is_empty() || plain.starts_with(b"OpusHead") {
                                continue;
                            }
                            let _ = audio_tx.try_send(AppCastAudioFrame {
                                frame_id: fid,
                                opus_payload: plain,
                            });
                        }
                        let fb = audio.build_feedback(false);
                        let _ = socket.send_to(&fb, sender_addr).await;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openscreen_rtp_reassembly_ctr_decrypt_and_video_header() {
        let base_ssrc = 1000u32;
        let video_sender_ssrc = base_ssrc + 2;
        let frame_id = 1u32;

        // Build AppCast keyframe payload matching jxy.java
        let csd = vec![0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x1E];
        let idr = vec![0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x21];
        let mut plain = Vec::new();
        plain.push(1u8);
        plain.push(1u8); // keyframe
        plain.extend_from_slice(&540i32.to_be_bytes());
        plain.extend_from_slice(&960i32.to_be_bytes());
        plain.extend_from_slice(&(csd.len() as i32).to_be_bytes());
        plain.extend_from_slice(&42i64.to_be_bytes());
        plain.extend_from_slice(&0i32.to_be_bytes());
        plain.extend_from_slice(&7i32.to_be_bytes());
        plain.extend_from_slice(&csd);
        plain.extend_from_slice(&idr);

        let mut enc = plain.clone();
        decrypt_openscreen_frame(frame_id, &mut enc); // CTR encrypt == decrypt

        let mid = enc.len() / 2;
        let make_pkt = |pkt_id: u16, slice: &[u8]| {
            let mut p = Vec::new();
            p.push(0x80); // V=2
            p.push(101); // H.264 PT
            p.extend_from_slice(&pkt_id.to_be_bytes());
            p.extend_from_slice(&90000u32.to_be_bytes());
            p.extend_from_slice(&video_sender_ssrc.to_be_bytes());
            p.push(0x80); // keyframe, no ref, 0 extensions
            p.push(frame_id as u8);
            p.extend_from_slice(&pkt_id.to_be_bytes());
            p.extend_from_slice(&1u16.to_be_bytes()); // max_packet_id = 1
            p.extend_from_slice(slice);
            p
        };

        let p1 = make_pkt(1, &enc[mid..]);
        let p0 = make_pkt(0, &enc[..mid]);

        let mut collector = StreamCollector::new(video_sender_ssrc, base_ssrc + 3);
        // Out-of-order delivery
        assert!(collector.push_packet(&parse_cast_rtp_packet(&p1).unwrap()).is_empty());
        let out = collector.push_packet(&parse_cast_rtp_packet(&p0).unwrap());
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].0, frame_id);

        let vf = parse_appcast_video_frame(out[0].0, &out[0].1, 0, 0).unwrap();
        assert!(vf.is_keyframe);
        assert_eq!(vf.width, 540);
        assert_eq!(vf.height, 960);
        assert_eq!(vf.seq, 42);
        assert_eq!(vf.csd, csd);
        assert_eq!(vf.payload, idr);

        // Verify RTCP Cast Feedback + PLI layout
        let fb = collector.build_feedback(true);
        assert_eq!(fb[1], 201); // Receiver Report
        assert_eq!(fb[9], 206); // Cast Feedback PSFB
        assert_eq!(&fb[20..24], b"CAST");
        assert_eq!(fb[24], 1); // checkpoint_frame_id
    }
}
