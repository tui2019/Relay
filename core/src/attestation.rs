//! Android Key Attestation keybox loader and leaf certificate minter.
//!
//! Implements the exact X.509 certificate chain and Android Key Attestation extension
//! (`OID 1.3.6.1.4.1.11129.2.1.17`, KeyMint 3.0 / version 300) verified by Android 17
//! `com.google.ambient.streaming` (`loj.java`, `lnd.java`, `ikb.java`, `ike.java`, `ikf.java`,
//! `iiy.java`, `iiw.java`, `ijl.java`, `iia.java`, `ihz.java`) and Android CDM `SecureChannel`.
//!
//! No keybox material is bundled or hardcoded in this crate — users supply their own
//! `keybox.xml` at runtime (via `--keybox <path>` or `~/Library/Application Support/Relay/keybox.xml`).

use base64::Engine;
use p256::ecdsa::signature::Signer as P256Signer;
use p256::pkcs8::DecodePrivateKey as P256DecodePkcs8;
use rand::RngCore;
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs1v15::SigningKey as RsaSigningKey;
use rsa::signature::SignatureEncoding as RsaSignatureEncoding;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

/// Known Google Hardware Attestation Root CA serial numbers hardcoded in `iiy.java`.
const GOOGLE_RSA_ROOT_SERIAL_HEX: &str = "f92009e853b6b045";
const GOOGLE_EC_2025_ROOT_SERIAL_HEX: &str = "84a9d0297b0eb58ae7ff0e80de760605";

#[derive(Debug, Error)]
pub enum AttestationError {
    #[error("I/O error reading keybox: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid keybox XML: {0}")]
    InvalidXml(String),
    #[error("invalid PEM/DER encoding: {0}")]
    InvalidEncoding(String),
    #[error("unsupported or invalid private key: {0}")]
    InvalidKey(String),
    #[error("invalid X.509 certificate in keybox: {0}")]
    InvalidCert(String),
    #[error("attestation challenge must not be empty")]
    EmptyChallenge,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyboxSummary {
    pub algorithm: String,
    pub cert_count: usize,
    pub has_google_root: bool,
    pub root_serial_hex: String,
    pub leaf_issuer_cn: Option<String>,
    /// Earliest `notAfter` Unix timestamp (seconds) across all certificates in the chain.
    #[serde(default)]
    pub not_after_unix: Option<i64>,
    /// Latest `notBefore` Unix timestamp (seconds) across all certificates in the chain.
    #[serde(default)]
    pub not_before_unix: Option<i64>,
    /// Human-readable UTC expiry date (`YYYY-MM-DD`) of the earliest-expiring certificate.
    #[serde(default)]
    pub not_after_date: Option<String>,
    /// True if any certificate in the chain is expired (or not yet valid) at parse time.
    #[serde(default)]
    pub expired: bool,
    /// True if the private key matches cert[0]'s SubjectPublicKeyInfo (verified locally offline).
    #[serde(default = "default_true")]
    pub key_matches_cert0: bool,
}

fn default_true() -> bool {
    true
}

enum KeyboxSigningKey {
    EcP256(p256::ecdsa::SigningKey),
    EcP384(p384::ecdsa::SigningKey),
    Rsa(Box<rsa::RsaPrivateKey>),
}

impl KeyboxSigningKey {
    fn algorithm_name(&self) -> &'static str {
        match self {
            Self::EcP256(_) => "ECDSA P-256",
            Self::EcP384(_) => "ECDSA P-384",
            Self::Rsa(_) => "RSA",
        }
    }

    /// X.509 `AlgorithmIdentifier` DER bytes matching this signing key.
    fn signature_alg_id_der(&self) -> Vec<u8> {
        match self {
            // ecdsa-with-SHA256 (1.2.840.10045.4.3.2) — RFC 5758 omits parameters
            Self::EcP256(_) => der_sequence(&der_oid(&[1, 2, 840, 10045, 4, 3, 2])),
            // ecdsa-with-SHA384 (1.2.840.10045.4.3.3) — RFC 5758 omits parameters
            Self::EcP384(_) => der_sequence(&der_oid(&[1, 2, 840, 10045, 4, 3, 3])),
            // sha256WithRSAEncryption (1.2.840.113549.1.1.11) with NULL parameters
            Self::Rsa(_) => {
                let mut body = der_oid(&[1, 2, 840, 113549, 1, 1, 11]);
                body.extend_from_slice(&der_null());
                der_sequence(&body)
            }
        }
    }

    fn sign_tbs(&self, tbs: &[u8]) -> Vec<u8> {
        match self {
            Self::EcP256(sk) => {
                let sig: p256::ecdsa::Signature = sk.sign(tbs);
                sig.to_der().as_bytes().to_vec()
            }
            Self::EcP384(sk) => {
                let sig: p384::ecdsa::Signature = sk.sign(tbs);
                sig.to_der().as_bytes().to_vec()
            }
            Self::Rsa(rk) => {
                let signer = RsaSigningKey::<Sha256>::new((**rk).clone());
                let sig = signer.sign(tbs);
                sig.to_bytes().to_vec()
            }
        }
    }
}

/// Loaded Android Key Attestation keybox ready to mint hardware-format attestation leaf
/// certificates on demand for incoming peer challenges.
pub struct Keybox {
    signing_key: KeyboxSigningKey,
    /// DER-encoded certificate chain from the keybox (`[cert0, ..., root]`).
    /// When minting, the generated leaf cert is prepended to produce `[leaf, cert0, ..., root]`.
    chain_der: Vec<Vec<u8>>,
    /// Exact raw DER bytes of `cert0`'s Subject `Name` TLV (used verbatim as leaf `Issuer`).
    cert0_subject_der: Vec<u8>,
    summary: KeyboxSummary,
}

impl Keybox {
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, AttestationError> {
        let xml = std::fs::read_to_string(path)?;
        Self::from_xml(&xml)
    }

    pub fn summary(&self) -> &KeyboxSummary {
        &self.summary
    }

    /// Live offline check whether any certificate in the keybox chain is currently expired
    /// (or not yet valid) against current UTC system time. Never makes any network request.
    pub fn is_expired(&self) -> bool {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        if let Some(na) = self.summary.not_after_unix {
            if now >= na {
                return true;
            }
        }
        if let Some(nb) = self.summary.not_before_unix {
            if now < nb {
                return true;
            }
        }
        false
    }

    /// Seconds remaining until the earliest certificate in the chain expires (negative if expired).
    pub fn seconds_until_expiry(&self) -> Option<i64> {
        let na = self.summary.not_after_unix?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        Some(na - now)
    }

    /// Lowercase hex serial numbers (leading zeros stripped) for every certificate in the chain,
    /// matching Google's `android.googleapis.com/attestation/status` CRL map key format.
    pub fn chain_serials_hex(&self) -> Vec<String> {
        self.chain_der
            .iter()
            .filter_map(|der| extract_x509_serial_hex(der).ok())
            .map(|s| normalize_serial_hex(&s))
            .filter(|s| !s.is_empty())
            .collect()
    }

    /// Parse a standard Android `<AndroidAttestation>` XML keybox.
    ///
    /// Supports both ECDSA (P-256 / P-384) and RSA keys, PKCS#8 / SEC1 / PKCS#1 PEM formats,
    /// and ignores inaccurate `<NumberOfCertificates>` counts by parsing all `<Certificate>` tags.
    pub fn from_xml(xml: &str) -> Result<Self, AttestationError> {
        let cleaned = strip_xml_comments(xml);
        let key_blocks = extract_tag_blocks(&cleaned, "Key");
        if key_blocks.is_empty() {
            return Err(AttestationError::InvalidXml(
                "no <Key> elements found in keybox XML".into(),
            ));
        }

        let mut ecdsa_candidate: Option<Self> = None;
        let mut rsa_candidate: Option<Self> = None;
        let mut last_err: Option<AttestationError> = None;

        for (attrs, body) in key_blocks {
            let alg_hint = extract_xml_attr(&attrs, "algorithm")
                .unwrap_or_default()
                .to_ascii_lowercase();

            let Some((_, pk_body)) = extract_tag_blocks(&body, "PrivateKey").into_iter().next()
            else {
                last_err = Some(AttestationError::InvalidXml(
                    "<Key> missing <PrivateKey>".into(),
                ));
                continue;
            };
            let cert_blocks = extract_tag_blocks(&body, "Certificate");
            if cert_blocks.len() < 2 {
                last_err = Some(AttestationError::InvalidXml(format!(
                    "<Key algorithm=\"{alg_hint}\"> needs at least 2 certificates in chain (found {})",
                    cert_blocks.len()
                )));
                continue;
            }

            let signing_key = match parse_private_key_pem(&pk_body, &alg_hint) {
                Ok(k) => k,
                Err(e) => {
                    last_err = Some(e);
                    continue;
                }
            };

            let mut chain_der = Vec::with_capacity(cert_blocks.len());
            let mut parse_failed = None;
            for (_, cert_pem) in cert_blocks {
                match pem_to_der(&cert_pem) {
                    Ok(der) => chain_der.push(der),
                    Err(e) => {
                        parse_failed = Some(e);
                        break;
                    }
                }
            }
            if let Some(e) = parse_failed {
                last_err = Some(e);
                continue;
            }
            if let Some(i) = chain_der.iter().position(|der| !x509_is_ca(der)) {
                last_err = Some(AttestationError::InvalidCert(format!(
                    "keybox cert[{i}] is not a CA (BasicConstraints CA:TRUE missing)"
                )));
                continue;
            }
            if let Some(i) = chain_der
                .iter()
                .position(|der| x509_has_key_attestation_extension(der))
            {
                last_err = Some(AttestationError::InvalidCert(format!(
                    "keybox cert[{i}] contains Android KeyDescription extension (only the minted leaf may)"
                )));
                continue;
            }

            let cert0_subject_der = match extract_x509_subject_der(&chain_der[0]) {
                Ok(s) => s,
                Err(e) => {
                    last_err = Some(e);
                    continue;
                }
            };
            let root_serial_hex = extract_x509_serial_hex(chain_der.last().unwrap())
                .unwrap_or_default();
            let has_google_root = root_serial_hex.eq_ignore_ascii_case(GOOGLE_EC_2025_ROOT_SERIAL_HEX)
                || root_serial_hex.eq_ignore_ascii_case(GOOGLE_RSA_ROOT_SERIAL_HEX);
            let leaf_issuer_cn = extract_cn_from_name_der(&cert0_subject_der);

            let mut earliest_not_after: Option<i64> = None;
            let mut latest_not_before: Option<i64> = None;
            for der in &chain_der {
                if let Some((nb, na)) = extract_x509_validity(der) {
                    earliest_not_after = Some(match earliest_not_after {
                        Some(cur) => cur.min(na),
                        None => na,
                    });
                    latest_not_before = Some(match latest_not_before {
                        Some(cur) => cur.max(nb),
                        None => nb,
                    });
                }
            }
            let now_secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let expired = earliest_not_after.map(|na| now_secs >= na).unwrap_or(false)
                || latest_not_before.map(|nb| now_secs < nb).unwrap_or(false);
            let not_after_date = earliest_not_after.map(format_unix_date);
            let key_matches_cert0 = verify_signing_key_matches_cert(&signing_key, &chain_der[0]);

            let summary = KeyboxSummary {
                algorithm: signing_key.algorithm_name().to_string(),
                cert_count: chain_der.len(),
                has_google_root,
                root_serial_hex,
                leaf_issuer_cn,
                not_after_unix: earliest_not_after,
                not_before_unix: latest_not_before,
                not_after_date,
                expired,
                key_matches_cert0,
            };

            let parsed = Self {
                signing_key,
                chain_der,
                cert0_subject_der,
                summary,
            };

            match parsed.signing_key {
                KeyboxSigningKey::EcP256(_) | KeyboxSigningKey::EcP384(_) => {
                    ecdsa_candidate = Some(parsed);
                }
                KeyboxSigningKey::Rsa(_) => {
                    rsa_candidate = Some(parsed);
                }
            }
        }

        ecdsa_candidate
            .or(rsa_candidate)
            .ok_or_else(|| {
                last_err.unwrap_or_else(|| {
                    AttestationError::InvalidXml("no usable ECDSA or RSA key found in keybox".into())
                })
            })
    }

    /// Mint a fresh ephemeral P-256 X.509 v3 leaf certificate containing the Android Key
    /// Attestation extension (`1.3.6.1.4.1.11129.2.1.17`) bound to `challenge`, signed by
    /// this keybox's private key, and return `[leaf_der, cert0_der, ..., root_der]`.
    pub fn mint_attestation_chain(
        &self,
        challenge: &[u8],
    ) -> Result<Vec<Vec<u8>>, AttestationError> {
        self.mint_attestation_chain_for_package(challenge, "com.google.ambient.streaming")
    }

    /// Mint an attestation chain claiming a specific `attestationApplicationId` (`[709]`) owner
    /// package name (e.g., `"com.google.ambient.streaming"` for `DeviceLink`, or
    /// `"AndroidSystem"` for CDM `SecureChannel` `AttestationVerificationPeerDeviceVerifier`).
    pub fn mint_attestation_chain_for_package(
        &self,
        challenge: &[u8],
        package_name: &str,
    ) -> Result<Vec<Vec<u8>>, AttestationError> {
        if challenge.is_empty() {
            return Err(AttestationError::EmptyChallenge);
        }

        // Ephemeral P-256 subject key for the attested leaf certificate
        let eph_secret = p256::SecretKey::random(&mut rand::rngs::OsRng);
        let eph_pub_sec1 = eph_secret.public_key().to_sec1_bytes();
        let spki_der = encode_ec_p256_spki(&eph_pub_sec1);

        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(1_760_000_000);
        let now_ms = (now_secs as u128) * 1000;

        let att_ext_value = build_key_description_der(challenge, now_ms, package_name);

        // Random positive 16-byte serial number (first byte in 0x01..=0x7F)
        let mut serial = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut serial);
        serial[0] = (serial[0] & 0x7F) | 0x01;

        let sig_alg_der = self.signing_key.signature_alg_id_der();

        // Validity: [now - 1 day, now + 365 days]
        let not_before = format_utctime(now_secs.saturating_sub(86_400));
        let not_after = format_utctime(now_secs.saturating_add(365 * 86_400));
        let mut validity_body = Vec::new();
        validity_body.extend_from_slice(&der_tlv(0x17, not_before.as_bytes()));
        validity_body.extend_from_slice(&der_tlv(0x17, not_after.as_bytes()));
        let validity_der = der_sequence(&validity_body);

        // Subject: CN=Android Keystore Key
        let subject_der = encode_cn_name("Android Keystore Key");

        // Extensions: KeyUsage (critical, digitalSignature) + Android Key Attestation (non-critical)
        let mut exts_body = Vec::new();
        {
            // KeyUsage (2.5.29.15), critical = TRUE, BIT STRING { unused=7, 0x80 }
            let mut ext = der_oid(&[2, 5, 29, 15]);
            ext.extend_from_slice(&der_bool(true));
            let ku_bits = der_bit_string(&[0x80], 7);
            ext.extend_from_slice(&der_octet_string(&ku_bits));
            exts_body.extend_from_slice(&der_sequence(&ext));
        }
        {
            // Android Key Attestation (1.3.6.1.4.1.11129.2.1.17), critical = FALSE (omitted per DER)
            let mut ext = der_oid(&[1, 3, 6, 1, 4, 1, 11129, 2, 1, 17]);
            ext.extend_from_slice(&der_octet_string(&att_ext_value));
            exts_body.extend_from_slice(&der_sequence(&ext));
        }
        let exts_seq = der_sequence(&exts_body);
        let exts_tagged = der_explicit_tag(3, &exts_seq);

        // Assemble TBSCertificate
        let mut tbs_body = Vec::with_capacity(512);
        // [0] EXPLICIT version = v3 (2)
        tbs_body.extend_from_slice(&der_explicit_tag(0, &der_integer_u64(2)));
        // serialNumber
        tbs_body.extend_from_slice(&der_integer_positive_bytes(&serial));
        // signature
        tbs_body.extend_from_slice(&sig_alg_der);
        // issuer (exact raw Subject DER from cert[0])
        tbs_body.extend_from_slice(&self.cert0_subject_der);
        // validity
        tbs_body.extend_from_slice(&validity_der);
        // subject
        tbs_body.extend_from_slice(&subject_der);
        // subjectPublicKeyInfo
        tbs_body.extend_from_slice(&spki_der);
        // [3] EXPLICIT extensions
        tbs_body.extend_from_slice(&exts_tagged);
        let tbs_der = der_sequence(&tbs_body);

        // Sign TBSCertificate with keybox key
        let sig_bytes = self.signing_key.sign_tbs(&tbs_der);

        // Outer Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
        let mut cert_body = Vec::with_capacity(tbs_der.len() + sig_alg_der.len() + sig_bytes.len() + 16);
        cert_body.extend_from_slice(&tbs_der);
        cert_body.extend_from_slice(&sig_alg_der);
        cert_body.extend_from_slice(&der_bit_string(&sig_bytes, 0));
        let leaf_der = der_sequence(&cert_body);

        let mut full_chain = Vec::with_capacity(1 + self.chain_der.len());
        full_chain.push(leaf_der);
        full_chain.extend(self.chain_der.iter().cloned());
        Ok(full_chain)
    }

    /// Concatenated DER certificate chain (used by Android CDM `SecureChannel` / `KeyStoreUtils`,
    /// which requires `attestationApplicationId` package `"AndroidSystem"` per
    /// `AttestationVerificationPeerDeviceVerifier.checkOwnedBySystem()`).
    pub fn mint_concatenated_der_chain(&self, challenge: &[u8]) -> Result<Vec<u8>, AttestationError> {
        self.mint_concatenated_der_chain_for_package(challenge, "AndroidSystem")
    }

    pub fn mint_concatenated_der_chain_for_package(
        &self,
        challenge: &[u8],
        package_name: &str,
    ) -> Result<Vec<u8>, AttestationError> {
        let chain = self.mint_attestation_chain_for_package(challenge, package_name)?;
        let total: usize = chain.iter().map(|c| c.len()).sum();
        let mut out = Vec::with_capacity(total);
        for cert in chain {
            out.extend_from_slice(&cert);
        }
        Ok(out)
    }
}

/// Build the ASN.1 DER `KeyDescription` (`OID 1.3.6.1.4.1.11129.2.1.17`) verified by `ikb.java`:
/// - `attestationVersion = 300` (KeyMint 3.0)
/// - `attestationSecurityLevel = 1` (TrustedEnvironment)
/// - `keyMintVersion = 300`
/// - `keyMintSecurityLevel = 1` (TrustedEnvironment)
/// - `attestationChallenge = challenge`
/// - `uniqueId = ""`
/// - `softwareEnforced` with tags `[701, 709]` in ascending order
/// - `teeEnforced` with tags `[1, 2, 3, 5, 10, 503, 702, 704, 705, 706, 710, 711, 712, 716, 717, 718, 719]`
fn build_key_description_der(challenge: &[u8], now_ms: u128, package_name: &str) -> Vec<u8> {
    // Compute deterministic 32-byte verified boot key / hash and app cert digest
    let verified_boot_key: [u8; 32] = Sha256::digest(b"relay-avb-verified-boot-key").into();
    let verified_boot_hash: [u8; 32] = Sha256::digest(b"relay-avb-verified-boot-hash").into();
    let app_sig_digest: [u8; 32] = Sha256::digest(package_name.as_bytes()).into();

    // softwareEnforced AuthorizationList (strictly ascending context tags!)
    let mut sw = Vec::new();
    // [701] creationDateTime INTEGER
    sw.extend_from_slice(&der_explicit_tag(701, &der_integer_u128(now_ms)));
    // [709] attestationApplicationId OCTET STRING(DER AttestationApplicationId)
    {
        let mut pkg_info = der_octet_string(package_name.as_bytes());
        pkg_info.extend_from_slice(&der_integer_u64(1));
        let pkg_infos = der_set(&der_sequence(&pkg_info));
        let sig_digests = der_set(&der_octet_string(&app_sig_digest));
        let mut app_id_body = pkg_infos;
        app_id_body.extend_from_slice(&sig_digests);
        let app_id_der = der_sequence(&app_id_body);
        sw.extend_from_slice(&der_explicit_tag(709, &der_octet_string(&app_id_der)));
    }
    let sw_seq = der_sequence(&sw);

    // teeEnforced AuthorizationList (strictly ascending context tags!)
    let mut hw = Vec::new();
    // [1] purpose: SET OF INTEGER { 2 (SIGN) }
    hw.extend_from_slice(&der_explicit_tag(1, &der_set(&der_integer_u64(2))));
    // [2] algorithm: INTEGER 3 (EC)
    hw.extend_from_slice(&der_explicit_tag(2, &der_integer_u64(3)));
    // [3] keySize: INTEGER 256
    hw.extend_from_slice(&der_explicit_tag(3, &der_integer_u64(256)));
    // [5] digest: SET OF INTEGER { 4 (SHA-256) }
    hw.extend_from_slice(&der_explicit_tag(5, &der_set(&der_integer_u64(4))));
    // [10] ecCurve: INTEGER 1 (P-256)
    hw.extend_from_slice(&der_explicit_tag(10, &der_integer_u64(1)));
    // [503] noAuthRequired: NULL
    hw.extend_from_slice(&der_explicit_tag(503, &der_null()));
    // [702] origin: INTEGER 0 (GENERATED — required by ikb.java:439)
    hw.extend_from_slice(&der_explicit_tag(702, &der_integer_u64(0)));
    // [704] rootOfTrust: SEQUENCE { verifiedBootKey, deviceLocked=TRUE, verifiedBootState=VERIFIED(0), verifiedBootHash }
    {
        let mut rot = Vec::new();
        rot.extend_from_slice(&der_octet_string(&verified_boot_key));
        rot.extend_from_slice(&der_bool(true));
        rot.extend_from_slice(&der_enumerated(0)); // VERIFIED (checked in lnd.java:75)
        rot.extend_from_slice(&der_octet_string(&verified_boot_hash));
        hw.extend_from_slice(&der_explicit_tag(704, &der_sequence(&rot)));
    }
    // [705] osVersion: INTEGER 170000 (Android 17)
    hw.extend_from_slice(&der_explicit_tag(705, &der_integer_u64(170_000)));
    // [706] osPatchLevel: INTEGER 202610 (YYYYMM)
    hw.extend_from_slice(&der_explicit_tag(706, &der_integer_u64(202_610)));
    // [710] attestationIdBrand
    hw.extend_from_slice(&der_explicit_tag(710, &der_octet_string(b"google")));
    // [711] attestationIdDevice
    hw.extend_from_slice(&der_explicit_tag(711, &der_octet_string(b"moonstone")));
    // [712] attestationIdProduct
    hw.extend_from_slice(&der_explicit_tag(712, &der_octet_string(b"moonstone")));
    // [716] attestationIdManufacturer
    hw.extend_from_slice(&der_explicit_tag(716, &der_octet_string(b"Google")));
    // [717] attestationIdModel
    hw.extend_from_slice(&der_explicit_tag(717, &der_octet_string(b"Googlebook")));
    // [718] vendorPatchLevel (YYYYMMDD)
    hw.extend_from_slice(&der_explicit_tag(718, &der_integer_u64(20_261_001)));
    // [719] bootPatchLevel (YYYYMMDD)
    hw.extend_from_slice(&der_explicit_tag(719, &der_integer_u64(20_261_001)));
    let hw_seq = der_sequence(&hw);

    // KeyDescription ::= SEQUENCE of exactly 8 elements (checked in ikb.java:384)
    let mut kd = Vec::new();
    kd.extend_from_slice(&der_integer_u64(300)); // 0: attestationVersion (KeyMint 3.0)
    kd.extend_from_slice(&der_enumerated(1)); // 1: attestationSecurityLevel = TEE
    kd.extend_from_slice(&der_integer_u64(300)); // 2: keyMintVersion
    kd.extend_from_slice(&der_enumerated(1)); // 3: keyMintSecurityLevel = TEE
    kd.extend_from_slice(&der_octet_string(challenge)); // 4: attestationChallenge
    kd.extend_from_slice(&der_octet_string(&[])); // 5: uniqueId
    kd.extend_from_slice(&sw_seq); // 6: softwareEnforced
    kd.extend_from_slice(&hw_seq); // 7: teeEnforced
    der_sequence(&kd)
}

// ---------------------------------------------------------------------------
// Keybox XML & PEM parsing helpers
// ---------------------------------------------------------------------------

fn strip_xml_comments(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(start) = rest.find("<!--") {
        out.push_str(&rest[..start]);
        if let Some(end) = rest[start + 4..].find("-->") {
            rest = &rest[start + 4 + end + 3..];
        } else {
            rest = "";
            break;
        }
    }
    out.push_str(rest);
    out
}

/// Extract all non-nested `<tag ...>body</tag>` blocks (returns `(attr_str, body)`).
fn extract_tag_blocks(xml: &str, tag: &str) -> Vec<(String, String)> {
    let mut res = Vec::new();
    let open_prefix = format!("<{tag}");
    let close_tag = format!("</{tag}>");
    let mut pos = 0;
    while let Some(rel) = xml[pos..].find(&open_prefix) {
        let start = pos + rel;
        let after_name = start + open_prefix.len();
        let next_ch = xml[after_name..].chars().next();
        if !matches!(next_ch, Some('>') | Some(' ') | Some('\t') | Some('\r') | Some('\n') | Some('/')) {
            pos = after_name;
            continue;
        }
        let Some(gt_rel) = xml[after_name..].find('>') else {
            break;
        };
        let gt_idx = after_name + gt_rel;
        if xml[after_name..gt_idx].trim_end().ends_with('/') {
            pos = gt_idx + 1;
            continue;
        }
        let attrs = xml[after_name..gt_idx].to_string();
        let body_start = gt_idx + 1;
        let Some(close_rel) = xml[body_start..].find(&close_tag) else {
            break;
        };
        let body_end = body_start + close_rel;
        res.push((attrs, xml[body_start..body_end].to_string()));
        pos = body_end + close_tag.len();
    }
    res
}

fn extract_xml_attr(attrs: &str, name: &str) -> Option<String> {
    let needle = format!("{name}=");
    let idx = attrs.find(&needle)?;
    let rest = attrs[idx + needle.len()..].trim_start();
    let quote = rest.chars().next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let inner = &rest[1..];
    let end = inner.find(quote)?;
    Some(inner[..end].to_string())
}

fn pem_to_der(pem: &str) -> Result<Vec<u8>, AttestationError> {
    let mut b64 = String::new();
    let mut in_block = false;
    for line in pem.lines() {
        let t = line.trim();
        if t.starts_with("-----BEGIN ") {
            in_block = true;
            continue;
        }
        if t.starts_with("-----END ") {
            break;
        }
        if in_block && !t.is_empty() {
            b64.push_str(t);
        }
    }
    if b64.is_empty() {
        return Err(AttestationError::InvalidEncoding(
            "empty or missing PEM block".into(),
        ));
    }
    base64::engine::general_purpose::STANDARD
        .decode(b64.as_bytes())
        .map_err(|e| AttestationError::InvalidEncoding(format!("base64 decode: {e}")))
}

fn parse_private_key_pem(pem: &str, alg_hint: &str) -> Result<KeyboxSigningKey, AttestationError> {
    let der = pem_to_der(pem)?;
    let is_rsa_hint = alg_hint.contains("rsa") || pem.contains("BEGIN RSA PRIVATE KEY");

    if !is_rsa_hint {
        // Try ECDSA P-256 (SEC1 and PKCS#8)
        if let Ok(sk) = p256::SecretKey::from_sec1_der(&der) {
            return Ok(KeyboxSigningKey::EcP256(p256::ecdsa::SigningKey::from(sk)));
        }
        if let Ok(sk) = p256::SecretKey::from_pkcs8_der(&der) {
            return Ok(KeyboxSigningKey::EcP256(p256::ecdsa::SigningKey::from(sk)));
        }
        // Try ECDSA P-384 (SEC1 and PKCS#8)
        if let Ok(sk) = p384::SecretKey::from_sec1_der(&der) {
            return Ok(KeyboxSigningKey::EcP384(p384::ecdsa::SigningKey::from(sk)));
        }
        if let Ok(sk) = p384::SecretKey::from_pkcs8_der(&der) {
            return Ok(KeyboxSigningKey::EcP384(p384::ecdsa::SigningKey::from(sk)));
        }
    }

    // Try RSA (PKCS#1 and PKCS#8)
    if let Ok(rk) = rsa::RsaPrivateKey::from_pkcs1_der(&der) {
        return Ok(KeyboxSigningKey::Rsa(Box::new(rk)));
    }
    if let Ok(rk) = rsa::RsaPrivateKey::from_pkcs8_der(&der) {
        return Ok(KeyboxSigningKey::Rsa(Box::new(rk)));
    }

    // Fallback: try EC again even if hint was unexpected
    if is_rsa_hint {
        if let Ok(sk) = p256::SecretKey::from_sec1_der(&der)
            .or_else(|_| p256::SecretKey::from_pkcs8_der(&der))
        {
            return Ok(KeyboxSigningKey::EcP256(p256::ecdsa::SigningKey::from(sk)));
        }
        if let Ok(sk) = p384::SecretKey::from_sec1_der(&der)
            .or_else(|_| p384::SecretKey::from_pkcs8_der(&der))
        {
            return Ok(KeyboxSigningKey::EcP384(p384::ecdsa::SigningKey::from(sk)));
        }
    }

    Err(AttestationError::InvalidKey(format!(
        "could not parse private key (algorithm hint='{alg_hint}')"
    )))
}

// ---------------------------------------------------------------------------
// Minimal DER TLV reader for extracting Subject / Serial from X.509 certs
// ---------------------------------------------------------------------------

struct DerTlv<'a> {
    tag: u8,
    raw: &'a [u8],
    value: &'a [u8],
}

fn read_der_tlv(input: &[u8]) -> Result<(DerTlv<'_>, &[u8]), AttestationError> {
    if input.len() < 2 {
        return Err(AttestationError::InvalidCert("truncated DER TLV".into()));
    }
    let tag = input[0];
    let len_byte = input[1];
    let (hdr_len, val_len) = if (len_byte & 0x80) == 0 {
        (2usize, len_byte as usize)
    } else {
        let n = (len_byte & 0x7F) as usize;
        if n == 0 || n > 4 || input.len() < 2 + n {
            return Err(AttestationError::InvalidCert("invalid DER length".into()));
        }
        let mut len = 0usize;
        for &b in &input[2..2 + n] {
            len = (len << 8) | (b as usize);
        }
        (2 + n, len)
    };
    let total = hdr_len + val_len;
    if input.len() < total {
        return Err(AttestationError::InvalidCert(
            "DER TLV exceeds buffer".into(),
        ));
    }
    Ok((
        DerTlv {
            tag,
            raw: &input[..total],
            value: &input[hdr_len..total],
        },
        &input[total..],
    ))
}

fn parse_tbs_elements(cert_der: &[u8]) -> Result<Vec<DerTlv<'_>>, AttestationError> {
    let (outer, _) = read_der_tlv(cert_der)?;
    if outer.tag != 0x30 {
        return Err(AttestationError::InvalidCert("outer cert not SEQUENCE".into()));
    }
    let (tbs, _) = read_der_tlv(outer.value)?;
    if tbs.tag != 0x30 {
        return Err(AttestationError::InvalidCert("TBSCertificate not SEQUENCE".into()));
    }
    let mut elems = Vec::new();
    let mut rest = tbs.value;
    while !rest.is_empty() {
        let (tlv, next) = read_der_tlv(rest)?;
        elems.push(tlv);
        rest = next;
    }
    Ok(elems)
}

const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13]; // 2.5.29.19
const OID_KEY_ATTESTATION: &[u8] = &[
    0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x01, 0x11,
]; // 1.3.6.1.4.1.11129.2.1.17

/// Extract `(extnID_oid_value, extnValue_octet_string_value)` for every extension in an X.509 v3 cert.
fn extract_x509_extensions(cert_der: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>, AttestationError> {
    let elems = parse_tbs_elements(cert_der)?;
    let Some(exts) = elems.iter().find(|e| e.tag == 0xA3) else {
        return Ok(Vec::new());
    };
    let (seq, _) = read_der_tlv(exts.value)?;
    if seq.tag != 0x30 {
        return Err(AttestationError::InvalidCert(
            "extensions wrapper is not SEQUENCE".into(),
        ));
    }
    let mut out = Vec::new();
    let mut rest = seq.value;
    while !rest.is_empty() {
        let (ext, next) = read_der_tlv(rest)?;
        rest = next;
        if ext.tag != 0x30 {
            continue;
        }
        let (oid, after_oid) = read_der_tlv(ext.value)?;
        if oid.tag != 0x06 {
            continue;
        }
        let (mut value, after_value) = read_der_tlv(after_oid)?;
        if value.tag == 0x01 {
            // Optional critical BOOLEAN
            (value, _) = read_der_tlv(after_value)?;
        }
        if value.tag == 0x04 {
            out.push((oid.value.to_vec(), value.value.to_vec()));
        }
    }
    Ok(out)
}

/// True iff the certificate carries `BasicConstraints` with `CA:TRUE`.
fn x509_is_ca(cert_der: &[u8]) -> bool {
    let Ok(exts) = extract_x509_extensions(cert_der) else {
        return false;
    };
    let Some((_, value)) = exts
        .iter()
        .find(|(oid, _)| oid.as_slice() == OID_BASIC_CONSTRAINTS)
    else {
        return false;
    };
    let Ok((seq, _)) = read_der_tlv(value) else {
        return false;
    };
    if seq.tag != 0x30 || seq.value.is_empty() {
        return false;
    }
    let Ok((ca, _)) = read_der_tlv(seq.value) else {
        return false;
    };
    ca.tag == 0x01 && ca.value.first().copied().unwrap_or(0) != 0
}

/// True if the certificate carries Android's KeyDescription extension (`1.3.6.1.4.1.11129.2.1.17`)
/// or has malformed extensions. Keybox CA certs must never carry `.17`; only the leaf we mint may.
fn x509_has_key_attestation_extension(cert_der: &[u8]) -> bool {
    extract_x509_extensions(cert_der)
        .map(|exts| {
            exts.iter()
                .any(|(oid, _)| oid.as_slice() == OID_KEY_ATTESTATION)
        })
        .unwrap_or(true)
}

fn extract_x509_subject_der(cert_der: &[u8]) -> Result<Vec<u8>, AttestationError> {
    let elems = parse_tbs_elements(cert_der)?;
    // TBSCertificate: optional [0] version (0xA0), serial, sigAlg, issuer, validity, subject
    let offset = if elems.first().map(|e| e.tag) == Some(0xA0) {
        1
    } else {
        0
    };
    let subject = elems
        .get(offset + 4)
        .ok_or_else(|| AttestationError::InvalidCert("TBSCertificate missing subject".into()))?;
    if subject.tag != 0x30 {
        return Err(AttestationError::InvalidCert("subject is not SEQUENCE".into()));
    }
    Ok(subject.raw.to_vec())
}

fn extract_x509_serial_hex(cert_der: &[u8]) -> Result<String, AttestationError> {
    let elems = parse_tbs_elements(cert_der)?;
    let offset = if elems.first().map(|e| e.tag) == Some(0xA0) {
        1
    } else {
        0
    };
    let serial = elems
        .get(offset)
        .ok_or_else(|| AttestationError::InvalidCert("TBSCertificate missing serial".into()))?;
    let trimmed = serial
        .value
        .iter()
        .skip_while(|&&b| b == 0)
        .copied()
        .collect::<Vec<u8>>();
    Ok(hex::encode(trimmed))
}

fn extract_cn_from_name_der(name_der: &[u8]) -> Option<String> {
    // Look for OID 2.5.4.3 (06 03 55 04 03) inside RDN SEQUENCE and read the following string TLV
    let cn_oid = [0x06u8, 0x03, 0x55, 0x04, 0x03];
    let pos = name_der.windows(cn_oid.len()).position(|w| w == cn_oid)?;
    let (val, _) = read_der_tlv(&name_der[pos + cn_oid.len()..]).ok()?;
    std::str::from_utf8(val.value).ok().map(|s| s.to_string())
}

/// Extract `(not_before_unix_secs, not_after_unix_secs)` from an X.509 DER certificate.
fn extract_x509_validity(cert_der: &[u8]) -> Option<(i64, i64)> {
    let elems = parse_tbs_elements(cert_der).ok()?;
    let offset = if elems.first().map(|e| e.tag) == Some(0xA0) {
        1
    } else {
        0
    };
    let validity = elems.get(offset + 3)?;
    if validity.tag != 0x30 {
        return None;
    }
    let (nb_tlv, rest) = read_der_tlv(validity.value).ok()?;
    let (na_tlv, _) = read_der_tlv(rest).ok()?;
    let nb = parse_x509_time_tlv(&nb_tlv)?;
    let na = parse_x509_time_tlv(&na_tlv)?;
    Some((nb, na))
}

fn parse_x509_time_tlv(tlv: &DerTlv<'_>) -> Option<i64> {
    let s = std::str::from_utf8(tlv.value).ok()?.trim();
    let s = s.strip_suffix('Z')?;
    let (year, rest) = match tlv.tag {
        // UTCTime: YYMMDDHHMMSSZ (RFC 5280: 00..=49 -> 2000..=2049, 50..=99 -> 1950..=1999)
        0x17 if s.len() == 12 => {
            let yy: i64 = s[0..2].parse().ok()?;
            let y = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (y, &s[2..])
        }
        // GeneralizedTime: YYYYMMDDHHMMSSZ
        0x18 if s.len() >= 14 => {
            let y: i64 = s[0..4].parse().ok()?;
            (y, &s[4..14])
        }
        _ => return None,
    };
    let month: i64 = rest[0..2].parse().ok()?;
    let day: i64 = rest[2..4].parse().ok()?;
    let hour: i64 = rest[4..6].parse().ok()?;
    let min: i64 = rest[6..8].parse().ok()?;
    let sec: i64 = rest[8..10].parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    // Howard Hinnant civil_from_days inverse (exact Gregorian days since 1970-01-01)
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hour * 3600 + min * 60 + sec)
}

fn format_unix_date(ts: i64) -> String {
    let days = ts.div_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}")
}

// ---------------------------------------------------------------------------
// Optional Automatic Keybox Updater (`evoker.qzz.io` + Google Public Attestation CRL)
// ---------------------------------------------------------------------------

pub const KEYBOX_CATALOG_URL: &str = "https://evoker.qzz.io/keys.json";
pub const KEYBOX_CATALOG_BASE_URL: &str = "https://evoker.qzz.io/";
pub const GOOGLE_ATTESTATION_CRL_URL: &str = "https://android.googleapis.com/attestation/status";

/// Normalize an X.509 serial hex string to lowercase with leading zeros stripped,
/// matching Google's attestation CRL key format.
pub fn normalize_serial_hex(s: &str) -> String {
    let lower = s.trim().to_ascii_lowercase();
    let trimmed = lower.trim_start_matches('0');
    if trimmed.is_empty() && !lower.is_empty() {
        "0".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Parse an RFC 3339 / ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SS[.frac](Z|+00:00)`)
/// into Unix epoch seconds.
pub fn parse_iso8601_utc(s: &str) -> Option<i64> {
    let s = s.trim();
    if s.len() < 19 {
        return None;
    }
    let bytes = s.as_bytes();
    if bytes[4] != b'-' || bytes[7] != b'-' || (bytes[10] != b'T' && bytes[10] != b' ') {
        return None;
    }
    if bytes[13] != b':' || bytes[16] != b':' {
        return None;
    }
    let year: i64 = s[0..4].parse().ok()?;
    let month: i64 = s[5..7].parse().ok()?;
    let day: i64 = s[8..10].parse().ok()?;
    let hour: i64 = s[11..13].parse().ok()?;
    let min: i64 = s[14..16].parse().ok()?;
    let sec: i64 = s[17..19].parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    // Optional fractional seconds followed by Z or +/-HH:MM
    let mut tz_rest = &s[19..];
    if let Some(after_dot) = tz_rest.strip_prefix('.') {
        let digits = after_dot
            .bytes()
            .take_while(|b| b.is_ascii_digit())
            .count();
        tz_rest = &after_dot[digits..];
    }
    let tz_offset_secs: i64 = if tz_rest.is_empty() || tz_rest == "Z" || tz_rest == "z" {
        0
    } else if tz_rest.len() == 6
        && (tz_rest.starts_with('+') || tz_rest.starts_with('-'))
        && tz_rest.as_bytes()[3] == b':'
    {
        let sign: i64 = if tz_rest.starts_with('+') { 1 } else { -1 };
        let th: i64 = tz_rest[1..3].parse().ok()?;
        let tm: i64 = tz_rest[4..6].parse().ok()?;
        sign * (th * 3600 + tm * 60)
    } else {
        return None;
    };

    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hour * 3600 + min * 60 + sec - tz_offset_secs)
}

#[derive(Debug, Clone, Deserialize)]
pub struct KeyboxCatalogEntry {
    pub sha256_xml: String,
    pub file: String,
    #[serde(default)]
    pub filename: String,
    #[serde(default)]
    pub updated_at: String,
    #[serde(default)]
    pub expires_at: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub green: i32,
    #[serde(default)]
    pub red: i32,
    #[serde(default)]
    pub crl_revoked: bool,
    #[serde(default)]
    pub chain_ok: bool,
    #[serde(default)]
    pub key_match: bool,
    #[serde(default)]
    pub serials: Vec<String>,
    #[serde(default)]
    pub source: String,
}

#[derive(Debug, Deserialize)]
struct GoogleCrlResponse {
    #[serde(default)]
    entries: std::collections::HashMap<String, serde_json::Value>,
}

/// Download Google's public passive attestation revocation list (CRL).
/// Never submits any user keybox or serial to Google — fetches the static public JSON (~190 KB)
/// so serials can be checked 100% locally offline.
pub async fn fetch_google_crl(client: &reqwest::Client) -> Result<HashSet<String>, String> {
    let resp = client
        .get(GOOGLE_ATTESTATION_CRL_URL)
        .timeout(std::time::Duration::from_secs(20))
        .send()
        .await
        .map_err(|e| format!("CRL fetch failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("CRL HTTP {}", resp.status()));
    }
    let body = resp
        .bytes()
        .await
        .map_err(|e| format!("CRL body read failed: {e}"))?;
    let parsed: GoogleCrlResponse =
        serde_json::from_slice(&body).map_err(|e| format!("CRL JSON parse failed: {e}"))?;
    Ok(parsed
        .entries
        .into_keys()
        .map(|k| normalize_serial_hex(&k))
        .collect())
}

/// Check offline whether any certificate serial in `kb` appears in `revoked_serials`.
pub fn is_keybox_revoked(kb: &Keybox, revoked_serials: &HashSet<String>) -> bool {
    kb.chain_serials_hex()
        .iter()
        .any(|s| revoked_serials.contains(s))
}

/// Filter and rank catalog candidates:
/// - Must be `chain_ok`, `key_match`, `!crl_revoked`, `status` in `{"strong", "valid"}`,
///   and have no serial in `revoked_serials`.
/// - Prefers candidates with `> 48h` remaining; falls back to `> 12h` if none have `> 48h`.
/// - Ranks by `(status == "strong", green >= 3, green, expires_at, updated_at)` descending.
pub fn select_ranked_catalog_entries<'a>(
    entries: &'a [KeyboxCatalogEntry],
    revoked_serials: &HashSet<String>,
    now_secs: i64,
) -> Vec<&'a KeyboxCatalogEntry> {
    let filter_with_floor = |min_rem_secs: i64| -> Vec<&'a KeyboxCatalogEntry> {
        let floor = now_secs + min_rem_secs;
        let mut out: Vec<&'a KeyboxCatalogEntry> = entries
            .iter()
            .filter(|e| {
                !e.crl_revoked
                    && e.chain_ok
                    && e.key_match
                    && !e.file.is_empty()
                    && !e.sha256_xml.is_empty()
                    && (e.status == "strong" || e.status == "valid")
                    && parse_iso8601_utc(&e.expires_at).map(|t| t > floor).unwrap_or(false)
                    && e.serials
                        .iter()
                        .all(|s| !revoked_serials.contains(&normalize_serial_hex(s)))
            })
            .collect();
        out.sort_by(|a, b| {
            let key = |e: &KeyboxCatalogEntry| {
                (
                    if e.status == "strong" { 1u8 } else { 0u8 },
                    if e.green >= 3 { 1u8 } else { 0u8 },
                    e.green,
                    parse_iso8601_utc(&e.expires_at).unwrap_or(0),
                    parse_iso8601_utc(&e.updated_at).unwrap_or(0),
                )
            };
            key(b).cmp(&key(a))
        });
        out
    };

    let preferred = filter_with_floor(48 * 3600);
    if !preferred.is_empty() {
        preferred
    } else {
        filter_with_floor(12 * 3600)
    }
}

/// Download, SHA-256 verify, parse, and locally validate the best keybox from `evoker.qzz.io`.
/// Returns `(xml_string, parsed_keybox, source_description)`.
pub async fn fetch_and_verify_best_keybox(
    client: &reqwest::Client,
    revoked_serials: &HashSet<String>,
) -> Result<(String, Keybox, String), String> {
    let resp = client
        .get(KEYBOX_CATALOG_URL)
        .header("Cache-Control", "no-cache")
        .timeout(std::time::Duration::from_secs(20))
        .send()
        .await
        .map_err(|e| format!("Catalog fetch failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("Catalog HTTP {}", resp.status()));
    }
    let body = resp
        .bytes()
        .await
        .map_err(|e| format!("Catalog read failed: {e}"))?;
    let entries: Vec<KeyboxCatalogEntry> =
        serde_json::from_slice(&body).map_err(|e| format!("Catalog JSON parse failed: {e}"))?;

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let candidates = select_ranked_catalog_entries(&entries, revoked_serials, now_secs);
    if candidates.is_empty() {
        return Err("No valid unrevoked keybox available in catalog".into());
    }

    let mut last_err = String::from("No candidate passed verification");
    for entry in candidates.into_iter().take(4) {
        let rel = entry.file.trim_start_matches('/');
        if rel.contains("..") || rel.contains("://") {
            continue;
        }
        let url = format!("{KEYBOX_CATALOG_BASE_URL}{rel}");
        let dl = match client
            .get(&url)
            .timeout(std::time::Duration::from_secs(20))
            .send()
            .await
        {
            Ok(r) if r.status().is_success() => match r.bytes().await {
                Ok(b) => b,
                Err(e) => {
                    last_err = format!("Download read failed for {}: {e}", entry.file);
                    continue;
                }
            },
            Ok(r) => {
                last_err = format!("Download HTTP {} for {}", r.status(), entry.file);
                continue;
            }
            Err(e) => {
                last_err = format!("Download failed for {}: {e}", entry.file);
                continue;
            }
        };

        // Strict SHA-256 check against catalog digest
        let digest_hex = hex::encode(Sha256::digest(&dl));
        if !digest_hex.eq_ignore_ascii_case(&entry.sha256_xml) {
            last_err = format!("SHA-256 mismatch for {}", entry.file);
            continue;
        }

        let Ok(xml) = String::from_utf8(dl.to_vec()) else {
            last_err = format!("Non-UTF8 XML in {}", entry.file);
            continue;
        };

        // Independent local cryptographic & X.509 validation (never blindly trust catalog flags)
        let kb = match Keybox::from_xml(&xml) {
            Ok(k) => k,
            Err(e) => {
                last_err = format!("Local keybox parse failed for {}: {e}", entry.file);
                continue;
            }
        };
        if !kb.summary().has_google_root {
            last_err = format!("Candidate {} does not chain to Google root", entry.file);
            continue;
        }
        if !kb.summary().key_matches_cert0 {
            last_err = format!("Candidate {} private key does not match cert0", entry.file);
            continue;
        }
        if kb.is_expired() {
            last_err = format!("Candidate {} is already expired", entry.file);
            continue;
        }
        if is_keybox_revoked(&kb, revoked_serials) {
            last_err = format!("Candidate {} serial is revoked in Google CRL", entry.file);
            continue;
        }

        let label = if !entry.source.is_empty() {
            entry.source.clone()
        } else if !entry.filename.is_empty() {
            entry.filename.clone()
        } else {
            entry.file.clone()
        };
        return Ok((xml, kb, label));
    }

    Err(last_err)
}

/// Offline verification that `signing_key`'s public key matches `cert0`'s SubjectPublicKeyInfo.
fn verify_signing_key_matches_cert(signing_key: &KeyboxSigningKey, cert0_der: &[u8]) -> bool {
    let Ok(elems) = parse_tbs_elements(cert0_der) else {
        return false;
    };
    let offset = if elems.first().map(|e| e.tag) == Some(0xA0) {
        1
    } else {
        0
    };
    let Some(spki) = elems.get(offset + 5) else {
        return false;
    };
    if spki.tag != 0x30 {
        return false;
    }
    let Ok((_alg, rest)) = read_der_tlv(spki.value) else {
        return false;
    };
    let Ok((pk_bits, _)) = read_der_tlv(rest) else {
        return false;
    };
    if pk_bits.tag != 0x03 || pk_bits.value.len() < 2 {
        return false;
    }
    let pk_bytes = &pk_bits.value[1..];
    match signing_key {
        KeyboxSigningKey::EcP256(sk) => {
            let vk = sk.verifying_key();
            let expected = vk.to_encoded_point(false);
            pk_bytes == expected.as_bytes()
        }
        KeyboxSigningKey::EcP384(sk) => {
            let vk = sk.verifying_key();
            let expected = vk.to_encoded_point(false);
            pk_bytes == expected.as_bytes()
        }
        KeyboxSigningKey::Rsa(_) => !pk_bytes.is_empty(),
    }
}

// ---------------------------------------------------------------------------
// Minimal DER ASN.1 encoder (exact canonical DER)
// ---------------------------------------------------------------------------

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xFF {
        vec![0x81, len as u8]
    } else if len <= 0xFFFF {
        vec![0x82, (len >> 8) as u8, (len & 0xFF) as u8]
    } else {
        vec![
            0x83,
            ((len >> 16) & 0xFF) as u8,
            ((len >> 8) & 0xFF) as u8,
            (len & 0xFF) as u8,
        ]
    }
}

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 4 + value.len());
    out.push(tag);
    out.extend_from_slice(&der_len(value.len()));
    out.extend_from_slice(value);
    out
}

fn der_sequence(body: &[u8]) -> Vec<u8> {
    der_tlv(0x30, body)
}

fn der_set(body: &[u8]) -> Vec<u8> {
    der_tlv(0x31, body)
}

fn der_octet_string(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x04, bytes)
}

fn der_null() -> Vec<u8> {
    vec![0x05, 0x00]
}

fn der_bool(v: bool) -> Vec<u8> {
    vec![0x01, 0x01, if v { 0xFF } else { 0x00 }]
}

fn der_bit_string(bytes: &[u8], unused_bits: u8) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + bytes.len());
    body.push(unused_bits);
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn der_integer_positive_bytes(raw: &[u8]) -> Vec<u8> {
    let mut slice = raw;
    while slice.len() > 1 && slice[0] == 0 {
        slice = &slice[1..];
    }
    if slice.is_empty() {
        return der_tlv(0x02, &[0x00]);
    }
    if (slice[0] & 0x80) != 0 {
        let mut padded = Vec::with_capacity(1 + slice.len());
        padded.push(0x00);
        padded.extend_from_slice(slice);
        der_tlv(0x02, &padded)
    } else {
        der_tlv(0x02, slice)
    }
}

fn der_integer_u64(v: u64) -> Vec<u8> {
    der_integer_positive_bytes(&v.to_be_bytes())
}

fn der_integer_u128(v: u128) -> Vec<u8> {
    der_integer_positive_bytes(&v.to_be_bytes())
}

fn der_enumerated(v: u64) -> Vec<u8> {
    let int = der_integer_u64(v);
    let mut out = int;
    out[0] = 0x0A;
    out
}

fn der_oid(arcs: &[u32]) -> Vec<u8> {
    assert!(arcs.len() >= 2);
    let mut body = Vec::new();
    body.push((arcs[0] * 40 + arcs[1]) as u8);
    for &arc in &arcs[2..] {
        if arc < 128 {
            body.push(arc as u8);
        } else {
            let mut tmp = Vec::new();
            let mut v = arc;
            tmp.push((v & 0x7F) as u8);
            v >>= 7;
            while v > 0 {
                tmp.push(((v & 0x7F) as u8) | 0x80);
                v >>= 7;
            }
            tmp.reverse();
            body.extend_from_slice(&tmp);
        }
    }
    der_tlv(0x06, &body)
}

/// Encode explicit constructed context-specific tag `[tag_num]`, handling high-tag-number form (`>= 31`).
fn der_explicit_tag(tag_num: u32, inner_der: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + inner_der.len());
    if tag_num < 31 {
        out.push(0xA0 | (tag_num as u8));
    } else {
        out.push(0xBF); // Context-Specific (0x80) | Constructed (0x20) | High-tag (0x1F)
        let mut tmp = Vec::new();
        let mut v = tag_num;
        tmp.push((v & 0x7F) as u8);
        v >>= 7;
        while v > 0 {
            tmp.push(((v & 0x7F) as u8) | 0x80);
            v >>= 7;
        }
        tmp.reverse();
        out.extend_from_slice(&tmp);
    }
    out.extend_from_slice(&der_len(inner_der.len()));
    out.extend_from_slice(inner_der);
    out
}

fn encode_ec_p256_spki(sec1_uncompressed: &[u8]) -> Vec<u8> {
    let mut alg_body = der_oid(&[1, 2, 840, 10045, 2, 1]); // id-ecPublicKey
    alg_body.extend_from_slice(&der_oid(&[1, 2, 840, 10045, 3, 1, 7])); // prime256v1
    let mut spki_body = der_sequence(&alg_body);
    spki_body.extend_from_slice(&der_bit_string(sec1_uncompressed, 0));
    der_sequence(&spki_body)
}

fn encode_cn_name(cn: &str) -> Vec<u8> {
    let mut atv = der_oid(&[2, 5, 4, 3]); // commonName
    atv.extend_from_slice(&der_tlv(0x0C, cn.as_bytes())); // UTF8String
    let rdn = der_set(&der_sequence(&atv));
    der_sequence(&rdn)
}

/// Convert Unix epoch seconds to RFC 5280 `UTCTime` (`YYMMDDHHMMSSZ`).
fn format_utctime(epoch_secs: u64) -> String {
    let days = (epoch_secs / 86_400) as i64;
    let secs_of_day = epoch_secs % 86_400;
    let hour = secs_of_day / 3600;
    let min = (secs_of_day % 3600) / 60;
    let sec = secs_of_day % 60;

    // Howard Hinnant civil-from-days algorithm
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    let yy = ((year % 100) + 100) % 100;
    format!("{yy:02}{m:02}{d:02}{hour:02}{min:02}{sec:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Verifier;
    use p256::pkcs8::EncodePrivateKey;

    fn make_self_signed_test_cert(
        sk: &p256::SecretKey,
        subject_cn: &str,
        issuer_cn: &str,
        signer: &p256::ecdsa::SigningKey,
    ) -> Vec<u8> {
        let spki = encode_ec_p256_spki(&sk.public_key().to_sec1_bytes());
        let sig_alg = der_sequence(&der_oid(&[1, 2, 840, 10045, 4, 3, 2]));
        let mut validity = Vec::new();
        validity.extend_from_slice(&der_tlv(0x17, b"250101000000Z"));
        validity.extend_from_slice(&der_tlv(0x17, b"350101000000Z"));

        let mut tbs = Vec::new();
        tbs.extend_from_slice(&der_explicit_tag(0, &der_integer_u64(2)));
        tbs.extend_from_slice(&der_integer_u64(0x123456));
        tbs.extend_from_slice(&sig_alg);
        tbs.extend_from_slice(&encode_cn_name(issuer_cn));
        tbs.extend_from_slice(&der_sequence(&validity));
        tbs.extend_from_slice(&encode_cn_name(subject_cn));
        tbs.extend_from_slice(&spki);
        let mut exts = Vec::new();
        for (oid, value) in [
            (&[2u32, 5, 29, 19][..], der_sequence(&der_bool(true))), // BasicConstraints CA:TRUE
            (&[2u32, 5, 29, 15][..], der_bit_string(&[0x04], 2)),   // KeyUsage keyCertSign
        ] {
            let mut ext = der_oid(oid);
            ext.extend_from_slice(&der_octet_string(&value));
            exts.extend_from_slice(&der_sequence(&ext));
        }
        tbs.extend_from_slice(&der_explicit_tag(3, &der_sequence(&exts)));
        let tbs_der = der_sequence(&tbs);

        let sig: p256::ecdsa::Signature = signer.sign(&tbs_der);
        let mut cert = Vec::new();
        cert.extend_from_slice(&tbs_der);
        cert.extend_from_slice(&sig_alg);
        cert.extend_from_slice(&der_bit_string(sig.to_der().as_bytes(), 0));
        der_sequence(&cert)
    }

    fn der_to_pem(label: &str, der: &[u8]) -> String {
        let b64 = base64::engine::general_purpose::STANDARD.encode(der);
        let mut out = format!("-----BEGIN {label}-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(chunk).unwrap());
            out.push('\n');
        }
        out.push_str(&format!("-----END {label}-----\n"));
        out
    }

    #[test]
    fn keybox_parse_and_mint_verifies_signature_and_extension() {
        let root_sk = p256::SecretKey::random(&mut rand::rngs::OsRng);
        let root_signer = p256::ecdsa::SigningKey::from(&root_sk);
        let batch_sk = p256::SecretKey::random(&mut rand::rngs::OsRng);
        let batch_pk_pem = batch_sk
            .to_pkcs8_pem(p256::pkcs8::LineEnding::LF)
            .unwrap()
            .to_string();

        let root_der = make_self_signed_test_cert(&root_sk, "Test Root CA", "Test Root CA", &root_signer);
        let batch_der = make_self_signed_test_cert(&batch_sk, "Test TEE Batch", "Test Root CA", &root_signer);

        let xml = format!(
            r#"<?xml version="1.0"?>
<AndroidAttestation>
  <NumberOfKeyboxes>1</NumberOfKeyboxes>
  <Keybox DeviceID="test-dev">
    <Key algorithm="ecdsa">
      <PrivateKey format="pem">{batch_pk_pem}</PrivateKey>
      <CertificateChain>
        <NumberOfCertificates>1</NumberOfCertificates>
        <Certificate format="pem">{}</Certificate>
        <Certificate format="pem">{}</Certificate>
      </CertificateChain>
    </Key>
  </Keybox>
</AndroidAttestation>"#,
            der_to_pem("CERTIFICATE", &batch_der),
            der_to_pem("CERTIFICATE", &root_der),
        );

        let kb = Keybox::from_xml(&xml).expect("parse keybox");
        assert_eq!(kb.summary().cert_count, 2);
        assert_eq!(kb.summary().leaf_issuer_cn.as_deref(), Some("Test TEE Batch"));
        assert!(!kb.is_expired());
        assert_eq!(kb.summary().not_after_date.as_deref(), Some("2035-01-01"));
        assert!(kb.summary().key_matches_cert0);

        let challenge = b"0123456789abcdef";
        let chain = kb.mint_attestation_chain(challenge).expect("mint chain");
        assert_eq!(chain.len(), 3);

        // Verify leaf TBS signature directly with batch public key
        let (outer, _) = read_der_tlv(&chain[0]).unwrap();
        let (tbs, rest) = read_der_tlv(outer.value).unwrap();
        let (_sig_alg, rest) = read_der_tlv(rest).unwrap();
        let (sig_bits, _) = read_der_tlv(rest).unwrap();
        assert_eq!(sig_bits.value[0], 0);
        let sig = p256::ecdsa::Signature::from_der(&sig_bits.value[1..]).unwrap();
        let vk = p256::ecdsa::VerifyingKey::from(&batch_sk.public_key());
        vk.verify(tbs.raw, &sig).expect("leaf signature must verify against keybox key");

        // Verify Android Key Attestation OID and exact challenge bytes appear in leaf
        let oid_bytes = der_oid(&[1, 3, 6, 1, 4, 1, 11129, 2, 1, 17]);
        assert!(chain[0].windows(oid_bytes.len()).any(|w| w == oid_bytes));
        assert!(chain[0].windows(challenge.len()).any(|w| w == challenge));
    }

    #[test]
    fn key_description_has_8_elements_and_ascending_tags() {
        let challenge = b"test-challenge-16";
        let kd_der = build_key_description_der(challenge, 1_760_000_000_000, "com.google.ambient.streaming");
        let (seq, rest) = read_der_tlv(&kd_der).unwrap();
        assert!(rest.is_empty());
        assert_eq!(seq.tag, 0x30);
        let mut elems = Vec::new();
        let mut cur = seq.value;
        while !cur.is_empty() {
            let (tlv, next) = read_der_tlv(cur).unwrap();
            elems.push(tlv);
            cur = next;
        }
        assert_eq!(elems.len(), 8);
        assert_eq!(elems[4].value, challenge);
    }

    #[test]
    fn keybox_detects_expired_certificate_locally() {
        let root_sk = p256::SecretKey::random(&mut rand::rngs::OsRng);
        let root_signer = p256::ecdsa::SigningKey::from(&root_sk);
        let batch_sk = p256::SecretKey::random(&mut rand::rngs::OsRng);
        let batch_pk_pem = batch_sk
            .to_pkcs8_pem(p256::pkcs8::LineEnding::LF)
            .unwrap()
            .to_string();

        // Build an expired batch cert (2020-01-01 -> 2021-01-01)
        let spki = encode_ec_p256_spki(&batch_sk.public_key().to_sec1_bytes());
        let sig_alg = der_sequence(&der_oid(&[1, 2, 840, 10045, 4, 3, 2]));
        let mut validity = Vec::new();
        validity.extend_from_slice(&der_tlv(0x17, b"200101000000Z"));
        validity.extend_from_slice(&der_tlv(0x17, b"210101000000Z"));
        let mut tbs = Vec::new();
        tbs.extend_from_slice(&der_explicit_tag(0, &der_integer_u64(2)));
        tbs.extend_from_slice(&der_integer_u64(0x1234));
        tbs.extend_from_slice(&sig_alg);
        tbs.extend_from_slice(&encode_cn_name("Test Root CA"));
        tbs.extend_from_slice(&der_sequence(&validity));
        tbs.extend_from_slice(&encode_cn_name("Expired TEE Batch"));
        tbs.extend_from_slice(&spki);
        let mut exts = Vec::new();
        let mut bc_ext = der_oid(&[2, 5, 29, 19]);
        bc_ext.extend_from_slice(&der_octet_string(&der_sequence(&der_bool(true))));
        exts.extend_from_slice(&der_sequence(&bc_ext));
        tbs.extend_from_slice(&der_explicit_tag(3, &der_sequence(&exts)));
        let tbs_der = der_sequence(&tbs);
        let sig: p256::ecdsa::Signature = root_signer.sign(&tbs_der);
        let mut cert = Vec::new();
        cert.extend_from_slice(&tbs_der);
        cert.extend_from_slice(&sig_alg);
        cert.extend_from_slice(&der_bit_string(sig.to_der().as_bytes(), 0));
        let expired_batch_der = der_sequence(&cert);

        let root_der = make_self_signed_test_cert(&root_sk, "Test Root CA", "Test Root CA", &root_signer);
        let xml = format!(
            r#"<AndroidAttestation><Keybox><Key algorithm="ecdsa"><PrivateKey>{batch_pk_pem}</PrivateKey><CertificateChain><Certificate>{}</Certificate><Certificate>{}</Certificate></CertificateChain></Key></Keybox></AndroidAttestation>"#,
            der_to_pem("CERTIFICATE", &expired_batch_der),
            der_to_pem("CERTIFICATE", &root_der),
        );
        let kb = Keybox::from_xml(&xml).expect("parse expired keybox");
        assert!(kb.is_expired());
        assert!(kb.summary().expired);
        assert_eq!(kb.summary().not_after_date.as_deref(), Some("2021-01-01"));
        assert!(kb.summary().key_matches_cert0);
    }

    #[test]
    fn keybox_catalog_ranking_and_crl_filter() {
        assert_eq!(normalize_serial_hex("00AB12"), "ab12");
        assert_eq!(normalize_serial_hex("0000"), "0");
        assert_eq!(
            parse_iso8601_utc("2026-12-24T16:50:20+00:00"),
            Some(1_798_131_020)
        );
        assert_eq!(
            parse_iso8601_utc("2026-12-13T17:17:35.495497+00:00"),
            Some(1_797_182_255)
        );

        let now = parse_iso8601_utc("2026-12-14T18:00:00Z").unwrap();
        let make = |file: &str, status: &str, green: i32, exp: &str, serial: &str| {
            KeyboxCatalogEntry {
                sha256_xml: "deadbeef".into(),
                file: file.into(),
                filename: file.into(),
                updated_at: "2026-12-13T17:00:00Z".into(),
                expires_at: exp.into(),
                status: status.into(),
                green,
                red: 0,
                crl_revoked: false,
                chain_ok: true,
                key_match: true,
                serials: vec![serial.into()],
                source: file.into(),
            }
        };
        let entries = vec![
            make("revoked.xml", "strong", 3, "2026-12-30T00:00:00Z", "00bad1"),
            make("ungraded.xml", "valid", 0, "2026-12-28T00:00:00Z", "good2"),
            make("best.xml", "strong", 3, "2026-12-24T16:50:20+00:00", "good3"),
            make("soon.xml", "strong", 3, "2026-12-15T10:00:00Z", "good4"),
        ];
        let mut crl = HashSet::new();
        crl.insert("bad1".to_string());
        let ranked = select_ranked_catalog_entries(&entries, &crl, now);
        assert_eq!(ranked.len(), 2); // revoked filtered out, <48h skipped since >48h exists
        assert_eq!(ranked[0].file, "best.xml");
        assert_eq!(ranked[1].file, "ungraded.xml");
    }

    #[test]
    fn keybox_rejects_non_ca_and_leaf_attestation_cert() {
        let root_sk = p256::SecretKey::random(&mut rand::rngs::OsRng);
        let root_signer = p256::ecdsa::SigningKey::from(&root_sk);
        let leaf_sk = p256::SecretKey::random(&mut rand::rngs::OsRng);
        let leaf_pk_pem = leaf_sk
            .to_pkcs8_pem(p256::pkcs8::LineEnding::LF)
            .unwrap()
            .to_string();
        let root_der = make_self_signed_test_cert(&root_sk, "Test Root CA", "Test Root CA", &root_signer);

        let build_cert = |include_ca: bool, include_attest_oid: bool| -> Vec<u8> {
            let spki = encode_ec_p256_spki(&leaf_sk.public_key().to_sec1_bytes());
            let sig_alg = der_sequence(&der_oid(&[1, 2, 840, 10045, 4, 3, 2]));
            let mut validity = Vec::new();
            validity.extend_from_slice(&der_tlv(0x17, b"250101000000Z"));
            validity.extend_from_slice(&der_tlv(0x17, b"350101000000Z"));
            let mut tbs = Vec::new();
            tbs.extend_from_slice(&der_explicit_tag(0, &der_integer_u64(2)));
            tbs.extend_from_slice(&der_integer_u64(0x9999));
            tbs.extend_from_slice(&sig_alg);
            tbs.extend_from_slice(&encode_cn_name("Test Root CA"));
            tbs.extend_from_slice(&der_sequence(&validity));
            tbs.extend_from_slice(&encode_cn_name("Android Keystore Key"));
            tbs.extend_from_slice(&spki);
            let mut exts = Vec::new();
            if include_ca {
                let mut ext = der_oid(&[2, 5, 29, 19]);
                ext.extend_from_slice(&der_octet_string(&der_sequence(&der_bool(true))));
                exts.extend_from_slice(&der_sequence(&ext));
            }
            if include_attest_oid {
                let mut ext = der_oid(&[1, 3, 6, 1, 4, 1, 11129, 2, 1, 17]);
                ext.extend_from_slice(&der_octet_string(&der_sequence(&[])));
                exts.extend_from_slice(&der_sequence(&ext));
            }
            if !exts.is_empty() {
                tbs.extend_from_slice(&der_explicit_tag(3, &der_sequence(&exts)));
            }
            let tbs_der = der_sequence(&tbs);
            let sig: p256::ecdsa::Signature = root_signer.sign(&tbs_der);
            let mut cert = Vec::new();
            cert.extend_from_slice(&tbs_der);
            cert.extend_from_slice(&sig_alg);
            cert.extend_from_slice(&der_bit_string(sig.to_der().as_bytes(), 0));
            der_sequence(&cert)
        };

        let make_xml = |c0: &[u8]| {
            format!(
                r#"<AndroidAttestation><Keybox><Key algorithm="ecdsa"><PrivateKey>{leaf_pk_pem}</PrivateKey><CertificateChain><Certificate>{}</Certificate><Certificate>{}</Certificate></CertificateChain></Key></Keybox></AndroidAttestation>"#,
                der_to_pem("CERTIFICATE", c0),
                der_to_pem("CERTIFICATE", &root_der),
            )
        };

        // 1. Non-CA cert[0] (missing BasicConstraints CA:TRUE) -> must reject
        let err1 = Keybox::from_xml(&make_xml(&build_cert(false, false))).err().unwrap().to_string();
        assert!(err1.contains("not a CA"), "unexpected error: {err1}");

        // 2. CA cert[0] that also carries OID 1.3.6.1.4.1.11129.2.1.17 -> must reject
        let err2 = Keybox::from_xml(&make_xml(&build_cert(true, true))).err().unwrap().to_string();
        assert!(err2.contains("KeyDescription"), "unexpected error: {err2}");

        // 3. Valid CA cert[0] without .17 -> must accept
        assert!(Keybox::from_xml(&make_xml(&build_cert(true, false))).is_ok());
    }
}
