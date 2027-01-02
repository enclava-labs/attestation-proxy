/// HTTP route handlers for the attestation proxy.
///
/// All 6 GET endpoints with Python-identical response contracts.
/// POST /unlock implements the ownership handoff protocol.
use axum::body::Body;
use axum::extract::{ConnectInfo, Path, Query, RawQuery, State};
use axum::http::{header, HeaderMap, HeaderValue, Response as HttpResponse};
use axum::response::{IntoResponse, Response};
use axum::Json;

use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use rand::rngs::SysRng;
use rand::TryRng;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader as TokioBufReader};
use zeroize::Zeroizing;

use crate::attestation;
use crate::escrow::{self, EnvelopeCreate, EscrowValueUpdate, OwnerSeedMaterial};
use crate::kbs;
use crate::ownership::utc_now;
use crate::ownership::{
    BootstrapChallenge, BootstrapChallengePurpose, HandoffOutcome, OwnershipError,
    OwnershipObservation, RecoveryClaim, BOOTSTRAP_CHALLENGE_MAX_ACTIVE, SIGNAL_APP_DATA_SLOT,
    SIGNAL_TLS_DATA_SLOT,
};
use crate::quote_pacer::{QuoteKind, QUOTE_WAIT};
use crate::receipts::SignReceiptRequest;
use crate::AppState;

// ---------------------------------------------------------------------------
// Query param types
// ---------------------------------------------------------------------------

#[derive(serde::Deserialize)]
pub struct AttestationQuery {
    pub nonce: Option<String>,
    pub runtime_data: Option<String>,
    pub leaf_spki_sha256: Option<String>,
    pub domain: Option<String>,
}

// Quote turns are paced by `QuotePacer` at one start per 100 ms, so these
// windows are a ceiling near that rate.
const PROOF_PER_SOURCE_PER_MINUTE: usize = 120;
const PROOF_GLOBAL_PER_MINUTE: usize = 600;
const PROOF_CRL_MAX_BYTES: u64 = 120_000;
const PROOF_RATE_WINDOW: Duration = Duration::from_secs(60);
static PROOF_RATE: LazyLock<Mutex<ProofRate>> = LazyLock::new(|| Mutex::new(ProofRate::default()));

#[derive(Default)]
struct ProofRate {
    global: VecDeque<Instant>,
    sources: HashMap<IpAddr, VecDeque<Instant>>,
}

impl ProofRate {
    /// Admits the request, or returns how long until the window that refused
    /// it has room again.
    fn allow(&mut self, source: IpAddr, now: Instant) -> Result<(), Duration> {
        self.global
            .retain(|seen| now.saturating_duration_since(*seen) < PROOF_RATE_WINDOW);
        self.sources.retain(|_, seen| {
            seen.retain(|instant| now.saturating_duration_since(*instant) < PROOF_RATE_WINDOW);
            !seen.is_empty()
        });
        // Entries are pushed in time order, so the front one expires first.
        let full_for = |seen: &VecDeque<Instant>, limit: usize| {
            (seen.len() >= limit)
                .then(|| PROOF_RATE_WINDOW.saturating_sub(now.saturating_duration_since(seen[0])))
        };
        let global_wait = full_for(&self.global, PROOF_GLOBAL_PER_MINUTE);
        let source_wait = self
            .sources
            .get(&source)
            .and_then(|seen| full_for(seen, PROOF_PER_SOURCE_PER_MINUTE));
        if let Some(wait) = global_wait.max(source_wait) {
            return Err(wait);
        }
        self.global.push_back(now);
        if proof_source_identifies_client(source) {
            self.sources.entry(source).or_default().push_back(now);
        }
        Ok(())
    }
}

/// Whether `source` can stand for one client. Public TLS reaches the pod
/// through a passthrough edge proxy that does not forward the client address,
/// so Caddy reports the proxy's cluster-internal address for every client. An
/// address that is not publicly routable is such an intermediary: it counts
/// only against the global window, never as one source.
fn proof_source_identifies_client(source: IpAddr) -> bool {
    match source.to_canonical() {
        IpAddr::V4(ip) => {
            let shared_address_space = ip.octets()[0] == 100 && ip.octets()[1] & 0xc0 == 64;
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_unspecified()
                || shared_address_space)
        }
        IpAddr::V6(ip) => {
            !(ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_unique_local()
                || ip.is_unicast_link_local())
        }
    }
}

#[derive(serde::Deserialize)]
pub struct UnlockRequest {
    pub password: Zeroizing<String>,
}

#[derive(serde::Deserialize)]
pub struct ChangePasswordRequest {
    pub old_password: Zeroizing<String>,
    pub new_password: Zeroizing<String>,
}

#[derive(serde::Deserialize)]
pub struct RecoverRequest {
    pub mnemonic: Zeroizing<String>,
    pub new_password: Zeroizing<String>,
    /// Bootstrap-key proof, required only when no owner-seed envelope
    /// exists: the same challenge + signature `bootstrap/claim` verifies.
    /// Optional so an existing-envelope recovery keeps its request shape.
    #[serde(default)]
    pub challenge: Option<String>,
    #[serde(default)]
    pub bootstrap_pubkey: Option<String>,
    #[serde(default)]
    pub signature: Option<String>,
}

#[derive(serde::Deserialize)]
pub struct BootstrapClaimRequest {
    pub challenge: String,
    pub bootstrap_pubkey: String,
    pub signature: String,
    pub password: Zeroizing<String>,
}

/// Optional body of the bootstrap challenge endpoint. Absent or `"claim"`
/// keeps the legacy claim-challenge request shape; `"export-mnemonic"` mints a
/// challenge for the recovery-mnemonic re-export.
#[derive(serde::Deserialize)]
pub struct BootstrapChallengeRequest {
    pub purpose: Option<String>,
}

/// Recovery-mnemonic re-export over the ownership channel: the claim-time
/// proof shape (challenge signed by the pinned bootstrap key) plus the unlock
/// password that unwraps the owner-seed envelope. Both factors were presented
/// at claim time; requiring both again keeps the re-export at the claim's
/// authority level instead of minting a password-only oracle for the root
/// recovery secret.
#[derive(serde::Deserialize)]
pub struct BootstrapMnemonicExportRequest {
    pub challenge: String,
    pub bootstrap_pubkey: String,
    pub signature: String,
    pub password: Zeroizing<String>,
}

fn receipt_error_response(err: crate::receipts::ReceiptError) -> Response {
    let status = match err {
        crate::receipts::ReceiptError::UnsupportedType
        | crate::receipts::ReceiptError::InvalidAppId
        | crate::receipts::ReceiptError::InvalidResourcePath
        | crate::receipts::ReceiptError::NewValueHashRequired
        | crate::receipts::ReceiptError::NewValueHashInvalid
        | crate::receipts::ReceiptError::InvalidTimestamp
        | crate::receipts::ReceiptError::InvalidUnlockTransitionFields => 400,
    };
    json_response(status, &json!({"error": err.to_string()}))
}

fn take_secret_bytes(secret: &mut Zeroizing<String>) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(std::mem::take(&mut **secret).into_bytes())
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn decode_base64_bytes(value: &str) -> Option<Vec<u8>> {
    let trimmed = value.trim();
    let padded = {
        let pad = (4 - trimmed.len() % 4) % 4;
        let mut out = trimmed.to_string();
        for _ in 0..pad {
            out.push('=');
        }
        out
    };
    URL_SAFE_NO_PAD
        .decode(trimmed.as_bytes())
        .or_else(|_| URL_SAFE.decode(padded.as_bytes()))
        .or_else(|_| STANDARD.decode(trimmed.as_bytes()))
        .ok()
}

fn decode_fixed32_base64(value: &str, field: &'static str) -> Result<[u8; 32], String> {
    let bytes = decode_base64_bytes(value).ok_or_else(|| format!("{field}_base64_invalid"))?;
    bytes
        .try_into()
        .map_err(|bytes: Vec<u8>| format!("{field}_length_invalid:{}", bytes.len()))
}

fn decode_hex32(value: &str, field: &'static str) -> Result<[u8; 32], String> {
    let trimmed = value.trim();
    if trimmed.len() != 64 {
        return Err(format!("{field}_length_invalid:{}", trimmed.len()));
    }
    let mut out = [0u8; 32];
    for (idx, chunk) in trimmed.as_bytes().chunks_exact(2).enumerate() {
        let pair = std::str::from_utf8(chunk).map_err(|_| format!("{field}_hex_invalid"))?;
        out[idx] = u8::from_str_radix(pair, 16).map_err(|_| format!("{field}_hex_invalid"))?;
    }
    Ok(out)
}

fn decode_sha256_field(value: &str, field: &'static str) -> Result<[u8; 32], String> {
    let trimmed = value.trim();
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        decode_hex32(trimmed, field)
    } else {
        decode_fixed32_base64(trimmed, field)
    }
}

fn validate_attestation_domain(value: &str) -> Result<String, String> {
    let domain = value.trim().to_ascii_lowercase();
    let valid = !domain.is_empty()
        && domain.len() <= 253
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && domain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'));
    if valid {
        Ok(domain)
    } else {
        Err("domain_invalid".to_string())
    }
}

pub(crate) fn tee_tls_transcript_hash(
    domain: &str,
    nonce: &[u8; 32],
    leaf_spki_sha256: &[u8; 32],
) -> [u8; 32] {
    crate::receipts::ce_v1_hash(&[
        ("purpose", b"enclava-tee-tls-v1"),
        ("domain", domain.as_bytes()),
        ("nonce", nonce),
        ("leaf_spki_sha256", leaf_spki_sha256),
    ])
}

fn build_report_data(
    domain: &str,
    nonce: &[u8; 32],
    leaf_spki_sha256: &[u8; 32],
    receipt_pubkey_sha256: &[u8; 32],
) -> [u8; 64] {
    let transcript_hash = tee_tls_transcript_hash(domain, nonce, leaf_spki_sha256);
    let binding_hash = crate::receipts::ce_v1_hash(&[
        ("purpose", b"enclava-tee-report-data-v1"),
        ("transcript_hash", &transcript_hash),
        ("receipt_pubkey_sha256", receipt_pubkey_sha256),
    ]);
    let binding_hex = hex_lower(&binding_hash);
    let mut report_data = [0u8; 64];
    report_data.copy_from_slice(binding_hex.as_bytes());
    report_data
}

fn rate_limited_response() -> Response {
    json_response(429, &json!({"error": "rate_limited", "retry_after": 60}))
}

fn begin_rate_limited_secret_operation(state: &AppState) -> Option<Response> {
    match state.ownership.begin_secret_operation_attempt() {
        Ok(()) => None,
        Err(OwnershipError::RateLimited) => Some(rate_limited_response()),
        Err(err) => Some(json_response(
            500,
            &json!({"error": "operation_failed", "detail": err.to_string()}),
        )),
    }
}

fn owner_seed_handoff_slots(state: &AppState) -> Vec<&'static str> {
    let slots: Vec<&'static str> = state
        .config
        .owner_seed_handoff_slots
        .iter()
        .filter_map(|slot| match slot.as_str() {
            SIGNAL_APP_DATA_SLOT => Some(SIGNAL_APP_DATA_SLOT),
            SIGNAL_TLS_DATA_SLOT => Some(SIGNAL_TLS_DATA_SLOT),
            _ => None,
        })
        .collect();
    if slots.is_empty() {
        vec![SIGNAL_APP_DATA_SLOT, SIGNAL_TLS_DATA_SLOT]
    } else {
        slots
    }
}

fn prune_bootstrap_challenges(
    challenges: &mut std::collections::VecDeque<BootstrapChallenge>,
    now: Instant,
) {
    while matches!(challenges.front(), Some(challenge) if now >= challenge.expires_at) {
        challenges.pop_front();
    }
}

fn record_bootstrap_challenge(
    state: &AppState,
    challenge_b64: String,
    expires_at: Instant,
    purpose: BootstrapChallengePurpose,
) {
    let mut challenges = state
        .bootstrap_challenges
        .lock()
        .expect("bootstrap challenge lock poisoned");
    prune_bootstrap_challenges(&mut challenges, Instant::now());
    if challenges.len() >= BOOTSTRAP_CHALLENGE_MAX_ACTIVE {
        challenges.pop_front();
    }
    challenges.push_back(BootstrapChallenge {
        challenge_b64,
        expires_at,
        purpose,
    });
}

fn consume_bootstrap_challenge(
    state: &AppState,
    challenge_b64: &str,
    purpose: BootstrapChallengePurpose,
) -> bool {
    let mut challenges = state
        .bootstrap_challenges
        .lock()
        .expect("bootstrap challenge lock poisoned");
    let now = Instant::now();
    prune_bootstrap_challenges(&mut challenges, now);
    let Some(index) = challenges.iter().position(|challenge| {
        challenge.challenge_b64 == challenge_b64 && challenge.purpose == purpose
    }) else {
        return false;
    };
    challenges.remove(index);
    true
}

// ---------------------------------------------------------------------------
// Response helpers
// ---------------------------------------------------------------------------

/// Build a JSON response with compact serialization, Cache-Control: no-store.
fn json_response(status: u16, body: &Value) -> Response {
    let bytes = serde_json::to_vec(body).unwrap_or_default();
    HttpResponse::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from(bytes))
        .unwrap()
        .into_response()
}

/// Build a raw bytes response with given content type, Cache-Control: no-store.
fn bytes_response(status: u16, body: Vec<u8>, content_type: &str) -> Response {
    HttpResponse::builder()
        .status(status)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from(body))
        .unwrap()
        .into_response()
}

pub(crate) fn proof_json_response(status: u16, error: &str) -> Response {
    let body = serde_json::to_vec(&json!({"error": error})).unwrap_or_default();
    HttpResponse::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")
        .body(Body::from(body))
        .unwrap()
        .into_response()
}

/// `429 rate_limited` with the whole seconds until the refusing window has
/// room again, rounded up so a client that waits exactly that long is admitted.
fn proof_rate_limited_response(wait: Duration) -> Response {
    let seconds = wait.as_secs() + u64::from(wait.subsec_nanos() > 0);
    let mut response = proof_json_response(429, "rate_limited");
    let headers = response.headers_mut();
    headers.insert(header::RETRY_AFTER, seconds.max(1).into());
    // Cross-origin verifier pages can read the delay only if it is exposed.
    headers.insert(
        header::ACCESS_CONTROL_EXPOSE_HEADERS,
        header::HeaderValue::from_static("Retry-After"),
    );
    response
}

fn proof_source(headers: &HeaderMap, peer: SocketAddr) -> IpAddr {
    if peer.ip().is_loopback() {
        if let Some(forwarded) = headers
            .get("x-forwarded-for")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(',').next())
            .and_then(|value| value.trim().parse().ok())
        {
            return forwarded;
        }
    }
    peer.ip()
}

fn proof_crl_max_bytes(raw: Option<&str>) -> u64 {
    raw.and_then(|value| value.parse().ok())
        .filter(|value| *value > 0)
        .unwrap_or(PROOF_CRL_MAX_BYTES)
        .min(PROOF_CRL_MAX_BYTES)
}

pub(crate) fn proof_origin(headers: &HeaderMap) -> Result<(String, String), &'static str> {
    let host = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .ok_or("target_origin_missing")?;
    let authority: axum::http::uri::Authority =
        host.parse().map_err(|_| "target_origin_invalid")?;
    let host =
        validate_attestation_domain(authority.host()).map_err(|_| "target_origin_invalid")?;
    let origin = match authority.port_u16() {
        None | Some(443) => format!("https://{host}"),
        Some(port) => format!("https://{host}:{port}"),
    };
    Ok((host, origin))
}

pub(crate) fn proof_nonce(raw_query: Option<&str>) -> Result<[u8; 32], ()> {
    let mut values = raw_query
        .unwrap_or_default()
        .split('&')
        .filter_map(|field| field.split_once('='))
        .filter(|(key, _)| *key == "nonce");
    let raw = values.next().ok_or(())?;
    if values.next().is_some() {
        return Err(());
    }
    let value = percent_encoding::percent_decode_str(raw.1)
        .decode_utf8()
        .map_err(|_| ())?;
    decode_fixed32_base64(&value, "nonce").map_err(|_| ())
}

pub async fn proof_preflight() -> Response {
    HttpResponse::builder()
        .status(204)
        .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")
        .header(header::ACCESS_CONTROL_ALLOW_METHODS, "GET, OPTIONS")
        .header(header::ACCESS_CONTROL_ALLOW_HEADERS, "Accept")
        .header(header::ACCESS_CONTROL_MAX_AGE, "600")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::empty())
        .unwrap()
        .into_response()
}

/// The AA evidence fetch for exactly `report_data`, the raw SNP report, the
/// report_data check, and the AMD endorsements, as the v1 route runs them.
pub(crate) async fn proof_quote(
    state: &AppState,
    report_data: &[u8; 64],
) -> Result<(Vec<u8>, Vec<u8>), &'static str> {
    let encoded = std::str::from_utf8(report_data).expect("report data is hex ASCII");
    let response = state
        .http_client
        .get(format!(
            "{}?runtime_data={encoded}",
            state.config.aa_evidence_url
        ))
        .header("Accept", "application/json")
        .timeout(Duration::from_secs(15))
        .send()
        .await
        .map_err(|_| "attestation_unavailable")?;
    if !response.status().is_success()
        || response
            .content_length()
            .is_some_and(|length| length > 65_536)
    {
        return Err("attestation_unavailable");
    }
    let evidence_bytes = crate::proof::response_bytes_limited(response, 65_536)
        .await
        .map_err(|_| "attestation_unavailable")?;
    let evidence: Value =
        serde_json::from_slice(&evidence_bytes).map_err(|_| "attestation_evidence_invalid")?;
    let product = std::env::var("AMD_KDS_PRODUCT").unwrap_or_else(|_| "Genoa".into());
    let report = crate::proof::raw_snp_report(&evidence, &product)
        .map_err(|_| "attestation_evidence_invalid")?;
    if report.get(0x50..0x90) != Some(report_data.as_slice()) {
        return Err("attestation_evidence_invalid");
    }
    let kds_base_url = std::env::var("AMD_KDS_BASE_URL")
        .unwrap_or_else(|_| "https://kdsintf.amd.com/vcek/v1".into());
    let crl_max_bytes = proof_crl_max_bytes(std::env::var("AMD_KDS_CRL_MAX_BYTES").ok().as_deref());
    let endorsements = crate::proof::amd_endorsements(
        &state.http_client,
        &report,
        &product,
        &kds_base_url,
        crl_max_bytes,
    )
    .await
    .map_err(|_| {
        eprintln!(
            "{{\"event\":\"amd_endorsements_unavailable\",\"product\":{}}}",
            serde_json::to_string(&product).unwrap_or_else(|_| "\"invalid\"".into())
        );
        "amd_endorsements_unavailable"
    })?;
    Ok((report, endorsements))
}

pub async fn proof_bundle(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    RawQuery(raw_query): RawQuery,
) -> Response {
    if crate::proof_v2::accepts_v2(&headers) {
        return crate::proof_v2::proof_bundle_v2(state, headers, raw_query).await;
    }
    let nonce = match proof_nonce(raw_query.as_deref()) {
        Ok(nonce) => nonce,
        Err(_) => return proof_json_response(400, "nonce_invalid"),
    };
    let (host, origin) = match proof_origin(&headers) {
        Ok(origin) => origin,
        Err(error) => return proof_json_response(400, error),
    };
    let source = proof_source(&headers, peer);
    let admitted = match PROOF_RATE.lock() {
        Ok(mut rate) => rate.allow(source, Instant::now()),
        Err(_) => Err(PROOF_RATE_WINDOW),
    };
    if let Err(wait) = admitted {
        return proof_rate_limited_response(wait);
    }
    // Taken before the proof material is read, so queued requests stay small.
    // No Retry-After on quote_busy: the turn frees when the in-flight quote
    // finishes, which is not known in advance, and this request has already
    // waited.
    let Some(quote_turn) = state.proof.pacer.turn(QuoteKind::ProofV1, QUOTE_WAIT).await else {
        return proof_json_response(429, "quote_busy");
    };

    let material_path = std::env::var("PROOF_MATERIAL_PATH")
        .unwrap_or_else(|_| "/etc/enclava-verification/verification-material.ce".into());
    let static_material = match tokio::fs::read(material_path).await {
        Ok(bytes) if crate::proof::validate_static_material(&bytes).is_ok() => bytes,
        _ => return proof_json_response(503, "proof_material_unavailable"),
    };
    if !matches!(
        crate::proof::workload_allows_host(&static_material, &host),
        Ok(true)
    ) {
        return proof_json_response(403, "target_origin_not_allowed");
    }

    let cert_path = std::env::var("PROOF_TLS_CERT_PATH")
        .unwrap_or_else(|_| "/run/enclava/public-tls/certificates/tls.crt".into());
    let cert_file = match tokio::fs::read(cert_path).await {
        Ok(bytes) => bytes,
        Err(_) => return proof_json_response(503, "tls_identity_unavailable"),
    };
    let tls_leaf_der = if cert_file.starts_with(b"-----BEGIN CERTIFICATE-----") {
        match crate::proof::pem_certificates(&cert_file) {
            Ok(mut certificates) => certificates.remove(0),
            Err(_) => return proof_json_response(503, "tls_identity_invalid"),
        }
    } else {
        cert_file
    };
    if !matches!(
        crate::proof::certificate_covers_host(&tls_leaf_der, &host),
        Ok(true)
    ) {
        return proof_json_response(503, "tls_identity_host_mismatch");
    }
    let leaf_spki_sha256 = {
        use x509_cert::der::{Decode, Encode};
        let certificate = match x509_cert::Certificate::from_der(&tls_leaf_der) {
            Ok(certificate) => certificate,
            Err(_) => return proof_json_response(503, "tls_identity_invalid"),
        };
        let spki = match certificate
            .tbs_certificate()
            .subject_public_key_info()
            .to_der()
        {
            Ok(spki) => spki,
            Err(_) => return proof_json_response(503, "tls_identity_invalid"),
        };
        Sha256::digest(spki).into()
    };

    let receipt_public_key = state.receipt_signer.verifying_key().to_bytes();
    let report_data = build_report_data(
        origin.strip_prefix("https://").expect("HTTPS origin"),
        &nonce,
        &leaf_spki_sha256,
        &state.receipt_signer.public_key_sha256(),
    );
    let result = tokio::time::timeout(Duration::from_secs(20), async {
        let (report, endorsements) = proof_quote(&state, &report_data).await?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "clock_invalid")?
            .as_secs();
        crate::proof::build_bundle(crate::proof::BundleInput {
            target_origin: &origin,
            nonce: &nonce,
            created_at_unix_seconds: now,
            snp_report: &report,
            tls_leaf_der: &tls_leaf_der,
            receipt_public_key: &receipt_public_key,
            amd_endorsements: &endorsements,
            static_material: &static_material,
        })
        .map_err(|_| "proof_bundle_invalid")
    })
    .await;
    drop(quote_turn);

    match result {
        Ok(Ok(bundle)) => HttpResponse::builder()
            .status(200)
            .header(header::CONTENT_TYPE, crate::proof::MEDIA_TYPE)
            .header(header::CACHE_CONTROL, "no-store")
            .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")
            .body(Body::from(bundle))
            .unwrap()
            .into_response(),
        Ok(Err(error)) => proof_json_response(502, error),
        Err(_) => proof_json_response(504, "proof_generation_timeout"),
    }
}

/// Convert empty string to null for JSON output (matches Python's `or None`).
fn or_null(s: &str) -> Value {
    if s.is_empty() {
        Value::Null
    } else {
        Value::String(s.to_string())
    }
}

/// Build policy metadata JSON (matches Python build_policy_metadata).
fn build_policy_metadata(config: &crate::config::Config) -> Value {
    json!({
        "url": or_null(&config.attestation_policy_url),
        "sha256": or_null(&config.attestation_policy_sha256),
        "signature_url": or_null(&config.attestation_policy_signature_url),
    })
}

/// Build endorsement metadata JSON (matches Python build_endorsement_metadata).
fn build_endorsement_metadata(config: &crate::config::Config) -> Value {
    json!({
        "cert_chain": {
            "url": or_null(&config.attestation_cert_chain_url),
            "fetch_by_client": true,
        },
        "tcb_info": {
            "url": or_null(&config.attestation_tcb_info_url),
            "fetch_by_client": true,
        },
    })
}

/// Build server verification object (matches Python build_server_verification).
fn build_server_verification(
    identity: &Value,
    claims: &Value,
    nonce: &Option<String>,
    policy_sha256: &str,
) -> Value {
    let attested_digest = claims
        .get("workload")
        .and_then(|w| w.get("image_digest_attested"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());

    let configured_digest = identity
        .get("configured")
        .and_then(|c| c.get("image_digest"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());

    let nonce_supplied = nonce.is_some();
    let attested_digest_present = attested_digest.is_some();
    let configured_digest_present = configured_digest.is_some();

    let attested_matches_configured = match (attested_digest, configured_digest) {
        (Some(a), Some(c)) => Value::Bool(a == c),
        _ => Value::Null,
    };

    let mut reasons: Vec<String> = Vec::new();
    if !nonce_supplied {
        reasons.push("nonce_supplied".to_string());
    }
    if attested_matches_configured == Value::Bool(false) {
        reasons.push("attested_matches_configured".to_string());
    }

    let mut warnings: Vec<String> = Vec::new();
    if !attested_digest_present {
        warnings.push("attested_digest_missing".to_string());
    }

    let verdict = if !reasons.is_empty() {
        "fail"
    } else if !attested_digest_present {
        "inconclusive"
    } else if attested_digest_present
        && (attested_matches_configured == Value::Bool(true)
            || attested_matches_configured == Value::Null)
    {
        "pass"
    } else {
        "inconclusive"
    };

    json!({
        "verdict": verdict,
        "policy_sha256": or_null(policy_sha256),
        "checks": {
            "nonce_supplied": nonce_supplied,
            "attested_digest_present": attested_digest_present,
            "configured_digest_present": configured_digest_present,
            "attested_matches_configured": attested_matches_configured,
        },
        "reasons": reasons,
        "warnings": warnings,
        "note": "Clients must still verify evidence signatures, cert chain, TCB, and nonce binding.",
    })
}

#[derive(Default)]
struct OwnershipIdentity {
    tenant_id: Option<String>,
    instance_id: Option<String>,
    bootstrap_owner_pubkey_hash: Option<String>,
    tenant_instance_identity_hash: Option<String>,
    claims_verified: bool,
    claims_error: Option<String>,
}

async fn fetch_ownership_identity(state: &AppState) -> OwnershipIdentity {
    let token_claims = attestation::fetch_kbs_token_claims(state).await;
    let error = token_claims
        .get("error")
        .and_then(Value::as_str)
        .map(ToString::to_string);
    let claims_verified = token_claims
        .get("verified")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let claims = token_claims
        .get("claims_root")
        .filter(|value| value.is_object())
        .cloned()
        .unwrap_or_else(|| json!({}));
    let bootstrap_owner_pubkey_hash = attestation::extract_bootstrap_owner_pubkey_hash(&claims);
    let tenant_instance_identity_hash = attestation::extract_tenant_instance_identity_hash(&claims);

    OwnershipIdentity {
        tenant_id: attestation::extract_tenant_id(&claims),
        instance_id: attestation::extract_instance_id(&claims),
        bootstrap_owner_pubkey_hash,
        tenant_instance_identity_hash,
        claims_verified,
        claims_error: error,
    }
}

fn emit_signed_owner_audit_event(
    state: &AppState,
    owner_seed: &[u8; 32],
    action: &str,
    details: Value,
) {
    match state.ownership.signed_owner_audit_event(
        owner_seed,
        &state.config.instance_id,
        &state.config.storage_ownership_mode,
        action,
        details,
    ) {
        Ok(event) => eprintln!("{event}"),
        Err(err) => eprintln!(
            "{}",
            json!({
                "kind": "owner_seed_audit_error",
                "timestamp": utc_now(),
                "instance_id": state.config.instance_id.as_str(),
                "action": action,
                "error": err.to_string(),
            })
        ),
    }
}

fn decode_binary_field(value: &str) -> Result<Vec<u8>, OwnershipError> {
    let trimmed = value.trim();
    let decode_hex = || -> Result<Vec<u8>, OwnershipError> {
        if !trimmed.len().is_multiple_of(2) {
            return Err(OwnershipError::Envelope(
                "binary_decode_failed:hex_length_invalid".to_string(),
            ));
        }
        let mut out = Vec::with_capacity(trimmed.len() / 2);
        let bytes = trimmed.as_bytes();
        for idx in (0..bytes.len()).step_by(2) {
            let pair = std::str::from_utf8(&bytes[idx..idx + 2])
                .map_err(|err| OwnershipError::Envelope(format!("binary_decode_failed:{err}")))?;
            let value = u8::from_str_radix(pair, 16)
                .map_err(|err| OwnershipError::Envelope(format!("binary_decode_failed:{err}")))?;
            out.push(value);
        }
        Ok(out)
    };
    URL_SAFE_NO_PAD
        .decode(trimmed.as_bytes())
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(trimmed.as_bytes()))
        .map_err(|_| OwnershipError::Envelope("binary_decode_failed".to_string()))
        .or_else(|_| decode_hex())
}

fn bootstrap_pubkey_hash_matches(expected: &str, raw_pubkey: &[u8]) -> bool {
    let expected = expected.trim();
    let digest = sha2::Sha256::digest(raw_pubkey);
    let hex = digest
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let b64url = URL_SAFE_NO_PAD.encode(digest);
    expected.eq_ignore_ascii_case(&hex) || expected == b64url
}

fn is_missing_owner_seed_resource(error_json: &Value) -> bool {
    matches!(
        error_json.get("upstream_status").and_then(Value::as_u64),
        Some(404)
    )
}

fn is_optional_sealed_owner_seed_resource_missing(error_json: &Value) -> bool {
    matches!(
        error_json.get("upstream_status").and_then(Value::as_u64),
        Some(404)
    )
}

fn owner_seed_unavailable_error(error_json: &Value) -> OwnershipError {
    OwnershipError::OwnerSeedUnavailable(
        error_json
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("owner_seed_fetch_failed")
            .to_string(),
    )
}

async fn cdh_missing_owner_seed_resource(
    state: &AppState,
    resource_path: &str,
    error_json: &Value,
) -> Result<bool, OwnershipError> {
    if is_missing_owner_seed_resource(error_json) {
        return Ok(true);
    }

    if error_json.get("upstream_status").and_then(Value::as_u64) != Some(500) {
        return Ok(false);
    }

    match kbs::probe_direct_kbs_resource_status_with_session_refresh(state, resource_path)
        .await
        .map_err(|e| OwnershipError::OwnerSeedUnavailable(format!("owner_seed_probe_failed:{e}")))?
    {
        404 => Ok(true),
        200 => Ok(false),
        status => Err(OwnershipError::OwnerSeedUnavailable(format!(
            "owner_seed_probe_unexpected_status:{status}"
        ))),
    }
}

async fn cdh_missing_optional_sealed_owner_seed_resource(
    state: &AppState,
    resource_path: &str,
    error_json: &Value,
) -> Result<bool, OwnershipError> {
    if is_optional_sealed_owner_seed_resource_missing(error_json) {
        return Ok(true);
    }

    if error_json.get("upstream_status").and_then(Value::as_u64) != Some(500) {
        return Ok(false);
    }

    match kbs::probe_direct_kbs_resource_status_with_session_refresh(state, resource_path)
        .await
        .map_err(|e| OwnershipError::OwnerSeedUnavailable(format!("owner_seed_probe_failed:{e}")))?
    {
        404 => Ok(true),
        200 => Ok(false),
        status => Err(OwnershipError::OwnerSeedUnavailable(format!(
            "owner_seed_sealed_probe_unexpected_status:{status}"
        ))),
    }
}

#[cfg(test)]
const OWNER_SEED_STARTUP_RECHECK_ATTEMPTS: usize = 3;
#[cfg(not(test))]
const OWNER_SEED_STARTUP_RECHECK_ATTEMPTS: usize = 5;

// Unclaimed polling must stay short: the HTTP server (and with it the claim
// endpoint) only binds after initialize_ownership_state completes, so a long
// unclaimed budget would delay every fresh password-mode deploy.
#[cfg(test)]
const OWNER_SEED_STARTUP_RECHECK_DELAY_MS: u64 = 10;
#[cfg(not(test))]
const OWNER_SEED_STARTUP_RECHECK_DELAY_MS: u64 = 2_000;

// Error-path budget: outlive a Trustee policy roll, then latch the explicit
// ownership error. The wall-clock deadline and per-refresh cap keep the
// bound finite: a stalling attempt cannot consume the whole window.
#[cfg(test)]
const OWNER_SEED_STARTUP_ERROR_ATTEMPTS: usize = 8;
#[cfg(not(test))]
const OWNER_SEED_STARTUP_ERROR_ATTEMPTS: usize = 120;
#[cfg(test)]
const OWNER_SEED_STARTUP_ERROR_DELAY_MS: u64 = 10;
#[cfg(not(test))]
const OWNER_SEED_STARTUP_ERROR_DELAY_MS: u64 = 3_000;
#[cfg(test)]
const OWNER_SEED_STARTUP_ERROR_DEADLINE_MS: u64 = 10_000;
#[cfg(not(test))]
const OWNER_SEED_STARTUP_ERROR_DEADLINE_MS: u64 = 300_000;
#[cfg(test)]
const OWNER_SEED_STARTUP_REFRESH_CAP_MS: u64 = 10_000;
#[cfg(not(test))]
const OWNER_SEED_STARTUP_REFRESH_CAP_MS: u64 = 90_000;
// Hard bound on the whole startup sequence: slow-but-successful unclaimed
// polls restart the error window, so the sum of every refresh and retry is
// clamped to this deadline from before the first refresh.
#[cfg(test)]
const OWNER_SEED_STARTUP_TOTAL_DEADLINE_MS: u64 = 10_000;
#[cfg(not(test))]
const OWNER_SEED_STARTUP_TOTAL_DEADLINE_MS: u64 = 480_000;

fn validate_bootstrap_signature(
    challenge_b64: &str,
    bootstrap_pubkey: &str,
    signature: &str,
    expected_pubkey_hash: &str,
) -> Result<(), OwnershipError> {
    let challenge = decode_binary_field(challenge_b64)?;
    let public_key_bytes = decode_binary_field(bootstrap_pubkey)?;
    let signature_bytes = decode_binary_field(signature)?;

    if !bootstrap_pubkey_hash_matches(expected_pubkey_hash, &public_key_bytes) {
        return Err(OwnershipError::Envelope(
            "bootstrap_pubkey_hash_mismatch".to_string(),
        ));
    }
    let verifying_key =
        VerifyingKey::from_bytes(&public_key_bytes.as_slice().try_into().map_err(|_| {
            OwnershipError::Envelope("bootstrap_pubkey_length_invalid".to_string())
        })?)
        .map_err(|err| OwnershipError::Envelope(format!("bootstrap_pubkey_invalid:{err}")))?;
    let signature = Signature::from_slice(&signature_bytes)
        .map_err(|err| OwnershipError::Envelope(format!("bootstrap_signature_invalid:{err}")))?;
    verifying_key
        .verify(&challenge, &signature)
        .map_err(|_| OwnershipError::Envelope("bootstrap_signature_mismatch".to_string()))
}

/// The claim-time bootstrap proof shared by `bootstrap/claim`,
/// `bootstrap/mnemonic` and an envelope-less `/recover`: consume the
/// single-use challenge for `purpose`, resolve the pinned bootstrap key
/// hash from the attested identity, then verify the signature over the
/// challenge. `Err` carries the response the caller must return.
async fn verify_bootstrap_proof(
    state: &AppState,
    challenge: &str,
    bootstrap_pubkey: &str,
    signature: &str,
    purpose: BootstrapChallengePurpose,
) -> Result<(), Response> {
    let challenge_ok = consume_bootstrap_challenge(state, challenge, purpose);
    if !challenge_ok {
        return Err(json_response(
            400,
            &json!({"error": "bootstrap_challenge_invalid"}),
        ));
    }

    let identity = fetch_ownership_identity(state).await;
    let expected_hash = match identity.bootstrap_owner_pubkey_hash {
        Some(hash) => hash,
        None => {
            return Err(json_response(
                409,
                &json!({"error": "bootstrap_owner_pubkey_hash_missing", "claims_error": identity.claims_error}),
            ))
        }
    };

    if let Err(err) =
        validate_bootstrap_signature(challenge, bootstrap_pubkey, signature, &expected_hash)
    {
        return Err(json_response(
            401,
            &json!({"error": "bootstrap_signature_invalid", "detail": err.to_string()}),
        ));
    }
    Ok(())
}

async fn load_owner_seed_material(
    state: &AppState,
    fetch_budget: kbs::FetchRetryBudget,
) -> Result<OwnerSeedMaterial, OwnershipError> {
    match state.config.owner_ciphertext_backend.as_str() {
        "filesystem" => escrow::load_owner_seed_material_from_files(state).await,
        "kubernetes-secret" => escrow::load_owner_seed_material(state).await,
        "kbs-resource" => {
            // One deadline per load call, shared by the encrypted and the
            // sealed fetch: the worst case is +deadline per load, not per
            // fetch (the issue's ~60 s roll window, once).
            let retry_deadline = fetch_budget.resolve(&state.config);
            let encrypted = match kbs::fetch_kbs_resource(
                state,
                state.config.owner_seed_encrypted_kbs_path.trim(),
                retry_deadline,
            )
            .await
            {
                Ok((body, _, _)) => Some(body),
                Err((_status, error_json)) => {
                    if cdh_missing_owner_seed_resource(
                        state,
                        state.config.owner_seed_encrypted_kbs_path.trim(),
                        &error_json,
                    )
                    .await?
                    {
                        None
                    } else {
                        return Err(owner_seed_unavailable_error(&error_json));
                    }
                }
            };
            let sealed = match kbs::fetch_kbs_resource(
                state,
                state.config.owner_seed_sealed_kbs_path.trim(),
                retry_deadline,
            )
            .await
            {
                Ok((body, _, _)) => Some(body),
                Err((_status, error_json)) => {
                    if cdh_missing_optional_sealed_owner_seed_resource(
                        state,
                        state.config.owner_seed_sealed_kbs_path.trim(),
                        &error_json,
                    )
                    .await?
                    {
                        None
                    } else {
                        return Err(owner_seed_unavailable_error(&error_json));
                    }
                }
            };
            Ok(OwnerSeedMaterial { encrypted, sealed })
        }
        other => Err(OwnershipError::Store(format!(
            "unsupported_owner_ciphertext_backend:{other}"
        ))),
    }
}

/// Read which owner seed material is stored, without touching the ownership
/// state. `None` in a mode that keeps no owner seed.
async fn observe_owner_seed(
    state: &AppState,
    force_refresh: bool,
    fetch_budget: kbs::FetchRetryBudget,
) -> Result<Option<OwnershipObservation>, OwnershipError> {
    if !(state.ownership.is_password_mode() || state.ownership.is_auto_unlock_mode()) {
        return Ok(None);
    }

    if force_refresh && state.config.owner_ciphertext_backend == "kbs-resource" {
        kbs::evict_kbs_cache_entry(state, state.config.owner_seed_encrypted_kbs_path.trim()).await;
        kbs::evict_kbs_cache_entry(state, state.config.owner_seed_sealed_kbs_path.trim()).await;
    }

    let material = load_owner_seed_material(state, fetch_budget).await?;
    Ok(Some(OwnershipObservation {
        encrypted_present: material.encrypted.is_some(),
        sealed_present: material.sealed.is_some(),
    }))
}

async fn refresh_ownership_state(
    state: &AppState,
    force_refresh: bool,
    fetch_budget: kbs::FetchRetryBudget,
) -> Result<OwnershipObservation, OwnershipError> {
    let Some(observed) = observe_owner_seed(state, force_refresh, fetch_budget).await? else {
        return Ok(OwnershipObservation {
            encrypted_present: false,
            sealed_present: false,
        });
    };
    // Auto-unlock is hard-disabled: a legacy sealed copy never engages an
    // unlock. Any owner material (password envelope or legacy seal) holds
    // the instance locked — a pod whose only seed material is an obsolete
    // seal must never present as claimable, so a fresh claim cannot
    // overwrite the only existing seed.
    if observed.encrypted_present || observed.sealed_present {
        state.ownership.apply_owner_seed_observed();
    } else {
        // Either way, one decision under the ownership lock: an active
        // unlock, recovery or first-claim reservation and a restart-required
        // error are preserved.
        state.ownership.apply_no_owner_seed_observed();
    }
    Ok(observed)
}

async fn maybe_refresh_unclaimed_state(state: &AppState) -> Option<Response> {
    let generation = state.ownership.unclaimed_generation()?;
    // Status-poll budget: one attempt, no retry. A poll is cheap and the
    // next poll re-checks; transport failures are never failure-cached
    // (kbs.rs), so the next poll re-attempts immediately instead of being
    // served a stale 502. The bridged window belongs to the paths that
    // actually latch (startup, unlock/recovery, claim/write).
    match observe_owner_seed(state, true, kbs::FetchRetryBudget::Single).await {
        // What was read applies only to the unclaimed state the read
        // started from: a claim that ran meanwhile owns the state now.
        Ok(Some(observed)) => {
            state.ownership.apply_unclaimed_refresh(
                generation,
                observed.encrypted_present || observed.sealed_present,
            );
            None
        }
        Ok(None) => None,
        // A refresh that cannot finish must not answer with a state claim,
        // but a transient dependency error (a Trustee roll) must not latch a
        // healthy unclaimed pod terminal either: report the failure for this
        // request and let the next poll re-check after the dependency
        // returns. Startup and claim/write paths keep their own fail-closed
        // budgets.
        Err(err) => Some(json_response(
            503,
            &json!({"error": "owner_seed_refresh_unavailable", "detail": err.to_string()}),
        )),
    }
}

async fn load_owner_seed_material_with_revalidation(
    state: &AppState,
    fetch_budget: kbs::FetchRetryBudget,
) -> Result<OwnerSeedMaterial, OwnershipError> {
    let material = load_owner_seed_material(state, fetch_budget).await?;
    if material.encrypted.is_some() || state.config.owner_ciphertext_backend != "kbs-resource" {
        return Ok(material);
    }

    refresh_ownership_state(state, true, fetch_budget).await?;
    load_owner_seed_material(state, fetch_budget).await
}

async fn apply_kbs_owner_seed_update(
    state: &AppState,
    resource_path: &str,
    update: EscrowValueUpdate<'_>,
    previous: Option<&[u8]>,
    replace_only: bool,
) -> Result<bool, OwnershipError> {
    match update {
        EscrowValueUpdate::Keep => Ok(false),
        EscrowValueUpdate::Remove => {
            if previous.is_none() {
                return Ok(false);
            }
            kbs::delete_kbs_workload_resource(state, resource_path).await?;
            Ok(true)
        }
        EscrowValueUpdate::Set(bytes) => {
            if previous.is_none() && replace_only {
                return Err(OwnershipError::OwnerSeedUnavailable(
                    "owner_seed_envelope_missing".to_string(),
                ));
            }
            let mode = if previous.is_some() {
                kbs::WorkloadResourceWriteMode::Replace
            } else {
                kbs::WorkloadResourceWriteMode::Create
            };
            match kbs::put_kbs_workload_resource(state, resource_path, bytes, mode).await {
                Ok(()) => Ok(true),
                // A conditional replace whose resource vanished between the
                // pre-read and the write is the same "no envelope" answer the
                // pre-read gives, not an opaque store failure.
                Err(OwnershipError::Store(detail))
                    if previous.is_some()
                        && detail.starts_with("kbs_workload_put_non_200:412:") =>
                {
                    Err(OwnershipError::OwnerSeedUnavailable(
                        "owner_seed_envelope_missing".to_string(),
                    ))
                }
                Err(err) => Err(err),
            }
        }
    }
}

/// Store the password envelope of a first claim. Create-only on every
/// backend: existing owner seed material is never replaced or removed here,
/// and is reported as `EnvelopeCreate::AlreadyExists`.
async fn create_owner_seed_envelope(
    state: &AppState,
    encrypted: &[u8],
) -> Result<EnvelopeCreate, OwnershipError> {
    match state.config.owner_ciphertext_backend.as_str() {
        "filesystem" => escrow::create_owner_seed_envelope_file(state, encrypted).await,
        "kubernetes-secret" => escrow::create_owner_seed_envelope(state, encrypted).await,
        "kbs-resource" => {
            let existing = load_owner_seed_material(state, kbs::FetchRetryBudget::Bridged).await?;
            if existing.encrypted.is_some() || existing.sealed.is_some() {
                return Ok(EnvelopeCreate::AlreadyExists);
            }
            let resource_path = &state.config.owner_seed_encrypted_kbs_path;
            match kbs::put_kbs_workload_resource(
                state,
                resource_path,
                encrypted,
                kbs::WorkloadResourceWriteMode::Create,
            )
            .await
            {
                Ok(()) => Ok(EnvelopeCreate::Created),
                // The KBS answers a create whose resource already exists
                // with 412 Precondition Failed.
                Err(OwnershipError::Store(detail)) if detail == "kbs_workload_put_non_200:412:" => {
                    kbs::evict_kbs_cache_entry(state, resource_path).await;
                    Ok(EnvelopeCreate::AlreadyExists)
                }
                Err(err) => Err(err),
            }
        }
        other => Err(OwnershipError::Store(format!(
            "unsupported_owner_ciphertext_backend:{other}"
        ))),
    }
}

async fn restore_kbs_owner_seed_resource(
    state: &AppState,
    resource_path: &str,
    previous: Option<&[u8]>,
) -> Result<(), OwnershipError> {
    match previous {
        Some(bytes) => {
            kbs::put_kbs_workload_resource(
                state,
                resource_path,
                bytes,
                kbs::WorkloadResourceWriteMode::Replace,
            )
            .await
        }
        None => kbs::delete_kbs_workload_resource(state, resource_path)
            .await
            .map(|_| ()),
    }
}

/// `replace_only` applies to the encrypted seed on the KBS backend: a `Set`
/// that finds no existing envelope refuses instead of creating one, so a
/// rewrap can never resurrect a seed a teardown erased. Other backends and
/// the sealed leg keep create-if-absent semantics.
async fn update_owner_seed_material(
    state: &AppState,
    encrypted: EscrowValueUpdate<'_>,
    sealed: EscrowValueUpdate<'_>,
    replace_only: bool,
) -> Result<(), OwnershipError> {
    match state.config.owner_ciphertext_backend.as_str() {
        "filesystem" => {
            escrow::update_owner_seed_material_from_files(state, encrypted, sealed).await
        }
        "kubernetes-secret" => escrow::update_owner_seed_material(state, encrypted, sealed).await,
        "kbs-resource" => {
            // Claim/write path: the bridged budget (the seed being replaced
            // is load-bearing for this operation's atomicity decisions).
            let previous = load_owner_seed_material(state, kbs::FetchRetryBudget::Bridged).await?;
            let encrypted_changed = apply_kbs_owner_seed_update(
                state,
                &state.config.owner_seed_encrypted_kbs_path,
                encrypted,
                previous.encrypted.as_deref(),
                replace_only,
            )
            .await?;

            if let Err(err) = apply_kbs_owner_seed_update(
                state,
                &state.config.owner_seed_sealed_kbs_path,
                sealed,
                previous.sealed.as_deref(),
                false,
            )
            .await
            {
                if encrypted_changed {
                    if let Err(rollback_err) = restore_kbs_owner_seed_resource(
                        state,
                        &state.config.owner_seed_encrypted_kbs_path,
                        previous.encrypted.as_deref(),
                    )
                    .await
                    {
                        return Err(OwnershipError::Store(format!(
                            "owner_seed_update_failed:{err}; rollback_failed:{rollback_err}"
                        )));
                    }
                }

                return Err(OwnershipError::Store(format!(
                    "owner_seed_update_failed:{err}"
                )));
            }
            Ok(())
        }
        other => Err(OwnershipError::Store(format!(
            "unsupported_owner_ciphertext_backend:{other}"
        ))),
    }
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// GET /health
pub async fn health(State(state): State<AppState>) -> Response {
    let (code, body) = state.ownership.health_status();
    json_response(code, &body)
}

/// GET /status, GET /.well-known/confidential/status
pub async fn status(State(state): State<AppState>) -> Response {
    if !state.ownership.requires_manual_unlock() {
        return json_response(404, &json!({"error": "not_found"}));
    }
    if let Some(refresh_failed) = maybe_refresh_unclaimed_state(&state).await {
        return refresh_failed;
    }
    let mut body = state.ownership.state_json();
    let identity = fetch_ownership_identity(&state).await;
    body["instance_id"] = json!(state.config.instance_id);
    body["ciphertext_backend"] = json!(state.config.owner_ciphertext_backend);
    body["tenant_id"] = json!(identity.tenant_id);
    body["claims_instance_id"] = json!(identity.instance_id);
    body["bootstrap_owner_pubkey_hash"] = json!(identity.bootstrap_owner_pubkey_hash);
    body["tenant_instance_identity_hash"] = json!(identity.tenant_instance_identity_hash);
    body["claims_verified"] = json!(identity.claims_verified);
    body["claims_error"] = json!(identity.claims_error);
    // Config-ready state (CONF-04): reflects whether .ready sentinel exists
    let config_ready =
        crate::config_store::is_config_ready(std::path::Path::new(&state.config.cap_config_dir));
    body["config_ready"] = json!(config_ready);
    // Init diagnostics may outlive an attempt; readiness suppresses stale
    // metadata.
    let (last_init_stage, bootstrap_error) = bootstrap_diagnostics_for_status(&state).await;
    if let Some(stage) = last_init_stage {
        body["last_init_stage"] = json!(stage);
    }
    if let Some(bootstrap_error) = bootstrap_error {
        body["bootstrap_error"] = bootstrap_error;
    }
    // A live ACME certificate cooldown is observable, non-terminal state:
    // surface the pending retry deadline without touching ownership state.
    if let Some(cooldown) = read_acme_cooldown(&state).await {
        body["acme_retry_after"] = json!(cooldown.retry_after);
    }
    json_response(200, &body)
}

// ---------------------------------------------------------------------------
// Safe bounded bootstrap init-error diagnostics
// ---------------------------------------------------------------------------

/// Maximum number of bytes ever read from the enclava-init error file. The
/// documented diagnostic payload is a tiny JSON object; legacy free-form
/// messages must never be forwarded, so anything larger is treated as an
/// unreadable (generic) failure instead of being parsed.
const INIT_ERROR_MAX_BYTES: usize = 4096;
/// Independent proxy-side re-check of the producer's Retry-After bound: a
/// deadline may lie at most 365 days in the future of the observation time.
const INIT_ERROR_RETRY_AFTER_MAX_FUTURE_SECONDS: i64 = 365 * 24 * 60 * 60;
/// The fixed failing-step vocabulary the init's error file may carry on
/// the `failed_step` key (cap#428). The step is a SIBLING of the code,
/// never a replacement: only an exact match against this table is kept,
/// and an unrecognized value never affects the rest of the diagnostic.
/// PAIRED COPIES of this contract: the producer's `InitFailedStep::as_str`
/// (enclava-labs/cap, crates/enclava-init/src/safe_diagnostics.rs) and the
/// CLI's `TERMINAL_BOOTSTRAP_FAILED_STEPS` (enclava-labs/cap,
/// crates/enclava-cli/src/tee_client.rs). The three hand-maintained copies
/// are pinned together by `init_failed_steps_match_the_producer_contract`.
const INIT_FAILED_STEPS: [&str; 8] = [
    "tls_decode_failed",
    "tls_validate_failed",
    "tls_write_failed",
    "tls_handoff_failed",
    "bind_sentinel_failed",
    "bind_source_failed",
    "bind_target_create_failed",
    "bind_mount_failed",
];

const INIT_ERROR_CODE_RATE_LIMITED: &str = "acme_rate_limited";
const INIT_ERROR_CODE_CERTIFICATE_ISSUANCE_FAILED: &str = "acme_certificate_issuance_failed";
const INIT_ERROR_CODE_INIT_FAILED: &str = "enclava_init_failed";
/// The bounded broker-retry arm of cap#473 (enclava-labs/cap): enclava-init
/// raises it when the TLS certificate broker stayed unreachable through its
/// whole retry budget. Unlike the three codes above it carries two integer
/// statistics, surfaced only for this code and only inside the CLI's bounds.
const INIT_ERROR_CODE_TLS_BROKER_TRANSPORT_FAILED: &str = "tls_broker_transport_failed";
/// Upper bounds for the two `tls_broker_transport_failed` statistics — the
/// CLI's own (enclava-labs/cap, crates/enclava-cli/src/tee_client.rs). A value
/// beyond a bound, or not a JSON integer, is dropped (absent): never rounded,
/// clamped, or echoed.
const INIT_ERROR_TRANSPORT_ATTEMPTS_MAX: u32 = 10_000;
const INIT_ERROR_TRANSPORT_ELAPSED_MS_MAX: u64 = 3_600_000;

/// Maximum number of bytes ever read from the enclava-init stage file. The
/// producer writes one short fixed phrase plus a newline; anything larger is
/// out of contract and never surfaced.
const INIT_STAGE_MAX_BYTES: usize = 256;
/// The exact fixed-vocabulary phases enclava-init records via `record_stage`
/// (atomic write of `<phase>\n` to the stage file), in boot order. Only an
/// exact byte match of `<phase>\n` is surfaced; anything else — unknown,
/// malformed, overlong, dynamic, or non-UTF-8 content — is never echoed.
const INIT_STAGE_VOCABULARY: [&str; 12] = [
    "loading config",
    "validating signed config",
    "verifying trustee policy",
    "waiting for owner seed",
    "opening luks volumes",
    "preparing mount ownership",
    "provisioning static tls certificate",
    "writing component seeds",
    "waiting for workload containers",
    "binding workload mount namespaces",
    "seeding caddy runtime handoff",
    "marking ready",
];

/// Structured bootstrap init-failure diagnostic surfaced via `/status` while
/// enclava-init is not ready. Contains only recognized exact codes, a
/// validated deadline, and — for the broker transport failure only — two
/// bounded integer statistics; raw error-file content never reaches it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct BootstrapInitError {
    code: &'static str,
    step: Option<&'static str>,
    retry_after: Option<String>,
    /// `transport_attempts` / `transport_elapsed_ms` from the error file:
    /// `Some` only for `tls_broker_transport_failed`, as JSON integers inside
    /// the CLI's bounds; `None` for every other code and for a dropped value.
    transport_attempts: Option<u32>,
    transport_elapsed_ms: Option<u64>,
}

impl BootstrapInitError {
    /// The safe terminal fallback for anything that is not exactly the
    /// documented contract (legacy text, unknown codes, malformed or
    /// oversized payloads, unreadable files).
    fn generic() -> Self {
        Self {
            code: INIT_ERROR_CODE_INIT_FAILED,
            step: None,
            retry_after: None,
            transport_attempts: None,
            transport_elapsed_ms: None,
        }
    }

    /// Exact wire contract for the `bootstrap_error` status object: the
    /// three documented fields, `failed_step` (emitted ONLY when the error
    /// file carried an allowlisted step literal), and `transport_attempts` /
    /// `transport_elapsed_ms` (emitted ONLY for the broker transport failure
    /// and only when each was a bounded JSON integer) — nothing echoed from
    /// the error file.
    fn status_json(&self) -> Value {
        let mut object = json!({
            "error": self.code,
            "terminal": true,
            "retry_after": self.retry_after,
        });
        if let Some(step) = self.step {
            object["failed_step"] = json!(step);
        }
        if let Some(attempts) = self.transport_attempts {
            object["transport_attempts"] = json!(attempts);
        }
        if let Some(elapsed_ms) = self.transport_elapsed_ms {
            object["transport_elapsed_ms"] = json!(elapsed_ms);
        }
        object
    }

    /// Stable, fixed-vocabulary detail for ownership error strings and logs.
    /// The composite `<init_failed>:<code>` is reserved for the two ACME codes
    /// (it is a head the downstream `tee_error` grammar admits); every other
    /// recognized code — the broker transport failure included — keeps the
    /// plain generic detail, byte-for-byte what it yielded before recognition.
    fn ownership_detail(&self) -> String {
        if matches!(
            self.code,
            INIT_ERROR_CODE_RATE_LIMITED | INIT_ERROR_CODE_CERTIFICATE_ISSUANCE_FAILED
        ) {
            format!("{INIT_ERROR_CODE_INIT_FAILED}:{}", self.code)
        } else {
            INIT_ERROR_CODE_INIT_FAILED.to_string()
        }
    }
}

/// Parse a bounded init-error payload into a safe diagnostic. Only an exact
/// match of the documented contract (`error` from the recognized code set,
/// `terminal` exactly `true`) keeps its code; anything else collapses to the
/// generic terminal failure so no provider prose, extra fields, or raw file
/// bytes can reach status responses or error strings. An invalid `retry_after`
/// value (bad format, wrong type, or outside the producer bound) degrades to
/// `null` while the recognized safe terminal code is retained; the raw value
/// is never echoed. The `failed_step` sibling (cap#428) is kept only on an
/// exact match against the fixed step vocabulary and never influences the
/// code, the deadline, or the collapse decision. The two cap#473 statistics
/// (`transport_attempts`, `transport_elapsed_ms`) are read the same way —
/// after recognition, only for `tls_broker_transport_failed`, as bounded JSON
/// integers — and a dropped value never affects the rest.
fn parse_bootstrap_init_error(bytes: &[u8]) -> BootstrapInitError {
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|since_epoch| since_epoch.as_secs() as i64)
        .unwrap_or(0);
    parse_bootstrap_init_error_at(bytes, now_unix)
}

/// Deadline-aware core of [`parse_bootstrap_init_error`]. The observation
/// time is injectable so the future bound is deterministically testable.
fn parse_bootstrap_init_error_at(bytes: &[u8], now_unix: i64) -> BootstrapInitError {
    let value = match serde_json::from_slice::<Value>(bytes) {
        Ok(value) => value,
        Err(_) => return BootstrapInitError::generic(),
    };
    let Some(fields) = value.as_object() else {
        return BootstrapInitError::generic();
    };
    let code = match fields.get("error").and_then(Value::as_str) {
        Some(INIT_ERROR_CODE_RATE_LIMITED) => INIT_ERROR_CODE_RATE_LIMITED,
        Some(INIT_ERROR_CODE_CERTIFICATE_ISSUANCE_FAILED) => {
            INIT_ERROR_CODE_CERTIFICATE_ISSUANCE_FAILED
        }
        Some(INIT_ERROR_CODE_INIT_FAILED) => INIT_ERROR_CODE_INIT_FAILED,
        Some(INIT_ERROR_CODE_TLS_BROKER_TRANSPORT_FAILED) => {
            INIT_ERROR_CODE_TLS_BROKER_TRANSPORT_FAILED
        }
        _ => return BootstrapInitError::generic(),
    };
    if fields.get("terminal").and_then(Value::as_bool) != Some(true) {
        return BootstrapInitError::generic();
    }
    // The failing step (cap#428): a SIBLING field, kept only for the
    // generic init failure (the producer's contract: a broker failure
    // keeps its acme code and carries no step) and only on an exact match
    // against the fixed vocabulary. A non-string, unknown, lookalike,
    // prefixed, or overlong value is simply dropped — the diagnostic is
    // otherwise completely unaffected (never collapsed).
    let step = (code == INIT_ERROR_CODE_INIT_FAILED)
        .then(|| {
            fields
                .get("failed_step")
                .and_then(Value::as_str)
                .and_then(|step| INIT_FAILED_STEPS.iter().find(|known| **known == step))
                .copied()
        })
        .flatten();
    let retry_after = match fields.get("retry_after") {
        None | Some(Value::Null) => None,
        // An invalid deadline (bad format, wrong type, or outside the
        // producer bound) degrades to null; the recognized safe terminal code
        // is retained and the raw value is never echoed.
        Some(Value::String(deadline)) => {
            deadline_within_producer_bound(deadline, now_unix).then(|| deadline.clone())
        }
        Some(_) => None,
    };
    // The cap#473 statistics: sibling fields read only AFTER recognition and
    // only for the broker transport failure — an unknown code carrying them
    // collapsed above and never reaches this point. JSON integers only, each
    // inside the CLI's bound; anything else leaves that sibling absent without
    // touching the code, the step, or the deadline.
    let (transport_attempts, transport_elapsed_ms) =
        if code == INIT_ERROR_CODE_TLS_BROKER_TRANSPORT_FAILED {
            let attempts = fields
                .get("transport_attempts")
                .and_then(Value::as_u64)
                .and_then(|raw| u32::try_from(raw).ok())
                .filter(|bounded| *bounded <= INIT_ERROR_TRANSPORT_ATTEMPTS_MAX);
            let elapsed_ms = fields
                .get("transport_elapsed_ms")
                .and_then(Value::as_u64)
                .filter(|bounded| *bounded <= INIT_ERROR_TRANSPORT_ELAPSED_MS_MAX);
            (attempts, elapsed_ms)
        } else {
            (None, None)
        };
    BootstrapInitError {
        code,
        step,
        retry_after,
        transport_attempts,
        transport_elapsed_ms,
    }
}

/// A deadline is valid only if it parses as the canonical broker format and
/// lies no more than [`INIT_ERROR_RETRY_AFTER_MAX_FUTURE_SECONDS`] in the
/// future of this component's observation time (the producer-side 365-day
/// Retry-After bound, independently re-checked at the proxy boundary).
/// Elapsed deadlines are always valid: they do not erase the terminal
/// failure (a retry may be attempted separately) and are preserved verbatim.
fn deadline_within_producer_bound(deadline: &str, now_unix: i64) -> bool {
    match rfc3339_utc_unix_seconds(deadline) {
        Some(deadline_unix) => {
            deadline_unix <= now_unix.saturating_add(INIT_ERROR_RETRY_AFTER_MAX_FUTURE_SECONDS)
        }
        None => false,
    }
}

/// Convert the canonical `YYYY-MM-DDTHH:MM:SSZ` timestamp (the exact format
/// accepted by [`is_valid_rfc3339_utc`]) to Unix seconds. Leap seconds are
/// not part of the canonical broker emission and are rejected.
fn rfc3339_utc_unix_seconds(value: &str) -> Option<i64> {
    if !is_valid_rfc3339_utc(value) {
        return None;
    }
    let bytes = value.as_bytes();
    let year = ascii_digits(&bytes[0..4])? as i64;
    let month = ascii_digits(&bytes[5..7])? as i64;
    let day = ascii_digits(&bytes[8..10])? as i64;
    let hour = ascii_digits(&bytes[11..13])? as i64;
    let minute = ascii_digits(&bytes[14..16])? as i64;
    let second = ascii_digits(&bytes[17..19])? as i64;
    let days = days_from_civil(year, month, day);
    Some(days * 86_400 + hour * 3_600 + minute * 60 + second)
}

/// Howard Hinnant's `days_from_civil` algorithm (proleptic Gregorian).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let year_of_era = y - era * 400;
    let month_shifted = if month > 2 { month - 3 } else { month + 9 };
    let day_of_year = (153 * month_shifted + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// Validate the canonical RFC3339 UTC deadline emitted by the ACME broker
/// chain: exactly `YYYY-MM-DDTHH:MM:SSZ` (UTC, seconds precision, uppercase
/// `Z`), calendar-validated including leap years, seconds `00`-`59` (the
/// canonical broker format never emits leap seconds, so `:60` at any minute
/// is rejected). Local times, numeric offsets, fractional seconds, and
/// calendar-invalid dates are rejected so an unvalidated deadline can never
/// reach diagnostics. This is pure format validation; the future bound is
/// enforced separately by [`deadline_within_producer_bound`], and elapsed
/// deadlines stay valid (the terminal failure stands, retry may be attempted
/// separately).
fn is_valid_rfc3339_utc(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 20 || bytes[19] != b'Z' {
        return false;
    }
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return false;
    }
    let (Some(year), Some(month), Some(day)) = (
        ascii_digits(&bytes[0..4]),
        ascii_digits(&bytes[5..7]),
        ascii_digits(&bytes[8..10]),
    ) else {
        return false;
    };
    let (Some(hour), Some(minute), Some(second)) = (
        ascii_digits(&bytes[11..13]),
        ascii_digits(&bytes[14..16]),
        ascii_digits(&bytes[17..19]),
    ) else {
        return false;
    };
    if !(1..=12).contains(&month) || day == 0 || day > days_in_month(year, month) {
        return false;
    }
    hour <= 23 && minute <= 59 && second <= 59
}

fn ascii_digits(bytes: &[u8]) -> Option<u32> {
    let mut value = 0u32;
    for &byte in bytes {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add(u32::from(byte - b'0'))?;
    }
    Some(value)
}

fn is_leap_year(year: u32) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Outcome of a bounded read of the enclava-init error file.
enum InitErrorFileProbe {
    /// No error file exists: bootstrap has not recorded a failure.
    Absent,
    /// The file exists but could not actually be read (I/O failure).
    Unreadable,
    /// The file was read successfully but exceeds the size bound; it is a
    /// recorded (out-of-contract) failure payload, not an observation gap.
    Oversized,
    /// Bounded file bytes (at most [`INIT_ERROR_MAX_BYTES`]).
    Loaded(Vec<u8>),
}

/// Read at most [`INIT_ERROR_MAX_BYTES`] + 1 bytes of the enclava-init error
/// file. The file is never deserialized or buffered unbounded.
async fn probe_init_error_file(path: &str) -> InitErrorFileProbe {
    let file = match tokio::fs::File::open(path).await {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return InitErrorFileProbe::Absent;
        }
        Err(_) => return InitErrorFileProbe::Unreadable,
    };
    let mut bytes = Vec::new();
    let mut bounded = file.take(INIT_ERROR_MAX_BYTES as u64 + 1);
    if bounded.read_to_end(&mut bytes).await.is_err() {
        return InitErrorFileProbe::Unreadable;
    }
    if bytes.len() > INIT_ERROR_MAX_BYTES {
        return InitErrorFileProbe::Oversized;
    }
    InitErrorFileProbe::Loaded(bytes)
}

/// One status read of the bootstrap diagnostics. An already-ready process
/// performs no stage or error I/O at all; otherwise it runs the bounded
/// error probe and a single stage-file read shared by both JSON surfaces,
/// with readiness as the FINAL observation after every awaited read — init
/// finishing while the reads are in flight suppresses both stale
/// diagnostics. Returns `(last_init_stage, bootstrap_error)`.
async fn bootstrap_diagnostics_for_status(
    state: &AppState,
) -> (Option<&'static str>, Option<Value>) {
    let ready_file = state.config.enclava_init_ready_file.trim();
    if !ready_file.is_empty() && enclava_init_ready_file_is_ready(state).await == Ok(true) {
        return (None, None);
    }
    let error_file = state.config.enclava_init_error_file.trim();
    let diagnostic = if error_file.is_empty() {
        None
    } else {
        match probe_init_error_file(error_file).await {
            InitErrorFileProbe::Absent => None,
            InitErrorFileProbe::Unreadable | InitErrorFileProbe::Oversized => {
                Some(BootstrapInitError::generic().status_json())
            }
            InitErrorFileProbe::Loaded(bytes) => {
                Some(parse_bootstrap_init_error(&bytes).status_json())
            }
        }
    };
    let stage = read_init_stage(state).await;
    if !ready_file.is_empty() && enclava_init_ready_file_is_ready(state).await == Ok(true) {
        return (None, None);
    }
    let mut diagnostic = diagnostic;
    if let (Some(stage), Some(diagnostic)) = (stage, diagnostic.as_mut()) {
        diagnostic["last_init_stage"] = json!(stage);
    }
    (stage, diagnostic)
}

/// The stage file shares the init surface directory with the ready
/// sentinel.
fn init_stage_file_from_ready(ready_file: &str) -> Option<std::path::PathBuf> {
    let parent = std::path::Path::new(ready_file).parent()?;
    if parent.as_os_str().is_empty() {
        return None;
    }
    Some(parent.join("init-stage"))
}

/// The last recorded enclava-init stage, from an exact
/// `<fixed phrase>\n` byte match of the bounded stage file: unknown,
/// malformed, oversized, or non-UTF-8 content is never surfaced. The file
/// persists across init container restarts within the pod, so the phase is
/// a LAST RECORDED step that may be from a previous attempt — never
/// current truth, never a readiness or security input.
async fn read_init_stage(state: &AppState) -> Option<&'static str> {
    let ready_file = state.config.enclava_init_ready_file.trim();
    let stage_file = init_stage_file_from_ready(ready_file)?;
    let mut file = tokio::fs::File::open(stage_file).await.ok()?;
    let mut bytes = [0u8; INIT_STAGE_MAX_BYTES + 1];
    let mut filled = 0;
    while filled < bytes.len() {
        let read = file.read(&mut bytes[filled..]).await.ok()?;
        if read == 0 {
            break;
        }
        filled += read;
    }
    if filled > INIT_STAGE_MAX_BYTES {
        return None;
    }
    let staged = bytes[..filled].strip_suffix(b"\n")?;
    INIT_STAGE_VOCABULARY
        .iter()
        .find(|phase| phase.as_bytes() == staged)
        .copied()
}

/// GET /v1/attestation/info
pub async fn attestation_info(State(state): State<AppState>) -> Response {
    let config = &state.config;
    let payload = json!({
        "version": "1",
        "timestamp": utc_now(),
        "attestation_type": config.attestation_profile,
        "runtime_class": config.attestation_runtime_class,
        "evidence_endpoint": "/v1/attestation?nonce=<base64-32B>&domain=<host>&leaf_spki_sha256=<hex-or-base64-32B>",
        "nonce_encoding": "base64",
        "runtime_data_contract": {
            "caller_supplied_runtime_data": false,
            "report_data_layout": "transcript_hash[32] || receipt_pubkey_sha256[32]",
        },
        "policy": build_policy_metadata(config),
        "endorsements": build_endorsement_metadata(config),
        "trust": {
            "authoritative_identity_source": "attested_claims",
            "operational_identity_sources": [],
        },
    });
    json_response(200, &payload)
}

/// GET /v1/attestation?nonce=<b64-32B>&domain=<host>&leaf_spki_sha256=<hex-or-b64-32B>
pub async fn attestation(
    State(state): State<AppState>,
    Query(query): Query<AttestationQuery>,
) -> Response {
    if query.runtime_data.is_some() {
        return json_response(
            400,
            &json!({
                "error": "runtime_data_rejected",
                "detail": "runtime_data is constructed by attestation-proxy from nonce, domain, leaf_spki_sha256, and the in-TEE receipt public key.",
                "timestamp": utc_now(),
            }),
        );
    }

    let nonce = match query.nonce {
        Some(n) if !n.is_empty() => n,
        _ => {
            return json_response(
                400,
                &json!({
                    "error": "nonce_required",
                    "detail": "Provide nonce via query parameter '?nonce=<base64-32-byte-random>'.",
                    "timestamp": utc_now(),
                }),
            );
        }
    };

    let nonce_bytes = match decode_fixed32_base64(&nonce, "nonce") {
        Ok(bytes) => bytes,
        Err(detail) => {
            return json_response(
                400,
                &json!({
                    "error": "nonce_invalid",
                    "detail": detail,
                    "timestamp": utc_now(),
                }),
            )
        }
    };

    let domain = match query.domain.as_deref().map(validate_attestation_domain) {
        Some(Ok(domain)) => domain,
        Some(Err(detail)) => {
            return json_response(
                400,
                &json!({
                    "error": "domain_invalid",
                    "detail": detail,
                    "timestamp": utc_now(),
                }),
            )
        }
        None => {
            return json_response(
                400,
                &json!({
                    "error": "domain_required",
                    "detail": "Provide the externally verified TLS/SNI domain used for the confidential channel.",
                    "timestamp": utc_now(),
                }),
            )
        }
    };

    let leaf_spki_sha256 = match query
        .leaf_spki_sha256
        .as_deref()
        .map(|value| decode_sha256_field(value, "leaf_spki_sha256"))
    {
        Some(Ok(bytes)) => bytes,
        Some(Err(detail)) => {
            return json_response(
                400,
                &json!({
                    "error": "leaf_spki_sha256_invalid",
                    "detail": detail,
                    "timestamp": utc_now(),
                }),
            )
        }
        None => {
            return json_response(
                400,
                &json!({
                    "error": "leaf_spki_sha256_required",
                    "detail": "Provide SHA256(DER-encoded TLS leaf SubjectPublicKeyInfo).",
                    "timestamp": utc_now(),
                }),
            )
        }
    };
    if leaf_spki_sha256 != state.tls_leaf_spki_sha256 {
        return json_response(
            400,
            &json!({
                "error": "leaf_spki_sha256_mismatch",
                "detail": "leaf_spki_sha256 must match the attestation-proxy TLS leaf SPKI.",
                "expected": hex_lower(&state.tls_leaf_spki_sha256),
                "timestamp": utc_now(),
            }),
        );
    }

    let receipt_pubkey_sha256 = state.receipt_signer.public_key_sha256();
    let report_data = build_report_data(
        &domain,
        &nonce_bytes,
        &leaf_spki_sha256,
        &receipt_pubkey_sha256,
    );

    let Some(quote_turn) = state
        .proof
        .pacer
        .turn(QuoteKind::Attestation, QUOTE_WAIT)
        .await
    else {
        return json_response(
            429,
            &json!({
                "error": "quote_busy",
                "detail": "The quote turn did not come within the wait window.",
                "nonce": nonce,
                "timestamp": utc_now(),
            }),
        );
    };
    // Fetch evidence from AA agent
    let encoded_runtime_data = std::str::from_utf8(&report_data)
        .expect("report data is hex ASCII")
        .to_string();
    let evidence_url = format!(
        "{}?runtime_data={}",
        state.config.aa_evidence_url, encoded_runtime_data
    );

    let evidence_result = state
        .http_client
        .get(&evidence_url)
        .header("Accept", "application/json")
        .timeout(std::time::Duration::from_secs(15))
        .send()
        .await;

    let (raw_bytes, content_type, upstream_status) = match evidence_result {
        Ok(resp) => {
            let status = resp.status().as_u16();
            let ct = resp
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("application/octet-stream")
                .to_string();

            if !resp.status().is_success() {
                let error_body = resp.text().await.unwrap_or_default();
                return json_response(
                    502,
                    &json!({
                        "error": "attestation-agent-http-error",
                        "upstream_status": status,
                        "upstream_body": error_body,
                        "nonce": nonce,
                        "aa_evidence_url": evidence_url,
                        "timestamp": utc_now(),
                    }),
                );
            }

            match resp.bytes().await {
                Ok(b) => (b.to_vec(), ct, status),
                Err(e) => {
                    return json_response(
                        502,
                        &json!({
                            "error": "attestation-agent-http-error",
                            "detail": e.to_string(),
                            "nonce": nonce,
                            "aa_evidence_url": evidence_url,
                            "timestamp": utc_now(),
                        }),
                    );
                }
            }
        }
        Err(e) => {
            // Check if it's a status error
            if let Some(status) = e.status() {
                return json_response(
                    502,
                    &json!({
                        "error": "attestation-agent-http-error",
                        "upstream_status": status.as_u16(),
                        "upstream_body": e.to_string(),
                        "nonce": nonce,
                        "aa_evidence_url": evidence_url,
                        "timestamp": utc_now(),
                    }),
                );
            }
            return json_response(
                502,
                &json!({
                    "error": "attestation-agent-unreachable",
                    "detail": e.to_string(),
                    "nonce": nonce,
                    "aa_evidence_url": evidence_url,
                    "timestamp": utc_now(),
                }),
            );
        }
    };
    drop(quote_turn);

    // Parse evidence as JSON (if valid)
    let evidence_json: Option<Value> = std::str::from_utf8(&raw_bytes)
        .ok()
        .and_then(|s| serde_json::from_str(s).ok())
        .filter(|v: &Value| v.is_object());

    // Base64 encode raw evidence
    let evidence_payload_b64 =
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &raw_bytes);

    let mut claims = json!({});
    let mut token_claims = json!({
        "claims_root": null,
        "measurement": null,
        "error": null,
    });
    let mut token_measurement_mismatch = false;

    if let Some(ref ej) = evidence_json {
        // Fetch KBS token claims
        token_claims = attestation::fetch_kbs_token_claims(&state).await;

        // Extract claims
        let supplemental = token_claims.get("claims_root").filter(|v| v.is_object());
        claims = attestation::extract_claims(
            ej,
            supplemental,
            &state.config.attestation_profile,
            &state.config.attestation_workload_container,
        );

        // Check for measurement mismatch
        let evidence_measurement = claims.get("measurement").and_then(|v| v.as_str());
        let token_measurement = token_claims.get("measurement").and_then(|v| v.as_str());
        let source = claims.get("source").and_then(|v| v.as_str());

        if source == Some("aa_token")
            && evidence_measurement.is_some()
            && token_measurement.is_some()
            && evidence_measurement != token_measurement
        {
            token_measurement_mismatch = true;
            claims["source"] = json!("none");
            claims["workload"] = json!({
                "container_name": null,
                "image_reference_attested": null,
                "image_digest_attested": null,
                "namespace": null,
                "service_account": null,
                "init_data_hash": null,
            });
        }
    }

    // Build identity
    let workload = claims.get("workload").cloned().unwrap_or(json!({}));
    let full_identity = json!({
        "attested": {
            "image_reference": workload.get("image_reference_attested"),
            "image_digest": workload.get("image_digest_attested"),
            "namespace": workload.get("namespace"),
            "service_account": workload.get("service_account"),
            "init_data_hash": workload.get("init_data_hash"),
            "source": claims.get("source"),
        },
        "configured": {
            "image_reference": or_null(&state.config.attestation_workload_image),
            "image_digest": attestation::digest_from_image_ref(&state.config.attestation_workload_image),
        },
    });

    let identity = json!({
        "attested": full_identity.get("attested"),
    });

    let server_verification = build_server_verification(
        &full_identity,
        &claims,
        &Some(nonce.clone()),
        &state.config.attestation_policy_sha256,
    );

    // Build claims_meta matching Python exactly
    let evidence_measurement = claims.get("measurement").and_then(|v| v.as_str());
    let token_measurement_val = token_claims.get("measurement").and_then(|v| v.as_str());
    let aa_token_measurement_matches_evidence = match (evidence_measurement, token_measurement_val)
    {
        (Some(em), Some(tm)) => Value::Bool(em == tm),
        _ => Value::Null,
    };

    let payload = json!({
        "version": "1",
        "timestamp": utc_now(),
        "attestation_type": state.config.attestation_profile,
        "runtime_class": state.config.attestation_runtime_class,
        "nonce": nonce,
        "runtime_data_binding": {
            "scheme": "enclava-report-data-v1",
            "domain": domain,
            "leaf_spki_sha256": hex_lower(&leaf_spki_sha256),
            "receipt_pubkey_sha256": hex_lower(&receipt_pubkey_sha256),
        },
        "evidence": {
            "format": if evidence_json.is_some() { "coco-attestation-report" } else { "opaque" },
            "payload_b64": evidence_payload_b64,
            "json": evidence_json,
            "content_type": content_type,
            "upstream_status": upstream_status,
        },
        "endorsements": build_endorsement_metadata(&state.config),
        "claims": claims,
        "claims_meta": {
            "aa_token_error": token_claims.get("error"),
            "aa_token_measurement": token_claims.get("measurement"),
            "aa_token_measurement_matches_evidence": aa_token_measurement_matches_evidence,
            "aa_token_measurement_mismatch": token_measurement_mismatch,
        },
        "identity": identity,
        "server_verification": server_verification,
        "policy": build_policy_metadata(&state.config),
    });

    json_response(200, &payload)
}

/// GET /cdh/resource/{*path}
pub async fn cdh_resource(State(state): State<AppState>, Path(path): Path<String>) -> Response {
    let cache_key = path.trim_start_matches('/');

    // CDH passthrough: single attempt, no retry. This path serves generic
    // CDH resource reads; it must not inherit the bridged owner-seed
    // window, and transport failures are never failure-cached (kbs.rs), so
    // the next passthrough re-attempts upstream.
    match kbs::fetch_kbs_resource(&state, cache_key, None).await {
        Ok((body, content_type, status)) => bytes_response(status, body, &content_type),
        Err((_status, error_json)) => json_response(502, &error_json),
    }
}

pub async fn initialize_ownership_state(state: &AppState) {
    if !(state.ownership.is_password_mode() || state.ownership.is_auto_unlock_mode()) {
        return;
    }

    let mut unclaimed_polls: usize = 0;
    let mut error_attempts: usize = 0;
    // Wall-clock bound on the error-retry span. Initialized on the FIRST
    // error, not at loop entry: time spent in (even slow) successful
    // unclaimed polls must not shorten the error-retry window.
    let mut error_deadline: Option<tokio::time::Instant> = None;
    // Hard bound on the whole sequence, set before the first refresh:
    // slow-but-successful unclaimed polls restart the error window, so the
    // sum of every refresh and retry clamps to this deadline.
    let startup_deadline = tokio::time::Instant::now()
        + std::time::Duration::from_millis(OWNER_SEED_STARTUP_TOTAL_DEADLINE_MS);
    loop {
        // Independent budgets: unclaimed polls and error retries count
        // separately, so neither ordering of results shortens the other's
        // budget. Every in-flight refresh is capped by the per-refresh cap —
        // including the first, pre-error attempt — so a stalling upstream
        // (connections accepted, requests never answered) cannot stretch
        // startup past the bound even before any error has been returned;
        // once the error budget is set it binds tighter via min().
        let force_refresh = unclaimed_polls + error_attempts > 0;
        let attempt_cap = tokio::time::Instant::now()
            + std::time::Duration::from_millis(OWNER_SEED_STARTUP_REFRESH_CAP_MS);
        let refresh_deadline = match error_deadline {
            Some(budget) => attempt_cap.min(budget),
            None => attempt_cap,
        }
        .min(startup_deadline);
        let refreshed = match tokio::time::timeout_at(
            refresh_deadline,
            refresh_ownership_state(state, force_refresh, kbs::FetchRetryBudget::Bridged),
        )
        .await
        {
            Ok(result) => result,
            Err(_deadline_exceeded) => Err(OwnershipError::OwnerSeedUnavailable(
                "startup_refresh_timed_out".to_string(),
            )),
        };
        match refreshed {
            Ok(_) => {
                // A successful refresh ends the current error episode:
                // drop the error deadline so later unclaimed polls cannot
                // be failed by a stale timeout (the next error starts a
                // fresh window; the attempt counters still bound totals).
                error_deadline = None;
                if !state.ownership.is_unclaimed() {
                    return;
                }
                if state.config.owner_ciphertext_backend != "kbs-resource"
                    || unclaimed_polls + 1 >= OWNER_SEED_STARTUP_RECHECK_ATTEMPTS
                {
                    return;
                }
                tokio::time::sleep(
                    std::time::Duration::from_millis(OWNER_SEED_STARTUP_RECHECK_DELAY_MS).min(
                        startup_deadline.saturating_duration_since(tokio::time::Instant::now()),
                    ),
                )
                .await;
                unclaimed_polls += 1;
            }
            Err(err) => {
                let now = tokio::time::Instant::now();
                let deadline = {
                    let error_window = error_deadline.get_or_insert(
                        now + std::time::Duration::from_millis(
                            OWNER_SEED_STARTUP_ERROR_DEADLINE_MS,
                        ),
                    );
                    (*error_window).min(startup_deadline)
                };
                if state.config.owner_ciphertext_backend == "kbs-resource"
                    && error_attempts + 1 < OWNER_SEED_STARTUP_ERROR_ATTEMPTS
                    && now < deadline
                {
                    let next_retry =
                        now + std::time::Duration::from_millis(OWNER_SEED_STARTUP_ERROR_DELAY_MS);
                    tokio::time::sleep_until(next_retry.min(deadline)).await;
                    error_attempts += 1;
                    continue;
                }
                state.ownership.set_ownership_error(&err);
                return;
            }
        }
    }
}

/// Restores the re-probeable error latch if the recovery section of
/// `unlock` is cancelled (client disconnect / handler future dropped)
/// while the ownership machine still holds THIS recovery's bare
/// `Unlocking` reservation — without it, a cancelled request would strand
/// the instance in `Unlocking` with nothing in flight (recovery cannot
/// re-enter, unlock rejects `not_locked`, claim is blocked). The
/// generation check keeps it a no-op against any other owner of an
/// `Unlocking` state: every successful claim outcome either transitions
/// the state off `Unlocking` or advances the generation, so the guard
/// only ever fires on our still-bare (unhanded-off) reservation.
struct RecoveryCancelGuard {
    ownership: std::sync::Arc<crate::ownership::OwnershipGuard>,
    generation: u64,
}

impl Drop for RecoveryCancelGuard {
    fn drop(&mut self) {
        self.ownership
            .restore_reprobeable_error_if_unlocking(self.generation);
    }
}

/// POST /unlock, POST /.well-known/confidential/unlock.
pub async fn unlock(
    State(state): State<AppState>,
    Json(mut payload): Json<UnlockRequest>,
) -> Response {
    let mut password = take_secret_bytes(&mut payload.password);

    if !state.ownership.requires_manual_unlock() {
        return json_response(404, &json!({"error": "not_found"}));
    }
    if let Some(refresh_failed) = maybe_refresh_unclaimed_state(&state).await {
        return refresh_failed;
    }
    if state.ownership.is_unclaimed() {
        return json_response(409, &json!({"error": "unclaimed", "state": "unclaimed"}));
    }

    if password.is_empty() {
        return json_response(400, &json!({"error": "password_required"}));
    }

    // A latched `owner_seed_unavailable` error is an environmental failure
    // (KBS session or reachability), not an ownership fact: re-probe so the
    // operator's unlock retry can recover without a pod reboot. The
    // reservation is atomic (Error -> Unlocking under the ownership lock),
    // so concurrent requests cannot both own the recovery, and it shares
    // the unlock attempt budget: an unauthenticated caller must not be able
    // to trigger unlimited KBS round trips through the latched state.
    let mut recovery_owned = false;
    if state.ownership.error_is_reprobeable() {
        match state.ownership.begin_recovery_from_error() {
            Err(OwnershipError::RateLimited) => return rate_limited_response(),
            Err(_) => {
                // Another request owns the recovery (state already
                // reserved) or the latch cleared: fall through to the
                // normal path, which rejects non-Locked states.
            }
            Ok(generation) => {
                recovery_owned = true;
                // If this request is cancelled (client disconnect) while a
                // refresh is in flight, restore the re-probeable latch
                // instead of stranding the reservation. The generation
                // check makes it a no-op against any other owner of an
                // `Unlocking` state (see the guard's docs).
                let _recovery_guard = RecoveryCancelGuard {
                    ownership: state.ownership.clone(),
                    generation,
                };
                // One retry after a session-flavored failure: the first
                // refresh can repair the KBS session mid-flight (the probe
                // re-attests) and only the second read succeeds.
                let mut refreshed =
                    refresh_ownership_state(&state, true, kbs::FetchRetryBudget::Bridged).await;
                if refreshed.is_err() {
                    refreshed =
                        refresh_ownership_state(&state, true, kbs::FetchRetryBudget::Bridged).await;
                }
                match refreshed {
                    Ok(observation) => match state
                        .ownership
                        .claim_recovered_state(generation, observation)
                    {
                        RecoveryClaim::UnlockReservation => {
                            // Our refresh recovered to Locked and the claim
                            // already took the unlock reservation for THIS
                            // request under one lock - a concurrent /unlock
                            // cannot slip in between and be clobbered. Fall
                            // through to the spawn section.
                        }
                        RecoveryClaim::Unclaimed => {
                            // The seed is gone (e.g. torn down while the
                            // error was latched) and the claim applied the
                            // claimable transition.
                            return json_response(
                                409,
                                &json!({"error": "unclaimed", "state": "unclaimed"}),
                            );
                        }
                        RecoveryClaim::Conflict => {
                            // The state moved on to another owner (a
                            // concurrent request's unlock reservation or a
                            // completed unlock): nothing was changed here.
                            let current_state = state
                                .ownership
                                .state_json()
                                .get("state")
                                .and_then(Value::as_str)
                                .unwrap_or("unknown")
                                .to_string();
                            return json_response(
                                409,
                                &json!({"error": "not_locked", "state": current_state}),
                            );
                        }
                    },
                    Err(err) => {
                        // Restore the latch so later retries can re-probe.
                        state.ownership.set_ownership_error(&err);
                        return json_response(
                            409,
                            &json!({"error": "not_locked", "state": "error"}),
                        );
                    }
                }
                // Fall-through (reservation claimed): the generation
                // mismatch makes the guard a no-op from here on — the
                // reservation now belongs to this request and the spawn
                // section below owns its lifetime.
            }
        }
    }

    // The recovery path already took its unlock reservation atomically in
    // `claim_recovered_state`; a normal request charges the budget here.
    let begin_result = if !recovery_owned {
        state.ownership.begin_unlock_attempt()
    } else {
        Ok(())
    };
    if let Err(err) = begin_result {
        return match err {
            OwnershipError::RateLimited => rate_limited_response(),
            OwnershipError::NotLocked => {
                let current_state = state
                    .ownership
                    .state_json()
                    .get("state")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown")
                    .to_string();
                json_response(409, &json!({"error": "not_locked", "state": current_state}))
            }
            OwnershipError::TornDown => json_response(
                423,
                &json!({
                    "error": "locked",
                    "state": "locked",
                    "message": "Pod is locked. POST /unlock with password to proceed.",
                }),
            ),
            _ => json_response(
                500,
                &json!({"error": "unlock_failed", "detail": err.to_string(), "state": "error"}),
            ),
        };
    }

    if state.config.instance_id.is_empty() {
        state.ownership.set_error("configuration_error");
        return json_response(
            500,
            &json!({"error": "configuration_error", "state": "error"}),
        );
    }

    let task_state = state.clone();
    tokio::spawn(async move {
        if task_state.ownership.is_password_mode() || task_state.ownership.is_auto_unlock_mode() {
            let _ = unlock_password_mode(&task_state, &mut password).await;
        } else {
            let _ = unlock_level1_mode(&task_state, &mut password);
        }
    });
    json_response(202, &json!({"state": "unlocking"}))
}

fn unlock_level1_mode(state: &AppState, password: &mut Zeroizing<Vec<u8>>) -> Response {
    let key = match state
        .ownership
        .derive_luks_key(password, &state.config.instance_id)
    {
        Ok(key) => key,
        Err(err) => {
            state.ownership.set_ownership_error(&err);
            return json_response(
                500,
                &json!({"error": "unlock_failed", "detail": err.to_string(), "state": "error"}),
            );
        }
    };

    if let Err(err) = state.ownership.write_handoff_key(&key) {
        state.ownership.set_ownership_error(&err);
        return json_response(
            500,
            &json!({"error": "unlock_failed", "detail": err.to_string(), "state": "error"}),
        );
    }

    let outcome = match state
        .ownership
        .poll_handoff_result(unlock_poll_timeout_seconds())
    {
        Ok(outcome) => outcome,
        Err(err) => {
            state.ownership.set_ownership_error(&err);
            return json_response(
                500,
                &json!({"error": "unlock_failed", "detail": err.to_string(), "state": "error"}),
            );
        }
    };

    render_level1_handoff_outcome(state, outcome)
}

async fn unlock_password_mode(state: &AppState, password: &mut Zeroizing<Vec<u8>>) -> Response {
    let wrap_key = match state
        .ownership
        .derive_password_wrap_key(password, &state.config.instance_id)
    {
        Ok(key) => key,
        Err(err) => {
            state.ownership.set_ownership_error(&err);
            return json_response(
                500,
                &json!({"error": "unlock_failed", "detail": err.to_string(), "state": "error"}),
            );
        }
    };

    let owner_seed_resource =
        match load_owner_seed_material_with_revalidation(state, kbs::FetchRetryBudget::Bridged)
            .await
        {
            Ok(material) => match material.encrypted {
                Some(resource) => resource,
                None if material.sealed.is_some() => {
                    // Fail closed: an owner seed still exists as a legacy sealed
                    // copy. It must never become claimable or be replaced by a
                    // fresh seed; mnemonic recovery is the way back.
                    state.ownership.set_locked();
                    return json_response(
                        409,
                        &json!({"error": "owner_seed_recovery_required", "state": "locked"}),
                    );
                }
                None => {
                    state.ownership.set_unclaimed();
                    return json_response(
                        409,
                        &json!({"error": "unclaimed", "state": "unclaimed"}),
                    );
                }
            },
            Err(err) => {
                state.ownership.set_ownership_error(&err);
                return json_response(
                    500,
                    &json!({"error": "unlock_failed", "detail": err.to_string(), "state": "error"}),
                );
            }
        };

    let owner_seed = match state
        .ownership
        .decrypt_owner_seed(&owner_seed_resource, &wrap_key)
    {
        Ok(owner_seed) => owner_seed,
        Err(OwnershipError::WrongPassword) => {
            state.ownership.set_locked_after_retry();
            return json_response(200, &json!({"error": "wrong_password", "state": "locked"}));
        }
        Err(err) => {
            state.ownership.set_ownership_error(&err);
            return json_response(
                500,
                &json!({"error": "unlock_failed", "detail": err.to_string(), "state": "error"}),
            );
        }
    };

    match unlock_owner_seed_material(state, &owner_seed).await {
        Ok(warning) => {
            emit_signed_owner_audit_event(
                state,
                &owner_seed,
                "unlock",
                json!({
                    "auto_unlock_enabled": false,
                    "warning": warning.clone(),
                }),
            );
            match warning {
                None => json_response(200, &json!({"state": "unlocked"})),
                Some(warning) => {
                    json_response(200, &json!({"state": "unlocked", "warning": warning}))
                }
            }
        }
        Err(OwnershipError::WrongPassword) => {
            state.ownership.set_locked_after_retry();
            json_response(200, &json!({"error": "wrong_password", "state": "locked"}))
        }
        Err(err) => {
            state.ownership.set_ownership_error(&err);
            let detail = match &err {
                OwnershipError::Store(detail) => detail.clone(),
                _ => err.to_string(),
            };
            json_response(
                500,
                &json!({"error": "unlock_failed", "detail": detail, "state": "error"}),
            )
        }
    }
}

fn render_level1_handoff_outcome(state: &AppState, outcome: HandoffOutcome) -> Response {
    match outcome {
        HandoffOutcome::Unlocked => {
            state.ownership.set_unlocked();
            json_response(200, &json!({"state": "unlocked"}))
        }
        HandoffOutcome::WrongPassword => {
            if let Err(err) = state.ownership.clear_handoff_retry_files() {
                state.ownership.set_ownership_error(&err);
                return json_response(
                    500,
                    &json!({"error": "unlock_failed", "detail": err.to_string(), "state": "error"}),
                );
            }
            state.ownership.set_locked_after_retry();
            json_response(200, &json!({"error": "wrong_password", "state": "locked"}))
        }
        HandoffOutcome::Fatal(message) => {
            state.ownership.set_error(message.clone());
            json_response(
                500,
                &json!({"error": "unlock_failed", "detail": message, "state": "error"}),
            )
        }
        HandoffOutcome::Timeout => {
            state.ownership.set_error("unlock_timeout");
            json_response(500, &json!({"error": "unlock_timeout", "state": "error"}))
        }
    }
}

async fn unlock_owner_seed_material(
    state: &AppState,
    owner_seed: &[u8; 32],
) -> Result<Option<String>, OwnershipError> {
    if !state.config.enclava_init_unlock_socket.trim().is_empty() {
        return unlock_owner_seed_via_init_socket(state, owner_seed).await;
    }

    let slots = owner_seed_handoff_slots(state);
    let owner_keys = Zeroizing::new(state.ownership.derive_owner_volume_keys(owner_seed)?);
    state
        .ownership
        .write_password_handoff_keys_for_slots(&owner_keys, &slots)?;
    let outcome = state
        .ownership
        .poll_password_handoff_result_for_slots(&slots, unlock_poll_timeout_seconds())?;
    render_password_handoff_outcome(state, outcome)
}

async fn unlock_owner_seed_via_init_socket(
    state: &AppState,
    owner_seed: &[u8; 32],
) -> Result<Option<String>, OwnershipError> {
    let timeout = std::time::Duration::from_secs(unlock_poll_timeout_seconds());
    if enclava_init_ready_file_is_ready(state).await? {
        state.ownership.set_unlocked();
        return Ok(None);
    }

    hand_owner_seed_to_init(state, owner_seed, timeout).await
}

/// Send `owner_seed` to init and report success only once init accepts it.
async fn hand_owner_seed_to_init(
    state: &AppState,
    owner_seed: &[u8; 32],
    timeout: std::time::Duration,
) -> Result<Option<String>, OwnershipError> {
    request_owner_seed_unlock(state, owner_seed, timeout).await?;
    // Scope the ready watch to THIS reservation: a later claim, recovery or
    // unlock bumps `unlock_generation`, so the watcher's completion cannot
    // overwrite a reservation that has since been taken.
    let generation = state.ownership.current_unlock_generation();
    state.ownership.set_unlocked();
    spawn_enclava_init_ready_watch(state.clone(), timeout, generation);
    Ok(None)
}

async fn request_owner_seed_unlock(
    state: &AppState,
    owner_seed: &[u8; 32],
    timeout: std::time::Duration,
) -> Result<(), OwnershipError> {
    let path = state.config.enclava_init_unlock_socket.trim();
    let mut stream = connect_init_unlock_socket(path, timeout).await?;
    let request = format!("owner-seed-v1:{}\n", URL_SAFE_NO_PAD.encode(owner_seed));
    stream.write_all(request.as_bytes()).await.map_err(|err| {
        OwnershipError::UnlockAmbiguous(format!("enclava_init_unlock_socket_write_failed:{err}"))
    })?;

    let mut reader = TokioBufReader::new(stream);
    let mut reply = String::new();
    let read = tokio::time::timeout(timeout, reader.read_line(&mut reply))
        .await
        .map_err(|_| {
            OwnershipError::UnlockAmbiguous("enclava_init_unlock_socket_read_timeout".to_string())
        })?
        .map_err(|err| {
            OwnershipError::UnlockAmbiguous(format!("enclava_init_unlock_socket_read_failed:{err}"))
        })?;
    if read == 0 {
        return Err(OwnershipError::UnlockAmbiguous(
            "enclava_init_unlock_socket_closed".to_string(),
        ));
    }

    let reply = reply.trim_end_matches(['\r', '\n']);
    if reply == "OK" {
        return Ok(());
    }
    if let Some(reason) = reply.strip_prefix("ERR ") {
        return Err(OwnershipError::Store(format!(
            "enclava_init_unlock_failed:{reason}"
        )));
    }
    Err(OwnershipError::Store(format!(
        "enclava_init_unlock_unexpected_reply:{reply}"
    )))
}

async fn verify_owner_seed_for_recovery(
    state: &AppState,
    owner_seed: &[u8; 32],
    restore_unclaimed_on_failure: bool,
) -> Result<bool, OwnershipError> {
    if state.config.enclava_init_unlock_socket.trim().is_empty()
        || state.config.enclava_init_ready_file.trim().is_empty()
    {
        return Ok(false);
    }
    if enclava_init_ready_file_is_ready(state).await? {
        return Ok(false);
    }
    if state.ownership.begin_recovery_verification().is_err() {
        return Ok(false);
    }

    let timeout = std::time::Duration::from_secs(unlock_poll_timeout_seconds());
    if let Err(err) = clear_enclava_init_error_for_recovery(state).await {
        if restore_unclaimed_on_failure {
            state.ownership.set_unclaimed_preserving_attempts();
        } else {
            state.ownership.set_locked_after_retry();
        }
        return Err(err);
    }
    if let Err(err) = request_owner_seed_unlock(state, owner_seed, timeout).await {
        if !matches!(err, OwnershipError::UnlockAmbiguous(_)) {
            if restore_unclaimed_on_failure {
                state.ownership.set_unclaimed_preserving_attempts();
            } else {
                state.ownership.set_locked_after_retry();
            }
        }
        return Err(err);
    }

    match wait_for_enclava_init_ready(state, timeout).await {
        Ok(()) => Ok(true),
        Err(OwnershipError::Timeout) => {
            // Init accepted this request's seed. Keep the attempt reserved and
            // observe a late ready result instead of making recovery retryable.
            spawn_recovery_init_ready_watch(state.clone(), timeout);
            Err(OwnershipError::Timeout)
        }
        Err(OwnershipError::Store(detail))
            if detail == "enclava_init_ready_file_read_failed"
                || detail == "enclava_init_error_file_read_failed" =>
        {
            Err(OwnershipError::UnlockAmbiguous(detail))
        }
        Err(err) => {
            if restore_unclaimed_on_failure {
                state.ownership.set_unclaimed_preserving_attempts();
            } else {
                state.ownership.set_locked_after_retry();
            }
            Err(err)
        }
    }
}

async fn clear_enclava_init_error_for_recovery(state: &AppState) -> Result<(), OwnershipError> {
    let error_file = state.config.enclava_init_error_file.trim();
    if error_file.is_empty() {
        return Ok(());
    }
    match tokio::fs::remove_file(error_file).await {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(OwnershipError::Store(
            "enclava_init_error_file_clear_failed".to_string(),
        )),
    }
}

async fn enclava_init_ready_file_is_ready(state: &AppState) -> Result<bool, OwnershipError> {
    let ready_file = state.config.enclava_init_ready_file.trim();
    if ready_file.is_empty() {
        return Ok(false);
    }
    match tokio::fs::read_to_string(ready_file).await {
        Ok(value) => Ok(value.trim() == "ready"),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(OwnershipError::Store(
            "enclava_init_ready_file_read_failed".to_string(),
        )),
    }
}

fn spawn_enclava_init_ready_watch(
    state: AppState,
    timeout: std::time::Duration,
    generation: Option<u64>,
) {
    let ready_file = state.config.enclava_init_ready_file.trim();
    let error_file = state.config.enclava_init_error_file.trim();
    if ready_file.is_empty() && error_file.is_empty() {
        return;
    }

    tokio::spawn(async move {
        match wait_for_enclava_init_ready(&state, timeout).await {
            // Re-affirm unlocked only while the reservation that spawned this
            // watch still owns the state; a later claim or unlock has a newer
            // generation and must not be overwritten.
            Ok(()) => {
                if let Some(generation) = generation {
                    state.ownership.set_unlocked_if_generation(generation);
                } else {
                    state.ownership.set_unlocked();
                }
            }
            Err(err) => state.ownership.set_error(err.to_string()),
        }
    });
}

fn spawn_recovery_init_ready_watch(state: AppState, timeout: std::time::Duration) {
    tokio::spawn(async move {
        match wait_for_enclava_init_ready(&state, timeout).await {
            Ok(()) => state
                .ownership
                .set_error("recovery_persistence_requires_restart"),
            Err(err) => state.ownership.set_error(err.to_string()),
        }
    });
}

/// Bound on how far ACME cooldown markers may extend an init-ready watch
/// beyond its original timeout. Mirrors enclava-init's own certificate-
/// phase bound plus slack for the post-deadline retry attempt, so a
/// correctly functioning wait always outlasts the workload's own limit.
const ACME_COOLDOWN_MAX_EXTENSION: std::time::Duration =
    std::time::Duration::from_secs(4 * 60 * 60 + 600);

/// Grace added to a marker's retry deadline before the watch may time
/// out, so the broker retry the deadline precedes can complete.
const ACME_COOLDOWN_GRACE: std::time::Duration = std::time::Duration::from_secs(180);

/// Bound on the cooldown marker size; the marker is a four-field JSON
/// document and anything larger is treated as absent.
const MAX_ACME_COOLDOWN_MARKER_BYTES: u64 = 4 * 1024;

/// Parsed init cooldown marker — the non-terminal
/// `{"error":"acme_rate_limited","terminal":false,"retry_after":<rfc3339>,
/// "retry_after_unix":<secs>}` contract written by enclava-init while it
/// honors a broker rate-limit deadline inside the certificate phase.
struct AcmeCooldown {
    retry_after: String,
    retry_after_unix: u64,
}

/// Parse the marker fail-closed: only the exact non-terminal
/// `acme_rate_limited` contract with a bounded future deadline counts.
/// Anything else — unknown codes, terminal markers, malformed JSON, or
/// elapsed/out-of-horizon deadlines — yields no watch extension.
fn parse_acme_cooldown_marker(
    body: &[u8],
    now_unix: u64,
    horizon_unix: u64,
) -> Option<AcmeCooldown> {
    let parsed: serde_json::Value = serde_json::from_slice(body).ok()?;
    if parsed.get("error")?.as_str()? != "acme_rate_limited" {
        return None;
    }
    if parsed.get("terminal").and_then(|value| value.as_bool()) != Some(false) {
        return None;
    }
    let retry_after_unix = parsed.get("retry_after_unix")?.as_u64()?;
    if retry_after_unix <= now_unix || retry_after_unix > horizon_unix {
        return None;
    }
    let retry_after = parsed
        .get("retry_after")
        .and_then(|value| value.as_str())
        .filter(|value| value.len() <= 64)?
        .to_string();
    Some(AcmeCooldown {
        retry_after,
        retry_after_unix,
    })
}

/// Read the init ACME cooldown marker if one currently describes a live,
/// bounded wait. Best-effort observability: any unreadable or unusable
/// file behaves as no marker, never as an error.
async fn read_acme_cooldown(state: &AppState) -> Option<AcmeCooldown> {
    let path = state.config.enclava_init_acme_cooldown_file.trim();
    if path.is_empty() {
        return None;
    }
    let metadata = match tokio::fs::metadata(path).await {
        Ok(metadata) => metadata,
        Err(_) => return None,
    };
    if !metadata.is_file() || metadata.len() > MAX_ACME_COOLDOWN_MARKER_BYTES {
        return None;
    }
    let body = match tokio::fs::read(path).await {
        Ok(body) => body,
        Err(_) => return None,
    };
    let now_unix = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    parse_acme_cooldown_marker(
        &body,
        now_unix,
        now_unix + ACME_COOLDOWN_MAX_EXTENSION.as_secs(),
    )
}

async fn wait_for_enclava_init_ready(
    state: &AppState,
    timeout: std::time::Duration,
) -> Result<(), OwnershipError> {
    let ready_file = state.config.enclava_init_ready_file.trim();
    if ready_file.is_empty() {
        return Ok(());
    }
    let error_file = state.config.enclava_init_error_file.trim();
    let started = Instant::now();
    let mut deadline = started + timeout;

    loop {
        match tokio::fs::read_to_string(ready_file).await {
            Ok(value) if value.trim() == "ready" => {
                return Ok(());
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => {
                return Err(OwnershipError::Store(
                    "enclava_init_ready_file_read_failed".to_string(),
                ));
            }
        }

        if !error_file.is_empty() {
            let failure = match probe_init_error_file(error_file).await {
                InitErrorFileProbe::Absent => None,
                InitErrorFileProbe::Unreadable => {
                    // Keep this distinct from a recorded init failure: recovery
                    // treats an unobservable init state as ambiguous.
                    Some(OwnershipError::Store(
                        "enclava_init_error_file_read_failed".to_string(),
                    ))
                }
                InitErrorFileProbe::Oversized => {
                    // Successfully read but out-of-contract content: a recorded
                    // generic init failure, so recovery keeps its locked/
                    // unclaimed retry semantics instead of a restart-required
                    // ambiguous observation.
                    Some(OwnershipError::Store(
                        BootstrapInitError::generic().ownership_detail(),
                    ))
                }
                InitErrorFileProbe::Loaded(bytes) => {
                    // Only the fixed-vocabulary safe code is carried; the raw
                    // error-file content is never forwarded anywhere.
                    Some(OwnershipError::Store(
                        parse_bootstrap_init_error(&bytes).ownership_detail(),
                    ))
                }
            };
            if let Some(err) = failure {
                // Readiness is the FINAL observation: if init finished while
                // the error file was being probed, success wins over the
                // now-stale recorded failure.
                if enclava_init_ready_file_is_ready(state).await == Ok(true) {
                    return Ok(());
                }
                return Err(err);
            }
        }

        // An active ACME certificate cooldown is a bounded wait, not a
        // failure: extend the watch to the marker's deadline (plus retry
        // grace), capped at the absolute extension bound. Without this a
        // legitimate certificate-phase wait would surface as a terminal
        // unlock_timeout ownership error.
        if let Some(cooldown) = read_acme_cooldown(state).await {
            let now_unix = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|value| value.as_secs())
                .unwrap_or(0);
            let remaining = cooldown.retry_after_unix.saturating_sub(now_unix);
            let candidate =
                Instant::now() + std::time::Duration::from_secs(remaining) + ACME_COOLDOWN_GRACE;
            let absolute_cap = started + ACME_COOLDOWN_MAX_EXTENSION;
            if candidate > deadline {
                deadline = candidate.min(absolute_cap);
            }
        }

        let now = Instant::now();
        if now >= deadline {
            return Err(OwnershipError::Timeout);
        }
        tokio::time::sleep(std::time::Duration::from_millis(100).min(deadline - now)).await;
    }
}

async fn connect_init_unlock_socket(
    path: &str,
    timeout: std::time::Duration,
) -> Result<tokio::net::UnixStream, OwnershipError> {
    let deadline = Instant::now() + timeout;

    loop {
        let err = match tokio::net::UnixStream::connect(path).await {
            Ok(stream) => return Ok(stream),
            Err(err) => err,
        };

        let now = Instant::now();
        if now >= deadline {
            return Err(OwnershipError::Store(format!(
                "enclava_init_unlock_socket_connect_failed:{err}"
            )));
        }
        tokio::time::sleep(std::time::Duration::from_millis(50).min(deadline - now)).await;
    }
}

async fn finalize_rewrapped_owner_seed(
    state: &AppState,
    owner_seed: &[u8; 32],
) -> Result<Option<String>, OwnershipError> {
    if state.ownership.is_unlocked() {
        let slots = owner_seed_handoff_slots(state);
        state
            .ownership
            .clear_password_handoff_retry_files_for_slots(&slots)?;
        state.ownership.set_unlocked();
        return Ok(None);
    }
    unlock_owner_seed_material(state, owner_seed).await
}

fn render_password_handoff_outcome(
    state: &AppState,
    outcome: HandoffOutcome,
) -> Result<Option<String>, OwnershipError> {
    match outcome {
        HandoffOutcome::Unlocked => {
            state.ownership.set_unlocked();
            Ok(None)
        }
        HandoffOutcome::WrongPassword => Err(OwnershipError::WrongPassword),
        HandoffOutcome::Fatal(message) => {
            let detail = match message.split_once(':') {
                Some((slot, reason))
                    if slot == SIGNAL_APP_DATA_SLOT || slot == SIGNAL_TLS_DATA_SLOT =>
                {
                    format!("{slot}_unlock_failed:{reason}")
                }
                _ => message,
            };
            Err(OwnershipError::Store(detail))
        }
        HandoffOutcome::Timeout => Err(OwnershipError::Timeout),
    }
}

#[cfg(test)]
fn unlock_poll_timeout_seconds() -> u64 {
    1
}

#[cfg(not(test))]
fn unlock_poll_timeout_seconds() -> u64 {
    crate::ownership::HANDOFF_DEFAULT_TIMEOUT_SECONDS
}

pub async fn bootstrap_challenge(
    State(state): State<AppState>,
    body: axum::body::Bytes,
) -> Response {
    // D1 (cap#404): a body-less challenge POST must mint a claim challenge
    // whatever the Content-Type header. Under axum 0.8.9 `Option<Json<T>>`
    // answers 400 for an empty body sent with `Content-Type: application/json`
    // and 415 for a non-JSON content type, so the raw body is read here: an
    // empty body is the legacy claim shape (purpose None), a non-empty body
    // is parsed for `purpose`, and a body that is not valid JSON for the
    // request shape or carries an unknown purpose answers 400.
    let purpose_value = if body.is_empty() {
        None
    } else {
        match serde_json::from_slice::<BootstrapChallengeRequest>(&body) {
            Ok(request) => Some(request.purpose),
            Err(_) => {
                return json_response(
                    400,
                    &json!({"error": "bootstrap_challenge_purpose_invalid"}),
                );
            }
        }
    };
    let Some(purpose) = BootstrapChallengePurpose::parse(
        purpose_value
            .as_ref()
            .and_then(|purpose| purpose.as_deref()),
    ) else {
        return json_response(
            400,
            &json!({"error": "bootstrap_challenge_purpose_invalid"}),
        );
    };
    if !state.ownership.requires_manual_unlock() {
        return json_response(404, &json!({"error": "not_found"}));
    }
    if let Some(refresh_failed) = maybe_refresh_unclaimed_state(&state).await {
        return refresh_failed;
    }
    // Claim challenges exist only while unclaimed; re-export challenges only
    // once ownership exists to re-export from.
    match purpose {
        BootstrapChallengePurpose::Claim if !state.ownership.is_unclaimed() => {
            return json_response(
                409,
                &json!({"error": "already_claimed", "state": state.ownership.state_json()}),
            );
        }
        BootstrapChallengePurpose::ExportMnemonic if state.ownership.is_unclaimed() => {
            return json_response(
                409,
                &json!({"error": "unclaimed", "state": state.ownership.state_json()}),
            );
        }
        _ => {}
    }

    let identity = fetch_ownership_identity(&state).await;
    if identity.bootstrap_owner_pubkey_hash.is_none() {
        return json_response(
            409,
            &json!({"error": "bootstrap_owner_pubkey_hash_missing", "claims_error": identity.claims_error}),
        );
    }

    let mut challenge_bytes = [0u8; 32];
    if let Err(err) = SysRng.try_fill_bytes(&mut challenge_bytes) {
        return json_response(
            500,
            &json!({"error": "challenge_entropy_unavailable", "detail": err.to_string()}),
        );
    }
    let challenge_b64 = URL_SAFE_NO_PAD.encode(challenge_bytes);
    let expires_at = Instant::now()
        + std::time::Duration::from_secs(state.config.ownership_challenge_ttl_seconds as u64);
    record_bootstrap_challenge(&state, challenge_b64.clone(), expires_at, purpose);

    json_response(
        200,
        &json!({
            "instance_id": state.config.instance_id,
            "challenge": challenge_b64,
            "nonce": challenge_b64,
            "purpose": purpose.name(),
            "expires_in_seconds": state.config.ownership_challenge_ttl_seconds,
        }),
    )
}

/// Ends a first claim's reservation when the request ends without a
/// completed init handoff (an error response, or the handler future dropped
/// on client disconnect): back to `Unclaimed` before the envelope is stored,
/// `Locked` afterwards. Once the claim moved the state on, the drop is a
/// no-op.
struct FirstClaimReservation {
    ownership: std::sync::Arc<crate::ownership::OwnershipGuard>,
    generation: u64,
    envelope_stored: bool,
}

impl Drop for FirstClaimReservation {
    fn drop(&mut self) {
        if self.envelope_stored {
            self.ownership.lock_first_claim(self.generation);
        } else {
            self.ownership.release_first_claim(self.generation);
        }
    }
}

pub async fn bootstrap_claim(
    State(state): State<AppState>,
    Json(mut payload): Json<BootstrapClaimRequest>,
) -> Response {
    if !state.ownership.requires_manual_unlock() {
        return json_response(404, &json!({"error": "not_found"}));
    }
    if let Some(refresh_failed) = maybe_refresh_unclaimed_state(&state).await {
        return refresh_failed;
    }
    if !state.ownership.is_unclaimed() {
        return json_response(
            409,
            &json!({"error": "already_claimed", "state": state.ownership.state_json()}),
        );
    }
    if payload.password.trim().is_empty() {
        return json_response(400, &json!({"error": "password_required"}));
    }

    if let Err(response) = verify_bootstrap_proof(
        &state,
        &payload.challenge,
        &payload.bootstrap_pubkey,
        &payload.signature,
        BootstrapChallengePurpose::Claim,
    )
    .await
    {
        return response;
    }

    // Overlapping first-claim requests are answered one at a time: the
    // request that takes the reservation runs, any other gets 409. Only a
    // request whose challenge and signature have been checked takes it, so
    // one that fails those checks never holds it. It is kept until init has
    // the owner seed. If this request ends before its envelope is stored,
    // the instance stays claimable; afterwards it is locked.
    let Some(generation) = state.ownership.begin_first_claim() else {
        return json_response(
            409,
            &json!({"error": "already_claimed", "state": state.ownership.state_json()}),
        );
    };
    let mut reservation = FirstClaimReservation {
        ownership: state.ownership.clone(),
        generation,
        envelope_stored: false,
    };

    let mut password = take_secret_bytes(&mut payload.password);
    let wrap_key = match state
        .ownership
        .derive_password_wrap_key(&mut password, &state.config.instance_id)
    {
        Ok(key) => key,
        Err(err) => {
            return json_response(
                500,
                &json!({"error": "claim_failed", "detail": err.to_string()}),
            )
        }
    };

    let mut owner_seed = [0u8; 32];
    if let Err(err) = SysRng.try_fill_bytes(&mut owner_seed) {
        return json_response(
            500,
            &json!({"error": "claim_failed", "detail": format!("owner_seed_entropy_unavailable:{err}")}),
        );
    }
    let owner_seed = Zeroizing::new(owner_seed);
    let encrypted = match state.ownership.encrypt_owner_seed(&owner_seed, &wrap_key) {
        Ok(encrypted) => encrypted,
        Err(err) => {
            return json_response(
                500,
                &json!({"error": "claim_failed", "detail": err.to_string()}),
            )
        }
    };

    // A ready init already runs on a seed, which cannot be this newly
    // generated one: store nothing.
    let init_socket = !state.config.enclava_init_unlock_socket.trim().is_empty();
    if init_socket {
        match enclava_init_ready_file_is_ready(&state).await {
            Ok(false) => {}
            Ok(true) => {
                return json_response(
                    409,
                    &json!({"error": "claim_failed", "detail": "enclava_init_already_ready"}),
                );
            }
            Err(err) => {
                return json_response(
                    500,
                    &json!({"error": "claim_failed", "detail": err.to_string()}),
                );
            }
        }
    }

    // The envelope counts as possibly stored from the moment the create is
    // started: a request dropped while its PUT is in flight may still have
    // written, and only `Locked` is safe then. An error return that provably
    // wrote nothing resets it below. `/unlock`'s revalidation returns a
    // truly absent seed to `Unclaimed`.
    reservation.envelope_stored = true;
    match create_owner_seed_envelope(&state, &encrypted).await {
        Ok(EnvelopeCreate::Created) => {}
        Ok(EnvelopeCreate::AlreadyExists) => {
            // Owner seed material is already stored: a first claim never
            // replaces it. Only this request's own reservation becomes
            // locked; a state another request has moved on is left as it is.
            state.ownership.lock_first_claim(generation);
            return json_response(
                409,
                &json!({"error": "already_claimed", "state": state.ownership.state_json()}),
            );
        }
        Err(err) => {
            // On the KBS backend only the PUT's own errors (`kbs_workload_put_`)
            // may have stored the envelope; every earlier stage (pre-read,
            // token, receipt) wrote nothing. Other backends treat any create
            // error as possibly stored, as before.
            if state.config.owner_ciphertext_backend == "kbs-resource" {
                reservation.envelope_stored = matches!(
                    &err,
                    OwnershipError::Store(detail) if detail.starts_with("kbs_workload_put_")
                );
            }
            return json_response(
                500,
                &json!({"error": "claim_failed", "detail": err.to_string()}),
            );
        }
    }

    // Over the init socket, always send this seed: a ready file alone does
    // not say that init accepted it.
    let handoff = if init_socket {
        let timeout = std::time::Duration::from_secs(unlock_poll_timeout_seconds());
        hand_owner_seed_to_init(&state, &owner_seed, timeout).await
    } else {
        unlock_owner_seed_material(&state, &owner_seed).await
    };
    match handoff {
        Ok(warning) => {
            let mnemonic = state
                .ownership
                .owner_seed_mnemonic(&owner_seed)
                .unwrap_or_default();
            let owner_pubkey = state
                .ownership
                .owner_public_key_b64url(&owner_seed)
                .unwrap_or_default();
            emit_signed_owner_audit_event(
                &state,
                &owner_seed,
                "claim",
                json!({
                    "auto_unlock_enabled": false,
                    "owner_public_key": owner_pubkey.clone(),
                    "warning": warning.clone(),
                }),
            );
            json_response(
                200,
                &json!({
                    "status": "CLAIM_ACCEPTED",
                    "state": "unlocked",
                    "owner_public_key": owner_pubkey,
                    "owner_seed_mnemonic": mnemonic,
                    "warning": warning,
                }),
            )
        }
        Err(err) => {
            // The reservation is still this request's, so the error cannot
            // replace another request's state.
            state.ownership.set_ownership_error(&err);
            json_response(
                500,
                &json!({"error": "claim_failed", "detail": err.to_string(), "state": "error"}),
            )
        }
    }
}

/// Attested, tenant-authenticated recovery-mnemonic re-export over the
/// ownership channel (enclava-labs/cap#404).
///
/// The claim response is the only delivery of the one-time mnemonic; when it
/// is lost after the TEE committed ownership (a transport cut at the wrong
/// instant), the owner previously had no way to re-obtain it. This re-derives
/// the mnemonic from the escrowed owner-seed envelope and delivers it over the
/// same attested, SPKI-pinned channel, authenticated at the claim's authority
/// level: a fresh single-use challenge signed by the bootstrap key pinned in
/// the workload identity, PLUS the unlock password that unwraps the envelope.
/// Either factor alone is weaker than the claim; together they match it.
///
/// The envelope is read, never rewritten, so a re-export cannot race or alter
/// ownership state. Every export is rate-limited with the other secret
/// operations (it must never become a password oracle) and audited like
/// `change_password`.
pub async fn bootstrap_mnemonic_export(
    State(state): State<AppState>,
    Json(mut payload): Json<BootstrapMnemonicExportRequest>,
) -> Response {
    if !state.ownership.requires_manual_unlock() {
        return json_response(404, &json!({"error": "not_found"}));
    }
    // Share the secret-operation attempt budget with unlock / change-password
    // / recover: the password check below must be as brute-forceable as the
    // others and no more.
    if let Some(response) = begin_rate_limited_secret_operation(&state) {
        return response;
    }
    // D6 (cap#404): accept exactly what unlock and change_password accept -
    // `is_empty()`, no trim. A whitespace-only password can be the real one
    // (change_password can set it, unlock accepts it); trimming here would
    // refuse the owner's correct password and close the recovery path.
    if payload.password.is_empty() {
        return json_response(400, &json!({"error": "password_required"}));
    }

    if let Err(response) = verify_bootstrap_proof(
        &state,
        &payload.challenge,
        &payload.bootstrap_pubkey,
        &payload.signature,
        BootstrapChallengePurpose::ExportMnemonic,
    )
    .await
    {
        return response;
    }

    if let Some(refresh_failed) = maybe_refresh_unclaimed_state(&state).await {
        return refresh_failed;
    }
    if state.ownership.is_unclaimed() {
        return json_response(409, &json!({"error": "unclaimed", "state": "unclaimed"}));
    }
    let material =
        match load_owner_seed_material_with_revalidation(&state, kbs::FetchRetryBudget::Bridged)
            .await
        {
            Ok(material) => material,
            Err(err) => {
                return json_response(
                    500,
                    &json!({"error": "mnemonic_export_failed", "detail": err.to_string()}),
                );
            }
        };
    let Some(encrypted) = material.encrypted.as_ref() else {
        // Ownership exists but no password envelope to re-derive from (a
        // legacy sealed-only app, or seed material lost): there is no source
        // left to export from, and no new seed may be minted here.
        return json_response(
            409,
            &json!({"error": "owner_seed_envelope_missing", "state": state.ownership.state_json()}),
        );
    };

    let mut password = take_secret_bytes(&mut payload.password);
    let wrap_key = match state
        .ownership
        .derive_password_wrap_key(&mut password, &state.config.instance_id)
    {
        Ok(key) => key,
        Err(err) => {
            return json_response(
                500,
                &json!({"error": "mnemonic_export_failed", "detail": err.to_string()}),
            );
        }
    };
    let owner_seed = match state.ownership.decrypt_owner_seed(encrypted, &wrap_key) {
        Ok(seed) => seed,
        Err(OwnershipError::WrongPassword) => {
            return json_response(401, &json!({"error": "wrong_password"}))
        }
        Err(err) => {
            return json_response(
                500,
                &json!({"error": "mnemonic_export_failed", "detail": err.to_string()}),
            );
        }
    };

    let mnemonic = match state.ownership.owner_seed_mnemonic(&owner_seed) {
        Ok(mnemonic) => mnemonic,
        Err(err) => {
            return json_response(
                500,
                &json!({"error": "mnemonic_export_failed", "detail": err.to_string()}),
            );
        }
    };
    let owner_pubkey = state
        .ownership
        .owner_public_key_b64url(&owner_seed)
        .unwrap_or_default();
    emit_signed_owner_audit_event(
        &state,
        &owner_seed,
        "export_mnemonic",
        json!({ "owner_public_key": owner_pubkey.clone() }),
    );
    json_response(
        200,
        &json!({
            "status": "MNEMONIC_EXPORTED",
            "owner_public_key": owner_pubkey,
            "owner_seed_mnemonic": mnemonic,
        }),
    )
}

pub async fn change_password(
    State(state): State<AppState>,
    Json(mut payload): Json<ChangePasswordRequest>,
) -> Response {
    let mut old_password = take_secret_bytes(&mut payload.old_password);
    let mut new_password = take_secret_bytes(&mut payload.new_password);
    if old_password.is_empty() || new_password.is_empty() {
        return json_response(400, &json!({"error": "password_required"}));
    }
    if let Some(response) = begin_rate_limited_secret_operation(&state) {
        return response;
    }

    let material =
        match load_owner_seed_material_with_revalidation(&state, kbs::FetchRetryBudget::Bridged)
            .await
        {
            Ok(material) if material.encrypted.is_some() => material,
            Ok(_) => {
                return json_response(409, &json!({"error": "unclaimed", "state": "unclaimed"}))
            }
            Err(err) => {
                return json_response(
                    500,
                    &json!({"error": "change_password_failed", "detail": err.to_string()}),
                )
            }
        };

    let old_wrap_key = match state
        .ownership
        .derive_password_wrap_key(&mut old_password, &state.config.instance_id)
    {
        Ok(key) => key,
        Err(err) => {
            return json_response(
                500,
                &json!({"error": "change_password_failed", "detail": err.to_string()}),
            )
        }
    };
    let owner_seed = match state.ownership.decrypt_owner_seed(
        material.encrypted.as_ref().expect("encrypted present"),
        &old_wrap_key,
    ) {
        Ok(seed) => seed,
        Err(OwnershipError::WrongPassword) => {
            return json_response(401, &json!({"error": "wrong_password"}))
        }
        Err(err) => {
            return json_response(
                500,
                &json!({"error": "change_password_failed", "detail": err.to_string()}),
            )
        }
    };
    let new_wrap_key = match state
        .ownership
        .derive_password_wrap_key(&mut new_password, &state.config.instance_id)
    {
        Ok(key) => key,
        Err(err) => {
            return json_response(
                500,
                &json!({"error": "change_password_failed", "detail": err.to_string()}),
            )
        }
    };
    let encrypted = match state
        .ownership
        .encrypt_owner_seed(&owner_seed, &new_wrap_key)
    {
        Ok(encrypted) => encrypted,
        Err(err) => {
            return json_response(
                500,
                &json!({"error": "change_password_failed", "detail": err.to_string()}),
            )
        }
    };

    if let Err(err) = update_owner_seed_material(
        &state,
        EscrowValueUpdate::Set(&encrypted),
        EscrowValueUpdate::Keep,
        true,
    )
    .await
    {
        // The envelope was erased between the load above and this write (a
        // completed teardown): the rewrap has nothing to replace, so refuse
        // with the same missing-seed answer the load gives.
        if let OwnershipError::OwnerSeedUnavailable(detail) = &err {
            if detail == "owner_seed_envelope_missing" {
                return json_response(409, &json!({"error": "unclaimed", "state": "unclaimed"}));
            }
        }
        return json_response(
            500,
            &json!({"error": "change_password_failed", "detail": err.to_string()}),
        );
    }

    emit_signed_owner_audit_event(
        &state,
        &owner_seed,
        "change_password",
        json!({
            "auto_unlock_enabled": false,
            "owner_public_key": state
                .ownership
                .owner_public_key_b64url(&owner_seed)
                .unwrap_or_default(),
        }),
    );
    json_response(200, &json!({"status": "password_changed"}))
}

/// POST /recover, POST /.well-known/confidential/recover.
///
/// The recovery runs as its own task, so it reaches its final ownership state
/// when the handler future is dropped on client disconnect. Once init has the
/// owner seed, the earlier state can no longer be restored.
pub async fn recover(
    State(state): State<AppState>,
    Json(payload): Json<RecoverRequest>,
) -> Response {
    tokio::spawn(run_recovery(state, payload))
        .await
        .unwrap_or_else(|_| json_response(500, &json!({"error": "recover_failed"})))
}

async fn run_recovery(state: AppState, mut payload: RecoverRequest) -> Response {
    if payload.new_password.trim().is_empty() || payload.mnemonic.trim().is_empty() {
        return json_response(400, &json!({"error": "mnemonic_and_password_required"}));
    }
    if let Some(response) = begin_rate_limited_secret_operation(&state) {
        return response;
    }

    let owner_seed = match state
        .ownership
        .owner_seed_from_mnemonic(payload.mnemonic.as_str())
    {
        Ok(seed) => seed,
        Err(err) => {
            return json_response(
                400,
                &json!({"error": "mnemonic_invalid", "detail": err.to_string()}),
            )
        }
    };
    let had_envelope =
        match load_owner_seed_material_with_revalidation(&state, kbs::FetchRetryBudget::Bridged)
            .await
        {
            // Owner material is the encrypted envelope OR a legacy sealed
            // copy — the same test `create_owner_seed_envelope` uses to
            // refuse a create. A sealed-only guest keeps the mnemonic-only
            // recovery path; requiring the claim proof there would strand
            // it (claim challenges are minted only in `Unclaimed`).
            Ok(material) => material.encrypted.is_some() || material.sealed.is_some(),
            Err(err) => {
                return json_response(
                    500,
                    &json!({"error": "recover_failed", "detail": err.to_string()}),
                )
            }
        };
    // With no owner-seed envelope this recovery would CREATE one, so it must
    // prove the same bootstrap key `bootstrap/claim` requires; with an
    // envelope the mnemonic alone stays sufficient, as before.
    if !had_envelope {
        if let Err(response) = verify_bootstrap_proof(
            &state,
            payload.challenge.as_deref().unwrap_or_default(),
            payload.bootstrap_pubkey.as_deref().unwrap_or_default(),
            payload.signature.as_deref().unwrap_or_default(),
            BootstrapChallengePurpose::Claim,
        )
        .await
        {
            return response;
        }
    }
    // Validate and build the replacement envelope before asking init to unlock.
    // Configuration or KDF failures must not have workload side effects.
    let mut new_password = take_secret_bytes(&mut payload.new_password);
    let wrap_key = match state
        .ownership
        .derive_password_wrap_key(&mut new_password, &state.config.instance_id)
    {
        Ok(key) => key,
        Err(err) => {
            return json_response(
                500,
                &json!({"error": "recover_failed", "detail": err.to_string()}),
            )
        }
    };
    let encrypted = match state.ownership.encrypt_owner_seed(&owner_seed, &wrap_key) {
        Ok(encrypted) => encrypted,
        Err(err) => {
            return json_response(
                500,
                &json!({"error": "recover_failed", "detail": err.to_string()}),
            )
        }
    };

    let restore_unclaimed_on_verification_failure = state.ownership.is_unclaimed() && !had_envelope;

    match verify_owner_seed_for_recovery(
        &state,
        &owner_seed,
        restore_unclaimed_on_verification_failure,
    )
    .await
    {
        Ok(true) => {}
        Ok(false) => {
            return json_response(
                409,
                &json!({
                    "error": "recover_verification_unavailable",
                    "detail": "recovery_requires_locked_init_verifier"
                }),
            );
        }
        Err(OwnershipError::Store(detail))
            if detail == "enclava_init_unlock_failed:wrong_password" =>
        {
            return json_response(
                400,
                &json!({"error": "mnemonic_invalid", "detail": "owner_seed_mismatch"}),
            );
        }
        Err(OwnershipError::UnlockAmbiguous(detail)) => {
            state
                .ownership
                .set_error("recovery_verification_ambiguous_restart_required");
            return json_response(
                500,
                &json!({
                    "error": "recover_failed",
                    "detail": detail,
                    "retry": "restart_required"
                }),
            );
        }
        Err(err) => {
            return json_response(
                500,
                &json!({"error": "recover_failed", "detail": err.to_string()}),
            );
        }
    }
    if let Err(err) = update_owner_seed_material(
        &state,
        EscrowValueUpdate::Set(&encrypted),
        EscrowValueUpdate::Keep,
        false,
    )
    .await
    {
        state
            .ownership
            .set_error("recovery_persistence_requires_restart");
        return json_response(
            500,
            &json!({
                "error": "recover_failed",
                "detail": err.to_string(),
                "retry": "restart_required"
            }),
        );
    }

    match finalize_rewrapped_owner_seed(&state, &owner_seed).await {
        Ok(warning) => {
            let owner_pubkey = state
                .ownership
                .owner_public_key_b64url(&owner_seed)
                .unwrap_or_default();
            emit_signed_owner_audit_event(
                &state,
                &owner_seed,
                "recover",
                json!({
                    "auto_unlock_enabled": false,
                    "owner_public_key": owner_pubkey.clone(),
                    "warning": warning.clone(),
                }),
            );
            json_response(
                200,
                &json!({"status": "recovered", "state": "unlocked", "owner_public_key": owner_pubkey, "warning": warning}),
            )
        }
        Err(err) => {
            state.ownership.set_ownership_error(&err);
            json_response(
                500,
                &json!({"error": "recover_failed", "detail": err.to_string(), "state": "error"}),
            )
        }
    }
}

/// POST /enable-auto-unlock — auto-unlock is hard-disabled. The refusal
/// happens before any secret is read, written, or rate-limit charged, in
/// every ownership mode, on both this route and its
/// /.well-known/confidential alias.
pub async fn enable_auto_unlock() -> Response {
    json_response(403, &json!({"error": "auto_unlock_disabled"}))
}

pub async fn disable_auto_unlock(
    State(state): State<AppState>,
    Json(mut payload): Json<UnlockRequest>,
) -> Response {
    let mut password = take_secret_bytes(&mut payload.password);
    if password.is_empty() {
        return json_response(400, &json!({"error": "password_required"}));
    }
    if let Some(response) = begin_rate_limited_secret_operation(&state) {
        return response;
    }
    let material =
        match load_owner_seed_material_with_revalidation(&state, kbs::FetchRetryBudget::Bridged)
            .await
        {
            Ok(material) if material.encrypted.is_some() => material,
            Ok(_) => {
                return json_response(409, &json!({"error": "unclaimed", "state": "unclaimed"}))
            }
            Err(err) => {
                return json_response(
                    500,
                    &json!({"error": "disable_auto_unlock_failed", "detail": err.to_string()}),
                )
            }
        };
    let wrap_key = match state
        .ownership
        .derive_password_wrap_key(&mut password, &state.config.instance_id)
    {
        Ok(key) => key,
        Err(err) => {
            return json_response(
                500,
                &json!({"error": "disable_auto_unlock_failed", "detail": err.to_string()}),
            )
        }
    };
    let owner_seed = match state.ownership.decrypt_owner_seed(
        material.encrypted.as_ref().expect("encrypted present"),
        &wrap_key,
    ) {
        Ok(seed) => seed,
        Err(err) => {
            return match err {
                OwnershipError::WrongPassword => {
                    json_response(401, &json!({"error": "wrong_password"}))
                }
                _ => json_response(
                    500,
                    &json!({"error": "disable_auto_unlock_failed", "detail": err.to_string()}),
                ),
            };
        }
    };
    if let Err(err) = update_owner_seed_material(
        &state,
        EscrowValueUpdate::Keep,
        EscrowValueUpdate::Remove,
        false,
    )
    .await
    {
        return json_response(
            500,
            &json!({"error": "disable_auto_unlock_failed", "detail": err.to_string()}),
        );
    }
    emit_signed_owner_audit_event(
        &state,
        &owner_seed,
        "disable_auto_unlock",
        json!({
            "auto_unlock_enabled": false,
            "owner_public_key": state
                .ownership
                .owner_public_key_b64url(&owner_seed)
                .unwrap_or_default(),
        }),
    );
    json_response(200, &json!({"status": "auto_unlock_disabled"}))
}

// ---------------------------------------------------------------------------
// CAP config management handlers
// ---------------------------------------------------------------------------

/// Fire-and-forget metadata sync: tells the CAP API which config keys exist
/// on this instance. Sends key names only (never values).
fn spawn_config_metadata_sync(
    http_client: &reqwest::Client,
    api_url: &str,
    instance_id: &str,
    key: &str,
    action: &str,
    org_id: &str,
    app_id: &str,
) {
    if api_url.is_empty() {
        return;
    }
    let sync_url = format!("{api_url}/internal/apps/{instance_id}/config/sync");
    let body = serde_json::json!({
        "key": key,
        "action": action,
        "org_id": org_id,
        "app_id": app_id,
    });
    let client = http_client.clone();
    tokio::spawn(async move {
        for attempt in 0..2u8 {
            let result = client
                .post(&sync_url)
                .json(&body)
                .timeout(std::time::Duration::from_secs(10))
                .send()
                .await;
            match result {
                Ok(resp) if resp.status().is_success() => return,
                Ok(resp) => {
                    eprintln!(
                        "{{\"event\":\"config_metadata_sync_failed\",\"attempt\":{attempt},\"status\":{},\"url\":\"{sync_url}\"}}",
                        resp.status().as_u16()
                    );
                }
                Err(e) => {
                    eprintln!(
                        "{{\"event\":\"config_metadata_sync_error\",\"attempt\":{attempt},\"error\":\"{e}\",\"url\":\"{sync_url}\"}}"
                    );
                }
            }
            if attempt == 0 {
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            }
        }
    });
}

/// PUT /config/{key} -- write a config value to the encrypted filesystem.
/// JWT-authenticated via ConfigAuth extractor (requires config:write scope).
pub async fn config_put(
    State(state): State<AppState>,
    crate::jwt::ConfigAuth(claims): crate::jwt::ConfigAuth,
    Path(key): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    if let Err(response) = require_config_storage_ready(&state).await {
        return response;
    }
    let _generation_guard = match enforce_config_generation(&state, claims.deployment_generation) {
        Ok(guard) => guard,
        Err(error) => return config_generation_rejection(error),
    };
    let config_dir = std::path::Path::new(&state.config.cap_config_dir);
    let config_options =
        crate::config_store::ConfigStoreOptions::with_file_gid(state.config.cap_config_file_gid);
    match crate::config_store::write_config_with_options(config_dir, &key, &body, config_options) {
        Ok(()) => {
            // Write config-ready sentinel after first successful config write (CONF-04)
            if let Err(e) =
                crate::config_store::write_ready_sentinel_with_options(config_dir, config_options)
            {
                eprintln!("{{\"event\":\"config_ready_sentinel_failed\",\"error\":\"{e}\"}}");
            }
            spawn_config_metadata_sync(
                &state.http_client,
                &state.config.cap_api_url,
                &state.config.instance_id,
                &key,
                "set",
                &claims.org_id,
                &claims.app_id,
            );
            json_response(200, &json!({"status": "ok", "key": key}))
        }
        Err(crate::config_store::ConfigStoreError::InvalidKeyName(detail)) => {
            json_response(400, &json!({"error": "invalid_key_name", "detail": detail}))
        }
        Err(e) => json_response(
            500,
            &json!({"error": "config_write_failed", "detail": e.to_string()}),
        ),
    }
}

/// GET /config -- list all config key names (never values).
/// JWT-authenticated via ConfigAuth extractor (requires config:write scope).
pub async fn config_list(
    State(state): State<AppState>,
    crate::jwt::ConfigAuth(_claims): crate::jwt::ConfigAuth,
) -> Response {
    let config_dir = std::path::Path::new(&state.config.cap_config_dir);
    match crate::config_store::list_config_keys(config_dir) {
        Ok(keys) => json_response(200, &json!({"keys": keys})),
        Err(e) => json_response(
            500,
            &json!({"error": "config_list_failed", "detail": e.to_string()}),
        ),
    }
}

/// DELETE /config/{key} -- remove a config key from the encrypted filesystem.
/// JWT-authenticated via ConfigAuth extractor (requires config:write scope).
pub async fn config_delete(
    State(state): State<AppState>,
    crate::jwt::ConfigAuth(claims): crate::jwt::ConfigAuth,
    Path(key): Path<String>,
) -> Response {
    if let Err(response) = require_config_storage_ready(&state).await {
        return response;
    }
    let _generation_guard = match enforce_config_generation(&state, claims.deployment_generation) {
        Ok(guard) => guard,
        Err(error) => return config_generation_rejection(error),
    };
    let config_dir = std::path::Path::new(&state.config.cap_config_dir);
    match crate::config_store::delete_config(config_dir, &key) {
        Ok(existed) => {
            spawn_config_metadata_sync(
                &state.http_client,
                &state.config.cap_api_url,
                &state.config.instance_id,
                &key,
                "delete",
                &claims.org_id,
                &claims.app_id,
            );
            json_response(
                200,
                &json!({"status": "ok", "key": key, "existed": existed}),
            )
        }
        Err(crate::config_store::ConfigStoreError::InvalidKeyName(detail)) => {
            json_response(400, &json!({"error": "invalid_key_name", "detail": detail}))
        }
        Err(e) => json_response(
            500,
            &json!({"error": "config_delete_failed", "detail": e.to_string()}),
        ),
    }
}

fn enforce_config_generation(
    state: &AppState,
    token_generation: Option<i64>,
) -> Result<
    crate::generation_fence::ConfigGenerationGuard,
    crate::generation_fence::GenerationFenceError,
> {
    let config_dir = std::path::Path::new(&state.config.cap_config_dir);
    crate::generation_fence::admit_and_hold(config_dir, token_generation)
}

fn config_generation_rejection(error: crate::generation_fence::GenerationFenceError) -> Response {
    match error {
        crate::generation_fence::GenerationFenceError::Superseded {
            token_generation,
            accepted_generation,
        } => json_response(
            403,
            &json!({
                "error": "config_generation_superseded",
                "detail": "config token deployment_generation is older than the generation this TEE has already accepted",
                "token_generation": token_generation,
                "accepted_generation": accepted_generation,
            }),
        ),
        crate::generation_fence::GenerationFenceError::Invalid => json_response(
            401,
            &json!({
                "error": "invalid_deployment_generation",
                "detail": "config token deployment_generation must be non-negative",
            }),
        ),
        error => json_response(
            500,
            &json!({"error": "config_generation_fence_failed", "detail": error.to_string()}),
        ),
    }
}

async fn require_config_storage_ready(state: &AppState) -> Result<(), Response> {
    if state.config.enclava_init_ready_file.trim().is_empty() {
        return Ok(());
    }
    match enclava_init_ready_file_is_ready(state).await {
        Ok(true) => Ok(()),
        Ok(false) => Err(json_response(
            423,
            &json!({
                "error": "init_not_ready",
                "detail": "enclava-init has not finished preparing decrypted config storage"
            }),
        )),
        Err(err) => Err(json_response(
            500,
            &json!({
                "error": "init_ready_check_failed",
                "detail": err.to_string()
            }),
        )),
    }
}

/// POST /teardown -- delete owner ciphertext from KBS (seed-encrypted and seed-sealed).
/// JWT-authenticated via TeardownAuth extractor (requires teardown scope).
pub async fn teardown(
    State(state): State<AppState>,
    crate::jwt::TeardownAuth(claims): crate::jwt::TeardownAuth,
) -> Response {
    // Teardown calls run one at a time: the serializer is held from before
    // the latch is taken until the response is built, so two calls can never
    // interleave their KBS deletes and latch writes.
    let _serial = state.ownership.teardown_serial().lock().await;
    // The latch is taken under the ownership lock before any KBS write: it
    // refuses while a claim, recovery or unlock reservation is in flight and
    // then fences every later owner-seed write for the life of this process.
    // A call that finds the latch already set shares it but never clears it:
    // only the call that took the latch releases it on failure.
    let start = state.ownership.begin_teardown();
    if start == crate::ownership::TeardownStart::Refused {
        return json_response(
            423,
            &json!({
                "error": "locked",
                "state": "locked",
                "message": "Pod is locked. POST /unlock with password to proceed.",
            }),
        );
    }
    let now = utc_now();
    let instance_id = &state.config.instance_id;
    let mut deleted = Vec::new();
    let mut errors = Vec::new();

    // Delete seed-encrypted (required). A NotFound from the workload-resource
    // DELETE itself means a prior teardown already erased it (CAP retries
    // after transport timeouts) — the desired end state. The distinction is
    // typed: only the DELETE's own absence response counts, so an
    // attestation-fetch failure or any other upstream error still fails.
    match kbs::delete_kbs_workload_resource(&state, &state.config.owner_seed_encrypted_kbs_path)
        .await
    {
        Ok(_erased) => deleted.push("seed-encrypted"),
        Err(e) => errors.push(format!("seed-encrypted:{e}")),
    }

    // Delete seed-sealed (best effort -- absent is OK since not all modes use it)
    match kbs::delete_kbs_workload_resource(&state, &state.config.owner_seed_sealed_kbs_path).await
    {
        Ok(_erased) => deleted.push("seed-sealed"),
        Err(e) => errors.push(format!("seed-sealed:{e}")),
    }

    // Audit log
    eprintln!(
        "{{\"event\":\"teardown\",\"version\":\"{}\",\"timestamp\":\"{now}\",\"instance_id\":\"{instance_id}\",\"org_id\":\"{}\",\"app_id\":\"{}\",\"deleted\":{},\"errors\":{}}}",
        crate::ownership::OWNER_AUDIT_EVENT_VERSION,
        claims.org_id,
        claims.app_id,
        serde_json::to_string(&deleted).unwrap_or_default(),
        serde_json::to_string(&errors).unwrap_or_default(),
    );

    if errors.is_empty() {
        json_response(
            200,
            &json!({
                "status": "teardown_complete",
                "deleted": deleted,
                "instance_id": instance_id,
            }),
        )
    } else {
        // Only a call that took the latch releases it: `deleted` may be
        // non-empty here, so a latched retry answering 500 must keep the
        // earlier call's latch rather than reopen owner-seed writes.
        if start == crate::ownership::TeardownStart::NewlyLatched {
            state.ownership.clear_teardown();
        }
        json_response(
            500,
            &json!({
                "error": "teardown_partial_failure",
                "errors": errors,
                "deleted": deleted,
                "instance_id": instance_id,
            }),
        )
    }
}

/// POST /receipts/sign -- sign an in-TEE lifecycle receipt.
///
/// This endpoint is ownership-gated by the global middleware, so password-mode
/// workloads cannot issue lifecycle receipts until storage is unlocked. The
/// response shape is the Trustee workload-resource request envelope minus the
/// optional `value` bytes, which the caller supplies on rekey.
pub async fn sign_receipt(
    State(state): State<AppState>,
    Json(request): Json<SignReceiptRequest>,
) -> Response {
    match state.receipt_signer.sign(request) {
        Ok(response) => json_response(
            200,
            &serde_json::to_value(response).unwrap_or_else(|_| json!({"error": "encode_failed"})),
        ),
        Err(err) => receipt_error_response(err),
    }
}

/// Fallback handler for unmatched routes.
pub async fn not_found(req: axum::extract::Request) -> Response {
    let path = req.uri().path().to_string();
    json_response(
        404,
        &json!({
            "error": "not_found",
            "path": path,
            "supported_paths": ["/health", "/v1/attestation/info", "/v1/attestation", "/status", "/.well-known/confidential/logs"],
        }),
    )
}

/// GET /.well-known/confidential/logs -- proxy encrypted tenant log frames.
///
/// The TEE hostname routes to attestation-proxy so CAP can reach confidential
/// control endpoints before tenant ingress is ready. The actual log relay runs
/// in enclava-init on the shared pod loopback and returns encrypted frames only.
pub async fn encrypted_logs(State(state): State<AppState>, RawQuery(query): RawQuery) -> Response {
    let mut url = state.config.log_relay_url.clone();
    if let Some(query) = query.as_deref().filter(|query| !query.is_empty()) {
        url.push('?');
        url.push_str(query);
    }

    let upstream = match state.http_client.get(url).send().await {
        Ok(upstream) => upstream,
        Err(_) => {
            return json_response(502, &json!({"error": "encrypted_log_stream_unavailable"}));
        }
    };
    let status = upstream.status();
    if !status.is_success() {
        return json_response(
            status.as_u16(),
            &json!({"error": "encrypted_log_stream_unavailable"}),
        );
    }

    let mut response = HttpResponse::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/x-ndjson")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from_stream(upstream.bytes_stream()))
        .unwrap()
        .into_response();
    response.headers_mut().insert(
        "x-enclava-log-format",
        HeaderValue::from_static("encrypted-jsonl; version=enclava-log-frame-v1"),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attestation::AaTokenCache;
    use crate::config::Config;
    use crate::kbs::KbsCacheEntry;
    use crate::ownership::{
        OwnershipGuard, OWNER_SEED_ENVELOPE_VERSION, SIGNAL_APP_DATA_SLOT, SIGNAL_ERROR_FILE,
        SIGNAL_KEY_FILE, SIGNAL_TLS_DATA_SLOT, SIGNAL_UNLOCKED_FILE,
    };
    use aes_gcm::aead::{Aead, KeyInit};
    use aes_gcm::{Aes256Gcm, Nonce};
    use axum::body::Bytes;
    use axum::extract::{Path as AxumPath, Query as AxumQuery, State as AxumState};
    use axum::http::{HeaderMap, StatusCode};
    use axum::response::IntoResponse;
    use axum::routing::{get, put};
    use axum::Router;
    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as BASE64_URL_SAFE_NO_PAD;
    use ed25519_dalek::{Signer, SigningKey};
    use jsonwebtoken::jwk::{
        AlgorithmParameters, CommonParameters, Jwk, KeyAlgorithm, OctetKeyParameters, OctetKeyType,
    };
    use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
    use serde_json::json;
    use std::collections::{BTreeSet, HashMap};
    use std::fs;
    use std::net::SocketAddr;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use std::time::{SystemTime, UNIX_EPOCH};
    use tokio::sync::RwLock;
    use tokio::time::{sleep, Duration};

    async fn wait_for_ownership_state(state: &AppState, expected: &str) -> Value {
        for _ in 0..200 {
            let body = state.ownership.state_json();
            if body.get("state").and_then(Value::as_str) == Some(expected) {
                return body;
            }
            sleep(Duration::from_millis(10)).await;
        }
        state.ownership.state_json()
    }

    #[test]
    fn proof_rate_limits_before_quote_generation() {
        let mut rate = ProofRate::default();
        let source = "192.0.2.1".parse().unwrap();
        let now = Instant::now();
        for _ in 0..PROOF_PER_SOURCE_PER_MINUTE {
            assert!(rate.allow(source, now).is_ok());
        }
        assert!(rate.allow(source, now).is_err());
        assert!(rate.allow(source, now + Duration::from_secs(61)).is_ok());
    }

    #[test]
    fn proof_enforces_global_rate_across_sources() {
        let mut rate = ProofRate::default();
        let now = Instant::now();
        for source in 0..PROOF_GLOBAL_PER_MINUTE {
            assert!(rate
                .allow(
                    IpAddr::from([198, 18, (source >> 8) as u8, source as u8]),
                    now
                )
                .is_ok());
        }
        assert!(rate.allow(IpAddr::from([198, 51, 100, 1]), now).is_err());
    }

    #[test]
    fn proof_rate_limit_reports_when_the_refusing_window_frees() {
        let mut rate = ProofRate::default();
        let source = "192.0.2.1".parse().unwrap();
        let start = Instant::now();
        assert!(rate.allow(source, start).is_ok());
        for _ in 1..PROOF_PER_SOURCE_PER_MINUTE {
            assert!(rate.allow(source, start + Duration::from_secs(5)).is_ok());
        }
        // The oldest request is 20.5s old, so the window frees in 39.5s.
        let wait = rate
            .allow(source, start + Duration::from_millis(20_500))
            .unwrap_err();
        assert_eq!(wait, Duration::from_millis(39_500));

        let response = proof_rate_limited_response(wait);
        assert_eq!(response.status().as_u16(), 429);
        assert_eq!(response.headers()[header::RETRY_AFTER], "40");
        assert_eq!(
            response.headers()[header::ACCESS_CONTROL_EXPOSE_HEADERS],
            "Retry-After"
        );
        // Waiting exactly the advertised time is enough to be admitted.
        assert!(rate
            .allow(source, start + Duration::from_millis(60_500))
            .is_ok());
    }

    #[test]
    fn proof_gateway_address_is_limited_only_by_the_global_window() {
        for gateway in ["10.0.0.1", "100.64.0.7", "::ffff:10.0.0.1", "fd00::1"] {
            let gateway: IpAddr = gateway.parse().unwrap();
            let mut rate = ProofRate::default();
            let now = Instant::now();
            for _ in 0..PROOF_GLOBAL_PER_MINUTE {
                assert!(rate.allow(gateway, now).is_ok(), "{gateway}");
            }
            assert_eq!(rate.allow(gateway, now), Err(PROOF_RATE_WINDOW));
        }
    }

    #[test]
    fn proof_uses_only_trusted_ingress_forwarding_metadata() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            "198.51.100.1, 192.0.2.10".parse().unwrap(),
        );
        assert_eq!(
            proof_source(&headers, "127.0.0.1:1234".parse().unwrap()),
            "198.51.100.1".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            proof_source(&headers, "192.0.2.2:1234".parse().unwrap()),
            "192.0.2.2".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn proof_origin_preserves_non_default_ports() {
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, "app.example:8443".parse().unwrap());
        assert_eq!(
            proof_origin(&headers).unwrap(),
            ("app.example".into(), "https://app.example:8443".into())
        );
        headers.insert(header::HOST, "app.example:443".parse().unwrap());
        assert_eq!(
            proof_origin(&headers).unwrap(),
            ("app.example".into(), "https://app.example".into())
        );
        headers.insert(header::HOST, "APP.EXAMPLE".parse().unwrap());
        assert_eq!(
            proof_origin(&headers).unwrap(),
            ("app.example".into(), "https://app.example".into())
        );
    }

    #[test]
    fn proof_nonce_rejects_missing_and_duplicate_values() {
        let encoded = URL_SAFE_NO_PAD.encode([7; 32]);
        assert_eq!(proof_nonce(Some(&format!("nonce={encoded}"))), Ok([7; 32]));
        assert!(proof_nonce(None).is_err());
        assert!(proof_nonce(Some(&format!("nonce={encoded}&nonce={encoded}"))).is_err());
    }

    #[test]
    fn proof_crl_limit_is_configurable_but_bounded() {
        assert_eq!(proof_crl_max_bytes(Some("100000")), 100_000);
        assert_eq!(proof_crl_max_bytes(Some("999999")), PROOF_CRL_MAX_BYTES);
        assert_eq!(proof_crl_max_bytes(Some("0")), PROOF_CRL_MAX_BYTES);
        assert_eq!(proof_crl_max_bytes(Some("invalid")), PROOF_CRL_MAX_BYTES);
    }

    #[test]
    fn missing_owner_seed_resource_accepts_only_404() {
        assert!(is_missing_owner_seed_resource(
            &json!({"upstream_status": 404})
        ));
        assert!(!is_missing_owner_seed_resource(
            &json!({"upstream_status": 500})
        ));
        assert!(!is_missing_owner_seed_resource(
            &json!({"upstream_status": 401})
        ));
    }

    #[test]
    fn optional_sealed_owner_seed_resource_accepts_only_404() {
        assert!(is_optional_sealed_owner_seed_resource_missing(&json!({
            "upstream_status": 404
        })));
        assert!(!is_optional_sealed_owner_seed_resource_missing(&json!({
            "upstream_status": 500
        })));
        assert!(!is_optional_sealed_owner_seed_resource_missing(&json!({
            "upstream_status": 401
        })));
    }

    #[tokio::test]
    async fn attestation_rejects_caller_supplied_runtime_data() {
        let signal_dir = test_signal_dir("attestation-runtime-data-rejected");
        let state = build_state(&signal_dir.path);

        let response = attestation(
            State(state),
            Query(AttestationQuery {
                nonce: Some(BASE64_STANDARD.encode([0x11; 32])),
                runtime_data: Some(BASE64_STANDARD.encode([0x99; 64])),
                leaf_spki_sha256: Some("22".repeat(32)),
                domain: Some("app.example.com".to_string()),
            }),
        )
        .await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = read_json(response).await;
        assert_eq!(
            body.get("error").and_then(Value::as_str),
            Some("runtime_data_rejected")
        );
    }

    #[tokio::test]
    async fn attestation_forwards_report_data_with_receipt_pubkey_hash() {
        let signal_dir = test_signal_dir("attestation-report-data-binding");
        let api_server = spawn_test_api_server(
            owner_escrow_secret_json(None, None),
            json!({}),
            HashMap::new(),
        )
        .await;
        let state = build_state_with_mode(&signal_dir.path, "level1", api_server.base_url(), None);
        let nonce = [0x31; 32];
        let leaf_spki_sha256 = [0x42; 32];
        let domain = "app.example.com";

        let response = attestation(
            State(state.clone()),
            Query(AttestationQuery {
                nonce: Some(BASE64_STANDARD.encode(nonce)),
                runtime_data: None,
                leaf_spki_sha256: Some(test_hex_lower(&leaf_spki_sha256)),
                domain: Some(domain.to_string()),
            }),
        )
        .await;

        assert_eq!(response.status(), StatusCode::OK);
        let captured = api_server.aa_evidence_runtime_data();
        assert_eq!(captured.len(), 1, "expected one AA evidence request");

        let receipt_pubkey_sha256 = state.receipt_signer.public_key_sha256();
        let expected = build_report_data(domain, &nonce, &leaf_spki_sha256, &receipt_pubkey_sha256);
        assert_eq!(captured[0], std::str::from_utf8(&expected).unwrap());
        let forwarded = expected.as_slice();
        let expected_transcript = crate::receipts::ce_v1_hash(&[
            ("purpose", b"enclava-tee-tls-v1"),
            ("domain", domain.as_bytes()),
            ("nonce", &nonce),
            ("leaf_spki_sha256", &leaf_spki_sha256),
        ]);
        let expected_binding = crate::receipts::ce_v1_hash(&[
            ("purpose", b"enclava-tee-report-data-v1"),
            ("transcript_hash", &expected_transcript),
            ("receipt_pubkey_sha256", &receipt_pubkey_sha256),
        ]);
        assert_eq!(forwarded, test_hex_lower(&expected_binding).as_bytes());

        let expected_receipt_hash_hex = test_hex_lower(&receipt_pubkey_sha256);
        let body = read_json(response).await;
        assert_eq!(
            body.pointer("/runtime_data_binding/receipt_pubkey_sha256")
                .and_then(Value::as_str),
            Some(expected_receipt_hash_hex.as_str())
        );
    }

    #[tokio::test]
    async fn initialize_ownership_state_retries_transient_unclaimed_reads() {
        let signal_dir = test_signal_dir("initialize-ownership-state-retries");
        let owner_seed = [0x55; 32];
        let mut resources = HashMap::new();
        resources.insert(
            "default/instance-test-01-owner/seed-encrypted".to_string(),
            owner_seed_envelope_json(owner_seed, "correct-password", "instance-test-01"),
        );
        let mut sequences = HashMap::new();
        sequences.insert(
            "default/instance-test-01-owner/seed-encrypted".to_string(),
            vec![500],
        );
        let api_server = spawn_test_api_server_with_sequences(
            owner_escrow_secret_json(None, None),
            json!({}),
            resources,
            sequences,
        )
        .await;
        let state = build_state_with_mode(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            Some("default/instance-test-01-owner/seed-encrypted".to_string()),
        );

        initialize_ownership_state(&state).await;

        assert_eq!(
            state
                .ownership
                .state_json()
                .get("state")
                .and_then(Value::as_str),
            Some("locked")
        );
    }

    #[tokio::test]
    async fn initialize_ownership_state_keeps_unclaimed_when_cdh_reports_500_for_missing_seed() {
        let signal_dir = test_signal_dir("initialize-ownership-state-unclaimed-after-cdh-500");
        let mut sequences = HashMap::new();
        sequences.insert(
            "default/instance-test-01-owner/seed-encrypted".to_string(),
            vec![500],
        );
        let api_server = spawn_test_api_server_with_sequences(
            owner_escrow_secret_json(None, None),
            json!({}),
            HashMap::new(),
            sequences,
        )
        .await;
        let state = build_state_with_mode(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            Some("default/instance-test-01-owner/seed-encrypted".to_string()),
        );

        initialize_ownership_state(&state).await;

        assert_eq!(
            state
                .ownership
                .state_json()
                .get("state")
                .and_then(Value::as_str),
            Some("unclaimed")
        );
    }

    /// How the stub answers the sealed-seed path.
    enum SealedStub {
        /// Sustained transport outage on the sealed path.
        Drop,
        /// The sealed seed is absent upstream.
        Serve404,
    }

    /// A raw-TCP KBS stub for the seed paths the axum test API server
    /// cannot shape: transport drops on the encrypted path that settle,
    /// plus a sealed path that either keeps dropping or reports 404. The
    /// per-path accept counters pin attempt counts without timing
    /// assumptions. The encrypted path serves after `encrypted_drops`
    /// dropped connections.
    async fn spawn_seed_blip_kbs_stub(
        encrypted_drops: usize,
        sealed: SealedStub,
    ) -> (
        String,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        use std::sync::atomic::Ordering;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind seed-blip stub");
        let addr = listener.local_addr().expect("seed-blip stub addr");
        let encrypted_hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let sealed_hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let enc_counter = encrypted_hits.clone();
        let sealed_counter = sealed_hits.clone();
        let server = tokio::spawn(async move {
            let mut encrypted_served = 0_usize;
            loop {
                let (mut sock, _) = listener.accept().await.expect("accept");
                let mut head = [0_u8; 2048];
                let mut read = 0_usize;
                // Read the request head so the path is known (bounded).
                loop {
                    use tokio::io::AsyncReadExt;
                    let n = sock.read(&mut head).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    read += n;
                    if head[..read].windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let request = String::from_utf8_lossy(&head[..read]).to_string();
                if request.contains("seed-encrypted") {
                    encrypted_served += 1;
                    enc_counter.fetch_add(1, Ordering::SeqCst);
                    if encrypted_served > encrypted_drops {
                        use tokio::io::AsyncWriteExt;
                        let body = b"encrypted-seed-material";
                        let response = format!(
                            "HTTP/1.1 200 OK\r\ncontent-type: application/octet-stream\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = sock.write_all(response.as_bytes()).await;
                        let _ = sock.write_all(body).await;
                    }
                    drop(sock); // else: reset mid-request
                } else {
                    sealed_counter.fetch_add(1, Ordering::SeqCst);
                    if matches!(sealed, SealedStub::Serve404) {
                        use tokio::io::AsyncWriteExt;
                        let body = b"not found";
                        let response = format!(
                            "HTTP/1.1 404 Not Found\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = sock.write_all(response.as_bytes()).await;
                        let _ = sock.write_all(body).await;
                    }
                    drop(sock); // else: reset mid-request
                }
            }
        });
        (
            format!("http://{addr}"),
            encrypted_hits,
            sealed_hits,
            server,
        )
    }

    #[tokio::test]
    async fn load_owner_seed_material_bridges_blip_within_one_shared_deadline() {
        use std::sync::atomic::Ordering;

        // The encrypted seed is served after a 30-connection blip (~0.30 s
        // at the 0.01 s test sleep); the sealed path stays down. ONE
        // deadline covers the whole load: the sealed fetch retries only in
        // the window's remainder (~0.2 s => ~20 attempts) — a per-fetch
        // deadline would give it a fresh ~0.5 s window (~50 attempts).
        let (base_url, enc_hits, sealed_hits, server) =
            spawn_seed_blip_kbs_stub(30, SealedStub::Drop).await;
        let signal_dir = test_signal_dir("load-shared-deadline");
        let state = build_state_with_mode(
            &signal_dir.path,
            "password",
            base_url,
            Some("default/instance-test-01-owner/seed-encrypted".to_string()),
        );

        let started = tokio::time::Instant::now();
        let error = load_owner_seed_material(&state, kbs::FetchRetryBudget::Bridged)
            .await
            .expect_err("a sealed path that stays down must surface, not succeed");
        let elapsed = started.elapsed();

        // The latched class is pinned (D4-i): the operator-facing string
        // keeps naming the transport class.
        assert_eq!(
            error.to_string(),
            "owner_seed_unavailable: kbs_resource_unreachable"
        );
        assert_eq!(
            enc_hits.load(Ordering::SeqCst),
            31,
            "30 blip drops bridged, then the encrypted seed was served"
        );
        let sealed_attempts = sealed_hits.load(Ordering::SeqCst);
        assert!(
            sealed_attempts >= 2,
            "the sealed fetch did retry in the window's remainder"
        );
        assert!(
            sealed_attempts < 30,
            "the deadline is shared across the load's fetches: the sealed path got the remainder of ONE window (found {sealed_attempts}; a per-fetch deadline would be ~50)"
        );
        assert!(
            elapsed.as_secs_f64() < 0.7,
            "one window total, not one per fetch (found {elapsed:?})"
        );

        server.abort();
    }

    #[tokio::test]
    async fn initialize_ownership_state_bridges_transient_kbs_blip_without_latching() {
        use std::sync::atomic::Ordering;

        // The boot flavor of issue #18: the encrypted seed serves after a
        // short blip, the sealed seed is absent (404). Startup bridges the
        // blip within the budget and ends LOCKED — no
        // ownership_error latch.
        let (base_url, enc_hits, _sealed_hits, server) =
            spawn_seed_blip_kbs_stub(2, SealedStub::Serve404).await;
        let signal_dir = test_signal_dir("startup-bridges-blip");
        let state = build_state_with_mode(
            &signal_dir.path,
            "password",
            base_url,
            Some("default/instance-test-01-owner/seed-encrypted".to_string()),
        );

        initialize_ownership_state(&state).await;

        assert_eq!(
            state
                .ownership
                .state_json()
                .get("state")
                .and_then(Value::as_str),
            Some("locked"),
            "startup bridged the blip and locked, instead of latching ownership_error"
        );
        assert_eq!(
            enc_hits.load(Ordering::SeqCst),
            3,
            "two dropped connections bridged, then served"
        );

        server.abort();
    }

    #[tokio::test]
    async fn cdh_resource_passthrough_single_attempt_not_cached() {
        use std::sync::atomic::Ordering;

        // The CDH passthrough must NOT inherit the bridged window: one
        // attempt per call, and transport failures are never
        // failure-cached, so the next passthrough re-attempts upstream.
        let (base_url, enc_hits, _sealed, server) =
            spawn_seed_blip_kbs_stub(usize::MAX, SealedStub::Drop).await;
        let signal_dir = test_signal_dir("cdh-passthrough-single");
        let state = build_state_with_mode(
            &signal_dir.path,
            "password",
            base_url,
            Some("default/instance-test-01-owner/seed-encrypted".to_string()),
        );

        let path = "default/instance-test-01-owner/seed-encrypted".to_string();
        let response = cdh_resource(
            axum::extract::State(state.clone()),
            axum::extract::Path(path.clone()),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        let body = read_json(response).await;
        assert_eq!(body["error"], "kbs_resource_unreachable");
        assert_eq!(
            enc_hits.load(Ordering::SeqCst),
            1,
            "a passthrough call makes exactly one attempt"
        );

        let response = cdh_resource(
            axum::extract::State(state.clone()),
            axum::extract::Path(path),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(
            enc_hits.load(Ordering::SeqCst),
            2,
            "the second passthrough re-attempted upstream: no failure-cache entry"
        );

        server.abort();
    }

    #[tokio::test]
    async fn status_poll_refresh_single_attempt_not_cached() {
        use std::sync::atomic::Ordering;

        // The unclaimed status-poll path must NOT inherit the bridged
        // window: one attempt per poll, reported (not latched) for that
        // request; the next poll re-attempts because transport failures
        // are never failure-cached.
        let (base_url, enc_hits, _sealed, server) =
            spawn_seed_blip_kbs_stub(usize::MAX, SealedStub::Drop).await;
        let signal_dir = test_signal_dir("status-poll-single");
        let state = build_state_with_mode(
            &signal_dir.path,
            "password",
            base_url,
            Some("default/instance-test-01-owner/seed-encrypted".to_string()),
        );
        state.ownership.set_unclaimed();

        let response = maybe_refresh_unclaimed_state(&state).await;
        assert_eq!(
            enc_hits.load(Ordering::SeqCst),
            1,
            "a status poll makes exactly one fetch attempt"
        );
        let response = response.expect("a down KBS must fail the poll, not answer a state claim");
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = read_json(response).await;
        assert_eq!(body["error"], "owner_seed_refresh_unavailable");

        let _ = maybe_refresh_unclaimed_state(&state).await;
        assert_eq!(
            enc_hits.load(Ordering::SeqCst),
            2,
            "the next poll re-attempted upstream: no failure-cache entry"
        );

        server.abort();
    }

    /// Password-mode state whose CDH passthrough stays reachable while the
    /// direct KBS probe endpoint is a closed loopback port (transport-fails
    /// on every poll).
    fn state_with_unreachable_kbs_probe(
        signal_dir: &Path,
        base_url: String,
        seed_path: &str,
    ) -> AppState {
        let mut state = build_state_with_mode(
            signal_dir,
            "password",
            base_url,
            Some(seed_path.to_string()),
        );
        let config = Arc::get_mut(&mut state.config).expect("unique config arc");
        config.kbs_resource_url = "http://127.0.0.1:9/kbs/v0/resource".to_string();
        state
    }

    #[tokio::test]
    async fn initialize_ownership_state_recovers_absent_seed_after_sustained_outage() {
        // Sustained outage, then a genuine 404: boot lands unclaimed, not
        // latched.
        let signal_dir = test_signal_dir("initialize-ownership-state-outage-absent");
        let seed_path = "default/instance-test-01-owner/seed-encrypted";
        let mut cdh = HashMap::new();
        cdh.insert(seed_path.to_string(), vec![500; 6]);
        let api_server = spawn_test_api_server_with_sequences(
            owner_escrow_secret_json(None, None),
            json!({}),
            HashMap::new(),
            cdh,
        )
        .await;
        let state =
            state_with_unreachable_kbs_probe(&signal_dir.path, api_server.base_url(), seed_path);

        initialize_ownership_state(&state).await;

        assert_eq!(
            state
                .ownership
                .state_json()
                .get("state")
                .and_then(Value::as_str),
            Some("unclaimed")
        );
    }

    #[tokio::test]
    async fn initialize_ownership_state_recovers_present_seed_after_sustained_outage() {
        // Same outage, but the seed exists once the KBS returns: boot lands
        // locked.
        let signal_dir = test_signal_dir("initialize-ownership-state-outage-present");
        let seed_path = "default/instance-test-01-owner/seed-encrypted";
        let owner_seed = [0x77; 32];
        let mut resources = HashMap::new();
        resources.insert(
            seed_path.to_string(),
            owner_seed_envelope_json(owner_seed, "correct-password", "instance-test-01"),
        );
        let mut cdh = HashMap::new();
        cdh.insert(seed_path.to_string(), vec![500; 6]);
        let api_server = spawn_test_api_server_with_sequences(
            owner_escrow_secret_json(None, None),
            json!({}),
            resources,
            cdh,
        )
        .await;
        let state =
            state_with_unreachable_kbs_probe(&signal_dir.path, api_server.base_url(), seed_path);

        initialize_ownership_state(&state).await;

        assert_eq!(
            state
                .ownership
                .state_json()
                .get("state")
                .and_then(Value::as_str),
            Some("locked")
        );
    }

    #[tokio::test]
    async fn initialize_ownership_state_latches_terminal_error_when_outage_exhausts_budget() {
        // An outage that outlasts every poll stops within the bounded budget
        // and latches the explicit ownership error instead of waiting forever.
        let signal_dir = test_signal_dir("initialize-ownership-state-outage-exhaustion");
        let seed_path = "default/instance-test-01-owner/seed-encrypted";
        let mut cdh = HashMap::new();
        cdh.insert(seed_path.to_string(), vec![500; 40]);
        let api_server = spawn_test_api_server_with_sequences(
            owner_escrow_secret_json(None, None),
            json!({}),
            HashMap::new(),
            cdh,
        )
        .await;
        let state =
            state_with_unreachable_kbs_probe(&signal_dir.path, api_server.base_url(), seed_path);

        initialize_ownership_state(&state).await;

        assert_eq!(
            state
                .ownership
                .state_json()
                .get("state")
                .and_then(Value::as_str),
            Some("error")
        );
    }

    #[tokio::test]
    async fn status_refresh_failure_does_not_latch_unclaimed_pod_and_recovers() {
        // A poll in an unavailability window fails its request without
        // latching the pod; the next poll after recovery serves the state.
        let signal_dir = test_signal_dir("status-refresh-failure-no-latch");
        let seed_path = "default/instance-test-01-owner/seed-encrypted";
        let api_server = spawn_test_api_server_with_sequences(
            owner_escrow_secret_json(None, None),
            json!({}),
            HashMap::new(),
            HashMap::new(),
        )
        .await;
        let state =
            state_with_unreachable_kbs_probe(&signal_dir.path, api_server.base_url(), seed_path);

        initialize_ownership_state(&state).await;
        assert_eq!(
            state
                .ownership
                .state_json()
                .get("state")
                .and_then(Value::as_str),
            Some("unclaimed")
        );

        // The dependency goes down while the pod is serving.
        api_server
            .cdh_status_sequences
            .lock()
            .expect("cdh status sequence lock poisoned")
            .insert(seed_path.to_string(), vec![500; 3]);
        for _ in 0..3 {
            let response = status(State(state.clone())).await;
            assert_eq!(response.status().as_u16(), 503);
            assert_eq!(
                state
                    .ownership
                    .state_json()
                    .get("state")
                    .and_then(Value::as_str),
                Some("unclaimed")
            );
        }

        // The dependency returns: the next poll serves the legitimate state.
        let response = status(State(state)).await;
        assert_eq!(response.status().as_u16(), 200);
        let body = read_json(response).await;
        assert_eq!(body.get("state").and_then(Value::as_str), Some("unclaimed"));
    }

    #[tokio::test]
    async fn unclaimed_poll_denial_releases_no_state_or_challenge_until_legitimate_result() {
        // While the direct probe reports denial (403), unclaimed polls must
        // release neither a state answer nor a claim challenge; both flow
        // only after the KBS returns a legitimate result (404, absent).
        let signal_dir = test_signal_dir("status-denial-no-state-or-challenge");
        let seed_path = "default/instance-test-01-owner/seed-encrypted";
        let signing_key = SigningKey::from_bytes(&[11u8; 32]);
        let claims = test_identity_claims(&bootstrap_owner_pubkey_hash(&signing_key));
        let api_server = spawn_test_api_server_with_kbs_direct_sequences(
            owner_escrow_secret_json(None, None),
            claims,
            HashMap::new(),
            HashMap::new(),
            HashMap::new(),
            HashMap::new(),
        )
        .await;
        let state = build_state_with_mode(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            Some(seed_path.to_string()),
        );

        initialize_ownership_state(&state).await;
        assert_eq!(
            state
                .ownership
                .state_json()
                .get("state")
                .and_then(Value::as_str),
            Some("unclaimed")
        );

        // The probe starts denying the read (two status polls + two
        // challenges, each consuming one CDH 500 + one probe 403).
        api_server
            .cdh_status_sequences
            .lock()
            .expect("cdh status sequence lock poisoned")
            .insert(seed_path.to_string(), vec![500; 4]);
        api_server
            .kbs_direct_status_sequences
            .lock()
            .expect("kbs direct status sequence lock poisoned")
            .insert(seed_path.to_string(), vec![403; 4]);
        for _ in 0..2 {
            let response = status(State(state.clone())).await;
            assert_eq!(response.status().as_u16(), 503);
            let response =
                bootstrap_challenge(State(state.clone()), axum::body::Bytes::new()).await;
            assert_eq!(response.status().as_u16(), 503);
            let body = read_json(response).await;
            assert!(
                body.get("challenge").is_none(),
                "a denied poll must not release a claim challenge"
            );
            assert_eq!(
                state
                    .ownership
                    .state_json()
                    .get("state")
                    .and_then(Value::as_str),
                Some("unclaimed")
            );
        }

        // The legitimate result returns: polls and challenges flow again.
        let response = status(State(state.clone())).await;
        assert_eq!(response.status().as_u16(), 200);
        let response = bootstrap_challenge(State(state.clone()), axum::body::Bytes::new()).await;
        assert_eq!(response.status().as_u16(), 200);
        let body = read_json(response).await;
        assert!(body.get("challenge").is_some(), "challenge must be served");
        assert_eq!(
            state
                .ownership
                .state_json()
                .get("state")
                .and_then(Value::as_str),
            Some("unclaimed")
        );
    }

    #[tokio::test]
    async fn initialize_ownership_state_permanent_kbs_denial_never_becomes_ready() {
        // Persistent probe denial (403): the boot fails closed — the seed is
        // never treated as absent or present.
        let signal_dir = test_signal_dir("initialize-ownership-state-permanent-denial");
        let seed_path = "default/instance-test-01-owner/seed-encrypted";
        let mut cdh = HashMap::new();
        cdh.insert(seed_path.to_string(), vec![500; 20]);
        let mut direct = HashMap::new();
        direct.insert(seed_path.to_string(), vec![403; 20]);
        let api_server = spawn_test_api_server_with_kbs_direct_sequences(
            owner_escrow_secret_json(None, None),
            json!({}),
            HashMap::new(),
            cdh,
            HashMap::new(),
            direct,
        )
        .await;
        let state = build_state_with_mode(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            Some(seed_path.to_string()),
        );

        initialize_ownership_state(&state).await;

        assert_eq!(
            state
                .ownership
                .state_json()
                .get("state")
                .and_then(Value::as_str),
            Some("error")
        );
    }

    #[tokio::test(start_paused = true)]
    async fn initialize_ownership_state_total_deadline_bounds_reset_compound() {
        // Slow-but-successful unclaimed polls consume part of the total
        // startup window; a subsequent failing refresh must latch the
        // explicit error by the total deadline, not start a fresh full
        // error window after the consumed time.
        let signal_dir = test_signal_dir("initialize-ownership-state-total-deadline-compound");
        let seed_path = "default/instance-test-01-owner/seed-encrypted";
        let api_server = spawn_test_api_server_with_kbs_direct_sequences(
            owner_escrow_secret_json(None, None),
            json!({}),
            HashMap::new(),
            HashMap::new(),
            HashMap::new(),
            HashMap::new(),
        )
        .await;
        let state =
            state_with_unreachable_kbs_probe(&signal_dir.path, api_server.base_url(), seed_path);

        // Each refresh reads two seed paths: four slow successful unclaimed
        // polls (750ms per CDH call), then every further refresh fails
        // slowly (2s per CDH call).
        for _ in 0..20 {
            api_server
                .cdh_call_script
                .lock()
                .expect("cdh call script lock poisoned")
                .push((2_000, 500));
        }
        for _ in 0..8 {
            api_server
                .cdh_call_script
                .lock()
                .expect("cdh call script lock poisoned")
                .push((750, 404));
        }

        let started = tokio::time::Instant::now();
        initialize_ownership_state(&state).await;
        let elapsed = started.elapsed();

        assert_eq!(
            state
                .ownership
                .state_json()
                .get("state")
                .and_then(Value::as_str),
            Some("error")
        );
        // The consumed successful-poll time must not be repaid with a fresh
        // error window: latch within the total bound, well below the
        // consumed window plus a full fresh error window.
        assert!(
            elapsed >= std::time::Duration::from_secs(9),
            "the slow successful polls must actually consume the window"
        );
        assert!(
            elapsed < std::time::Duration::from_secs(13),
            "latch must respect the total deadline including consumed time, took {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn status_returns_documented_contract_fields() {
        let signal_dir = test_signal_dir("status-contract");
        let signing_key = SigningKey::from_bytes(&[21u8; 32]);
        let bootstrap_hash = bootstrap_owner_pubkey_hash(&signing_key);
        let api_server = spawn_test_api_server(
            owner_escrow_secret_json(None, None),
            test_identity_claims(&bootstrap_hash),
            HashMap::new(),
        )
        .await;
        let token_file = test_temp_file("status-contract-token", "test-token");
        let ready_path = signal_dir.path.join("init-ready");
        let error_path = signal_dir.path.join("init-error");
        let mut state = build_state_with_secret_backend(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            &token_file.path,
        );
        {
            let config = Arc::get_mut(&mut state.config).expect("unique config arc");
            config.enclava_init_ready_file = ready_path.display().to_string();
            config.enclava_init_error_file = error_path.display().to_string();
        }
        initialize_ownership_state(&state).await;
        let expected_ciphertext_backend = state.config.owner_ciphertext_backend.clone();

        let response = status(State(state)).await;
        assert_eq!(response.status().as_u16(), 200);
        let body = read_json(response).await;
        let keys: BTreeSet<_> = body
            .as_object()
            .expect("status response object")
            .keys()
            .cloned()
            .collect();
        let expected_keys: BTreeSet<_> = [
            "state",
            "mode",
            "error",
            "auto_unlock_enabled",
            "instance_id",
            "ciphertext_backend",
            "tenant_id",
            "claims_instance_id",
            "bootstrap_owner_pubkey_hash",
            "tenant_instance_identity_hash",
            "claims_verified",
            "claims_error",
            "config_ready",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();
        assert_eq!(keys, expected_keys);
        assert_eq!(body.get("state").and_then(Value::as_str), Some("unclaimed"));
        assert_eq!(body.get("mode").and_then(Value::as_str), Some("password"));
        assert!(body.get("error").is_some_and(Value::is_null));
        assert_eq!(
            body.get("auto_unlock_enabled").and_then(Value::as_bool),
            Some(false)
        );
        assert_eq!(
            body.get("instance_id").and_then(Value::as_str),
            Some("instance-test-01")
        );
        assert_eq!(
            body.get("ciphertext_backend").and_then(Value::as_str),
            Some(expected_ciphertext_backend.as_str())
        );
        assert_eq!(
            body.get("tenant_id").and_then(Value::as_str),
            Some("tenant-test")
        );
        assert_eq!(
            body.get("claims_instance_id").and_then(Value::as_str),
            Some("instance-test-01")
        );
        assert_eq!(
            body.get("bootstrap_owner_pubkey_hash")
                .and_then(Value::as_str),
            Some(bootstrap_hash.as_str())
        );
        assert_eq!(
            body.get("tenant_instance_identity_hash")
                .and_then(Value::as_str),
            Some("test-tenant-instance-hash")
        );
        assert_eq!(
            body.get("claims_verified").and_then(Value::as_bool),
            Some(true)
        );
        assert!(body.get("claims_error").is_some_and(Value::is_null));
    }

    async fn status_test_state_with_init_files(
        prefix: &str,
        ready_contents: Option<&[u8]>,
        error_contents: Option<&[u8]>,
    ) -> (
        AppState,
        PathBuf,
        PathBuf,
        TestSignalDir,
        TestTempFile,
        TestApiServer,
    ) {
        let signal_dir = test_signal_dir(prefix);
        let signing_key = SigningKey::from_bytes(&[31u8; 32]);
        let bootstrap_hash = bootstrap_owner_pubkey_hash(&signing_key);
        let api_server = spawn_test_api_server(
            owner_escrow_secret_json(None, None),
            test_identity_claims(&bootstrap_hash),
            HashMap::new(),
        )
        .await;
        let token_file = test_temp_file(&format!("{prefix}-token"), "test-token");
        let ready_path = signal_dir.path.join("init-ready");
        let error_path = signal_dir.path.join("init-error");
        let mut state = build_state_with_secret_backend(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            &token_file.path,
        );
        {
            let config = Arc::get_mut(&mut state.config).expect("unique config arc");
            config.enclava_init_ready_file = ready_path.display().to_string();
            config.enclava_init_error_file = error_path.display().to_string();
        }
        initialize_ownership_state(&state).await;
        if let Some(contents) = ready_contents {
            tokio::fs::write(&ready_path, contents)
                .await
                .expect("write ready sentinel");
        }
        if let Some(contents) = error_contents {
            tokio::fs::write(&error_path, contents)
                .await
                .expect("write init error file");
        }
        // Cleanup guards stay alive so the temp paths (including any FIFO)
        // outlive the caller's status call. The mock API server is returned
        // too: dropping it aborts the server task, and the caller's status
        // refresh must hit a live dependency.
        (
            state, ready_path, error_path, signal_dir, token_file, api_server,
        )
    }

    #[tokio::test]
    async fn status_reports_last_init_stage_for_slow_and_fatal_bootstrap_states() {
        // A recorded stage surfaces as an unattributed LAST RECORDED phase
        // both on the status body (ongoing stall) and inside the existing
        // generic bootstrap_error object (fatal), never replacing the error.
        let (state, _ready, _error, _dir, _token, _api) = status_test_state_with_init_files(
            "status-init-stage-valid",
            None,
            Some(br#"{"error":"enclava_init_failed","terminal":true}"#),
        )
        .await;
        fs::write(
            init_stage_file_from_ready(&state.config.enclava_init_ready_file).expect("derived"),
            "waiting for owner seed\n",
        )
        .expect("write stage file");

        let response = status(State(state)).await;
        assert_eq!(response.status().as_u16(), 200);
        let body = read_json(response).await;
        assert_eq!(
            body.get("last_init_stage").and_then(Value::as_str),
            Some("waiting for owner seed")
        );
        let boot = body
            .get("bootstrap_error")
            .expect("generic failure must stay present");
        assert_eq!(
            boot.get("error").and_then(Value::as_str),
            Some("enclava_init_failed")
        );
        assert_eq!(
            boot.get("last_init_stage").and_then(Value::as_str),
            Some("waiting for owner seed")
        );
    }

    #[tokio::test]
    async fn status_never_echoes_unrecognized_init_stage_content() {
        // Only an exact `<fixed phase>\n` byte match is surfaced. Unknown
        // phrases, host-controlled dynamic details, a missing trailing
        // newline, multi-line content, non-UTF-8 bytes, and overlong files
        // are all absent from the response; the generic failure is unchanged.
        let overlong = vec![b'x'; 300];
        let contents: Vec<&[u8]> = vec![
            b"host controlled dynamic detail #4711",
            b"waiting for owner seed",
            b"marking ready\ntrailing garbage\n",
            &[0xff, 0xfe, b'a', b'\n'],
            &overlong,
        ];
        for content in contents {
            let (state, _ready, _error, _dir, _token, _api) = status_test_state_with_init_files(
                "status-init-stage-malformed",
                None,
                Some(br#"{"error":"enclava_init_failed","terminal":true}"#),
            )
            .await;
            fs::write(
                init_stage_file_from_ready(&state.config.enclava_init_ready_file).expect("derived"),
                content,
            )
            .expect("write stage file");

            let response = status(State(state)).await;
            assert_eq!(response.status().as_u16(), 200);
            let body = read_json(response).await;
            assert!(
                body.get("last_init_stage").is_none(),
                "unrecognized stage content must not surface: {content:?}"
            );
            let boot = body.get("bootstrap_error").expect("generic failure kept");
            assert_eq!(
                boot.get("error").and_then(Value::as_str),
                Some("enclava_init_failed")
            );
            assert!(boot.get("last_init_stage").is_none());
            assert!(
                !body.to_string().contains("host controlled"),
                "raw stage content must never be echoed"
            );
        }
    }

    #[tokio::test]
    async fn status_omits_init_stage_once_ready() {
        // A ready boot serves no stage diagnostic and skips the stage-file
        // read entirely.
        let (state, _ready, _error, _dir, _token, _api) = status_test_state_with_init_files(
            "status-init-stage-ready",
            Some(b"ready\n"),
            Some(br#"{"error":"enclava_init_failed","terminal":true}"#),
        )
        .await;
        fs::write(
            init_stage_file_from_ready(&state.config.enclava_init_ready_file).expect("derived"),
            "marking ready\n",
        )
        .expect("write stage file");

        let response = status(State(state)).await;
        assert_eq!(response.status().as_u16(), 200);
        let body = read_json(response).await;
        assert!(body.get("last_init_stage").is_none());
        assert!(body.get("bootstrap_error").is_none());
    }

    #[tokio::test]
    async fn status_reports_typed_tls_broker_transport_failure_with_statistics() {
        // The error file is the producer's own fixture (enclava-labs/cap,
        // crates/enclava-init/src/tls_certificate.rs, the cap#471 test that
        // renders `SafeBootstrapDiagnostic::transport_failed(23, 285_000)`),
        // copied as a literal: the writer names each transport key twice and
        // the last value wins.
        let (state, _ready_path, _error_path, _signal_dir, _token_file, _api_server) =
            status_test_state_with_init_files(
                "status-tls-broker-transport-failed",
                Some(b"not-ready\n"),
                Some(
                    br#"{"error":"tls_broker_transport_failed","terminal":true,"retry_after":null,"failed_stage":null,"failed_step":null,"transport_attempts":null,"transport_elapsed_ms":null,"transport_attempts":23,"transport_elapsed_ms":285000}"#,
                ),
            )
            .await;

        let response = status(State(state)).await;
        assert_eq!(response.status().as_u16(), 200);
        let body = read_json(response).await;
        assert_eq!(
            body.get("bootstrap_error"),
            Some(&json!({
                "error": "tls_broker_transport_failed",
                "terminal": true,
                "retry_after": null,
                "transport_attempts": 23,
                "transport_elapsed_ms": 285_000,
            })),
            "a broker transport failure must surface as the typed object with its statistics"
        );
    }

    #[tokio::test]
    async fn status_tls_broker_transport_failure_never_echoes_error_file_text() {
        // The shape of `status_reports_structured_bootstrap_error_while_not_ready`,
        // covering the two new fields: the typed object with its two integers
        // is surfaced, and no other byte of the error file is.
        let (state, _ready_path, _error_path, _signal_dir, _token_file, _api_server) =
            status_test_state_with_init_files(
                "status-tls-broker-transport-prose",
                Some(b"not-ready\n"),
                Some(
                    br#"{"error":"tls_broker_transport_failed","terminal":true,"retry_after":null,"transport_attempts":23,"transport_elapsed_ms":285000,"detail":"SECRET-SYNTHETIC-PROSE"}"#,
                ),
            )
            .await;

        let response = status(State(state)).await;
        assert_eq!(response.status().as_u16(), 200);
        let body = read_json(response).await;
        assert_eq!(
            body.get("bootstrap_error"),
            Some(&json!({
                "error": "tls_broker_transport_failed",
                "terminal": true,
                "retry_after": null,
                "transport_attempts": 23,
                "transport_elapsed_ms": 285_000,
            })),
            "only the typed object with its two integers is surfaced"
        );
        let rendered = body.to_string();
        assert!(
            !rendered.contains("SECRET-SYNTHETIC-PROSE"),
            "status must never echo error-file prose or extra fields: {rendered}"
        );
    }

    #[tokio::test]
    async fn status_reports_structured_bootstrap_error_while_not_ready() {
        let (state, _ready_path, _error_path, _signal_dir, _token_file, _api_server) = status_test_state_with_init_files(
            "status-bootstrap-error",
            Some(b"not-ready\n"),
            Some(
                br#"{"error":"acme_rate_limited","terminal":true,"retry_after":"2026-09-09T12:34:56Z","detail":"SECRET-SYNTHETIC-PROSE"}"#,
            ),
        )
        .await;

        let response = status(State(state)).await;
        assert_eq!(response.status().as_u16(), 200);
        let body = read_json(response).await;
        let rendered = body.to_string();
        assert_eq!(
            body.get("bootstrap_error"),
            Some(&json!({
                "error": "acme_rate_limited",
                "terminal": true,
                "retry_after": "2026-09-09T12:34:56Z",
            })),
            "bootstrap_error must be exactly the documented contract object"
        );
        assert!(
            !rendered.contains("SECRET-SYNTHETIC-PROSE"),
            "status must never echo provider prose or extra error-file fields: {rendered}"
        );
        // Existing documented status fields stay preserved alongside the new
        // optional diagnostic object.
        for key in [
            "state",
            "mode",
            "error",
            "auto_unlock_enabled",
            "instance_id",
            "ciphertext_backend",
            "tenant_id",
            "claims_instance_id",
            "bootstrap_owner_pubkey_hash",
            "tenant_instance_identity_hash",
            "claims_verified",
            "claims_error",
            "config_ready",
        ] {
            assert!(
                body.get(key).is_some(),
                "documented field {key} must be preserved"
            );
        }
    }

    #[tokio::test]
    async fn status_bootstrap_error_collapses_unsafe_input_to_generic_failure() {
        let cases: &[&[u8]] = &[
            // Unknown diagnostic code with provider prose.
            br#"{"error":"provider_said_boom","terminal":true,"detail":"SECRET-SYNTHETIC-PROSE"}"#,
            // Malformed JSON.
            b"{\"error\":\"acme_rate_limited\",\"terminal\":true,\"SECRET-SYNTHETIC-PROSE\"",
            // Recognized code but non-terminal producer payload.
            br#"{"error":"acme_certificate_issuance_failed","terminal":false,"detail":"SECRET-SYNTHETIC-PROSE"}"#,
            // Legacy free-form text.
            b"luks_open_failed: SECRET-SYNTHETIC-PROSE /dev/csi0\n",
        ];
        for (index, error_contents) in cases.iter().enumerate() {
            let (state, _ready_path, _error_path, _signal_dir, _token_file, _api_server) =
                status_test_state_with_init_files(
                    &format!("status-bootstrap-generic-{index}"),
                    Some(b"not-ready\n"),
                    Some(error_contents),
                )
                .await;

            let response = status(State(state)).await;
            assert_eq!(response.status().as_u16(), 200);
            let body = read_json(response).await;
            let rendered = body.to_string();
            assert_eq!(
                body.get("bootstrap_error"),
                Some(&json!({
                    "error": "enclava_init_failed",
                    "terminal": true,
                    "retry_after": null,
                })),
                "case {index} must collapse to the generic terminal failure"
            );
            assert!(
                !rendered.contains("SECRET-SYNTHETIC-PROSE") && !rendered.contains("/dev/csi0"),
                "case {index} must not echo raw error-file content: {rendered}"
            );
        }
    }

    #[tokio::test]
    async fn status_bootstrap_error_invalid_deadline_degrades_to_null_with_safe_code() {
        let cases: &[&[u8]] = &[
            // Malformed deadline string.
            br#"{"error":"acme_rate_limited","terminal":true,"retry_after":"next tuesday"}"#,
            // Leap second: not canonical broker output.
            br#"{"error":"acme_rate_limited","terminal":true,"retry_after":"2020-01-01T12:34:60Z"}"#,
            // Non-string deadline.
            br#"{"error":"acme_rate_limited","terminal":true,"retry_after":42}"#,
        ];
        for (index, error_contents) in cases.iter().enumerate() {
            let (state, _ready_path, _error_path, _signal_dir, _token_file, _api_server) =
                status_test_state_with_init_files(
                    &format!("status-bootstrap-null-deadline-{index}"),
                    Some(b"not-ready\n"),
                    Some(error_contents),
                )
                .await;

            let response = status(State(state)).await;
            assert_eq!(response.status().as_u16(), 200);
            let body = read_json(response).await;
            let rendered = body.to_string();
            assert_eq!(
                body.get("bootstrap_error"),
                Some(&json!({
                    "error": "acme_rate_limited",
                    "terminal": true,
                    "retry_after": null,
                })),
                "case {index} must keep the safe code with a null deadline"
            );
            assert!(
                !rendered.contains("next tuesday") && !rendered.contains("12:34:60"),
                "case {index} must not echo the invalid raw deadline: {rendered}"
            );
        }
    }

    #[tokio::test]
    async fn status_bootstrap_error_oversized_file_is_generic_failure() {
        // A payload that would parse as a recognized diagnostic if read
        // unbounded, padded past the read bound with trailing whitespace.
        let mut error_contents =
            br#"{"error":"acme_rate_limited","terminal":true,"retry_after":"2026-09-09T12:34:56Z","detail":"SECRET-SYNTHETIC-PROSE"}"#
                .to_vec();
        error_contents.resize(INIT_ERROR_MAX_BYTES + 5000, b' ');
        let (state, _ready_path, _error_path, _signal_dir, _token_file, _api_server) =
            status_test_state_with_init_files(
                "status-bootstrap-oversized",
                Some(b"not-ready\n"),
                Some(&error_contents),
            )
            .await;

        let response = status(State(state)).await;
        assert_eq!(response.status().as_u16(), 200);
        let body = read_json(response).await;
        let rendered = body.to_string();
        assert_eq!(
            body.get("bootstrap_error"),
            Some(&json!({
                "error": "enclava_init_failed",
                "terminal": true,
                "retry_after": null,
            }))
        );
        assert!(!rendered.contains("acme_rate_limited"));
        assert!(!rendered.contains("SECRET-SYNTHETIC-PROSE"));
    }

    #[tokio::test]
    async fn status_bootstrap_error_unreadable_file_is_generic_failure() {
        let (state, _ready_path, error_path, _signal_dir, _token_file, _api_server) =
            status_test_state_with_init_files("status-bootstrap-unreadable", None, None).await;
        tokio::fs::create_dir(&error_path)
            .await
            .expect("replace error file with directory");

        let response = status(State(state)).await;
        assert_eq!(response.status().as_u16(), 200);
        let body = read_json(response).await;
        assert_eq!(
            body.get("bootstrap_error"),
            Some(&json!({
                "error": "enclava_init_failed",
                "terminal": true,
                "retry_after": null,
            }))
        );
    }

    #[tokio::test]
    async fn status_has_no_bootstrap_error_without_error_file() {
        let (state, ready_path, _error_path, _signal_dir, _token_file, _api_server) =
            status_test_state_with_init_files(
                "status-bootstrap-absent",
                Some(b"not-ready\n"),
                None,
            )
            .await;
        assert!(!ready_path.with_file_name("init-error").exists());

        let response = status(State(state)).await;
        assert_eq!(response.status().as_u16(), 200);
        let body = read_json(response).await;
        assert!(
            body.get("bootstrap_error").is_none(),
            "absence of the error file means no diagnostic"
        );
    }

    #[tokio::test]
    async fn status_suppresses_stale_bootstrap_error_once_ready() {
        let (state, ready_path, _error_path, _signal_dir, _token_file, _api_server) = status_test_state_with_init_files(
            "status-bootstrap-ready",
            None,
            Some(
                br#"{"error":"acme_rate_limited","terminal":true,"retry_after":"2026-09-09T12:34:56Z"}"#,
            ),
        )
        .await;

        // Not ready yet: the diagnostic is reported.
        let body = read_json(status(State(state.clone())).await).await;
        assert!(body.get("bootstrap_error").is_some());

        tokio::fs::write(&ready_path, b"ready\n")
            .await
            .expect("mark init ready");
        let body = read_json(status(State(state)).await).await;
        assert!(
            body.get("bootstrap_error").is_none(),
            "a ready process must never report a stale bootstrap_error"
        );
    }

    /// Bounded, nonblocking test rendezvous with the production error-file
    /// probe: opening a FIFO write end with O_NONBLOCK succeeds only once the
    /// probe has opened the read end. ENXIO (no reader yet) is retried with
    /// async sleeps until the deadline. On timeout, the pending reader is
    /// released with a native O_RDWR|O_NONBLOCK open, the FIFO is unlinked so
    /// later opens fail instead of blocking, and the spawned task is joined
    /// (bounded) BEFORE panicking -- so no blocking filesystem operation and
    /// no spawned task are left behind, and old orderings fail promptly
    /// instead of hanging the blocking pool or runtime shutdown.
    async fn rendezvous_with_error_probe<T>(
        task: tokio::task::JoinHandle<T>,
        error_path: &Path,
        timeout: Duration,
    ) -> (std::fs::File, tokio::task::JoinHandle<T>) {
        let fifo = std::ffi::CString::new(error_path.display().to_string()).expect("fifo path");
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o644) }, 0);
        let deadline = Instant::now() + timeout;
        loop {
            let fd = unsafe {
                libc::open(
                    fifo.as_ptr(),
                    libc::O_WRONLY | libc::O_NONBLOCK | libc::O_CLOEXEC,
                )
            };
            if fd >= 0 {
                use std::os::unix::io::FromRawFd;
                let writer = unsafe { std::fs::File::from_raw_fd(fd) };
                return (writer, task);
            }
            let err = std::io::Error::last_os_error();
            assert_eq!(
                err.raw_os_error(),
                Some(libc::ENXIO),
                "unexpected fifo open error: {err}"
            );
            if Instant::now() >= deadline {
                // A production reader open may have started after the last
                // attempt above. Release it, remove the fifo so no later
                // open can block, and finish the spawned task before
                // failing the test. The handle is retained through a
                // &mut-bound timeout; unfinished work is aborted AND awaited
                // -- never detached (abort alone cannot stop an in-flight
                // blocking filesystem operation, which the release above
                // has already made impossible to block indefinitely).
                release_error_probe_fifo(&fifo);
                let mut task = task;
                if tokio::time::timeout(Duration::from_secs(2), &mut task)
                    .await
                    .is_err()
                {
                    task.abort();
                    let _ = tokio::time::timeout(Duration::from_secs(2), &mut task).await;
                }
                panic!("production probe never opened the error fifo within {timeout:?}");
            }
            sleep(Duration::from_millis(5)).await;
        }
    }

    /// Release any pending error-probe fifo operation and remove the fifo:
    /// the O_RDWR|O_NONBLOCK open pairs with a reader blocked in open(2)
    /// (or would satisfy a future read); the unlink happens while that fd is
    /// still held so no new open can block; closing afterwards gives a
    /// released reader immediate EOF. With the path unlinked, later opens
    /// fail with ENOENT instead of blocking.
    fn release_error_probe_fifo(fifo: &std::ffi::CString) {
        unsafe {
            let fd = libc::open(
                fifo.as_ptr(),
                libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
            );
            libc::unlink(fifo.as_ptr());
            if fd >= 0 {
                libc::close(fd);
            }
        }
    }

    #[tokio::test]
    async fn status_suppresses_error_when_readiness_appears_during_error_probe() {
        let (state, ready_path, error_path, _signal_dir, _token_file, _api_server) =
            status_test_state_with_init_files("status-bootstrap-probe-race", None, None).await;

        let status_task = tokio::spawn(async move { status(State(state)).await });
        let (mut writer, status_task) =
            rendezvous_with_error_probe(status_task, &error_path, Duration::from_secs(5)).await;
        // Rendezvous complete: the probe is now reading the error file, so
        // readiness appearing here lands strictly after the (old ordering's)
        // ready check and strictly before the probe result is consumed.
        tokio::fs::write(&ready_path, b"ready\n")
            .await
            .expect("mark init ready while the error probe is in flight");
        std::io::Write::write_all(
            &mut writer,
            br#"{"error":"acme_rate_limited","terminal":true,"retry_after":"2026-09-09T12:34:56Z"}"#,
        )
        .expect("deliver stale terminal error");
        drop(writer);

        let response = tokio::time::timeout(Duration::from_secs(10), status_task)
            .await
            .expect("status completes")
            .expect("status task");
        let body = read_json(response).await;
        assert!(
            body.get("bootstrap_error").is_none(),
            "readiness observed after the error probe must suppress the stale terminal error: {body}"
        );
    }

    #[tokio::test]
    async fn status_readiness_during_stage_read_suppresses_stage_and_error_together() {
        // Readiness appearing while the STAGE read is parked is still the
        // final observation: the fixed phrase released afterwards and the
        // recorded generic error are both suppressed.
        let (state, ready_path, _error, _dir, _token, _api) = status_test_state_with_init_files(
            "status-stage-read-race",
            None,
            Some(br#"{"error":"enclava_init_failed","terminal":true}"#),
        )
        .await;
        let stage_path =
            init_stage_file_from_ready(&state.config.enclava_init_ready_file).expect("derived");

        let status_task = tokio::spawn(async move { status(State(state)).await });
        // Same rendezvous fixture as the error-probe race, parked on the
        // stage FIFO instead.
        let (mut writer, status_task) =
            rendezvous_with_error_probe(status_task, &stage_path, Duration::from_secs(5)).await;
        tokio::fs::write(&ready_path, b"ready\n")
            .await
            .expect("mark init ready while the stage read is parked");
        std::io::Write::write_all(&mut writer, b"waiting for owner seed\n")
            .expect("release the fixed phrase");
        drop(writer);

        let response = tokio::time::timeout(Duration::from_secs(10), status_task)
            .await
            .expect("status completes")
            .expect("status task");
        let body = read_json(response).await;
        assert!(
            body.get("last_init_stage").is_none(),
            "readiness observed after the stage read must suppress the phase: {body}"
        );
        assert!(
            body.get("bootstrap_error").is_none(),
            "readiness observed after the reads must suppress the error too: {body}"
        );
    }

    #[tokio::test]
    async fn status_returns_not_found_for_legacy_mode() {
        let signal_dir = test_signal_dir("status-legacy-mode");
        let state = build_state_with_mode(
            &signal_dir.path,
            "legacy",
            "http://127.0.0.1:8080".to_string(),
            None,
        );

        let response = status(State(state)).await;
        assert_eq!(response.status().as_u16(), 404);
        assert_eq!(read_json(response).await, json!({"error": "not_found"}));
    }

    #[tokio::test]
    async fn unlock_handoff_success() {
        let signal_dir = test_signal_dir("unlock-success");
        let state = build_state(&signal_dir.path);
        fs::write(
            signal_dir.path.join(SIGNAL_UNLOCKED_FILE),
            "unlocked_at=now",
        )
        .expect("write unlocked sentinel");

        let response = unlock(
            State(state.clone()),
            Json(UnlockRequest {
                password: Zeroizing::new("correct-password".to_string()),
            }),
        )
        .await;

        assert_eq!(response.status().as_u16(), 202);
        assert_eq!(read_json(response).await, json!({ "state": "unlocking" }));
        let body = wait_for_ownership_state(&state, "unlocked").await;
        assert_eq!(body["state"], "unlocked");
        assert_eq!(
            state
                .ownership
                .state_json()
                .get("state")
                .and_then(Value::as_str),
            Some("unlocked")
        );
    }

    #[tokio::test]
    async fn unlock_error_and_rate_limit_paths() {
        let wrong_signal_dir = test_signal_dir("unlock-error-paths-wrong");
        let wrong_state = build_state(&wrong_signal_dir.path);

        fs::write(
            wrong_signal_dir.path.join(SIGNAL_ERROR_FILE),
            "wrong_password\n",
        )
        .expect("write wrong_password sentinel");
        let wrong_password = unlock(
            State(wrong_state.clone()),
            Json(UnlockRequest {
                password: Zeroizing::new("bad-password".to_string()),
            }),
        )
        .await;
        assert_eq!(wrong_password.status().as_u16(), 202);
        assert_eq!(
            read_json(wrong_password).await,
            json!({ "state": "unlocking" })
        );
        let body = wait_for_ownership_state(&wrong_state, "locked").await;
        assert_eq!(body["state"], "locked");
        assert_eq!(body["error"], serde_json::Value::Null);
        assert!(!wrong_signal_dir.path.join(SIGNAL_KEY_FILE).exists());
        assert!(!wrong_signal_dir.path.join(SIGNAL_ERROR_FILE).exists());

        let fatal_signal_dir = test_signal_dir("unlock-error-paths-fatal");
        let fatal_state = build_state(&fatal_signal_dir.path);
        fs::write(
            fatal_signal_dir.path.join(SIGNAL_ERROR_FILE),
            "format_failed\n",
        )
        .expect("write fatal sentinel");
        let fatal = unlock(
            State(fatal_state.clone()),
            Json(UnlockRequest {
                password: Zeroizing::new("password".to_string()),
            }),
        )
        .await;
        assert_eq!(fatal.status().as_u16(), 202);
        assert_eq!(read_json(fatal).await, json!({ "state": "unlocking" }));
        let body = wait_for_ownership_state(&fatal_state, "error").await;
        assert_eq!(body["state"], "error");
        assert_eq!(body["error"], "format_failed");

        let timeout_signal_dir = test_signal_dir("unlock-error-paths-timeout");
        let timeout_state = build_state(&timeout_signal_dir.path);
        let timeout = unlock(
            State(timeout_state.clone()),
            Json(UnlockRequest {
                password: Zeroizing::new("password".to_string()),
            }),
        )
        .await;
        assert_eq!(timeout.status().as_u16(), 202);
        assert_eq!(read_json(timeout).await, json!({ "state": "unlocking" }));
        let body = wait_for_ownership_state(&timeout_state, "error").await;
        assert_eq!(body["state"], "error");
        assert_eq!(body["error"], "unlock_timeout");

        let rate_signal_dir = test_signal_dir("unlock-error-paths-rate-limit");
        let rate_state = build_state(&rate_signal_dir.path);
        for _ in 0..5 {
            fs::write(
                rate_signal_dir.path.join(SIGNAL_ERROR_FILE),
                "wrong_password\n",
            )
            .expect("write retry sentinel");
            let retry = unlock(
                State(rate_state.clone()),
                Json(UnlockRequest {
                    password: Zeroizing::new("password".to_string()),
                }),
            )
            .await;
            assert_eq!(retry.status().as_u16(), 202);
            assert_eq!(read_json(retry).await, json!({ "state": "unlocking" }));
            let body = wait_for_ownership_state(&rate_state, "locked").await;
            assert_eq!(body["state"], "locked");
            assert_eq!(body["error"], serde_json::Value::Null);
        }

        let rate_limited = unlock(
            State(rate_state),
            Json(UnlockRequest {
                password: Zeroizing::new("password".to_string()),
            }),
        )
        .await;
        assert_eq!(rate_limited.status().as_u16(), 429);
        assert_eq!(
            read_json(rate_limited).await,
            json!({ "error": "rate_limited", "retry_after": 60 })
        );
    }

    #[tokio::test]
    async fn unlock_password_mode_success() {
        let signal_dir = test_signal_dir("unlock-password-success");
        let owner_seed = [0x21; 32];
        let kbs_server =
            spawn_owner_seed_server(owner_seed, "correct-password", "instance-test-01").await;
        let state = build_state_with_mode(
            &signal_dir.path,
            "password",
            kbs_server.base_url(),
            Some("default/instance-test-01-owner/seed-encrypted".to_string()),
        );

        fs::create_dir_all(signal_dir.path.join(SIGNAL_APP_DATA_SLOT)).expect("create app slot");
        fs::create_dir_all(signal_dir.path.join(SIGNAL_TLS_DATA_SLOT)).expect("create tls slot");
        fs::write(
            signal_dir
                .path
                .join(SIGNAL_APP_DATA_SLOT)
                .join(SIGNAL_UNLOCKED_FILE),
            "unlocked_at=now",
        )
        .expect("write app unlocked sentinel");
        fs::write(
            signal_dir
                .path
                .join(SIGNAL_TLS_DATA_SLOT)
                .join(SIGNAL_UNLOCKED_FILE),
            "unlocked_at=now",
        )
        .expect("write tls unlocked sentinel");

        let response = unlock(
            State(state.clone()),
            Json(UnlockRequest {
                password: Zeroizing::new("correct-password".to_string()),
            }),
        )
        .await;

        assert_eq!(response.status().as_u16(), 202);
        assert_eq!(read_json(response).await, json!({ "state": "unlocking" }));
        let body = wait_for_ownership_state(&state, "unlocked").await;
        assert_eq!(body["state"], "unlocked");
        assert!(
            signal_dir
                .path
                .join(SIGNAL_APP_DATA_SLOT)
                .join(SIGNAL_KEY_FILE)
                .exists(),
            "app-data key file should be written"
        );
        assert!(
            signal_dir
                .path
                .join(SIGNAL_TLS_DATA_SLOT)
                .join(SIGNAL_KEY_FILE)
                .exists(),
            "tls-data key file should be written"
        );
    }

    #[tokio::test]
    async fn unlock_password_mode_can_target_app_data_only() {
        let signal_dir = test_signal_dir("unlock-password-app-data-only");
        let owner_seed = [0x24; 32];
        let kbs_server =
            spawn_owner_seed_server(owner_seed, "correct-password", "instance-test-01").await;
        let state = build_state_with_mode_and_slots(
            &signal_dir.path,
            "password",
            kbs_server.base_url(),
            Some("default/instance-test-01-owner/seed-encrypted".to_string()),
            vec![SIGNAL_APP_DATA_SLOT.to_string()],
        );

        fs::create_dir_all(signal_dir.path.join(SIGNAL_APP_DATA_SLOT)).expect("create app slot");
        fs::write(
            signal_dir
                .path
                .join(SIGNAL_APP_DATA_SLOT)
                .join(SIGNAL_UNLOCKED_FILE),
            "unlocked_at=now",
        )
        .expect("write app unlocked sentinel");

        let response = unlock(
            State(state.clone()),
            Json(UnlockRequest {
                password: Zeroizing::new("correct-password".to_string()),
            }),
        )
        .await;

        assert_eq!(response.status().as_u16(), 202);
        assert_eq!(read_json(response).await, json!({ "state": "unlocking" }));
        let body = wait_for_ownership_state(&state, "unlocked").await;
        assert_eq!(body["state"], "unlocked");
        assert!(
            signal_dir
                .path
                .join(SIGNAL_APP_DATA_SLOT)
                .join(SIGNAL_KEY_FILE)
                .exists(),
            "app-data key file should be written"
        );
        assert!(
            !signal_dir
                .path
                .join(SIGNAL_TLS_DATA_SLOT)
                .join(SIGNAL_KEY_FILE)
                .exists(),
            "tls-data key file should not be written when CAP owns TLS via a separate seed"
        );
    }

    #[test]
    fn parse_bootstrap_init_error_independently_bounds_future_deadline() {
        // now = 2027-01-15T08:00:00Z; the producer bound is 365 days.
        let now_unix = 1_800_000_000i64;
        assert_eq!(
            rfc3339_utc_unix_seconds("2027-01-15T08:00:00Z"),
            Some(now_unix)
        );
        // Leap seconds are not canonical broker output and are rejected.
        assert_eq!(rfc3339_utc_unix_seconds("2016-12-31T23:59:60Z"), None);
        assert_eq!(rfc3339_utc_unix_seconds("2020-01-01T12:34:60Z"), None);
        let at = |deadline: &str| {
            parse_bootstrap_init_error_at(
                format!(
                    r#"{{"error":"acme_rate_limited","terminal":true,"retry_after":"{deadline}"}}"#
                )
                .as_bytes(),
                now_unix,
            )
        };
        // Exactly the 365-day producer maximum is valid and preserved verbatim.
        assert_eq!(
            at("2028-01-15T08:00:00Z").retry_after.as_deref(),
            Some("2028-01-15T08:00:00Z")
        );
        // One minute beyond the bound degrades to a null deadline while the
        // recognized safe terminal code is retained.
        let beyond_bound = at("2028-01-15T08:01:00Z");
        assert_eq!(beyond_bound.code, "acme_rate_limited");
        assert_eq!(beyond_bound.retry_after, None);
        // A malformed deadline (leap second) likewise degrades to null with
        // the safe code retained, and the raw value is never echoed.
        let leap_second = at("2020-01-01T12:34:60Z");
        assert_eq!(leap_second.code, "acme_rate_limited");
        assert_eq!(leap_second.retry_after, None);
        // Elapsed deadlines stay valid with the terminal code intact.
        let elapsed = at("2020-01-01T00:00:00Z");
        assert_eq!(elapsed.code, "acme_rate_limited");
        assert_eq!(elapsed.retry_after.as_deref(), Some("2020-01-01T00:00:00Z"));
    }

    #[tokio::test]
    async fn wait_for_enclava_init_ready_oversized_error_is_generic_content_failure() {
        let signal_dir = test_signal_dir("init-ready-oversized-error");
        let ready_path = signal_dir.path.join("init-ready");
        let error_path = signal_dir.path.join("init-error");
        let mut state = build_state_with_mode(
            &signal_dir.path,
            "password",
            "http://127.0.0.1:1".to_string(),
            Some("default/instance-test-01-owner/seed-encrypted".to_string()),
        );
        {
            let config = Arc::get_mut(&mut state.config).expect("unique config arc");
            config.enclava_init_ready_file = ready_path.display().to_string();
            config.enclava_init_error_file = error_path.display().to_string();
        }
        tokio::fs::write(&ready_path, b"not-ready\n")
            .await
            .expect("write not-ready sentinel");
        let mut oversized =
            br#"{"error":"acme_rate_limited","terminal":true,"retry_after":"2026-09-09T12:34:56Z","pad":"SECRET-SYNTHETIC-PROSE"#
                .to_vec();
        oversized.resize(INIT_ERROR_MAX_BYTES + 4096, b'A');
        tokio::fs::write(&error_path, oversized)
            .await
            .expect("write oversized init error");

        let err = wait_for_enclava_init_ready(&state, Duration::from_secs(1))
            .await
            .unwrap_err();

        // Successfully read but out-of-contract content is a recorded generic
        // init failure -- not an observation (read) failure.
        assert!(
            matches!(&err, OwnershipError::Store(detail) if detail == "enclava_init_failed"),
            "oversized content must be a generic recorded failure, got: {err}"
        );
        let rendered = err.to_string();
        assert!(!rendered.contains("read_failed"));
        assert!(!rendered.contains("SECRET-SYNTHETIC-PROSE"));
    }

    #[tokio::test]
    async fn recovery_oversized_init_error_restores_retry_state() {
        let signal_dir = test_signal_dir("recover-oversized-init-error");
        let owner_seed = [0x37; 32];
        let socket_path = signal_dir.path.join("recover-oversized.sock");
        let ready_path = signal_dir.path.join("recover-oversized-ready");
        let error_path = signal_dir.path.join("recover-oversized-error");
        let listener = tokio::net::UnixListener::bind(&socket_path).expect("bind init socket");
        let error_for_task = error_path.clone();
        let socket_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept init socket");
            let mut reader = TokioBufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.expect("read request");
            let mut oversized =
                br#"{"error":"acme_rate_limited","terminal":true,"pad":"SECRET-SYNTHETIC-PROSE"#
                    .to_vec();
            oversized.resize(INIT_ERROR_MAX_BYTES + 4096, b'A');
            tokio::fs::write(error_for_task, oversized)
                .await
                .expect("write oversized init error");
            reader.get_mut().write_all(b"OK\n").await.expect("reply OK");
        });
        let mut state = build_state_with_mode(
            &signal_dir.path,
            "password",
            "http://127.0.0.1:1".to_string(),
            Some("default/instance-test-01-owner/seed-encrypted".to_string()),
        );
        {
            let config = Arc::get_mut(&mut state.config).expect("unique config arc");
            config.enclava_init_unlock_socket = socket_path.display().to_string();
            config.enclava_init_ready_file = ready_path.display().to_string();
            config.enclava_init_error_file = error_path.display().to_string();
        }
        state.ownership.set_locked();

        let err = verify_owner_seed_for_recovery(&state, &owner_seed, false)
            .await
            .expect_err("oversized init error must fail recovery verification");
        socket_task.await.expect("socket task");

        // A recorded (out-of-contract) init failure keeps the retry semantics:
        // locked again, not the ambiguous restart-required observation path.
        assert!(
            matches!(&err, OwnershipError::Store(detail) if detail == "enclava_init_failed"),
            "expected generic recorded failure, got: {err}"
        );
        assert!(!matches!(err, OwnershipError::UnlockAmbiguous(_)));
        let rendered = err.to_string();
        assert!(!rendered.contains("SECRET-SYNTHETIC-PROSE"));
        let body = state.ownership.state_json();
        assert_eq!(body["state"], "locked");
        assert_eq!(body["error"], serde_json::Value::Null);
    }

    #[tokio::test]
    async fn recovery_recognized_code_with_invalid_deadline_keeps_safe_code() {
        let signal_dir = test_signal_dir("recover-invalid-deadline");
        let owner_seed = [0x39; 32];
        let socket_path = signal_dir.path.join("recover-invalid-deadline.sock");
        let ready_path = signal_dir.path.join("recover-invalid-deadline-ready");
        let error_path = signal_dir.path.join("recover-invalid-deadline-error");
        let listener = tokio::net::UnixListener::bind(&socket_path).expect("bind init socket");
        let error_for_task = error_path.clone();
        let socket_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept init socket");
            let mut reader = TokioBufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.expect("read request");
            // Recognized code with a leap-second deadline (invalid for the
            // canonical broker format): the code must survive, the raw
            // deadline must not.
            tokio::fs::write(
                error_for_task,
                br#"{"error":"acme_rate_limited","terminal":true,"retry_after":"2020-01-01T12:34:60Z"}"#,
            )
            .await
            .expect("write init error");
            reader.get_mut().write_all(b"OK\n").await.expect("reply OK");
        });
        let mut state = build_state_with_mode(
            &signal_dir.path,
            "password",
            "http://127.0.0.1:1".to_string(),
            Some("default/instance-test-01-owner/seed-encrypted".to_string()),
        );
        {
            let config = Arc::get_mut(&mut state.config).expect("unique config arc");
            config.enclava_init_unlock_socket = socket_path.display().to_string();
            config.enclava_init_ready_file = ready_path.display().to_string();
            config.enclava_init_error_file = error_path.display().to_string();
        }
        state.ownership.set_locked();

        let err = verify_owner_seed_for_recovery(&state, &owner_seed, false)
            .await
            .expect_err("recorded init error must fail recovery verification");
        socket_task.await.expect("socket task");

        assert!(
            matches!(&err, OwnershipError::Store(detail)
                if detail == "enclava_init_failed:acme_rate_limited"),
            "expected the recognized safe code, got: {err}"
        );
        let rendered = err.to_string();
        assert!(
            !rendered.contains("12:34:60"),
            "the invalid raw deadline must never reach ownership errors: {rendered}"
        );
        let body = state.ownership.state_json();
        assert_eq!(body["state"], "locked");
        assert_eq!(body["error"], serde_json::Value::Null);
    }

    #[tokio::test]
    async fn recovery_error_file_clear_failure_is_safe_and_restores_state() {
        let signal_dir = test_signal_dir("recover-clear-failure");
        let owner_seed = [0x38; 32];
        let socket_path = signal_dir.path.join("recover-clear-failure.sock");
        let ready_path = signal_dir.path.join("recover-clear-failure-ready");
        let error_path = signal_dir.path.join("recover-clear-failure-error");
        tokio::fs::create_dir(&error_path)
            .await
            .expect("error path is a directory so removal fails");
        let mut state = build_state_with_mode(
            &signal_dir.path,
            "password",
            "http://127.0.0.1:1".to_string(),
            Some("default/instance-test-01-owner/seed-encrypted".to_string()),
        );
        {
            let config = Arc::get_mut(&mut state.config).expect("unique config arc");
            config.enclava_init_unlock_socket = socket_path.display().to_string();
            config.enclava_init_ready_file = ready_path.display().to_string();
            config.enclava_init_error_file = error_path.display().to_string();
        }
        state.ownership.set_locked();

        let err = verify_owner_seed_for_recovery(&state, &owner_seed, false)
            .await
            .expect_err("error-file removal failure must fail recovery");

        assert!(
            matches!(&err, OwnershipError::Store(detail)
                if detail == "enclava_init_error_file_clear_failed"),
            "expected fixed safe clear-failure code, got: {err}"
        );
        let rendered = err.to_string();
        assert!(!rendered.contains("os error"));
        assert!(!rendered.contains(&error_path.display().to_string()));
        let body = state.ownership.state_json();
        assert_eq!(body["state"], "locked");
        assert_eq!(body["error"], serde_json::Value::Null);
    }

    #[tokio::test]
    async fn enclava_init_ready_file_read_failure_is_safe_fixed_code() {
        let signal_dir = test_signal_dir("init-ready-read-failure");
        let ready_path = signal_dir.path.join("init-ready");
        tokio::fs::create_dir(&ready_path)
            .await
            .expect("ready path is a directory so reading fails");
        let mut state = build_state_with_mode(
            &signal_dir.path,
            "password",
            "http://127.0.0.1:1".to_string(),
            Some("default/instance-test-01-owner/seed-encrypted".to_string()),
        );
        {
            let config = Arc::get_mut(&mut state.config).expect("unique config arc");
            config.enclava_init_ready_file = ready_path.display().to_string();
        }

        let err = enclava_init_ready_file_is_ready(&state)
            .await
            .expect_err("reading a directory must fail");
        assert!(
            matches!(&err, OwnershipError::Store(detail)
                if detail == "enclava_init_ready_file_read_failed"),
            "expected fixed safe read-failure code, got: {err}"
        );
        assert!(!err.to_string().contains("os error"));
    }

    #[tokio::test]
    async fn enclava_init_ready_file_requires_ready_content() {
        let signal_dir = test_signal_dir("init-ready-content");
        let ready_path = signal_dir.path.join("init-ready");
        let mut state = build_state_with_mode(
            &signal_dir.path,
            "password",
            "http://127.0.0.1:1".to_string(),
            Some("default/instance-test-01-owner/seed-encrypted".to_string()),
        );
        {
            let config = Arc::get_mut(&mut state.config).expect("unique config arc");
            config.enclava_init_ready_file = ready_path.display().to_string();
        }

        tokio::fs::write(&ready_path, b"not-ready\n")
            .await
            .expect("write not-ready sentinel");
        assert!(
            !enclava_init_ready_file_is_ready(&state).await.unwrap(),
            "the bootstrap not-ready sentinel must not be treated as ready"
        );

        tokio::fs::write(&ready_path, b"ready\n")
            .await
            .expect("write ready sentinel");
        assert!(enclava_init_ready_file_is_ready(&state).await.unwrap());
    }

    #[tokio::test]
    async fn wait_for_enclava_init_ready_surfaces_error_while_not_ready() {
        let signal_dir = test_signal_dir("init-ready-error");
        let ready_path = signal_dir.path.join("init-ready");
        let error_path = signal_dir.path.join("init-error");
        let mut state = build_state_with_mode(
            &signal_dir.path,
            "password",
            "http://127.0.0.1:1".to_string(),
            Some("default/instance-test-01-owner/seed-encrypted".to_string()),
        );
        {
            let config = Arc::get_mut(&mut state.config).expect("unique config arc");
            config.enclava_init_ready_file = ready_path.display().to_string();
            config.enclava_init_error_file = error_path.display().to_string();
        }
        tokio::fs::write(&ready_path, b"not-ready\n")
            .await
            .expect("write not-ready sentinel");
        tokio::fs::write(
            &error_path,
            b"waiting for workload containers failed: SECRET-SYNTHETIC-PROSE\n",
        )
        .await
        .expect("write init error");

        let err = wait_for_enclava_init_ready(&state, Duration::from_secs(1))
            .await
            .unwrap_err();

        let rendered = err.to_string();
        assert_eq!(rendered, "storage_error: enclava_init_failed");
        assert!(
            !rendered.contains("SECRET-SYNTHETIC-PROSE"),
            "legacy free-form error-file content must never be forwarded: {rendered}"
        );
        assert!(
            !rendered.contains("waiting for workload containers"),
            "raw init error prose must never be forwarded: {rendered}"
        );
    }

    #[tokio::test]
    async fn wait_for_enclava_init_ready_reports_recognized_safe_code() {
        let signal_dir = test_signal_dir("init-ready-recognized-code");
        let ready_path = signal_dir.path.join("init-ready");
        let error_path = signal_dir.path.join("init-error");
        let mut state = build_state_with_mode(
            &signal_dir.path,
            "password",
            "http://127.0.0.1:1".to_string(),
            Some("default/instance-test-01-owner/seed-encrypted".to_string()),
        );
        {
            let config = Arc::get_mut(&mut state.config).expect("unique config arc");
            config.enclava_init_ready_file = ready_path.display().to_string();
            config.enclava_init_error_file = error_path.display().to_string();
        }
        tokio::fs::write(&ready_path, b"not-ready\n")
            .await
            .expect("write not-ready sentinel");
        tokio::fs::write(
            &error_path,
            br#"{"error":"acme_rate_limited","terminal":true,"retry_after":"2027-01-02T03:04:05Z","detail":"SECRET-SYNTHETIC-PROSE"}"#,
        )
        .await
        .expect("write init error");

        let err = wait_for_enclava_init_ready(&state, Duration::from_secs(1))
            .await
            .unwrap_err();

        let rendered = err.to_string();
        assert_eq!(
            rendered,
            "storage_error: enclava_init_failed:acme_rate_limited"
        );
        assert!(
            !rendered.contains("SECRET-SYNTHETIC-PROSE"),
            "error-file extras must never be forwarded: {rendered}"
        );
        assert!(
            !rendered.contains("2027-01-02"),
            "the deadline is reported only via the structured status diagnostic: {rendered}"
        );
    }

    #[tokio::test]
    async fn wait_for_enclava_init_ready_prefers_readiness_appearing_during_error_probe() {
        let signal_dir = test_signal_dir("init-ready-probe-race");
        let ready_path = signal_dir.path.join("init-ready");
        let error_path = signal_dir.path.join("init-error");
        let mut state = build_state_with_mode(
            &signal_dir.path,
            "password",
            "http://127.0.0.1:1".to_string(),
            Some("default/instance-test-01-owner/seed-encrypted".to_string()),
        );
        {
            let config = Arc::get_mut(&mut state.config).expect("unique config arc");
            config.enclava_init_ready_file = ready_path.display().to_string();
            config.enclava_init_error_file = error_path.display().to_string();
        }
        let waiter_state = state.clone();
        let waiter_task = tokio::spawn(async move {
            wait_for_enclava_init_ready(&waiter_state, Duration::from_secs(5)).await
        });
        let (mut writer, waiter_task) =
            rendezvous_with_error_probe(waiter_task, &error_path, Duration::from_secs(5)).await;
        // Rendezvous complete: the waiter's error probe is in flight, so
        // readiness appearing here lands strictly after the loop's ready
        // check and strictly before the failure would be surfaced.
        tokio::fs::write(&ready_path, b"ready\n")
            .await
            .expect("mark init ready while the error probe is in flight");
        std::io::Write::write_all(
            &mut writer,
            br#"{"error":"acme_rate_limited","terminal":true,"retry_after":"2026-09-09T12:34:56Z"}"#,
        )
        .expect("deliver stale terminal error");
        drop(writer);

        let outcome = tokio::time::timeout(Duration::from_secs(10), waiter_task)
            .await
            .expect("waiter completes")
            .expect("waiter task");
        assert!(
            outcome.is_ok(),
            "readiness observed after the error probe must win over the stale recorded failure: {outcome:?}"
        );
    }

    #[tokio::test]
    async fn rendezvous_timeout_releases_probe_and_exits_promptly() {
        let signal_dir = test_signal_dir("fifo-rendezvous-timeout");
        let error_path = signal_dir.path.join("init-error");
        let fifo = std::ffi::CString::new(error_path.display().to_string()).expect("fifo path");
        // A task that never touches the error file forces the rendezvous
        // timeout (its sleep is cancellation-safe at runtime shutdown).
        let never_probing_task = tokio::spawn(async {
            sleep(Duration::from_secs(60)).await;
        });
        let helper_error_path = error_path.clone();

        let helper_task = tokio::spawn(async move {
            rendezvous_with_error_probe(
                never_probing_task,
                &helper_error_path,
                Duration::from_millis(200),
            )
            .await
        });
        // The whole timeout path must finish within a small bound; a hang
        // here (blocking fifo op or unjoined task) fails the bound instead.
        let joined = tokio::time::timeout(Duration::from_secs(10), helper_task)
            .await
            .expect("rendezvous timeout path must not hang");
        assert!(
            joined.is_err(),
            "rendezvous must fail when the probe never opens the error fifo"
        );
        // The failure cleanup unlinked the fifo: nothing is left behind and
        // a fresh open of the path fails immediately instead of blocking.
        assert!(
            std::fs::symlink_metadata(&error_path).is_err(),
            "rendezvous failure must leave no fifo behind"
        );
        assert!(unsafe { libc::open(fifo.as_ptr(), libc::O_RDONLY | libc::O_NONBLOCK) } < 0);
    }

    /// Linux-only test observation: a thread blocked opening a FIFO for
    /// reading (no writer) parks in the kernel's `wait_for_partner` wait
    /// queue. Reading /proc wchan is instantaneous and proves a reader is
    /// genuinely blocked in open(2) instead of assuming a sleep sufficed.
    fn fifo_partner_wait_observed() -> bool {
        std::fs::read_dir("/proc/self/task")
            .map(|entries| {
                entries.flatten().any(|entry| {
                    std::fs::read_to_string(entry.path().join("wchan"))
                        .map(|wchan| wchan.trim() == "wait_for_partner")
                        .unwrap_or(false)
                })
            })
            .unwrap_or(false)
    }

    #[tokio::test]
    async fn release_error_probe_fifo_unblocks_a_blocked_reader() {
        let signal_dir = test_signal_dir("fifo-release-blocked-reader");
        let error_path = signal_dir.path.join("init-error");
        let fifo = std::ffi::CString::new(error_path.display().to_string()).expect("fifo path");
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o644) }, 0);

        // A probe-like reader with no writer: its blocking read-end open(2)
        // parks exactly like the production error-file probe would.
        let reader_path = error_path.clone();
        let reader_task = tokio::spawn(async move {
            let mut file = tokio::fs::File::open(&reader_path)
                .await
                .expect("reader open");
            let mut sink = Vec::new();
            tokio::io::AsyncReadExt::read_to_end(&mut file, &mut sink)
                .await
                .expect("reader read");
        });

        // Prove the reader is actually blocked in the FIFO partner wait
        // (bounded observation, no sleep-based assumption) before releasing.
        let observed = tokio::time::timeout(Duration::from_secs(5), async {
            while !fifo_partner_wait_observed() {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .is_ok();
        assert!(
            observed,
            "reader must reach the blocking fifo open (wait_for_partner)"
        );

        release_error_probe_fifo(&fifo);

        // The released reader must complete promptly: its open(2) is paired
        // by the O_RDWR fd and sees EOF once that fd closes.
        tokio::time::timeout(Duration::from_secs(5), reader_task)
            .await
            .expect("blocked reader must be released, not left parked")
            .expect("reader task");
        // The fifo is gone and a fresh open fails immediately.
        assert!(std::fs::symlink_metadata(&error_path).is_err());
        assert!(unsafe { libc::open(fifo.as_ptr(), libc::O_RDONLY | libc::O_NONBLOCK) } < 0);
    }

    #[test]
    fn parse_bootstrap_init_error_accepts_only_exact_contract() {
        let rate_limited = parse_bootstrap_init_error(
            br#"{"error":"acme_rate_limited","terminal":true,"retry_after":"2026-09-09T12:34:56Z"}"#,
        );
        assert_eq!(rate_limited.code, "acme_rate_limited");
        assert_eq!(
            rate_limited.retry_after.as_deref(),
            Some("2026-09-09T12:34:56Z")
        );

        let issuance = parse_bootstrap_init_error(
            br#"{"error":"acme_certificate_issuance_failed","terminal":true,"retry_after":null}"#,
        );
        assert_eq!(issuance.code, "acme_certificate_issuance_failed");
        assert_eq!(issuance.retry_after, None);

        let init_failed =
            parse_bootstrap_init_error(br#"{"error":"enclava_init_failed","terminal":true}"#);
        assert_eq!(init_failed, BootstrapInitError::generic());
        assert_eq!(
            rate_limited.status_json(),
            json!({
                "error": "acme_rate_limited",
                "terminal": true,
                "retry_after": "2026-09-09T12:34:56Z",
            })
        );
        assert_eq!(
            rate_limited.ownership_detail(),
            "enclava_init_failed:acme_rate_limited"
        );
        assert_eq!(init_failed.ownership_detail(), "enclava_init_failed");

        for bytes in [
            &b"waiting for workload containers failed"[..],
            b"{}",
            br#"{"error":"acme_rate_limited"}"#,
            br#"{"error":"acme_rate_limited","terminal":"true"}"#,
            br#"["acme_rate_limited"]"#,
            br#"{"error":"tls_broker_transport_failed_v2","terminal":true,"transport_attempts":23,"transport_elapsed_ms":285000}"#,
            br#"{"error":"TLS_BROKER_TRANSPORT_FAILED","terminal":true}"#,
            br#"{"error":" tls_broker_transport_failed","terminal":true}"#,
            br#"{"error":"enclava_init_failed:tls_broker_transport_failed","terminal":true}"#,
        ] {
            assert_eq!(
                parse_bootstrap_init_error(bytes),
                BootstrapInitError::generic(),
                "input must collapse to the generic safe failure"
            );
        }

        // A code outside the recognized set never surfaces the cap#473
        // statistics, even when it carries them: the siblings are read only
        // after recognition, so an unknown future code — or the real code
        // without `terminal: true` — degrades exactly as before, to generic(),
        // with a status object free of any transport key.
        for bytes in [
            &br#"{"error":"provider_said_boom","terminal":true,"transport_attempts":23,"transport_elapsed_ms":285000}"#[..],
            br#"{"error":"tls_broker_transport_failed_v2","terminal":true,"transport_attempts":23,"transport_elapsed_ms":285000}"#,
            br#"{"error":"tls_broker_transport_failed","terminal":false,"transport_attempts":23,"transport_elapsed_ms":285000}"#,
        ] {
            let diagnostic = parse_bootstrap_init_error(bytes);
            assert_eq!(diagnostic, BootstrapInitError::generic(), "{bytes:?}");
            assert_eq!(diagnostic.ownership_detail(), INIT_ERROR_CODE_INIT_FAILED, "{bytes:?}");
            let rendered = diagnostic.status_json();
            assert!(rendered.get("transport_attempts").is_none(), "{bytes:?}");
            assert!(rendered.get("transport_elapsed_ms").is_none(), "{bytes:?}");
        }

        // Invalid retry_after values degrade to null while the recognized
        // safe terminal code is retained; the raw value is never echoed.
        let invalid_deadlines: &[&[u8]] = &[
            br#"{"error":"acme_rate_limited","terminal":true,"retry_after":"2026-09-09T12:34:56+01:00"}"#,
            br#"{"error":"acme_rate_limited","terminal":true,"retry_after":"2020-01-01T12:34:60Z"}"#,
            br#"{"error":"acme_rate_limited","terminal":true,"retry_after":42}"#,
        ];
        for bytes in invalid_deadlines {
            let diagnostic = parse_bootstrap_init_error(bytes);
            assert_eq!(diagnostic.code, "acme_rate_limited");
            assert_eq!(diagnostic.retry_after, None);
            assert_eq!(
                diagnostic.status_json(),
                json!({
                    "error": "acme_rate_limited",
                    "terminal": true,
                    "retry_after": null,
                })
            );
        }
    }

    #[test]
    fn parse_bootstrap_init_error_keeps_tls_broker_transport_failed_and_its_statistics() {
        let typed = parse_bootstrap_init_error(
            br#"{"error":"tls_broker_transport_failed","terminal":true,"retry_after":null,"failed_stage":null,"failed_step":null,"transport_attempts":23,"transport_elapsed_ms":285000}"#,
        );
        assert_eq!(typed.code, INIT_ERROR_CODE_TLS_BROKER_TRANSPORT_FAILED);
        assert_eq!(typed.step, None, "a broker failure never carries a step");
        assert_eq!(typed.retry_after, None);
        assert_eq!(typed.transport_attempts, Some(23));
        assert_eq!(typed.transport_elapsed_ms, Some(285_000));
        assert_eq!(typed.ownership_detail(), INIT_ERROR_CODE_INIT_FAILED);
        assert_eq!(
            typed.status_json(),
            json!({
                "error": "tls_broker_transport_failed",
                "terminal": true,
                "retry_after": null,
                "transport_attempts": 23,
                "transport_elapsed_ms": 285_000,
            })
        );

        // The bounds are inclusive: the largest in-bound values are kept.
        let at_bounds = parse_bootstrap_init_error(
            br#"{"error":"tls_broker_transport_failed","terminal":true,"transport_attempts":10000,"transport_elapsed_ms":3600000}"#,
        );
        assert_eq!(at_bounds.transport_attempts, Some(10_000));
        assert_eq!(at_bounds.transport_elapsed_ms, Some(3_600_000));

        // A sibling beyond its bound or not a JSON integer is dropped — that
        // sibling only: the code and the other statistic are untouched.
        let with_siblings = |attempts: Value, elapsed_ms: Value| {
            let payload = json!({
                "error": "tls_broker_transport_failed",
                "terminal": true,
                "retry_after": null,
                "transport_attempts": attempts,
                "transport_elapsed_ms": elapsed_ms,
            });
            parse_bootstrap_init_error(payload.to_string().as_bytes())
        };
        for attempts in [
            json!(10_001),
            json!("23"),
            json!(23.0),
            json!(-1),
            json!(true),
        ] {
            let diagnostic = with_siblings(attempts.clone(), json!(285_000));
            assert_eq!(
                diagnostic.code, INIT_ERROR_CODE_TLS_BROKER_TRANSPORT_FAILED,
                "{attempts}"
            );
            assert_eq!(
                diagnostic.transport_attempts, None,
                "{attempts} must be dropped"
            );
            assert_eq!(
                diagnostic.transport_elapsed_ms,
                Some(285_000),
                "{attempts}: the other statistic is kept"
            );
            let rendered = diagnostic.status_json();
            assert_eq!(rendered.get("transport_attempts"), None, "{attempts}");
            assert_eq!(
                rendered.get("transport_elapsed_ms"),
                Some(&json!(285_000)),
                "{attempts}"
            );
        }
        for elapsed_ms in [
            json!(3_600_001),
            json!("285000"),
            json!(285_000.5),
            json!(-1),
            json!(false),
        ] {
            let diagnostic = with_siblings(json!(23), elapsed_ms.clone());
            assert_eq!(
                diagnostic.code, INIT_ERROR_CODE_TLS_BROKER_TRANSPORT_FAILED,
                "{elapsed_ms}"
            );
            assert_eq!(
                diagnostic.transport_attempts,
                Some(23),
                "{elapsed_ms}: the other statistic is kept"
            );
            assert_eq!(
                diagnostic.transport_elapsed_ms, None,
                "{elapsed_ms} must be dropped"
            );
        }

        // Absent siblings stay absent; the code is still recognized.
        let bare = parse_bootstrap_init_error(
            br#"{"error":"tls_broker_transport_failed","terminal":true}"#,
        );
        assert_eq!(bare.code, INIT_ERROR_CODE_TLS_BROKER_TRANSPORT_FAILED);
        assert_eq!(
            bare.status_json(),
            json!({
                "error": "tls_broker_transport_failed",
                "terminal": true,
                "retry_after": null,
            })
        );
    }

    #[test]
    fn init_error_codes_match_the_paired_contracts() {
        // An independent literal, in the CLI's pinned order (enclava-labs/cap,
        // crates/enclava-cli/src/tee_client/tests/mod.rs,
        // `terminal_bootstrap_error_codes_are_the_stable_contract`) and equal
        // to the producer's code table (crates/enclava-init/src/safe_diagnostics.rs).
        // Below: the two statistic bounds, pinned the same way against the
        // CLI's filters in the same file.
        assert_eq!(
            [
                INIT_ERROR_CODE_RATE_LIMITED,
                INIT_ERROR_CODE_CERTIFICATE_ISSUANCE_FAILED,
                INIT_ERROR_CODE_TLS_BROKER_TRANSPORT_FAILED,
                INIT_ERROR_CODE_INIT_FAILED,
            ],
            [
                "acme_rate_limited",
                "acme_certificate_issuance_failed",
                "tls_broker_transport_failed",
                "enclava_init_failed",
            ]
        );
        // The two bounds are part of the same paired contract (the CLI's
        // filters in the same file): pinned as independent literals so a cap
        // change to either shows up here as a red test, not as a silent
        // disagreement between the proxy and the CLI.
        assert_eq!(
            [
                INIT_ERROR_TRANSPORT_ATTEMPTS_MAX as u64,
                INIT_ERROR_TRANSPORT_ELAPSED_MS_MAX,
            ],
            [10_000u64, 3_600_000u64]
        );
    }

    #[test]
    fn rfc3339_utc_validator_accepts_only_canonical_broker_timestamps() {
        for value in ["2026-09-09T12:34:56Z", "2028-02-29T00:00:00Z"] {
            assert!(is_valid_rfc3339_utc(value), "{value} must be valid");
        }
        for value in [
            "",
            "2026-09-09",
            "2026-09-09 12:34:56Z",
            "2026-13-09T12:34:56Z",
            "2027-02-29T12:34:56Z",
            "2026-09-31T12:34:56Z",
            "2026-09-09T24:00:00Z",
            "2026-09-09T12:60:00Z",
            "2020-01-01T12:34:60Z",
            "2026-12-31T23:59:60Z",
            "2026-09-09T12:34:61Z",
            "2026-09-09T12:34:56",
            "2026-09-09T12:34:56z",
            "2026-09-09T12:34:56+00:00",
            "2026-09-09T12:34:56+01:00",
            "2026-09-09T12:34:56-00:00",
            "2026-09-09T12:34:56.Z",
            "2026-09-09T12:34:56.123456789Z",
            "not-a-timestamp",
        ] {
            assert!(!is_valid_rfc3339_utc(value), "{value} must be rejected");
        }
    }

    #[test]
    fn parse_bootstrap_init_error_preserves_elapsed_deadline() {
        // An elapsed retry_after does not erase the terminal failure; it means
        // a retry may be attempted separately. It is preserved verbatim.
        let diagnostic = parse_bootstrap_init_error(
            br#"{"error":"acme_rate_limited","terminal":true,"retry_after":"2020-01-01T00:00:00Z"}"#,
        );
        assert_eq!(diagnostic.code, "acme_rate_limited");
        assert_eq!(
            diagnostic.retry_after.as_deref(),
            Some("2020-01-01T00:00:00Z")
        );
        assert_eq!(
            diagnostic.status_json(),
            json!({
                "error": "acme_rate_limited",
                "terminal": true,
                "retry_after": "2020-01-01T00:00:00Z",
            })
        );
    }

    fn acme_marker_json(retry_after_unix: u64) -> String {
        format!(
            "{{\"error\":\"acme_rate_limited\",\"terminal\":false,\
             \"retry_after\":\"2026-09-16T00:00:00Z\",\
             \"retry_after_unix\":{retry_after_unix}}}\n"
        )
    }

    #[test]
    fn acme_cooldown_marker_accepts_only_bounded_live_contract() {
        let now = 1_789_000_000u64;
        let horizon = now + ACME_COOLDOWN_MAX_EXTENSION.as_secs();
        let valid = acme_marker_json(now + 1800);
        let parsed = parse_acme_cooldown_marker(valid.as_bytes(), now, horizon)
            .expect("valid live marker parses");
        assert_eq!(parsed.retry_after_unix, now + 1800);
        assert_eq!(parsed.retry_after, "2026-09-16T00:00:00Z");

        for (label, body) in [
            ("elapsed deadline", acme_marker_json(now)),
            ("beyond horizon", acme_marker_json(horizon + 1)),
            (
                "wrong code",
                valid.replace("acme_rate_limited", "acme_certificate_issuance_failed"),
            ),
            (
                "terminal marker",
                valid.replace("\"terminal\":false", "\"terminal\":true"),
            ),
            (
                "missing unix",
                valid.replace(",\"retry_after_unix\":1789001800", ""),
            ),
            (
                "fractional unix",
                valid.replace("1789001800", "1789001800.5"),
            ),
            ("not json", "garbage".to_string()),
            ("empty", String::new()),
        ] {
            assert!(
                parse_acme_cooldown_marker(body.as_bytes(), now, horizon).is_none(),
                "must not extend on: {label}"
            );
        }
    }

    #[tokio::test]
    async fn acme_cooldown_extends_init_ready_watch_past_original_timeout() {
        let signal_dir = test_signal_dir("init-ready-acme-cooldown");
        let ready_path = signal_dir.path.join("init-ready");
        let error_path = signal_dir.path.join("init-error");
        let cooldown_path = signal_dir.path.join("init-acme-cooldown");
        let mut state = build_state_with_mode(
            &signal_dir.path,
            "password",
            "http://127.0.0.1:1".to_string(),
            Some("default/instance-test-01-owner/seed-encrypted".to_string()),
        );
        {
            let config = Arc::get_mut(&mut state.config).expect("unique config arc");
            config.enclava_init_ready_file = ready_path.display().to_string();
            config.enclava_init_error_file = error_path.display().to_string();
            config.enclava_init_acme_cooldown_file = cooldown_path.display().to_string();
        }
        tokio::fs::write(&ready_path, b"not-ready\n")
            .await
            .expect("write not-ready sentinel");
        let deadline_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 2;
        tokio::fs::write(&cooldown_path, acme_marker_json(deadline_unix))
            .await
            .expect("write cooldown marker");

        // The init side flips ready at ~400ms — past the 100ms watch
        // timeout that would fire without the cooldown extension.
        let ready_writer = ready_path.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(400)).await;
            tokio::fs::write(&ready_writer, b"ready\n")
                .await
                .expect("write ready sentinel");
        });

        wait_for_enclava_init_ready(&state, Duration::from_millis(100))
            .await
            .expect("cooldown marker must extend the watch until ready");
    }

    #[tokio::test]
    async fn terminal_error_file_still_wins_over_live_cooldown_marker() {
        let signal_dir = test_signal_dir("init-ready-acme-error-wins");
        let ready_path = signal_dir.path.join("init-ready");
        let error_path = signal_dir.path.join("init-error");
        let cooldown_path = signal_dir.path.join("init-acme-cooldown");
        let mut state = build_state_with_mode(
            &signal_dir.path,
            "password",
            "http://127.0.0.1:1".to_string(),
            Some("default/instance-test-01-owner/seed-encrypted".to_string()),
        );
        {
            let config = Arc::get_mut(&mut state.config).expect("unique config arc");
            config.enclava_init_ready_file = ready_path.display().to_string();
            config.enclava_init_error_file = error_path.display().to_string();
            config.enclava_init_acme_cooldown_file = cooldown_path.display().to_string();
        }
        let deadline_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 3600;
        tokio::fs::write(&cooldown_path, acme_marker_json(deadline_unix))
            .await
            .expect("write cooldown marker");
        tokio::fs::write(&error_path, b"{\"error\":\"enclava_init_failed\"}\n")
            .await
            .expect("write init error");

        let err = wait_for_enclava_init_ready(&state, Duration::from_secs(60))
            .await
            .unwrap_err();

        assert!(err.to_string().contains("enclava_init_failed"));
    }

    #[tokio::test]
    async fn read_acme_cooldown_ignores_unusable_marker_files() {
        let signal_dir = test_signal_dir("acme-cooldown-read");
        let cooldown_path = signal_dir.path.join("init-acme-cooldown");
        let mut state = build_state_with_mode(
            &signal_dir.path,
            "password",
            "http://127.0.0.1:1".to_string(),
            Some("default/instance-test-01-owner/seed-encrypted".to_string()),
        );
        {
            let config = Arc::get_mut(&mut state.config).expect("unique config arc");
            config.enclava_init_acme_cooldown_file = cooldown_path.display().to_string();
        }

        // Absent → None.
        assert!(read_acme_cooldown(&state).await.is_none());

        // Valid future marker → Some with the surfaced timestamp.
        let deadline_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 3600;
        tokio::fs::write(&cooldown_path, acme_marker_json(deadline_unix))
            .await
            .unwrap();
        let cooldown = read_acme_cooldown(&state)
            .await
            .expect("live marker must be read");
        assert_eq!(cooldown.retry_after, "2026-09-16T00:00:00Z");

        // Elapsed marker → None.
        let past = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            - 60;
        tokio::fs::write(&cooldown_path, acme_marker_json(past))
            .await
            .unwrap();
        assert!(read_acme_cooldown(&state).await.is_none());

        // Terminal marker → None.
        tokio::fs::write(
            &cooldown_path,
            acme_marker_json(deadline_unix).replace("\"terminal\":false", "\"terminal\":true"),
        )
        .await
        .unwrap();
        assert!(read_acme_cooldown(&state).await.is_none());
    }

    #[tokio::test]
    async fn recovery_ready_observation_failure_stays_reserved() {
        let signal_dir = test_signal_dir("recover-ready-observation-failure");
        let owner_seed = [0x35; 32];
        let socket_path = signal_dir.path.join("recover-ready-observation.sock");
        let ready_path = signal_dir.path.join("recover-ready-observation-ready");
        let listener = tokio::net::UnixListener::bind(&socket_path).expect("bind init socket");
        let ready_for_task = ready_path.clone();
        let socket_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept init socket");
            let mut reader = TokioBufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.expect("read request");
            tokio::fs::create_dir(ready_for_task)
                .await
                .expect("replace missing ready file with directory");
            reader.get_mut().write_all(b"OK\n").await.expect("reply OK");
        });
        let mut state = build_state_with_mode(
            &signal_dir.path,
            "password",
            "http://127.0.0.1:1".to_string(),
            Some("default/instance-test-01-owner/seed-encrypted".to_string()),
        );
        {
            let config = Arc::get_mut(&mut state.config).expect("unique config arc");
            config.enclava_init_unlock_socket = socket_path.display().to_string();
            // Reading a directory as the ready sentinel produces a deterministic
            // observation error after init has acknowledged the seed.
            config.enclava_init_ready_file = ready_path.display().to_string();
        }
        state.ownership.set_locked();

        let err = verify_owner_seed_for_recovery(&state, &owner_seed, false)
            .await
            .expect_err("ready observation failure must be ambiguous");

        socket_task.await.expect("socket task");
        assert!(matches!(err, OwnershipError::UnlockAmbiguous(_)));
        let rendered = err.to_string();
        assert!(
            rendered.contains("enclava_init_ready_file_read_failed"),
            "ready-file read failures keep their fixed safe code: {rendered}"
        );
        assert!(!rendered.contains("os error"));
        assert_eq!(state.ownership.state_json()["state"], "unlocking");
    }

    #[tokio::test]
    async fn recovery_clears_stale_init_error_before_sending_seed() {
        let signal_dir = test_signal_dir("recover-clears-stale-init-error");
        let owner_seed = [0x36; 32];
        let socket_path = signal_dir.path.join("recover-clears-error.sock");
        let ready_path = signal_dir.path.join("recover-clears-error-ready");
        let error_path = signal_dir.path.join("recover-clears-error-stale");
        tokio::fs::write(&error_path, "luks_open_failed\n")
            .await
            .expect("write stale init error");
        let listener = tokio::net::UnixListener::bind(&socket_path).expect("bind init socket");
        let ready_for_task = ready_path.clone();
        let error_for_task = error_path.clone();
        let socket_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept init socket");
            let mut reader = TokioBufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.expect("read request");
            assert!(
                !error_for_task.exists(),
                "stale init error must be removed before the new seed is sent"
            );
            tokio::fs::write(ready_for_task, "ready\n")
                .await
                .expect("mark init ready");
            reader.get_mut().write_all(b"OK\n").await.expect("reply OK");
        });
        let mut state = build_state_with_mode(
            &signal_dir.path,
            "password",
            "http://127.0.0.1:1".to_string(),
            Some("default/instance-test-01-owner/seed-encrypted".to_string()),
        );
        {
            let config = Arc::get_mut(&mut state.config).expect("unique config arc");
            config.enclava_init_unlock_socket = socket_path.display().to_string();
            config.enclava_init_ready_file = ready_path.display().to_string();
            config.enclava_init_error_file = error_path.display().to_string();
        }
        state.ownership.set_locked();

        assert!(verify_owner_seed_for_recovery(&state, &owner_seed, false)
            .await
            .expect("recovery verification"));
        socket_task.await.expect("socket task");
        assert_eq!(state.ownership.state_json()["state"], "unlocking");
        let status_body = read_json(status(State(state)).await).await;
        assert!(
            status_body.get("bootstrap_error").is_none(),
            "recovery must clear stale bootstrap diagnostics before sending a new seed: {status_body}"
        );
    }

    #[tokio::test]
    async fn unlock_password_mode_uses_enclava_init_socket_when_configured() {
        let signal_dir = test_signal_dir("unlock-password-init-socket");
        let owner_seed = [0x25; 32];
        let kbs_server =
            spawn_owner_seed_server(owner_seed, "correct-password", "instance-test-01").await;
        let socket_path = signal_dir.path.join("unlock.sock");
        let ready_path = signal_dir.path.join("init-ready");
        let error_path = signal_dir.path.join("init-error");
        let ready_for_task = ready_path.clone();
        let listener = tokio::net::UnixListener::bind(&socket_path).expect("bind init socket");
        let socket_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept init socket");
            let mut reader = TokioBufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.expect("read request");
            reader.get_mut().write_all(b"OK\n").await.expect("reply OK");
            tokio::fs::write(&ready_for_task, b"ready\n")
                .await
                .expect("write ready file");
            line
        });

        let mut state = build_state_with_mode(
            &signal_dir.path,
            "password",
            kbs_server.base_url(),
            Some("default/instance-test-01-owner/seed-encrypted".to_string()),
        );
        {
            let config = Arc::get_mut(&mut state.config).expect("unique config arc");
            config.enclava_init_unlock_socket = socket_path.display().to_string();
            config.enclava_init_ready_file = ready_path.display().to_string();
            config.enclava_init_error_file = error_path.display().to_string();
        }

        let response = unlock(
            State(state.clone()),
            Json(UnlockRequest {
                password: Zeroizing::new("correct-password".to_string()),
            }),
        )
        .await;

        assert_eq!(response.status().as_u16(), 202);
        assert_eq!(read_json(response).await, json!({ "state": "unlocking" }));
        let request_line = socket_task.await.expect("socket task");
        let body = wait_for_ownership_state(&state, "unlocked").await;
        assert_eq!(body["state"], "unlocked");
        assert_eq!(
            request_line.trim_end(),
            format!(
                "owner-seed-v1:{}",
                BASE64_URL_SAFE_NO_PAD.encode(owner_seed)
            )
        );
        assert!(
            !signal_dir
                .path
                .join(SIGNAL_APP_DATA_SLOT)
                .join(SIGNAL_KEY_FILE)
                .exists(),
            "init-socket mode must not write old app-data handoff files"
        );
    }

    #[tokio::test]
    async fn unlock_password_mode_marks_unlocked_once_init_accepts_seed() {
        let signal_dir = test_signal_dir("unlock-password-init-socket-accepted");
        let owner_seed = [0x28; 32];
        let kbs_server =
            spawn_owner_seed_server(owner_seed, "correct-password", "instance-test-01").await;
        let socket_path = signal_dir.path.join("unlock.sock");
        let ready_path = signal_dir.path.join("init-ready");
        let error_path = signal_dir.path.join("init-error");
        let ready_for_task = ready_path.clone();
        let listener = tokio::net::UnixListener::bind(&socket_path).expect("bind init socket");
        let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let socket_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept init socket");
            let mut reader = TokioBufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.expect("read request");
            reader.get_mut().write_all(b"OK\n").await.expect("reply OK");
            accepted_tx.send(()).expect("notify accepted");
            ready_rx.await.expect("wait for ready release");
            tokio::fs::write(&ready_for_task, b"ready\n")
                .await
                .expect("write ready file");
            line
        });

        let mut state = build_state_with_mode(
            &signal_dir.path,
            "password",
            kbs_server.base_url(),
            Some("default/instance-test-01-owner/seed-encrypted".to_string()),
        );
        {
            let config = Arc::get_mut(&mut state.config).expect("unique config arc");
            config.enclava_init_unlock_socket = socket_path.display().to_string();
            config.enclava_init_ready_file = ready_path.display().to_string();
            config.enclava_init_error_file = error_path.display().to_string();
        }

        let response = unlock(
            State(state.clone()),
            Json(UnlockRequest {
                password: Zeroizing::new("correct-password".to_string()),
            }),
        )
        .await;

        assert_eq!(response.status().as_u16(), 202);
        accepted_rx.await.expect("init accepted owner seed");
        let body = wait_for_ownership_state(&state, "unlocked").await;
        assert_eq!(body["state"], "unlocked");
        ready_tx.send(()).expect("release ready writer");
        let request_line = socket_task.await.expect("socket task");
        assert_eq!(
            request_line.trim_end(),
            format!(
                "owner-seed-v1:{}",
                BASE64_URL_SAFE_NO_PAD.encode(owner_seed)
            )
        );
    }

    #[tokio::test]
    async fn unlock_password_mode_recovers_when_init_is_already_ready() {
        let signal_dir = test_signal_dir("unlock-password-init-already-ready");
        let owner_seed = [0x29; 32];
        let kbs_server =
            spawn_owner_seed_server(owner_seed, "correct-password", "instance-test-01").await;
        let socket_path = signal_dir.path.join("unlock.sock");
        let ready_path = signal_dir.path.join("init-ready");
        let error_path = signal_dir.path.join("init-error");
        tokio::fs::write(&ready_path, b"ready\n")
            .await
            .expect("write ready file");

        let mut state = build_state_with_mode(
            &signal_dir.path,
            "password",
            kbs_server.base_url(),
            Some("default/instance-test-01-owner/seed-encrypted".to_string()),
        );
        {
            let config = Arc::get_mut(&mut state.config).expect("unique config arc");
            config.enclava_init_unlock_socket = socket_path.display().to_string();
            config.enclava_init_ready_file = ready_path.display().to_string();
            config.enclava_init_error_file = error_path.display().to_string();
        }

        let response = unlock(
            State(state.clone()),
            Json(UnlockRequest {
                password: Zeroizing::new("correct-password".to_string()),
            }),
        )
        .await;

        assert_eq!(response.status().as_u16(), 202);
        let body = wait_for_ownership_state(&state, "unlocked").await;
        assert_eq!(body["state"], "unlocked");
    }

    #[tokio::test]
    async fn unlock_password_mode_init_socket_surfaces_init_error() {
        let signal_dir = test_signal_dir("unlock-password-init-socket-error");
        let owner_seed = [0x26; 32];
        let kbs_server =
            spawn_owner_seed_server(owner_seed, "correct-password", "instance-test-01").await;
        let socket_path = signal_dir.path.join("unlock.sock");
        let ready_path = signal_dir.path.join("init-ready");
        let error_path = signal_dir.path.join("init-error");
        let error_for_task = error_path.clone();
        let listener = tokio::net::UnixListener::bind(&socket_path).expect("bind init socket");
        let socket_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept init socket");
            let mut reader = TokioBufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.expect("read request");
            reader.get_mut().write_all(b"OK\n").await.expect("reply OK");
            tokio::fs::write(
                &error_for_task,
                b"opening state volume /dev/csi0: activate failed\n",
            )
            .await
            .expect("write init error");
            line
        });

        let mut state = build_state_with_mode(
            &signal_dir.path,
            "password",
            kbs_server.base_url(),
            Some("default/instance-test-01-owner/seed-encrypted".to_string()),
        );
        {
            let config = Arc::get_mut(&mut state.config).expect("unique config arc");
            config.enclava_init_unlock_socket = socket_path.display().to_string();
            config.enclava_init_ready_file = ready_path.display().to_string();
            config.enclava_init_error_file = error_path.display().to_string();
        }

        let response = unlock(
            State(state.clone()),
            Json(UnlockRequest {
                password: Zeroizing::new("correct-password".to_string()),
            }),
        )
        .await;

        assert_eq!(response.status().as_u16(), 202);
        assert_eq!(read_json(response).await, json!({ "state": "unlocking" }));
        let body = wait_for_ownership_state(&state, "error").await;
        assert_eq!(body["state"], "error");
        assert_eq!(body["error"], "storage_error: enclava_init_failed");
        assert!(
            !body["error"]
                .as_str()
                .unwrap_or_default()
                .contains("/dev/csi0"),
            "raw init error-file content must never surface in status/error output"
        );
        let request_line = socket_task.await.expect("socket task");
        assert_eq!(
            request_line.trim_end(),
            format!(
                "owner-seed-v1:{}",
                BASE64_URL_SAFE_NO_PAD.encode(owner_seed)
            )
        );
    }

    #[tokio::test]
    async fn unlock_password_mode_wrong_password() {
        let signal_dir = test_signal_dir("unlock-password-wrong-password");
        let owner_seed = [0x31; 32];
        let kbs_server =
            spawn_owner_seed_server(owner_seed, "correct-password", "instance-test-01").await;
        let state = build_state_with_mode(
            &signal_dir.path,
            "password",
            kbs_server.base_url(),
            Some("default/instance-test-01-owner/seed-encrypted".to_string()),
        );

        let response = unlock(
            State(state.clone()),
            Json(UnlockRequest {
                password: Zeroizing::new("bad-password".to_string()),
            }),
        )
        .await;

        assert_eq!(response.status().as_u16(), 202);
        assert_eq!(read_json(response).await, json!({ "state": "unlocking" }));
        let body = wait_for_ownership_state(&state, "locked").await;
        assert_eq!(body["state"], "locked");
        assert_eq!(body["error"], serde_json::Value::Null);
        assert!(
            !signal_dir
                .path
                .join(SIGNAL_APP_DATA_SLOT)
                .join(SIGNAL_KEY_FILE)
                .exists(),
            "password failures must not write app-data key files"
        );
        assert!(
            !signal_dir
                .path
                .join(SIGNAL_TLS_DATA_SLOT)
                .join(SIGNAL_KEY_FILE)
                .exists(),
            "password failures must not write tls-data key files"
        );
    }

    #[tokio::test]
    async fn unlock_password_mode_slot_failure_surfaces_slot_name() {
        let signal_dir = test_signal_dir("unlock-password-slot-failure");
        let owner_seed = [0x41; 32];
        let kbs_server =
            spawn_owner_seed_server(owner_seed, "correct-password", "instance-test-01").await;
        let state = build_state_with_mode(
            &signal_dir.path,
            "password",
            kbs_server.base_url(),
            Some("default/instance-test-01-owner/seed-encrypted".to_string()),
        );

        fs::create_dir_all(signal_dir.path.join(SIGNAL_APP_DATA_SLOT)).expect("create app slot");
        fs::create_dir_all(signal_dir.path.join(SIGNAL_TLS_DATA_SLOT)).expect("create tls slot");
        fs::write(
            signal_dir
                .path
                .join(SIGNAL_APP_DATA_SLOT)
                .join(SIGNAL_ERROR_FILE),
            "mount_failed\n",
        )
        .expect("write slot error");

        let response = unlock(
            State(state.clone()),
            Json(UnlockRequest {
                password: Zeroizing::new("correct-password".to_string()),
            }),
        )
        .await;

        assert_eq!(response.status().as_u16(), 202);
        assert_eq!(read_json(response).await, json!({ "state": "unlocking" }));
        let body = wait_for_ownership_state(&state, "error").await;
        assert_eq!(body["state"], "error");
        assert_eq!(
            body["error"],
            "storage_error: app-data_unlock_failed:mount_failed"
        );
    }

    #[tokio::test]
    async fn bootstrap_claim_persists_encrypted_seed_and_returns_recovery_material() {
        let signal_dir = test_signal_dir("bootstrap-claim");
        mark_password_slots_unlocked(&signal_dir.path);

        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let bootstrap_hash = bootstrap_owner_pubkey_hash(&signing_key);
        let api_server = spawn_test_api_server(
            owner_escrow_secret_json(None, None),
            test_identity_claims(&bootstrap_hash),
            HashMap::new(),
        )
        .await;
        let token_file = test_temp_file("bootstrap-claim-token", "test-token");
        let state = build_state_with_secret_backend(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            &token_file.path,
        );
        initialize_ownership_state(&state).await;

        let body = claim_owner(&state, &signing_key, "claim-password").await;
        assert_eq!(
            body.get("status").and_then(Value::as_str),
            Some("CLAIM_ACCEPTED")
        );
        assert_eq!(body.get("state").and_then(Value::as_str), Some("unlocked"));
        assert!(
            body.get("owner_seed_mnemonic")
                .and_then(Value::as_str)
                .map(|value| !value.is_empty())
                .unwrap_or(false),
            "claim should return a non-empty mnemonic"
        );

        let secret = api_server.secret_json();
        let encrypted = decode_secret_field(&secret, "seed-encrypted").expect("seed-encrypted");
        assert!(
            decode_secret_field(&secret, "seed-sealed").is_none(),
            "claim should not create an auto-unlock seal"
        );

        let owner_seed = decrypt_owner_seed_with_password(&state, &encrypted, "claim-password");
        assert_eq!(
            state.ownership.owner_seed_mnemonic(&owner_seed).unwrap(),
            body.get("owner_seed_mnemonic")
                .and_then(Value::as_str)
                .unwrap()
        );
        assert_eq!(
            state
                .ownership
                .owner_public_key_b64url(&owner_seed)
                .unwrap(),
            body.get("owner_public_key")
                .and_then(Value::as_str)
                .unwrap()
        );
    }

    #[tokio::test]
    async fn bootstrap_claim_accepts_first_of_multiple_active_challenges() {
        let signal_dir = test_signal_dir("bootstrap-claim-multi-slot");
        mark_password_slots_unlocked(&signal_dir.path);

        let signing_key = SigningKey::from_bytes(&[12u8; 32]);
        let bootstrap_hash = bootstrap_owner_pubkey_hash(&signing_key);
        let api_server = spawn_test_api_server(
            owner_escrow_secret_json(None, None),
            test_identity_claims(&bootstrap_hash),
            HashMap::new(),
        )
        .await;
        let token_file = test_temp_file("bootstrap-claim-multi-slot-token", "test-token");
        let state = build_state_with_secret_backend(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            &token_file.path,
        );
        initialize_ownership_state(&state).await;

        let challenge1 =
            read_json(bootstrap_challenge(State(state.clone()), axum::body::Bytes::new()).await)
                .await;
        let challenge2 =
            read_json(bootstrap_challenge(State(state.clone()), axum::body::Bytes::new()).await)
                .await;
        let challenge1_b64 = challenge1
            .get("challenge")
            .and_then(Value::as_str)
            .expect("challenge 1");
        let challenge2_b64 = challenge2
            .get("challenge")
            .and_then(Value::as_str)
            .expect("challenge 2");
        assert_ne!(challenge1_b64, challenge2_b64);

        let signature = signing_key.sign(
            &BASE64_URL_SAFE_NO_PAD
                .decode(challenge1_b64.as_bytes())
                .expect("decode challenge 1"),
        );
        let response = bootstrap_claim(
            State(state.clone()),
            Json(BootstrapClaimRequest {
                challenge: challenge1_b64.to_string(),
                bootstrap_pubkey: BASE64_URL_SAFE_NO_PAD
                    .encode(signing_key.verifying_key().as_bytes()),
                signature: BASE64_URL_SAFE_NO_PAD.encode(signature.to_bytes()),
                password: Zeroizing::new("claim-password".to_string()),
            }),
        )
        .await;
        let body = read_json(response).await;
        assert_eq!(
            body.get("status").and_then(Value::as_str),
            Some("CLAIM_ACCEPTED")
        );
    }

    const TEST_SEED_ENCRYPTED_KBS_PATH: &str = "default/instance-test-01-owner/seed-encrypted";

    #[tokio::test]
    async fn overlapping_first_claims_are_answered_one_at_a_time() {
        let signal_dir = test_signal_dir("bootstrap-claim-overlap");
        mark_password_slots_unlocked(&signal_dir.path);

        let signing_key = SigningKey::from_bytes(&[21u8; 32]);
        let api_server = spawn_test_api_server(
            owner_escrow_secret_json(None, None),
            test_identity_claims(&bootstrap_owner_pubkey_hash(&signing_key)),
            HashMap::new(),
        )
        .await;
        let state = build_state_with_mode(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            Some(TEST_SEED_ENCRYPTED_KBS_PATH.to_string()),
        );
        initialize_ownership_state(&state).await;
        let first = signed_claim_request(&state, &signing_key, "claim-password").await;
        let second = signed_claim_request(&state, &signing_key, "claim-password").await;

        // The first request is held at its envelope write.
        let write_gate = api_server.hold_next_workload_put();
        let first_task = tokio::spawn(bootstrap_claim(State(state.clone()), Json(first)));
        write_gate.wait_entered().await;

        // The second request arrives while the first is in flight. It is
        // either answered at once or seen waiting at its identity fetch.
        state.aa_token_cache.write().await.invalidate();
        let identity_gate = api_server.hold_aa_token_requests();
        let mut second_task = tokio::spawn(bootstrap_claim(State(state.clone()), Json(second)));
        let second_answered_at_once = tokio::select! {
            response = &mut second_task => Some(response.expect("second claim task")),
            _ = identity_gate.wait_entered() => None,
        };

        write_gate.open();
        let first_response = first_task.await.expect("first claim task");
        identity_gate.open();
        let second_response = match second_answered_at_once {
            Some(response) => response,
            None => second_task.await.expect("second claim task"),
        };

        let first_status = first_response.status().as_u16();
        let first_body = read_json(first_response).await;
        let second_status = second_response.status().as_u16();
        let second_body = read_json(second_response).await;
        let envelope = api_server
            .kbs_resource(TEST_SEED_ENCRYPTED_KBS_PATH)
            .expect("stored envelope");
        let stored_seed =
            decrypt_owner_seed_with_password(&state, envelope.as_bytes(), "claim-password");
        let stored_mnemonic = state
            .ownership
            .owner_seed_mnemonic(&stored_seed)
            .expect("stored mnemonic");

        assert_eq!(
            (
                first_status,
                second_status,
                first_body.get("owner_seed_mnemonic") == Some(&json!(stored_mnemonic)),
            ),
            (200, 409, true),
            "one claim is accepted, the overlapping one is refused, and the stored \
             envelope holds the accepted claim's seed: first={first_status} \
             second={second_status} {second_body}"
        );
        assert_eq!(first_body.get("status"), Some(&json!("CLAIM_ACCEPTED")));
        assert_eq!(second_body.get("error"), Some(&json!("already_claimed")));
        assert!(second_body.get("owner_seed_mnemonic").is_none());
        assert!(state.ownership.is_unlocked());
    }

    #[tokio::test]
    async fn first_claim_reservation_is_taken_only_after_the_signature_check() {
        let signal_dir = test_signal_dir("bootstrap-claim-unverified");
        mark_password_slots_unlocked(&signal_dir.path);

        let signing_key = SigningKey::from_bytes(&[21u8; 32]);
        let other_key = SigningKey::from_bytes(&[22u8; 32]);
        let api_server = spawn_test_api_server(
            owner_escrow_secret_json(None, None),
            test_identity_claims(&bootstrap_owner_pubkey_hash(&signing_key)),
            HashMap::new(),
        )
        .await;
        let state = build_state_with_mode(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            Some(TEST_SEED_ENCRYPTED_KBS_PATH.to_string()),
        );
        initialize_ownership_state(&state).await;
        let unverified = signed_claim_request(&state, &other_key, "claim-password").await;
        let owner = signed_claim_request(&state, &signing_key, "claim-password").await;

        // A request signed by another key is held at its identity fetch.
        state.aa_token_cache.write().await.invalidate();
        let identity_gate = api_server.hold_aa_token_requests();
        let unverified_task = tokio::spawn(bootstrap_claim(State(state.clone()), Json(unverified)));
        identity_gate.wait_entered().await;
        assert!(
            state.ownership.is_unclaimed(),
            "a request that is not verified yet holds no reservation"
        );

        identity_gate.open();
        let unverified_response = unverified_task.await.expect("unverified claim task");
        assert_eq!(unverified_response.status().as_u16(), 401);
        assert!(state.ownership.is_unclaimed());

        let owner_response = bootstrap_claim(State(state.clone()), Json(owner)).await;
        assert_eq!(owner_response.status().as_u16(), 200);
        assert!(state.ownership.is_unlocked());
    }

    #[tokio::test]
    async fn first_claim_write_with_unknown_outcome_latches_locked() {
        let signal_dir = test_signal_dir("bootstrap-claim-failed-attempt");
        mark_password_slots_unlocked(&signal_dir.path);

        let signing_key = SigningKey::from_bytes(&[22u8; 32]);
        let mut workload_resource_status_sequences = HashMap::new();
        workload_resource_status_sequences
            .insert(format!("PUT {TEST_SEED_ENCRYPTED_KBS_PATH}"), vec![500]);
        let api_server = spawn_test_api_server_with_all_sequences(
            owner_escrow_secret_json(None, None),
            test_identity_claims(&bootstrap_owner_pubkey_hash(&signing_key)),
            HashMap::new(),
            HashMap::new(),
            workload_resource_status_sequences,
        )
        .await;
        let state = build_state_with_mode(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            Some(TEST_SEED_ENCRYPTED_KBS_PATH.to_string()),
        );
        initialize_ownership_state(&state).await;

        // A challenge the proxy never issued.
        let mut unknown_challenge =
            signed_claim_request(&state, &signing_key, "claim-password").await;
        unknown_challenge.challenge = BASE64_URL_SAFE_NO_PAD.encode([0x5a; 32]);
        let response = bootstrap_claim(State(state.clone()), Json(unknown_challenge)).await;
        assert_eq!(response.status().as_u16(), 400);
        assert_eq!(
            read_json(response).await.get("error"),
            Some(&json!("bootstrap_challenge_invalid"))
        );
        assert!(state.ownership.is_unclaimed());

        // A signature from a key the workload identity does not pin.
        let other_key = SigningKey::from_bytes(&[23u8; 32]);
        let wrong_key = signed_claim_request(&state, &other_key, "claim-password").await;
        let response = bootstrap_claim(State(state.clone()), Json(wrong_key)).await;
        assert_eq!(response.status().as_u16(), 401);
        assert_eq!(
            read_json(response).await.get("error"),
            Some(&json!("bootstrap_signature_invalid"))
        );
        assert!(state.ownership.is_unclaimed());

        // An envelope write the store answers with an error: the PUT may
        // still have landed, so the reservation must NOT return to
        // `Unclaimed` — the instance latches `Locked` and only `/unlock`'s
        // revalidation can prove the seed absent.
        let write_fails = signed_claim_request(&state, &signing_key, "claim-password").await;
        let response = bootstrap_claim(State(state.clone()), Json(write_fails)).await;
        assert_eq!(response.status().as_u16(), 500);
        assert_eq!(
            read_json(response).await.get("error"),
            Some(&json!("claim_failed"))
        );
        assert!(state.ownership.is_locked());
        // This mock's scripted error did not apply the write; the point is
        // the state latch, which holds either way.
        assert_eq!(api_server.kbs_resource(TEST_SEED_ENCRYPTED_KBS_PATH), None);

        // A second claim is refused while the instance is locked (the
        // state check precedes challenge validation, so no fresh challenge
        // is needed here).
        let response = bootstrap_claim(
            State(state.clone()),
            Json(BootstrapClaimRequest {
                challenge: "unused".to_string(),
                bootstrap_pubkey: "unused".to_string(),
                signature: "unused".to_string(),
                password: Zeroizing::new("claim-password".to_string()),
            }),
        )
        .await;
        assert_eq!(response.status().as_u16(), 409);
        assert_eq!(
            read_json(response).await.get("error"),
            Some(&json!("already_claimed"))
        );
    }

    #[tokio::test]
    async fn first_claim_dropped_during_the_write_ends_locked() {
        let signal_dir = test_signal_dir("bootstrap-claim-dropped-in-write");
        mark_password_slots_unlocked(&signal_dir.path);

        let signing_key = SigningKey::from_bytes(&[24u8; 32]);
        let api_server = spawn_test_api_server(
            owner_escrow_secret_json(None, None),
            test_identity_claims(&bootstrap_owner_pubkey_hash(&signing_key)),
            HashMap::new(),
        )
        .await;
        let state = build_state_with_mode(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            Some(TEST_SEED_ENCRYPTED_KBS_PATH.to_string()),
        );
        initialize_ownership_state(&state).await;
        let request = signed_claim_request(&state, &signing_key, "claim-password").await;

        let write_gate = api_server.hold_next_workload_put();
        let claim = tokio::spawn(bootstrap_claim(State(state.clone()), Json(request)));
        write_gate.wait_entered().await;
        claim.abort();
        assert!(claim.await.expect_err("aborted claim").is_cancelled());

        assert_eq!(
            state.ownership.state_json().get("state"),
            Some(&json!("locked"))
        );
        write_gate.open();
    }

    #[tokio::test]
    async fn status_poll_keeps_an_in_flight_first_claim_reserved() {
        let signal_dir = test_signal_dir("bootstrap-claim-status-poll");
        mark_password_slots_unlocked(&signal_dir.path);

        let signing_key = SigningKey::from_bytes(&[24u8; 32]);
        let api_server = spawn_test_api_server(
            owner_escrow_secret_json(None, None),
            test_identity_claims(&bootstrap_owner_pubkey_hash(&signing_key)),
            HashMap::new(),
        )
        .await;
        let state = build_state_with_mode(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            Some(TEST_SEED_ENCRYPTED_KBS_PATH.to_string()),
        );
        initialize_ownership_state(&state).await;
        let first = signed_claim_request(&state, &signing_key, "claim-password").await;
        let second = signed_claim_request(&state, &signing_key, "claim-password").await;

        let write_gate = api_server.hold_next_workload_put();
        let first_task = tokio::spawn(bootstrap_claim(State(state.clone()), Json(first)));
        write_gate.wait_entered().await;

        let response = status(State(state.clone())).await;
        assert_eq!(response.status().as_u16(), 200);
        assert_eq!(
            read_json(response).await.get("state"),
            Some(&json!("unlocking"))
        );
        refresh_ownership_state(&state, true, kbs::FetchRetryBudget::Single)
            .await
            .expect("refresh during an in-flight claim");
        assert!(state.ownership.is_unlocking());

        let response = bootstrap_claim(State(state.clone()), Json(second)).await;
        assert_eq!(response.status().as_u16(), 409);
        assert_eq!(
            read_json(response).await.get("error"),
            Some(&json!("already_claimed"))
        );
        assert!(state.ownership.is_unlocking());
        assert_eq!(api_server.kbs_resource(TEST_SEED_ENCRYPTED_KBS_PATH), None);

        write_gate.open();
        let response = first_task.await.expect("first claim task");
        assert_eq!(response.status().as_u16(), 200);
        assert_eq!(
            read_json(response).await.get("status"),
            Some(&json!("CLAIM_ACCEPTED"))
        );
        assert!(state.ownership.is_unlocked());
    }

    /// A claim-ready instance whose init is a socket the test answers.
    async fn claim_state_with_init_socket(
        signal_dir: &std::path::Path,
        signing_key: &SigningKey,
    ) -> (AppState, TestApiServer, tokio::net::UnixListener) {
        let api_server = spawn_test_api_server(
            owner_escrow_secret_json(None, None),
            test_identity_claims(&bootstrap_owner_pubkey_hash(signing_key)),
            HashMap::new(),
        )
        .await;
        let mut state = build_state_with_mode(
            signal_dir,
            "password",
            api_server.base_url(),
            Some(TEST_SEED_ENCRYPTED_KBS_PATH.to_string()),
        );
        let socket_path = signal_dir.join("init.sock");
        let listener = tokio::net::UnixListener::bind(&socket_path).expect("bind init socket");
        {
            let config = Arc::get_mut(&mut state.config).expect("unique config arc");
            config.enclava_init_unlock_socket = socket_path.display().to_string();
            config.enclava_init_ready_file = signal_dir.join("init-ready").display().to_string();
        }
        initialize_ownership_state(&state).await;
        (state, api_server, listener)
    }

    #[tokio::test]
    async fn first_claim_stays_reserved_until_init_has_its_seed() {
        let signal_dir = test_signal_dir("bootstrap-claim-handoff");
        let signing_key = SigningKey::from_bytes(&[27u8; 32]);
        let (state, _api_server, listener) =
            claim_state_with_init_socket(&signal_dir.path, &signing_key).await;
        let request = signed_claim_request(&state, &signing_key, "claim-password").await;

        // The envelope is stored and init has not answered yet.
        let claim = tokio::spawn(bootstrap_claim(State(state.clone()), Json(request)));
        let (stream, _) = listener.accept().await.expect("accept init socket");
        let mut reader = TokioBufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).await.expect("read request");

        let response = unlock(
            State(state.clone()),
            Json(UnlockRequest {
                password: Zeroizing::new("claim-password".to_string()),
            }),
        )
        .await;
        assert_eq!(response.status().as_u16(), 409);
        assert_eq!(
            read_json(response).await,
            json!({"error": "not_locked", "state": "unlocking"})
        );
        // The step of `/recover` that takes the state; the handler's password
        // KDF before it would outlast the test build's init timeout.
        assert_eq!(
            verify_owner_seed_for_recovery(&state, &[0x41; 32], false).await,
            Ok(false)
        );
        assert!(state.ownership.is_unlocking());

        reader.get_mut().write_all(b"OK\n").await.expect("reply OK");
        let response = claim.await.expect("claim task");
        assert_eq!(response.status().as_u16(), 200);
        let seed: [u8; 32] = BASE64_URL_SAFE_NO_PAD
            .decode(line.trim_end().strip_prefix("owner-seed-v1:").unwrap())
            .expect("decode seed")
            .try_into()
            .expect("seed length");
        assert_eq!(
            read_json(response).await["owner_seed_mnemonic"],
            json!(state.ownership.owner_seed_mnemonic(&seed).unwrap())
        );
        assert!(state.ownership.is_unlocked());
    }

    #[tokio::test]
    async fn first_claim_ending_after_the_write_is_never_claimable_again() {
        for dropped in [false, true] {
            let signal_dir = test_signal_dir("bootstrap-claim-handoff-ends");
            let signing_key = SigningKey::from_bytes(&[28u8; 32]);
            let (state, api_server, listener) =
                claim_state_with_init_socket(&signal_dir.path, &signing_key).await;
            let request = signed_claim_request(&state, &signing_key, "claim-password").await;

            let claim = tokio::spawn(bootstrap_claim(State(state.clone()), Json(request)));
            let (stream, _) = listener.accept().await.expect("accept init socket");
            let mut reader = TokioBufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.expect("read request");
            if dropped {
                claim.abort();
                assert!(claim.await.expect_err("dropped").is_cancelled());
            } else {
                reader
                    .get_mut()
                    .write_all(b"ERR luks_open_failed\n")
                    .await
                    .expect("reply ERR");
                let response = claim.await.expect("claim task");
                assert_eq!(response.status().as_u16(), 500);
                let body = read_json(response).await;
                assert_eq!(body["state"], "error");
                assert!(body.get("owner_seed_mnemonic").is_none());
            }

            // A refused handoff keeps its error; a dropped request is locked.
            let expected = if dropped { "locked" } else { "error" };
            assert_eq!(state.ownership.state_json()["state"], expected);
            assert!(api_server
                .kbs_resource(TEST_SEED_ENCRYPTED_KBS_PATH)
                .is_some());
        }
    }

    #[tokio::test]
    async fn first_claim_with_a_ready_init_stores_nothing() {
        let signal_dir = test_signal_dir("bootstrap-claim-init-ready");
        let signing_key = SigningKey::from_bytes(&[29u8; 32]);
        let (state, api_server, _listener) =
            claim_state_with_init_socket(&signal_dir.path, &signing_key).await;
        fs::write(signal_dir.path.join("init-ready"), "ready\n").expect("mark init ready");

        let request = signed_claim_request(&state, &signing_key, "claim-password").await;
        let response = bootstrap_claim(State(state.clone()), Json(request)).await;
        assert_eq!(response.status().as_u16(), 409);
        assert_eq!(
            read_json(response).await,
            json!({"error": "claim_failed", "detail": "enclava_init_already_ready"})
        );
        assert!(state.ownership.is_unclaimed());
        assert_eq!(api_server.kbs_resource(TEST_SEED_ENCRYPTED_KBS_PATH), None);
    }

    fn change_password_request() -> ChangePasswordRequest {
        ChangePasswordRequest {
            old_password: Zeroizing::new("old-password".to_string()),
            new_password: Zeroizing::new("new-password".to_string()),
        }
    }

    #[tokio::test]
    async fn revalidation_keeps_a_restart_required_error() {
        for reason in [
            "recovery_persistence_requires_restart",
            "recovery_verification_ambiguous_restart_required",
        ] {
            let signal_dir = test_signal_dir("revalidation-terminal-error");
            // With and without stored material that triggers the refresh.
            for sealed in [false, true] {
                let mut resources = HashMap::new();
                if sealed {
                    resources.insert(
                        "default/instance-test-01-owner/seed-sealed".to_string(),
                        "legacy-sealed".to_string(),
                    );
                }
                let api_server = spawn_test_api_server(
                    owner_escrow_secret_json(None, None),
                    json!({}),
                    resources,
                )
                .await;
                let state = build_state_with_mode(
                    &signal_dir.path,
                    "password",
                    api_server.base_url(),
                    Some(TEST_SEED_ENCRYPTED_KBS_PATH.to_string()),
                );
                state.ownership.set_error(reason);

                // A recover request is refused before it can touch the
                // latched error: without any stored material the missing
                // bootstrap proof is the refusal; with a sealed copy the
                // mnemonic alone suffices and verification is unavailable.
                let response = recover(
                    State(state.clone()),
                    Json(recover_request(
                        state.ownership.owner_seed_mnemonic(&[0x42; 32]).unwrap(),
                        "recovered-password",
                        None,
                    )),
                )
                .await;
                let expected = if sealed { 409 } else { 400 };
                assert_eq!(response.status().as_u16(), expected, "sealed={sealed}");
                change_password(State(state.clone()), Json(change_password_request())).await;

                let body = state.ownership.state_json();
                assert_eq!(body["state"], "error", "sealed={sealed}");
                assert_eq!(body["error"], reason, "sealed={sealed}");
            }
        }
    }

    #[tokio::test]
    async fn revalidation_keeps_another_requests_reservation_on_sealed_only_material() {
        let signal_dir = test_signal_dir("revalidation-sealed-reservation");
        let mut resources = HashMap::new();
        resources.insert(
            "default/instance-test-01-owner/seed-sealed".to_string(),
            "legacy-sealed".to_string(),
        );
        let api_server =
            spawn_test_api_server(owner_escrow_secret_json(None, None), json!({}), resources).await;
        let state = build_state_with_mode(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            Some(TEST_SEED_ENCRYPTED_KBS_PATH.to_string()),
        );
        state.ownership.set_locked();
        state
            .ownership
            .begin_recovery_verification()
            .expect("reserve recovery");

        change_password(State(state.clone()), Json(change_password_request())).await;

        assert_eq!(state.ownership.state_json()["state"], "unlocking");
    }

    #[tokio::test]
    async fn first_claim_answers_already_claimed_when_the_store_refuses_the_create() {
        let signal_dir = test_signal_dir("bootstrap-claim-create-refused");
        mark_password_slots_unlocked(&signal_dir.path);

        let signing_key = SigningKey::from_bytes(&[25u8; 32]);
        let mut workload_resource_status_sequences = HashMap::new();
        workload_resource_status_sequences
            .insert(format!("PUT {TEST_SEED_ENCRYPTED_KBS_PATH}"), vec![412]);
        let api_server = spawn_test_api_server_with_all_sequences(
            owner_escrow_secret_json(None, None),
            test_identity_claims(&bootstrap_owner_pubkey_hash(&signing_key)),
            HashMap::new(),
            HashMap::new(),
            workload_resource_status_sequences,
        )
        .await;
        let state = build_state_with_mode(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            Some(TEST_SEED_ENCRYPTED_KBS_PATH.to_string()),
        );
        initialize_ownership_state(&state).await;

        let request = signed_claim_request(&state, &signing_key, "claim-password").await;
        let response = bootstrap_claim(State(state.clone()), Json(request)).await;
        assert_eq!(response.status().as_u16(), 409);
        let body = read_json(response).await;
        assert_eq!(body.get("error"), Some(&json!("already_claimed")));
        assert!(body.get("owner_seed_mnemonic").is_none());
        assert!(state.ownership.is_locked());
    }

    #[tokio::test]
    async fn refused_create_leaves_a_state_it_does_not_hold() {
        let signal_dir = test_signal_dir("bootstrap-claim-create-refused-other-state");
        mark_password_slots_unlocked(&signal_dir.path);

        let signing_key = SigningKey::from_bytes(&[26u8; 32]);
        let mut workload_resource_status_sequences = HashMap::new();
        workload_resource_status_sequences
            .insert(format!("PUT {TEST_SEED_ENCRYPTED_KBS_PATH}"), vec![412]);
        let api_server = spawn_test_api_server_with_all_sequences(
            owner_escrow_secret_json(None, None),
            test_identity_claims(&bootstrap_owner_pubkey_hash(&signing_key)),
            HashMap::new(),
            HashMap::new(),
            workload_resource_status_sequences,
        )
        .await;
        let state = build_state_with_mode(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            Some(TEST_SEED_ENCRYPTED_KBS_PATH.to_string()),
        );
        initialize_ownership_state(&state).await;
        let request = signed_claim_request(&state, &signing_key, "claim-password").await;

        // While the request waits at its envelope write, the state moves
        // on to unlocked.
        let write_gate = api_server.hold_next_workload_put();
        let task = tokio::spawn(bootstrap_claim(State(state.clone()), Json(request)));
        write_gate.wait_entered().await;
        state.ownership.set_unlocked();
        write_gate.open();

        let response = task.await.expect("claim task");
        assert_eq!(response.status().as_u16(), 409);
        let body = read_json(response).await;
        assert_eq!(body.get("error"), Some(&json!("already_claimed")));
        assert_eq!(body.pointer("/state/state"), Some(&json!("unlocked")));
        assert!(state.ownership.is_unlocked());
    }

    #[tokio::test]
    async fn first_claim_write_keeps_existing_owner_seed_material() {
        let signal_dir = test_signal_dir("bootstrap-claim-create-only");
        let existing = "existing-owner-seed-material".to_string();
        let replacement = "replacement-envelope".to_string();

        // kbs-resource: an existing envelope, or a legacy sealed copy alone.
        for existing_path in [
            TEST_SEED_ENCRYPTED_KBS_PATH,
            "default/instance-test-01-owner/seed-sealed",
        ] {
            let mut resources = HashMap::new();
            resources.insert(existing_path.to_string(), existing.clone());
            let api_server =
                spawn_test_api_server(owner_escrow_secret_json(None, None), json!({}), resources)
                    .await;
            let state = build_state_with_mode(
                &signal_dir.path,
                "password",
                api_server.base_url(),
                Some(TEST_SEED_ENCRYPTED_KBS_PATH.to_string()),
            );
            assert_eq!(
                create_owner_seed_envelope(&state, replacement.as_bytes())
                    .await
                    .expect("kbs-resource create"),
                EnvelopeCreate::AlreadyExists
            );
            assert_eq!(
                api_server.kbs_resource(existing_path),
                Some(existing.clone())
            );
        }

        // kubernetes-secret.
        let api_server = spawn_test_api_server(
            owner_escrow_secret_json(Some(existing.as_bytes()), None),
            json!({}),
            HashMap::new(),
        )
        .await;
        let token_file = test_temp_file("bootstrap-claim-create-only-token", "test-token");
        let state = build_state_with_secret_backend(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            &token_file.path,
        );
        let before = api_server.secret_json();
        assert_eq!(
            create_owner_seed_envelope(&state, replacement.as_bytes())
                .await
                .expect("kubernetes-secret create"),
            EnvelopeCreate::AlreadyExists
        );
        assert_eq!(api_server.secret_json(), before);

        // filesystem: the first create stores the envelope, the second
        // leaves it as it is.
        let escrow_dir = test_signal_dir("bootstrap-claim-create-only-escrow");
        let mut state = state;
        {
            let config = Arc::get_mut(&mut state.config).expect("unique config arc");
            config.owner_ciphertext_backend = "filesystem".to_string();
            config.owner_escrow_dir = escrow_dir.path.display().to_string();
        }
        fs::write(escrow_dir.path.join("seed-encrypted.tmp"), b"other-writer")
            .expect("write other temp file");
        assert_eq!(
            create_owner_seed_envelope(&state, existing.as_bytes())
                .await
                .expect("filesystem first create"),
            EnvelopeCreate::Created
        );
        assert_eq!(
            create_owner_seed_envelope(&state, replacement.as_bytes())
                .await
                .expect("filesystem second create"),
            EnvelopeCreate::AlreadyExists
        );
        assert_eq!(
            fs::read(escrow_dir.path.join("seed-encrypted")).expect("stored envelope"),
            existing.as_bytes()
        );
        // Neither create used the shared temporary name of the replace
        // path, and neither left a temporary file behind.
        let mut names: Vec<String> = fs::read_dir(&escrow_dir.path)
            .expect("list escrow dir")
            .map(|entry| entry.expect("dir entry").file_name().into_string().unwrap())
            .collect();
        names.sort();
        assert_eq!(names, ["seed-encrypted", "seed-encrypted.tmp"]);
        assert_eq!(
            fs::read(escrow_dir.path.join("seed-encrypted.tmp")).expect("other temp file"),
            b"other-writer"
        );
    }

    #[tokio::test]
    async fn change_password_rewraps_seed_without_rotating_owner_identity() {
        let signal_dir = test_signal_dir("change-password");
        mark_password_slots_unlocked(&signal_dir.path);

        let signing_key = SigningKey::from_bytes(&[8u8; 32]);
        let bootstrap_hash = bootstrap_owner_pubkey_hash(&signing_key);
        let api_server = spawn_test_api_server(
            owner_escrow_secret_json(None, None),
            test_identity_claims(&bootstrap_hash),
            HashMap::new(),
        )
        .await;
        let token_file = test_temp_file("change-password-token", "test-token");
        let state = build_state_with_secret_backend(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            &token_file.path,
        );
        initialize_ownership_state(&state).await;

        let claim = claim_owner(&state, &signing_key, "old-password").await;
        let expected_owner_public_key = claim
            .get("owner_public_key")
            .and_then(Value::as_str)
            .unwrap()
            .to_string();

        let response = change_password(
            State(state.clone()),
            Json(ChangePasswordRequest {
                old_password: Zeroizing::new("old-password".to_string()),
                new_password: Zeroizing::new("new-password".to_string()),
            }),
        )
        .await;
        assert_eq!(response.status().as_u16(), 200);
        assert_eq!(
            read_json(response).await,
            json!({"status": "password_changed"})
        );

        let secret = api_server.secret_json();
        let encrypted = decode_secret_field(&secret, "seed-encrypted").expect("seed-encrypted");
        let owner_seed = decrypt_owner_seed_with_password(&state, &encrypted, "new-password");
        assert_eq!(
            state
                .ownership
                .owner_public_key_b64url(&owner_seed)
                .unwrap(),
            expected_owner_public_key
        );
        assert_eq!(
            decrypt_owner_seed_result(&state, &encrypted, "old-password"),
            Err(OwnershipError::WrongPassword)
        );
    }

    #[tokio::test]
    async fn change_password_is_rate_limited_after_repeated_wrong_passwords() {
        let signal_dir = test_signal_dir("change-password-rate-limit");
        mark_password_slots_unlocked(&signal_dir.path);

        let signing_key = SigningKey::from_bytes(&[13u8; 32]);
        let bootstrap_hash = bootstrap_owner_pubkey_hash(&signing_key);
        let api_server = spawn_test_api_server(
            owner_escrow_secret_json(None, None),
            test_identity_claims(&bootstrap_hash),
            HashMap::new(),
        )
        .await;
        let token_file = test_temp_file("change-password-rate-limit-token", "test-token");
        let state = build_state_with_secret_backend(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            &token_file.path,
        );
        initialize_ownership_state(&state).await;

        let _ = claim_owner(&state, &signing_key, "old-password").await;

        for _ in 0..5 {
            let response = change_password(
                State(state.clone()),
                Json(ChangePasswordRequest {
                    old_password: Zeroizing::new("wrong-password".to_string()),
                    new_password: Zeroizing::new("new-password".to_string()),
                }),
            )
            .await;
            assert_eq!(response.status().as_u16(), 401);
            assert_eq!(
                read_json(response).await,
                json!({"error": "wrong_password"})
            );
        }

        let limited = change_password(
            State(state),
            Json(ChangePasswordRequest {
                old_password: Zeroizing::new("wrong-password".to_string()),
                new_password: Zeroizing::new("new-password".to_string()),
            }),
        )
        .await;
        assert_eq!(limited.status().as_u16(), 429);
        assert_eq!(
            read_json(limited).await,
            json!({"error": "rate_limited", "retry_after": 60})
        );
    }

    // -----------------------------------------------------------------------
    // Recovery-mnemonic re-export (enclava-labs/cap#404)
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn mnemonic_reexport_returns_the_claim_mnemonic_to_a_reauthenticated_owner() {
        let signal_dir = test_signal_dir("mnemonic-export");
        mark_password_slots_unlocked(&signal_dir.path);

        let signing_key = SigningKey::from_bytes(&[14u8; 32]);
        let bootstrap_hash = bootstrap_owner_pubkey_hash(&signing_key);
        let api_server = spawn_test_api_server(
            owner_escrow_secret_json(None, None),
            test_identity_claims(&bootstrap_hash),
            HashMap::new(),
        )
        .await;
        let token_file = test_temp_file("mnemonic-export-token", "test-token");
        let state = build_state_with_secret_backend(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            &token_file.path,
        );
        initialize_ownership_state(&state).await;

        let claim = claim_owner(&state, &signing_key, "claim-password").await;
        let claimed_mnemonic = claim
            .get("owner_seed_mnemonic")
            .and_then(Value::as_str)
            .expect("claim delivers the one-time mnemonic")
            .to_string();
        let claimed_pubkey = claim
            .get("owner_public_key")
            .and_then(Value::as_str)
            .expect("claim owner public key")
            .to_string();

        // The re-export is the SAME mnemonic, re-derived from the escrowed
        // envelope -- never a fresh seed (which would silently orphan the
        // storage the claim just keyed).
        let response = export_mnemonic_with_password(&state, &signing_key, "claim-password").await;
        assert_eq!(response.status().as_u16(), 200);
        let body = read_json(response).await;
        assert_eq!(
            body.get("status").and_then(Value::as_str),
            Some("MNEMONIC_EXPORTED")
        );
        assert_eq!(
            body.get("owner_seed_mnemonic").and_then(Value::as_str),
            Some(claimed_mnemonic.as_str()),
            "the re-export must return the claim's exact mnemonic"
        );
        assert_eq!(
            body.get("owner_public_key").and_then(Value::as_str),
            Some(claimed_pubkey.as_str())
        );

        // Idempotent: re-exporting again keeps delivering the same mnemonic.
        let response = export_mnemonic_with_password(&state, &signing_key, "claim-password").await;
        assert_eq!(response.status().as_u16(), 200);
        let body = read_json(response).await;
        assert_eq!(
            body.get("owner_seed_mnemonic").and_then(Value::as_str),
            Some(claimed_mnemonic.as_str())
        );
    }

    #[tokio::test]
    async fn mnemonic_reexport_is_rate_limited_and_rejects_wrong_passwords() {
        let signal_dir = test_signal_dir("mnemonic-export-rate-limit");
        mark_password_slots_unlocked(&signal_dir.path);

        let signing_key = SigningKey::from_bytes(&[15u8; 32]);
        let bootstrap_hash = bootstrap_owner_pubkey_hash(&signing_key);
        let api_server = spawn_test_api_server(
            owner_escrow_secret_json(None, None),
            test_identity_claims(&bootstrap_hash),
            HashMap::new(),
        )
        .await;
        let token_file = test_temp_file("mnemonic-export-rate-limit-token", "test-token");
        let state = build_state_with_secret_backend(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            &token_file.path,
        );
        initialize_ownership_state(&state).await;

        let _ = claim_owner(&state, &signing_key, "claim-password").await;

        // The password check is an oracle surface: it must share the
        // unlock/change-password/recover attempt budget exactly.
        for _ in 0..5 {
            let response =
                export_mnemonic_with_password(&state, &signing_key, "wrong-password").await;
            assert_eq!(response.status().as_u16(), 401);
            assert_eq!(
                read_json(response).await,
                json!({"error": "wrong_password"})
            );
        }

        let limited = export_mnemonic_with_password(&state, &signing_key, "wrong-password").await;
        assert_eq!(limited.status().as_u16(), 429);
        assert_eq!(
            read_json(limited).await,
            json!({"error": "rate_limited", "retry_after": 60})
        );
    }

    #[tokio::test]
    async fn mnemonic_reexport_binds_the_challenge_to_its_purpose_and_consumes_it_once() {
        let signal_dir = test_signal_dir("mnemonic-export-challenge-binding");
        mark_password_slots_unlocked(&signal_dir.path);

        let signing_key = SigningKey::from_bytes(&[16u8; 32]);
        let bootstrap_hash = bootstrap_owner_pubkey_hash(&signing_key);
        let api_server = spawn_test_api_server(
            owner_escrow_secret_json(None, None),
            test_identity_claims(&bootstrap_hash),
            HashMap::new(),
        )
        .await;
        let token_file = test_temp_file("mnemonic-export-binding-token", "test-token");
        let state = build_state_with_secret_backend(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            &token_file.path,
        );
        initialize_ownership_state(&state).await;

        // A claim-purpose challenge minted while unclaimed must never become a
        // re-export after the claim (cross-protocol nonce reuse).
        let claim_challenge =
            read_json(bootstrap_challenge(State(state.clone()), axum::body::Bytes::new()).await)
                .await;
        let claim_challenge_b64 = claim_challenge
            .get("challenge")
            .and_then(Value::as_str)
            .expect("claim challenge")
            .to_string();
        let _ = claim_owner(&state, &signing_key, "claim-password").await;

        let sign_over = |challenge_b64: &str| {
            let challenge_bytes = BASE64_URL_SAFE_NO_PAD
                .decode(challenge_b64.as_bytes())
                .expect("decode challenge");
            let signature = signing_key.sign(&challenge_bytes);
            BootstrapMnemonicExportRequest {
                challenge: challenge_b64.to_string(),
                bootstrap_pubkey: BASE64_URL_SAFE_NO_PAD
                    .encode(signing_key.verifying_key().as_bytes()),
                signature: BASE64_URL_SAFE_NO_PAD.encode(signature.to_bytes()),
                password: Zeroizing::new("claim-password".to_string()),
            }
        };

        let response =
            bootstrap_mnemonic_export(State(state.clone()), Json(sign_over(&claim_challenge_b64)))
                .await;
        assert_eq!(response.status().as_u16(), 400);
        assert_eq!(
            read_json(response).await,
            json!({"error": "bootstrap_challenge_invalid"})
        );

        // A re-export challenge is single-use: a captured request cannot be
        // replayed.
        let export_challenge_b64 = export_challenge(&state).await;
        let response =
            bootstrap_mnemonic_export(State(state.clone()), Json(sign_over(&export_challenge_b64)))
                .await;
        assert_eq!(response.status().as_u16(), 200);
        let response =
            bootstrap_mnemonic_export(State(state.clone()), Json(sign_over(&export_challenge_b64)))
                .await;
        assert_eq!(response.status().as_u16(), 400);
        assert_eq!(
            read_json(response).await,
            json!({"error": "bootstrap_challenge_invalid"})
        );
    }

    // -----------------------------------------------------------------------
    // D1 (cap#404): a body-less challenge POST must mint a claim challenge
    // whatever the Content-Type header. Under axum 0.8.9 `Option<Json<T>>`
    // answers 400 for an empty body sent with `Content-Type: application/json`
    // and 415 for a non-JSON content type; the handler reads the raw body, so
    // these tests drive the ROUTED endpoint (the extractor layer is the
    // thing being pinned), not the handler directly.
    // -----------------------------------------------------------------------

    async fn unclaimed_challenge_router_state(
        label: &str,
    ) -> (AppState, TestSignalDir, TestTempFile, TestApiServer) {
        let signal_dir = test_signal_dir(label);
        mark_password_slots_unlocked(&signal_dir.path);
        let signing_key = SigningKey::from_bytes(&[18u8; 32]);
        let bootstrap_hash = bootstrap_owner_pubkey_hash(&signing_key);
        let api_server = spawn_test_api_server(
            owner_escrow_secret_json(None, None),
            test_identity_claims(&bootstrap_hash),
            HashMap::new(),
        )
        .await;
        let token_file = test_temp_file(&format!("{label}-token"), "test-token");
        let state = build_state_with_secret_backend(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            &token_file.path,
        );
        initialize_ownership_state(&state).await;
        (state, signal_dir, token_file, api_server)
    }

    async fn routed_challenge(
        state: &AppState,
        content_type: Option<&'static str>,
        body: &'static [u8],
    ) -> (u16, Value) {
        use tower::ServiceExt;

        use axum::http::Request;

        let router = Router::new()
            .route(
                "/.well-known/confidential/bootstrap/challenge",
                axum::routing::post(bootstrap_challenge),
            )
            .with_state(state.clone());
        let mut request = Request::post("/.well-known/confidential/bootstrap/challenge");
        if let Some(content_type) = content_type {
            request = request.header(header::CONTENT_TYPE, content_type);
        }
        let response = router
            .oneshot(request.body(Body::from(body)).unwrap())
            .await
            .expect("routed challenge request");
        let status = response.status().as_u16();
        (status, read_json(response).await)
    }

    #[tokio::test]
    async fn bootstrap_challenge_mints_a_claim_challenge_for_a_bodyless_post_with_a_content_type() {
        // A1(i): the shape the cap CLI's lost-response recovery relies on.
        let (state, _signal_dir, _token_file, _api_server) =
            unclaimed_challenge_router_state("challenge-bodyless-json").await;
        let (status, body) = routed_challenge(&state, Some("application/json"), b"").await;
        assert_eq!(
            status, 200,
            "an empty body with a JSON content type must mint a claim challenge: {body}"
        );
        assert_eq!(body.get("purpose").and_then(Value::as_str), Some("claim"));
        assert!(body.get("challenge").and_then(Value::as_str).is_some());
    }

    #[tokio::test]
    async fn bootstrap_challenge_mints_a_claim_challenge_for_a_bodyless_post_without_a_content_type(
    ) {
        // A1(ii): the CLI's bodyless challenge POST carries no Content-Type.
        let (state, _signal_dir, _token_file, _api_server) =
            unclaimed_challenge_router_state("challenge-bodyless-raw").await;
        let (status, body) = routed_challenge(&state, None, b"").await;
        assert_eq!(
            status, 200,
            "an empty body without a content type must mint a claim challenge: {body}"
        );
        assert_eq!(body.get("purpose").and_then(Value::as_str), Some("claim"));
        assert!(body.get("challenge").and_then(Value::as_str).is_some());
    }

    #[tokio::test]
    async fn bootstrap_challenge_treats_an_empty_json_object_as_the_legacy_claim_shape() {
        // A1(iii): `{}` parses with no purpose -> claim.
        let (state, _signal_dir, _token_file, _api_server) =
            unclaimed_challenge_router_state("challenge-empty-object").await;
        let (status, body) = routed_challenge(&state, Some("application/json"), b"{}").await;
        assert_eq!(
            status, 200,
            "an empty JSON object must mint a claim challenge: {body}"
        );
        assert_eq!(body.get("purpose").and_then(Value::as_str), Some("claim"));
    }

    #[tokio::test]
    async fn bootstrap_challenge_mints_an_export_challenge_for_a_purpose_tagged_body_once_claimed()
    {
        // A1(iv): on a claimed workload, `{"purpose":"export-mnemonic"}` mints
        // the re-export challenge (the claim purpose refuses a claimed
        // workload - that stays as is).
        let signal_dir = test_signal_dir("challenge-export-purpose");
        mark_password_slots_unlocked(&signal_dir.path);
        let signing_key = SigningKey::from_bytes(&[19u8; 32]);
        let bootstrap_hash = bootstrap_owner_pubkey_hash(&signing_key);
        let api_server = spawn_test_api_server(
            owner_escrow_secret_json(None, None),
            test_identity_claims(&bootstrap_hash),
            HashMap::new(),
        )
        .await;
        let token_file = test_temp_file("challenge-export-purpose-token", "test-token");
        let state = build_state_with_secret_backend(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            &token_file.path,
        );
        initialize_ownership_state(&state).await;
        let claim = claim_owner(&state, &signing_key, "claim-password").await;
        assert!(
            claim.get("owner_seed_mnemonic").is_some(),
            "fixture claim: {claim}"
        );

        let (status, body) = routed_challenge(
            &state,
            Some("application/json"),
            br#"{"purpose":"export-mnemonic"}"#,
        )
        .await;
        assert_eq!(
            status, 200,
            "a claimed workload must serve the export purpose: {body}"
        );
        assert_eq!(
            body.get("purpose").and_then(Value::as_str),
            Some("export-mnemonic")
        );
        assert!(body.get("challenge").and_then(Value::as_str).is_some());
    }

    #[tokio::test]
    async fn bootstrap_challenge_rejects_an_unknown_purpose_with_the_existing_error() {
        // A1(v).
        let (state, _signal_dir, _token_file, _api_server) =
            unclaimed_challenge_router_state("challenge-bogus-purpose").await;
        let (status, body) =
            routed_challenge(&state, Some("application/json"), br#"{"purpose":"bogus"}"#).await;
        assert_eq!(status, 400);
        assert_eq!(
            body,
            json!({"error": "bootstrap_challenge_purpose_invalid"})
        );
    }

    #[tokio::test]
    async fn bootstrap_challenge_rejects_non_json_bytes_with_the_existing_error() {
        // A1(vi): a non-empty body that is not valid JSON for the request
        // shape answers 400 (never axum's opaque 415/400 extractor answer).
        let (state, _signal_dir, _token_file, _api_server) =
            unclaimed_challenge_router_state("challenge-non-json").await;
        let (status, body) =
            routed_challenge(&state, Some("application/json"), b"not-json-at-all{").await;
        assert_eq!(status, 400);
        assert_eq!(
            body,
            json!({"error": "bootstrap_challenge_purpose_invalid"})
        );
    }

    #[tokio::test]
    async fn mnemonic_reexport_accepts_a_whitespace_password_that_unlock_would_accept() {
        // A2/D6: change_password can SET a whitespace-only password and
        // unlock accepts it, so the export must not trim it away with a
        // 400 password_required: a whitespace password reaches the decrypt
        // and answers 401 wrong_password like any wrong password (the
        // shared secret-operation budget is charged the same way).
        let signal_dir = test_signal_dir("mnemonic-export-whitespace-password");
        mark_password_slots_unlocked(&signal_dir.path);

        let signing_key = SigningKey::from_bytes(&[20u8; 32]);
        let bootstrap_hash = bootstrap_owner_pubkey_hash(&signing_key);
        let api_server = spawn_test_api_server(
            owner_escrow_secret_json(None, None),
            test_identity_claims(&bootstrap_hash),
            HashMap::new(),
        )
        .await;
        let token_file = test_temp_file("mnemonic-export-whitespace-token", "test-token");
        let state = build_state_with_secret_backend(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            &token_file.path,
        );
        initialize_ownership_state(&state).await;
        let claim = claim_owner(&state, &signing_key, "claim-password").await;
        assert!(
            claim.get("owner_seed_mnemonic").is_some(),
            "fixture claim: {claim}"
        );

        let response = export_mnemonic_with_password(&state, &signing_key, " ").await;
        let status = response.status().as_u16();
        let body = read_json(response).await;
        assert_ne!(
            status, 400,
            "a whitespace-only password must not be refused as password_required: {body}"
        );
        assert_eq!(
            status, 401,
            "it must reach the decrypt and fail as a wrong password: {body}"
        );
        assert_eq!(body, json!({"error": "wrong_password"}));
    }

    #[tokio::test]
    async fn mnemonic_reexport_rejects_an_unpinned_bootstrap_key() {
        let signal_dir = test_signal_dir("mnemonic-export-signature");
        mark_password_slots_unlocked(&signal_dir.path);

        let signing_key = SigningKey::from_bytes(&[17u8; 32]);
        let bootstrap_hash = bootstrap_owner_pubkey_hash(&signing_key);
        let api_server = spawn_test_api_server(
            owner_escrow_secret_json(None, None),
            test_identity_claims(&bootstrap_hash),
            HashMap::new(),
        )
        .await;
        let token_file = test_temp_file("mnemonic-export-signature-token", "test-token");
        let state = build_state_with_secret_backend(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            &token_file.path,
        );
        initialize_ownership_state(&state).await;

        let _ = claim_owner(&state, &signing_key, "claim-password").await;

        // Right proof shape, wrong key: the workload identity pins the
        // bootstrap pubkey hash, and only that owner may re-export.
        let attacker_key = SigningKey::from_bytes(&[18u8; 32]);
        let challenge_b64 = export_challenge(&state).await;
        let challenge_bytes = BASE64_URL_SAFE_NO_PAD
            .decode(challenge_b64.as_bytes())
            .expect("decode challenge");
        let signature = attacker_key.sign(&challenge_bytes);
        let response = bootstrap_mnemonic_export(
            State(state.clone()),
            Json(BootstrapMnemonicExportRequest {
                challenge: challenge_b64,
                bootstrap_pubkey: BASE64_URL_SAFE_NO_PAD
                    .encode(attacker_key.verifying_key().as_bytes()),
                signature: BASE64_URL_SAFE_NO_PAD.encode(signature.to_bytes()),
                password: Zeroizing::new("claim-password".to_string()),
            }),
        )
        .await;
        assert_eq!(response.status().as_u16(), 401);
        assert_eq!(
            read_json(response).await,
            json!({"error": "bootstrap_signature_invalid", "detail": "envelope_error: bootstrap_pubkey_hash_mismatch"})
        );
    }

    #[tokio::test]
    async fn mnemonic_reexport_refuses_unclaimed_ownership_and_a_missing_envelope() {
        let signal_dir = test_signal_dir("mnemonic-export-no-source");
        mark_password_slots_unlocked(&signal_dir.path);

        let signing_key = SigningKey::from_bytes(&[19u8; 32]);
        let bootstrap_hash = bootstrap_owner_pubkey_hash(&signing_key);
        let api_server = spawn_test_api_server(
            owner_escrow_secret_json(None, None),
            test_identity_claims(&bootstrap_hash),
            HashMap::new(),
        )
        .await;
        let token_file = test_temp_file("mnemonic-export-no-source-token", "test-token");
        let state = build_state_with_secret_backend(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            &token_file.path,
        );
        initialize_ownership_state(&state).await;

        // Unclaimed: nothing exists to re-export, and the challenge endpoint
        // refuses to mint for the export purpose; a hand-recorded challenge
        // still ends at the explicit 409.
        let unclaimed_challenge = URL_SAFE_NO_PAD.encode([7u8; 32]);
        record_bootstrap_challenge(
            &state,
            unclaimed_challenge.clone(),
            Instant::now() + Duration::from_secs(60),
            BootstrapChallengePurpose::ExportMnemonic,
        );
        let challenge_bytes = BASE64_URL_SAFE_NO_PAD
            .decode(unclaimed_challenge.as_bytes())
            .expect("decode challenge");
        let signature = signing_key.sign(&challenge_bytes);
        let response = bootstrap_mnemonic_export(
            State(state.clone()),
            Json(BootstrapMnemonicExportRequest {
                challenge: unclaimed_challenge,
                bootstrap_pubkey: BASE64_URL_SAFE_NO_PAD
                    .encode(signing_key.verifying_key().as_bytes()),
                signature: BASE64_URL_SAFE_NO_PAD.encode(signature.to_bytes()),
                password: Zeroizing::new("claim-password".to_string()),
            }),
        )
        .await;
        assert_eq!(response.status().as_u16(), 409);
        assert_eq!(
            read_json(response).await,
            json!({"error": "unclaimed", "state": "unclaimed"})
        );
        let challenge = export_challenge_request_body(&state).await;
        assert_eq!(
            challenge.get("error").and_then(Value::as_str),
            Some("unclaimed"),
            "the export challenge endpoint must refuse unclaimed ownership"
        );

        // Claimed but the envelope is gone (seed material lost): the export
        // must fail closed instead of minting a NEW seed that could never
        // match the keyed storage.
        let _ = claim_owner(&state, &signing_key, "claim-password").await;
        update_owner_seed_material(
            &state,
            EscrowValueUpdate::Remove,
            EscrowValueUpdate::Remove,
            false,
        )
        .await
        .expect("remove envelope");
        let response = export_mnemonic_with_password(&state, &signing_key, "claim-password").await;
        assert_eq!(response.status().as_u16(), 409);
        let body = read_json(response).await;
        assert_eq!(
            body.get("error").and_then(Value::as_str),
            Some("owner_seed_envelope_missing")
        );
    }

    #[tokio::test]
    async fn mnemonic_export_missing_envelope_fails_closed_and_mints_nothing() {
        // Follow-up (oracle on PR #20): the owner_seed_envelope_missing
        // branch must fail CLOSED -- the 409 alone is not the whole
        // contract. Nothing may be minted to replace the lost source (the
        // escrow store stays exactly as the test left it), and no mnemonic
        // material may appear anywhere in the refusal body.
        let signal_dir = test_signal_dir("mnemonic-export-envelope-gone");
        mark_password_slots_unlocked(&signal_dir.path);

        let signing_key = SigningKey::from_bytes(&[21u8; 32]);
        let bootstrap_hash = bootstrap_owner_pubkey_hash(&signing_key);
        let api_server = spawn_test_api_server(
            owner_escrow_secret_json(None, None),
            test_identity_claims(&bootstrap_hash),
            HashMap::new(),
        )
        .await;
        let token_file = test_temp_file("mnemonic-envelope-gone-token", "test-token");
        let state = build_state_with_secret_backend(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            &token_file.path,
        );
        initialize_ownership_state(&state).await;

        let claim = claim_owner(&state, &signing_key, "claim-password").await;
        let claimed_mnemonic = claim
            .get("owner_seed_mnemonic")
            .and_then(Value::as_str)
            .expect("claim delivers the one-time mnemonic")
            .to_string();
        let claimed_pubkey = claim
            .get("owner_public_key")
            .and_then(Value::as_str)
            .expect("claim owner public key")
            .to_string();
        let sealed_before = load_owner_seed_material(&state, kbs::FetchRetryBudget::Bridged)
            .await
            .expect("read material after claim")
            .sealed;

        // The encrypted envelope is gone after the claim (seed material
        // lost); the sealed half stays exactly as stored.
        update_owner_seed_material(
            &state,
            EscrowValueUpdate::Remove,
            EscrowValueUpdate::Keep,
            false,
        )
        .await
        .expect("remove the encrypted envelope");

        let response = export_mnemonic_with_password(&state, &signing_key, "claim-password").await;
        assert_eq!(response.status().as_u16(), 409);
        let body = read_json(response).await;
        assert_eq!(
            body.get("error").and_then(Value::as_str),
            Some("owner_seed_envelope_missing")
        );
        assert!(
            !body.to_string().contains(&claimed_mnemonic),
            "no mnemonic material may appear in the refusal: {body}"
        );
        assert!(
            body.get("owner_public_key").is_none() && body.get("status").is_none(),
            "the refusal carries only the error and the ownership state: {body}"
        );

        // Nothing was minted: the escrow store is unchanged (still no
        // encrypted envelope, the sealed half untouched) and ownership is
        // still claimed -- a re-export can never silently re-key storage.
        let material = load_owner_seed_material(&state, kbs::FetchRetryBudget::Bridged)
            .await
            .expect("read material after the refusal");
        assert!(
            material.encrypted.is_none(),
            "no new envelope may be minted by the refusal: {:?}",
            material.encrypted.as_ref().map(|value| value.len())
        );
        assert_eq!(
            material.sealed, sealed_before,
            "the sealed half must be untouched"
        );
        assert!(!state.ownership.is_unclaimed(), "ownership stays claimed");
        let _ = claimed_pubkey;
    }

    #[tokio::test]
    async fn mnemonic_route_serves_a_locked_machine_through_the_router() {
        // Follow-up (oracle on PR #20): the routed tests only exercised the
        // challenge route. The mnemonic route is in ALLOWED_PATHS precisely
        // so the ownership gate serves it while the machine is LOCKED --
        // re-exporting while locked is the primary use case -- and the
        // full-router request must reach the handler, never the gate's
        // 423 `locked` answer a gated path would get in that state.
        let signal_dir = test_signal_dir("mnemonic-export-locked-router");
        mark_password_slots_unlocked(&signal_dir.path);
        let signing_key = SigningKey::from_bytes(&[22u8; 32]);
        let bootstrap_hash = bootstrap_owner_pubkey_hash(&signing_key);
        let api_server = spawn_test_api_server(
            owner_escrow_secret_json(None, None),
            test_identity_claims(&bootstrap_hash),
            HashMap::new(),
        )
        .await;
        let token_file = test_temp_file("mnemonic-locked-router-token", "test-token");
        let state = build_state_with_secret_backend(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            &token_file.path,
        );
        initialize_ownership_state(&state).await;

        // The gate is live in this state (a gated path WOULD get 423), but
        // the mnemonic route is allowed while locked.
        assert!(
            state
                .ownership
                .should_gate("/.well-known/confidential/config/MY_KEY"),
            "the machine must be in the gated (locked) regime for this test to mean anything"
        );
        assert!(
            !state
                .ownership
                .should_gate("/.well-known/confidential/bootstrap/mnemonic"),
            "the mnemonic route is in ALLOWED_PATHS: the gate must serve it while locked"
        );

        // The bootstrap order the route exists for: ownership was claimed
        // earlier, and the machine re-boots into Locked (the runtime slot
        // artifacts are gone while the escrowed envelope persists). Model
        // the reboot latch exactly: claim, then re-latch Locked.
        let claim = claim_owner(&state, &signing_key, "claim-password").await;
        let claimed_mnemonic = claim
            .get("owner_seed_mnemonic")
            .and_then(Value::as_str)
            .expect("claim delivers the one-time mnemonic")
            .to_string();
        state.ownership.set_locked();
        assert!(
            state.ownership.is_locked(),
            "the machine must be latched LOCKED for the routed request"
        );
        assert!(
            !state.ownership.is_unclaimed(),
            "ownership stays claimed through the reboot latch"
        );

        // The full-router request: the same route shape the service wires,
        // driven through axum's router (not the handler directly).
        let challenge_b64 = export_challenge(&state).await;
        let challenge_bytes = BASE64_URL_SAFE_NO_PAD
            .decode(challenge_b64.as_bytes())
            .expect("decode challenge");
        let signature = signing_key.sign(&challenge_bytes);
        let request_body = serde_json::json!({
            "challenge": challenge_b64,
            "bootstrap_pubkey": BASE64_URL_SAFE_NO_PAD
                .encode(signing_key.verifying_key().as_bytes()),
            "signature": BASE64_URL_SAFE_NO_PAD.encode(signature.to_bytes()),
            "password": "claim-password",
        });
        let router = Router::new()
            .route(
                "/.well-known/confidential/bootstrap/mnemonic",
                axum::routing::post(bootstrap_mnemonic_export),
            )
            .with_state(state.clone());
        use tower::ServiceExt;

        let response = router
            .oneshot(
                axum::http::Request::post("/.well-known/confidential/bootstrap/mnemonic")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(request_body.to_string()))
                    .unwrap(),
            )
            .await
            .expect("routed mnemonic export request");
        let status = response.status().as_u16();
        assert_ne!(
            status, 423,
            "the ownership gate must not answer for the allowed mnemonic route while locked"
        );
        assert_eq!(
            status, 200,
            "re-export while locked is the primary use case"
        );
        let body = read_json(response).await;
        assert_eq!(
            body.get("status").and_then(Value::as_str),
            Some("MNEMONIC_EXPORTED")
        );
        assert_eq!(
            body.get("owner_seed_mnemonic").and_then(Value::as_str),
            Some(claimed_mnemonic.as_str()),
            "the locked-machine re-export returns the claim's exact mnemonic"
        );
    }

    #[tokio::test]
    async fn recover_refreshes_stale_unclaimed_state_and_rewraps_seed() {
        let signal_dir = test_signal_dir("recover");
        mark_password_slots_unlocked(&signal_dir.path);

        let signing_key = SigningKey::from_bytes(&[9u8; 32]);
        let bootstrap_hash = bootstrap_owner_pubkey_hash(&signing_key);
        let api_server = spawn_test_api_server(
            owner_escrow_secret_json(None, None),
            test_identity_claims(&bootstrap_hash),
            HashMap::new(),
        )
        .await;
        let token_file = test_temp_file("recover-token", "test-token");
        let mut state = build_state_with_secret_backend(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            &token_file.path,
        );
        initialize_ownership_state(&state).await;

        let claim = claim_owner(&state, &signing_key, "initial-password").await;
        let mnemonic = claim
            .get("owner_seed_mnemonic")
            .and_then(Value::as_str)
            .unwrap()
            .to_string();
        let expected_owner_public_key = claim
            .get("owner_public_key")
            .and_then(Value::as_str)
            .unwrap()
            .to_string();

        clear_password_slot_artifacts(&signal_dir.path);
        let socket_path = signal_dir.path.join("recover-unlock.sock");
        let ready_path = signal_dir.path.join("recover-init-ready");
        let listener = tokio::net::UnixListener::bind(&socket_path).expect("bind init socket");
        let ready_for_task = ready_path.clone();
        let socket_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept init socket");
            let mut reader = TokioBufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.expect("read request");
            tokio::fs::write(ready_for_task, "ready\n")
                .await
                .expect("mark init ready");
            reader.get_mut().write_all(b"OK\n").await.expect("reply OK");
        });
        {
            let config = Arc::get_mut(&mut state.config).expect("unique config arc");
            config.enclava_init_unlock_socket = socket_path.display().to_string();
            config.enclava_init_ready_file = ready_path.display().to_string();
        }
        // Model a process that exhausted its startup KBS rechecks before the
        // already-persisted envelope became visible.
        state.ownership.set_unclaimed();

        let response = recover(
            State(state.clone()),
            Json(RecoverRequest {
                mnemonic: Zeroizing::new(mnemonic),
                new_password: Zeroizing::new("recovered-password".to_string()),
                challenge: None,
                bootstrap_pubkey: None,
                signature: None,
            }),
        )
        .await;
        socket_task.await.expect("socket task");
        assert_eq!(response.status().as_u16(), 200);
        let body = read_json(response).await;
        assert_eq!(
            body.get("status").and_then(Value::as_str),
            Some("recovered")
        );
        assert_eq!(body.get("state").and_then(Value::as_str), Some("unlocked"));
        assert_eq!(
            body.get("owner_public_key").and_then(Value::as_str),
            Some(expected_owner_public_key.as_str())
        );

        let secret = api_server.secret_json();
        let encrypted = decode_secret_field(&secret, "seed-encrypted").expect("seed-encrypted");
        let owner_seed = decrypt_owner_seed_with_password(&state, &encrypted, "recovered-password");
        assert_eq!(
            state
                .ownership
                .owner_public_key_b64url(&owner_seed)
                .unwrap(),
            expected_owner_public_key
        );
        assert_eq!(
            decrypt_owner_seed_result(&state, &encrypted, "initial-password"),
            Err(OwnershipError::WrongPassword)
        );
    }

    #[tokio::test]
    async fn recover_recreates_a_missing_envelope_after_init_verification() {
        let signal_dir = test_signal_dir("recover-missing-envelope");
        let owner_seed = [0x31; 32];
        let signing_key = SigningKey::from_bytes(&[0x51; 32]);
        let api_server = spawn_test_api_server(
            owner_escrow_secret_json(None, None),
            test_identity_claims(&bootstrap_owner_pubkey_hash(&signing_key)),
            HashMap::new(),
        )
        .await;
        let socket_path = signal_dir.path.join("recover-missing-envelope.sock");
        let ready_path = signal_dir.path.join("recover-missing-envelope-ready");
        let listener = tokio::net::UnixListener::bind(&socket_path).expect("bind init socket");
        let ready_for_task = ready_path.clone();
        let socket_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept init socket");
            let mut reader = TokioBufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.expect("read request");
            assert_eq!(
                line.trim_end(),
                format!(
                    "owner-seed-v1:{}",
                    BASE64_URL_SAFE_NO_PAD.encode(owner_seed)
                )
            );
            tokio::fs::write(ready_for_task, "ready\n")
                .await
                .expect("mark init ready");
            reader.get_mut().write_all(b"OK\n").await.expect("reply OK");
        });
        let mut state = build_state_with_mode(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            Some("default/instance-test-01-owner/seed-encrypted".to_string()),
        );
        {
            let config = Arc::get_mut(&mut state.config).expect("unique config arc");
            config.enclava_init_unlock_socket = socket_path.display().to_string();
            config.enclava_init_ready_file = ready_path.display().to_string();
        }
        state.ownership.set_unclaimed();
        let mnemonic = state.ownership.owner_seed_mnemonic(&owner_seed).unwrap();
        // No envelope exists, so recovery must carry the same bootstrap-key
        // proof a first claim requires.
        let proof = recovery_bootstrap_proof(&state, &signing_key).await;

        let response = recover(
            State(state.clone()),
            Json(recover_request(mnemonic, "recovered-password", Some(proof))),
        )
        .await;

        socket_task.await.expect("socket task");
        assert_eq!(response.status().as_u16(), 200);
        let encrypted = api_server
            .kbs_resource("default/instance-test-01-owner/seed-encrypted")
            .expect("recreated owner seed resource");
        assert_eq!(
            *decrypt_owner_seed_with_password(&state, encrypted.as_bytes(), "recovered-password"),
            owner_seed
        );
    }

    #[tokio::test]
    async fn recover_without_envelope_requires_bootstrap_proof() {
        let signal_dir = test_signal_dir("recover-missing-envelope-no-proof");
        let owner_seed = [0x33; 32];
        let signing_key = SigningKey::from_bytes(&[0x52; 32]);
        let api_server = spawn_test_api_server(
            owner_escrow_secret_json(None, None),
            test_identity_claims(&bootstrap_owner_pubkey_hash(&signing_key)),
            HashMap::new(),
        )
        .await;
        let state = build_state_with_mode(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            Some(TEST_SEED_ENCRYPTED_KBS_PATH.to_string()),
        );
        state.ownership.set_unclaimed();
        let mnemonic = state.ownership.owner_seed_mnemonic(&owner_seed).unwrap();

        // No proof at all: refused before any init or KBS write.
        let response = recover(
            State(state.clone()),
            Json(recover_request(
                mnemonic.clone(),
                "recovered-password",
                None,
            )),
        )
        .await;
        assert_eq!(response.status().as_u16(), 400);
        assert_eq!(
            read_json(response).await.get("error"),
            Some(&json!("bootstrap_challenge_invalid"))
        );

        // A proof signed by a key the workload identity does not pin: refused.
        let other_key = SigningKey::from_bytes(&[0x53; 32]);
        let proof = recovery_bootstrap_proof(&state, &other_key).await;
        let response = recover(
            State(state.clone()),
            Json(recover_request(mnemonic, "recovered-password", Some(proof))),
        )
        .await;
        assert_eq!(response.status().as_u16(), 401);
        assert_eq!(
            read_json(response).await.get("error"),
            Some(&json!("bootstrap_signature_invalid"))
        );

        assert!(api_server
            .kbs_resource(TEST_SEED_ENCRYPTED_KBS_PATH)
            .is_none());
        assert_eq!(state.ownership.state_json()["state"], "unclaimed");
    }

    /// Runs `recover` as its own task, drops it while the request is held at
    /// the init reply (no envelope) or at the envelope write (stored
    /// envelope), then lets the held peer answer.
    async fn drop_recover_mid_flight(stored_envelope: bool) {
        let signal_dir = test_signal_dir("recover-dropped");
        let owner_seed = [0x37; 32];
        let mut resources = HashMap::new();
        if stored_envelope {
            resources.insert(
                TEST_SEED_ENCRYPTED_KBS_PATH.to_string(),
                owner_seed_envelope_json(owner_seed, "initial-password", "instance-test-01"),
            );
        }
        let signing_key = SigningKey::from_bytes(&[0x54; 32]);
        let api_server = spawn_test_api_server(
            owner_escrow_secret_json(None, None),
            test_identity_claims(&bootstrap_owner_pubkey_hash(&signing_key)),
            resources,
        )
        .await;
        let socket_path = signal_dir.path.join("init.sock");
        let ready_path = signal_dir.path.join("init-ready");
        let listener = tokio::net::UnixListener::bind(&socket_path).expect("bind init socket");
        let ready_for_task = ready_path.clone();
        let (seed_received_tx, seed_received) = tokio::sync::oneshot::channel();
        let (reply, reply_rx) = tokio::sync::oneshot::channel::<()>();
        let socket_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept init socket");
            let mut reader = TokioBufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.expect("read request");
            seed_received_tx.send(()).expect("report seed received");
            reply_rx.await.expect("release reply");
            tokio::fs::write(ready_for_task, "ready\n")
                .await
                .expect("mark init ready");
            // The write fails if the request closed the socket.
            let _ = reader.get_mut().write_all(b"OK\n").await;
        });
        let mut state = build_state_with_mode(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            Some(TEST_SEED_ENCRYPTED_KBS_PATH.to_string()),
        );
        {
            let config = Arc::get_mut(&mut state.config).expect("unique config arc");
            config.enclava_init_unlock_socket = socket_path.display().to_string();
            config.enclava_init_ready_file = ready_path.display().to_string();
        }
        if stored_envelope {
            state.ownership.set_locked();
        } else {
            state.ownership.set_unclaimed();
        }
        let mnemonic = state.ownership.owner_seed_mnemonic(&owner_seed).unwrap();
        // With no stored envelope the request must carry bootstrap proof.
        let proof = if stored_envelope {
            None
        } else {
            Some(recovery_bootstrap_proof(&state, &signing_key).await)
        };
        let request = recover_request(mnemonic, "recovered-password", proof);
        let write_gate = stored_envelope.then(|| api_server.hold_next_workload_put());

        let request_task = tokio::spawn(recover(State(state.clone()), Json(request)));
        seed_received.await.expect("seed received");
        let mut reply = Some(reply);
        if let Some(gate) = &write_gate {
            reply.take().unwrap().send(()).expect("release init reply");
            gate.wait_entered().await;
        }
        assert_eq!(state.ownership.state_json()["state"], "unlocking");

        request_task.abort();
        assert!(request_task.await.expect_err("dropped").is_cancelled());

        if let Some(reply) = reply {
            reply.send(()).expect("release init reply");
        }
        if let Some(gate) = &write_gate {
            gate.open();
        }
        socket_task.await.expect("socket task");

        assert_eq!(
            wait_for_ownership_state(&state, "unlocked").await["state"],
            "unlocked"
        );
        let encrypted = api_server
            .kbs_resource(TEST_SEED_ENCRYPTED_KBS_PATH)
            .expect("stored owner seed resource");
        assert_eq!(
            *decrypt_owner_seed_with_password(&state, encrypted.as_bytes(), "recovered-password"),
            owner_seed
        );
    }

    #[tokio::test]
    async fn recover_dropped_awaiting_init_still_completes() {
        drop_recover_mid_flight(false).await;
    }

    #[tokio::test]
    async fn recover_dropped_during_envelope_write_still_completes() {
        drop_recover_mid_flight(true).await;
    }

    #[tokio::test]
    async fn missing_envelope_without_verifier_remains_unclaimed() {
        let signal_dir = test_signal_dir("recover-unclaimed-no-verifier");
        let owner_seed = [0x32; 32];
        let signing_key = SigningKey::from_bytes(&[0x55; 32]);
        let api_server = spawn_test_api_server(
            owner_escrow_secret_json(None, None),
            test_identity_claims(&bootstrap_owner_pubkey_hash(&signing_key)),
            HashMap::new(),
        )
        .await;
        let state = build_state_with_mode(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            Some("default/instance-test-01-owner/seed-encrypted".to_string()),
        );
        state.ownership.set_unclaimed();
        let mnemonic = state.ownership.owner_seed_mnemonic(&owner_seed).unwrap();

        // With no envelope the bootstrap proof is required first; each
        // attempt still needs a fresh single-use challenge.
        for _ in 0..5 {
            let proof = recovery_bootstrap_proof(&state, &signing_key).await;
            let response = recover(
                State(state.clone()),
                Json(recover_request(
                    mnemonic.clone(),
                    "recovered-password",
                    Some(proof),
                )),
            )
            .await;

            assert_eq!(response.status().as_u16(), 409);
            assert_eq!(
                read_json(response).await["error"],
                "recover_verification_unavailable"
            );
            assert_eq!(state.ownership.state_json()["state"], "unclaimed");
        }

        let proof = recovery_bootstrap_proof(&state, &signing_key).await;
        let limited = recover(
            State(state.clone()),
            Json(recover_request(mnemonic, "recovered-password", Some(proof))),
        )
        .await;
        assert_eq!(limited.status().as_u16(), 429);
        assert!(api_server
            .kbs_resource("default/instance-test-01-owner/seed-encrypted")
            .is_none());
    }

    #[tokio::test]
    async fn revalidation_preserves_active_unclaimed_recovery_reservation() {
        let signal_dir = test_signal_dir("recover-revalidation-reservation");
        let api_server = spawn_test_api_server(
            owner_escrow_secret_json(None, None),
            json!({}),
            HashMap::new(),
        )
        .await;
        let state = build_state_with_mode(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            Some("default/instance-test-01-owner/seed-encrypted".to_string()),
        );
        state.ownership.set_unclaimed();
        state
            .ownership
            .begin_secret_operation_attempt()
            .expect("record recovery attempt");
        state
            .ownership
            .begin_recovery_verification()
            .expect("reserve unclaimed recovery");

        refresh_ownership_state(&state, true, kbs::FetchRetryBudget::Bridged)
            .await
            .expect("refresh missing KBS envelope");

        assert_eq!(state.ownership.state_json()["state"], "unlocking");
        assert_eq!(
            state.ownership.begin_recovery_verification(),
            Err(OwnershipError::NotLocked),
            "revalidation must not release the active recovery reservation"
        );
    }

    #[tokio::test]
    async fn recover_validates_new_wrap_before_contacting_init() {
        let signal_dir = test_signal_dir("recover-invalid-wrap");
        mark_password_slots_unlocked(&signal_dir.path);

        let signing_key = SigningKey::from_bytes(&[21u8; 32]);
        let bootstrap_hash = bootstrap_owner_pubkey_hash(&signing_key);
        let api_server = spawn_test_api_server(
            owner_escrow_secret_json(None, None),
            test_identity_claims(&bootstrap_hash),
            HashMap::new(),
        )
        .await;
        let token_file = test_temp_file("recover-invalid-wrap-token", "test-token");
        let mut state = build_state_with_secret_backend(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            &token_file.path,
        );
        initialize_ownership_state(&state).await;

        let claim = claim_owner(&state, &signing_key, "initial-password").await;
        let mnemonic = claim
            .get("owner_seed_mnemonic")
            .and_then(Value::as_str)
            .unwrap()
            .to_string();
        let before = api_server.secret_json();

        clear_password_slot_artifacts(&signal_dir.path);
        let socket_path = signal_dir.path.join("recover-invalid-wrap.sock");
        let ready_path = signal_dir.path.join("recover-invalid-wrap-ready");
        let listener = tokio::net::UnixListener::bind(&socket_path).expect("bind init socket");
        {
            let config = Arc::get_mut(&mut state.config).expect("unique config arc");
            config.enclava_init_unlock_socket = socket_path.display().to_string();
            config.enclava_init_ready_file = ready_path.display().to_string();
            config.instance_id.clear();
        }
        state.ownership.set_locked();

        let response = recover(
            State(state.clone()),
            Json(RecoverRequest {
                mnemonic: Zeroizing::new(mnemonic),
                new_password: Zeroizing::new("recovered-password".to_string()),
                challenge: None,
                bootstrap_pubkey: None,
                signature: None,
            }),
        )
        .await;

        assert_eq!(response.status().as_u16(), 500);
        assert_eq!(read_json(response).await["detail"], "instance_id_missing");
        assert!(
            tokio::time::timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err(),
            "invalid replacement wrap must fail before init receives the seed"
        );
        assert_eq!(api_server.secret_json(), before);
        assert_eq!(state.ownership.state_json()["state"], "locked");
    }

    #[tokio::test]
    async fn accepted_recovery_timeout_keeps_gate_closed_without_rewrap() {
        let signal_dir = test_signal_dir("recover-late-ready");
        mark_password_slots_unlocked(&signal_dir.path);

        let signing_key = SigningKey::from_bytes(&[22u8; 32]);
        let bootstrap_hash = bootstrap_owner_pubkey_hash(&signing_key);
        let api_server = spawn_test_api_server(
            owner_escrow_secret_json(None, None),
            test_identity_claims(&bootstrap_hash),
            HashMap::new(),
        )
        .await;
        let token_file = test_temp_file("recover-late-ready-token", "test-token");
        let mut state = build_state_with_secret_backend(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            &token_file.path,
        );
        initialize_ownership_state(&state).await;

        let claim = claim_owner(&state, &signing_key, "initial-password").await;
        let mnemonic = claim
            .get("owner_seed_mnemonic")
            .and_then(Value::as_str)
            .unwrap()
            .to_string();
        let before = api_server.secret_json();

        clear_password_slot_artifacts(&signal_dir.path);
        let socket_path = signal_dir.path.join("recover-late-ready.sock");
        let ready_path = signal_dir.path.join("recover-late-ready-file");
        let listener = tokio::net::UnixListener::bind(&socket_path).expect("bind init socket");
        let ready_for_task = ready_path.clone();
        let socket_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept init socket");
            let mut reader = TokioBufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.expect("read request");
            reader.get_mut().write_all(b"OK\n").await.expect("reply OK");
            tokio::time::sleep(Duration::from_millis(1_300)).await;
            tokio::fs::write(ready_for_task, "ready\n")
                .await
                .expect("mark init ready after response timeout");
        });
        {
            let config = Arc::get_mut(&mut state.config).expect("unique config arc");
            config.enclava_init_unlock_socket = socket_path.display().to_string();
            config.enclava_init_ready_file = ready_path.display().to_string();
        }
        state.ownership.set_locked();

        let response = recover(
            State(state.clone()),
            Json(RecoverRequest {
                mnemonic: Zeroizing::new(mnemonic),
                new_password: Zeroizing::new("recovered-password".to_string()),
                challenge: None,
                bootstrap_pubkey: None,
                signature: None,
            }),
        )
        .await;

        assert_eq!(response.status().as_u16(), 500);
        assert_eq!(read_json(response).await["detail"], "timeout");
        assert_eq!(state.ownership.state_json()["state"], "unlocking");
        assert_eq!(api_server.secret_json(), before);

        socket_task.await.expect("socket task");
        let body = wait_for_ownership_state(&state, "error").await;
        assert_eq!(body["state"], "error");
        assert_eq!(body["error"], "recovery_persistence_requires_restart");

        let encrypted = decode_secret_field(&before, "seed-encrypted").expect("seed-encrypted");
        let _ = decrypt_owner_seed_with_password(&state, &encrypted, "initial-password");
        assert_eq!(
            decrypt_owner_seed_result(&state, &encrypted, "recovered-password"),
            Err(OwnershipError::WrongPassword)
        );
    }

    #[tokio::test]
    async fn recovery_persistence_failure_keeps_gate_closed() {
        let signal_dir = test_signal_dir("recover-persist-failure");
        let owner_seed = [0x33; 32];
        let resource_path = "default/instance-test-01-owner/seed-encrypted";
        let old_encrypted =
            owner_seed_envelope_json(owner_seed, "initial-password", "instance-test-01");
        let mut resources = HashMap::new();
        resources.insert(resource_path.to_string(), old_encrypted.clone());
        let mut workload_resource_status_sequences = HashMap::new();
        workload_resource_status_sequences.insert(format!("PUT {resource_path}"), vec![500]);
        let api_server = spawn_test_api_server_with_all_sequences(
            owner_escrow_secret_json(None, None),
            json!({}),
            resources,
            HashMap::new(),
            workload_resource_status_sequences,
        )
        .await;

        let socket_path = signal_dir.path.join("recover-persist-failure.sock");
        let ready_path = signal_dir.path.join("recover-persist-failure-ready");
        let listener = tokio::net::UnixListener::bind(&socket_path).expect("bind init socket");
        let ready_for_task = ready_path.clone();
        let socket_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept init socket");
            let mut reader = TokioBufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.expect("read request");
            tokio::fs::write(ready_for_task, "ready\n")
                .await
                .expect("mark init ready");
            reader.get_mut().write_all(b"OK\n").await.expect("reply OK");
        });
        let mut state = build_state_with_mode(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            Some(resource_path.to_string()),
        );
        {
            let config = Arc::get_mut(&mut state.config).expect("unique config arc");
            config.enclava_init_unlock_socket = socket_path.display().to_string();
            config.enclava_init_ready_file = ready_path.display().to_string();
        }
        state.ownership.set_locked();
        let mnemonic = state.ownership.owner_seed_mnemonic(&owner_seed).unwrap();

        let response = recover(
            State(state.clone()),
            Json(RecoverRequest {
                mnemonic: Zeroizing::new(mnemonic),
                new_password: Zeroizing::new("recovered-password".to_string()),
                challenge: None,
                bootstrap_pubkey: None,
                signature: None,
            }),
        )
        .await;

        socket_task.await.expect("socket task");
        assert_eq!(response.status().as_u16(), 500);
        let body = read_json(response).await;
        assert_eq!(body["retry"], "restart_required");
        assert_eq!(state.ownership.state_json()["state"], "error");
        assert_eq!(
            state.ownership.state_json()["error"],
            "recovery_persistence_requires_restart"
        );
        assert_eq!(api_server.kbs_resource(resource_path), Some(old_encrypted));
    }

    #[tokio::test]
    async fn ambiguous_recovery_socket_close_requires_restart() {
        let signal_dir = test_signal_dir("recover-ambiguous-socket");
        let owner_seed = [0x34; 32];
        let resource_path = "default/instance-test-01-owner/seed-encrypted";
        let old_encrypted =
            owner_seed_envelope_json(owner_seed, "initial-password", "instance-test-01");
        let mut resources = HashMap::new();
        resources.insert(resource_path.to_string(), old_encrypted.clone());
        let api_server =
            spawn_test_api_server(owner_escrow_secret_json(None, None), json!({}), resources).await;

        let socket_path = signal_dir.path.join("recover-ambiguous-socket.sock");
        let ready_path = signal_dir.path.join("recover-ambiguous-socket-ready");
        let listener = tokio::net::UnixListener::bind(&socket_path).expect("bind init socket");
        let socket_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept init socket");
            let mut reader = TokioBufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.expect("read request");
            // Drop the connection without a response after consuming the seed.
        });
        let mut state = build_state_with_mode(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            Some(resource_path.to_string()),
        );
        {
            let config = Arc::get_mut(&mut state.config).expect("unique config arc");
            config.enclava_init_unlock_socket = socket_path.display().to_string();
            config.enclava_init_ready_file = ready_path.display().to_string();
        }
        state.ownership.set_locked();
        let mnemonic = state.ownership.owner_seed_mnemonic(&owner_seed).unwrap();

        let response = recover(
            State(state.clone()),
            Json(RecoverRequest {
                mnemonic: Zeroizing::new(mnemonic),
                new_password: Zeroizing::new("recovered-password".to_string()),
                challenge: None,
                bootstrap_pubkey: None,
                signature: None,
            }),
        )
        .await;

        socket_task.await.expect("socket task");
        assert_eq!(response.status().as_u16(), 500);
        let body = read_json(response).await;
        assert_eq!(body["retry"], "restart_required");
        assert!(body["detail"]
            .as_str()
            .unwrap()
            .contains("enclava_init_unlock_socket_closed"));
        assert_eq!(state.ownership.state_json()["state"], "error");
        assert_eq!(
            state.ownership.state_json()["error"],
            "recovery_verification_ambiguous_restart_required"
        );
        assert_eq!(api_server.kbs_resource(resource_path), Some(old_encrypted));
    }

    #[tokio::test]
    async fn recover_rejects_valid_wrong_mnemonic_without_replacing_envelope() {
        let signal_dir = test_signal_dir("recover-valid-wrong-mnemonic");
        mark_password_slots_unlocked(&signal_dir.path);

        let signing_key = SigningKey::from_bytes(&[19u8; 32]);
        let bootstrap_hash = bootstrap_owner_pubkey_hash(&signing_key);
        let api_server = spawn_test_api_server(
            owner_escrow_secret_json(None, None),
            test_identity_claims(&bootstrap_hash),
            HashMap::new(),
        )
        .await;
        let token_file = test_temp_file("recover-valid-wrong-mnemonic-token", "test-token");
        let mut state = build_state_with_secret_backend(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            &token_file.path,
        );
        initialize_ownership_state(&state).await;

        let _ = claim_owner(&state, &signing_key, "initial-password").await;
        let before = api_server.secret_json();
        let before_encrypted =
            decode_secret_field(&before, "seed-encrypted").expect("seed-encrypted before recover");
        let socket_path = signal_dir.path.join("wrong-recover.sock");
        let ready_path = signal_dir.path.join("wrong-recover-ready");
        let error_path = signal_dir.path.join("wrong-recover-error");
        let listener = tokio::net::UnixListener::bind(&socket_path).expect("bind init socket");
        let error_for_task = error_path.clone();
        let socket_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept init socket");
            let mut reader = TokioBufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.expect("read request");
            tokio::fs::write(error_for_task, "luks_open_failed\n")
                .await
                .expect("write init error");
            reader.get_mut().write_all(b"OK\n").await.expect("reply OK");
        });
        {
            let config = Arc::get_mut(&mut state.config).expect("unique config arc");
            config.enclava_init_unlock_socket = socket_path.display().to_string();
            config.enclava_init_ready_file = ready_path.display().to_string();
            config.enclava_init_error_file = error_path.display().to_string();
        }
        state.ownership.set_locked();

        let response = recover(
            State(state.clone()),
            Json(RecoverRequest {
                mnemonic: Zeroizing::new(
                    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art"
                        .to_string(),
                ),
                new_password: Zeroizing::new("recovered-password".to_string()),
                challenge: None,
                bootstrap_pubkey: None,
                signature: None,
            }),
        )
        .await;
        socket_task.await.expect("socket task");
        assert_eq!(response.status().as_u16(), 500);
        assert_eq!(read_json(response).await["error"], "recover_failed");

        let after = api_server.secret_json();
        let after_encrypted =
            decode_secret_field(&after, "seed-encrypted").expect("seed-encrypted after recover");
        assert_eq!(after_encrypted, before_encrypted);
        let _ = decrypt_owner_seed_with_password(&state, &after_encrypted, "initial-password");
        assert_eq!(
            decrypt_owner_seed_result(&state, &after_encrypted, "recovered-password"),
            Err(OwnershipError::WrongPassword)
        );
    }

    #[tokio::test]
    async fn recover_legacy_envelope_uses_locked_init_verifier_before_rewrap() {
        let signal_dir = test_signal_dir("recover-legacy-locked-verifier");
        let owner_seed = [0x2c; 32];
        let kbs_server =
            spawn_owner_seed_server(owner_seed, "initial-password", "instance-test-01").await;
        let socket_path = signal_dir.path.join("unlock.sock");
        let ready_path = signal_dir.path.join("init-ready");
        let listener = tokio::net::UnixListener::bind(&socket_path).expect("bind init socket");
        let ready_for_task = ready_path.clone();
        let socket_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept init socket");
            let mut reader = TokioBufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.expect("read request");
            tokio::fs::write(ready_for_task, "ready\n")
                .await
                .expect("mark init ready");
            reader.get_mut().write_all(b"OK\n").await.expect("reply OK");
            line
        });
        let mut state = build_state_with_mode(
            &signal_dir.path,
            "password",
            kbs_server.base_url(),
            Some("default/instance-test-01-owner/seed-encrypted".to_string()),
        );
        {
            let config = Arc::get_mut(&mut state.config).expect("unique config arc");
            config.enclava_init_unlock_socket = socket_path.display().to_string();
            config.enclava_init_ready_file = ready_path.display().to_string();
        }
        state.ownership.set_locked();
        let mnemonic = state.ownership.owner_seed_mnemonic(&owner_seed).unwrap();

        let response = recover(
            State(state.clone()),
            Json(RecoverRequest {
                mnemonic: Zeroizing::new(mnemonic),
                new_password: Zeroizing::new("recovered-password".to_string()),
                challenge: None,
                bootstrap_pubkey: None,
                signature: None,
            }),
        )
        .await;
        assert_eq!(response.status().as_u16(), 200);
        assert_eq!(
            socket_task.await.expect("socket task").trim_end(),
            format!(
                "owner-seed-v1:{}",
                BASE64_URL_SAFE_NO_PAD.encode(owner_seed)
            )
        );
        let encrypted = kbs_server
            .kbs_resource("default/instance-test-01-owner/seed-encrypted")
            .expect("owner seed resource after recover");
        let _ =
            decrypt_owner_seed_with_password(&state, encrypted.as_bytes(), "recovered-password");
    }

    #[tokio::test]
    async fn recover_is_rate_limited_after_repeated_invalid_mnemonics() {
        let signal_dir = test_signal_dir("recover-rate-limit");
        mark_password_slots_unlocked(&signal_dir.path);

        let signing_key = SigningKey::from_bytes(&[14u8; 32]);
        let bootstrap_hash = bootstrap_owner_pubkey_hash(&signing_key);
        let api_server = spawn_test_api_server(
            owner_escrow_secret_json(None, None),
            test_identity_claims(&bootstrap_hash),
            HashMap::new(),
        )
        .await;
        let token_file = test_temp_file("recover-rate-limit-token", "test-token");
        let state = build_state_with_secret_backend(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            &token_file.path,
        );
        initialize_ownership_state(&state).await;

        let _ = claim_owner(&state, &signing_key, "initial-password").await;

        for _ in 0..5 {
            let response = recover(
                State(state.clone()),
                Json(RecoverRequest {
                    mnemonic: Zeroizing::new("not a valid mnemonic".to_string()),
                    new_password: Zeroizing::new("recovered-password".to_string()),
                    challenge: None,
                    bootstrap_pubkey: None,
                    signature: None,
                }),
            )
            .await;
            assert_eq!(response.status().as_u16(), 400);
            assert_eq!(
                read_json(response)
                    .await
                    .get("error")
                    .and_then(Value::as_str),
                Some("mnemonic_invalid")
            );
        }

        let limited = recover(
            State(state),
            Json(RecoverRequest {
                mnemonic: Zeroizing::new("not a valid mnemonic".to_string()),
                new_password: Zeroizing::new("recovered-password".to_string()),
                challenge: None,
                bootstrap_pubkey: None,
                signature: None,
            }),
        )
        .await;
        assert_eq!(limited.status().as_u16(), 429);
        assert_eq!(
            read_json(limited).await,
            json!({"error": "rate_limited", "retry_after": 60})
        );
    }

    #[tokio::test]
    async fn recover_while_unlocked_requires_a_locked_init_verifier() {
        let signal_dir = test_signal_dir("recover-already-unlocked");
        mark_password_slots_unlocked(&signal_dir.path);

        let signing_key = SigningKey::from_bytes(&[11u8; 32]);
        let bootstrap_hash = bootstrap_owner_pubkey_hash(&signing_key);
        let api_server = spawn_test_api_server(
            owner_escrow_secret_json(None, None),
            test_identity_claims(&bootstrap_hash),
            HashMap::new(),
        )
        .await;
        let token_file = test_temp_file("recover-already-unlocked-token", "test-token");
        let state = build_state_with_secret_backend(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            &token_file.path,
        );
        initialize_ownership_state(&state).await;

        let claim = claim_owner(&state, &signing_key, "initial-password").await;
        let mnemonic = claim
            .get("owner_seed_mnemonic")
            .and_then(Value::as_str)
            .unwrap()
            .to_string();
        let before = api_server.secret_json();

        let response = recover(
            State(state.clone()),
            Json(RecoverRequest {
                mnemonic: Zeroizing::new(mnemonic),
                new_password: Zeroizing::new("recovered-password".to_string()),
                challenge: None,
                bootstrap_pubkey: None,
                signature: None,
            }),
        )
        .await;
        assert_eq!(response.status().as_u16(), 409);
        assert_eq!(
            read_json(response).await,
            json!({
                "error": "recover_verification_unavailable",
                "detail": "recovery_requires_locked_init_verifier"
            })
        );
        assert_eq!(api_server.secret_json(), before);
    }

    #[tokio::test]
    async fn enable_auto_unlock_is_disabled() {
        let response = enable_auto_unlock().await;
        assert_eq!(response.status().as_u16(), 403);
        assert_eq!(
            read_json(response).await,
            json!({"error": "auto_unlock_disabled"})
        );
    }

    #[tokio::test]
    async fn legacy_auto_mode_boots_locked_and_unlocks_manually_without_resealing() {
        let signal_dir = test_signal_dir("legacy-auto-manual-unlock");
        let owner_seed = [0x2a; 32];
        let encrypted_path = "default/instance-test-01-owner/seed-encrypted";
        let sealed_path = "default/instance-test-01-owner/seed-sealed";
        let encrypted = owner_seed_envelope_json(owner_seed, "claim-password", "instance-test-01");
        let sealed = "legacy-auto-sealed-bytes".to_string();
        let mut resources = HashMap::new();
        resources.insert(encrypted_path.to_string(), encrypted);
        resources.insert(sealed_path.to_string(), sealed.clone());
        let kbs_server =
            spawn_test_api_server(owner_escrow_secret_json(None, None), json!({}), resources).await;
        let state = build_state_with_mode(
            &signal_dir.path,
            "auto-unlock",
            kbs_server.base_url(),
            Some(encrypted_path.to_string()),
        );

        // Startup must land locked: no automatic unsealing engages for
        // legacy auto material.
        initialize_ownership_state(&state).await;
        let body = state.ownership.state_json();
        assert_eq!(body.get("state").and_then(Value::as_str), Some("locked"));
        assert_eq!(
            body.get("mode").and_then(Value::as_str),
            Some("auto-unlock")
        );
        assert_eq!(body.get("auto_unlock_enabled"), Some(&Value::Bool(false)));
        assert_eq!(state.ownership.health_status().0, 423);

        fs::create_dir_all(signal_dir.path.join(SIGNAL_APP_DATA_SLOT)).expect("create app slot");
        fs::create_dir_all(signal_dir.path.join(SIGNAL_TLS_DATA_SLOT)).expect("create tls slot");
        fs::write(
            signal_dir
                .path
                .join(SIGNAL_APP_DATA_SLOT)
                .join(SIGNAL_UNLOCKED_FILE),
            "unlocked_at=now",
        )
        .expect("write app unlocked sentinel");
        fs::write(
            signal_dir
                .path
                .join(SIGNAL_TLS_DATA_SLOT)
                .join(SIGNAL_UNLOCKED_FILE),
            "unlocked_at=now",
        )
        .expect("write tls unlocked sentinel");

        let response = unlock(
            State(state.clone()),
            Json(UnlockRequest {
                password: Zeroizing::new("claim-password".to_string()),
            }),
        )
        .await;
        assert_eq!(response.status().as_u16(), 202);
        let body = wait_for_ownership_state(&state, "unlocked").await;
        assert_eq!(body["state"], "unlocked");

        // Manual unlock must not produce a new sealed copy or rewrite the
        // legacy ciphertext.
        assert_eq!(
            kbs_server.kbs_resource(sealed_path),
            Some(sealed),
            "unlock must not rewrite or remove the legacy sealed copy"
        );
    }

    #[tokio::test]
    async fn disable_auto_unlock_removes_only_the_sealed_copy() {
        let signal_dir = test_signal_dir("disable-auto-unlock-cleanup");
        let encrypted =
            owner_seed_envelope_json([0x2d; 32], "claim-password", "instance-test-01").into_bytes();
        let sealed = b"legacy-auto-sealed-bytes".to_vec();
        let api_server = spawn_test_api_server(
            owner_escrow_secret_json(Some(&encrypted), Some(&sealed)),
            json!({}),
            HashMap::new(),
        )
        .await;
        let token_file = test_temp_file("disable-auto-unlock-cleanup-token", "test-token");
        let state = build_state_with_secret_backend(
            &signal_dir.path,
            "auto-unlock",
            api_server.base_url(),
            &token_file.path,
        );
        initialize_ownership_state(&state).await;
        let before = api_server.secret_json();

        // Wrong password fails closed before any deletion.
        let wrong = disable_auto_unlock(
            State(state.clone()),
            Json(UnlockRequest {
                password: Zeroizing::new("wrong-password".to_string()),
            }),
        )
        .await;
        assert_eq!(wrong.status().as_u16(), 401);
        assert_eq!(read_json(wrong).await, json!({"error": "wrong_password"}));
        assert_eq!(api_server.secret_json(), before);

        let disable = disable_auto_unlock(
            State(state.clone()),
            Json(UnlockRequest {
                password: Zeroizing::new("claim-password".to_string()),
            }),
        )
        .await;
        assert_eq!(disable.status().as_u16(), 200);
        assert_eq!(
            read_json(disable).await,
            json!({"status": "auto_unlock_disabled"})
        );
        assert_eq!(
            state
                .ownership
                .state_json()
                .get("auto_unlock_enabled")
                .and_then(Value::as_bool),
            Some(false)
        );

        let secret = api_server.secret_json();
        assert!(
            decode_secret_field(&secret, "seed-sealed").is_none(),
            "disable-auto-unlock should remove the sealed seed copy"
        );
        assert_eq!(
            decode_secret_field(&secret, "seed-encrypted"),
            Some(encrypted),
            "disable-auto-unlock must preserve the password envelope"
        );
    }

    #[tokio::test]
    async fn kbs_resource_update_rolls_back_first_write_when_second_operation_fails() {
        let signal_dir = test_signal_dir("kbs-resource-rollback");
        let old_encrypted =
            owner_seed_envelope_json([0x61; 32], "old-password", "instance-test-01");
        let old_sealed = json!({"sealed": "old"}).to_string();
        let new_encrypted =
            owner_seed_envelope_json([0x62; 32], "new-password", "instance-test-01");

        let mut resources = HashMap::new();
        resources.insert(
            "default/instance-test-01-owner/seed-encrypted".to_string(),
            old_encrypted.clone(),
        );
        resources.insert(
            "default/instance-test-01-owner/seed-sealed".to_string(),
            old_sealed.clone(),
        );

        let mut workload_resource_status_sequences = HashMap::new();
        workload_resource_status_sequences.insert(
            "DELETE default/instance-test-01-owner/seed-sealed".to_string(),
            vec![500],
        );

        let api_server = spawn_test_api_server_with_all_sequences(
            owner_escrow_secret_json(None, None),
            json!({}),
            resources,
            HashMap::new(),
            workload_resource_status_sequences,
        )
        .await;
        let state = build_state_with_mode(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            Some("default/instance-test-01-owner/seed-encrypted".to_string()),
        );

        let err = update_owner_seed_material(
            &state,
            EscrowValueUpdate::Set(new_encrypted.as_bytes()),
            EscrowValueUpdate::Remove,
            false,
        )
        .await
        .expect_err("second write should fail");

        let err_text = err.to_string();
        assert!(
            err_text.contains("owner_seed_update_failed"),
            "rollback path should add failure context: {err_text}"
        );
        assert_eq!(
            api_server.kbs_resource("default/instance-test-01-owner/seed-encrypted"),
            Some(old_encrypted),
            "encrypted resource should be restored after rollback"
        );
        assert_eq!(
            api_server.kbs_resource("default/instance-test-01-owner/seed-sealed"),
            Some(old_sealed),
            "sealed resource should remain untouched when the second operation fails"
        );
    }

    #[tokio::test]
    async fn kbs_resource_first_write_uses_create_precondition() {
        let signal_dir = test_signal_dir("kbs-resource-first-write");
        let encrypted = owner_seed_envelope_json([0x71; 32], "first-password", "instance-test-01");
        let api_server = spawn_test_api_server(
            owner_escrow_secret_json(None, None),
            json!({}),
            HashMap::new(),
        )
        .await;
        let state = build_state_with_mode(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            Some("default/instance-test-01-owner/seed-encrypted".to_string()),
        );

        update_owner_seed_material(
            &state,
            EscrowValueUpdate::Set(encrypted.as_bytes()),
            EscrowValueUpdate::Remove,
            false,
        )
        .await
        .expect("first write should create encrypted resource");

        assert_eq!(
            api_server.kbs_resource("default/instance-test-01-owner/seed-encrypted"),
            Some(encrypted)
        );
        assert_eq!(
            api_server.kbs_resource("default/instance-test-01-owner/seed-sealed"),
            None,
            "missing sealed resource should not be deleted during first write"
        );
    }

    #[tokio::test]
    async fn workload_resource_retries_service_unavailable() {
        let signal_dir = test_signal_dir("workload-resource-retry-503");
        let resource_path = "default/instance-test-01-owner/seed-encrypted";
        let mut workload_resource_status_sequences = HashMap::new();
        workload_resource_status_sequences.insert(format!("PUT {resource_path}"), vec![503]);
        let api_server = spawn_test_api_server_with_all_sequences(
            owner_escrow_secret_json(None, None),
            json!({}),
            HashMap::new(),
            HashMap::new(),
            workload_resource_status_sequences,
        )
        .await;
        let state = build_state_with_mode(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            Some(resource_path.to_string()),
        );

        crate::kbs::put_kbs_workload_resource(
            &state,
            resource_path,
            b"ciphertext",
            crate::kbs::WorkloadResourceWriteMode::Create,
        )
        .await
        .expect("503 should be retried");

        assert_eq!(
            api_server.kbs_resource(resource_path),
            Some("ciphertext".to_string())
        );
    }

    #[tokio::test]
    async fn workload_resource_does_not_retry_denial_or_expose_body() {
        let signal_dir = test_signal_dir("workload-resource-no-retry-401");
        let resource_path = "default/instance-test-01-owner/seed-encrypted";
        let mut workload_resource_status_sequences = HashMap::new();
        workload_resource_status_sequences.insert(format!("PUT {resource_path}"), vec![401]);
        let api_server = spawn_test_api_server_with_all_sequences(
            owner_escrow_secret_json(None, None),
            json!({}),
            HashMap::new(),
            HashMap::new(),
            workload_resource_status_sequences,
        )
        .await;
        let state = build_state_with_mode(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            Some(resource_path.to_string()),
        );

        let error = crate::kbs::put_kbs_workload_resource(
            &state,
            resource_path,
            b"ciphertext",
            crate::kbs::WorkloadResourceWriteMode::Create,
        )
        .await
        .expect_err("401 must fail without retry");

        assert_eq!(
            error.to_string(),
            "storage_error: kbs_workload_put_non_200:401:"
        );
        assert_eq!(api_server.kbs_resource(resource_path), None);
    }

    fn build_state(signal_dir: &Path) -> AppState {
        build_state_with_mode(signal_dir, "level1", "http://127.0.0.1:9".to_string(), None)
    }

    fn build_state_with_mode(
        signal_dir: &Path,
        mode: &str,
        base_url: String,
        owner_seed_encrypted_kbs_path: Option<String>,
    ) -> AppState {
        build_state_with_mode_and_slots(
            signal_dir,
            mode,
            base_url,
            owner_seed_encrypted_kbs_path,
            vec![
                SIGNAL_APP_DATA_SLOT.to_string(),
                SIGNAL_TLS_DATA_SLOT.to_string(),
            ],
        )
    }

    fn build_state_with_mode_and_slots(
        signal_dir: &Path,
        mode: &str,
        base_url: String,
        owner_seed_encrypted_kbs_path: Option<String>,
        owner_seed_handoff_slots: Vec<String>,
    ) -> AppState {
        let mut config = Config::from_env_for_test();
        config.storage_ownership_mode = mode.to_string();
        config.instance_id = "instance-test-01".to_string();
        config.kbs_resource_url = format!("{base_url}/kbs/v0/resource");
        config.aa_token_url = format!("{base_url}/aa/token");
        config.aa_evidence_url = format!("{base_url}/aa/evidence");
        config.owner_seed_handoff_slots = owner_seed_handoff_slots;
        config.owner_seed_encrypted_kbs_path = owner_seed_encrypted_kbs_path.unwrap_or_default();
        config.owner_ciphertext_backend = if config.owner_seed_encrypted_kbs_path.is_empty() {
            "kubernetes-secret".to_string()
        } else {
            "kbs-resource".to_string()
        };
        config.owner_seed_sealed_kbs_path =
            "default/instance-test-01-owner/seed-sealed".to_string();
        config.attestation_pod_namespace = "tenant-test".to_string();
        config.owner_escrow_secret_name = "instance-test-01-owner-escrow".to_string();
        config.k8s_api_url = base_url;

        AppState {
            config: Arc::new(config),
            http_client: reqwest::Client::new(),
            aa_token_cache: Arc::new(RwLock::new(AaTokenCache::new())),
            kbs_resource_cache: Arc::new(RwLock::new(HashMap::<String, KbsCacheEntry>::new())),
            ownership: Arc::new(OwnershipGuard::new_with_signal_dir(
                mode.to_string(),
                signal_dir.to_path_buf(),
            )),
            bootstrap_challenges: Arc::new(Mutex::new(std::collections::VecDeque::new())),
            receipt_signer: Arc::new(crate::receipts::ReceiptSigner::ephemeral()),
            tls_leaf_spki_sha256: [0x42; 32],
            proof: Default::default(),
        }
    }

    fn build_state_with_secret_backend(
        signal_dir: &Path,
        mode: &str,
        base_url: String,
        token_path: &Path,
    ) -> AppState {
        let mut config = Config::from_env_for_test();
        config.storage_ownership_mode = mode.to_string();
        config.instance_id = "instance-test-01".to_string();
        config.owner_ciphertext_backend = "kubernetes-secret".to_string();
        config.owner_seed_encrypted_kbs_path =
            "default/instance-test-01-owner/seed-encrypted".to_string();
        config.owner_seed_sealed_kbs_path =
            "default/instance-test-01-owner/seed-sealed".to_string();
        config.owner_escrow_secret_name = "instance-test-01-owner-escrow".to_string();
        config.owner_escrow_encrypted_key = "seed-encrypted".to_string();
        config.owner_escrow_sealed_key = "seed-sealed".to_string();
        config.attestation_pod_namespace = "tenant-test".to_string();
        config.k8s_api_url = base_url.clone();
        config.k8s_service_account_token_path = token_path.display().to_string();
        config.aa_token_url = format!("{base_url}/aa/token");
        config.aa_evidence_url = format!("{base_url}/aa/evidence");
        config.kbs_resource_url = format!("{base_url}/kbs/v0/resource");

        AppState {
            config: Arc::new(config),
            http_client: reqwest::Client::new(),
            aa_token_cache: Arc::new(RwLock::new(AaTokenCache::new())),
            kbs_resource_cache: Arc::new(RwLock::new(HashMap::<String, KbsCacheEntry>::new())),
            ownership: Arc::new(OwnershipGuard::new_with_signal_dir(
                mode.to_string(),
                signal_dir.to_path_buf(),
            )),
            bootstrap_challenges: Arc::new(Mutex::new(std::collections::VecDeque::new())),
            receipt_signer: Arc::new(crate::receipts::ReceiptSigner::ephemeral()),
            tls_leaf_spki_sha256: [0x42; 32],
            proof: Default::default(),
        }
    }

    async fn read_json(response: Response) -> Value {
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("read response body");
        serde_json::from_slice(&body).expect("response json")
    }

    struct TestSignalDir {
        path: PathBuf,
    }

    impl Drop for TestSignalDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn test_signal_dir(prefix: &str) -> TestSignalDir {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock before epoch")
            .as_nanos();
        let path = std::env::temp_dir().join(format!("ap-{prefix}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&path).expect("create temp signal dir");
        TestSignalDir { path }
    }

    struct TestTempFile {
        path: PathBuf,
    }

    impl Drop for TestTempFile {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.path);
        }
    }

    fn test_temp_file(prefix: &str, contents: &str) -> TestTempFile {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock before epoch")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "attestation-proxy-test-{prefix}-{}-{}",
            std::process::id(),
            nanos
        ));
        fs::write(&path, contents).expect("write temp file");
        TestTempFile { path }
    }

    #[derive(Clone)]
    struct TestApiState {
        aa_token_response: Value,
        aa_evidence_runtime_data: Arc<Mutex<Vec<String>>>,
        owner_secret: Arc<Mutex<Value>>,
        kbs_resources: Arc<Mutex<HashMap<String, String>>>,
        cdh_status_sequences: Arc<Mutex<HashMap<String, Vec<u16>>>>,
        workload_resource_status_sequences: Arc<Mutex<HashMap<String, Vec<u16>>>>,
        kbs_direct_status_sequences: Arc<Mutex<HashMap<String, Vec<u16>>>>,
        /// Per-CDH-call script of (delay_ms, status), consumed in order;
        /// empty means the normal resource/sequence behavior.
        cdh_call_script: Arc<Mutex<Vec<(u64, u16)>>>,
        /// While set, every AA token request waits at the gate.
        aa_token_gate: Arc<Mutex<Option<TestGate>>>,
        /// When set, the next workload-resource PUT waits at the gate before
        /// it is applied.
        workload_put_gate: Arc<Mutex<Option<TestGate>>>,
        /// When set, the next workload-resource DELETE waits at the gate
        /// before it is applied.
        workload_delete_gate: Arc<Mutex<Option<TestGate>>>,
    }

    /// Holds a fake-server request until the test opens the gate.
    #[derive(Clone)]
    struct TestGate {
        entered: Arc<tokio::sync::Semaphore>,
        opened: Arc<tokio::sync::Semaphore>,
    }

    impl TestGate {
        fn new() -> Self {
            Self {
                entered: Arc::new(tokio::sync::Semaphore::new(0)),
                opened: Arc::new(tokio::sync::Semaphore::new(0)),
            }
        }

        /// Server side: report arrival, then wait until the gate is open.
        async fn pass(&self) {
            self.entered.add_permits(1);
            let _ = self.opened.acquire().await;
        }

        /// Test side: wait until one request has arrived at the gate.
        async fn wait_entered(&self) {
            self.entered
                .acquire()
                .await
                .expect("test gate entered")
                .forget();
        }

        fn open(&self) {
            self.opened.close();
        }
    }

    struct TestApiServer {
        addr: SocketAddr,
        task: tokio::task::JoinHandle<()>,
        aa_evidence_runtime_data: Arc<Mutex<Vec<String>>>,
        owner_secret: Arc<Mutex<Value>>,
        kbs_resources: Arc<Mutex<HashMap<String, String>>>,
        cdh_status_sequences: Arc<Mutex<HashMap<String, Vec<u16>>>>,
        kbs_direct_status_sequences: Arc<Mutex<HashMap<String, Vec<u16>>>>,
        cdh_call_script: Arc<Mutex<Vec<(u64, u16)>>>,
        aa_token_gate: Arc<Mutex<Option<TestGate>>>,
        workload_put_gate: Arc<Mutex<Option<TestGate>>>,
        workload_delete_gate: Arc<Mutex<Option<TestGate>>>,
        workload_resource_status_sequences: Arc<Mutex<HashMap<String, Vec<u16>>>>,
    }

    impl TestApiServer {
        fn base_url(&self) -> String {
            format!("http://{}", self.addr)
        }

        fn hold_aa_token_requests(&self) -> TestGate {
            let gate = TestGate::new();
            *self.aa_token_gate.lock().expect("aa token gate lock") = Some(gate.clone());
            gate
        }

        fn hold_next_workload_put(&self) -> TestGate {
            let gate = TestGate::new();
            *self
                .workload_put_gate
                .lock()
                .expect("workload put gate lock") = Some(gate.clone());
            gate
        }

        fn hold_next_workload_delete(&self) -> TestGate {
            let gate = TestGate::new();
            *self
                .workload_delete_gate
                .lock()
                .expect("workload delete gate lock") = Some(gate.clone());
            gate
        }

        fn secret_json(&self) -> Value {
            self.owner_secret
                .lock()
                .expect("owner secret lock poisoned")
                .clone()
        }

        fn kbs_resource(&self, path: &str) -> Option<String> {
            self.kbs_resources
                .lock()
                .expect("kbs resource lock poisoned")
                .get(path)
                .cloned()
        }

        fn remove_kbs_resource(&self, path: &str) {
            self.kbs_resources
                .lock()
                .expect("kbs resource lock poisoned")
                .remove(path);
        }

        /// Queue statuses for a workload-resource operation key
        /// (`PUT {path}` / `DELETE {path}`); consumed one per request.
        fn set_workload_statuses(&self, key: &str, statuses: Vec<u16>) {
            self.workload_resource_status_sequences
                .lock()
                .expect("workload status sequence lock poisoned")
                .insert(key.to_string(), statuses);
        }

        fn aa_evidence_runtime_data(&self) -> Vec<String> {
            self.aa_evidence_runtime_data
                .lock()
                .expect("aa evidence runtime data lock poisoned")
                .clone()
        }
    }

    impl Drop for TestApiServer {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    async fn get_owner_secret(AxumState(state): AxumState<TestApiState>) -> impl IntoResponse {
        Json(
            state
                .owner_secret
                .lock()
                .expect("owner secret lock poisoned")
                .clone(),
        )
    }

    async fn put_owner_secret(
        AxumState(state): AxumState<TestApiState>,
        Json(secret): Json<Value>,
    ) -> impl IntoResponse {
        *state
            .owner_secret
            .lock()
            .expect("owner secret lock poisoned") = secret.clone();
        (StatusCode::OK, Json(secret))
    }

    async fn get_cdh_kbs_resource(
        AxumState(state): AxumState<TestApiState>,
        AxumPath(path): AxumPath<String>,
    ) -> impl IntoResponse {
        let scripted = state
            .cdh_call_script
            .lock()
            .expect("cdh call script lock poisoned")
            .pop();
        if let Some((delay_ms, status)) = scripted {
            tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
            return (
                StatusCode::from_u16(status).expect("valid scripted status"),
                Json(json!({"error": "scripted"})),
            )
                .into_response();
        }

        if let Some(status) = state
            .cdh_status_sequences
            .lock()
            .expect("cdh status sequence lock poisoned")
            .get_mut(&path)
            .and_then(|statuses| {
                if statuses.is_empty() {
                    None
                } else {
                    Some(statuses.remove(0))
                }
            })
        {
            return (
                StatusCode::from_u16(status).expect("valid transient status"),
                Json(json!({"error": "transient"})),
            )
                .into_response();
        }

        let resources = state
            .kbs_resources
            .lock()
            .expect("kbs resource lock poisoned");
        match resources.get(&path) {
            Some(body) => (StatusCode::OK, body.clone()).into_response(),
            None => (StatusCode::NOT_FOUND, Json(json!({"error": "not_found"}))).into_response(),
        }
    }

    async fn get_direct_kbs_resource(
        AxumState(state): AxumState<TestApiState>,
        AxumPath(path): AxumPath<String>,
    ) -> impl IntoResponse {
        if let Some(status) = state
            .kbs_direct_status_sequences
            .lock()
            .expect("kbs direct status sequence lock poisoned")
            .get_mut(&path)
            .and_then(|statuses| {
                if statuses.is_empty() {
                    None
                } else {
                    Some(statuses.remove(0))
                }
            })
        {
            return (
                StatusCode::from_u16(status).expect("valid direct kbs status"),
                Json(json!({"error": "direct_kbs_transient"})),
            )
                .into_response();
        }

        let resources = state
            .kbs_resources
            .lock()
            .expect("kbs resource lock poisoned");
        match resources.get(&path) {
            Some(body) => (StatusCode::OK, body.clone()).into_response(),
            None => (StatusCode::NOT_FOUND, Json(json!({"error": "not_found"}))).into_response(),
        }
    }

    fn assert_header_value(headers: &HeaderMap, name: &str, expected: &str) {
        assert_eq!(
            headers.get(name).and_then(|value| value.to_str().ok()),
            Some(expected),
            "expected {name}: {expected}"
        );
    }

    fn assert_header_absent(headers: &HeaderMap, name: &str) {
        assert!(headers.get(name).is_none(), "did not expect {name} header");
    }

    fn test_hex_lower(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
        out
    }

    fn assert_workload_receipt_envelope(
        body: Bytes,
        operation: &str,
        resource_path: &str,
        expected_value: Option<&[u8]>,
    ) -> Option<Vec<u8>> {
        let envelope: Value = serde_json::from_slice(&body).expect("workload receipt json");
        assert_eq!(
            envelope.get("operation").and_then(Value::as_str),
            Some(operation)
        );
        let expected_purpose = match operation {
            "rekey" => "enclava-rekey-v1",
            "teardown" => "enclava-teardown-v1",
            other => panic!("unexpected operation {other}"),
        };
        assert_eq!(
            envelope.pointer("/payload/purpose").and_then(Value::as_str),
            Some(expected_purpose)
        );
        assert_eq!(
            envelope.pointer("/payload/app_id").and_then(Value::as_str),
            Some("instance-test-01")
        );
        assert_eq!(
            envelope
                .pointer("/payload/resource_path")
                .and_then(Value::as_str),
            Some(resource_path)
        );
        assert!(
            envelope
                .pointer("/receipt/pubkey")
                .and_then(Value::as_str)
                .is_some(),
            "receipt pubkey should be present"
        );
        assert!(
            envelope
                .pointer("/receipt/signature")
                .and_then(Value::as_str)
                .is_some(),
            "receipt signature should be present"
        );
        if operation == "teardown" {
            assert!(
                envelope.get("value").is_none(),
                "teardown envelope should not include value"
            );
        }

        envelope
            .get("value")
            .and_then(Value::as_str)
            .map(|encoded| {
                let decoded = BASE64_STANDARD
                    .decode(encoded)
                    .expect("base64 workload value");
                if let Some(expected) = expected_value {
                    assert_eq!(decoded, expected);
                }
                assert_eq!(
                    envelope
                        .pointer("/payload/new_value_sha256")
                        .and_then(Value::as_str),
                    Some(test_hex_lower(&sha2::Sha256::digest(&decoded)).as_str())
                );
                decoded
            })
    }

    async fn put_workload_kbs_resource(
        AxumState(state): AxumState<TestApiState>,
        AxumPath(path): AxumPath<String>,
        headers: HeaderMap,
        body: Bytes,
    ) -> impl IntoResponse {
        let gate = state
            .workload_put_gate
            .lock()
            .expect("workload put gate lock")
            .take();
        if let Some(gate) = gate {
            gate.pass().await;
        }
        let is_create = headers.get("if-none-match").is_some();
        let body = if is_create {
            assert_header_value(&headers, "if-none-match", "*");
            assert_header_absent(&headers, "if-match");
            assert_workload_receipt_envelope(body, "rekey", &path, None).expect("create value")
        } else {
            assert_header_value(&headers, "if-match", "*");
            assert_header_absent(&headers, "if-none-match");
            assert_workload_receipt_envelope(body, "rekey", &path, None).expect("rekey value")
        };
        let resource_exists = state
            .kbs_resources
            .lock()
            .expect("kbs resource lock poisoned")
            .contains_key(&path);
        // A conditional replace of an absent resource is refused upstream
        // with a precondition failure; answer it instead of the assert so
        // tests can drive the envelope-vanished-mid-write path.
        if !is_create && !resource_exists {
            return (
                StatusCode::PRECONDITION_FAILED,
                Json(json!({"error": "precondition_failed"})),
            )
                .into_response();
        }
        assert_ne!(
            is_create, resource_exists,
            "workload PUT precondition should match resource existence"
        );

        let sequence_key = format!("PUT {path}");
        if let Some(status) = state
            .workload_resource_status_sequences
            .lock()
            .expect("workload status sequence lock poisoned")
            .get_mut(&sequence_key)
            .and_then(|statuses| {
                if statuses.is_empty() {
                    None
                } else {
                    Some(statuses.remove(0))
                }
            })
        {
            return (
                StatusCode::from_u16(status).expect("valid transient status"),
                Json(json!({"error": "transient"})),
            )
                .into_response();
        }

        let body = String::from_utf8(body).expect("utf-8 workload body");
        state
            .kbs_resources
            .lock()
            .expect("kbs resource lock poisoned")
            .insert(path, body.clone());
        (StatusCode::OK, body).into_response()
    }

    async fn delete_workload_kbs_resource(
        AxumState(state): AxumState<TestApiState>,
        AxumPath(path): AxumPath<String>,
        headers: HeaderMap,
        body: Bytes,
    ) -> impl IntoResponse {
        assert_header_value(&headers, "if-match", "*");
        assert_header_absent(&headers, "if-none-match");
        assert_workload_receipt_envelope(body, "teardown", &path, None);
        let gate = state
            .workload_delete_gate
            .lock()
            .expect("workload delete gate lock")
            .take();
        if let Some(gate) = gate {
            gate.pass().await;
        }

        let sequence_key = format!("DELETE {path}");
        if let Some(status) = state
            .workload_resource_status_sequences
            .lock()
            .expect("workload status sequence lock poisoned")
            .get_mut(&sequence_key)
            .and_then(|statuses| {
                if statuses.is_empty() {
                    None
                } else {
                    Some(statuses.remove(0))
                }
            })
        {
            return (
                StatusCode::from_u16(status).expect("valid transient status"),
                Json(json!({"error": "transient"})),
            )
                .into_response();
        }

        state
            .kbs_resources
            .lock()
            .expect("kbs resource lock poisoned")
            .remove(&path);
        StatusCode::OK.into_response()
    }

    async fn test_aa_token_handler(AxumState(state): AxumState<TestApiState>) -> Json<Value> {
        let gate = state
            .aa_token_gate
            .lock()
            .expect("aa token gate lock")
            .clone();
        if let Some(gate) = gate {
            gate.pass().await;
        }
        Json(state.aa_token_response.clone())
    }

    async fn test_aa_evidence_handler(
        AxumState(state): AxumState<TestApiState>,
        AxumQuery(query): AxumQuery<HashMap<String, String>>,
    ) -> Json<Value> {
        if let Some(runtime_data) = query.get("runtime_data") {
            state
                .aa_evidence_runtime_data
                .lock()
                .expect("aa evidence runtime data lock poisoned")
                .push(runtime_data.clone());
        }
        Json(json!({
            "ear.veraison.annotated-evidence": {
                "runtime_data": query.get("runtime_data").cloned().unwrap_or_default()
            }
        }))
    }

    async fn spawn_test_api_server(
        owner_secret: Value,
        aa_claims: Value,
        kbs_resources: HashMap<String, String>,
    ) -> TestApiServer {
        spawn_test_api_server_with_sequences(owner_secret, aa_claims, kbs_resources, HashMap::new())
            .await
    }

    async fn spawn_test_api_server_with_sequences(
        owner_secret: Value,
        aa_claims: Value,
        kbs_resources: HashMap<String, String>,
        cdh_status_sequences: HashMap<String, Vec<u16>>,
    ) -> TestApiServer {
        spawn_test_api_server_with_all_sequences(
            owner_secret,
            aa_claims,
            kbs_resources,
            cdh_status_sequences,
            HashMap::new(),
        )
        .await
    }

    async fn spawn_test_api_server_with_all_sequences(
        owner_secret: Value,
        aa_claims: Value,
        kbs_resources: HashMap<String, String>,
        cdh_status_sequences: HashMap<String, Vec<u16>>,
        workload_resource_status_sequences: HashMap<String, Vec<u16>>,
    ) -> TestApiServer {
        spawn_test_api_server_with_kbs_direct_sequences(
            owner_secret,
            aa_claims,
            kbs_resources,
            cdh_status_sequences,
            workload_resource_status_sequences,
            HashMap::new(),
        )
        .await
    }

    async fn spawn_test_api_server_with_kbs_direct_sequences(
        owner_secret: Value,
        aa_claims: Value,
        kbs_resources: HashMap<String, String>,
        cdh_status_sequences: HashMap<String, Vec<u16>>,
        workload_resource_status_sequences: HashMap<String, Vec<u16>>,
        kbs_direct_status_sequences: HashMap<String, Vec<u16>>,
    ) -> TestApiServer {
        let owner_secret = Arc::new(Mutex::new(owner_secret));
        let kbs_resources = Arc::new(Mutex::new(kbs_resources));
        let aa_evidence_runtime_data = Arc::new(Mutex::new(Vec::new()));
        let cdh_status_sequences = Arc::new(Mutex::new(cdh_status_sequences));
        let kbs_direct_status_sequences = Arc::new(Mutex::new(kbs_direct_status_sequences));
        let cdh_call_script = Arc::new(Mutex::new(Vec::new()));
        let aa_token_gate = Arc::new(Mutex::new(None));
        let workload_put_gate = Arc::new(Mutex::new(None));
        let workload_delete_gate = Arc::new(Mutex::new(None));
        let workload_resource_status_sequences =
            Arc::new(Mutex::new(workload_resource_status_sequences));
        let state = TestApiState {
            aa_token_response: json!({ "token": jwt_for_claims(&aa_claims) }),
            aa_evidence_runtime_data: aa_evidence_runtime_data.clone(),
            owner_secret: owner_secret.clone(),
            kbs_resources: kbs_resources.clone(),
            cdh_status_sequences: cdh_status_sequences.clone(),
            workload_resource_status_sequences: workload_resource_status_sequences.clone(),
            kbs_direct_status_sequences: kbs_direct_status_sequences.clone(),
            cdh_call_script: cdh_call_script.clone(),
            aa_token_gate: aa_token_gate.clone(),
            workload_put_gate: workload_put_gate.clone(),
            workload_delete_gate: workload_delete_gate.clone(),
        };
        let router = Router::new()
            .route(
                "/api/v1/namespaces/tenant-test/secrets/instance-test-01-owner-escrow",
                get(get_owner_secret).put(put_owner_secret),
            )
            .route("/cdh/resource/{*path}", get(get_cdh_kbs_resource))
            .route("/kbs/v0/resource/{*path}", get(get_direct_kbs_resource))
            .route(
                "/kbs/v0/workload-resource/{*path}",
                put(put_workload_kbs_resource).delete(delete_workload_kbs_resource),
            )
            .route("/aa/token", get(test_aa_token_handler))
            .route("/aa/evidence", get(test_aa_evidence_handler))
            .with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test api server");
        let addr = listener.local_addr().expect("local addr");
        let task = tokio::spawn(async move {
            axum::serve(listener, router)
                .await
                .expect("serve test api server");
        });
        TestApiServer {
            addr,
            task,
            aa_evidence_runtime_data,
            owner_secret,
            kbs_resources,
            cdh_status_sequences,
            kbs_direct_status_sequences,
            cdh_call_script,
            aa_token_gate,
            workload_put_gate,
            workload_delete_gate,
            workload_resource_status_sequences,
        }
    }

    async fn spawn_owner_seed_server(
        owner_seed: [u8; 32],
        password: &str,
        instance_id: &str,
    ) -> TestApiServer {
        let mut resources = HashMap::new();
        resources.insert(
            "default/instance-test-01-owner/seed-encrypted".to_string(),
            owner_seed_envelope_json(owner_seed, password, instance_id),
        );
        spawn_test_api_server(owner_escrow_secret_json(None, None), json!({}), resources).await
    }

    fn owner_seed_envelope_json(owner_seed: [u8; 32], password: &str, instance_id: &str) -> String {
        let guard = OwnershipGuard::new("password".to_string());
        let mut password = Zeroizing::new(password.as_bytes().to_vec());
        let wrap_key = guard
            .derive_password_wrap_key(&mut password, instance_id)
            .expect("derive password wrap key for test");
        let cipher = Aes256Gcm::new_from_slice(&wrap_key[..]).expect("cipher");
        let nonce_bytes = [9u8; 12];
        let nonce = Nonce::from(nonce_bytes);
        let ciphertext = cipher
            .encrypt(&nonce, owner_seed.as_slice())
            .expect("encrypt owner seed");
        json!({
            "version": OWNER_SEED_ENVELOPE_VERSION,
            "nonce": BASE64_STANDARD.encode(nonce_bytes),
            "ciphertext": BASE64_STANDARD.encode(ciphertext),
        })
        .to_string()
    }

    fn owner_escrow_secret_json(encrypted: Option<&[u8]>, sealed: Option<&[u8]>) -> Value {
        let mut data = serde_json::Map::new();
        if let Some(encrypted) = encrypted {
            data.insert(
                "seed-encrypted".to_string(),
                Value::String(BASE64_STANDARD.encode(encrypted)),
            );
        }
        if let Some(sealed) = sealed {
            data.insert(
                "seed-sealed".to_string(),
                Value::String(BASE64_STANDARD.encode(sealed)),
            );
        }
        json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {
                "name": "instance-test-01-owner-escrow",
                "namespace": "tenant-test",
                "resourceVersion": "1",
            },
            "data": Value::Object(data),
            "type": "Opaque",
        })
    }

    fn decode_secret_field(secret: &Value, key: &str) -> Option<Vec<u8>> {
        secret
            .get("data")
            .and_then(Value::as_object)
            .and_then(|data| data.get(key))
            .and_then(Value::as_str)
            .map(|value| {
                BASE64_STANDARD
                    .decode(value.as_bytes())
                    .expect("decode secret field")
            })
    }

    fn test_identity_claims(bootstrap_owner_pubkey_hash: &str) -> Value {
        json!({
            "init_data_claims": {
                "identity": {
                    "bootstrap_owner_pubkey_hash": bootstrap_owner_pubkey_hash,
                    "tenant_instance_identity_hash": "test-tenant-instance-hash",
                    "tenant_id": "tenant-test",
                    "instance_id": "instance-test-01"
                }
            }
        })
    }

    fn jwt_for_claims(claims: &Value) -> String {
        let secret = b"attestation-proxy-test-secret";
        let encoding_key = EncodingKey::from_secret(secret);
        let mut header = Header::new(Algorithm::HS256);
        header.typ = Some("JWT".to_string());
        header.jwk = Some(Jwk {
            common: CommonParameters {
                key_algorithm: Some(KeyAlgorithm::HS256),
                ..Default::default()
            },
            algorithm: AlgorithmParameters::OctetKey(OctetKeyParameters {
                key_type: OctetKeyType::Octet,
                value: URL_SAFE_NO_PAD.encode(secret),
            }),
        });
        let mut token_claims = claims.clone();
        if let Some(object) = token_claims.as_object_mut() {
            object
                .entry("exp".to_string())
                .or_insert_with(|| json!(9999999999u64));
        }
        let token = encode(&header, &token_claims, &encoding_key).expect("encode signed test jwt");
        assert!(
            crate::attestation::verify_jwt_claims(&token).is_ok(),
            "test jwt must verify"
        );
        token
    }

    fn bootstrap_owner_pubkey_hash(signing_key: &SigningKey) -> String {
        let digest = sha2::Sha256::digest(signing_key.verifying_key().as_bytes());
        digest.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    async fn claim_owner(state: &AppState, signing_key: &SigningKey, password: &str) -> Value {
        let challenge = bootstrap_challenge(State(state.clone()), axum::body::Bytes::new()).await;
        let challenge_body = read_json(challenge).await;
        assert!(
            challenge_body.get("error").is_none(),
            "bootstrap challenge failed: {challenge_body}"
        );
        let challenge_b64 = challenge_body
            .get("challenge")
            .and_then(Value::as_str)
            .expect("challenge");
        let challenge_bytes = BASE64_URL_SAFE_NO_PAD
            .decode(challenge_b64.as_bytes())
            .expect("decode challenge");
        let signature = signing_key.sign(&challenge_bytes);
        let response = bootstrap_claim(
            State(state.clone()),
            Json(BootstrapClaimRequest {
                challenge: challenge_b64.to_string(),
                bootstrap_pubkey: BASE64_URL_SAFE_NO_PAD
                    .encode(signing_key.verifying_key().as_bytes()),
                signature: BASE64_URL_SAFE_NO_PAD.encode(signature.to_bytes()),
                password: Zeroizing::new(password.to_string()),
            }),
        )
        .await;
        let body = read_json(response).await;
        assert!(
            body.get("error").is_none(),
            "bootstrap claim failed: {body}"
        );
        body
    }

    /// A claim request carrying a freshly issued challenge signed by
    /// `signing_key`.
    async fn signed_claim_request(
        state: &AppState,
        signing_key: &SigningKey,
        password: &str,
    ) -> BootstrapClaimRequest {
        let challenge_body =
            read_json(bootstrap_challenge(State(state.clone()), axum::body::Bytes::new()).await)
                .await;
        let challenge_b64 = challenge_body
            .get("challenge")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("bootstrap challenge failed: {challenge_body}"));
        let signature = signing_key.sign(
            &BASE64_URL_SAFE_NO_PAD
                .decode(challenge_b64.as_bytes())
                .expect("decode challenge"),
        );
        BootstrapClaimRequest {
            challenge: challenge_b64.to_string(),
            bootstrap_pubkey: BASE64_URL_SAFE_NO_PAD.encode(signing_key.verifying_key().as_bytes()),
            signature: BASE64_URL_SAFE_NO_PAD.encode(signature.to_bytes()),
            password: Zeroizing::new(password.to_string()),
        }
    }

    /// A claim-purpose bootstrap proof (challenge, pubkey, signature) for
    /// `signing_key`, for recover requests on a guest with no envelope.
    async fn recovery_bootstrap_proof(
        state: &AppState,
        signing_key: &SigningKey,
    ) -> (String, String, String) {
        let challenge_body =
            read_json(bootstrap_challenge(State(state.clone()), axum::body::Bytes::new()).await)
                .await;
        let challenge_b64 = challenge_body
            .get("challenge")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("bootstrap challenge failed: {challenge_body}"));
        let signature = signing_key.sign(
            &BASE64_URL_SAFE_NO_PAD
                .decode(challenge_b64.as_bytes())
                .expect("decode challenge"),
        );
        (
            challenge_b64.to_string(),
            BASE64_URL_SAFE_NO_PAD.encode(signing_key.verifying_key().as_bytes()),
            BASE64_URL_SAFE_NO_PAD.encode(signature.to_bytes()),
        )
    }

    fn recover_request(
        mnemonic: String,
        new_password: &str,
        proof: Option<(String, String, String)>,
    ) -> RecoverRequest {
        let (challenge, bootstrap_pubkey, signature) = proof.map_or(
            (None, None, None),
            |(challenge, bootstrap_pubkey, signature)| {
                (Some(challenge), Some(bootstrap_pubkey), Some(signature))
            },
        );
        RecoverRequest {
            mnemonic: Zeroizing::new(mnemonic),
            new_password: Zeroizing::new(new_password.to_string()),
            challenge,
            bootstrap_pubkey,
            signature,
        }
    }

    /// Mint a re-export-purpose challenge: the challenge endpoint must serve
    /// claimed apps for this purpose (the claim purpose keeps refusing them).
    async fn export_challenge(state: &AppState) -> String {
        let challenge_body = export_challenge_request_body(state).await;
        assert!(
            challenge_body.get("error").is_none(),
            "export challenge failed: {challenge_body}"
        );
        assert_eq!(
            challenge_body.get("purpose").and_then(Value::as_str),
            Some("export-mnemonic")
        );
        challenge_body
            .get("challenge")
            .and_then(Value::as_str)
            .expect("challenge")
            .to_string()
    }

    /// Raw re-export-purpose challenge answer, for asserting refusals too.
    async fn export_challenge_request_body(state: &AppState) -> Value {
        let challenge = bootstrap_challenge(
            State(state.clone()),
            axum::body::Bytes::from(r#"{"purpose":"export-mnemonic"}"#),
        )
        .await;
        read_json(challenge).await
    }

    /// Full re-export round trip over the claim-time proof shape: a fresh
    /// challenge signed by the pinned bootstrap key, plus the unlock password.
    async fn export_mnemonic_with_password(
        state: &AppState,
        signing_key: &SigningKey,
        password: &str,
    ) -> Response {
        let challenge_b64 = export_challenge(state).await;
        let challenge_bytes = BASE64_URL_SAFE_NO_PAD
            .decode(challenge_b64.as_bytes())
            .expect("decode challenge");
        let signature = signing_key.sign(&challenge_bytes);
        bootstrap_mnemonic_export(
            State(state.clone()),
            Json(BootstrapMnemonicExportRequest {
                challenge: challenge_b64,
                bootstrap_pubkey: BASE64_URL_SAFE_NO_PAD
                    .encode(signing_key.verifying_key().as_bytes()),
                signature: BASE64_URL_SAFE_NO_PAD.encode(signature.to_bytes()),
                password: Zeroizing::new(password.to_string()),
            }),
        )
        .await
    }

    fn decrypt_owner_seed_with_password(
        state: &AppState,
        encrypted: &[u8],
        password: &str,
    ) -> Zeroizing<[u8; 32]> {
        decrypt_owner_seed_result(state, encrypted, password).expect("decrypt owner seed")
    }

    fn decrypt_owner_seed_result(
        state: &AppState,
        encrypted: &[u8],
        password: &str,
    ) -> Result<Zeroizing<[u8; 32]>, OwnershipError> {
        let mut password = Zeroizing::new(password.as_bytes().to_vec());
        let wrap_key = state
            .ownership
            .derive_password_wrap_key(&mut password, &state.config.instance_id)
            .expect("derive password wrap key");
        state.ownership.decrypt_owner_seed(encrypted, &wrap_key)
    }

    // -----------------------------------------------------------------------
    // CAP config handler conformance tests
    // -----------------------------------------------------------------------

    fn test_config_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "attestation-proxy-config-{name}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn test_api_claims(instance_id: &str, scope: &str) -> crate::jwt::ApiTokenClaims {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        crate::jwt::ApiTokenClaims {
            org_id: "test-org".to_string(),
            app_id: "a1b2c3d4-e5f6-7890-abcd-ef1234567890".to_string(),
            instance_id: instance_id.to_string(),
            scopes: vec![scope.to_string()],
            iat: now,
            exp: now + 300,
            deployment_generation: None,
        }
    }

    fn build_config_test_state(config_dir: &Path) -> AppState {
        build_config_test_state_with_init_ready(config_dir, true)
    }

    fn build_config_test_state_with_init_ready(config_dir: &Path, init_ready: bool) -> AppState {
        let signal_dir = test_signal_dir("config-test");
        let init_ready_file = signal_dir.path.join("init-ready");
        if init_ready {
            fs::write(&init_ready_file, "ready\n").expect("write init-ready file");
        }
        let mut config = Config::from_env_for_test();
        config.storage_ownership_mode = "password".to_string();
        config.instance_id = "instance-test-01".to_string();
        config.cap_config_dir = config_dir.display().to_string();
        config.enclava_init_ready_file = init_ready_file.display().to_string();
        // Empty api_url means metadata sync is a no-op
        config.cap_api_url = "".to_string();

        let state = AppState {
            config: Arc::new(config),
            http_client: reqwest::Client::new(),
            aa_token_cache: Arc::new(RwLock::new(AaTokenCache::new())),
            kbs_resource_cache: Arc::new(RwLock::new(HashMap::<String, KbsCacheEntry>::new())),
            ownership: Arc::new(OwnershipGuard::new_with_signal_dir(
                "password".to_string(),
                signal_dir.path.clone(),
            )),
            bootstrap_challenges: Arc::new(Mutex::new(std::collections::VecDeque::new())),
            receipt_signer: Arc::new(crate::receipts::ReceiptSigner::ephemeral()),
            tls_leaf_spki_sha256: [0x42; 32],
            proof: Default::default(),
        };
        // Unlock so ownership gate does not interfere
        state.ownership.set_unlocked();
        // Leak signal_dir to prevent cleanup during test
        std::mem::forget(signal_dir);
        state
    }

    #[tokio::test]
    async fn config_put_writes_to_filesystem() {
        let dir = test_config_dir("put-writes");
        let state = build_config_test_state(&dir);
        let claims = test_api_claims("instance-test-01", "config:write");

        let response = config_put(
            State(state),
            crate::jwt::ConfigAuth(claims),
            Path("DATABASE_URL".to_string()),
            Bytes::from_static(b"postgres://localhost/mydb"),
        )
        .await;

        let body = read_json(response).await;
        assert_eq!(body["status"], "ok");
        assert_eq!(body["key"], "DATABASE_URL");

        // Verify file was written
        let content = fs::read(dir.join("DATABASE_URL")).expect("config file should exist");
        assert_eq!(content, b"postgres://localhost/mydb");

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn config_put_and_delete_reject_a_superseded_deployment_generation() {
        let dir = test_config_dir("put-generation-fence");
        let state = build_config_test_state(&dir);
        let mut current = test_api_claims("instance-test-01", "config:write");
        current.deployment_generation = Some(12);

        let response = config_put(
            State(state.clone()),
            crate::jwt::ConfigAuth(current.clone()),
            Path("SSH_AUTHORIZED_KEYS".to_string()),
            Bytes::from_static(b"ssh-ed25519 AAAA newer"),
        )
        .await;
        let body = read_json(response).await;
        assert_eq!(body["status"], "ok");

        let mut stale = test_api_claims("instance-test-01", "config:write");
        stale.deployment_generation = Some(11);
        let rejected = config_put(
            State(state.clone()),
            crate::jwt::ConfigAuth(stale.clone()),
            Path("SSH_AUTHORIZED_KEYS".to_string()),
            Bytes::from_static(b"ssh-ed25519 AAAA stale"),
        )
        .await;
        let rejected_body = read_json(rejected).await;
        assert_eq!(rejected_body["error"], "config_generation_superseded");
        let content = fs::read(dir.join("SSH_AUTHORIZED_KEYS")).expect("newer write remains");
        assert_eq!(content, b"ssh-ed25519 AAAA newer");

        let deleted = config_delete(
            State(state),
            crate::jwt::ConfigAuth(stale),
            Path("SSH_AUTHORIZED_KEYS".to_string()),
        )
        .await;
        let deleted_body = read_json(deleted).await;
        assert_eq!(deleted_body["error"], "config_generation_superseded");
        assert!(dir.join("SSH_AUTHORIZED_KEYS").exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn config_put_waits_for_enclava_init_ready() {
        let dir = test_config_dir("put-init-not-ready");
        let state = build_config_test_state_with_init_ready(&dir, false);
        let claims = test_api_claims("instance-test-01", "config:write");

        let response = config_put(
            State(state),
            crate::jwt::ConfigAuth(claims),
            Path("DATABASE_URL".to_string()),
            Bytes::from_static(b"postgres://localhost/mydb"),
        )
        .await;

        assert_eq!(response.status(), StatusCode::LOCKED);
        let body = read_json(response).await;
        assert_eq!(body["error"], "init_not_ready");
        assert!(
            !dir.join("DATABASE_URL").exists(),
            "config must not be written before decrypted storage is mounted"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn config_list_returns_sorted_keys() {
        let dir = test_config_dir("list-sorted");
        // Pre-populate with keys in non-alphabetical order
        crate::config_store::write_config(&dir, "Z_KEY", b"z").unwrap();
        crate::config_store::write_config(&dir, "A_KEY", b"a").unwrap();

        let state = build_config_test_state(&dir);
        let claims = test_api_claims("instance-test-01", "config:write");

        let response = config_list(State(state), crate::jwt::ConfigAuth(claims)).await;

        let body = read_json(response).await;
        let keys: Vec<String> = body["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        assert_eq!(keys, vec!["A_KEY", "Z_KEY"]);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn config_delete_removes_key() {
        let dir = test_config_dir("delete-removes");
        // Pre-populate
        crate::config_store::write_config(&dir, "TEMP_KEY", b"temp").unwrap();

        let state = build_config_test_state(&dir);
        let claims = test_api_claims("instance-test-01", "config:write");

        let response = config_delete(
            State(state),
            crate::jwt::ConfigAuth(claims),
            Path("TEMP_KEY".to_string()),
        )
        .await;

        let body = read_json(response).await;
        assert_eq!(body["status"], "ok");
        assert_eq!(body["key"], "TEMP_KEY");
        assert_eq!(body["existed"], true);

        // Verify file is gone
        assert!(!dir.join("TEMP_KEY").exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn config_delete_waits_for_enclava_init_ready() {
        let dir = test_config_dir("delete-init-not-ready");
        crate::config_store::write_config(&dir, "TEMP_KEY", b"temp").unwrap();
        let state = build_config_test_state_with_init_ready(&dir, false);
        let claims = test_api_claims("instance-test-01", "config:write");

        let response = config_delete(
            State(state),
            crate::jwt::ConfigAuth(claims),
            Path("TEMP_KEY".to_string()),
        )
        .await;

        assert_eq!(response.status(), StatusCode::LOCKED);
        let body = read_json(response).await;
        assert_eq!(body["error"], "init_not_ready");
        assert!(
            dir.join("TEMP_KEY").exists(),
            "config must not be deleted before decrypted storage is mounted"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn config_put_rejects_invalid_key_name() {
        let dir = test_config_dir("put-invalid");
        let state = build_config_test_state(&dir);
        let claims = test_api_claims("instance-test-01", "config:write");

        let response = config_put(
            State(state),
            crate::jwt::ConfigAuth(claims),
            Path("invalid-key-name".to_string()),
            Bytes::from_static(b"some-value"),
        )
        .await;

        let body = read_json(response).await;
        assert_eq!(body["error"], "invalid_key_name");

        // Verify no file was created
        assert!(!dir.join("invalid-key-name").exists());

        let _ = fs::remove_dir_all(&dir);
    }

    fn mark_password_slots_unlocked(signal_dir: &Path) {
        for slot in [SIGNAL_APP_DATA_SLOT, SIGNAL_TLS_DATA_SLOT] {
            let slot_dir = signal_dir.join(slot);
            fs::create_dir_all(&slot_dir).expect("create slot dir");
            fs::write(slot_dir.join(SIGNAL_UNLOCKED_FILE), "unlocked_at=now")
                .expect("write unlocked sentinel");
        }
    }

    fn clear_password_slot_artifacts(signal_dir: &Path) {
        for slot in [SIGNAL_APP_DATA_SLOT, SIGNAL_TLS_DATA_SLOT] {
            for name in [SIGNAL_KEY_FILE, SIGNAL_UNLOCKED_FILE, SIGNAL_ERROR_FILE] {
                let _ = fs::remove_file(signal_dir.join(slot).join(name));
            }
        }
    }

    #[tokio::test]
    async fn test_status_includes_config_ready() {
        let dir = test_config_dir("status-config-ready");
        let signal_dir = test_signal_dir("status-config-ready");
        let mut config = Config::from_env_for_test();
        config.storage_ownership_mode = "password".to_string();
        config.instance_id = "instance-test-01".to_string();
        config.cap_config_dir = dir.display().to_string();
        config.owner_seed_encrypted_kbs_path =
            "default/instance-test-01-owner/seed-encrypted".to_string();
        config.owner_seed_sealed_kbs_path =
            "default/instance-test-01-owner/seed-sealed".to_string();

        let state = AppState {
            config: Arc::new(config),
            http_client: reqwest::Client::new(),
            aa_token_cache: Arc::new(RwLock::new(AaTokenCache::new())),
            kbs_resource_cache: Arc::new(RwLock::new(HashMap::<String, KbsCacheEntry>::new())),
            ownership: Arc::new(OwnershipGuard::new_with_signal_dir(
                "password".to_string(),
                signal_dir.path.clone(),
            )),
            bootstrap_challenges: Arc::new(Mutex::new(std::collections::VecDeque::new())),
            receipt_signer: Arc::new(crate::receipts::ReceiptSigner::ephemeral()),
            tls_leaf_spki_sha256: [0x42; 32],
            proof: Default::default(),
        };

        // Status should include config_ready = false (no sentinel yet)
        let response = status(State(state.clone())).await;
        let body = read_json(response).await;
        assert_eq!(
            body["config_ready"],
            json!(false),
            "config_ready should be false before sentinel"
        );

        // Write sentinel and check again
        crate::config_store::write_ready_sentinel(std::path::Path::new(
            &state.config.cap_config_dir,
        ))
        .unwrap();
        let response = status(State(state)).await;
        let body = read_json(response).await;
        assert_eq!(
            body["config_ready"],
            json!(true),
            "config_ready should be true after sentinel"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn config_put_writes_ready_sentinel() {
        let dir = test_config_dir("put-sentinel");
        let state = build_config_test_state(&dir);
        let claims = test_api_claims("instance-test-01", "config:write");

        // No sentinel before first config write
        assert!(!dir.join(".ready").exists(), ".ready should not exist yet");

        let response = config_put(
            State(state),
            crate::jwt::ConfigAuth(claims),
            Path("MY_SECRET".to_string()),
            Bytes::from_static(b"secret-value"),
        )
        .await;

        let body = read_json(response).await;
        assert_eq!(body["status"], "ok");

        // Sentinel should now exist
        assert!(
            dir.join(".ready").exists(),
            ".ready should exist after config_put"
        );
        let content = fs::read_to_string(dir.join(".ready")).unwrap();
        assert!(
            content.starts_with("ready_at="),
            "sentinel should start with ready_at="
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn startup_owner_seed_error_budget_outlives_transient_kbs_failures() {
        let signal_dir = test_signal_dir("startup-error-budget");
        // Three consecutive CDH failures exceed the unclaimed recheck budget
        // (3 in test cfg) but fit the error budget (4): a KBS-unreachable
        // window must be retried through, not latched as a terminal error.
        let mut cdh_sequences = HashMap::new();
        cdh_sequences.insert(
            "default/instance-test-01-owner/seed-encrypted".to_string(),
            vec![502, 502, 502],
        );
        let kbs_server = spawn_test_api_server_with_sequences(
            owner_escrow_secret_json(None, None),
            json!({}),
            HashMap::new(),
            cdh_sequences,
        )
        .await;
        let state = build_state_with_mode(
            &signal_dir.path,
            "password",
            kbs_server.base_url(),
            Some("default/instance-test-01-owner/seed-encrypted".to_string()),
        );

        initialize_ownership_state(&state).await;

        let body = state.ownership.state_json();
        assert_eq!(body["state"], "unclaimed");
        assert!(body["error"].is_null());
        kbs_server.task.abort();
    }

    #[tokio::test]
    async fn unlock_reprobes_latched_owner_seed_error_instead_of_rejecting() {
        let signal_dir = test_signal_dir("unlock-reprobe-latched-error");
        let owner_seed = [0x2a; 32];
        let kbs_server =
            spawn_owner_seed_server(owner_seed, "correct-password", "instance-test-01").await;
        let socket_path = signal_dir.path.join("unlock.sock");
        let ready_path = signal_dir.path.join("init-ready");
        let error_path = signal_dir.path.join("init-error");
        let ready_for_task = ready_path.clone();
        let listener = tokio::net::UnixListener::bind(&socket_path).expect("bind init socket");
        let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let socket_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept init socket");
            let mut reader = TokioBufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.expect("read request");
            reader.get_mut().write_all(b"OK\n").await.expect("reply OK");
            accepted_tx.send(()).expect("notify accepted");
            ready_rx.await.expect("wait for ready release");
            tokio::fs::write(&ready_for_task, b"ready\n")
                .await
                .expect("write ready file");
            line
        });

        let mut state = build_state_with_mode(
            &signal_dir.path,
            "password",
            kbs_server.base_url(),
            Some("default/instance-test-01-owner/seed-encrypted".to_string()),
        );
        {
            let config = Arc::get_mut(&mut state.config).expect("unique config arc");
            config.enclava_init_unlock_socket = socket_path.display().to_string();
            config.enclava_init_ready_file = ready_path.display().to_string();
            config.enclava_init_error_file = error_path.display().to_string();
        }
        // Simulate the latched wedge: boot intersected a trustee roll.
        state
            .ownership
            .set_ownership_error(&OwnershipError::OwnerSeedUnavailable(
                "owner_seed_probe_unexpected_status:400".to_string(),
            ));

        let response = unlock(
            State(state.clone()),
            Json(UnlockRequest {
                password: Zeroizing::new("correct-password".to_string()),
            }),
        )
        .await;

        assert_eq!(response.status().as_u16(), 202);
        accepted_rx.await.expect("init accepted owner seed");
        let body = wait_for_ownership_state(&state, "unlocked").await;
        assert_eq!(body["state"], "unlocked");
        ready_tx.send(()).expect("release ready writer");
        let _ = socket_task.await.expect("socket task");
        kbs_server.task.abort();
    }

    #[tokio::test]
    async fn unlock_keeps_rejection_when_reprobe_still_fails() {
        let signal_dir = test_signal_dir("unlock-reprobe-still-failing");
        // Port 9 (discard) refuses connections immediately: the re-probe
        // cannot reach the KBS.
        let state = build_state_with_mode(
            &signal_dir.path,
            "password",
            "http://127.0.0.1:9".to_string(),
            Some("default/instance-test-01-owner/seed-encrypted".to_string()),
        );
        state
            .ownership
            .set_ownership_error(&OwnershipError::OwnerSeedUnavailable(
                "owner_seed_probe_unexpected_status:400".to_string(),
            ));

        let response = unlock(
            State(state.clone()),
            Json(UnlockRequest {
                password: Zeroizing::new("whatever".to_string()),
            }),
        )
        .await;

        assert_eq!(response.status().as_u16(), 409);
        let body = read_json(response).await;
        assert_eq!(body["error"], "not_locked");
        assert_eq!(body["state"], "error");
        assert_eq!(state.ownership.state_json()["state"], "error");
    }

    #[tokio::test]
    async fn unlock_recovery_probe_shares_the_attempt_budget() {
        let signal_dir = test_signal_dir("unlock-reprobe-rate-limit");
        let state = build_state_with_mode(
            &signal_dir.path,
            "password",
            "http://127.0.0.1:9".to_string(),
            Some("default/instance-test-01-owner/seed-encrypted".to_string()),
        );
        state
            .ownership
            .set_ownership_error(&OwnershipError::OwnerSeedUnavailable(
                "owner_seed_probe_unexpected_status:400".to_string(),
            ));

        // The re-probe records an attempt for every failing call: after the
        // unlock budget is spent the endpoint rate-limits instead of
        // performing further KBS round trips.
        for _ in 0..crate::ownership::UNLOCK_MAX_ATTEMPTS {
            let response = unlock(
                State(state.clone()),
                Json(UnlockRequest {
                    password: Zeroizing::new("whatever".to_string()),
                }),
            )
            .await;
            assert_eq!(response.status().as_u16(), 409);
        }
        let response = unlock(
            State(state.clone()),
            Json(UnlockRequest {
                password: Zeroizing::new("whatever".to_string()),
            }),
        )
        .await;
        assert_eq!(response.status().as_u16(), 429);
        assert_eq!(read_json(response).await["error"], "rate_limited");
    }

    #[tokio::test]
    async fn startup_probe_transport_failure_latches_reprobeable_error() {
        let signal_dir = test_signal_dir("startup-probe-transport");
        let mut cdh_sequences = HashMap::new();
        cdh_sequences.insert(
            "default/instance-test-01-owner/seed-encrypted".to_string(),
            vec![500],
        );
        let kbs_server = spawn_test_api_server_with_sequences(
            owner_escrow_secret_json(None, None),
            json!({}),
            HashMap::new(),
            cdh_sequences,
        )
        .await;
        let mut state = build_state_with_mode(
            &signal_dir.path,
            "password",
            kbs_server.base_url(),
            Some("default/instance-test-01-owner/seed-encrypted".to_string()),
        );
        {
            // The AA token endpoint is unreachable: the direct probe fails
            // with a transport error rather than an HTTP status.
            let config = Arc::get_mut(&mut state.config).expect("unique config arc");
            config.aa_token_url = "http://127.0.0.1:9/aa/token".to_string();
        }

        initialize_ownership_state(&state).await;

        let body = state.ownership.state_json();
        assert_eq!(body["state"], "error");
        let error = body["error"].as_str().expect("latched error");
        assert!(
            error.starts_with("owner_seed_unavailable"),
            "probe transport failures must latch as re-probeable, got: {error}"
        );
        assert!(state.ownership.error_is_reprobeable());
        kbs_server.task.abort();
    }

    #[tokio::test]
    async fn startup_budgets_track_unclaimed_and_error_retries_independently() {
        let signal_dir = test_signal_dir("startup-split-budgets");
        // Two unclaimed polls, three transient failures, then recovery:
        // with a shared counter the first failure would exhaust the recheck
        // budget and latch; independent counters retry through the outage.
        let mut cdh_sequences = HashMap::new();
        cdh_sequences.insert(
            "default/instance-test-01-owner/seed-encrypted".to_string(),
            vec![404, 404, 502, 502, 502],
        );
        let kbs_server = spawn_test_api_server_with_sequences(
            owner_escrow_secret_json(None, None),
            json!({}),
            HashMap::new(),
            cdh_sequences,
        )
        .await;
        let state = build_state_with_mode(
            &signal_dir.path,
            "password",
            kbs_server.base_url(),
            Some("default/instance-test-01-owner/seed-encrypted".to_string()),
        );

        initialize_ownership_state(&state).await;

        let body = state.ownership.state_json();
        assert_eq!(body["state"], "unclaimed");
        assert!(body["error"].is_null());
        kbs_server.task.abort();
    }

    #[tokio::test]
    async fn unlock_recovery_reprobe_in_auto_mode_unlocks_manually() {
        // Legacy auto mode with a latched environmental error: the re-probe
        // takes a normal unlock reservation resolved by the PASSWORD path —
        // automatic unsealing never engages, and the legacy sealed copy is
        // left untouched for explicit cleanup.
        let signal_dir = test_signal_dir("auto-unlock-reprobe");
        mark_password_slots_unlocked(&signal_dir.path);

        let signing_key = SigningKey::from_bytes(&[11u8; 32]);
        let bootstrap_hash = bootstrap_owner_pubkey_hash(&signing_key);
        let api_server = spawn_test_api_server(
            owner_escrow_secret_json(None, None),
            test_identity_claims(&bootstrap_hash),
            HashMap::new(),
        )
        .await;
        let token_file = test_temp_file("auto-unlock-reprobe-token", "test-token");
        let state = build_state_with_secret_backend(
            &signal_dir.path,
            "auto-unlock",
            api_server.base_url(),
            &token_file.path,
        );
        initialize_ownership_state(&state).await;

        let _ = claim_owner(&state, &signing_key, "claim-password").await;
        clear_password_slot_artifacts(&signal_dir.path);
        mark_password_slots_unlocked(&signal_dir.path);

        // Simulate a legacy auto boot: the stale sealed copy is still in the
        // escrow and the restart latched the environmental error.
        let restart_signal_dir = test_signal_dir("auto-unlock-reprobe-restart");
        mark_password_slots_unlocked(&restart_signal_dir.path);
        let restart_state = build_state_with_secret_backend(
            &restart_signal_dir.path,
            "auto-unlock",
            api_server.base_url(),
            &token_file.path,
        );
        update_owner_seed_material(
            &restart_state,
            EscrowValueUpdate::Keep,
            EscrowValueUpdate::Set(b"legacy-auto-sealed-bytes"),
            false,
        )
        .await
        .expect("seed legacy sealed copy");
        restart_state
            .ownership
            .set_ownership_error(&OwnershipError::OwnerSeedUnavailable(
                "owner_seed_probe_unexpected_status:400".to_string(),
            ));

        let response = unlock(
            State(restart_state.clone()),
            Json(UnlockRequest {
                password: Zeroizing::new("claim-password".to_string()),
            }),
        )
        .await;

        assert_eq!(response.status().as_u16(), 202);
        assert_eq!(read_json(response).await["state"], "unlocking");
        let body = wait_for_ownership_state(&restart_state, "unlocked").await;
        assert_eq!(body["state"], "unlocked");
        let secret = api_server.secret_json();
        assert_eq!(
            decode_secret_field(&secret, "seed-sealed"),
            Some(b"legacy-auto-sealed-bytes".to_vec()),
            "reprobe unlock must not rewrite or remove the legacy sealed copy"
        );
        api_server.task.abort();
    }

    #[tokio::test]
    async fn unlock_recovery_reservation_is_atomic_under_concurrent_requests() {
        let signal_dir = test_signal_dir("unlock-reprobe-concurrent");
        let owner_seed = [0x2b; 32];
        let kbs_server =
            spawn_owner_seed_server(owner_seed, "correct-password", "instance-test-01").await;
        let socket_path = signal_dir.path.join("unlock.sock");
        let ready_path = signal_dir.path.join("init-ready");
        let error_path = signal_dir.path.join("init-error");
        let ready_for_task = ready_path.clone();
        let listener = tokio::net::UnixListener::bind(&socket_path).expect("bind init socket");
        let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let socket_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept init socket");
            let mut reader = TokioBufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.expect("read request");
            reader.get_mut().write_all(b"OK\n").await.expect("reply OK");
            accepted_tx.send(()).expect("notify accepted");
            ready_rx.await.expect("wait for ready release");
            tokio::fs::write(&ready_for_task, b"ready\n")
                .await
                .expect("write ready file");
            line
        });

        let mut state = build_state_with_mode(
            &signal_dir.path,
            "password",
            kbs_server.base_url(),
            Some("default/instance-test-01-owner/seed-encrypted".to_string()),
        );
        {
            let config = Arc::get_mut(&mut state.config).expect("unique config arc");
            config.enclava_init_unlock_socket = socket_path.display().to_string();
            config.enclava_init_ready_file = ready_path.display().to_string();
            config.enclava_init_error_file = error_path.display().to_string();
        }
        state
            .ownership
            .set_ownership_error(&OwnershipError::OwnerSeedUnavailable(
                "owner_seed_probe_unexpected_status:400".to_string(),
            ));

        // Two requests race on the latched error: the reservation is taken
        // under the ownership lock, so exactly one owns the recovery (and
        // spawns the single unlock task); the loser is rejected without a
        // second task.
        let state_b = state.clone();
        let (first, second) = tokio::join!(
            unlock(
                State(state.clone()),
                Json(UnlockRequest {
                    password: Zeroizing::new("correct-password".to_string()),
                })
            ),
            unlock(
                State(state_b),
                Json(UnlockRequest {
                    password: Zeroizing::new("correct-password".to_string()),
                })
            )
        );

        let mut statuses = [first.status().as_u16(), second.status().as_u16()];
        statuses.sort();
        let mut statuses = [first.status().as_u16(), second.status().as_u16()];
        statuses.sort();
        assert_eq!(statuses, [202, 409]);
        accepted_rx.await.expect("init accepted owner seed");
        let body = wait_for_ownership_state(&state, "unlocked").await;
        assert_eq!(body["state"], "unlocked");
        ready_tx.send(()).expect("release ready writer");
        let _ = socket_task.await.expect("socket task");
        kbs_server.task.abort();
    }

    #[tokio::test]
    async fn unlock_recovery_restores_unclaimed_when_seed_is_gone() {
        let signal_dir = test_signal_dir("unlock-reprobe-seed-gone");
        // KBS is reachable but holds no seed resources (torn down while the
        // error was latched): the recovery must restore the claimable
        // state, not strand the instance in a bare Unlocking reservation.
        let kbs_server = spawn_test_api_server(
            owner_escrow_secret_json(None, None),
            json!({}),
            HashMap::new(),
        )
        .await;
        let state = build_state_with_mode(
            &signal_dir.path,
            "password",
            kbs_server.base_url(),
            Some("default/instance-test-01-owner/seed-encrypted".to_string()),
        );
        state
            .ownership
            .set_ownership_error(&OwnershipError::OwnerSeedUnavailable(
                "owner_seed_probe_unexpected_status:400".to_string(),
            ));

        let response = unlock(
            State(state.clone()),
            Json(UnlockRequest {
                password: Zeroizing::new("whatever".to_string()),
            }),
        )
        .await;

        assert_eq!(response.status().as_u16(), 409);
        assert_eq!(read_json(response).await["error"], "unclaimed");
        assert_eq!(state.ownership.state_json()["state"], "unclaimed");
        assert!(!state.ownership.error_is_reprobeable());
        kbs_server.task.abort();
    }

    #[tokio::test]
    async fn unlock_recovery_cancelled_mid_refresh_restores_reprobeable_latch() {
        let signal_dir = test_signal_dir("unlock-reprobe-cancelled");
        // A TCP listener that accepts connections (kernel backlog) but
        // never answers: every KBS/CDH read in the recovery refresh hangs,
        // so the only way the handler future finishes is cancellation.
        let dead_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind dead kbs mock");
        let dead_addr = dead_listener.local_addr().expect("dead kbs mock addr");
        let state = build_state_with_mode(
            &signal_dir.path,
            "password",
            format!("http://{dead_addr}"),
            Some("default/instance-test-01-owner/seed-encrypted".to_string()),
        );
        state
            .ownership
            .set_ownership_error(&OwnershipError::OwnerSeedUnavailable(
                "owner_seed_probe_unexpected_status:400".to_string(),
            ));

        // Cancel the request while the first refresh is hung. Without the
        // cancellation guard this strands the Unlocking reservation.
        let cancelled = tokio::time::timeout(
            std::time::Duration::from_millis(250),
            unlock(
                State(state.clone()),
                Json(UnlockRequest {
                    password: Zeroizing::new("whatever".to_string()),
                }),
            ),
        )
        .await;
        assert!(cancelled.is_err(), "handler should still be awaiting KBS");

        // The latch is restored and still re-probeable: a later unlock can
        // re-enter recovery instead of wedging on a bare Unlocking state.
        assert_eq!(state.ownership.state_json()["state"], "error");
        assert!(state.ownership.error_is_reprobeable());
        assert!(state.ownership.begin_recovery_from_error().is_ok());
    }

    #[tokio::test]
    async fn normal_unlock_outage_latches_reprobeable_error() {
        // A normal (non-recovery) unlock that hits a KBS outage must latch
        // a re-probeable error, not a terminal one: the spawned task's
        // material load uses the typed setter.
        let signal_dir = test_signal_dir("unlock-outage-reprobeable");
        let state = build_state_with_mode(
            &signal_dir.path,
            "password",
            "http://127.0.0.1:9".to_string(),
            Some("default/instance-test-01-owner/seed-encrypted".to_string()),
        );
        state.ownership.set_locked();
        let response = unlock(
            State(state.clone()),
            Json(UnlockRequest {
                password: Zeroizing::new("some-password".to_string()),
            }),
        )
        .await;
        assert_eq!(response.status().as_u16(), 202);
        let mut latched = false;
        for _ in 0..100 {
            if state.ownership.state_json()["state"] == "error" {
                latched = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(latched, "unlock task should latch the outage error");
        assert!(
            state.ownership.error_is_reprobeable(),
            "an outage during a normal unlock must stay re-probeable"
        );
    }

    #[tokio::test]
    async fn recovery_claim_resolves_disable_before_claim_to_normal_unlock() {
        // A /disable-auto-unlock that clears the flag AFTER the refresh's
        // set_unlocking but BEFORE the claim: the resume guard fails, and
        // the claim must resolve to the normal unlock path (material
        // present, password unlock) instead of stranding the reservation.
        let signal_dir = test_signal_dir("claim-disable-before");
        let state = build_state_with_mode(
            &signal_dir.path,
            "auto-unlock",
            "http://127.0.0.1:9".to_string(),
            Some("default/instance-test-01-owner/seed-encrypted".to_string()),
        );
        state
            .ownership
            .set_ownership_error(&OwnershipError::OwnerSeedUnavailable(
                "owner_seed_probe_unexpected_status:400".to_string(),
            ));

        let generation = state
            .ownership
            .begin_recovery_from_error()
            .expect("reserve recovery");
        // The refresh's write for observed password material: locked.
        state.ownership.set_locked();

        assert_eq!(
            state.ownership.claim_recovered_state(
                generation,
                OwnershipObservation {
                    encrypted_present: true,
                    sealed_present: true,
                }
            ),
            RecoveryClaim::UnlockReservation
        );
        assert!(state.ownership.is_unlocking());

        // The recovering request's guard drop must not clobber the claimed
        // reservation (generation advanced by the claim).
        drop(RecoveryCancelGuard {
            ownership: state.ownership.clone(),
            generation,
        });
        assert!(state.ownership.is_unlocking());
    }

    #[tokio::test]
    async fn recovery_claim_reserves_sealed_only_material() {
        let signal_dir = test_signal_dir("claim-sealed-only");
        let state = build_state_with_mode(
            &signal_dir.path,
            "auto-unlock",
            "http://127.0.0.1:9".to_string(),
            Some("default/instance-test-01-owner/seed-encrypted".to_string()),
        );
        state
            .ownership
            .set_ownership_error(&OwnershipError::OwnerSeedUnavailable(
                "owner_seed_probe_unexpected_status:400".to_string(),
            ));

        let generation = state
            .ownership
            .begin_recovery_from_error()
            .expect("reserve recovery");
        // Mirror refresh's write for owned (sealed-only) material: locked.
        state.ownership.set_locked();
        // refresh observed: encrypted absent, sealed present.
        assert_eq!(
            state.ownership.claim_recovered_state(
                generation,
                OwnershipObservation {
                    encrypted_present: false,
                    sealed_present: true,
                }
            ),
            RecoveryClaim::UnlockReservation
        );
        assert!(state.ownership.is_unlocking());
        assert!(matches!(
            state.ownership.begin_unlock_attempt(),
            Err(OwnershipError::NotLocked)
        ));

        drop(RecoveryCancelGuard {
            ownership: state.ownership.clone(),
            generation,
        });
        assert!(state.ownership.is_unlocking());
    }

    #[tokio::test]
    async fn sealed_only_instance_fails_closed_without_becoming_claimable() {
        let signal_dir = test_signal_dir("sealed-only-fail-closed");
        let sealed = b"legacy-auto-sealed-bytes".to_vec();
        let api_server = spawn_test_api_server(
            owner_escrow_secret_json(None, Some(&sealed)),
            json!({}),
            HashMap::new(),
        )
        .await;
        let token_file = test_temp_file("sealed-only-fail-closed-token", "test-token");
        let state = build_state_with_secret_backend(
            &signal_dir.path,
            "auto-unlock",
            api_server.base_url(),
            &token_file.path,
        );
        initialize_ownership_state(&state).await;
        let before = api_server.secret_json();

        // Boot lands locked, never claimable: the only existing seed
        // material must not be replaceable by a fresh claim.
        assert_eq!(
            state
                .ownership
                .state_json()
                .get("state")
                .and_then(Value::as_str),
            Some("locked")
        );

        let claim = bootstrap_claim(
            State(state.clone()),
            Json(BootstrapClaimRequest {
                challenge: "unused".to_string(),
                bootstrap_pubkey: "unused".to_string(),
                signature: "unused".to_string(),
                password: Zeroizing::new("attacker-password".to_string()),
            }),
        )
        .await;
        assert_eq!(claim.status().as_u16(), 409);
        assert_eq!(
            read_json(claim).await.get("error"),
            Some(&json!("already_claimed"))
        );

        // Password unlock cannot decrypt the seal; it demands recovery
        // instead of flipping the instance claimable.
        let mut password = Zeroizing::new(b"any-password".to_vec());
        let response = unlock_password_mode(&state, &mut password).await;
        assert_eq!(response.status().as_u16(), 409);
        assert_eq!(
            read_json(response).await,
            json!({"error": "owner_seed_recovery_required", "state": "locked"})
        );
        assert_eq!(
            state
                .ownership
                .state_json()
                .get("state")
                .and_then(Value::as_str),
            Some("locked")
        );
        assert_eq!(api_server.secret_json(), before);
        api_server.task.abort();
    }

    #[tokio::test]
    async fn recovery_claim_does_not_clobber_a_concurrent_unlock_reservation() {
        for sealed_present in [false, true] {
            let signal_dir = test_signal_dir("recovery-claim-race");
            let state = build_state_with_mode(
                &signal_dir.path,
                "password",
                "http://127.0.0.1:9".to_string(),
                Some("default/instance-test-01-owner/seed-encrypted".to_string()),
            );
            state
                .ownership
                .set_ownership_error(&OwnershipError::OwnerSeedUnavailable(
                    "owner_seed_probe_unexpected_status:400".to_string(),
                ));

            // Deterministic interleaving of the race: our recovery holds its
            // reservation (generation G) across the refresh awaits; meanwhile a
            // concurrent /unlock sees the recovered Locked state, reserves it
            // (generation G+1) and spawns its unlock task.
            let generation = state
                .ownership
                .begin_recovery_from_error()
                .expect("reserve recovery");
            // ... refresh completes: material present -> Locked.
            state.ownership.set_locked();
            // ... the concurrent request wins the lock.
            state
                .ownership
                .begin_unlock_attempt()
                .expect("concurrent unlock reservation");

            // The claim must report the conflict without touching the state
            // (the old catch-all here clobbered the running unlock to
            // Unclaimed).
            assert_eq!(
                state.ownership.claim_recovered_state(
                    generation,
                    OwnershipObservation {
                        encrypted_present: !sealed_present,
                        sealed_present,
                    }
                ),
                RecoveryClaim::Conflict
            );
            assert!(state.ownership.is_unlocking());
            assert!(!state.ownership.is_unclaimed());

            // The recovering request's guard dropping after the Conflict (the
            // request returns) must not clobber the concurrent request's
            // reservation: the generation check keeps the restore inert.
            drop(RecoveryCancelGuard {
                ownership: state.ownership.clone(),
                generation,
            });
            assert!(
                state.ownership.is_unlocking(),
                "a foreign reservation must survive the recovering request's guard drop"
            );

            // Sanity: without the interleaving, the same sequence claims the
            // reservation atomically.
            state
                .ownership
                .set_ownership_error(&OwnershipError::OwnerSeedUnavailable(
                    "recovery_cancelled".to_string(),
                ));
            let generation = state
                .ownership
                .begin_recovery_from_error()
                .expect("reserve recovery again");
            state.ownership.set_locked();
            assert_eq!(
                state.ownership.claim_recovered_state(
                    generation,
                    OwnershipObservation {
                        encrypted_present: !sealed_present,
                        sealed_present,
                    }
                ),
                RecoveryClaim::UnlockReservation
            );
            assert!(state.ownership.is_unlocking());
        }
    }

    #[tokio::test]
    async fn teardown_treats_already_erased_seed_as_success() {
        use std::sync::atomic::{AtomicU16, Ordering};

        // CAP retries teardown after transport timeouts. A retry whose DELETE
        // finds the resource already absent must converge; any failure before
        // the DELETE (e.g. the receipt-attestation fetch) or any other
        // upstream status must still fail the teardown — an unrelated 404
        // must never masquerade as erasure.
        let delete_status = Arc::new(AtomicU16::new(412));
        let evidence_status = Arc::new(AtomicU16::new(200));
        let mock_delete_status = delete_status.clone();
        let mock_evidence_status = evidence_status.clone();
        let app = Router::new()
            .route(
                "/aa/token",
                get(|| async { axum::Json(json!({ "token": "mock-token" })) }),
            )
            .route(
                "/aa/evidence",
                get(move || {
                    let status = mock_evidence_status.clone();
                    async move {
                        let code = axum::http::StatusCode::from_u16(status.load(Ordering::SeqCst))
                            .expect("valid mock status");
                        (code, axum::Json(json!({ "error": "mock-evidence" })))
                    }
                }),
            )
            .route(
                "/kbs/v0/workload-resource/{*path}",
                axum::routing::delete(move |headers: axum::http::HeaderMap| {
                    let status = mock_delete_status.clone();
                    async move {
                        assert_eq!(
                            headers
                                .get("if-match")
                                .and_then(|value| value.to_str().ok()),
                            Some("*")
                        );
                        assert!(!headers.contains_key("if-none-match"));
                        axum::http::StatusCode::from_u16(status.load(Ordering::SeqCst))
                            .expect("valid mock status")
                    }
                })
                .put(|| async { axum::http::StatusCode::PRECONDITION_FAILED }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind teardown mock");
        let addr = listener.local_addr().expect("teardown mock addr");
        let server = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("serve teardown mock");
        });

        let signal_dir = test_signal_dir("teardown-idempotent");
        let state = build_state_with_mode(
            &signal_dir.path,
            "password",
            format!("http://{addr}"),
            Some("default/instance-test-01-owner/seed-encrypted".to_string()),
        );
        let claims = crate::jwt::ApiTokenClaims {
            org_id: "org-test".to_string(),
            app_id: "app-test".to_string(),
            instance_id: "instance-test-01".to_string(),
            scopes: vec!["teardown".to_string()],
            iat: 0,
            exp: u64::MAX,
            deployment_generation: None,
        };

        // Teardown latches only from Unclaimed/Unlocked: start unlocked.
        state.ownership.set_unlocked();

        // A DELETE that finds the resource already absent converges.
        let response = teardown(
            State(state.clone()),
            crate::jwt::TeardownAuth(claims.clone()),
        )
        .await;
        assert_eq!(response.status().as_u16(), 200);
        let body = read_json(response).await;
        assert_eq!(body["status"], "teardown_complete");
        assert_eq!(body["deleted"], json!(["seed-encrypted", "seed-sealed"]));

        let write_error = kbs::put_kbs_workload_resource(
            &state,
            &state.config.owner_seed_encrypted_kbs_path,
            b"ciphertext",
            kbs::WorkloadResourceWriteMode::Create,
        )
        .await
        .expect_err("a conditional PUT conflict must not count as absence");
        assert!(write_error
            .to_string()
            .contains("kbs_workload_put_non_200:412:"));

        // A real upstream failure must still fail the teardown. This retry
        // finds the latch already set by the completed call above, so it does
        // not release it.
        delete_status.store(500, Ordering::SeqCst);
        let response = teardown(
            State(state.clone()),
            crate::jwt::TeardownAuth(claims.clone()),
        )
        .await;
        assert_eq!(response.status().as_u16(), 500);
        let body = read_json(response).await;
        assert_eq!(body["error"], "teardown_partial_failure");
        assert_eq!(body["deleted"], json!([]));

        // The latch still stands, so a retry runs again (and fails again here).
        let response = teardown(
            State(state.clone()),
            crate::jwt::TeardownAuth(claims.clone()),
        )
        .await;
        assert_eq!(response.status().as_u16(), 500);

        // Regression: an attestation-fetch 404 must not masquerade as erasure.
        // The DELETE never runs here, so reporting success would leave both
        // ciphertexts in KBS while CAP proceeds to destroy.
        delete_status.store(404, Ordering::SeqCst);
        evidence_status.store(404, Ordering::SeqCst);
        let response = teardown(State(state.clone()), crate::jwt::TeardownAuth(claims)).await;
        assert_eq!(response.status().as_u16(), 500);
        let body = read_json(response).await;
        assert_eq!(body["error"], "teardown_partial_failure");
        assert_eq!(body["deleted"], json!([]));

        // The completed teardown's latch was never released by the failed
        // retries above (none of them took the latch): with no owner material
        // the instance stays fenced, so a first claim is refused.
        state.ownership.set_unclaimed();
        assert!(state.ownership.begin_first_claim().is_none());

        server.abort();
    }

    #[tokio::test]
    async fn teardown_latch_refuses_owner_seed_writes() {
        use crate::ownership::OwnershipState;

        let signal_dir = test_signal_dir("teardown-latch");
        let signing_key = SigningKey::from_bytes(&[0x61; 32]);
        let api_server = spawn_test_api_server(
            owner_escrow_secret_json(None, None),
            test_identity_claims(&bootstrap_owner_pubkey_hash(&signing_key)),
            HashMap::new(),
        )
        .await;
        let mut state = build_state_with_mode(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            Some(TEST_SEED_ENCRYPTED_KBS_PATH.to_string()),
        );
        {
            let config = Arc::get_mut(&mut state.config).expect("unique config arc");
            config.enclava_init_unlock_socket =
                signal_dir.path.join("init.sock").display().to_string();
            config.enclava_init_ready_file =
                signal_dir.path.join("init-ready").display().to_string();
        }
        let claims = crate::jwt::ApiTokenClaims {
            org_id: "org-test".to_string(),
            app_id: "app-test".to_string(),
            instance_id: "instance-test-01".to_string(),
            scopes: vec!["teardown".to_string()],
            iat: 0,
            exp: u64::MAX,
            deployment_generation: None,
        };
        let teardown_call = || {
            teardown(
                State(state.clone()),
                crate::jwt::TeardownAuth(claims.clone()),
            )
        };

        // Locked/Unlocking/Error refuse before any KBS delete runs.
        for set_state in [
            OwnershipState::Locked,
            OwnershipState::Unlocking,
            OwnershipState::Error,
        ] {
            match set_state {
                OwnershipState::Locked => state.ownership.set_locked(),
                OwnershipState::Unlocking => state.ownership.set_unlocking(),
                _ => state.ownership.set_error("handoff_failed"),
            }
            let response = teardown_call().await;
            assert_eq!(response.status().as_u16(), 423, "{set_state:?}");
            assert_eq!(read_json(response).await["error"], "locked");
        }

        // An in-flight first claim holds the reservation: teardown refuses.
        state.ownership.set_unclaimed();
        let reservation = state.ownership.begin_first_claim().expect("reservation");
        let response = teardown_call().await;
        assert_eq!(response.status().as_u16(), 423);
        state.ownership.release_first_claim(reservation);

        // Unclaimed teardown completes and latches.
        let response = teardown_call().await;
        assert_eq!(response.status().as_u16(), 200);

        // Afterwards no owner-seed write path may run: claim, recover and
        // unlock are all refused, and nothing is written to KBS. Park the
        // state Unclaimed to mint the claim challenge — the latch, not the
        // state, must refuse the write.
        state.ownership.set_unclaimed();
        let response = bootstrap_claim(
            State(state.clone()),
            Json(signed_claim_request(&state, &signing_key, "claim-password").await),
        )
        .await;
        assert_eq!(response.status().as_u16(), 409);
        assert_eq!(
            read_json(response).await.get("error"),
            Some(&json!("already_claimed"))
        );

        // Recover needs the bootstrap proof first (no envelope exists);
        // with it, the latched machine still refuses the verification.
        // Init is configured but never ready, so the refusal comes from
        // the latch itself, not a missing verifier.
        let proof = recovery_bootstrap_proof(&state, &signing_key).await;
        let response = recover(
            State(state.clone()),
            Json(recover_request(
                state
                    .ownership
                    .owner_seed_mnemonic(&[0x42; 32])
                    .expect("mnemonic"),
                "recovered-password",
                Some(proof),
            )),
        )
        .await;
        assert_eq!(response.status().as_u16(), 409);
        assert_eq!(
            read_json(response).await.get("error"),
            Some(&json!("recover_verification_unavailable"))
        );

        let response = unlock(
            State(state.clone()),
            Json(UnlockRequest {
                password: Zeroizing::new("claim-password".to_string()),
            }),
        )
        .await;
        assert_eq!(response.status().as_u16(), 409);

        assert!(api_server
            .kbs_resource(TEST_SEED_ENCRYPTED_KBS_PATH)
            .is_none());
        assert!(api_server
            .kbs_resource("default/instance-test-01-owner/seed-sealed")
            .is_none());
    }

    fn teardown_claims() -> crate::jwt::ApiTokenClaims {
        crate::jwt::ApiTokenClaims {
            org_id: "org-test".to_string(),
            app_id: "app-test".to_string(),
            instance_id: "instance-test-01".to_string(),
            scopes: vec!["teardown".to_string()],
            iat: 0,
            exp: u64::MAX,
            deployment_generation: None,
        }
    }

    #[tokio::test]
    async fn teardown_success_then_failure_keeps_the_latch() {
        let signal_dir = test_signal_dir("teardown-latch-persists");
        let signing_key = SigningKey::from_bytes(&[0x71; 32]);
        let api_server = spawn_test_api_server(
            owner_escrow_secret_json(None, None),
            test_identity_claims(&bootstrap_owner_pubkey_hash(&signing_key)),
            HashMap::new(),
        )
        .await;
        let state = build_state_with_mode(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            Some(TEST_SEED_ENCRYPTED_KBS_PATH.to_string()),
        );
        state.ownership.set_unlocked();
        let claims = teardown_claims();

        // The first teardown completes and takes the latch.
        let response = teardown(
            State(state.clone()),
            crate::jwt::TeardownAuth(claims.clone()),
        )
        .await;
        assert_eq!(response.status().as_u16(), 200);

        // A retry whose DELETE now fails must not clear the latch the first
        // call set: only the call that took the latch may release it.
        api_server
            .set_workload_statuses(&format!("DELETE {TEST_SEED_ENCRYPTED_KBS_PATH}"), vec![500]);
        let response = teardown(
            State(state.clone()),
            crate::jwt::TeardownAuth(claims.clone()),
        )
        .await;
        assert_eq!(response.status().as_u16(), 500);
        assert_eq!(
            read_json(response).await.get("error"),
            Some(&json!("teardown_partial_failure"))
        );

        // The latch still stands: a first claim is refused.
        state.ownership.set_unclaimed();
        let response = bootstrap_claim(
            State(state.clone()),
            Json(signed_claim_request(&state, &signing_key, "claim-password").await),
        )
        .await;
        assert_eq!(response.status().as_u16(), 409);
        assert_eq!(
            read_json(response).await.get("error"),
            Some(&json!("already_claimed"))
        );
    }

    #[tokio::test]
    async fn overlapping_teardowns_serialize_and_latch_survives() {
        let signal_dir = test_signal_dir("teardown-overlap");
        let signing_key = SigningKey::from_bytes(&[0x72; 32]);
        let api_server = spawn_test_api_server(
            owner_escrow_secret_json(None, None),
            test_identity_claims(&bootstrap_owner_pubkey_hash(&signing_key)),
            HashMap::new(),
        )
        .await;
        let state = build_state_with_mode(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            Some(TEST_SEED_ENCRYPTED_KBS_PATH.to_string()),
        );
        state.ownership.set_unclaimed();
        let claims = teardown_claims();

        // The first call is held at its encrypted-seed DELETE, which is
        // scripted to fail; the second call queues behind the serializer.
        let delete_gate = api_server.hold_next_workload_delete();
        api_server
            .set_workload_statuses(&format!("DELETE {TEST_SEED_ENCRYPTED_KBS_PATH}"), vec![500]);
        let first = tokio::spawn(teardown(
            State(state.clone()),
            crate::jwt::TeardownAuth(claims.clone()),
        ));
        delete_gate.wait_entered().await;

        let second = tokio::spawn(teardown(
            State(state.clone()),
            crate::jwt::TeardownAuth(claims.clone()),
        ));
        // The second call cannot have finished: it waits for the first.
        assert!(!second.is_finished());

        delete_gate.open();
        let first_response = first.await.expect("first teardown task");
        assert_eq!(first_response.status().as_u16(), 500);
        let second_response = second.await.expect("second teardown task");
        assert_eq!(second_response.status().as_u16(), 200);

        // The second call took a fresh latch after the first's failure
        // cleared it, and its success leaves the latch set: a claim is
        // refused.
        let response = bootstrap_claim(
            State(state.clone()),
            Json(signed_claim_request(&state, &signing_key, "claim-password").await),
        )
        .await;
        assert_eq!(response.status().as_u16(), 409);
        assert_eq!(
            read_json(response).await.get("error"),
            Some(&json!("already_claimed"))
        );
    }

    #[tokio::test]
    async fn second_teardown_after_success_answers_success_again() {
        let signal_dir = test_signal_dir("teardown-retry-200");
        let api_server = spawn_test_api_server(
            owner_escrow_secret_json(None, None),
            json!({}),
            HashMap::new(),
        )
        .await;
        let state = build_state_with_mode(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            Some(TEST_SEED_ENCRYPTED_KBS_PATH.to_string()),
        );
        state.ownership.set_unclaimed();
        let claims = teardown_claims();

        for _ in 0..2 {
            let response = teardown(
                State(state.clone()),
                crate::jwt::TeardownAuth(claims.clone()),
            )
            .await;
            assert_eq!(response.status().as_u16(), 200);
            assert_eq!(
                read_json(response).await.get("status"),
                Some(&json!("teardown_complete"))
            );
        }
        // A latched retry never clears the latch.
        assert_eq!(
            state.ownership.begin_teardown(),
            crate::ownership::TeardownStart::AlreadyLatched
        );
    }

    #[tokio::test]
    async fn unlock_while_latched_is_refused_with_locked() {
        let signal_dir = test_signal_dir("unlock-torn-down");
        let api_server = spawn_test_api_server(
            owner_escrow_secret_json(None, None),
            json!({}),
            HashMap::new(),
        )
        .await;
        let state = build_state_with_mode(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            Some(TEST_SEED_ENCRYPTED_KBS_PATH.to_string()),
        );
        // Latch from Unlocked, then park the state Locked so the unlock
        // request reaches begin_unlock_attempt's torn-down arm rather than
        // the unclaimed refusal.
        state.ownership.set_unlocked();
        assert_eq!(
            state.ownership.begin_teardown(),
            crate::ownership::TeardownStart::NewlyLatched
        );
        state.ownership.set_locked();

        let response = unlock(
            State(state.clone()),
            Json(UnlockRequest {
                password: Zeroizing::new("claim-password".to_string()),
            }),
        )
        .await;
        assert_eq!(response.status().as_u16(), 423);
        assert_eq!(
            read_json(response).await.get("error"),
            Some(&json!("locked"))
        );
    }

    #[tokio::test]
    async fn recover_without_envelope_refuses_replayed_and_export_challenges() {
        let signal_dir = test_signal_dir("recover-proof-misuse");
        let owner_seed = [0x36; 32];
        let signing_key = SigningKey::from_bytes(&[0x56; 32]);
        let api_server = spawn_test_api_server(
            owner_escrow_secret_json(None, None),
            test_identity_claims(&bootstrap_owner_pubkey_hash(&signing_key)),
            HashMap::new(),
        )
        .await;
        let state = build_state_with_mode(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            Some(TEST_SEED_ENCRYPTED_KBS_PATH.to_string()),
        );
        state.ownership.set_unclaimed();
        let mnemonic = state.ownership.owner_seed_mnemonic(&owner_seed).unwrap();

        // A claim-purpose challenge is single-use: the first recover consumes
        // it, the replay is refused.
        let proof = recovery_bootstrap_proof(&state, &signing_key).await;
        let response = recover(
            State(state.clone()),
            Json(recover_request(
                mnemonic.clone(),
                "recovered-password",
                Some(proof.clone()),
            )),
        )
        .await;
        assert_eq!(response.status().as_u16(), 409);
        let response = recover(
            State(state.clone()),
            Json(recover_request(
                mnemonic.clone(),
                "recovered-password",
                Some(proof),
            )),
        )
        .await;
        assert_eq!(response.status().as_u16(), 400);
        assert_eq!(
            read_json(response).await.get("error"),
            Some(&json!("bootstrap_challenge_invalid"))
        );

        // An export-purpose challenge is the wrong purpose for recover: it is
        // never consumed as a claim proof.
        state.ownership.set_unlocked();
        let export_b64 = export_challenge(&state).await;
        let export_signature = signing_key.sign(
            &BASE64_URL_SAFE_NO_PAD
                .decode(export_b64.as_bytes())
                .expect("decode export challenge"),
        );
        state.ownership.set_unclaimed();
        let response = recover(
            State(state.clone()),
            Json(recover_request(
                mnemonic,
                "recovered-password",
                Some((
                    export_b64,
                    BASE64_URL_SAFE_NO_PAD.encode(signing_key.verifying_key().as_bytes()),
                    BASE64_URL_SAFE_NO_PAD.encode(export_signature.to_bytes()),
                )),
            )),
        )
        .await;
        assert_eq!(response.status().as_u16(), 400);
        assert_eq!(
            read_json(response).await.get("error"),
            Some(&json!("bootstrap_challenge_invalid"))
        );
        assert!(api_server
            .kbs_resource(TEST_SEED_ENCRYPTED_KBS_PATH)
            .is_none());
    }

    #[tokio::test]
    async fn sealed_only_recover_without_proof_keeps_mnemonic_path() {
        let signal_dir = test_signal_dir("recover-sealed-only");
        let owner_seed = [0x38; 32];
        let api_server = spawn_test_api_server(
            owner_escrow_secret_json(None, None),
            json!({}),
            HashMap::from([(
                "default/instance-test-01-owner/seed-sealed".to_string(),
                "legacy-sealed".to_string(),
            )]),
        )
        .await;
        let state = build_state_with_mode(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            Some(TEST_SEED_ENCRYPTED_KBS_PATH.to_string()),
        );
        // Sealed-only material holds the instance Locked, never Unclaimed.
        initialize_ownership_state(&state).await;
        assert!(state.ownership.is_locked());
        let mnemonic = state.ownership.owner_seed_mnemonic(&owner_seed).unwrap();

        // No bootstrap proof: a legacy sealed copy is owner material, so the
        // mnemonic alone stays sufficient and the request reaches verification
        // instead of being refused for a missing claim challenge.
        let response = recover(
            State(state.clone()),
            Json(recover_request(mnemonic, "recovered-password", None)),
        )
        .await;
        assert_eq!(response.status().as_u16(), 409);
        assert_eq!(
            read_json(response).await.get("error"),
            Some(&json!("recover_verification_unavailable"))
        );
        assert!(state.ownership.is_locked());
    }

    #[tokio::test]
    async fn first_claim_pre_write_failure_returns_to_unclaimed() {
        let signal_dir = test_signal_dir("bootstrap-claim-pre-write-failure");
        mark_password_slots_unlocked(&signal_dir.path);

        let signing_key = SigningKey::from_bytes(&[0x73; 32]);
        // Disable the failure cache so each read hits the mock, and script the
        // encrypted-resource reads: absent for the refreshes, then a failure
        // for the pre-read inside the create — before any PUT is issued.
        let mut cdh_status_sequences = HashMap::new();
        cdh_status_sequences.insert(
            TEST_SEED_ENCRYPTED_KBS_PATH.to_string(),
            vec![404, 404, 503],
        );
        let api_server = spawn_test_api_server_with_sequences(
            owner_escrow_secret_json(None, None),
            test_identity_claims(&bootstrap_owner_pubkey_hash(&signing_key)),
            HashMap::new(),
            cdh_status_sequences,
        )
        .await;
        let mut state = build_state_with_mode(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            Some(TEST_SEED_ENCRYPTED_KBS_PATH.to_string()),
        );
        {
            let config = Arc::get_mut(&mut state.config).expect("unique config arc");
            config.kbs_resource_failure_cache_seconds = 0.0;
        }
        state.ownership.set_unclaimed();

        let request = signed_claim_request(&state, &signing_key, "claim-password").await;
        let response = bootstrap_claim(State(state.clone()), Json(request)).await;
        assert_eq!(response.status().as_u16(), 500);
        assert_eq!(
            read_json(response).await.get("error"),
            Some(&json!("claim_failed"))
        );
        // Nothing was written and the reservation went back to Unclaimed, so
        // the instance is claimable again.
        assert!(state.ownership.is_unclaimed());
        let generation = state.ownership.begin_first_claim().expect("claimable");
        state.ownership.release_first_claim(generation);
        assert_eq!(api_server.kbs_resource(TEST_SEED_ENCRYPTED_KBS_PATH), None);
    }

    #[tokio::test]
    async fn change_password_vanished_envelope_answers_unclaimed() {
        let signal_dir = test_signal_dir("change-password-vanished");
        let owner_seed = [0x39; 32];
        let api_server = spawn_test_api_server(
            owner_escrow_secret_json(None, None),
            json!({}),
            HashMap::from([(
                TEST_SEED_ENCRYPTED_KBS_PATH.to_string(),
                owner_seed_envelope_json(owner_seed, "old-password", "instance-test-01"),
            )]),
        )
        .await;
        let state = build_state_with_mode(
            &signal_dir.path,
            "password",
            api_server.base_url(),
            Some(TEST_SEED_ENCRYPTED_KBS_PATH.to_string()),
        );
        state.ownership.set_unlocked();

        // Hold the replace PUT; while it is held the envelope vanishes, so the
        // conditional replace is refused and nothing is recreated.
        let put_gate = api_server.hold_next_workload_put();
        let task = tokio::spawn(change_password(
            State(state.clone()),
            Json(ChangePasswordRequest {
                old_password: Zeroizing::new("old-password".to_string()),
                new_password: Zeroizing::new("new-password".to_string()),
            }),
        ));
        put_gate.wait_entered().await;
        api_server.remove_kbs_resource(TEST_SEED_ENCRYPTED_KBS_PATH);
        put_gate.open();

        let response = task.await.expect("change password task");
        assert_eq!(response.status().as_u16(), 409);
        assert_eq!(
            read_json(response).await,
            json!({"error": "unclaimed", "state": "unclaimed"})
        );
        assert_eq!(api_server.kbs_resource(TEST_SEED_ENCRYPTED_KBS_PATH), None);
    }

    // --- cap#428: the allowlisted failed_step sibling ---

    #[test]
    fn init_failed_steps_match_the_producer_contract() {
        // An INDEPENDENT literal, not the constant under test: if someone
        // edits INIT_FAILED_STEPS (a typo, a duplicate, a dropped entry),
        // this pin catches the drift against the producer's contract
        // (cap's InitFailedStep::as_str) even though every other test
        // builds its inputs from the constant and would pass vacuously.
        // The producer's rendered literal, from its own contract test, is
        // exercised end-to-end by the exact-match parse test below.
        assert_eq!(
            INIT_FAILED_STEPS,
            [
                "tls_decode_failed",
                "tls_validate_failed",
                "tls_write_failed",
                "tls_handoff_failed",
                "bind_sentinel_failed",
                "bind_source_failed",
                "bind_target_create_failed",
                "bind_mount_failed",
            ]
        );
        assert!(
            INIT_FAILED_STEPS.iter().all(|step| INIT_FAILED_STEPS
                .iter()
                .filter(|other| **other == *step)
                .count()
                == 1),
            "no duplicates in the step vocabulary"
        );
    }

    #[test]
    fn parse_keeps_each_allowlisted_failed_step_on_an_exact_match() {
        let now_unix = 1_800_000_000i64;
        for step in INIT_FAILED_STEPS {
            let payload = format!(
                r#"{{"error":"enclava_init_failed","terminal":true,"failed_step":"{step}"}}"#
            );
            let parsed = parse_bootstrap_init_error_at(payload.as_bytes(), now_unix);
            assert_eq!(parsed.code, "enclava_init_failed");
            assert_eq!(parsed.step, Some(step));
        }
    }

    #[test]
    fn parse_drops_unrecognized_failed_step_values_without_collapsing() {
        let now_unix = 1_800_000_000i64;
        for step in [
            "tls_decode_failed ",
            " tls_decode_failed",
            "TLS_DECODE_FAILED",
            "tls_decode_failed2",
            "tls-decode-failed",
            "enclava_init_failed",
            "provider said: ROFS",
            "tls_decode_failedX00",
            &"x".repeat(300),
        ] {
            let payload = format!(
                r#"{{"error":"enclava_init_failed","terminal":true,"failed_step":"{step}","retry_after":null}}"#
            );
            let parsed = parse_bootstrap_init_error_at(payload.as_bytes(), now_unix);
            assert_eq!(parsed.code, "enclava_init_failed");
            assert_eq!(parsed.step, None, "unrecognized step must drop: {step:?}");
            assert_eq!(parsed.retry_after, None);
        }
        // Non-string and object values drop the same way. The last case is
        // the cross-wire shape: an acme code carrying a step literal — the
        // step still drops, the broker code stays.
        let payloads: Vec<&[u8]> = vec![
            br#"{"error":"enclava_init_failed","terminal":true,"failed_step":42}"#,
            br#"{"error":"enclava_init_failed","terminal":true,"failed_step":null}"#,
            br#"{"error":"enclava_init_failed","terminal":true,"failed_step":{"step":"tls_decode_failed"}}"#,
            br#"{"error":"enclava_init_failed","terminal":true,"failed_step":["tls_decode_failed"]}"#,
            br#"{"error":"acme_rate_limited","terminal":true,"failed_step":"tls_decode_failed"}"#,
        ];
        for payload in payloads {
            let parsed = parse_bootstrap_init_error_at(payload, now_unix);
            assert_eq!(parsed.step, None, "value must drop: {payload:?}");
        }
    }

    #[test]
    fn parse_keeps_the_step_and_the_deadline_independently() {
        let now_unix = 1_800_000_000i64;
        // The producer's goal-state shape: a validated deadline on the
        // broker code (no step ever rides an acme code — the gate drops
        // it even when a mixed payload carries one).
        let parsed = parse_bootstrap_init_error_at(
            br#"{"error":"acme_rate_limited","terminal":true,"retry_after":"2027-06-15T08:00:00Z","failed_step":"tls_validate_failed"}"#,
            now_unix,
        );
        assert_eq!(parsed.code, "acme_rate_limited");
        assert_eq!(parsed.step, None);
        assert_eq!(parsed.retry_after.as_deref(), Some("2027-06-15T08:00:00Z"));
        // And the init failure's own shape: the step rides the generic
        // code with no deadline.
        let parsed = parse_bootstrap_init_error_at(
            br#"{"error":"enclava_init_failed","terminal":true,"failed_step":"tls_validate_failed"}"#,
            now_unix,
        );
        assert_eq!(parsed.code, "enclava_init_failed");
        assert_eq!(parsed.step, Some("tls_validate_failed"));
        assert_eq!(parsed.retry_after, None);
    }

    #[tokio::test]
    async fn status_reports_the_failed_step_and_merges_the_stage() {
        let (state, _ready, _error, _dir, _token, _api) = status_test_state_with_init_files(
            "status-bootstrap-step",
            Some(b"not-ready\n"),
            Some(
                br#"{"error":"enclava_init_failed","terminal":true,"failed_step":"bind_target_create_failed"}"#,
            ),
        )
        .await;
        fs::write(
            init_stage_file_from_ready(&state.config.enclava_init_ready_file).expect("derived"),
            "binding workload mount namespaces\n",
        )
        .expect("write stage file");

        let response = status(State(state)).await;
        assert_eq!(response.status().as_u16(), 200);
        let body = read_json(response).await;
        let boot = body.get("bootstrap_error").expect("failure must surface");
        assert_eq!(
            boot.get("failed_step").and_then(Value::as_str),
            Some("bind_target_create_failed")
        );
        assert_eq!(
            boot.get("last_init_stage").and_then(Value::as_str),
            Some("binding workload mount namespaces")
        );
        // The full key set of the merged object: no key beyond the
        // documented five.
        let keys: Vec<&str> = boot
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();
        let mut sorted = keys.clone();
        sorted.sort_unstable();
        assert_eq!(
            sorted,
            vec![
                "error",
                "failed_step",
                "last_init_stage",
                "retry_after",
                "terminal"
            ]
        );
    }

    #[tokio::test]
    async fn status_omits_failed_step_when_the_file_has_none() {
        let (state, _ready, _error, _dir, _token, _api) = status_test_state_with_init_files(
            "status-bootstrap-no-step",
            Some(b"not-ready\n"),
            Some(br#"{"error":"enclava_init_failed","terminal":true}"#),
        )
        .await;
        let response = status(State(state)).await;
        assert_eq!(response.status().as_u16(), 200);
        let body = read_json(response).await;
        let boot = body.get("bootstrap_error").expect("failure must surface");
        assert!(boot.get("failed_step").is_none());
        assert_eq!(
            boot.get("error").and_then(Value::as_str),
            Some("enclava_init_failed")
        );
    }

    #[tokio::test]
    async fn status_unrecognized_failed_step_stays_the_recognized_generic_failure() {
        // A lookalike/prefixed/overlong/typed step must not collapse the
        // diagnostic: the generic terminal failure stays, the stage merge
        // stays, and only the step key is absent.
        for step_payload in [
            r#""failed_step":"tls_decode_failed2""#,
            r#""failed_step":"prefix:tls_decode_failed""#,
            r#""failed_step":42"#,
            r#""failed_step":null"#,
            &format!(r#""failed_step":"{}""#, "x".repeat(300)),
        ] {
            let payload =
                format!(r#"{{"error":"enclava_init_failed","terminal":true,{step_payload}}}"#);
            let (state, _ready, _error, _dir, _token, _api) = status_test_state_with_init_files(
                "status-bootstrap-bad-step",
                Some(b"not-ready\n"),
                Some(payload.as_bytes()),
            )
            .await;
            fs::write(
                init_stage_file_from_ready(&state.config.enclava_init_ready_file).expect("derived"),
                "binding workload mount namespaces\n",
            )
            .expect("write stage file");

            let response = status(State(state)).await;
            assert_eq!(response.status().as_u16(), 200);
            let body = read_json(response).await;
            let boot = body.get("bootstrap_error").expect("failure must surface");
            assert_eq!(
                boot.get("error").and_then(Value::as_str),
                Some("enclava_init_failed")
            );
            assert!(boot.get("failed_step").is_none());
            assert_eq!(
                boot.get("last_init_stage").and_then(Value::as_str),
                Some("binding workload mount namespaces")
            );
        }
    }

    #[tokio::test]
    async fn status_bootstrap_error_object_never_exceeds_the_documented_key_set() {
        // The top-level ownership error string stays exactly
        // enclava_init_failed, and the bootstrap_error object carries no key
        // beyond error/terminal/retry_after/last_init_stage/failed_step.
        let (state, _ready, _error, _dir, _token, _api) = status_test_state_with_init_files(
            "status-bootstrap-key-set",
            Some(b"not-ready\n"),
            Some(
                br#"{"error":"enclava_init_failed","terminal":true,"failed_step":"bind_mount_failed","detail":"SECRET-SYNTHETIC-PROSE"}"#,
            ),
        )
        .await;
        let response = status(State(state)).await;
        assert_eq!(response.status().as_u16(), 200);
        let body = read_json(response).await;
        let rendered = body.to_string();
        assert!(
            !rendered.contains("SECRET-SYNTHETIC-PROSE"),
            "no extra field may be echoed: {rendered}"
        );
        let boot = body.get("bootstrap_error").expect("failure must surface");
        let keys: Vec<&str> = boot
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();
        for key in keys {
            assert!(
                [
                    "error",
                    "terminal",
                    "retry_after",
                    "last_init_stage",
                    "failed_step"
                ]
                .contains(&key),
                "unexpected key {key}"
            );
        }
    }

    // ------------------------------------------------------------------
    // Proof bundle v1 characterization pins (proof bundle v2 contract)
    // ------------------------------------------------------------------

    #[test]
    fn proof_v1_transcript_report_data_and_bundle_pins() {
        let domain = "app.example.com";
        let nonce = [0x31; 32];
        let leaf_spki_sha256 = [0x42; 32];
        let receipt_pubkey_sha256 = [0x33; 32];

        assert_eq!(
            hex_lower(&tee_tls_transcript_hash(domain, &nonce, &leaf_spki_sha256)),
            "4056240765c3c23bfa0808a14544d724a7046c68e48220cfa86528828d0cb194"
        );
        let report_data =
            build_report_data(domain, &nonce, &leaf_spki_sha256, &receipt_pubkey_sha256);
        assert_eq!(
            std::str::from_utf8(&report_data).unwrap(),
            "fe4932806033c4172b192435c7670ff466e73bf90f022f9e828ee5b44f0400b9"
        );

        let static_material = crate::receipts::ce_v1_bytes(
            &crate::proof::STATIC_FIELDS.map(|(label, _)| (label, b"x".as_slice())),
        );
        let bundle = crate::proof::build_bundle(crate::proof::BundleInput {
            target_origin: "https://app.example",
            nonce: &[7; 32],
            created_at_unix_seconds: 1,
            snp_report: &[0; 1_184],
            tls_leaf_der: b"cert",
            receipt_public_key: &[9; 32],
            amd_endorsements: b"endorsements",
            static_material: &static_material,
        })
        .unwrap();
        assert_eq!(bundle.len(), 1_627);
        assert_eq!(
            hex_lower(&sha2::Sha256::digest(&bundle)),
            "89ba676b5eb7eddd5fac04758e8df28975aa01647e4ddb4847c6541fa10ec6dd"
        );
        assert_eq!(
            crate::proof::MEDIA_TYPE,
            "application/vnd.enclava.proof-bundle.v1"
        );
    }

    async fn assert_proof_bundle_v1_golden(
        fixture: &crate::proof_test_support::ProofFixture,
        accept: Option<&str>,
    ) {
        let state = fixture.state();
        let nonce = [0x11; 32];
        let nonce_b64 = URL_SAFE_NO_PAD.encode(nonce);
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, HeaderValue::from_static("app.example"));
        if let Some(accept) = accept {
            headers.insert(header::ACCEPT, HeaderValue::from_str(accept).unwrap());
        }
        let call_offset = fixture.evidence_calls().len();

        let response = proof_bundle(
            State(state.clone()),
            ConnectInfo("127.0.0.1:44000".parse::<SocketAddr>().unwrap()),
            headers,
            RawQuery(Some(format!("nonce={nonce_b64}"))),
        )
        .await;

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok()),
            Some(crate::proof::MEDIA_TYPE)
        );
        assert_eq!(
            response
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|value| value.to_str().ok()),
            Some("no-store")
        );
        assert_eq!(
            response
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .and_then(|value| value.to_str().ok()),
            Some("*")
        );
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("read bundle body");

        let records = crate::proof_test_support::decode_ce_v1(&body).expect("bundle decodes");
        assert_eq!(records.len(), 14);
        let labels: Vec<&str> = records.iter().map(|(label, _)| label.as_str()).collect();
        assert_eq!(
            labels,
            [
                "purpose",
                "schema_version",
                "target_origin",
                "challenge_nonce",
                "created_at_unix_seconds",
                "snp_report",
                "tls_leaf_der",
                "proxy_receipt_public_key",
                "amd_endorsements",
                "cc_init_data_toml",
                "workload_artifacts_json",
                "trustee_policy_json",
                "sigstore_material",
                "provenance_oci_material",
            ]
        );
        let values: Vec<&[u8]> = records.iter().map(|(_, value)| value.as_slice()).collect();
        assert_eq!(values[0], b"enclava-proof-bundle");
        assert_eq!(values[1], b"1");
        assert_eq!(values[2], b"https://app.example");
        assert_eq!(values[3], &nonce);
        let created_at: u64 = std::str::from_utf8(values[4])
            .unwrap()
            .parse()
            .expect("created_at is decimal");
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert!(
            created_at.abs_diff(now) <= 60,
            "created_at {created_at} too far from now {now}"
        );

        let snp_report = values[5];
        assert_eq!(snp_report.len(), 1_184);
        let receipt_public_key = state.receipt_signer.verifying_key().to_bytes();
        let expected_report_data = build_report_data(
            "app.example",
            &nonce,
            &fixture.leaf_spki_sha256(),
            &state.receipt_signer.public_key_sha256(),
        );
        assert_eq!(&snp_report[0x50..0x90], expected_report_data.as_slice());
        let leaf_der = fixture.leaf_der();
        assert_eq!(values[6], leaf_der.as_slice());
        assert_eq!(values[7], receipt_public_key.as_slice());

        let (ask_der, ark_der, vcek_der, crl_der) = fixture.kds_blobs();
        let expected_endorsements = crate::receipts::ce_v1_bytes(&[
            ("purpose", b"enclava-amd-endorsements".as_slice()),
            ("schema_version", b"1".as_slice()),
            ("product", b"Genoa".as_slice()),
            ("ark_der", ark_der.as_slice()),
            ("ask_der", ask_der.as_slice()),
            ("vcek_der", vcek_der.as_slice()),
            ("crl_der", crl_der.as_slice()),
        ]);
        assert_eq!(values[8], expected_endorsements.as_slice());

        let static_records = crate::proof_test_support::decode_ce_v1(fixture.material_bytes())
            .expect("material decodes");
        assert_eq!(static_records.len(), 5);
        for (tail, (label, value)) in records[9..].iter().zip(static_records.iter()) {
            assert_eq!(tail.0, *label);
            assert_eq!(tail.1, *value);
        }
        assert!(body.ends_with(fixture.material_bytes()));

        let calls = fixture.evidence_calls();
        assert_eq!(calls.len(), call_offset + 1);
        assert_eq!(
            calls[call_offset].0,
            std::str::from_utf8(&expected_report_data).unwrap()
        );
    }

    #[tokio::test]
    async fn proof_bundle_route_v1_golden_for_accept_variants() {
        let fixture = crate::proof_test_support::ProofFixture::new().await;
        for accept in [None, Some(crate::proof::MEDIA_TYPE), Some("*/*")] {
            assert_proof_bundle_v1_golden(&fixture, accept).await;
        }
    }

    #[tokio::test]
    async fn proof_bundle_route_v1_rejects_mismatched_report_data() {
        let fixture = crate::proof_test_support::ProofFixture::new().await;
        fixture.set_report_data_override(vec![0xab; 64]);
        let state = fixture.state();
        let nonce = [0x11; 32];
        let nonce_b64 = URL_SAFE_NO_PAD.encode(nonce);
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, HeaderValue::from_static("app.example"));
        let call_offset = fixture.evidence_calls().len();

        let response = proof_bundle(
            State(state),
            ConnectInfo("127.0.0.1:44000".parse::<SocketAddr>().unwrap()),
            headers,
            RawQuery(Some(format!("nonce={nonce_b64}"))),
        )
        .await;

        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(
            read_json(response).await,
            json!({"error": "attestation_evidence_invalid"})
        );
        assert_eq!(fixture.evidence_calls().len(), call_offset + 1);

        fixture.clear_report_data_override();
        let response = proof_bundle(
            State(fixture.state()),
            ConnectInfo("127.0.0.1:44000".parse::<SocketAddr>().unwrap()),
            {
                let mut headers = HeaderMap::new();
                headers.insert(header::HOST, HeaderValue::from_static("app.example"));
                headers
            },
            RawQuery(Some(format!("nonce={nonce_b64}"))),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn proof_fixture_rotates_tls_certificate() {
        let fixture = crate::proof_test_support::ProofFixture::new().await;
        assert!(fixture.material_path().exists());
        assert!(fixture.tls_cert_path().exists());
        let before_der = fixture.leaf_der();
        let before_spki = fixture.leaf_spki_sha256();
        let rotated = fixture.rotate_tls_certificate();
        assert_ne!(rotated, before_der);
        assert_eq!(fixture.leaf_der(), rotated);
        assert_ne!(fixture.leaf_spki_sha256(), before_spki);
    }

    #[tokio::test]
    async fn proof_fixture_exports_proof_environment() {
        let fixture = crate::proof_test_support::ProofFixture::new().await;
        assert_eq!(
            Path::new(&std::env::var("PROOF_MATERIAL_PATH").unwrap()),
            fixture.material_path()
        );
        assert_eq!(
            Path::new(&std::env::var("PROOF_TLS_CERT_PATH").unwrap()),
            fixture.tls_cert_path()
        );
        assert_eq!(
            fixture.kds_base_url(),
            format!("{}/kds/vcek/v1", fixture.base_url())
        );
        assert_eq!(
            std::env::var("AMD_KDS_BASE_URL").unwrap(),
            fixture.kds_base_url()
        );
        assert!(std::env::var("AMD_KDS_PRODUCT").is_err());
        assert!(std::env::var("AMD_KDS_CRL_MAX_BYTES").is_err());
    }

    #[tokio::test]
    async fn attestation_route_v1_response_golden() {
        let signal_dir = test_signal_dir("attestation-route-golden");
        let api_server = spawn_test_api_server(
            owner_escrow_secret_json(None, None),
            json!({}),
            HashMap::new(),
        )
        .await;
        let state = build_state_with_mode(&signal_dir.path, "level1", api_server.base_url(), None);
        let nonce = [0x31; 32];
        let leaf_spki_sha256 = [0x42; 32];
        let domain = "app.example.com";

        let response = attestation(
            State(state.clone()),
            Query(AttestationQuery {
                nonce: Some(BASE64_STANDARD.encode(nonce)),
                runtime_data: None,
                leaf_spki_sha256: Some(test_hex_lower(&leaf_spki_sha256)),
                domain: Some(domain.to_string()),
            }),
        )
        .await;

        assert_eq!(response.status(), StatusCode::OK);
        let body = read_json(response).await;
        let keys: BTreeSet<&str> = body
            .as_object()
            .expect("response object")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            keys,
            [
                "attestation_type",
                "claims",
                "claims_meta",
                "endorsements",
                "evidence",
                "identity",
                "nonce",
                "policy",
                "runtime_class",
                "runtime_data_binding",
                "server_verification",
                "timestamp",
                "version",
            ]
            .into_iter()
            .collect::<BTreeSet<_>>()
        );

        assert_eq!(body["version"], json!("1"));
        assert_eq!(body["attestation_type"], json!("coco-sev-snp"));
        assert_eq!(body["runtime_class"], json!("kata-qemu-snp"));
        assert_eq!(body["nonce"], json!(BASE64_STANDARD.encode(nonce)));
        assert!(body["timestamp"].is_string());
        let receipt_pubkey_sha256 = state.receipt_signer.public_key_sha256();
        assert_eq!(
            body["runtime_data_binding"],
            json!({
                "scheme": "enclava-report-data-v1",
                "domain": domain,
                "leaf_spki_sha256": test_hex_lower(&leaf_spki_sha256),
                "receipt_pubkey_sha256": test_hex_lower(&receipt_pubkey_sha256),
            })
        );

        let captured = api_server.aa_evidence_runtime_data();
        assert_eq!(captured.len(), 1, "expected one AA evidence request");
        let expected_report_data =
            build_report_data(domain, &nonce, &leaf_spki_sha256, &receipt_pubkey_sha256);
        let expected_runtime_data = std::str::from_utf8(&expected_report_data).unwrap();
        assert_eq!(captured[0], expected_runtime_data);
        let stub_evidence = json!({
            "ear.veraison.annotated-evidence": {"runtime_data": expected_runtime_data}
        });
        let stub_bytes = serde_json::to_vec(&stub_evidence).expect("stub evidence bytes");
        assert_eq!(
            body["evidence"],
            json!({
                "format": "coco-attestation-report",
                "payload_b64": BASE64_STANDARD.encode(&stub_bytes),
                "json": stub_evidence,
                "content_type": "application/json",
                "upstream_status": 200,
            })
        );
        let payload_bytes = BASE64_STANDARD
            .decode(body["evidence"]["payload_b64"].as_str().unwrap())
            .expect("payload decodes");
        assert_eq!(payload_bytes, stub_bytes);

        assert_eq!(
            body["claims"],
            json!({
                "tee": "sev-snp",
                "measurement": null,
                "tcb": {
                    "bootloader": null,
                    "snp": null,
                    "microcode": null,
                    "tee": null,
                    "fmc": null,
                },
                "workload": {
                    "container_name": null,
                    "image_reference_attested": null,
                    "image_digest_attested": null,
                    "namespace": null,
                    "service_account": null,
                    "init_data_hash": null,
                },
                "source": "aa_token",
            })
        );
        assert_eq!(
            body["claims_meta"],
            json!({
                "aa_token_error": null,
                "aa_token_measurement": null,
                "aa_token_measurement_matches_evidence": null,
                "aa_token_measurement_mismatch": false,
            })
        );
        assert_eq!(
            body["identity"],
            json!({
                "attested": {
                    "image_reference": null,
                    "image_digest": null,
                    "namespace": null,
                    "service_account": null,
                    "init_data_hash": null,
                    "source": "aa_token",
                }
            })
        );
        assert_eq!(
            body["server_verification"],
            json!({
                "verdict": "inconclusive",
                "policy_sha256": null,
                "checks": {
                    "nonce_supplied": true,
                    "attested_digest_present": false,
                    "configured_digest_present": false,
                    "attested_matches_configured": null,
                },
                "reasons": [],
                "warnings": ["attested_digest_missing"],
                "note": "Clients must still verify evidence signatures, cert chain, TCB, and nonce binding.",
            })
        );
        assert_eq!(
            body["policy"],
            json!({"url": null, "sha256": null, "signature_url": null})
        );
        assert_eq!(
            body["endorsements"],
            json!({
                "cert_chain": {"url": null, "fetch_by_client": true},
                "tcb_info": {"url": null, "fetch_by_client": true},
            })
        );
    }

    #[tokio::test]
    async fn proof_bundle_v1_requests_are_paced_by_quote_interval() {
        let fixture = crate::proof_test_support::ProofFixture::new().await;
        let state = fixture.state();
        let nonce = [0x11; 32];
        let nonce_b64 = URL_SAFE_NO_PAD.encode(nonce);
        let request = |nonce_b64: &str| {
            let mut headers = HeaderMap::new();
            headers.insert(header::HOST, HeaderValue::from_static("app.example"));
            proof_bundle(
                State(state.clone()),
                ConnectInfo("127.0.0.1:44000".parse::<SocketAddr>().unwrap()),
                headers,
                RawQuery(Some(format!("nonce={nonce_b64}"))),
            )
        };

        let first = request(&nonce_b64).await;
        assert_eq!(first.status(), StatusCode::OK);
        let second = request(&nonce_b64).await;
        assert_eq!(second.status(), StatusCode::OK);

        let calls = fixture.evidence_calls();
        assert_eq!(calls.len(), 2);
        // Stub hits trail turn starts by a few ms of local work; the floor
        // still sits far above the unpaced gap.
        assert!(
            calls[1].1 - calls[0].1
                >= crate::quote_pacer::QUOTE_INTERVAL - Duration::from_millis(20)
        );
    }

    #[tokio::test]
    async fn proof_bundle_v1_waits_for_a_held_quote_turn() {
        let fixture = crate::proof_test_support::ProofFixture::new().await;
        let state = fixture.state();
        let nonce = [0x11; 32];
        let nonce_b64 = URL_SAFE_NO_PAD.encode(nonce);
        let turn = state
            .proof
            .pacer
            .turn(QuoteKind::Batch, QUOTE_WAIT)
            .await
            .expect("quote turn");
        let call_offset = fixture.evidence_calls().len();

        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, HeaderValue::from_static("app.example"));
        let mut pending = tokio::spawn(proof_bundle(
            State(state.clone()),
            ConnectInfo("127.0.0.1:44000".parse::<SocketAddr>().unwrap()),
            headers,
            RawQuery(Some(format!("nonce={nonce_b64}"))),
        ));
        let early = tokio::time::timeout(Duration::from_millis(300), &mut pending).await;
        assert!(
            early.is_err(),
            "request reached the quote while a turn was held"
        );
        assert_eq!(fixture.evidence_calls().len(), call_offset);

        drop(turn);
        let response = tokio::time::timeout(Duration::from_secs(10), pending)
            .await
            .expect("request timed out after the turn was dropped")
            .expect("request task panicked");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(fixture.evidence_calls().len(), call_offset + 1);
    }

    #[tokio::test]
    async fn attestation_waits_for_a_held_quote_turn() {
        let signal_dir = test_signal_dir("attestation-quote-turn");
        let api_server = spawn_test_api_server(
            owner_escrow_secret_json(None, None),
            json!({}),
            HashMap::new(),
        )
        .await;
        let state = build_state_with_mode(&signal_dir.path, "level1", api_server.base_url(), None);
        let turn = state
            .proof
            .pacer
            .turn(QuoteKind::Batch, QUOTE_WAIT)
            .await
            .expect("quote turn");
        let nonce = [0x31; 32];
        let leaf_spki_sha256 = [0x42; 32];

        let mut pending = tokio::spawn(attestation(
            State(state.clone()),
            Query(AttestationQuery {
                nonce: Some(BASE64_STANDARD.encode(nonce)),
                runtime_data: None,
                leaf_spki_sha256: Some(test_hex_lower(&leaf_spki_sha256)),
                domain: Some("app.example.com".to_string()),
            }),
        ));
        let early = tokio::time::timeout(Duration::from_millis(300), &mut pending).await;
        assert!(
            early.is_err(),
            "attestation reached the quote while a turn was held"
        );

        drop(turn);
        let response = tokio::time::timeout(Duration::from_secs(10), pending)
            .await
            .expect("request timed out after the turn was dropped")
            .expect("request task panicked");
        assert_eq!(response.status(), StatusCode::OK);
    }
}
