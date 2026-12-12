/// KBS resource fetch and per-path caching.
///
/// Ports Python's KBS resource handling: cache read/write with per-path TTL
/// and error caching. Resource reads use the local AA/CDH passthrough so the
/// caller receives plaintext resource bytes rather than KBS-wrapped ciphertext.
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::time::Instant;

use crate::attestation::fetch_kbs_bearer_token;
use crate::ownership::{utc_now, OwnershipError};
use crate::receipts::{ReceiptType, SignReceiptRequest};

pub struct KbsCacheEntry {
    pub body: Vec<u8>,
    pub content_type: String,
    pub status: u16,
    pub expires_at: Instant,
    pub error: Option<Value>,
    pub error_until: Instant,
}

type CachedResourceBody = (Vec<u8>, String, u16);
type CachedResourceLookup = (Option<CachedResourceBody>, Option<Value>);

impl KbsCacheEntry {
    /// Returns true if the cache entry has valid (non-expired) content.
    pub fn is_valid(&self) -> bool {
        Instant::now() < self.expires_at && !self.body.is_empty()
    }

    /// Returns true if there is a cached error that hasn't expired.
    pub fn has_valid_error(&self) -> bool {
        self.error.is_some() && Instant::now() < self.error_until
    }
}

fn cdh_resource_base(aa_token_url: &str, aa_evidence_url: &str) -> String {
    if let Some((base, _)) = aa_token_url.split_once("/aa/token") {
        return format!("{}/cdh/resource", base.trim_end_matches('/'));
    }

    if let Some((base, _)) = aa_evidence_url.split_once("/aa/evidence") {
        return format!("{}/cdh/resource", base.trim_end_matches('/'));
    }

    "http://127.0.0.1:8006/cdh/resource".to_string()
}

/// Check cache for a resource entry. Returns (entry_body_data, error_payload).
/// Both None means cache miss.
fn cached_resource_entry(
    cache: &mut std::collections::HashMap<String, KbsCacheEntry>,
    cache_key: &str,
) -> CachedResourceLookup {
    if let Some(entry) = cache.get(cache_key) {
        if entry.is_valid() {
            return (
                Some((entry.body.clone(), entry.content_type.clone(), entry.status)),
                None,
            );
        }
        if entry.has_valid_error() {
            return (None, entry.error.clone());
        }
        // Expired -- remove
        cache.remove(cache_key);
    }
    (None, None)
}

/// Store a successful resource fetch in the cache.
fn store_resource_success(
    cache: &mut std::collections::HashMap<String, KbsCacheEntry>,
    cache_key: &str,
    body: Vec<u8>,
    content_type: String,
    status: u16,
    cache_seconds: f64,
) {
    let ttl = cache_seconds.max(0.0);
    if ttl <= 0.0 {
        cache.remove(cache_key);
        return;
    }
    cache.insert(
        cache_key.to_string(),
        KbsCacheEntry {
            body,
            content_type,
            status,
            expires_at: Instant::now() + Duration::from_secs_f64(ttl),
            error: None,
            error_until: Instant::now(),
        },
    );
}

/// Store an error for a resource fetch in the cache.
fn store_resource_error(
    cache: &mut std::collections::HashMap<String, KbsCacheEntry>,
    cache_key: &str,
    error_payload: Value,
    failure_cache_seconds: f64,
) {
    let ttl = failure_cache_seconds.max(0.0);
    if ttl <= 0.0 {
        cache.remove(cache_key);
        return;
    }
    cache.insert(
        cache_key.to_string(),
        KbsCacheEntry {
            body: Vec::new(),
            content_type: String::new(),
            status: 0,
            expires_at: Instant::now(),
            error: Some(error_payload),
            error_until: Instant::now() + Duration::from_secs_f64(ttl),
        },
    );
}

/// Per-call-site retry budget for `fetch_kbs_resource` transport failures.
///
/// `Bridged` is the owner-seed availability budget: one
/// `kbs_resource_fetch_deadline_seconds` deadline shared by every fetch of
/// a single `load_owner_seed_material` call (the encrypted and the sealed
/// read together), so a mid-roll KBS blip is bridged instead of latching.
/// `Single` is the status-poll and CDH-passthrough budget: one attempt, no
/// retry — those paths must not inherit the bridged window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchRetryBudget {
    Bridged,
    Single,
}

impl FetchRetryBudget {
    /// Resolve this budget into the retry deadline for ONE load call. The
    /// caller resolves once and passes the same deadline to every fetch of
    /// that load, so the worst case is +deadline per load, not per fetch.
    ///
    /// Non-finite knob values (NaN/inf parse from the environment and would
    /// panic `Duration::from_secs_f64`) fall back to the default: an
    /// invalid setting must degrade to a bounded window, never crash the
    /// proxy before it binds its listener.
    pub fn resolve(self, config: &crate::config::Config) -> Option<tokio::time::Instant> {
        match self {
            Self::Bridged => Some(
                tokio::time::Instant::now()
                    + std::time::Duration::from_secs_f64(finite_secs_fallback(
                        config.kbs_resource_fetch_deadline_seconds,
                        DEFAULT_KBS_RESOURCE_FETCH_DEADLINE_SECONDS,
                    )),
            ),
            Self::Single => None,
        }
    }
}

/// The default fetch window: the issue's documented ~60 s trustee-roll span.
const DEFAULT_KBS_RESOURCE_FETCH_DEADLINE_SECONDS: f64 = 60.0;
/// The default inter-attempt sleep.
const DEFAULT_KBS_RESOURCE_FETCH_RETRY_SLEEP_SECONDS: f64 = 2.0;

/// A non-finite (NaN/±inf) seconds value is invalid input: fall back to the
/// knob's default instead of panicking `Duration::from_secs_f64`.
fn finite_secs_fallback(value: f64, fallback: f64) -> f64 {
    if value.is_finite() {
        value.max(0.0)
    } else {
        fallback
    }
}

// Sanity bound only: the deadline governs the loop; this keeps a
// sleep-0 misconfiguration from hot-looping a single call indefinitely.
const KBS_RESOURCE_FETCH_MAX_ATTEMPTS: u32 = 64;

/// Fetch a KBS resource by path.
/// Holds the write lock across the entire fetch (matching Python's RESOURCE_FETCH_LOCK).
/// Returns Ok((body, content_type, status)) or Err((http_status, error_json)).
///
/// `retry_deadline` is the per-call-site budget resolved by
/// `FetchRetryBudget::resolve` (None = single attempt). Transport-class
/// failures retry while the deadline is ahead; HTTP statuses are never
/// retried (the caller owns status semantics). Transport-class failures
/// (the send error and a reset mid-body) are never written to the failure
/// cache: a mid-roll blip must not poison the 30 s window.
pub async fn fetch_kbs_resource(
    state: &crate::AppState,
    cache_key: &str,
    retry_deadline: Option<tokio::time::Instant>,
) -> Result<(Vec<u8>, String, u16), (u16, Value)> {
    let mut cache = state.kbs_resource_cache.write().await;

    // Check cache first
    let (cached_success, cached_error) = cached_resource_entry(&mut cache, cache_key);
    if let Some((body, content_type, status)) = cached_success {
        return Ok((body, content_type, status));
    }
    if let Some(error) = cached_error {
        return Err((502, error));
    }

    let resource_url = format!(
        "{}/{}",
        cdh_resource_base(&state.config.aa_token_url, &state.config.aa_evidence_url)
            .trim_end_matches('/'),
        cache_key
    );

    // Transport failures are the mid-roll KBS window: a trustee roll
    // restarts KBS and one blip otherwise latches as a permanent fetch
    // failure (its 30 s failure-cache entry then answers every caller).
    // Deadline-bound, not attempt-bound: the issue's roll window is ~60 s
    // and a fixed small attempt count only bridges seconds of churn. HTTP
    // statuses are never retried here (the caller owns status semantics),
    // mirroring the probe's gate. The first error's class is kept: the
    // last attempt's can look transient even when the failure is a
    // permanent misconfig.
    let mut transport_first_error: Option<String> = None;
    let mut attempt: u32 = 0;
    let response = loop {
        attempt += 1;
        let result = state
            .http_client
            .get(&resource_url)
            .header("Accept", "application/octet-stream")
            .timeout(Duration::from_secs(20))
            .send()
            .await;
        match result {
            Ok(response) => break response,
            // Transport-class send error: retry within the budget.
            Err(e) if !e.is_status() => {
                if transport_first_error.is_none() {
                    transport_first_error = Some(e.to_string());
                }
                let retry = attempt < KBS_RESOURCE_FETCH_MAX_ATTEMPTS
                    && retry_deadline
                        .is_some_and(|deadline| tokio::time::Instant::now() < deadline);
                if retry {
                    tokio::time::sleep(Duration::from_secs_f64(finite_secs_fallback(
                        state.config.kbs_resource_fetch_retry_sleep_seconds,
                        DEFAULT_KBS_RESOURCE_FETCH_RETRY_SLEEP_SECONDS,
                    )))
                    .await;
                    continue;
                }
                let first = transport_first_error.as_deref().unwrap_or("");
                let error_payload = json!({
                    "error": "kbs_resource_unreachable",
                    "detail": format!("attempts={attempt} first=({first}) last=({e})"),
                    "resource_url": resource_url,
                    "timestamp": utc_now(),
                });
                // Never cached: transport failures are the blip class the
                // failure cache exists to NOT amplify — an immediate
                // re-read re-attempts upstream instead of being served the
                // stale 502 for 30 s.
                return Err((502, error_payload));
            }
            // A status-carrying send error keeps the existing shape and the
            // failure cache: it is an upstream answer, not a blip.
            Err(e) => {
                let status = e.status().map(|s| s.as_u16());
                let mut error_payload = json!({
                    "error": "kbs_resource_http_error",
                    "detail": e.to_string(),
                    "resource_url": resource_url,
                    "timestamp": utc_now(),
                });
                if let Some(status) = status {
                    error_payload["upstream_status"] = json!(status);
                }
                error_payload["upstream_body"] = json!(e.to_string());
                store_resource_error(
                    &mut cache,
                    cache_key,
                    error_payload.clone(),
                    state.config.kbs_resource_failure_cache_seconds,
                );
                return Err((502, error_payload));
            }
        }
    };

    let upstream_status = response.status().as_u16();
    let content_type = response
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/octet-stream")
        .to_string();

    if upstream_status != 200 {
        let error_body = response.text().await.unwrap_or_default();
        let error_payload = json!({
            "error": "kbs_resource_non_200",
            "upstream_status": upstream_status,
            "upstream_body": error_body,
            "resource_url": resource_url,
            "timestamp": utc_now(),
        });
        store_resource_error(
            &mut cache,
            cache_key,
            error_payload.clone(),
            state.config.kbs_resource_failure_cache_seconds,
        );
        return Err((502, error_payload));
    }

    match response.bytes().await {
        Ok(body) => {
            let body_vec = body.to_vec();
            store_resource_success(
                &mut cache,
                cache_key,
                body_vec.clone(),
                content_type.clone(),
                200,
                state.config.kbs_resource_cache_seconds,
            );
            Ok((body_vec, content_type, 200))
        }
        Err(e) => {
            let error_payload = json!({
                "error": "kbs_resource_http_error",
                "detail": e.to_string(),
                "resource_url": resource_url,
                "timestamp": utc_now(),
            });
            // A reset mid-body is the same transport blip class as a failed
            // send: never written to the failure cache (the 30 s window
            // must not amplify a mid-roll reset).
            Err((502, error_payload))
        }
    }
}

/// Probe the direct KBS resource endpoint with bearer auth and return its HTTP status.
/// This is used to classify CDH passthrough failures for owner-seed reads without
/// relying on AA/CDH's current "500 for missing resource" behavior.
const KBS_PROBE_SEND_TOTAL_DEADLINE_S: u64 = 30;
pub async fn probe_direct_kbs_resource_status(
    state: &crate::AppState,
    resource_path: &str,
) -> Result<u16, OwnershipError> {
    let token = fetch_kbs_bearer_token(state)
        .await
        .map_err(|e| OwnershipError::Store(format!("kbs_token_unavailable:{e}")))?;

    let resource_url = format!(
        "{}/{}",
        state.config.kbs_resource_url.trim_end_matches('/'),
        resource_path.trim_start_matches('/'),
    );

    // Transport failures are the mid-roll KBS window: a trustee roll restarts
    // KBS and one blip otherwise latches as a permanent probe failure. Bounded
    // retries bridge a pod restart; HTTP statuses are never retried here (the
    // caller owns status semantics). All transport error classes retry: the
    // observed churn signature is mid-request reset (`error sending request`),
    // and refused/timeout share the window. The total deadline bounds the
    // hanging-KBS shape (each attempt can burn its 20s request timeout) and the
    // permanent-misconfig burn.
    // shortcut: bridges ~20s of fast-failure churn at the defaults; a longer
    // roll still latches, until the caller's re-probe half lands (the deeper fix)
    let deadline = tokio::time::Instant::now()
        + std::time::Duration::from_secs(KBS_PROBE_SEND_TOTAL_DEADLINE_S);
    let mut attempt = 0_u32;
    let mut first_err: Option<String> = None;
    let response = loop {
        attempt += 1;
        match state
            .http_client
            .get(&resource_url)
            .header("Authorization", format!("Bearer {token}"))
            .header("Accept", "application/octet-stream")
            .timeout(std::time::Duration::from_secs(20))
            .send()
            .await
        {
            Ok(response) => break response,
            Err(err)
                if attempt < state.config.kbs_probe_send_attempts
                    && tokio::time::Instant::now() < deadline =>
            {
                first_err.get_or_insert_with(|| err.to_string());
                tokio::time::sleep(std::time::Duration::from_secs_f64(
                    state.config.kbs_probe_send_retry_sleep_seconds.max(0.0),
                ))
                .await;
            }
            Err(err) => {
                // keep the first error's class too: the last attempt's can look
                // transient even when the failure is a permanent misconfig
                let first = first_err.unwrap_or_else(|| err.to_string());
                return Err(OwnershipError::Store(format!(
                    "kbs_resource_probe_failed:attempts={attempt} first=({first}) last=({err})"
                )));
            }
        }
    };

    Ok(response.status().as_u16())
}

/// Probe with one session-refresh retry. A 401 from the KBS means the
/// cached AA token was minted against a KBS instance that no longer
/// exists (trustee rolls restart the KBS and its in-memory sessions):
/// invalidate the token cache, re-attest, and probe once more before the
/// caller maps the status to a terminal ownership error.
///
/// Only 401 triggers the refresh. In the KBS error mapping
/// (kbs/src/error.rs) the ONLY 400 is `ParsePolicyError` — a policy
/// publication/parse failure, where re-attesting cannot help; that case
/// stays a plain status for the caller to latch as a re-probeable
/// environmental error (retrying later is the correct recovery, since
/// publication settles after a roll).
pub async fn probe_direct_kbs_resource_status_with_session_refresh(
    state: &crate::AppState,
    resource_path: &str,
) -> Result<u16, OwnershipError> {
    let status = probe_direct_kbs_resource_status(state, resource_path).await?;
    if status != 401 {
        return Ok(status);
    }
    state.aa_token_cache.write().await.invalidate();
    probe_direct_kbs_resource_status(state, resource_path).await
}

/// Evict a cached KBS resource entry after a write or delete.
/// This ensures read-after-write consistency for paths that were
/// modified via the workload-resource endpoint.
pub async fn evict_kbs_cache_entry(state: &crate::AppState, cache_key: &str) {
    let mut cache = state.kbs_resource_cache.write().await;
    cache.remove(cache_key);
}

/// Derive the workload-resource base URL from kbs_resource_url.
/// Replaces the trailing `/resource` segment with `/workload-resource`.
/// E.g. "http://host:8080/kbs/v0/resource" -> "http://host:8080/kbs/v0/workload-resource"
fn workload_resource_base(kbs_resource_url: &str) -> String {
    let base = kbs_resource_url.trim_end_matches('/');
    if let Some(stripped) = base.strip_suffix("/resource") {
        format!("{stripped}/workload-resource")
    } else {
        format!("{base}/workload-resource")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkloadResourceWriteMode {
    Create,
    Replace,
}

/// A workload-resource 404, or DELETE's 412 with `If-Match: *`, means absent.
/// Prerequisite failures and other upstream errors do not establish erasure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WorkloadResourceOutcome {
    Applied,
    NotFound,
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

fn decode_hex_32(value: &str) -> Result<[u8; 32], OwnershipError> {
    if value.len() != 64 {
        return Err(OwnershipError::Store(
            "receipt_pubkey_sha256_invalid_length".to_string(),
        ));
    }
    let mut out = [0u8; 32];
    for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
        let high = hex_nibble(pair[0])
            .ok_or_else(|| OwnershipError::Store("receipt_pubkey_sha256_invalid".to_string()))?;
        let low = hex_nibble(pair[1])
            .ok_or_else(|| OwnershipError::Store("receipt_pubkey_sha256_invalid".to_string()))?;
        out[index] = (high << 4) | low;
    }
    Ok(out)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn sign_workload_receipt(
    state: &crate::AppState,
    receipt_type: ReceiptType,
    resource_path: &str,
    value: Option<&[u8]>,
) -> Result<Value, OwnershipError> {
    let new_value_sha256 = value.map(|bytes| hex_lower(&Sha256::digest(bytes)));
    let response = state
        .receipt_signer
        .sign(SignReceiptRequest {
            receipt_type,
            app_id: state.config.instance_id.clone(),
            resource_path: Some(resource_path.to_string()),
            from_mode: None,
            to_mode: None,
            attestation_quote_sha256: None,
            new_value_sha256,
            timestamp: None,
        })
        .map_err(|err| OwnershipError::Store(format!("receipt_sign_failed:{err}")))?;
    let mut envelope = serde_json::to_value(response)
        .map_err(|err| OwnershipError::Store(format!("receipt_encode_failed:{err}")))?;
    if let Some(bytes) = value {
        envelope["value"] = json!(BASE64_STANDARD.encode(bytes));
    }
    Ok(envelope)
}

fn receipt_attestation_runtime_data(envelope: &Value) -> Result<String, OwnershipError> {
    let pubkey_sha256 = envelope
        .pointer("/receipt/pubkey_sha256")
        .and_then(|value| value.as_str())
        .ok_or_else(|| OwnershipError::Store("receipt_pubkey_sha256_missing".to_string()))?;
    decode_hex_32(pubkey_sha256)?;
    Ok(pubkey_sha256.to_ascii_lowercase())
}

fn receipt_attestation_tee(profile: &str) -> &'static str {
    let profile = profile.to_ascii_lowercase();
    if profile.contains("snp") {
        "snp"
    } else if profile.contains("tdx") {
        "tdx"
    } else if profile.contains("sgx") {
        "sgx"
    } else {
        "snp"
    }
}

async fn attach_receipt_attestation(
    state: &crate::AppState,
    envelope: &mut Value,
) -> Result<(), OwnershipError> {
    let runtime_data = receipt_attestation_runtime_data(envelope)?;
    let evidence_url = format!(
        "{}?runtime_data={runtime_data}",
        state.config.aa_evidence_url
    );
    let response = state
        .http_client
        .get(&evidence_url)
        .header("Accept", "application/json")
        .timeout(std::time::Duration::from_secs(20))
        .send()
        .await
        .map_err(|err| OwnershipError::Store(format!("receipt_attestation_fetch_failed:{err}")))?;
    let status = response.status();
    let evidence: Value = response.json().await.map_err(|err| {
        OwnershipError::Store(format!("receipt_attestation_decode_failed:{status}:{err}"))
    })?;
    if !status.is_success() {
        return Err(OwnershipError::Store(format!(
            "receipt_attestation_non_200:{}:{}",
            status.as_u16(),
            evidence
        )));
    }
    envelope["receipt_attestation"] = json!({
        "tee": receipt_attestation_tee(&state.config.attestation_profile),
        "runtime_data": runtime_data,
        "evidence": evidence,
    });
    Ok(())
}

async fn send_workload_resource_request(
    state: &crate::AppState,
    operation: &str,
    build_request: impl Fn(&str) -> reqwest::RequestBuilder,
) -> Result<WorkloadResourceOutcome, OwnershipError> {
    const MAX_ATTEMPTS: u32 = 3;
    const RETRY_DELAY: Duration = Duration::from_secs(1);

    // Independent retry budgets: availability-class retries (503 while the
    // KBS restarts) share MAX_ATTEMPTS, while the session-refresh retry
    // (a stale bearer after the roll) has its own single allowance — a
    // roll that answers 503s while starting and then a session-flavored
    // 401 once ready must not exhaust the session budget first.
    let mut availability_retries = 0;
    let mut session_refreshed = false;
    loop {
        // Fetch (or reuse the cached) bearer per attempt: a session-flavored
        // 401 invalidates the cache and the next attempt re-attests against
        // the current KBS. Authorization denials and unrecognized 401s stay
        // terminal.
        let token = fetch_kbs_bearer_token(state)
            .await
            .map_err(|e| OwnershipError::Store(format!("kbs_token_unavailable:{e}")))?;
        let response = build_request(&token)
            .send()
            .await
            .map_err(|e| OwnershipError::Store(format!("kbs_workload_{operation}_failed:{e}")))?;
        let status = response.status();
        if status.is_success() {
            return Ok(WorkloadResourceOutcome::Applied);
        }
        if status.as_u16() == 404 || (operation == "delete" && status.as_u16() == 412) {
            return Ok(WorkloadResourceOutcome::NotFound);
        }
        if status.as_u16() == 401 {
            if !session_refreshed && stale_session_401(response).await {
                session_refreshed = true;
                state.aa_token_cache.write().await.invalidate();
                continue;
            }
            return Err(OwnershipError::Store(format!(
                "kbs_workload_{operation}_non_200:401:"
            )));
        }
        if status.as_u16() != 503 || availability_retries + 1 >= MAX_ATTEMPTS {
            return Err(OwnershipError::Store(format!(
                "kbs_workload_{operation}_non_200:{}:",
                status.as_u16()
            )));
        }
        availability_retries += 1;
        tokio::time::sleep(RETRY_DELAY).await;
    }
}

/// Whether a workload-resource 401 is a stale-session signal (the KBS
/// error body's machine-readable `error_type` names a token/session
/// failure) rather than an authorization denial. Both map to HTTP 401
/// (`kbs/src/error.rs` sends every auth error and `PolicyDeny` to
/// Unauthorized); denials and unrecognized bodies stay terminal — only a
/// clearly session-flavored failure triggers the invalidation + re-attest
/// retry, so a policy denial is never retried.
async fn stale_session_401(response: reqwest::Response) -> bool {
    let error_type = response
        .json::<serde_json::Value>()
        .await
        .ok()
        .and_then(|body| {
            body.get("error_type")
                .and_then(|value| value.as_str())
                .map(str::to_string)
        });
    match error_type.as_deref() {
        Some(error_type) => error_type.contains("Token") || error_type.contains("Session"),
        None => false,
    }
}

/// Write ciphertext to KBS via the workload-resource endpoint.
/// Uses PUT /kbs/v0/workload-resource/{resource_path} with Bearer token auth.
pub async fn put_kbs_workload_resource(
    state: &crate::AppState,
    resource_path: &str,
    body: &[u8],
    mode: WorkloadResourceWriteMode,
) -> Result<(), OwnershipError> {
    let mut envelope = sign_workload_receipt(state, ReceiptType::Rekey, resource_path, Some(body))?;
    attach_receipt_attestation(state, &mut envelope).await?;
    let workload_url = format!(
        "{}/{resource_path}",
        workload_resource_base(&state.config.kbs_resource_url)
    );

    let outcome = send_workload_resource_request(state, "put", |token| {
        let request = state
            .http_client
            .put(&workload_url)
            .header("Authorization", format!("Bearer {token}"))
            .timeout(std::time::Duration::from_secs(20));
        match mode {
            WorkloadResourceWriteMode::Create => {
                request.header("If-None-Match", "*").json(&envelope)
            }
            WorkloadResourceWriteMode::Replace => request.header("If-Match", "*").json(&envelope),
        }
    })
    .await?;
    if outcome == WorkloadResourceOutcome::NotFound {
        // A 404 on PUT is not a completed outcome; keep the historical error shape.
        return Err(OwnershipError::Store(
            "kbs_workload_put_non_200:404:".to_string(),
        ));
    }
    // Evict cached entry to ensure read-after-write consistency
    evict_kbs_cache_entry(state, resource_path).await;
    Ok(())
}

/// Delete ciphertext from KBS via the workload-resource endpoint.
/// Uses DELETE /kbs/v0/workload-resource/{resource_path} with Bearer token auth.
///
/// Returns `Ok(true)` when this call erased the resource and `Ok(false)` when
/// the resource was already absent (DELETE's own 404 or conditional 412).
/// `If-Match: *` fails when the resource does not exist.
/// Anything failing before the DELETE is issued (token, receipt attestation)
/// and any other upstream status is a hard `Err`: only the DELETE's own
/// response can prove the resource is gone.
pub async fn delete_kbs_workload_resource(
    state: &crate::AppState,
    resource_path: &str,
) -> Result<bool, OwnershipError> {
    let mut envelope = sign_workload_receipt(state, ReceiptType::Teardown, resource_path, None)?;
    attach_receipt_attestation(state, &mut envelope).await?;
    let workload_url = format!(
        "{}/{resource_path}",
        workload_resource_base(&state.config.kbs_resource_url)
    );

    let erased = matches!(
        send_workload_resource_request(state, "delete", |token| {
            state
                .http_client
                .delete(&workload_url)
                .header("Authorization", format!("Bearer {token}"))
                .header("If-Match", "*")
                .json(&envelope)
                .timeout(std::time::Duration::from_secs(20))
        })
        .await?,
        WorkloadResourceOutcome::Applied
    );
    // Evict the cached entry on both outcomes: whether this call erased the
    // resource or a prior attempt did, the resource is absent and cached seed
    // material must not survive a completed teardown.
    evict_kbs_cache_entry(state, resource_path).await;
    Ok(erased)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cdh_resource_base_from_aa_token_url() {
        let base = cdh_resource_base(
            "http://127.0.0.1:8006/aa/token?token_type=kbs",
            "http://127.0.0.1:8006/aa/evidence",
        );
        assert_eq!(base, "http://127.0.0.1:8006/cdh/resource");
    }

    #[test]
    fn test_cdh_resource_base_from_aa_evidence_url() {
        let base = cdh_resource_base(
            "http://invalid-token-url",
            "http://127.0.0.1:8006/aa/evidence",
        );
        assert_eq!(base, "http://127.0.0.1:8006/cdh/resource");
    }

    #[test]
    fn test_workload_resource_url_derivation() {
        let base =
            "http://kbs-service.trustee-operator-system.svc.cluster.local:8080/kbs/v0/resource";
        let derived = format!(
            "{}/default/test-owner/seed-encrypted",
            workload_resource_base(base)
        );
        assert_eq!(
            derived,
            "http://kbs-service.trustee-operator-system.svc.cluster.local:8080/kbs/v0/workload-resource/default/test-owner/seed-encrypted"
        );
    }

    #[test]
    fn test_workload_resource_url_derivation_no_trailing_resource() {
        let base = "http://kbs:8080/kbs/v0/custom";
        let derived = format!("{}/default/owner/seed", workload_resource_base(base));
        assert_eq!(
            derived,
            "http://kbs:8080/kbs/v0/custom/workload-resource/default/owner/seed"
        );
    }

    #[test]
    fn test_workload_resource_url_derivation_trailing_slash() {
        let base =
            "http://kbs-service.trustee-operator-system.svc.cluster.local:8080/kbs/v0/resource/";
        let derived = format!(
            "{}/default/test-owner/seed-sealed",
            workload_resource_base(base)
        );
        assert_eq!(
            derived,
            "http://kbs-service.trustee-operator-system.svc.cluster.local:8080/kbs/v0/workload-resource/default/test-owner/seed-sealed"
        );
    }

    #[test]
    fn receipt_attestation_runtime_data_is_receipt_pubkey_hash_hex() {
        let pubkey_hash = [0x42u8; 32];
        let envelope = json!({
            "receipt": {
                "pubkey_sha256": hex_lower(&pubkey_hash),
            }
        });

        assert_eq!(
            receipt_attestation_runtime_data(&envelope).unwrap(),
            hex_lower(&pubkey_hash)
        );
    }

    #[test]
    fn test_cache_entry_valid() {
        let entry = KbsCacheEntry {
            body: vec![1, 2, 3],
            content_type: "application/octet-stream".to_string(),
            status: 200,
            expires_at: Instant::now() + Duration::from_secs(60),
            error: None,
            error_until: Instant::now(),
        };
        assert!(entry.is_valid());
        assert!(!entry.has_valid_error());
    }

    #[test]
    fn test_cache_entry_expired() {
        let entry = KbsCacheEntry {
            body: vec![1, 2, 3],
            content_type: "application/octet-stream".to_string(),
            status: 200,
            // Already expired (in the past)
            expires_at: Instant::now() - Duration::from_secs(1),
            error: None,
            error_until: Instant::now(),
        };
        assert!(!entry.is_valid());
    }

    #[test]
    fn test_cache_entry_with_error() {
        let entry = KbsCacheEntry {
            body: Vec::new(),
            content_type: String::new(),
            status: 0,
            expires_at: Instant::now(),
            error: Some(json!({"error": "test_error"})),
            error_until: Instant::now() + Duration::from_secs(60),
        };
        assert!(!entry.is_valid());
        assert!(entry.has_valid_error());
    }

    #[tokio::test]
    async fn test_evict_kbs_cache_entry() {
        use crate::attestation::AaTokenCache;
        use crate::config::Config;
        use crate::ownership::OwnershipGuard;
        use std::sync::Arc;
        use tokio::sync::RwLock;

        let config = Config::from_env_for_test();
        let signal_dir = std::env::temp_dir().join(format!(
            "attestation-proxy-kbs-evict-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&signal_dir).unwrap();

        let cache_map = {
            let mut m = std::collections::HashMap::new();
            m.insert(
                "default/test-owner/seed-encrypted".to_string(),
                KbsCacheEntry {
                    body: vec![1, 2, 3],
                    content_type: "application/octet-stream".to_string(),
                    status: 200,
                    expires_at: Instant::now() + Duration::from_secs(300),
                    error: None,
                    error_until: Instant::now(),
                },
            );
            m
        };

        let state = crate::AppState {
            config: Arc::new(config),
            http_client: reqwest::Client::new(),
            aa_token_cache: Arc::new(RwLock::new(AaTokenCache::new())),
            kbs_resource_cache: Arc::new(RwLock::new(cache_map)),
            ownership: Arc::new(OwnershipGuard::new_with_signal_dir(
                "level1".to_string(),
                signal_dir.clone(),
            )),
            bootstrap_challenges: Arc::new(
                std::sync::Mutex::new(std::collections::VecDeque::new()),
            ),
            receipt_signer: Arc::new(crate::receipts::ReceiptSigner::ephemeral()),
            tls_leaf_spki_sha256: [0u8; 32],
            proof: Default::default(),
        };

        // Verify entry exists before eviction
        assert!(state
            .kbs_resource_cache
            .read()
            .await
            .contains_key("default/test-owner/seed-encrypted"));

        // Evict
        evict_kbs_cache_entry(&state, "default/test-owner/seed-encrypted").await;

        // Verify entry is gone
        assert!(!state
            .kbs_resource_cache
            .read()
            .await
            .contains_key("default/test-owner/seed-encrypted"));

        // Evicting a non-existent key should not panic
        evict_kbs_cache_entry(&state, "default/nonexistent/path").await;

        let _ = std::fs::remove_dir_all(&signal_dir);
    }

    #[test]
    fn test_cache_entry_expired_error() {
        let entry = KbsCacheEntry {
            body: Vec::new(),
            content_type: String::new(),
            status: 0,
            expires_at: Instant::now(),
            error: Some(json!({"error": "test_error"})),
            error_until: Instant::now() - Duration::from_secs(1),
        };
        assert!(!entry.is_valid());
        assert!(!entry.has_valid_error());
    }

    #[tokio::test]
    async fn probe_retries_transport_failures_bounded() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        // A KBS mid-roll: accepts TCP and drops it (refused/reset shape).
        // The accept counter proves the retry count exactly, no timing.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind drop listener");
        let addr = listener.local_addr().expect("drop listener addr");
        let accepts = Arc::new(AtomicUsize::new(0));
        let accept_count = accepts.clone();
        let server = tokio::spawn(async move {
            loop {
                let (sock, _) = listener.accept().await.expect("accept");
                accept_count.fetch_add(1, Ordering::SeqCst);
                drop(sock); // reset: every probe send fails at transport
            }
        });

        // The AA serves tokens normally (only the resource endpoint churns).
        let aa_app = axum::Router::new().route(
            "/aa/token",
            axum::routing::get(|| async { axum::Json(serde_json::json!({ "token": "t" })) }),
        );
        let aa_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind aa mock");
        let aa_addr = aa_listener.local_addr().expect("aa mock addr");
        let aa_server = tokio::spawn(async move {
            axum::serve(aa_listener, aa_app)
                .await
                .expect("serve aa mock");
        });

        let mut config = crate::config::Config::from_env_for_test();
        config.aa_token_url = format!("http://{aa_addr}/aa/token");
        config.kbs_resource_url = format!("http://{addr}/kbs/v0/resource");
        config.kbs_probe_send_attempts = 5;
        config.kbs_probe_send_retry_sleep_seconds = 0.01;
        let state = crate::AppState {
            ownership: std::sync::Arc::new(crate::ownership::OwnershipGuard::new(
                "password".to_string(),
            )),
            config: std::sync::Arc::new(config),
            http_client: reqwest::Client::new(),
            aa_token_cache: std::sync::Arc::new(tokio::sync::RwLock::new(
                crate::attestation::AaTokenCache::new(),
            )),
            kbs_resource_cache: std::sync::Arc::new(tokio::sync::RwLock::new(
                std::collections::HashMap::new(),
            )),
            bootstrap_challenges: std::sync::Arc::new(std::sync::Mutex::new(
                std::collections::VecDeque::new(),
            )),
            receipt_signer: std::sync::Arc::new(crate::receipts::ReceiptSigner::ephemeral()),
            tls_leaf_spki_sha256: [0_u8; 32],
            proof: Default::default(),
        };

        let err = probe_direct_kbs_resource_status(&state, "default/o/seed-encrypted")
            .await
            .expect_err("transport failure must surface, not succeed");
        assert!(
            matches!(&err, OwnershipError::Store(msg) if msg.starts_with("kbs_resource_probe_failed:")),
            "unexpected error: {err:?}"
        );
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            5,
            "retries must be exactly the bounded attempts"
        );

        server.abort();
        aa_server.abort();
    }

    // A raw-TCP KBS stub for fetch transport-failure shapes the axum test
    // API server cannot produce: connection drops (reset) and then a valid
    // octet-stream response. The accept counter pins attempt counts without
    // timing assumptions.
    async fn read_request_head(sock: &mut tokio::net::TcpStream) -> std::io::Result<String> {
        use tokio::io::AsyncReadExt;
        let mut buf = [0_u8; 2048];
        let mut head = Vec::new();
        loop {
            let n = sock.read(&mut buf).await?;
            if n == 0 {
                return Ok(String::from_utf8_lossy(&head).to_string());
            }
            head.extend_from_slice(&buf[..n]);
            if head.windows(4).any(|w| w == b"\r\n\r\n") || head.len() > 16384 {
                return Ok(String::from_utf8_lossy(&head).to_string());
            }
        }
    }

    async fn write_simple_response(
        sock: &mut tokio::net::TcpStream,
        status_line: &str,
        body: &[u8],
    ) -> std::io::Result<()> {
        use tokio::io::AsyncWriteExt;
        let head = format!(
            "HTTP/1.1 {status_line}\r\ncontent-type: application/octet-stream\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
            body.len()
        );
        sock.write_all(head.as_bytes()).await?;
        sock.write_all(body).await?;
        Ok(())
    }

    type StubHandle = (
        std::net::SocketAddr,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
        tokio::task::JoinHandle<()>,
    );

    /// Drops every connection: the sustained-transport-outage shape.
    async fn spawn_drop_stub() -> StubHandle {
        spawn_drop_then_200_stub(usize::MAX).await
    }

    /// Drops the first `drops` connections, then serves 200 with a body: the
    /// mid-roll blip that settles (usize::MAX = never serve).
    async fn spawn_drop_then_200_stub(drops: usize) -> StubHandle {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind drop-then-serve stub");
        let addr = listener.local_addr().expect("stub addr");
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = hits.clone();
        let server = tokio::spawn(async move {
            let mut served = 0_usize;
            loop {
                let (mut sock, _) = listener.accept().await.expect("accept");
                served += 1;
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let _ = read_request_head(&mut sock).await;
                if served > drops {
                    let _ = write_simple_response(&mut sock, "200 OK", b"seed-material").await;
                }
                drop(sock); // else: reset mid-request
            }
        });
        (addr, hits, server)
    }

    /// Always answers the given HTTP status: the upstream-answer shape.
    async fn spawn_status_stub(status: u16, reason: &str) -> StubHandle {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind status stub");
        let addr = listener.local_addr().expect("stub addr");
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = hits.clone();
        let status = status.to_string();
        let reason = reason.to_string();
        let server = tokio::spawn(async move {
            loop {
                let (mut sock, _) = listener.accept().await.expect("accept");
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let _ = read_request_head(&mut sock).await;
                let status_line = format!("{status} {reason}");
                let _ = write_simple_response(&mut sock, &status_line, b"upstream-body").await;
                drop(sock);
            }
        });
        (addr, hits, server)
    }

    fn fetch_test_state(config: crate::config::Config) -> crate::AppState {
        crate::AppState {
            ownership: std::sync::Arc::new(crate::ownership::OwnershipGuard::new(
                "password".to_string(),
            )),
            config: std::sync::Arc::new(config),
            http_client: reqwest::Client::new(),
            aa_token_cache: std::sync::Arc::new(tokio::sync::RwLock::new(
                crate::attestation::AaTokenCache::new(),
            )),
            kbs_resource_cache: std::sync::Arc::new(tokio::sync::RwLock::new(
                std::collections::HashMap::new(),
            )),
            bootstrap_challenges: std::sync::Arc::new(std::sync::Mutex::new(
                std::collections::VecDeque::new(),
            )),
            receipt_signer: std::sync::Arc::new(crate::receipts::ReceiptSigner::ephemeral()),
            tls_leaf_spki_sha256: [0_u8; 32],
            proof: Default::default(),
        }
    }

    #[test]
    fn fetch_retry_knobs_fall_back_when_non_finite() {
        // `inf`/NaN parse from the environment; `from_secs_f64` would panic
        // on them. An invalid setting must degrade to a bounded window,
        // never crash the proxy (resolve runs before the listener binds).
        let mut config = crate::config::Config::from_env_for_test();
        for invalid in [f64::INFINITY, f64::NEG_INFINITY, f64::NAN] {
            config.kbs_resource_fetch_deadline_seconds = invalid;
            let deadline = FetchRetryBudget::Bridged
                .resolve(&config)
                .expect("Bridged must always resolve to a deadline");
            let budget = deadline
                .saturating_duration_since(tokio::time::Instant::now())
                .as_secs_f64();
            assert!(
                budget.is_finite() && budget > 0.0 && budget <= 60.0,
                "a non-finite deadline knob falls back to the bounded default (found {budget})"
            );
            assert!(
                FetchRetryBudget::Single.resolve(&config).is_none(),
                "Single never resolves a deadline"
            );
        }
    }

    #[tokio::test]
    async fn fetch_retries_transport_failures_then_succeeds() {
        use std::sync::atomic::Ordering;

        // A mid-roll KBS that settles: three dropped connections, then the
        // resource serves. The accept counter proves the attempt count
        // exactly, no timing assumptions (test defaults: 0.5 s deadline,
        // 0.01 s sleep — the budget bridges the blip, not the deadline).
        let (addr, hits, server) = spawn_drop_then_200_stub(3).await;
        let mut config = crate::config::Config::from_env_for_test();
        config.aa_token_url = format!("http://{addr}/aa/token");
        let state = fetch_test_state(config);

        let (body, _content_type, status) = fetch_kbs_resource(
            &state,
            "default/o/seed-encrypted",
            FetchRetryBudget::Bridged.resolve(&state.config),
        )
        .await
        .expect("a settling blip must be bridged within the budget");

        assert_eq!(status, 200);
        assert_eq!(body, b"seed-material");
        assert_eq!(
            hits.load(Ordering::SeqCst),
            4,
            "three transport drops then one successful send"
        );

        server.abort();
    }

    #[tokio::test]
    async fn fetch_does_not_retry_upstream_statuses() {
        use std::sync::atomic::Ordering;

        for (status, reason) in [(404_u16, "Not Found"), (400, "Bad Request")] {
            let (addr, hits, server) = spawn_status_stub(status, reason).await;
            let mut config = crate::config::Config::from_env_for_test();
            config.aa_token_url = format!("http://{addr}/aa/token");
            let state = fetch_test_state(config);

            let error = fetch_kbs_resource(
                &state,
                "default/o/seed-encrypted",
                FetchRetryBudget::Bridged.resolve(&state.config),
            )
            .await
            .expect_err("an upstream answer must surface, not be retried");
            let payload = &error.1;
            assert_eq!(payload["error"], "kbs_resource_non_200");
            assert_eq!(payload["upstream_status"], status);
            assert_eq!(payload["upstream_body"], "upstream-body");
            assert_eq!(
                hits.load(Ordering::SeqCst),
                1,
                "upstream statuses are never retried: one upstream hit"
            );

            // Non-200 answers keep the failure cache (semantic, not
            // transient): the immediate second call is answered from the
            // cache with the same payload, still one upstream hit.
            let cached = fetch_kbs_resource(
                &state,
                "default/o/seed-encrypted",
                FetchRetryBudget::Bridged.resolve(&state.config),
            )
            .await
            .expect_err("the cached non-200 answers the second call");
            assert_eq!(cached.1["upstream_status"], status);
            assert_eq!(
                hits.load(Ordering::SeqCst),
                1,
                "the second call must not re-attempt upstream"
            );

            server.abort();
        }
    }

    #[tokio::test]
    async fn fetch_transport_failure_is_not_failure_cached() {
        use std::sync::atomic::Ordering;

        // Sustained transport outage: every connection is dropped. The
        // budget retries within the deadline, then the transport class
        // surfaces — and is NEVER written to the failure cache: the
        // immediate second call re-attempts upstream instead of being
        // served the stale 502 for the 30 s window.
        let (addr, hits, server) = spawn_drop_stub().await;
        let mut config = crate::config::Config::from_env_for_test();
        config.aa_token_url = format!("http://{addr}/aa/token");
        let state = fetch_test_state(config);

        let retry_deadline = FetchRetryBudget::Bridged.resolve(&state.config);
        let error = fetch_kbs_resource(&state, "default/o/seed-encrypted", retry_deadline)
            .await
            .expect_err("a sustained transport outage must surface");
        let payload = &error.1;
        // The class split, pinned on the payload shape: transport class
        // names the unreachable error, carries no upstream_status, and
        // keeps the probe's first/last error-class format.
        assert_eq!(payload["error"], "kbs_resource_unreachable");
        assert!(
            payload.get("upstream_status").is_none(),
            "a transport payload carries no upstream status"
        );
        let detail = payload["detail"].as_str().expect("detail string");
        assert!(
            detail.starts_with("attempts=")
                && detail.contains("first=(")
                && detail.contains("last=("),
            "first/last error-class format: {detail}"
        );
        let after_first = hits.load(Ordering::SeqCst);
        assert!(
            after_first >= 2,
            "transport failures retry within the budget (deadline-bound, not attempt-bound)"
        );

        let _still_down = fetch_kbs_resource(&state, "default/o/seed-encrypted", retry_deadline)
            .await
            .expect_err("still down");
        assert!(
            hits.load(Ordering::SeqCst) > after_first,
            "the second call re-attempted upstream: no failure-cache entry was written"
        );

        server.abort();
    }

    #[tokio::test]
    async fn probe_with_session_refresh_replaces_stale_cached_token() {
        use std::sync::Arc;

        // Mock in-guest AA + KBS. `minted` is what the AA currently serves;
        // `accepted` is the bearer token the (current) KBS still knows. They
        // diverge when a trustee roll restarts the KBS: tokens minted against
        // the old instance are no longer valid.
        let minted = Arc::new(tokio::sync::Mutex::new("stale-token".to_string()));
        let accepted = Arc::new(tokio::sync::Mutex::new("fresh-token".to_string()));
        let aa_token = minted.clone();
        let kbs_accepted = accepted.clone();
        let app = axum::Router::new()
            .route(
                "/aa/token",
                axum::routing::get(move || {
                    let token = aa_token.clone();
                    async move {
                        let token = token.lock().await.clone();
                        axum::Json(serde_json::json!({ "token": token }))
                    }
                }),
            )
            .route(
                "/kbs/v0/resource/{*path}",
                axum::routing::get(move |headers: axum::http::HeaderMap| async move {
                    let accepted = kbs_accepted.lock().await.clone();
                    let auth = headers
                        .get("authorization")
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or("");
                    if auth == format!("Bearer {accepted}") {
                        axum::http::StatusCode::OK
                    } else {
                        // Real KBS answers an unknown/stale bearer with 401
                        // (kbs/src/error.rs maps everything session/token to
                        // Unauthorized); the only 400 is ParsePolicyError.
                        axum::http::StatusCode::UNAUTHORIZED
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind kbs mock");
        let addr = listener.local_addr().expect("kbs mock addr");
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve kbs mock");
        });

        let mut config = crate::config::Config::from_env_for_test();
        config.aa_token_url = format!("http://{addr}/aa/token");
        config.kbs_resource_url = format!("http://{addr}/kbs/v0/resource");
        let state = crate::AppState {
            ownership: std::sync::Arc::new(crate::ownership::OwnershipGuard::new(
                "password".to_string(),
            )),
            config: std::sync::Arc::new(config),
            http_client: reqwest::Client::new(),
            aa_token_cache: std::sync::Arc::new(tokio::sync::RwLock::new(
                crate::attestation::AaTokenCache::new(),
            )),
            kbs_resource_cache: std::sync::Arc::new(tokio::sync::RwLock::new(
                std::collections::HashMap::new(),
            )),
            bootstrap_challenges: std::sync::Arc::new(std::sync::Mutex::new(
                std::collections::VecDeque::new(),
            )),
            receipt_signer: std::sync::Arc::new(crate::receipts::ReceiptSigner::ephemeral()),
            tls_leaf_spki_sha256: [0_u8; 32],
            proof: Default::default(),
        };

        // Prime the cache with the (now stale) token.
        let status = probe_direct_kbs_resource_status(&state, "default/o/seed-encrypted")
            .await
            .expect("plain probe");
        assert_eq!(status, 401);

        // The AA re-mints what the new KBS accepts; only the wrapper's cache
        // invalidation can pick the new token up.
        *minted.lock().await = "fresh-token".to_string();
        let refreshed = probe_direct_kbs_resource_status_with_session_refresh(
            &state,
            "default/o/seed-encrypted",
        )
        .await
        .expect("refreshed probe");
        assert_eq!(refreshed, 200);

        // The cache is sticky: a second roll makes the AA mint a new token,
        // but the plain probe keeps sending the cached one.
        *minted.lock().await = "fresh-token-2".to_string();
        *accepted.lock().await = "fresh-token-2".to_string();
        let stale = probe_direct_kbs_resource_status(&state, "default/o/seed-encrypted")
            .await
            .expect("plain probe again");
        assert_eq!(stale, 401);

        server.abort();
    }

    #[tokio::test]
    async fn workload_resource_put_refreshes_stale_cached_token() {
        use std::sync::Arc;

        // A trustee roll invalidates the cached bearer for WRITES too: the
        // first PUT 401s, the retry invalidates the AA cache, re-attests
        // and succeeds with the token the current KBS accepts.
        let minted = Arc::new(tokio::sync::Mutex::new("stale-token".to_string()));
        let accepted = Arc::new(tokio::sync::Mutex::new("fresh-token".to_string()));
        let aa_token = minted.clone();
        let kbs_accepted = accepted.clone();
        let app = axum::Router::new()
            .route(
                "/aa/token",
                axum::routing::get(move || {
                    let token = aa_token.clone();
                    async move {
                        let token = token.lock().await.clone();
                        axum::Json(serde_json::json!({ "token": token }))
                    }
                }),
            )
            .route(
                "/aa/evidence",
                axum::routing::get(|| async { axum::Json(serde_json::json!({})) }),
            )
            .route(
                "/kbs/v0/workload-resource/{*path}",
                axum::routing::put(move |headers: axum::http::HeaderMap| async move {
                    let accepted = kbs_accepted.lock().await.clone();
                    let auth = headers
                        .get("authorization")
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or("");
                    if auth == format!("Bearer {accepted}") {
                        (axum::http::StatusCode::OK, axum::Json(serde_json::json!(null)))
                    } else {
                        // Real KBS answers an unknown/stale bearer with 401
                        // and a machine-readable token/session error_type.
                        (
                            axum::http::StatusCode::UNAUTHORIZED,
                            axum::Json(serde_json::json!({
                                "error_type": "https://github.com/confidential-containers/kbs/errors/TokenNotFound",
                            })),
                        )
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind kbs mock");
        let addr = listener.local_addr().expect("kbs mock addr");
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve kbs mock");
        });

        let mut config = crate::config::Config::from_env_for_test();
        config.instance_id = "instance-test-01".to_string();
        config.aa_token_url = format!("http://{addr}/aa/token");
        config.aa_evidence_url = format!("http://{addr}/aa/evidence");
        config.kbs_resource_url = format!("http://{addr}/kbs/v0/resource");
        let state = crate::AppState {
            ownership: std::sync::Arc::new(crate::ownership::OwnershipGuard::new(
                "password".to_string(),
            )),
            config: std::sync::Arc::new(config),
            http_client: reqwest::Client::new(),
            aa_token_cache: std::sync::Arc::new(tokio::sync::RwLock::new(
                crate::attestation::AaTokenCache::new(),
            )),
            kbs_resource_cache: std::sync::Arc::new(tokio::sync::RwLock::new(
                std::collections::HashMap::new(),
            )),
            bootstrap_challenges: std::sync::Arc::new(std::sync::Mutex::new(
                std::collections::VecDeque::new(),
            )),
            receipt_signer: std::sync::Arc::new(crate::receipts::ReceiptSigner::ephemeral()),
            tls_leaf_spki_sha256: [0_u8; 32],
            proof: Default::default(),
        };

        // Prime the cache with the (now stale) token, then re-mint what the
        // rolled KBS accepts: only the retry's invalidation picks it up.
        crate::attestation::fetch_kbs_bearer_token(&state)
            .await
            .expect("prime cache");
        *minted.lock().await = "fresh-token".to_string();

        put_kbs_workload_resource(
            &state,
            "default/instance-test-01-owner/seed-encrypted",
            b"some-ciphertext",
            WorkloadResourceWriteMode::Replace,
        )
        .await
        .expect("put recovers after 401");

        server.abort();
    }

    #[tokio::test]
    async fn workload_resource_session_retry_survives_preceding_503s() {
        use std::sync::Arc;

        // The roll window: the KBS answers 503 twice while starting, then a
        // session-flavored 401 once ready. The session-refresh retry must
        // have its own budget - not be exhausted by the availability
        // retries - so the fourth request (re-attested) succeeds.
        let request_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = request_count.clone();
        let app = axum::Router::new()
            .route(
                "/aa/token",
                axum::routing::get(|| async {
                    axum::Json(serde_json::json!({ "token": "some-token" }))
                }),
            )
            .route(
                "/aa/evidence",
                axum::routing::get(|| async { axum::Json(serde_json::json!({})) }),
            )
            .route(
                "/kbs/v0/workload-resource/{*path}",
                axum::routing::put(move || {
                    let counter = counter.clone();
                    async move {
                        match counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst) {
                            0 | 1 => (axum::http::StatusCode::SERVICE_UNAVAILABLE, axum::Json(serde_json::json!(null))),
                            2 => (
                                axum::http::StatusCode::UNAUTHORIZED,
                                axum::Json(serde_json::json!({
                                    "error_type": "https://github.com/confidential-containers/kbs/errors/TokenNotFound",
                                })),
                            ),
                            _ => (axum::http::StatusCode::OK, axum::Json(serde_json::json!(null))),
                        }
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind kbs mock");
        let addr = listener.local_addr().expect("kbs mock addr");
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve kbs mock");
        });

        let mut config = crate::config::Config::from_env_for_test();
        config.instance_id = "instance-test-01".to_string();
        config.aa_token_url = format!("http://{addr}/aa/token");
        config.aa_evidence_url = format!("http://{addr}/aa/evidence");
        config.kbs_resource_url = format!("http://{addr}/kbs/v0/resource");
        let state = crate::AppState {
            ownership: std::sync::Arc::new(crate::ownership::OwnershipGuard::new(
                "password".to_string(),
            )),
            config: std::sync::Arc::new(config),
            http_client: reqwest::Client::new(),
            aa_token_cache: std::sync::Arc::new(tokio::sync::RwLock::new(
                crate::attestation::AaTokenCache::new(),
            )),
            kbs_resource_cache: std::sync::Arc::new(tokio::sync::RwLock::new(
                std::collections::HashMap::new(),
            )),
            bootstrap_challenges: std::sync::Arc::new(std::sync::Mutex::new(
                std::collections::VecDeque::new(),
            )),
            receipt_signer: std::sync::Arc::new(crate::receipts::ReceiptSigner::ephemeral()),
            tls_leaf_spki_sha256: [0_u8; 32],
            proof: Default::default(),
        };

        put_kbs_workload_resource(
            &state,
            "default/instance-test-01-owner/seed-encrypted",
            b"some-ciphertext",
            WorkloadResourceWriteMode::Replace,
        )
        .await
        .expect("session retry must survive preceding 503 retries");
        assert_eq!(
            request_count.load(std::sync::atomic::Ordering::SeqCst),
            4,
            "503, 503, stale-session 401, then one re-attested success"
        );

        server.abort();
    }

    #[tokio::test]
    async fn probe_with_session_refresh_ignores_400_policy_errors() {
        use std::sync::Arc;

        // A 400 from the KBS is ParsePolicyError (the only 400 in the KBS
        // error mapping), not a stale session: it must not trigger the
        // re-attest cycle. The AA hit counter proves the cache is left
        // untouched.
        let aa_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let aa_token = aa_hits.clone();
        let app = axum::Router::new()
            .route(
                "/aa/token",
                axum::routing::get(move || {
                    let hits = aa_token.clone();
                    async move {
                        hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        axum::Json(serde_json::json!({ "token": "some-token" }))
                    }
                }),
            )
            .route(
                "/kbs/v0/resource/{*path}",
                axum::routing::get(|| async { axum::http::StatusCode::BAD_REQUEST }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind kbs mock");
        let addr = listener.local_addr().expect("kbs mock addr");
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve kbs mock");
        });

        let mut config = crate::config::Config::from_env_for_test();
        config.aa_token_url = format!("http://{addr}/aa/token");
        config.kbs_resource_url = format!("http://{addr}/kbs/v0/resource");
        let state = crate::AppState {
            ownership: std::sync::Arc::new(crate::ownership::OwnershipGuard::new(
                "password".to_string(),
            )),
            config: std::sync::Arc::new(config),
            http_client: reqwest::Client::new(),
            aa_token_cache: std::sync::Arc::new(tokio::sync::RwLock::new(
                crate::attestation::AaTokenCache::new(),
            )),
            kbs_resource_cache: std::sync::Arc::new(tokio::sync::RwLock::new(
                std::collections::HashMap::new(),
            )),
            bootstrap_challenges: std::sync::Arc::new(std::sync::Mutex::new(
                std::collections::VecDeque::new(),
            )),
            receipt_signer: std::sync::Arc::new(crate::receipts::ReceiptSigner::ephemeral()),
            tls_leaf_spki_sha256: [0_u8; 32],
            proof: Default::default(),
        };

        let status = probe_direct_kbs_resource_status_with_session_refresh(
            &state,
            "default/o/seed-encrypted",
        )
        .await
        .expect("wrapped probe");
        assert_eq!(status, 400);
        assert_eq!(
            aa_hits.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "a 400 must not trigger a re-attest cycle"
        );

        server.abort();
    }
}
