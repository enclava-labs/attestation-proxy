//! Proof bundle v2: one SNP quote per batch of client nonces, bound to an
//! RFC 6962 nonce tree, with the ~350 KB of static material served
//! content-addressed by `proof_material::proof_material`.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::http::{header, HeaderMap, HeaderValue, Response as HttpResponse};
use axum::response::{IntoResponse, Response};

use crate::handlers;
use crate::nonce_tree::{self, NonceTree};
use crate::proof_material::{MaterialKind, ProofInputs};
use crate::quote_pacer::{QuoteKind, QUOTE_WAIT};
use crate::receipts::ce_v1_bytes;
use crate::AppState;

pub const MEDIA_TYPE: &str = "application/vnd.enclava.proof-bundle.v2";

const QUOTE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

/// True when any `Accept` header value lists the v2 media type. q-values
/// are not read; `*/*` and the v1 type do not count.
pub fn accepts_v2(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::ACCEPT)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|entry| {
            entry
                .split(';')
                .next()
                .unwrap_or_default()
                .trim()
                .eq_ignore_ascii_case(MEDIA_TYPE)
        })
}

/// The open batch already holds `nonce_tree::MAX_LEAVES` leaves.
struct BatchFull;

/// What one batch's driver reports to every waiter.
#[derive(Clone)]
enum BatchOutcome {
    Ok(Arc<BatchShared>),
    /// The quote turn did not come within `QUOTE_WAIT`: 429, no Retry-After.
    QuoteBusy,
    /// The system clock is before the Unix epoch: 502.
    ClockInvalid,
    /// The quote attempt outlived `QUOTE_TIMEOUT` or the driver died: 504.
    Timeout,
    /// `handlers::proof_quote` failed: 502 with its v1 error code.
    QuoteFailed(&'static str),
}

/// The batch data every successful waiter shares: the nonce tree, the one
/// quote's SNP report, and the content-addressed endorsement digest.
struct BatchShared {
    nonce_tree: NonceTree,
    snp_report: Vec<u8>,
    amd_endorsements_sha256: [u8; 32],
    created_at: u64,
}

/// One request's place in a batch, plus what its response binds.
struct BatchWaiter {
    index: usize,
    nonce: [u8; 32],
    origin: String,
    inputs: Arc<ProofInputs>,
    receipt_public_key: [u8; 32],
    outcome: tokio::sync::watch::Receiver<Option<BatchOutcome>>,
}

impl BatchWaiter {
    /// The batch outcome; a sender dropped without sending maps to timeout.
    async fn wait(&mut self) -> BatchOutcome {
        if self.outcome.changed().await.is_err() {
            return BatchOutcome::Timeout;
        }
        self.outcome
            .borrow()
            .clone()
            .unwrap_or(BatchOutcome::Timeout)
    }
}

/// The one open batch: arrival-ordered transcript hashes and the channel
/// the driver reports on. `leaves` is only mutated while holding `open`,
/// so a leaf can never be added after the driver snapshots the batch.
struct OpenBatch {
    id: u64,
    leaves: Mutex<Vec<[u8; 32]>>,
    outcome: tokio::sync::watch::Sender<Option<BatchOutcome>>,
}

impl OpenBatch {
    fn take_leaves(&self) -> Vec<[u8; 32]> {
        std::mem::take(&mut *self.leaves.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

/// The single open batch. The std Mutex is never held across an await.
#[derive(Default)]
pub struct Batches {
    open: Mutex<Option<Arc<OpenBatch>>>,
    next_id: AtomicU64,
}

impl Batches {
    fn lock(&self) -> std::sync::MutexGuard<'_, Option<Arc<OpenBatch>>> {
        self.open.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Adds `transcript_hash` to the open batch, creating it when there is
    /// none. The second tuple element is `Some` only for the join that
    /// created the batch, for the caller to spawn its driver. `Err` when
    /// the open batch is full; the request then takes no batch place.
    fn join(
        &self,
        receipt_public_key: [u8; 32],
        transcript_hash: [u8; 32],
        nonce: [u8; 32],
        origin: String,
        inputs: Arc<ProofInputs>,
    ) -> Result<(BatchWaiter, Option<Arc<OpenBatch>>), BatchFull> {
        let mut slot = self.lock();
        let mut created = None;
        if slot.is_none() {
            let (outcome, _) = tokio::sync::watch::channel(None);
            let batch = Arc::new(OpenBatch {
                id: self.next_id.fetch_add(1, Ordering::Relaxed),
                leaves: Mutex::new(Vec::new()),
                outcome,
            });
            *slot = Some(batch.clone());
            created = Some(batch);
        }
        let batch = slot.as_ref().expect("open batch present").clone();
        let index = {
            let mut leaves = batch.leaves.lock().unwrap_or_else(|e| e.into_inner());
            if leaves.len() >= nonce_tree::MAX_LEAVES {
                return Err(BatchFull);
            }
            leaves.push(transcript_hash);
            leaves.len() - 1
        };
        let waiter = BatchWaiter {
            index,
            nonce,
            origin,
            inputs,
            receipt_public_key,
            outcome: batch.outcome.subscribe(),
        };
        Ok((waiter, created))
    }

    /// Closes the batch `id` belongs to so later arrivals open the next
    /// one. Called by the driver whether or not its turn came.
    fn finish(&self, id: u64) {
        let mut slot = self.lock();
        if slot.as_ref().is_some_and(|batch| batch.id == id) {
            *slot = None;
        }
    }
}

/// Waits for the batch's quote turn, then produces the one quote for the
/// whole batch. Spawned by the request that created the batch, so a
/// disconnecting client cannot abort a batch other clients joined.
async fn drive_batch(state: AppState, batch: Arc<OpenBatch>) {
    let turn = state.proof.pacer.turn(QuoteKind::Batch, QUOTE_WAIT).await;
    state.proof.batches.finish(batch.id);
    let outcome = match &turn {
        None => BatchOutcome::QuoteBusy,
        Some(_) => {
            let leaves = batch.take_leaves();
            quote_batch(&state, &leaves).await
        }
    };
    let _ = batch.outcome.send_replace(Some(outcome));
}

/// Builds the nonce tree, fetches the one batch quote under `QUOTE_TIMEOUT`,
/// and stores the endorsements content-addressed.
async fn quote_batch(state: &AppState, leaves: &[[u8; 32]]) -> BatchOutcome {
    let nonce_tree = NonceTree::build(leaves).expect("batch holds 1..=MAX_LEAVES leaves");
    let report_data = nonce_tree::report_data_v2(
        nonce_tree.size(),
        &nonce_tree.root(),
        &state.receipt_signer.public_key_sha256(),
    );
    let quote =
        tokio::time::timeout(QUOTE_TIMEOUT, handlers::proof_quote(state, &report_data)).await;
    let (snp_report, endorsements) = match quote {
        Ok(Ok(pair)) => pair,
        Ok(Err(code)) => return BatchOutcome::QuoteFailed(code),
        Err(_) => return BatchOutcome::Timeout,
    };
    let created_at = match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(duration) => duration.as_secs(),
        Err(_) => return BatchOutcome::ClockInvalid,
    };
    let amd_endorsements_sha256 = state.proof.material.put(
        MaterialKind::AmdEndorsements,
        Arc::from(endorsements.as_slice()),
    );
    BatchOutcome::Ok(Arc::new(BatchShared {
        nonce_tree,
        snp_report,
        amd_endorsements_sha256,
        created_at,
    }))
}

/// `429 batch_full` with `Retry-After: 1`, exposed for cross-origin clients.
fn batch_full_response() -> Response {
    let mut response = handlers::proof_json_response(429, "batch_full");
    let headers = response.headers_mut();
    headers.insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
    headers.insert(
        header::ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static("Retry-After"),
    );
    response
}

/// The 13-record CE-v1 v2 body for one waiter of a successful batch.
fn proof_response(waiter: &BatchWaiter, shared: &BatchShared) -> Response {
    let tree = &shared.nonce_tree;
    let size = tree.size().to_string();
    let index = waiter.index.to_string();
    let created_at = shared.created_at.to_string();
    let path = tree.inclusion_path(waiter.index);
    let body = ce_v1_bytes(&[
        ("purpose", b"enclava-proof-bundle".as_slice()),
        ("schema_version", b"2".as_slice()),
        ("target_origin", waiter.origin.as_bytes()),
        ("challenge_nonce", waiter.nonce.as_slice()),
        ("created_at_unix_seconds", created_at.as_bytes()),
        ("snp_report", shared.snp_report.as_slice()),
        ("nonce_tree_size", size.as_bytes()),
        ("nonce_leaf_index", index.as_bytes()),
        ("nonce_inclusion_path", path.as_slice()),
        (
            "proxy_receipt_public_key",
            waiter.receipt_public_key.as_slice(),
        ),
        ("tls_leaf_sha256", waiter.inputs.tls_leaf_sha256.as_slice()),
        (
            "amd_endorsements_sha256",
            shared.amd_endorsements_sha256.as_slice(),
        ),
        (
            "static_material_sha256",
            waiter.inputs.static_material_sha256.as_slice(),
        ),
    ]);
    HttpResponse::builder()
        .status(200)
        .header(header::CONTENT_TYPE, MEDIA_TYPE)
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")
        .body(Body::from(body))
        .unwrap()
        .into_response()
}

/// `GET /.well-known/confidential/proof-bundle` for clients whose `Accept`
/// lists the v2 media type. Every refusal happens at arrival and takes no
/// batch place; once joined, the request waits on its batch's outcome.
pub async fn proof_bundle_v2(
    state: AppState,
    headers: HeaderMap,
    raw_query: Option<String>,
) -> Response {
    let nonce = match handlers::proof_nonce(raw_query.as_deref()) {
        Ok(nonce) => nonce,
        Err(()) => return handlers::proof_json_response(400, "nonce_invalid"),
    };
    let (host, origin) = match handlers::proof_origin(&headers) {
        Ok(pair) => pair,
        Err(code) => return handlers::proof_json_response(400, code),
    };
    let inputs = match state.proof.inputs.current(&state.proof.material).await {
        Ok(inputs) => inputs,
        Err((status, code)) => return handlers::proof_json_response(status, code),
    };
    if let Err((status, code)) = inputs.check_host(&host) {
        return handlers::proof_json_response(status, code);
    }
    let domain = origin.strip_prefix("https://").expect("HTTPS origin");
    let transcript_hash =
        handlers::tee_tls_transcript_hash(domain, &nonce, &inputs.leaf_spki_sha256);
    let (mut waiter, created) = match state.proof.batches.join(
        state.receipt_signer.verifying_key().to_bytes(),
        transcript_hash,
        nonce,
        origin,
        inputs,
    ) {
        Ok(joined) => joined,
        Err(BatchFull) => return batch_full_response(),
    };
    if let Some(batch) = created {
        tokio::spawn(drive_batch(state.clone(), batch));
    }
    match waiter.wait().await {
        BatchOutcome::Ok(shared) => proof_response(&waiter, &shared),
        BatchOutcome::QuoteBusy => handlers::proof_json_response(429, "quote_busy"),
        BatchOutcome::ClockInvalid => handlers::proof_json_response(502, "clock_invalid"),
        BatchOutcome::Timeout => handlers::proof_json_response(504, "proof_generation_timeout"),
        BatchOutcome::QuoteFailed(code) => handlers::proof_json_response(502, code),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::{ConnectInfo, RawQuery, State};
    use axum::http::StatusCode;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;
    use serde_json::{json, Value};
    use sha2::{Digest, Sha256};
    use std::collections::HashMap;
    use std::net::SocketAddr;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    fn v2_headers() -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, HeaderValue::from_static("app.example"));
        headers.insert(
            header::ACCEPT,
            HeaderValue::from_static(
                "application/vnd.enclava.proof-bundle.v2, application/vnd.enclava.proof-bundle.v1",
            ),
        );
        headers
    }

    fn peer() -> ConnectInfo<SocketAddr> {
        ConnectInfo("127.0.0.1:44000".parse::<SocketAddr>().expect("peer addr"))
    }

    async fn send_query(state: &AppState, query: &str, headers: HeaderMap) -> Response {
        crate::handlers::proof_bundle(
            State(state.clone()),
            peer(),
            headers,
            RawQuery(Some(query.to_string())),
        )
        .await
    }

    async fn send_request(state: &AppState, nonce: &[u8; 32], headers: HeaderMap) -> Response {
        let nonce_b64 = URL_SAFE_NO_PAD.encode(nonce);
        send_query(state, &format!("nonce={nonce_b64}"), headers).await
    }

    async fn get_material(state: &AppState, digest_hex: &str) -> Response {
        crate::proof_material::proof_material(
            State(state.clone()),
            axum::extract::Path(digest_hex.to_string()),
        )
        .await
    }

    fn accept_headers(lines: &[&str]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for &line in lines {
            headers.append(
                header::ACCEPT,
                HeaderValue::from_str(line).expect("accept value"),
            );
        }
        headers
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

    fn sha256(bytes: &[u8]) -> [u8; 32] {
        Sha256::digest(bytes).into()
    }

    fn response_header(response: &Response, name: header::HeaderName) -> Option<&str> {
        response
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
    }

    fn field<'a>(records: &'a [(String, Vec<u8>)], label: &str) -> &'a [u8] {
        records
            .iter()
            .find(|entry| entry.0 == label)
            .unwrap_or_else(|| panic!("missing CE-v1 record {label}"))
            .1
            .as_slice()
    }

    fn field_u64(records: &[(String, Vec<u8>)], label: &str) -> u64 {
        std::str::from_utf8(field(records, label))
            .expect("decimal field is utf-8")
            .parse()
            .expect("decimal field parses")
    }

    fn decode_records(body: &[u8]) -> Vec<(String, Vec<u8>)> {
        crate::proof_test_support::decode_ce_v1(body).expect("CE-v1 body decodes")
    }

    /// The v2 fields needed to verify one response's inclusion proof.
    struct V2Proof {
        snp_report: Vec<u8>,
        tree_size: u64,
        leaf_index: u64,
        inclusion_path: Vec<u8>,
    }

    fn v2_proof(records: &[(String, Vec<u8>)]) -> V2Proof {
        V2Proof {
            snp_report: field(records, "snp_report").to_vec(),
            tree_size: field_u64(records, "nonce_tree_size"),
            leaf_index: field_u64(records, "nonce_leaf_index"),
            inclusion_path: field(records, "nonce_inclusion_path").to_vec(),
        }
    }

    /// Port of cap's `enclava_verifier::sigstore::rfc6962_inclusion_root`
    /// (crates/enclava-verifier/src/sigstore.rs): walks the audit path.
    fn rfc6962_inclusion_root(
        leaf_hash: &[u8; 32],
        index: u64,
        tree_size: u64,
        sibling_hashes: &[[u8; 32]],
    ) -> Option<[u8; 32]> {
        if tree_size == 0 || index >= tree_size {
            return None;
        }
        let mut hash = *leaf_hash;
        let inner = u64::BITS as usize - (index ^ (tree_size - 1)).leading_zeros() as usize;
        if inner >= u64::BITS as usize {
            return None;
        }
        let border = (index >> inner).count_ones() as usize;
        if sibling_hashes.len() != inner + border {
            return None;
        }
        for (level, sibling) in sibling_hashes.iter().enumerate() {
            hash = if level >= inner || ((index >> level) & 1) == 1 {
                Sha256::new()
                    .chain_update([1])
                    .chain_update(sibling)
                    .chain_update(hash)
                    .finalize()
                    .into()
            } else {
                Sha256::new()
                    .chain_update([1])
                    .chain_update(hash)
                    .chain_update(sibling)
                    .finalize()
                    .into()
            };
        }
        Some(hash)
    }

    /// Rebuilds the batch root from one response's audit path and checks the
    /// quote's report_data binds it.
    fn check_inclusion(proof: &V2Proof, transcript_hash: &[u8; 32], receipt_key_sha256: &[u8; 32]) {
        assert!(proof.inclusion_path.len().is_multiple_of(32));
        let siblings: Vec<[u8; 32]> = proof
            .inclusion_path
            .chunks_exact(32)
            .map(|chunk| chunk.try_into().expect("32-byte sibling"))
            .collect();
        let leaf = nonce_tree::leaf_hash(transcript_hash);
        let root = rfc6962_inclusion_root(&leaf, proof.leaf_index, proof.tree_size, &siblings)
            .expect("inclusion proof reaches the root");
        let expected =
            nonce_tree::report_data_v2(proof.tree_size as usize, &root, receipt_key_sha256);
        assert_eq!(&proof.snp_report[0x50..0x90], expected.as_slice());
    }

    async fn assert_json_error(response: Response, status: StatusCode, error: &str) {
        assert_eq!(response.status(), status);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("error body");
        let value: Value = serde_json::from_slice(&body).expect("error json");
        assert_eq!(value, json!({ "error": error }));
    }

    async fn assert_material(state: &AppState, digest: &[u8; 32], expected: &[u8]) {
        let digest_hex = hex_lower(digest);
        let response = get_material(state, &digest_hex).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response_header(&response, header::CONTENT_TYPE),
            Some("application/octet-stream")
        );
        assert_eq!(
            response_header(&response, header::CACHE_CONTROL),
            Some("public, max-age=31536000, immutable")
        );
        assert_eq!(
            response_header(&response, header::ACCESS_CONTROL_ALLOW_ORIGIN),
            Some("*")
        );
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("material body");
        assert_eq!(&body[..], expected);
    }

    #[test]
    fn accepts_v2() {
        let cases: &[(&[&str], bool)] = &[
            (&["application/vnd.enclava.proof-bundle.v2"], true),
            (
                &[
                    "application/vnd.enclava.proof-bundle.v2, application/vnd.enclava.proof-bundle.v1",
                ],
                true,
            ),
            (
                &[
                    "application/vnd.enclava.proof-bundle.v1, application/vnd.enclava.proof-bundle.v2;q=0.1",
                ],
                true,
            ),
            (&["Application/Vnd.Enclava.Proof-Bundle.V2"], true),
            (
                &[
                    "application/vnd.enclava.proof-bundle.v1",
                    "application/vnd.enclava.proof-bundle.v2",
                ],
                true,
            ),
            (&[], false),
            (&["application/vnd.enclava.proof-bundle.v1"], false),
            (&["*/*"], false),
            (&["application/vnd.enclava.proof-bundle.v20"], false),
        ];
        for &(lines, expected) in cases {
            assert_eq!(
                super::accepts_v2(&accept_headers(lines)),
                expected,
                "accept lines {lines:?}"
            );
        }
    }

    #[tokio::test]
    async fn v2_bundle_single_request() {
        let fixture = crate::proof_test_support::ProofFixture::new().await;
        let state = fixture.state();
        let nonce = [0x42u8; 32];
        let response = send_request(&state, &nonce, v2_headers()).await;

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response_header(&response, header::CONTENT_TYPE),
            Some(MEDIA_TYPE)
        );
        assert_eq!(
            response_header(&response, header::CACHE_CONTROL),
            Some("no-store")
        );
        assert_eq!(
            response_header(&response, header::ACCESS_CONTROL_ALLOW_ORIGIN),
            Some("*")
        );
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("v2 body");
        let records = decode_records(&body);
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
                "nonce_tree_size",
                "nonce_leaf_index",
                "nonce_inclusion_path",
                "proxy_receipt_public_key",
                "tls_leaf_sha256",
                "amd_endorsements_sha256",
                "static_material_sha256",
            ]
        );
        assert_eq!(
            field(&records, "purpose"),
            b"enclava-proof-bundle".as_slice()
        );
        assert_eq!(field(&records, "schema_version"), b"2".as_slice());
        assert_eq!(
            field(&records, "target_origin"),
            b"https://app.example".as_slice()
        );
        assert_eq!(field(&records, "challenge_nonce"), nonce.as_slice());
        let created_at: u64 = std::str::from_utf8(field(&records, "created_at_unix_seconds"))
            .expect("created_at is utf-8")
            .parse()
            .expect("created_at is decimal");
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_secs();
        assert!(created_at.abs_diff(now) <= 60);
        let snp_report = field(&records, "snp_report");
        assert_eq!(snp_report.len(), 1_184);
        assert_eq!(field(&records, "nonce_tree_size"), b"1".as_slice());
        assert_eq!(field(&records, "nonce_leaf_index"), b"0".as_slice());
        assert!(field(&records, "nonce_inclusion_path").is_empty());
        let receipt_public_key = state.receipt_signer.verifying_key().to_bytes();
        assert_eq!(
            field(&records, "proxy_receipt_public_key"),
            receipt_public_key.as_slice()
        );

        let transcript =
            handlers::tee_tls_transcript_hash("app.example", &nonce, &fixture.leaf_spki_sha256());
        let expected_report_data = nonce_tree::report_data_v2(
            1,
            &nonce_tree::leaf_hash(&transcript),
            &state.receipt_signer.public_key_sha256(),
        );
        assert_eq!(&snp_report[0x50..0x90], expected_report_data.as_slice());

        let leaf_der = fixture.leaf_der();
        let leaf_digest: [u8; 32] = sha256(&leaf_der);
        assert_eq!(field(&records, "tls_leaf_sha256"), leaf_digest.as_slice());
        let (ask_der, ark_der, vcek_der, crl_der) = fixture.kds_blobs();
        let endorsements = crate::receipts::ce_v1_bytes(&[
            ("purpose", b"enclava-amd-endorsements".as_slice()),
            ("schema_version", b"1".as_slice()),
            ("product", b"Genoa".as_slice()),
            ("ark_der", ark_der.as_slice()),
            ("ask_der", ask_der.as_slice()),
            ("vcek_der", vcek_der.as_slice()),
            ("crl_der", crl_der.as_slice()),
        ]);
        let endorsements_digest: [u8; 32] = sha256(&endorsements);
        assert_eq!(
            field(&records, "amd_endorsements_sha256"),
            endorsements_digest.as_slice()
        );
        let material_digest: [u8; 32] = sha256(fixture.material_bytes());
        assert_eq!(
            field(&records, "static_material_sha256"),
            material_digest.as_slice()
        );

        assert_material(&state, &leaf_digest, leaf_der.as_slice()).await;
        assert_material(&state, &endorsements_digest, endorsements.as_slice()).await;
        assert_material(&state, &material_digest, fixture.material_bytes()).await;

        let random_digest: [u8; 32] = sha256(b"never stored");
        for bad_hex in [
            hex_lower(&random_digest),
            hex_lower(&leaf_digest).to_uppercase(),
            hex_lower(&leaf_digest)[..63].to_string(),
        ] {
            let response = get_material(&state, &bad_hex).await;
            assert_eq!(response.status(), StatusCode::NOT_FOUND);
        }
    }

    #[tokio::test]
    async fn v2_concurrent_batching() {
        let fixture = crate::proof_test_support::ProofFixture::new().await;
        let state = fixture.state();
        let nonces: Vec<[u8; 32]> = (1u8..=40).map(|byte| [byte; 32]).collect();
        let mut handles = Vec::with_capacity(nonces.len());
        for &nonce in &nonces {
            let state = state.clone();
            handles.push(tokio::spawn(async move {
                send_request(&state, &nonce, v2_headers()).await
            }));
        }

        let receipt_key_sha256 = state.receipt_signer.public_key_sha256();
        let leaf_spki_sha256 = fixture.leaf_spki_sha256();
        let mut groups: HashMap<Vec<u8>, Vec<V2Proof>> = HashMap::new();
        for (i, handle) in handles.into_iter().enumerate() {
            let response = handle.await.expect("v2 request task");
            assert_eq!(response.status(), StatusCode::OK, "request {i}");
            let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .expect("v2 body");
            let records = decode_records(&body);
            let proof = v2_proof(&records);
            let transcript =
                handlers::tee_tls_transcript_hash("app.example", &nonces[i], &leaf_spki_sha256);
            check_inclusion(&proof, &transcript, &receipt_key_sha256);
            groups
                .entry(proof.snp_report.clone())
                .or_default()
                .push(proof);
        }

        let calls = fixture.evidence_calls();
        assert_eq!(groups.len(), calls.len());
        assert!(groups.len() < nonces.len());
        let mut total_size = 0_u64;
        for members in groups.values() {
            let size = members[0].tree_size;
            assert!(members.iter().all(|member| member.tree_size == size));
            let mut indices: Vec<u64> = members.iter().map(|member| member.leaf_index).collect();
            indices.sort_unstable();
            assert_eq!(indices, (0..size).collect::<Vec<u64>>());
            total_size += size;
        }
        assert_eq!(total_size, nonces.len() as u64);

        for pair in calls.windows(2) {
            let gap = pair[1].1.saturating_duration_since(pair[0].1);
            assert!(
                gap >= Duration::from_millis(80),
                "evidence calls only {gap:?} apart"
            );
        }
    }

    #[tokio::test]
    async fn v2_refusals_at_arrival() {
        let fixture = crate::proof_test_support::ProofFixture::new().await;
        let state = fixture.state();

        let response = send_query(&state, "nonce=abc", v2_headers()).await;
        assert_json_error(response, StatusCode::BAD_REQUEST, "nonce_invalid").await;

        let mut headers = v2_headers();
        headers.insert(header::HOST, HeaderValue::from_static("attacker.example"));
        let nonce = [0x43u8; 32];
        let response = send_request(&state, &nonce, headers).await;
        assert_json_error(response, StatusCode::FORBIDDEN, "target_origin_not_allowed").await;

        assert!(fixture.evidence_calls().is_empty());
    }

    #[tokio::test]
    async fn v2_report_data_mismatch() {
        let fixture = crate::proof_test_support::ProofFixture::new().await;
        let state = fixture.state();
        fixture.set_report_data_override(vec![0xab; 64]);

        let mut handles = Vec::new();
        for byte in 0x51u8..=0x53 {
            let state = state.clone();
            let nonce = [byte; 32];
            handles.push(tokio::spawn(async move {
                send_request(&state, &nonce, v2_headers()).await
            }));
        }
        for handle in handles {
            let response = handle.await.expect("v2 request task");
            assert_json_error(
                response,
                StatusCode::BAD_GATEWAY,
                "attestation_evidence_invalid",
            )
            .await;
        }
    }

    #[tokio::test]
    async fn v2_certificate_rotation() {
        let fixture = crate::proof_test_support::ProofFixture::new().await;
        let state = fixture.state();
        let receipt_key_sha256 = state.receipt_signer.public_key_sha256();

        let old_der = fixture.leaf_der();
        let old_leaf_sha256: [u8; 32] = sha256(&old_der);
        let nonce_a = [0x61u8; 32];
        let response = send_request(&state, &nonce_a, v2_headers()).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("v2 body");
        let records_a = decode_records(&body);
        assert_eq!(
            field(&records_a, "tls_leaf_sha256"),
            old_leaf_sha256.as_slice()
        );
        let transcript_a =
            handlers::tee_tls_transcript_hash("app.example", &nonce_a, &fixture.leaf_spki_sha256());
        check_inclusion(&v2_proof(&records_a), &transcript_a, &receipt_key_sha256);

        let new_der = fixture.rotate_tls_certificate();
        assert_ne!(old_der, new_der);
        tokio::time::sleep(Duration::from_millis(150)).await;

        let new_leaf_sha256: [u8; 32] = sha256(&new_der);
        assert_ne!(old_leaf_sha256, new_leaf_sha256);
        let nonce_b = [0x62u8; 32];
        let response = send_request(&state, &nonce_b, v2_headers()).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("v2 body");
        let records_b = decode_records(&body);
        assert_eq!(
            field(&records_b, "tls_leaf_sha256"),
            new_leaf_sha256.as_slice()
        );
        // The transcript now uses the rotated leaf's SPKI hash, so a passing
        // inclusion check proves the quote binds the new certificate.
        let transcript_b =
            handlers::tee_tls_transcript_hash("app.example", &nonce_b, &fixture.leaf_spki_sha256());
        check_inclusion(&v2_proof(&records_b), &transcript_b, &receipt_key_sha256);

        assert_material(&state, &old_leaf_sha256, old_der.as_slice()).await;
        assert_material(&state, &new_leaf_sha256, new_der.as_slice()).await;
    }

    #[tokio::test]
    async fn batch_full() {
        let fixture = crate::proof_test_support::ProofFixture::new().await;
        let state = fixture.state();
        let inputs = state
            .proof
            .inputs
            .current(&state.proof.material)
            .await
            .expect("proof inputs");
        let batches = Batches::default();
        for i in 0..nonce_tree::MAX_LEAVES {
            let (waiter, _) = batches
                .join(
                    [0x11; 32],
                    [0x22; 32],
                    [0x33; 32],
                    "https://app.example".to_string(),
                    inputs.clone(),
                )
                .ok()
                .expect("join within capacity");
            assert_eq!(waiter.index, i);
        }
        assert!(batches
            .join(
                [0x11; 32],
                [0x22; 32],
                [0x33; 32],
                "https://app.example".to_string(),
                inputs,
            )
            .is_err());

        let response = batch_full_response();
        assert_eq!(response_header(&response, header::RETRY_AFTER), Some("1"));
        assert_eq!(
            response_header(&response, header::ACCESS_CONTROL_EXPOSE_HEADERS),
            Some("Retry-After")
        );
        assert_json_error(response, StatusCode::TOO_MANY_REQUESTS, "batch_full").await;
    }

    #[tokio::test(start_paused = true)]
    async fn quote_busy() {
        let fixture = crate::proof_test_support::ProofFixture::new().await;
        let state = fixture.state();
        let _turn = state
            .proof
            .pacer
            .turn(QuoteKind::ProofV1, QUOTE_WAIT)
            .await
            .expect("held quote turn");

        let nonce = [0x71u8; 32];
        let response = send_request(&state, &nonce, v2_headers()).await;
        assert!(response.headers().get(header::RETRY_AFTER).is_none());
        assert_json_error(response, StatusCode::TOO_MANY_REQUESTS, "quote_busy").await;
        assert!(fixture.evidence_calls().is_empty());
    }

    #[tokio::test]
    async fn no_accept_falls_back_to_v1() {
        let fixture = crate::proof_test_support::ProofFixture::new().await;
        let state = fixture.state();
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, HeaderValue::from_static("app.example"));
        let nonce = [0x81u8; 32];
        let response = send_request(&state, &nonce, headers).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response_header(&response, header::CONTENT_TYPE),
            Some(crate::proof::MEDIA_TYPE)
        );
    }
}
