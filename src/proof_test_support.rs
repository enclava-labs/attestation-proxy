//! Shared fixture for proof-route tests: a stub AA evidence + AMD KDS
//! server, a proof-material file, a TLS leaf certificate, and the process
//! environment the proof routes read at request time.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use axum::extract::{Path as AxumPath, Query, State as AxumState};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;
use x509_cert::der::{Decode, Encode};

use crate::attestation::AaTokenCache;
use crate::config::Config;
use crate::kbs::KbsCacheEntry;
use crate::ownership::{OwnershipGuard, SIGNAL_APP_DATA_SLOT, SIGNAL_TLS_DATA_SLOT};
use crate::receipts::ReceiptSigner;
use crate::AppState;

static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

const TLS_SANS: [&str; 3] = ["app.example", "app.tee.example", "custom.example"];
const VCEK_BYTES: &[u8] = b"fixture-vcek-der";
const CRL_BYTES: &[u8] = b"fixture-crl-der";

/// Serializes proof-route tests process-wide and restores the env on drop.
struct ProofEnvironment {
    _lock: tokio::sync::MutexGuard<'static, ()>,
}

impl Drop for ProofEnvironment {
    fn drop(&mut self) {
        for key in [
            "PROOF_MATERIAL_PATH",
            "PROOF_TLS_CERT_PATH",
            "AMD_KDS_BASE_URL",
            "AMD_KDS_PRODUCT",
            "AMD_KDS_CRL_MAX_BYTES",
        ] {
            std::env::remove_var(key);
        }
    }
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock before epoch")
            .as_nanos();
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "ap-proof-{prefix}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create proof fixture temp dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone)]
struct StubState {
    evidence_calls: Arc<Mutex<Vec<(String, Instant)>>>,
    cert_chain_pem: Arc<Mutex<String>>,
    /// When set, the evidence stub answers `report_data` with these bytes
    /// instead of echoing the requested `runtime_data`.
    report_data_override: Arc<Mutex<Option<Vec<u8>>>>,
}

async fn evidence_handler(
    AxumState(state): AxumState<StubState>,
    Query(query): Query<HashMap<String, String>>,
) -> Json<Value> {
    let runtime_data = query.get("runtime_data").cloned().unwrap_or_default();
    state
        .evidence_calls
        .lock()
        .expect("evidence calls lock poisoned")
        .push((runtime_data.clone(), Instant::now()));
    let report_data: Vec<u8> = match state
        .report_data_override
        .lock()
        .expect("override lock poisoned")
        .as_ref()
    {
        Some(bytes) => bytes.clone(),
        // `runtime_data` is the 64 ASCII bytes of report_data.
        None => runtime_data.into_bytes(),
    };
    Json(json!({"attestation_report": evidence_report(&report_data)}))
}

async fn kds_cert_chain(AxumState(state): AxumState<StubState>) -> String {
    state
        .cert_chain_pem
        .lock()
        .expect("cert chain lock poisoned")
        .clone()
}

async fn kds_crl() -> &'static [u8] {
    CRL_BYTES
}

async fn kds_vcek(AxumPath(_rest): AxumPath<String>) -> &'static [u8] {
    VCEK_BYTES
}

/// Self-signed cert; returns `(PEM, DER, SPKI-SHA-256)`.
fn generate_cert_pem(sans: &[&str]) -> (String, Vec<u8>, [u8; 32]) {
    let certified = rcgen::generate_simple_self_signed(
        sans.iter().map(|san| san.to_string()).collect::<Vec<_>>(),
    )
    .expect("generate fixture certificate");
    let leaf_der = certified.cert.der().to_vec();
    let certificate = x509_cert::Certificate::from_der(&leaf_der).expect("fixture cert der");
    let spki = certificate
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .expect("fixture cert spki");
    (certified.cert.pem(), leaf_der, Sha256::digest(spki).into())
}

fn static_material_bytes() -> Vec<u8> {
    let workload = serde_json::to_vec(&json!({"descriptor_payload": {
        "app_domain": "app.example",
        "tee_domain": "app.tee.example",
        "custom_domains": ["custom.example"]
    }}))
    .expect("serialize workload artifacts");
    crate::receipts::ce_v1_bytes(&[
        ("cc_init_data_toml", b"cc".as_slice()),
        ("workload_artifacts_json", workload.as_slice()),
        ("trustee_policy_json", b"policy".as_slice()),
        ("sigstore_material", b"sigstore".as_slice()),
        ("provenance_oci_material", b"provenance".as_slice()),
    ])
}

/// An `attestation_report` object in exactly the field set
/// `proof::raw_snp_report` accepts (version 5, key_info 0).
fn evidence_report(report_data: &[u8]) -> Value {
    let bytes = |value: u8, len: usize| json!(vec![value; len]);
    let tcb = json!({"bootloader": 10, "tee": 0, "snp": 24, "microcode": 84});
    let version = json!({"build": 42, "minor": 55, "major": 1});
    json!({
        "version": 5,
        "guest_svn": 1,
        "policy": 0x30000_u64,
        "family_id": bytes(1, 16),
        "image_id": bytes(2, 16),
        "vmpl": 0,
        "sig_algo": 1,
        "current_tcb": tcb,
        "plat_info": 101,
        "key_info": 0,
        "report_data": report_data,
        "measurement": bytes(4, 48),
        "host_data": bytes(5, 32),
        "id_key_digest": bytes(6, 48),
        "author_key_digest": bytes(7, 48),
        "report_id": bytes(8, 32),
        "report_id_ma": bytes(9, 32),
        "reported_tcb": tcb,
        "cpuid_fam_id": 25,
        "cpuid_mod_id": 17,
        "cpuid_step": 1,
        "chip_id": bytes(10, 64),
        "committed_tcb": tcb,
        "current": version,
        "committed": version,
        "launch_tcb": tcb,
        "current_mit_vector": 11,
        "launch_mit_vector": 12,
        "signature": {"r": bytes(13, 72), "s": bytes(14, 72)}
    })
}

/// Decode a CE-v1 byte string into `(label, value)` records. `None` on
/// truncated input or trailing bytes.
pub(crate) fn decode_ce_v1(bytes: &[u8]) -> Option<Vec<(String, Vec<u8>)>> {
    let mut records = Vec::new();
    let mut cursor = 0;
    while cursor < bytes.len() {
        let label_len =
            u16::from_be_bytes(bytes.get(cursor..cursor + 2)?.try_into().ok()?) as usize;
        cursor += 2;
        let label = std::str::from_utf8(bytes.get(cursor..cursor + label_len)?)
            .ok()?
            .to_string();
        cursor += label_len;
        let value_len =
            u32::from_be_bytes(bytes.get(cursor..cursor + 4)?.try_into().ok()?) as usize;
        cursor += 4;
        let value = bytes.get(cursor..cursor + value_len)?.to_vec();
        cursor += value_len;
        records.push((label, value));
    }
    Some(records)
}

pub(crate) struct ProofFixture {
    _temp: TempDir,
    _env: ProofEnvironment,
    _server: tokio::task::JoinHandle<()>,
    stub_state: StubState,
    base_url: String,
    material_path: PathBuf,
    tls_cert_path: PathBuf,
    material_bytes: Vec<u8>,
    /// `(leaf DER, SPKI SHA-256)`; DER rotates with the cert file.
    leaf: Mutex<(Vec<u8>, [u8; 32])>,
    ask_der: Vec<u8>,
    ark_der: Vec<u8>,
}

impl ProofFixture {
    /// Boots the stub servers, writes the fixture files, and exports the
    /// proof-route environment. One fixture at a time process-wide.
    pub(crate) async fn new() -> Self {
        let lock = ENV_LOCK.lock().await;
        let env = ProofEnvironment { _lock: lock };

        let temp = TempDir::new("fixture");
        let signal_dir = temp.path().join("signal");
        fs::create_dir_all(&signal_dir).expect("create signal dir");

        let (cert_pem, leaf_der, leaf_spki_sha256) = generate_cert_pem(&TLS_SANS);
        let tls_cert_path = temp.path().join("tls.crt");
        fs::write(&tls_cert_path, cert_pem).expect("write tls cert");

        let material_bytes = static_material_bytes();
        let material_path = temp.path().join("verification-material.ce");
        fs::write(&material_path, &material_bytes).expect("write verification material");

        let ask = rcgen::generate_simple_self_signed(vec!["ask.fixture".to_string()])
            .expect("generate ask cert");
        let ark = rcgen::generate_simple_self_signed(vec!["ark.fixture".to_string()])
            .expect("generate ark cert");
        let cert_chain_pem = format!("{}{}", ask.cert.pem(), ark.cert.pem());
        let ask_der = ask.cert.der().as_ref().to_vec();
        let ark_der = ark.cert.der().as_ref().to_vec();

        let stub_state = StubState {
            evidence_calls: Arc::new(Mutex::new(Vec::new())),
            cert_chain_pem: Arc::new(Mutex::new(cert_chain_pem)),
            report_data_override: Arc::new(Mutex::new(None)),
        };
        let router = Router::new()
            .route("/aa/evidence", get(evidence_handler))
            .route("/kds/vcek/v1/Genoa/cert_chain", get(kds_cert_chain))
            .route("/kds/vcek/v1/Genoa/crl", get(kds_crl))
            .route("/kds/vcek/v1/Genoa/{*rest}", get(kds_vcek))
            .with_state(stub_state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind proof fixture server");
        let addr = listener.local_addr().expect("proof fixture addr");
        let server = tokio::spawn(async move {
            axum::serve(listener, router)
                .await
                .expect("serve proof fixture");
        });

        let base_url = format!("http://{addr}");
        std::env::set_var("PROOF_MATERIAL_PATH", &material_path);
        std::env::set_var("PROOF_TLS_CERT_PATH", &tls_cert_path);
        std::env::set_var("AMD_KDS_BASE_URL", format!("{base_url}/kds/vcek/v1"));
        std::env::remove_var("AMD_KDS_PRODUCT");
        std::env::remove_var("AMD_KDS_CRL_MAX_BYTES");

        Self {
            _temp: temp,
            _env: env,
            _server: server,
            stub_state,
            base_url: base_url.clone(),
            material_path,
            tls_cert_path,
            material_bytes,
            leaf: Mutex::new((leaf_der, leaf_spki_sha256)),
            ask_der,
            ark_der,
        }
    }

    /// Base URL of the stub server; `<base>/aa/evidence` is the AA
    /// evidence endpoint and `<base>/kds/vcek/v1` the KDS base.
    pub(crate) fn base_url(&self) -> &str {
        &self.base_url
    }

    /// `AMD_KDS_BASE_URL` value the fixture exported.
    pub(crate) fn kds_base_url(&self) -> String {
        format!("{}/kds/vcek/v1", self.base_url)
    }

    /// `(runtime_data, received_at)` for every AA evidence request so far.
    pub(crate) fn evidence_calls(&self) -> Vec<(String, Instant)> {
        self.stub_state
            .evidence_calls
            .lock()
            .expect("evidence calls lock poisoned")
            .clone()
    }

    /// Make the evidence stub answer `report_data` with `bytes` instead of
    /// echoing the requested `runtime_data`.
    pub(crate) fn set_report_data_override(&self, bytes: Vec<u8>) {
        *self
            .stub_state
            .report_data_override
            .lock()
            .expect("override lock poisoned") = Some(bytes);
    }

    /// Clear a previously set `report_data` override.
    pub(crate) fn clear_report_data_override(&self) {
        *self
            .stub_state
            .report_data_override
            .lock()
            .expect("override lock poisoned") = None;
    }

    /// CE-v1 verification-material file bytes (the static bundle tail).
    pub(crate) fn material_bytes(&self) -> &[u8] {
        &self.material_bytes
    }

    pub(crate) fn material_path(&self) -> &Path {
        &self.material_path
    }

    pub(crate) fn tls_cert_path(&self) -> &Path {
        &self.tls_cert_path
    }

    /// DER of the current fixture TLS leaf certificate.
    pub(crate) fn leaf_der(&self) -> Vec<u8> {
        self.leaf.lock().expect("leaf lock poisoned").0.clone()
    }

    /// SHA-256 of the current leaf certificate's SubjectPublicKeyInfo DER.
    pub(crate) fn leaf_spki_sha256(&self) -> [u8; 32] {
        self.leaf.lock().expect("leaf lock poisoned").1
    }

    /// Replace the certificate file with a freshly generated one (same
    /// SANs) and return the new leaf DER.
    pub(crate) fn rotate_tls_certificate(&self) -> Vec<u8> {
        let (cert_pem, leaf_der, leaf_spki_sha256) = generate_cert_pem(&TLS_SANS);
        fs::write(&self.tls_cert_path, cert_pem).expect("rewrite tls cert");
        let mut leaf = self.leaf.lock().expect("leaf lock poisoned");
        *leaf = (leaf_der.clone(), leaf_spki_sha256);
        leaf_der
    }

    /// The four blobs the stub KDS serves, as `(ask_der, ark_der,
    /// vcek_der, crl_der)` for building expected `amd_endorsements`.
    pub(crate) fn kds_blobs(&self) -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
        (
            self.ask_der.clone(),
            self.ark_der.clone(),
            VCEK_BYTES.to_vec(),
            CRL_BYTES.to_vec(),
        )
    }

    /// A complete `AppState` for proof-route tests, mirroring
    /// `build_state_with_mode_and_slots` in handlers tests.
    pub(crate) fn state(&self) -> AppState {
        let base_url = self.base_url();
        let mut config = Config::from_env_for_test();
        config.storage_ownership_mode = "level1".to_string();
        config.instance_id = "instance-test-01".to_string();
        config.kbs_resource_url = format!("{base_url}/kbs/v0/resource");
        config.aa_token_url = format!("{base_url}/aa/token");
        config.aa_evidence_url = format!("{base_url}/aa/evidence");
        config.owner_seed_handoff_slots = vec![
            SIGNAL_APP_DATA_SLOT.to_string(),
            SIGNAL_TLS_DATA_SLOT.to_string(),
        ];
        config.owner_seed_encrypted_kbs_path = String::new();
        config.owner_ciphertext_backend = "kubernetes-secret".to_string();
        config.owner_seed_sealed_kbs_path =
            "default/instance-test-01-owner/seed-sealed".to_string();
        config.attestation_pod_namespace = "tenant-test".to_string();
        config.owner_escrow_secret_name = "instance-test-01-owner-escrow".to_string();
        config.k8s_api_url = self.base_url.clone();

        AppState {
            config: Arc::new(config),
            http_client: reqwest::Client::new(),
            aa_token_cache: Arc::new(RwLock::new(AaTokenCache::new())),
            kbs_resource_cache: Arc::new(RwLock::new(HashMap::<String, KbsCacheEntry>::new())),
            ownership: Arc::new(OwnershipGuard::new_with_signal_dir(
                "level1".to_string(),
                self.material_path
                    .parent()
                    .expect("temp dir")
                    .join("signal"),
            )),
            bootstrap_challenges: Arc::new(Mutex::new(std::collections::VecDeque::new())),
            receipt_signer: Arc::new(ReceiptSigner::ephemeral()),
            tls_leaf_spki_sha256: self.leaf_spki_sha256(),
            proof: Arc::new(crate::ProofState::default()),
        }
    }
}
