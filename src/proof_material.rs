use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use axum::body::{Body, Bytes};
use axum::extract::{Path as AxumPath, State};
use axum::http::{header, Response as HttpResponse};
use axum::response::{IntoResponse, Response};
use sha2::{Digest, Sha256};

use crate::proof;

const PROOF_MATERIAL_DEFAULT_PATH: &str = "/etc/enclava-verification/verification-material.ce";
const TLS_CERT_DEFAULT_PATH: &str = "/run/enclava/public-tls/certificates/tls.crt";
const PROOF_MATERIAL_FRESH_FOR: Duration = Duration::from_millis(100);
const PROOF_MATERIAL_KEEP_PER_KIND: usize = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MaterialKind {
    TlsLeaf,
    AmdEndorsements,
    StaticMaterial,
}

#[derive(Default)]
pub struct MaterialStore {
    entries: Mutex<Vec<Entry>>,
}

struct Entry {
    kind: MaterialKind,
    digest: [u8; 32],
    bytes: Arc<[u8]>,
}

impl MaterialStore {
    /// Stores `bytes` under its SHA-256 and returns the digest; keeps the last
    /// `PROOF_MATERIAL_KEEP_PER_KIND` digests per kind.
    pub fn put(&self, kind: MaterialKind, bytes: Arc<[u8]>) -> [u8; 32] {
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        let mut entries = self.entries.lock().expect("material store poisoned");
        if entries.iter().any(|entry| entry.digest == digest) {
            return digest;
        }
        if entries.iter().filter(|entry| entry.kind == kind).count() >= PROOF_MATERIAL_KEEP_PER_KIND
        {
            let oldest = entries
                .iter()
                .position(|entry| entry.kind == kind)
                .expect("kind count checked above");
            entries.remove(oldest);
        }
        entries.push(Entry {
            kind,
            digest,
            bytes,
        });
        digest
    }

    pub fn get(&self, digest: &[u8; 32]) -> Option<Arc<[u8]>> {
        self.entries
            .lock()
            .expect("material store poisoned")
            .iter()
            .find(|entry| entry.digest == *digest)
            .map(|entry| entry.bytes.clone())
    }
}

/// One consistent read of the material file and the TLS leaf, bound by a v2 request.
pub struct ProofInputs {
    pub static_material_sha256: [u8; 32],
    pub tls_leaf_sha256: [u8; 32],
    pub leaf_spki_sha256: [u8; 32],
    workload_hosts: Vec<String>,
    certificate_dns_names: Vec<String>,
}

impl ProofInputs {
    /// The v1 host checks, same status and code.
    pub fn check_host(&self, host: &str) -> Result<(), (u16, &'static str)> {
        if !self
            .workload_hosts
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(host))
        {
            return Err((403, "target_origin_not_allowed"));
        }
        if !self
            .certificate_dns_names
            .iter()
            .any(|name| proof::dns_name_matches(name, host))
        {
            return Err((503, "tls_identity_host_mismatch"));
        }
        Ok(())
    }
}

/// Cached proof inputs; a held snapshot is reused until a file changes.
#[derive(Default)]
pub struct ProofInputsCache {
    current: tokio::sync::Mutex<Option<CachedInputs>>,
}

struct CachedInputs {
    inputs: Arc<ProofInputs>,
    material_stamp: Option<(SystemTime, u64)>,
    cert_stamp: Option<(SystemTime, u64)>,
    loaded_at: Instant,
}

impl ProofInputsCache {
    /// Current inputs, reloaded when the files changed; also puts both blobs
    /// into `store`. Errors are the v1 ones.
    pub async fn current(
        &self,
        store: &MaterialStore,
    ) -> Result<Arc<ProofInputs>, (u16, &'static str)> {
        let material_path = PathBuf::from(
            std::env::var("PROOF_MATERIAL_PATH")
                .unwrap_or_else(|_| PROOF_MATERIAL_DEFAULT_PATH.into()),
        );
        let cert_path = PathBuf::from(
            std::env::var("PROOF_TLS_CERT_PATH").unwrap_or_else(|_| TLS_CERT_DEFAULT_PATH.into()),
        );
        self.current_from(&material_path, &cert_path, PROOF_MATERIAL_FRESH_FOR, store)
            .await
    }

    async fn current_from(
        &self,
        material_path: &Path,
        cert_path: &Path,
        fresh_for: Duration,
        store: &MaterialStore,
    ) -> Result<Arc<ProofInputs>, (u16, &'static str)> {
        let mut cached = self.current.lock().await;
        let now = Instant::now();
        if let Some(held) = cached.as_mut() {
            if now.duration_since(held.loaded_at) < fresh_for {
                return Ok(held.inputs.clone());
            }
            let material_stamp = file_stamp(material_path).await;
            let cert_stamp = file_stamp(cert_path).await;
            if material_stamp == held.material_stamp && cert_stamp == held.cert_stamp {
                // Same Arc; only its age was stale.
                held.loaded_at = now;
                return Ok(held.inputs.clone());
            }
        }
        let (inputs, material_stamp, cert_stamp) =
            load_inputs(material_path, cert_path, store).await?;
        let inputs = Arc::new(inputs);
        *cached = Some(CachedInputs {
            inputs: inputs.clone(),
            material_stamp,
            cert_stamp,
            loaded_at: now,
        });
        Ok(inputs)
    }
}

async fn file_stamp(path: &Path) -> Option<(SystemTime, u64)> {
    let metadata = tokio::fs::metadata(path).await.ok()?;
    let modified = metadata.modified().ok()?;
    Some((modified, metadata.len()))
}

async fn load_inputs(
    material_path: &Path,
    cert_path: &Path,
    store: &MaterialStore,
) -> Result<
    (
        ProofInputs,
        Option<(SystemTime, u64)>,
        Option<(SystemTime, u64)>,
    ),
    (u16, &'static str),
> {
    let material = tokio::fs::read(material_path)
        .await
        .map_err(|_| (503, "proof_material_unavailable"))?;
    proof::validate_static_material(&material).map_err(|_| (503, "proof_material_unavailable"))?;
    let material_stamp = file_stamp(material_path).await;

    let cert_file = tokio::fs::read(cert_path)
        .await
        .map_err(|_| (503, "tls_identity_unavailable"))?;
    let cert_stamp = file_stamp(cert_path).await;
    let tls_leaf_der = tls_leaf_der(&cert_file).map_err(|_| (503, "tls_identity_invalid"))?;
    let workload_hosts =
        proof::workload_hosts(&material).map_err(|_| (503, "proof_material_unavailable"))?;
    let certificate_dns_names =
        proof::certificate_dns_names(&tls_leaf_der).map_err(|_| (503, "tls_identity_invalid"))?;
    let leaf_spki_sha256 = leaf_spki_sha256(&tls_leaf_der)?;
    let static_material_sha256 =
        store.put(MaterialKind::StaticMaterial, Arc::from(material.as_slice()));
    let tls_leaf_sha256 = store.put(MaterialKind::TlsLeaf, Arc::from(tls_leaf_der.as_slice()));

    Ok((
        ProofInputs {
            static_material_sha256,
            tls_leaf_sha256,
            leaf_spki_sha256,
            workload_hosts,
            certificate_dns_names,
        },
        material_stamp,
        cert_stamp,
    ))
}

/// The first PEM certificate when the file is PEM, else the file bytes, as v1.
fn tls_leaf_der(cert_file: &[u8]) -> Result<Vec<u8>, proof::ProofError> {
    if cert_file.starts_with(b"-----BEGIN CERTIFICATE-----") {
        Ok(proof::pem_certificates(cert_file)?.remove(0))
    } else {
        Ok(cert_file.to_vec())
    }
}

fn leaf_spki_sha256(tls_leaf_der: &[u8]) -> Result<[u8; 32], (u16, &'static str)> {
    use x509_cert::der::{Decode, Encode};

    let certificate = x509_cert::Certificate::from_der(tls_leaf_der)
        .map_err(|_| (503, "tls_identity_invalid"))?;
    let spki = certificate
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .map_err(|_| (503, "tls_identity_invalid"))?;
    Ok(Sha256::digest(spki).into())
}

/// `GET /.well-known/confidential/proof-material/<64 lowercase hex>`.
pub async fn proof_material(
    State(state): State<crate::AppState>,
    AxumPath(digest): AxumPath<String>,
) -> Response {
    let Some(digest) = parse_digest(&digest) else {
        return crate::handlers::proof_json_response(404, "not_found");
    };
    let mut bytes = state.proof.material.get(&digest);
    if bytes.is_none() {
        // A restart may precede the first v2 request; serve the current material.
        let _ = state.proof.inputs.current(&state.proof.material).await;
        bytes = state.proof.material.get(&digest);
    }
    match bytes {
        Some(bytes) => HttpResponse::builder()
            .status(200)
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .header(header::CACHE_CONTROL, "public, max-age=31536000, immutable")
            .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")
            .body(Body::from(Bytes::copy_from_slice(&bytes)))
            .unwrap()
            .into_response(),
        None => crate::handlers::proof_json_response(404, "not_found"),
    }
}

fn parse_digest(digest: &str) -> Option<[u8; 32]> {
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return None;
    }
    let mut out = [0_u8; 32];
    for (index, pair) in digest.as_bytes().chunks_exact(2).enumerate() {
        out[index] = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use serde_json::json;

    const MATERIAL_LABELS: [(&str, usize); 5] = [
        ("cc_init_data_toml", 196_608),
        ("workload_artifacts_json", 196_608),
        ("trustee_policy_json", 49_152),
        ("sigstore_material", 196_608),
        ("provenance_oci_material", 311_296),
    ];

    fn material_file(app_domain: &str, extra_domains: &[&str]) -> Vec<u8> {
        let workload = serde_json::to_vec(&json!({
            "descriptor_payload": {
                "app_domain": app_domain,
                "tee_domain": "app.tee.example",
                "custom_domains": extra_domains
            }
        }))
        .unwrap();
        let values: [&[u8]; 5] = [
            b"cc",
            workload.as_slice(),
            b"policy",
            b"sigstore",
            b"provenance",
        ];
        let fields: Vec<(&str, &[u8])> = MATERIAL_LABELS
            .iter()
            .zip(values)
            .map(|((label, _), value)| (*label, value))
            .collect();
        crate::receipts::ce_v1_bytes(&fields)
    }

    fn cert_pem(sans: &[&str]) -> Vec<u8> {
        let params = rcgen::CertificateParams::new(
            sans.iter()
                .map(|san| san.to_string())
                .collect::<Vec<String>>(),
        )
        .unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let b64 = base64::engine::general_purpose::STANDARD.encode(cert.der());
        let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(chunk).unwrap());
            pem.push('\n');
        }
        pem.push_str("-----END CERTIFICATE-----\n");
        pem.into_bytes()
    }

    fn unique_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "proof-material-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write(path: &Path, bytes: &[u8]) {
        std::fs::write(path, bytes).unwrap();
    }

    #[test]
    fn store_put_returns_sha256_and_evicts_oldest_per_kind() {
        let store = MaterialStore::default();
        let a = store.put(MaterialKind::StaticMaterial, Arc::from(&b"a"[..]));
        let expected: [u8; 32] = Sha256::digest(b"a").into();
        assert_eq!(a, expected);
        let b = store.put(MaterialKind::StaticMaterial, Arc::from(&b"b"[..]));
        let c = store.put(MaterialKind::StaticMaterial, Arc::from(&b"c"[..]));
        assert!(store.get(&a).is_none());
        assert_eq!(store.get(&b).as_deref(), Some(&b"b"[..]));
        assert_eq!(store.get(&c).as_deref(), Some(&b"c"[..]));

        // Re-putting a held digest evicts nothing.
        let b_again = store.put(MaterialKind::StaticMaterial, Arc::from(&b"b"[..]));
        assert_eq!(b_again, b);
        assert!(store.get(&c).is_some());
        assert!(store.get(&b).is_some());

        // Other kinds keep their own window and never evict this kind.
        store.put(MaterialKind::TlsLeaf, Arc::from(&b"x"[..]));
        store.put(MaterialKind::TlsLeaf, Arc::from(&b"y"[..]));
        store.put(MaterialKind::TlsLeaf, Arc::from(&b"z"[..]));
        assert!(store.get(&b).is_some());
        assert!(store.get(&c).is_some());
    }

    #[tokio::test]
    async fn inputs_load_digests_hosts_and_blobs() {
        let dir = unique_dir("inputs");
        let material_path = dir.join("material.ce");
        let cert_path = dir.join("tls.crt");
        let material = material_file("app.example", &["custom.example", "deep.apps.example"]);
        let pem = cert_pem(&["app.example", "*.apps.example"]);
        write(&material_path, &material);
        write(&cert_path, &pem);

        let store = MaterialStore::default();
        let cache = ProofInputsCache::default();
        let inputs = cache
            .current_from(&material_path, &cert_path, Duration::ZERO, &store)
            .await
            .unwrap();

        let leaf_der = proof::pem_certificates(&pem).unwrap().remove(0);
        let expected_material: [u8; 32] = Sha256::digest(&material).into();
        assert_eq!(inputs.static_material_sha256, expected_material);
        let expected_leaf: [u8; 32] = Sha256::digest(&leaf_der).into();
        assert_eq!(inputs.tls_leaf_sha256, expected_leaf);
        let store_material = store
            .get(&inputs.static_material_sha256)
            .expect("material blob stored");
        assert_eq!(&*store_material, &material[..]);
        let store_leaf = store
            .get(&inputs.tls_leaf_sha256)
            .expect("leaf blob stored");
        assert_eq!(&*store_leaf, &leaf_der[..]);

        assert!(inputs.check_host("APP.EXAMPLE").is_ok());
        assert!(inputs.check_host("deep.apps.example").is_ok());
        assert_eq!(
            inputs.check_host("other.example"),
            Err((403, "target_origin_not_allowed"))
        );
        assert_eq!(
            inputs.check_host("custom.example"),
            Err((503, "tls_identity_host_mismatch"))
        );
    }

    #[tokio::test]
    async fn reload_picks_up_new_certificate_and_keeps_old_blob() {
        let dir = unique_dir("reload");
        let material_path = dir.join("material.ce");
        let cert_path = dir.join("tls.crt");
        let material = material_file("app.example", &[]);
        write(&material_path, &material);
        write(&cert_path, &cert_pem(&["app.example"]));

        let store = MaterialStore::default();
        let cache = ProofInputsCache::default();
        let first = cache
            .current_from(&material_path, &cert_path, Duration::ZERO, &store)
            .await
            .unwrap();
        let first_leaf = first.tls_leaf_sha256;
        let first_spki = first.leaf_spki_sha256;

        // Unchanged files return the same Arc.
        let again = cache
            .current_from(&material_path, &cert_path, Duration::ZERO, &store)
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&first, &again));

        // A rewritten certificate yields new digests; the old blob stays served.
        write(&cert_path, &cert_pem(&["other.example"]));
        let second = cache
            .current_from(&material_path, &cert_path, Duration::ZERO, &store)
            .await
            .unwrap();
        assert_ne!(second.tls_leaf_sha256, first_leaf);
        assert_ne!(second.leaf_spki_sha256, first_spki);
        assert!(store.get(&first_leaf).is_some());
        let second_pem = std::fs::read(&cert_path).unwrap();
        let second_leaf = proof::pem_certificates(&second_pem).unwrap().remove(0);
        assert_eq!(
            store.get(&second.tls_leaf_sha256).as_deref(),
            Some(&second_leaf[..])
        );
    }

    #[tokio::test]
    async fn missing_files_map_to_v1_503_codes() {
        let dir = unique_dir("missing");
        let missing = dir.join("absent");
        let material_path = dir.join("material.ce");
        let cert_path = dir.join("tls.crt");
        let material = material_file("app.example", &[]);
        write(&material_path, &material);

        let store = MaterialStore::default();
        let cache = ProofInputsCache::default();

        // Missing material.
        let result = cache
            .current_from(&missing, &cert_path, Duration::ZERO, &store)
            .await;
        assert!(matches!(result, Err((503, "proof_material_unavailable"))));
        // Missing certificate.
        let result = cache
            .current_from(&material_path, &missing, Duration::ZERO, &store)
            .await;
        assert!(matches!(result, Err((503, "tls_identity_unavailable"))));
    }

    #[test]
    fn digest_path_parser_accepts_only_64_lowercase_hex() {
        let good = "a".repeat(64);
        assert_eq!(parse_digest(&good), Some([0xaa; 32]));
        assert_eq!(
            parse_digest(&"0123456789abcdef".repeat(4)),
            Some(
                [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]
                    .repeat(4)
                    .try_into()
                    .unwrap()
            )
        );
        assert_eq!(parse_digest(&"A".repeat(64)), None);
        assert_eq!(parse_digest(&good[..63]), None);
        assert_eq!(parse_digest(&format!("{good}0")), None);
        assert_eq!(parse_digest(&format!("{}g", &good[..63])), None);
    }
}
