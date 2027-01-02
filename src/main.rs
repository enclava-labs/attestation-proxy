use attestation_proxy::attestation::AaTokenCache;
use attestation_proxy::config::Config;
use attestation_proxy::handlers;
use attestation_proxy::ownership::OwnershipGuard;
use attestation_proxy::receipts::ReceiptSigner;
use attestation_proxy::AppState;
use axum::body::Body;
use axum::extract::State;
use axum::http::{header, Request};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::Router;
use axum_server::tls_rustls::RustlsConfig;
use rcgen::generate_simple_self_signed;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process;
use std::sync::{Arc, Mutex};
use tokio::sync::RwLock;
use x509_cert::der::{Decode, Encode};

const DEFAULT_STARTED_DIR: &str = "/run/enclava/containers";
const O_NOFOLLOW: i32 = libc::O_NOFOLLOW;

/// Ownership gate middleware: blocks non-allowed paths with 423 in level1 mode.
async fn ownership_gate(State(state): State<AppState>, req: Request<Body>, next: Next) -> Response {
    let path = req.uri().path().to_string();
    if state.ownership.should_gate(&path) {
        let body = serde_json::json!({
            "error": "locked",
            "state": "locked",
            "message": "Pod is locked. POST /unlock with password to proceed.",
        });
        let bytes = serde_json::to_vec(&body).unwrap_or_default();
        return axum::http::Response::builder()
            .status(423)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::CACHE_CONTROL, "no-store")
            .body(Body::from(bytes))
            .unwrap()
            .into_response();
    }
    next.run(req).await
}

#[tokio::main]
async fn main() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let config = Config::from_env();
    if let Err(err) = signal_enclava_started_if_configured() {
        eprintln!("{{\"event\":\"enclava_started_sentinel_failed\",\"error\":\"{err}\"}}");
        std::process::exit(127);
    }
    let http_addr = format!("{}:{}", config.listen_host, config.listen_port);
    let tls_addr = format!("{}:{}", config.listen_tls_host, config.listen_tls_port);
    let tls_domain = config.tee_domain.clone();
    let tls_material =
        generate_tls_material(&tls_domain).expect("failed to generate attestation TLS cert");
    let http_client = build_http_client(&config).expect("failed to build attestation HTTP client");

    let state = AppState {
        ownership: Arc::new(OwnershipGuard::new(config.storage_ownership_mode.clone())),
        config: Arc::new(config),
        http_client,
        aa_token_cache: Arc::new(RwLock::new(AaTokenCache::new())),
        kbs_resource_cache: Arc::new(RwLock::new(HashMap::new())),
        bootstrap_challenges: Arc::new(Mutex::new(VecDeque::new())),
        receipt_signer: Arc::new(ReceiptSigner::ephemeral()),
        tls_leaf_spki_sha256: tls_material.spki_sha256,
        proof: Default::default(),
    };

    handlers::initialize_ownership_state(&state).await;

    // If CAP config management is not configured (no signing pubkey), write .ready sentinel
    // immediately so bootstrap.sh does not block waiting for config that will never arrive (D-07).
    if state.config.cap_api_signing_pubkey.is_empty() {
        let config_dir = std::path::Path::new(&state.config.cap_config_dir);
        let config_options = attestation_proxy::config_store::ConfigStoreOptions::with_file_gid(
            state.config.cap_config_file_gid,
        );
        if let Err(e) = attestation_proxy::config_store::write_ready_sentinel_with_options(
            config_dir,
            config_options,
        ) {
            eprintln!("{{\"event\":\"config_ready_sentinel_startup_failed\",\"error\":\"{e}\"}}");
        }
    }

    let http_app = http_router(state.clone());
    let tls_app = tls_router(state);
    let http_listener = tokio::net::TcpListener::bind(&http_addr)
        .await
        .expect("failed to bind attestation HTTP listener");
    let tls_config = RustlsConfig::from_der(vec![tls_material.cert_der], tls_material.key_der)
        .await
        .expect("failed to build attestation TLS config");

    println!("attestation-proxy HTTP listening on {http_addr}");
    println!("attestation-proxy TLS listening on {tls_addr}");

    let tls_socket_addr: std::net::SocketAddr = tls_addr.parse().unwrap();
    tokio::select! {
        result = axum::serve(http_listener, http_app.into_make_service_with_connect_info::<std::net::SocketAddr>()) => {
            result.expect("attestation HTTP server failed");
        }
        result = axum_server::bind_rustls(tls_socket_addr, tls_config)
            .serve(tls_app.into_make_service_with_connect_info::<std::net::SocketAddr>()) => {
            result.expect("attestation TLS server failed");
        }
    }
}

fn signal_enclava_started_if_configured() -> Result<(), String> {
    let Some(name) = std::env::var_os("ENCLAVA_CONTAINER_NAME") else {
        return Ok(());
    };
    let name = name
        .into_string()
        .map_err(|_| "ENCLAVA_CONTAINER_NAME must be UTF-8".to_string())?;
    validate_sentinel_name(&name)?;
    let started_dir = std::env::var_os("ENCLAVA_STARTED_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_STARTED_DIR));
    signal_started(&started_dir, &name)
}

fn validate_sentinel_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name == "." || name == ".." {
        return Err("ENCLAVA_CONTAINER_NAME must be a single path component".to_string());
    }
    if name.as_bytes().contains(&b'/') || name.as_bytes().contains(&0) {
        return Err("ENCLAVA_CONTAINER_NAME must be a single path component".to_string());
    }
    Ok(())
}

fn signal_started(started_dir: &Path, name: &str) -> Result<(), String> {
    validate_sentinel_name(name)?;
    fs::create_dir_all(started_dir).map_err(|err| {
        format!(
            "failed to create started dir {}: {err}",
            started_dir.display()
        )
    })?;
    let sentinel = started_dir.join(name);
    if let Ok(metadata) = fs::symlink_metadata(&sentinel) {
        if metadata.file_type().is_symlink() {
            return Err(format!(
                "sentinel {} must not be a symlink",
                sentinel.display()
            ));
        }
    }
    let body = sentinel_record(name)?;
    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o640)
        .custom_flags(O_NOFOLLOW)
        .open(&sentinel)
        .map_err(|err| format!("failed to write sentinel {}: {err}", sentinel.display()))?;
    file.write_all(body.as_bytes())
        .map_err(|err| format!("failed to write sentinel {}: {err}", sentinel.display()))?;
    Ok(())
}

fn sentinel_record(name: &str) -> Result<String, String> {
    let (uid, gid) = current_uid_gid()?;
    let start_time_ticks = current_start_time_ticks()?;
    Ok(format!(
        "version=1\ncontainer={name}\npid={}\nstart_time_ticks={start_time_ticks}\nuid={uid}\ngid={gid}\n",
        process::id()
    ))
}

fn current_uid_gid() -> Result<(u32, u32), String> {
    let status = fs::read_to_string("/proc/self/status")
        .map_err(|err| format!("failed to read /proc/self/status: {err}"))?;
    uid_gid_from_status(&status)
}

fn uid_gid_from_status(status: &str) -> Result<(u32, u32), String> {
    let uid = first_status_id(status, "Uid:")?;
    let gid = first_status_id(status, "Gid:")?;
    Ok((uid, gid))
}

fn first_status_id(status: &str, key: &str) -> Result<u32, String> {
    let line = status
        .lines()
        .find(|line| line.starts_with(key))
        .ok_or_else(|| format!("missing {key} in process status"))?;
    line[key.len()..]
        .split_whitespace()
        .next()
        .ok_or_else(|| format!("missing value for {key} in process status"))?
        .parse::<u32>()
        .map_err(|err| format!("invalid {key} in process status: {err}"))
}

fn current_start_time_ticks() -> Result<u64, String> {
    let stat = fs::read_to_string("/proc/self/stat")
        .map_err(|err| format!("failed to read /proc/self/stat: {err}"))?;
    start_time_ticks_from_stat(&stat)
}

fn start_time_ticks_from_stat(stat: &str) -> Result<u64, String> {
    let (_, rest) = stat
        .rsplit_once(") ")
        .ok_or_else(|| "process stat is missing command delimiter".to_string())?;
    let fields = rest.split_whitespace().collect::<Vec<_>>();
    fields
        .get(19)
        .ok_or_else(|| "process stat is missing start_time".to_string())?
        .parse::<u64>()
        .map_err(|err| format!("invalid process stat start_time: {err}"))
}

fn build_http_client(config: &Config) -> Result<reqwest::Client, Box<dyn Error + Send + Sync>> {
    let mut builder = reqwest::Client::builder();

    if !config.kbs_resource_ca_cert_pem.trim().is_empty() {
        let cert = reqwest::Certificate::from_pem(config.kbs_resource_ca_cert_pem.as_bytes())?;
        builder = builder.add_root_certificate(cert);
    }

    if !config.kbs_resource_ca_cert_path.trim().is_empty() {
        let pem = std::fs::read(&config.kbs_resource_ca_cert_path)?;
        let cert = reqwest::Certificate::from_pem(&pem)?;
        builder = builder.add_root_certificate(cert);
    }

    Ok(builder.build()?)
}

fn http_router(state: AppState) -> Router {
    app_router(state, false)
}

fn tls_router(state: AppState) -> Router {
    app_router(state, true)
}

fn app_router(state: AppState, expose_config_routes: bool) -> Router {
    let router = Router::new()
        .route("/health", get(handlers::health))
        .route("/status", get(handlers::status))
        .route("/.well-known/confidential/status", get(handlers::status))
        // Guest memory and root filesystem figures (JWT-authenticated). On
        // both listeners, like the status route, so CAP reads it the same way.
        .route(
            "/.well-known/confidential/guest-resources",
            get(attestation_proxy::guest_resources::guest_resources),
        )
        .route("/v1/attestation/info", get(handlers::attestation_info))
        .route("/v1/attestation", get(handlers::attestation))
        .route(
            "/.well-known/confidential/attestation",
            get(handlers::attestation),
        )
        .route(
            "/.well-known/confidential/proof-bundle",
            get(handlers::proof_bundle).options(handlers::proof_preflight),
        )
        .route(
            "/.well-known/confidential/proof-material/{digest}",
            get(attestation_proxy::proof_material::proof_material),
        )
        .route("/unlock", post(handlers::unlock))
        .route("/.well-known/confidential/unlock", post(handlers::unlock))
        .route("/change-password", post(handlers::change_password))
        .route(
            "/.well-known/confidential/change-password",
            post(handlers::change_password),
        )
        .route("/recover", post(handlers::recover))
        .route("/.well-known/confidential/recover", post(handlers::recover))
        .route("/enable-auto-unlock", post(handlers::enable_auto_unlock))
        .route(
            "/.well-known/confidential/enable-auto-unlock",
            post(handlers::enable_auto_unlock),
        )
        .route("/disable-auto-unlock", post(handlers::disable_auto_unlock))
        .route(
            "/.well-known/confidential/disable-auto-unlock",
            post(handlers::disable_auto_unlock),
        )
        .route(
            "/.well-known/confidential/bootstrap/challenge",
            post(handlers::bootstrap_challenge),
        )
        .route(
            "/.well-known/confidential/bootstrap/claim",
            post(handlers::bootstrap_claim),
        )
        .route(
            "/.well-known/confidential/bootstrap/mnemonic",
            post(handlers::bootstrap_mnemonic_export),
        )
        .route(
            "/.well-known/confidential/logs",
            get(handlers::encrypted_logs),
        );

    let router = if expose_config_routes {
        router
            // CAP config routes are only exposed on the attested TLS listener.
            .route(
                "/.well-known/confidential/config/{key}",
                put(handlers::config_put).delete(handlers::config_delete),
            )
            .route(
                "/config/{key}",
                put(handlers::config_put).delete(handlers::config_delete),
            )
            .route(
                "/.well-known/confidential/config",
                get(handlers::config_list),
            )
            .route("/config", get(handlers::config_list))
    } else {
        // Resource reads are an in-pod surface: loopback listener only.
        router.route("/cdh/resource/{*path}", get(handlers::cdh_resource))
    };

    router
        // CAP teardown route (JWT-authenticated, ownership-gated)
        .route(
            "/.well-known/confidential/teardown",
            post(handlers::teardown),
        )
        .route("/teardown", post(handlers::teardown))
        .route("/receipts/sign", post(handlers::sign_receipt))
        .route(
            "/.well-known/confidential/receipts/sign",
            post(handlers::sign_receipt),
        )
        .fallback(handlers::not_found)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            ownership_gate,
        ))
        .with_state(state)
}

struct TlsMaterial {
    cert_der: Vec<u8>,
    key_der: Vec<u8>,
    spki_sha256: [u8; 32],
}

fn generate_tls_material(domain: &str) -> Result<TlsMaterial, Box<dyn std::error::Error>> {
    let subject_alt_names = vec![domain.to_string(), "localhost".to_string()];
    let certified = generate_simple_self_signed(subject_alt_names)?;
    let cert_der = certified.cert.der().to_vec();
    let cert = x509_cert::Certificate::from_der(&cert_der)?;
    let spki_der = cert.tbs_certificate().subject_public_key_info().to_der()?;
    let spki_sha256 = Sha256::digest(spki_der).into();
    Ok(TlsMaterial {
        cert_der,
        key_der: certified.signing_key.serialize_der(),
        spki_sha256,
    })
}

#[cfg(test)]
mod main {
    mod tests {
        use std::collections::{HashMap, VecDeque};
        use std::fs;
        use std::sync::{Arc, Mutex};
        use std::time::{SystemTime, UNIX_EPOCH};

        use attestation_proxy::attestation::AaTokenCache;
        use attestation_proxy::config::Config;
        use attestation_proxy::jwt::ApiTokenClaims;
        use attestation_proxy::ownership::OwnershipGuard;
        use attestation_proxy::receipts::ReceiptSigner;
        use attestation_proxy::AppState;
        use axum::body::{to_bytes, Body};
        use axum::http::{header, Request, StatusCode};
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine as _;
        use ed25519_dalek::{Signer, SigningKey};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use tokio::sync::RwLock;
        use tower::ServiceExt;

        fn unique_dir(label: &str) -> std::path::PathBuf {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            std::env::temp_dir().join(format!(
                "attestation-proxy-{label}-{}-{nanos}",
                std::process::id()
            ))
        }

        fn test_state() -> AppState {
            let mut config = Config::from_env();
            config.storage_ownership_mode = "password".to_string();
            config.instance_id = "instance-test-01".to_string();
            config.cap_api_signing_pubkey = "".to_string();
            config.cap_api_url = "".to_string();
            config.cap_config_dir = std::env::temp_dir()
                .join(format!(
                    "attestation-proxy-main-test-{}",
                    std::process::id()
                ))
                .display()
                .to_string();
            config.log_relay_url = "http://127.0.0.1:9/.well-known/confidential/logs".to_string();

            let state = AppState {
                config: Arc::new(config),
                http_client: reqwest::Client::new(),
                aa_token_cache: Arc::new(RwLock::new(AaTokenCache::new())),
                kbs_resource_cache: Arc::new(RwLock::new(HashMap::new())),
                ownership: Arc::new(OwnershipGuard::new("password".to_string())),
                bootstrap_challenges: Arc::new(Mutex::new(VecDeque::new())),
                receipt_signer: Arc::new(ReceiptSigner::ephemeral()),
                tls_leaf_spki_sha256: [0x42; 32],
                proof: Default::default(),
            };
            state.ownership.set_unlocked();
            state
        }

        fn test_state_with_log_relay_url(log_relay_url: String) -> AppState {
            let mut state = test_state();
            Arc::get_mut(&mut state.config).unwrap().log_relay_url = log_relay_url;
            state
        }

        const GUEST_RESOURCES_PATH: &str = "/.well-known/confidential/guest-resources";

        /// An unlocked instance that verifies CAP tokens against `cap_key`.
        fn test_state_trusting(cap_key: &SigningKey) -> AppState {
            let pubkey = URL_SAFE_NO_PAD.encode(cap_key.verifying_key().as_bytes());
            let mut state = test_state();
            Arc::get_mut(&mut state.config)
                .unwrap()
                .cap_api_signing_pubkey = pubkey;
            state
        }

        fn cap_token(cap_key: &SigningKey, instance_id: &str, scope: &str) -> String {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let claims = ApiTokenClaims {
                org_id: "test-org".to_string(),
                app_id: "a1b2c3d4-e5f6-7890-abcd-ef1234567890".to_string(),
                instance_id: instance_id.to_string(),
                scopes: vec![scope.to_string()],
                iat: now,
                exp: now + 300,
                deployment_generation: None,
            };
            let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"EdDSA","typ":"JWT"}"#);
            let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
            let message = format!("{header}.{payload}");
            let signature = cap_key.sign(message.as_bytes());
            format!("{message}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes()))
        }

        /// One request to `router`; returns the status and the JSON body.
        async fn send(
            router: axum::Router,
            method: &str,
            path: &str,
            authorization: Option<&str>,
        ) -> (StatusCode, serde_json::Value) {
            let mut request = Request::builder().method(method).uri(path);
            if let Some(authorization) = authorization {
                request = request.header(header::AUTHORIZATION, authorization);
            }
            let response = router
                .oneshot(request.body(Body::empty()).unwrap())
                .await
                .unwrap();
            let status = response.status();
            let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
            (status, serde_json::from_slice(&body).unwrap())
        }

        async fn spawn_log_relay(
            status: &'static str,
            body: &'static str,
        ) -> (String, tokio::sync::oneshot::Receiver<String>) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (tx, rx) = tokio::sync::oneshot::channel();
            tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap();
                let request = String::from_utf8_lossy(&buf[..n]).to_string();
                let _ = tx.send(request);
                let response = format!(
                    "HTTP/1.1 {status}\r\ncontent-type: application/x-ndjson\r\ncontent-length: {}\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(response.as_bytes()).await.unwrap();
            });
            (format!("http://{addr}/.well-known/confidential/logs"), rx)
        }

        #[test]
        fn ownership_gate_blocks_config_and_teardown_when_locked() {
            let guard = OwnershipGuard::new("level1".to_string());
            // Config and teardown are gated (blocked when locked)
            assert!(guard.should_gate("/.well-known/confidential/config/MY_KEY"));
            assert!(guard.should_gate("/.well-known/confidential/config"));
            assert!(guard.should_gate("/.well-known/confidential/teardown"));
            assert!(guard.should_gate("/config/MY_KEY"));
            assert!(guard.should_gate("/config"));
            assert!(guard.should_gate("/teardown"));

            guard.set_unlocked();
            assert!(!guard.should_gate("/.well-known/confidential/config/MY_KEY"));
            assert!(!guard.should_gate("/.well-known/confidential/config"));
            assert!(!guard.should_gate("/.well-known/confidential/teardown"));
            assert!(!guard.should_gate("/config/MY_KEY"));
            assert!(!guard.should_gate("/config"));
            assert!(!guard.should_gate("/teardown"));
        }

        #[test]
        fn ownership_gate_state_behavior() {
            let guard = OwnershipGuard::new("level1".to_string());

            assert!(!guard.should_gate("/unlock"));
            assert!(!guard.should_gate("/status"));
            assert!(!guard.should_gate("/health"));
            assert!(!guard.should_gate("/v1/attestation"));
            assert!(!guard.should_gate("/.well-known/confidential/logs"));
            assert!(!guard.should_gate(GUEST_RESOURCES_PATH));
            assert!(guard.should_gate("/cdh/resource/default/key/1"));

            assert!(guard.begin_unlock_attempt().is_ok());
            assert!(guard.should_gate("/cdh/resource/default/key/1"));

            guard.set_unlocked();
            assert!(!guard.should_gate("/cdh/resource/default/key/1"));

            guard.set_error("fatal");
            assert!(guard.should_gate("/cdh/resource/default/key/1"));
        }

        #[test]
        fn started_sentinel_matches_enclava_init_contract() {
            let dir = unique_dir("started-sentinel");
            super::super::signal_started(&dir, "attestation-proxy").unwrap();

            let body = fs::read_to_string(dir.join("attestation-proxy")).unwrap();
            assert!(body.contains("version=1\n"));
            assert!(body.contains("container=attestation-proxy\n"));
            assert!(body.contains(&format!("pid={}\n", std::process::id())));
            assert!(body.contains("uid="));
            assert!(body.contains("gid="));
            assert!(body.contains("start_time_ticks="));

            fs::remove_dir_all(dir).unwrap();
        }

        #[test]
        fn started_sentinel_rejects_path_like_names() {
            let dir = unique_dir("started-sentinel-bad-name");
            for name in ["", ".", "..", "../attestation-proxy", "proxy/sidecar"] {
                assert!(
                    super::super::signal_started(&dir, name).is_err(),
                    "{name:?}"
                );
            }
            let _ = fs::remove_dir_all(dir);
        }

        #[tokio::test]
        async fn http_listener_does_not_route_config_writes() {
            let response = super::super::http_router(test_state())
                .oneshot(
                    Request::builder()
                        .method("PUT")
                        .uri("/.well-known/confidential/config/SECRET")
                        .body(Body::from("value"))
                        .unwrap(),
                )
                .await
                .unwrap();

            assert_eq!(response.status(), StatusCode::NOT_FOUND);
        }

        #[tokio::test]
        async fn tls_listener_does_not_route_resource_reads() {
            // This path is exempt from the ownership gate, so it reaches the
            // router in every ownership state.
            let path = "/cdh/resource/default/example-tls/workload-secret-seed";
            let response = super::super::tls_router(test_state())
                .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND);

            let response = super::super::http_router(test_state())
                .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_ne!(response.status(), StatusCode::NOT_FOUND);
        }

        #[tokio::test]
        async fn tls_listener_routes_config_writes() {
            let response = super::super::tls_router(test_state())
                .oneshot(
                    Request::builder()
                        .method("PUT")
                        .uri("/.well-known/confidential/config/SECRET")
                        .body(Body::from("value"))
                        .unwrap(),
                )
                .await
                .unwrap();

            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        }
        #[tokio::test]
        async fn teardown_paths_pass_the_gate_only_when_unclaimed() {
            // The ownership gate lets the two teardown paths through in
            // `Unclaimed` (an unclaimed guest holds no owner seed) and keeps
            // them gated in every other manual-unlock state. The request
            // reaches the handler only when the gate passes; there it fails
            // JWT auth, which is how "passed the gate" is observed here.
            for path in ["/teardown", "/.well-known/confidential/teardown"] {
                // Unclaimed: the gate passes, so the request reaches the
                // handler and is refused for its missing teardown token.
                let state = test_state();
                state.ownership.set_unclaimed();
                let response = super::super::http_router(state)
                    .oneshot(
                        Request::builder()
                            .method("POST")
                            .uri(path)
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(
                    response.status(),
                    StatusCode::UNAUTHORIZED,
                    "{path} must pass the gate while unclaimed"
                );

                // Locked/Unlocking/Error: the gate refuses with 423 before
                // any handler or token check runs.
                for set_state in ["locked", "unlocking", "error"] {
                    let state = test_state();
                    match set_state {
                        "locked" => state.ownership.set_locked(),
                        "unlocking" => state.ownership.set_unlocking(),
                        _ => state.ownership.set_error("handoff_failed"),
                    }
                    let response = super::super::http_router(state)
                        .oneshot(
                            Request::builder()
                                .method("POST")
                                .uri(path)
                                .body(Body::empty())
                                .unwrap(),
                        )
                        .await
                        .unwrap();
                    assert_eq!(
                        response.status(),
                        StatusCode::from_u16(423).unwrap(),
                        "{path} must stay gated while {set_state}"
                    );
                }
            }
        }

        #[tokio::test]
        async fn tee_logs_route_proxies_encrypted_frames_and_query() {
            let (relay_url, request_rx) =
                spawn_log_relay("200 OK", "{\"ciphertext\":\"abc\"}\n").await;
            let response = super::super::tls_router(test_state_with_log_relay_url(relay_url))
                .oneshot(
                    Request::builder()
                        .uri("/.well-known/confidential/logs?tail_lines=7&container=web")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();

            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(
                response
                    .headers()
                    .get("x-enclava-log-format")
                    .and_then(|value| value.to_str().ok()),
                Some("encrypted-jsonl; version=enclava-log-frame-v1")
            );
            let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
            assert_eq!(&body[..], b"{\"ciphertext\":\"abc\"}\n");
            let request = request_rx.await.unwrap();
            assert!(request.starts_with(
                "GET /.well-known/confidential/logs?tail_lines=7&container=web HTTP/1.1"
            ));
        }

        #[tokio::test]
        async fn tee_logs_route_preserves_upstream_not_ready_status() {
            let (relay_url, _request_rx) =
                spawn_log_relay("409 Conflict", "{\"error\":\"logs_not_ready\"}").await;
            let response = super::super::tls_router(test_state_with_log_relay_url(relay_url))
                .oneshot(
                    Request::builder()
                        .uri("/.well-known/confidential/logs")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();

            assert_eq!(response.status(), StatusCode::CONFLICT);
        }

        #[tokio::test]
        async fn guest_resources_route_refuses_a_request_without_a_valid_cap_token() {
            let cap_key = SigningKey::from_bytes(&[7; 32]);
            let other_key = SigningKey::from_bytes(&[8; 32]);
            let state = test_state_trusting(&cap_key);
            state.ownership.set_locked();

            let bearer = |key: &SigningKey, instance_id: &str, scope: &str| {
                Some(format!("Bearer {}", cap_token(key, instance_id, scope)))
            };
            let cases = [
                (
                    None,
                    StatusCode::UNAUTHORIZED,
                    "missing_authorization_header",
                ),
                (
                    Some("Basic dXNlcjpwYXNz".to_string()),
                    StatusCode::UNAUTHORIZED,
                    "invalid_authorization_format",
                ),
                (
                    bearer(&other_key, "instance-test-01", "guest-resources:read"),
                    StatusCode::UNAUTHORIZED,
                    "signature_invalid",
                ),
                (
                    bearer(&cap_key, "another-instance", "guest-resources:read"),
                    StatusCode::FORBIDDEN,
                    "instance_id_mismatch",
                ),
                (
                    bearer(&cap_key, "instance-test-01", "config:write"),
                    StatusCode::FORBIDDEN,
                    "scope_missing:guest-resources:read",
                ),
                (
                    bearer(&cap_key, "instance-test-01", "teardown"),
                    StatusCode::FORBIDDEN,
                    "scope_missing:guest-resources:read",
                ),
            ];

            for (authorization, expected_status, expected_detail) in cases {
                for router in [
                    super::super::http_router(state.clone()),
                    super::super::tls_router(state.clone()),
                ] {
                    let (status, body) = send(
                        router,
                        "GET",
                        GUEST_RESOURCES_PATH,
                        authorization.as_deref(),
                    )
                    .await;
                    assert_eq!(status, expected_status, "{expected_detail}");
                    assert_eq!(
                        body,
                        serde_json::json!({
                            "error": "jwt_auth_failed",
                            "detail": expected_detail,
                        })
                    );
                }
            }
        }

        #[tokio::test]
        async fn guest_resources_route_answers_a_cap_token_before_unlock() {
            let cap_key = SigningKey::from_bytes(&[7; 32]);
            let state = test_state_trusting(&cap_key);
            state.ownership.set_locked();
            let authorization = format!(
                "Bearer {}",
                cap_token(&cap_key, "instance-test-01", "guest-resources:read")
            );

            for router in [
                super::super::http_router(state.clone()),
                super::super::tls_router(state.clone()),
            ] {
                let (status, body) =
                    send(router, "GET", GUEST_RESOURCES_PATH, Some(&authorization)).await;
                assert_eq!(status, StatusCode::OK);
                let mut keys: Vec<&str> = body
                    .as_object()
                    .unwrap()
                    .keys()
                    .map(String::as_str)
                    .collect();
                keys.sort_unstable();
                assert_eq!(
                    keys,
                    [
                        "memory_available_mib",
                        "memory_total_mib",
                        "rootfs_total_mib",
                        "rootfs_used_mib",
                        "sampled_at",
                    ]
                );
            }
        }

        #[tokio::test]
        async fn guest_resources_token_opens_no_other_token_route() {
            let cap_key = SigningKey::from_bytes(&[7; 32]);
            // Unlocked, so the ownership gate lets the config and teardown
            // routes reach their own token checks.
            let state = test_state_trusting(&cap_key);
            let authorization = format!(
                "Bearer {}",
                cap_token(&cap_key, "instance-test-01", "guest-resources:read")
            );

            for (router, method, path, expected_detail) in [
                (
                    super::super::tls_router(state.clone()),
                    "PUT",
                    "/.well-known/confidential/config/SECRET",
                    "scope_missing:config:write",
                ),
                (
                    super::super::tls_router(state.clone()),
                    "GET",
                    "/.well-known/confidential/config",
                    "scope_missing:config:write",
                ),
                (
                    super::super::tls_router(state.clone()),
                    "POST",
                    "/.well-known/confidential/teardown",
                    "scope_missing:teardown",
                ),
                (
                    super::super::http_router(state.clone()),
                    "POST",
                    "/.well-known/confidential/teardown",
                    "scope_missing:teardown",
                ),
            ] {
                let (status, body) = send(router, method, path, Some(&authorization)).await;
                assert_eq!(status, StatusCode::FORBIDDEN, "{method} {path}");
                assert_eq!(body["detail"], expected_detail, "{method} {path}");
            }
        }
    }
}
