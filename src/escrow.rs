use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use reqwest::Url;
use serde::{Deserialize, Serialize};

use crate::ownership::OwnershipError;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OwnerSeedMaterial {
    pub encrypted: Option<Vec<u8>>,
    pub sealed: Option<Vec<u8>>,
}

pub enum EscrowValueUpdate<'a> {
    Keep,
    Remove,
    Set(&'a [u8]),
}

/// Outcome of a create-only owner-seed envelope write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvelopeCreate {
    Created,
    /// Owner seed material is already stored; nothing was written.
    AlreadyExists,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct SecretMetadata {
    name: String,
    namespace: String,
    #[serde(rename = "resourceVersion", default)]
    resource_version: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct SecretObject {
    #[serde(rename = "apiVersion")]
    api_version: String,
    kind: String,
    metadata: SecretMetadata,
    #[serde(default)]
    data: BTreeMap<String, String>,
    #[serde(rename = "type", default = "default_secret_type")]
    secret_type: String,
}

fn default_secret_type() -> String {
    "Opaque".to_string()
}

fn owner_escrow_dir(config: &crate::config::Config) -> PathBuf {
    PathBuf::from(&config.owner_escrow_dir)
}

fn ensure_owner_escrow_dir(config: &crate::config::Config) -> Result<PathBuf, OwnershipError> {
    let dir = owner_escrow_dir(config);
    let metadata = fs::metadata(&dir)
        .map_err(|err| OwnershipError::Store(format!("owner_escrow_dir_unavailable:{err}")))?;
    if !metadata.is_dir() {
        return Err(OwnershipError::Store(
            "owner_escrow_dir_not_directory".to_string(),
        ));
    }
    Ok(dir)
}

fn owner_escrow_file_path(
    config: &crate::config::Config,
    key: &str,
) -> Result<PathBuf, OwnershipError> {
    let dir = ensure_owner_escrow_dir(config)?;
    if key.contains('/') || key.contains('\\') || key == "." || key == ".." {
        return Err(OwnershipError::Store(format!(
            "owner_escrow_key_invalid:{key}"
        )));
    }
    Ok(dir.join(key))
}

fn read_optional_file(path: &Path, key: &str) -> Result<Option<Vec<u8>>, OwnershipError> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(OwnershipError::Store(format!(
            "owner_escrow_read_failed:{key}:{err}"
        ))),
    }
}

fn write_atomic(path: &Path, key: &str, bytes: &[u8]) -> Result<(), OwnershipError> {
    let mut tmp_path = path.to_path_buf();
    tmp_path.set_extension("tmp");
    let mut tmp_file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&tmp_path)
        .map_err(|err| OwnershipError::Store(format!("owner_escrow_write_failed:{key}:{err}")))?;
    tmp_file
        .write_all(bytes)
        .map_err(|err| OwnershipError::Store(format!("owner_escrow_write_failed:{key}:{err}")))?;
    tmp_file
        .sync_all()
        .map_err(|err| OwnershipError::Store(format!("owner_escrow_sync_failed:{key}:{err}")))?;
    fs::rename(&tmp_path, path)
        .map_err(|err| OwnershipError::Store(format!("owner_escrow_rename_failed:{key}:{err}")))?;
    sync_parent_dir(path, key)
}

/// Like `write_atomic`, but never replaces an existing file: the complete
/// envelope is written to a temporary file of its own (unique name, created
/// exclusively) and hard-linked into place, which fails if `path` exists.
fn create_atomic(path: &Path, key: &str, bytes: &[u8]) -> Result<EnvelopeCreate, OwnershipError> {
    static NEXT_TMP: AtomicU64 = AtomicU64::new(0);

    let (tmp_path, mut tmp_file) = loop {
        let mut name = path.as_os_str().to_os_string();
        name.push(format!(
            ".{}.{}.tmp",
            std::process::id(),
            NEXT_TMP.fetch_add(1, Ordering::Relaxed)
        ));
        let tmp_path = PathBuf::from(name);
        match OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)
        {
            Ok(file) => break (tmp_path, file),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(OwnershipError::Store(format!(
                    "owner_escrow_write_failed:{key}:{err}"
                )))
            }
        }
    };
    let written = tmp_file
        .write_all(bytes)
        .map_err(|err| OwnershipError::Store(format!("owner_escrow_write_failed:{key}:{err}")))
        .and_then(|()| {
            tmp_file.sync_all().map_err(|err| {
                OwnershipError::Store(format!("owner_escrow_sync_failed:{key}:{err}"))
            })
        });
    let linked = match written {
        Ok(()) => fs::hard_link(&tmp_path, path),
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
    };
    let _ = fs::remove_file(&tmp_path);
    match linked {
        Ok(()) => {
            sync_parent_dir(path, key)?;
            Ok(EnvelopeCreate::Created)
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            Ok(EnvelopeCreate::AlreadyExists)
        }
        Err(err) => Err(OwnershipError::Store(format!(
            "owner_escrow_link_failed:{key}:{err}"
        ))),
    }
}

fn sync_parent_dir(path: &Path, key: &str) -> Result<(), OwnershipError> {
    let parent = path
        .parent()
        .ok_or_else(|| OwnershipError::Store(format!("owner_escrow_parent_missing:{key}")))?;
    File::open(parent)
        .and_then(|dir| dir.sync_all())
        .map_err(|err| {
            OwnershipError::Store(format!("owner_escrow_parent_sync_failed:{key}:{err}"))
        })
}

fn build_kube_client(config: &crate::config::Config) -> Result<reqwest::Client, OwnershipError> {
    let mut builder = reqwest::Client::builder();
    if config.k8s_api_url.starts_with("https://") {
        let pem = fs::read(&config.k8s_ca_cert_path)
            .map_err(|err| OwnershipError::Store(format!("k8s_ca_read_failed:{err}")))?;
        let cert = reqwest::Certificate::from_pem(&pem)
            .map_err(|err| OwnershipError::Store(format!("k8s_ca_parse_failed:{err}")))?;
        builder = builder.add_root_certificate(cert);
    }
    builder
        .build()
        .map_err(|err| OwnershipError::Store(format!("k8s_client_build_failed:{err}")))
}

fn owner_secret_name(config: &crate::config::Config) -> Result<String, OwnershipError> {
    let name = if config.owner_escrow_secret_name.is_empty() {
        if config.instance_id.is_empty() {
            String::new()
        } else {
            format!("{}-owner-escrow", config.instance_id)
        }
    } else {
        config.owner_escrow_secret_name.clone()
    };
    if name.is_empty() {
        return Err(OwnershipError::Store(
            "owner_escrow_secret_name_missing".to_string(),
        ));
    }
    Ok(name)
}

fn owner_secret_url(config: &crate::config::Config) -> Result<Url, OwnershipError> {
    if config.attestation_pod_namespace.is_empty() {
        return Err(OwnershipError::Store(
            "attestation_pod_namespace_missing".to_string(),
        ));
    }
    let name = owner_secret_name(config)?;
    let url = format!(
        "{}/api/v1/namespaces/{}/secrets/{}",
        config.k8s_api_url.trim_end_matches('/'),
        config.attestation_pod_namespace,
        name
    );
    Url::parse(&url).map_err(|err| OwnershipError::Store(format!("k8s_url_invalid:{err}")))
}

fn read_service_account_token(config: &crate::config::Config) -> Result<String, OwnershipError> {
    fs::read_to_string(&config.k8s_service_account_token_path)
        .map(|token| token.trim().to_string())
        .map_err(|err| OwnershipError::Store(format!("k8s_token_read_failed:{err}")))
}

async fn fetch_secret(state: &crate::AppState) -> Result<SecretObject, OwnershipError> {
    let client = build_kube_client(&state.config)?;
    let token = read_service_account_token(&state.config)?;
    let url = owner_secret_url(&state.config)?;
    let response = client
        .get(url)
        .bearer_auth(token)
        .header("Accept", "application/json")
        .send()
        .await
        .map_err(|err| OwnershipError::Store(format!("k8s_secret_get_failed:{err}")))?;

    if response.status().as_u16() == 404 {
        return Err(OwnershipError::Store(
            "owner_escrow_secret_missing".to_string(),
        ));
    }
    if !response.status().is_success() {
        let status = response.status().as_u16();
        let body = response.text().await.unwrap_or_default();
        return Err(OwnershipError::Store(format!(
            "k8s_secret_get_non_200:{status}:{body}"
        )));
    }

    response
        .json::<SecretObject>()
        .await
        .map_err(|err| OwnershipError::Store(format!("k8s_secret_parse_failed:{err}")))
}

async fn put_secret(state: &crate::AppState, secret: &SecretObject) -> Result<(), OwnershipError> {
    let client = build_kube_client(&state.config)?;
    let token = read_service_account_token(&state.config)?;
    let url = owner_secret_url(&state.config)?;
    let response = client
        .put(url)
        .bearer_auth(token)
        .json(secret)
        .send()
        .await
        .map_err(|err| OwnershipError::Store(format!("k8s_secret_put_failed:{err}")))?;

    if !response.status().is_success() {
        let status = response.status().as_u16();
        let body = response.text().await.unwrap_or_default();
        return Err(OwnershipError::Store(format!(
            "k8s_secret_put_non_200:{status}:{body}"
        )));
    }
    Ok(())
}

fn decode_secret_value(
    map: &BTreeMap<String, String>,
    key: &str,
) -> Result<Option<Vec<u8>>, OwnershipError> {
    match map.get(key) {
        Some(encoded) => BASE64_STANDARD
            .decode(encoded.as_bytes())
            .map(Some)
            .map_err(|err| {
                OwnershipError::Store(format!("k8s_secret_base64_decode_failed:{key}:{err}"))
            }),
        None => Ok(None),
    }
}

pub async fn load_owner_seed_material(
    state: &crate::AppState,
) -> Result<OwnerSeedMaterial, OwnershipError> {
    let secret = fetch_secret(state).await?;
    Ok(OwnerSeedMaterial {
        encrypted: decode_secret_value(&secret.data, &state.config.owner_escrow_encrypted_key)?,
        sealed: decode_secret_value(&secret.data, &state.config.owner_escrow_sealed_key)?,
    })
}

pub async fn load_owner_seed_material_from_files(
    state: &crate::AppState,
) -> Result<OwnerSeedMaterial, OwnershipError> {
    let encrypted_path =
        owner_escrow_file_path(&state.config, &state.config.owner_escrow_encrypted_key)?;
    let sealed_path = owner_escrow_file_path(&state.config, &state.config.owner_escrow_sealed_key)?;
    Ok(OwnerSeedMaterial {
        encrypted: read_optional_file(&encrypted_path, &state.config.owner_escrow_encrypted_key)?,
        sealed: read_optional_file(&sealed_path, &state.config.owner_escrow_sealed_key)?,
    })
}

/// Store the password envelope of a first claim in the Secret. Create-only:
/// if the Secret already holds owner seed material nothing is written. The
/// update carries the `resourceVersion` that was read, so the API server
/// refuses it if the Secret changed in between.
pub async fn create_owner_seed_envelope(
    state: &crate::AppState,
    encrypted: &[u8],
) -> Result<EnvelopeCreate, OwnershipError> {
    let mut secret = fetch_secret(state).await?;
    if secret
        .data
        .contains_key(&state.config.owner_escrow_encrypted_key)
        || secret
            .data
            .contains_key(&state.config.owner_escrow_sealed_key)
    {
        return Ok(EnvelopeCreate::AlreadyExists);
    }
    secret.data.insert(
        state.config.owner_escrow_encrypted_key.clone(),
        BASE64_STANDARD.encode(encrypted),
    );
    put_secret(state, &secret).await?;
    Ok(EnvelopeCreate::Created)
}

/// Store the password envelope of a first claim as a file. Create-only: if
/// owner seed material already exists nothing is written.
pub async fn create_owner_seed_envelope_file(
    state: &crate::AppState,
    encrypted: &[u8],
) -> Result<EnvelopeCreate, OwnershipError> {
    let encrypted_path =
        owner_escrow_file_path(&state.config, &state.config.owner_escrow_encrypted_key)?;
    let sealed_path = owner_escrow_file_path(&state.config, &state.config.owner_escrow_sealed_key)?;
    if read_optional_file(&sealed_path, &state.config.owner_escrow_sealed_key)?.is_some() {
        return Ok(EnvelopeCreate::AlreadyExists);
    }
    create_atomic(
        &encrypted_path,
        &state.config.owner_escrow_encrypted_key,
        encrypted,
    )
}

pub async fn update_owner_seed_material(
    state: &crate::AppState,
    encrypted: EscrowValueUpdate<'_>,
    sealed: EscrowValueUpdate<'_>,
) -> Result<(), OwnershipError> {
    let mut secret = fetch_secret(state).await?;

    match encrypted {
        EscrowValueUpdate::Keep => {}
        EscrowValueUpdate::Remove => {
            secret.data.remove(&state.config.owner_escrow_encrypted_key);
        }
        EscrowValueUpdate::Set(bytes) => {
            secret.data.insert(
                state.config.owner_escrow_encrypted_key.clone(),
                BASE64_STANDARD.encode(bytes),
            );
        }
    }

    match sealed {
        EscrowValueUpdate::Keep => {}
        EscrowValueUpdate::Remove => {
            secret.data.remove(&state.config.owner_escrow_sealed_key);
        }
        EscrowValueUpdate::Set(bytes) => {
            secret.data.insert(
                state.config.owner_escrow_sealed_key.clone(),
                BASE64_STANDARD.encode(bytes),
            );
        }
    }

    put_secret(state, &secret).await
}

pub async fn update_owner_seed_material_from_files(
    state: &crate::AppState,
    encrypted: EscrowValueUpdate<'_>,
    sealed: EscrowValueUpdate<'_>,
) -> Result<(), OwnershipError> {
    let encrypted_path =
        owner_escrow_file_path(&state.config, &state.config.owner_escrow_encrypted_key)?;
    let sealed_path = owner_escrow_file_path(&state.config, &state.config.owner_escrow_sealed_key)?;

    match encrypted {
        EscrowValueUpdate::Keep => {}
        EscrowValueUpdate::Remove => {
            if let Err(err) = fs::remove_file(&encrypted_path) {
                if err.kind() != std::io::ErrorKind::NotFound {
                    return Err(OwnershipError::Store(format!(
                        "owner_escrow_remove_failed:{}:{err}",
                        state.config.owner_escrow_encrypted_key
                    )));
                }
            } else {
                sync_parent_dir(&encrypted_path, &state.config.owner_escrow_encrypted_key)?;
            }
        }
        EscrowValueUpdate::Set(bytes) => write_atomic(
            &encrypted_path,
            &state.config.owner_escrow_encrypted_key,
            bytes,
        )?,
    }

    match sealed {
        EscrowValueUpdate::Keep => {}
        EscrowValueUpdate::Remove => {
            if let Err(err) = fs::remove_file(&sealed_path) {
                if err.kind() != std::io::ErrorKind::NotFound {
                    return Err(OwnershipError::Store(format!(
                        "owner_escrow_remove_failed:{}:{err}",
                        state.config.owner_escrow_sealed_key
                    )));
                }
            } else {
                sync_parent_dir(&sealed_path, &state.config.owner_escrow_sealed_key)?;
            }
        }
        EscrowValueUpdate::Set(bytes) => {
            write_atomic(&sealed_path, &state.config.owner_escrow_sealed_key, bytes)?
        }
    }

    Ok(())
}
