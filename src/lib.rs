pub mod attestation;
pub mod config;
pub mod config_store;
pub mod escrow;
pub mod generation_fence;
pub mod guest_resources;
pub mod handlers;
pub mod jwt;
pub mod kbs;
pub mod nonce_tree;
pub mod ownership;
pub mod proof;
pub mod proof_material;
#[cfg(test)]
pub(crate) mod proof_test_support;
pub mod proof_v2;
pub mod quote_pacer;
pub mod receipts;
pub mod sev;

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use tokio::sync::RwLock;

use attestation::AaTokenCache;
use config::Config;
use kbs::KbsCacheEntry;
use ownership::{BootstrapChallenge, OwnershipGuard};
use receipts::ReceiptSigner;

/// Quote pacing and proof bundle v2 state shared by both listeners.
#[derive(Default)]
pub struct ProofState {
    pub pacer: quote_pacer::QuotePacer,
    pub material: proof_material::MaterialStore,
    pub inputs: proof_material::ProofInputsCache,
    pub batches: proof_v2::Batches,
}

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub http_client: reqwest::Client,
    pub aa_token_cache: Arc<RwLock<AaTokenCache>>,
    pub kbs_resource_cache: Arc<RwLock<HashMap<String, KbsCacheEntry>>>,
    pub ownership: Arc<OwnershipGuard>,
    pub bootstrap_challenges: Arc<Mutex<VecDeque<BootstrapChallenge>>>,
    pub receipt_signer: Arc<ReceiptSigner>,
    pub tls_leaf_spki_sha256: [u8; 32],
    pub proof: Arc<ProofState>,
}
