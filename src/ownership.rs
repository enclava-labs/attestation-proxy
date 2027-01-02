use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use bip39::{Language, Mnemonic};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use rand::rngs::SysRng;
use rand::TryRng;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::ErrorKind;
use std::io::Write;
use std::mem::ManuallyDrop;
use std::ops::{Deref, DerefMut};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::ptr;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use sha2::Sha256;

/// Run `f` as blocking work. On the multi-thread runtime the current worker
/// hands its queued tasks to another thread first; elsewhere (current-thread
/// runtime, or no runtime) the closure just runs.
fn blocking_section<T>(f: impl FnOnce() -> T) -> T {
    match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(f)
        }
        _ => f(),
    }
}

/// Serializes the password KDF (see `derive_hkdf_key`).
static KDF_PERMIT: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod kdf_in_flight {
    use std::sync::atomic::{AtomicUsize, Ordering};

    pub static NOW: AtomicUsize = AtomicUsize::new(0);
    pub static MAX: AtomicUsize = AtomicUsize::new(0);

    pub struct Guard;

    pub fn enter() -> Guard {
        let now = NOW.fetch_add(1, Ordering::SeqCst) + 1;
        MAX.fetch_max(now, Ordering::SeqCst);
        Guard
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            NOW.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

pub const UNLOCK_MAX_ATTEMPTS: usize = 5;
pub const UNLOCK_WINDOW_SECONDS: u64 = 60;
pub const BOOTSTRAP_CHALLENGE_MAX_ACTIVE: usize = 32;
pub const SIGNAL_KEY_FILE: &str = "key";
pub const SIGNAL_UNLOCKED_FILE: &str = "unlocked";
pub const SIGNAL_ERROR_FILE: &str = "error";
pub const HANDOFF_DEFAULT_TIMEOUT_SECONDS: u64 = 900;
pub const SIGNAL_APP_DATA_SLOT: &str = "app-data";
pub const SIGNAL_TLS_DATA_SLOT: &str = "tls-data";
pub const OWNER_SEED_ENVELOPE_VERSION: &str = "enclava-owner-seed-wrap-v1";
pub const OWNER_SEED_WRAP_INFO: &[u8] = b"enclava-owner-seed-wrap-v1";
pub const OWNER_LUKS_APP_DATA_INFO: &[u8] = b"enclava-luks-app-data-v1";
pub const OWNER_LUKS_TLS_DATA_INFO: &[u8] = b"enclava-luks-tls-data-v1";
pub const OWNER_ED25519_SEED_INFO: &[u8] = b"enclava-owner-ed25519-seed-v1";
pub const OWNER_AUDIT_EVENT_VERSION: &str = "enclava-owner-audit-v1";

/// Best-effort zeroizing wrapper for fixed-size crypto state from crates that
/// do not implement `Zeroize` or `Drop`. Only use this for stack-only types
/// with no heap allocations or custom destructors.
struct SensitiveState<T> {
    inner: ManuallyDrop<T>,
}

impl<T> SensitiveState<T> {
    fn new(inner: T) -> Self {
        Self {
            inner: ManuallyDrop::new(inner),
        }
    }
}

impl<T> Deref for SensitiveState<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        unsafe { &*((&self.inner as *const ManuallyDrop<T>).cast::<T>()) }
    }
}

impl<T> DerefMut for SensitiveState<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        unsafe { &mut *((&mut self.inner as *mut ManuallyDrop<T>).cast::<T>()) }
    }
}

impl<T> Drop for SensitiveState<T> {
    fn drop(&mut self) {
        unsafe {
            ptr::write_bytes(
                (&mut self.inner as *mut ManuallyDrop<T>).cast::<u8>(),
                0,
                std::mem::size_of::<T>(),
            );
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OwnershipMode {
    Legacy,
    Level1,
    Password,
    AutoUnlock,
}

impl OwnershipMode {
    fn parse(mode: &str) -> Self {
        match mode {
            "level1" => Self::Level1,
            "password" => Self::Password,
            "level2" | "auto-unlock" => Self::AutoUnlock,
            _ => Self::Legacy,
        }
    }

    fn requires_manual_unlock(self) -> bool {
        matches!(self, Self::Level1 | Self::Password | Self::AutoUnlock)
    }

    fn name(self) -> &'static str {
        match self {
            Self::Legacy => "legacy",
            Self::Level1 => "level1",
            Self::Password => "password",
            Self::AutoUnlock => "auto-unlock",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Zeroize)]
pub struct OwnerVolumeKeys {
    pub app_data: [u8; 32],
    pub tls_data: [u8; 32],
}

#[derive(Debug, Deserialize)]
struct OwnerSeedEnvelope {
    version: String,
    nonce: String,
    ciphertext: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnershipState {
    Unclaimed,
    Locked,
    Unlocking,
    Unlocked,
    Error,
}

/// What `begin_teardown` decided under the machine lock: a teardown may run
/// (newly latched, or an earlier latch this process still holds) or must be
/// refused because a live owner flow owns the state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TeardownStart {
    /// This call took the latch; a failure may clear it again.
    NewlyLatched,
    /// The latch was already set (a CAP retry); this call never clears it.
    AlreadyLatched,
    /// A claim, recovery or unlock owns the state: refuse with 423.
    Refused,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum OwnershipError {
    #[error("rate_limited")]
    RateLimited,
    #[error("not_locked")]
    NotLocked,
    #[error("torn_down")]
    TornDown,
    #[error("password_required")]
    PasswordRequired,
    #[error("wrong_password")]
    WrongPassword,
    #[error("instance_id_missing")]
    InstanceIdMissing,
    #[error("timeout")]
    Timeout,
    #[error("unlock_ambiguous: {0}")]
    UnlockAmbiguous(String),
    #[error("filesystem_error: {0}")]
    Filesystem(String),
    #[error("kdf_error: {0}")]
    Kdf(String),
    #[error("envelope_error: {0}")]
    Envelope(String),
    #[error("owner_seed_unavailable: {0}")]
    OwnerSeedUnavailable(String),
    #[error("storage_error: {0}")]
    Store(String),
}

impl OwnershipError {
    /// Whether this failure is environmental (KBS session or reachability,
    /// e.g. after a trustee roll) rather than an ownership fact: such
    /// latched errors may be re-probed later instead of requiring a pod
    /// reboot to clear.
    pub fn is_reprobeable(&self) -> bool {
        matches!(self, Self::OwnerSeedUnavailable(_))
    }
}

/// What a `refresh_ownership_state` run observed in KBS, independent of
/// the machine-state writes it performed. Recovery flows decide on THIS
/// (their own observation) rather than re-reading the machine state, which
/// a concurrent request may have moved on in between.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnershipObservation {
    pub encrypted_present: bool,
    pub sealed_present: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryClaim {
    /// Our refresh recovered to `Locked`: the state is now THIS request's
    /// unlock reservation without a second budget charge (the recovery
    /// probe already recorded the attempt; the spawn section follows).
    UnlockReservation,
    /// Our bare reservation with no seed: the claimable `Unclaimed`
    /// transition was applied.
    Unclaimed,
    /// The state is owned by someone else (concurrent unlock reservation or
    /// a completed unlock): nothing was changed.
    Conflict,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandoffOutcome {
    Unlocked,
    WrongPassword,
    Fatal(String),
    Timeout,
}

pub struct BootstrapChallenge {
    pub challenge_b64: String,
    pub expires_at: Instant,
    pub purpose: BootstrapChallengePurpose,
}

/// Protocol step a bootstrap challenge is minted for. The purpose is minted
/// and consumed together so a challenge issued for one step can never be
/// replayed into the other: a claim challenge can only become a claim, and a
/// mnemonic re-export challenge can only become a re-export.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootstrapChallengePurpose {
    /// First-time ownership claim (`POST /bootstrap/claim`).
    Claim,
    /// Recovery-mnemonic re-export (`POST /bootstrap/mnemonic`).
    ExportMnemonic,
}

impl BootstrapChallengePurpose {
    /// Parse the wire purpose; the empty string keeps the legacy
    /// claim-challenge request shape (no body) working.
    pub fn parse(value: Option<&str>) -> Option<Self> {
        match value {
            None | Some("") | Some("claim") => Some(Self::Claim),
            Some("export-mnemonic") => Some(Self::ExportMnemonic),
            Some(_) => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Claim => "claim",
            Self::ExportMnemonic => "export-mnemonic",
        }
    }
}

const PROOF_MATERIAL_PATH_PREFIX: &str = "/.well-known/confidential/proof-material/";
const ALLOWED_PATHS: &[&str] = &[
    "/health",
    "/v1/attestation",
    "/.well-known/confidential/attestation",
    "/.well-known/confidential/proof-bundle",
    "/unlock",
    "/.well-known/confidential/unlock",
    "/change-password",
    "/.well-known/confidential/change-password",
    "/recover",
    "/.well-known/confidential/recover",
    "/enable-auto-unlock",
    "/.well-known/confidential/enable-auto-unlock",
    "/disable-auto-unlock",
    "/.well-known/confidential/disable-auto-unlock",
    "/.well-known/confidential/bootstrap/challenge",
    "/.well-known/confidential/bootstrap/claim",
    "/.well-known/confidential/bootstrap/mnemonic",
    "/.well-known/confidential/logs",
    "/status",
    "/.well-known/confidential/status",
    // Token-authenticated. Images are unpacked when the pod starts, so the
    // figures matter before the owner unlocks.
    "/.well-known/confidential/guest-resources",
];

fn is_teardown_path(path: &str) -> bool {
    path == "/teardown" || path == "/.well-known/confidential/teardown"
}
fn is_tls_seed_cdh_path(path: &str) -> bool {
    path.starts_with("/cdh/resource/default/")
        && path.ends_with("-tls/workload-secret-seed")
        && !path.contains("/../")
}

struct OwnershipMachine {
    state: OwnershipState,
    error: Option<String>,
    /// Whether the latched error is an environmental ownership-probe failure
    /// (see `OwnershipError::is_reprobeable`). Only meaningful while
    /// `state == Error`; set exclusively by `set_ownership_error` and
    /// cleared by `set_error`, so the re-probe contract cannot silently
    /// drift with error-string formatting.
    error_reprobeable: bool,
    attempts: VecDeque<Instant>,
    /// Bumped on every transition into `Unlocking`. Identifies WHICH
    /// reservation currently owns the state, so a recovery flow can tell
    /// its own (possibly preserved) reservation from a concurrent
    /// request's unlock reservation.
    unlock_generation: u64,
    /// Set once teardown has run to completion (or is running): no claim,
    /// recovery or unlock may write owner-seed material afterwards. A flag,
    /// not a state — the state keeps reporting what the KBS reads say.
    torn_down: bool,
}

pub struct OwnershipGuard {
    mode: OwnershipMode,
    signal_dir: PathBuf,
    machine: Mutex<OwnershipMachine>,
    /// Serializes teardown calls end to end: one in-flight DELETE pair at a
    /// time, held from before `begin_teardown` until the response is built,
    /// so two calls can never interleave their KBS deletes and latch writes.
    teardown_serial: tokio::sync::Mutex<()>,
}

impl OwnershipGuard {
    fn prune_expired_attempts(machine: &mut OwnershipMachine, now: Instant) {
        let window = Duration::from_secs(UNLOCK_WINDOW_SECONDS);
        while let Some(front) = machine.attempts.front() {
            if now.duration_since(*front) >= window {
                machine.attempts.pop_front();
            } else {
                break;
            }
        }
    }

    pub fn begin_secret_operation_attempt(&self) -> Result<(), OwnershipError> {
        if !self.mode.requires_manual_unlock() {
            return Ok(());
        }

        let mut machine = self.machine.lock().expect("ownership lock poisoned");
        let now = Self::now();
        Self::prune_expired_attempts(&mut machine, now);

        if machine.attempts.len() >= UNLOCK_MAX_ATTEMPTS {
            return Err(OwnershipError::RateLimited);
        }

        machine.attempts.push_back(now);
        Ok(())
    }

    pub fn new(mode: String) -> Self {
        Self::new_with_signal_dir(mode, PathBuf::from("/run/ownership-signal"))
    }

    pub(crate) fn new_with_signal_dir(mode: String, signal_dir: PathBuf) -> Self {
        let mode = OwnershipMode::parse(&mode);
        let initial_state = if mode.requires_manual_unlock() {
            OwnershipState::Locked
        } else {
            OwnershipState::Unlocked
        };
        Self {
            mode,
            signal_dir,
            machine: Mutex::new(OwnershipMachine {
                state: initial_state,
                error: None,
                error_reprobeable: false,
                attempts: VecDeque::new(),
                unlock_generation: 0,
                torn_down: false,
            }),
            teardown_serial: tokio::sync::Mutex::new(()),
        }
    }

    /// The teardown serializer; the handler holds it from before
    /// `begin_teardown` until the response is built.
    pub fn teardown_serial(&self) -> &tokio::sync::Mutex<()> {
        &self.teardown_serial
    }

    pub fn begin_unlock_attempt(&self) -> Result<(), OwnershipError> {
        if !self.mode.requires_manual_unlock() {
            return Ok(());
        }

        let mut machine = self.machine.lock().expect("ownership lock poisoned");
        let now = Self::now();
        Self::prune_expired_attempts(&mut machine, now);

        if machine.attempts.len() >= UNLOCK_MAX_ATTEMPTS {
            return Err(OwnershipError::RateLimited);
        }
        if machine.torn_down {
            return Err(OwnershipError::TornDown);
        }
        if !matches!(machine.state, OwnershipState::Locked) {
            return Err(OwnershipError::NotLocked);
        }

        machine.attempts.push_back(now);
        machine.unlock_generation += 1;
        machine.state = OwnershipState::Unlocking;
        machine.error = None;
        Ok(())
    }

    /// Reserve the first ownership claim. Under one lock: `Unclaimed`
    /// becomes this request's `Unlocking` reservation, so exactly one
    /// first-claim request runs at a time; any other state returns `None`
    /// and is left untouched. The returned generation identifies the
    /// reservation for `release_first_claim`.
    pub fn begin_first_claim(&self) -> Option<u64> {
        let mut machine = self.machine.lock().expect("ownership lock poisoned");
        if machine.torn_down || !matches!(machine.state, OwnershipState::Unclaimed) {
            return None;
        }
        machine.unlock_generation += 1;
        machine.state = OwnershipState::Unlocking;
        machine.error = None;
        Some(machine.unlock_generation)
    }

    /// Return a first-claim reservation to `Unclaimed` IF the machine still
    /// holds the bare `Unlocking` reservation owned by `generation`. No-op
    /// once the claim stored its envelope and moved the state on, or another
    /// owner holds the state.
    pub fn release_first_claim(&self, generation: u64) {
        if let Ok(mut machine) = self.machine.lock() {
            if matches!(machine.state, OwnershipState::Unlocking)
                && machine.unlock_generation == generation
            {
                machine.state = OwnershipState::Unclaimed;
                machine.error = None;
            }
        }
    }

    /// Move a first-claim reservation to `Locked` IF the machine still
    /// holds the `Unlocking` reservation owned by `generation`. Returns
    /// whether it did; any other state is left as it is.
    pub fn lock_first_claim(&self, generation: u64) -> bool {
        let mut machine = self.machine.lock().expect("ownership lock poisoned");
        if !matches!(machine.state, OwnershipState::Unlocking)
            || machine.unlock_generation != generation
        {
            return false;
        }
        machine.state = OwnershipState::Locked;
        machine.error = None;
        true
    }

    /// The generation of the `Unclaimed` state, for a refresh that is to
    /// apply its result to that state only. `None` in any other state.
    pub fn unclaimed_generation(&self) -> Option<u64> {
        let machine = self.machine.lock().ok()?;
        matches!(machine.state, OwnershipState::Unclaimed).then_some(machine.unlock_generation)
    }

    /// Apply a refresh that started from `Unclaimed` at `generation`, as
    /// one decision under the lock. Only that same state takes the result:
    /// stored owner seed material makes it `Locked`, none leaves it
    /// `Unclaimed`. A state a claim has reserved or moved on since is left
    /// as it is. Returns whether the result was applied.
    pub fn apply_unclaimed_refresh(&self, generation: u64, owner_seed_present: bool) -> bool {
        let Ok(mut machine) = self.machine.lock() else {
            return false;
        };
        if !matches!(machine.state, OwnershipState::Unclaimed)
            || machine.unlock_generation != generation
        {
            return false;
        }
        if owner_seed_present {
            machine.state = OwnershipState::Locked;
        }
        machine.error = None;
        true
    }

    /// Apply an ownership refresh that saw owner seed material, as one
    /// decision under the lock: an `Unlocking` reservation and an error
    /// that is not re-probeable are left alone, any other state becomes
    /// `Locked`.
    pub fn apply_owner_seed_observed(&self) {
        if let Ok(mut machine) = self.machine.lock() {
            match machine.state {
                OwnershipState::Unlocking => {}
                OwnershipState::Error if !machine.error_reprobeable => {}
                _ => {
                    machine.state = OwnershipState::Locked;
                    machine.error = None;
                }
            }
        }
    }

    /// Apply an ownership refresh that saw no owner seed material, as one
    /// decision under the lock: an `Unlocking` reservation (the in-flight
    /// operation owns the transition) and an error that is not re-probeable
    /// are left alone, `Unclaimed` stays `Unclaimed` and keeps its attempt
    /// window, and any other state becomes `Unclaimed` with the attempt
    /// window cleared.
    pub fn apply_no_owner_seed_observed(&self) {
        if let Ok(mut machine) = self.machine.lock() {
            match machine.state {
                OwnershipState::Unlocking => {}
                OwnershipState::Error if !machine.error_reprobeable => {}
                OwnershipState::Unclaimed => {
                    machine.error = None;
                }
                _ => {
                    machine.state = OwnershipState::Unclaimed;
                    machine.error = None;
                    machine.attempts.clear();
                }
            }
        }
    }

    /// Atomically claim the post-refresh state for a recovery flow that
    /// owns `generation`. Under one lock: when our refresh saw owner seed
    /// material, a `Locked` state or our own preserved reservation becomes
    /// THIS request's unlock reservation (prearmed semantics — the
    /// recovery probe already charged the budget); when the seed is gone,
    /// our own preserved bare `Unlocking` reservation becomes the claimable
    /// `Unclaimed` state. A state now owned by someone else (a concurrent
    /// request's unlock reservation or a completed unlock) is reported as
    /// `Conflict` and never clobbered.
    pub fn claim_recovered_state(
        &self,
        generation: u64,
        observation: OwnershipObservation,
    ) -> RecoveryClaim {
        let mut machine = self.machine.lock().expect("ownership lock poisoned");
        // A legacy seal still proves ownership; it must never reopen claim.
        if observation.encrypted_present || observation.sealed_present {
            let own_reservation = matches!(machine.state, OwnershipState::Unlocking)
                && machine.unlock_generation == generation;
            match machine.state {
                state if own_reservation || matches!(state, OwnershipState::Locked) => {
                    machine.unlock_generation += 1;
                    machine.state = OwnershipState::Unlocking;
                    machine.error = None;
                    RecoveryClaim::UnlockReservation
                }
                _ => RecoveryClaim::Conflict,
            }
        } else if matches!(machine.state, OwnershipState::Unlocking)
            && machine.unlock_generation == generation
        {
            machine.state = OwnershipState::Unclaimed;
            machine.error = None;
            machine.attempts.clear();
            RecoveryClaim::Unclaimed
        } else {
            RecoveryClaim::Conflict
        }
    }

    /// Record an attempt for a recovery probe of a latched environmental
    /// error (see `error_is_reprobeable`), applying the same rate limit and
    /// attempt window as unlock attempts, and atomically reserve the
    /// recovery: the Error state transitions to Unlocking under the same
    /// lock that checked the predicate, so exactly one concurrent request
    /// owns the recovery and the refreshes that follow cannot clobber each
    /// other's reservations. The latched error string is kept until the
    /// recovery resolves (restored on failure by the caller).
    pub fn begin_recovery_from_error(&self) -> Result<u64, OwnershipError> {
        let mut machine = self.machine.lock().expect("ownership lock poisoned");
        let now = Self::now();
        Self::prune_expired_attempts(&mut machine, now);
        if machine.attempts.len() >= UNLOCK_MAX_ATTEMPTS {
            return Err(OwnershipError::RateLimited);
        }
        if machine.torn_down {
            return Err(OwnershipError::TornDown);
        }
        if !matches!(machine.state, OwnershipState::Error) || !machine.error_reprobeable {
            return Err(OwnershipError::NotLocked);
        }
        machine.attempts.push_back(now);
        machine.unlock_generation += 1;
        machine.state = OwnershipState::Unlocking;
        Ok(machine.unlock_generation)
    }

    pub fn begin_recovery_verification(&self) -> Result<(), OwnershipError> {
        let mut machine = self.machine.lock().expect("ownership lock poisoned");
        if machine.torn_down {
            return Err(OwnershipError::TornDown);
        }
        if !matches!(
            machine.state,
            OwnershipState::Locked | OwnershipState::Unclaimed
        ) {
            return Err(OwnershipError::NotLocked);
        }
        machine.unlock_generation += 1;
        machine.state = OwnershipState::Unlocking;
        machine.error = None;
        Ok(())
    }

    pub fn set_locked_after_retry(&self) {
        if let Ok(mut machine) = self.machine.lock() {
            machine.state = OwnershipState::Locked;
            machine.error = None;
        }
    }

    pub fn set_locked(&self) {
        if let Ok(mut machine) = self.machine.lock() {
            machine.state = OwnershipState::Locked;
            machine.error = None;
        }
    }

    pub fn set_unclaimed(&self) {
        if let Ok(mut machine) = self.machine.lock() {
            machine.state = OwnershipState::Unclaimed;
            machine.error = None;
            machine.attempts.clear();
        }
    }

    pub fn set_unclaimed_preserving_attempts(&self) {
        if let Ok(mut machine) = self.machine.lock() {
            machine.state = OwnershipState::Unclaimed;
            machine.error = None;
        }
    }

    pub fn set_unlocking(&self) {
        if let Ok(mut machine) = self.machine.lock() {
            machine.unlock_generation += 1;
            machine.state = OwnershipState::Unlocking;
            machine.error = None;
        }
    }

    pub fn set_unlocked(&self) {
        if let Ok(mut machine) = self.machine.lock() {
            machine.state = OwnershipState::Unlocked;
            machine.error = None;
        }
    }

    /// `set_unlocked` for a watcher that resolved a specific `Unlocking`
    /// reservation (the init-ready watch spawned by the request that took it):
    /// the transition applies only while that reservation is still the
    /// current one, so a late-ready signal cannot overwrite a state a later
    /// claim, recovery or unlock has since taken.
    pub fn set_unlocked_if_generation(&self, generation: u64) {
        if let Ok(mut machine) = self.machine.lock() {
            if matches!(machine.state, OwnershipState::Unlocking)
                && machine.unlock_generation == generation
            {
                machine.state = OwnershipState::Unlocked;
                machine.error = None;
            }
        }
    }

    pub fn set_error(&self, error: impl Into<String>) {
        if let Ok(mut machine) = self.machine.lock() {
            machine.state = OwnershipState::Error;
            machine.error = Some(error.into());
            machine.error_reprobeable = false;
        }
    }

    /// Latch an ownership error, remembering whether it is a re-probeable
    /// environmental failure (`OwnershipError::is_reprobeable`).
    pub fn set_ownership_error(&self, error: &OwnershipError) {
        if let Ok(mut machine) = self.machine.lock() {
            machine.state = OwnershipState::Error;
            machine.error = Some(error.to_string());
            machine.error_reprobeable = error.is_reprobeable();
        }
    }

    /// Latch teardown under the machine lock. `NewlyLatched` when this call
    /// took the latch from `Unclaimed`/`Unlocked` — both mean no in-flight
    /// claim, recovery or unlock owns a write — `AlreadyLatched` when an
    /// earlier call's latch still stands (a CAP retry), and `Refused` for
    /// `Locked`/`Unlocking`/`Error`, so a live owner flow is never fenced
    /// out.
    pub fn begin_teardown(&self) -> TeardownStart {
        let mut machine = self.machine.lock().expect("ownership lock poisoned");
        if machine.torn_down {
            return TeardownStart::AlreadyLatched;
        }
        if !matches!(
            machine.state,
            OwnershipState::Unclaimed | OwnershipState::Unlocked
        ) {
            return TeardownStart::Refused;
        }
        machine.torn_down = true;
        TeardownStart::NewlyLatched
    }

    /// Release the teardown latch after a failed teardown so a transient KBS
    /// error does not wedge a still-running app. Only the call that took the
    /// latch may clear it.
    pub fn clear_teardown(&self) {
        if let Ok(mut machine) = self.machine.lock() {
            machine.torn_down = false;
        }
    }

    /// Restore a re-probeable error latch IF the machine still holds the
    /// bare `Unlocking` recovery reservation owned by `generation`. No-op
    /// once the state moved on or another owner (a concurrent request's
    /// reservation, a completed transition) holds it: used by the recovery
    /// cancellation guard so a dropped request cannot strand the instance
    /// in `Unlocking` with nothing in flight — nor clobber someone else's
    /// in-flight reservation.
    pub fn restore_reprobeable_error_if_unlocking(&self, generation: u64) {
        if let Ok(mut machine) = self.machine.lock() {
            if !matches!(machine.state, OwnershipState::Unlocking)
                || machine.unlock_generation != generation
            {
                return;
            }
            machine.state = OwnershipState::Error;
            machine.error = Some(
                OwnershipError::OwnerSeedUnavailable("recovery_cancelled".to_string()).to_string(),
            );
            machine.error_reprobeable = true;
        }
    }

    /// Whether the latched error is an environmental ownership-probe failure
    /// (KBS session or reachability, e.g. after a trustee roll) rather than
    /// an ownership fact. These states may be re-probed (e.g. at unlock)
    /// instead of requiring a pod reboot to clear. The decision is a stored
    /// flag (see `set_ownership_error`), not error-string matching: any
    /// transition out of Error, or a plain `set_error`, makes this false.
    pub fn error_is_reprobeable(&self) -> bool {
        let machine = self.machine.lock().expect("ownership lock poisoned");
        matches!(machine.state, OwnershipState::Error) && machine.error_reprobeable
    }

    pub fn derive_luks_key(
        &self,
        password: &mut Zeroizing<Vec<u8>>,
        instance_id: &str,
    ) -> Result<Zeroizing<[u8; 32]>, OwnershipError> {
        self.derive_hkdf_key(password, instance_id, b"enclava-storage-v1")
    }

    pub fn derive_password_wrap_key(
        &self,
        password: &mut Zeroizing<Vec<u8>>,
        instance_id: &str,
    ) -> Result<Zeroizing<[u8; 32]>, OwnershipError> {
        self.derive_hkdf_key(password, instance_id, OWNER_SEED_WRAP_INFO)
    }

    fn derive_hkdf_key(
        &self,
        password: &mut Zeroizing<Vec<u8>>,
        instance_id: &str,
        info: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, OwnershipError> {
        if password.is_empty() {
            password.zeroize();
            return Err(OwnershipError::PasswordRequired);
        }
        if instance_id.is_empty() {
            password.zeroize();
            return Err(OwnershipError::InstanceIdMissing);
        }

        let salt = Zeroizing::new(instance_id.as_bytes().to_vec());
        // One derivation at a time: each holds a 64-MiB Argon2id arena, and
        // the container's memory limit is sized for one. Handlers call this
        // inline from async code, so both the wait for the permit and the
        // derivation itself are handed to the runtime as blocking work: a
        // queue of derivations must not park the workers that serve health
        // and status.
        let result = blocking_section(|| {
            let _one_arena = KDF_PERMIT.lock().unwrap_or_else(|e| e.into_inner());
            #[cfg(test)]
            let _in_flight = kdf_in_flight::enter();
            let params = Params::new(65536, 3, 1, Some(32))
                .map_err(|err| OwnershipError::Kdf(err.to_string()))?;
            let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

            let mut stretched = Zeroizing::new([0u8; 32]);
            argon2
                .hash_password_into(
                    password.as_slice(),
                    salt.as_slice(),
                    stretched.as_mut_slice(),
                )
                .map_err(|err| OwnershipError::Kdf(err.to_string()))?;

            let hkdf = SensitiveState::new(Hkdf::<Sha256>::new(
                Some(salt.as_slice()),
                stretched.as_slice(),
            ));
            let mut derived = Zeroizing::new([0u8; 32]);
            if let Err(err) = hkdf.expand(info, &mut derived[..]) {
                derived.zeroize();
                return Err(OwnershipError::Kdf(err.to_string()));
            }

            Ok(derived)
        });

        password.zeroize();
        result
    }

    pub fn decrypt_owner_seed(
        &self,
        envelope_bytes: &[u8],
        wrap_key: &[u8; 32],
    ) -> Result<Zeroizing<[u8; 32]>, OwnershipError> {
        let envelope: OwnerSeedEnvelope = serde_json::from_slice(envelope_bytes)
            .map_err(|err| OwnershipError::Envelope(err.to_string()))?;
        if envelope.version != OWNER_SEED_ENVELOPE_VERSION {
            return Err(OwnershipError::Envelope(format!(
                "unsupported_owner_seed_version:{}",
                envelope.version
            )));
        }

        let nonce_bytes = BASE64_STANDARD
            .decode(envelope.nonce.as_bytes())
            .map_err(|err| OwnershipError::Envelope(err.to_string()))?;
        if nonce_bytes.len() != 12 {
            return Err(OwnershipError::Envelope(format!(
                "owner_seed_nonce_length_invalid:{}",
                nonce_bytes.len()
            )));
        }
        let ciphertext = BASE64_STANDARD
            .decode(envelope.ciphertext.as_bytes())
            .map_err(|err| OwnershipError::Envelope(err.to_string()))?;

        let cipher = Aes256Gcm::new_from_slice(wrap_key)
            .map_err(|err| OwnershipError::Envelope(err.to_string()))?;
        let nonce = Nonce::try_from(nonce_bytes.as_slice())
            .map_err(|_| OwnershipError::Envelope("owner_seed_nonce_length_invalid".to_string()))?;
        let plaintext = cipher
            .decrypt(&nonce, ciphertext.as_ref())
            .map_err(|_| OwnershipError::WrongPassword)?;
        let mut plaintext = Zeroizing::new(plaintext);
        if plaintext.len() != 32 {
            plaintext.zeroize();
            return Err(OwnershipError::Envelope(format!(
                "owner_seed_length_invalid:{}",
                plaintext.len()
            )));
        }

        let mut owner_seed = Zeroizing::new([0u8; 32]);
        owner_seed.copy_from_slice(plaintext.as_slice());
        Ok(owner_seed)
    }

    pub fn encrypt_owner_seed(
        &self,
        owner_seed: &[u8; 32],
        wrap_key: &[u8; 32],
    ) -> Result<Vec<u8>, OwnershipError> {
        let cipher = Aes256Gcm::new_from_slice(wrap_key)
            .map_err(|err| OwnershipError::Envelope(err.to_string()))?;
        let mut nonce_bytes = [0u8; 12];
        SysRng.try_fill_bytes(&mut nonce_bytes).map_err(|err| {
            OwnershipError::Envelope(format!("owner_seed_nonce_entropy_unavailable:{err}"))
        })?;
        let nonce = Nonce::from(nonce_bytes);
        let ciphertext = cipher
            .encrypt(&nonce, owner_seed.as_slice())
            .map_err(|err| OwnershipError::Envelope(err.to_string()))?;
        serde_json::to_vec(&json!({
            "version": OWNER_SEED_ENVELOPE_VERSION,
            "nonce": BASE64_STANDARD.encode(nonce_bytes),
            "ciphertext": BASE64_STANDARD.encode(ciphertext),
        }))
        .map_err(|err| OwnershipError::Envelope(err.to_string()))
    }

    pub fn derive_owner_volume_keys(
        &self,
        owner_seed: &[u8; 32],
    ) -> Result<OwnerVolumeKeys, OwnershipError> {
        let hkdf = SensitiveState::new(Hkdf::<Sha256>::new(None, owner_seed));

        let mut app_data = [0u8; 32];
        if let Err(err) = hkdf.expand(OWNER_LUKS_APP_DATA_INFO, &mut app_data) {
            app_data.zeroize();
            return Err(OwnershipError::Kdf(err.to_string()));
        }

        let mut tls_data = [0u8; 32];
        if let Err(err) = hkdf.expand(OWNER_LUKS_TLS_DATA_INFO, &mut tls_data) {
            app_data.zeroize();
            tls_data.zeroize();
            return Err(OwnershipError::Kdf(err.to_string()));
        }

        Ok(OwnerVolumeKeys { app_data, tls_data })
    }

    pub fn derive_owner_signing_key(
        &self,
        owner_seed: &[u8; 32],
    ) -> Result<SigningKey, OwnershipError> {
        let hkdf = SensitiveState::new(Hkdf::<Sha256>::new(None, owner_seed));
        let mut signing_seed = Zeroizing::new([0u8; 32]);
        hkdf.expand(OWNER_ED25519_SEED_INFO, &mut signing_seed[..])
            .map_err(|err| OwnershipError::Kdf(err.to_string()))?;
        Ok(SigningKey::from_bytes(&signing_seed))
    }

    pub fn owner_public_key_b64url(&self, owner_seed: &[u8; 32]) -> Result<String, OwnershipError> {
        let signing_key = self.derive_owner_signing_key(owner_seed)?;
        let verifying_key: VerifyingKey = signing_key.verifying_key();
        Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(verifying_key.as_bytes()))
    }

    pub fn owner_seed_mnemonic(&self, owner_seed: &[u8; 32]) -> Result<String, OwnershipError> {
        Mnemonic::from_entropy_in(Language::English, owner_seed)
            .map(|mnemonic| mnemonic.to_string())
            .map_err(|err| OwnershipError::Envelope(format!("mnemonic_encode_failed:{err}")))
    }

    pub fn owner_seed_from_mnemonic(
        &self,
        mnemonic: &str,
    ) -> Result<Zeroizing<[u8; 32]>, OwnershipError> {
        let parsed = Mnemonic::parse_in_normalized(Language::English, mnemonic)
            .map_err(|err| OwnershipError::Envelope(format!("mnemonic_parse_failed:{err}")))?;
        let entropy = parsed.to_entropy();
        if entropy.len() != 32 {
            return Err(OwnershipError::Envelope(format!(
                "mnemonic_entropy_length_invalid:{}",
                entropy.len()
            )));
        }
        let mut owner_seed = Zeroizing::new([0u8; 32]);
        owner_seed.copy_from_slice(&entropy);
        Ok(owner_seed)
    }

    pub fn signed_owner_audit_event(
        &self,
        owner_seed: &[u8; 32],
        instance_id: &str,
        ownership_mode: &str,
        action: &str,
        details: Value,
    ) -> Result<Value, OwnershipError> {
        let signing_key = self.derive_owner_signing_key(owner_seed)?;
        let verifying_key = signing_key.verifying_key();
        let payload = json!({
            "kind": "owner_seed_audit",
            "version": OWNER_AUDIT_EVENT_VERSION,
            "timestamp": utc_now(),
            "instance_id": instance_id,
            "ownership_mode": ownership_mode,
            "action": action,
            "details": details,
        });
        let payload_bytes = serde_json::to_vec(&payload).map_err(|err| {
            OwnershipError::Envelope(format!("audit_payload_encode_failed:{err}"))
        })?;
        let signature = signing_key.sign(&payload_bytes);
        Ok(json!({
            "payload": payload,
            "signing_alg": "ed25519",
            "owner_public_key": URL_SAFE_NO_PAD.encode(verifying_key.as_bytes()),
            "signature": URL_SAFE_NO_PAD.encode(signature.to_bytes()),
        }))
    }

    pub fn write_handoff_key(&self, key: &[u8; 32]) -> Result<(), OwnershipError> {
        fs::create_dir_all(&self.signal_dir)
            .map_err(|err| OwnershipError::Filesystem(err.to_string()))?;
        let key_path = self.signal_dir.join(SIGNAL_KEY_FILE);
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&key_path)
            .map_err(|err| OwnershipError::Filesystem(err.to_string()))?;
        file.write_all(key)
            .map_err(|err| OwnershipError::Filesystem(err.to_string()))?;
        file.sync_all()
            .map_err(|err| OwnershipError::Filesystem(err.to_string()))?;
        Ok(())
    }

    pub fn write_password_handoff_keys(
        &self,
        keys: &OwnerVolumeKeys,
    ) -> Result<(), OwnershipError> {
        self.write_password_handoff_keys_for_slots(
            keys,
            &[SIGNAL_APP_DATA_SLOT, SIGNAL_TLS_DATA_SLOT],
        )
    }

    pub fn write_password_handoff_keys_for_slots(
        &self,
        keys: &OwnerVolumeKeys,
        slots: &[&str],
    ) -> Result<(), OwnershipError> {
        self.clear_password_handoff_key_files_for_slots(slots)?;
        for slot in slots {
            match *slot {
                SIGNAL_APP_DATA_SLOT => self.write_slot_handoff_key(slot, &keys.app_data)?,
                SIGNAL_TLS_DATA_SLOT => self.write_slot_handoff_key(slot, &keys.tls_data)?,
                other => {
                    return Err(OwnershipError::Envelope(format!(
                        "unsupported_handoff_slot:{other}"
                    )));
                }
            }
        }
        Ok(())
    }

    fn write_slot_handoff_key(&self, slot: &str, key: &[u8; 32]) -> Result<(), OwnershipError> {
        let slot_dir = self.signal_dir.join(slot);
        fs::create_dir_all(&slot_dir).map_err(|err| OwnershipError::Filesystem(err.to_string()))?;
        let key_path = slot_dir.join(SIGNAL_KEY_FILE);
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&key_path)
            .map_err(|err| OwnershipError::Filesystem(err.to_string()))?;
        file.write_all(key)
            .map_err(|err| OwnershipError::Filesystem(err.to_string()))?;
        file.sync_all()
            .map_err(|err| OwnershipError::Filesystem(err.to_string()))?;
        Ok(())
    }

    fn clear_slot_handoff_files(
        &self,
        slots: &[&str],
        names: &[&str],
    ) -> Result<(), OwnershipError> {
        for slot in slots {
            let slot_dir = self.signal_dir.join(slot);
            for name in names {
                let path = slot_dir.join(name);
                match fs::remove_file(path) {
                    Ok(()) => {}
                    Err(err) if err.kind() == ErrorKind::NotFound => {}
                    Err(err) => return Err(OwnershipError::Filesystem(err.to_string())),
                }
            }
        }
        Ok(())
    }

    pub fn clear_password_handoff_key_files(&self) -> Result<(), OwnershipError> {
        self.clear_password_handoff_key_files_for_slots(&[
            SIGNAL_APP_DATA_SLOT,
            SIGNAL_TLS_DATA_SLOT,
        ])
    }

    pub fn clear_password_handoff_key_files_for_slots(
        &self,
        slots: &[&str],
    ) -> Result<(), OwnershipError> {
        self.clear_slot_handoff_files(slots, &[SIGNAL_KEY_FILE])
    }

    pub fn clear_password_handoff_retry_files(&self) -> Result<(), OwnershipError> {
        self.clear_password_handoff_retry_files_for_slots(&[
            SIGNAL_APP_DATA_SLOT,
            SIGNAL_TLS_DATA_SLOT,
        ])
    }

    pub fn clear_password_handoff_retry_files_for_slots(
        &self,
        slots: &[&str],
    ) -> Result<(), OwnershipError> {
        self.clear_slot_handoff_files(slots, &[SIGNAL_KEY_FILE, SIGNAL_ERROR_FILE])
    }

    pub fn poll_handoff_result(&self, timeout_secs: u64) -> Result<HandoffOutcome, OwnershipError> {
        let timeout = if timeout_secs == 0 {
            Duration::from_secs(HANDOFF_DEFAULT_TIMEOUT_SECONDS)
        } else {
            Duration::from_secs(timeout_secs)
        };
        let deadline = Self::now() + timeout;
        let unlocked_path = self.signal_dir.join(SIGNAL_UNLOCKED_FILE);
        let error_path = self.signal_dir.join(SIGNAL_ERROR_FILE);

        loop {
            if unlocked_path.exists() {
                return Ok(HandoffOutcome::Unlocked);
            }
            if error_path.exists() {
                let message = fs::read_to_string(&error_path)
                    .map_err(|err| OwnershipError::Filesystem(err.to_string()))?;
                let trimmed = message.trim();
                if trimmed.eq("wrong_password") {
                    return Ok(HandoffOutcome::WrongPassword);
                }
                let fatal = if trimmed.is_empty() {
                    "unknown_error".to_string()
                } else {
                    trimmed.to_string()
                };
                return Ok(HandoffOutcome::Fatal(fatal));
            }
            if Self::now() >= deadline {
                return Ok(HandoffOutcome::Timeout);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    pub fn poll_password_handoff_result(
        &self,
        timeout_secs: u64,
    ) -> Result<HandoffOutcome, OwnershipError> {
        self.poll_slot_handoff_result(&[SIGNAL_APP_DATA_SLOT, SIGNAL_TLS_DATA_SLOT], timeout_secs)
    }

    pub fn poll_password_handoff_result_for_slots(
        &self,
        slots: &[&str],
        timeout_secs: u64,
    ) -> Result<HandoffOutcome, OwnershipError> {
        self.poll_slot_handoff_result(slots, timeout_secs)
    }

    fn poll_slot_handoff_result(
        &self,
        slots: &[&str],
        timeout_secs: u64,
    ) -> Result<HandoffOutcome, OwnershipError> {
        let timeout = if timeout_secs == 0 {
            Duration::from_secs(HANDOFF_DEFAULT_TIMEOUT_SECONDS)
        } else {
            Duration::from_secs(timeout_secs)
        };
        let deadline = Self::now() + timeout;

        loop {
            let mut unlocked_count = 0usize;
            for slot in slots {
                let slot_dir = self.signal_dir.join(slot);
                let unlocked_path = slot_dir.join(SIGNAL_UNLOCKED_FILE);
                let error_path = slot_dir.join(SIGNAL_ERROR_FILE);

                if unlocked_path.exists() {
                    unlocked_count += 1;
                    continue;
                }

                if error_path.exists() {
                    let message = fs::read_to_string(&error_path)
                        .map_err(|err| OwnershipError::Filesystem(err.to_string()))?;
                    let trimmed = message.trim();
                    let fatal = if trimmed.is_empty() {
                        format!("{slot}:unknown_error")
                    } else {
                        format!("{slot}:{trimmed}")
                    };
                    return Ok(HandoffOutcome::Fatal(fatal));
                }
            }

            if unlocked_count == slots.len() {
                return Ok(HandoffOutcome::Unlocked);
            }
            if Self::now() >= deadline {
                return Ok(HandoffOutcome::Timeout);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    pub fn clear_handoff_retry_files(&self) -> Result<(), OwnershipError> {
        for name in [SIGNAL_KEY_FILE, SIGNAL_ERROR_FILE] {
            let path = self.signal_dir.join(name);
            match fs::remove_file(path) {
                Ok(()) => {}
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                Err(err) => return Err(OwnershipError::Filesystem(err.to_string())),
            }
        }
        Ok(())
    }

    /// Returns true if the request should be blocked (gated).
    pub fn should_gate(&self, path: &str) -> bool {
        if !self.mode.requires_manual_unlock() {
            return false;
        }
        if is_tls_seed_cdh_path(path) {
            return false;
        }
        let state = self.current_state();
        if matches!(state, OwnershipState::Unlocked) {
            return false;
        }
        // An unclaimed guest holds no owner-seed material, so teardown's
        // idempotent KBS deletes may run; the handler's own latch still
        // refuses while a claim, recovery or unlock is in flight.
        if matches!(state, OwnershipState::Unclaimed) && is_teardown_path(path) {
            return false;
        }
        !ALLOWED_PATHS.contains(&path) && !path.starts_with(PROOF_MATERIAL_PATH_PREFIX)
    }

    /// Returns JSON describing the ownership state.
    pub fn state_json(&self) -> Value {
        if !self.mode.requires_manual_unlock() {
            return json!({ "error": "not_found" });
        }
        let machine = self.machine.lock().expect("ownership lock poisoned");
        json!({
            "state": state_name(machine.state),
            "mode": self.mode.name(),
            "error": machine.error,
            // Auto-unlock is hard-disabled; the field is kept for schema
            // compatibility and can never report an engaged auto unlock.
            "auto_unlock_enabled": false,
        })
    }

    pub fn is_level1(&self) -> bool {
        self.mode == OwnershipMode::Level1
    }

    pub fn is_password_mode(&self) -> bool {
        self.mode == OwnershipMode::Password
    }

    pub fn is_auto_unlock_mode(&self) -> bool {
        self.mode == OwnershipMode::AutoUnlock
    }

    pub fn requires_manual_unlock(&self) -> bool {
        self.mode.requires_manual_unlock()
    }

    pub fn is_unclaimed(&self) -> bool {
        matches!(self.current_state(), OwnershipState::Unclaimed)
    }

    pub fn is_unlocking(&self) -> bool {
        matches!(self.current_state(), OwnershipState::Unlocking)
    }

    /// The generation of the live `Unlocking` reservation, if any. Used by
    /// the init-ready watcher to scope its completion to the reservation
    /// that spawned it.
    pub fn current_unlock_generation(&self) -> Option<u64> {
        let machine = self.machine.lock().ok()?;
        matches!(machine.state, OwnershipState::Unlocking).then_some(machine.unlock_generation)
    }

    pub fn is_locked(&self) -> bool {
        matches!(self.current_state(), OwnershipState::Locked)
    }

    pub fn is_unlocked(&self) -> bool {
        matches!(self.current_state(), OwnershipState::Unlocked)
    }

    pub fn health_status(&self) -> (u16, Value) {
        let timestamp = chrono_timestamp();
        if !self.mode.requires_manual_unlock() {
            return (
                200,
                json!({
                    "status": "ok",
                    "service": "attestation-proxy",
                    "timestamp": timestamp,
                }),
            );
        }

        let machine = self.machine.lock().expect("ownership lock poisoned");
        let state = state_name(machine.state);
        let (status, code) = match machine.state {
            OwnershipState::Unlocked => ("ok", 200),
            OwnershipState::Unclaimed => ("unclaimed", 200),
            _ => ("locked", 423),
        };

        (
            code,
            json!({
                "status": status,
                "state": state,
                "service": "attestation-proxy",
                "timestamp": timestamp,
                // Schema compatibility: automatic unlocking is impossible.
                "auto_unlock_enabled": false,
            }),
        )
    }

    fn current_state(&self) -> OwnershipState {
        self.machine.lock().expect("ownership lock poisoned").state
    }

    fn now() -> Instant {
        Instant::now()
    }

    #[allow(dead_code)]
    fn unlock_window() -> Duration {
        Duration::from_secs(UNLOCK_WINDOW_SECONDS)
    }
}

fn state_name(state: OwnershipState) -> &'static str {
    match state {
        OwnershipState::Unclaimed => "unclaimed",
        OwnershipState::Locked => "locked",
        OwnershipState::Unlocking => "unlocking",
        OwnershipState::Unlocked => "unlocked",
        OwnershipState::Error => "error",
    }
}

/// UTC timestamp in ISO 8601 format, matching Python's datetime.now(timezone.utc).isoformat().
fn chrono_timestamp() -> String {
    use std::time::SystemTime;
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default();
    let secs = now.as_secs();

    let days = secs / 86400;
    let time_of_day = secs % 86400;
    let hours = time_of_day / 3600;
    let minutes = (time_of_day % 3600) / 60;
    let seconds = time_of_day % 60;
    let micros = now.subsec_micros();

    let (year, month, day) = days_to_ymd(days);

    format!("{year:04}-{month:02}-{day:02}T{hours:02}:{minutes:02}:{seconds:02}.{micros:06}+00:00")
}

fn days_to_ymd(mut days: u64) -> (u64, u64, u64) {
    days += 719468;
    let era = days / 146097;
    let doe = days - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m, d)
}

pub fn utc_now() -> String {
    chrono_timestamp()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::time::{SystemTime, UNIX_EPOCH};

    const _: () = {
        const LIVE_ROLLOUT_BUDGET_SECONDS: u64 = 600;
        assert!(
            HANDOFF_DEFAULT_TIMEOUT_SECONDS >= LIVE_ROLLOUT_BUDGET_SECONDS,
            "owner-seed handoff timeout must cover slow Kata first boot within the CAP rollout budget"
        );
    };

    #[test]
    fn state_machine_transitions() {
        let signal_dir = test_signal_dir("state-machine-transition");
        let guard =
            OwnershipGuard::new_with_signal_dir("level1".to_string(), signal_dir.path.clone());

        assert!(guard.begin_unlock_attempt().is_ok());
        assert_eq!(guard.begin_unlock_attempt(), Err(OwnershipError::NotLocked));

        guard.set_locked_after_retry();
        assert!(guard.begin_unlock_attempt().is_ok());

        let signal_dir = test_signal_dir("state-machine-rate-limit");
        let guard =
            OwnershipGuard::new_with_signal_dir("level1".to_string(), signal_dir.path.clone());
        for _ in 0..UNLOCK_MAX_ATTEMPTS {
            assert!(guard.begin_unlock_attempt().is_ok());
            guard.set_locked_after_retry();
        }
        assert_eq!(
            guard.begin_unlock_attempt(),
            Err(OwnershipError::RateLimited)
        );
    }

    #[test]
    fn unclaimed_refresh_applies_only_to_the_state_it_started_from() {
        let guard = OwnershipGuard::new("password".to_string());
        guard.set_unclaimed();

        // Nothing stored: still unclaimed. Something stored: locked.
        let generation = guard.unclaimed_generation().expect("unclaimed");
        assert!(guard.apply_unclaimed_refresh(generation, false));
        assert!(guard.is_unclaimed());
        assert!(guard.apply_unclaimed_refresh(generation, true));
        assert!(guard.is_locked());
        assert_eq!(guard.unclaimed_generation(), None);

        // A claim that ran while the refresh was reading keeps its state,
        // reserved or finished, whatever the refresh saw.
        guard.set_unclaimed();
        let stale = guard.unclaimed_generation().expect("unclaimed");
        let claim = guard.begin_first_claim().expect("reservation");
        assert!(!guard.apply_unclaimed_refresh(stale, true));
        assert!(!guard.apply_unclaimed_refresh(stale, false));
        assert!(guard.is_unlocking());
        assert!(guard.lock_first_claim(claim));
        guard.set_unlocked();
        assert!(!guard.apply_unclaimed_refresh(stale, true));
        assert!(!guard.apply_unclaimed_refresh(stale, false));
        assert!(guard.is_unlocked());

        // So does the state a failed claim released.
        guard.set_unclaimed();
        let stale = guard.unclaimed_generation().expect("unclaimed");
        let claim = guard.begin_first_claim().expect("reservation");
        guard.release_first_claim(claim);
        assert!(!guard.apply_unclaimed_refresh(stale, true));
        assert!(guard.is_unclaimed());
    }

    #[test]
    fn refresh_without_owner_seed_keeps_a_first_claim_reservation() {
        let guard = OwnershipGuard::new("password".to_string());

        // Locked with nothing stored becomes unclaimed, attempts cleared.
        guard.begin_secret_operation_attempt().unwrap();
        guard.apply_no_owner_seed_observed();
        assert!(guard.is_unclaimed());
        assert_eq!(guard.machine.lock().unwrap().attempts.len(), 0);

        // Unclaimed stays unclaimed and keeps its attempt window.
        guard.begin_secret_operation_attempt().unwrap();
        guard.apply_no_owner_seed_observed();
        assert!(guard.is_unclaimed());
        assert_eq!(guard.machine.lock().unwrap().attempts.len(), 1);

        // A first-claim reservation is left in place.
        let generation = guard.begin_first_claim().expect("reservation");
        guard.apply_no_owner_seed_observed();
        assert!(guard.is_unlocking());
        assert_eq!(guard.begin_first_claim(), None);
        assert_eq!(guard.machine.lock().unwrap().attempts.len(), 1);

        // Only the reservation's own generation moves it to locked.
        assert!(!guard.lock_first_claim(generation + 1));
        assert!(guard.is_unlocking());
        assert!(guard.lock_first_claim(generation));
        assert!(guard.is_locked());
        guard.set_unlocked();
        assert!(!guard.lock_first_claim(generation));
        assert!(guard.is_unlocked());
    }

    #[test]
    fn unclaimed_recovery_reservation_is_atomic_and_preserves_attempts() {
        let signal_dir = test_signal_dir("unclaimed-recovery-reservation");
        let guard =
            OwnershipGuard::new_with_signal_dir("password".to_string(), signal_dir.path.clone());
        guard.set_unclaimed();

        for _ in 0..UNLOCK_MAX_ATTEMPTS {
            assert!(guard.begin_secret_operation_attempt().is_ok());
            assert!(guard.begin_recovery_verification().is_ok());
            assert_eq!(
                guard.begin_recovery_verification(),
                Err(OwnershipError::NotLocked),
                "a second recovery must not replace the active reservation"
            );
            guard.set_unclaimed_preserving_attempts();
        }

        assert_eq!(
            guard.begin_secret_operation_attempt(),
            Err(OwnershipError::RateLimited),
            "restoring unclaimed state must retain recovery attempts"
        );
    }

    #[test]
    fn teardown_latch_refuses_owner_seed_writes_until_cleared() {
        let guard = OwnershipGuard::new("password".to_string());

        // Teardown latches only from Unclaimed/Unlocked: a live owner flow
        // is never fenced out.
        guard.set_locked();
        assert_eq!(guard.begin_teardown(), TeardownStart::Refused);
        guard.set_unlocking();
        assert_eq!(guard.begin_teardown(), TeardownStart::Refused);
        guard.set_error("handoff_failed");
        assert_eq!(guard.begin_teardown(), TeardownStart::Refused);

        guard.set_unclaimed();
        assert_eq!(guard.begin_teardown(), TeardownStart::NewlyLatched);
        // Idempotent: a CAP retry re-enters the same latch.
        assert_eq!(guard.begin_teardown(), TeardownStart::AlreadyLatched);
        assert_eq!(guard.begin_first_claim(), None);
        assert_eq!(
            guard.begin_recovery_verification(),
            Err(OwnershipError::TornDown)
        );
        assert_eq!(guard.begin_unlock_attempt(), Err(OwnershipError::TornDown));

        // A completed teardown keeps the latch even if the observed state
        // later drifts to Locked.
        guard.set_locked();
        assert_eq!(guard.begin_unlock_attempt(), Err(OwnershipError::TornDown));
        assert_eq!(guard.begin_first_claim(), None);

        // Only an explicit clear (a failed teardown) reopens the writes.
        guard.clear_teardown();
        guard.set_unclaimed();
        assert!(guard.begin_first_claim().is_some());
    }

    #[test]
    fn recovery_from_error_is_refused_while_torn_down() {
        let guard = OwnershipGuard::new("password".to_string());
        guard.set_unlocked();
        assert_eq!(guard.begin_teardown(), TeardownStart::NewlyLatched);
        guard.set_error("owner_seed_unavailable: kbs unreachable");
        assert_eq!(
            guard.begin_recovery_from_error(),
            Err(OwnershipError::TornDown)
        );
    }

    #[test]
    fn teardown_gate_passes_only_for_unclaimed_teardown_paths() {
        let guard = OwnershipGuard::new("password".to_string());

        for path in ["/teardown", "/.well-known/confidential/teardown"] {
            guard.set_unclaimed();
            assert!(!guard.should_gate(path), "{path} must reach the handler");
            assert!(guard.should_gate("/cdh/resource/default/x"));

            guard.set_locked();
            assert!(guard.should_gate(path), "{path} stays gated while locked");
            guard.set_unlocking();
            assert!(
                guard.should_gate(path),
                "{path} stays gated while unlocking"
            );
            guard.set_error("handoff_failed");
            assert!(guard.should_gate(path), "{path} stays gated on error");

            // Unlocked passes the gate for every path.
            guard.set_unlocked();
            assert!(!guard.should_gate(path));
        }
    }

    #[test]
    fn health_and_gate_contract_for_manual_unlock_states() {
        let signal_dir = test_signal_dir("state-contract");
        let guard =
            OwnershipGuard::new_with_signal_dir("password".to_string(), signal_dir.path.clone());
        let gated_path = "/cdh/resource/default/instance-test-01-owner/seed-encrypted";

        guard.set_unclaimed();
        let (status, body) = guard.health_status();
        assert_eq!(status, 200);
        assert_eq!(
            body.get("status").and_then(Value::as_str),
            Some("unclaimed")
        );
        assert_eq!(body.get("state").and_then(Value::as_str), Some("unclaimed"));
        assert_eq!(
            body.get("auto_unlock_enabled").and_then(Value::as_bool),
            Some(false)
        );
        assert!(!guard.should_gate("/unlock"));
        assert!(!guard.should_gate("/.well-known/confidential/proof-bundle"));
        assert!(guard.should_gate(gated_path));
        assert!(
            !guard.should_gate("/cdh/resource/default/instance-test-01-tls/workload-secret-seed")
        );
        assert!(
            guard.should_gate("/cdh/resource/default/instance-test-01-state/workload-secret-seed")
        );

        guard.set_locked();
        let (status, body) = guard.health_status();
        assert_eq!(status, 423);
        assert_eq!(body.get("status").and_then(Value::as_str), Some("locked"));
        assert_eq!(body.get("state").and_then(Value::as_str), Some("locked"));
        assert!(guard.should_gate(gated_path));
        assert!(!guard.should_gate("/.well-known/confidential/proof-bundle"));
        assert!(
            !guard.should_gate("/.well-known/confidential/proof-material/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
        );

        guard.set_unlocking();
        let (status, body) = guard.health_status();
        assert_eq!(status, 423);
        assert_eq!(body.get("status").and_then(Value::as_str), Some("locked"));
        assert_eq!(body.get("state").and_then(Value::as_str), Some("unlocking"));
        assert!(guard.should_gate(gated_path));

        guard.set_unlocked();
        let (status, body) = guard.health_status();
        assert_eq!(status, 200);
        assert_eq!(body.get("status").and_then(Value::as_str), Some("ok"));
        assert_eq!(body.get("state").and_then(Value::as_str), Some("unlocked"));
        assert!(!guard.should_gate(gated_path));

        guard.set_error("handoff_failed");
        let (status, body) = guard.health_status();
        assert_eq!(status, 423);
        assert_eq!(body.get("status").and_then(Value::as_str), Some("locked"));
        assert_eq!(body.get("state").and_then(Value::as_str), Some("error"));
        assert!(guard.should_gate(gated_path));
    }

    #[test]
    fn kdf_parity_and_zeroize() {
        let signal_dir = test_signal_dir("kdf");
        let guard =
            OwnershipGuard::new_with_signal_dir("level1".to_string(), signal_dir.path.clone());

        let mut password = Zeroizing::new(b"password123".to_vec());
        let key = guard
            .derive_luks_key(&mut password, "instance-abc")
            .expect("kdf should succeed");
        assert_eq!(
            to_hex(&key[..]),
            "53713008dae51be0b32cb3815404c355483bc629703f80f26095ede6144c1182"
        );
        assert_eq!(key.len(), 32);
    }

    #[test]
    fn password_wrap_key_and_owner_volume_key_derivation() {
        let signal_dir = test_signal_dir("password-wrap");
        let guard =
            OwnershipGuard::new_with_signal_dir("password".to_string(), signal_dir.path.clone());

        let mut password = Zeroizing::new(b"password123".to_vec());
        let wrap_key = guard
            .derive_password_wrap_key(&mut password, "instance-abc")
            .expect("wrap key should succeed");
        assert_eq!(
            to_hex(&wrap_key[..]),
            "2c7b877bebfd61a2c243b049e6af6f846bfe8cfce47063ebc4aba70e17b1d783"
        );

        let owner_seed = [0x11; 32];
        let derived = guard
            .derive_owner_volume_keys(&owner_seed)
            .expect("owner volume keys should derive");
        assert_eq!(
            to_hex(&derived.app_data),
            "012dd48a05c1cdd4f9b39757ebc52f90467dd6637592117389d1be7b4c983db1"
        );
        assert_eq!(
            to_hex(&derived.tls_data),
            "8ba979f1d25fa60fde064d0d73ffa51a95ee068a8602798a5f61555ebee7c418"
        );
    }

    #[test]
    fn decrypt_owner_seed_and_multi_slot_handoff() {
        let signal_dir = test_signal_dir("password-slots");
        let guard =
            OwnershipGuard::new_with_signal_dir("password".to_string(), signal_dir.path.clone());

        let owner_seed = [0x22; 32];
        let wrap_key = [0x33; 32];
        let envelope = test_owner_seed_envelope_json(&owner_seed, &wrap_key);
        let decrypted = guard
            .decrypt_owner_seed(envelope.as_bytes(), &wrap_key)
            .expect("seed decrypt should succeed");
        assert_eq!(&*decrypted, &owner_seed);

        let keys = guard
            .derive_owner_volume_keys(&owner_seed)
            .expect("derive owner volume keys");
        guard
            .write_password_handoff_keys(&keys)
            .expect("write password slot keys");

        assert_eq!(
            fs::read(
                signal_dir
                    .path
                    .join(SIGNAL_APP_DATA_SLOT)
                    .join(SIGNAL_KEY_FILE)
            )
            .expect("read app-data key"),
            keys.app_data.to_vec()
        );
        assert_eq!(
            fs::read(
                signal_dir
                    .path
                    .join(SIGNAL_TLS_DATA_SLOT)
                    .join(SIGNAL_KEY_FILE)
            )
            .expect("read tls-data key"),
            keys.tls_data.to_vec()
        );

        fs::create_dir_all(signal_dir.path.join(SIGNAL_APP_DATA_SLOT)).expect("create app slot");
        fs::create_dir_all(signal_dir.path.join(SIGNAL_TLS_DATA_SLOT)).expect("create tls slot");
        fs::write(
            signal_dir
                .path
                .join(SIGNAL_APP_DATA_SLOT)
                .join(SIGNAL_UNLOCKED_FILE),
            "ok",
        )
        .expect("write app unlocked");
        fs::write(
            signal_dir
                .path
                .join(SIGNAL_TLS_DATA_SLOT)
                .join(SIGNAL_UNLOCKED_FILE),
            "ok",
        )
        .expect("write tls unlocked");

        assert_eq!(
            guard
                .poll_password_handoff_result(1)
                .expect("password handoff result"),
            HandoffOutcome::Unlocked
        );
    }

    #[test]
    fn password_handoff_can_target_app_data_only() {
        let signal_dir = test_signal_dir("password-app-data-only");
        let guard =
            OwnershipGuard::new_with_signal_dir("password".to_string(), signal_dir.path.clone());

        let owner_seed = [0x25; 32];
        let keys = guard
            .derive_owner_volume_keys(&owner_seed)
            .expect("derive owner volume keys");
        guard
            .write_password_handoff_keys_for_slots(&keys, &[SIGNAL_APP_DATA_SLOT])
            .expect("write app-data key");

        assert_eq!(
            fs::read(
                signal_dir
                    .path
                    .join(SIGNAL_APP_DATA_SLOT)
                    .join(SIGNAL_KEY_FILE)
            )
            .expect("read app-data key"),
            keys.app_data.to_vec()
        );
        assert!(
            !signal_dir
                .path
                .join(SIGNAL_TLS_DATA_SLOT)
                .join(SIGNAL_KEY_FILE)
                .exists(),
            "tls-data key should not be written for app-data-only handoff"
        );

        fs::write(
            signal_dir
                .path
                .join(SIGNAL_APP_DATA_SLOT)
                .join(SIGNAL_UNLOCKED_FILE),
            "unlocked_at=now",
        )
        .expect("write app-data unlocked");
        assert_eq!(
            guard
                .poll_password_handoff_result_for_slots(&[SIGNAL_APP_DATA_SLOT], 1)
                .expect("poll app-data handoff"),
            HandoffOutcome::Unlocked
        );
    }

    #[test]
    fn password_mode_reports_wrong_password_for_bad_envelope_auth() {
        let signal_dir = test_signal_dir("password-bad-envelope");
        let guard =
            OwnershipGuard::new_with_signal_dir("password".to_string(), signal_dir.path.clone());
        let owner_seed = [0x44; 32];
        let wrap_key = [0x55; 32];
        let envelope = test_owner_seed_envelope_json(&owner_seed, &wrap_key);

        let bad_wrap_key = [0x66; 32];
        assert_eq!(
            guard.decrypt_owner_seed(envelope.as_bytes(), &bad_wrap_key),
            Err(OwnershipError::WrongPassword)
        );
    }

    #[test]
    fn password_kdf_runs_one_derivation_at_a_time() {
        let signal_dir = test_signal_dir("kdf-one-at-a-time");
        let guard = std::sync::Arc::new(OwnershipGuard::new_with_signal_dir(
            "level1".to_string(),
            signal_dir.path.clone(),
        ));
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let guard = guard.clone();
                std::thread::spawn(move || {
                    let mut password = Zeroizing::new(b"correct horse".to_vec());
                    guard
                        .derive_password_wrap_key(&mut password, "instance-abc")
                        .expect("derive")
                })
            })
            .collect();
        let keys: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert!(keys.windows(2).all(|w| w[0].as_slice() == w[1].as_slice()));
        assert_eq!(
            kdf_in_flight::MAX.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "more than one Argon2id arena was live at once"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn derivations_waiting_for_the_permit_leave_the_runtime_responsive() {
        let signal_dir = test_signal_dir("kdf-queue-responsive");
        let guard = std::sync::Arc::new(OwnershipGuard::new_with_signal_dir(
            "level1".to_string(),
            signal_dir.path.clone(),
        ));
        // Hold the permit so every derivation below waits for it: one per
        // worker, which parks the whole runtime unless the wait is handed
        // over as blocking work.
        let permit = KDF_PERMIT.lock().unwrap_or_else(|e| e.into_inner());
        let derivations: Vec<_> = (0..2)
            .map(|_| {
                let guard = guard.clone();
                tokio::spawn(async move {
                    let mut password = Zeroizing::new(b"correct horse".to_vec());
                    guard
                        .derive_password_wrap_key(&mut password, "instance-abc")
                        .expect("derive");
                })
            })
            .collect();
        // Wait on a plain thread channel: with every worker parked the
        // runtime's own timers would stall too.
        let (served_tx, served_rx) = std::sync::mpsc::channel();
        std::thread::sleep(std::time::Duration::from_millis(200));
        tokio::spawn(async move {
            let _ = served_tx.send("served");
        });
        let served = served_rx.recv_timeout(std::time::Duration::from_secs(2));
        drop(permit);
        assert_eq!(
            served.expect("an unrelated task must run while derivations wait"),
            "served"
        );
        for derivation in derivations {
            derivation.await.expect("derivation task");
        }
    }

    #[test]
    fn derive_luks_key_zeroizes_source_password_buffer() {
        let signal_dir = test_signal_dir("kdf-source-zeroize");
        let guard =
            OwnershipGuard::new_with_signal_dir("level1".to_string(), signal_dir.path.clone());

        let mut password = Zeroizing::new(b"password123".to_vec());

        let key = guard
            .derive_luks_key(&mut password, "instance-abc")
            .expect("kdf should succeed");

        assert_eq!(key.len(), 32);
        assert!(
            password.iter().all(|byte| *byte == 0),
            "caller-owned password buffer must be zeroized by derive_luks_key"
        );
    }

    #[test]
    fn signed_owner_audit_event_is_verifiable() {
        let signal_dir = test_signal_dir("signed-owner-audit");
        let guard =
            OwnershipGuard::new_with_signal_dir("password".to_string(), signal_dir.path.clone());
        let owner_seed = [0x7a; 32];

        let event = guard
            .signed_owner_audit_event(
                &owner_seed,
                "instance-abc",
                "password",
                "recover",
                json!({"warning": "transient_warning"}),
            )
            .expect("sign owner audit event");
        let payload = event.get("payload").cloned().expect("payload");
        let payload_bytes = serde_json::to_vec(&payload).expect("payload bytes");

        let owner_public_key = URL_SAFE_NO_PAD
            .decode(
                event
                    .get("owner_public_key")
                    .and_then(Value::as_str)
                    .expect("owner public key")
                    .as_bytes(),
            )
            .expect("decode owner public key");
        let owner_public_key: [u8; 32] = owner_public_key
            .try_into()
            .expect("owner public key length");
        let verifying_key =
            VerifyingKey::from_bytes(&owner_public_key).expect("parse verifying key");

        let signature = URL_SAFE_NO_PAD
            .decode(
                event
                    .get("signature")
                    .and_then(Value::as_str)
                    .expect("signature")
                    .as_bytes(),
            )
            .expect("decode signature");
        let signature: [u8; 64] = signature.try_into().expect("signature length");
        let signature = Signature::from_bytes(&signature);

        verifying_key
            .verify(&payload_bytes, &signature)
            .expect("verify audit signature");
        assert_eq!(
            payload.get("action").and_then(Value::as_str),
            Some("recover")
        );
        assert_eq!(
            payload.get("version").and_then(Value::as_str),
            Some(OWNER_AUDIT_EVENT_VERSION)
        );
    }

    #[test]
    fn handoff_poll_paths() {
        let signal_dir = test_signal_dir("handoff");
        let guard =
            OwnershipGuard::new_with_signal_dir("level1".to_string(), signal_dir.path.clone());

        let key = [0xAB; 32];
        guard
            .write_handoff_key(&key)
            .expect("key write should succeed");

        let key_path = signal_dir.path.join(SIGNAL_KEY_FILE);
        assert_eq!(fs::read(&key_path).expect("read key file"), key.to_vec());
        let mode = fs::metadata(&key_path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);

        fs::write(
            signal_dir.path.join(SIGNAL_UNLOCKED_FILE),
            "unlocked_at=now",
        )
        .expect("write unlocked");
        assert_eq!(
            guard.poll_handoff_result(1).expect("unlocked result"),
            HandoffOutcome::Unlocked
        );

        fs::remove_file(signal_dir.path.join(SIGNAL_UNLOCKED_FILE)).expect("remove unlocked");
        fs::write(signal_dir.path.join(SIGNAL_ERROR_FILE), "wrong_password\n")
            .expect("write error");
        assert_eq!(
            guard.poll_handoff_result(1).expect("wrong_password result"),
            HandoffOutcome::WrongPassword
        );

        fs::write(signal_dir.path.join(SIGNAL_ERROR_FILE), "format_failed\n").expect("write fatal");
        assert_eq!(
            guard.poll_handoff_result(1).expect("fatal result"),
            HandoffOutcome::Fatal("format_failed".to_string())
        );

        fs::remove_file(signal_dir.path.join(SIGNAL_ERROR_FILE)).expect("remove error");
        assert_eq!(
            guard.poll_handoff_result(1).expect("timeout result"),
            HandoffOutcome::Timeout
        );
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
        let path = std::env::temp_dir().join(format!(
            "attestation-proxy-ownership-{prefix}-{}-{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&path).expect("create temp signal dir");
        TestSignalDir { path }
    }

    fn to_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
    }

    fn test_owner_seed_envelope_json(owner_seed: &[u8; 32], wrap_key: &[u8; 32]) -> String {
        let cipher = Aes256Gcm::new_from_slice(wrap_key).expect("cipher");
        let nonce_bytes = [7u8; 12];
        let nonce = Nonce::from(nonce_bytes);
        let ciphertext = cipher
            .encrypt(&nonce, owner_seed.as_slice())
            .expect("encrypt owner seed");
        serde_json::json!({
            "version": OWNER_SEED_ENVELOPE_VERSION,
            "nonce": BASE64_STANDARD.encode(nonce_bytes),
            "ciphertext": BASE64_STANDARD.encode(ciphertext),
        })
        .to_string()
    }
}
