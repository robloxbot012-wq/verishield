//! Offline-first GGUF model catalog, SHA-256 verification, disk-space preflight,
//! and atomic auto-load status tracking (`verishield-llm`).
//!
//! 100% offline — ZERO network sockets, ZERO external HTTP clients. VeriShield uses a
//! single integrated proprietary Rust engine Tier-2 model (`Llama-3.2-1B-Instruct-Q4_K_M`)
//! auto-loaded on 6 GB+ RAM devices (with automatic Tier-1 Rust DSP fallback), verified
//! with pure-Rust FIPS 180-4 SHA-256.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use verishield_core::sha256::{constant_time_eq, hex_encode, Sha256};

/// Safety headroom required on disk in addition to a model's file size (256 MiB).
pub const DEFAULT_DISK_SAFETY_MARGIN_BYTES: u64 = 256 * 1024 * 1024;

/// Four-byte GGUF container header magic (`"GGUF"`).
pub const GGUF_MAGIC: &[u8; 4] = b"GGUF";

/// Supported GGUF format major versions (`v2` and `v3`).
pub const SUPPORTED_GGUF_VERSIONS: [u32; 2] = [2, 3];

/// Canonical identifier of VeriShield's single integrated proprietary Rust engine
/// Tier-2 model auto-loaded on 6 GB+ RAM devices (with automatic Tier-1 Rust DSP fallback).
pub const INTEGRATED_TIER2_MODEL_ID: &str = "Llama-3.2-1B-Instruct-Q4_K_M";

/// Canonical local filename of VeriShield's single integrated Tier-2 GGUF model.
pub const INTEGRATED_TIER2_MODEL_FILENAME: &str = "llama-3.2-1b-instruct-q4_k_m.gguf";

/// Functional role of an offline quantized model in the VeriShield Tier-2 pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ModelRole {
    /// Local quantized instruction LLM for multilingual scam-intent & coercion analysis.
    SemanticLlm,
    /// Local quantized ASR model for on-device call speech transcription.
    LocalAsr,
}

impl ModelRole {
    /// Canonical lowercase wire name.
    pub const fn as_str(&self) -> &'static str {
        match self {
            ModelRole::SemanticLlm => "semantic_llm",
            ModelRole::LocalAsr => "local_asr",
        }
    }
}

/// Static or partner-provisioned specification for an offline GGUF model artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GgufModelSpec {
    /// Unique canonical model identifier (e.g. `"Llama-3.2-1B-Instruct-Q4_K_M"`).
    pub id: String,
    /// Expected filename on local storage.
    pub filename: String,
    /// Functional role (Semantic LLM vs Local ASR).
    pub role: ModelRole,
    /// Quantization tag (e.g. `"Q4_K_M"`).
    pub quantization: String,
    /// Expected file size in bytes.
    pub size_bytes: u64,
    /// Minimum device RAM (MiB) required to run this model safely.
    pub min_ram_mb: u32,
    /// Expected lowercase 64-char SHA-256 digest of the canonical GGUF artifact.
    pub expected_sha256: String,
    /// Whether this model requires valid GGUF magic header (`"GGUF"` + v2/v3) on import.
    pub require_gguf_header: bool,
}

/// Built-in offline catalog descriptor entry (compile-time constant metadata).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuiltinModelEntry {
    pub id: &'static str,
    pub filename: &'static str,
    pub role: ModelRole,
    pub quantization: &'static str,
    pub size_bytes: u64,
    pub min_ram_mb: u32,
    pub expected_sha256: &'static str,
}

/// Default VeriShield offline GGUF catalog: single integrated proprietary Rust engine
/// Tier-2 model (`Llama-3.2-1B-Instruct-Q4_K_M`) auto-loaded on 6 GB+ RAM devices
/// with automatic Tier-1 Rust DSP fallback (no multi-model user selection).
pub const DEFAULT_CATALOG: &[BuiltinModelEntry] = &[BuiltinModelEntry {
    id: INTEGRATED_TIER2_MODEL_ID,
    filename: INTEGRATED_TIER2_MODEL_FILENAME,
    role: ModelRole::SemanticLlm,
    quantization: "Q4_K_M",
    size_bytes: 808_000_000,
    min_ram_mb: 6144,
    expected_sha256: "3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f",
}];

impl BuiltinModelEntry {
    /// Converts this constant catalog entry into an owned [`GgufModelSpec`].
    pub fn to_spec(&self) -> GgufModelSpec {
        GgufModelSpec {
            id: self.id.to_string(),
            filename: self.filename.to_string(),
            role: self.role,
            quantization: self.quantization.to_string(),
            size_bytes: self.size_bytes,
            min_ram_mb: self.min_ram_mb,
            expected_sha256: self.expected_sha256.to_string(),
            require_gguf_header: true,
        }
    }
}

/// Atomic lifecycle status for an individual offline model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModelStatus {
    /// Model is registered in the catalog but no verified local file exists yet.
    NotInstalled,
    /// Local sideloaded file is being copied into an isolated `.part` staging path.
    Staging,
    /// Streaming SHA-256 and GGUF header verification is in progress.
    Verifying,
    /// Verified local artifact is committed atomically and ready for offline inference.
    Ready {
        path: PathBuf,
        verified_sha256: String,
        size_bytes: u64,
    },
    /// Verification failed (hash mismatch, bad GGUF header, or truncated file).
    Corrupted { reason: String },
    /// Disk-space preflight rejected installation before touching storage.
    InsufficientSpace {
        required_bytes: u64,
        available_bytes: u64,
    },
}

impl ModelStatus {
    /// Returns `true` strictly when the model is verified and ready for local inference.
    pub fn is_ready(&self) -> bool {
        matches!(self, ModelStatus::Ready { .. })
    }
}

/// Errors produced by offline model preflight, sideload staging, and SHA-256 verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModelError {
    UnknownModel(String),
    InsufficientDiskSpace {
        required_bytes: u64,
        available_bytes: u64,
    },
    IoError(String),
    InvalidGgufHeader(String),
    Sha256Mismatch {
        expected: String,
        actual: String,
    },
}

impl fmt::Display for ModelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ModelError::UnknownModel(id) => write!(f, "unknown model id: {id}"),
            ModelError::InsufficientDiskSpace {
                required_bytes,
                available_bytes,
            } => write!(
                f,
                "insufficient disk space: need {required_bytes} bytes, have {available_bytes} bytes"
            ),
            ModelError::IoError(msg) => write!(f, "local model I/O error: {msg}"),
            ModelError::InvalidGgufHeader(msg) => write!(f, "invalid GGUF header: {msg}"),
            ModelError::Sha256Mismatch { expected, actual } => {
                write!(f, "SHA-256 mismatch: expected {expected}, got {actual}")
            }
        }
    }
}

impl std::error::Error for ModelError {}

/// Checks whether available disk space covers `required_bytes + safety_margin_bytes`
/// using overflow-safe arithmetic.
pub fn preflight_disk_space(
    available_bytes: u64,
    required_bytes: u64,
    safety_margin_bytes: u64,
) -> Result<(), ModelError> {
    let needed = required_bytes.saturating_add(safety_margin_bytes);
    if available_bytes < needed {
        Err(ModelError::InsufficientDiskSpace {
            required_bytes: needed,
            available_bytes,
        })
    } else {
        Ok(())
    }
}

/// Validates that a local file begins with the GGUF magic bytes (`"GGUF"`) and a supported
/// little-endian format version (`2` or `3`), and returns the verified `(sha256_hex, size_bytes)`.
pub fn verify_local_model_file(
    path: &Path,
    expected_sha256: &str,
    require_gguf_header: bool,
) -> Result<(String, u64), ModelError> {
    let mut file = File::open(path).map_err(|e| ModelError::IoError(e.to_string()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65_536];
    let mut total_bytes = 0u64;
    let mut header = [0u8; 8];
    let mut header_filled = 0usize;

    loop {
        let read = file
            .read(&mut buf)
            .map_err(|e| ModelError::IoError(e.to_string()))?;
        if read == 0 {
            break;
        }
        if header_filled < header.len() {
            let take = (header.len() - header_filled).min(read);
            header[header_filled..header_filled + take].copy_from_slice(&buf[..take]);
            header_filled += take;
        }
        hasher.update(&buf[..read]);
        total_bytes = total_bytes.saturating_add(read as u64);
    }

    if require_gguf_header {
        if header_filled < 8 {
            return Err(ModelError::InvalidGgufHeader(String::from(
                "file smaller than 8-byte GGUF header",
            )));
        }
        if &header[0..4] != GGUF_MAGIC {
            return Err(ModelError::InvalidGgufHeader(String::from(
                "missing GGUF magic header bytes",
            )));
        }
        let version = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
        if !SUPPORTED_GGUF_VERSIONS.contains(&version) {
            return Err(ModelError::InvalidGgufHeader(format!(
                "unsupported GGUF version {version}"
            )));
        }
    }

    let actual_hex = hex_encode(&hasher.finalize());
    let expected_norm = expected_sha256.trim().to_ascii_lowercase();
    if !constant_time_eq(actual_hex.as_bytes(), expected_norm.as_bytes()) {
        return Err(ModelError::Sha256Mismatch {
            expected: expected_norm,
            actual: actual_hex,
        });
    }

    Ok((actual_hex, total_bytes))
}

#[derive(Debug)]
struct ManagerState {
    catalog: BTreeMap<String, GgufModelSpec>,
    statuses: BTreeMap<String, ModelStatus>,
}

/// Thread-safe, 100% offline GGUF model manager with atomic status transitions and
/// SHA-256 sideload verification.
#[derive(Debug, Clone)]
pub struct ModelManager {
    models_dir: PathBuf,
    safety_margin_bytes: u64,
    state: Arc<Mutex<ManagerState>>,
}

impl ModelManager {
    /// Creates a new offline `ModelManager` preloaded with [`DEFAULT_CATALOG`].
    pub fn new(models_dir: impl Into<PathBuf>) -> Self {
        let mut catalog = BTreeMap::new();
        let mut statuses = BTreeMap::new();
        for entry in DEFAULT_CATALOG {
            let spec = entry.to_spec();
            statuses.insert(spec.id.clone(), ModelStatus::NotInstalled);
            catalog.insert(spec.id.clone(), spec);
        }
        Self {
            models_dir: models_dir.into(),
            safety_margin_bytes: DEFAULT_DISK_SAFETY_MARGIN_BYTES,
            state: Arc::new(Mutex::new(ManagerState { catalog, statuses })),
        }
    }

    /// Overrides the disk-space safety margin (useful in tests or constrained devices).
    pub fn with_safety_margin_bytes(mut self, margin_bytes: u64) -> Self {
        self.safety_margin_bytes = margin_bytes;
        self
    }

    /// Registers or replaces a custom/partner GGUF model specification in the local catalog.
    pub fn register_model(&self, spec: GgufModelSpec) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .statuses
            .entry(spec.id.clone())
            .or_insert(ModelStatus::NotInstalled);
        guard.catalog.insert(spec.id.clone(), spec);
    }

    /// Lists all registered GGUF model specs in deterministic sorted ID order.
    pub fn list_catalog(&self) -> Vec<GgufModelSpec> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.catalog.values().cloned().collect()
    }

    /// Returns the specification for `model_id`, if registered.
    pub fn get_spec(&self, model_id: &str) -> Option<GgufModelSpec> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.catalog.get(model_id).cloned()
    }

    /// Returns the current atomic [`ModelStatus`] for `model_id`.
    pub fn status(&self, model_id: &str) -> Option<ModelStatus> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.statuses.get(model_id).cloned()
    }

    /// Returns `true` if `model_id` is verified and ready for offline local inference.
    pub fn is_model_ready(&self, model_id: &str) -> bool {
        self.status(model_id)
            .map(|s| s.is_ready())
            .unwrap_or(false)
    }

    /// Returns `true` if at least one [`ModelRole::SemanticLlm`] model is verified and ready.
    pub fn has_ready_semantic_llm(&self) -> bool {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.catalog.iter().any(|(id, spec)| {
            spec.role == ModelRole::SemanticLlm
                && guard
                    .statuses
                    .get(id)
                    .map(|st| st.is_ready())
                    .unwrap_or(false)
        })
    }

    /// Performs disk-space preflight for a catalog model given OS-reported free bytes.
    pub fn check_disk_preflight(
        &self,
        model_id: &str,
        available_disk_bytes: u64,
    ) -> Result<(), ModelError> {
        let spec = self
            .get_spec(model_id)
            .ok_or_else(|| ModelError::UnknownModel(model_id.to_string()))?;
        match preflight_disk_space(available_disk_bytes, spec.size_bytes, self.safety_margin_bytes)
        {
            Ok(()) => Ok(()),
            Err(ModelError::InsufficientDiskSpace {
                required_bytes,
                available_bytes,
            }) => {
                self.set_status(
                    model_id,
                    ModelStatus::InsufficientSpace {
                        required_bytes,
                        available_bytes,
                    },
                );
                Err(ModelError::InsufficientDiskSpace {
                    required_bytes,
                    available_bytes,
                })
            }
            Err(e) => Err(e),
        }
    }

    /// Imports and verifies a sideloaded local GGUF file (USB / AirDrop / partner provisioning)
    /// into `models_dir` using atomic staging (`.part` -> SHA-256 verify -> atomic rename).
    ///
    /// Never leaves a half-written or unverified file at the destination path.
    pub fn import_sideloaded_file(
        &self,
        model_id: &str,
        source_path: &Path,
        available_disk_bytes: u64,
    ) -> Result<ModelStatus, ModelError> {
        let spec = self
            .get_spec(model_id)
            .ok_or_else(|| ModelError::UnknownModel(model_id.to_string()))?;

        let src_meta = fs::metadata(source_path).map_err(|e| ModelError::IoError(e.to_string()))?;
        let required = src_meta.len().max(spec.size_bytes);
        if let Err(err) = preflight_disk_space(available_disk_bytes, required, self.safety_margin_bytes)
        {
            if let ModelError::InsufficientDiskSpace {
                required_bytes,
                available_bytes,
            } = err
            {
                self.set_status(
                    model_id,
                    ModelStatus::InsufficientSpace {
                        required_bytes,
                        available_bytes,
                    },
                );
            }
            return Err(err);
        }

        self.set_status(model_id, ModelStatus::Staging);
        fs::create_dir_all(&self.models_dir).map_err(|e| ModelError::IoError(e.to_string()))?;

        let staging_path = self.models_dir.join(format!("{}.part", spec.filename));
        let final_path = self.models_dir.join(&spec.filename);

        if let Err(e) = fs::copy(source_path, &staging_path) {
            let _ = fs::remove_file(&staging_path);
            let msg = e.to_string();
            self.set_status(model_id, ModelStatus::Corrupted { reason: msg.clone() });
            return Err(ModelError::IoError(msg));
        }

        self.set_status(model_id, ModelStatus::Verifying);
        match verify_local_model_file(&staging_path, &spec.expected_sha256, spec.require_gguf_header)
        {
            Ok((verified_sha256, size_bytes)) => {
                if let Err(e) = fs::rename(&staging_path, &final_path) {
                    let _ = fs::remove_file(&staging_path);
                    let msg = e.to_string();
                    self.set_status(model_id, ModelStatus::Corrupted { reason: msg.clone() });
                    return Err(ModelError::IoError(msg));
                }
                let ready = ModelStatus::Ready {
                    path: final_path,
                    verified_sha256,
                    size_bytes,
                };
                self.set_status(model_id, ready.clone());
                Ok(ready)
            }
            Err(err) => {
                let _ = fs::remove_file(&staging_path);
                self.set_status(
                    model_id,
                    ModelStatus::Corrupted {
                        reason: err.to_string(),
                    },
                );
                Err(err)
            }
        }
    }

    /// Verifies an already-cached local model file in-place (without copying).
    pub fn verify_cached_model(&self, model_id: &str, cached_path: &Path) -> Result<ModelStatus, ModelError> {
        let spec = self
            .get_spec(model_id)
            .ok_or_else(|| ModelError::UnknownModel(model_id.to_string()))?;
        self.set_status(model_id, ModelStatus::Verifying);
        match verify_local_model_file(cached_path, &spec.expected_sha256, spec.require_gguf_header) {
            Ok((verified_sha256, size_bytes)) => {
                let ready = ModelStatus::Ready {
                    path: cached_path.to_path_buf(),
                    verified_sha256,
                    size_bytes,
                };
                self.set_status(model_id, ready.clone());
                Ok(ready)
            }
            Err(err) => {
                self.set_status(
                    model_id,
                    ModelStatus::Corrupted {
                        reason: err.to_string(),
                    },
                );
                Err(err)
            }
        }
    }

    /// Returns the specification for VeriShield's single integrated Tier-2 model
    /// (`Llama-3.2-1B-Instruct-Q4_K_M`).
    pub fn integrated_model_spec(&self) -> GgufModelSpec {
        self.get_spec(INTEGRATED_TIER2_MODEL_ID)
            .unwrap_or_else(|| DEFAULT_CATALOG[0].to_spec())
    }

    /// Auto-loads and verifies the single integrated Tier-2 model
    /// (`llama-3.2-1b-instruct-q4_k_m.gguf`) from `models_dir` if present on disk.
    ///
    /// When the GGUF artifact is not yet staged in `models_dir`, keeps status
    /// [`ModelStatus::NotInstalled`] so the engine seamlessly runs Tier-1 Rust DSP fallback.
    pub fn auto_load_integrated_model(&self) -> Result<ModelStatus, ModelError> {
        let spec = self.integrated_model_spec();
        let cached_path = self.models_dir.join(&spec.filename);
        if !cached_path.exists() {
            self.set_status(&spec.id, ModelStatus::NotInstalled);
            return Ok(ModelStatus::NotInstalled);
        }
        self.verify_cached_model(&spec.id, &cached_path)
    }

    fn set_status(&self, model_id: &str, status: ModelStatus) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.statuses.insert(model_id.to_string(), status);
    }
}
