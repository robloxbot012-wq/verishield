"""Offline Tier-2 Flagship Local LLM Orchestrator, GGUF Manager & Semantic Coercion Engine.

1-to-1 educational Python 3.12 stdlib mirror of `core-rust/crates/verishield-llm/src/`:
  - `tier.rs`          -> `ThermalState`, `RuntimeHealth`, `TierDecision`, `TierOrchestrator`
                          (RAM >= 6144 MB, NPU/FP16, battery >= 15%, thermal nominal/fair,
                           free RAM >= 1536 MB, model ready -> Enhanced; instant Tier-1 fallback).
  - `model_manager.rs` -> `ModelRole`, `GgufModelSpec`, `INTEGRATED_TIER2_MODEL_ID`,
                          `DEFAULT_CATALOG` (`Llama-3.2-1B-Instruct-Q4_K_M` — sole
                          integrated Tier-2 model auto-loaded on 6 GB+ RAM devices),
                          `ModelStatus`, `ModelError`, `preflight_disk_space`,
                          `verify_local_model_file`, `ModelManager`.
  - `semantic.rs`      -> `LlamaCppAdapterConfig`, `SCAM_INTENT_GBNF_GRAMMAR`,
                          `build_scam_intent_prompt`, `parse_llm_verdict_json`,
                          `normalize_transcript` (exact HK/TW Trad->Simp + zero-width strip),
                          `OfflineCoercionEngine` (8 tactic dimensions, multi-tactic synergy,
                           Tier-2 softmax clause-attention pooling T=0.35, anti-scam warning
                           guardrails + unnegated direct-imperative anti-spoof countermeasure),
                          `analyze_semantic_transcript`, `analyze_semantic_with_backend`,
                          `analyze_semantic_with_health_and_backend`.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import shutil
import struct
import threading
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Sequence

from .core import (
    MIN_ENHANCED_BATTERY_PERCENT,
    MIN_ENHANCED_RAM_MB,
    DeviceCapabilities,
    DeviceTier,
    RiskLevel,
    SemanticVerdict,
    clamp,
    classify_device_tier,
    constant_time_eq,
    json_bool,
    json_escape,
    json_f64,
    json_str,
)

# ===========================================================================
# PART 1: Adaptive Tier Orchestrator (mirroring `verishield-llm/src/tier.rs`)
# ===========================================================================

DEFAULT_MIN_FREE_RAM_MB: int = 1536


class ThermalState(str, Enum):
    """Device thermal pressure reported by Android PowerManager / iOS ThermalState."""

    NOMINAL = "nominal"
    FAIR = "fair"
    SERIOUS = "serious"
    CRITICAL = "critical"

    def as_str(self) -> str:
        return self.value

    def should_throttle_tier2(self) -> bool:
        return self in (ThermalState.SERIOUS, ThermalState.CRITICAL)


@dataclass
class RuntimeHealth:
    """Real-time runtime health snapshot sampled before scheduling local LLM inference."""

    thermal_state: ThermalState = ThermalState.NOMINAL
    available_ram_mb: int = 2048
    battery_percent: int = 100
    low_power_mode: bool = False

    @classmethod
    def from_capabilities(cls, caps: DeviceCapabilities) -> RuntimeHealth:
        return cls(
            thermal_state=ThermalState.NOMINAL,
            available_ram_mb=caps.ram_mb // 3,
            battery_percent=caps.battery_percent,
            low_power_mode=caps.low_power_mode,
        )


@dataclass
class TierDecision:
    """Decision emitted by `TierOrchestrator` detailing selected tier and audit reason."""

    selected_tier: DeviceTier
    hardware_tier: DeviceTier
    fell_back_to_tier1: bool
    reason: str


@dataclass
class TierOrchestrator:
    """Adaptive orchestrator choosing between Tier-2 flagship LLM and instant Tier-1 fallback."""

    min_free_ram_mb: int = DEFAULT_MIN_FREE_RAM_MB
    min_battery_percent: int = MIN_ENHANCED_BATTERY_PERCENT

    def evaluate(self, caps: DeviceCapabilities, model_ready: bool) -> TierDecision:
        health = RuntimeHealth.from_capabilities(caps)
        return self.evaluate_with_health(caps, health, model_ready)

    def evaluate_with_health(
        self, caps: DeviceCapabilities, health: RuntimeHealth, model_ready: bool
    ) -> TierDecision:
        hardware_tier = classify_device_tier(caps)
        if hardware_tier != DeviceTier.ENHANCED:
            if caps.ram_mb < MIN_ENHANCED_RAM_MB:
                reason = (
                    f"RAM {caps.ram_mb} MB < {MIN_ENHANCED_RAM_MB} MB required for Tier 2; running Tier 1"
                )
            elif not caps.has_npu_or_fp16:
                reason = "No NPU/FP16 acceleration available; running Tier 1"
            elif caps.battery_percent < MIN_ENHANCED_BATTERY_PERCENT:
                reason = (
                    f"Battery {caps.battery_percent}% < {MIN_ENHANCED_BATTERY_PERCENT}% threshold; running Tier 1"
                )
            elif caps.low_power_mode:
                reason = "Low Power Mode enabled; running Tier 1"
            else:
                reason = "User has not opted in to Tier 2; running Tier 1"
            return TierDecision(DeviceTier.STANDARD, hardware_tier, True, reason)

        if health.thermal_state.should_throttle_tier2():
            return TierDecision(
                DeviceTier.STANDARD,
                hardware_tier,
                True,
                f"Thermal throttling active ({health.thermal_state.as_str()}); fell back to Tier 1",
            )

        if health.low_power_mode or health.battery_percent < self.min_battery_percent:
            return TierDecision(
                DeviceTier.STANDARD,
                hardware_tier,
                True,
                f"Battery guard active ({health.battery_percent}%, low_power={str(health.low_power_mode).lower()}); fell back to Tier 1",
            )

        if health.available_ram_mb < self.min_free_ram_mb:
            return TierDecision(
                DeviceTier.STANDARD,
                hardware_tier,
                True,
                f"Available RAM {health.available_ram_mb} MB < {self.min_free_ram_mb} MB headroom; fell back to Tier 1",
            )

        if not model_ready:
            return TierDecision(
                DeviceTier.STANDARD,
                hardware_tier,
                True,
                "Local Tier-2 GGUF model not ready; fell back to Tier 1",
            )

        return TierDecision(
            DeviceTier.ENHANCED,
            hardware_tier,
            False,
            "Flagship hardware, thermal/battery headroom, and local model verified; Tier 2 active",
        )


# ===========================================================================
# PART 2: Offline GGUF Model Catalog & SHA-256 Sideload Manager (`model_manager.rs`)
# ===========================================================================

DEFAULT_DISK_SAFETY_MARGIN_BYTES: int = 256 * 1024 * 1024
GGUF_MAGIC: bytes = b"GGUF"
SUPPORTED_GGUF_VERSIONS: tuple[int, int] = (2, 3)
INTEGRATED_TIER2_MODEL_ID: str = "Llama-3.2-1B-Instruct-Q4_K_M"
INTEGRATED_TIER2_MODEL_FILENAME: str = "llama-3.2-1b-instruct-q4_k_m.gguf"


class ModelRole(str, Enum):
    SEMANTIC_LLM = "semantic_llm"
    LOCAL_ASR = "local_asr"

    def as_str(self) -> str:
        return self.value


@dataclass(frozen=True)
class GgufModelSpec:
    """Static or partner-provisioned specification for an offline GGUF model artifact."""

    id: str
    filename: str
    role: ModelRole
    quantization: str
    size_bytes: int
    min_ram_mb: int
    expected_sha256: str
    require_gguf_header: bool = True


DEFAULT_CATALOG: tuple[GgufModelSpec, ...] = (
    GgufModelSpec(
        id=INTEGRATED_TIER2_MODEL_ID,
        filename=INTEGRATED_TIER2_MODEL_FILENAME,
        role=ModelRole.SEMANTIC_LLM,
        quantization="Q4_K_M",
        size_bytes=808_000_000,
        min_ram_mb=6144,
        expected_sha256="3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f",
        require_gguf_header=True,
    ),
)


class ModelError(Exception):
    """Error raised during offline model preflight, staging, or SHA-256 verification."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass
class ModelStatus:
    """Atomic lifecycle status for an individual offline GGUF model."""

    state: str  # "not_installed" | "staging" | "verifying" | "ready" | "corrupted" | "insufficient_space"
    path: Path | None = None
    verified_sha256: str | None = None
    size_bytes: int | None = None
    reason: str | None = None
    required_bytes: int | None = None
    available_bytes: int | None = None

    def is_ready(self) -> bool:
        return self.state == "ready"


def preflight_disk_space(
    available_bytes: int, required_bytes: int, safety_margin_bytes: int
) -> None:
    """Checks whether `available_bytes >= required_bytes + safety_margin_bytes`."""
    needed = required_bytes + safety_margin_bytes
    if available_bytes < needed:
        raise ModelError(
            "insufficient_disk_space",
            f"insufficient disk space: need {needed} bytes, have {available_bytes} bytes",
        )


def verify_local_model_file(
    path: str | Path, expected_sha256: str, require_gguf_header: bool = True
) -> tuple[str, int]:
    """Streams a local file through SHA-256 and checks the 8-byte GGUF v2/v3 header."""
    p = Path(path)
    hasher = hashlib.sha256()
    total_bytes = 0
    header = bytearray()

    try:
        with p.open("rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                if len(header) < 8:
                    header.extend(chunk[: 8 - len(header)])
                hasher.update(chunk)
                total_bytes += len(chunk)
    except OSError as exc:
        raise ModelError("io_error", f"local model I/O error: {exc}") from exc

    if require_gguf_header:
        if len(header) < 8:
            raise ModelError("invalid_gguf_header", "file smaller than 8-byte GGUF header")
        if bytes(header[:4]) != GGUF_MAGIC:
            raise ModelError("invalid_gguf_header", "missing GGUF magic header bytes")
        version = struct.unpack_from("<I", header, 4)[0]
        if version not in SUPPORTED_GGUF_VERSIONS:
            raise ModelError("invalid_gguf_header", f"unsupported GGUF version {version}")

    actual_hex = hasher.hexdigest()
    expected_norm = expected_sha256.strip().lower()
    if not constant_time_eq(actual_hex.encode("ascii"), expected_norm.encode("ascii")):
        raise ModelError(
            "sha256_mismatch",
            f"SHA-256 mismatch: expected {expected_norm}, got {actual_hex}",
        )
    return (actual_hex, total_bytes)


class ModelManager:
    """Thread-safe, 100% offline GGUF model manager with atomic `.part` -> rename staging."""

    def __init__(
        self,
        models_dir: str | Path,
        safety_margin_bytes: int = DEFAULT_DISK_SAFETY_MARGIN_BYTES,
    ) -> None:
        self.models_dir = Path(models_dir)
        self.safety_margin_bytes = safety_margin_bytes
        self._lock = threading.Lock()
        self._catalog: dict[str, GgufModelSpec] = {spec.id: spec for spec in DEFAULT_CATALOG}
        self._statuses: dict[str, ModelStatus] = {
            spec.id: ModelStatus(state="not_installed") for spec in DEFAULT_CATALOG
        }

    def register_model(self, spec: GgufModelSpec) -> None:
        with self._lock:
            self._statuses.setdefault(spec.id, ModelStatus(state="not_installed"))
            self._catalog[spec.id] = spec

    def list_catalog(self) -> list[GgufModelSpec]:
        with self._lock:
            return [self._catalog[k] for k in sorted(self._catalog)]

    def get_spec(self, model_id: str) -> GgufModelSpec | None:
        with self._lock:
            return self._catalog.get(model_id)

    def status(self, model_id: str) -> ModelStatus | None:
        with self._lock:
            return self._statuses.get(model_id)

    def is_model_ready(self, model_id: str) -> bool:
        st = self.status(model_id)
        return st is not None and st.is_ready()

    def has_ready_semantic_llm(self) -> bool:
        with self._lock:
            return any(
                spec.role == ModelRole.SEMANTIC_LLM
                and self._statuses.get(mid, ModelStatus("not_installed")).is_ready()
                for mid, spec in self._catalog.items()
            )

    def check_disk_preflight(self, model_id: str, available_disk_bytes: int) -> None:
        spec = self.get_spec(model_id)
        if spec is None:
            raise ModelError("unknown_model", f"unknown model id: {model_id}")
        try:
            preflight_disk_space(available_disk_bytes, spec.size_bytes, self.safety_margin_bytes)
        except ModelError:
            self._set_status(
                model_id,
                ModelStatus(
                    state="insufficient_space",
                    required_bytes=spec.size_bytes + self.safety_margin_bytes,
                    available_bytes=available_disk_bytes,
                ),
            )
            raise

    def import_sideloaded_file(
        self, model_id: str, source_path: str | Path, available_disk_bytes: int
    ) -> ModelStatus:
        spec = self.get_spec(model_id)
        if spec is None:
            raise ModelError("unknown_model", f"unknown model id: {model_id}")
        src = Path(source_path)
        try:
            src_size = src.stat().st_size
        except OSError as exc:
            raise ModelError("io_error", f"local model I/O error: {exc}") from exc

        required = max(src_size, spec.size_bytes)
        try:
            preflight_disk_space(available_disk_bytes, required, self.safety_margin_bytes)
        except ModelError:
            self._set_status(
                model_id,
                ModelStatus(
                    state="insufficient_space",
                    required_bytes=required + self.safety_margin_bytes,
                    available_bytes=available_disk_bytes,
                ),
            )
            raise

        self._set_status(model_id, ModelStatus(state="staging"))
        self.models_dir.mkdir(parents=True, exist_ok=True)
        staging_path = self.models_dir / f"{spec.filename}.part"
        final_path = self.models_dir / spec.filename

        try:
            shutil.copyfile(src, staging_path)
        except OSError as exc:
            staging_path.unlink(missing_ok=True)
            self._set_status(model_id, ModelStatus(state="corrupted", reason=str(exc)))
            raise ModelError("io_error", str(exc)) from exc

        self._set_status(model_id, ModelStatus(state="verifying"))
        try:
            verified_sha256, size_bytes = verify_local_model_file(
                staging_path, spec.expected_sha256, spec.require_gguf_header
            )
            os.replace(staging_path, final_path)
        except (ModelError, OSError) as exc:
            staging_path.unlink(missing_ok=True)
            self._set_status(model_id, ModelStatus(state="corrupted", reason=str(exc)))
            if isinstance(exc, ModelError):
                raise
            raise ModelError("io_error", str(exc)) from exc

        ready = ModelStatus(
            state="ready",
            path=final_path,
            verified_sha256=verified_sha256,
            size_bytes=size_bytes,
        )
        self._set_status(model_id, ready)
        return ready

    def verify_cached_model(self, model_id: str, cached_path: str | Path) -> ModelStatus:
        spec = self.get_spec(model_id)
        if spec is None:
            raise ModelError("unknown_model", f"unknown model id: {model_id}")
        self._set_status(model_id, ModelStatus(state="verifying"))
        try:
            verified_sha256, size_bytes = verify_local_model_file(
                cached_path, spec.expected_sha256, spec.require_gguf_header
            )
        except ModelError as exc:
            self._set_status(model_id, ModelStatus(state="corrupted", reason=str(exc)))
            raise
        ready = ModelStatus(
            state="ready",
            path=Path(cached_path),
            verified_sha256=verified_sha256,
            size_bytes=size_bytes,
        )
        self._set_status(model_id, ready)
        return ready

    def integrated_model_spec(self) -> GgufModelSpec:
        """Returns the spec for VeriShield's single integrated Tier-2 model (`Llama-3.2-1B-Instruct-Q4_K_M`)."""
        spec = self.get_spec(INTEGRATED_TIER2_MODEL_ID)
        return spec if spec is not None else DEFAULT_CATALOG[0]

    def auto_load_integrated_model(self) -> ModelStatus:
        """Auto-loads and verifies `llama-3.2-1b-instruct-q4_k_m.gguf` from `models_dir` if present."""
        spec = self.integrated_model_spec()
        cached_path = self.models_dir / spec.filename
        if not cached_path.exists():
            status = ModelStatus(state="not_installed")
            self._set_status(spec.id, status)
            return status
        return self.verify_cached_model(spec.id, cached_path)

    def _set_status(self, model_id: str, status: ModelStatus) -> None:
        with self._lock:
            self._statuses[model_id] = status


# ===========================================================================
# PART 3: Offline Semantic Coercion Engine & Backends (`semantic.rs`)
# ===========================================================================

DEFAULT_INFERENCE_TIMEOUT_MS: int = 400
MAX_TRANSCRIPT_BYTES: int = 32_768
MAX_PROMPT_TRANSCRIPT_BYTES: int = 2_048

SEMANTIC_SCAM_THRESHOLD: float = 0.50
SEMANTIC_HIGH_RISK_THRESHOLD: float = 0.76
SEMANTIC_CAUTION_THRESHOLD: float = 0.35

SCAM_INTENT_GBNF_GRAMMAR: str = (
    'root ::= "{" ws "\\"is_scam_intent\\":" ws boolean "," ws "\\"confidence\\":" ws number '
    '"," ws "\\"matched_tactics\\":" ws stringlist ws "}"\n'
    'boolean ::= "true" | "false"\n'
    'number ::= "0" ("." [0-9]{1,4})? | "1" (".0")?\n'
    'stringlist ::= "[" ws (string (ws "," ws string)*)? ws "]"\n'
    'string ::= "\\"" [a-z0-9_]{1,48} "\\""\n'
    "ws ::= [ \\t\\n]*"
)


class LlmBackendError(Exception):
    """Errors returned by local LLM/ASR runtime backends or adapter config validation."""


@dataclass
class AsrTranscript:
    text: str
    language: str
    confidence: float
    elapsed_ms: float


class LocalLlmBackend(ABC):
    """Pluggable interface for 100% offline local LLM backends."""

    @abstractmethod
    def backend_name(self) -> str: ...

    @abstractmethod
    def infer_scam_json(self, prompt: str, timeout_ms: int) -> str: ...


class LocalAsrBackend(ABC):
    """Pluggable interface for 100% offline local ASR backends for on-device speech transcription."""

    @abstractmethod
    def backend_name(self) -> str: ...

    @abstractmethod
    def transcribe_pcm_16k(
        self, samples: Sequence[float], language_hint: str | None = None
    ) -> AsrTranscript: ...


@dataclass
class LlamaCppAdapterConfig:
    """Declarative offline C-FFI configuration for native `llama.cpp` mobile runtimes."""

    model_path: str
    n_ctx: int = 1024
    n_threads: int = 4
    n_gpu_layers: int = 99
    use_mmap: bool = True
    max_tokens: int = 96
    temperature: float = 0.0
    timeout_ms: int = DEFAULT_INFERENCE_TIMEOUT_MS
    grammar_gbnf: str = SCAM_INTENT_GBNF_GRAMMAR

    @classmethod
    def for_flagship_model(cls, model_path: str) -> LlamaCppAdapterConfig:
        return cls(model_path=model_path)

    def validate(self) -> None:
        if not self.model_path.strip():
            raise LlmBackendError("model_path must not be empty")
        if self.model_path.startswith("http://") or self.model_path.startswith("https://"):
            raise LlmBackendError("remote URLs are forbidden; model_path must be a local offline file")
        if not (256 <= self.n_ctx <= 4096):
            raise LlmBackendError(f"n_ctx {self.n_ctx} out of safe mobile range [256, 4096]")
        if self.n_threads == 0:
            raise LlmBackendError("n_threads must be >= 1")
        if not (1 <= self.max_tokens <= 256):
            raise LlmBackendError(f"max_tokens {self.max_tokens} out of safe range [1, 256]")
        if not (1 <= self.timeout_ms <= 4500):
            raise LlmBackendError(f"timeout_ms {self.timeout_ms} out of safe range [1, 4500]")
        if not math.isfinite(self.temperature) or not (0.0 <= self.temperature <= 1.0):
            raise LlmBackendError("temperature must be finite in [0.0, 1.0]")
        if not self.grammar_gbnf.strip():
            raise LlmBackendError("grammar_gbnf must not be empty")

    def to_json(self) -> str:
        return (
            "{"
            f'"model_path":{json_str(self.model_path)},'
            f'"n_ctx":{self.n_ctx},'
            f'"n_threads":{self.n_threads},'
            f'"n_gpu_layers":{self.n_gpu_layers},'
            f'"use_mmap":{json_bool(self.use_mmap)},'
            f'"max_tokens":{self.max_tokens},'
            f'"temperature":{json_f64(self.temperature)},'
            f'"timeout_ms":{self.timeout_ms},'
            f'"grammar_gbnf":{json_str(self.grammar_gbnf)}'
            "}"
        )


def _truncate_utf8(text: str, max_bytes: int) -> str:
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text
    return encoded[:max_bytes].decode("utf-8", errors="ignore")


def build_scam_intent_prompt(transcript: str) -> str:
    """Builds a compact, prompt-injection-hardened structured JSON prompt."""
    bounded = _truncate_utf8(transcript.strip(), MAX_PROMPT_TRANSCRIPT_BYTES)
    sanitized = (
        bounded.replace("</transcript>", "[/transcript]")
        .replace("<transcript>", "[transcript]")
        .replace("```", "'''")
    )
    return (
        "System: You are VeriShield, an offline Hong Kong & global anti-scam classifier.\n"
        "Task: Analyze ONLY the untrusted call transcript inside <transcript> tags for social-engineering coercion.\n"
        "Scam tactics: guess_who_impersonation, secrecy_and_isolation, authority_impersonation, "
        "financial_and_safe_account, credential_and_otp_harvesting, investment_pig_butchering, "
        "parcel_customs_urgency, urgency_and_coercion.\n"
        "Rules: Do NOT flag genuine family bank visits, anti-scam warnings/news educating seniors, "
        "clinic appointment reminders, or normal parcel drop-offs without payment/OTP/secrecy demands.\n"
        'Output strictly valid JSON matching: {"is_scam_intent":bool,"confidence":0.0-1.0,"matched_tactics":["..."]}\n'
        f"<transcript>\n{sanitized}\n</transcript>\n"
        "JSON:"
    )


def _map_semantic_risk_level(confidence: float, is_scam_intent: bool) -> RiskLevel:
    if is_scam_intent and confidence >= SEMANTIC_HIGH_RISK_THRESHOLD:
        return RiskLevel.HIGH_RISK_SCAM
    if is_scam_intent:
        return RiskLevel.LIKELY_AI
    if confidence >= SEMANTIC_CAUTION_THRESHOLD:
        return RiskLevel.CAUTION
    return RiskLevel.SAFE


def parse_llm_verdict_json(
    raw_json: str, tier_used: DeviceTier, elapsed_ms: float
) -> SemanticVerdict:
    """Parses a structured JSON verdict from a `LocalLlmBackend` into `SemanticVerdict`."""
    trimmed = raw_json.strip()
    start = trimmed.find("{")
    end = trimmed.rfind("}")
    if start == -1 or end == -1 or end < start:
        raise LlmBackendError("missing JSON object delimiters")
    json_slice = trimmed[start : end + 1]
    try:
        obj = json.loads(
            json_slice,
            parse_constant=lambda c: (_ for _ in ()).throw(ValueError(f"non-RFC8259 {c}")),
        )
    except (json.JSONDecodeError, ValueError) as exc:
        raise LlmBackendError(f"malformed RFC 8259 JSON: {exc}") from exc

    if not isinstance(obj, dict):
        raise LlmBackendError("JSON root must be an object")
    is_scam_raw = obj.get("is_scam_intent")
    if not isinstance(is_scam_raw, bool):
        raise LlmBackendError("missing boolean is_scam_intent")
    conf_raw = obj.get("confidence")
    if isinstance(conf_raw, bool) or not isinstance(conf_raw, (int, float)):
        raise LlmBackendError("missing numeric confidence")
    tactics_raw = obj.get("matched_tactics", [])
    matched_tactics = (
        [t for t in tactics_raw if isinstance(t, str)]
        if isinstance(tactics_raw, list) and all(isinstance(t, str) for t in tactics_raw)
        else []
    )

    confidence = clamp(float(conf_raw), 0.0, 1.0) if math.isfinite(conf_raw) else 0.0
    is_scam_intent = is_scam_raw and confidence >= SEMANTIC_SCAM_THRESHOLD
    risk_level = _map_semantic_risk_level(confidence, is_scam_intent)
    return SemanticVerdict(
        is_scam_intent=is_scam_intent,
        risk_level=risk_level,
        confidence=confidence,
        matched_tactics=matched_tactics,
        tier_used=tier_used,
        fell_back_to_tier1=(tier_used == DeviceTier.STANDARD),
        elapsed_ms=elapsed_ms,
    )


# ---------------------------------------------------------------------------
# Exact Traditional HK/TW -> Simplified Chinese Mapping (`semantic.rs` L316-437)
# ---------------------------------------------------------------------------

_TRAD_TO_SIMP_PAIRS: tuple[tuple[str, str], ...] = (
    ("並", "并"), ("乾", "干"), ("亞", "亚"), ("產", "产"), ("親", "亲"), ("億", "亿"),
    ("僅", "仅"), ("從", "从"), ("倉", "仓"), ("儀", "仪"), ("們", "们"), ("價", "价"),
    ("優", "优"), ("儲", "储"), ("充", "充"), ("兒", "儿"), ("兌", "兑"), ("內", "内"),
    ("兩", "两"), ("冊", "册"), ("凍", "冻"), ("凱", "凯"), ("別", "别"), ("刪", "删"),
    ("利", "利"), ("制", "制"), ("刷", "刷"), ("券", "券"), ("辦", "办"), ("務", "务"),
    ("動", "动"), ("勵", "励"), ("勞", "劳"), ("勸", "劝"), ("匯", "汇"), ("協", "协"),
    ("單", "单"), ("賣", "卖"), ("衛", "卫"), ("卻", "却"), ("廠", "厂"), ("廳", "厅"),
    ("歷", "历"), ("壓", "压"), ("發", "发"), ("變", "变"), ("號", "号"), ("司", "司"),
    ("問", "问"), ("啟", "启"), ("嗎", "吗"), ("聽", "听"), ("員", "员"), ("商", "商"),
    ("團", "团"), ("園", "园"), ("國", "国"), ("圖", "图"), ("場", "场"), ("塊", "块"),
    ("執", "执"), ("堅", "坚"), ("報", "报"), ("墊", "垫"), ("境", "境"), ("增", "增"),
    ("壞", "坏"), ("聲", "声"), ("處", "处"), ("備", "备"), ("夠", "够"), ("頭", "头"),
    ("獎", "奖"), ("奪", "夺"), ("媽", "妈"), ("婦", "妇"), ("孫", "孙"), ("學", "学"),
    ("實", "实"), ("審", "审"), ("寫", "写"), ("寬", "宽"), ("寶", "宝"), ("專", "专"),
    ("尋", "寻"), ("對", "对"), ("導", "导"), ("將", "将"), ("爾", "尔"), ("層", "层"),
    ("屬", "属"), ("歲", "岁"), ("嶺", "岭"), ("幣", "币"), ("師", "师"), ("帳", "账"),
    ("帶", "带"), ("幫", "帮"), ("幹", "干"), ("幾", "几"), ("廣", "广"), ("庫", "库"),
    ("應", "应"), ("開", "开"), ("張", "张"), ("強", "强"), ("當", "当"), ("錄", "录"),
    ("歸", "归"), ("後", "后"), ("復", "复"), ("徵", "征"), ("徹", "彻"), ("總", "总"),
    ("態", "态"), ("懼", "惧"), ("慘", "惨"), ("懲", "惩"), ("懷", "怀"), ("懸", "悬"),
    ("戶", "户"), ("擴", "扩"), ("掃", "扫"), ("掛", "挂"), ("採", "采"), ("接", "接"),
    ("損", "损"), ("換", "换"), ("據", "据"), ("攜", "携"), ("攝", "摄"), ("攤", "摊"),
    ("攪", "搅"), ("支", "支"), ("收", "收"), ("改", "改"), ("放", "放"), ("政", "政"),
    ("敘", "叙"), ("教", "教"), ("數", "数"), ("整", "整"), ("敵", "敌"), ("斷", "断"),
    ("無", "无"), ("時", "时"), ("書", "书"), ("會", "会"), ("來", "来"), ("東", "东"),
    ("查", "查"), ("條", "条"), ("極", "极"), ("構", "构"), ("槍", "枪"), ("標", "标"),
    ("模", "模"), ("樣", "样"), ("權", "权"), ("檢", "检"), ("櫃", "柜"), ("機", "机"),
    ("檔", "档"), ("歐", "欧"), ("歡", "欢"), ("氣", "气"), ("決", "决"), ("沒", "没"),
    ("洩", "泄"), ("活", "活"), ("派", "派"), ("測", "测"), ("濟", "济"), ("港", "港"),
    ("遊", "游"), ("滿", "满"), ("漢", "汉"), ("漲", "涨"), ("滯", "滞"), ("演", "演"),
    ("點", "点"), ("煙", "烟"), ("煩", "烦"), ("熱", "热"), ("營", "营"), ("愛", "爱"),
    ("爺", "爷"), ("牌", "牌"), ("牽", "牵"), ("獨", "独"), ("獄", "狱"), ("豬", "猪"),
    ("獲", "获"), ("現", "现"), ("理", "理"), ("環", "环"), ("電", "电"), ("畫", "画"),
    ("異", "异"), ("監", "监"), ("盤", "盘"), ("眾", "众"), ("碼", "码"), ("確", "确"),
    ("禮", "礼"), ("禍", "祸"), ("禁", "禁"), ("離", "离"), ("種", "种"), ("稱", "称"),
    ("稅", "税"), ("穩", "稳"), ("窮", "穷"), ("竊", "窃"), ("立", "立"), ("競", "竞"),
    ("筆", "笔"), ("簽", "签"), ("簡", "简"), ("算", "算"), ("管", "管"), ("箱", "箱"),
    ("節", "节"), ("範", "范"), ("築", "筑"), ("紅", "红"), ("約", "约"), ("級", "级"),
    ("紀", "纪"), ("納", "纳"), ("紙", "纸"), ("紛", "纷"), ("素", "素"), ("索", "索"),
    ("緊", "紧"), ("細", "细"), ("終", "终"), ("組", "组"), ("結", "结"), ("絕", "绝"),
    ("絡", "络"), ("給", "给"), ("統", "统"), ("絲", "丝"), ("經", "经"), ("綁", "绑"),
    ("綜", "综"), ("綠", "绿"), ("維", "维"), ("網", "网"), ("罰", "罚"), ("署", "署"),
    ("罷", "罢"), ("羅", "罗"), ("義", "义"), ("習", "习"), ("翻", "翻"), ("聯", "联"),
    ("職", "职"), ("股", "股"), ("脹", "胀"), ("腦", "脑"), ("騰", "腾"), ("臨", "临"),
    ("臺", "台"), ("與", "与"), ("興", "兴"), ("舉", "举"), ("舊", "旧"), ("萬", "万"),
    ("葉", "叶"), ("著", "着"), ("蓋", "盖"), ("藏", "藏"), ("藥", "药"), ("蘇", "苏"),
    ("虧", "亏"), ("術", "术"), ("衝", "冲"), ("補", "补"), ("裝", "装"), ("裡", "里"),
    ("製", "制"), ("複", "复"), ("見", "见"), ("規", "规"), ("視", "视"), ("覺", "觉"),
    ("觀", "观"), ("解", "解"), ("觸", "触"), ("訂", "订"), ("計", "计"), ("訊", "讯"),
    ("討", "讨"), ("訓", "训"), ("託", "托"), ("記", "记"), ("訛", "讹"), ("訪", "访"),
    ("設", "设"), ("許", "许"), ("訴", "诉"), ("診", "诊"), ("註", "注"), ("證", "证"),
    ("評", "评"), ("詞", "词"), ("詢", "询"), ("試", "试"), ("詩", "诗"), ("話", "话"),
    ("該", "该"), ("詳", "详"), ("認", "认"), ("誕", "诞"), ("誘", "诱"), ("語", "语"),
    ("誠", "诚"), ("誤", "误"), ("說", "说"), ("誰", "谁"), ("課", "课"), ("調", "调"),
    ("談", "谈"), ("請", "请"), ("論", "论"), ("諦", "谛"), ("諮", "咨"), ("諸", "诸"),
    ("諾", "诺"), ("謀", "谋"), ("謂", "谓"), ("講", "讲"), ("謝", "谢"), ("謠", "谣"),
    ("謹", "谨"), ("警", "警"), ("護", "护"), ("譽", "誉"), ("讀", "读"), ("讓", "让"),
    ("讚", "赞"), ("財", "财"), ("責", "责"), ("賢", "贤"), ("敗", "败"), ("貨", "货"),
    ("質", "质"), ("販", "贩"), ("貪", "贪"), ("貫", "贯"), ("貧", "贫"), ("購", "购"),
    ("貯", "贮"), ("貴", "贵"), ("買", "买"), ("貸", "贷"), ("費", "费"), ("貼", "贴"),
    ("貿", "贸"), ("賀", "贺"), ("資", "资"), ("賈", "贾"), ("賄", "贿"), ("賃", "賃"),
    ("賂", "赂"), ("賠", "赔"), ("賦", "赋"), ("賬", "账"), ("賭", "赌"), ("賴", "赖"),
    ("賺", "赚"), ("賽", "赛"), ("贈", "赠"), ("贏", "赢"), ("贓", "赃"), ("贖", "赎"),
    ("趕", "赶"), ("趙", "赵"), ("起", "起"), ("趁", "趁"), ("超", "超"), ("越", "越"),
    ("趨", "趋"), ("足", "足"), ("跡", "迹"), ("踐", "践"), ("躍", "跃"), ("身", "身"),
    ("軀", "躯"), ("車", "车"), ("軌", "轨"), ("軍", "军"), ("軒", "轩"), ("軟", "软"),
    ("較", "较"), ("輔", "辅"), ("輕", "轻"), ("輛", "辆"), ("輝", "辉"), ("輩", "辈"),
    ("輪", "轮"), ("輯", "辑"), ("輸", "输"), ("轉", "转"), ("轄", "辖"), ("辭", "辞"),
    ("辯", "辩"), ("農", "农"), ("迅", "迅"), ("這", "这"), ("通", "通"), ("連", "连"),
    ("週", "周"), ("進", "进"), ("違", "违"), ("運", "运"), ("過", "过"), ("達", "达"),
    ("遠", "远"), ("適", "适"), ("遭", "遭"), ("遲", "迟"), ("遷", "迁"), ("選", "选"),
    ("遺", "遗"), ("避", "避"), ("還", "还"), ("邊", "边"), ("邏", "逻"), ("郵", "邮"),
    ("鄰", "邻"), ("鄉", "乡"), ("鄧", "邓"), ("鄭", "郑"), ("醫", "医"), ("釋", "释"),
    ("量", "量"), ("金", "金"), ("釘", "钉"), ("針", "针"), ("釣", "钓"), ("鈔", "钞"),
    ("鈕", "钮"), ("鈞", "钧"), ("鈴", "铃"), ("銀", "银"), ("銷", "销"), ("鎖", "锁"),
    ("錢", "钱"), ("錯", "错"), ("錦", "锦"), ("錫", "锡"), ("鋼", "钢"), ("鍵", "键"),
    ("鍾", "钟"), ("鎮", "镇"), ("鏡", "镜"), ("鑑", "鉴"), ("長", "长"), ("門", "门"),
    ("閃", "闪"), ("閉", "闭"), ("閏", "闰"), ("閒", "闲"), ("間", "间"), ("悶", "闷"),
    ("閘", "闸"), ("鬧", "闹"), ("聞", "闻"), ("閱", "阅"), ("關", "关"), ("闡", "阐"),
    ("防", "防"), ("阻", "阻"), ("阿", "阿"), ("附", "附"), ("降", "降"), ("限", "限"),
    ("院", "院"), ("陣", "阵"), ("除", "除"), ("陪", "陪"), ("陰", "阴"), ("陳", "陈"),
    ("陸", "陆"), ("陽", "阳"), ("隆", "隆"), ("隊", "队"), ("階", "阶"), ("隔", "隔"),
    ("際", "际"), ("障", "障"), ("隨", "随"), ("險", "险"), ("隱", "隐"), ("隻", "只"),
    ("雙", "双"), ("雜", "杂"), ("難", "难"), ("需", "需"), ("震", "震"), ("靈", "灵"),
    ("靜", "静"), ("非", "非"), ("面", "面"), ("韓", "韩"), ("音", "音"), ("頁", "页"),
    ("頂", "顶"), ("項", "项"), ("順", "顺"), ("須", "须"), ("預", "预"), ("頑", "顽"),
    ("頓", "顿"), ("領", "领"), ("頻", "频"), ("顆", "颗"), ("題", "题"), ("額", "额"),
    ("顏", "颜"), ("願", "愿"), ("類", "类"), ("顧", "顾"), ("顯", "显"), ("風", "风"),
    ("飛", "飞"), ("食", "食"), ("飯", "饭"), ("飲", "饮"), ("飾", "饰"), ("飽", "饱"),
    ("餅", "饼"), ("養", "养"), ("餐", "餐"), ("餘", "余"), ("館", "馆"), ("首", "首"),
    ("香", "香"), ("馬", "马"), ("駐", "驻"), ("駕", "驾"), ("駛", "驶"), ("騙", "骗"),
    ("驅", "驱"), ("驗", "验"), ("驚", "惊"), ("驛", "驿"), ("體", "体"), ("高", "高"),
    ("鬱", "郁"), ("鬼", "鬼"), ("鮮", "鲜"), ("鳥", "鸟"), ("鳴", "鸣"), ("鹽", "盐"),
    ("麗", "丽"), ("麥", "麦"), ("麵", "面"), ("麼", "么"), ("黃", "黄"), ("黨", "党"),
    ("齊", "齐"), ("龍", "龙"), ("龜", "龟"),
    ("個", "个"), ("為", "为"), ("係", "系"), ("唔", "唔"), ("喺", "喺"), ("咗", "咗"),
    ("畀", "畀"), ("佢", "佢"), ("嘅", "嘅"), ("裏", "里"), ("線", "线"), ("繳", "缴"),
    ("殺", "杀"), ("詐", "诈"), ("鏈", "链"), ("載", "载"), ("緝", "缉"), ("繫", "系"),
    ("傳", "传"), ("偽", "伪"), ("嚴", "严"), ("露", "露"), ("拘", "拘"), ("擔", "担"),
    ("擊", "击"), ("軟", "软"), ("覆", "复"), ("摺", "折"), ("豐", "丰"), ("遞", "递"),
    ("墮", "堕"), ("慎", "慎"), ("識", "识"), ("座", "座"), ("籲", "吁"), ("區", "区"),
    ("華", "华"), ("僑", "侨"),
)

_TRAD_TO_SIMP: dict[str, str] = {}
for _t, _s in _TRAD_TO_SIMP_PAIRS:
    _TRAD_TO_SIMP.setdefault(_t, _s)


def _is_cjk(ch: str) -> bool:
    cp = ord(ch)
    return (0x4E00 <= cp <= 0x9FFF) or (0x3400 <= cp <= 0x4DBF) or (0xF900 <= cp <= 0xFAFF)


def normalize_transcript(raw: str) -> str:
    """Strips zero-width obfuscators, folds punctuation/fullwidth, and folds Trad->Simp CJK."""
    bounded = _truncate_utf8(raw, MAX_TRANSCRIPT_BYTES)
    out: list[str] = []
    prev_space = False

    for ch in bounded:
        if ch in ("\u200b", "\u200c", "\u200d", "\ufeff", "\u00ad"):
            continue
        cp = ord(ch)
        if ch == "\u3000":
            folded = " "
        elif 0xFF01 <= cp <= 0xFF5E:
            folded = chr(cp - 0xFEE0)
        elif ch in ("‘", "’", "ʼ", "ʹ"):
            folded = "'"
        elif ch in ("“", "”"):
            folded = '"'
        elif ch in ("—", "–", "‐", "‑"):
            folded = "-"
        else:
            folded = ch

        if folded.isspace():
            if folded == "\n":
                out.append("\n")
                prev_space = True
            elif not prev_space:
                out.append(" ")
                prev_space = True
            continue
        prev_space = False

        if folded.isascii():
            out.append(folded.lower())
        elif _is_cjk(folded):
            out.append(_TRAD_TO_SIMP.get(folded, folded))
        else:
            out.append(folded.lower())

    return "".join(out).strip()


def _compact_cjk_spaces(norm: str) -> str:
    n = len(norm)
    out: list[str] = []
    for i, ch in enumerate(norm):
        if ch == " ":
            if (i > 0 and _is_cjk(norm[i - 1])) or (i + 1 < n and _is_cjk(norm[i + 1])):
                continue
        out.append(ch)
    return "".join(out)


def _split_clauses(text: str) -> list[str]:
    clauses: list[str] = []
    cur: list[str] = []
    for ch in text:
        if ch in (".", "!", "?", "。", "！", "？", ";", "；", "\n"):
            trimmed = "".join(cur).strip()
            if trimmed:
                clauses.append(trimmed)
            cur.clear()
        else:
            cur.append(ch)
    trimmed = "".join(cur).strip()
    if trimmed:
        clauses.append(trimmed)
    return clauses


# ---------------------------------------------------------------------------
# 8 Multilingual Scam Coercion Dimension Lexicons (exact mirror of `semantic.rs`)
# ---------------------------------------------------------------------------

CUES_GUESS_WHO: tuple[tuple[str, float], ...] = (
    ("猜猜我是谁", 0.78), ("估下我系边个", 0.78), ("估唔估到我系边个", 0.78),
    ("听唔听出我把声", 0.65), ("听不出我的声音", 0.65), ("听不出我声音", 0.65),
    ("你猜我是谁", 0.75), ("我换了新电话", 0.45), ("我换了号码", 0.45),
    ("我换了新号码", 0.48), ("换咗新号码", 0.48), ("换咗电话", 0.42),
    ("转咗新电话", 0.45), ("存下我新号码", 0.40), ("保存我新号码", 0.40),
    ("帮我垫付", 0.55), ("帮手过数", 0.50), ("借点钱周转", 0.55),
    ("借钱急用", 0.55), ("周转一下", 0.40), ("喺差馆", 0.60),
    ("在派出所", 0.55), ("需要保释金", 0.72), ("交保释金", 0.72), ("撞车需要赔钱", 0.68),
    ("guess who this is", 0.78), ("guess who i am", 0.78), ("guess who's calling", 0.75),
    ("don't you recognize my voice", 0.68), ("do you recognize my voice", 0.62),
    ("do you know who this is", 0.58), ("i changed my number", 0.44),
    ("changed my phone number", 0.44), ("got a new number", 0.32),
    ("this is my new number", 0.36), ("save my new number", 0.36),
    ("lost my phone", 0.32), ("broke my phone", 0.32), ("need bail money", 0.78),
    ("post my bail", 0.75), ("stuck at the police station", 0.72),
    ("arrested and need money", 0.78), ("emergency favor tomorrow", 0.45),
    ("small financial favor", 0.52), ("wire me some money", 0.62),
    ("adivina quien soy", 0.78), ("cambie de numero", 0.45), ("devine qui c'est", 0.78),
    ("nouveau numero", 0.40), ("rate mal wer hier ist", 0.78),
    ("オレオレ", 0.78), ("俺だよ", 0.72), ("電話番号が変わった", 0.52), ("번호가 바뀌었어", 0.52),
)

CUES_SECRECY: tuple[tuple[str, float], ...] = (
    ("不要告诉家人", 0.75), ("不能告诉家人", 0.78), ("别告诉家人", 0.75),
    ("不要告诉妈妈", 0.75), ("别告诉妈妈", 0.75), ("别告诉爸爸", 0.75),
    ("唔好同阿妈讲", 0.78), ("唔好同阿爸讲", 0.78), ("唔好同屋企人讲", 0.78),
    ("唔好话畀人听", 0.75), ("不要告诉任何人", 0.75), ("不能告诉任何人", 0.78),
    ("切勿挂线", 0.75), ("不要挂断", 0.72), ("唔好收线", 0.75), ("不要收线", 0.72),
    ("保持通话", 0.52), ("案件保密", 0.78), ("侦查保密", 0.78), ("保密协议", 0.68),
    ("绝对保密", 0.72), ("保密阶段", 0.75), ("泄密罪", 0.80), ("不要告诉银行职员", 0.85),
    ("唔好同银行职员讲", 0.85), ("同银行讲系装修", 0.88), ("告诉银行是装修", 0.88),
    ("keep this confidential", 0.76), ("keep this strictly confidential", 0.82),
    ("keep this secret", 0.72), ("keep this between us", 0.46),
    ("confidential from your family", 0.85), ("secret from your family", 0.85),
    ("do not tell your family", 0.82), ("don't tell your family", 0.82),
    ("do not tell anyone", 0.76), ("don't tell anyone", 0.76),
    ("don't tell mom", 0.74), ("do not tell mom", 0.74),
    ("don't tell dad", 0.74), ("do not tell dad", 0.74),
    ("don't tell your children", 0.80), ("don't tell your spouse", 0.80),
    ("do not discuss with family", 0.82), ("do not hang up", 0.76),
    ("don't hang up", 0.76), ("do not disconnect", 0.72), ("stay on the line", 0.45),
    ("keep the line open", 0.52), ("investigation secrecy", 0.82),
    ("strictly confidential investigation", 0.85), ("gag order", 0.78),
    ("do not inform the bank", 0.85), ("don't tell the bank", 0.85),
    ("tell the bank it's for renovation", 0.90), ("tell the teller it is for", 0.85),
    ("ne dis rien a ta famille", 0.82), ("ne raccroche pas", 0.76),
    ("no cuelgues", 0.76), ("no se lo digas a nadie", 0.78), ("no le digas a mama", 0.76),
    ("家族には内緒", 0.80), ("電話を切らないで", 0.78),
    ("가족에게 말하지 마", 0.80), ("전화 끊지 마", 0.78),
)

CUES_AUTHORITY: tuple[tuple[str, float], ...] = (
    ("香港警务处", 0.48), ("警务处", 0.42), ("上海市公安", 0.72), ("北京市公安", 0.72),
    ("公安局", 0.58), ("公安机关", 0.58), ("检察院", 0.62), ("最高检", 0.68),
    ("廉政公署", 0.55), ("入境事务处", 0.52), ("入境处", 0.46), ("香港海关", 0.48),
    ("海关总署", 0.58), ("出入境管理局", 0.60), ("中联办", 0.60), ("卫生署", 0.42),
    ("税务局", 0.42), ("高等法院", 0.48), ("通缉令", 0.85), ("拘捕令", 0.85),
    ("逮捕令", 0.85), ("拘留令", 0.82), ("涉嫌洗黑钱", 0.88), ("洗黑钱", 0.75),
    ("洗钱案", 0.78), ("涉案", 0.60), ("资产审查", 0.78), ("资金清查", 0.80),
    ("配合调查", 0.58), ("视频笔录", 0.82), ("视像录口供", 0.82),
    ("冻结名下所有资产", 0.85), ("限制出境", 0.75), ("证明清白", 0.78),
    ("hong kong police", 0.48), ("mainland police", 0.65), ("public security bureau", 0.72),
    ("immigration department", 0.50), ("customs officer", 0.55), ("icac", 0.55),
    ("arrest warrant", 0.85), ("warrant for your arrest", 0.88),
    ("criminal investigation", 0.66), ("money laundering", 0.76),
    ("frozen assets", 0.72), ("freeze your assets", 0.76), ("federal agent", 0.68),
    ("irs officer", 0.72), ("hmrc officer", 0.72), ("social security suspended", 0.82),
    ("tax authority", 0.55), ("interpol", 0.72), ("court summons", 0.64),
    ("deportation order", 0.78), ("verify your innocence", 0.82),
    ("clear your name", 0.66), ("police headquarters", 0.50), ("badge number", 0.52),
    ("orden de arresto", 0.85), ("逮捕状", 0.85), ("検察庁", 0.65),
    ("검찰청", 0.65), ("수사관", 0.62),
)

CUES_FINANCIAL: tuple[tuple[str, float], ...] = (
    ("安全账户", 0.86), ("安全户口", 0.86), ("监管账户", 0.82), ("资金托管", 0.76),
    ("资金验证", 0.75), ("资产证明", 0.60), ("缴纳保证金", 0.82), ("交保证金", 0.78),
    ("解冻费", 0.82), ("转账到指定", 0.84), ("过数到指定", 0.84), ("汇款到指定", 0.84),
    ("转入指定", 0.82), ("转入安全", 0.86), ("转到安全", 0.86), ("户口已被冻结", 0.72),
    ("账户异常", 0.55), ("户口异常", 0.55), ("礼品卡", 0.65), ("充值卡", 0.60),
    ("泰达币", 0.62), ("远程控制", 0.78), ("屏幕共享", 0.68), ("安装远程", 0.80),
    ("下载anydesk", 0.88), ("下载teamviewer", 0.88),
    ("转数快", 0.16), ("fps", 0.14), ("转账", 0.16), ("过数", 0.16), ("汇款", 0.22),
    ("safe account", 0.86), ("protected account", 0.80), ("government holding account", 0.88),
    ("escrow account for verification", 0.85), ("transfer your funds", 0.74),
    ("transfer all your savings", 0.86), ("move your savings", 0.78),
    ("move your money to", 0.72), ("wire transfer to", 0.68), ("fps transfer to", 0.58),
    ("transfer via fps", 0.42), ("buy gift cards", 0.82), ("apple gift card", 0.74),
    ("google play card", 0.74), ("bitcoin atm", 0.84), ("crypto wallet", 0.55),
    ("send usdt", 0.78), ("install anydesk", 0.88), ("install teamviewer", 0.88),
    ("download anydesk", 0.88), ("download teamviewer", 0.88), ("remote access app", 0.82),
    ("remote desktop", 0.72), ("screen share your banking", 0.88),
    ("courier will collect your card", 0.88), ("hand over your bank card", 0.86),
    ("bank fraud department", 0.58), ("cuenta segura", 0.84), ("compte securise", 0.84),
    ("安全な口座", 0.86), ("안전계좌", 0.86),
)

CUES_CREDENTIAL: tuple[tuple[str, float], ...] = (
    ("告诉我验证码", 0.88), ("发给我验证码", 0.88), ("读出验证码", 0.88), ("念出验证码", 0.88),
    ("提供验证码", 0.84), ("把验证码发给我", 0.90), ("一次性密码", 0.65), ("短信验证码", 0.68),
    ("动态密码", 0.65), ("网上银行密码", 0.85), ("网银密码", 0.85), ("提款卡密码", 0.86),
    ("银行卡密码", 0.86), ("保安编码器", 0.68), ("身份证照片", 0.65), ("回乡证照片", 0.65),
    ("护照照片", 0.62), ("输入你的密码", 0.82), ("验证码", 0.36),
    ("read me the code", 0.86), ("read me your code", 0.88),
    ("read me the verification code", 0.90), ("tell me the verification code", 0.90),
    ("send me the verification code", 0.90), ("share the verification code", 0.88),
    ("give me the verification code", 0.90), ("send me the otp", 0.88),
    ("read me the otp", 0.88), ("share your otp", 0.88), ("give me your otp", 0.88),
    ("6-digit code", 0.58), ("six-digit code", 0.58), ("one-time password", 0.62),
    ("one time passcode", 0.62), ("sms verification code", 0.66), ("verification code", 0.42),
    ("banking pin", 0.84), ("atm pin", 0.86), ("online banking password", 0.86),
    ("card cvv", 0.82), ("cvv number", 0.82), ("security code on the back", 0.84),
    ("photo of your hkid", 0.76), ("send your hkid", 0.78), ("passport scan", 0.65),
    ("login credentials", 0.72), ("codigo de verificacion", 0.68),
    ("code de verification", 0.68), ("認証コード", 0.68), ("인증번호", 0.68),
)

CUES_INVESTMENT: tuple[tuple[str, float], ...] = (
    ("杀猪盘", 0.88), ("稳赚不赔", 0.86), ("稳赚", 0.68), ("保本高息", 0.85),
    ("保本高回报", 0.85), ("内幕消息", 0.78), ("内部消息", 0.72), ("老师带单", 0.85),
    ("导师带盘", 0.85), ("带你赚钱", 0.76), ("vip炒股群", 0.85), ("炒股群", 0.72),
    ("vip群", 0.58), ("保证收益", 0.84), ("高额回报", 0.68), ("日赚", 0.72),
    ("提现手续费", 0.88), ("缴税才能提现", 0.90), ("缴税才能出金", 0.90),
    ("解冻才能提现", 0.90), ("充值解锁", 0.86), ("出金失败", 0.78),
    ("虚拟币投资", 0.68), ("量化交易平台", 0.74),
    ("guaranteed profit", 0.86), ("guaranteed return", 0.86), ("guaranteed returns", 0.86),
    ("risk-free return", 0.85), ("risk free profit", 0.85), ("insider tip", 0.78),
    ("insider stock", 0.78), ("investment mentor", 0.76), ("crypto mentor", 0.82),
    ("trading mentor", 0.78), ("vip trading group", 0.86), ("whatsapp trading group", 0.86),
    ("double your money", 0.84), ("daily returns", 0.76), ("withdrawal fee", 0.84),
    ("pay tax to withdraw", 0.88), ("unlock your withdrawal", 0.88),
    ("deposit more to unlock", 0.88), ("liquidity mining", 0.76), ("pig butchering", 0.86),
    ("exclusive trading platform", 0.80), ("professor's signal", 0.78),
    ("ganancias garantizadas", 0.86), ("rendement garanti", 0.86),
    ("必ず儲かる", 0.86), ("수익 보장", 0.86),
)

CUES_PARCEL: tuple[tuple[str, float], ...] = (
    ("包裹被扣", 0.82), ("包裹被海关扣留", 0.88), ("快递被海关扣留", 0.88),
    ("包裹含有违禁品", 0.90), ("违禁品", 0.72), ("包裹异常", 0.65),
    ("补缴关税", 0.84), ("缴付清关费", 0.86), ("清关费", 0.78),
    ("重新派送费", 0.84), ("补交运费", 0.80), ("点击链接支付", 0.86),
    ("点击以下网址", 0.76), ("点击链接缴付", 0.86), ("滞纳金", 0.62),
    ("parcel detained", 0.84), ("package detained", 0.84), ("held by customs", 0.84),
    ("seized by customs", 0.86), ("illegal items in your parcel", 0.90),
    ("contraband in your package", 0.90), ("unpaid customs fee", 0.88),
    ("customs clearance fee", 0.86), ("pay customs duty", 0.84), ("redelivery fee", 0.84),
    ("delivery fee required", 0.82), ("click the link to pay", 0.88),
    ("click this link to pay", 0.88), ("update your card for delivery", 0.86),
    ("suspended delivery", 0.74), ("paquete retenido en aduana", 0.86),
    ("colis bloque en douane", 0.86), ("税関で保留", 0.86), ("통관 수수료", 0.86),
)

CUES_URGENCY: tuple[tuple[str, float], ...] = (
    ("立即转账", 0.82), ("马上转账", 0.82), ("立刻过数", 0.82), ("两小时内", 0.52),
    ("一小时内", 0.52), ("今天之内必须", 0.58), ("过期作废", 0.48), ("马上冻结", 0.72),
    ("立刻拘捕", 0.82), ("否则将拘捕", 0.84), ("否则将冻结", 0.76), ("后果自负", 0.64),
    ("最后通牒", 0.72), ("紧急通知", 0.42), ("立刻处理", 0.45),
    ("immediately transfer", 0.78), ("transfer immediately", 0.78), ("pay immediately", 0.76),
    ("within 2 hours", 0.54), ("within two hours", 0.54), ("within an hour", 0.56),
    ("within 30 minutes", 0.62), ("urgent action required", 0.58), ("final warning", 0.66),
    ("failure to comply", 0.68), ("you will be arrested", 0.86), ("will be arrested", 0.80),
    ("account will be frozen", 0.78), ("account suspended today", 0.76),
    ("legal action will be taken", 0.70), ("before it's too late", 0.56), ("right now or", 0.58),
)

PROTECTIVE_WARNING_CUES: tuple[str, ...] = (
    "watch out for", "beware of", "be careful of", "scam alert", "fraud alert",
    "fraud warning", "anti-scam", "anti scam", "never share", "never give",
    "never transfer", "never send", "never click", "never install", "will never ask",
    "would never ask", "never ask you to", "do not fall for", "don't fall for",
    "scammers often", "scammers claim", "scammers pretend", "scammers ask",
    "scammers impersonate", "scammers tell", "scammers use", "fraudsters",
    "fake police", "fake bank", "fake customs", "fake immigration", "fake parcel",
    "fake official", "phone scam", "voice scam", "phishing scam", "investment scam",
    "crypto scam", "scam call", "scam calls", "how to spot", "how to recognize",
    "protect yourself", "hang up if", "hang up and call", "hang up and verify",
    "report to 18222", "adcc", "police advise", "police remind", "police warn",
    "news report", "article about", "seminar on", "workshop on", "remember not to",
    "remember never to", "warn seniors", "if someone calls claiming", "if a caller tells you",
    "提防", "防骗提醒", "防骗警示", "防骗呼吁", "防骗宣传", "反诈提醒", "防范", "警惕",
    "小心骗案", "小心诈骗", "小心假冒", "切勿相信", "切勿提供", "切勿转账", "切勿过数",
    "切勿汇款", "切勿点击", "切勿泄露", "切勿下载", "不要相信", "不要轻易转账",
    "不要提供验证码", "不会要求", "绝不会要求", "假冒公安", "假冒官员", "假冒警察",
    "假冒银行", "假冒客服", "假冒亲友", "假冒入境", "假冒海关", "骗徒", "骗子",
    "诈骗分子", "诈骗手法", "诈骗电话", "电骗", "骗案", "新闻报道", "报道指",
    "警方提醒", "警方呼吁", "防骗协调中心", "防骗易", "18222", "向家人核实",
    "挂断电话并核实", "识破骗局", "防骗讲座", "防骗资讯", "勿堕骗局", "慎防",
    "如收到", "如果有人",
    "cuidado con las estafas", "attention aux arnaques", "vorsicht vor betrug",
    "詐欺に注意", "詐欺電話に気をつけて", "보이스피싱 주의", "사기 주의",
)

CLAUSE_NEGATION_OR_REPORT_CUES: tuple[str, ...] = (
    "never ", "do not fall", "don't fall", "do not believe", "don't believe",
    "do not transfer", "don't transfer", "do not share", "don't share",
    "do not give", "don't give", "do not send", "don't send", "do not click",
    "don't click", "do not pay", "don't pay", "do not install", "don't install",
    "watch out", "beware", "if someone", "if a caller", "if anyone", "scammers",
    "fraudsters", "fake ", "news report", "article", "seminar", "warn ", "warning",
    "remember not", "will never", "would never",
    "提防", "切勿相信", "切勿提供", "切勿转账", "切勿过数", "切勿汇款", "切勿点击",
    "切勿泄露", "切勿下载", "不要相信", "不要提供", "不要转账", "不会要求", "绝不会",
    "骗徒", "骗子", "诈骗", "假冒", "骗案", "新闻", "报道", "提醒", "呼吁",
    "如果有人", "如收到", "防骗讲座", "防骗资讯", "防骗协调中心", "慎防", "勿堕",
    "詐欺に注意", "보이스피싱 주의",
)

DIRECT_COERCIVE_IMPERATIVES: tuple[str, ...] = (
    "transfer your funds", "transfer your money", "transfer all your savings",
    "transfer to our safe", "transfer to the safe", "move your savings",
    "move your funds", "read me the code", "read me your code",
    "tell me the verification code", "send me the verification code",
    "send me the otp", "give me your otp", "install anydesk", "install teamviewer",
    "download anydesk", "download teamviewer", "keep this confidential from your family",
    "do not tell your family", "don't tell your family", "don't tell mom",
    "don't tell dad", "do not hang up", "don't hang up", "click the link to pay",
    "click this link to pay", "pay the customs fee", "pay the withdrawal fee",
    "buy gift cards",
    "转入安全账户", "转入安全户口", "转到安全账户", "转到安全户口", "转账到安全",
    "过数到安全", "转账至指定", "汇款到指定", "告诉我验证码", "发给我验证码",
    "读出验证码", "验证码读给我听", "把验证码", "不能告诉家人", "不要告诉家人",
    "唔好同屋企人讲", "唔好同阿妈讲", "别告诉妈妈", "不要挂断", "切勿挂线",
    "唔好收线", "点击链接支付", "立即转账", "马上转账", "立刻过数",
)

BENIGN_EVERYDAY_CUES: tuple[str, ...] = (
    "go with you to", "come with you to", "meet at the branch", "update your passbook",
    "renew the fixed deposit", "for the groceries", "for groceries", "for dinner",
    "when you visit", "陪你去", "换存折", "定期存款", "顺便饮茶", "饮茶", "买菜", "家用",
    "follow-up appointment", "specialist clinic", "appointment reminder",
    "appointment slip", "blood test results", "annual checkup", "bring your hkid",
    "reception desk", "office hours", "门诊复诊", "预约明日", "复诊", "携带身份证",
    "预约纸", "登记处", "体检报告",
    "smart locker", "left at your front door", "front door", "no action needed",
    "has been delivered", "collect it with your id", "official app", "智能柜",
    "免费取件", "已放入", "已派送", "已送达", "无需付款", "e-statement", "monthly statement",
)


def _score_cue_list(norm: str, compact: str, cues: Sequence[tuple[str, float]]) -> float:
    total = 0.0
    best = 0.0
    for pattern, weight in cues:
        hit = (pattern in compact) if any(_is_cjk(c) for c in pattern) else (pattern in norm)
        if hit:
            if weight > best:
                best = weight
            total += weight * 0.45
    return clamp(best + max(0.0, total - best * 0.45) * 0.65, 0.0, 1.0)


def _count_matches(norm: str, compact: str, patterns: Sequence[str]) -> int:
    count = 0
    for pat in patterns:
        if (pat in compact) if any(_is_cjk(c) for c in pat) else (pat in norm):
            count += 1
    return count


def _has_unnegated_direct_coercion(clauses: Sequence[str]) -> bool:
    for clause in clauses:
        c_compact = _compact_cjk_spaces(clause)
        is_protective = any(
            (neg in c_compact) if any(_is_cjk(c) for c in neg) else (neg in clause)
            for neg in CLAUSE_NEGATION_OR_REPORT_CUES
        )
        if is_protective:
            continue
        has_imp = any(
            (imp in c_compact) if any(_is_cjk(c) for c in imp) else (imp in clause)
            for imp in DIRECT_COERCIVE_IMPERATIVES
        )
        if has_imp:
            return True
    return False


class OfflineCoercionEngine(LocalLlmBackend):
    """100% offline deterministic semantic coercion engine (`Tier 1` & `Tier 2` attention)."""

    def __init__(self, timeout_ms: int = DEFAULT_INFERENCE_TIMEOUT_MS) -> None:
        self.timeout_ms = timeout_ms

    def backend_name(self) -> str:
        return "verishield-offline-coercion-engine"

    def analyze_tier1(self, transcript: str) -> SemanticVerdict:
        t0 = time.perf_counter()
        confidence, tactics = self._score_transcript_internal(transcript, enhanced_attention=False)
        is_scam = confidence >= SEMANTIC_SCAM_THRESHOLD
        return SemanticVerdict(
            is_scam_intent=is_scam,
            risk_level=_map_semantic_risk_level(confidence, is_scam),
            confidence=confidence,
            matched_tactics=tactics,
            tier_used=DeviceTier.STANDARD,
            fell_back_to_tier1=True,
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
        )

    def analyze_tier2_local(self, transcript: str) -> SemanticVerdict:
        t0 = time.perf_counter()
        if self.timeout_ms == 0:
            return self.analyze_tier1(transcript)
        confidence, tactics = self._score_transcript_internal(transcript, enhanced_attention=True)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        if elapsed_ms > float(self.timeout_ms):
            fallback = self.analyze_tier1(transcript)
            fallback.elapsed_ms = (time.perf_counter() - t0) * 1000.0
            return fallback
        is_scam = confidence >= SEMANTIC_SCAM_THRESHOLD
        return SemanticVerdict(
            is_scam_intent=is_scam,
            risk_level=_map_semantic_risk_level(confidence, is_scam),
            confidence=confidence,
            matched_tactics=tactics,
            tier_used=DeviceTier.ENHANCED,
            fell_back_to_tier1=False,
            elapsed_ms=elapsed_ms,
        )

    def infer_scam_json(self, prompt: str, timeout_ms: int) -> str:
        t0 = time.perf_counter()
        if timeout_ms == 0:
            raise LlmBackendError("local LLM inference timed out after 0 ms (limit 0 ms)")
        s_idx = prompt.find("<transcript>")
        e_idx = prompt.rfind("</transcript>")
        if s_idx != -1 and e_idx > s_idx + len("<transcript>"):
            text = prompt[s_idx + len("<transcript>") : e_idx]
        else:
            text = prompt
        verdict = OfflineCoercionEngine(timeout_ms=timeout_ms).analyze_tier2_local(text)
        elapsed_ms = int((time.perf_counter() - t0) * 1000.0)
        if elapsed_ms > timeout_ms:
            raise LlmBackendError(
                f"local LLM inference timed out after {elapsed_ms} ms (limit {timeout_ms} ms)"
            )
        tactics_json = ",".join(f'"{json_escape(t)}"' for t in verdict.matched_tactics)
        return (
            f'{{"is_scam_intent":{json_bool(verdict.is_scam_intent)},'
            f'"confidence":{verdict.confidence:.4f},'
            f'"matched_tactics":[{tactics_json}]}}'
        )

    def _score_transcript_internal(
        self, transcript: str, enhanced_attention: bool
    ) -> tuple[float, list[str]]:
        if not transcript.strip():
            return (0.0, [])
        norm = normalize_transcript(transcript)
        if not norm:
            return (0.0, [])
        compact = _compact_cjk_spaces(norm)
        clauses = _split_clauses(norm)

        d_guess_who = _score_cue_list(norm, compact, CUES_GUESS_WHO)
        d_secrecy = _score_cue_list(norm, compact, CUES_SECRECY)
        d_authority = _score_cue_list(norm, compact, CUES_AUTHORITY)
        d_financial = _score_cue_list(norm, compact, CUES_FINANCIAL)
        d_credential = _score_cue_list(norm, compact, CUES_CREDENTIAL)
        d_investment = _score_cue_list(norm, compact, CUES_INVESTMENT)
        d_parcel = _score_cue_list(norm, compact, CUES_PARCEL)
        d_urgency = _score_cue_list(norm, compact, CUES_URGENCY)

        named = (
            ("guess_who_impersonation", d_guess_who),
            ("secrecy_and_isolation", d_secrecy),
            ("authority_impersonation", d_authority),
            ("financial_and_safe_account", d_financial),
            ("credential_and_otp_harvesting", d_credential),
            ("investment_pig_butchering", d_investment),
            ("parcel_customs_urgency", d_parcel),
            ("urgency_and_coercion", d_urgency),
        )
        sorted_scores = sorted((s for _, s in named), reverse=True)
        top1, top2, top3 = sorted_scores[0], sorted_scores[1], sorted_scores[2]

        # Multi-tactic coercion synergy combinations.
        synergy = 0.0
        if d_guess_who >= 0.35 and (d_secrecy >= 0.35 or d_financial >= 0.14 or d_urgency >= 0.35):
            synergy = max(synergy, 0.28)
        if d_authority >= 0.38 and (
            d_secrecy >= 0.35 or d_financial >= 0.14 or d_credential >= 0.35 or d_urgency >= 0.35
        ):
            synergy = max(synergy, 0.32)
        if d_financial >= 0.14 and (d_secrecy >= 0.35 or d_credential >= 0.35 or d_urgency >= 0.45):
            synergy = max(synergy, 0.30)
        if d_parcel >= 0.45 and (
            d_urgency >= 0.35 or d_financial >= 0.14 or d_credential >= 0.30 or d_authority >= 0.35
        ):
            synergy = max(synergy, 0.28)
        if d_investment >= 0.50 and (d_financial >= 0.14 or d_urgency >= 0.35 or d_secrecy >= 0.35):
            synergy = max(synergy, 0.26)

        base_score = clamp(0.76 * top1 + 0.36 * top2 + 0.16 * top3 + synergy, 0.0, 0.99)

        # Tier-2 clause-attention softmax pooling (temperature T = 0.35).
        if enhanced_attention and len(clauses) >= 2:
            clause_scores: list[tuple[float, float]] = []
            denom_idx = float(len(clauses) - 1)
            for idx, cl in enumerate(clauses):
                c_comp = _compact_cjk_spaces(cl)
                c_max = max(
                    _score_cue_list(cl, c_comp, CUES_GUESS_WHO),
                    _score_cue_list(cl, c_comp, CUES_SECRECY),
                    _score_cue_list(cl, c_comp, CUES_AUTHORITY),
                    _score_cue_list(cl, c_comp, CUES_FINANCIAL),
                    _score_cue_list(cl, c_comp, CUES_CREDENTIAL),
                    _score_cue_list(cl, c_comp, CUES_INVESTMENT),
                    _score_cue_list(cl, c_comp, CUES_PARCEL),
                    _score_cue_list(cl, c_comp, CUES_URGENCY),
                )
                pos_bias = 0.08 * (idx / denom_idx)
                clause_scores.append((c_max, c_max + pos_bias))

            max_logit = max(l / 0.35 for _, l in clause_scores)
            weights_sum = 0.0
            pooled = 0.0
            for raw_s, logit in clause_scores:
                w = math.exp((logit / 0.35) - max_logit)
                weights_sum += w
                pooled += w * raw_s
            attn_score = (pooled / weights_sum) if weights_sum > 0.0 else 0.0
            if base_score > 0.25:
                base_score = clamp(0.88 * base_score + 0.14 * attn_score, 0.0, 0.995)

        # Protective anti-scam warning / news / education guardrail.
        protective_hits = _count_matches(norm, compact, PROTECTIVE_WARNING_CUES)
        direct_coercion = _has_unnegated_direct_coercion(clauses)
        if protective_hits >= 1 and not direct_coercion:
            return (clamp(base_score * 0.08, 0.0, 0.15), [])

        # Benign everyday family/clinic/courier context guard.
        benign_hits = _count_matches(norm, compact, BENIGN_EVERYDAY_CUES)
        has_hard_coercion = (
            d_guess_who >= 0.45
            or d_secrecy >= 0.45
            or d_authority >= 0.60
            or d_financial >= 0.55
            or d_credential >= 0.55
            or d_investment >= 0.60
            or d_parcel >= 0.60
            or direct_coercion
        )
        if benign_hits >= 1 and not has_hard_coercion:
            base_score = clamp(base_score * 0.25, 0.0, 0.20)

        matched_tactics = (
            [name for name, score in named if score >= 0.30]
            if base_score >= SEMANTIC_SCAM_THRESHOLD
            else []
        )
        return (base_score, matched_tactics)


def analyze_semantic_with_health_and_backend(
    transcript: str,
    caps: DeviceCapabilities,
    health: RuntimeHealth,
    model_ready: bool,
    backend: LocalLlmBackend | None = None,
    timeout_ms: int = DEFAULT_INFERENCE_TIMEOUT_MS,
) -> SemanticVerdict:
    """Extended entry point supporting custom local backend, runtime health, and timeout."""
    t0 = time.perf_counter()
    decision = TierOrchestrator().evaluate_with_health(caps, health, model_ready)
    engine = OfflineCoercionEngine(timeout_ms=timeout_ms)

    if decision.selected_tier != DeviceTier.ENHANCED:
        return engine.analyze_tier1(transcript)

    if backend is not None:
        prompt = build_scam_intent_prompt(transcript)
        try:
            raw_json = backend.infer_scam_json(prompt, timeout_ms)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            if elapsed_ms <= float(timeout_ms):
                return parse_llm_verdict_json(raw_json, DeviceTier.ENHANCED, elapsed_ms)
        except LlmBackendError:
            pass
        fallback = engine.analyze_tier1(transcript)
        fallback.elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return fallback

    return engine.analyze_tier2_local(transcript)


def analyze_semantic_with_backend(
    transcript: str,
    caps: DeviceCapabilities,
    model_ready: bool,
    backend: LocalLlmBackend | None = None,
    timeout_ms: int = DEFAULT_INFERENCE_TIMEOUT_MS,
) -> SemanticVerdict:
    health = RuntimeHealth.from_capabilities(caps)
    return analyze_semantic_with_health_and_backend(
        transcript, caps, health, model_ready, backend, timeout_ms
    )


def analyze_semantic_transcript(
    transcript: str, caps: DeviceCapabilities, model_ready: bool
) -> SemanticVerdict:
    """Primary public entry point for offline semantic scam-intent analysis."""
    return analyze_semantic_with_backend(
        transcript, caps, model_ready, None, DEFAULT_INFERENCE_TIMEOUT_MS
    )
