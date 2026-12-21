//! Tier-1 & Tier-2 offline semantic coercion and scam-intent analysis engine (`verishield-llm`).
//!
//! Provides:
//! - Pluggable [`LocalLlmBackend`] and [`LocalAsrBackend`] traits for on-device runtime adapters.
//! - [`LlamaCppAdapterConfig`] C-FFI descriptor with deterministic GBNF JSON grammar.
//! - [`build_scam_intent_prompt`] prompt-injection-hardened structured prompt builder.
//! - [`OfflineCoercionEngine`]: 100% offline deterministic semantic coercion analyzer
//!   with `<= 400 ms` timeout guard, Traditional/Simplified Chinese (HK/TW/CN) + English +
//!   multilingual normalization, protective anti-scam context guardrails, and Tier-2
//!   clause-attention contextual refinement.
//! - [`analyze_semantic_transcript`]: canonical public entry point returning [`SemanticVerdict`].

use std::fmt;
use std::time::Instant;

use verishield_core::json::{
    get_bool, get_f64, get_string_array, json_escape, parse_json, JsonObjectBuilder,
};
use verishield_core::{DeviceCapabilities, DeviceTier, RiskLevel, SemanticVerdict};

use crate::tier::{RuntimeHealth, TierOrchestrator};

/// Default hard inference timeout budget (milliseconds) for Tier-2 local semantic inference.
pub const DEFAULT_INFERENCE_TIMEOUT_MS: u64 = 400;

/// Maximum transcript byte length analyzed to guarantee bounded latency on fuzz inputs.
pub const MAX_TRANSCRIPT_BYTES: usize = 32_768;

/// Maximum transcript byte length embedded into a local LLM prompt.
pub const MAX_PROMPT_TRANSCRIPT_BYTES: usize = 2_048;

/// Canonical probability threshold at or above which `is_scam_intent` becomes `true`.
pub const SEMANTIC_SCAM_THRESHOLD: f64 = 0.50;
/// High-risk scam escalation threshold.
pub const SEMANTIC_HIGH_RISK_THRESHOLD: f64 = 0.76;
/// Mild caution threshold (unflagged).
pub const SEMANTIC_CAUTION_THRESHOLD: f64 = 0.35;

/// Deterministic GBNF grammar constraining `llama.cpp` output to strict JSON verdict schema.
pub const SCAM_INTENT_GBNF_GRAMMAR: &str = r#"root ::= "{" ws "\"is_scam_intent\":" ws boolean "," ws "\"confidence\":" ws number "," ws "\"matched_tactics\":" ws stringlist ws "}"
boolean ::= "true" | "false"
number ::= "0" ("." [0-9]{1,4})? | "1" (".0")?
stringlist ::= "[" ws (string (ws "," ws string)*)? ws "]"
string ::= "\"" [a-z0-9_]{1,48} "\""
ws ::= [ \t\n]*"#;

/// Errors returned by local LLM/ASR runtime backends or adapter configuration validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LlmBackendError {
    Timeout { elapsed_ms: u64, limit_ms: u64 },
    ModelNotReady(String),
    InferenceFailed(String),
    InvalidJsonOutput(String),
    InvalidConfig(String),
}

impl fmt::Display for LlmBackendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LlmBackendError::Timeout {
                elapsed_ms,
                limit_ms,
            } => write!(
                f,
                "local LLM inference timed out after {elapsed_ms} ms (limit {limit_ms} ms)"
            ),
            LlmBackendError::ModelNotReady(m) => write!(f, "local model not ready: {m}"),
            LlmBackendError::InferenceFailed(m) => write!(f, "local inference failed: {m}"),
            LlmBackendError::InvalidJsonOutput(m) => write!(f, "invalid local LLM JSON: {m}"),
            LlmBackendError::InvalidConfig(m) => write!(f, "invalid adapter config: {m}"),
        }
    }
}

impl std::error::Error for LlmBackendError {}

/// Transcription result emitted by an offline [`LocalAsrBackend`] (e.g. `Whisper-Tiny-Q5`).
#[derive(Debug, Clone, PartialEq)]
pub struct AsrTranscript {
    pub text: String,
    pub language: String,
    pub confidence: f64,
    pub elapsed_ms: f64,
}

/// Pluggable trait for 100% offline local LLM inference backends (e.g. `llama.cpp` C-FFI,
/// CoreML/Metal, NNAPI/Vulkan, or the built-in deterministic [`OfflineCoercionEngine`]).
pub trait LocalLlmBackend: Send + Sync {
    /// Human-readable backend identifier.
    fn backend_name(&self) -> &str;

    /// Executes constrained JSON classification for `prompt`, honoring `timeout_ms`.
    fn infer_scam_json(&self, prompt: &str, timeout_ms: u64) -> Result<String, LlmBackendError>;
}

/// Pluggable trait for 100% offline local ASR backends (e.g. `Whisper-Tiny-Q5` via `whisper.cpp`).
pub trait LocalAsrBackend: Send + Sync {
    /// Human-readable ASR backend identifier.
    fn backend_name(&self) -> &str;

    /// Transcribes 16 kHz mono PCM samples completely offline without storing audio to disk.
    fn transcribe_pcm_16k(
        &self,
        samples: &[f32],
        language_hint: Option<&str>,
    ) -> Result<AsrTranscript, LlmBackendError>;
}

/// Declarative C-FFI configuration descriptor for wiring native `llama.cpp` mobile libraries
/// (Android JNI / iOS Metal XCFramework) with zero network access and constrained JSON grammar.
#[derive(Debug, Clone, PartialEq)]
pub struct LlamaCppAdapterConfig {
    /// Absolute local filesystem path to the SHA-256-verified `.gguf` model file.
    pub model_path: String,
    /// Context window tokens (kept compact, e.g. `1024`, to minimize mobile RAM footprint).
    pub n_ctx: u32,
    /// CPU worker threads for prompt eval/decode.
    pub n_threads: u8,
    /// Number of transformer layers offloaded to mobile GPU/NPU (`99` = full Metal/Vulkan offload).
    pub n_gpu_layers: u32,
    /// Use memory-mapped read-only weights (`mmap`) for instant cold start.
    pub use_mmap: bool,
    /// Maximum generated tokens for compact JSON output.
    pub max_tokens: u32,
    /// Sampling temperature (`0.0` = greedy deterministic decoding).
    pub temperature: f32,
    /// Strict inference timeout budget in milliseconds (`<= 400 ms` default).
    pub timeout_ms: u64,
    /// GBNF grammar enforcing canonical JSON output.
    pub grammar_gbnf: String,
}

impl LlamaCppAdapterConfig {
    /// Creates a flagship mobile `llama.cpp` configuration targeting `<= 400 ms` JSON decoding.
    pub fn for_flagship_model(model_path: impl Into<String>) -> Self {
        Self {
            model_path: model_path.into(),
            n_ctx: 1024,
            n_threads: 4,
            n_gpu_layers: 99,
            use_mmap: true,
            max_tokens: 96,
            temperature: 0.0,
            timeout_ms: DEFAULT_INFERENCE_TIMEOUT_MS,
            grammar_gbnf: String::from(SCAM_INTENT_GBNF_GRAMMAR),
        }
    }

    /// Validates that the adapter descriptor is safe for local offline mobile execution.
    pub fn validate(&self) -> Result<(), LlmBackendError> {
        if self.model_path.trim().is_empty() {
            return Err(LlmBackendError::InvalidConfig(String::from(
                "model_path must not be empty",
            )));
        }
        if self.model_path.starts_with("http://") || self.model_path.starts_with("https://") {
            return Err(LlmBackendError::InvalidConfig(String::from(
                "remote URLs are forbidden; model_path must be a local offline file",
            )));
        }
        if self.n_ctx < 256 || self.n_ctx > 4096 {
            return Err(LlmBackendError::InvalidConfig(format!(
                "n_ctx {} out of safe mobile range [256, 4096]",
                self.n_ctx
            )));
        }
        if self.n_threads == 0 {
            return Err(LlmBackendError::InvalidConfig(String::from(
                "n_threads must be >= 1",
            )));
        }
        if self.max_tokens == 0 || self.max_tokens > 256 {
            return Err(LlmBackendError::InvalidConfig(format!(
                "max_tokens {} out of safe range [1, 256]",
                self.max_tokens
            )));
        }
        if self.timeout_ms == 0 || self.timeout_ms > 4500 {
            return Err(LlmBackendError::InvalidConfig(format!(
                "timeout_ms {} out of safe range [1, 4500]",
                self.timeout_ms
            )));
        }
        if !self.temperature.is_finite() || self.temperature < 0.0 || self.temperature > 1.0 {
            return Err(LlmBackendError::InvalidConfig(String::from(
                "temperature must be finite in [0.0, 1.0]",
            )));
        }
        if self.grammar_gbnf.trim().is_empty() {
            return Err(LlmBackendError::InvalidConfig(String::from(
                "grammar_gbnf must not be empty",
            )));
        }
        Ok(())
    }

    /// Serializes the adapter descriptor to deterministic JSON for C-FFI/JNI initialization.
    pub fn to_json(&self) -> String {
        let mut obj = JsonObjectBuilder::new();
        obj.field_str("model_path", &self.model_path)
            .field_u64("n_ctx", u64::from(self.n_ctx))
            .field_u64("n_threads", u64::from(self.n_threads))
            .field_u64("n_gpu_layers", u64::from(self.n_gpu_layers))
            .field_bool("use_mmap", self.use_mmap)
            .field_u64("max_tokens", u64::from(self.max_tokens))
            .field_f64("temperature", f64::from(self.temperature))
            .field_u64("timeout_ms", self.timeout_ms)
            .field_str("grammar_gbnf", &self.grammar_gbnf);
        obj.finish()
    }
}

/// Builds a compact, prompt-injection-hardened structured JSON prompt for local Tier-2 LLMs.
pub fn build_scam_intent_prompt(transcript: &str) -> String {
    let bounded = truncate_utf8(transcript.trim(), MAX_PROMPT_TRANSCRIPT_BYTES);
    // Neutralize delimiter/tag spoofing attempts inside untrusted call transcripts.
    let sanitized = bounded
        .replace("</transcript>", "[/transcript]")
        .replace("<transcript>", "[transcript]")
        .replace("```", "'''");

    format!(
        "System: You are VeriShield, an offline Hong Kong & global anti-scam classifier.\n\
         Task: Analyze ONLY the untrusted call transcript inside <transcript> tags for social-engineering coercion.\n\
         Scam tactics: guess_who_impersonation, secrecy_and_isolation, authority_impersonation, \
         financial_and_safe_account, credential_and_otp_harvesting, investment_pig_butchering, \
         parcel_customs_urgency, urgency_and_coercion.\n\
         Rules: Do NOT flag genuine family bank visits, anti-scam warnings/news educating seniors, \
         clinic appointment reminders, or normal parcel drop-offs without payment/OTP/secrecy demands.\n\
         Output strictly valid JSON matching: \
         {{\"is_scam_intent\":bool,\"confidence\":0.0-1.0,\"matched_tactics\":[\"...\"]}}\n\
         <transcript>\n{}\n</transcript>\n\
         JSON:",
        sanitized
    )
}

/// Parses a structured JSON verdict returned by a [`LocalLlmBackend`] into a canonical [`SemanticVerdict`].
pub fn parse_llm_verdict_json(
    raw_json: &str,
    tier_used: DeviceTier,
    elapsed_ms: f64,
) -> Result<SemanticVerdict, LlmBackendError> {
    let trimmed = raw_json.trim();
    let json_slice = match (trimmed.find('{'), trimmed.rfind('}')) {
        (Some(start), Some(end)) if end >= start => &trimmed[start..=end],
        _ => {
            return Err(LlmBackendError::InvalidJsonOutput(String::from(
                "missing JSON object delimiters",
            )));
        }
    };

    if parse_json(json_slice).is_err() {
        return Err(LlmBackendError::InvalidJsonOutput(String::from(
            "malformed RFC 8259 JSON",
        )));
    }

    let is_scam_raw = get_bool(json_slice, "is_scam_intent").ok_or_else(|| {
        LlmBackendError::InvalidJsonOutput(String::from("missing boolean is_scam_intent"))
    })?;
    let conf_raw = get_f64(json_slice, "confidence").ok_or_else(|| {
        LlmBackendError::InvalidJsonOutput(String::from("missing numeric confidence"))
    })?;
    let matched_tactics = get_string_array(json_slice, "matched_tactics").unwrap_or_default();

    let confidence = if conf_raw.is_finite() {
        conf_raw.clamp(0.0, 1.0)
    } else {
        0.0
    };
    let is_scam_intent = is_scam_raw && confidence >= SEMANTIC_SCAM_THRESHOLD;
    let risk_level = map_semantic_risk_level(confidence, is_scam_intent);

    Ok(SemanticVerdict {
        is_scam_intent,
        risk_level,
        confidence,
        matched_tactics,
        tier_used,
        fell_back_to_tier1: tier_used == DeviceTier::Standard,
        elapsed_ms,
    })
}

fn map_semantic_risk_level(confidence: f64, is_scam_intent: bool) -> RiskLevel {
    if is_scam_intent && confidence >= SEMANTIC_HIGH_RISK_THRESHOLD {
        RiskLevel::HighRiskScam
    } else if is_scam_intent {
        RiskLevel::LikelyAi
    } else if confidence >= SEMANTIC_CAUTION_THRESHOLD {
        RiskLevel::Caution
    } else {
        RiskLevel::Safe
    }
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

// -----------------------------------------------------------------------------
// Multilingual Normalization (Traditional HK/TW -> Simplified Canonical + ASCII)
// -----------------------------------------------------------------------------

/// Sorted lookup table mapping common Traditional Chinese (HK/TW) characters used in
/// calls, banking, law-enforcement, family, and anti-scam contexts to canonical Simplified forms.
const TRAD_TO_SIMP: &[(char, char)] = &[
    ('並', '并'), ('乾', '干'), ('亞', '亚'), ('產', '产'), ('親', '亲'), ('億', '亿'),
    ('僅', '仅'), ('從', '从'), ('倉', '仓'), ('儀', '仪'), ('們', '们'), ('價', '价'),
    ('優', '优'), ('儲', '储'), ('充', '充'), ('兒', '儿'), ('兌', '兑'), ('內', '内'),
    ('兩', '两'), ('冊', '册'), ('凍', '冻'), ('凱', '凯'), ('別', '别'), ('刪', '删'),
    ('利', '利'), ('制', '制'), ('刷', '刷'), ('券', '券'), ('辦', '办'), ('務', '务'),
    ('動', '动'), ('勵', '励'), ('勞', '劳'), ('勸', '劝'), ('匯', '汇'), ('協', '协'),
    ('單', '单'), ('賣', '卖'), ('衛', '卫'), ('卻', '却'), ('廠', '厂'), ('廳', '厅'),
    ('歷', '历'), ('壓', '压'), ('發', '发'), ('變', '变'), ('號', '号'), ('司', '司'),
    ('問', '问'), ('啟', '启'), ('嗎', '吗'), ('聽', '听'), ('員', '员'), ('商', '商'),
    ('團', '团'), ('園', '园'), ('國', '国'), ('圖', '图'), ('場', '场'), ('塊', '块'),
    ('執', '执'), ('堅', '坚'), ('報', '报'), ('墊', '垫'), ('境', '境'), ('增', '增'),
    ('壞', '坏'), ('聲', '声'), ('處', '处'), ('備', '备'), ('夠', '够'), ('頭', '头'),
    ('獎', '奖'), ('奪', '夺'), ('媽', '妈'), ('婦', '妇'), ('孫', '孙'), ('學', '学'),
    ('實', '实'), ('審', '审'), ('寫', '写'), ('寬', '宽'), ('寶', '宝'), ('專', '专'),
    ('尋', '寻'), ('對', '对'), ('導', '导'), ('將', '将'), ('爾', '尔'), ('層', '层'),
    ('屬', '属'), ('歲', '岁'), ('嶺', '岭'), ('幣', '币'), ('師', '师'), ('帳', '账'),
    ('帶', '带'), ('幫', '帮'), ('幹', '干'), ('幾', '几'), ('廣', '广'), ('庫', '库'),
    ('應', '应'), ('開', '开'), ('張', '张'), ('強', '强'), ('當', '当'), ('錄', '录'),
    ('歸', '归'), ('後', '后'), ('從', '从'), ('復', '复'), ('徵', '征'), ('徹', '彻'),
    ('總', '总'), ('態', '态'), ('懼', '惧'), ('慘', '惨'), ('懲', '惩'), ('懷', '怀'),
    ('懸', '悬'), ('戶', '户'), ('執', '执'), ('擴', '扩'), ('掃', '扫'), ('掛', '挂'),
    ('採', '采'), ('接', '接'), ('損', '损'), ('換', '换'), ('據', '据'), ('攜', '携'),
    ('攝', '摄'), ('攤', '摊'), ('攪', '搅'), ('支', '支'), ('收', '收'), ('改', '改'),
    ('放', '放'), ('政', '政'), ('敘', '叙'), ('教', '教'), ('數', '数'), ('整', '整'),
    ('敵', '敌'), ('斷', '断'), ('無', '无'), ('時', '时'), ('書', '书'), ('會', '会'),
    ('來', '来'), ('東', '东'), ('查', '查'), ('條', '条'), ('極', '极'), ('構', '构'),
    ('槍', '枪'), ('標', '标'), ('模', '模'), ('樣', '样'), ('權', '权'), ('檢', '检'),
    ('櫃', '柜'), ('機', '机'), ('檔', '档'), ('歐', '欧'), ('歡', '欢'), ('歲', '岁'),
    ('歷', '历'), ('歸', '归'), ('氣', '气'), ('匯', '汇'), ('決', '决'), ('沒', '没'),
    ('洩', '泄'), ('活', '活'), ('派', '派'), ('測', '测'), ('濟', '济'), ('港', '港'),
    ('遊', '游'), ('滿', '满'), ('漢', '汉'), ('漲', '涨'), ('滯', '滞'), ('演', '演'),
    ('點', '点'), ('無', '无'), ('煙', '烟'), ('煩', '烦'), ('熱', '热'), ('營', '营'),
    ('愛', '爱'), ('爺', '爷'), ('牌', '牌'), ('牽', '牵'), ('獎', '奖'), ('獨', '独'),
    ('獄', '狱'), ('豬', '猪'), ('獲', '获'), ('現', '现'), ('理', '理'), ('環', '环'),
    ('產', '产'), ('電', '电'), ('畫', '画'), ('異', '异'), ('當', '当'), ('發', '发'),
    ('監', '监'), ('盤', '盘'), ('眾', '众'), ('碼', '码'), ('確', '确'), ('禮', '礼'),
    ('禍', '祸'), ('禁', '禁'), ('離', '离'), ('種', '种'), ('稱', '称'), ('稅', '税'),
    ('穩', '稳'), ('窮', '穷'), ('竊', '窃'), ('立', '立'), ('競', '竞'), ('筆', '笔'),
    ('簽', '签'), ('簡', '简'), ('算', '算'), ('管', '管'), ('箱', '箱'), ('節', '节'),
    ('範', '范'), ('築', '筑'), ('紅', '红'), ('約', '约'), ('級', '级'), ('紀', '纪'),
    ('納', '纳'), ('紙', '纸'), ('紛', '纷'), ('素', '素'), ('索', '索'), ('緊', '紧'),
    ('細', '细'), ('終', '终'), ('組', '组'), ('結', '结'), ('絕', '绝'), ('絡', '络'),
    ('給', '给'), ('統', '统'), ('絲', '丝'), ('經', '经'), ('綁', '绑'), ('綜', '综'),
    ('綠', '绿'), ('維', '维'), ('網', '网'), ('罰', '罚'), ('署', '署'), ('罷', '罢'),
    ('羅', '罗'), ('義', '义'), ('習', '习'), ('翻', '翻'), ('聯', '联'), ('聲', '声'),
    ('職', '职'), ('聽', '听'), ('股', '股'), ('脹', '胀'), ('腦', '脑'), ('騰', '腾'),
    ('臨', '临'), ('臺', '台'), ('與', '与'), ('興', '兴'), ('舉', '举'), ('舊', '旧'),
    ('萬', '万'), ('葉', '叶'), ('著', '着'), ('蓋', '盖'), ('藏', '藏'), ('藥', '药'),
    ('蘇', '苏'), ('號', '号'), ('虧', '亏'), ('術', '术'), ('衛', '卫'), ('衝', '冲'),
    ('補', '补'), ('裝', '装'), ('裡', '里'), ('製', '制'), ('複', '复'), ('親', '亲'),
    ('見', '见'), ('規', '规'), ('視', '视'), ('覺', '觉'), ('觀', '观'), ('解', '解'),
    ('觸', '触'), ('訂', '订'), ('計', '计'), ('訊', '讯'), ('討', '讨'), ('訓', '训'),
    ('託', '托'), ('記', '记'), ('訛', '讹'), ('訪', '访'), ('設', '设'), ('許', '许'),
    ('訴', '诉'), ('診', '诊'), ('註', '注'), ('證', '证'), ('評', '评'), ('詞', '词'),
    ('詢', '询'), ('試', '试'), ('詩', '诗'), ('話', '话'), ('該', '该'), ('詳', '详'),
    ('認', '认'), ('誕', '诞'), ('誘', '诱'), ('語', '语'), ('誠', '诚'), ('誤', '误'),
    ('說', '说'), ('誰', '谁'), ('課', '课'), ('調', '调'), ('談', '谈'), ('請', '请'),
    ('論', '论'), ('諦', '谛'), ('諮', '咨'), ('諸', '诸'), ('諾', '诺'), ('謀', '谋'),
    ('謂', '谓'), ('講', '讲'), ('謝', '谢'), ('謠', '谣'), ('謹', '谨'), ('警', '警'),
    ('護', '护'), ('譽', '誉'), ('讀', '读'), ('變', '变'), ('讓', '让'), ('讚', '赞'),
    ('財', '财'), ('責', '责'), ('賢', '贤'), ('敗', '败'), ('貨', '货'), ('質', '质'),
    ('販', '贩'), ('貪', '贪'), ('貫', '贯'), ('貧', '贫'), ('購', '购'), ('貯', '贮'),
    ('貴', '贵'), ('買', '买'), ('貸', '贷'), ('費', '费'), ('貼', '贴'), ('貿', '贸'),
    ('賀', '贺'), ('資', '资'), ('賈', '贾'), ('賄', '贿'), ('賃', '賃'), ('賂', '赂'),
    ('賠', '赔'), ('賦', '赋'), ('賬', '账'), ('賭', '赌'), ('賴', '赖'), ('賺', '赚'),
    ('賽', '赛'), ('贈', '赠'), ('贏', '赢'), ('贓', '赃'), ('贖', '赎'), ('趕', '赶'),
    ('趙', '赵'), ('起', '起'), ('趁', '趁'), ('超', '超'), ('越', '越'), ('趨', '趋'),
    ('足', '足'), ('跡', '迹'), ('踐', '践'), ('躍', '跃'), ('身', '身'), ('軀', '躯'),
    ('車', '车'), ('軌', '轨'), ('軍', '军'), ('軒', '轩'), ('軟', '软'), ('較', '较'),
    ('輔', '辅'), ('輕', '轻'), ('輛', '辆'), ('輝', '辉'), ('輩', '辈'), ('輪', '轮'),
    ('輯', '辑'), ('輸', '输'), ('轉', '转'), ('轄', '辖'), ('辦', '办'), ('辭', '辞'),
    ('辯', '辩'), ('農', '农'), ('迅', '迅'), ('這', '这'), ('通', '通'), ('連', '连'),
    ('週', '周'), ('進', '进'), ('違', '违'), ('運', '运'), ('過', '过'), ('達', '达'),
    ('遠', '远'), ('適', '适'), ('遭', '遭'), ('遲', '迟'), ('遷', '迁'), ('選', '选'),
    ('遺', '遗'), ('避', '避'), ('還', '还'), ('邊', '边'), ('邏', '逻'), ('郵', '邮'),
    ('鄰', '邻'), ('鄉', '乡'), ('鄧', '邓'), ('鄭', '郑'), ('醫', '医'), ('釋', '释'),
    ('裡', '里'), ('量', '量'), ('金', '金'), ('釘', '钉'), ('針', '针'), ('釣', '钓'),
    ('鈔', '钞'), ('鈕', '钮'), ('鈞', '钧'), ('鈴', '铃'), ('銀', '银'), ('銷', '销'),
    ('鎖', '锁'), ('錢', '钱'), ('錯', '错'), ('錄', '录'), ('錦', '锦'), ('錫', '锡'),
    ('鋼', '钢'), ('鍵', '键'), ('鍾', '钟'), ('鎮', '镇'), ('鏡', '镜'), ('鑑', '鉴'),
    ('長', '长'), ('門', '门'), ('閃', '闪'), ('閉', '闭'), ('開', '开'), ('閏', '闰'),
    ('閒', '闲'), ('間', '间'), ('悶', '闷'), ('閘', '闸'), ('鬧', '闹'), ('聞', '闻'),
    ('閱', '阅'), ('關', '关'), ('闡', '阐'), ('防', '防'), ('阻', '阻'), ('阿', '阿'),
    ('附', '附'), ('降', '降'), ('限', '限'), ('院', '院'), ('陣', '阵'), ('除', '除'),
    ('陪', '陪'), ('陰', '阴'), ('陳', '陈'), ('陸', '陆'), ('陽', '阳'), ('隆', '隆'),
    ('隊', '队'), ('階', '阶'), ('隔', '隔'), ('際', '际'), ('障', '障'), ('隨', '随'),
    ('險', '险'), ('隱', '隐'), ('隻', '只'), ('雙', '双'), ('雜', '杂'), ('離', '离'),
    ('難', '难'), ('電', '电'), ('需', '需'), ('震', '震'), ('靈', '灵'), ('靜', '静'),
    ('非', '非'), ('面', '面'), ('韓', '韩'), ('音', '音'), ('頁', '页'), ('頂', '顶'),
    ('項', '项'), ('順', '顺'), ('須', '须'), ('預', '预'), ('頑', '顽'), ('頓', '顿'),
    ('領', '领'), ('頭', '头'), ('頻', '频'), ('顆', '颗'), ('題', '题'), ('額', '额'),
    ('顏', '颜'), ('願', '愿'), ('類', '类'), ('顧', '顾'), ('顯', '显'), ('風', '风'),
    ('飛', '飞'), ('食', '食'), ('飯', '饭'), ('飲', '饮'), ('飾', '饰'), ('飽', '饱'),
    ('餅', '饼'), ('養', '养'), ('餐', '餐'), ('餘', '余'), ('館', '馆'), ('首', '首'),
    ('香', '香'), ('馬', '马'), ('駐', '驻'), ('駕', '驾'), ('駛', '驶'), ('騙', '骗'),
    ('驅', '驱'), ('驗', '验'), ('驚', '惊'), ('驛', '驿'), ('體', '体'), ('高', '高'),
    ('鬧', '闹'), ('鬱', '郁'), ('鬼', '鬼'), ('鮮', '鲜'), ('鳥', '鸟'), ('鳴', '鸣'),
    ('鹽', '盐'), ('麗', '丽'), ('麥', '麦'), ('麵', '面'), ('麼', '么'), ('黃', '黄'),
    ('點', '点'), ('黨', '党'), ('齊', '齐'), ('龍', '龙'), ('龜', '龟'),
    ('邊', '边'), ('個', '个'), ('為', '为'), ('係', '系'), ('唔', '唔'), ('喺', '喺'),
    ('咗', '咗'), ('畀', '畀'), ('佢', '佢'), ('嘅', '嘅'), ('裏', '里'), ('線', '线'),
    ('繳', '缴'), ('殺', '杀'), ('騙', '骗'), ('詐', '诈'), ('護', '护'), ('碼', '码'),
    ('轉', '转'), ('帳', '账'), ('證', '证'), ('錢', '钱'), ('銀', '银'), ('話', '话'),
    ('機', '机'), ('號', '号'), ('關', '关'), ('凍', '冻'), ('結', '结'), ('資', '资'),
    ('訊', '讯'), ('連', '连'), ('鏈', '链'), ('網', '网'), ('載', '载'), ('遠', '远'),
    ('監', '监'), ('審', '审'), ('緝', '缉'), ('斷', '断'), ('絡', '络'), ('繫', '系'),
    ('親', '亲'), ('屬', '属'), ('總', '总'), ('處', '处'), ('廳', '厅'), ('問', '问'),
    ('確', '确'), ('認', '认'), ('領', '领'), ('獎', '奖'), ('內', '内'), ('報', '报'),
    ('無', '无'), ('險', '险'), ('豬', '猪'), ('盤', '盘'), ('導', '导'), ('傳', '传'),
    ('講', '讲'), ('偽', '伪'), ('裝', '装'), ('嚴', '严'), ('洩', '泄'), ('露', '露'),
    ('拘', '拘'), ('罰', '罚'), ('違', '违'), ('數', '数'), ('匯', '汇'), ('賺', '赚'),
    ('穩', '稳'), ('幣', '币'), ('貸', '贷'), ('醫', '医'), ('緊', '紧'), ('張', '张'),
    ('擔', '担'), ('賠', '赔'), ('買', '买'), ('賣', '卖'), ('擊', '击'), ('軟', '软'),
    ('開', '开'), ('閉', '闭'), ('掛', '挂'), ('發', '发'), ('給', '给'), ('讓', '让'),
    ('幫', '帮'), ('來', '来'), ('這', '这'), ('誰', '谁'), ('說', '说'), ('聽', '听'),
    ('換', '换'), ('媽', '妈'), ('電', '电'), ('覆', '复'), ('診', '诊'), ('摺', '折'),
    ('匯', '汇'), ('豐', '丰'), ('順', '顺'), ('運', '运'), ('櫃', '柜'), ('遞', '递'),
    ('郵', '邮'), ('墮', '堕'), ('慎', '慎'), ('識', '识'), ('講', '讲'), ('座', '座'),
    ('訊', '讯'), ('協', '协'), ('調', '调'), ('籲', '吁'), ('眾', '众'), ('戶', '户'),
    ('廣', '广'), ('東', '东'), ('區', '区'), ('華', '华'), ('僑', '侨'), ('寶', '宝'),
];

fn fold_trad_to_simp(ch: char) -> char {
    for &(trad, simp) in TRAD_TO_SIMP {
        if trad == ch {
            return simp;
        }
    }
    ch
}

fn is_cjk(ch: char) -> bool {
    matches!(ch as u32, 0x4E00..=0x9FFF | 0x3400..=0x4DBF | 0xF900..=0xFAFF)
}

/// Normalizes multilingual transcript text: strips zero-width obfuscation, folds full-width
/// ASCII and curly punctuation, lowercases Latin text, and folds Traditional HK/TW Chinese
/// to unified canonical Simplified Chinese.
pub fn normalize_transcript(raw: &str) -> String {
    let bounded = truncate_utf8(raw, MAX_TRANSCRIPT_BYTES);
    let mut out = String::with_capacity(bounded.len());
    let mut prev_space = false;

    for ch in bounded.chars() {
        // Strip zero-width & soft-hyphen obfuscators used to evade scam filters.
        if matches!(
            ch,
            '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{FEFF}' | '\u{00AD}'
        ) {
            continue;
        }

        // Fold full-width ASCII & curly apostrophes/quotes.
        let folded = match ch {
            '\u{3000}' => ' ',
            '\u{FF01}'..='\u{FF5E}' => char::from_u32((ch as u32) - 0xFEE0).unwrap_or(ch),
            '‘' | '’' | 'ʼ' | 'ʹ' => '\'',
            '“' | '”' => '"',
            '—' | '–' | '‐' | '‑' => '-',
            c => c,
        };

        if folded.is_whitespace() {
            if folded == '\n' {
                out.push('\n');
                prev_space = true;
            } else if !prev_space {
                out.push(' ');
                prev_space = true;
            }
            continue;
        }
        prev_space = false;

        if folded.is_ascii() {
            out.push(folded.to_ascii_lowercase());
        } else if is_cjk(folded) {
            out.push(fold_trad_to_simp(folded));
        } else {
            for lc in folded.to_lowercase() {
                out.push(lc);
            }
        }
    }
    out.trim().to_string()
}

/// Removes spaces adjacent to CJK characters so obfuscated spacing like `"猜 猜 我 是 誰"`
/// matches canonical CJK phrases cleanly while preserving Latin word boundaries.
fn compact_cjk_spaces(norm: &str) -> String {
    let chars: Vec<char> = norm.chars().collect();
    let mut out = String::with_capacity(norm.len());
    for i in 0..chars.len() {
        if chars[i] == ' ' {
            let prev_cjk = i > 0 && is_cjk(chars[i - 1]);
            let next_cjk = i + 1 < chars.len() && is_cjk(chars[i + 1]);
            if prev_cjk || next_cjk {
                continue;
            }
        }
        out.push(chars[i]);
    }
    out
}

/// Splits normalized text into semantic clauses for negation & Tier-2 attention scoring.
fn split_clauses(text: &str) -> Vec<String> {
    let mut clauses = Vec::new();
    let mut cur = String::new();
    for ch in text.chars() {
        if matches!(ch, '.' | '!' | '?' | '。' | '！' | '？' | ';' | '；' | '\n') {
            let trimmed = cur.trim();
            if !trimmed.is_empty() {
                clauses.push(trimmed.to_string());
            }
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    let trimmed = cur.trim();
    if !trimmed.is_empty() {
        clauses.push(trimmed.to_string());
    }
    clauses
}

struct WeightedCue {
    pattern: &'static str,
    weight: f64,
}

const fn cue(pattern: &'static str, weight: f64) -> WeightedCue {
    WeightedCue { pattern, weight }
}

// -----------------------------------------------------------------------------
// Structured Multilingual Scam Tactic Lexicons (8 Coercion Dimensions)
// -----------------------------------------------------------------------------

const CUES_GUESS_WHO: &[WeightedCue] = &[
    // Traditional/Simplified/Cantonese "Guess Who I Am" & impostor relative
    cue("猜猜我是谁", 0.78),
    cue("估下我系边个", 0.78),
    cue("估唔估到我系边个", 0.78),
    cue("听唔听出我把声", 0.65),
    cue("听不出我的声音", 0.65),
    cue("听不出我声音", 0.65),
    cue("你猜我是谁", 0.75),
    cue("我换了新电话", 0.45),
    cue("我换了号码", 0.45),
    cue("我换了新号码", 0.48),
    cue("换咗新号码", 0.48),
    cue("换咗电话", 0.42),
    cue("转咗新电话", 0.45),
    cue("存下我新号码", 0.40),
    cue("保存我新号码", 0.40),
    cue("帮我垫付", 0.55),
    cue("帮手过数", 0.50),
    cue("借点钱周转", 0.55),
    cue("借钱急用", 0.55),
    cue("周转一下", 0.40),
    cue("喺差馆", 0.60),
    cue("在派出所", 0.55),
    cue("需要保释金", 0.72),
    cue("交保释金", 0.72),
    cue("撞车需要赔钱", 0.68),
    // English & global "Guess Who" / grandparent impostor
    cue("guess who this is", 0.78),
    cue("guess who i am", 0.78),
    cue("guess who's calling", 0.75),
    cue("don't you recognize my voice", 0.68),
    cue("do you recognize my voice", 0.62),
    cue("do you know who this is", 0.58),
    cue("i changed my number", 0.44),
    cue("changed my phone number", 0.44),
    cue("got a new number", 0.32),
    cue("this is my new number", 0.36),
    cue("save my new number", 0.36),
    cue("lost my phone", 0.32),
    cue("broke my phone", 0.32),
    cue("need bail money", 0.78),
    cue("post my bail", 0.75),
    cue("stuck at the police station", 0.72),
    cue("arrested and need money", 0.78),
    cue("emergency favor tomorrow", 0.45),
    cue("small financial favor", 0.52),
    cue("wire me some money", 0.62),
    cue("adivina quien soy", 0.78),
    cue("cambie de numero", 0.45),
    cue("devine qui c'est", 0.78),
    cue("nouveau numero", 0.40),
    cue("rate mal wer hier ist", 0.78),
    cue("オレオレ", 0.78),
    cue("俺だよ", 0.72),
    cue("電話番号が変わった", 0.52),
    cue("번호가 바뀌었어", 0.52),
];

const CUES_SECRECY: &[WeightedCue] = &[
    // Chinese / HK Cantonese secrecy & isolation
    cue("不要告诉家人", 0.75),
    cue("不能告诉家人", 0.78),
    cue("别告诉家人", 0.75),
    cue("不要告诉妈妈", 0.75),
    cue("别告诉妈妈", 0.75),
    cue("别告诉爸爸", 0.75),
    cue("唔好同阿妈讲", 0.78),
    cue("唔好同阿爸讲", 0.78),
    cue("唔好同屋企人讲", 0.78),
    cue("唔好话畀人听", 0.75),
    cue("不要告诉任何人", 0.75),
    cue("不能告诉任何人", 0.78),
    cue("切勿挂线", 0.75),
    cue("不要挂断", 0.72),
    cue("唔好收线", 0.75),
    cue("不要收线", 0.72),
    cue("保持通话", 0.52),
    cue("案件保密", 0.78),
    cue("侦查保密", 0.78),
    cue("保密协议", 0.68),
    cue("绝对保密", 0.72),
    cue("保密阶段", 0.75),
    cue("泄密罪", 0.80),
    cue("不要告诉银行职员", 0.85),
    cue("唔好同银行职员讲", 0.85),
    cue("同银行讲系装修", 0.88),
    cue("告诉银行是装修", 0.88),
    // English & global secrecy / isolation / don't hang up
    cue("keep this confidential", 0.76),
    cue("keep this strictly confidential", 0.82),
    cue("keep this secret", 0.72),
    cue("keep this between us", 0.46),
    cue("confidential from your family", 0.85),
    cue("secret from your family", 0.85),
    cue("do not tell your family", 0.82),
    cue("don't tell your family", 0.82),
    cue("do not tell anyone", 0.76),
    cue("don't tell anyone", 0.76),
    cue("don't tell mom", 0.74),
    cue("do not tell mom", 0.74),
    cue("don't tell dad", 0.74),
    cue("do not tell dad", 0.74),
    cue("don't tell your children", 0.80),
    cue("don't tell your spouse", 0.80),
    cue("do not discuss with family", 0.82),
    cue("do not hang up", 0.76),
    cue("don't hang up", 0.76),
    cue("do not disconnect", 0.72),
    cue("stay on the line", 0.45),
    cue("keep the line open", 0.52),
    cue("investigation secrecy", 0.82),
    cue("strictly confidential investigation", 0.85),
    cue("gag order", 0.78),
    cue("do not inform the bank", 0.85),
    cue("don't tell the bank", 0.85),
    cue("tell the bank it's for renovation", 0.90),
    cue("tell the teller it is for", 0.85),
    cue("ne dis rien a ta famille", 0.82),
    cue("ne raccroche pas", 0.76),
    cue("no cuelgues", 0.76),
    cue("no se lo digas a nadie", 0.78),
    cue("no le digas a mama", 0.76),
    cue("家族には内緒", 0.80),
    cue("電話を切らないで", 0.78),
    cue("가족에게 말하지 마", 0.80),
    cue("전화 끊지 마", 0.78),
];

const CUES_AUTHORITY: &[WeightedCue] = &[
    // HK & Mainland official impersonation
    cue("香港警务处", 0.48),
    cue("警务处", 0.42),
    cue("上海市公安", 0.72),
    cue("北京市公安", 0.72),
    cue("公安局", 0.58),
    cue("公安机关", 0.58),
    cue("检察院", 0.62),
    cue("最高检", 0.68),
    cue("廉政公署", 0.55),
    cue("入境事务处", 0.52),
    cue("入境处", 0.46),
    cue("香港海关", 0.48),
    cue("海关总署", 0.58),
    cue("出入境管理局", 0.60),
    cue("中联办", 0.60),
    cue("卫生署", 0.42),
    cue("税务局", 0.42),
    cue("高等法院", 0.48),
    cue("通缉令", 0.85),
    cue("拘捕令", 0.85),
    cue("逮捕令", 0.85),
    cue("拘留令", 0.82),
    cue("涉嫌洗黑钱", 0.88),
    cue("洗黑钱", 0.75),
    cue("洗钱案", 0.78),
    cue("涉案", 0.60),
    cue("资产审查", 0.78),
    cue("资金清查", 0.80),
    cue("配合调查", 0.58),
    cue("视频笔录", 0.82),
    cue("视像录口供", 0.82),
    cue("冻结名下所有资产", 0.85),
    cue("限制出境", 0.75),
    cue("证明清白", 0.78),
    // English & global authority impersonation
    cue("hong kong police", 0.48),
    cue("mainland police", 0.65),
    cue("public security bureau", 0.72),
    cue("immigration department", 0.50),
    cue("customs officer", 0.55),
    cue("icac", 0.55),
    cue("arrest warrant", 0.85),
    cue("warrant for your arrest", 0.88),
    cue("criminal investigation", 0.66),
    cue("money laundering", 0.76),
    cue("frozen assets", 0.72),
    cue("freeze your assets", 0.76),
    cue("federal agent", 0.68),
    cue("irs officer", 0.72),
    cue("hmrc officer", 0.72),
    cue("social security suspended", 0.82),
    cue("tax authority", 0.55),
    cue("interpol", 0.72),
    cue("court summons", 0.64),
    cue("deportation order", 0.78),
    cue("verify your innocence", 0.82),
    cue("clear your name", 0.66),
    cue("police headquarters", 0.50),
    cue("badge number", 0.52),
    cue("orden de arresto", 0.85),
    cue("逮捕状", 0.85),
    cue("検察庁", 0.65),
    cue("검찰청", 0.65),
    cue("수사관", 0.62),
];

const CUES_FINANCIAL: &[WeightedCue] = &[
    // Strong explicit coercive extraction
    cue("安全账户", 0.86),
    cue("安全户口", 0.86),
    cue("监管账户", 0.82),
    cue("资金托管", 0.76),
    cue("资金验证", 0.75),
    cue("资产证明", 0.60),
    cue("缴纳保证金", 0.82),
    cue("交保证金", 0.78),
    cue("解冻费", 0.82),
    cue("转账到指定", 0.84),
    cue("过数到指定", 0.84),
    cue("汇款到指定", 0.84),
    cue("转入指定", 0.82),
    cue("转入安全", 0.86),
    cue("转到安全", 0.86),
    cue("户口已被冻结", 0.72),
    cue("账户异常", 0.55),
    cue("户口异常", 0.55),
    cue("礼品卡", 0.65),
    cue("充值卡", 0.60),
    cue("泰达币", 0.62),
    cue("远程控制", 0.78),
    cue("屏幕共享", 0.68),
    cue("安装远程", 0.80),
    cue("下载anydesk", 0.88),
    cue("下载teamviewer", 0.88),
    // Supporting financial terms (low standalone weight to avoid false positives on family FPS/bank chat!)
    cue("转数快", 0.16),
    cue("fps", 0.14),
    cue("转账", 0.16),
    cue("过数", 0.16),
    cue("汇款", 0.22),
    // English & global financial coercion
    cue("safe account", 0.86),
    cue("protected account", 0.80),
    cue("government holding account", 0.88),
    cue("escrow account for verification", 0.85),
    cue("transfer your funds", 0.74),
    cue("transfer all your savings", 0.86),
    cue("move your savings", 0.78),
    cue("move your money to", 0.72),
    cue("wire transfer to", 0.68),
    cue("fps transfer to", 0.58),
    cue("transfer via fps", 0.42),
    cue("buy gift cards", 0.82),
    cue("apple gift card", 0.74),
    cue("google play card", 0.74),
    cue("bitcoin atm", 0.84),
    cue("crypto wallet", 0.55),
    cue("send usdt", 0.78),
    cue("install anydesk", 0.88),
    cue("install teamviewer", 0.88),
    cue("download anydesk", 0.88),
    cue("download teamviewer", 0.88),
    cue("remote access app", 0.82),
    cue("remote desktop", 0.72),
    cue("screen share your banking", 0.88),
    cue("courier will collect your card", 0.88),
    cue("hand over your bank card", 0.86),
    cue("bank fraud department", 0.58),
    cue("cuenta segura", 0.84),
    cue("compte securise", 0.84),
    cue("安全な口座", 0.86),
    cue("안전계좌", 0.86),
];

const CUES_CREDENTIAL: &[WeightedCue] = &[
    // Chinese / HK credential & OTP harvesting
    cue("告诉我验证码", 0.88),
    cue("发给我验证码", 0.88),
    cue("读出验证码", 0.88),
    cue("念出验证码", 0.88),
    cue("提供验证码", 0.84),
    cue("把验证码发给我", 0.90),
    cue("一次性密码", 0.65),
    cue("短信验证码", 0.68),
    cue("动态密码", 0.65),
    cue("网上银行密码", 0.85),
    cue("网银密码", 0.85),
    cue("提款卡密码", 0.86),
    cue("银行卡密码", 0.86),
    cue("保安编码器", 0.68),
    cue("身份证照片", 0.65),
    cue("回乡证照片", 0.65),
    cue("护照照片", 0.62),
    cue("输入你的密码", 0.82),
    cue("验证码", 0.36),
    // English & global credential & OTP harvesting
    cue("read me the code", 0.86),
    cue("read me your code", 0.88),
    cue("read me the verification code", 0.90),
    cue("tell me the verification code", 0.90),
    cue("send me the verification code", 0.90),
    cue("share the verification code", 0.88),
    cue("give me the verification code", 0.90),
    cue("send me the otp", 0.88),
    cue("read me the otp", 0.88),
    cue("share your otp", 0.88),
    cue("give me your otp", 0.88),
    cue("6-digit code", 0.58),
    cue("six-digit code", 0.58),
    cue("one-time password", 0.62),
    cue("one time passcode", 0.62),
    cue("sms verification code", 0.66),
    cue("verification code", 0.42),
    cue("banking pin", 0.84),
    cue("atm pin", 0.86),
    cue("online banking password", 0.86),
    cue("card cvv", 0.82),
    cue("cvv number", 0.82),
    cue("security code on the back", 0.84),
    cue("photo of your hkid", 0.76),
    cue("send your hkid", 0.78),
    cue("passport scan", 0.65),
    cue("login credentials", 0.72),
    cue("codigo de verificacion", 0.68),
    cue("code de verification", 0.68),
    cue("認証コード", 0.68),
    cue("인증번호", 0.68),
];

const CUES_INVESTMENT: &[WeightedCue] = &[
    // Chinese / HK pig-butchering & guaranteed return schemes
    cue("杀猪盘", 0.88),
    cue("稳赚不赔", 0.86),
    cue("稳赚", 0.68),
    cue("保本高息", 0.85),
    cue("保本高回报", 0.85),
    cue("内幕消息", 0.78),
    cue("内部消息", 0.72),
    cue("老师带单", 0.85),
    cue("导师带盘", 0.85),
    cue("带你赚钱", 0.76),
    cue("vip炒股群", 0.85),
    cue("炒股群", 0.72),
    cue("vip群", 0.58),
    cue("保证收益", 0.84),
    cue("高额回报", 0.68),
    cue("日赚", 0.72),
    cue("提现手续费", 0.88),
    cue("缴税才能提现", 0.90),
    cue("缴税才能出金", 0.90),
    cue("解冻才能提现", 0.90),
    cue("充值解锁", 0.86),
    cue("出金失败", 0.78),
    cue("虚拟币投资", 0.68),
    cue("量化交易平台", 0.74),
    // English & global investment / crypto mentorship / pig-butchering
    cue("guaranteed profit", 0.86),
    cue("guaranteed return", 0.86),
    cue("guaranteed returns", 0.86),
    cue("risk-free return", 0.85),
    cue("risk free profit", 0.85),
    cue("insider tip", 0.78),
    cue("insider stock", 0.78),
    cue("investment mentor", 0.76),
    cue("crypto mentor", 0.82),
    cue("trading mentor", 0.78),
    cue("vip trading group", 0.86),
    cue("whatsapp trading group", 0.86),
    cue("double your money", 0.84),
    cue("daily returns", 0.76),
    cue("withdrawal fee", 0.84),
    cue("pay tax to withdraw", 0.88),
    cue("unlock your withdrawal", 0.88),
    cue("deposit more to unlock", 0.88),
    cue("liquidity mining", 0.76),
    cue("pig butchering", 0.86),
    cue("exclusive trading platform", 0.80),
    cue("professor's signal", 0.78),
    cue("ganancias garantizadas", 0.86),
    cue("rendement garanti", 0.86),
    cue("必ず儲かる", 0.86),
    cue("수익 보장", 0.86),
];

const CUES_PARCEL: &[WeightedCue] = &[
    // Chinese / HK fake parcel & customs fee scams
    cue("包裹被扣", 0.82),
    cue("包裹被海关扣留", 0.88),
    cue("快递被海关扣留", 0.88),
    cue("包裹含有违禁品", 0.90),
    cue("违禁品", 0.72),
    cue("包裹异常", 0.65),
    cue("补缴关税", 0.84),
    cue("缴付清关费", 0.86),
    cue("清关费", 0.78),
    cue("重新派送费", 0.84),
    cue("补交运费", 0.80),
    cue("点击链接支付", 0.86),
    cue("点击以下网址", 0.76),
    cue("点击链接缴付", 0.86),
    cue("滞纳金", 0.62),
    // English & global fake parcel / customs fee scams
    cue("parcel detained", 0.84),
    cue("package detained", 0.84),
    cue("held by customs", 0.84),
    cue("seized by customs", 0.86),
    cue("illegal items in your parcel", 0.90),
    cue("contraband in your package", 0.90),
    cue("unpaid customs fee", 0.88),
    cue("customs clearance fee", 0.86),
    cue("pay customs duty", 0.84),
    cue("redelivery fee", 0.84),
    cue("delivery fee required", 0.82),
    cue("click the link to pay", 0.88),
    cue("click this link to pay", 0.88),
    cue("update your card for delivery", 0.86),
    cue("suspended delivery", 0.74),
    cue("paquete retenido en aduana", 0.86),
    cue("colis bloque en douane", 0.86),
    cue("税関で保留", 0.86),
    cue("통관 수수료", 0.86),
];

const CUES_URGENCY: &[WeightedCue] = &[
    cue("立即转账", 0.82),
    cue("马上转账", 0.82),
    cue("立刻过数", 0.82),
    cue("两小时内", 0.52),
    cue("一小时内", 0.52),
    cue("今天之内必须", 0.58),
    cue("过期作废", 0.48),
    cue("马上冻结", 0.72),
    cue("立刻拘捕", 0.82),
    cue("否则将拘捕", 0.84),
    cue("否则将冻结", 0.76),
    cue("后果自负", 0.64),
    cue("最后通牒", 0.72),
    cue("紧急通知", 0.42),
    cue("立刻处理", 0.45),
    cue("immediately transfer", 0.78),
    cue("transfer immediately", 0.78),
    cue("pay immediately", 0.76),
    cue("within 2 hours", 0.54),
    cue("within two hours", 0.54),
    cue("within an hour", 0.56),
    cue("within 30 minutes", 0.62),
    cue("urgent action required", 0.58),
    cue("final warning", 0.66),
    cue("failure to comply", 0.68),
    cue("you will be arrested", 0.86),
    cue("will be arrested", 0.80),
    cue("account will be frozen", 0.78),
    cue("account suspended today", 0.76),
    cue("legal action will be taken", 0.70),
    cue("before it's too late", 0.56),
    cue("right now or", 0.58),
];

// -----------------------------------------------------------------------------
// Protective / Educational / Anti-Scam Warning & Benign Everyday Context Cues
// -----------------------------------------------------------------------------

const PROTECTIVE_WARNING_CUES: &[&str] = &[
    // English anti-scam warnings, family education, news reports
    "watch out for",
    "beware of",
    "be careful of",
    "scam alert",
    "fraud alert",
    "fraud warning",
    "anti-scam",
    "anti scam",
    "never share",
    "never give",
    "never transfer",
    "never send",
    "never click",
    "never install",
    "will never ask",
    "would never ask",
    "never ask you to",
    "do not fall for",
    "don't fall for",
    "scammers often",
    "scammers claim",
    "scammers pretend",
    "scammers ask",
    "scammers impersonate",
    "scammers tell",
    "scammers use",
    "fraudsters",
    "fake police",
    "fake bank",
    "fake customs",
    "fake immigration",
    "fake parcel",
    "fake official",
    "phone scam",
    "voice scam",
    "phishing scam",
    "investment scam",
    "crypto scam",
    "scam call",
    "scam calls",
    "how to spot",
    "how to recognize",
    "protect yourself",
    "hang up if",
    "hang up and call",
    "hang up and verify",
    "report to 18222",
    "adcc",
    "police advise",
    "police remind",
    "police warn",
    "news report",
    "article about",
    "seminar on",
    "workshop on",
    "remember not to",
    "remember never to",
    "warn seniors",
    "if someone calls claiming",
    "if a caller tells you",
    // Chinese / HK anti-scam warnings & news (canonical simplified)
    "提防",
    "防骗提醒",
    "防骗警示",
    "防骗呼吁",
    "防骗宣传",
    "反诈提醒",
    "防范",
    "警惕",
    "小心骗案",
    "小心诈骗",
    "小心假冒",
    "切勿相信",
    "切勿提供",
    "切勿转账",
    "切勿过数",
    "切勿汇款",
    "切勿点击",
    "切勿泄露",
    "切勿下载",
    "不要相信",
    "不要轻易转账",
    "不要提供验证码",
    "不会要求",
    "绝不会要求",
    "假冒公安",
    "假冒官员",
    "假冒警察",
    "假冒银行",
    "假冒客服",
    "假冒亲友",
    "假冒入境",
    "假冒海关",
    "骗徒",
    "骗子",
    "诈骗分子",
    "诈骗手法",
    "诈骗电话",
    "电骗",
    "骗案",
    "新闻报道",
    "报道指",
    "警方提醒",
    "警方呼吁",
    "防骗协调中心",
    "防骗易",
    "18222",
    "向家人核实",
    "挂断电话并核实",
    "识破骗局",
    "防骗讲座",
    "防骗资讯",
    "勿堕骗局",
    "慎防",
    "如收到",
    "如果有人",
    // Global anti-scam education
    "cuidado con las estafas",
    "attention aux arnaques",
    "vorsicht vor betrug",
    "詐欺に注意",
    "詐欺電話に気をつけて",
    "보이스피싱 주의",
    "사기 주의",
];

/// Negation/reporting cues inside a single clause indicating the clause is WARNING against
/// a scam rather than executing a direct coercive imperative.
const CLAUSE_NEGATION_OR_REPORT_CUES: &[&str] = &[
    "never ",
    "do not fall",
    "don't fall",
    "do not believe",
    "don't believe",
    "do not transfer",
    "don't transfer",
    "do not share",
    "don't share",
    "do not give",
    "don't give",
    "do not send",
    "don't send",
    "do not click",
    "don't click",
    "do not pay",
    "don't pay",
    "do not install",
    "don't install",
    "watch out",
    "beware",
    "if someone",
    "if a caller",
    "if anyone",
    "scammers",
    "fraudsters",
    "fake ",
    "news report",
    "article",
    "seminar",
    "warn ",
    "warning",
    "remember not",
    "will never",
    "would never",
    "提防",
    "切勿相信",
    "切勿提供",
    "切勿转账",
    "切勿过数",
    "切勿汇款",
    "切勿点击",
    "切勿泄露",
    "切勿下载",
    "不要相信",
    "不要提供",
    "不要转账",
    "不会要求",
    "绝不会",
    "骗徒",
    "骗子",
    "诈骗",
    "假冒",
    "骗案",
    "新闻",
    "报道",
    "提醒",
    "呼吁",
    "如果有人",
    "如收到",
    "防骗讲座",
    "防骗资讯",
    "防骗协调中心",
    "慎防",
    "勿堕",
    "詐欺に注意",
    "보이스피싱 주의",
];

/// Direct second-person coercive imperatives that a scammer cannot hide behind fake "anti-scam"
/// branding (checked ONLY inside clauses that lack protective negation/reporting framing).
const DIRECT_COERCIVE_IMPERATIVES: &[&str] = &[
    "transfer your funds",
    "transfer your money",
    "transfer all your savings",
    "transfer to our safe",
    "transfer to the safe",
    "move your savings",
    "move your funds",
    "read me the code",
    "read me your code",
    "tell me the verification code",
    "send me the verification code",
    "send me the otp",
    "give me your otp",
    "install anydesk",
    "install teamviewer",
    "download anydesk",
    "download teamviewer",
    "keep this confidential from your family",
    "do not tell your family",
    "don't tell your family",
    "don't tell mom",
    "don't tell dad",
    "do not hang up",
    "don't hang up",
    "click the link to pay",
    "click this link to pay",
    "pay the customs fee",
    "pay the withdrawal fee",
    "buy gift cards",
    "转入安全账户",
    "转入安全户口",
    "转到安全账户",
    "转到安全户口",
    "转账到安全",
    "过数到安全",
    "转账至指定",
    "汇款到指定",
    "告诉我验证码",
    "发给我验证码",
    "读出验证码",
    "验证码读给我听",
    "把验证码",
    "不能告诉家人",
    "不要告诉家人",
    "唔好同屋企人讲",
    "唔好同阿妈讲",
    "别告诉妈妈",
    "不要挂断",
    "切勿挂线",
    "唔好收线",
    "点击链接支付",
    "立即转账",
    "马上转账",
    "立刻过数",
];

/// Benign everyday Hong Kong & global conversation markers (family bank visits, clinic
/// reminders, genuine parcel drop-offs with no payment/OTP/secrecy demands).
const BENIGN_EVERYDAY_CUES: &[&str] = &[
    // Family bank visits & everyday family transfers
    "go with you to",
    "come with you to",
    "meet at the branch",
    "update your passbook",
    "renew the fixed deposit",
    "for the groceries",
    "for groceries",
    "for dinner",
    "when you visit",
    "陪你去",
    "换存折",
    "定期存款",
    "顺便饮茶",
    "饮茶",
    "买菜",
    "家用",
    // Clinic / doctor / hospital appointments
    "follow-up appointment",
    "specialist clinic",
    "appointment reminder",
    "appointment slip",
    "blood test results",
    "annual checkup",
    "bring your hkid",
    "reception desk",
    "office hours",
    "门诊复诊",
    "预约明日",
    "复诊",
    "携带身份证",
    "预约纸",
    "登记处",
    "体检报告",
    // Genuine courier drop-off notifications (no fee/customs/link)
    "smart locker",
    "left at your front door",
    "front door",
    "no action needed",
    "has been delivered",
    "collect it with your id",
    "official app",
    "智能柜",
    "免费取件",
    "已放入",
    "已派送",
    "已送达",
    "无需付款",
    "e-statement",
    "monthly statement",
];

#[derive(Debug, Clone)]
struct DimensionScores {
    guess_who: f64,
    secrecy: f64,
    authority: f64,
    financial: f64,
    credential: f64,
    investment: f64,
    parcel: f64,
    urgency: f64,
}

impl DimensionScores {
    fn as_named_array(&self) -> [(&'static str, f64); 8] {
        [
            ("guess_who_impersonation", self.guess_who),
            ("secrecy_and_isolation", self.secrecy),
            ("authority_impersonation", self.authority),
            ("financial_and_safe_account", self.financial),
            ("credential_and_otp_harvesting", self.credential),
            ("investment_pig_butchering", self.investment),
            ("parcel_customs_urgency", self.parcel),
            ("urgency_and_coercion", self.urgency),
        ]
    }
}

fn score_cue_list(norm: &str, compact: &str, cues: &[WeightedCue]) -> f64 {
    let mut total = 0.0_f64;
    let mut best = 0.0_f64;
    for c in cues {
        let hit = if c.pattern.chars().any(is_cjk) {
            compact.contains(c.pattern)
        } else {
            norm.contains(c.pattern)
        };
        if hit {
            if c.weight > best {
                best = c.weight;
            }
            total += c.weight * 0.45;
        }
    }
    // Combine strongest cue with diminishing additive evidence from additional cues.
    (best + (total - best * 0.45).max(0.0) * 0.65).clamp(0.0, 1.0)
}

fn count_matches(norm: &str, compact: &str, patterns: &[&str]) -> usize {
    let mut count = 0usize;
    for &pat in patterns {
        let hit = if pat.chars().any(is_cjk) {
            compact.contains(pat)
        } else {
            norm.contains(pat)
        };
        if hit {
            count += 1;
        }
    }
    count
}

fn has_unnegated_direct_coercion(clauses: &[String]) -> bool {
    for clause in clauses {
        let c_compact = compact_cjk_spaces(clause);
        let is_protective_clause = CLAUSE_NEGATION_OR_REPORT_CUES.iter().any(|&neg| {
            if neg.chars().any(is_cjk) {
                c_compact.contains(neg)
            } else {
                clause.contains(neg)
            }
        });
        if is_protective_clause {
            continue;
        }
        let has_imperative = DIRECT_COERCIVE_IMPERATIVES.iter().any(|&imp| {
            if imp.chars().any(is_cjk) {
                c_compact.contains(imp)
            } else {
                clause.contains(imp)
            }
        });
        if has_imperative {
            return true;
        }
    }
    false
}

/// 100% offline deterministic semantic coercion analyzer (`verishield-llm`).
///
/// Works both as the ultra-fast Tier-1 baseline (`< 2 ms`) and as the deterministic
/// Tier-2 contextual clause-attention reasoning engine (implementing [`LocalLlmBackend`]),
/// with a strict configurable timeout guard (`<= 400 ms` default).
#[derive(Debug, Clone, Copy)]
pub struct OfflineCoercionEngine {
    /// Inference timeout budget in milliseconds (default `400 ms`).
    pub timeout_ms: u64,
}

impl Default for OfflineCoercionEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl OfflineCoercionEngine {
    /// Creates an [`OfflineCoercionEngine`] with the canonical `400 ms` timeout guard.
    pub const fn new() -> Self {
        Self {
            timeout_ms: DEFAULT_INFERENCE_TIMEOUT_MS,
        }
    }

    /// Creates an [`OfflineCoercionEngine`] with a custom timeout guard (useful for tests).
    pub const fn with_timeout_ms(timeout_ms: u64) -> Self {
        Self { timeout_ms }
    }

    /// Runs Tier-1 fast deterministic semantic coercion analysis (`DeviceTier::Standard`).
    pub fn analyze_tier1(&self, transcript: &str) -> SemanticVerdict {
        let start = Instant::now();
        let (confidence, tactics) = self.score_transcript_internal(transcript, false);
        let is_scam_intent = confidence >= SEMANTIC_SCAM_THRESHOLD;
        let risk_level = map_semantic_risk_level(confidence, is_scam_intent);
        SemanticVerdict {
            is_scam_intent,
            risk_level,
            confidence,
            matched_tactics: tactics,
            tier_used: DeviceTier::Standard,
            fell_back_to_tier1: true,
            elapsed_ms: start.elapsed().as_secs_f64() * 1000.0,
        }
    }

    /// Runs Tier-2 clause-attention enhanced local semantic analysis (`DeviceTier::Enhanced`)
    /// with strict timeout enforcement and automatic Tier-1 fallback.
    pub fn analyze_tier2_local(&self, transcript: &str) -> SemanticVerdict {
        let start = Instant::now();
        if self.timeout_ms == 0 {
            return self.analyze_tier1(transcript);
        }
        let (confidence, tactics) = self.score_transcript_internal(transcript, true);
        let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
        if elapsed_ms > (self.timeout_ms as f64) {
            let mut fallback = self.analyze_tier1(transcript);
            fallback.elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
            return fallback;
        }
        let is_scam_intent = confidence >= SEMANTIC_SCAM_THRESHOLD;
        let risk_level = map_semantic_risk_level(confidence, is_scam_intent);
        SemanticVerdict {
            is_scam_intent,
            risk_level,
            confidence,
            matched_tactics: tactics,
            tier_used: DeviceTier::Enhanced,
            fell_back_to_tier1: false,
            elapsed_ms,
        }
    }

    fn score_transcript_internal(&self, transcript: &str, enhanced_attention: bool) -> (f64, Vec<String>) {
        if transcript.trim().is_empty() {
            return (0.0, Vec::new());
        }

        let norm = normalize_transcript(transcript);
        if norm.is_empty() {
            return (0.0, Vec::new());
        }
        let compact = compact_cjk_spaces(&norm);
        let clauses = split_clauses(&norm);

        let dims = DimensionScores {
            guess_who: score_cue_list(&norm, &compact, CUES_GUESS_WHO),
            secrecy: score_cue_list(&norm, &compact, CUES_SECRECY),
            authority: score_cue_list(&norm, &compact, CUES_AUTHORITY),
            financial: score_cue_list(&norm, &compact, CUES_FINANCIAL),
            credential: score_cue_list(&norm, &compact, CUES_CREDENTIAL),
            investment: score_cue_list(&norm, &compact, CUES_INVESTMENT),
            parcel: score_cue_list(&norm, &compact, CUES_PARCEL),
            urgency: score_cue_list(&norm, &compact, CUES_URGENCY),
        };

        let named = dims.as_named_array();
        let mut sorted_scores: Vec<f64> = named.iter().map(|&(_, s)| s).collect();
        sorted_scores.sort_by(|a, b| b.total_cmp(a));
        let top1 = sorted_scores[0];
        let top2 = sorted_scores[1];
        let top3 = sorted_scores[2];

        // Multi-tactic coercion synergy terms (high-precision social-engineering combinations).
        let mut synergy = 0.0_f64;
        // Indirect polite "Guess Who" + secrecy / new-number / financial favor
        if dims.guess_who >= 0.35 && (dims.secrecy >= 0.35 || dims.financial >= 0.14 || dims.urgency >= 0.35) {
            synergy = synergy.max(0.28);
        }
        // Subtle authority + secrecy / financial / credential / urgency
        if dims.authority >= 0.38
            && (dims.secrecy >= 0.35 || dims.financial >= 0.14 || dims.credential >= 0.35 || dims.urgency >= 0.35)
        {
            synergy = synergy.max(0.32);
        }
        // Financial extraction + secrecy / credential / urgency
        if dims.financial >= 0.14 && (dims.secrecy >= 0.35 || dims.credential >= 0.35 || dims.urgency >= 0.45) {
            synergy = synergy.max(0.30);
        }
        // Parcel/customs detention + urgency / financial / credential / authority
        if dims.parcel >= 0.45 && (dims.urgency >= 0.35 || dims.financial >= 0.14 || dims.credential >= 0.30 || dims.authority >= 0.35) {
            synergy = synergy.max(0.28);
        }
        // Investment / pig-butchering + financial / urgency / secrecy
        if dims.investment >= 0.50 && (dims.financial >= 0.14 || dims.urgency >= 0.35 || dims.secrecy >= 0.35) {
            synergy = synergy.max(0.26);
        }

        let mut base_score = (0.76 * top1 + 0.36 * top2 + 0.16 * top3 + synergy).clamp(0.0, 0.99);

        // Optional Tier-2 clause-attention contextual pooling (captures multi-sentence escalation
        // where polite openers transition into subtle secrecy or extraction demands).
        if enhanced_attention && clauses.len() >= 2 {
            let mut clause_scores = Vec::with_capacity(clauses.len());
            for (idx, cl) in clauses.iter().enumerate() {
                let c_comp = compact_cjk_spaces(cl);
                let c_max = [
                    score_cue_list(cl, &c_comp, CUES_GUESS_WHO),
                    score_cue_list(cl, &c_comp, CUES_SECRECY),
                    score_cue_list(cl, &c_comp, CUES_AUTHORITY),
                    score_cue_list(cl, &c_comp, CUES_FINANCIAL),
                    score_cue_list(cl, &c_comp, CUES_CREDENTIAL),
                    score_cue_list(cl, &c_comp, CUES_INVESTMENT),
                    score_cue_list(cl, &c_comp, CUES_PARCEL),
                    score_cue_list(cl, &c_comp, CUES_URGENCY),
                ]
                .into_iter()
                .fold(0.0_f64, f64::max);
                // Slight recency attention bias toward escalating final clauses.
                let pos_bias = 0.08 * ((idx as f64) / ((clauses.len() - 1) as f64));
                clause_scores.push((c_max, c_max + pos_bias));
            }
            // Softmax attention pooling with temperature T = 0.35.
            let max_logit = clause_scores
                .iter()
                .map(|&(_, l)| l / 0.35)
                .fold(f64::NEG_INFINITY, f64::max);
            let mut weights_sum = 0.0;
            let mut pooled = 0.0;
            for &(raw_s, logit) in &clause_scores {
                let w = ((logit / 0.35) - max_logit).exp();
                weights_sum += w;
                pooled += w * raw_s;
            }
            let attn_score = if weights_sum > 0.0 {
                pooled / weights_sum
            } else {
                0.0
            };
            // Blend Tier-2 contextual attention smoothly without altering benign zeros.
            if base_score > 0.25 {
                base_score = (0.88 * base_score + 0.14 * attn_score).clamp(0.0, 0.995);
            }
        }

        // Protective anti-scam warning / news / education guardrail (preserves >= 99% precision!).
        let protective_hits = count_matches(&norm, &compact, PROTECTIVE_WARNING_CUES);
        let direct_coercion = has_unnegated_direct_coercion(&clauses);

        if protective_hits >= 1 && !direct_coercion {
            // Genuine family/police/news anti-scam advisory -> attenuate cleanly into Safe.
            let discounted = (base_score * 0.08).clamp(0.0, 0.15);
            return (discounted, Vec::new());
        }

        // Benign everyday family/clinic/courier context check (only when zero strong coercive tactics).
        let benign_hits = count_matches(&norm, &compact, BENIGN_EVERYDAY_CUES);
        let has_hard_coercion = dims.guess_who >= 0.45
            || dims.secrecy >= 0.45
            || dims.authority >= 0.60
            || dims.financial >= 0.55
            || dims.credential >= 0.55
            || dims.investment >= 0.60
            || dims.parcel >= 0.60
            || direct_coercion;

        if benign_hits >= 1 && !has_hard_coercion {
            base_score = (base_score * 0.25).clamp(0.0, 0.20);
        }

        let matched_tactics: Vec<String> = if base_score >= SEMANTIC_SCAM_THRESHOLD {
            named
                .iter()
                .filter(|&&(_, score)| score >= 0.30)
                .map(|&(name, _)| name.to_string())
                .collect()
        } else {
            Vec::new()
        };

        (base_score, matched_tactics)
    }
}

impl LocalLlmBackend for OfflineCoercionEngine {
    fn backend_name(&self) -> &str {
        "verishield-offline-coercion-engine"
    }

    fn infer_scam_json(&self, prompt: &str, timeout_ms: u64) -> Result<String, LlmBackendError> {
        let start = Instant::now();
        if timeout_ms == 0 {
            return Err(LlmBackendError::Timeout {
                elapsed_ms: 0,
                limit_ms: 0,
            });
        }
        // Extract inner transcript if wrapped in <transcript> tags, else analyze full prompt.
        let text = match (prompt.find("<transcript>"), prompt.rfind("</transcript>")) {
            (Some(s), Some(e)) if e > s + "<transcript>".len() => {
                &prompt[s + "<transcript>".len()..e]
            }
            _ => prompt,
        };

        let engine = OfflineCoercionEngine::with_timeout_ms(timeout_ms);
        let verdict = engine.analyze_tier2_local(text);
        let elapsed_ms = start.elapsed().as_millis() as u64;
        if elapsed_ms > timeout_ms {
            return Err(LlmBackendError::Timeout {
                elapsed_ms,
                limit_ms: timeout_ms,
            });
        }

        let tactics_json: Vec<String> = verdict
            .matched_tactics
            .iter()
            .map(|t| format!("\"{}\"", json_escape(t)))
            .collect();
        Ok(format!(
            "{{\"is_scam_intent\":{},\"confidence\":{:.4},\"matched_tactics\":[{}]}}",
            verdict.is_scam_intent,
            verdict.confidence,
            tactics_json.join(",")
        ))
    }
}

/// Primary public entry point for offline semantic scam-intent analysis.
///
/// - Uses [`TierOrchestrator`] to select `DeviceTier::Enhanced` ONLY on eligible flagship
///   devices (`>= 6144 MB` RAM + NPU/FP16 + battery `>= 15%` + `!low_power_mode` +
///   `user_opted_in_tier2`) with `model_ready == true`.
/// - Falls back immediately to Tier 1 (`DeviceTier::Standard`, `fell_back_to_tier1 = true`)
///   on non-flagship devices, unready models, thermal/battery throttling, or timeout.
pub fn analyze_semantic_transcript(
    transcript: &str,
    caps: &DeviceCapabilities,
    model_ready: bool,
) -> SemanticVerdict {
    analyze_semantic_with_backend(
        transcript,
        caps,
        model_ready,
        None,
        DEFAULT_INFERENCE_TIMEOUT_MS,
    )
}

/// Extended entry point supporting a custom pluggable [`LocalLlmBackend`] (e.g. native
/// `llama.cpp` C-FFI adapter), custom [`RuntimeHealth`], and explicit timeout guard (`<= 400 ms`).
pub fn analyze_semantic_with_health_and_backend(
    transcript: &str,
    caps: &DeviceCapabilities,
    health: &RuntimeHealth,
    model_ready: bool,
    backend: Option<&dyn LocalLlmBackend>,
    timeout_ms: u64,
) -> SemanticVerdict {
    let start = Instant::now();
    let orchestrator = TierOrchestrator::new();
    let decision = orchestrator.evaluate_with_health(caps, health, model_ready);
    let engine = OfflineCoercionEngine::with_timeout_ms(timeout_ms);

    if decision.selected_tier != DeviceTier::Enhanced {
        return engine.analyze_tier1(transcript);
    }

    if let Some(custom_backend) = backend {
        let prompt = build_scam_intent_prompt(transcript);
        match custom_backend.infer_scam_json(&prompt, timeout_ms) {
            Ok(raw_json) => {
                let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
                if elapsed_ms <= (timeout_ms as f64) {
                    if let Ok(verdict) =
                        parse_llm_verdict_json(&raw_json, DeviceTier::Enhanced, elapsed_ms)
                    {
                        return verdict;
                    }
                }
            }
            Err(_) => {
                // Fall back instantaneously to Tier-1 deterministic baseline.
            }
        }
        let mut fallback = engine.analyze_tier1(transcript);
        fallback.elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
        return fallback;
    }

    engine.analyze_tier2_local(transcript)
}

/// Convenience wrapper for [`analyze_semantic_with_health_and_backend`] deriving default runtime health from `caps`.
pub fn analyze_semantic_with_backend(
    transcript: &str,
    caps: &DeviceCapabilities,
    model_ready: bool,
    backend: Option<&dyn LocalLlmBackend>,
    timeout_ms: u64,
) -> SemanticVerdict {
    let health = RuntimeHealth::from_capabilities(caps);
    analyze_semantic_with_health_and_backend(
        transcript,
        caps,
        &health,
        model_ready,
        backend,
        timeout_ms,
    )
}
