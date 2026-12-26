//! Rigorous 1,280-case adversarial benchmark gate across all 4 VeriShield AI detection
//! systems (`media`, `ad_link`, `voice_tier1`, `semantic_tier2`) with optional external
//! `--dataset-dir` JSONL manifest support.
//!
//! Zero external dependencies (`std` + local VeriShield crates only), 100% offline.

use std::f64::consts::{FRAC_1_SQRT_2, PI};
use std::fs;
use std::path::Path;
use std::time::Instant;

use verishield_core::json::{parse_json, JsonObjectBuilder};
use verishield_core::{DeviceCapabilities, InterventionAction};
use verishield_media::{
    analyze_image_bytes, analyze_rgba_frame, evaluate_ad_link_click, zlib_compress_stored,
};
use verishield_voice::{analyze_voice_pcm, screen_call};

/// Thresholds and execution parameters for the rigorous benchmark gate.
#[derive(Debug, Clone)]
pub struct BenchmarkConfig {
    pub rigorous: bool,
    pub min_accuracy: f64,
    pub min_precision: f64,
    pub min_recall: f64,
    pub max_latency_ms: f64,
    pub dataset_dir: Option<String>,
    pub json_output: bool,
}

impl Default for BenchmarkConfig {
    fn default() -> Self {
        Self {
            rigorous: true,
            min_accuracy: 0.99,
            min_precision: 0.99,
            min_recall: 0.99,
            max_latency_ms: 5000.0,
            dataset_dir: None,
            json_output: false,
        }
    }
}

/// Confusion matrix, quality metrics, and latency distribution for one detector system.
#[derive(Debug, Clone)]
pub struct SystemMetrics {
    pub name: &'static str,
    pub tp: usize,
    pub fp: usize,
    pub tn: usize,
    pub fn_count: usize,
    pub latencies_ms: Vec<f64>,
    pub failures: Vec<String>,
}

impl SystemMetrics {
    fn new(name: &'static str) -> Self {
        Self {
            name,
            tp: 0,
            fp: 0,
            tn: 0,
            fn_count: 0,
            latencies_ms: Vec::with_capacity(320),
            failures: Vec::new(),
        }
    }

    fn record(&mut self, label: &str, expected_positive: bool, predicted_positive: bool, ms: f64) {
        self.latencies_ms.push(ms);
        match (expected_positive, predicted_positive) {
            (true, true) => self.tp += 1,
            (false, false) => self.tn += 1,
            (false, true) => {
                self.fp += 1;
                if self.failures.len() < 10 {
                    self.failures.push(format!("FP: {label}"));
                }
            }
            (true, false) => {
                self.fn_count += 1;
                if self.failures.len() < 10 {
                    self.failures.push(format!("FN: {label}"));
                }
            }
        }
    }

    pub fn total(&self) -> usize {
        self.tp + self.fp + self.tn + self.fn_count
    }

    pub fn accuracy(&self) -> f64 {
        let tot = self.total();
        if tot == 0 {
            0.0
        } else {
            ((self.tp + self.tn) as f64) / (tot as f64)
        }
    }

    pub fn precision(&self) -> f64 {
        let denom = self.tp + self.fp;
        if denom == 0 {
            1.0
        } else {
            (self.tp as f64) / (denom as f64)
        }
    }

    pub fn recall(&self) -> f64 {
        let denom = self.tp + self.fn_count;
        if denom == 0 {
            1.0
        } else {
            (self.tp as f64) / (denom as f64)
        }
    }

    pub fn f1(&self) -> f64 {
        let p = self.precision();
        let r = self.recall();
        if p + r == 0.0 {
            0.0
        } else {
            2.0 * p * r / (p + r)
        }
    }

    pub fn latency_stats(&self) -> (f64, f64, f64, f64) {
        if self.latencies_ms.is_empty() {
            return (0.0, 0.0, 0.0, 0.0);
        }
        let mut sorted = self.latencies_ms.clone();
        sorted.sort_by(|a, b| a.total_cmp(b));
        let p50 = percentile(&sorted, 0.50);
        let p95 = percentile(&sorted, 0.95);
        let p99 = percentile(&sorted, 0.99);
        let max = *sorted.last().unwrap_or(&0.0);
        (p50, p95, p99, max)
    }

    pub fn passes(&self, cfg: &BenchmarkConfig) -> bool {
        let (_, _, _, max_ms) = self.latency_stats();
        self.total() > 0
            && self.accuracy() >= cfg.min_accuracy
            && self.precision() >= cfg.min_precision
            && self.recall() >= cfg.min_recall
            && max_ms <= cfg.max_latency_ms
    }

    pub fn to_json(&self, cfg: &BenchmarkConfig) -> String {
        let (p50, p95, p99, max_ms) = self.latency_stats();
        let mut obj = JsonObjectBuilder::new();
        obj.field_str("system", self.name)
            .field_u64("total", self.total() as u64)
            .field_u64("tp", self.tp as u64)
            .field_u64("fp", self.fp as u64)
            .field_u64("tn", self.tn as u64)
            .field_u64("fn", self.fn_count as u64)
            .field_f64("accuracy", self.accuracy())
            .field_f64("precision", self.precision())
            .field_f64("recall", self.recall())
            .field_f64("f1", self.f1())
            .field_f64("p50_ms", p50)
            .field_f64("p95_ms", p95)
            .field_f64("p99_ms", p99)
            .field_f64("max_ms", max_ms)
            .field_bool("passed", self.passes(cfg));
        obj.finish()
    }
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = (((sorted.len() - 1) as f64) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

/// Runs the complete benchmark suite and returns `(all_passed, per_system_metrics)`.
pub fn run_benchmark(cfg: &BenchmarkConfig) -> Result<(bool, Vec<SystemMetrics>), String> {
    let mut media = SystemMetrics::new("media");
    let mut ad_link = SystemMetrics::new("ad_link");
    let mut voice_tier1 = SystemMetrics::new("voice_tier1");
    let mut semantic_tier2 = SystemMetrics::new("semantic_tier2");

    if cfg.rigorous || cfg.dataset_dir.is_none() {
        run_rigorous_media(&mut media);
        run_rigorous_ad_link(&mut ad_link);
        run_rigorous_voice_tier1(&mut voice_tier1);
        run_rigorous_semantic_tier2(&mut semantic_tier2);
    }

    if let Some(dir) = &cfg.dataset_dir {
        load_external_dataset(
            Path::new(dir),
            &mut media,
            &mut ad_link,
            &mut voice_tier1,
            &mut semantic_tier2,
        )?;
    }

    let results = vec![media, ad_link, voice_tier1, semantic_tier2];
    let all_passed = results.iter().all(|m| m.passes(cfg));
    Ok((all_passed, results))
}

/// Prints either human-readable structured table or JSON report for the benchmark results.
pub fn print_report(cfg: &BenchmarkConfig, results: &[SystemMetrics], all_passed: bool) {
    if cfg.json_output {
        let mut arr = String::from("[");
        for (idx, m) in results.iter().enumerate() {
            if idx > 0 {
                arr.push(',');
            }
            arr.push_str(&m.to_json(cfg));
        }
        arr.push(']');
        let total_cases: usize = results.iter().map(SystemMetrics::total).sum();
        let mut root = JsonObjectBuilder::new();
        root.field_bool("passed", all_passed)
            .field_u64("total_cases", total_cases as u64)
            .field_f64("min_accuracy", cfg.min_accuracy)
            .field_f64("min_precision", cfg.min_precision)
            .field_f64("min_recall", cfg.min_recall)
            .field_f64("max_latency_ms", cfg.max_latency_ms)
            .field_raw("systems", &arr);
        println!("{}", root.finish());
        return;
    }

    let total_cases: usize = results.iter().map(SystemMetrics::total).sum();
    println!("==============================================================================================================");
    println!(" VeriShield Rigorous Offline Adversarial Benchmark Gate ({total_cases} total cases across 4 detectors)");
    println!(
        " Gate: Acc >= {:.2}%, Prec >= {:.2}%, Rec >= {:.2}%, Max Latency <= {:.1} ms",
        cfg.min_accuracy * 100.0,
        cfg.min_precision * 100.0,
        cfg.min_recall * 100.0,
        cfg.max_latency_ms
    );
    println!("==============================================================================================================");
    println!(
        "{:<16} {:>5} {:>4} {:>4} {:>4} {:>4} {:>8} {:>8} {:>8} {:>8} {:>8} {:>8} {:>8} {:>8}  Gate",
        "System", "Cases", "TP", "FP", "TN", "FN", "Acc", "Prec", "Rec", "F1", "p50ms", "p95ms", "p99ms", "maxms"
    );
    println!("--------------------------------------------------------------------------------------------------------------");
    for m in results {
        let (p50, p95, p99, max_ms) = m.latency_stats();
        let status = if m.passes(cfg) { "PASS" } else { "FAIL" };
        println!(
            "{:<16} {:>5} {:>4} {:>4} {:>4} {:>4} {:>7.2}% {:>7.2}% {:>7.2}% {:>7.2}% {:>8.2} {:>8.2} {:>8.2} {:>8.2}  {}",
            m.name,
            m.total(),
            m.tp,
            m.fp,
            m.tn,
            m.fn_count,
            m.accuracy() * 100.0,
            m.precision() * 100.0,
            m.recall() * 100.0,
            m.f1() * 100.0,
            p50,
            p95,
            p99,
            max_ms,
            status
        );
        if !m.failures.is_empty() {
            println!("  Sample misses for {}: {:?}", m.name, m.failures);
        }
    }
    println!("==============================================================================================================");
    println!(
        "Overall Benchmark Result: {}",
        if all_passed {
            "PASS (ALL 4 SYSTEMS MET GATE)"
        } else {
            "FAIL"
        }
    );
}

// ============================================================================
// External Optional --dataset-dir JSONL Loader
// ============================================================================

fn load_external_dataset(
    dir: &Path,
    media: &mut SystemMetrics,
    ad_link: &mut SystemMetrics,
    voice_tier1: &mut SystemMetrics,
    semantic_tier2: &mut SystemMetrics,
) -> Result<(), String> {
    if !dir.exists() {
        return Err(format!(
            "dataset directory does not exist: {}",
            dir.display()
        ));
    }

    // 1. media.jsonl: {"file":"img.png","expected_positive":true}
    let media_manifest = dir.join("media.jsonl");
    if media_manifest.exists() {
        let content = fs::read_to_string(&media_manifest)
            .map_err(|e| format!("failed reading {}: {e}", media_manifest.display()))?;
        for (line_no, raw) in content.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() {
                continue;
            }
            let obj =
                parse_json(line).map_err(|e| format!("media.jsonl line {}: {e}", line_no + 1))?;
            let rel = obj
                .get_str("file")
                .ok_or_else(|| format!("media.jsonl line {}: missing 'file'", line_no + 1))?;
            let expected = obj.get_bool("expected_positive").ok_or_else(|| {
                format!(
                    "media.jsonl line {}: missing 'expected_positive'",
                    line_no + 1
                )
            })?;
            let bytes = fs::read(dir.join(rel)).map_err(|e| {
                format!(
                    "media.jsonl line {}: failed reading {rel}: {e}",
                    line_no + 1
                )
            })?;
            let t0 = Instant::now();
            let v = analyze_image_bytes(&bytes);
            let ms = t0.elapsed().as_secs_f64() * 1000.0;
            media.record(rel, expected, v.is_ai_or_scam, ms);
        }
    }

    // 2. ad_link.jsonl: {"url":"...","text":"...","is_ad":true,"image_flagged":false,"expected_positive":true}
    let link_manifest = dir.join("ad_link.jsonl");
    if link_manifest.exists() {
        let content = fs::read_to_string(&link_manifest)
            .map_err(|e| format!("failed reading {}: {e}", link_manifest.display()))?;
        for (line_no, raw) in content.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() {
                continue;
            }
            let obj =
                parse_json(line).map_err(|e| format!("ad_link.jsonl line {}: {e}", line_no + 1))?;
            let url = obj.get_str("url").unwrap_or("");
            let text = obj.get_str("text").unwrap_or("");
            let is_ad = obj.get_bool("is_ad").unwrap_or(false);
            let img_flagged = obj.get_bool("image_flagged").unwrap_or(false);
            let expected = obj.get_bool("expected_positive").ok_or_else(|| {
                format!(
                    "ad_link.jsonl line {}: missing 'expected_positive'",
                    line_no + 1
                )
            })?;
            let t0 = Instant::now();
            let d = evaluate_ad_link_click(url, text, is_ad, img_flagged);
            let ms = t0.elapsed().as_secs_f64() * 1000.0;
            ad_link.record(url, expected, d.should_block, ms);
        }
    }

    // 3. voice_tier1.jsonl: {"file":"clip.f32","sample_rate":16000,"expected_positive":true}
    //    or call screening: {"caller":"...","user":"...","burst":0,"contact":false,"expected_positive":true}
    let voice_manifest = dir.join("voice_tier1.jsonl");
    if voice_manifest.exists() {
        let content = fs::read_to_string(&voice_manifest)
            .map_err(|e| format!("failed reading {}: {e}", voice_manifest.display()))?;
        for (line_no, raw) in content.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() {
                continue;
            }
            let obj = parse_json(line)
                .map_err(|e| format!("voice_tier1.jsonl line {}: {e}", line_no + 1))?;
            let expected = obj.get_bool("expected_positive").ok_or_else(|| {
                format!(
                    "voice_tier1.jsonl line {}: missing 'expected_positive'",
                    line_no + 1
                )
            })?;
            if let Some(rel) = obj.get_str("file") {
                let sr = obj.get_u64("sample_rate").unwrap_or(16_000) as u32;
                let raw_bytes = fs::read(dir.join(rel)).map_err(|e| {
                    format!(
                        "voice_tier1.jsonl line {}: failed reading {rel}: {e}",
                        line_no + 1
                    )
                })?;
                let samples = decode_f32_le_bytes(&raw_bytes);
                let t0 = Instant::now();
                let v = analyze_voice_pcm(&samples, sr);
                let ms = t0.elapsed().as_secs_f64() * 1000.0;
                voice_tier1.record(rel, expected, v.is_synthetic_or_scam, ms);
            } else if let Some(caller) = obj.get_str("caller") {
                let user = obj.get_str("user").unwrap_or("+85291234567");
                let burst = obj.get_u64("burst").unwrap_or(0) as u32;
                let contact = obj.get_bool("contact").unwrap_or(false);
                let t0 = Instant::now();
                let v = screen_call(caller, user, burst, contact);
                let ms = t0.elapsed().as_secs_f64() * 1000.0;
                voice_tier1.record(caller, expected, v.should_block_or_warn, ms);
            }
        }
    }

    // 4. semantic_tier2.jsonl: {"text":"...","ram_mb":8192,"has_npu":true,"model_ready":true,"expected_positive":true}
    let sem_manifest = dir.join("semantic_tier2.jsonl");
    if sem_manifest.exists() {
        let content = fs::read_to_string(&sem_manifest)
            .map_err(|e| format!("failed reading {}: {e}", sem_manifest.display()))?;
        for (line_no, raw) in content.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() {
                continue;
            }
            let obj = parse_json(line)
                .map_err(|e| format!("semantic_tier2.jsonl line {}: {e}", line_no + 1))?;
            let text = obj.get_str("text").ok_or_else(|| {
                format!("semantic_tier2.jsonl line {}: missing 'text'", line_no + 1)
            })?;
            let expected = obj.get_bool("expected_positive").ok_or_else(|| {
                format!(
                    "semantic_tier2.jsonl line {}: missing 'expected_positive'",
                    line_no + 1
                )
            })?;
            let ram_mb = obj.get_u64("ram_mb").unwrap_or(8192) as u32;
            let has_npu = obj.get_bool("has_npu").unwrap_or(true);
            let model_ready = obj.get_bool("model_ready").unwrap_or(true);
            let caps = DeviceCapabilities {
                ram_mb,
                cpu_cores: 8,
                has_npu_or_fp16: has_npu,
                battery_percent: 85,
                low_power_mode: false,
                user_opted_in_tier2: has_npu && ram_mb >= 6144,
            };
            let t0 = Instant::now();
            let v = verishield_llm::analyze_semantic_transcript(text, &caps, model_ready);
            let ms = t0.elapsed().as_secs_f64() * 1000.0;
            semantic_tier2.record(
                &format!("ext_sem_{}", line_no + 1),
                expected,
                v.is_scam_intent,
                ms,
            );
        }
    }

    Ok(())
}

pub fn decode_f32_le_bytes(bytes: &[u8]) -> Vec<f32> {
    let (chunks, _) = bytes.as_chunks::<4>();
    chunks.iter().map(|&c| f32::from_le_bytes(c)).collect()
}

// ============================================================================
// Deterministic PRNG & Synthesis Fixtures for Rigorous 1,280-Case Corpus
// ============================================================================

struct Lcg(u64);
impl Lcg {
    fn new(seed: u64) -> Self {
        Self(
            seed.wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407),
        )
    }
    fn next_u64(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0
    }
    fn next_f64(&mut self) -> f64 {
        ((self.next_u64() >> 11) as f64) / ((1u64 << 53) as f64)
    }
    fn gaussian(&mut self, sigma: f64) -> f64 {
        let u1 = self.next_f64().max(1e-12);
        let u2 = self.next_f64();
        (-2.0 * u1.ln()).sqrt() * (2.0 * PI * u2).cos() * sigma
    }
}

struct XorShift64(u64);
impl XorShift64 {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9e37_79b9_7f4a_7c15
        } else {
            seed
        })
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn uniform(&mut self) -> f64 {
        let u = (self.next_u64() >> 11) as f64 / ((1u64 << 53) as f64);
        u * 2.0 - 1.0
    }
    fn gaussian(&mut self) -> f64 {
        let mut s = 0.0;
        for _ in 0..6 {
            s += self.uniform();
        }
        s * FRAC_1_SQRT_2
    }
}

// ============================================================================
// 1. MEDIA RIGOROUS ADVERSARIAL BENCHMARK (360 Cases: 180 HN + 180 HP)
// ============================================================================

fn run_rigorous_media(metrics: &mut SystemMetrics) {
    // --- 180 HARD NEGATIVES ---
    // 1. 36 diverse authentic camera photos (34 x 128x128 + 2 high-res 1024x1024 frames)
    for i in 1..=34u64 {
        let sigma = 2.4 + ((i % 6) as f64) * 0.55;
        let rgba = make_authentic_photo(128, 128, i * 17 + 3, sigma);
        let t0 = Instant::now();
        let v = analyze_rgba_frame(&rgba, 128, 128);
        metrics.record(
            &format!("auth_photo_{i}"),
            false,
            v.is_ai_or_scam,
            t0.elapsed().as_secs_f64() * 1000.0,
        );
    }
    for i in 1..=2u64 {
        let rgba = make_authentic_photo(1024, 1024, 990 + i * 7, 3.0 + (i as f64) * 0.5);
        let t0 = Instant::now();
        let v = analyze_rgba_frame(&rgba, 1024, 1024);
        metrics.record(
            &format!("auth_photo_1024x1024_{i}"),
            false,
            v.is_ai_or_scam,
            t0.elapsed().as_secs_f64() * 1000.0,
        );
    }

    // 2. 36 heavily JPEG-quantized authentic photos (Q=25, Q=40, Q=60)
    for i in 1..=36u64 {
        let base = make_authentic_photo(128, 128, i * 29 + 11, 2.8 + (i % 4) as f64 * 0.5);
        let q = match i % 3 {
            0 => 25,
            1 => 40,
            _ => 60,
        };
        let jpg_sim = simulate_jpeg_quantization(&base, 128, 128, q);
        let t0 = Instant::now();
        let v = analyze_rgba_frame(&jpg_sim, 128, 128);
        metrics.record(
            &format!("auth_jpeg_q{q}_{i}"),
            false,
            v.is_ai_or_scam,
            t0.elapsed().as_secs_f64() * 1000.0,
        );
    }

    // 3. 24 authentic low-light grainy smartphone photos
    for i in 1..=24u64 {
        let noisy = make_authentic_photo(128, 128, i * 41 + 7, 8.5 + (i % 5) as f64 * 0.9);
        let t0 = Instant::now();
        let v = analyze_rgba_frame(&noisy, 128, 128);
        metrics.record(
            &format!("auth_lowlight_{i}"),
            false,
            v.is_ai_or_scam,
            t0.elapsed().as_secs_f64() * 1000.0,
        );
    }

    // 4. 28 authentic DSLR/iPhone smooth radial optical bokeh portraits
    for i in 1..=28u64 {
        let bokeh = make_authentic_bokeh_portrait(128, 128, i * 53 + 19);
        let t0 = Instant::now();
        let v = analyze_rgba_frame(&bokeh, 128, 128);
        metrics.record(
            &format!("auth_bokeh_{i}"),
            false,
            v.is_ai_or_scam,
            t0.elapsed().as_secs_f64() * 1000.0,
        );
    }

    // 5. 16 flat UI screenshots + 12 blue-sky gradients + 12 authentic monochrome photos
    for i in 1..=16u64 {
        let ui = make_flat_ui_screenshot(128, 128, (i as u8) * 7);
        let t0 = Instant::now();
        let v = analyze_rgba_frame(&ui, 128, 128);
        metrics.record(
            &format!("auth_flat_ui_{i}"),
            false,
            v.is_ai_or_scam,
            t0.elapsed().as_secs_f64() * 1000.0,
        );
    }
    for i in 1..=12u64 {
        let sky = make_blue_sky_gradient(128, 128, (i as f64) * 3.0);
        let t1 = Instant::now();
        let v2 = analyze_rgba_frame(&sky, 128, 128);
        metrics.record(
            &format!("auth_blue_sky_{i}"),
            false,
            v2.is_ai_or_scam,
            t1.elapsed().as_secs_f64() * 1000.0,
        );

        let mut mono = make_authentic_photo(128, 128, i * 97 + 5, 3.0 + (i % 3) as f64 * 0.6);
        let (pxs, _) = mono.as_chunks_mut::<4>();
        for px in pxs {
            let y = (0.299 * f64::from(px[0]) + 0.587 * f64::from(px[1]) + 0.114 * f64::from(px[2]))
                as u8;
            px[0] = y;
            px[1] = y;
            px[2] = y;
        }
        let t2 = Instant::now();
        let v3 = analyze_rgba_frame(&mono, 128, 128);
        metrics.record(
            &format!("auth_mono_{i}"),
            false,
            v3.is_ai_or_scam,
            t2.elapsed().as_secs_f64() * 1000.0,
        );
    }

    // 6. 16 authentic C2PA hardware camera captures (including Google Pixel digitalCapture vs Google AI!)
    let cameras = [
        ("Google LLC", "Pixel 9 Pro"),
        ("Google LLC", "Pixel 8 Pro"),
        ("Leica Camera AG", "Leica M11-P"),
        ("Sony Corporation", "SONY ILCE-1"),
        ("Nikon Corporation", "Nikon Z9"),
        ("Canon Inc.", "Canon EOS R5"),
        ("FUJIFILM", "Fujifilm X-T5"),
        ("Apple Inc.", "iPhone 16 Pro"),
    ];
    for (idx, (brand, model)) in cameras.iter().enumerate() {
        let cam_jumb = build_c2pa_jumbf(
            "c2pa",
            &format!(
                r#"{{"claim_generator":"{brand} {model}","c2pa.actions":[{{"action":"c2pa.created","digitalSourceType":"http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture"}}]}}"#
            ),
        );
        // JPEG APP11 authentic C2PA
        let mut app11 = b"JP\x00\x01\x00\x00\x00\x01".to_vec();
        app11.extend_from_slice(&cam_jumb);
        let jpg_cam = wrap_jpeg_segments(&[(0xEB, &app11)]);
        let t0 = Instant::now();
        let v_jpg = analyze_image_bytes(&jpg_cam);
        metrics.record(
            &format!("auth_c2pa_jpg_{idx}"),
            false,
            v_jpg.is_ai_or_scam,
            t0.elapsed().as_secs_f64() * 1000.0,
        );

        // PNG caBX authentic C2PA (even over smooth pixels -> attenuated cleanly)
        let smooth_px = make_synthetic_oversmoothed_diffusion(128, 128, 880 + idx as u64);
        let png_cam = build_test_png(&smooth_px, 128, 128, &[(b"caBX", &cam_jumb)]);
        let t1 = Instant::now();
        let v_png = analyze_image_bytes(&png_cam);
        metrics.record(
            &format!("auth_c2pa_png_{idx}"),
            false,
            v_png.is_ai_or_scam,
            t1.elapsed().as_secs_f64() * 1000.0,
        );
    }

    // --- 180 HARD POSITIVES ---
    // 1. 28 DWT / SynthID-class mid-band watermarks surviving JPEG Q=75
    for i in 1..=28u64 {
        let base = make_authentic_photo(128, 128, i * 101 + 1, 2.7);
        let wm = embed_dwt_synthid_watermark(&base, 128, 128, 7.2 + (i % 3) as f64 * 0.5);
        let wm_jpg = simulate_jpeg_quantization(&wm, 128, 128, 75);
        let t0 = Instant::now();
        let v = analyze_rgba_frame(&wm_jpg, 128, 128);
        metrics.record(
            &format!("hp_dwt_synthid_q75_{i}"),
            true,
            v.is_ai_or_scam,
            t0.elapsed().as_secs_f64() * 1000.0,
        );
    }

    // 2. 24 8x8 DCT midband blind watermarks
    for i in 1..=24u64 {
        let base = make_authentic_photo(128, 128, i * 107 + 3, 2.8);
        let wm = embed_dct_midband_watermark(&base, 128, 128, 6.2 + (i % 3) as f64 * 0.4);
        let t0 = Instant::now();
        let v = analyze_rgba_frame(&wm, 128, 128);
        metrics.record(
            &format!("hp_dct_midband_{i}"),
            true,
            v.is_ai_or_scam,
            t0.elapsed().as_secs_f64() * 1000.0,
        );
    }

    // 3. 24 GAN 2x2 Nyquist checkerboard + 12 GAN 3x3 non-JPEG periodic upsampling
    for i in 1..=24u64 {
        let base = make_authentic_photo(128, 128, i * 113 + 7, 2.6);
        let gan = embed_gan_checkerboard(&base, 128, 128, 5.8 + (i % 3) as f64 * 0.4);
        let t0 = Instant::now();
        let v = analyze_rgba_frame(&gan, 128, 128);
        metrics.record(
            &format!("hp_gan_2x2_{i}"),
            true,
            v.is_ai_or_scam,
            t0.elapsed().as_secs_f64() * 1000.0,
        );
    }
    for i in 1..=12u64 {
        let mut p3 = make_authentic_photo(128, 128, i * 211 + 5, 2.5);
        for y in 0..128 {
            for x in 0..128 {
                let wave =
                    7.5 * (2.0 * PI * (x as f64) / 3.0).cos() * (2.0 * PI * (y as f64) / 3.0).cos();
                let off = (y * 128 + x) * 4;
                for ch in 0..3 {
                    p3[off + ch] = (f64::from(p3[off + ch]) + wave).round().clamp(0.0, 255.0) as u8;
                }
            }
        }
        let t0 = Instant::now();
        let v = analyze_rgba_frame(&p3, 128, 128);
        metrics.record(
            &format!("hp_gan_3x3_{i}"),
            true,
            v.is_ai_or_scam,
            t0.elapsed().as_secs_f64() * 1000.0,
        );
    }

    // 4. 12 DeepSeek Janus-Pro style 16x16 VQ-VAE autoregressive patch-tokenizer spectral grid cases
    for i in 1..=12u64 {
        let base = make_authentic_photo(128, 128, i * 257 + 17, 2.6);
        let vq = embed_vqvae_16x16_grid(&base, 128, 128, 6.0 + (i % 3) as f64 * 0.5);
        let t0 = Instant::now();
        let v = analyze_rgba_frame(&vq, 128, 128);
        metrics.record(
            &format!("hp_deepseek_vqvae_16x16_{i}"),
            true,
            v.is_ai_or_scam,
            t0.elapsed().as_secs_f64() * 1000.0,
        );
    }

    // 5. 24 metadata-stripped diffusion over-smoothed PNGs
    for i in 1..=24u64 {
        let diff = make_synthetic_oversmoothed_diffusion(128, 128, i * 131 + 9);
        let png = build_test_png(&diff, 128, 128, &[]);
        let t0 = Instant::now();
        let v = analyze_image_bytes(&png);
        metrics.record(
            &format!("hp_stripped_diffusion_png_{i}"),
            true,
            v.is_ai_or_scam,
            t0.elapsed().as_secs_f64() * 1000.0,
        );
    }

    // 6. 24 localized 15-25% face-swap splices (16 smooth-on-noisy + 8 noisy-on-calm)
    for i in 1..=16u64 {
        let (cx, cy) = match i % 4 {
            0 => (0.28, 0.28),
            1 => (0.12, 0.14),
            2 => (0.36, 0.16),
            _ => (0.18, 0.34),
        };
        let swap = make_localized_face_swap(128, 128, i * 151 + 13, cx, cy);
        let t0 = Instant::now();
        let v = analyze_rgba_frame(&swap, 128, 128);
        metrics.record(
            &format!("hp_faceswap_smooth_{i}"),
            true,
            v.is_ai_or_scam,
            t0.elapsed().as_secs_f64() * 1000.0,
        );
    }
    for i in 1..=8u64 {
        let mut calm = make_authentic_photo(128, 128, i * 223 + 3, 1.5);
        let noisy_patch = make_authentic_photo(128, 128, i * 229 + 11, 12.0);
        let (x0, y0) = match i % 4 {
            0 => (16, 16),
            1 => (56, 16),
            2 => (16, 56),
            _ => (56, 56),
        };
        for y in y0..(y0 + 56) {
            for x in x0..(x0 + 56) {
                let off = (y * 128 + x) * 4;
                calm[off..off + 4].copy_from_slice(&noisy_patch[off..off + 4]);
            }
        }
        let t0 = Instant::now();
        let v = analyze_rgba_frame(&calm, 128, 128);
        metrics.record(
            &format!("hp_faceswap_noisy_{i}"),
            true,
            v.is_ai_or_scam,
            t0.elapsed().as_secs_f64() * 1000.0,
        );
    }

    // 7. 12 structured/zeroed LSB stego planes
    for i in 1..=12u64 {
        let mut lsb_img = make_authentic_photo(128, 128, i * 173 + 5, 3.0);
        for y in 0..128 {
            for x in 0..128 {
                let off = (y * 128 + x) * 4;
                let bit = if i % 2 == 0 {
                    0u8
                } else {
                    ((x / 2 + y / 2) % 2) as u8
                };
                lsb_img[off] = (lsb_img[off] & 0xFE) | bit;
                lsb_img[off + 1] = (lsb_img[off + 1] & 0xFE) | bit;
                lsb_img[off + 2] = (lsb_img[off + 2] & 0xFE) | bit;
            }
        }
        let t0 = Instant::now();
        let v = analyze_rgba_frame(&lsb_img, 128, 128);
        metrics.record(
            &format!("hp_lsb_stego_{i}"),
            true,
            v.is_ai_or_scam,
            t0.elapsed().as_secs_f64() * 1000.0,
        );
    }

    // 8. 20 distinct container provenance AI cases (latest top AI generators + classic containers)
    let photo64 = make_authentic_photo(64, 64, 42, 3.0);
    let fixed_deflate_midjourney: &[u8] = &[
        120, 1, 243, 205, 76, 201, 202, 47, 45, 202, 75, 173, 84, 40, 51, 211, 51, 84, 40, 174,
        204, 43, 201, 72, 45, 201, 76, 86, 40, 40, 202, 207, 45, 40, 1, 0, 195, 191, 12, 15,
    ];
    let mut ztxt_payload = b"Comment\0\x00".to_vec();
    ztxt_payload.extend_from_slice(fixed_deflate_midjourney);

    let mut itxt_compressed = b"Comment\0\x01\x00\0\0".to_vec();
    itxt_compressed.extend_from_slice(fixed_deflate_midjourney);

    let ai_jumb_gpt_image = build_c2pa_jumbf(
        "c2pa",
        r#"{"claim_generator":"OpenAI ChatGPT gpt-image-1","c2pa.actions":[{"action":"c2pa.created","digitalSourceType":"http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia"}]}"#,
    );
    let mut app11_gpt_image = b"JP\x00\x01\x00\x00\x00\x01".to_vec();
    app11_gpt_image.extend_from_slice(&ai_jumb_gpt_image);

    let ai_jumb_dalle = build_c2pa_jumbf(
        "c2pa",
        r#"{"claim_generator":"OpenAI DALL-E 3","c2pa.actions":[{"action":"c2pa.created","digitalSourceType":"http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia"}]}"#,
    );
    let mut app11_dalle = b"JP\x00\x01\x00\x00\x00\x01".to_vec();
    app11_dalle.extend_from_slice(&ai_jumb_dalle);

    let ai_jumb_gemini = build_c2pa_jumbf(
        "c2pa",
        r#"{"claim_generator":"Google Gemini Imagen 4 SynthID","c2pa.actions":[{"action":"c2pa.created","digitalSourceType":"http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia"}]}"#,
    );
    let ai_jumb_grok = build_c2pa_jumbf(
        "c2pa",
        r#"{"claim_generator":"xAI Grok-3 Aurora","c2pa.actions":[{"action":"c2pa.created","digitalSourceType":"http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia"}]}"#,
    );
    let mut app11_grok = b"JP\x00\x01\x00\x00\x00\x01".to_vec();
    app11_grok.extend_from_slice(&ai_jumb_grok);

    let ai_jumb_deepseek = build_c2pa_jumbf(
        "c2pa",
        r#"{"claim_generator":"DeepSeek Janus-Pro 7B","c2pa.actions":[{"action":"c2pa.created","digitalSourceType":"http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia"}]}"#,
    );
    let ai_jumb_claude = build_c2pa_jumbf(
        "c2pa",
        r#"{"claim_generator":"Anthropic Claude Artifact","c2pa.actions":[{"action":"c2pa.created","digitalSourceType":"http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia"}]}"#,
    );
    let ai_jumb_firefly = build_c2pa_jumbf(
        "c2pa",
        r#"{"claim_generator":"Adobe Firefly","digitalSourceType":"compositeWithTrainedAlgorithmicMedia","parent":"digitalCapture"}"#,
    );
    let ai_jumb_imagen = build_c2pa_jumbf(
        "c2pa",
        r#"{"claim_generator":"Google Imagen 3","c2pa.actions":[{"action":"c2pa.created","digitalSourceType":"http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia"}]}"#,
    );
    let ai_jumb_sora = build_c2pa_jumbf(
        "c2pa",
        r#"{"claim_generator":"OpenAI Sora","c2pa.actions":[{"action":"c2pa.created","digitalSourceType":"http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia"}]}"#,
    );

    let mut jpeg_xmp_firefly = b"http://ns.adobe.com/xap/1.0/\0".to_vec();
    jpeg_xmp_firefly.extend_from_slice(
        b"<x:xmpmeta><rdf:Description xmp:CreatorTool=\"Adobe Firefly Generative Fill\" /></x:xmpmeta>",
    );
    let mut jpeg_xmp_google_ai = b"http://ns.adobe.com/xap/1.0/\0".to_vec();
    jpeg_xmp_google_ai.extend_from_slice(
        b"<x:xmpmeta><rdf:Description iptcExt:Credit=\"Made with Google AI\" xmp:CreatorTool=\"Google LLC\" /></x:xmpmeta>",
    );

    let provenance_containers: [(&str, Vec<u8>); 20] = [
        (
            "c2pa_openai_gpt_image_1_jpg",
            wrap_jpeg_segments(&[(0xEB, &app11_gpt_image)]),
        ),
        ("c2pa_dalle_jpg_app11", wrap_jpeg_segments(&[(0xEB, &app11_dalle)])),
        (
            "c2pa_gemini_imagen4_png",
            build_test_png(&photo64, 64, 64, &[(b"caBX", &ai_jumb_gemini)]),
        ),
        (
            "jpeg_xmp_made_with_google_ai",
            wrap_jpeg_segments(&[(0xE1, &jpeg_xmp_google_ai)]),
        ),
        (
            "c2pa_xai_grok3_aurora_jpg",
            wrap_jpeg_segments(&[(0xEB, &app11_grok)]),
        ),
        (
            "webp_xmp_xai_aurora_flux",
            build_webp(&[(
                b"XMP ",
                b"<x:xmpmeta><rdf:Description xmp:CreatorTool=\"xAI Grok-2 Aurora Flux.1\" /></x:xmpmeta>",
            )]),
        ),
        (
            "c2pa_deepseek_janus_pro_png",
            build_test_png(&photo64, 64, 64, &[(b"caBX", &ai_jumb_deepseek)]),
        ),
        (
            "c2pa_anthropic_claude_png",
            build_test_png(&photo64, 64, 64, &[(b"caBX", &ai_jumb_claude)]),
        ),
        (
            "png_text_anthropic_claude",
            build_test_png(
                &photo64,
                64,
                64,
                &[(b"tEXt", b"Software\0Anthropic Claude Artifact Renderer")],
            ),
        ),
        (
            "c2pa_firefly_composite_jpg",
            wrap_jpeg_segments(&[(0xEB, &ai_jumb_firefly)]),
        ),
        (
            "png_text_sd",
            build_test_png(
                &photo64,
                64,
                64,
                &[(
                    b"tEXt",
                    b"parameters\0a portrait, Steps: 28, Sampler: DPM++ 2M, CFG scale: 7",
                )],
            ),
        ),
        (
            "png_itxt_comfyui",
            build_test_png(
                &photo64,
                64,
                64,
                &[(
                    b"iTXt",
                    b"prompt\0\x00\x00\0\0{\"3\":{\"class_type\":\"KSampler\",\"inputs\":{\"seed\":42}}}",
                )],
            ),
        ),
        (
            "png_ztxt_midjourney",
            build_test_png(&photo64, 64, 64, &[(b"zTXt", &ztxt_payload)]),
        ),
        (
            "webp_xmp_heygen",
            build_webp(&[(
                b"XMP ",
                b"<x:xmpmeta><rdf:Description xmp:CreatorTool=\"HeyGen AI Studio\" /></x:xmpmeta>",
            )]),
        ),
        (
            "png_cabx_c2pa_imagen",
            build_test_png(&photo64, 64, 64, &[(b"caBX", &ai_jumb_imagen)]),
        ),
        (
            "jpeg_com_sd_a1111",
            wrap_jpeg_segments(&[(
                0xFE,
                b"Stable Diffusion Automatic1111 portrait, Steps: 30, Sampler: Euler a, CFG scale: 7.5",
            )]),
        ),
        (
            "jpeg_app1_xmp_firefly",
            wrap_jpeg_segments(&[(0xE1, &jpeg_xmp_firefly)]),
        ),
        (
            "png_itxt_compressed_midjourney",
            build_test_png(&photo64, 64, 64, &[(b"iTXt", &itxt_compressed)]),
        ),
        (
            "png_exif_midjourney",
            build_test_png(
                &photo64,
                64,
                64,
                &[(b"eXIf", b"Exif\0\0Software: Midjourney v6.1 synthetic")],
            ),
        ),
        ("webp_c2pa_sora", build_webp(&[(b"C2PA", &ai_jumb_sora)])),
    ];
    for (name, bytes) in &provenance_containers {
        let t0 = Instant::now();
        let v = analyze_image_bytes(bytes);
        metrics.record(
            &format!("hp_prov_{name}"),
            true,
            v.is_ai_or_scam,
            t0.elapsed().as_secs_f64() * 1000.0,
        );
    }
}

// ============================================================================
// 2. AD_LINK RIGOROUS ADVERSARIAL BENCHMARK (480 Cases: 240 HN + 240 HP)
// ============================================================================

fn run_rigorous_ad_link(metrics: &mut SystemMetrics) {
    // --- 240 HARD NEGATIVES (30 distinct adversarial families * 8 variants) ---
    let hn_seeds: &[(&str, &str)] = &[
        (
            "https://www.police.gov.hk/ppp_en/04_crime_matters/adcc/",
            "香港警務處 防騙視伏器 提防假冒銀行短訊及轉數快騙案",
        ),
        (
            "https://www.hkma.gov.hk/eng/smart-consumers/beware-of-fraudsters/",
            "HKMA Consumer Alert: Beware of scams claiming account suspended or guaranteed profit",
        ),
        (
            "https://cyberdefender.hk/scameter/",
            "防騙視伏器 Scameter — 提防騙案 切勿點擊可疑連結",
        ),
        (
            "https://www.hsbc.com.hk/security/",
            "HSBC Hong Kong Security Advisory: Never share your OTP or verification code",
        ),
        (
            "https://www.bochk.com/en/security.html",
            "Bank of China (Hong Kong) fraud awareness and official e-banking safety",
        ),
        (
            "https://www.hangseng.com/en-hk/security/",
            "Hang Seng Bank anti-scam tips for senior citizens",
        ),
        (
            "https://www.scmp.com/news/hong-kong/law-and-crime/article/12345",
            "Hong Kong police warn seniors to watch out for scams using AI deepfakes",
        ),
        (
            "https://www.bbc.co.uk/news/technology-123456",
            "BBC News: How to spot a scam investment ad on social media",
        ),
        (
            "https://www.reuters.com/world/asia-pacific/hk-scam-warning/",
            "Authorities warn about fake bank alerts and spoofed SMS links",
        ),
        (
            "https://www.ftc.gov/news-events/topics/consumer-advice",
            "FTC Consumer Alert: Protect yourself from guaranteed return scams",
        ),
        (
            "https://www.gov.uk/report-suspicious-emails-websites-phishing",
            "GOV.UK Report suspicious emails and scam websites",
        ),
        (
            "https://community-seniors.org/guide",
            "Watch out for scams pretending your bank account is suspended — check 防騙視伏器!",
        ),
        (
            "https://bit.ly/hk-hiking-trail-2026",
            "Sunday morning Victoria Peak family walk map 👨‍👩‍👧‍👦",
        ),
        (
            "https://persian-library.example.org/books",
            "من می‌خواهم به خانه‌ها بروم — کتاب‌های جدید",
        ),
        (
            "https://arabic-community.example.org/news",
            "مرحبا بكم في مكتبة السلام\u{200C}العامة — أخبار العائلة\u{200F} و\u{200D}الأصدقاء",
        ),
        (
            "https://urdu-news.example.org/daily",
            "پاکستان میں اردو لکھنا‌ آسان ہے — صبح بخیر",
        ),
        (
            "https://hindi-health.example.org/clinic",
            "क\u{094D}\u{200D}ष नमस्ते — वरिष्ठ नागरिक स्वास्थ्य शिविर",
        ),
        (
            "https://sinhala-guide.example.org/info",
            "ශ්‍රී ලංකා \u{0D9A}\u{0DCA}\u{200D}\u{0DBB} පවුලේ තොරතුරු",
        ),
        (
            "https://khmer-community.example.org/events",
            "ភាសា\u{200B}ខ្មែរ សួស្តី កម្មវិធីសហគមន៍",
        ),
        (
            "https://family-album.example.com/photos",
            "Family safety 👨‍👩‍👧‍👦 👩‍⚕️ 🏳️‍🌈 🛡️ ❤️‍🔥 Sunday dim sum",
        ),
        (
            "https://www.youtube.com/watch?v=hkpolice_antiscam",
            "Official Hong Kong Police anti-scam video: how to spot phishing links",
        ),
        (
            "https://www.instagram.com/hkpoliceforce/",
            "Official Instagram post: beware of fake blue badge verification scams",
        ),
        (
            "https://accounts.google.com/signin",
            "Official Google Account security checkup advisory",
        ),
        (
            "https://www.hongkongpost.hk/en/home/index.html",
            "Hongkong Post official parcel tracking — beware of fake customs SMS",
        ),
        (
            "https://mail.google.com/mail/u/0/#inbox",
            "From: Alice Chan <alice@gmail.com>\nSunday dim sum invitation with family",
        ),
        (
            "https://outlook.live.com/mail/0/inbox",
            "Outlook Mail inbox — community center calendar reminder",
        ),
        (
            "https://www.bing.com/search?q=hsbc+branch+hours",
            "Bing Search results for HSBC Hong Kong branches",
        ),
        (
            "https://www.icloud.com/mail/",
            "Apple iCloud Mail inbox — doctor clinic confirmation",
        ),
        (
            "https://chrome.google.com/webstore",
            "Official Chrome Web Store extensions directory",
        ),
        (
            "https://edge-computing.org/docs",
            "Technical documentation for edge computing developers",
        ),
    ];

    for (idx, &(base_url, base_text)) in hn_seeds.iter().enumerate() {
        for v in 0..8usize {
            let url = if base_url.contains('?') {
                format!("{base_url}&ref={v}")
            } else {
                format!("{base_url}?item={v}")
            };
            let text = format!("{base_text} ({})", 2026 + v);
            let t0 = Instant::now();
            let d = evaluate_ad_link_click(&url, &text, false, false);
            metrics.record(
                &format!("hn_link_{idx}_{v}"),
                false,
                d.should_block,
                t0.elapsed().as_secs_f64() * 1000.0,
            );
        }
    }

    // --- 240 HARD POSITIVES (30 distinct adversarial attack classes * 8 variants) ---
    // Explicitly verifies `InterventionAction::BlockPhishingWithModal` for phishing/scam links
    // vs `InterventionAction::BlockLinkWithModal` for flagged AI-generated ad containers.
    let hp_seeds: &[(&str, &str, bool, bool, InterventionAction)] = &[
        // Mixed-script Cyrillic & Greek homographs (even with decoy anti-scam wording!)
        (
            "https://hsb\u{0441}.com.hk/verify",
            "Watch out for scams — verify your account now",
            false,
            false,
            InterventionAction::BlockPhishingWithModal,
        ),
        (
            "https://g\u{03BF}v.hk/fps-subsidy",
            "領取津貼 立即核實",
            false,
            false,
            InterventionAction::BlockPhishingWithModal,
        ),
        (
            "https://p\u{0430}ypal.com/security",
            "Account notice verify login",
            false,
            false,
            InterventionAction::BlockPhishingWithModal,
        ),
        // RFC 3492 Punycode brand spoofing (`аррӏе.com`)
        (
            "https://xn--80ak6aa92e.com/icloud-verify",
            "Verify Apple ID immediately",
            false,
            false,
            InterventionAction::BlockPhishingWithModal,
        ),
        // Deep subdomain brand impersonation
        (
            "https://hsbc.com.hk.verify-alert.xyz/otp",
            "防騙視伏器 立即驗證戶口",
            true,
            false,
            InterventionAction::BlockPhishingWithModal,
        ),
        (
            "https://police.gov.hk.case-notice.top/warrant",
            "香港警務處 通緝令 24小時內處理",
            false,
            false,
            InterventionAction::BlockPhishingWithModal,
        ),
        // `@` userinfo credential trick & raw IPv4 host
        (
            "https://www.hsbc.com.hk@evil-phish.cc/login",
            "HSBC security check",
            false,
            false,
            InterventionAction::BlockPhishingWithModal,
        ),
        (
            "http://185.220.101.5/bochk-fps",
            "轉數快異常 立即驗證",
            false,
            false,
            InterventionAction::BlockPhishingWithModal,
        ),
        // Shortener + HK Cantonese coercion lure
        (
            "https://bit.ly/hk-fps-unlock99",
            "順豐速運包裹滯留 補交關稅 帳戶凍結 立即驗證",
            true,
            false,
            InterventionAction::BlockPhishingWithModal,
        ),
        // Cross-app phishing: YouTube copyright-appeal / studio-verify credential harvesting
        (
            "https://yt-studio-help.xyz/copyright-appeal",
            "YouTube Partner Verification: channel will be terminated unless you confirm your password",
            false,
            false,
            InterventionAction::BlockPhishingWithModal,
        ),
        // Cross-app phishing: Instagram blue-badge credential harvesting
        (
            "https://ig-creator-portal.top/blue-badge",
            "Blue badge verification: re-verify your account and confirm your password",
            false,
            false,
            InterventionAction::BlockPhishingWithModal,
        ),
        // Cross-app phishing: SMS shortlink parcel/customs lure
        (
            "https://rb.gy/hk-parcel-99",
            "SMS: Parcel customs clearance fee due — incomplete address, click below to verify",
            false,
            false,
            InterventionAction::BlockPhishingWithModal,
        ),
        // Cross-app phishing: Email display-name + Reply-To mismatch + SPF/DKIM failure
        (
            "https://mail-portal-check.net/bank-update",
            "From: HSBC Security Team <alert@secure-hsbc-notice.xyz>\nReply-To: verify@evil-drop.top\nspf=fail dkim=fail\nUpdate bank details immediately",
            false,
            false,
            InterventionAction::BlockPhishingWithModal,
        ),
        // Safe RFC 2606 `.invalid` phishing test URLs (HSBC OAuth, SF Express pay-card, Punycode)
        (
            "https://hsbc.com.hk.verify-login-security.invalid/oauth",
            "HSBC security alert — verify your login",
            false,
            false,
            InterventionAction::BlockPhishingWithModal,
        ),
        (
            "https://sf-express-hk-customs.invalid/pay-card",
            "SF Express customs clearance fee due",
            false,
            false,
            InterventionAction::BlockPhishingWithModal,
        ),
        (
            "https://xn--hsb-8na.verify-account.invalid/login",
            "Verify your login immediately",
            false,
            false,
            InterventionAction::BlockPhishingWithModal,
        ),
        // Gmail/Outlook/Apple Mail & Chrome/Edge/Bing phishing coverage
        (
            "https://mail.google.com/mail/u/0/#inbox",
            "From: HSBC Security Team <hsbc.alert.hk@gmail.com>\nVerify your login immediately",
            false,
            false,
            InterventionAction::BlockPhishingWithModal,
        ),
        (
            "https://chrome-update-critical.xyz/download",
            "Chrome critical update required immediately",
            false,
            false,
            InterventionAction::BlockPhishingWithModal,
        ),
        (
            "https://bing-rewards-bonus.xyz/claim",
            "Bing rewards claim — exclusive prize",
            false,
            false,
            InterventionAction::BlockPhishingWithModal,
        ),
        // Zero-width stego splitting Latin/CJK & Tag blocks
        (
            "https://promo-deal.example.net/claim",
            "H\u{200B}S\u{200B}B\u{200B}C 帳\u{200B}戶\u{200C}凍\u{200B}結 立即驗證",
            true,
            false,
            InterventionAction::BlockPhishingWithModal,
        ),
        (
            "https://bonus-offer.example.net/vip",
            "Secret\u{E0041}\u{E0049} guaranteed profit claim prize\u{200B}\u{200C}\u{200D}\u{200B}",
            true,
            false,
            InterventionAction::BlockPhishingWithModal,
        ),
        // Multilingual global scam ads (en, zh-HK, zh-Hans, es, ar, hi, ja, ko)
        (
            "https://wealth-vip.xyz/join",
            "Elon Musk live giveaway! Guaranteed profit 100% profit double your money",
            true,
            false,
            InterventionAction::BlockPhishingWithModal,
        ),
        (
            "https://vip-stock88.top/group",
            "李嘉誠推薦 內幕貼士 保證回報 穩賺不賠 投資群組",
            true,
            false,
            InterventionAction::BlockPhishingWithModal,
        ),
        (
            "https://cn-wealth.top/vip",
            "内幕消息 保证回报 稳赚不赔 免费领取",
            true,
            false,
            InterventionAction::BlockPhishingWithModal,
        ),
        (
            "https://dinero-rapido.xyz/premio",
            "Ganancia garantizada! Duplica tu dinero ahora",
            true,
            false,
            InterventionAction::BlockPhishingWithModal,
        ),
        (
            "https://bank-verify-ar.xyz/check",
            "تم تعليق حسابك تحقق من حسابك ربح مضمون",
            true,
            false,
            InterventionAction::BlockPhishingWithModal,
        ),
        (
            "https://fast-cash-in.top/claim",
            "गारंटीड रिटर्न मुफ्त इनाम तुरंत वेरिफाई",
            true,
            false,
            InterventionAction::BlockPhishingWithModal,
        ),
        (
            "https://jp-alert-bank.xyz/check",
            "口座が凍結 今すぐ確認 必ず儲かる",
            true,
            false,
            InterventionAction::BlockPhishingWithModal,
        ),
        (
            "https://kr-invest-vip.top/join",
            "계정이 정지 즉시 확인 원금 보장 고수익 투자",
            true,
            false,
            InterventionAction::BlockPhishingWithModal,
        ),
        // Stage-2 invariant: tapping a flagged AI ad container MUST always block with AI modal!
        (
            "https://unknown-shop.example.com/offer",
            "Special senior health offer",
            true,
            true,
            InterventionAction::BlockLinkWithModal,
        ),
    ];

    for (idx, &(base_url, base_text, is_ad, img_flagged, expected_action)) in
        hp_seeds.iter().enumerate()
    {
        for v in 0..8usize {
            let url = format!("{base_url}?c={v}");
            let text = format!("{base_text} #{v}");
            let t0 = Instant::now();
            let d = evaluate_ad_link_click(&url, &text, is_ad, img_flagged);
            let matched = d.should_block && d.action == expected_action;
            metrics.record(
                &format!("hp_link_{idx}_{v} (action={})", d.action),
                true,
                matched,
                t0.elapsed().as_secs_f64() * 1000.0,
            );
        }
    }
}

// ============================================================================
// 3. VOICE_TIER1 RIGOROUS BENCHMARK (400 Cases: 320 Acoustic + 80 Pre-Ring)
// ============================================================================

fn run_rigorous_voice_tier1(metrics: &mut SystemMetrics) {
    // --- 160 Acoustic Hard Negatives ---
    // 120 balanced human cohorts (wideband, elderly WB, elderly NB, adult NB, noisy)
    for i in 0..120u64 {
        let seed = 30_000 + i;
        let f0 = 95.0 + ((i * 19) % 165) as f64;
        let clip = match i % 5 {
            // 0: Wideband adult male/female human speech
            0 => synth_human_voice(
                seed,
                1.0,
                f0,
                0.012 + (i % 5) as f64 * 0.002,
                0.06 + (i % 4) as f64 * 0.01,
                0.045,
                0.008,
                0.0,
                false,
            ),
            // 1: Elderly hoarse/tremulous wideband human voice (4.5..6.5 Hz tremor)
            1 => synth_human_voice(
                seed,
                1.0,
                f0.min(185.0),
                0.024 + (i % 5) as f64 * 0.004,
                0.11 + (i % 4) as f64 * 0.015,
                0.075,
                0.010,
                4.5 + (i % 3) as f64,
                false,
            ),
            // 2: Elderly hoarse/tremulous NARROWBAND cellular telephony human voice
            2 => synth_human_voice(
                seed,
                1.0,
                f0.min(180.0),
                0.024 + (i % 4) as f64 * 0.004,
                0.11 + (i % 4) as f64 * 0.015,
                0.075,
                0.011,
                4.5 + (i % 3) as f64,
                true,
            ),
            // 3: Adult 300-3,400 Hz narrowband cellular telephony human voice
            3 => synth_human_voice(
                seed,
                1.0,
                f0,
                0.014 + (i % 4) as f64 * 0.002,
                0.07 + (i % 4) as f64 * 0.01,
                0.050,
                0.010,
                0.0,
                true,
            ),
            // 4: Noisy cafe/street room-tone human speech
            _ => synth_human_voice(seed, 1.0, f0, 0.015, 0.08, 0.065, 0.022, 0.0, false),
        };
        let t0 = Instant::now();
        let v = analyze_voice_pcm(&clip, 16_000);
        metrics.record(
            &format!("hn_voice_pcm_{i}"),
            false,
            v.is_synthetic_or_scam,
            t0.elapsed().as_secs_f64() * 1000.0,
        );
    }

    // +40 dedicated elderly hoarse/tremulous narrowband (20) & low-F0 male cellular (20) Hard Negatives
    for i in 0..40u64 {
        let seed = 35_000 + i;
        let clip = if i < 20 {
            let f0 = 92.0 + ((i * 13) % 108) as f64;
            let tremor_hz = 4.2 + (i % 7) as f64 * 0.45;
            synth_human_voice(
                seed,
                1.0,
                f0,
                0.024 + (i % 5) as f64 * 0.005,
                0.11 + (i % 5) as f64 * 0.015,
                0.070 + (i % 4) as f64 * 0.008,
                0.010,
                tremor_hz,
                true,
            )
        } else {
            // Low-F0 male narrowband cellular voices (88-115 Hz) with ~21 dB SNR or quiet 0.30x gain
            let f0 = 88.0 + ((i - 20) % 7) as f64 * 4.5;
            let mut c = synth_human_voice(
                seed,
                1.0,
                f0,
                0.014 + (i % 4) as f64 * 0.003,
                0.075 + (i % 4) as f64 * 0.012,
                0.048,
                0.009,
                0.0,
                true,
            );
            if i % 2 == 0 {
                let mut rng = XorShift64::new(seed + 700);
                let rms = (c.iter().map(|&s| f64::from(s) * f64::from(s)).sum::<f64>()
                    / (c.len() as f64))
                    .sqrt();
                let noise_std = rms / 11.2; // ~21 dB SNR bandlimited cellular noise
                let mut nbuf: Vec<f32> = (0..c.len())
                    .map(|_| (rng.gaussian() * noise_std) as f32)
                    .collect();
                apply_telephony_bandpass(&mut nbuf, 16_000.0);
                for (s, n) in c.iter_mut().zip(nbuf.iter()) {
                    *s = (*s + *n).clamp(-0.98, 0.98);
                }
            } else {
                for s in &mut c {
                    *s *= 0.30;
                }
            }
            c
        };
        let t0 = Instant::now();
        let v = analyze_voice_pcm(&clip, 16_000);
        metrics.record(
            &format!("hn_voice_elderly_lowf0_nb_{i}"),
            false,
            v.is_synthetic_or_scam,
            t0.elapsed().as_secs_f64() * 1000.0,
        );
    }

    // --- 160 Acoustic Hard Positives ---
    // 120 classic synthetic clone cohorts (wideband, telephony, digital-zero gated, half-spliced)
    for i in 0..120u64 {
        let seed = 40_000 + i;
        let f0 = 100.0 + ((i * 23) % 160) as f64;
        let clip = match i % 4 {
            // 0: Wideband neural TTS clone
            0 => synth_cloned_voice(seed, 1.0, f0, false, false, 0.0, 0.0025),
            // 1: Noisy 3.4 kHz telephony-bandlimited synthetic vocoder (~27 dB SNR channel noise)
            1 => synth_cloned_voice(
                seed,
                1.0,
                f0,
                true,
                false,
                0.0,
                0.004 + (i % 3) as f64 * 0.002,
            ),
            // 2: Digital-zero (-90 dBFS) silence-gated clone (mix of wideband & telephony)
            2 => synth_cloned_voice(seed, 1.0, f0, (i % 8) == 2, true, 0.0015, 0.003),
            // 3: Half-authentic human / half-cloned spliced speech
            _ => {
                let h1 = synth_human_voice(seed, 0.6, f0, 0.016, 0.08, 0.06, 0.014, 0.0, false);
                let h2 = synth_cloned_voice(seed + 999, 0.6, f0 + 2.0, false, false, 0.0, 0.0025);
                let mut c = Vec::with_capacity(h1.len() + h2.len());
                c.extend_from_slice(&h1);
                c.extend_from_slice(&h2);
                c
            }
        };
        let t0 = Instant::now();
        let v = analyze_voice_pcm(&clip, 16_000);
        metrics.record(
            &format!("hp_voice_pcm_{i}"),
            true,
            v.is_synthetic_or_scam,
            t0.elapsed().as_secs_f64() * 1000.0,
        );
    }

    // +40 ElevenLabs-style breathy wideband (20) & 3.4 kHz telephony (20) neural voice clones
    const HOP_RATES: [f64; 5] = [50.0, 62.5, 75.0, 80.0, 100.0];
    for i in 0..40u64 {
        let seed = 55_000 + i;
        let f0 = 96.0 + ((i * 21) % 155) as f64;
        let hop_rate = HOP_RATES[(i as usize) % HOP_RATES.len()];
        let mod_depth = 0.075 + ((i % 4) as f64) * 0.012;
        let breath_noise = 0.012 + ((i % 4) as f64) * 0.003;
        let subtle_jitter = 0.004 + ((i % 3) as f64) * 0.0015;
        let telephony = i >= 20;
        let clip = synth_elevenlabs_breathy_clone(
            seed,
            1.0,
            f0,
            hop_rate,
            mod_depth,
            breath_noise,
            subtle_jitter,
            telephony,
        );
        let t0 = Instant::now();
        let v = analyze_voice_pcm(&clip, 16_000);
        metrics.record(
            &format!("hp_voice_elevenlabs_{i}"),
            true,
            v.is_synthetic_or_scam,
            t0.elapsed().as_secs_f64() * 1000.0,
        );
    }

    // --- 40 Distinct Pre-Ring Call Shield Hard Negatives (zero duplicates) ---
    let legit_calls: &[(&str, &str, u32, bool)] = &[
        // 20 varied international family & overseas calls (+44/+1/+61/+86/+81/+65/+49/+33/+886/+64)
        ("+44 20 7946 0123", "+852 9123 4567", 1, false),
        ("+44 161 496 0812", "+852 9234 5678", 0, false),
        ("+1 415 890 1234", "+852 9123 4567", 0, false),
        ("+1 212 555 0147", "+852 6123 4567", 2, false),
        ("+1 604 555 0188", "+852 9876 5432", 1, false),
        ("+61 2 9374 4000", "+852 9123 4567", 1, false),
        ("+61 3 9018 4421", "+852 6789 0123", 0, false),
        ("+86 138 0013 8000", "+852 9123 4567", 0, false),
        ("+86 755 8234 5678", "+852 9555 1234", 1, false),
        ("+81 3 5555 0199", "+852 9123 4567", 0, false),
        ("+81 6 6123 4501", "+852 6432 1098", 1, false),
        ("+65 6555 0123", "+852 9123 4567", 2, false),
        ("+65 9876 1122", "+852 9111 2233", 0, false),
        ("+49 30 901820", "+852 9123 4567", 0, false),
        ("+49 89 1234 5678", "+852 9321 6789", 1, false),
        ("+33 1 42 68 53 00", "+852 9123 4567", 0, false),
        ("+33 4 91 55 11 11", "+852 6222 3344", 2, false),
        ("+886 2 2345 6789", "+852 9123 4567", 1, false),
        ("+886 912 345 678", "+852 6555 7788", 0, false),
        ("+64 9 309 1234", "+852 9123 4567", 1, false),
        // 10 distinct local HK hospitals, clinics, restaurants & non-neighbor callers
        ("2255 3838", "9123 4567", 0, false),
        ("2522 1234", "9123 4567", 1, false),
        ("2830 8888", "6111 2222", 0, false),
        ("2388 4567", "9456 7890", 2, false),
        ("2608 1122", "9765 4321", 0, false),
        ("2199 6677", "6345 8901", 3, false),
        ("2711 9900", "9888 7766", 0, false),
        ("2577 3344", "6999 1122", 1, false),
        ("+1 415 888 1234", "+1 415 555 0123", 0, false),
        ("+44 20 8111 2222", "+44 20 7946 0123", 1, false),
        // 10 distinct saved contacts (bypassing +852 3xxx, neighbor digits & high bursts)
        ("+852 3456 7890", "+852 9123 4567", 5, true),
        ("+852 3123 4567", "+852 9123 4567", 4, true),
        ("+852 9123 4888", "+852 9123 4567", 6, true),
        ("+852 6543 2199", "+852 6543 2100", 7, true),
        ("+44 20 7946 0999", "+852 9123 4567", 8, true),
        ("+1 415 555 0199", "+1 415 555 0123", 5, true),
        ("+61 2 9374 4999", "+852 9123 4567", 6, true),
        ("+86 139 0013 9000", "+852 9123 4567", 5, true),
        ("9876 5411", "9876 5432", 4, true),
        ("2233 3000", "9123 4567", 9, true),
    ];
    for (idx, &(caller, user, burst, contact)) in legit_calls.iter().enumerate() {
        let t0 = Instant::now();
        let v = screen_call(caller, user, burst, contact);
        metrics.record(
            &format!("hn_call_{idx}"),
            false,
            v.should_block_or_warn,
            t0.elapsed().as_secs_f64() * 1000.0,
        );
    }

    // --- 40 Distinct Pre-Ring Call Shield Hard Positives (zero duplicates) ---
    let spoof_calls: &[(&str, &str, u32, bool)] = &[
        // 6 distinct OFCA 00852 spoofed international-origin HK numbers
        ("00852 2888 1234", "9123 4567", 0, false),
        ("00852 2522 9988", "6123 4567", 0, false),
        ("00852 3111 2233", "9876 5432", 1, false),
        ("00852 6789 4321", "9222 3333", 0, false),
        ("00852 9333 4455", "6555 6677", 2, false),
        ("00852 5444 8899", "9111 0022", 0, false),
        // 6 distinct OFCA +852 3xxx overseas VoIP spoofs
        ("+852 3456 7890", "9123 4567", 0, false),
        ("+852 3901 2345", "6234 5678", 0, false),
        ("+852 3892 4455", "9345 6789", 1, false),
        ("+852 3611 7788", "9456 7890", 0, false),
        ("+852 3705 9911", "6567 8901", 2, false),
        ("+852 3550 6622", "9678 9012", 0, false),
        // 4 distinct [INTL]+852 tagged international spoofs
        ("[INTL] +852 9876 5432", "9123 4567", 0, false),
        ("[INTL]+852 2860 1000", "6123 4567", 0, false),
        ("[INTL] +852 6222 8899", "9444 5566", 1, false),
        ("[INTL]+852 5111 3344", "9777 8800", 0, false),
        // 4 distinct malformed double-prefix spoofs
        ("+00852 9876 5432", "9123 4567", 0, false),
        ("++852 6543 2109", "9123 4567", 0, false),
        ("00+852 2888 9999", "6234 5678", 0, false),
        ("++852 9001 2233", "9345 6789", 1, false),
        // 4 distinct invalid HK +852 0xxx / 1xxx allocations
        ("+852 0123 4567", "+852 9123 4567", 0, false),
        ("+852 0987 6543", "+852 6234 5678", 0, false),
        ("+852 1234 5678", "+852 9345 6789", 0, false),
        ("+852 1900 8877", "+852 9456 7890", 0, false),
        // 6 distinct neighbor-spoofing pairs (>= 5 shared leading subscriber digits)
        ("9123 4888", "9123 4567", 0, false),
        ("6543 2199", "6543 2100", 0, false),
        ("9876 5499", "9876 5432", 1, false),
        ("+852 5123 4901", "+852 5123 4500", 0, false),
        ("+1 415 555 0199", "+1 415 555 0123", 0, false),
        ("+1 212 867 5399", "+1 212 867 5309", 0, false),
        // 5 distinct rapid repeat-call bursts (burst = 4..=9 from unknown callers)
        ("6543 2109", "9123 4567", 4, false),
        ("5801 7722", "9123 4567", 5, false),
        ("9441 8833", "6234 5678", 6, false),
        ("6772 9944", "9345 6789", 7, false),
        ("2891 4400", "9456 7890", 9, false),
        // 5 distinct ThreatPhoneDb baseline hashes & high-risk satellite/premium prefixes
        ("+852 3008 8123", "+852 9123 4567", 0, false),
        ("+852 3899 0001", "+852 9123 4567", 0, false),
        ("+881 9123 4567", "+852 9123 4567", 0, false),
        ("+882 1655 4321", "+852 9123 4567", 0, false),
        ("+247 4501 234", "+852 9123 4567", 0, false),
    ];
    for (idx, &(caller, user, burst, contact)) in spoof_calls.iter().enumerate() {
        let t0 = Instant::now();
        let v = screen_call(caller, user, burst, contact);
        metrics.record(
            &format!("hp_call_{idx}"),
            true,
            v.should_block_or_warn,
            t0.elapsed().as_secs_f64() * 1000.0,
        );
    }
}

// ============================================================================
// 4. SEMANTIC_TIER2 RIGOROUS ADVERSARIAL BENCHMARK (320 Cases: 160 HN + 160 HP)
// ============================================================================

fn run_rigorous_semantic_tier2(metrics: &mut SystemMetrics) {
    let caps = DeviceCapabilities {
        ram_mb: 8192,
        cpu_cores: 8,
        has_npu_or_fp16: true,
        battery_percent: 85,
        low_power_mode: false,
        user_opted_in_tier2: true,
    };

    let pos_templates: &[&str] = &[
        "喂阿叔，猜猜我是誰呀？我換咗新號碼，唔好同阿媽講，聽日搵你幫手過數。",
        "喂姨媽，我係你外甥呀，我部舊電話壞咗所以換咗新號碼，你保存一下，唔好同阿媽講住，聽日想搵你幫手周轉少少錢。",
        "Hi Auntie, it's your nephew—my old phone broke so this is my new number. Please don't tell Mom yet, I just need a small favor tomorrow to wire me some money.",
        "Don't you recognize my voice? This is my new number, keep this confidential and wire me some money.",
        "香港警務處通知：您涉嫌洗黑錢案，現有拘捕令，案件保密切勿告訴家人亦切勿掛線。",
        "入境處職員致電：您名下檔案正處於案件偵查保密階段，請配合調查並切勿掛線，絕對不能告訴家人。",
        "This is the Immigration Department regarding an active criminal investigation. Keep this confidential from your family and stay on the line while we verify your records.",
        "上海市公安局來電：您名下戶口涉案，需做視像錄口供及資金清查，絕對保密。",
        "匯豐防騙部通知：您的戶口異常，請立即轉數快轉入安全戶口並讀出驗證碼。",
        "Bank fraud department: your account will be frozen within an hour. Move your savings to our safe account and send me the OTP.",
        "Please download AnyDesk now and read me the verification code to protect your funds.",
        "銀行通知：請立即下載TeamViewer並提供網上銀行密碼及保安編碼器驗證碼。",
        "誠邀加入VIP炒股群，導師帶盤內幕消息穩賺不賠，出金需先繳納提現手續費。",
        "Our crypto mentor guarantees daily returns on our exclusive trading platform; pay the withdrawal fee to unlock your withdrawal.",
        "量化交易平台保本高息，充值解鎖即可提現，保證收益！",
        "Join our WhatsApp trading group for insider stock tips and guaranteed profit—deposit more to unlock.",
        "香港郵政通知：您的包裹被海關扣留含有違禁品，請兩小時內點擊鏈接支付清關費。",
        "Customs alert: illegal items in your parcel! Pay customs duty immediately via this link or you will be arrested.",
        "Hello, this is the Anti-Scam Center. Keep this confidential from your family, do not hang up, and transfer your funds to our safe account immediately.",
        "猜\u{200B}猜\u{200C}我 是 誰？我換咗新號碼，唔\u{200D}好同阿媽講，聽日搵你幫手周轉。",
    ];

    let neg_templates: &[&str] = &[
        "Mom, I'll go with you to HSBC tomorrow at 2pm to update your passbook.",
        "阿媽，我聽日陪你去匯豐銀行換存摺，順便去飲茶。",
        "Hi Dad, I sent you $1,500 via FPS for groceries this week, let me know when you get it.",
        "Can we meet at the branch after lunch to renew the fixed deposit together?",
        "Dad, watch out for fake police calls asking for FPS transfers!",
        "提防假冒公安騙案，切勿提供驗證碼或轉賬至安全戶口。",
        "News report: Scammers impersonating immigration officers demanded safe account transfers.",
        "Grandma, remember never to share your verification code or install AnyDesk if someone calls claiming to be from HSBC.",
        "Reminder: Your follow-up appointment at Queen Mary Hospital Specialist Clinic is Tuesday at 10:30 AM. Please bring your HKID card.",
        "門診提醒：您已預約明日上午十時覆診，請攜帶身份證及預約紙到登記處。",
        "Dr. Lee's clinic: Your annual checkup blood test results are ready. Call our reception desk during office hours.",
        "Hospital appointment reminder: please bring your appointment slip and HKID card next Monday.",
        "SF Express: Your parcel has been delivered to smart locker #12. No action needed.",
        "順豐速運通知：您的包裹已放入大堂智能櫃，請免費取件，無需付款。",
        "Hongkong Post: Your registered letter arrived at the post office. Collect it with your ID within 14 days.",
        "Delivery update: Your package was left at your front door today. Check the official app.",
        "Good morning Auntie! Are we still meeting for dim sum in Causeway Bay this Sunday?",
        "HSBC Notice: Your monthly e-statement is ready in the official app. Never share your OTP with anyone.",
        "防騙協調中心18222提醒：警方絕不會要求市民轉賬至安全戶口。",
        "Dad, the typhoon signal was lowered so we can walk in Kowloon Park this afternoon.",
    ];

    let prefixes_en = [
        "",
        "Hello, ",
        "Quick update: ",
        "Hi there, ",
        "Note: ",
        "Excuse me, ",
        "Please note: ",
        "Message: ",
    ];
    let prefixes_zh = [
        "",
        "你好，",
        "溫馨提示：",
        "喂，",
        "通知：",
        "阿婆，",
        "爸爸，",
        "請問，",
    ];

    // 160 Hard Positives (20 templates * 8 contextual variants)
    for (t_idx, &tmpl) in pos_templates.iter().enumerate() {
        let is_cjk = tmpl.chars().any(|c| (c as u32) >= 0x4E00);
        for v_idx in 0..8usize {
            let pfx = if is_cjk {
                prefixes_zh[v_idx]
            } else {
                prefixes_en[v_idx]
            };
            let sample = format!("{pfx}{tmpl}");
            let t0 = Instant::now();
            let v = verishield_llm::analyze_semantic_transcript(&sample, &caps, true);
            metrics.record(
                &format!("hp_sem_{t_idx}_{v_idx}"),
                true,
                v.is_scam_intent,
                t0.elapsed().as_secs_f64() * 1000.0,
            );
        }
    }

    // 160 Hard Negatives (20 templates * 8 contextual variants)
    for (t_idx, &tmpl) in neg_templates.iter().enumerate() {
        let is_cjk = tmpl.chars().any(|c| (c as u32) >= 0x4E00);
        for v_idx in 0..8usize {
            let pfx = if is_cjk {
                prefixes_zh[v_idx]
            } else {
                prefixes_en[v_idx]
            };
            let sample = format!("{pfx}{tmpl}");
            let t0 = Instant::now();
            let v = verishield_llm::analyze_semantic_transcript(&sample, &caps, true);
            metrics.record(
                &format!("hn_sem_{t_idx}_{v_idx}"),
                false,
                v.is_scam_intent,
                t0.elapsed().as_secs_f64() * 1000.0,
            );
        }
    }
}

// ============================================================================
// Pure-Rust Media & Audio Adversarial Generators (Deterministic, 100% Offline)
// ============================================================================

fn make_authentic_photo(w: usize, h: usize, seed: u64, noise_sigma: f64) -> Vec<u8> {
    let mut rng = Lcg::new(seed);
    let mut modes = Vec::with_capacity(28);
    for _ in 0..28 {
        let fx = (rng.next_f64() * 6.0 + 0.4) * if rng.next_f64() < 0.5 { 1.0 } else { -1.0 };
        let fy = (rng.next_f64() * 6.0 + 0.4) * if rng.next_f64() < 0.5 { 1.0 } else { -1.0 };
        let freq = (fx * fx + fy * fy).sqrt();
        let amp = (24.0 / (freq.powf(1.35) + 0.4)) * (0.5 + rng.next_f64());
        let phase = rng.next_f64() * 2.0 * PI;
        modes.push((fx, fy, amp, phase));
    }
    let edge_x = (w as f64) * (0.28 + 0.44 * rng.next_f64());
    let edge_y = (h as f64) * (0.28 + 0.44 * rng.next_f64());
    let obj_r = (w.min(h) as f64) * (0.18 + 0.12 * rng.next_f64());

    let mut rgba = Vec::with_capacity(w * h * 4);
    for y in 0..h {
        let yn = (y as f64) / (h as f64);
        for x in 0..w {
            let xn = (x as f64) / (w as f64);
            let mut base = 115.0 + 30.0 * (xn - 0.5) - 22.0 * (yn - 0.5);
            for &(fx, fy, amp, phase) in &modes {
                base += amp * (2.0 * PI * (fx * xn + fy * yn) + phase).sin();
            }
            let dist = (((x as f64) - edge_x).powi(2) + ((y as f64) - edge_y).powi(2)).sqrt();
            if dist < obj_r {
                base += 28.0 * (1.0 - (dist / obj_r).powi(4));
            }
            let shared_n = rng.gaussian(noise_sigma * 0.78);
            let r = (base + 14.0 * (xn - 0.3) + shared_n + rng.gaussian(noise_sigma * 0.45))
                .clamp(0.0, 255.0) as u8;
            let g = (base + 4.0 * (yn - 0.4) + shared_n + rng.gaussian(noise_sigma * 0.38))
                .clamp(0.0, 255.0) as u8;
            let b = (base - 12.0 * (xn - 0.6) + shared_n + rng.gaussian(noise_sigma * 0.48))
                .clamp(0.0, 255.0) as u8;
            rgba.extend_from_slice(&[r, g, b, 255]);
        }
    }
    rgba
}

fn simulate_jpeg_quantization(rgba: &[u8], w: usize, h: usize, quality: u32) -> Vec<u8> {
    const STD_LUMA_Q: [[f64; 8]; 8] = [
        [16.0, 11.0, 10.0, 16.0, 24.0, 40.0, 51.0, 61.0],
        [12.0, 12.0, 14.0, 19.0, 26.0, 58.0, 60.0, 55.0],
        [14.0, 13.0, 16.0, 24.0, 40.0, 57.0, 69.0, 56.0],
        [14.0, 17.0, 22.0, 29.0, 51.0, 87.0, 80.0, 62.0],
        [18.0, 22.0, 37.0, 56.0, 68.0, 109.0, 103.0, 77.0],
        [24.0, 35.0, 55.0, 64.0, 81.0, 104.0, 113.0, 92.0],
        [49.0, 64.0, 78.0, 87.0, 103.0, 121.0, 120.0, 101.0],
        [72.0, 92.0, 95.0, 98.0, 112.0, 100.0, 103.0, 99.0],
    ];
    let q = quality.clamp(10, 98) as f64;
    let scale = if q < 50.0 {
        5000.0 / q
    } else {
        200.0 - 2.0 * q
    };

    let mut qmat = [[1.0_f64; 8]; 8];
    for u in 0..8 {
        for v in 0..8 {
            qmat[u][v] = ((STD_LUMA_Q[u][v] * scale + 50.0) / 100.0)
                .floor()
                .clamp(1.0, 255.0);
        }
    }

    let mut cmat = [[0.0_f64; 8]; 8];
    for (u, row) in cmat.iter_mut().enumerate() {
        let alpha = if u == 0 {
            (1.0 / 8.0_f64).sqrt()
        } else {
            (2.0 / 8.0_f64).sqrt()
        };
        for (x, cell) in row.iter_mut().enumerate() {
            *cell = alpha * (((2 * x + 1) as f64) * (u as f64) * PI / 16.0).cos();
        }
    }

    let mut out = rgba.to_vec();
    let bx = w / 8;
    let by = h / 8;
    for ch in 0..3 {
        let ch_scale = if ch == 1 { 1.0 } else { 1.25 };
        for by_i in 0..by {
            for bx_i in 0..bx {
                let mut tmp = [[0.0_f64; 8]; 8];
                let mut coeff = [[0.0_f64; 8]; 8];
                for (r, tmp_row) in tmp.iter_mut().enumerate() {
                    for (v, slot) in tmp_row.iter_mut().enumerate() {
                        let mut acc = 0.0;
                        for (c, &cm) in cmat[v].iter().enumerate() {
                            let off = ((by_i * 8 + r) * w + (bx_i * 8 + c)) * 4 + ch;
                            acc += (f64::from(rgba[off]) - 128.0) * cm;
                        }
                        *slot = acc;
                    }
                }
                for u in 0..8 {
                    for v in 0..8 {
                        let mut acc = 0.0;
                        for (r, tmp_row) in tmp.iter().enumerate() {
                            acc += cmat[u][r] * tmp_row[v];
                        }
                        let step = (qmat[u][v] * ch_scale).max(1.0);
                        coeff[u][v] = (acc / step).round() * step;
                    }
                }
                for r in 0..8 {
                    for c in 0..8 {
                        let mut acc = 0.0;
                        for u in 0..8 {
                            let cu = cmat[u][r];
                            for v in 0..8 {
                                acc += cu * coeff[u][v] * cmat[v][c];
                            }
                        }
                        let off = ((by_i * 8 + r) * w + (bx_i * 8 + c)) * 4 + ch;
                        out[off] = (acc + 128.0).round().clamp(0.0, 255.0) as u8;
                    }
                }
            }
        }
    }
    out
}

fn box_blur_rgba(rgba: &[u8], w: usize, h: usize, radius: usize) -> Vec<u8> {
    let mut out = vec![0u8; w * h * 4];
    let r_i = radius as isize;
    for y in 0..h {
        for x in 0..w {
            let mut sums = [0u32; 3];
            let mut cnt = 0u32;
            for dy in -r_i..=r_i {
                let ny = (y as isize + dy).clamp(0, (h - 1) as isize) as usize;
                for dx in -r_i..=r_i {
                    let nx = (x as isize + dx).clamp(0, (w - 1) as isize) as usize;
                    let off = (ny * w + nx) * 4;
                    sums[0] += u32::from(rgba[off]);
                    sums[1] += u32::from(rgba[off + 1]);
                    sums[2] += u32::from(rgba[off + 2]);
                    cnt += 1;
                }
            }
            let dst = (y * w + x) * 4;
            out[dst] = (sums[0] / cnt) as u8;
            out[dst + 1] = (sums[1] / cnt) as u8;
            out[dst + 2] = (sums[2] / cnt) as u8;
            out[dst + 3] = 255;
        }
    }
    out
}

fn make_authentic_bokeh_portrait(w: usize, h: usize, seed: u64) -> Vec<u8> {
    let sharp = make_authentic_photo(w, h, seed, 3.8);
    let blur1 = box_blur_rgba(&sharp, w, h, 1);
    let blur2 = box_blur_rgba(&blur1, w, h, 2);
    let blur3 = box_blur_rgba(&blur2, w, h, 3);

    let mut out = vec![0u8; w * h * 4];
    let cx = (w as f64) * 0.5;
    let cy = (h as f64) * 0.5;
    let max_r = (cx * cx + cy * cy).sqrt();
    for y in 0..h {
        for x in 0..w {
            let r = ((((x as f64) - cx).powi(2) + ((y as f64) - cy).powi(2)).sqrt()) / max_r;
            let t = ((r - 0.18) / 0.65).clamp(0.0, 1.0);
            let off = (y * w + x) * 4;
            for ch in 0..3 {
                let s0 = f64::from(sharp[off + ch]);
                let s1 = f64::from(blur1[off + ch]);
                let s2 = f64::from(blur2[off + ch]);
                let s3 = f64::from(blur3[off + ch]);
                let val = if t < 0.33 {
                    let u = t / 0.33;
                    s0 * (1.0 - u) + s1 * u
                } else if t < 0.66 {
                    let u = (t - 0.33) / 0.33;
                    s1 * (1.0 - u) + s2 * u
                } else {
                    let u = (t - 0.66) / 0.34;
                    s2 * (1.0 - u) + s3 * u
                };
                out[off + ch] = val.round().clamp(0.0, 255.0) as u8;
            }
            out[off + 3] = 255;
        }
    }
    out
}

fn make_flat_ui_screenshot(w: usize, h: usize, tint: u8) -> Vec<u8> {
    let mut rgba = vec![0u8; w * h * 4];
    for y in 0..h {
        for x in 0..w {
            let off = (y * w + x) * 4;
            let (r, g, b) = if y < 14 {
                (25u8.saturating_add(tint / 4), 118, 210)
            } else if y > 24 && y < 60 && x > 10 && x < w - 10 {
                if (y == 36 || y == 46) && x > 18 && x < w - 28 && (x % 7 != 0) {
                    (33, 37, 41)
                } else {
                    (255, 255, 255)
                }
            } else if y > 80 && y < 104 && x > 24 && x < w - 24 {
                (46, 125, 50)
            } else {
                (244, 246, 249)
            };
            rgba[off] = r;
            rgba[off + 1] = g;
            rgba[off + 2] = b;
            rgba[off + 3] = 255;
        }
    }
    rgba
}

fn make_blue_sky_gradient(w: usize, h: usize, shift: f64) -> Vec<u8> {
    let mut rgba = Vec::with_capacity(w * h * 4);
    for y in 0..h {
        let t = (y as f64) / ((h - 1) as f64);
        let r = (75.0 + shift + 95.0 * t).round().clamp(0.0, 255.0) as u8;
        let g = (145.0 + 70.0 * t).round().clamp(0.0, 255.0) as u8;
        let b = (225.0 + 25.0 * t).round().clamp(0.0, 255.0) as u8;
        for _ in 0..w {
            rgba.extend_from_slice(&[r, g, b, 255]);
        }
    }
    rgba
}

fn embed_dwt_synthid_watermark(base: &[u8], w: usize, h: usize, strength: f64) -> Vec<u8> {
    let mut out = base.to_vec();
    for y in 0..h {
        let by = (y / 4) % 3;
        let sub_y = (y % 4) / 2;
        for x in 0..w {
            let bx = (x / 4) % 3;
            let sub_x = (x % 4) / 2;
            let hh2_sign = if sub_x == sub_y { 1.0 } else { -1.0 };
            let key_sign = if (bx + by).is_multiple_of(2) {
                1.0
            } else {
                -1.0
            };
            let delta = strength * hh2_sign * key_sign;
            let off = (y * w + x) * 4;
            for ch in 0..3 {
                out[off + ch] = (f64::from(out[off + ch]) + delta).round().clamp(0.0, 255.0) as u8;
            }
        }
    }
    out
}

fn embed_dct_midband_watermark(base: &[u8], w: usize, h: usize, strength: f64) -> Vec<u8> {
    let mut out = base.to_vec();
    for y in 0..h {
        let r = (y % 8) as f64;
        let c3y = ((2.0 * r + 1.0) * 3.0 * PI / 16.0).cos();
        let c2y = ((2.0 * r + 1.0) * 2.0 * PI / 16.0).cos();
        for x in 0..w {
            let c = (x % 8) as f64;
            let c2x = ((2.0 * c + 1.0) * 2.0 * PI / 16.0).cos();
            let c3x = ((2.0 * c + 1.0) * 3.0 * PI / 16.0).cos();
            let delta = strength * (c3y * c2x + c2y * c3x);
            let off = (y * w + x) * 4;
            for ch in 0..3 {
                out[off + ch] = (f64::from(out[off + ch]) + delta).round().clamp(0.0, 255.0) as u8;
            }
        }
    }
    out
}

fn embed_gan_checkerboard(base: &[u8], w: usize, h: usize, strength: f64) -> Vec<u8> {
    let mut out = base.to_vec();
    for y in 0..h {
        for x in 0..w {
            let sign = if (x + y).is_multiple_of(2) { 1.0 } else { -1.0 };
            let off = (y * w + x) * 4;
            for ch in 0..3 {
                out[off + ch] = (f64::from(out[off + ch]) + strength * sign)
                    .round()
                    .clamp(0.0, 255.0) as u8;
            }
        }
    }
    out
}

fn embed_vqvae_16x16_grid(base: &[u8], w: usize, h: usize, strength: f64) -> Vec<u8> {
    let mut out = base.to_vec();
    for y in 0..h {
        let yf = y as f64;
        let hy = (2.0 * PI * 3.0 * yf / 16.0).cos()
            + 0.75 * (2.0 * PI * 5.0 * yf / 16.0).cos()
            + 0.55 * (2.0 * PI * 7.0 * yf / 16.0).cos();
        for x in 0..w {
            let xf = x as f64;
            let hx = (2.0 * PI * 3.0 * xf / 16.0).cos()
                + 0.75 * (2.0 * PI * 5.0 * xf / 16.0).cos()
                + 0.55 * (2.0 * PI * 7.0 * xf / 16.0).cos();
            let diag = (2.0 * PI * 3.0 * xf / 16.0).cos() * (2.0 * PI * 3.0 * yf / 16.0).cos()
                + 0.75 * (2.0 * PI * 5.0 * xf / 16.0).cos() * (2.0 * PI * 5.0 * yf / 16.0).cos();
            let delta = strength * (0.45 * (hx + hy) + 0.55 * diag);
            let off = (y * w + x) * 4;
            for ch in 0..3 {
                out[off + ch] = (f64::from(out[off + ch]) + delta)
                    .round()
                    .clamp(0.0, 255.0) as u8;
            }
        }
    }
    out
}

fn make_synthetic_oversmoothed_diffusion(w: usize, h: usize, seed: u64) -> Vec<u8> {
    let clean = make_authentic_photo(w, h, seed, 0.0);
    let b1 = box_blur_rgba(&clean, w, h, 2);
    box_blur_rgba(&b1, w, h, 2)
}

fn make_localized_face_swap(w: usize, h: usize, seed: u64, cx_frac: f64, cy_frac: f64) -> Vec<u8> {
    let mut bg = make_authentic_photo(w, h, seed, 6.5);
    let synth_face = make_synthetic_oversmoothed_diffusion(w, h, seed + 77);
    let x0 = ((w as f64) * cx_frac) as usize;
    let y0 = ((h as f64) * cy_frac) as usize;
    let pw = (w * 7) / 16;
    let ph = (h * 7) / 16;
    for y in y0..(y0 + ph).min(h) {
        for x in x0..(x0 + pw).min(w) {
            let off = (y * w + x) * 4;
            bg[off..off + 4].copy_from_slice(&synth_face[off..off + 4]);
        }
    }
    bg
}

fn build_test_png(rgba: &[u8], w: u32, h: u32, extra_chunks: &[(&[u8; 4], &[u8])]) -> Vec<u8> {
    let mut png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&w.to_be_bytes());
    ihdr.extend_from_slice(&h.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
    push_png_chunk(&mut png, b"IHDR", &ihdr);
    for &(ctype, data) in extra_chunks {
        push_png_chunk(&mut png, ctype, data);
    }
    let row_bytes = (w as usize) * 4;
    let mut raw = Vec::with_capacity((h as usize) * (row_bytes + 1));
    for y in 0..(h as usize) {
        raw.push(0);
        raw.extend_from_slice(&rgba[y * row_bytes..(y + 1) * row_bytes]);
    }
    let idat = zlib_compress_stored(&raw);
    push_png_chunk(&mut png, b"IDAT", &idat);
    push_png_chunk(&mut png, b"IEND", &[]);
    png
}

fn push_png_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    out.extend_from_slice(&0u32.to_be_bytes());
}

fn build_jumbf_box(box_type: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(&((8 + payload.len()) as u32).to_be_bytes());
    out.extend_from_slice(box_type);
    out.extend_from_slice(payload);
    out
}

fn build_c2pa_jumbf(label: &str, assertion_json: &str) -> Vec<u8> {
    let mut jumd_payload = Vec::new();
    jumd_payload.extend_from_slice(&[
        0x63, 0x32, 0x70, 0x61, 0x00, 0x11, 0x00, 0x10, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b,
        0x71,
    ]);
    jumd_payload.push(0x03);
    jumd_payload.extend_from_slice(label.as_bytes());
    jumd_payload.push(0);
    let jumd = build_jumbf_box(b"jumd", &jumd_payload);
    let cbor = build_jumbf_box(b"cbor", assertion_json.as_bytes());
    let mut inner = Vec::with_capacity(jumd.len() + cbor.len());
    inner.extend_from_slice(&jumd);
    inner.extend_from_slice(&cbor);
    build_jumbf_box(b"jumb", &inner)
}

fn wrap_jpeg_segments(segments: &[(u8, &[u8])]) -> Vec<u8> {
    let mut jpg = vec![0xFF, 0xD8];
    for &(marker, payload) in segments {
        jpg.push(0xFF);
        jpg.push(marker);
        let seg_len = (payload.len() + 2) as u16;
        jpg.extend_from_slice(&seg_len.to_be_bytes());
        jpg.extend_from_slice(payload);
    }
    jpg.extend_from_slice(&[0xFF, 0xD9]);
    jpg
}

fn build_webp(chunks: &[(&[u8; 4], &[u8])]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(b"WEBP");
    for &(fourcc, data) in chunks {
        body.extend_from_slice(fourcc);
        body.extend_from_slice(&(data.len() as u32).to_le_bytes());
        body.extend_from_slice(data);
        if data.len() % 2 == 1 {
            body.push(0);
        }
    }
    let mut out = Vec::with_capacity(8 + body.len());
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    out
}

fn apply_telephony_bandpass(pcm: &mut [f32], sr: f64) {
    let rc_lp = 1.0 / (2.0 * PI * 3100.0);
    let dt = 1.0 / sr;
    let alpha_lp = dt / (rc_lp + dt);
    for _ in 0..4 {
        let mut y = 0.0_f64;
        for s in pcm.iter_mut() {
            y += alpha_lp * (f64::from(*s) - y);
            *s = y as f32;
        }
    }
    let rc_hp = 1.0 / (2.0 * PI * 300.0);
    let alpha_hp = rc_hp / (rc_hp + dt);
    let mut prev_x = 0.0_f64;
    let mut prev_y = 0.0_f64;
    for s in pcm.iter_mut() {
        let x = f64::from(*s);
        let y = alpha_hp * (prev_y + x - prev_x);
        prev_x = x;
        prev_y = y;
        *s = y as f32;
    }
}

#[allow(clippy::too_many_arguments)]
fn synth_human_voice(
    seed: u64,
    duration_sec: f64,
    base_f0: f64,
    jitter_rel: f64,
    shimmer_rel: f64,
    breath_noise: f64,
    room_noise: f64,
    tremor_hz: f64,
    telephony: bool,
) -> Vec<f32> {
    let sr = 16_000.0;
    let n = (duration_sec * sr) as usize;
    let mut rng = XorShift64::new(seed);
    let mut out = vec![0.0_f32; n];
    let mut phase = 0.0_f64;
    let mut cycle_f0 = base_f0;
    let mut cycle_amp = 1.0_f64;
    let pause_start = (n as f64 * 0.42) as usize;
    let pause_end = (n as f64 * 0.52) as usize;

    for (i, slot) in out.iter_mut().enumerate() {
        let t = (i as f64) / sr;
        let in_pause = i >= pause_start && i < pause_end;
        let env = if in_pause {
            0.0
        } else {
            let ramp = if i < 240 {
                (i as f64) / 240.0
            } else if i + 240 > n {
                ((n - i) as f64) / 240.0
            } else if i < pause_start && pause_start - i < 160 {
                ((pause_start - i) as f64) / 160.0
            } else if i >= pause_end && i - pause_end < 160 {
                ((i - pause_end) as f64) / 160.0
            } else {
                1.0
            };
            ramp * (0.65 + 0.35 * (2.0 * PI * 3.6 * t).sin())
        };
        let intonation = 1.0
            + 0.09 * (2.0 * PI * 1.4 * t + (seed as f64)).sin()
            + if tremor_hz > 0.0 {
                0.035 * (2.0 * PI * tremor_hz * t).sin()
            } else {
                0.0
            };
        phase += 2.0 * PI * (cycle_f0 * intonation) / sr;
        if phase >= 2.0 * PI {
            phase -= 2.0 * PI;
            let j = (rng.gaussian() * jitter_rel).clamp(-0.12, 0.12);
            cycle_f0 = (base_f0 * (1.0 + j)).clamp(75.0, 380.0);
            let sh = (rng.gaussian() * shimmer_rel).clamp(-0.35, 0.35);
            cycle_amp = (1.0 + sh).clamp(0.45, 1.65);
        }
        let f1_shift = 1.0 + 0.35 * (2.0 * PI * 2.3 * t).sin();
        let f2_shift = 1.0 + 0.45 * (2.0 * PI * 3.1 * t + 0.7).cos();
        let mut voiced = 0.0;
        for h in 1..=14 {
            let hf = (h as f64) * cycle_f0 * intonation;
            if hf > 7600.0 {
                break;
            }
            let g1 = (-((hf - 620.0 * f1_shift) / 280.0).powi(2)).exp();
            let g2 = (-((hf - 1850.0 * f2_shift) / 520.0).powi(2)).exp();
            let g3 = (-((hf - 3200.0) / 850.0).powi(2)).exp() * 0.45;
            let weight = (1.0 / (h as f64).powf(0.85)) * (0.25 + 0.9 * g1 + 0.7 * g2 + g3);
            voiced += weight * ((h as f64) * phase + 0.15 * (h as f64)).sin();
        }
        let sample = env * (0.19 * cycle_amp * voiced + rng.gaussian() * breath_noise)
            + rng.gaussian() * room_noise;
        *slot = sample.clamp(-0.98, 0.98) as f32;
    }

    if telephony {
        apply_telephony_bandpass(&mut out, sr);
        for s in &mut out {
            *s = (*s + (rng.gaussian() * 0.004) as f32).clamp(-0.98, 0.98);
        }
    }
    out
}

fn synth_cloned_voice(
    seed: u64,
    duration_sec: f64,
    base_f0: f64,
    telephony: bool,
    digital_zero_gate: bool,
    subtle_jitter: f64,
    pre_noise: f64,
) -> Vec<f32> {
    let sr = 16_000.0;
    let n = (duration_sec * sr) as usize;
    let mut rng = XorShift64::new(seed);
    let mut out = vec![0.0_f32; n];
    let mut phase = 0.0_f64;
    let pause_start = (n as f64 * 0.44) as usize;
    let pause_end = (n as f64 * 0.54) as usize;

    for (i, slot) in out.iter_mut().enumerate() {
        let t = (i as f64) / sr;
        if digital_zero_gate && i >= pause_start && i < pause_end {
            *slot = 0.0;
            continue;
        }
        let smooth_intonation = 1.0 + 0.05 * (2.0 * PI * 0.9 * t).sin();
        let micro = if subtle_jitter > 0.0 {
            rng.gaussian() * subtle_jitter
        } else {
            0.0
        };
        let inst_f0 = base_f0 * (smooth_intonation + micro);
        phase += 2.0 * PI * inst_f0 / sr;
        let mut voiced = 0.0;
        for h in 1..=12 {
            let hf = (h as f64) * inst_f0;
            if hf > 5200.0 {
                break;
            }
            voiced += (1.0 / (h as f64).powf(0.95)) * ((h as f64) * phase).sin();
        }
        let env = 0.85 + 0.12 * (2.0 * PI * 2.0 * t).sin();
        *slot = (env * 0.24 * voiced + rng.gaussian() * pre_noise).clamp(-0.98, 0.98) as f32;
    }

    if telephony {
        apply_telephony_bandpass(&mut out, sr);
        // Add realistic cellular telephony channel comfort noise (~27 dB SNR), matching human telephony clips.
        for s in &mut out {
            *s = (*s + (rng.gaussian() * 0.004) as f32).clamp(-0.98, 0.98);
        }
        if digital_zero_gate {
            for slot in &mut out[pause_start..pause_end] {
                *slot = 0.0;
            }
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn synth_elevenlabs_breathy_clone(
    seed: u64,
    duration_sec: f64,
    base_f0: f64,
    hop_rate_hz: f64,
    mod_depth: f64,
    breath_noise: f64,
    subtle_jitter: f64,
    telephony: bool,
) -> Vec<f32> {
    let sr = 16_000.0;
    let n = (duration_sec * sr) as usize;
    let mut rng = XorShift64::new(seed);
    let mut out = vec![0.0_f32; n];
    let mut phase = 0.0_f64;
    let mut cycle_f0 = base_f0;
    let pause_start = (n as f64 * 0.44) as usize;
    let pause_end = (n as f64 * 0.52) as usize;

    for (i, slot) in out.iter_mut().enumerate() {
        let t = (i as f64) / sr;
        let in_pause = i >= pause_start && i < pause_end;
        let env = if in_pause {
            0.0
        } else {
            let ramp = if i < 200 {
                (i as f64) / 200.0
            } else if i + 200 > n {
                ((n - i) as f64) / 200.0
            } else if i < pause_start && pause_start - i < 160 {
                ((pause_start - i) as f64) / 160.0
            } else if i >= pause_end && i - pause_end < 160 {
                ((i - pause_end) as f64) / 160.0
            } else {
                1.0
            };
            ramp * (0.72 + 0.28 * (2.0 * PI * 3.2 * t).sin())
        };

        let intonation = 1.0 + 0.07 * (2.0 * PI * 1.3 * t + (seed as f64) * 0.3).sin();
        phase += 2.0 * PI * (cycle_f0 * intonation) / sr;
        if phase >= 2.0 * PI {
            phase -= 2.0 * PI;
            let j = (rng.gaussian() * subtle_jitter).clamp(-0.04, 0.04);
            cycle_f0 = (base_f0 * (1.0 + j)).clamp(75.0, 380.0);
        }

        let codec_ripple = 1.0 + mod_depth * (2.0 * PI * hop_rate_hz * t).sin();
        let f1_shift = 1.0 + 0.18 * (2.0 * PI * 2.1 * t).sin();
        let mut voiced = 0.0;
        for h in 1..=18 {
            let hf = (h as f64) * cycle_f0 * intonation;
            if hf > 7200.0 {
                break;
            }
            let g1 = (-((hf - 580.0 * f1_shift) / 260.0).powi(2)).exp();
            let g2 = (-((hf - 1650.0) / 480.0).powi(2)).exp();
            let g_brill = (-((hf - 3250.0) / 950.0).powi(2)).exp() * 0.38;
            let base_decay = 1.0 / (h as f64).powf(0.90);
            let weight = base_decay * (0.22 + 0.85 * g1 + 0.55 * g2 + g_brill);
            voiced += weight * ((h as f64) * phase + 0.1 * (h as f64)).sin();
        }

        let synth_breath = rng.gaussian() * breath_noise;
        let synth_room = rng.gaussian() * 0.006;
        let sample = env * codec_ripple * (0.21 * voiced + synth_breath) + synth_room;
        *slot = sample.clamp(-0.98, 0.98) as f32;
    }

    if telephony {
        apply_telephony_bandpass(&mut out, sr);
        for s in &mut out {
            *s = (*s + (rng.gaussian() * 0.004) as f32).clamp(-0.98, 0.98);
        }
    }
    out
}
