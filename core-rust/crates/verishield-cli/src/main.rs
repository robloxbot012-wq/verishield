//! VeriShield 100% Offline CLI: Parity JSON Runner & Rigorous 1,280-Case Benchmark Gate.
//!
//! Zero external `crates.io` dependencies (`std` + local VeriShield workspace
//! crates only), `#![forbid(unsafe_code)]`, zero network sockets, zero TTS.

#![forbid(unsafe_code)]

mod benchmark;

use std::env;
use std::fs;
use std::io::{self, Read};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use verishield_core::sha256::hex_decode;
use verishield_core::DeviceCapabilities;

use crate::benchmark::{decode_f32_le_bytes, print_report, run_benchmark, BenchmarkConfig};

const USAGE: &str = r#"VeriShield Offline CLI (`verishield-cli`) — 100% offline, zero external deps

USAGE:
  verishield-cli <subcommand> [options]

PARITY JSON RUNNER SUBCOMMANDS:
  analyze-image    [--file <path>]                                       # reads file or stdin raw bytes
  analyze-rgba     --width <W> --height <H> [--file <path>]              # reads raw RGBA8888 bytes or stdin
  evaluate-link    --url <url> --text <text> [--ad] [--image-flagged]    # Stage-2 LinkInterceptDecision JSON
  screen-call      --caller <num> --user <num> --burst <n> [--contact]   # CallScreenVerdict JSON
  analyze-voice    --rate <hz> [--file <f32le-path>]                     # reads raw f32le PCM or stdin
  analyze-semantic --text <text> --ram-mb <n> [--npu] [--model-ready]    # SemanticVerdict JSON
  verify-partner   --qr <str> [--now <unix>] [--pubkey-hex <64-hex>]     # offline Ed25519 PartnerPass JSON
  localized-modal  --lang <bcp47>                                        # localized Stage-1 & Stage-2 modal JSON
  list-languages                                                         # all 125 bundled offline languages JSON

BENCHMARK GATE SUBCOMMAND:
  benchmark        [--rigorous] [--min-accuracy 0.99] [--min-precision 0.99]
                   [--min-recall 0.99] [--max-latency-ms 5000]
                   [--dataset-dir <path>] [--json]
"#;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match dispatch(&args) {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::from(2)
        }
    }
}

fn dispatch(args: &[String]) -> Result<ExitCode, String> {
    let Some(cmd) = args.first().map(String::as_str) else {
        println!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    };
    let rest = &args[1..];
    if cmd == "--help" || cmd == "-h" || cmd == "help" {
        println!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    }

    match cmd {
        "analyze-image" => {
            let file = parse_opt_str(rest, "--file")?;
            let bytes = read_bytes_or_stdin(file.as_deref())?;
            println!(
                "{}",
                verishield_media::analyze_image_bytes(&bytes).to_json()
            );
            Ok(ExitCode::SUCCESS)
        }
        "analyze-rgba" => {
            let width = parse_req_u32(rest, "--width")?;
            let height = parse_req_u32(rest, "--height")?;
            let file = parse_opt_str(rest, "--file")?;
            let bytes = read_bytes_or_stdin(file.as_deref())?;
            println!(
                "{}",
                verishield_media::analyze_rgba_frame(&bytes, width, height).to_json()
            );
            Ok(ExitCode::SUCCESS)
        }
        "evaluate-link" => {
            let url = parse_opt_str(rest, "--url")?.unwrap_or_default();
            let text = parse_opt_str(rest, "--text")?.unwrap_or_default();
            let is_ad = has_flag(rest, "--ad");
            let image_flagged = has_flag(rest, "--image-flagged");
            println!(
                "{}",
                verishield_media::evaluate_ad_link_click(&url, &text, is_ad, image_flagged)
                    .to_json()
            );
            Ok(ExitCode::SUCCESS)
        }
        "screen-call" => {
            let caller = parse_opt_str(rest, "--caller")?.unwrap_or_default();
            let user = parse_opt_str(rest, "--user")?.unwrap_or_default();
            let burst = parse_opt_u32(rest, "--burst")?.unwrap_or(0);
            let is_contact = has_flag(rest, "--contact");
            println!(
                "{}",
                verishield_voice::screen_call(&caller, &user, burst, is_contact).to_json()
            );
            Ok(ExitCode::SUCCESS)
        }
        "analyze-voice" => {
            let rate = parse_opt_u32(rest, "--rate")?.unwrap_or(16_000);
            let file = parse_opt_str(rest, "--file")?;
            let bytes = read_bytes_or_stdin(file.as_deref())?;
            let samples = decode_f32_le_bytes(&bytes);
            println!(
                "{}",
                verishield_voice::analyze_voice_pcm(&samples, rate).to_json()
            );
            Ok(ExitCode::SUCCESS)
        }
        "analyze-semantic" => {
            let text = parse_opt_str(rest, "--text")?.unwrap_or_default();
            let ram_mb = parse_opt_u32(rest, "--ram-mb")?.unwrap_or(4096);
            let has_npu = has_flag(rest, "--npu");
            let model_ready = has_flag(rest, "--model-ready");
            let caps = DeviceCapabilities {
                ram_mb,
                cpu_cores: if has_npu { 8 } else { 4 },
                has_npu_or_fp16: has_npu,
                battery_percent: 85,
                low_power_mode: false,
                user_opted_in_tier2: has_npu && ram_mb >= 6144,
            };
            println!(
                "{}",
                verishield_llm::analyze_semantic_transcript(&text, &caps, model_ready).to_json()
            );
            Ok(ExitCode::SUCCESS)
        }
        "verify-partner" => {
            let qr = parse_req_str(rest, "--qr")?;
            let now_unix = match parse_opt_u64(rest, "--now")? {
                Some(v) => v,
                None => SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0),
            };
            let pubkey = match parse_opt_str(rest, "--pubkey-hex")? {
                Some(hex) => {
                    let decoded = hex_decode(&hex)
                        .ok_or_else(|| String::from("--pubkey-hex must be valid hex"))?;
                    let arr: [u8; 32] = decoded
                        .try_into()
                        .map_err(|_| String::from("--pubkey-hex must decode to 32 bytes"))?;
                    arr
                }
                None => verishield_enterprise::DEFAULT_PARTNER_ROOT_PUBKEY,
            };
            println!(
                "{}",
                verishield_enterprise::verify_partner_qr_to_json(&qr, &pubkey, now_unix)
            );
            Ok(ExitCode::SUCCESS)
        }
        "localized-modal" => {
            let lang = parse_opt_str(rest, "--lang")?.unwrap_or_else(|| String::from("en"));
            println!("{}", verishield_i18n::localized_modal_json(&lang));
            Ok(ExitCode::SUCCESS)
        }
        "list-languages" => {
            println!("{}", verishield_i18n::list_supported_languages_json());
            Ok(ExitCode::SUCCESS)
        }
        "benchmark" => {
            if has_flag(rest, "--help") || has_flag(rest, "-h") {
                println!("{USAGE}");
                return Ok(ExitCode::SUCCESS);
            }
            let cfg = BenchmarkConfig {
                rigorous: has_flag(rest, "--rigorous")
                    || parse_opt_str(rest, "--dataset-dir")?.is_none(),
                min_accuracy: parse_opt_f64(rest, "--min-accuracy")?.unwrap_or(0.99),
                min_precision: parse_opt_f64(rest, "--min-precision")?.unwrap_or(0.99),
                min_recall: parse_opt_f64(rest, "--min-recall")?.unwrap_or(0.99),
                max_latency_ms: parse_opt_f64(rest, "--max-latency-ms")?.unwrap_or(5000.0),
                dataset_dir: parse_opt_str(rest, "--dataset-dir")?,
                json_output: has_flag(rest, "--json"),
            };
            let (passed, results) = run_benchmark(&cfg)?;
            print_report(&cfg, &results, passed);
            if passed {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(1))
            }
        }
        other => Err(format!("unknown subcommand '{other}'. Run with --help.")),
    }
}

fn read_bytes_or_stdin(file: Option<&str>) -> Result<Vec<u8>, String> {
    match file {
        Some(path) if path != "-" => {
            fs::read(path).map_err(|e| format!("failed to read '{path}': {e}"))
        }
        _ => {
            let mut buf = Vec::new();
            io::stdin()
                .read_to_end(&mut buf)
                .map_err(|e| format!("failed to read stdin: {e}"))?;
            Ok(buf)
        }
    }
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

fn parse_opt_str(args: &[String], flag: &str) -> Result<Option<String>, String> {
    let prefix = format!("{flag}=");
    let mut i = 0;
    while i < args.len() {
        if args[i] == flag {
            let val = args
                .get(i + 1)
                .ok_or_else(|| format!("missing value for {flag}"))?;
            return Ok(Some(val.clone()));
        }
        if let Some(val) = args[i].strip_prefix(&prefix) {
            return Ok(Some(val.to_owned()));
        }
        i += 1;
    }
    Ok(None)
}

fn parse_req_str(args: &[String], flag: &str) -> Result<String, String> {
    parse_opt_str(args, flag)?.ok_or_else(|| format!("missing required argument {flag}"))
}

fn parse_opt_u32(args: &[String], flag: &str) -> Result<Option<u32>, String> {
    match parse_opt_str(args, flag)? {
        Some(raw) => raw
            .parse::<u32>()
            .map(Some)
            .map_err(|e| format!("invalid integer for {flag}='{raw}': {e}")),
        None => Ok(None),
    }
}

fn parse_req_u32(args: &[String], flag: &str) -> Result<u32, String> {
    parse_opt_u32(args, flag)?.ok_or_else(|| format!("missing required argument {flag}"))
}

fn parse_opt_u64(args: &[String], flag: &str) -> Result<Option<u64>, String> {
    match parse_opt_str(args, flag)? {
        Some(raw) => raw
            .parse::<u64>()
            .map(Some)
            .map_err(|e| format!("invalid integer for {flag}='{raw}': {e}")),
        None => Ok(None),
    }
}

fn parse_opt_f64(args: &[String], flag: &str) -> Result<Option<f64>, String> {
    match parse_opt_str(args, flag)? {
        Some(raw) => {
            let val = raw
                .parse::<f64>()
                .map_err(|e| format!("invalid float for {flag}='{raw}': {e}"))?;
            if !val.is_finite() {
                return Err(format!("non-finite float for {flag}"));
            }
            Ok(Some(val))
        }
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use verishield_core::json::parse_json;

    #[test]
    fn cli_arg_parsing_supports_both_space_and_equals_forms() {
        let args: Vec<String> = [
            "--url=https://hsbc.com.hk",
            "--text",
            "hello",
            "--ad",
            "--ram-mb=8192",
            "--min-accuracy",
            "0.99",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();

        assert_eq!(
            parse_opt_str(&args, "--url").unwrap().as_deref(),
            Some("https://hsbc.com.hk")
        );
        assert_eq!(
            parse_opt_str(&args, "--text").unwrap().as_deref(),
            Some("hello")
        );
        assert!(has_flag(&args, "--ad"));
        assert!(!has_flag(&args, "--image-flagged"));
        assert_eq!(parse_opt_u32(&args, "--ram-mb").unwrap(), Some(8192));
        assert_eq!(parse_opt_f64(&args, "--min-accuracy").unwrap(), Some(0.99));
    }

    #[test]
    fn parity_subcommands_dispatch_cleanly_on_files_and_flags() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let tmp_dir = std::env::temp_dir().join(format!("verishield_cli_test_{unique}"));
        fs::create_dir_all(&tmp_dir).unwrap();

        // 1. evaluate-link, screen-call, analyze-semantic, localized-modal, list-languages
        let link_args: Vec<String> = [
            "evaluate-link",
            "--url",
            "https://hsbc.com.hk.verify-alert.xyz/otp",
            "--text",
            "帳戶凍結 立即驗證",
            "--ad",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        assert_eq!(dispatch(&link_args).unwrap(), ExitCode::SUCCESS);

        let call_args: Vec<String> = [
            "screen-call",
            "--caller",
            "00852 2888 1234",
            "--user",
            "+852 9123 4567",
            "--burst",
            "0",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        assert_eq!(dispatch(&call_args).unwrap(), ExitCode::SUCCESS);

        let sem_args: Vec<String> = [
            "analyze-semantic",
            "--text",
            "猜猜我是誰？我換咗新號碼，唔好同阿媽講。",
            "--ram-mb",
            "8192",
            "--npu",
            "--model-ready",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        assert_eq!(dispatch(&sem_args).unwrap(), ExitCode::SUCCESS);

        // 2. analyze-image, analyze-rgba, analyze-voice via temp files
        let img_path = tmp_dir.join("sample.bin");
        fs::write(&img_path, b"\x89PNG\r\n\x1a\n").unwrap();
        let img_args = vec![
            "analyze-image".to_owned(),
            "--file".to_owned(),
            img_path.to_string_lossy().into_owned(),
        ];
        assert_eq!(dispatch(&img_args).unwrap(), ExitCode::SUCCESS);

        let rgba_path = tmp_dir.join("frame.rgba");
        fs::write(&rgba_path, vec![120u8; 32 * 32 * 4]).unwrap();
        let rgba_args = vec![
            "analyze-rgba".to_owned(),
            "--width".to_owned(),
            "32".to_owned(),
            "--height".to_owned(),
            "32".to_owned(),
            "--file".to_owned(),
            rgba_path.to_string_lossy().into_owned(),
        ];
        assert_eq!(dispatch(&rgba_args).unwrap(), ExitCode::SUCCESS);

        let pcm_path = tmp_dir.join("voice.f32");
        let pcm_bytes: Vec<u8> = vec![0.0_f32; 1600]
            .into_iter()
            .flat_map(f32::to_le_bytes)
            .collect();
        fs::write(&pcm_path, &pcm_bytes).unwrap();
        let voice_args = vec![
            "analyze-voice".to_owned(),
            "--rate".to_owned(),
            "16000".to_owned(),
            "--file".to_owned(),
            pcm_path.to_string_lossy().into_owned(),
        ];
        assert_eq!(dispatch(&voice_args).unwrap(), ExitCode::SUCCESS);

        // 3. verify-partner & localized-modal
        let kp = verishield_enterprise::demo_partner_root_keypair();
        let qr = verishield_enterprise::issue_preset_partner_qr(
            &verishield_enterprise::HK_PARTNER_PRESETS[3],
            1_700_000_000,
            1_800_000_000,
            &kp,
        )
        .unwrap();
        let qr_args = vec![
            "verify-partner".to_owned(),
            "--qr".to_owned(),
            qr,
            "--now".to_owned(),
            "1750000000".to_owned(),
        ];
        assert_eq!(dispatch(&qr_args).unwrap(), ExitCode::SUCCESS);

        let modal_args = vec![
            "localized-modal".to_owned(),
            "--lang".to_owned(),
            "zh-HK".to_owned(),
        ];
        assert_eq!(dispatch(&modal_args).unwrap(), ExitCode::SUCCESS);

        // 4. External --dataset-dir JSONL manifest support
        fs::write(
            tmp_dir.join("ad_link.jsonl"),
            "{\"url\":\"https://hsbc.com.hk/security/\",\"text\":\"HSBC security tips\",\"is_ad\":false,\"image_flagged\":false,\"expected_positive\":false}\n\
             {\"url\":\"https://hsbc.com.hk.verify-alert.xyz/otp\",\"text\":\"帳戶凍結 立即驗證\",\"is_ad\":true,\"image_flagged\":false,\"expected_positive\":true}\n",
        )
        .unwrap();
        fs::write(
            tmp_dir.join("semantic_tier2.jsonl"),
            "{\"text\":\"Mom, I will go with you to HSBC tomorrow.\",\"expected_positive\":false}\n\
             {\"text\":\"香港警務處通知：您涉嫌洗黑錢案，切勿告訴家人並轉入安全戶口。\",\"expected_positive\":true}\n",
        )
        .unwrap();
        let ext_cfg = BenchmarkConfig {
            rigorous: false,
            min_accuracy: 0.99,
            min_precision: 0.99,
            min_recall: 0.99,
            max_latency_ms: 5000.0,
            dataset_dir: Some(tmp_dir.to_string_lossy().into_owned()),
            json_output: true,
        };
        let (_, metrics) = run_benchmark(&ext_cfg).unwrap();
        assert_eq!(metrics[1].total(), 2);
        assert_eq!(metrics[1].accuracy(), 1.0);
        assert_eq!(metrics[3].total(), 2);
        assert_eq!(metrics[3].accuracy(), 1.0);
        assert!(parse_json(&metrics[1].to_json(&ext_cfg)).is_ok());

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn offline_audit_zero_external_deps_and_zero_network_imports() {
        let manifest_dir = env!("CARGO_MANIFEST_DIR");
        let cargo_toml =
            fs::read_to_string(format!("{manifest_dir}/Cargo.toml")).expect("read Cargo.toml");
        let deps_section = cargo_toml
            .split("[dependencies]")
            .nth(1)
            .expect("[dependencies] section");
        for line in deps_section.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if trimmed.starts_with('[') {
                break;
            }
            assert!(
                trimmed.starts_with("verishield-") && trimmed.contains("path ="),
                "Unexpected external dependency in verishield-cli/Cargo.toml: {trimmed}"
            );
        }

        let forbidden_net = concat!("std::", "net");
        for file in ["src/main.rs", "src/benchmark.rs"] {
            let content = fs::read_to_string(format!("{manifest_dir}/{file}")).unwrap();
            assert!(
                !content.contains(forbidden_net),
                "Forbidden network import in {file}"
            );
        }
    }
}
