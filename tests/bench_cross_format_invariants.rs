mod common;

use std::collections::BTreeMap;
use std::process::{Command, Stdio};

use serde_json::Value;
use tempfile::TempDir;

type FindingKey = (String, String, String, Option<usize>);
type FindingMultiset = BTreeMap<FindingKey, usize>;

const FORMATS: &[&str] = &["text", "json", "md", "prompt", "sarif"];

fn build_synthetic_secret() -> String {
    let prefix = ["sk", "live", ""].join("_");
    let tail = ["9Qm7", "Kp2X", "vR8n", "Lw4Z", "tB6c", "Hy3J"].join("");
    format!("{prefix}{tail}")
}

fn build_fixture_repo() -> (TempDir, String) {
    let repo = common::init_repo(false);
    let secret = build_synthetic_secret();

    let cafe_old = concat!(
        "export function évaluerCafé(actif: boolean, pret: boolean): boolean {\n",
        "  if (actif && pret) {\n",
        "    return true;\n",
        "  }\n",
        "  return false;\n",
        "}\n",
    );
    let cafe_new = concat!(
        "export function évaluerCafé(actif: boolean, pret: boolean, seuil: number): boolean {\n",
        "  if (actif || pret) {\n",
        "    return true;\n",
        "  }\n",
        "  return false;\n",
        "}\n",
    );

    let billing_old = concat!(
        "export function totalItems(items: { score: number }[]): { score: number }[] {\n",
        "  return items.sort((a, b) => a.score - b.score);\n",
        "}\n",
    );
    let billing_new = format!(
        "export const STRIPE_API_KEY = \"{secret}\";\n\nexport function totalItems(items: {{ score: number }}[]): {{ score: number }}[] {{\n  return items.toSorted((a, b) => b.score - a.score);\n}}\n"
    );

    let worker_old = concat!(
        "export function syncData(run: () => void): void {\n",
        "  run();\n",
        "}\n",
    );
    let worker_new = concat!(
        "export function syncData(run: () => void): void {\n",
        "  try {\n",
        "    run();\n",
        "  } catch (_err) {\n",
        "  }\n",
        "}\n",
    );

    let wip_old = concat!(
        "export function computeTotal(price: number): number {\n",
        "  return price * 2;\n",
        "}\n",
    );
    let wip_new = concat!(
        "export function computeTotal(price: number): number {\n",
        "  return price * (2 + ;\n",
        "}\n",
    );

    common::commit_files(
        repo.path(),
        &[
            ("src/café.ts", cafe_old),
            ("src/billing.ts", billing_old),
            ("src/worker.ts", worker_old),
            ("src/wip.ts", wip_old),
        ],
        "base",
    );

    common::write_file(repo.path(), "src/café.ts", cafe_new);
    common::write_file(repo.path(), "src/billing.ts", &billing_new);
    common::write_file(repo.path(), "src/worker.ts", worker_new);
    common::write_file(repo.path(), "src/wip.ts", wip_new);
    common::git_ok(repo.path(), &["add", "--all"]);

    (repo, secret)
}

fn push_key(map: &mut FindingMultiset, key: FindingKey) {
    *map.entry(key).or_insert(0) += 1;
}

fn normalize_severity(raw: &str) -> String {
    match raw {
        "High" | "high" | "HIGH" | "error" => "high".to_string(),
        "Medium" | "medium" | "MED" | "warning" => "medium".to_string(),
        "Info" | "info" | "INFO" | "note" => "info".to_string(),
        other => panic!("unexpected severity label: {other:?}"),
    }
}

fn split_loc(loc: &str) -> (String, Option<usize>) {
    if let Some((path, suffix)) = loc.rsplit_once(':')
        && let Ok(line) = suffix.parse::<usize>()
    {
        return (path.to_string(), Some(line));
    }
    (loc.to_string(), None)
}

fn strip_md_inline_code(cell: &str) -> String {
    let trimmed = cell.trim();
    let tick_count = trimmed.bytes().take_while(|&b| b == b'`').count();
    if tick_count > 0 && trimmed.len() >= tick_count * 2 {
        let delim = "`".repeat(tick_count);
        if let Some(inner) = trimmed
            .strip_prefix(&delim)
            .and_then(|s| s.strip_suffix(&delim))
        {
            return inner.trim().to_string();
        }
    }
    trimmed.to_string()
}

fn validate_and_decode_sarif_uri(uri: &str) -> String {
    assert!(!uri.is_empty(), "SARIF artifactLocation.uri is empty");
    assert!(!uri.contains(' '), "raw space in SARIF uri: {uri:?}");
    assert!(!uri.contains('\\'), "raw backslash in SARIF uri: {uri:?}");
    assert!(
        !uri.starts_with('/'),
        "SARIF uri should be relative to %SRCROOT%: {uri:?}"
    );
    let bytes = uri.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' {
            assert!(
                i + 2 < bytes.len(),
                "truncated percent-escape in SARIF uri: {uri:?}"
            );
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                .expect("ASCII percent-escape in SARIF uri");
            let val = u8::from_str_radix(hex, 16)
                .unwrap_or_else(|_| panic!("invalid hex escape %{hex} in SARIF uri: {uri:?}"));
            out.push(val);
            i += 3;
        } else {
            assert!(
                b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'/'),
                "unencoded byte 0x{b:02X} in SARIF uri: {uri:?}"
            );
            out.push(b);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap_or_else(|e| panic!("non-UTF8 decoded SARIF uri {uri:?}: {e}"))
}

fn parse_json_findings(json: &Value) -> FindingMultiset {
    let findings = json["findings"]
        .as_array()
        .expect("json findings must be array");
    let mut map = FindingMultiset::new();
    for f in findings {
        let rule_id = f["rule_id"].as_str().expect("rule_id string").to_string();
        let sev = normalize_severity(f["severity"].as_str().expect("severity string"));
        let path = f["path"].as_str().expect("path string").to_string();
        let line = f["line"].as_u64().map(|n| n as usize);
        push_key(&mut map, (rule_id, sev, path, line));
    }
    map
}

fn validate_and_parse_sarif(sarif: &Value) -> (FindingMultiset, Vec<String>) {
    assert_eq!(sarif["version"].as_str(), Some("2.1.0"));
    let schema = sarif["$schema"]
        .as_str()
        .expect("SARIF $schema must be string");
    assert!(!schema.is_empty(), "SARIF $schema must be non-empty");

    let run = &sarif["runs"][0];
    let rules = run["tool"]["driver"]["rules"]
        .as_array()
        .expect("runs[0].tool.driver.rules must be array");
    assert!(!rules.is_empty(), "SARIF driver.rules must be non-empty");

    assert!(
        run["originalUriBaseIds"]["%SRCROOT%"].is_object(),
        "originalUriBaseIds[\"%SRCROOT%\"] must be an object"
    );

    let results = run["results"]
        .as_array()
        .expect("runs[0].results must be array");
    let mut map = FindingMultiset::new();
    let mut uris = Vec::with_capacity(results.len());

    for res in results {
        let rule_id = res["ruleId"].as_str().expect("SARIF result ruleId");
        let rule_index = res["ruleIndex"].as_u64().expect("SARIF result ruleIndex") as usize;
        assert!(
            rule_index < rules.len(),
            "ruleIndex {rule_index} out of range (len {})",
            rules.len()
        );
        let rule_desc = &rules[rule_index];
        assert_eq!(
            rule_desc["id"].as_str(),
            Some(rule_id),
            "rules[{rule_index}].id must match result ruleId"
        );
        let help_text = rule_desc["help"]["text"]
            .as_str()
            .expect("rules[ruleIndex].help.text must be string");
        assert!(
            !help_text.is_empty(),
            "rules[{rule_index}].help.text must be non-empty"
        );

        let phys = &res["locations"][0]["physicalLocation"];
        let art = &phys["artifactLocation"];
        assert_eq!(art["uriBaseId"].as_str(), Some("%SRCROOT%"));
        let raw_uri = art["uri"].as_str().expect("artifactLocation.uri string");
        let path = validate_and_decode_sarif_uri(raw_uri);
        uris.push(raw_uri.to_string());

        let line = phys
            .get("region")
            .and_then(|r| r.get("startLine"))
            .and_then(Value::as_u64)
            .map(|n| n as usize);

        let fp = res["partialFingerprints"]["primaryLocationLineHash"]
            .as_str()
            .expect("partialFingerprints.primaryLocationLineHash string");
        assert!(
            !fp.is_empty() && fp.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid primaryLocationLineHash: {fp:?}"
        );

        let sev = normalize_severity(res["level"].as_str().expect("SARIF level string"));
        push_key(&mut map, (rule_id.to_string(), sev, path, line));
    }

    (map, uris)
}

fn parse_markdown_findings(md: &str) -> FindingMultiset {
    let mut map = FindingMultiset::new();
    let mut in_table = false;
    for line in md.lines() {
        if line == "### Findings" {
            in_table = true;
            continue;
        }
        if !in_table {
            continue;
        }
        if line.is_empty() || line.starts_with("| Severity |") || line.starts_with("| --- |") {
            continue;
        }
        if !line.starts_with("| ") {
            break;
        }
        let cols: Vec<&str> = line.split(" | ").collect();
        assert!(cols.len() >= 4, "malformed markdown finding row: {line:?}");
        let sev = normalize_severity(&strip_md_inline_code(
            cols[0].strip_prefix("| ").unwrap_or(cols[0]),
        ));
        let rule_id = strip_md_inline_code(cols[1]);
        let loc = strip_md_inline_code(cols[2]);
        let (path, line_no) = split_loc(&loc);
        push_key(&mut map, (rule_id, sev, path, line_no));
    }
    map
}

fn parse_text_findings(text: &str) -> FindingMultiset {
    let mut map = FindingMultiset::new();
    let mut in_findings = false;
    for line in text.lines() {
        if line == "High-Risk Alerts" || line == "Review Signals" {
            in_findings = true;
            continue;
        }
        if line == "Review Queue" {
            break;
        }
        if !in_findings {
            continue;
        }
        let Some(trimmed) = line.strip_prefix("  ") else {
            continue;
        };
        if trimmed.starts_with(' ') {
            continue;
        }
        let (sev_raw, rest) = if let Some(r) = trimmed.strip_prefix("HIGH [") {
            ("HIGH", r)
        } else if let Some(r) = trimmed.strip_prefix("MED  [") {
            ("MED", r)
        } else if let Some(r) = trimmed.strip_prefix("INFO [") {
            ("INFO", r)
        } else {
            continue;
        };
        let (rule_id, after_rule) = rest
            .split_once("] ")
            .unwrap_or_else(|| panic!("malformed text finding line: {line:?}"));
        let (loc, _) = after_rule
            .split_once(" — ")
            .unwrap_or_else(|| panic!("missing em-dash in text finding line: {line:?}"));
        let (path, line_no) = split_loc(loc);
        push_key(
            &mut map,
            (
                rule_id.to_string(),
                normalize_severity(sev_raw),
                path,
                line_no,
            ),
        );
    }
    map
}

fn parse_prompt_findings(prompt: &str) -> (FindingMultiset, usize) {
    let mut map = FindingMultiset::new();
    let mut info_omitted = 0usize;
    let mut current_sev: Option<&str> = None;

    for line in prompt.lines() {
        if let Some(idx) = line.find(" info omitted)") {
            let prefix = &line[..idx];
            if let Some(open) = prefix.rfind('(') {
                let digits = prefix[open + 1..].trim();
                info_omitted = digits
                    .parse::<usize>()
                    .unwrap_or_else(|_| panic!("invalid info omitted count in line: {line:?}"));
            }
        }
        if line.starts_with("High-Risk Alerts (") {
            current_sev = Some("high");
            continue;
        }
        if line.starts_with("Structural Deltas (") {
            current_sev = Some("medium");
            continue;
        }
        let Some(sev) = current_sev else {
            continue;
        };
        let digit_len = line.bytes().take_while(u8::is_ascii_digit).count();
        if digit_len == 0 {
            continue;
        }
        let Some(after_num) = line[digit_len..].strip_prefix(". [") else {
            continue;
        };
        let (meta, after_meta) = after_num
            .split_once("] ")
            .unwrap_or_else(|| panic!("malformed prompt finding line: {line:?}"));
        let rule_id = meta
            .split_once(" | ")
            .map_or(meta, |(id, _)| id)
            .to_string();
        let (loc, _) = after_meta
            .split_once(" — ")
            .unwrap_or_else(|| panic!("missing em-dash in prompt finding line: {line:?}"));
        let (path, line_no) = split_loc(loc);
        push_key(&mut map, (rule_id, sev.to_string(), path, line_no));
    }

    (map, info_omitted)
}

#[test]
fn cross_format_invariants_determinism_sarif_and_no_secret_leak() {
    let (repo, secret) = build_fixture_repo();
    let mut outputs = BTreeMap::new();

    for &fmt in FORMATS {
        let args: Vec<&str> = if fmt == "text" {
            vec!["--staged", "--format", fmt, "--no-color"]
        } else {
            vec!["--staged", "--format", fmt]
        };
        let run1 = common::run_tovmek(repo.path(), &args);
        let run2 = common::run_tovmek(repo.path(), &args);
        assert!(
            run1.status.success(),
            "format {fmt} failed: status={} stderr={}",
            run1.status,
            String::from_utf8_lossy(&run1.stderr)
        );
        assert!(
            run2.status.success(),
            "format {fmt} second run failed: status={} stderr={}",
            run2.status,
            String::from_utf8_lossy(&run2.stderr)
        );
        if fmt == "json" {
            let s1 = std::str::from_utf8(&run1.stdout).expect("json run1 UTF-8");
            let s2 = std::str::from_utf8(&run2.stdout).expect("json run2 UTF-8");
            let mask_timings = |raw: &str| -> String {
                let key = "\"timings\"";
                let pos = raw.find(key).expect("raw JSON missing timings key");
                let rest = &raw[pos + key.len()..];
                let open_rel = rest.find('{').expect("raw JSON timings missing '{'");
                let body_start = pos + key.len() + open_rel + 1;
                let close_rel = raw[body_start..]
                    .find('}')
                    .expect("raw JSON timings missing '}'");
                let body_end = body_start + close_rel;
                let mut masked_body = String::new();
                let bytes = &raw.as_bytes()[body_start..body_end];
                let mut i = 0;
                while i < bytes.len() {
                    let b = bytes[i];
                    if b == b':' {
                        masked_body.push(':');
                        i += 1;
                        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                            masked_body.push(bytes[i] as char);
                            i += 1;
                        }
                        let num_start = i;
                        while i < bytes.len()
                            && (bytes[i].is_ascii_digit()
                                || matches!(bytes[i], b'.' | b'-' | b'+' | b'e' | b'E'))
                        {
                            i += 1;
                        }
                        assert!(i > num_start, "expected numeric timing value in {raw}");
                        masked_body.push_str("<NUM>");
                        continue;
                    }
                    masked_body.push(b as char);
                    i += 1;
                }
                format!("{}{}{}", &raw[..body_start], masked_body, &raw[body_end..])
            };
            assert_eq!(
                mask_timings(s1),
                mask_timings(s2),
                "non-deterministic raw JSON output/key order (excluding timings)"
            );
            let mut j1: Value = serde_json::from_str(s1).expect("valid JSON run1");
            let mut j2: Value = serde_json::from_str(s2).expect("valid JSON run2");
            for (label, doc) in [("run1", &mut j1), ("run2", &mut j2)] {
                let timings = doc
                    .as_object_mut()
                    .expect("json root must be object")
                    .remove("timings")
                    .unwrap_or_else(|| panic!("{label} missing timings object"));
                let tobj = timings.as_object().expect("timings must be object");
                for key in ["ingest_ms", "diff_ms", "parse_ms", "analyze_ms", "total_ms"] {
                    assert!(
                        tobj.get(key).is_some_and(Value::is_number),
                        "{label} missing numeric timings.{key}"
                    );
                }
            }
            assert_eq!(j1, j2, "non-deterministic JSON output (excluding timings)");
        } else {
            assert_eq!(
                run1.stdout, run2.stdout,
                "non-deterministic stdout bytes for format {fmt}"
            );
        }
        assert_eq!(
            run1.stderr, run2.stderr,
            "non-deterministic stderr bytes for format {fmt}"
        );

        let stdout = String::from_utf8(run1.stdout)
            .unwrap_or_else(|e| panic!("format {fmt} stdout not UTF-8: {e}"));
        let stderr = String::from_utf8(run1.stderr)
            .unwrap_or_else(|e| panic!("format {fmt} stderr not UTF-8: {e}"));
        assert!(
            !stdout.contains(&secret),
            "raw secret leaked in {fmt} stdout"
        );
        assert!(
            !stderr.contains(&secret),
            "raw secret leaked in {fmt} stderr"
        );
        outputs.insert(fmt, stdout);
    }

    let json: Value = serde_json::from_str(&outputs["json"]).expect("valid JSON output");
    let json_findings = json["findings"]
        .as_array()
        .expect("json findings must be array");
    let summary = &json["summary"];
    assert_eq!(
        json_findings.len(),
        summary["alerts_high"].as_u64().expect("alerts_high") as usize
            + summary["signals_medium"].as_u64().expect("signals_medium") as usize
            + summary["signals_info"].as_u64().expect("signals_info") as usize
    );

    for required_rule in [
        "public-api-changed",
        "condition-inverted",
        "data-selection-changed",
        "empty-error-swallow",
        "verified-secret",
        "syntax-error",
    ] {
        assert!(
            json_findings
                .iter()
                .any(|f| f["rule_id"].as_str() == Some(required_rule)),
            "expected rule {required_rule} in fixture findings: {json_findings:?}"
        );
    }

    assert!(
        json_findings.iter().any(|f| {
            f["rule_id"].as_str() == Some("condition-inverted")
                && f["path"].as_str() == Some("src/café.ts")
                && f["symbol"].as_str() == Some("évaluerCafé")
                && f["context"]["suggested_check"]
                    .as_str()
                    .is_some_and(|s| s.starts_with("Try ") && s.contains("changes from "))
        }),
        "expected condition-inverted with concrete witness on src/café.ts:évaluerCafé"
    );
    assert!(
        json_findings.iter().any(|f| {
            f["rule_id"].as_str() == Some("verified-secret")
                && f["evidence"]
                    .as_str()
                    .is_some_and(|ev| ev.contains("...") && !ev.contains(&secret))
        }),
        "expected redacted verified-secret evidence"
    );

    let json_set = parse_json_findings(&json);
    let sarif: Value = serde_json::from_str(&outputs["sarif"]).expect("valid SARIF JSON");
    let (sarif_set, sarif_uris) = validate_and_parse_sarif(&sarif);
    let md_set = parse_markdown_findings(&outputs["md"]);
    let text_set = parse_text_findings(&outputs["text"]);
    let (prompt_set, prompt_info_omitted) = parse_prompt_findings(&outputs["prompt"]);

    assert_eq!(sarif_set, json_set, "SARIF findings diverged from JSON");
    assert_eq!(md_set, json_set, "Markdown findings diverged from JSON");
    assert_eq!(text_set, json_set, "Text findings diverged from JSON");

    let expected_info_count: usize = json_set
        .iter()
        .filter(|((_, sev, _, _), _)| sev == "info")
        .map(|(_, &cnt)| cnt)
        .sum();
    let expected_prompt_set: FindingMultiset = json_set
        .iter()
        .filter(|((_, sev, _, _), _)| sev != "info")
        .map(|(k, &cnt)| (k.clone(), cnt))
        .collect();
    assert_eq!(
        prompt_info_omitted, expected_info_count,
        "prompt info omitted count mismatch"
    );
    assert_eq!(
        prompt_set, expected_prompt_set,
        "Prompt non-info findings diverged from JSON"
    );

    assert!(
        sarif_uris.iter().any(|u| u == "src/caf%C3%A9.ts"),
        "expected percent-encoded Unicode URI in SARIF, got: {sarif_uris:?}"
    );
    for fmt in ["text", "md", "prompt"] {
        assert!(
            outputs[fmt].contains("src/café.ts"),
            "expected UTF-8 path src/café.ts in {fmt} output"
        );
    }
    assert!(
        outputs["prompt"].contains("Warning: syntax errors prevented full parsing")
            && outputs["prompt"].contains("src/wip.ts:"),
        "expected syntax error warning for src/wip.ts in prompt output"
    );
}

#[test]
fn check_json_broken_pipe_preserves_exit_code_1() {
    let (repo, _) = build_fixture_repo();
    let mut child = Command::new(env!("CARGO_BIN_EXE_tovmek"))
        .current_dir(repo.path())
        .args(["check", "--staged", "--format", "json", "--fail-on", "high"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn tovmek check");

    drop(child.stdout.take());
    let output = child.wait_with_output().expect("wait for tovmek check");
    assert_eq!(
        output.status.code(),
        Some(1),
        "expected exit code 1 under BrokenPipe, got {:?}; stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
}
