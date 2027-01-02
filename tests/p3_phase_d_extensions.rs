mod common;

use serde_json::{Value, json};

use common::{commit_files, init_repo, run_tovmek, write_file};

fn check_json(repo: &std::path::Path, args: &[&str]) -> (Option<i32>, String, Value) {
    let out = run_tovmek(repo, args);
    let code = out.status.code();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let json: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid json (status={code:?}): {e}\nstdout={}\nstderr={stderr}",
            String::from_utf8_lossy(&out.stdout)
        )
    });
    (code, stderr, json)
}

fn count_rule(json: &Value, rule_id: &str, severity: &str, path: &str) -> usize {
    json["findings"]
        .as_array()
        .expect("findings array")
        .iter()
        .filter(|f| f["rule_id"] == rule_id && f["severity"] == severity && f["path"] == path)
        .count()
}

fn has_any_rule(json: &Value, rule_id: &str) -> bool {
    json["findings"]
        .as_array()
        .expect("findings array")
        .iter()
        .any(|f| f["rule_id"] == rule_id)
}

#[test]
fn sec14_unsafe_eval_and_deserialization_recall_and_safe_controls() {
    // 1. Positive High alerts across TS, Python, PHP, Ruby, and C#.
    let pos_cases = [
        (
            "ts-eval",
            "src/dyn.ts",
            "export function run(code: string) { return 1; }\n",
            "export function run(code: string) { return eval(code); }\n",
            "unsafe-eval-added",
            1,
        ),
        (
            "ts-new-function",
            "src/fn.ts",
            "export function build(body: string) { return null; }\n",
            "export function build(body: string) { return new Function('x', body); }\n",
            "unsafe-eval-added",
            1,
        ),
        (
            "py-eval",
            "src/ev.py",
            "def run(code):\n    return 1\n",
            "def run(code):\n    return eval(code)\n",
            "unsafe-eval-added",
            1,
        ),
        (
            "py-exec",
            "src/ex.py",
            "def run(code):\n    return 1\n",
            "def run(code):\n    exec(code)\n",
            "unsafe-eval-added",
            1,
        ),
        (
            "py-pickle",
            "src/pk.py",
            "import pickle\ndef load(data):\n    return data\n",
            "import pickle\ndef load(data):\n    return pickle.loads(data)\n",
            "unsafe-deserialization-added",
            1,
        ),
        (
            "py-yaml",
            "src/ym.py",
            "import yaml\ndef load(raw):\n    return raw\n",
            "import yaml\ndef load(raw):\n    return yaml.load(raw)\n",
            "unsafe-deserialization-added",
            1,
        ),
        (
            "php-eval",
            "src/ev.php",
            "<?php\nfunction run($code) { return 1; }\n",
            "<?php\nfunction run($code) { return eval($code); }\n",
            "unsafe-eval-added",
            1,
        ),
        (
            "php-unserialize",
            "src/us.php",
            "<?php\nfunction load($raw) { return $raw; }\n",
            "<?php\nfunction load($raw) { return unserialize($raw); }\n",
            "unsafe-deserialization-added",
            1,
        ),
        (
            "ruby-eval",
            "src/ev.rb",
            "def run(code)\n  1\nend\n",
            "def run(code)\n  eval(code)\nend\n",
            "unsafe-eval-added",
            1,
        ),
        (
            "ruby-marshal",
            "src/ms.rb",
            "def load(raw)\n  raw\nend\n",
            "def load(raw)\n  Marshal.load(raw)\nend\n",
            "unsafe-deserialization-added",
            1,
        ),
        (
            "ruby-yaml",
            "src/ym.rb",
            "def load(raw)\n  raw\nend\n",
            "def load(raw)\n  YAML.load(raw)\nend\n",
            "unsafe-deserialization-added",
            1,
        ),
        (
            "cs-binary-formatter-dedup",
            "src/Ser.cs",
            "class Ser { object Load(object stream) { return stream; } }\n",
            "class Ser { object Load(object stream) { return new BinaryFormatter().Deserialize(stream); } }\n",
            "unsafe-deserialization-added",
            1,
        ),
    ];

    for (label, path, old_src, new_src, rule_id, expected_count) in pos_cases {
        let repo = init_repo(false);
        commit_files(repo.path(), &[(path, old_src)], "base");
        write_file(repo.path(), path, new_src);
        let (code, _stderr, json) = check_json(
            repo.path(),
            &["check", "--format", "json", "--fail-on", "high"],
        );
        assert_eq!(code, Some(1), "{label}: expected exit 1: {json}");
        assert_eq!(
            count_rule(&json, rule_id, "High", path),
            expected_count,
            "{label}: expected {expected_count} High {rule_id}: {json}"
        );
    }

    // 2. Negative safe controls (0 unsafe-eval-added / unsafe-deserialization-added).
    let safe_cases = [
        (
            "ts-static-new-function",
            "src/safe.ts",
            "export function g() { return null; }\n",
            "export function g() { return new Function('return this'); }\n",
        ),
        (
            "py-method-exec",
            "src/safe.py",
            "def run(obj, cmd):\n    return None\n",
            "def run(obj, cmd):\n    return obj.exec(cmd)\n",
        ),
        (
            "py-yaml-safe-load",
            "src/safe.py",
            "import yaml\ndef load(raw):\n    return raw\n",
            "import yaml\ndef load(raw):\n    return yaml.safe_load(raw)\n",
        ),
        (
            "py-yaml-safe-loader",
            "src/safe.py",
            "import yaml\ndef load(raw):\n    return raw\n",
            "import yaml\ndef load(raw):\n    return yaml.load(raw, Loader=yaml.SafeLoader)\n",
        ),
        (
            "php-unserialize-no-classes",
            "src/safe.php",
            "<?php\nfunction load($raw) { return $raw; }\n",
            "<?php\nfunction load($raw) { return unserialize($raw, ['allowed_classes' => false]); }\n",
        ),
        (
            "ruby-block-instance-eval",
            "src/safe.rb",
            "def run(obj, x)\n  x\nend\n",
            "def run(obj, x)\n  obj.instance_eval { x + 1 }\nend\n",
        ),
        (
            "ruby-yaml-safe-load",
            "src/safe.rb",
            "def load(raw)\n  raw\nend\n",
            "def load(raw)\n  YAML.safe_load(raw)\nend\n",
        ),
    ];

    for (label, path, old_src, new_src) in safe_cases {
        let repo = init_repo(false);
        commit_files(repo.path(), &[(path, old_src)], "base");
        write_file(repo.path(), path, new_src);
        let (code, _stderr, json) = check_json(
            repo.path(),
            &["check", "--format", "json", "--fail-on", "high"],
        );
        assert_eq!(code, Some(0), "{label}: expected exit 0: {json}");
        assert!(
            !has_any_rule(&json, "unsafe-eval-added")
                && !has_any_rule(&json, "unsafe-deserialization-added"),
            "{label}: safe control triggered SEC-14 alert: {json}"
        );
    }

    // 3. Wildcard ignore cannot silence unsafe-eval-added or unsafe-deserialization-added; explicit ID can.
    let ig_repo = init_repo(false);
    commit_files(
        ig_repo.path(),
        &[
            ("src/a.ts", "export function f(x: string) { return 1; }\n"),
            ("src/b.py", "import pickle\ndef g(b):\n    return b\n"),
        ],
        "base",
    );
    write_file(
        ig_repo.path(),
        "src/a.ts",
        "export function f(x: string) {\n  // tovmek-ignore: *\n  return eval(x);\n}\n",
    );
    write_file(
        ig_repo.path(),
        "src/b.py",
        "import pickle\ndef g(b):\n    # tovmek-ignore: *\n    return pickle.loads(b)\n",
    );
    let (code, _stderr, json) = check_json(
        ig_repo.path(),
        &["check", "--format", "json", "--fail-on", "high"],
    );
    assert_eq!(code, Some(1), "wildcard must not suppress SEC-14: {json}");
    assert_eq!(
        count_rule(&json, "unsafe-eval-added", "High", "src/a.ts"),
        1
    );
    assert_eq!(
        count_rule(&json, "unsafe-deserialization-added", "High", "src/b.py"),
        1
    );

    write_file(
        ig_repo.path(),
        "src/a.ts",
        "export function f(x: string) {\n  // tovmek-ignore: unsafe-eval-added\n  return eval(x);\n}\n",
    );
    let (_c2, _s2, json2) = check_json(
        ig_repo.path(),
        &["check", "--format", "json", "--fail-on", "high"],
    );
    assert_eq!(
        count_rule(&json2, "unsafe-eval-added", "High", "src/a.ts"),
        0,
        "explicit ignore must suppress unsafe-eval-added: {json2}"
    );
}

#[test]
fn baseline_ratchet_multiset_and_tamper_guardrails() {
    let repo = init_repo(false);
    commit_files(
        repo.path(),
        &[("src/app.ts", "export function run() {\n  doWork();\n}\n")],
        "base",
    );
    write_file(
        repo.path(),
        "src/app.ts",
        "export function run() {\n  try {\n    doWork();\n  } catch (e) {}\n}\n",
    );

    // Write baseline from non-check command (exit 0).
    let write_out = run_tovmek(repo.path(), &["--write-baseline", "tovmek-baseline.json"]);
    assert_eq!(
        write_out.status.code(),
        Some(0),
        "write-baseline failed: stderr={}",
        String::from_utf8_lossy(&write_out.stderr)
    );
    let (code, _stderr, json) = check_json(
        repo.path(),
        &[
            "check",
            "--baseline",
            "tovmek-baseline.json",
            "--format",
            "json",
        ],
    );
    assert_eq!(code, Some(0), "baselined debt must exit 0: {json}");
    assert_eq!(json["summary"]["alerts_high"], 0);
    assert_eq!(json["summary"]["baseline_suppressed"], 1);

    // Adding a 2nd identical empty-error-swallow exceeds multiset budget (count=1).
    write_file(
        repo.path(),
        "src/app.ts",
        "export function run() {\n  try {\n    doWork();\n  } catch (e) {}\n  try {\n    doWork();\n  } catch (e) {}\n}\n",
    );
    let (code2, _s2, json2) = check_json(
        repo.path(),
        &[
            "check",
            "--baseline",
            "tovmek-baseline.json",
            "--format",
            "json",
        ],
    );
    assert_eq!(code2, Some(1), "2nd identical swallow must fail: {json2}");
    assert_eq!(json2["summary"]["alerts_high"], 1);
    assert_eq!(json2["summary"]["baseline_suppressed"], 1);

    // verified-secret and merge-conflict-marker are never baselined or suppressed.
    let fake_token = format!("{}{}", "ghp_", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789");
    let conflict_open = "<".repeat(7);
    let conflict_sep = "=".repeat(7);
    let conflict_close = ">".repeat(7);
    write_file(
        repo.path(),
        "src/leak.ts",
        &format!(
            "export const tok = '{fake_token}';\n{conflict_open} HEAD\nconst x = 1;\n{conflict_sep}\nconst x = 2;\n{conflict_close} feat\n"
        ),
    );
    let wb2 = run_tovmek(repo.path(), &["--write-baseline", "tovmek-baseline.json"]);
    assert_eq!(wb2.status.code(), Some(0));
    let raw_baseline =
        std::fs::read_to_string(repo.path().join("tovmek-baseline.json")).expect("read baseline");
    assert!(
        !raw_baseline.contains("verified-secret")
            && !raw_baseline.contains("merge-conflict-marker"),
        "write-baseline must exclude secrets and merge conflicts: {raw_baseline}"
    );
    // Inject both into baseline manually and confirm apply_baseline still rejects suppression.
    let mut parsed: Value = serde_json::from_str(&raw_baseline).expect("baseline json");
    let entries = parsed["entries"].as_array_mut().expect("entries array");
    for rule_id in ["verified-secret", "merge-conflict-marker"] {
        let fp = format!(
            "{:016x}",
            tovmek::ir::fnv1a_64_str(&format!("{rule_id}\0src/leak.ts\0\0"))
        );
        entries.push(json!({
            "rule_id": rule_id,
            "path": "src/leak.ts",
            "fingerprint": fp,
            "count": 5
        }));
    }
    write_file(
        repo.path(),
        "tovmek-baseline.json",
        &serde_json::to_string_pretty(&parsed).expect("serialize"),
    );
    let (code3, _s3, json3) = check_json(
        repo.path(),
        &[
            "check",
            "--baseline",
            "tovmek-baseline.json",
            "--format",
            "json",
        ],
    );
    assert_eq!(code3, Some(1), "secret & conflict must fail: {json3}");
    assert!(has_any_rule(&json3, "verified-secret"));
    assert!(has_any_rule(&json3, "merge-conflict-marker"));

    // Custom-named baseline file modified in working tree emits sensitive-surface-touched
    // and cannot suppress itself.
    let tamper_repo = init_repo(false);
    let self_fp = format!(
        "{:016x}",
        tovmek::ir::fnv1a_64_str("sensitive-surface-touched\0ci/debt.json\0\0")
    );
    let initial_debt = serde_json::to_string_pretty(&json!({
        "schema_version": 1,
        "entries": []
    }))
    .expect("serialize initial");
    commit_files(
        tamper_repo.path(),
        &[("ci/debt.json", &format!("{initial_debt}\n"))],
        "base",
    );
    let modified_debt = serde_json::to_string_pretty(&json!({
        "schema_version": 1,
        "entries": [{
            "rule_id": "sensitive-surface-touched",
            "path": "ci/debt.json",
            "fingerprint": self_fp,
            "count": 10
        }]
    }))
    .expect("serialize modified");
    write_file(
        tamper_repo.path(),
        "ci/debt.json",
        &format!("{modified_debt}\n"),
    );
    let (code4, _s4, json4) = check_json(
        tamper_repo.path(),
        &["--baseline", "ci/debt.json", "--format", "json"],
    );
    assert_eq!(code4, Some(0));
    assert_eq!(
        count_rule(
            &json4,
            "sensitive-surface-touched",
            "Medium",
            "ci/debt.json"
        ),
        1,
        "custom baseline edit must emit sensitive-surface-touched and resist self-suppression: {json4}"
    );
}

#[test]
fn compression_stats_stderr_and_json_integrity() {
    let repo = init_repo(false);
    commit_files(
        repo.path(),
        &[(
            "src/calc.ts",
            "export function add(a: number, b: number) { return a + b; }\n",
        )],
        "base",
    );

    // Empty diff -> finite 0.0% (1.0x), no NaN/Inf.
    let (_ec, empty_stderr, empty_json) = check_json(repo.path(), &["--format", "json", "--stats"]);
    assert_eq!(empty_json["summary"]["files_total"], 0);
    assert!(
        empty_stderr.contains("stats: raw_diff=0B (~0 tok) prompt=")
            && empty_stderr.contains("saved=0.0% (1.0x)"),
        "unexpected empty stats stderr: {empty_stderr}"
    );
    assert!(!empty_stderr.contains("NaN") && !empty_stderr.contains("inf"));

    // Real diff -> valid JSON stdout, formatted stats on stderr with raw_diff > 0.
    write_file(
        repo.path(),
        "src/calc.ts",
        "export function add(a: number, b: number) { return a - b; }\n",
    );
    let (code, stderr, json) = check_json(repo.path(), &["--format", "json", "--stats"]);
    assert_eq!(code, Some(0));
    assert_eq!(json["schema_version"], 1);
    let line = stderr
        .lines()
        .find(|l| l.starts_with("stats: raw_diff="))
        .unwrap_or_else(|| panic!("missing stats line in stderr: {stderr}"));
    let raw_bytes: usize = line
        .strip_prefix("stats: raw_diff=")
        .and_then(|rest| rest.split('B').next())
        .and_then(|num| num.parse().ok())
        .unwrap_or(0);
    assert!(raw_bytes > 0, "expected raw_diff > 0B: {line}");
    assert!(
        line.contains(" tok) prompt=") && line.contains(" saved=") && line.contains("x)"),
        "unexpected stats format: {line}"
    );
    assert!(!line.contains("NaN") && !line.contains("inf"));
}

#[cfg(feature = "mcp")]
#[test]
fn mcp_stdio_end_to_end() {
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Command, Stdio};

    let repo = init_repo(false);
    commit_files(
        repo.path(),
        &[(
            "src/ev.ts",
            "export function run(x: string) { return 1; }\n",
        )],
        "base",
    );
    write_file(
        repo.path(),
        "src/ev.ts",
        "export function run(x: string) { return eval(x); }\n",
    );

    let mut child = Command::new(env!("CARGO_BIN_EXE_tovmek"))
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn tovmek mcp");

    let mut stdin = child.stdin.take().expect("piped stdin");
    let stdout = child.stdout.take().expect("piped stdout");
    let reader = BufReader::new(stdout);

    let requests = [
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": { "name": "test", "version": "1.0" }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }),
        json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }),
        json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" }),
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "explain_finding",
                "arguments": { "rule_id": "unsafe-eval-added" }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "explain_finding",
                "arguments": { "rule_id": "no-such-rule" }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "list_rules",
                "arguments": {}
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "list_rules",
                "arguments": { "severity": "High" }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "name": "analyze_diff",
                "arguments": {
                    "repo": repo.path().to_string_lossy(),
                    "format": "prompt",
                    "include_stats": true
                }
            }
        }),
    ];

    for req in &requests {
        writeln!(stdin, "{}", serde_json::to_string(req).expect("encode req"))
            .expect("write request");
    }
    stdin.flush().expect("flush stdin");
    drop(stdin);

    let responses: Vec<Value> = reader
        .lines()
        .map(|l| {
            let line = l.expect("read stdout line");
            serde_json::from_str::<Value>(&line)
                .unwrap_or_else(|e| panic!("non-JSON stdout line ({e}): {line}"))
        })
        .collect();
    let status = child.wait().expect("wait mcp process");
    assert!(status.success(), "mcp exited with {status}");
    assert_eq!(responses.len(), 8, "notification must not emit a response");

    assert_eq!(responses[0]["id"], 1);
    assert_eq!(responses[0]["result"]["protocolVersion"], "2024-11-05");
    assert_eq!(responses[1]["id"], 2);
    assert_eq!(responses[1]["result"], json!({}));

    let tools = responses[2]["result"]["tools"]
        .as_array()
        .expect("tools array");
    assert_eq!(tools.len(), 3);
    for t in tools {
        assert_eq!(t["annotations"]["readOnlyHint"], true);
    }

    let exp_ok: Value = serde_json::from_str(
        responses[3]["result"]["content"][0]["text"]
            .as_str()
            .expect("explain text"),
    )
    .expect("explain JSON");
    assert_eq!(exp_ok["id"], "unsafe-eval-added");
    assert_eq!(exp_ok["allows_wildcard_ignore"], false);
    assert_eq!(responses[4]["result"]["isError"], true);

    let all_rules: Value = serde_json::from_str(
        responses[5]["result"]["content"][0]["text"]
            .as_str()
            .expect("list_rules text"),
    )
    .expect("all rules JSON");
    assert_eq!(all_rules.as_array().expect("array").len(), 33);
    let high_rules: Value = serde_json::from_str(
        responses[6]["result"]["content"][0]["text"]
            .as_str()
            .expect("list_rules high text"),
    )
    .expect("high rules JSON");
    assert_eq!(high_rules.as_array().expect("array").len(), 19);

    assert_eq!(responses[7]["result"]["isError"], false);
    let analysis_text = responses[7]["result"]["content"][0]["text"]
        .as_str()
        .expect("analysis text");
    assert!(
        analysis_text.contains("unsafe-eval-added"),
        "{analysis_text}"
    );
    assert!(
        analysis_text.contains("stats: raw_diff="),
        "{analysis_text}"
    );
}

#[test]
fn phase_d_goldfish_bypasses_baseline_ignore_and_scoping_regressions() {
    // 1. --baseline and --write-baseline are mutually exclusive (exit 2).
    let conflict_repo = init_repo(false);
    commit_files(
        conflict_repo.path(),
        &[("src/a.ts", "export const a = 1;\n")],
        "base",
    );
    let conflict_out = run_tovmek(
        conflict_repo.path(),
        &[
            "check",
            "--baseline",
            "b.json",
            "--write-baseline",
            "b.json",
        ],
    );
    assert_eq!(
        conflict_out.status.code(),
        Some(2),
        "expected clap conflict exit 2, stderr={}",
        String::from_utf8_lossy(&conflict_out.stderr)
    );

    // 2. [paths].ignore = ["*.json"] cannot hide tovmek-baseline.json or active --baseline edits.
    let ig_repo = init_repo(false);
    commit_files(
        ig_repo.path(),
        &[
            (".tovmek.toml", "[paths]\nignore = [\"*.json\"]\n"),
            (
                "tovmek-baseline.json",
                "{\"schema_version\":1,\"entries\":[]}\n",
            ),
            ("ci/debt.json", "{\"schema_version\":1,\"entries\":[]}\n"),
        ],
        "base",
    );
    write_file(
        ig_repo.path(),
        "tovmek-baseline.json",
        "{\"schema_version\":1,\"entries\":[\n]}\n",
    );
    write_file(
        ig_repo.path(),
        "ci/debt.json",
        "{\"schema_version\":1,\"entries\":[\n]}\n",
    );
    let (ig_code, _ig_err, ig_json) = check_json(
        ig_repo.path(),
        &["--baseline", "ci/debt.json", "--format", "json"],
    );
    assert_eq!(ig_code, Some(0));
    assert_eq!(
        count_rule(
            &ig_json,
            "sensitive-surface-touched",
            "Medium",
            "tovmek-baseline.json"
        ),
        1,
        "ignored *.json must not hide tovmek-baseline.json: {ig_json}"
    );
    assert_eq!(
        count_rule(
            &ig_json,
            "sensitive-surface-touched",
            "Medium",
            "ci/debt.json"
        ),
        1,
        "ignored *.json must not hide active --baseline ci/debt.json: {ig_json}"
    );

    // 3. SEC-14 positive regressions (PHP bypasses, TS indirect/global/self, Py aliases/YAML, Ruby YAML/eval, C# BF).
    let pos_cases = [
        (
            "php-uppercase-allowed-classes",
            "src/u.php",
            "<?php\nfunction load($raw) { return $raw; }\n",
            "<?php\nfunction load($raw) { return unserialize($raw, ['ALLOWED_CLASSES' => false]); }\n",
            "unsafe-deserialization-added",
        ),
        (
            "php-duplicate-allowed-classes-last-wins",
            "src/u.php",
            "<?php\nfunction load($raw) { return $raw; }\n",
            "<?php\nfunction load($raw) { return unserialize($raw, ['allowed_classes' => false, 'allowed_classes' => true]); }\n",
            "unsafe-deserialization-added",
        ),
        (
            "php-unpacking-after-allowed-classes",
            "src/u.php",
            "<?php\nfunction load($raw, $opts) { return $raw; }\n",
            "<?php\nfunction load($raw, $opts) { return unserialize($raw, ['allowed_classes' => false, ...$opts]); }\n",
            "unsafe-deserialization-added",
        ),
        (
            "ts-indirect-eval",
            "src/e.ts",
            "export function run(code: string) { return 1; }\n",
            "export function run(code: string) { return (0, eval)(code); }\n",
            "unsafe-eval-added",
        ),
        (
            "ts-global-eval",
            "src/e.ts",
            "export function run(code: string) { return 1; }\n",
            "export function run(code: string) { return global.eval(code); }\n",
            "unsafe-eval-added",
        ),
        (
            "ts-self-eval",
            "src/e.ts",
            "export function run(code: string) { return 1; }\n",
            "export function run(code: string) { return self.eval(code); }\n",
            "unsafe-eval-added",
        ),
        (
            "ts-new-global-function",
            "src/e.ts",
            "export function build(body: string) { return null; }\n",
            "export function build(body: string) { return new global.Function('x', body); }\n",
            "unsafe-eval-added",
        ),
        (
            "py-pickle-alias",
            "src/p.py",
            "import pickle as p\ndef load(data):\n    return data\n",
            "import pickle as p\ndef load(data):\n    return p.loads(data)\n",
            "unsafe-deserialization-added",
        ),
        (
            "py-yaml-load-all",
            "src/p.py",
            "import yaml\ndef load(raw):\n    return raw\n",
            "import yaml\ndef load(raw):\n    return list(yaml.load_all(raw))\n",
            "unsafe-deserialization-added",
        ),
        (
            "py-yaml-unsafe-load",
            "src/p.py",
            "import yaml\ndef load(raw):\n    return raw\n",
            "import yaml\ndef load(raw):\n    return yaml.unsafe_load(raw)\n",
            "unsafe-deserialization-added",
        ),
        (
            "py-yaml-unsafe-load-all",
            "src/p.py",
            "import yaml\ndef load(raw):\n    return raw\n",
            "import yaml\ndef load(raw):\n    return list(yaml.unsafe_load_all(raw))\n",
            "unsafe-deserialization-added",
        ),
        (
            "py-yaml-full-load",
            "src/p.py",
            "import yaml\ndef load(raw):\n    return raw\n",
            "import yaml\ndef load(raw):\n    return yaml.full_load(raw)\n",
            "unsafe-deserialization-added",
        ),
        (
            "py-yaml-full-load-all",
            "src/p.py",
            "import yaml\ndef load(raw):\n    return raw\n",
            "import yaml\ndef load(raw):\n    return list(yaml.full_load_all(raw))\n",
            "unsafe-deserialization-added",
        ),
        (
            "rb-psych-load",
            "src/r.rb",
            "def load(raw)\n  raw\nend\n",
            "def load(raw)\n  Psych.load(raw)\nend\n",
            "unsafe-deserialization-added",
        ),
        (
            "rb-yaml-load-file",
            "src/r.rb",
            "def load(path)\n  path\nend\n",
            "def load(path)\n  YAML.load_file(path)\nend\n",
            "unsafe-deserialization-added",
        ),
        (
            "rb-yaml-load-stream",
            "src/r.rb",
            "def load(raw)\n  raw\nend\n",
            "def load(raw)\n  YAML.load_stream(raw)\nend\n",
            "unsafe-deserialization-added",
        ),
        (
            "rb-instance-eval-var",
            "src/r.rb",
            "def run(obj, code)\n  code\nend\n",
            "def run(obj, code)\n  obj.instance_eval(code)\nend\n",
            "unsafe-eval-added",
        ),
        (
            "rb-class-eval-var",
            "src/r.rb",
            "def run(cls, code)\n  code\nend\n",
            "def run(cls, code)\n  cls.class_eval(code)\nend\n",
            "unsafe-eval-added",
        ),
        (
            "rb-module-eval-var",
            "src/r.rb",
            "def run(mod, code)\n  code\nend\n",
            "def run(mod, code)\n  mod.module_eval(code)\nend\n",
            "unsafe-eval-added",
        ),
        (
            "cs-bf-alias-copy",
            "src/S.cs",
            "class S { BinaryFormatter bf; object Load(object s) { return s; } }\n",
            "class S { BinaryFormatter bf; object Load(object s) { var copy = bf; return copy.Deserialize(s); } }\n",
            "unsafe-deserialization-added",
        ),
        (
            "cs-bf-param-shadow-this-field",
            "src/S.cs",
            "class S { BinaryFormatter _bf; object Load(string _bf, object s) { return s; } }\n",
            "class S { BinaryFormatter _bf; object Load(string _bf, object s) { return this._bf.Deserialize(s); } }\n",
            "unsafe-deserialization-added",
        ),
    ];
    for (label, path, old_src, new_src, rule_id) in pos_cases {
        let repo = init_repo(false);
        commit_files(repo.path(), &[(path, old_src)], "base");
        write_file(repo.path(), path, new_src);
        let (code, _stderr, json) = check_json(
            repo.path(),
            &["check", "--format", "json", "--fail-on", "high"],
        );
        assert_eq!(code, Some(1), "{label}: expected exit 1: {json}");
        assert_eq!(
            count_rule(&json, rule_id, "High", path),
            1,
            "{label}: expected 1 High {rule_id}: {json}"
        );
    }

    // 4. C# scoping negative controls (0 false positives).
    let cs_safe_cases = [
        (
            "cs-uninit-local-shadows-bf-field",
            "class S { BinaryFormatter bf; object Load(object s) { string bf; return bf.Deserialize(s); } }\n",
        ),
        (
            "cs-lambda-param-shadows-bf-field",
            "class S { BinaryFormatter bf; void Run() { var fn = (string bf, object s) => bf.Deserialize(s); } }\n",
        ),
        (
            "cs-implicit-lambda-param-shadows-bf-field",
            "class S { BinaryFormatter bf; void Run() { var fn = bf => bf.Deserialize(null); } }\n",
        ),
        (
            "cs-local-fn-param-shadows-bf-field",
            "class S { BinaryFormatter bf; object Run(object s) { object Inner(string bf) { return bf.Deserialize(s); } return Inner(\"\"); } }\n",
        ),
        (
            "cs-bf-param-does-not-taint-this-field",
            "class S { object bf; object Load(BinaryFormatter bf, object s) { return this.bf.Deserialize(s); } }\n",
        ),
    ];
    for (label, new_src) in cs_safe_cases {
        let repo = init_repo(false);
        commit_files(
            repo.path(),
            &[("src/S.cs", "class S { object bf; }\n")],
            "base",
        );
        write_file(repo.path(), "src/S.cs", new_src);
        let (code, _stderr, json) = check_json(
            repo.path(),
            &["check", "--format", "json", "--fail-on", "high"],
        );
        assert_eq!(code, Some(0), "{label}: expected exit 0: {json}");
        assert!(
            !has_any_rule(&json, "unsafe-deserialization-added"),
            "{label}: unexpected unsafe-deserialization-added: {json}"
        );
    }
}
