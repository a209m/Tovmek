use std::fs;
use std::path::Path;
use std::process::Command;

use tempfile::TempDir;
use tovmek::analyze;
use tovmek::ingest::DiffTarget;
use tovmek::report::{
    SARIF_SCHEMA_URI, SARIF_VERSION, render_json, render_markdown, render_prompt, render_sarif,
    render_text,
};

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn init_repo() -> TempDir {
    let dir = TempDir::new().expect("tempdir");
    git(dir.path(), &["init", "-b", "main"]);
    git(dir.path(), &["config", "user.email", "test@example.com"]);
    git(dir.path(), &["config", "user.name", "Test"]);
    dir
}

fn write_file(root: &Path, rel: &str, content: &str) {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).expect("mkdir");
    }
    fs::write(full, content).expect("write");
}

fn commit_all(root: &Path, msg: &str) {
    git(root, &["add", "-A"]);
    git(root, &["commit", "-m", msg]);
}

#[test]
fn rich_finding_context_for_guard_and_condition_rules() {
    let repo = init_repo();
    let root = repo.path();

    write_file(
        root,
        "src/rules_demo.ts",
        r#"export function checkGuard(input: { ready: boolean }): boolean {
  if (!input.ready) {
    return false;
  }
  return true;
}

export function checkInvert(flag: boolean): boolean {
  if (flag) {
    return false;
  }
  return true;
}

export function checkReplace(isAdmin: boolean, isStaff: boolean): boolean {
  if (isAdmin) {
    return true;
  }
  return isStaff;
}

export function checkThreshold(count: number): boolean {
  if (count > 8) {
    return false;
  }
  return true;
}
"#,
    );
    commit_all(root, "base");

    write_file(
        root,
        "src/rules_demo.ts",
        r#"export function checkGuard(input: { ready: boolean }): boolean {
  return true;
}

export function checkInvert(flag: boolean): boolean {
  if (!flag) {
    return false;
  }
  return true;
}

export function checkReplace(isAdmin: boolean, isStaff: boolean): boolean {
  if (isStaff) {
    return true;
  }
  return isStaff;
}

export function checkThreshold(count: number): boolean {
  if (count > 80) {
    return false;
  }
  return true;
}
"#,
    );
    commit_all(root, "after");

    let report = analyze(root, &DiffTarget::Range("HEAD~1..HEAD".to_string())).expect("analyze");
    assert_eq!(report.schema_version, 1);

    let find = |rule_id: &str| {
        report
            .findings
            .iter()
            .find(|f| f.rule_id == rule_id)
            .unwrap_or_else(|| panic!("missing rule `{rule_id}` in {:?}", report.findings))
    };

    let guard = find("guard-clause-removed");
    let guard_ev = guard.evidence.as_deref().expect("guard evidence");
    assert!(
        guard_ev.contains("if (!input.ready) -> return false"),
        "expected removed guard snippet in evidence, got: {guard_ev}"
    );
    assert!(
        !guard_ev.contains("1 -> 0 guard clauses"),
        "unexpected bare guard count evidence: {guard_ev}"
    );

    let invert = find("condition-inverted");
    let replace = find("condition-replaced");
    let threshold = find("threshold-changed");

    let json: serde_json::Value = serde_json::from_str(&render_json(&report)).expect("valid json");
    let json_findings = json["findings"].as_array().expect("findings array");
    for rule_id in [
        "guard-clause-removed",
        "condition-inverted",
        "condition-replaced",
        "threshold-changed",
    ] {
        let f = json_findings
            .iter()
            .find(|v| v["rule_id"] == rule_id)
            .expect("finding in json");
        let ctx = f["context"].as_object().expect("context object");
        assert!(
            ctx["before_snippet"].as_str().is_some(),
            "{rule_id}: {ctx:?}"
        );
        assert!(ctx["old_line"].as_u64().is_some(), "{rule_id}: {ctx:?}");
        assert!(ctx["new_line"].as_u64().is_some(), "{rule_id}: {ctx:?}");
        assert!(
            ctx["guard_context"].as_str().is_some(),
            "{rule_id}: {ctx:?}"
        );
        assert!(ctx["rationale"].as_str().is_some(), "{rule_id}: {ctx:?}");
        assert!(
            ctx["suggested_check"].as_str().is_some(),
            "{rule_id}: {ctx:?}"
        );
        if rule_id == "guard-clause-removed" {
            assert!(ctx.get("after_snippet").is_none(), "{ctx:?}");
        } else {
            assert!(
                ctx["after_snippet"].as_str().is_some(),
                "{rule_id}: {ctx:?}"
            );
        }
    }

    let text = render_text(&report, false, false);
    assert!(text.contains("why: "), "{text}");
    assert!(text.contains("check: "), "{text}");
    assert!(text.contains("if (!input.ready) -> return false"), "{text}");

    let md = render_markdown(&report);
    assert!(md.contains("#### Finding Details"), "{md}");
    assert!(md.contains("*Check:*"), "{md}");
    assert!(md.contains("if (!input.ready) -> return false"), "{md}");
    assert!(md.contains("if (!flag) -> return false"), "{md}");
    assert!(md.contains("if (isStaff) -> return true"), "{md}");
    assert!(md.contains("if (count > 80) -> return false"), "{md}");

    let prompt = render_prompt(&report);
    assert!(prompt.contains("before (L"), "{prompt}");
    assert!(prompt.contains("after (L"), "{prompt}");
    assert!(prompt.contains("path: "), "{prompt}");
    assert!(prompt.contains("why: "), "{prompt}");
    assert!(prompt.contains("verify: "), "{prompt}");

    let sarif: serde_json::Value =
        serde_json::from_str(&render_sarif(&report)).expect("valid sarif");
    assert_eq!(sarif["$schema"], SARIF_SCHEMA_URI);
    assert_eq!(sarif["version"], SARIF_VERSION);
    let results = sarif["runs"][0]["results"].as_array().expect("results");
    for (rule_id, finding) in [
        ("guard-clause-removed", guard),
        ("condition-inverted", invert),
        ("condition-replaced", replace),
        ("threshold-changed", threshold),
    ] {
        let r = results
            .iter()
            .find(|v| v["ruleId"] == rule_id)
            .expect("sarif result");
        let props = r["properties"].as_object().expect("properties");
        let ctx = finding.context.as_ref().expect("context");
        assert_eq!(
            props["beforeSnippet"].as_str(),
            ctx.before_snippet.as_deref()
        );
        assert_eq!(
            props.get("afterSnippet").and_then(|v| v.as_str()),
            ctx.after_snippet.as_deref()
        );
        assert_eq!(props["guardContext"].as_str(), ctx.guard_context.as_deref());
        assert_eq!(props["rationale"].as_str(), Some(ctx.rationale.as_str()));
        assert_eq!(
            props["suggestedCheck"].as_str(),
            Some(ctx.suggested_check.as_str())
        );
    }
}

#[test]
fn coverage_reporting_end_to_end_and_zero_finding_warning() {
    let repo = init_repo();
    let root = repo.path();

    write_file(
        root,
        "src/mapped.js",
        "export function compute(x) {\n  return x + 1;\n}\n",
    );
    write_file(
        root,
        "src/toplevel.js",
        "const threshold = 1;\nconsole.log(threshold);\n",
    );
    write_file(
        root,
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
    );
    write_file(root, "Cargo.lock", "version = 4\n");
    commit_all(root, "base");

    write_file(
        root,
        "src/mapped.js",
        "export function compute(x) {\n  return x + 2;\n}\n",
    );
    write_file(
        root,
        "src/toplevel.js",
        "const threshold = 2;\nconsole.log(threshold);\n",
    );
    write_file(
        root,
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.2.0\"\n",
    );
    write_file(root, "Cargo.lock", "version = 5\n");
    commit_all(root, "after");

    let report = analyze(root, &DiffTarget::Range("HEAD~1..HEAD".to_string())).expect("analyze");
    assert_eq!(report.schema_version, 1);

    let cov = &report.coverage;
    assert_eq!(cov.files_read, 4);
    assert_eq!(cov.files_behavioral, 2);
    assert_eq!(cov.files_with_function_changes, 1);
    assert_eq!(cov.files_without_function_changes, 3);

    assert_eq!(cov.unmapped_files.len(), 3);
    assert_eq!(cov.unmapped_files[0].path, "Cargo.lock");
    assert_eq!(cov.unmapped_files[0].reason, "lockfile");
    assert!(!cov.unmapped_files[0].is_behavioral);
    assert_eq!(cov.unmapped_files[1].path, "Cargo.toml");
    assert_eq!(cov.unmapped_files[1].reason, "unsupported-lang");
    assert!(!cov.unmapped_files[1].is_behavioral);
    assert_eq!(cov.unmapped_files[2].path, "src/toplevel.js");
    assert_eq!(cov.unmapped_files[2].reason, "no-extracted-functions");
    assert!(cov.unmapped_files[2].is_behavioral);

    let mapped_file = report
        .files
        .iter()
        .find(|f| f.path == "src/mapped.js")
        .expect("mapped file");
    assert_eq!(mapped_file.unmapped_reason, None);

    let json: serde_json::Value = serde_json::from_str(&render_json(&report)).expect("valid json");
    let json_mapped = json["files"]
        .as_array()
        .expect("files")
        .iter()
        .find(|f| f["path"] == "src/mapped.js")
        .expect("mapped file json");
    assert!(
        json_mapped.get("unmapped_reason").is_none(),
        "unmapped_reason must be omitted when None: {json_mapped}"
    );
    assert_eq!(json["coverage"]["files_read"], 4);
    assert_eq!(json["coverage"]["files_behavioral"], 2);
    assert_eq!(json["coverage"]["files_with_function_changes"], 1);
    assert_eq!(json["coverage"]["files_without_function_changes"], 3);

    let text = render_text(&report, false, false);
    assert!(
        text.contains("coverage: 4 read | 2 behavioral | 1 with fn changes | 3 without fn changes"),
        "{text}"
    );
    assert!(
        text.contains("1 behavioral unmapped: src/toplevel.js (no-extracted-functions)"),
        "{text}"
    );

    let md = render_markdown(&report);
    assert!(
        md.contains("| Extraction Coverage | 4 read / 2 behavioral / 1 with fn changes / 3 without fn changes |"),
        "{md}"
    );
    assert!(md.contains("### Extraction Coverage Gaps"), "{md}");
    assert!(
        md.contains("`src/toplevel.js` (no-extracted-functions)"),
        "{md}"
    );

    let sarif: serde_json::Value =
        serde_json::from_str(&render_sarif(&report)).expect("valid sarif");
    assert_eq!(sarif["$schema"], SARIF_SCHEMA_URI);
    assert_eq!(sarif["version"], SARIF_VERSION);
    assert_eq!(sarif["runs"][0]["properties"]["coverage"]["files_read"], 4);
    assert_eq!(
        sarif["runs"][0]["properties"]["coverage"]["files_without_function_changes"],
        3
    );

    // Zero-finding diff with an unmapped behavioral file must warn explicitly in prompt format.
    write_file(
        root,
        "src/toplevel.js",
        "const threshold = 3;\nconsole.log(threshold);\n",
    );
    commit_all(root, "toplevel-only");

    let zero_report =
        analyze(root, &DiffTarget::Range("HEAD~1..HEAD".to_string())).expect("analyze zero");
    assert!(
        zero_report.findings.is_empty(),
        "expected 0 findings, got {:?}",
        zero_report.findings
    );
    let prompt = render_prompt(&zero_report);
    assert!(
        prompt.contains("0 findings does not guarantee safety"),
        "{prompt}"
    );
    assert!(
        prompt.contains("src/toplevel.js (no-extracted-functions)"),
        "{prompt}"
    );
}
