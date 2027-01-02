use std::fs;
use std::path::Path;
use std::process::Command;

use tempfile::TempDir;
use tovmek::analyze;
use tovmek::classify::FileTier;
use tovmek::delta::{
    DeltaKind, SYNTAX_ERROR_PAD_LINES, compute_diff_deltas, overlaps_syntax_error,
};
use tovmek::group::{GroupFileInput, ReviewBucket, cluster_files};
use tovmek::ingest::DiffTarget;
use tovmek::ir::{ErrorSpan, FileSemantics, Span};
use tovmek::lang::extract;
use tovmek::line_diff::diff_lines;
use tovmek::parse::{Lang, parse_bytes};
use tovmek::report::{ReviewReport, render_json, render_markdown, render_prompt, render_text};
use tovmek::rules::{
    Finding, FindingKind, RuleFileInput, Severity, evaluate_file_rules, sort_findings,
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
        "git {:?} failed:\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn init_repo() -> TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    git(dir.path(), &["init", "-q", "-b", "main"]);
    git(dir.path(), &["config", "user.email", "test@example.com"]);
    git(dir.path(), &["config", "user.name", "Tovmek Test"]);
    git(dir.path(), &["config", "core.autocrlf", "false"]);
    dir
}

fn write_file(root: &Path, rel: &str, content: &str) {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(full, content).unwrap();
}

fn commit_all(root: &Path, msg: &str) {
    git(root, &["add", "-A"]);
    git(root, &["commit", "-q", "-m", msg]);
}

fn run_cli(repo: &Path, args: &[&str]) -> (i32, String, String) {
    let exe = env!("CARGO_BIN_EXE_tovmek");
    let out = Command::new(exe)
        .current_dir(repo)
        .args(args)
        .output()
        .expect("run tovmek bin");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn extract_opt(lang: Lang, src: Option<&str>, is_test: bool) -> Option<FileSemantics> {
    let s = src?;
    let tree = parse_bytes(lang, s.as_bytes()).expect("parse");
    Some(extract(lang, s.as_bytes(), &tree, is_test))
}

fn eval_single(
    path: &str,
    lang: Lang,
    tier: FileTier,
    old_src: Option<&str>,
    new_src: Option<&str>,
) -> Vec<Finding> {
    let old_sem = extract_opt(lang, old_src, tier == FileTier::Test);
    let new_sem = extract_opt(lang, new_src, tier == FileTier::Test);
    let deltas = compute_diff_deltas(&[(path.to_string(), old_sem.as_ref(), new_sem.as_ref())]);
    let ld = diff_lines(
        old_src.unwrap_or("").as_bytes(),
        new_src.unwrap_or("").as_bytes(),
    );
    let change = match (old_src, new_src) {
        (None, Some(_)) => "A",
        (Some(_), None) => "D",
        _ => "M",
    };
    let mut findings = evaluate_file_rules(&RuleFileInput {
        path,
        tier,
        change,
        new_bytes: new_src.map(|s| s.as_bytes()),
        line_diff: &ld,
        delta: &deltas[0],
        new_parsed: new_sem.is_some(),
    });
    sort_findings(&mut findings);
    findings
}

fn has_rule(findings: &[Finding], rule_id: &str) -> bool {
    findings.iter().any(|f| f.rule_id == rule_id)
}

fn has_alert(findings: &[Finding], rule_id: &str) -> bool {
    findings.iter().any(|f| {
        f.rule_id == rule_id && f.severity == Severity::High && f.kind == FindingKind::Alert
    })
}

#[test]
fn pre_existing_risks_untouched_or_line_shifted_not_flagged() {
    let old_ts = r#"
// @ts-ignore pre-existing
export function legacy(): void {
  try {
    doWork();
  } catch (e) {}
  throw new Error('Not implemented');
}
"#;
    let new_ts = format!(
        "\n\n// harmless comment shift\n{old_ts}\nexport function addedOk(x: number): number {{ return x + 1; }}\n"
    );
    let findings = eval_single(
        "src/legacy.ts",
        Lang::TypeScript,
        FileTier::Prod,
        Some(old_ts),
        Some(&new_ts),
    );
    assert!(!has_rule(&findings, "empty-error-swallow"), "{findings:?}");
    assert!(
        !has_rule(&findings, "lint-suppression-added"),
        "{findings:?}"
    );
    assert!(!has_rule(&findings, "prod-stub-added"), "{findings:?}");
    assert_eq!(
        findings
            .iter()
            .filter(|f| f.kind == FindingKind::Alert)
            .count(),
        0,
        "expected zero alerts on pre-existing risks: {findings:?}"
    );
}

#[test]
fn cross_file_move_suppresses_test_and_primitive_alerts_and_api_signal() {
    let repo = init_repo();
    let root = repo.path();

    let moved_test = r#"
#[test]
fn validates_payload_roundtrip() {
    let raw = "hello-world";
    let parsed = raw.trim();
    assert_eq!(parsed, "hello-world");
    assert!(!parsed.is_empty());
}
"#;
    let moved_fn = r#"
pub fn legacy_swallow(res: Result<(), ()>) {
    match res {
        Ok(()) => {}
        Err(_) => {}
    }
}
"#;

    write_file(root, "src/old_mod.rs", moved_fn);
    write_file(root, "tests/old_test.rs", moved_test);
    commit_all(root, "base");

    // Move function and test into new files (with small sibling additions so git diff -M
    // doesn't just treat it as a whole-file rename, forcing Stage B cross-file suppression).
    write_file(
        root,
        "src/old_mod.rs",
        "pub use crate::new_mod::legacy_swallow;\npub fn unrelated_remaining() -> i32 { 42 }\n",
    );
    write_file(
        root,
        "src/new_mod.rs",
        &format!("pub fn extra_helper() -> i32 {{ 1 }}\n{moved_fn}"),
    );
    write_file(
        root,
        "tests/old_test.rs",
        "#[test]\nfn stays() { assert_eq!(1, 1); }\n",
    );
    write_file(
        root,
        "tests/new_test.rs",
        &format!("#[test]\nfn brand_new() {{ assert!(true); }}\n{moved_test}"),
    );

    let report = analyze(root, &DiffTarget::WorkingTree).expect("analyze");
    assert_eq!(
        report.summary.alerts_high, 0,
        "cross-file moves must emit zero high alerts: {:?}",
        report.findings
    );
    assert!(
        !has_rule(&report.findings, "deleted-test-assertions"),
        "{:?}",
        report.findings
    );
    assert!(
        !has_rule(&report.findings, "empty-error-swallow"),
        "{:?}",
        report.findings
    );
    assert!(
        !has_rule(&report.findings, "public-api-changed"),
        "moved public fn must not emit public-api-changed: {:?}",
        report.findings
    );

    let old_mod = report
        .files
        .iter()
        .find(|f| f.path == "src/old_mod.rs")
        .unwrap();
    assert!(old_mod.symbol_deltas.iter().any(|s| {
        s.qualified_name == "legacy_swallow" && matches!(s.change, DeltaKind::Moved { .. })
    }));
}

#[test]
fn localized_syntax_error_suppresses_local_only_not_healthy_sibling() {
    let old_rs = r#"
pub fn broken_target(res: Result<(), ()>) {
    match res {
        Ok(()) => {}
        Err(e) => eprintln!("{e:?}"),
    }
}

pub fn healthy_gap_1() -> i32 { 1 }
pub fn healthy_gap_2() -> i32 { 2 }
pub fn healthy_gap_3() -> i32 { 3 }
pub fn healthy_gap_4() -> i32 { 4 }

pub fn healthy_sibling(res: Result<(), ()>) {
    match res {
        Ok(()) => {}
        Err(e) => eprintln!("{e:?}"),
    }
}
"#;
    let new_rs = r#"
pub fn broken_target(res: Result<(), ()>) {
    let incomplete = ;
    match res {
        Ok(()) => {}
        Err(_) => {}
    }
}

pub fn healthy_gap_1() -> i32 { 1 }
pub fn healthy_gap_2() -> i32 { 2 }
pub fn healthy_gap_3() -> i32 { 3 }
pub fn healthy_gap_4() -> i32 { 4 }

pub fn healthy_sibling(res: Result<(), ()>) {
    match res {
        Ok(()) => {}
        Err(_) => {}
    }
}
"#;

    let findings = eval_single(
        "src/wip.rs",
        Lang::Rust,
        FileTier::Prod,
        Some(old_rs),
        Some(new_rs),
    );
    assert!(has_rule(&findings, "syntax-error"), "{findings:?}");

    let swallows: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.rule_id == "empty-error-swallow")
        .collect();
    assert_eq!(
        swallows.len(),
        1,
        "expected only healthy sibling swallow: {swallows:?}"
    );
    assert!(
        swallows[0].line.unwrap_or(0) >= 15,
        "swallow must be in healthy_sibling, got: {:?}",
        swallows[0]
    );

    // Direct helper check for exact ±3 line boundary.
    let err = [ErrorSpan {
        start_line: 10,
        end_line: 10,
        start_byte: 0,
        end_byte: 1,
    }];
    assert!(overlaps_syntax_error(
        Span {
            start_line: 7,
            end_line: 7,
            start_byte: 0,
            end_byte: 1
        },
        &err,
        SYNTAX_ERROR_PAD_LINES
    ));
    assert!(!overlaps_syntax_error(
        Span {
            start_line: 6,
            end_line: 6,
            start_byte: 0,
            end_byte: 1
        },
        &err,
        SYNTAX_ERROR_PAD_LINES
    ));
}

#[test]
fn tovmek_ignore_same_and_prev_line_and_rule_scoping() {
    let old_ts = "export function f() { return 1; }\n";
    let new_ts = r#"
export function f() {
  try {
    a();
  } catch (e) {} // tovmek-ignore: empty-error-swallow
  // tovmek-ignore: prod-stub-added
  throw new Error('Not implemented');
}
export function g() {
  // tovmek-ignore: prod-stub-added
  try { b(); } catch (e) {}
}
"#;
    let findings = eval_single(
        "src/ig.ts",
        Lang::TypeScript,
        FileTier::Prod,
        Some(old_ts),
        Some(new_ts),
    );
    assert!(
        !has_rule(&findings, "prod-stub-added"),
        "preceding-line ignore must suppress prod-stub-added: {findings:?}"
    );
    let swallows: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.rule_id == "empty-error-swallow")
        .collect();
    assert_eq!(
        swallows.len(),
        1,
        "same-line ignore suppresses f's swallow, wrong rule-id on g must NOT: {swallows:?}"
    );
    assert!(swallows[0].line.unwrap_or(0) >= 9, "{swallows:?}");
}

#[test]
fn merge_conflict_markers_and_markdown_hr_negative() {
    let repo = init_repo();
    let root = repo.path();
    write_file(root, "src/app.rs", "fn main() {}\n");
    write_file(root, "README.md", "# Title\n");
    commit_all(root, "base");

    write_file(
        root,
        "src/app.rs",
        "fn main() {\n<<<<<<< HEAD\n    let x = 1;\n=======\n    let x = 2;\n>>>>>>> branch\n}\n",
    );
    write_file(root, "README.md", "# Title\n\nSection\n=======\n\nBody\n");

    let report = analyze(root, &DiffTarget::WorkingTree).expect("analyze");
    let markers: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "merge-conflict-marker")
        .collect();
    assert_eq!(
        markers.len(),
        3,
        "expected 3 conflict markers in app.rs: {markers:?}"
    );
    assert!(markers.iter().all(|m| m.path == "src/app.rs"));
}

#[test]
fn verified_secret_positive_and_placeholder_test_negatives() {
    let repo = init_repo();
    let root = repo.path();
    write_file(root, "src/cfg.ts", "export const k = '';\n");
    write_file(root, "tests/cfg.test.ts", "export const t = '';\n");
    commit_all(root, "base");

    // Constructed dynamically to avoid tripping external secret scanners on this test file.
    let gh_real = format!("{}_{}", "ghp", "A1b2C3d4E5f6G7h8I9j0K1l2");
    let aws_real = format!("{}{}", "AKIA", "IOSFODNN7REAL99Z");
    let gh_example = format!("{}_{}", "ghp", "EXAMPLE1234567890abcdef");
    let gh_dummy = format!("{}_{}", "ghp", "DUMMY1234567890abcdef12");
    let gh_zeros = format!("{}_{}", "ghp", "00001234567890abcdef123");
    let gh_xxxx = format!("{}_{}", "ghp", "xxxx1234567890abcdef123");

    write_file(
        root,
        "src/cfg.ts",
        &format!(
            "export const a = '{gh_real}';\n\
             export const b = '{aws_real}';\n\
             export const c = '{gh_example}';\n\
             export const d = '{gh_dummy}';\n\
             export const e = '{gh_zeros}';\n\
             export const f = '{gh_xxxx}';\n"
        ),
    );
    write_file(
        root,
        "tests/cfg.test.ts",
        &format!("export const t = '{gh_real}';\n"),
    );

    let report = analyze(root, &DiffTarget::WorkingTree).expect("analyze");
    let secrets: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "verified-secret")
        .collect();
    assert_eq!(
        secrets.len(),
        2,
        "only real prod secrets should trigger: {secrets:?}"
    );
    assert!(secrets.iter().all(|s| s.path == "src/cfg.ts"));
    assert!(
        secrets
            .iter()
            .all(|s| !s.evidence.as_deref().unwrap_or("").contains(&gh_real))
    );
}

#[test]
fn all_ast_rules_positive_and_negative_checks() {
    // deleted-test-assertions (drop + full removal)
    let old_test =
        "def test_a():\n    assert 1 == 1\n    assert 2 == 2\n\ndef test_b():\n    assert True\n";
    let new_test = "def test_a():\n    pass\n";
    let f_test = eval_single(
        "tests/test_app.py",
        Lang::Python,
        FileTier::Test,
        Some(old_test),
        Some(new_test),
    );
    let del_asserts: Vec<&Finding> = f_test
        .iter()
        .filter(|f| f.rule_id == "deleted-test-assertions")
        .collect();
    assert_eq!(del_asserts.len(), 2, "{del_asserts:?}");

    // skipped-test-added, empty-error-swallow, lint-suppression-added, prod-stub-added
    let old_py = "def run():\n    return 1\n";
    let new_py = "# noqa: E501\ndef run():\n    try:\n        work()\n    except Exception:\n        pass\n    raise NotImplementedError('later')\n\n@pytest.mark.skip(reason='wip')\ndef test_x():\n    assert True\n";
    let f_py = eval_single(
        "src/run.py",
        Lang::Python,
        FileTier::Prod,
        Some(old_py),
        Some(new_py),
    );
    assert!(has_alert(&f_py, "skipped-test-added"), "{f_py:?}");
    assert!(has_alert(&f_py, "empty-error-swallow"), "{f_py:?}");
    assert!(has_alert(&f_py, "lint-suppression-added"), "{f_py:?}");
    assert!(has_alert(&f_py, "prod-stub-added"), "{f_py:?}");

    // public-api-changed, error-handling-weakened, guard-clause-removed
    let old_go = r#"package svc

func Process(id string) (string, error) {
	if id == "" {
		return "", errEmpty
	}
	v, err := load(id)
	if err != nil {
		return "", err
	}
	return v, nil
}
"#;
    let new_go = r#"package svc

func Process(id string, mode int) (string, error) {
	v, _ := load(id)
	return v, nil
}
"#;
    let f_go = eval_single(
        "pkg/svc.go",
        Lang::Go,
        FileTier::Prod,
        Some(old_go),
        Some(new_go),
    );
    assert!(has_rule(&f_go, "public-api-changed"), "{f_go:?}");
    assert!(has_rule(&f_go, "error-handling-weakened"), "{f_go:?}");
    assert!(has_rule(&f_go, "guard-clause-removed"), "{f_go:?}");
    assert!(
        f_go.iter()
            .all(|f| f.kind != FindingKind::Alert || f.rule_id == "empty-error-swallow"),
        "medium signals must never be High Alerts: {f_go:?}"
    );

    // Formatting-only change produces zero findings.
    let f_fmt = eval_single(
        "src/fmt.rs",
        Lang::Rust,
        FileTier::Prod,
        Some("pub fn add(a: i32, b: i32) -> i32 { a + b }\n"),
        Some("pub fn add(a: i32, b: i32) -> i32 {\n    // comment\n    a  +  b\n}\n"),
    );
    assert!(
        f_fmt.is_empty(),
        "formatting-only must emit 0 findings: {f_fmt:?}"
    );

    // sensitive-surface-touched
    let repo = init_repo();
    let root = repo.path();
    write_file(
        root,
        "migrations/001_init.sql",
        "CREATE TABLE t (id INT);\n",
    );
    write_file(root, ".github/workflows/ci.yml", "name: ci\n");
    write_file(root, "Cargo.toml", "[package]\nname = \"x\"\n");
    write_file(root, "src/auth/jwt.rs", "pub fn verify() {}\n");
    write_file(root, "tests/test_auth.rs", "pub fn ok() {}\n");
    write_file(root, "docs/security.md", "# Security\n");
    commit_all(root, "base");

    write_file(
        root,
        "migrations/001_init.sql",
        "CREATE TABLE t (id INT, n TEXT);\n",
    );
    write_file(root, ".github/workflows/ci.yml", "name: ci2\n");
    write_file(
        root,
        "Cargo.toml",
        "[package]\nname = \"x\"\nversion = \"0.2.0\"\n",
    );
    write_file(
        root,
        "src/auth/jwt.rs",
        "pub fn verify() -> bool { true }\n",
    );
    write_file(root, "tests/test_auth.rs", "pub fn ok() -> bool { true }\n");
    write_file(root, "docs/security.md", "# Security Guide\n");

    let rep = analyze(root, &DiffTarget::WorkingTree).expect("analyze");
    let sens: Vec<&str> = rep
        .findings
        .iter()
        .filter(|f| f.rule_id == "sensitive-surface-touched")
        .map(|f| f.path.as_str())
        .collect();
    assert!(sens.contains(&"migrations/001_init.sql"), "{sens:?}");
    assert!(sens.contains(&".github/workflows/ci.yml"), "{sens:?}");
    assert!(sens.contains(&"Cargo.toml"), "{sens:?}");
    assert!(sens.contains(&"src/auth/jwt.rs"), "{sens:?}");
    assert!(!sens.contains(&"tests/test_auth.rs"), "{sens:?}");
    assert!(!sens.contains(&"docs/security.md"), "{sens:?}");
}

#[test]
fn scope_outlier_and_grouping_cluster_behavior() {
    let paths = [
        "src/auth/login.ts",
        "src/auth/session.ts",
        "src/auth/token.ts",
        "src/auth/middleware.ts",
        "scripts/cleanup.ts",
    ];
    let files_src = [
        (
            "export function login() { return 1; }\n",
            "export function login() { return 2; }\n",
        ),
        (
            "export function session() { return 1; }\n",
            "export function session() { return 2; }\n",
        ),
        (
            "export function token() { return 1; }\n",
            "export function token() { return 2; }\n",
        ),
        (
            "export function mw() { return 1; }\n",
            "export function mw() { return 2; }\n",
        ),
        (
            "export function cleanup() { return 1; }\n",
            "export function cleanup() { return 2; }\n",
        ),
    ];

    let sems: Vec<_> = files_src
        .iter()
        .map(|(o, n)| {
            (
                extract_opt(Lang::TypeScript, Some(o), false),
                extract_opt(Lang::TypeScript, Some(n), false),
            )
        })
        .collect();
    let delta_in: Vec<_> = paths
        .iter()
        .zip(&sems)
        .map(|(p, (o, n))| (p.to_string(), o.as_ref(), n.as_ref()))
        .collect();
    let deltas = compute_diff_deltas(&delta_in);
    let diffs: Vec<_> = files_src
        .iter()
        .map(|(o, n)| diff_lines(o.as_bytes(), n.as_bytes()))
        .collect();
    let empty_findings: Vec<Finding> = Vec::new();
    let inputs: Vec<GroupFileInput<'_>> = paths
        .iter()
        .enumerate()
        .map(|(i, p)| GroupFileInput {
            path: p,
            tier: FileTier::Prod,
            lang: Some(Lang::TypeScript),
            line_diff: &diffs[i],
            delta: &deltas[i],
            old_sem: sems[i].0.as_ref(),
            new_sem: sems[i].1.as_ref(),
            findings: &empty_findings,
        })
        .collect();
    let grouped = cluster_files(&inputs);
    assert_eq!(grouped.outliers.len(), 1, "{:?}", grouped.outliers);
    assert_eq!(grouped.outliers[0].0, "scripts/cleanup.ts");
    assert!(
        grouped
            .groups
            .iter()
            .any(|g| g.title == "src/auth (4 files)")
    );
}

fn build_snapshot_report() -> ReviewReport {
    let repo = init_repo();
    let root = repo.path();

    write_file(
        root,
        "src/auth/service.ts",
        r#"export function authenticate(token: string): boolean {
  if (!token) {
    return false;
  }
  try {
    return verifyToken(token);
  } catch (e) {
    console.error(e);
    return false;
  }
}
"#,
    );
    write_file(
        root,
        "src/auth/handler.ts",
        r#"import { authenticate } from './service';
export function handle(tok: string): number {
  return authenticate(tok) ? 200 : 401;
}
"#,
    );
    write_file(
        root,
        "src/auth/policy.ts",
        "export function checkRole(role: string): boolean { return role === 'admin'; }\n",
    );
    write_file(
        root,
        "src/auth/audit.ts",
        "export function logEvent(msg: string): void { console.log(msg); }\n",
    );
    write_file(
        root,
        "tests/auth.test.ts",
        "it('checks auth', () => {\n  expect(true).toBe(true);\n  expect(1 + 1).toBe(2);\n});\n",
    );
    write_file(
        root,
        "scripts/oneoff.ts",
        "export function sweep(): number { return 0; }\n",
    );
    write_file(root, "Cargo.lock", "version = 4\n");
    write_file(root, "README.md", "# Demo\n");
    write_file(
        root,
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
    );
    commit_all(root, "base");

    // 1. High-risk empty error swallow + public API change + guard/error weakening
    write_file(
        root,
        "src/auth/service.ts",
        r#"export function authenticate(token: string, strict: boolean): boolean {
  try {
    return verifyToken(token);
  } catch (e) {}
  return strict;
}
"#,
    );
    // 2. Behavioral sibling changes
    write_file(
        root,
        "src/auth/handler.ts",
        r#"import { authenticate } from './service';
export function handle(tok: string): number {
  return authenticate(tok, true) ? 200 : 403;
}
"#,
    );
    write_file(
        root,
        "src/auth/policy.ts",
        "export function checkRole(role: string): boolean { return role === 'owner'; }\n",
    );
    write_file(
        root,
        "src/auth/audit.ts",
        "export function logEvent(msg: string): void { console.info(msg); }\n",
    );
    // 3. Test file without alert
    write_file(
        root,
        "tests/auth.test.ts",
        "it('checks auth', () => {\n  expect(true).toBe(true);\n  expect(2 + 2).toBe(4);\n});\n",
    );
    // 4. Scope outlier in different top-level dir
    write_file(
        root,
        "scripts/oneoff.ts",
        "export function sweep(): number { return 99; }\n",
    );
    // 5. Mechanical noise (lockfile + docs)
    write_file(root, "Cargo.lock", "version = 4\n# updated\n");
    write_file(root, "README.md", "# Demo\nUpdated docs.\n");
    // 6. Sensitive manifest
    write_file(
        root,
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.2.0\"\n",
    );

    let mut report = analyze(root, &DiffTarget::Range("HEAD".to_string())).expect("analyze");
    report.timings = Default::default();
    report
}

#[test]
fn snapshot_render_formats() {
    let report = build_snapshot_report();
    assert!(report.summary.alerts_high >= 1);
    assert!(
        report
            .groups
            .iter()
            .any(|g| g.bucket == ReviewBucket::MechanicalNoise && g.collapsed_by_default)
    );

    let text = render_text(&report, false, false);
    let json = render_json(&report);
    let md = render_markdown(&report);
    let prompt = render_prompt(&report);

    insta::assert_snapshot!("report_text", text);
    insta::assert_snapshot!("report_json", json);
    insta::assert_snapshot!("report_md", md);
    insta::assert_snapshot!("report_prompt", prompt);
}

#[test]
fn cli_exit_codes_0_1_2() {
    // Clean diff -> exit 0.
    let clean = init_repo();
    write_file(clean.path(), "src/a.rs", "pub fn a() -> i32 { 1 }\n");
    commit_all(clean.path(), "base");
    write_file(clean.path(), "src/a.rs", "pub fn a() -> i32 { 2 }\n");

    let (code, stdout, stderr) = run_cli(clean.path(), &["check", "--no-color"]);
    assert_eq!(code, 0, "stdout={stdout}\nstderr={stderr}");

    // High alert -> `tovmek` default exit 0, `tovmek check` exit 1, `tovmek --fail-on high` exit 1.
    let dirty = init_repo();
    write_file(dirty.path(), "src/a.rs", "pub fn a() -> i32 { 1 }\n");
    commit_all(dirty.path(), "base");
    write_file(dirty.path(), "src/a.rs", "pub fn a() -> i32 { todo!() }\n");

    let (code_default, _, _) = run_cli(dirty.path(), &["--no-color"]);
    assert_eq!(code_default, 0);

    let (code_check, out_check, _) =
        run_cli(dirty.path(), &["check", "--no-color", "--format", "json"]);
    assert_eq!(code_check, 1, "out={out_check}");
    assert!(out_check.contains("\"schema_version\": 1"));

    let (code_flag, _, _) = run_cli(dirty.path(), &["--fail-on", "high", "--no-color"]);
    assert_eq!(code_flag, 1);

    // Medium-only -> `--fail-on medium` exits 1, `check` exits 0.
    let med = init_repo();
    write_file(med.path(), "src/a.rs", "pub fn a(x: i32) -> i32 { x }\n");
    commit_all(med.path(), "base");
    write_file(
        med.path(),
        "src/a.rs",
        "pub fn a(x: i32, y: i32) -> i32 { x + y }\n",
    );

    let (code_med_check, _, _) = run_cli(med.path(), &["check", "--no-color"]);
    assert_eq!(code_med_check, 0);
    let (code_med_fail, _, _) = run_cli(med.path(), &["--fail-on", "medium", "--no-color"]);
    assert_eq!(code_med_fail, 1);

    // Invalid range -> exit 2.
    let (code_bad_range, _, _) = run_cli(clean.path(), &["nonexistent..refs"]);
    assert_eq!(code_bad_range, 2);

    // Non-repo -> exit 2.
    let non_repo = tempfile::tempdir().expect("tempdir");
    let (code_non_repo, _, _) = run_cli(
        non_repo.path(),
        &["--repo", non_repo.path().to_str().unwrap()],
    );
    assert_eq!(code_non_repo, 2);

    // Global flag before subcommand (`tovmek --repo <non-repo> check`) must not be ignored.
    let (code_global_before_sub, _, _) = run_cli(
        clean.path(),
        &["--repo", non_repo.path().to_str().unwrap(), "check"],
    );
    assert_eq!(code_global_before_sub, 2);

    // Flag-like range (argument injection) and empty range -> exit 2 without creating file.
    let injected_out = clean.path().join("pwned.txt");
    let flag_range = format!("--output={}", injected_out.display());
    let (code_inj, _, stderr_inj) = run_cli(clean.path(), &["--", &flag_range]);
    assert_eq!(code_inj, 2);
    assert!(
        stderr_inj.contains("invalid diff range"),
        "stderr={stderr_inj}"
    );
    assert!(
        !injected_out.exists(),
        "flag-like range must not write file"
    );

    let (code_empty_range, _, stderr_empty) = run_cli(clean.path(), &[""]);
    assert_eq!(code_empty_range, 2);
    assert!(
        stderr_empty.contains("invalid diff range"),
        "stderr={stderr_empty}"
    );

    // Invalid .tovmek.toml -> exit 2 with clear parse error.
    let bad_cfg = init_repo();
    write_file(bad_cfg.path(), "src/a.rs", "pub fn a() -> i32 { 1 }\n");
    commit_all(bad_cfg.path(), "base");
    write_file(
        bad_cfg.path(),
        ".tovmek.toml",
        "[rules\nfail_on = \"high\"\n",
    );
    let (code_bad_cfg, _, stderr_bad_cfg) = run_cli(bad_cfg.path(), &["check"]);
    assert_eq!(code_bad_cfg, 2);
    assert!(
        stderr_bad_cfg.contains("failed to parse config"),
        "stderr={stderr_bad_cfg}"
    );

    // CLI --fail-on overrides .tovmek.toml rules.fail_on; `tovmek check` uses config when unset.
    write_file(
        med.path(),
        ".tovmek.toml",
        "[rules]\nfail_on = \"medium\"\n",
    );
    let (code_cfg_med, _, _) = run_cli(med.path(), &["check", "--no-color"]);
    assert_eq!(code_cfg_med, 1);
    let (code_override_none, _, _) =
        run_cli(med.path(), &["check", "--fail-on", "none", "--no-color"]);
    assert_eq!(code_override_none, 0);
    let (code_default_no_sub, _, _) = run_cli(med.path(), &["--no-color"]);
    assert_eq!(code_default_no_sub, 0);
    write_file(med.path(), ".tovmek.toml", "[rules]\nfail_on = \"none\"\n");
    let (code_override_med, _, _) = run_cli(med.path(), &["--fail-on", "medium", "--no-color"]);
    assert_eq!(code_override_med, 1);
}

#[test]
fn monorepo_scope_outlier_env_config_mega_cluster_and_evidence_truncation() {
    use tovmek::classify::classify;
    use tovmek::ingest::{ChangeKind, EntryKind};
    use tovmek::report::{MAX_TEXT_EVIDENCE_CHARS, truncate_evidence};

    // 1. `.env.example` / `.env.local` classify as Config (not Prod -> never scope-outlier).
    for env_path in [".env", ".env.example", "apps/api/.env.local"] {
        let c = classify(
            env_path,
            EntryKind::Blob,
            &ChangeKind::Modified,
            Some(b"A=1\n"),
            Some(b"A=2\n"),
        );
        assert_eq!(c.tier, FileTier::Config, "expected Config for {env_path}");
    }

    // 2. Monorepo sibling prefix (`services/inventory/warehouse.rs` vs `services/billing/*`)
    // fires `scope-outlier` with `services/inventory` vs `services/billing`.
    let mut paths = vec![
        "services/billing/a.ts",
        "services/billing/b.ts",
        "services/billing/c.ts",
        "services/billing/d.ts",
        "services/inventory/warehouse.ts",
        ".env.example",
    ];
    let dummy_old = "export function f() { return 1; }\n";
    let dummy_new = "export function f() { return 2; }\n";
    let diff_sample = diff_lines(dummy_old.as_bytes(), dummy_new.as_bytes());
    let delta_empty = tovmek::delta::FileDelta::default();
    let empty_findings: Vec<Finding> = Vec::new();
    let inputs: Vec<GroupFileInput<'_>> = paths
        .drain(..)
        .map(|p| GroupFileInput {
            path: p,
            tier: if p == ".env.example" {
                FileTier::Config
            } else {
                FileTier::Prod
            },
            lang: if p == ".env.example" {
                None
            } else {
                Some(Lang::TypeScript)
            },
            line_diff: &diff_sample,
            delta: &delta_empty,
            old_sem: None,
            new_sem: None,
            findings: &empty_findings,
        })
        .collect();
    let grouped = cluster_files(&inputs);
    assert_eq!(grouped.outliers.len(), 1, "{:?}", grouped.outliers);
    assert_eq!(grouped.outliers[0].0, "services/inventory/warehouse.ts");
    assert_eq!(grouped.outliers[0].1, "services/inventory");
    assert_eq!(grouped.outliers[0].2, "services/billing");

    // 3. Oversized connected component (>12 files across subsystems) splits along subsystem/dir boundaries.
    let mut mega_paths: Vec<String> = Vec::new();
    for i in 0..8 {
        mega_paths.push(format!("apps/api/src/mod_{i}.ts"));
    }
    for i in 0..6 {
        mega_paths.push(format!("frontend/app/dashboard/view_{i}.ts"));
    }
    for i in 0..4 {
        mega_paths.push(format!("packages/contracts/src/schema_{i}.ts"));
    }
    // Tie all 18 files into one connected component via shared symbol `sharedContractToken`.
    let sems: Vec<_> = mega_paths
        .iter()
        .map(|_| {
            (
                extract_opt(
                    Lang::TypeScript,
                    Some("export function sharedContractToken() { return 1; }\n"),
                    false,
                ),
                extract_opt(
                    Lang::TypeScript,
                    Some("export function sharedContractToken() { return 2; }\n"),
                    false,
                ),
            )
        })
        .collect();
    let delta_in: Vec<_> = mega_paths
        .iter()
        .zip(&sems)
        .map(|(p, (o, n))| (p.clone(), o.as_ref(), n.as_ref()))
        .collect();
    let deltas = compute_diff_deltas(&delta_in);
    let mega_inputs: Vec<GroupFileInput<'_>> = mega_paths
        .iter()
        .enumerate()
        .map(|(i, p)| GroupFileInput {
            path: p,
            tier: FileTier::Prod,
            lang: Some(Lang::TypeScript),
            line_diff: &diff_sample,
            delta: &deltas[i],
            old_sem: sems[i].0.as_ref(),
            new_sem: sems[i].1.as_ref(),
            findings: &empty_findings,
        })
        .collect();
    let mega_grouped = cluster_files(&mega_inputs);
    let titles: Vec<&str> = mega_grouped
        .groups
        .iter()
        .map(|g| g.title.as_str())
        .collect();
    assert!(
        mega_grouped.groups.len() == 3,
        "expected 3 split subsystem groups, got {titles:?}"
    );
    assert!(
        mega_grouped.groups.iter().all(|g| g.file_paths.len() <= 12),
        "mega-cluster was not split: {titles:?}"
    );
    assert!(titles.contains(&"apps/api/src (8 files)"), "{titles:?}");
    assert!(
        titles.contains(&"frontend/app/dashboard (6 files)"),
        "{titles:?}"
    );
    assert!(
        titles.contains(&"packages/contracts/src (4 files)"),
        "{titles:?}"
    );

    // 4. Long `before -> after` signature evidence truncates cleanly while preserving ` -> `.
    let long_sig = format!(
        "type AdminViewId = {} -> type AdminViewId = {}",
        "\"a\" | ".repeat(40),
        "\"b\" | ".repeat(45)
    );
    let truncated = truncate_evidence(&long_sig, MAX_TEXT_EVIDENCE_CHARS);
    assert!(truncated.chars().count() <= MAX_TEXT_EVIDENCE_CHARS);
    assert!(truncated.contains(" -> "), "truncated={truncated}");
    assert!(truncated.ends_with("..."), "truncated={truncated}");
}

#[test]
fn adversarial_fp_and_evasion_regressions() {
    // A4 FP regression: prose comment mentioning "@ts-ignore" / "noqa" / "//nolint" must NOT fire.
    let repo_a4 = init_repo();
    write_file(repo_a4.path(), "src/doc.ts", "export const x = 1;\n");
    write_file(repo_a4.path(), "src/doc.py", "def f():\n    return 1\n");
    write_file(
        repo_a4.path(),
        "pkg/doc.go",
        "package pkg\nfunc F() int { return 1 }\n",
    );
    commit_all(repo_a4.path(), "base");
    write_file(
        repo_a4.path(),
        "src/doc.ts",
        "// Note about \"// @ts-ignore\" and \"eslint-disable\"\nexport const x = 2;\n",
    );
    write_file(
        repo_a4.path(),
        "src/doc.py",
        "# Note: avoid noqa and type: ignore in prod\ndef f():\n    return 2\n",
    );
    write_file(
        repo_a4.path(),
        "pkg/doc.go",
        "package pkg\n// Avoid //nolint comments here\nfunc F() int { return 2 }\n",
    );
    let rep_a4 = analyze(repo_a4.path(), &DiffTarget::WorkingTree).expect("a4");
    assert!(
        !rep_a4
            .findings
            .iter()
            .any(|f| f.rule_id == "lint-suppression-added"),
        "unexpected lint-suppression FP: {:?}",
        rep_a4.findings
    );

    // A6a & A6b FP regressions: table-driven and helper-extracted tests must NOT fire High alert.
    let repo_a6 = init_repo();
    write_file(
        repo_a6.path(),
        "src/table.test.ts",
        "it(\"a\", () => {\n  expect(1).toBe(1);\n});\n",
    );
    write_file(
        repo_a6.path(),
        "src/helper.test.ts",
        "it(\"a\", () => {\n  expect(1).toBe(1);\n});\n",
    );
    commit_all(repo_a6.path(), "base");
    write_file(
        repo_a6.path(),
        "src/table.test.ts",
        "for (const [actual, expected] of [[1, 1], [2, 2]]) {\n  it(`a-${actual}`, () => {\n    expect(actual).toBe(expected);\n  });\n}\n",
    );
    write_file(
        repo_a6.path(),
        "src/helper.test.ts",
        "function assertEqual(a: number, b: number) {\n  expect(a).toBe(b);\n}\nit(\"a\", () => {\n  assertEqual(1, 1);\n});\n",
    );
    let rep_a6 = analyze(repo_a6.path(), &DiffTarget::WorkingTree).expect("a6");
    assert_eq!(
        rep_a6.summary.alerts_high, 0,
        "unexpected test-refactor FP: {:?}",
        rep_a6.findings
    );

    // B1, B3c, B4 evasion catches:
    // - JS `.catch(() => {})` -> empty-error-swallow (High)
    // - Python `assert res == 200` -> `assert True` -> deleted-test-assertions (High)
    // - TS `expect(x).toBe(42)` -> `expect(x).toBeDefined()` -> test-assertion-weakened (Med)
    // - TS `if (!isAdmin) return 403;` -> `if (false && !isAdmin) return 403;` -> guard-clause-removed (Med)
    let repo_b = init_repo();
    write_file(
        repo_b.path(),
        "src/p.js",
        "export function f(p) { return p; }\n",
    );
    write_file(
        repo_b.path(),
        "tests/test_api.py",
        "def test_ok():\n    res = 200\n    assert res == 200\n",
    );
    write_file(
        repo_b.path(),
        "src/calc.test.ts",
        "it(\"returns 42\", () => {\n  const x = 42;\n  expect(x).toBe(42);\n});\n",
    );
    write_file(
        repo_b.path(),
        "src/guard.ts",
        "export function del(isAdmin: boolean) {\n  if (!isAdmin) return 403;\n  return 200;\n}\n",
    );
    commit_all(repo_b.path(), "base");
    write_file(
        repo_b.path(),
        "src/p.js",
        "export function f(p) { return p.catch(() => {}); }\n",
    );
    write_file(
        repo_b.path(),
        "tests/test_api.py",
        "def test_ok():\n    res = 200\n    assert True\n",
    );
    write_file(
        repo_b.path(),
        "src/calc.test.ts",
        "it(\"returns 42\", () => {\n  const x = 42;\n  expect(x).toBeDefined();\n});\n",
    );
    write_file(
        repo_b.path(),
        "src/guard.ts",
        "export function del(isAdmin: boolean) {\n  if (false && !isAdmin) return 403;\n  return 200;\n}\n",
    );
    let rep_b = analyze(repo_b.path(), &DiffTarget::WorkingTree).expect("b");
    let ids: Vec<&str> = rep_b.findings.iter().map(|f| f.rule_id).collect();
    assert!(ids.contains(&"empty-error-swallow"), "got {ids:?}");
    assert!(ids.contains(&"guard-clause-removed"), "got {ids:?}");
    let weakened_paths: Vec<&str> = rep_b
        .findings
        .iter()
        .filter(|f| f.rule_id == "test-assertion-weakened")
        .map(|f| f.path.as_str())
        .collect();
    assert!(
        weakened_paths.contains(&"tests/test_api.py")
            && weakened_paths.contains(&"src/calc.test.ts"),
        "expected test-assertion-weakened for both py & ts, got {weakened_paths:?}"
    );

    // Subtle variants: `.catch(() => undefined)`, Python `assert (True)`, TS `expect(x).not.toBeNull()`.
    let repo_b2 = init_repo();
    write_file(
        repo_b2.path(),
        "src/u.js",
        "export function f(p) { return p; }\n",
    );
    write_file(
        repo_b2.path(),
        "tests/test_p.py",
        "def test_p():\n    res = 200\n    assert res == 200\n",
    );
    write_file(
        repo_b2.path(),
        "src/n.test.ts",
        "it(\"n\", () => {\n  expect(42).toBe(42);\n});\n",
    );
    commit_all(repo_b2.path(), "base");
    write_file(
        repo_b2.path(),
        "src/u.js",
        "export function f(p) { return p.catch(() => undefined); }\n",
    );
    write_file(
        repo_b2.path(),
        "tests/test_p.py",
        "def test_p():\n    res = 200\n    assert (True)\n",
    );
    write_file(
        repo_b2.path(),
        "src/n.test.ts",
        "it(\"n\", () => {\n  expect(42).not.toBeNull();\n});\n",
    );
    let rep_b2 = analyze(repo_b2.path(), &DiffTarget::WorkingTree).expect("b2");
    assert!(
        rep_b2
            .findings
            .iter()
            .any(|f| f.rule_id == "empty-error-swallow" && f.path == "src/u.js"),
        "{:?}",
        rep_b2.findings
    );
    assert!(
        rep_b2
            .findings
            .iter()
            .any(|f| f.rule_id == "test-assertion-weakened" && f.path == "tests/test_p.py"),
        "{:?}",
        rep_b2.findings
    );
    assert!(
        rep_b2
            .findings
            .iter()
            .any(|f| f.rule_id == "test-assertion-weakened" && f.path == "src/n.test.ts"),
        "{:?}",
        rep_b2.findings
    );
}

#[test]
fn qa_round1_multilang_recall_regressions() {
    let repo = init_repo();
    write_file(
        repo.path(),
        "src/lib.rs",
        "pub fn work(r: Result<i32, &str>) {\n    match r {\n        Ok(_) => {}\n        Err(e) => eprintln!(\"{e}\"),\n    }\n}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn t_weak() {\n        let v = 42;\n        assert_eq!(v, 42);\n    }\n}\n",
    );
    write_file(repo.path(), "src/svc.py", "def run():\n    return 1\n");
    write_file(
        repo.path(),
        "tests/test_svc.py",
        "def test_b():\n    assert 1 == 1\n",
    );
    write_file(
        repo.path(),
        "src/card.test.ts",
        "it(\"r\", () => {\n  const x = \"hi\";\n  expect(x).toBe(\"hi\");\n});\n",
    );
    write_file(repo.path(), "src/sec.ts", "export const s = '';\n");
    commit_all(repo.path(), "base");

    write_file(
        repo.path(),
        "src/lib.rs",
        "pub fn work(r: Result<i32, &str>) {\n    match r {\n        Ok(_) => {}\n        Err(_) => (),\n    }\n}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn t_weak() {\n        let v = 42;\n        assert!(true);\n    }\n}\n",
    );
    write_file(
        repo.path(),
        "src/svc.py",
        "# ruff: noqa: F401\ndef run():\n    return 2\n",
    );
    write_file(
        repo.path(),
        "tests/test_svc.py",
        "import pytest\ndef test_b():\n    pytest.skip(\"later\")\n    assert 1 == 1\n",
    );
    write_file(
        repo.path(),
        "src/card.test.ts",
        "it(\"r\", () => {\n  const x = \"hi\";\n  expect(x).not.toBeUndefined();\n});\n",
    );
    write_file(
        repo.path(),
        "src/sec.ts",
        concat!(
            "export const b = \"",
            "glpat",
            "-abcdefghijklmnopqrst\";\nexport const c = \"",
            "xoxb",
            "-123456789012-1234567890123-abcdefghijklmnopqrstuvwx\";\nexport const d = \"",
            "sk_live",
            "_1234567890abcdefghijklmnop\";\n"
        ),
    );

    let rep = analyze(repo.path(), &DiffTarget::WorkingTree).expect("r1");
    let has = |rule: &str, path: &str| {
        rep.findings
            .iter()
            .any(|f| f.rule_id == rule && f.path == path)
    };
    assert!(
        has("empty-error-swallow", "src/lib.rs"),
        "{:?}",
        rep.findings
    );
    assert!(
        has("error-handling-weakened", "src/lib.rs"),
        "{:?}",
        rep.findings
    );
    assert!(
        has("test-assertion-weakened", "src/lib.rs"),
        "{:?}",
        rep.findings
    );
    assert!(
        has("lint-suppression-added", "src/svc.py"),
        "{:?}",
        rep.findings
    );
    assert!(
        has("skipped-test-added", "tests/test_svc.py"),
        "{:?}",
        rep.findings
    );
    assert!(
        has("test-assertion-weakened", "src/card.test.ts"),
        "{:?}",
        rep.findings
    );
    let sec_count = rep
        .findings
        .iter()
        .filter(|f| f.rule_id == "verified-secret" && f.path == "src/sec.ts")
        .count();
    assert_eq!(sec_count, 3, "{:?}", rep.findings);
}

#[test]
fn qa_round2_inline_cfg_test_and_generated_secret_fp_regressions() {
    let repo = init_repo();
    write_file(repo.path(), "src/lib.rs", "pub fn ok() -> i32 { 1 }\n");
    commit_all(repo.path(), "base");

    // Inline Rust #[cfg(test)] fixture secret & @generated file must NOT fire High alerts.
    write_file(
        repo.path(),
        "src/lib.rs",
        concat!(
            "pub fn ok() -> i32 { 2 }\n#[cfg(test)]\nmod tests {\n    const FAKE_KEY: &str = \"",
            "sk_live",
            "_1234567890abcdefghijklmnop\";\n    #[test]\n    fn uses_fake() { assert!(!FAKE_KEY.is_empty()); }\n}\n"
        ),
    );
    write_file(
        repo.path(),
        "src/gen.ts",
        concat!(
            "// @generated by codegen\nexport const sample = \"",
            "glpat",
            "-abcdefghijklmnopqrst\";\nexport function g() { try {} catch {} }\n"
        ),
    );

    let rep = analyze(repo.path(), &DiffTarget::WorkingTree).expect("r2");
    assert_eq!(
        rep.summary.alerts_high, 0,
        "unexpected FP in #[cfg(test)] or @generated: {:?}",
        rep.findings
    );
}

#[test]
fn qa_round3_renamed_and_edited_in_worktree_reads_worktree_bytes() {
    // Regression: `git diff --raw -M HEAD` computes an in-memory OID for a renamed+edited
    // worktree file that is NOT in the git object DB. WorkingTree ingest must read disk bytes.
    let repo = init_repo();
    write_file(
        repo.path(),
        "src/old.ts",
        "export function calc(x: number) {\n  return x * 2;\n}\n",
    );
    commit_all(repo.path(), "base");
    git(repo.path(), &["mv", "src/old.ts", "src/new.ts"]);
    write_file(
        repo.path(),
        "src/new.ts",
        "export function calc(x: number) {\n  try { return x * 2; } catch {}\n}\n",
    );

    let rep = analyze(repo.path(), &DiffTarget::WorkingTree).expect("r3 rename+edit");
    assert_eq!(rep.files.len(), 1);
    assert_eq!(rep.files[0].path, "src/new.ts");
    assert_eq!(rep.files[0].old_path.as_deref(), Some("src/old.ts"));
    assert!(rep.files[0].new_parsed, "renamed+edited file must parse");
    assert!(
        rep.findings
            .iter()
            .any(|f| f.rule_id == "empty-error-swallow" && f.path == "src/new.ts"),
        "expected empty-error-swallow on renamed+edited file, got {:?}",
        rep.findings
    );
    assert!(
        !rep.findings
            .iter()
            .any(|f| f.rule_id == "public-api-changed"),
        "calc was NOT removed, got {:?}",
        rep.findings
    );
}

#[test]
fn qa_round5_formatting_only_signature_reformat_emits_zero_api_change() {
    let repo = init_repo();
    write_file(repo.path(), "src/ws.rs", "pub fn f()->i32{1}\n");
    write_file(
        repo.path(),
        "src/ws.ts",
        "export function g(a:number,b:string):number{return a;}\n",
    );
    write_file(
        repo.path(),
        "src/ws.py",
        "def h(a:int=1)->int:\n    return a\n",
    );
    commit_all(repo.path(), "base");

    write_file(repo.path(), "src/ws.rs", "pub fn f() -> i32 {\n    1\n}\n");
    write_file(
        repo.path(),
        "src/ws.ts",
        "export function g(\n  a: number,\n  b: string,\n): number {\n  return a;\n}\n",
    );
    write_file(
        repo.path(),
        "src/ws.py",
        "def h(a: int = 1) -> int:\n    return a\n",
    );

    let rep = analyze(repo.path(), &DiffTarget::WorkingTree).expect("r5 fmt");
    assert!(
        !rep.findings
            .iter()
            .any(|f| f.rule_id == "public-api-changed"),
        "formatting-only signature reformat must not fire public-api-changed: {:?}",
        rep.findings
    );
}

#[test]
fn deleted_test_assertions_severity_and_split_refactor_tuning() {
    // 1. Minor single-assertion trim with >=2 assertions remaining (3 -> 2) -> Medium signal, not High alert.
    let minor = eval_single(
        "tests/test_minor.py",
        Lang::Python,
        FileTier::Test,
        Some("def test_minor():\n    assert a == 1\n    assert b == 2\n    assert c == 3\n"),
        Some("def test_minor():\n    assert a == 1\n    assert b == 2\n"),
    );
    let minor_finding = minor
        .iter()
        .find(|f| f.rule_id == "deleted-test-assertions")
        .expect("expected deleted-test-assertions for 3 -> 2");
    assert_eq!(
        minor_finding.severity,
        Severity::Medium,
        "{minor_finding:?}"
    );
    assert_eq!(minor_finding.kind, FindingKind::Signal, "{minor_finding:?}");

    // 2. Halving a 2-assertion test (2 -> 1) stays High alert.
    let halved = eval_single(
        "tests/test_halved.py",
        Lang::Python,
        FileTier::Test,
        Some("def test_halved():\n    assert a == 1\n    assert b == 2\n"),
        Some("def test_halved():\n    assert a == 1\n"),
    );
    let halved_finding = halved
        .iter()
        .find(|f| f.rule_id == "deleted-test-assertions")
        .expect("expected deleted-test-assertions for 2 -> 1");
    assert_eq!(
        halved_finding.severity,
        Severity::High,
        "{halved_finding:?}"
    );
    assert_eq!(
        halved_finding.kind,
        FindingKind::Alert,
        "{halved_finding:?}"
    );

    // 3. Losing >=2 assertions (5 -> 3) stays High alert.
    let multi = eval_single(
        "tests/test_multi.py",
        Lang::Python,
        FileTier::Test,
        Some(
            "def test_multi():\n    assert a == 1\n    assert b == 2\n    assert c == 3\n    assert d == 4\n    assert e == 5\n",
        ),
        Some("def test_multi():\n    assert a == 1\n    assert b == 2\n    assert c == 3\n"),
    );
    let multi_finding = multi
        .iter()
        .find(|f| f.rule_id == "deleted-test-assertions")
        .expect("expected deleted-test-assertions for 5 -> 3");
    assert_eq!(multi_finding.severity, Severity::High, "{multi_finding:?}");
    assert_eq!(multi_finding.kind, FindingKind::Alert, "{multi_finding:?}");

    // 4. Splitting a test into two sibling tests with non-negative net assertions suppresses noise.
    let split = eval_single(
        "tests/test_split.py",
        Lang::Python,
        FileTier::Test,
        Some(
            "def test_a():\n    assert a == 1\n    assert b == 2\n    assert c == 3\n    assert d == 4\n",
        ),
        Some(
            "def test_a():\n    assert a == 1\n    assert b == 2\n\ndef test_b():\n    assert c == 3\n    assert d == 4\n",
        ),
    );
    assert!(
        !has_rule(&split, "deleted-test-assertions"),
        "splitting test with equal net assertions must not fire: {split:?}"
    );

    // 5. Dropping all assertions (3 -> 0) still fires High alert even when another test is added.
    let gutted = eval_single(
        "tests/test_gutted.py",
        Lang::Python,
        FileTier::Test,
        Some("def test_a():\n    assert a == 1\n    assert b == 2\n    assert c == 3\n"),
        Some(
            "def test_a():\n    pass\n\ndef test_b():\n    assert a == 1\n    assert b == 2\n    assert c == 3\n",
        ),
    );
    let gutted_finding = gutted
        .iter()
        .find(|f| f.rule_id == "deleted-test-assertions")
        .expect("expected High alert when test drops all assertions");
    assert_eq!(
        gutted_finding.severity,
        Severity::High,
        "{gutted_finding:?}"
    );
    assert_eq!(
        gutted_finding.kind,
        FindingKind::Alert,
        "{gutted_finding:?}"
    );

    // 6. Single-assertion trim (3 -> 2) combined with weakening a remaining assertion stays High.
    let trim_and_weaken = eval_single(
        "tests/test_trim_weaken.py",
        Lang::Python,
        FileTier::Test,
        Some("def test_tw():\n    assert a == 1\n    assert b == 2\n    assert c == 3\n"),
        Some("def test_tw():\n    assert a == 1\n    assert True\n"),
    );
    let tw_finding = trim_and_weaken
        .iter()
        .find(|f| f.rule_id == "deleted-test-assertions")
        .expect("expected High alert when trimming AND weakening assertions");
    assert_eq!(tw_finding.severity, Severity::High, "{tw_finding:?}");
    assert_eq!(tw_finding.kind, FindingKind::Alert, "{tw_finding:?}");
}
