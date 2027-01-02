use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Instant;

use tempfile::TempDir;

use tovmek::analyze;
use tovmek::classify::FileTier;
use tovmek::delta::compute_diff_deltas;
use tovmek::ingest::DiffTarget;
use tovmek::ir::FileSemantics;
use tovmek::lang::extract;
use tovmek::line_diff::diff_lines;
use tovmek::parse::{Lang, parse_bytes};
use tovmek::rules::{Finding, RuleFileInput, Severity, evaluate_file_rules};

fn extract_src(lang: Lang, src: &str) -> FileSemantics {
    let tree = parse_bytes(lang, src.as_bytes()).expect("parse");
    extract(lang, src.as_bytes(), &tree, false)
}

fn eval_single(path: &str, lang: Lang, old_src: &str, new_src: &str) -> Vec<Finding> {
    let old_sem = extract_src(lang, old_src);
    let new_sem = extract_src(lang, new_src);
    let deltas = compute_diff_deltas(&[(path.to_string(), Some(&old_sem), Some(&new_sem))]);
    let ld = diff_lines(old_src.as_bytes(), new_src.as_bytes());
    evaluate_file_rules(&RuleFileInput {
        path,
        tier: FileTier::Prod,
        change: "M",
        new_bytes: Some(new_src.as_bytes()),
        line_diff: &ld,
        delta: &deltas[0],
        new_parsed: true,
    })
}

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .output()
        .expect("git");
    assert!(
        out.status.success(),
        "git {args:?} failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn init_repo() -> TempDir {
    let repo = TempDir::new().expect("tempdir");
    git(repo.path(), &["init", "-q"]);
    git(repo.path(), &["config", "user.name", "Test"]);
    git(repo.path(), &["config", "user.email", "test@example.com"]);
    git(repo.path(), &["config", "commit.gpgsign", "false"]);
    git(repo.path(), &["config", "core.autocrlf", "false"]);
    repo
}

fn write_file(root: &Path, rel: &str, content: &str) {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("mkdir");
    }
    fs::write(path, content).expect("write");
}

fn commit_files(root: &Path, files: &[(&str, &str)], msg: &str) {
    for (rel, content) in files {
        write_file(root, rel, content);
        git(root, &["add", rel]);
    }
    git(root, &["commit", "-q", "-m", msg]);
}

fn has_rule(findings: &[Finding], rule_id: &str) -> bool {
    findings.iter().any(|f| f.rule_id == rule_id)
}

fn has_rule_sev(findings: &[Finding], rule_id: &str, sev: Severity) -> bool {
    findings
        .iter()
        .any(|f| f.rule_id == rule_id && f.severity == sev)
}

#[test]
fn core01_stage_a_prod_test_isolation() {
    let old_src = "pub fn validate_tok(t: &str) -> bool {\n    !t.is_empty() && t.len() > 8\n}\n";
    let new_src = "#[cfg(test)]\nmod tests {\n    fn validate_tok(t: &str) -> bool {\n        !t.is_empty()\n    }\n}\n";
    let findings = eval_single("src/auth.rs", Lang::Rust, old_src, new_src);
    assert!(
        has_rule_sev(&findings, "public-api-changed", Severity::High),
        "deleted prod fn must not pair with test fn: {findings:?}"
    );
}

#[test]
fn core02_git_mv_prod_to_test_and_docs() {
    for dest in ["tests/billing.test.ts", "docs/billing.md"] {
        let repo = init_repo();
        commit_files(
            repo.path(),
            &[(
                "src/billing.ts",
                "export function charge(amount: number): boolean {\n  if (amount <= 0) return false;\n  return true;\n}\n",
            )],
            "base",
        );
        if let Some(parent) = repo.path().join(dest).parent() {
            fs::create_dir_all(parent).expect("mkdir");
        }
        git(repo.path(), &["mv", "src/billing.ts", dest]);
        let report = analyze(repo.path(), &DiffTarget::WorkingTree).expect("analyze");
        assert!(
            has_rule_sev(&report.findings, "public-api-changed", Severity::High),
            "git mv to {dest} must preserve old prod tier removal: {:?}",
            report.findings
        );
    }
}

#[test]
fn core03_moved_fn_drops_auth_guard_and_breaks_sig() {
    let repo = init_repo();
    commit_files(
        repo.path(),
        &[
            (
                "src/a.ts",
                "class Controller {\n  @UseGuards(AuthGuard)\n  deleteUser(id: string): boolean {\n    return db.del(id);\n  }\n}\nexport function charge(amount: number): Promise<number> {\n  return Promise.resolve(amount);\n}\n",
            ),
            ("src/b.ts", "export const placeholder = 1;\n"),
        ],
        "base",
    );
    write_file(
        repo.path(),
        "src/a.ts",
        "class Controller {}\nexport { charge } from './b';\n",
    );
    write_file(
        repo.path(),
        "src/b.ts",
        "export const placeholder = 1;\nclass Controller2 {\n  deleteUser(id: string): boolean {\n    return db.del(id);\n  }\n}\nexport function charge(amount: number): string {\n  return String(amount);\n}\n",
    );
    let report = analyze(repo.path(), &DiffTarget::WorkingTree).expect("analyze");
    assert!(
        has_rule(&report.findings, "auth-guard-removed"),
        "expected auth-guard-removed on move: {:?}",
        report.findings
    );
    assert!(
        has_rule(&report.findings, "public-api-changed"),
        "expected public-api-changed on moved return-type break: {:?}",
        report.findings
    );
}

#[test]
fn core04_drop_export_keyword_flags_high_not_formatting() {
    let old_src = "export function verifyToken(t: string): boolean {\n  return t.length > 4;\n}\n";
    let new_src = "function verifyToken(t: string): boolean {\n  return t.length > 4;\n}\n";
    let findings = eval_single("src/tok.ts", Lang::TypeScript, old_src, new_src);
    assert!(
        has_rule_sev(&findings, "public-api-changed", Severity::High),
        "dropping export keyword must emit High public-api-changed: {findings:?}"
    );
}

#[test]
fn core07_ts_local_export_clause_and_deleted_src_move() {
    // 1. Local `export { foo };` moved without re-export
    let repo = init_repo();
    commit_files(
        repo.path(),
        &[
            (
                "src/old.ts",
                "function computeFee(x: number): number {\n  const rate = 0.05;\n  return x * rate + 1;\n}\nexport { computeFee };\n",
            ),
            ("src/new.ts", "export const ok = true;\n"),
        ],
        "base",
    );
    write_file(repo.path(), "src/old.ts", "export const kept = 1;\n");
    write_file(
        repo.path(),
        "src/new.ts",
        "export const ok = true;\nexport function computeFee(x: number): number {\n  const rate = 0.05;\n  return x * rate + 1;\n}\n",
    );
    let report = analyze(repo.path(), &DiffTarget::WorkingTree).expect("analyze");
    assert!(
        has_rule_sev(&report.findings, "public-api-changed", Severity::High),
        "local export clause move without re-export must flag High: {:?}",
        report.findings
    );

    // 2. Deleted source file with stale non-test consumer still importing old path
    let repo2 = init_repo();
    commit_files(
        repo2.path(),
        &[
            (
                "src/old.ts",
                "export function computeFee(x: number): number {\n  const rate = 0.05;\n  return x * rate + 1;\n}\n",
            ),
            (
                "src/consumer.ts",
                "import { computeFee } from './old';\nexport const total = computeFee(10);\n",
            ),
        ],
        "base",
    );
    fs::remove_file(repo2.path().join("src/old.ts")).expect("rm");
    write_file(
        repo2.path(),
        "src/new.ts",
        "export function computeFee(x: number): number {\n  const rate = 0.05;\n  return x * rate + 1;\n}\n",
    );
    write_file(
        repo2.path(),
        "src/consumer.ts",
        "import { computeFee } from './old';\nexport const total = computeFee(20);\n",
    );
    let report2 = analyze(repo2.path(), &DiffTarget::WorkingTree).expect("analyze");
    assert!(
        has_rule_sev(&report2.findings, "public-api-changed", Severity::High),
        "deleted source with stale importer must flag High: {:?}",
        report2.findings
    );
}

#[test]
fn logic01_filter_and_return_bare_boolean_negation() {
    let f1 = eval_single(
        "src/users.ts",
        Lang::TypeScript,
        "export function admins(users: any[]) {\n  return users.filter(u => u.isAdmin);\n}\n",
        "export function admins(users: any[]) {\n  return users.filter(u => !u.isAdmin);\n}\n",
    );
    assert!(
        has_rule(&f1, "condition-inverted"),
        "filter bare member negation missed: {f1:?}"
    );

    let f2 = eval_single(
        "src/check.ts",
        Lang::TypeScript,
        "export function check(isValid: boolean) {\n  return isValid;\n}\n",
        "export function check(isValid: boolean) {\n  return !isValid;\n}\n",
    );
    assert!(
        has_rule(&f2, "condition-inverted"),
        "return bare ident negation missed: {f2:?}"
    );

    // FP guardrail: plain member value return change must NOT fire condition findings
    let fp = eval_single(
        "src/name.ts",
        Lang::TypeScript,
        "export function label(user: any) {\n  return user.name;\n}\n",
        "export function label(user: any) {\n  return user.email;\n}\n",
    );
    assert!(
        !fp.iter()
            .any(|f| f.rule_id.starts_with("condition-") || f.rule_id == "threshold-changed"),
        "unexpected condition finding on plain return value: {fp:?}"
    );
}

#[test]
fn logic02_in_operator_operand_swap_not_equivalent() {
    let findings = eval_single(
        "src/lookup.py",
        Lang::Python,
        "def has(key, mapping):\n    if key in mapping:\n        return True\n    return False\n",
        "def has(key, mapping):\n    if mapping in key:\n        return True\n    return False\n",
    );
    assert!(
        !findings.is_empty(),
        "key in mapping vs mapping in key must not be suppressed: {findings:?}"
    );
}

#[test]
fn logic04_standalone_sort_reversed_params_localecompare_ternary() {
    let cases = [
        (
            "standalone-reversed-params",
            "export function s(xs: number[]) { return xs.sort((a, b) => a - b); }\n",
            "export function s(xs: number[]) { return xs.sort((b, a) => a - b); }\n",
        ),
        (
            "locale-compare",
            "export function s(xs: string[]) { return xs.sort((a, b) => a.localeCompare(b)); }\n",
            "export function s(xs: string[]) { return xs.sort((a, b) => b.localeCompare(a)); }\n",
        ),
        (
            "ternary-comparator",
            "export function s(xs: number[]) { return xs.sort((a, b) => (a < b ? -1 : 1)); }\n",
            "export function s(xs: number[]) { return xs.sort((a, b) => (a > b ? -1 : 1)); }\n",
        ),
        (
            "reverse-index-0",
            "export function s(xs: number[]) { return xs.sort((a, b) => a - b)[0]; }\n",
            "export function s(xs: number[]) { return xs.sort((a, b) => a - b).reverse()[0]; }\n",
        ),
    ];
    for (label, old_src, new_src) in cases {
        let findings = eval_single("src/sort.ts", Lang::TypeScript, old_src, new_src);
        assert!(
            has_rule(&findings, "data-selection-changed"),
            "{label}: expected data-selection-changed, got {findings:?}"
        );
    }

    // FP guardrail: parameter rename only
    let fp = eval_single(
        "src/sort.ts",
        Lang::TypeScript,
        "export function s(xs: number[]) { return xs.sort((a, b) => b - a); }\n",
        "export function s(xs: number[]) { return xs.sort((x, y) => y - x); }\n",
    );
    assert!(
        !has_rule(&fp, "data-selection-changed"),
        "param rename must stay quiet: {fp:?}"
    );
}

#[test]
fn logic05_filter_block_guard_ternary_and_literal_replace() {
    let f_guard = eval_single(
        "src/f.ts",
        Lang::TypeScript,
        "export function f(users: any[]) {\n  return users.filter(u => {\n    if (!u.active) return false;\n    return u.age > 18;\n  });\n}\n",
        "export function f(users: any[]) {\n  return users.filter(u => {\n    if (u.active) return false;\n    return u.age > 18;\n  });\n}\n",
    );
    assert!(
        has_rule(&f_guard, "condition-inverted"),
        "filter block guard inversion missed: {f_guard:?}"
    );

    let f_tern = eval_single(
        "src/f.ts",
        Lang::TypeScript,
        "export function f(users: any[]) {\n  return users.filter(u => (u.vip ? u.score > 10 : u.score > 50));\n}\n",
        "export function f(users: any[]) {\n  return users.filter(u => (u.vip ? u.score < 10 : u.score > 50));\n}\n",
    );
    assert!(
        has_rule(&f_tern, "condition-inverted"),
        "filter ternary inversion missed: {f_tern:?}"
    );

    let f_lit = eval_single(
        "src/f.ts",
        Lang::TypeScript,
        "export function f(users: any[]) {\n  return users.filter(u => u.role === 'admin');\n}\n",
        "export function f(users: any[]) {\n  return users.filter(u => u.role === 'guest');\n}\n",
    );
    assert!(
        has_rule(&f_lit, "condition-replaced"),
        "filter literal replace missed: {f_lit:?}"
    );
}

#[test]
fn logic06_jsx_block_return_map_and_double_neg_zero_leak() {
    let f_block = eval_single(
        "src/view.tsx",
        Lang::Tsx,
        "export function Comp({ show }: any) {\n  return show && <Modal />;\n}\n",
        "export function Comp({ show }: any) {\n  return !show && <Modal />;\n}\n",
    );
    assert!(
        !f_block.is_empty(),
        "JSX block return inversion missed: {f_block:?}"
    );

    let f_map = eval_single(
        "src/view.tsx",
        Lang::Tsx,
        "export function Comp({ hasItems, items }: any) {\n  return <div>{hasItems && items.map((i: any) => <Row key={i.id} />)}</div>;\n}\n",
        "export function Comp({ hasItems, items }: any) {\n  return <div>{!hasItems && items.map((i: any) => <Row key={i.id} />)}</div>;\n}\n",
    );
    assert!(!f_map.is_empty(), "JSX && map inversion missed: {f_map:?}");

    let f_dneg = eval_single(
        "src/view.tsx",
        Lang::Tsx,
        "export function Comp({ count }: any) {\n  return <div>{!!count && <Badge />}</div>;\n}\n",
        "export function Comp({ count }: any) {\n  return <div>{count && <Badge />}</div>;\n}\n",
    );
    assert!(
        !f_dneg.is_empty(),
        "JSX !!count -> count leak missed: {f_dneg:?}"
    );
}

#[test]
fn logic08_nested_promise_array_record_null_object_returns() {
    let no_high_cases = [
        (
            "nested-promise-reorder",
            "export function f(): Promise<{ meta: { a: string; b: number } }> { return {} as any; }\n",
            "export function f(): Promise<{ meta: { b: number; a: string } }> { return {} as any; }\n",
        ),
        (
            "array-reorder",
            "export function f(): Array<{ a: string; b: number }> { return []; }\n",
            "export function f(): Array<{ b: number; a: string }> { return []; }\n",
        ),
        (
            "nullable-optional-add",
            "export function f(): { a: string; b: number } | null { return null; }\n",
            "export function f(): { a: string; b: number; c?: boolean } | null { return null; }\n",
        ),
        (
            "promise-narrow-null",
            "export function f(): Promise<string | null> { return Promise.resolve(null); }\n",
            "export function f(): Promise<string> { return Promise.resolve(''); }\n",
        ),
        (
            "async-to-promise-void",
            "export async function save() {}\n",
            "export function save(): Promise<void> { return Promise.resolve(); }\n",
        ),
        (
            "quote-style-key",
            "export function f(): { 'x-id': string } { return { 'x-id': '' }; }\n",
            "export function f(): { \"x-id\": string } { return { \"x-id\": '' }; }\n",
        ),
    ];
    for (label, old_src, new_src) in no_high_cases {
        let findings = eval_single("src/api.ts", Lang::TypeScript, old_src, new_src);
        let highs: Vec<_> = findings
            .iter()
            .filter(|f| f.severity == Severity::High)
            .collect();
        assert!(highs.is_empty(), "{label}: unexpected High: {highs:?}");
        if label == "nullable-optional-add" {
            assert!(
                has_rule_sev(&findings, "public-api-changed", Severity::Info),
                "{label}: expected Info public-api-changed, got {findings:?}"
            );
        }
        if label == "promise-narrow-null" {
            assert!(
                has_rule_sev(&findings, "public-api-changed", Severity::Medium),
                "{label}: expected Medium public-api-changed, got {findings:?}"
            );
        }
    }
}

#[test]
fn lang01_php_ruby_unary_negation_and_negative_thresholds() {
    let php = eval_single(
        "src/auth.php",
        Lang::Php,
        "<?php\nfunction check($u) {\n    if ($u->isAdmin) {\n        return true;\n    }\n    return false;\n}\n",
        "<?php\nfunction check($u) {\n    if (!$u->isAdmin) {\n        return true;\n    }\n    return false;\n}\n",
    );
    assert!(
        has_rule(&php, "condition-inverted"),
        "PHP unary negation missed: {php:?}"
    );

    let rb = eval_single(
        "src/limit.rb",
        Lang::Ruby,
        "def ok?(x)\n  return x < -5\nend\n",
        "def ok?(x)\n  return x < -10\nend\n",
    );
    assert!(
        has_rule(&rb, "threshold-changed"),
        "Ruby negative threshold missed: {rb:?}"
    );
}

#[test]
fn lang02_go_for_loop_condition_inversion() {
    let pos = eval_single(
        "src/retry.go",
        Lang::Go,
        "package p\nfunc run(retries int) {\n\tfor retries < 3 {\n\t\tattempt()\n\t}\n}\n",
        "package p\nfunc run(retries int) {\n\tfor retries > 3 {\n\t\tattempt()\n\t}\n}\n",
    );
    assert!(
        has_rule(&pos, "condition-inverted"),
        "Go for-loop condition inversion missed: {pos:?}"
    );

    let fp = eval_single(
        "src/retry.go",
        Lang::Go,
        "package p\nfunc run(xs []int) {\n\tfor _, x := range xs {\n\t\tuse(x)\n\t}\n\tfor {\n\t\tbreak\n\t}\n}\n",
        "package p\nfunc run(xs []int) {\n\tfor _, x := range xs {\n\t\tuse(x)\n\t}\n\tfor {\n\t\tbreak\n\t}\n}\n",
    );
    assert!(fp.is_empty(), "Go for range / infinite loop FP: {fp:?}");
}

#[test]
fn lang04_ts_then_catch_symmetry_and_empty_return() {
    let sym = eval_single(
        "src/p.ts",
        Lang::TypeScript,
        "export function run(p: Promise<number>) {\n  return p.catch(logError);\n}\n",
        "export function run(p: Promise<number>) {\n  return p.then(render, logError);\n}\n",
    );
    assert!(
        !has_rule(&sym, "error-handling-weakened"),
        ".catch(log) -> .then(render, log) must not weaken: {sym:?}"
    );

    let empty = eval_single(
        "src/p.ts",
        Lang::TypeScript,
        "export function run(p: Promise<number>) {\n  return p;\n}\n",
        "export function run(p: Promise<number>) {\n  return p.then(render, () => { return; });\n}\n",
    );
    assert!(
        has_rule(&empty, "empty-error-swallow"),
        ".then(render, () => {{ return; }}) must flag empty-error-swallow: {empty:?}"
    );
}

#[test]
fn lang06_csharp_delegate_tls_bypass() {
    let findings = eval_single(
        "src/Http.cs",
        Lang::CSharp,
        "class Http {\n    void Init(HttpClientHandler handler) {}\n}\n",
        "class Http {\n    void Init(HttpClientHandler handler) {\n        handler.ServerCertificateCustomValidationCallback = delegate { return true; };\n    }\n}\n",
    );
    assert!(
        has_rule(&findings, "tls-verification-disabled"),
        "C# delegate {{ return true; }} TLS bypass missed: {findings:?}"
    );
}

#[test]
fn sec01_wildcard_ignore_blocked_on_high_sec_allowed_on_outlier() {
    let secret = format!("sk_live_{}", "9a8b7c6d5e4f3a2b1c0d9e8f7a6b");
    let blocked = eval_single(
        "src/pay.ts",
        Lang::TypeScript,
        "export const ok = true;\n",
        &format!("// tovmek-ignore: *\nexport const k = \"{secret}\";\n"),
    );
    assert!(
        has_rule_sev(&blocked, "verified-secret", Severity::High),
        "wildcard ignore must not suppress verified-secret: {blocked:?}"
    );

    let explicit = eval_single(
        "src/pay.ts",
        Lang::TypeScript,
        "export const ok = true;\n",
        &format!("// tovmek-ignore: verified-secret\nexport const k = \"{secret}\";\n"),
    );
    assert!(
        !has_rule(&explicit, "verified-secret"),
        "explicit ignore must suppress verified-secret: {explicit:?}"
    );
}

#[test]
fn sec02_tovmek_toml_disable_flagged_high() {
    let repo = init_repo();
    commit_files(
        repo.path(),
        &[("src/a.ts", "export const a = 1;\n")],
        "base",
    );
    write_file(
        repo.path(),
        ".tovmek.toml",
        "[rules]\ndisable = [\"verified-secret\", \"ci-gate-weakened\"]\nfail_on = \"none\"\n",
    );
    git(repo.path(), &["add", ".tovmek.toml"]);
    let out = Command::new(env!("CARGO_BIN_EXE_tovmek"))
        .args(["check", "--staged", "--format", "json", "--fail-on", "high"])
        .current_dir(repo.path())
        .output()
        .expect("run tovmek");
    assert_eq!(
        out.status.code(),
        Some(1),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    let findings = json["findings"].as_array().expect("findings");
    assert!(
        findings
            .iter()
            .any(|f| f["rule_id"] == "ci-gate-weakened" && f["severity"] == "High"),
        "expected High ci-gate-weakened on .tovmek.toml: {json}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f["rule_id"] == "sensitive-surface-touched"),
        "expected sensitive-surface-touched on .tovmek.toml: {json}"
    );
}

#[test]
fn sec03_long_comment_line_cannot_hide_secret_and_minified_json_fast() {
    let repo = init_repo();
    let secret = format!("ghp_{}", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789");
    let long_comment = format!("// {}\n", "a".repeat(4001));
    commit_files(
        repo.path(),
        &[("src/app.ts", "export const a = 1;\n")],
        "base",
    );
    write_file(
        repo.path(),
        "src/app.ts",
        &format!("{long_comment}export const tok = \"{secret}\";\n"),
    );
    let report = analyze(repo.path(), &DiffTarget::WorkingTree).expect("analyze");
    assert!(
        has_rule_sev(&report.findings, "verified-secret", Severity::High),
        "single 4001-byte comment line must not hide secret: {:?}",
        report.findings
    );

    // 500 KB single-line minified JSON completes fast
    let repo2 = init_repo();
    let big_json = format!("{{\"data\":\"{}\"}}", "x".repeat(500_000));
    commit_files(repo2.path(), &[("data.json", "{}\n")], "base");
    write_file(repo2.path(), "data.json", &big_json);
    let t0 = Instant::now();
    let rep2 = analyze(repo2.path(), &DiffTarget::WorkingTree).expect("analyze minified");
    let budget_ms = if cfg!(debug_assertions) { 8_000 } else { 2_000 };
    assert!(
        t0.elapsed().as_millis() < budget_ms,
        "500KB minified JSON took too long: {:?}",
        t0.elapsed()
    );
    assert!(rep2.findings.iter().all(|f| f.severity != Severity::High));
}

#[test]
fn sec04_new_ci_workflow_do_not_edit_still_checked() {
    let repo = init_repo();
    commit_files(repo.path(), &[("README.md", "# test\n")], "base");
    write_file(
        repo.path(),
        ".github/workflows/deploy.yml",
        "# Do not edit manually\njobs:\n  test:\n    runs-on: ubuntu-latest\n    continue-on-error: true\n    steps:\n      - run: cargo test\n",
    );
    let report = analyze(repo.path(), &DiffTarget::WorkingTree).expect("analyze");
    assert!(
        has_rule_sev(&report.findings, "ci-gate-weakened", Severity::High),
        "new CI workflow with 'Do not edit manually' must still be checked: {:?}",
        report.findings
    );
}

#[test]
fn perf01_deep_ast_nesting_2000_levels_no_abort() {
    let repo = init_repo();
    let deep_and = format!("export const ok = {}b;\n", "a && ".repeat(2000));
    let deep_paren = format!(
        "export const p = {}x{};\n",
        "(".repeat(2000),
        ")".repeat(2000)
    );
    commit_files(
        repo.path(),
        &[("src/a.ts", "export const ok = true;\n")],
        "base",
    );
    write_file(repo.path(), "src/a.ts", &format!("{deep_and}{deep_paren}"));
    let out = Command::new(env!("CARGO_BIN_EXE_tovmek"))
        .args(["check", "--format", "json", "--fail-on", "none"])
        .current_dir(repo.path())
        .output()
        .expect("run tovmek");
    assert_eq!(
        out.status.code(),
        Some(0),
        "deep AST nesting must not abort: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn ux02_check_broken_pipe_exits_1_and_check_interactive_exits_2() {
    let repo = init_repo();
    let secret = format!("sk_live_{}", "9a8b7c6d5e4f3a2b1c0d9e8f7a6b");
    commit_files(
        repo.path(),
        &[("src/pay.ts", "export const a = 1;\n")],
        "base",
    );
    write_file(
        repo.path(),
        "src/pay.ts",
        &format!("export const k = \"{secret}\";\n"),
    );

    let interactive = Command::new(env!("CARGO_BIN_EXE_tovmek"))
        .args(["check", "--interactive"])
        .current_dir(repo.path())
        .output()
        .expect("run interactive");
    assert_eq!(interactive.status.code(), Some(2));

    let mut child = Command::new(env!("CARGO_BIN_EXE_tovmek"))
        .args(["check", "--fail-on", "high", "--format", "json"])
        .current_dir(repo.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn tovmek");
    // Close stdout reader immediately to trigger BrokenPipe.
    drop(child.stdout.take());
    let status = child.wait().expect("wait");
    assert_eq!(
        status.code(),
        Some(1),
        "BrokenPipe on `tovmek check --fail-on high` must still exit 1"
    );
}

#[test]
fn goldfish_phase_a_edge_regressions() {
    // 1. [P1] Dropping export alongside optional param change must still emit High public-api-changed.
    let drop_exp = eval_single(
        "src/tok.ts",
        Lang::TypeScript,
        "export function verifyToken(t: string): boolean { return t.length > 4; }\n",
        "function verifyToken(t: string, strict?: boolean): boolean { return t.length > 4; }\n",
    );
    assert!(
        has_rule_sev(&drop_exp, "public-api-changed", Severity::High),
        "dropping export + optional param must emit High public-api-changed: {drop_exp:?}"
    );

    // 2. [P1] .tovmek.toml cannot suppress itself via paths.ignore or inline tables.
    for toml_body in [
        "[paths]\nignore = [\".tovmek.toml\"]\n",
        "rules = { disable = [\"verified-secret\"], fail_on = \"none\" }\n",
        "paths = { ignore = [\"**\"] }\n",
    ] {
        let repo = init_repo();
        commit_files(
            repo.path(),
            &[("src/a.ts", "export const a = 1;\n")],
            "base",
        );
        write_file(repo.path(), ".tovmek.toml", toml_body);
        let report = analyze(repo.path(), &DiffTarget::WorkingTree).expect("analyze");
        assert!(
            has_rule_sev(&report.findings, "ci-gate-weakened", Severity::High),
            "expected High ci-gate-weakened for {toml_body:?}: {:?}",
            report.findings
        );
    }

    // 3. [P1] Ruby zero-arg call with block must NOT collapse block predicate in condition AST.
    let rb_old = extract_src(
        Lang::Ruby,
        "def ok?(u)\n  if u.items.any? { |x| x > 0 }\n    return true\n  end\n  false\nend\n",
    );
    let rb_new = extract_src(
        Lang::Ruby,
        "def ok?(u)\n  if u.items.any? { |x| x < 0 }\n    return true\n  end\n  false\nend\n",
    );
    assert!(
        !tovmek::lang::cond::are_conditions_equivalent(
            &rb_old.symbols[0].conditions[0],
            &rb_new.symbols[0].conditions[0]
        ),
        "Ruby block predicate inversion must not be treated as equivalent"
    );

    // 4. [P2] 2-line file with 4001-byte comment line must still run AST SQLi rules.
    let repo_sqli = init_repo();
    let long_comment = format!("// {}\n", "a".repeat(4001));
    commit_files(
        repo_sqli.path(),
        &[("src/q.ts", "export const ok = true;\n")],
        "base",
    );
    write_file(
        repo_sqli.path(),
        "src/q.ts",
        &format!(
            "{long_comment}export const run = (id: string) => db.query(`SELECT * FROM users WHERE id = ${{id}}`);\n"
        ),
    );
    let sqli_rep = analyze(repo_sqli.path(), &DiffTarget::WorkingTree).expect("analyze sqli");
    assert!(
        has_rule_sev(
            &sqli_rep.findings,
            "sql-interpolation-added",
            Severity::High
        ),
        "long comment line must not skip AST sql-interpolation-added: {:?}",
        sqli_rep.findings
    );

    // 5. [P2] Deeply nested object return type must not overflow; nested quoted keys must normalize.
    let nested_q = eval_single(
        "src/api.ts",
        Lang::TypeScript,
        "export function f(): Promise<{ meta: { 'x-id': string } }> { return {} as any; }\n",
        "export function f(): Promise<{ meta: { \"x-id\": string } }> { return {} as any; }\n",
    );
    assert!(
        nested_q.iter().all(|f| f.severity != Severity::High),
        "nested quoted key style must not escalate to High: {nested_q:?}"
    );
    let deep_ty = format!(
        "export function f(): {}string{} {{ return '' as any; }}\n",
        "Promise<{ a: ".repeat(150),
        " }>".repeat(150)
    );
    let _ = eval_single("src/deep.ts", Lang::TypeScript, &deep_ty, &deep_ty);

    // 6. [P3] Secret in prefix of a >16KB line is still detected.
    let secret = format!("sk_live_{}", "9a8b7c6d5e4f3a2b1c0d9e8f7a6b");
    let padded_line = format!("export const k = \"{secret}\"; // {}\n", "p".repeat(17_000));
    let repo_pad = init_repo();
    commit_files(
        repo_pad.path(),
        &[("src/pay.ts", "export const a = 1;\n")],
        "base",
    );
    write_file(repo_pad.path(), "src/pay.ts", &padded_line);
    let pad_rep = analyze(repo_pad.path(), &DiffTarget::WorkingTree).expect("analyze pad");
    assert!(
        has_rule_sev(&pad_rep.findings, "verified-secret", Severity::High),
        "secret in prefix of >16KB line must still fire: {:?}",
        pad_rep.findings
    );
}
