use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::style::Color;
use tempfile::TempDir;
use tovmek::classify::{FileTier, classify};
use tovmek::config::Config;
use tovmek::delta::compute_diff_deltas;
use tovmek::ingest::{ChangeKind, DiffTarget, EntryKind, ingest};
use tovmek::ir::FileSemantics;
use tovmek::lang::extract;
use tovmek::line_diff::{diff_lines, diff_lines_for_path};
use tovmek::parse::{Lang, ParseExtractJob, parallel_parse_extract, parse_bytes};
use tovmek::report::{
    CoverageSummary, ReportSummary, ReviewReport, SCHEMA_VERSION, Timings, render_json,
    render_markdown, render_prompt, render_sarif, render_text,
};
use tovmek::rules::{
    Confidence, Finding, FindingKind, RuleFileInput, Severity, evaluate_file_rules,
};
use tovmek::tui::actions::format_agent_prompt;
use tovmek::tui::diff_view::build_file_diff;
use tovmek::tui::state::{ActionRequest, AppState};
use tovmek::tui::ui::render;
use tovmek::{analyze, analyze_with_sources};

fn extract_src(lang: Lang, src: &str, file_is_test: bool) -> FileSemantics {
    let tree = parse_bytes(lang, src.as_bytes()).expect("parse");
    extract(lang, src.as_bytes(), &tree, file_is_test)
}

fn eval_single(
    path: &str,
    lang: Lang,
    tier: FileTier,
    old_src: &str,
    new_src: &str,
) -> Vec<Finding> {
    let is_test = tier == FileTier::Test;
    let old_sem = extract_src(lang, old_src, is_test);
    let new_sem = extract_src(lang, new_src, is_test);
    let deltas = compute_diff_deltas(&[(path.to_string(), Some(&old_sem), Some(&new_sem))]);
    let ld = diff_lines_for_path(path, old_src.as_bytes(), new_src.as_bytes());
    evaluate_file_rules(&RuleFileInput {
        path,
        tier,
        change: "M",
        new_bytes: Some(new_src.as_bytes()),
        line_diff: &ld,
        delta: &deltas[0],
        new_parsed: true,
    })
}

fn has_rule(findings: &[Finding], rule_id: &str) -> bool {
    findings.iter().any(|f| f.rule_id == rule_id)
}

fn init_repo() -> TempDir {
    let dir = TempDir::new().expect("tempdir");
    git(dir.path(), &["init", "-q"]);
    git(dir.path(), &["config", "user.name", "Audit"]);
    git(dir.path(), &["config", "user.email", "audit@example.com"]);
    git(dir.path(), &["config", "core.autocrlf", "false"]);
    dir
}

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .expect("git");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn write_file(dir: &Path, rel: &str, content: &[u8]) {
    let p = dir.join(rel);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).expect("mkdir");
    }
    fs::write(p, content).expect("write");
}

#[test]
fn b01_guard_arm_swap_with_fallthrough_stays_quiet() {
    let old_src = "export function run(x: boolean) {\n  if (x) { return 1; }\n  return 2;\n}\n";
    let new_src = "export function run(x: boolean) {\n  if (!x) { return 2; }\n  return 1;\n}\n";
    let f = eval_single(
        "src/a.ts",
        Lang::TypeScript,
        FileTier::Prod,
        old_src,
        new_src,
    );
    assert!(
        !has_rule(&f, "condition-inverted"),
        "equivalent guard flip with swapped fallthrough should stay quiet: {f:?}"
    );
}

#[test]
fn b02_placeholder_heuristic_requires_explicit_marker() {
    let old_src = "export function q(db: any, userId: string) { return db.query('SELECT 1'); }\n";
    let new_src = "export function q(db: any, userId: string) { return db.query(`SELECT * FROM users WHERE id = ${userId}`); }\n";
    let f = eval_single(
        "src/db.ts",
        Lang::TypeScript,
        FileTier::Prod,
        old_src,
        new_src,
    );
    assert!(has_rule(&f, "sql-interpolation-added"), "{f:?}");

    let trap = "export function q(db: any, userInput: string) { const sql = `SELECT * FROM users WHERE name = '${userInput}'`; return db.query(sql); }\n";
    let f_trap = eval_single("src/db.ts", Lang::TypeScript, FileTier::Prod, old_src, trap);
    assert!(has_rule(&f_trap, "sql-interpolation-added"), "{f_trap:?}");
}

#[test]
fn b03_b04_b05_assertions_and_cross_file_moves() {
    // B03: removed test helper with assertions drops effective assertions.
    let old_t = "function helper() { expect(1).toBe(1); }\ntest('a', () => { helper(); });\n";
    let new_t = "test('a', () => { const x = 1; });\n";
    let ft = eval_single(
        "tests/a.test.ts",
        Lang::TypeScript,
        FileTier::Test,
        old_t,
        new_t,
    );
    assert!(has_rule(&ft, "deleted-test-assertions"), "{ft:?}");

    // B04: moving a primitive from test to prod must not be suppressed.
    let old_test = "test('x', () => { try { work(); } catch (e) {} });\n";
    let new_test = "test('x', () => { expect(1).toBe(1); });\n";
    let old_prod = "export function f() { return 1; }\n";
    let new_prod = "export function f() { try { work(); } catch (e) {} return 1; }\n";
    let ot = extract_src(Lang::TypeScript, old_test, true);
    let nt = extract_src(Lang::TypeScript, new_test, true);
    let op = extract_src(Lang::TypeScript, old_prod, false);
    let np = extract_src(Lang::TypeScript, new_prod, false);
    let deltas = compute_diff_deltas(&[
        ("tests/a.test.ts".to_string(), Some(&ot), Some(&nt)),
        ("src/a.ts".to_string(), Some(&op), Some(&np)),
    ]);
    let ld_p = diff_lines(old_prod.as_bytes(), new_prod.as_bytes());
    let fp = evaluate_file_rules(&RuleFileInput {
        path: "src/a.ts",
        tier: FileTier::Prod,
        change: "M",
        new_bytes: Some(new_prod.as_bytes()),
        line_diff: &ld_p,
        delta: &deltas[1],
        new_parsed: true,
    });
    assert!(has_rule(&fp, "empty-error-swallow"), "{fp:?}");

    // B05: cross-file move that also drops a guard still reports guard-clause-removed.
    let shared = "  const a = user.name.trim();\n  const b = user.email.toLowerCase();\n  const c = user.role === 'admin' ? 10 : 20;\n  const d = user.score + c + a.length + b.length;\n  return d > 0 && user.active && user.verified;\n";
    let o_from =
        format!("export function check(user: any) {{\n  if (!user) return false;\n{shared}}}\n");
    let n_from = "";
    let o_to = "";
    let n_to = format!("export function check(user: any) {{\n{shared}}}\n");
    let sf_o = extract_src(Lang::TypeScript, &o_from, false);
    let sf_n = extract_src(Lang::TypeScript, n_from, false);
    let st_o = extract_src(Lang::TypeScript, o_to, false);
    let st_n = extract_src(Lang::TypeScript, &n_to, false);
    let d_move = compute_diff_deltas(&[
        ("src/old.ts".to_string(), Some(&sf_o), Some(&sf_n)),
        ("src/new.ts".to_string(), Some(&st_o), Some(&st_n)),
    ]);
    let ld_to = diff_lines(o_to.as_bytes(), n_to.as_bytes());
    let f_to = evaluate_file_rules(&RuleFileInput {
        path: "src/new.ts",
        tier: FileTier::Prod,
        change: "A",
        new_bytes: Some(n_to.as_bytes()),
        line_diff: &ld_to,
        delta: &d_move[1],
        new_parsed: true,
    });
    assert!(has_rule(&f_to, "guard-clause-removed"), "{f_to:?}");
    assert!(!has_rule(&f_to, "public-api-changed"), "{f_to:?}");
}

#[test]
fn b06_sql_schema_and_quote_handling() {
    let old_sql = "CREATE TABLE a.tmp (id INT);\n";
    let new_sql = "CREATE TABLE a.tmp (id INT);\nDROP TABLE b.tmp;\n";
    let ld = diff_lines(old_sql.as_bytes(), new_sql.as_bytes());
    let empty = FileSemantics::default();
    let deltas =
        compute_diff_deltas(&[("migrations/001.sql".to_string(), Some(&empty), Some(&empty))]);
    let f = evaluate_file_rules(&RuleFileInput {
        path: "migrations/001.sql",
        tier: FileTier::Prod,
        change: "M",
        new_bytes: Some(new_sql.as_bytes()),
        line_diff: &ld,
        delta: &deltas[0],
        new_parsed: false,
    });
    assert!(has_rule(&f, "destructive-sql-migration"), "{f:?}");

    let old_q = "SELECT 1;\n";
    let new_q = "SELECT 'C:\\');\nDROP TABLE users;\n";
    let ld_q = diff_lines(old_q.as_bytes(), new_q.as_bytes());
    let f_q = evaluate_file_rules(&RuleFileInput {
        path: "migrations/002.sql",
        tier: FileTier::Prod,
        change: "M",
        new_bytes: Some(new_q.as_bytes()),
        line_diff: &ld_q,
        delta: &deltas[0],
        new_parsed: false,
    });
    assert!(has_rule(&f_q, "destructive-sql-migration"), "{f_q:?}");
}

#[test]
fn b07_b08_b11_ts_cpp_and_csharp_extraction() {
    // B07: abstract class & object literal methods in TS.
    let old_ts = "export abstract class Base {\n  run(x: number) { if (x > 5) return 1; return 0; }\n}\nexport const svc = {\n  check(a: boolean) { if (!a) return false; return true; }\n};\n";
    let new_ts = "export abstract class Base {\n  run(x: number) { if (x > 50) return 1; return 0; }\n}\nexport const svc = {\n  check(a: boolean) { return true; }\n};\n";
    let f_ts = eval_single(
        "src/svc.ts",
        Lang::TypeScript,
        FileTier::Prod,
        old_ts,
        new_ts,
    );
    assert!(has_rule(&f_ts, "threshold-changed"), "{f_ts:?}");
    assert!(has_rule(&f_ts, "guard-clause-removed"), "{f_ts:?}");

    // B08: C/C++ #ifdef and extern "C".
    let old_cpp = "#ifdef FOO\nextern \"C\" {\nint check(int x) { if (x > 5) return 1; return 0; }\n}\n#endif\n";
    let new_cpp = "#ifdef FOO\nextern \"C\" {\nint check(int x) { if (x > 50) return 1; return 0; }\n}\n#endif\n";
    let f_cpp = eval_single("src/a.cpp", Lang::Cpp, FileTier::Prod, old_cpp, new_cpp);
    assert!(has_rule(&f_cpp, "threshold-changed"), "{f_cpp:?}");

    // B11: C# interpolated string SQL injection.
    let old_cs = "class Repo { void Q(Db db, string id) { db.ExecuteSqlRaw(\"SELECT 1\"); } }\n";
    let new_cs = "class Repo { void Q(Db db, string id) { db.ExecuteSqlRaw($\"SELECT * FROM users WHERE id = {id}\"); } }\n";
    let f_cs = eval_single("src/Repo.cs", Lang::CSharp, FileTier::Prod, old_cs, new_cs);
    assert!(has_rule(&f_cs, "sql-interpolation-added"), "{f_cs:?}");
}

#[test]
fn b09_five_languages_extract_conditions_and_arith() {
    let cases = [
        (
            "src/Calc.java",
            Lang::Java,
            "class Calc { int f(int x, int d) { if (x > 5) return x - d; return 0; } }",
            "class Calc { int f(int x, int d) { if (x > 50) return x + d; return 0; } }",
        ),
        (
            "src/Calc.cs",
            Lang::CSharp,
            "class Calc { int F(int x, int d) { if (x > 5) return x - d; return 0; } }",
            "class Calc { int F(int x, int d) { if (x > 50) return x + d; return 0; } }",
        ),
        (
            "src/calc.cpp",
            Lang::Cpp,
            "int f(int x, int d) { if (x > 5) return x - d; return 0; }",
            "int f(int x, int d) { if (x > 50) return x + d; return 0; }",
        ),
        (
            "src/calc.php",
            Lang::Php,
            "<?php function f($x, $d) { if ($x > 5) { return $x - $d; } return 0; }",
            "<?php function f($x, $d) { if ($x > 50) { return $x + $d; } return 0; }",
        ),
        (
            "src/calc.rb",
            Lang::Ruby,
            "def f(x, d)\n  return x - d if x > 5\n  0\nend\n",
            "def f(x, d)\n  return x + d if x > 50\n  0\nend\n",
        ),
    ];
    for (path, lang, old_s, new_s) in cases {
        let f = eval_single(path, lang, FileTier::Prod, old_s, new_s);
        assert!(has_rule(&f, "threshold-changed"), "{path}: {f:?}");
        assert!(has_rule(&f, "arithmetic-operator-changed"), "{path}: {f:?}");
    }

    // Ruby unless == negated if must not fire condition-inverted.
    let rb_old = "def g(ok)\n  return false if !ok\n  true\nend\n";
    let rb_new = "def g(ok)\n  return false unless ok\n  true\nend\n";
    let f_rb = eval_single("src/g.rb", Lang::Ruby, FileTier::Prod, rb_old, rb_new);
    assert!(!has_rule(&f_rb, "condition-inverted"), "{f_rb:?}");
}

#[test]
fn b10_tui_prompt_uses_neutral_verify_framing() {
    let f = Finding {
        rule_id: "threshold-changed",
        severity: Severity::Medium,
        kind: FindingKind::Signal,
        confidence: Confidence::High,
        path: "src/a.ts".to_string(),
        line: Some(1),
        end_line: Some(1),
        symbol: Some("check".to_string()),
        message: "Threshold changed".to_string(),
        evidence: Some("x > 5 -> x > 50".to_string()),
        suppression_hint: "tovmek-ignore: threshold-changed".to_string(),
        context: None,
    };
    let out = format_agent_prompt("src/a.ts", &[&f], Some(b"if (x > 50) return;\n"), Some(1));
    assert!(
        out.contains("Do not blindly revert intentional changes"),
        "{out}"
    );
    assert!(out.contains("Review Signals"), "{out}");
}

#[test]
fn b13_b15_b20_b21_security_and_skip_coverage() {
    // B13: jwt.verify ignoreExpiration: true & unscoped jwt.decode.
    let old_j = "import jwt from 'jsonwebtoken';\nexport function v(t: string, k: string) { return jwt.verify(t, k); }\n";
    let new_j = "import jwt from 'jsonwebtoken';\nexport function v(t: string, k: string) { return jwt.verify(t, k, { ignoreExpiration: true }); }\n";
    assert!(has_rule(
        &eval_single(
            "src/auth.ts",
            Lang::TypeScript,
            FileTier::Prod,
            old_j,
            new_j
        ),
        "auth-bypass-added"
    ));

    // B20: spawn import must not trigger bare exec(); author.ts not auth-sensitive.
    let old_sp =
        "import { spawn } from 'child_process';\nexport function r(cmd: string) { return cmd; }\n";
    let new_sp = "import { spawn } from 'child_process';\nexport function r(cmd: string) { return exec(cmd); }\n";
    assert!(!has_rule(
        &eval_single("src/r.ts", Lang::TypeScript, FileTier::Prod, old_sp, new_sp),
        "command-injection-added"
    ));
    let f_author = eval_single(
        "src/author.ts",
        Lang::TypeScript,
        FileTier::Prod,
        "export const a = 1;\n",
        "export const a = 2;\n",
    );
    assert!(
        !has_rule(&f_author, "sensitive-surface-touched"),
        "{f_author:?}"
    );

    // B21: TS .only / fit / it.todo, C# Skip named arg check, RS format macro inline capture, PHP heredoc + .=, TS += non-SQL.
    let f_skip = eval_single(
        "tests/a.test.ts",
        Lang::TypeScript,
        FileTier::Test,
        "it('a', () => { expect(1).toBe(1); });\n",
        "it.only('a', () => { expect(1).toBe(1); });\n",
    );
    assert!(has_rule(&f_skip, "skipped-test-added"), "{f_skip:?}");

    let f_cs_ok = eval_single(
        "tests/T.cs",
        Lang::CSharp,
        FileTier::Test,
        "class T { void A() {} }\n",
        "class T { [Fact(DisplayName = \"Skip check\")] void A() { Assert.Equal(1, 1); } }\n",
    );
    assert!(!has_rule(&f_cs_ok, "skipped-test-added"), "{f_cs_ok:?}");

    let f_rs_sql = eval_single(
        "src/db.rs",
        Lang::Rust,
        FileTier::Prod,
        "pub fn q(conn: &Db, id: &str) { conn.execute(\"SELECT 1\"); }\n",
        "pub fn q(conn: &Db, id: &str) { conn.execute(&format!(\"SELECT * FROM u WHERE id = {id} AND t = {}\", 1)); }\n",
    );
    assert!(
        has_rule(&f_rs_sql, "sql-interpolation-added"),
        "{f_rs_sql:?}"
    );

    let f_php_hd = eval_single(
        "src/q.php",
        Lang::Php,
        FileTier::Prod,
        "<?php function q($db, $id) { $db->query('SELECT 1'); }",
        "<?php function q($db, $id) { $sql = <<<SQL\nSELECT * FROM users WHERE id = $id\nSQL;\n$db->query($sql); }",
    );
    assert!(
        has_rule(&f_php_hd, "sql-interpolation-added"),
        "{f_php_hd:?}"
    );

    let f_non_sql = eval_single(
        "src/s.ts",
        Lang::TypeScript,
        FileTier::Prod,
        "export function m(db: any, u: string) { return db.query('SELECT 1'); }\n",
        "export function m(db: any, u: string) { let msg = 'hello '; msg += u; return db.query(msg); }\n",
    );
    assert!(
        !has_rule(&f_non_sql, "sql-interpolation-added"),
        "{f_non_sql:?}"
    );

    // B15: while_statement threshold change.
    let f_while = eval_single(
        "src/w.ts",
        Lang::TypeScript,
        FileTier::Prod,
        "export function w(n: number) { while (n < 10) { n++; } }\n",
        "export function w(n: number) { while (n < 100) { n++; } }\n",
    );
    assert!(has_rule(&f_while, "threshold-changed"), "{f_while:?}");
}

#[test]
fn b16_b17_b19_b28_classification_indent_helper_and_removed_api() {
    // B16: requirements.txt is not Docs.
    let c = classify(
        "requirements.txt",
        EntryKind::Blob,
        &ChangeKind::Modified,
        Some(b"requests==2.31\n"),
        Some(b"requests==2.32\n"),
    );
    assert_ne!(c.tier, FileTier::Docs, "{c:?}");

    // B17: Python indent change is not whitespace-only.
    let ld_py = diff_lines_for_path("src/a.py", b"if ok:\n    return 1\n", b"if ok:\nreturn 1\n");
    assert!(ld_py.meaningful_lines > 0, "{ld_py:?}");

    // B19: helper extraction suppresses guard-clause-removed on caller.
    let old_h =
        "export function f(x: any) {\n  if (!x) throw new Error('bad');\n  return x.v;\n}\n";
    let new_h = "function validate(x: any) {\n  if (!x) throw new Error('bad');\n}\nexport function f(x: any) {\n  validate(x);\n  return x.v;\n}\n";
    let fh = eval_single("src/h.ts", Lang::TypeScript, FileTier::Prod, old_h, new_h);
    assert!(!has_rule(&fh, "guard-clause-removed"), "{fh:?}");

    // B28: removed public symbol is High / Alert.
    let old_api = "export function api(x: number) { return x; }\n";
    let new_api = "";
    let fa = eval_single(
        "src/api.ts",
        Lang::TypeScript,
        FileTier::Prod,
        old_api,
        new_api,
    );
    let rem = fa
        .iter()
        .find(|f| f.rule_id == "public-api-changed")
        .expect("removed api finding");
    assert_eq!(rem.severity, Severity::High);
    assert_eq!(rem.kind, FindingKind::Alert);
}

#[test]
fn b23_b24_b25_b29_formats_and_expr_selection() {
    // B23 + B24 + B25: SARIF optional region + full_evidence, prompt syntax-error warning, MD escaping.
    let long_ev = format!("{} -> {}", "a".repeat(120), "b".repeat(120));
    let report = ReviewReport {
        schema_version: SCHEMA_VERSION,
        target: "HEAD".to_string(),
        summary: ReportSummary {
            signals_medium: 1,
            signals_info: 1,
            ..ReportSummary::default()
        },
        coverage: CoverageSummary {
            files_read: 1,
            files_behavioral: 1,
            ..CoverageSummary::default()
        },
        groups: Vec::new(),
        findings: vec![
            Finding {
                rule_id: "sensitive-surface-touched",
                severity: Severity::Medium,
                kind: FindingKind::Signal,
                confidence: Confidence::Low,
                path: "src/auth|a`b.ts".to_string(),
                line: None,
                end_line: None,
                symbol: Some("svc".to_string()),
                message: "Pipe | and\nnewline".to_string(),
                evidence: Some(long_ev),
                suppression_hint: "tovmek-ignore: sensitive-surface-touched".to_string(),
                context: None,
            },
            Finding {
                rule_id: "syntax-error",
                severity: Severity::Info,
                kind: FindingKind::Signal,
                confidence: Confidence::High,
                path: "src/broken.ts".to_string(),
                line: Some(3),
                end_line: Some(3),
                symbol: None,
                message: "Syntax error".to_string(),
                evidence: None,
                suppression_hint: "tovmek-ignore: syntax-error".to_string(),
                context: None,
            },
        ],
        files: Vec::new(),
        timings: Timings::default(),
    };
    let sarif: serde_json::Value = serde_json::from_str(&render_sarif(&report)).expect("sarif");
    let r0 = &sarif["runs"][0]["results"][0];
    assert!(
        r0["locations"][0]["physicalLocation"]
            .get("region")
            .is_none()
    );
    assert_eq!(r0["properties"]["symbol"], "svc");
    assert!(r0["properties"]["fullEvidence"].as_str().unwrap().len() > 140);

    let prompt = render_prompt(&report);
    assert!(
        prompt.contains("syntax errors prevented full parsing"),
        "{prompt}"
    );
    assert!(prompt.contains("(1 info omitted)"), "{prompt}");

    let md = render_markdown(&report);
    assert!(md.contains("Pipe \\| and newline"), "{md}");
    assert!(md.contains("``src/auth\\|a`b.ts``"), "{md}");

    let _ = (render_json(&report), render_text(&report, false, false));

    // B29: constant numeric index shift (0->1 and 1->2) & Python list repetition skip.
    let f_idx0 = eval_single(
        "src/i.ts",
        Lang::TypeScript,
        FileTier::Prod,
        "export function g(a: number[]) { return a[0]; }\n",
        "export function g(a: number[]) { return a[1]; }\n",
    );
    assert!(has_rule(&f_idx0, "data-selection-changed"), "{f_idx0:?}");

    let f_idx = eval_single(
        "src/i.ts",
        Lang::TypeScript,
        FileTier::Prod,
        "export function g(a: number[]) { return a[1]; }\n",
        "export function g(a: number[]) { return a[2]; }\n",
    );
    assert!(has_rule(&f_idx, "data-selection-changed"), "{f_idx:?}");

    let f_rep = eval_single(
        "src/r.py",
        Lang::Python,
        FileTier::Prod,
        "def f(n):\n    return ['?'] * n\n",
        "def f(n):\n    return ['?'] + n\n",
    );
    assert!(
        !has_rule(&f_rep, "arithmetic-operator-changed"),
        "{f_rep:?}"
    );
}

#[test]
fn b30_non_utf8_diff_view_and_cli_exit_zero_on_clean_repo() {
    let view = build_file_diff(Some(&[0xff, 0x61]), Some(&[0xfe, 0x61]), &[], false);
    assert!(
        view.rows
            .iter()
            .any(|r| r.text.contains("non-UTF-8 encoding difference")),
        "{view:?}"
    );

    let repo = init_repo();
    write_file(repo.path(), "src/ok.ts", b"export const ok = 1;\n");
    git(repo.path(), &["add", "-A"]);
    git(repo.path(), &["commit", "-q", "-m", "init"]);

    let exe = env!("CARGO_BIN_EXE_tovmek");
    for fmt in ["text", "json", "sarif", "md", "prompt"] {
        let out = Command::new(exe)
            .args(["check", "--format", fmt, "--repo"])
            .arg(repo.path())
            .output()
            .expect("run cli");
        assert_eq!(out.status.code(), Some(0), "fmt={fmt}");
    }
}

#[test]
fn goldfish_review_regressions_sql_secrets_ignores_moves_and_py_cs_expr() {
    let empty = FileSemantics::default();
    let deltas =
        compute_diff_deltas(&[("migrations/003.sql".to_string(), Some(&empty), Some(&empty))]);

    // Qualified CREATE must not suppress unqualified DROP.
    let new_schema = "CREATE TABLE staging.users (id INT);\nDROP TABLE users;\n";
    let ld_s = diff_lines(b"SELECT 1;\n", new_schema.as_bytes());
    let f_s = evaluate_file_rules(&RuleFileInput {
        path: "migrations/003.sql",
        tier: FileTier::Prod,
        change: "M",
        new_bytes: Some(new_schema.as_bytes()),
        line_diff: &ld_s,
        delta: &deltas[0],
        new_parsed: false,
    });
    assert!(has_rule(&f_s, "destructive-sql-migration"), "{f_s:?}");

    // Same-line trailing backslash string followed by another string and DROP TABLE.
    let new_line_q = "INSERT INTO paths VALUES ('C:\\', 'ok'); DROP TABLE users;\n";
    let ld_lq = diff_lines(b"SELECT 1;\n", new_line_q.as_bytes());
    let f_lq = evaluate_file_rules(&RuleFileInput {
        path: "migrations/003.sql",
        tier: FileTier::Prod,
        change: "M",
        new_bytes: Some(new_line_q.as_bytes()),
        line_diff: &ld_lq,
        delta: &deltas[0],
        new_parsed: false,
    });
    assert!(has_rule(&f_lq, "destructive-sql-migration"), "{f_lq:?}");

    // Real secret inside URL with `example.com` must NOT be suppressed.
    let tok = format!("{}_{}", "ghp", "A1b2C3d4E5f6G7h8I9j0K1l2");
    let new_sec = format!("export const hook = \"https://example.com/hook?api_key={tok}\";\n");
    let f_sec = eval_single(
        "src/hook.ts",
        Lang::TypeScript,
        FileTier::Prod,
        "export const hook = '';\n",
        &new_sec,
    );
    assert!(has_rule(&f_sec, "verified-secret"), "{f_sec:?}");

    // Backtick string containing `// tovmek-ignore:` must NOT suppress finding.
    let f_bt = eval_single(
        "src/ig.ts",
        Lang::TypeScript,
        FileTier::Prod,
        "export function f(x: number) { return x > 5; }\n",
        "export function f(x: number) { const m = `// tovmek-ignore: threshold-changed`; return x > 50; }\n",
    );
    assert!(has_rule(&f_bt, "threshold-changed"), "{f_bt:?}");

    // Python inline comment inside concatenated SQL string stays StaticLiteral.
    let f_py_c = eval_single(
        "src/q.py",
        Lang::Python,
        FileTier::Prod,
        "def q(cur):\n    cur.execute('SELECT 1')\n",
        "def q(cur):\n    sql = (\n        'SELECT id '\n        # comment\n        'FROM users'\n    )\n    cur.execute(sql)\n",
    );
    assert!(!has_rule(&f_py_c, "sql-interpolation-added"), "{f_py_c:?}");

    // C# verbatim string containing backslash before Skip = must still flag skipped test.
    let f_cs_v = eval_single(
        "tests/V.cs",
        Lang::CSharp,
        FileTier::Test,
        "class V { void A() {} }\n",
        "class V { [Fact(DisplayName = @\"C:\\\", Skip = \"flaky\")] void A() { Assert.Equal(1, 1); } }\n",
    );
    assert!(has_rule(&f_cs_v, "skipped-test-added"), "{f_cs_v:?}");

    // Chained .get(N) after bracket indexing detects constant index shift.
    let f_chain = eval_single(
        "src/ch.ts",
        Lang::TypeScript,
        FileTier::Prod,
        "export function f(items: any[]) { return items[0].get(1); }\n",
        "export function f(items: any[]) { return items[0].get(2); }\n",
    );
    assert!(has_rule(&f_chain, "data-selection-changed"), "{f_chain:?}");

    // Cross-file move with arithmetic change still flags arithmetic-operator-changed.
    let shared_m =
        "  const a = x + 1;\n  const b = a * 2;\n  const c = b + 3;\n  const e = c + 4;\n";
    let o_m =
        format!("export function calc(x: number, d: number) {{\n{shared_m}  return e - d;\n}}\n");
    let n_m =
        format!("export function calc(x: number, d: number) {{\n{shared_m}  return e + d;\n}}\n");
    let so = extract_src(Lang::TypeScript, &o_m, false);
    let sn = extract_src(Lang::TypeScript, &n_m, false);
    let dm = compute_diff_deltas(&[
        ("src/old_c.ts".to_string(), Some(&so), Some(&empty)),
        ("src/new_c.ts".to_string(), Some(&empty), Some(&sn)),
    ]);
    let ld_m = diff_lines(b"", n_m.as_bytes());
    let fm = evaluate_file_rules(&RuleFileInput {
        path: "src/new_c.ts",
        tier: FileTier::Prod,
        change: "A",
        new_bytes: Some(n_m.as_bytes()),
        line_diff: &ld_m,
        delta: &dm[1],
        new_parsed: true,
    });
    assert!(has_rule(&fm, "arithmetic-operator-changed"), "{fm:?}");
}

fn git_hash_object(dir: &Path, content: &[u8]) -> String {
    let mut child = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["hash-object", "-w", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn git hash-object");
    {
        let mut stdin = child.stdin.take().expect("stdin");
        stdin.write_all(content).expect("write blob");
    }
    let out = child.wait_with_output().expect("wait hash-object");
    assert!(
        out.status.success(),
        "hash-object failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

#[test]
fn ingest_typechange_and_unmerged_handling() {
    // 1. Blob -> Symlink (100644 -> 120000) and Symlink -> Blob (120000 -> 100644).
    let repo = init_repo();
    write_file(
        repo.path(),
        "src/mod.ts",
        b"export function keep(x: number) { if (x > 5) return 1; return 0; }\n",
    );
    git(repo.path(), &["add", "-A"]);
    git(repo.path(), &["commit", "-q", "-m", "blob"]);

    let sym_oid = git_hash_object(repo.path(), b"debugger; ../target.ts");
    git(
        repo.path(),
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("120000,{sym_oid},src/mod.ts"),
        ],
    );
    git(repo.path(), &["commit", "-q", "-m", "to-symlink"]);

    let r_to_sym = DiffTarget::Range("HEAD~1..HEAD".to_string());
    let entries_to_sym = ingest(repo.path(), &r_to_sym).expect("ingest to symlink");
    assert_eq!(entries_to_sym.len(), 1);
    assert_eq!(entries_to_sym[0].kind, ChangeKind::TypeChange);
    assert!(entries_to_sym[0].old_bytes.is_some());
    assert!(entries_to_sym[0].new_bytes.is_none());

    let rep_to_sym = analyze(repo.path(), &r_to_sym).expect("analyze to symlink");
    assert!(
        has_rule(&rep_to_sym.findings, "public-api-changed"),
        "{:?}",
        rep_to_sym.findings
    );
    assert!(
        !has_rule(&rep_to_sym.findings, "debug-artifact-added"),
        "{:?}",
        rep_to_sym.findings
    );

    let blob_oid = git_hash_object(
        repo.path(),
        b"export function fresh(x: number) { return x; }\n",
    );
    git(
        repo.path(),
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("100644,{blob_oid},src/mod.ts"),
        ],
    );
    git(repo.path(), &["commit", "-q", "-m", "to-blob"]);

    let r_to_blob = DiffTarget::Range("HEAD~1..HEAD".to_string());
    let entries_to_blob = ingest(repo.path(), &r_to_blob).expect("ingest to blob");
    assert_eq!(entries_to_blob.len(), 1);
    assert_eq!(entries_to_blob[0].kind, ChangeKind::TypeChange);
    assert!(entries_to_blob[0].old_bytes.is_none());
    assert!(entries_to_blob[0].new_bytes.is_some());

    // 2. Unmerged (U) entry in WorkingTree preserves HEAD bytes so pre-existing lines stay quiet.
    let crepo = init_repo();
    let filler = "export const a1 = 1;\nexport const a2 = 2;\nexport const a3 = 3;\nexport const a4 = 4;\nexport const a5 = 5;\nexport const a6 = 6;\nexport const a7 = 7;\nexport const a8 = 8;\n";
    let base = format!("debugger;\n{filler}export const v = 1;\n");
    let side = format!("debugger;\n{filler}export const v = 2;\n");
    let main = format!("debugger;\n{filler}export const v = 3;\n");
    write_file(crepo.path(), "src/conflict.ts", base.as_bytes());
    git(crepo.path(), &["add", "-A"]);
    git(crepo.path(), &["commit", "-q", "-m", "base"]);
    git(crepo.path(), &["checkout", "-q", "-b", "side"]);
    write_file(crepo.path(), "src/conflict.ts", side.as_bytes());
    git(crepo.path(), &["commit", "-q", "-am", "side"]);
    git(crepo.path(), &["checkout", "-q", "-"]);
    write_file(crepo.path(), "src/conflict.ts", main.as_bytes());
    git(crepo.path(), &["commit", "-q", "-am", "main"]);
    let merge_out = Command::new("git")
        .arg("-C")
        .arg(crepo.path())
        .args(["merge", "side"])
        .output()
        .expect("git merge");
    assert!(
        !merge_out.status.success(),
        "expected merge conflict in unmerged fixture"
    );

    let unmerged_entries = ingest(crepo.path(), &DiffTarget::WorkingTree).expect("ingest unmerged");
    let u_entry = unmerged_entries
        .iter()
        .find(|e| e.path == "src/conflict.ts")
        .expect("conflict entry");
    assert!(u_entry.old_bytes.is_some());

    // `git diff --cached` emits status `U` (EntryKind::Unmerged) with HEAD's OID preserved.
    let staged_entries = ingest(crepo.path(), &DiffTarget::Staged).expect("ingest staged unmerged");
    let su_entry = staged_entries
        .iter()
        .find(|e| e.path == "src/conflict.ts")
        .expect("staged conflict entry");
    assert_eq!(su_entry.entry_kind, EntryKind::Unmerged);
    assert!(su_entry.old_bytes.is_some());

    let rep_u = analyze(crepo.path(), &DiffTarget::WorkingTree).expect("analyze unmerged");
    assert!(
        has_rule(&rep_u.findings, "merge-conflict-marker"),
        "{:?}",
        rep_u.findings
    );
    assert!(
        !has_rule(&rep_u.findings, "debug-artifact-added"),
        "{:?}",
        rep_u.findings
    );
}

#[test]
fn ci_shell_c_bypass_and_quoted_ignore_literal() {
    let empty = FileSemantics::default();
    let deltas = compute_diff_deltas(&[(
        ".github/workflows/ci.yml".to_string(),
        Some(&empty),
        Some(&empty),
    )]);
    let old_yml = "jobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: pytest\n";
    let cases = [
        "jobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: bash -c \"pytest || true\"\n",
        "jobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: sh -c 'cargo test || exit 0'\n",
        "jobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo 'tovmek-ignore: ci-gate-weakened' && pytest || true\n",
    ];
    for new_yml in cases {
        let ld = diff_lines_for_path(
            ".github/workflows/ci.yml",
            old_yml.as_bytes(),
            new_yml.as_bytes(),
        );
        let findings = evaluate_file_rules(&RuleFileInput {
            path: ".github/workflows/ci.yml",
            tier: FileTier::Ci,
            change: "M",
            new_bytes: Some(new_yml.as_bytes()),
            line_diff: &ld,
            delta: &deltas[0],
            new_parsed: false,
        });
        assert!(
            has_rule(&findings, "ci-gate-weakened"),
            "new_yml={new_yml:?} findings={findings:?}"
        );
    }
}

#[test]
fn tui_reload_staging_guard_and_tab_highlight_alignment() {
    let repo = init_repo();
    write_file(repo.path(), "src/a.rs", b"fn a() {\n\tlet x = 1;\n}\n");
    git(repo.path(), &["add", "-A"]);
    git(repo.path(), &["commit", "-q", "-m", "init"]);

    // 1. apply_bundle rebuilds active diff on same-file reload.
    write_file(repo.path(), "src/a.rs", b"fn a() {\n\tlet x = 2;\n}\n");
    let cfg = Config::default();
    let b1 = analyze_with_sources(repo.path(), &DiffTarget::WorkingTree, &cfg).expect("bundle1");
    let mut state = AppState::new(b1, DiffTarget::WorkingTree);
    assert_eq!(state.active_file_path.as_deref(), Some("src/a.rs"));
    assert!(
        state
            .active_diff
            .rows
            .iter()
            .any(|r| r.text.contains("let x = 2;"))
    );

    write_file(repo.path(), "src/a.rs", b"fn a() {\n\tlet x = 99;\n}\n");
    let b2 = analyze_with_sources(repo.path(), &DiffTarget::WorkingTree, &cfg).expect("bundle2");
    state.apply_bundle(b2);
    assert_eq!(state.active_file_path.as_deref(), Some("src/a.rs"));
    assert!(
        state
            .active_diff
            .rows
            .iter()
            .any(|r| r.text.contains("let x = 99;")),
        "{:?}",
        state.active_diff.rows
    );
    assert!(
        !state
            .active_diff
            .rows
            .iter()
            .any(|r| r.text.contains("let x = 2;"))
    );

    // 2. Staging ('s') blocked outside WorkingTree mode, allowed in WorkingTree.
    let s_key = KeyEvent::new(KeyCode::Char('s'), KeyModifiers::NONE);
    let req_wt = state.handle_key(s_key);
    assert!(
        matches!(
            req_wt,
            ActionRequest::StageFile { .. } | ActionRequest::StageHunk { .. }
        ),
        "{req_wt:?}"
    );

    for target in [
        DiffTarget::Staged,
        DiffTarget::Range("HEAD~1..HEAD".to_string()),
    ] {
        let b = analyze_with_sources(repo.path(), &DiffTarget::WorkingTree, &cfg).expect("b");
        let mut st = AppState::new(b, target.clone());
        let req = st.handle_key(s_key);
        assert!(matches!(req, ActionRequest::None), "{target:?}: {req:?}");
        assert!(
            st.status_toast
                .as_deref()
                .is_some_and(|t| t.contains("Staging only supported in working-tree diff mode")),
            "{target:?}: {:?}",
            st.status_toast
        );
    }

    // 3. Tab-indented lines expand tabs and keep highlight alignment without drift.
    write_file(
        repo.path(),
        "src/a.rs",
        b"fn a() {\n\tfn alpha() {\n\t\tlet x = 42;\n\t}\n}\n",
    );
    let b_tab = analyze_with_sources(repo.path(), &DiffTarget::WorkingTree, &cfg).expect("b_tab");
    let mut tab_state = AppState::new(b_tab, DiffTarget::WorkingTree);
    let backend = TestBackend::new(110, 20);
    let mut terminal = Terminal::new(backend).expect("terminal");
    terminal.draw(|f| render(f, &mut tab_state)).expect("draw");

    let buf = terminal.backend().buffer();
    let mut found_fn = false;
    let mut found_num = false;
    for y in 0..buf.area.height {
        let mut row_str = String::new();
        for x in 0..buf.area.width {
            let sym = buf[(x, y)].symbol();
            assert!(!sym.contains('\t'), "raw tab in rendered cell ({x},{y})");
            row_str.push_str(sym);
        }
        if let Some(byte_pos) = row_str.find("fn alpha()") {
            found_fn = true;
            let col = row_str[..byte_pos].chars().count() as u16;
            assert_eq!(buf[(col, y)].fg, Color::Magenta, "row={row_str:?}");
            assert_eq!(buf[(col + 1, y)].fg, Color::Magenta, "row={row_str:?}");
        }
        if let Some(byte_pos) = row_str.find("let x = 42;") {
            found_num = true;
            let num_x = (row_str[..byte_pos].chars().count() + "let x = ".len()) as u16;
            assert_eq!(buf[(num_x, y)].fg, Color::Cyan, "row={row_str:?}");
            assert_eq!(buf[(num_x + 1, y)].fg, Color::Cyan, "row={row_str:?}");
        }
    }
    assert!(found_fn, "did not find `fn alpha()` in rendered diff");
    assert!(found_num, "did not find `let x = 42;` in rendered diff");
}

#[test]
fn cross_file_move_guard_drop_backfills_destination_callers() {
    let shared = "  const a = user.name.trim();\n  const b = user.email.toLowerCase();\n  const c = user.role === 'admin' ? 10 : 20;\n  const d = user.score + c + a.length + b.length;\n  return d > 0 && user.active && user.verified;\n";
    let o_from = format!("function check(user: any) {{\n  if (!user) return false;\n{shared}}}\n");
    let sf_o = extract_src(Lang::TypeScript, &o_from, false);
    let sf_n = extract_src(Lang::TypeScript, "", false);
    let st_o = extract_src(Lang::TypeScript, "", false);

    // Case 1: destination starts empty (Stage A skips call targets), adds two same-line `dup`
    // functions sharing `(qualified_name, start_line)` where the first calls `check` with a guard.
    let n_to_guarded = format!(
        "function dup(u: any) {{ if (!u) return false; return check(u); }} function dup(u: any) {{ return 1; }}\nfunction check(user: any) {{\n{shared}}}\n"
    );
    let st_n_guarded = extract_src(Lang::TypeScript, &n_to_guarded, false);
    let d_guarded = compute_diff_deltas(&[
        ("src/old.ts".to_string(), Some(&sf_o), Some(&sf_n)),
        ("src/dest.ts".to_string(), Some(&st_o), Some(&st_n_guarded)),
    ]);
    let dup_caller = d_guarded[1]
        .symbols
        .iter()
        .find(|s| s.name == "dup" && s.new_guards == 1)
        .expect("guarded dup symbol");
    assert!(
        dup_caller.new_call_targets.contains_key("check"),
        "expected exact-index backfill without same-line overwrite: {:?}",
        dup_caller.new_call_targets
    );
    let ld_guarded = diff_lines(b"", n_to_guarded.as_bytes());
    let f_guarded = evaluate_file_rules(&RuleFileInput {
        path: "src/dest.ts",
        tier: FileTier::Prod,
        change: "A",
        new_bytes: Some(n_to_guarded.as_bytes()),
        line_diff: &ld_guarded,
        delta: &d_guarded[1],
        new_parsed: true,
    });
    assert!(
        !has_rule(&f_guarded, "guard-clause-removed"),
        "{f_guarded:?}"
    );

    // Case 2: negative control — destination caller calls `check` without adding a guard.
    let n_to_unguarded = format!(
        "function dup(u: any) {{ return check(u); }}\nfunction check(user: any) {{\n{shared}}}\n"
    );
    let st_n_unguarded = extract_src(Lang::TypeScript, &n_to_unguarded, false);
    let d_unguarded = compute_diff_deltas(&[
        ("src/old.ts".to_string(), Some(&sf_o), Some(&sf_n)),
        (
            "src/dest.ts".to_string(),
            Some(&st_o),
            Some(&st_n_unguarded),
        ),
    ]);
    let ld_unguarded = diff_lines(b"", n_to_unguarded.as_bytes());
    let f_unguarded = evaluate_file_rules(&RuleFileInput {
        path: "src/dest.ts",
        tier: FileTier::Prod,
        change: "A",
        new_bytes: Some(n_to_unguarded.as_bytes()),
        line_diff: &ld_unguarded,
        delta: &d_unguarded[1],
        new_parsed: true,
    });
    assert!(
        has_rule(&f_unguarded, "guard-clause-removed"),
        "{f_unguarded:?}"
    );
}

#[test]
fn parallel_parse_extract_mixed_languages_preserves_slots_and_reuses_workers() {
    struct Case<'a> {
        lang: Lang,
        old_bytes: Option<&'a [u8]>,
        new_bytes: Option<&'a [u8]>,
        old_sym: Option<&'a str>,
        new_sym: Option<&'a str>,
        new_has_errors: bool,
    }

    let cases = [
        Case {
            lang: Lang::TypeScript,
            old_bytes: Some(b"export function ts_old() { return 1; }\n"),
            new_bytes: Some(b"export function ts_new() { return 2; }\n"),
            old_sym: Some("ts_old"),
            new_sym: Some("ts_new"),
            new_has_errors: false,
        },
        Case {
            lang: Lang::Python,
            old_bytes: Some(b"def py_old():\n    return 1\n"),
            new_bytes: Some(b"def py_new():\n    return 2\n"),
            old_sym: Some("py_old"),
            new_sym: Some("py_new"),
            new_has_errors: false,
        },
        Case {
            lang: Lang::Rust,
            old_bytes: Some(b"pub fn rs_old() -> i32 { 1 }\n"),
            new_bytes: Some(b"pub fn rs_new() -> i32 { 2 }\n"),
            old_sym: Some("rs_old"),
            new_sym: Some("rs_new"),
            new_has_errors: false,
        },
        Case {
            lang: Lang::Go,
            old_bytes: None,
            new_bytes: Some(b"package p\nfunc GoAdded() int { return 1 }\n"),
            old_sym: None,
            new_sym: Some("GoAdded"),
            new_has_errors: false,
        },
        Case {
            lang: Lang::Java,
            old_bytes: Some(b"class A { int javaDel() { return 1; } }\n"),
            new_bytes: None,
            old_sym: Some("javaDel"),
            new_sym: None,
            new_has_errors: false,
        },
        Case {
            lang: Lang::CSharp,
            old_bytes: None,
            new_bytes: Some(b"class C { int CsNew() { return 1; } }\n"),
            old_sym: None,
            new_sym: Some("CsNew"),
            new_has_errors: false,
        },
        Case {
            lang: Lang::Ruby,
            old_bytes: Some(b"def rb_old\n  1\nend\n"),
            new_bytes: Some(b"def rb_new\n  2\nend\n"),
            old_sym: Some("rb_old"),
            new_sym: Some("rb_new"),
            new_has_errors: false,
        },
        Case {
            lang: Lang::Php,
            old_bytes: Some(b"<?php\nfunction php_old() { return 1; }\n"),
            new_bytes: Some(b"<?php\nfunction php_new() { return 2; }\n"),
            old_sym: Some("php_old"),
            new_sym: Some("php_new"),
            new_has_errors: false,
        },
        Case {
            lang: Lang::C,
            old_bytes: Some(b"int c_old(void) { return 1; }\n"),
            new_bytes: Some(b"int c_new(void) { return 2; }\n"),
            old_sym: Some("c_old"),
            new_sym: Some("c_new"),
            new_has_errors: false,
        },
        Case {
            lang: Lang::Cpp,
            old_bytes: Some(b"int cpp_old() { return 1; }\n"),
            new_bytes: Some(b"int cpp_new() { return 2; }\n"),
            old_sym: Some("cpp_old"),
            new_sym: Some("cpp_new"),
            new_has_errors: false,
        },
        Case {
            lang: Lang::TypeScript,
            old_bytes: None,
            new_bytes: None,
            old_sym: None,
            new_sym: None,
            new_has_errors: false,
        },
        Case {
            lang: Lang::Rust,
            old_bytes: Some(b"pub fn rs_ok() -> i32 { 0 }\n"),
            new_bytes: Some(b"fn broken( {\n"),
            old_sym: Some("rs_ok"),
            new_sym: None,
            new_has_errors: true,
        },
    ];

    let jobs: Vec<ParseExtractJob<'_>> = cases
        .iter()
        .enumerate()
        .map(|(i, c)| ParseExtractJob {
            index: 100 + i,
            lang: c.lang,
            file_is_test: false,
            old_bytes: c.old_bytes,
            new_bytes: c.new_bytes,
        })
        .collect();

    let outcomes = parallel_parse_extract(&jobs);
    assert_eq!(outcomes.len(), cases.len());
    for (i, (c, out)) in cases.iter().zip(outcomes.iter()).enumerate() {
        assert_eq!(out.index, 100 + i);
        assert_eq!(out.old_parsed, c.old_bytes.is_some(), "slot {i} old_parsed");
        assert_eq!(out.new_parsed, c.new_bytes.is_some(), "slot {i} new_parsed");
        assert!(!out.old_has_errors, "slot {i} old_has_errors");
        assert_eq!(
            out.new_has_errors, c.new_has_errors,
            "slot {i} new_has_errors"
        );
        if let Some(expected) = c.old_sym {
            let sem = out.old_sem.as_ref().expect("old_sem");
            assert!(
                sem.symbols.iter().any(|s| s.name == expected),
                "slot {i} missing old sym {expected}: {:?}",
                sem.symbols.iter().map(|s| &s.name).collect::<Vec<_>>()
            );
        } else {
            assert_eq!(out.old_sem.is_some(), c.old_bytes.is_some());
        }
        if let Some(expected) = c.new_sym {
            let sem = out.new_sem.as_ref().expect("new_sem");
            assert!(
                sem.symbols.iter().any(|s| s.name == expected),
                "slot {i} missing new sym {expected}: {:?}",
                sem.symbols.iter().map(|s| &s.name).collect::<Vec<_>>()
            );
        } else {
            assert_eq!(out.new_sem.is_some(), c.new_bytes.is_some());
        }
    }
}

#[test]
fn cli_dot_repo_preserves_baseline_protections() {
    let repo = init_repo();
    write_file(
        repo.path(),
        "src/a.ts",
        b"export function f(x: string) { return 1; }\n",
    );
    write_file(
        repo.path(),
        ".tovmek.toml",
        b"[paths]\nignore = [\"*.json\"]\n",
    );
    write_file(
        repo.path(),
        "debt.json",
        b"{\"schema_version\":1,\"entries\":[]}\n",
    );
    git(repo.path(), &["add", "."]);
    git(repo.path(), &["commit", "-q", "-m", "base"]);

    write_file(
        repo.path(),
        "src/a.ts",
        b"export function f(x: string) { return eval(x); }\n",
    );
    let mut cfg = Config::default();
    cfg.paths.ignore = vec!["*.json".to_string()];
    let raw_report = tovmek::analyze_with_config_and_baseline_path(
        repo.path(),
        &DiffTarget::WorkingTree,
        &cfg,
        Some("debt.json"),
    )
    .expect("analyze base");
    let mut baseline = tovmek::baseline::build_baseline(&raw_report);
    assert!(
        baseline
            .entries
            .iter()
            .any(|e| e.rule_id == "unsafe-eval-added" && e.path == "src/a.ts"),
        "expected unsafe-eval-added baseline entry: {baseline:?}"
    );
    let tamper_finding = Finding {
        rule_id: "sensitive-surface-touched",
        severity: Severity::Medium,
        kind: FindingKind::Signal,
        confidence: Confidence::Low,
        path: "debt.json".to_string(),
        line: None,
        end_line: None,
        symbol: None,
        message: "Sensitive surface touched (tovmek-baseline)".to_string(),
        evidence: None,
        suppression_hint: "tovmek-ignore: sensitive-surface-touched".to_string(),
        context: None,
    };
    baseline.entries.push(tovmek::baseline::BaselineEntry {
        rule_id: "sensitive-surface-touched".to_string(),
        path: "debt.json".to_string(),
        symbol: None,
        fingerprint: tovmek::baseline::finding_fingerprint(&tamper_finding),
        count: 5,
    });
    write_file(
        repo.path(),
        "debt.json",
        tovmek::baseline::render_baseline(&baseline).as_bytes(),
    );

    let out = Command::new(env!("CARGO_BIN_EXE_tovmek"))
        .current_dir(repo.path())
        .args(["--repo", ".", "--baseline", "debt.json", "--format", "json"])
        .output()
        .expect("run tovmek cli");
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid json stdout");
    assert!(
        doc["files"]
            .as_array()
            .expect("files")
            .iter()
            .any(|f| f["path"] == "debt.json"),
        "debt.json must not be ignored despite *.json ignore rule: {doc}"
    );
    assert!(
        doc["findings"]
            .as_array()
            .expect("findings")
            .iter()
            .any(|f| f["rule_id"] == "sensitive-surface-touched" && f["path"] == "debt.json"),
        "tamper detection + self-suppression guard must fire on debt.json: {doc}"
    );
    assert_eq!(
        doc["summary"]["baseline_suppressed"], 1,
        "legitimate unsafe-eval-added entry must be suppressed: {doc}"
    );
}
