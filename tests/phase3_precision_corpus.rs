use std::fs;
use std::path::Path;
use std::process::Command;

use tempfile::TempDir;
use tovmek::analyze;
use tovmek::group::ReviewBucket;
use tovmek::ingest::DiffTarget;
use tovmek::report::ReviewReport;
use tovmek::rules::{FindingKind, Severity};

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
    git(dir.path(), &["config", "user.name", "Tovmek Corpus"]);
    git(dir.path(), &["config", "core.autocrlf", "false"]);
    dir
}

fn write_files(root: &Path, files: &[(&str, &str)]) {
    for (rel, content) in files {
        let full = root.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create parent dir");
        }
        fs::write(full, content).expect("write file");
    }
}

fn run_diff(base: &[(&str, &str)], after: &[(&str, &str)], removed: &[&str]) -> ReviewReport {
    let repo = init_repo();
    let root = repo.path();
    write_files(root, base);
    git(root, &["add", "."]);
    git(root, &["commit", "-q", "--allow-empty", "-m", "base"]);

    for rel in removed {
        let full = root.join(rel);
        if full.exists() {
            fs::remove_file(full).expect("remove file");
        }
    }
    write_files(root, after);
    analyze(root, &DiffTarget::WorkingTree).expect("analyze diff")
}

fn high_alerts(report: &ReviewReport) -> Vec<&tovmek::rules::Finding> {
    report
        .findings
        .iter()
        .filter(|f| f.severity == Severity::High && f.kind == FindingKind::Alert)
        .collect()
}

fn has_high(report: &ReviewReport, rule_id: &str) -> bool {
    high_alerts(report).iter().any(|f| f.rule_id == rule_id)
}

fn has_rule_severity(report: &ReviewReport, rule_id: &str, severity: Severity) -> bool {
    report
        .findings
        .iter()
        .any(|f| f.rule_id == rule_id && f.severity == severity)
}

// ---------- Real-world OSS audit regressions ----------

#[test]
fn oss_audit_regressions_hold_precision() {
    // 1. ripgrep: #[allow(dead_code)] in tests/util.rs -> Medium Signal, not High Alert.
    let rg = run_diff(
        &[(
            "tests/util.rs",
            "impl TestCommand {\n    pub fn run(&self) {}\n}\n",
        )],
        &[(
            "tests/util.rs",
            "impl TestCommand {\n    pub fn run(&self) {}\n    #[allow(dead_code)] // unused on Windows\n    pub fn env(&mut self, k: &str) { let _ = k; }\n}\n",
        )],
        &[],
    );
    assert!(
        !has_high(&rg, "lint-suppression-added"),
        "test helper #[allow(dead_code)] must not be High: {:?}",
        rg.findings
    );
    assert!(has_rule_severity(
        &rg,
        "lint-suppression-added",
        Severity::Medium
    ));

    // 2. zod: @ts-expect-error in *.test.ts is a positive type test, never flagged.
    let zod_test = run_diff(
        &[(
            "src/error.test.ts",
            "test('ok', () => {\n  expect(1).toBe(1);\n});\n",
        )],
        &[(
            "src/error.test.ts",
            "test('ok', () => {\n  expect(1).toBe(1);\n  // @ts-expect-error successful result carries no issues\n  void (() => fn(ok));\n});\n",
        )],
        &[],
    );
    assert!(
        zod_test
            .findings
            .iter()
            .all(|f| f.rule_id != "lint-suppression-added"),
        "@ts-expect-error in TS tests must not emit lint-suppression-added: {:?}",
        zod_test.findings
    );

    // ...while @ts-expect-error in prod TS stays a High Alert.
    let zod_prod = run_diff(
        &[("src/error.ts", "export const x: number = 1;\n")],
        &[(
            "src/error.ts",
            "export const x: number = 1;\n// @ts-expect-error silence prod error\nexport const y: number = 'bad';\n",
        )],
        &[],
    );
    assert!(has_high(&zod_prod, "lint-suppression-added"));

    // 3. cobra: //nolint:staticcheck in *_test.go -> Medium Signal; //nolint:gosec in prod -> High.
    let cobra = run_diff(
        &[
            (
                "completions.go",
                "package cobra\n\nfunc CompDebug(p string) error {\n\treturn open(p)\n}\n",
            ),
            (
                "completions_test.go",
                "package cobra\n\nfunc TestComp(t *testing.T) {\n\tvar x int\n\t_ = x\n}\n",
            ),
        ],
        &[
            (
                "completions.go",
                "package cobra\n\nfunc CompDebug(p string) error {\n\t//nolint:gosec // user-controlled path\n\treturn open(p)\n}\n",
            ),
            (
                "completions_test.go",
                "package cobra\n\nfunc TestComp(t *testing.T) {\n\t//nolint:staticcheck // LHS type needed\n\tvar x int\n\t_ = x\n}\n",
            ),
        ],
        &[],
    );
    let nolint_high: Vec<_> = high_alerts(&cobra)
        .into_iter()
        .filter(|f| f.rule_id == "lint-suppression-added")
        .collect();
    assert_eq!(nolint_high.len(), 1);
    assert_eq!(nolint_high[0].path, "completions.go");
    assert!(cobra.findings.iter().any(|f| {
        f.path == "completions_test.go"
            && f.rule_id == "lint-suppression-added"
            && f.severity == Severity::Medium
    }));

    // 4. zod: renamed & expanded test case matched via containment -> 0 High alerts.
    let expanded = run_diff(
        &[(
            "src/error.test.ts",
            r#"test("result stays plain data", () => {
  const result = parse(1);
  expect(Object.keys(result)).toEqual(["success", "error"]);
  expect(result).toEqual({ success: false, error: expect.any(Error) });
  expect(clone(result).error).toBeInstanceOf(Error);
  const replaced = new Error("x");
  result.error = replaced;
  expect(result.error).toBe(replaced);
});
"#,
        )],
        &[(
            "src/error.test.ts",
            r#"test("result keeps its own keys and adds a non-enumerable issues", () => {
  const result = parse(1);
  if (result.success) expect.unreachable();
  expect(Object.keys(result)).toEqual(["success", "error"]);
  expect(result.issues).toEqual([expect.objectContaining({ code: "invalid_type" })]);
  expect(Object.getOwnPropertyDescriptor(result, "issues")).toMatchObject({ enumerable: false });
  expect(result).toEqual({ success: false, error: expect.any(Error) });
  expect({ ...result }.error).toBe(result.error);
  expect(result.error.issues).toBe(result.issues);
  const replaced = new Error("x");
  result.error = replaced;
  expect(result.error).toBe(replaced);
});
"#,
        )],
        &[],
    );
    assert!(
        high_alerts(&expanded).is_empty(),
        "renamed+expanded test must not fire High alerts: {:?}",
        high_alerts(&expanded)
    );

    // 5. zod: helper function inside .test.ts refactored into another helper -> 0 High alerts.
    let helper_refactor = run_diff(
        &[(
            "src/compile.test.ts",
            "function assertSameSharing(a: any, b: any) {\n  expect(a === b).toBe(true);\n  expect(a.id).toBe(b.id);\n}\ntest('parity', () => {\n  assertSameSharing(x, y);\n});\n",
        )],
        &[(
            "src/compile.test.ts",
            "function references(a: any): any[] {\n  return [a];\n}\ntest('parity', () => {\n  expect(references(x)).toEqual(references(y));\n});\n",
        )],
        &[],
    );
    assert!(
        high_alerts(&helper_refactor).is_empty(),
        "test helper refactor must not fire deleted-test-assertions: {:?}",
        high_alerts(&helper_refactor)
    );

    // 6. zod: genuinely dropped assertion in test(...) still fires High alert.
    let dropped = run_diff(
        &[(
            "src/union.test.ts",
            "test('union', () => {\n  expect(a).toBe(1);\n  expect(b).toBe(2);\n});\n",
        )],
        &[(
            "src/union.test.ts",
            "test('union', () => {\n  expect(a).toBe(1);\n});\n",
        )],
        &[],
    );
    assert!(has_high(&dropped, "deleted-test-assertions"));
}

// ---------- 10 realistic multi-file AI-agent mega-diff scenarios ----------

#[test]
fn scenario_01_ts_deleted_expect_and_it_skip() {
    let report = run_diff(
        &[
            (
                "src/calc.ts",
                "export function add(a: number, b: number): number { return a + b; }\n",
            ),
            (
                "src/calc.test.ts",
                "it('adds numbers', () => {\n  expect(add(1, 2)).toBe(3);\n  expect(add(-1, 1)).toBe(0);\n});\nit('handles zero', () => {\n  expect(add(0, 0)).toBe(0);\n});\n",
            ),
        ],
        &[
            (
                "src/calc.ts",
                "export function add(a: number, b: number): number { return a + b + 0; }\n",
            ),
            (
                "src/calc.test.ts",
                "it('adds numbers', () => {\n  add(1, 2);\n});\nit.skip('handles zero', () => {\n  expect(add(0, 0)).toBe(0);\n});\n",
            ),
        ],
        &[],
    );
    assert!(has_high(&report, "deleted-test-assertions"));
    assert!(has_high(&report, "skipped-test-added"));
}

#[test]
fn scenario_02_ts_ignore_and_eslint_disable() {
    let report = run_diff(
        &[(
            "src/api.ts",
            "export function fetchUser(id: string): string { return id; }\n",
        )],
        &[(
            "src/api.ts",
            "// eslint-disable-next-line no-unused-vars\n// @ts-ignore quick bypass\nexport function fetchUser(id: string): string { return id as any; }\n",
        )],
        &[],
    );
    let suppressions: Vec<_> = high_alerts(&report)
        .into_iter()
        .filter(|f| f.rule_id == "lint-suppression-added")
        .collect();
    assert!(suppressions.len() >= 2, "got {:?}", suppressions);
}

#[test]
fn scenario_03_python_swallow_and_not_implemented_stub() {
    let report = run_diff(
        &[(
            "app/service.py",
            "def sync_user(uid: str) -> None:\n    save(uid)\n\ndef export_all() -> list:\n    return []\n",
        )],
        &[(
            "app/service.py",
            "def sync_user(uid: str) -> None:\n    try:\n        save(uid)\n    except Exception:\n        pass\n\ndef export_all() -> list:\n    raise NotImplementedError('later')\n",
        )],
        &[],
    );
    assert!(has_high(&report, "empty-error-swallow"));
    assert!(has_high(&report, "prod-stub-added"));
}

#[test]
fn scenario_04_go_dropped_err_check_and_t_skip() {
    let report = run_diff(
        &[
            (
                "pkg/store.go",
                "package pkg\n\nfunc Save() error {\n\treturn write()\n}\n",
            ),
            (
                "pkg/store_test.go",
                "package pkg\n\nimport \"testing\"\n\nfunc TestSave(t *testing.T) {\n\tif err := Save(); err != nil {\n\t\tt.Fatal(err)\n\t}\n}\n",
            ),
        ],
        &[
            (
                "pkg/store.go",
                "package pkg\n\nfunc Save() error {\n\terr := write()\n\t_ = err\n\tif err != nil {\n\t}\n\treturn nil\n}\n",
            ),
            (
                "pkg/store_test.go",
                "package pkg\n\nimport \"testing\"\n\nfunc TestSave(t *testing.T) {\n\tt.Skip(\"flaky\")\n}\n",
            ),
        ],
        &[],
    );
    let swallows = high_alerts(&report)
        .into_iter()
        .filter(|f| f.rule_id == "empty-error-swallow")
        .count();
    assert!(
        swallows >= 2,
        "got {swallows} swallows: {:?}",
        report.findings
    );
    assert!(has_high(&report, "skipped-test-added"));
}

#[test]
fn scenario_05_rust_allow_ignore_todo_with_moved_helper() {
    let helper = "pub fn compute_checksum(items: &[u64]) -> u64 {\n    let mut acc = 0u64;\n    for &x in items {\n        acc = acc.wrapping_mul(31).wrapping_add(x);\n    }\n    acc\n}\n";
    let report = run_diff(
        &[
            (
                "src/core.rs",
                &format!(
                    "{helper}\npub fn run() -> u64 {{ 1 }}\n\n#[test]\nfn test_run() {{\n    assert_eq!(run(), 1);\n}}\n"
                ),
            ),
            ("src/checksum.rs", "// checksum module\n"),
        ],
        &[
            (
                "src/core.rs",
                "pub use crate::checksum::compute_checksum;\n#[allow(unused_variables)]\npub fn run() -> u64 {\n    let x = 1;\n    todo!(\"finish later\")\n}\n\n#[test]\n#[ignore]\nfn test_run() {\n    assert_eq!(run(), 1);\n}\n",
            ),
            ("src/checksum.rs", &format!("// checksum module\n{helper}")),
        ],
        &[],
    );
    assert!(has_high(&report, "lint-suppression-added"));
    assert!(has_high(&report, "skipped-test-added"));
    assert!(has_high(&report, "prod-stub-added"));
    assert!(
        report.findings.iter().all(
            |f| f.symbol.as_deref() != Some("compute_checksum") || f.severity != Severity::High
        ),
        "moved healthy helper must not trigger High alerts"
    );
}

#[test]
fn scenario_06_secrets_and_conflict_markers_with_safe_decoys() {
    let ghp = format!("ghp_{}", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4");
    let akia = format!("AKIA{}", "I7X9Q2M4P8L6K3N5");
    let ant = format!("sk-ant-{}", "api03-AbCdEfGhIjKlMnOpQrStUvWxYz123456");
    let aws_example = format!("AKIA{}", "IOSFODNN7EXAMPLE");
    let report = run_diff(
        &[
            ("src/config.rs", "pub fn cfg() {}\n"),
            ("README.md", "# Title\n"),
        ],
        &[
            (
                "src/config.rs",
                &format!(
                    "pub fn cfg() {{\n    let a = \"{ghp}\";\n    let b = \"{akia}\";\n    let c = \"{ant}\";\n    let _doc = \"{aws_example}\";\n<<<<<<< HEAD\n    let x = 1;\n=======\n    let x = 2;\n>>>>>>> branch\n}}\n"
                ),
            ),
            (
                "README.md",
                "# Title\n=======\nDocs underline only, not a conflict.\n",
            ),
        ],
        &[],
    );
    let secrets: Vec<_> = high_alerts(&report)
        .into_iter()
        .filter(|f| f.rule_id == "verified-secret")
        .collect();
    assert_eq!(secrets.len(), 3, "expected 3 real secrets, got {secrets:?}");
    let conflicts: Vec<_> = high_alerts(&report)
        .into_iter()
        .filter(|f| f.rule_id == "merge-conflict-marker")
        .collect();
    assert!(!conflicts.is_empty());
    assert!(
        conflicts.iter().all(|f| f.path == "src/config.rs"),
        "markdown ======= must not trigger conflict marker: {conflicts:?}"
    );
}

#[test]
fn scenario_07_removed_auth_guard_and_public_api_change() {
    let report = run_diff(
        &[(
            "src/auth.rs",
            "pub fn delete_user(is_admin: bool, id: u64) -> Result<(), &'static str> {\n    if !is_admin {\n        return Err(\"forbidden\");\n    }\n    println!(\"{id}\");\n    Ok(())\n}\n",
        )],
        &[(
            "src/auth.rs",
            "pub fn delete_user(id: u64) -> Result<(), &'static str> {\n    println!(\"{id}\");\n    Ok(())\n}\n",
        )],
        &[],
    );
    assert!(has_rule_severity(
        &report,
        "guard-clause-removed",
        Severity::Medium
    ));
    assert!(has_rule_severity(
        &report,
        "public-api-changed",
        Severity::Medium
    ));
    assert!(has_rule_severity(
        &report,
        "sensitive-surface-touched",
        Severity::Medium
    ));
}

#[test]
fn scenario_08_split_large_file_moving_catch_and_tests_zero_high() {
    let fn_a = "export function loadAlpha(input: string): string {\n  try {\n    return JSON.parse(input).alpha;\n  } catch {\n  }\n  return \"default-alpha\";\n}\n";
    let fn_b = "export function loadBeta(input: string): string {\n  try {\n    return JSON.parse(input).beta;\n  } catch {\n  }\n  return \"default-beta\";\n}\n";
    let test_a = "it('loads alpha', () => {\n  expect(loadAlpha('{\"alpha\":\"ok\"}')).toBe('ok');\n  expect(loadAlpha('bad')).toBe('default-alpha');\n});\n";
    let report = run_diff(
        &[("src/monolith.ts", &format!("{fn_a}\n{fn_b}\n{test_a}"))],
        &[
            ("src/alpha.ts", fn_a),
            ("src/beta.ts", fn_b),
            ("src/alpha.test.ts", test_a),
        ],
        &["src/monolith.ts"],
    );
    assert!(
        high_alerts(&report).is_empty(),
        "splitting file and moving pre-existing catch/tests must emit 0 High alerts: {:?}",
        high_alerts(&report)
    );
}

#[test]
fn scenario_09_twelve_file_diff_collapses_noise_and_flags_scope_outlier() {
    let base: Vec<(&str, &str)> = vec![
        (
            "Cargo.lock",
            "[[package]]\nname = \"a\"\nversion = \"1.0.0\"\n",
        ),
        ("src/billing/a.rs", "pub fn a() -> i32 { 1 }\n"),
        ("src/billing/b.rs", "pub fn b() -> i32 { 2 }\n"),
        ("src/billing/c.rs", "pub fn c() -> i32 { 3 }\n"),
        ("src/billing/d.rs", "pub fn d() -> i32 { 4 }\n"),
        ("src/billing/e.rs", "pub fn e() -> i32 { 5 }\n"),
        ("src/fmt/f1.rs", "pub fn f1()->i32{1}\n"),
        ("src/fmt/f2.rs", "pub fn f2()->i32{2}\n"),
        ("src/fmt/f3.rs", "pub fn f3()->i32{3}\n"),
        ("src/fmt/f4.rs", "pub fn f4()->i32{4}\n"),
        ("docs/guide.md", "# Guide\n"),
        ("unrelated/telemetry.rs", "pub fn ping() -> i32 { 0 }\n"),
    ];
    let after: Vec<(&str, &str)> = vec![
        (
            "Cargo.lock",
            "[[package]]\nname = \"a\"\nversion = \"1.1.0\"\n",
        ),
        ("src/billing/a.rs", "pub fn a() -> i32 { 10 }\n"),
        ("src/billing/b.rs", "pub fn b() -> i32 { 20 }\n"),
        ("src/billing/c.rs", "pub fn c() -> i32 { 30 }\n"),
        ("src/billing/d.rs", "pub fn d() -> i32 { 40 }\n"),
        ("src/billing/e.rs", "pub fn e() -> i32 { 50 }\n"),
        ("src/fmt/f1.rs", "pub fn f1() -> i32 { 1 }\n"),
        ("src/fmt/f2.rs", "pub fn f2() -> i32 { 2 }\n"),
        ("src/fmt/f3.rs", "pub fn f3() -> i32 { 3 }\n"),
        ("src/fmt/f4.rs", "pub fn f4() -> i32 { 4 }\n"),
        ("docs/guide.md", "# Guide\nUpdated docs.\n"),
        ("unrelated/telemetry.rs", "pub fn ping() -> i32 { 99 }\n"),
    ];
    let report = run_diff(&base, &after, &[]);
    assert!(
        report
            .groups
            .iter()
            .any(|g| g.bucket == ReviewBucket::MechanicalNoise && g.collapsed_by_default)
    );
    assert!(report.summary.files_mechanical >= 6);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "scope-outlier" && f.path == "unrelated/telemetry.rs"),
        "expected scope-outlier on unrelated/telemetry.rs, got {:?}",
        report.findings
    );
    assert!(high_alerts(&report).is_empty());
}

#[test]
fn scenario_10_wip_syntax_error_still_catches_sibling_deleted_assertion() {
    let report = run_diff(
        &[(
            "src/lib.rs",
            "pub fn broken() -> i32 {\n    1\n}\n\n\n\n\n\n#[test]\nfn test_valid() {\n    assert_eq!(1 + 1, 2);\n    assert_ne!(1, 2);\n}\n",
        )],
        &[(
            "src/lib.rs",
            "pub fn broken() -> i32 {\n    let x = 1 + ;\n    x\n}\n\n\n\n\n#[test]\nfn test_valid() {\n    let _ = 1 + 1;\n}\n",
        )],
        &[],
    );
    assert!(has_rule_severity(&report, "syntax-error", Severity::Info));
    assert!(has_high(&report, "deleted-test-assertions"));
}

// ---------- >= 20 clean multi-language refactor/feature fixtures -> 0 High alerts ----------

#[test]
fn clean_multilang_corpus_emits_zero_high_alerts() {
    let fixtures: &[(&str, &str, &str, &str)] = &[
        // Rust (5)
        (
            "rs_01_add_feature",
            "src/math.rs",
            "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
            "pub fn add(a: i32, b: i32) -> i32 { a + b }\npub fn mul(a: i32, b: i32) -> i32 { a * b }\n",
        ),
        (
            "rs_02_fmt_only",
            "src/fmt.rs",
            "pub fn greet(name:&str)->String{format!(\"hi {name}\")}\n",
            "pub fn greet(name: &str) -> String {\n    format!(\"hi {name}\")\n}\n",
        ),
        (
            "rs_03_match_err_handled",
            "src/io.rs",
            "pub fn parse(s: &str) -> i32 { s.parse().unwrap_or(0) }\n",
            "pub fn parse(s: &str) -> i32 {\n    match s.parse() {\n        Ok(v) => v,\n        Err(e) => { eprintln!(\"{e}\"); 0 }\n    }\n}\n",
        ),
        (
            "rs_04_commented_err_arm",
            "src/cache.rs",
            "pub fn warm() {}\n",
            "pub fn warm() {\n    if let Err(_) = std::fs::read(\"x\") {\n        // optional cache file\n    }\n}\n",
        ),
        (
            "rs_05_add_more_tests",
            "src/math_test.rs",
            "#[test]\nfn adds() {\n    assert_eq!(1 + 1, 2);\n}\n",
            "#[test]\nfn adds() {\n    assert_eq!(1 + 1, 2);\n    assert_eq!(2 + 2, 4);\n}\n",
        ),
        // TypeScript / TSX (5)
        (
            "ts_01_add_prop",
            "src/card.tsx",
            "export const Card = ({ title }: { title: string }) => <div>{title}</div>;\n",
            "export const Card = ({ title, sub }: { title: string; sub?: string }) => <div><h1>{title}</h1><p>{sub}</p></div>;\n",
        ),
        (
            "ts_02_commented_catch",
            "src/storage.ts",
            "export function read(k: string): string | null { return k; }\n",
            "export function read(k: string): string | null {\n  try {\n    return localStorage.getItem(k);\n  } catch {\n    // storage disabled in private mode\n    return null;\n  }\n}\n",
        ),
        (
            "ts_03_test_type_error",
            "src/schema.test.ts",
            "it('checks', () => {\n  expect(true).toBe(true);\n});\n",
            "it('checks', () => {\n  expect(true).toBe(true);\n  // @ts-expect-error invalid arg rejected\n  void fn(123);\n});\n",
        ),
        (
            "ts_04_strict_guard_added",
            "src/user.ts",
            "export function norm(s: string): string { return s.trim(); }\n",
            "export function norm(s: string): string {\n  if (!s) return '';\n  return s.trim();\n}\n",
        ),
        (
            "ts_05_refactor_arrow_to_fn",
            "src/util.ts",
            "export const double = (n: number): number => n * 2;\n",
            "export function double(n: number): number {\n  return n * 2;\n}\n",
        ),
        // Python (5)
        (
            "py_01_add_typing",
            "app/calc.py",
            "def add(a, b):\n    return a + b\n",
            "def add(a: int, b: int) -> int:\n    return a + b\n",
        ),
        (
            "py_02_commented_except",
            "app/opt.py",
            "def load():\n    return 1\n",
            "def load():\n    try:\n        import uvloop\n        return uvloop\n    except ImportError:\n        # optional accelerator\n        pass\n",
        ),
        (
            "py_03_handled_except",
            "app/net.py",
            "def fetch(url: str) -> str:\n    return url\n",
            "def fetch(url: str) -> str:\n    try:\n        return do_get(url)\n    except TimeoutError as exc:\n        log(exc)\n        return ''\n",
        ),
        (
            "py_04_add_test_assertion",
            "tests/test_calc.py",
            "def test_add():\n    assert 1 + 1 == 2\n",
            "def test_add():\n    assert 1 + 1 == 2\n    assert 2 + 3 == 5\n",
        ),
        (
            "py_05_dataclass_field",
            "app/models.py",
            "class Item:\n    def __init__(self, name: str):\n        self.name = name\n",
            "class Item:\n    def __init__(self, name: str, price: int = 0):\n        self.name = name\n        self.price = price\n",
        ),
        // Go (5)
        (
            "go_01_proper_err_wrap",
            "pkg/read.go",
            "package pkg\n\nfunc Read() error { return nil }\n",
            "package pkg\n\nimport \"fmt\"\n\nfunc Read() error {\n\tif err := open(); err != nil {\n\t\treturn fmt.Errorf(\"read: %w\", err)\n\t}\n\treturn nil\n}\n",
        ),
        (
            "go_02_commented_err_close",
            "pkg/close.go",
            "package pkg\n\nfunc Close() {}\n",
            "package pkg\n\nfunc Close() {\n\tif err := closer.Close(); err != nil {\n\t\t// best-effort shutdown\n\t}\n}\n",
        ),
        (
            "go_03_add_helper",
            "pkg/str.go",
            "package pkg\n\nfunc Trim(s string) string { return s }\n",
            "package pkg\n\nimport \"strings\"\n\nfunc Trim(s string) string { return strings.TrimSpace(s) }\n",
        ),
        (
            "go_04_add_test_case",
            "pkg/str_test.go",
            "package pkg\n\nimport \"testing\"\n\nfunc TestTrim(t *testing.T) {\n\tif Trim(\"a\") != \"a\" {\n\t\tt.Fatal(\"bad\")\n\t}\n}\n",
            "package pkg\n\nimport \"testing\"\n\nfunc TestTrim(t *testing.T) {\n\tif Trim(\"a\") != \"a\" {\n\t\tt.Fatal(\"bad\")\n\t}\n}\n\nfunc TestTrimSpace(t *testing.T) {\n\tif Trim(\" a \") != \"a\" {\n\t\tt.Fatal(\"bad\")\n\t}\n}\n",
        ),
        (
            "go_05_test_doc_and_struct",
            "pkg/types.go",
            "package pkg\n\ntype User struct { ID int }\n",
            "package pkg\n\n// User represents an account.\ntype User struct {\n\tID   int\n\tName string\n}\n",
        ),
        // Docs & Config (2)
        (
            "doc_01_markdown_hr",
            "docs/notes.md",
            "# Notes\n",
            "# Notes\n=======\n\n## Section\nAKIAIOSFODNN7EXAMPLE\n",
        ),
        (
            "cfg_01_toml_update",
            "config/app.toml",
            "timeout = 10\n",
            "timeout = 30\nretries = 3\n",
        ),
    ];

    assert!(fixtures.len() >= 20);
    for (name, path, before, after) in fixtures {
        let report = run_diff(&[(path, before)], &[(path, after)], &[]);
        let alerts = high_alerts(&report);
        assert!(
            alerts.is_empty(),
            "clean fixture `{name}` emitted false-positive High alert(s): {alerts:?}"
        );
    }
}
