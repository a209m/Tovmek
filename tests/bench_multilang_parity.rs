mod common;

use serde_json::Value;

use tovmek::analyze;
use tovmek::classify::FileTier;
use tovmek::delta::{DeltaKind, compute_diff_deltas};
use tovmek::ingest::DiffTarget;
use tovmek::ir::{FileSemantics, SymbolKind};
use tovmek::lang::extract;
use tovmek::line_diff::diff_lines;
use tovmek::parse::{Lang, parse_bytes};
use tovmek::rules::{Finding, RuleFileInput, Severity, evaluate_file_rules};

fn extract_src(lang: Lang, src: &str, file_is_test: bool) -> FileSemantics {
    let tree = parse_bytes(lang, src.as_bytes()).expect("parse source");
    extract(lang, src.as_bytes(), &tree, file_is_test)
}

fn eval_single(
    path: &str,
    lang: Lang,
    tier: FileTier,
    old_src: &str,
    new_src: &str,
) -> Vec<Finding> {
    let file_is_test = tier == FileTier::Test;
    let old_sem = extract_src(lang, old_src, file_is_test);
    let new_sem = extract_src(lang, new_src, file_is_test);
    let deltas = compute_diff_deltas(&[(path.to_string(), Some(&old_sem), Some(&new_sem))]);
    let ld = diff_lines(old_src.as_bytes(), new_src.as_bytes());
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

fn run_json_report(dir: &std::path::Path) -> Value {
    let out = common::run_tovmek(dir, &["--format", "json"]);
    assert!(
        out.status.success(),
        "tovmek failed: status={:?} stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("parse JSON report")
}

fn findings_for<'a>(report: &'a Value, path: &str, rule_id: &str) -> Vec<&'a Value> {
    report["findings"]
        .as_array()
        .expect("findings array")
        .iter()
        .filter(|f| f["path"] == path && f["rule_id"] == rule_id)
        .collect()
}

fn has_rule_sev(findings: &[Finding], rule_id: &str, sev: Severity) -> bool {
    findings
        .iter()
        .any(|f| f.rule_id == rule_id && f.severity == sev)
}

fn assert_rule_cli_matrix(rule_id: &str, cases: &[(&str, &str, &str)], check_suggested: bool) {
    let repo = common::init_repo(false);
    let base: Vec<(&str, &str)> = cases.iter().map(|&(p, old, _)| (p, old)).collect();
    common::commit_files(repo.path(), &base, "base");
    for &(path, _, new_src) in cases {
        common::write_file(repo.path(), path, new_src);
    }

    let report = run_json_report(repo.path());
    for &(path, _, _) in cases {
        let hits = findings_for(&report, path, rule_id);
        assert!(
            !hits.is_empty(),
            "expected {rule_id} on {path}, got findings: {}",
            report["findings"]
        );
        if check_suggested {
            let has_check = hits.iter().any(|f| {
                f["context"]["suggested_check"]
                    .as_str()
                    .is_some_and(|s| !s.trim().is_empty())
            });
            assert!(
                has_check,
                "expected non-empty context.suggested_check for {rule_id} on {path}: {hits:?}"
            );
        }
    }
}

#[test]
fn parse_and_extract_baseline_all_grammars() {
    let fixtures: &[(Lang, &str, &[&str])] = &[
        (
            Lang::TypeScript,
            "export function greet(name: string): string { return name; }\n",
            &["greet"],
        ),
        (
            Lang::Tsx,
            "export function Card(props: { label: string }) { return <div>{props.label}</div>; }\n",
            &["Card"],
        ),
        (
            Lang::Python,
            "def greet(name: str) -> str:\n    return name\n",
            &["greet"],
        ),
        (
            Lang::Go,
            "package app\n\nfunc Greet(name string) string {\n\treturn name\n}\n",
            &["Greet"],
        ),
        (
            Lang::Rust,
            "pub fn greet(name: &str) -> &str {\n    name\n}\n",
            &["greet"],
        ),
        (
            Lang::Php,
            "<?php\nfunction greet(string $name): string {\n    return $name;\n}\n",
            &["greet"],
        ),
        (
            Lang::Java,
            "public class Greeter {\n    public String greet(String name) {\n        return name;\n    }\n}\n",
            &["Greeter", "greet"],
        ),
        (
            Lang::CSharp,
            "public class Greeter {\n    public string Greet(string name) {\n        return name;\n    }\n}\n",
            &["Greeter", "Greet"],
        ),
        (Lang::Ruby, "def greet(name)\n  name\nend\n", &["greet"]),
        (
            Lang::C,
            "int greet(int x) {\n    return x + 1;\n}\n",
            &["greet"],
        ),
        (
            Lang::Cpp,
            "class Greeter {\npublic:\n    int greet(int x) { return x + 1; }\n};\n",
            &["Greeter", "greet"],
        ),
    ];

    for &(lang, src, expected) in fixtures {
        let tree = parse_bytes(lang, src.as_bytes()).expect("parse fixture");
        let sem = extract(lang, src.as_bytes(), &tree, false);
        assert!(
            sem.syntax_errors.is_empty(),
            "{lang:?} had syntax errors: {:?}",
            sem.syntax_errors
        );
        for &sym_name in expected {
            assert!(
                sem.symbols.iter().any(|s| s.name == sym_name),
                "{lang:?} missing symbol `{sym_name}`, got {:?}",
                sem.symbols.iter().map(|s| &s.name).collect::<Vec<_>>()
            );
        }
    }
}

#[test]
fn shared_rule_matrix_via_cli_json() {
    let empty_swallow: &[(&str, &str, &str)] = &[
        (
            "src/a.ts",
            "export function run() {\n  work();\n}\n",
            "export function run() {\n  try {\n    work();\n  } catch (e) {}\n}\n",
        ),
        (
            "src/b.py",
            "def run():\n    work()\n",
            "def run():\n    try:\n        work()\n    except Exception:\n        pass\n",
        ),
        (
            "src/c.go",
            "package app\n\nfunc Run() {\n\twork()\n}\n",
            "package app\n\nfunc Run() {\n\terr := work()\n\t_ = err\n}\n",
        ),
        (
            "src/d.rs",
            "pub fn run() {\n    work();\n}\n",
            "pub fn run() {\n    let _ = work();\n}\n",
        ),
        (
            "src/e.php",
            "<?php\nfunction run() {\n    work();\n}\n",
            "<?php\nfunction run() {\n    try {\n        work();\n    } catch (\\Exception $e) {}\n}\n",
        ),
        (
            "src/f.java",
            "public class Svc {\n    public void run() {\n        work();\n    }\n}\n",
            "public class Svc {\n    public void run() {\n        try {\n            work();\n        } catch (Exception e) {}\n    }\n}\n",
        ),
        (
            "src/g.cs",
            "public class Svc {\n    public void Run() {\n        Work();\n    }\n}\n",
            "public class Svc {\n    public void Run() {\n        try {\n            Work();\n        } catch (Exception) {}\n    }\n}\n",
        ),
        (
            "src/h.rb",
            "def run\n  work\nend\n",
            "def run\n  begin\n    work\n  rescue => e\n  end\nend\n",
        ),
        (
            "src/i.cpp",
            "void run() {\n    work();\n}\n",
            "void run() {\n    try {\n        work();\n    } catch (...) {}\n}\n",
        ),
    ];
    assert_rule_cli_matrix("empty-error-swallow", empty_swallow, false);

    let lint_suppression: &[(&str, &str, &str)] = &[
        (
            "src/a.ts",
            "export function run() {\n  return 1;\n}\n",
            "export function run() {\n  // eslint-disable-next-line no-console\n  return 1;\n}\n",
        ),
        (
            "src/b.py",
            "def run():\n    return 1\n",
            "def run():\n    return 1  # noqa: E501\n",
        ),
        (
            "src/c.go",
            "package app\n\nfunc Run() int {\n\treturn 1\n}\n",
            "package app\n\nfunc Run() int {\n\t//nolint:errcheck\n\treturn 1\n}\n",
        ),
        (
            "src/d.rs",
            "pub fn run() -> i32 {\n    1\n}\n",
            "#[allow(dead_code)]\npub fn run() -> i32 {\n    1\n}\n",
        ),
        (
            "src/e.php",
            "<?php\nfunction run(): int {\n    return 1;\n}\n",
            "<?php\nfunction run(): int {\n    // @phpstan-ignore-next-line\n    return 1;\n}\n",
        ),
        (
            "src/f.java",
            "public class Svc {\n    public int run() {\n        return 1;\n    }\n}\n",
            "public class Svc {\n    @SuppressWarnings(\"unchecked\")\n    public int run() {\n        return 1;\n    }\n}\n",
        ),
        (
            "src/g.cs",
            "public class Svc {\n    public int Run() {\n        return 1;\n    }\n}\n",
            "public class Svc {\n    #pragma warning disable CS0168\n    public int Run() {\n        return 1;\n    }\n}\n",
        ),
        (
            "src/h.rb",
            "def run\n  1\nend\n",
            "# rubocop:disable Metrics/AbcSize\ndef run\n  1\nend\n",
        ),
        (
            "src/i.c",
            "int run(void) {\n    return 1;\n}\n",
            "int run(void) {\n    /* NOLINT */\n    return 1;\n}\n",
        ),
        (
            "src/j.cpp",
            "int run() {\n    return 1;\n}\n",
            "int run() {\n    // NOLINT\n    return 1;\n}\n",
        ),
    ];
    assert_rule_cli_matrix("lint-suppression-added", lint_suppression, false);

    let guard_removed: &[(&str, &str, &str)] = &[
        (
            "src/a.ts",
            "export function compute(ok: boolean, a: number, b: number): number {\n  if (!ok) {\n    return 0;\n  }\n  const total = a + b;\n  return total * 2;\n}\n",
            "export function compute(ok: boolean, a: number, b: number): number {\n  const total = a + b;\n  return total * 2;\n}\n",
        ),
        (
            "src/b.py",
            "def compute(ok: bool, a: int, b: int) -> int:\n    if not ok:\n        return 0\n    total = a + b\n    return total * 2\n",
            "def compute(ok: bool, a: int, b: int) -> int:\n    total = a + b\n    return total * 2\n",
        ),
        (
            "src/c.go",
            "package app\n\nfunc Compute(ok bool, a int, b int) int {\n\tif !ok {\n\t\treturn 0\n\t}\n\ttotal := a + b\n\treturn total * 2\n}\n",
            "package app\n\nfunc Compute(ok bool, a int, b int) int {\n\ttotal := a + b\n\treturn total * 2\n}\n",
        ),
        (
            "src/d.rs",
            "pub fn compute(ok: bool, a: i32, b: i32) -> i32 {\n    if !ok {\n        return 0;\n    }\n    let total = a + b;\n    total * 2\n}\n",
            "pub fn compute(ok: bool, a: i32, b: i32) -> i32 {\n    let total = a + b;\n    total * 2\n}\n",
        ),
        (
            "src/e.php",
            "<?php\nfunction compute(bool $ok, int $a, int $b): int {\n    if (!$ok) {\n        return 0;\n    }\n    $total = $a + $b;\n    return $total * 2;\n}\n",
            "<?php\nfunction compute(bool $ok, int $a, int $b): int {\n    $total = $a + $b;\n    return $total * 2;\n}\n",
        ),
        (
            "src/f.java",
            "public class Svc {\n    public int compute(boolean ok, int a, int b) {\n        if (!ok) {\n            return 0;\n        }\n        int total = a + b;\n        return total * 2;\n    }\n}\n",
            "public class Svc {\n    public int compute(boolean ok, int a, int b) {\n        int total = a + b;\n        return total * 2;\n    }\n}\n",
        ),
        (
            "src/g.cs",
            "public class Svc {\n    public int Compute(bool ok, int a, int b) {\n        if (!ok) {\n            return 0;\n        }\n        var total = a + b;\n        return total * 2;\n    }\n}\n",
            "public class Svc {\n    public int Compute(bool ok, int a, int b) {\n        var total = a + b;\n        return total * 2;\n    }\n}\n",
        ),
        (
            "src/h.rb",
            "def compute(ok, a, b)\n  if !ok\n    return 0\n  end\n  total = a + b\n  total * 2\nend\n",
            "def compute(ok, a, b)\n  total = a + b\n  total * 2\nend\n",
        ),
        (
            "src/i.c",
            "int compute(int ok, int a, int b) {\n    if (!ok) {\n        return 0;\n    }\n    int total = a + b;\n    return total * 2;\n}\n",
            "int compute(int ok, int a, int b) {\n    int total = a + b;\n    return total * 2;\n}\n",
        ),
    ];
    assert_rule_cli_matrix("guard-clause-removed", guard_removed, false);

    let condition_inverted: &[(&str, &str, &str)] = &[
        (
            "src/a.ts",
            "export function check(score: number): number {\n  if (score > 10) {\n    return 1;\n  }\n  return 0;\n}\n",
            "export function check(score: number): number {\n  if (score <= 10) {\n    return 1;\n  }\n  return 0;\n}\n",
        ),
        (
            "src/b.py",
            "def check(score: int) -> int:\n    if score > 10:\n        return 1\n    return 0\n",
            "def check(score: int) -> int:\n    if score <= 10:\n        return 1\n    return 0\n",
        ),
        (
            "src/c.go",
            "package app\n\nfunc Check(score int) int {\n\tif score > 10 {\n\t\treturn 1\n\t}\n\treturn 0\n}\n",
            "package app\n\nfunc Check(score int) int {\n\tif score <= 10 {\n\t\treturn 1\n\t}\n\treturn 0\n}\n",
        ),
        (
            "src/d.rs",
            "pub fn check(score: i32) -> i32 {\n    if score > 10 {\n        return 1;\n    }\n    0\n}\n",
            "pub fn check(score: i32) -> i32 {\n    if score <= 10 {\n        return 1;\n    }\n    0\n}\n",
        ),
        (
            "src/e.php",
            "<?php\nfunction check(int $score): int {\n    if ($score > 10) {\n        return 1;\n    }\n    return 0;\n}\n",
            "<?php\nfunction check(int $score): int {\n    if ($score <= 10) {\n        return 1;\n    }\n    return 0;\n}\n",
        ),
        (
            "src/f.java",
            "public class Svc {\n    public int check(int score) {\n        if (score > 10) {\n            return 1;\n        }\n        return 0;\n    }\n}\n",
            "public class Svc {\n    public int check(int score) {\n        if (score <= 10) {\n            return 1;\n        }\n        return 0;\n    }\n}\n",
        ),
        (
            "src/g.cs",
            "public class Svc {\n    public int Check(int score) {\n        if (score > 10) {\n            return 1;\n        }\n        return 0;\n    }\n}\n",
            "public class Svc {\n    public int Check(int score) {\n        if (score <= 10) {\n            return 1;\n        }\n        return 0;\n    }\n}\n",
        ),
        (
            "src/h.rb",
            "def check(score)\n  if score > 10\n    return 1\n  end\n  0\nend\n",
            "def check(score)\n  if score <= 10\n    return 1\n  end\n  0\nend\n",
        ),
        (
            "src/i.c",
            "int check(int score) {\n    if (score > 10) {\n        return 1;\n    }\n    return 0;\n}\n",
            "int check(int score) {\n    if (score <= 10) {\n        return 1;\n    }\n    return 0;\n}\n",
        ),
    ];
    assert_rule_cli_matrix("condition-inverted", condition_inverted, true);

    let arith_changed: &[(&str, &str, &str)] = &[
        (
            "src/a.ts",
            "export function calcTotal(a: number, b: number): number {\n  return a + b;\n}\n",
            "export function calcTotal(a: number, b: number): number {\n  return a - b;\n}\n",
        ),
        (
            "src/b.py",
            "def calc_total(a: int, b: int) -> int:\n    return a + b\n",
            "def calc_total(a: int, b: int) -> int:\n    return a - b\n",
        ),
        (
            "src/c.go",
            "package app\n\nfunc CalcTotal(a int, b int) int {\n\treturn a + b\n}\n",
            "package app\n\nfunc CalcTotal(a int, b int) int {\n\treturn a - b\n}\n",
        ),
        (
            "src/d.rs",
            "pub fn calc_total(a: i32, b: i32) -> i32 {\n    return a + b;\n}\n",
            "pub fn calc_total(a: i32, b: i32) -> i32 {\n    return a - b;\n}\n",
        ),
        (
            "src/e.php",
            "<?php\nfunction calcTotal(int $a, int $b): int {\n    return $a + $b;\n}\n",
            "<?php\nfunction calcTotal(int $a, int $b): int {\n    return $a - $b;\n}\n",
        ),
        (
            "src/f.java",
            "public class Svc {\n    public int calcTotal(int a, int b) {\n        return a + b;\n    }\n}\n",
            "public class Svc {\n    public int calcTotal(int a, int b) {\n        return a - b;\n    }\n}\n",
        ),
        (
            "src/g.cs",
            "public class Svc {\n    public int CalcTotal(int a, int b) {\n        return a + b;\n    }\n}\n",
            "public class Svc {\n    public int CalcTotal(int a, int b) {\n        return a - b;\n    }\n}\n",
        ),
        (
            "src/h.rb",
            "def calc_total(a, b)\n  return a + b\nend\n",
            "def calc_total(a, b)\n  return a - b\nend\n",
        ),
        (
            "src/i.c",
            "int calc_total(int a, int b) {\n    return a + b;\n}\n",
            "int calc_total(int a, int b) {\n    return a - b;\n}\n",
        ),
    ];
    assert_rule_cli_matrix("arithmetic-operator-changed", arith_changed, false);
}

#[test]
fn data_selection_changed_all_nine_families() {
    let cases: &[(&str, &str, &str)] = &[
        (
            "src/a.ts",
            "export function pick(items: number[]): number {\n  return items.sort((a, b) => a - b)[0];\n}\n",
            "export function pick(items: number[]): number {\n  return items.sort((a, b) => b - a)[0];\n}\n",
        ),
        (
            "src/b.py",
            "def pick(items):\n    return items[0]\n",
            "def pick(items):\n    return items[-1]\n",
        ),
        (
            "src/c.go",
            "package app\n\nfunc Pick(items []int) int {\n\treturn items[0]\n}\n",
            "package app\n\nfunc Pick(items []int) int {\n\treturn items[len(items)-1]\n}\n",
        ),
        (
            "src/d.rs",
            "pub fn pick(items: &[i32]) -> Option<&i32> {\n    items.first()\n}\n",
            "pub fn pick(items: &[i32]) -> Option<&i32> {\n    items.last()\n}\n",
        ),
        (
            "src/e.java",
            "import java.util.List;\npublic class Picker {\n    public int pick(List<Integer> items) {\n        return items.get(0);\n    }\n}\n",
            "import java.util.List;\npublic class Picker {\n    public int pick(List<Integer> items) {\n        return items.get(items.size() - 1);\n    }\n}\n",
        ),
        (
            "src/f.cs",
            "using System.Collections.Generic;\nusing System.Linq;\npublic class Picker {\n    public int Pick(List<int> items) {\n        return items.First();\n    }\n}\n",
            "using System.Collections.Generic;\nusing System.Linq;\npublic class Picker {\n    public int Pick(List<int> items) {\n        return items.Last();\n    }\n}\n",
        ),
        (
            "src/g.cpp",
            "#include <vector>\nint pick(std::vector<int>& items) {\n    return items.front();\n}\n",
            "#include <vector>\nint pick(std::vector<int>& items) {\n    return items.back();\n}\n",
        ),
        (
            "src/h.php",
            "<?php\nfunction pick($items) {\n    return $items->first();\n}\n",
            "<?php\nfunction pick($items) {\n    return $items->last();\n}\n",
        ),
        (
            "src/i.rb",
            "def pick(items)\n  return items.first\nend\n",
            "def pick(items)\n  return items.last\nend\n",
        ),
    ];

    let repo = common::init_repo(false);
    let base: Vec<(&str, &str)> = cases.iter().map(|&(p, old, _)| (p, old)).collect();
    common::commit_files(repo.path(), &base, "base");
    for &(path, _, new_src) in cases {
        common::write_file(repo.path(), path, new_src);
    }

    let report = run_json_report(repo.path());
    for &(path, _, _) in cases {
        let hits = findings_for(&report, path, "data-selection-changed");
        assert!(
            !hits.is_empty(),
            "expected data-selection-changed on {path}, got {}",
            report["findings"]
        );
    }
    assert!(
        findings_for(&report, "src/a.ts", "arithmetic-operator-changed").is_empty(),
        "TS sort comparator flip must not double-report arithmetic-operator-changed: {}",
        report["findings"]
    );
}

#[test]
fn callable_api_surface_python_rust_and_go() {
    let py_opt = eval_single(
        "src/svc.py",
        Lang::Python,
        FileTier::Prod,
        "def fetch(user_id: int) -> int:\n    return user_id\n",
        "def fetch(user_id: int, limit: int = 10) -> int:\n    return user_id\n",
    );
    assert!(has_rule_sev(&py_opt, "public-api-changed", Severity::Info));
    assert!(!has_rule_sev(&py_opt, "public-api-changed", Severity::High));

    let py_ret = eval_single(
        "src/svc.py",
        Lang::Python,
        FileTier::Prod,
        "def fetch(user_id: int) -> int:\n    return user_id\n",
        "def fetch(user_id: int) -> str:\n    return str(user_id)\n",
    );
    assert!(has_rule_sev(&py_ret, "public-api-changed", Severity::High));

    let py_drop = eval_single(
        "src/svc.py",
        Lang::Python,
        FileTier::Prod,
        "def fetch(user_id: int, tenant: str) -> int:\n    return user_id\n",
        "def fetch(user_id: int) -> int:\n    return user_id\n",
    );
    assert!(has_rule_sev(
        &py_drop,
        "public-api-changed",
        Severity::Medium
    ));

    let go_opt = eval_single(
        "pkg/svc.go",
        Lang::Go,
        FileTier::Prod,
        "package svc\n\nfunc Fetch(id int) int {\n\treturn id\n}\n",
        "package svc\n\nfunc Fetch(id int, opts ...string) int {\n\treturn id\n}\n",
    );
    assert!(has_rule_sev(&go_opt, "public-api-changed", Severity::Info));
    assert!(!has_rule_sev(&go_opt, "public-api-changed", Severity::High));

    let go_ret = eval_single(
        "pkg/svc.go",
        Lang::Go,
        FileTier::Prod,
        "package svc\n\nfunc Fetch(id int) int {\n\treturn id\n}\n",
        "package svc\n\nfunc Fetch(id int) string {\n\treturn \"\"\n}\n",
    );
    assert!(has_rule_sev(&go_ret, "public-api-changed", Severity::High));

    let go_drop = eval_single(
        "pkg/svc.go",
        Lang::Go,
        FileTier::Prod,
        "package svc\n\nfunc Fetch(id int, tenant string) int {\n\treturn id\n}\n",
        "package svc\n\nfunc Fetch(id int) int {\n\treturn id\n}\n",
    );
    assert!(has_rule_sev(
        &go_drop,
        "public-api-changed",
        Severity::Medium
    ));

    let rs_ws_equiv = eval_single(
        "src/svc.rs",
        Lang::Rust,
        FileTier::Prod,
        "pub fn fetch(id: u64) -> Result<String,AppError> { Ok(id.to_string()) }\n",
        "pub fn fetch(id: u64) -> Result<String, AppError> { Ok(id.to_string()) }\n",
    );
    assert!(
        rs_ws_equiv
            .iter()
            .all(|f| f.rule_id != "public-api-changed"),
        "equivalent Result spacing must not emit public-api-changed: {rs_ws_equiv:#?}"
    );

    let rs_add_opt_ty = eval_single(
        "src/svc.rs",
        Lang::Rust,
        FileTier::Prod,
        "pub fn fetch(id: u64) -> u64 { id }\n",
        "pub fn fetch(id: u64, limit: Option<u64>) -> u64 { let _ = limit; id }\n",
    );
    assert!(has_rule_sev(
        &rs_add_opt_ty,
        "public-api-changed",
        Severity::Medium
    ));
    assert!(!has_rule_sev(
        &rs_add_opt_ty,
        "public-api-changed",
        Severity::High
    ));

    let rs_drop = eval_single(
        "src/svc.rs",
        Lang::Rust,
        FileTier::Prod,
        "pub fn fetch(id: u64, tenant: &str) -> u64 { let _ = tenant; id }\n",
        "pub fn fetch(id: u64) -> u64 { id }\n",
    );
    assert!(has_rule_sev(
        &rs_drop,
        "public-api-changed",
        Severity::Medium
    ));

    let rs_result_ok = eval_single(
        "src/svc.rs",
        Lang::Rust,
        FileTier::Prod,
        "pub fn fetch(id: u64) -> Result<String, AppError> { Ok(id.to_string()) }\n",
        "pub fn fetch(id: u64) -> Result<u64, AppError> { Ok(id) }\n",
    );
    assert!(has_rule_sev(
        &rs_result_ok,
        "public-api-changed",
        Severity::High
    ));

    let rs_result_err = eval_single(
        "src/svc.rs",
        Lang::Rust,
        FileTier::Prod,
        "pub fn fetch(id: u64) -> Result<String, ErrA> { Ok(id.to_string()) }\n",
        "pub fn fetch(id: u64) -> Result<String, ErrB> { Ok(id.to_string()) }\n",
    );
    assert!(has_rule_sev(
        &rs_result_err,
        "public-api-changed",
        Severity::High
    ));

    let rs_result_unwrap = eval_single(
        "src/svc.rs",
        Lang::Rust,
        FileTier::Prod,
        "pub fn fetch(id: u64) -> Result<String, AppError> { Ok(id.to_string()) }\n",
        "pub fn fetch(id: u64) -> String { id.to_string() }\n",
    );
    assert!(has_rule_sev(
        &rs_result_unwrap,
        "public-api-changed",
        Severity::High
    ));

    let rs_option_unwrap = eval_single(
        "src/svc.rs",
        Lang::Rust,
        FileTier::Prod,
        "pub fn fetch(id: u64) -> Option<String> { Some(id.to_string()) }\n",
        "pub fn fetch(id: u64) -> String { id.to_string() }\n",
    );
    assert!(has_rule_sev(
        &rs_option_unwrap,
        "public-api-changed",
        Severity::High
    ));

    let rs_nested_narrow = eval_single(
        "src/svc.rs",
        Lang::Rust,
        FileTier::Prod,
        "pub fn fetch(id: u64) -> Result<Option<String>, AppError> { Ok(Some(id.to_string())) }\n",
        "pub fn fetch(id: u64) -> Result<String, AppError> { Ok(id.to_string()) }\n",
    );
    assert!(has_rule_sev(
        &rs_nested_narrow,
        "public-api-changed",
        Severity::High
    ));
}

#[test]
fn cross_file_export_dropped_rust_and_go() {
    let rs_body = "pub fn compute_fee(amount: i32, rate: i32) -> i32 {\n    let base = amount * rate;\n    let adjusted = base + 5;\n    adjusted * 2\n}\n";

    let rs_drop = common::init_repo(false);
    common::commit_files(rs_drop.path(), &[("src/a.rs", rs_body)], "base");
    common::write_file(rs_drop.path(), "src/a.rs", "pub fn keep() -> i32 { 1 }\n");
    common::write_file(rs_drop.path(), "src/b.rs", rs_body);
    let rep = analyze(rs_drop.path(), &DiffTarget::WorkingTree).expect("analyze rust drop");
    assert!(
        has_rule_sev(&rep.findings, "public-api-changed", Severity::High),
        "Rust move without pub use must emit High public-api-changed: {:#?}",
        rep.findings
    );

    let rs_keep = common::init_repo(false);
    common::commit_files(rs_keep.path(), &[("src/a.rs", rs_body)], "base");
    common::write_file(
        rs_keep.path(),
        "src/a.rs",
        "pub use crate::b::compute_fee;\npub fn keep() -> i32 { 1 }\n",
    );
    common::write_file(rs_keep.path(), "src/b.rs", rs_body);
    let rep = analyze(rs_keep.path(), &DiffTarget::WorkingTree).expect("analyze rust reexport");
    assert!(
        !rep.findings.iter().any(|f| f.severity == Severity::High),
        "Rust move with pub use must stay 0 High: {:#?}",
        rep.findings
    );

    let go_fn = "func ComputeFee(amount int, rate int) int {\n\tbase := amount * rate\n\tadjusted := base + 5\n\treturn adjusted * 2\n}\n";

    let go_cross = common::init_repo(false);
    common::commit_files(
        go_cross.path(),
        &[("pkg/a/a.go", &format!("package a\n\n{go_fn}"))],
        "base",
    );
    common::write_file(
        go_cross.path(),
        "pkg/a/a.go",
        "package a\n\nfunc Keep() int { return 1 }\n",
    );
    common::write_file(
        go_cross.path(),
        "pkg/b/b.go",
        &format!("package b\n\n{go_fn}"),
    );
    let rep = analyze(go_cross.path(), &DiffTarget::WorkingTree).expect("analyze go cross dir");
    assert!(
        has_rule_sev(&rep.findings, "public-api-changed", Severity::High),
        "Go cross-dir move must emit High public-api-changed: {:#?}",
        rep.findings
    );

    let go_same = common::init_repo(false);
    common::commit_files(
        go_same.path(),
        &[("pkg/a/a.go", &format!("package a\n\n{go_fn}"))],
        "base",
    );
    common::write_file(
        go_same.path(),
        "pkg/a/a.go",
        "package a\n\nfunc Keep() int { return 1 }\n",
    );
    common::write_file(
        go_same.path(),
        "pkg/a/b.go",
        &format!("package a\n\n{go_fn}"),
    );
    let rep = analyze(go_same.path(), &DiffTarget::WorkingTree).expect("analyze go same dir");
    assert!(
        !rep.findings.iter().any(|f| f.severity == Severity::High),
        "Go same-dir move must stay 0 High: {:#?}",
        rep.findings
    );
}

#[test]
fn blocking_in_async_fastapi_go_weak_assertions_and_php_fixture() {
    let cs_block = eval_single(
        "src/Client.cs",
        Lang::CSharp,
        FileTier::Prod,
        "public class Client {\n    public async Task RunAsync(Dto dto) {\n        await Task.Yield();\n    }\n}\n",
        "public class Client {\n    public async Task RunAsync(Dto dto) {\n        var a = GetAsync().Result;\n        var b = GetAsync().GetAwaiter().GetResult();\n        var c = dto.Result;\n    }\n}\n",
    );
    let cs_hits: Vec<&Finding> = cs_block
        .iter()
        .filter(|f| f.rule_id == "blocking-call-in-async")
        .collect();
    assert_eq!(
        cs_hits.len(),
        2,
        "expected exactly 2 C# blocking-call-in-async hits (ignoring dto.Result): {cs_hits:#?}"
    );
    assert!(
        cs_hits
            .iter()
            .all(|f| !f.evidence.as_deref().unwrap_or("").contains("dto.Result"))
    );

    let rs_std = eval_single(
        "src/io.rs",
        Lang::Rust,
        FileTier::Prod,
        "use std::fs;\npub async fn load() -> String {\n    String::new()\n}\n",
        "use std::fs;\npub async fn load() -> String {\n    fs::read_to_string(\"x\").unwrap()\n}\n",
    );
    assert!(rs_std.iter().any(|f| f.rule_id == "blocking-call-in-async"));

    let rs_tokio = eval_single(
        "src/io.rs",
        Lang::Rust,
        FileTier::Prod,
        "use tokio::fs;\npub async fn load() -> String {\n    String::new()\n}\n",
        "use tokio::fs;\npub async fn load() -> String {\n    fs::read_to_string(\"x\").await.unwrap()\n}\n",
    );
    assert!(
        rs_tokio
            .iter()
            .all(|f| f.rule_id != "blocking-call-in-async"),
        "tokio::fs must not fire blocking-call-in-async: {rs_tokio:#?}"
    );

    let py_block = eval_single(
        "src/api.py",
        Lang::Python,
        FileTier::Prod,
        "async def fetch():\n    return None\n",
        "async def fetch():\n    open(\"x\")\n    httpx.get(\"https://example.com\")\n    subprocess.run([\"ls\"])\n",
    );
    let py_count = py_block
        .iter()
        .filter(|f| f.rule_id == "blocking-call-in-async")
        .count();
    assert_eq!(
        py_count, 3,
        "expected 3 Python blocking-call-in-async hits: {py_block:#?}"
    );

    let fastapi = eval_single(
        "src/routes.py",
        Lang::Python,
        FileTier::Prod,
        "@router.get(\"/x\", dependencies=[Depends(require_auth)])\nasync def get_x():\n    return {\"ok\": True}\n",
        "@router.get(\"/x\")\nasync def get_x():\n    return {\"ok\": True}\n",
    );
    assert!(
        fastapi.iter().any(|f| f.rule_id == "auth-guard-removed"),
        "expected auth-guard-removed on FastAPI route: {fastapi:#?}"
    );

    let go_test_src = "package app\n\nfunc TestWeak(t *testing.T) {\n\tassert.True(t, true)\n\tassert.NotNil(t, x)\n\tassert.Equal(t, x, x)\n}\n";
    let go_sem = extract_src(Lang::Go, go_test_src, true);
    let go_sym = go_sem
        .symbols
        .iter()
        .find(|s| s.name == "TestWeak")
        .expect("TestWeak symbol");
    assert_eq!(go_sym.assertion_count, 3);
    assert_eq!(go_sym.weak_assertion_count, 3);

    let php_test_src = "<?php\nclass AuthTest {\n    #[TestFixture]\n    public function seedFixture(): void {\n        $x = 1;\n    }\n    #[Test]\n    public function checksAuth(): void {\n        $this->assertTrue(true);\n    }\n}\n";
    let php_in_test = extract_src(Lang::Php, php_test_src, true);
    let fixture_sym = php_in_test
        .symbols
        .iter()
        .find(|s| s.name == "seedFixture")
        .expect("seedFixture symbol");
    let test_sym = php_in_test
        .symbols
        .iter()
        .find(|s| s.name == "checksAuth")
        .expect("checksAuth symbol");
    assert_eq!(fixture_sym.kind, SymbolKind::Method);
    assert_eq!(test_sym.kind, SymbolKind::Test);
    assert!(test_sym.is_test);
    let php_in_prod = extract_src(Lang::Php, php_test_src, false);
    let prod_fixture = php_in_prod
        .symbols
        .iter()
        .find(|s| s.name == "seedFixture")
        .expect("prod seedFixture symbol");
    assert!(!prod_fixture.is_test);
}

#[test]
fn bitwise_precedence_overload_core14_and_crlf() {
    let ts_bit = eval_single(
        "src/flags.ts",
        Lang::TypeScript,
        FileTier::Prod,
        "export function mask(flags: number, MASK: number): number {\n  return flags & MASK;\n}\n",
        "export function mask(flags: number, MASK: number): number {\n  return flags | MASK;\n}\n",
    );
    assert!(
        ts_bit.iter().any(|f| {
            f.rule_id == "arithmetic-operator-changed"
                && f.confidence == tovmek::rules::Confidence::High
        }),
        "expected High-confidence bitwise flip: {ts_bit:#?}"
    );

    let ts_prec = eval_single(
        "src/math.ts",
        Lang::TypeScript,
        FileTier::Prod,
        "export function calc(a: number, b: number, c: number): number {\n  return (a + b) * c;\n}\n",
        "export function calc(a: number, b: number, c: number): number {\n  return a + b * c;\n}\n",
    );
    assert!(
        ts_prec.iter().any(|f| {
            f.rule_id == "arithmetic-operator-changed"
                && f.message.contains("Arithmetic precedence regrouped")
        }),
        "expected Arithmetic precedence regrouped message: {ts_prec:#?}"
    );

    let java_old = "public class Svc {\n    public String process(String a) {\n        return a.trim();\n    }\n}\n";
    let java_new = "public class Svc {\n    public int process(int a, int b) {\n        return a + b;\n    }\n    public String process(String a) {\n        return a.trim();\n    }\n}\n";
    let java_deltas = compute_diff_deltas(&[(
        "src/Svc.java".to_string(),
        Some(&extract_src(Lang::Java, java_old, false)),
        Some(&extract_src(Lang::Java, java_new, false)),
    )]);
    assert!(
        java_deltas[0]
            .symbols
            .iter()
            .all(|s| !matches!(s.change, DeltaKind::SignatureChanged { .. })),
        "Java overload insertion must not cross-pair into SignatureChanged: {:#?}",
        java_deltas[0].symbols
    );

    let ts_old =
        "export class Svc {\n  process(a: string): string {\n    return a.trim();\n  }\n}\n";
    let ts_new = "export class Svc {\n  process(a: number, b: number): number {\n    return a + b;\n  }\n  process(a: string): string {\n    return a.trim();\n  }\n}\n";
    let ts_deltas = compute_diff_deltas(&[(
        "src/svc.ts".to_string(),
        Some(&extract_src(Lang::TypeScript, ts_old, false)),
        Some(&extract_src(Lang::TypeScript, ts_new, false)),
    )]);
    assert!(
        ts_deltas[0]
            .symbols
            .iter()
            .all(|s| !matches!(s.change, DeltaKind::SignatureChanged { .. })),
        "TS overload insertion must not cross-pair into SignatureChanged: {:#?}",
        ts_deltas[0].symbols
    );

    let core14 = eval_single(
        "tests/auth_test.py",
        Lang::Python,
        FileTier::Test,
        "def test_blocks_auth_bypass():\n    outcome = verify_bearer_token(\"expired\")\n    assert outcome.blocked is True\n    assert outcome.code == 401\n",
        "def test_formats_label():\n    rendered = render_badge_caption(\"vip\")\n    assert rendered.startswith(\"[\")\n    assert rendered.endswith(\"]\")\n",
    );
    assert!(
        has_rule_sev(&core14, "deleted-test-assertions", Severity::Medium),
        "CORE-14 unrelated added test must yield Medium deleted-test-assertions: {core14:#?}"
    );

    let repo = common::init_repo(true);
    common::git_ok(repo.path(), &["config", "--get", "core.autocrlf"]);
    common::commit_files(
        repo.path(),
        &[
            (
                "src/a.ts",
                "export function keep(x: number): number {\n  return x + 1;\n}\n",
            ),
            (
                "src/b.py",
                "def check(score: int) -> int:\n    if score > 10:\n        return 1\n    return 0\n",
            ),
            (
                "src/c.go",
                "package app\n\nfunc CalcTotal(a int, b int) int {\n\treturn a + b\n}\n",
            ),
        ],
        "base",
    );
    common::write_file(
        repo.path(),
        "src/a.ts",
        "export function keep(x: number): number {\r\n  return x + 1;\r\n}\r\n",
    );
    common::write_file(
        repo.path(),
        "src/b.py",
        "def check(score: int) -> int:\r\n    if score <= 10:\r\n        return 1\r\n    return 0\r\n",
    );
    common::write_file(
        repo.path(),
        "src/c.go",
        "package app\r\n\r\nfunc CalcTotal(a int, b int) int {\r\n\treturn a - b\r\n}\r\n",
    );

    let report = run_json_report(repo.path());
    assert!(
        report["findings"]
            .as_array()
            .expect("findings array")
            .iter()
            .all(|f| f["path"] != "src/a.ts"),
        "CRLF-only rewrite must not emit findings on src/a.ts: {}",
        report["findings"]
    );
    let py_hits = findings_for(&report, "src/b.py", "condition-inverted");
    assert_eq!(py_hits.len(), 1);
    assert_eq!(py_hits[0]["line"], 2);
    let go_hits = findings_for(&report, "src/c.go", "arithmetic-operator-changed");
    assert_eq!(go_hits.len(), 1);
    assert_eq!(go_hits[0]["line"], 4);
    for file in report["files"].as_array().expect("files array") {
        assert_eq!(file["old_has_errors"], false, "old_has_errors on {file}");
        assert_eq!(file["new_has_errors"], false, "new_has_errors on {file}");
    }
}

#[test]
fn phase_c_goldfish_api_go_prec_guard_and_move_regressions() {
    // 1. Rust pub fn breaking changes: &self -> &mut self, &User -> User, adding where T: Send.
    for (label, old_rs, new_rs) in [
        (
            "rs-self-mut",
            "pub struct S;\nimpl S {\n    pub fn read(&self) -> usize { 1 }\n}\n",
            "pub struct S;\nimpl S {\n    pub fn read(&mut self) -> usize { 1 }\n}\n",
        ),
        (
            "rs-ref-to-owned",
            "pub struct User;\npub fn greet(x: &User) -> usize { 1 }\n",
            "pub struct User;\npub fn greet(x: User) -> usize { 1 }\n",
        ),
        (
            "rs-where-bound",
            "pub fn run<T>(x: T) -> T { x }\n",
            "pub fn run<T>(x: T) -> T where T: Send { x }\n",
        ),
    ] {
        let findings = eval_single("src/lib.rs", Lang::Rust, FileTier::Prod, old_rs, new_rs);
        assert!(
            findings.iter().any(|f| f.rule_id == "public-api-changed"),
            "{label}: expected public-api-changed, got {findings:#?}"
        );
    }

    // 2. Python public def breaking changes: kwarg rename, positional -> kw-only, positional -> pos-only.
    for (label, old_py, new_py) in [
        (
            "py-kwarg-rename",
            "def f(timeout=5):\n    return timeout\n",
            "def f(deadline=5):\n    return deadline\n",
        ),
        (
            "py-to-kwonly",
            "def f(a, b):\n    return a + b\n",
            "def f(a, *, b):\n    return a + b\n",
        ),
        (
            "py-to-posonly",
            "def f(a, b):\n    return a + b\n",
            "def f(a, /, b):\n    return a + b\n",
        ),
    ] {
        let findings = eval_single("pkg/api.py", Lang::Python, FileTier::Prod, old_py, new_py);
        assert!(
            findings.iter().any(|f| f.rule_id == "public-api-changed"),
            "{label}: expected public-api-changed, got {findings:#?}"
        );
    }

    // 3. Go exported method receiver *Server -> Server.
    let go_recv = eval_single(
        "pkg/server.go",
        Lang::Go,
        FileTier::Prod,
        "package pkg\ntype Server struct{}\nfunc (s *Server) Handle(x int) int { return x }\n",
        "package pkg\ntype Server struct{}\nfunc (s Server) Handle(x int) int { return x }\n",
    );
    assert!(
        go_recv.iter().any(|f| f.rule_id == "public-api-changed"),
        "go-recv-change: expected public-api-changed, got {go_recv:#?}"
    );

    // 4. Go real precedence bug: `x << 1 + y` -> `x << (1 + y)`.
    let go_prec = eval_single(
        "pkg/bits.go",
        Lang::Go,
        FileTier::Prod,
        "package pkg\nfunc Shift(x int, y int) int { return x << 1 + y }\n",
        "package pkg\nfunc Shift(x int, y int) int { return x << (1 + y) }\n",
    );
    assert!(
        go_prec.iter().any(|f| {
            f.rule_id == "arithmetic-operator-changed"
                && f.message.contains("Arithmetic precedence regrouped")
        }),
        "go-prec-bug: expected regrouped arithmetic-operator-changed, got {go_prec:#?}"
    );

    // 5. Guard -> Branch with trailing statement must NOT be suppressed.
    let guard_trail = eval_single(
        "src/guard.ts",
        Lang::TypeScript,
        FileTier::Prod,
        "export function run(x: boolean) { if (!x) return; doA(); }\n",
        "export function run(x: boolean) { if (x) { doA(); } sideEffect(); }\n",
    );
    assert!(
        guard_trail
            .iter()
            .any(|f| f.rule_id == "guard-clause-removed"),
        "guard-to-branch with trailing stmt must emit guard-clause-removed: {guard_trail:#?}"
    );

    // 6a. Verbatim cross-file move of function with pre-existing guard must NOT suppress
    // guard-clause-removed on a private callee in the destination file.
    let move_guard_repo = common::init_repo(false);
    common::commit_files(
        move_guard_repo.path(),
        &[
            (
                "src/src_guard.ts",
                "\
export function movedCaller(x: string): void {
  if (!x) return;
  helper(x);
}
",
            ),
            (
                "src/dst_guard.ts",
                "\
function helper(x: string): void {
  if (!x.trim()) return;
  save(x);
}
",
            ),
        ],
        "base",
    );
    common::write_file(move_guard_repo.path(), "src/src_guard.ts", "");
    common::write_file(
        move_guard_repo.path(),
        "src/dst_guard.ts",
        "\
export function movedCaller(x: string): void {
  if (!x) return;
  helper(x);
}

function helper(x: string): void {
  save(x);
}
",
    );
    let move_guard_report = run_json_report(move_guard_repo.path());
    let guard_drops = findings_for(
        &move_guard_report,
        "src/dst_guard.ts",
        "guard-clause-removed",
    );
    assert!(
        !guard_drops.is_empty(),
        "verbatim moved caller must not suppress guard-clause-removed on helper: {}",
        move_guard_report["findings"]
    );

    // 6b. Verbatim cross-file move of test calling an unmoved same-file assertion helper.
    let helper_move_repo = common::init_repo(false);
    common::commit_files(
        helper_move_repo.path(),
        &[
            (
                "tests/old_helper.test.ts",
                "\
import { expect, test } from 'vitest';

function checkOk(v: number) {
  expect(v).toBe(1);
  expect(v).toBeGreaterThan(0);
}

test('runs check', () => {
  const res = compute();
  checkOk(res);
});
",
            ),
            ("tests/new_helper.test.ts", ""),
        ],
        "base",
    );
    common::write_file(
        helper_move_repo.path(),
        "tests/old_helper.test.ts",
        "\
import { expect } from 'vitest';

function checkOk(v: number) {
  expect(v).toBe(1);
  expect(v).toBeGreaterThan(0);
}
",
    );
    common::write_file(
        helper_move_repo.path(),
        "tests/new_helper.test.ts",
        "\
import { test } from 'vitest';

test('runs check', () => {
  const res = compute();
  checkOk(res);
});
",
    );
    let helper_move_report = run_json_report(helper_move_repo.path());
    let helper_drops = findings_for(
        &helper_move_report,
        "tests/new_helper.test.ts",
        "deleted-test-assertions",
    );
    assert!(
        !helper_drops.is_empty(),
        "verbatim move losing same-file assertion helper must emit deleted-test-assertions: {}",
        helper_move_report["findings"]
    );

    // 6c. Cross-file moved test losing assertions (3 -> 1) + unrelated added test in destination.
    let shared_setup = "\
  const invoice = buildInvoice();
  const baseA = invoice.lines[0].qty * invoice.lines[0].unitPrice;
  const baseB = invoice.lines[1].qty * invoice.lines[1].unitPrice;
  const baseC = invoice.lines[2].qty * invoice.lines[2].unitPrice;
  const subtotal = baseA + baseB + baseC;
  const shipping = invoice.priority ? invoice.expressFee : invoice.standardFee;
  const discount = invoice.coupon ? subtotal * invoice.coupon.percent : 0;
  const taxable = subtotal - discount + shipping;
  const levy = taxable * invoice.region.taxRate;
  const rounding = invoice.currency.precision === 2 ? Math.round(levy * 100) / 100 : Math.round(levy);
  const grandTotal = taxable + rounding;
  const ledgerEntry = recordLedger(invoice.number, subtotal, discount, shipping, rounding, grandTotal);
  const snapshot = summarizeSnapshot(ledgerEntry, invoice.customer.tier, invoice.currency.code);
";
    let old_moved_test = format!(
        "\
import {{ expect, test }} from 'vitest';

test('validates billing invoice totals', () => {{
{shared_setup}  expect(snapshot.subtotal).toBe(100);
  expect(snapshot.levy).toBe(20);
  expect(snapshot.grandTotal).toBe(120);
}});
"
    );
    let new_moved_and_unrelated = format!(
        "\
import {{ expect, test }} from 'vitest';

test('validates billing invoice totals', () => {{
{shared_setup}  expect(snapshot.subtotal).toBe(100);
}});

test('formats unrelated timezone label', () => {{
  const tz = formatZone();
  expect(tz.p).toBe(1);
  expect(tz.q).toBe(2);
}});
"
    );
    let overlap_repo = common::init_repo(false);
    common::commit_files(
        overlap_repo.path(),
        &[
            ("tests/alpha.test.ts", old_moved_test.as_str()),
            ("tests/beta.test.ts", ""),
        ],
        "base",
    );
    common::write_file(overlap_repo.path(), "tests/alpha.test.ts", "");
    common::write_file(
        overlap_repo.path(),
        "tests/beta.test.ts",
        &new_moved_and_unrelated,
    );
    let overlap_report = run_json_report(overlap_repo.path());
    let beta_has_moved = overlap_report["files"]
        .as_array()
        .expect("files array")
        .iter()
        .find(|f| f["path"] == "tests/beta.test.ts")
        .and_then(|f| f["symbol_deltas"].as_array())
        .is_some_and(|syms| {
            syms.iter().any(|s| {
                s["name"] == "validates billing invoice totals"
                    && s["change"]["Moved"]["other_path"] == "tests/alpha.test.ts"
            })
        });
    assert!(
        beta_has_moved,
        "expected validates billing invoice totals to pair as cross-file Moved in beta.test.ts: {}",
        overlap_report["files"]
    );
    let overlap_drops = findings_for(
        &overlap_report,
        "tests/beta.test.ts",
        "deleted-test-assertions",
    );
    assert!(
        !overlap_drops.is_empty(),
        "cross-file moved test losing 3->1 assertions + unrelated added test must emit deleted-test-assertions: {}",
        overlap_report["findings"]
    );

    // 6d. Cross-file moved symbol whose foreign old_span (lines 1..5 in src/from.ts) overlaps
    // a deleted top-level hunk in src/to.ts must NOT collapse src/to.ts to mechanical noise.
    let span_repo = common::init_repo(false);
    common::commit_files(
        span_repo.path(),
        &[
            (
                "src/from.ts",
                "\
export function relocated(x: number): number {
  const a = x + 1;
  const b = a * 2;
  return b - 3;
}
",
            ),
            (
                "src/to.ts",
                "\
const GLOBAL_FLAG = true;
bootstrap();
",
            ),
        ],
        "base",
    );
    common::write_file(span_repo.path(), "src/from.ts", "");
    common::write_file(
        span_repo.path(),
        "src/to.ts",
        "\
export function relocated(x: number): number {
  const a = x + 1;
  const b = a * 2;
  return b - 3;
}
",
    );
    let span_report = run_json_report(span_repo.path());
    let to_file = span_report["files"]
        .as_array()
        .expect("files array")
        .iter()
        .find(|f| f["path"] == "src/to.ts")
        .expect("src/to.ts in files report");
    assert_ne!(
        to_file["bucket"], "MechanicalNoise",
        "deleted top-level hunk overlapping foreign old_span must not collapse to MechanicalNoise: {to_file}"
    );
    assert!(
        to_file["reason_tags"]
            .as_array()
            .expect("reason_tags")
            .iter()
            .all(|t| t != "pure-move" && t != "formatting-only"),
        "src/to.ts must not be tagged pure-move or formatting-only: {to_file}"
    );
}
