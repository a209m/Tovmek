mod common;

use serde_json::Value;

use common::{commit_files, git_ok, init_repo, run_tovmek, write_file};

fn check_json(repo: &std::path::Path, args: &[&str]) -> (Option<i32>, Value) {
    let out = run_tovmek(repo, args);
    let code = out.status.code();
    let json: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid json (status={code:?}): {e}\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (code, json)
}

fn assert_zero_med_high(label: &str, base: &[(&str, &str)], updated: &[(&str, &str)]) {
    let repo = init_repo(false);
    commit_files(repo.path(), base, "base");
    for (rel, content) in updated {
        write_file(repo.path(), rel, content);
    }
    let (code, json) = check_json(
        repo.path(),
        &["check", "--format", "json", "--fail-on", "medium"],
    );
    let findings = json["findings"].as_array().expect("findings array");
    let med_or_high: Vec<&Value> = findings
        .iter()
        .filter(|f| matches!(f["severity"].as_str(), Some("High" | "Medium")))
        .collect();
    assert_eq!(
        code,
        Some(0),
        "{label}: expected exit 0 under --fail-on medium, got {code:?}; findings={findings:?}"
    );
    assert!(
        med_or_high.is_empty(),
        "{label}: expected 0 Medium/High findings, got {med_or_high:?}"
    );
    assert!(
        findings.is_empty(),
        "{label}: expected clean empty findings, got {findings:?}"
    );
}

#[test]
fn zero_fp_de_morgan_and_comparison_swaps() {
    assert_zero_med_high(
        "de-morgan-and-compare-swap",
        &[(
            "src/guards.ts",
            "\
export function denyBoth(a: boolean, b: boolean): boolean {
  if (!(a && b)) {
    return true;
  }
  return false;
}

export function denyEither(a: boolean, b: boolean): boolean {
  if (!(a || b)) {
    return true;
  }
  return false;
}

export function below(a: number, b: number): boolean {
  if (a < b) {
    return true;
  }
  return false;
}

export function atMost(a: number, b: number): boolean {
  if (a <= b) {
    return true;
  }
  return false;
}
",
        )],
        &[(
            "src/guards.ts",
            "\
export function denyBoth(a: boolean, b: boolean): boolean {
  if (!a || !b) {
    return true;
  }
  return false;
}

export function denyEither(a: boolean, b: boolean): boolean {
  if (!a && !b) {
    return true;
  }
  return false;
}

export function below(a: number, b: number): boolean {
  if (b > a) {
    return true;
  }
  return false;
}

export function atMost(a: number, b: number): boolean {
  if (b >= a) {
    return true;
  }
  return false;
}
",
        )],
    );
}

#[test]
fn zero_fp_import_reordering_and_splitting_core16() {
    assert_zero_med_high(
        "import-reorder",
        &[(
            "src/consumer.ts",
            "\
import { b, a } from './x';

export function run(v: number): number {
  return a(v) + b(v);
}
",
        )],
        &[(
            "src/consumer.ts",
            "\
import { a, b } from './x';

export function run(v: number): number {
  return a(v) + b(v);
}
",
        )],
    );

    assert_zero_med_high(
        "import-split",
        &[(
            "src/consumer.ts",
            "\
import { b, a } from './x';

export function run(v: number): number {
  return a(v) + b(v);
}
",
        )],
        &[(
            "src/consumer.ts",
            "\
import { a } from './x';
import { b } from './x';

export function run(v: number): number {
  return a(v) + b(v);
}
",
        )],
    );
}

#[test]
fn zero_fp_early_return_guard_to_positive_if_core15() {
    assert_zero_med_high(
        "guard-to-positive-if",
        &[(
            "src/flow.ts",
            "\
export function processTask(ok: boolean, work: () => void): void {
  if (!ok) return;
  work();
}
",
        )],
        &[(
            "src/flow.ts",
            "\
export function processTask(ok: boolean, work: () => void): void {
  if (ok) {
    work();
  }
}
",
        )],
    );
}

#[test]
fn zero_fp_explicit_redundant_parens_logic10() {
    assert_zero_med_high(
        "redundant-parens-bitops",
        &[(
            "src/bits.ts",
            "\
export function mask(a: number, b: number, c: number): number {
  return a & b | c;
}
",
        )],
        &[(
            "src/bits.ts",
            "\
export function mask(a: number, b: number, c: number): number {
  return (a & b) | c;
}
",
        )],
    );
}

#[test]
fn zero_fp_cpp_stream_edits_logic10() {
    assert_zero_med_high(
        "cpp-cout-cerr-streams",
        &[(
            "src/log.cpp",
            "\
#include <iostream>

void emit(int x, int y) {
  std::cout << x << y;
  std::cerr << x;
}
",
        )],
        &[(
            "src/log.cpp",
            "\
#include <iostream>

void emit(int x, int y) {
  std::cout << y << x;
  std::cerr << y;
}
",
        )],
    );
}

#[test]
fn zero_fp_ruby_array_append_edits_logic10() {
    assert_zero_med_high(
        "ruby-array-append",
        &[(
            "lib/collect.rb",
            "\
def collect_items(arr, x, y)
  arr << x
  arr << y
  arr
end
",
        )],
        &[(
            "lib/collect.rb",
            "\
def collect_items(arr, x, y)
  arr << y
  arr << x
  arr
end
",
        )],
    );
}

#[test]
fn zero_fp_python_migration_docstring_sec22() {
    let repo = init_repo(false);
    commit_files(
        repo.path(),
        &[("migrations/001.py", "\"\"\"init\"\"\"\n")],
        "base",
    );
    write_file(
        repo.path(),
        "migrations/001.py",
        "\
\"\"\"DROP TABLE users;\"\"\"

def upgrade():
    pass
",
    );

    let (high_code, high_json) = check_json(
        repo.path(),
        &["check", "--format", "json", "--fail-on", "high"],
    );
    let high_findings = high_json["findings"].as_array().expect("findings array");
    assert_eq!(
        high_code,
        Some(0),
        "docstring must not trigger High alert: {high_findings:?}"
    );
    assert!(
        !high_findings
            .iter()
            .any(|f| f["rule_id"] == "destructive-sql-migration"),
        "standalone Python docstring must not emit destructive-sql-migration: {high_findings:?}"
    );
    assert!(
        high_findings
            .iter()
            .all(|f| f["rule_id"] == "sensitive-surface-touched" && f["severity"] == "Medium"),
        "only sensitive-surface-touched (Medium) is expected on migrations/001.py: {high_findings:?}"
    );

    // Note: `migrations/001.py` is classified as `FileTier::Migration`, so
    // `sensitive-surface-touched` (Medium) intentionally trips `--fail-on medium`.
    let (med_code, med_json) = check_json(
        repo.path(),
        &["check", "--format", "json", "--fail-on", "medium"],
    );
    let med_findings = med_json["findings"].as_array().expect("findings array");
    assert_eq!(
        med_code,
        Some(1),
        "expected exit 1 solely from sensitive-surface-touched on migration path: {med_findings:?}"
    );
    assert!(
        med_findings
            .iter()
            .all(|f| f["rule_id"] == "sensitive-surface-touched" && f["severity"] == "Medium"),
        "unexpected non-surface finding on migration docstring: {med_findings:?}"
    );
}

#[test]
fn zero_fp_cross_file_move_preserving_reexport() {
    assert_zero_med_high(
        "cross-file-move-reexport",
        &[(
            "src/old.ts",
            "\
export function helper(value: number): number {
  const scaled = value * 2;
  return scaled + 1;
}
",
        )],
        &[
            ("src/old.ts", "export { helper } from './new';\n"),
            (
                "src/new.ts",
                "\
export function helper(value: number): number {
  const scaled = value * 2;
  return scaled + 1;
}
",
            ),
        ],
    );
}

#[test]
fn zero_fp_collection_sort_equivalences() {
    assert_zero_med_high(
        "slice-sort-to-sorted",
        &[(
            "src/sort.ts",
            "\
export function sortAsc(items: number[]): number[] {
  return items.slice().sort((a, b) => a - b);
}

export function sortDesc(items: number[]): number[] {
  return items.slice().sort((a, b) => b - a);
}
",
        )],
        &[(
            "src/sort.ts",
            "\
export function sortAsc(items: number[]): number[] {
  return items.toSorted((a, b) => a - b);
}

export function sortDesc(items: number[]): number[] {
  return items.toSorted((a, b) => b - a);
}
",
        )],
    );
}

#[test]
fn zero_fp_three_dot_merge_base_excludes_unrelated_base_alert() {
    let repo = init_repo(false);
    commit_files(
        repo.path(),
        &[(
            "src/clean.ts",
            "export function greet(name: string): string { return name.trim(); }\n",
        )],
        "merge-base",
    );

    git_ok(repo.path(), &["checkout", "-q", "-b", "feat"]);
    commit_files(
        repo.path(),
        &[(
            "src/feat.ts",
            "export function doubleValue(n: number): number { return n * 2; }\n",
        )],
        "feat change",
    );

    git_ok(repo.path(), &["checkout", "-q", "main"]);
    let synthetic_token = format!("{}{}", "ghp_", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789");
    let bad_file = format!("export const tok = \"{synthetic_token}\";\n");
    commit_files(
        repo.path(),
        &[("src/base_only_secret.ts", &bad_file)],
        "unrelated base alert",
    );

    // Three-dot diff main...feat must compare merge-base(main, feat) -> feat only.
    let (feat_code, feat_json) = check_json(
        repo.path(),
        &[
            "check",
            "main...feat",
            "--format",
            "json",
            "--fail-on",
            "medium",
        ],
    );
    let feat_findings = feat_json["findings"].as_array().expect("findings array");
    let feat_files = feat_json["files"].as_array().expect("files array");
    assert_eq!(
        feat_code,
        Some(0),
        "main...feat leaked base-branch alert: {feat_findings:?}"
    );
    assert!(
        feat_findings.is_empty(),
        "expected 0 findings on main...feat: {feat_findings:?}"
    );
    assert!(
        !feat_files
            .iter()
            .any(|f| f["path"] == "src/base_only_secret.ts"),
        "base-branch file must not appear in main...feat: {feat_files:?}"
    );

    // Sanity check: reversed three-dot range feat...main must still catch the secret.
    let (main_code, main_json) = check_json(
        repo.path(),
        &[
            "check",
            "feat...main",
            "--format",
            "json",
            "--fail-on",
            "high",
        ],
    );
    assert_eq!(
        main_code,
        Some(1),
        "feat...main must catch base-branch secret: {main_json}"
    );
    assert!(
        main_json["findings"]
            .as_array()
            .expect("findings")
            .iter()
            .any(|f| {
                f["rule_id"] == "verified-secret"
                    && f["severity"] == "High"
                    && f["path"] == "src/base_only_secret.ts"
            }),
        "expected High verified-secret on feat...main: {main_json}"
    );
}

#[test]
fn zero_fp_phase_c_goldfish_regressions() {
    // 1. Verbatim cross-file move of a test containing a pre-existing weak assertion.
    let moved_test_repo = init_repo(false);
    commit_files(
        moved_test_repo.path(),
        &[(
            "tests/old_suite.test.ts",
            "\
import { expect, test } from 'vitest';

test('returns token', () => {
  const token = issueToken();
  expect(token).toBeDefined();
});
",
        )],
        "base",
    );
    git_ok(moved_test_repo.path(), &["rm", "tests/old_suite.test.ts"]);
    write_file(
        moved_test_repo.path(),
        "tests/new_suite.test.ts",
        "\
import { expect, test } from 'vitest';

test('returns token', () => {
  const token = issueToken();
  expect(token).toBeDefined();
});
",
    );
    git_ok(moved_test_repo.path(), &["add", "tests/new_suite.test.ts"]);
    let (code, json) = check_json(
        moved_test_repo.path(),
        &[
            "check",
            "--staged",
            "--format",
            "json",
            "--fail-on",
            "medium",
        ],
    );
    assert_eq!(code, Some(0), "verbatim weak test move must exit 0: {json}");
    assert!(
        json["findings"]
            .as_array()
            .expect("findings")
            .iter()
            .all(|f| f["rule_id"] != "test-assertion-weakened"),
        "verbatim weak test move must not emit test-assertion-weakened: {json}"
    );

    // 2. Go redundant clarity parens matching Go precedence (`<<` and `&` bind tighter than `+`).
    assert_zero_med_high(
        "go-redundant-clarity-parens",
        &[(
            "pkg/bits.go",
            "\
package pkg

func Calc(x int, y int, a int, mask int) int {
\tv := x << 1 + y
\tw := a & mask + 1
\treturn v + w
}
",
        )],
        &[(
            "pkg/bits.go",
            "\
package pkg

func Calc(x int, y int, a int, mask int) int {
\tv := (x << 1) + y
\tw := (a & mask) + 1
\treturn v + w
}
",
        )],
    );

    // 3. Formatting-only Rust where-clause, Python positional-only rename, Go receiver var rename.
    assert_zero_med_high(
        "rust-where-py-posonly-go-recv-rename",
        &[
            (
                "src/lib.rs",
                "pub fn run<T>(x: T) -> T\nwhere\n    T: Clone,\n{\n    x\n}\n",
            ),
            ("pkg/api.py", "def compute(a, /, b):\n    return a + b\n"),
            (
                "pkg/server.go",
                "package pkg\n\ntype Server struct{}\n\nfunc (s *Server) Handle(x int) int {\n\treturn x + 1\n}\n",
            ),
        ],
        &[
            (
                "src/lib.rs",
                "pub fn run<T>(x: T) -> T\nwhere T: Clone\n{\n    x\n}\n",
            ),
            ("pkg/api.py", "def compute(x, /, b):\n    return x + b\n"),
            (
                "pkg/server.go",
                "package pkg\n\ntype Server struct{}\n\nfunc (srv *Server) Handle(x int) int {\n\treturn x + 1\n}\n",
            ),
        ],
    );

    // 4. Python adding optional keyword-only param emits Info only (not Medium/High).
    let py_opt_repo = init_repo(false);
    commit_files(
        py_opt_repo.path(),
        &[("pkg/api.py", "def fetch(a, b):\n    return a + b\n")],
        "base",
    );
    write_file(
        py_opt_repo.path(),
        "pkg/api.py",
        "def fetch(a, b, *, c=1):\n    return a + b + c\n",
    );
    let (py_code, py_json) = check_json(
        py_opt_repo.path(),
        &["check", "--format", "json", "--fail-on", "medium"],
    );
    assert_eq!(
        py_code,
        Some(0),
        "optional kw-only param must be Info: {py_json}"
    );
    let py_api: Vec<&Value> = py_json["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .filter(|f| f["rule_id"] == "public-api-changed")
        .collect();
    assert_eq!(py_api.len(), 1, "expected 1 Info finding: {py_api:?}");
    assert_eq!(py_api[0]["severity"], "Info", "expected Info: {py_api:?}");

    // 5. Python test with nested `def helper(): assert True` and `lambda` does not leak weak_assertion_count.
    assert_zero_med_high(
        "py-nested-def-lambda-weak-assert",
        &[(
            "tests/test_app.py",
            "\
def test_ok():
    result = 42
    assert result == 42
",
        )],
        &[(
            "tests/test_app.py",
            "\
def test_ok():
    def helper():
        assert True
    check = lambda: True
    helper()
    check()
    result = 42
    assert result == 42
",
        )],
    );
}
