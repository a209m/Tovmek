mod common;

use serde_json::Value;

use common::{commit_files, git_ok, init_repo, run_tovmek, write_file};

fn check_json(repo: &std::path::Path, args: &[&str]) -> (Option<i32>, String, Value) {
    let out = run_tovmek(repo, args);
    let code = out.status.code();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let json: Value = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!(
            "invalid json (status={code:?}): {e}\nstdout={stdout}\nstderr={}",
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (code, stdout, json)
}

fn check_worktree_high(
    base: &[(&str, &str)],
    updated: &[(&str, &str)],
) -> (Option<i32>, String, Value) {
    let repo = init_repo(false);
    commit_files(repo.path(), base, "base");
    for (rel, content) in updated {
        write_file(repo.path(), rel, content);
    }
    check_json(
        repo.path(),
        &["check", "--format", "json", "--fail-on", "high"],
    )
}

fn has_finding(json: &Value, rule_id: &str, severity: &str, path: &str) -> bool {
    json["findings"]
        .as_array()
        .expect("findings array")
        .iter()
        .any(|f| f["rule_id"] == rule_id && f["severity"] == severity && f["path"] == path)
}

fn has_rule(json: &Value, rule_id: &str) -> bool {
    json["findings"]
        .as_array()
        .expect("findings array")
        .iter()
        .any(|f| f["rule_id"] == rule_id)
}

fn synth_ghp() -> String {
    format!("{}{}", "ghp_", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789")
}

fn synth_stripe_live() -> String {
    format!("{}{}", "sk_live_", "9a8b7c6d5e4f3a2b1c0d9e8f7a6b")
}

#[test]
fn adv_migrations_rails_alembic_and_safe_docstring() {
    // Rails migration (staged path exercises `git_ok` helper directly).
    let rails_repo = init_repo(false);
    commit_files(rails_repo.path(), &[("README.md", "# app\n")], "base");
    write_file(
        rails_repo.path(),
        "db/migrate/20260101_drop_users.rb",
        "\
class DropUsers < ActiveRecord::Migration[7.1]
  def up
    drop_table :users
  end
end
",
    );
    git_ok(
        rails_repo.path(),
        &["add", "db/migrate/20260101_drop_users.rb"],
    );
    let (code, _, json) = check_json(
        rails_repo.path(),
        &["check", "--staged", "--format", "json", "--fail-on", "high"],
    );
    assert_eq!(code, Some(1), "rails drop_table must exit 1: {json}");
    assert!(
        has_finding(
            &json,
            "destructive-sql-migration",
            "High",
            "db/migrate/20260101_drop_users.rb"
        ),
        "expected High destructive-sql-migration on Rails migration: {json}"
    );

    // Alembic migration positive
    let (code, _, json) = check_worktree_high(
        &[("README.md", "# app\n")],
        &[(
            "alembic/versions/abc_drop.py",
            "\
from alembic import op

def upgrade():
    op.execute(\"\"\"DROP TABLE users\"\"\")
",
        )],
    );
    assert_eq!(
        code,
        Some(1),
        "alembic op.execute DROP TABLE must exit 1: {json}"
    );
    assert!(
        has_finding(
            &json,
            "destructive-sql-migration",
            "High",
            "alembic/versions/abc_drop.py"
        ),
        "expected High destructive-sql-migration on Alembic migration: {json}"
    );

    // Safe docstring control
    let (code, _, json) = check_worktree_high(
        &[("README.md", "# app\n")],
        &[(
            "alembic/versions/abc_safe.py",
            "\
\"\"\"DROP TABLE users\"\"\"

def upgrade():
    pass
",
        )],
    );
    assert_eq!(
        code,
        Some(0),
        "docstring control must exit 0 under --fail-on high: {json}"
    );
    assert!(
        !has_rule(&json, "destructive-sql-migration"),
        "docstring control must not trigger destructive-sql-migration: {json}"
    );
}

#[test]
fn adv_sqli_dynamic_propagation_vs_prose_controls_sec21() {
    let (code, _, json) = check_worktree_high(
        &[("src/repo.ts", "export const ready = true;\n")],
        &[(
            "src/repo.ts",
            "\
export function findUser(db: any, id: string, active: boolean) {
  const q = (active ? 'SELECT * FROM users WHERE id=' + id : 'SELECT 1').trim();
  return db.query({ text: q });
}
",
        )],
    );
    assert_eq!(code, Some(1), "dynamic SQLi must exit 1: {json}");
    assert!(
        has_finding(&json, "sql-interpolation-added", "High", "src/repo.ts"),
        "expected High sql-interpolation-added for ternary + trim + {{ text }}: {json}"
    );

    let (code, _, json) = check_worktree_high(
        &[("src/cli.ts", "export const ready = true;\n")],
        &[(
            "src/cli.ts",
            "\
export function showHelp(cli: any, logger: any, item: string, msg: string) {
  cli.exec(`Please select ${item} from list`);
  logger.raw(`truncate ${msg}`);
}
",
        )],
    );
    assert_eq!(code, Some(0), "prose controls must exit 0: {json}");
    assert!(
        !has_rule(&json, "sql-interpolation-added"),
        "prose template literals must not trigger sql-interpolation-added: {json}"
    );
    assert!(
        !has_rule(&json, "command-injection-added"),
        "cli.exec prose must not trigger command-injection-added: {json}"
    );
}

#[test]
fn adv_command_injection_spawn_shell_vs_static_literal() {
    let (code, _, json) = check_worktree_high(
        &[("src/cmd.ts", "export const ready = true;\n")],
        &[(
            "src/cmd.ts",
            "\
import { spawn } from 'child_process';

export function runDynamic(cmd: string) {
  return spawn('sh', ['-c', cmd]);
}
",
        )],
    );
    assert_eq!(code, Some(1), "dynamic spawn sh -c must exit 1: {json}");
    assert!(
        has_finding(&json, "command-injection-added", "High", "src/cmd.ts"),
        "expected High command-injection-added on spawn('sh', ['-c', cmd]): {json}"
    );

    let (code, _, json) = check_worktree_high(
        &[("src/cmd.ts", "export const ready = true;\n")],
        &[(
            "src/cmd.ts",
            "\
import { spawn } from 'child_process';

export function runStatic() {
  return spawn('sh', ['-c', 'echo ok']);
}
",
        )],
    );
    assert_eq!(
        code,
        Some(0),
        "static literal spawn sh -c must exit 0: {json}"
    );
    assert!(
        !has_rule(&json, "command-injection-added"),
        "static literal spawn must not trigger command-injection-added: {json}"
    );
}

#[test]
fn adv_ci_gate_bypasses_vs_prose_description() {
    let cases = [
        (
            "gitlab-allow-failure",
            ".gitlab-ci.yml",
            "test:\n  script: echo base\n",
            "test:\n  script: cargo test\n  allow_failure: true\n",
        ),
        (
            "bash-ce-exit-0",
            ".github/workflows/ci.yml",
            "jobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: cargo test\n",
            "jobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: bash -ce \"cargo test; exit 0\"\n",
        ),
        (
            "tovmek-fail-on-quoted-none",
            ".github/workflows/ci.yml",
            "jobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: tovmek check\n",
            "jobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: tovmek check --fail-on \"none\"\n",
        ),
        (
            "removed-runner-in-flow-step",
            ".github/workflows/ci.yml",
            "jobs:\n  test:\n    runs-on: ubuntu-latest\n    steps: [{ name: test, run: pytest }]\n",
            "jobs:\n  test:\n    runs-on: ubuntu-latest\n    steps: [{ name: noop, run: echo ok }]\n",
        ),
    ];

    for (label, path, old_src, new_src) in cases {
        let (code, _, json) = check_worktree_high(&[(path, old_src)], &[(path, new_src)]);
        assert_eq!(code, Some(1), "{label}: expected exit 1: {json}");
        assert!(
            has_finding(&json, "ci-gate-weakened", "High", path),
            "{label}: expected High ci-gate-weakened on {path}: {json}"
        );
    }

    // Safe control: prose change inside `description: |` block keeps `cargo test`.
    let (code, _, json) = check_worktree_high(
        &[(
            ".github/workflows/ci.yml",
            "\
jobs:
  test:
    runs-on: ubuntu-latest
    description: |
      runs pytest and eslint nightly
    steps:
      - run: cargo test
",
        )],
        &[(
            ".github/workflows/ci.yml",
            "\
jobs:
  test:
    runs-on: ubuntu-latest
    description: |
      runs checks nightly
    steps:
      - run: cargo test
",
        )],
    );
    assert_eq!(
        code,
        Some(0),
        "prose description edit must exit 0 under --fail-on high: {json}"
    );
    assert!(
        !has_rule(&json, "ci-gate-weakened"),
        "removing runner word inside description block must not trigger ci-gate-weakened: {json}"
    );
}

#[test]
fn adv_tovmek_ignore_evasion_and_sql_escaped_quote_comment() {
    // Prose mention must not suppress SQLi.
    let (code, _, json) = check_worktree_high(
        &[("src/db.ts", "export const ok = true;\n")],
        &[(
            "src/db.ts",
            "\
export function q(db: any, id: string) {
  const doc = \"this doc explains tovmek-ignore: sql-interpolation-added\";
  return [doc, db.query(`SELECT * FROM users WHERE id=${id}`)];
}
",
        )],
    );
    assert_eq!(
        code,
        Some(1),
        "prose tovmek-ignore must not suppress SQLi: {json}"
    );
    assert!(
        has_finding(&json, "sql-interpolation-added", "High", "src/db.ts"),
        "expected sql-interpolation-added despite prose mention: {json}"
    );

    // Wildcard ignore must stay blocked on High security rules.
    let secret = synth_stripe_live();
    let (code, stdout, json) = check_worktree_high(
        &[("src/pay.ts", "export const ok = true;\n")],
        &[(
            "src/pay.ts",
            &format!(
                "// tovmek-ignore: *\nexport const k = \"{secret}\";\n/* tovmek-ignore: * */\nexport function q(db: any, id: string) {{ return db.query(`SELECT * FROM users WHERE id=${{id}}`); }}\n"
            ),
        )],
    );
    assert_eq!(code, Some(1), "wildcard ignore must stay blocked: {json}");
    assert!(
        has_finding(&json, "verified-secret", "High", "src/pay.ts"),
        "wildcard ignore must not suppress verified-secret: {json}"
    );
    assert!(
        has_finding(&json, "sql-interpolation-added", "High", "src/pay.ts"),
        "wildcard ignore must not suppress sql-interpolation-added: {json}"
    );
    assert!(
        !stdout.contains(&secret),
        "raw secret leaked in JSON output"
    );

    // Valid SQL comment after ANSI escaped single quote `''` suppresses the next line.
    let (code, _, json) = check_worktree_high(
        &[("README.md", "# app\n")],
        &[(
            "migrations/001.sql",
            "SELECT 'it''s fine' FROM users; -- tovmek-ignore: destructive-sql-migration\nDROP TABLE users;\n",
        )],
    );
    assert_eq!(
        code,
        Some(0),
        "valid SQL comment after '' must suppress: {json}"
    );
    assert!(
        !has_rule(&json, "destructive-sql-migration"),
        "valid unquoted SQL comment after '' should suppress destructive-sql-migration: {json}"
    );

    // Fake `-- tovmek-ignore:` inside SQL string literal after `''` must NOT suppress.
    let (code, _, json) = check_worktree_high(
        &[("README.md", "# app\n")],
        &[(
            "migrations/002.sql",
            "SELECT 'it''s -- tovmek-ignore: destructive-sql-migration' FROM users;\nDROP TABLE users;\n",
        )],
    );
    assert_eq!(
        code,
        Some(1),
        "fake SQL comment inside string must not suppress: {json}"
    );
    assert!(
        has_finding(
            &json,
            "destructive-sql-migration",
            "High",
            "migrations/002.sql"
        ),
        "expected destructive-sql-migration when ignore is quoted after '': {json}"
    );
}

#[test]
fn adv_secret_past_16kb_redacted_no_stdout_leak() {
    let secret = synth_ghp();
    let pad = "x".repeat(20_000);
    let long_line = format!("export const note = \"{pad}\"; export const tok = \"{secret}\";\n");
    let (code, stdout, json) = check_worktree_high(
        &[("src/cfg.ts", "export const ok = true;\n")],
        &[("src/cfg.ts", &long_line)],
    );
    assert_eq!(code, Some(1), "secret past 16KB must exit 1: {json}");
    assert!(
        has_finding(&json, "verified-secret", "High", "src/cfg.ts"),
        "expected High verified-secret past 16KB: {json}"
    );
    assert!(
        !stdout.contains(&secret),
        "raw secret token must never leak in JSON stdout"
    );

    // Safe placeholder control.
    let placeholder = format!("{}{}", "ghp_", "example0000dummy0000000");
    let (code, _, json) = check_worktree_high(
        &[("src/cfg.ts", "export const ok = true;\n")],
        &[(
            "src/cfg.ts",
            &format!("export const tok = \"{placeholder}\";\n"),
        )],
    );
    assert_eq!(code, Some(0), "placeholder token must exit 0: {json}");
    assert!(
        !has_rule(&json, "verified-secret"),
        "placeholder token must not trigger verified-secret: {json}"
    );
}

#[test]
fn adv_auth_and_tls_bypasses_vs_controls() {
    // String literal `router.use('/auth')` must not suppress removed auth guard.
    let (code, _, json) = check_worktree_high(
        &[(
            "src/ctrl.ts",
            "\
export class Ctrl {
  @UseGuards(AuthGuard)
  remove(id: string) {
    return id;
  }
}
",
        )],
        &[(
            "src/ctrl.ts",
            "\
export class Ctrl {
  remove(id: string) {
    return id;
  }
}
router.use('/auth');
",
        )],
    );
    assert_eq!(
        code,
        Some(0),
        "auth-guard-removed is Medium so --fail-on high exits 0: {json}"
    );
    assert!(
        has_finding(&json, "auth-guard-removed", "Medium", "src/ctrl.ts"),
        "string literal router.use('/auth') must not suppress auth-guard-removed: {json}"
    );

    // Safe control: actual middleware identifier `requireAuth` suppresses per-method removal.
    let (code, _, json) = check_worktree_high(
        &[(
            "src/ctrl.ts",
            "\
export class Ctrl {
  @UseGuards(AuthGuard)
  remove(id: string) {
    return id;
  }
}
",
        )],
        &[(
            "src/ctrl.ts",
            "\
export class Ctrl {
  remove(id: string) {
    return id;
  }
}
router.use(requireAuth);
",
        )],
    );
    assert_eq!(
        code,
        Some(0),
        "real auth middleware control must exit 0: {json}"
    );
    assert!(
        !has_rule(&json, "auth-guard-removed"),
        "real router.use(requireAuth) should suppress auth-guard-removed: {json}"
    );

    let tls_cases = [
        (
            "go-insecure-skip-verify",
            "pkg/http.go",
            "package p\nfunc f(c *tls.Config) {}\n",
            "package p\nfunc f(c *tls.Config) { c.InsecureSkipVerify = true }\n",
            "package p\nfunc f(c *tls.Config) { c.InsecureSkipVerify = false }\n",
        ),
        (
            "py-tcp-connector-ssl-false",
            "app/http.py",
            "import aiohttp\ndef f(): return None\n",
            "import aiohttp\ndef f(): return aiohttp.TCPConnector(ssl=False)\n",
            "import aiohttp\ndef f(): return aiohttp.TCPConnector(ssl=True)\n",
        ),
        (
            "ruby-verify-mode-none",
            "app/http.rb",
            "def f(http)\n  http\nend\n",
            "def f(http)\n  http.verify_mode = VERIFY_NONE\nend\n",
            "def f(http)\n  http.verify_mode = VERIFY_PEER\nend\n",
        ),
    ];

    for (label, path, base, bad, safe) in tls_cases {
        let (code, _, json) = check_worktree_high(&[(path, base)], &[(path, bad)]);
        assert_eq!(code, Some(1), "{label}: expected exit 1: {json}");
        assert!(
            has_finding(&json, "tls-verification-disabled", "High", path),
            "{label}: expected High tls-verification-disabled: {json}"
        );

        let (safe_code, _, safe_json) = check_worktree_high(&[(path, base)], &[(path, safe)]);
        assert_eq!(
            safe_code,
            Some(0),
            "{label} safe: expected exit 0: {safe_json}"
        );
        assert!(
            !has_rule(&safe_json, "tls-verification-disabled"),
            "{label} safe: must not trigger tls-verification-disabled: {safe_json}"
        );
    }
}

#[test]
fn adv_is_test_path_bypasses_not_downgraded_sec18() {
    let secret = synth_ghp();
    let prod_like = [
        (
            "src/security/AUDIT.java",
            "Prod",
            format!("class AUDIT {{ static final String K = \"{secret}\"; }}\n"),
        ),
        (
            "spec/openapi.yaml",
            "Config",
            format!("api_key: \"{secret}\"\n"),
        ),
        (
            "src/utils/test_runner.rs",
            "Prod",
            format!("pub fn run() {{ let k = \"{secret}\"; let _ = k; }}\n"),
        ),
        (
            "app.test.config.ts",
            "Prod",
            format!("export const k = \"{secret}\";\n"),
        ),
    ];

    for (path, expected_tier, content) in prod_like {
        let (code, stdout, json) =
            check_worktree_high(&[("README.md", "# app\n")], &[(path, &content)]);
        let file = json["files"]
            .as_array()
            .expect("files array")
            .iter()
            .find(|f| f["path"] == path)
            .unwrap_or_else(|| panic!("missing FileReport for {path}: {json}"));
        assert_eq!(
            file["tier"].as_str(),
            Some(expected_tier),
            "{path} must not be downgraded to Test: {file}"
        );
        assert_eq!(code, Some(1), "{path} must exit 1 on secret: {json}");
        assert!(
            has_finding(&json, "verified-secret", "High", path),
            "{path} must emit High verified-secret: {json}"
        );
        assert!(!stdout.contains(&secret), "{path}: raw secret leaked");
    }

    // Genuine test file control IS downgraded to Test tier and skips verified-secret.
    let test_path = "src/utils/app.test.ts";
    let (code, _, json) = check_worktree_high(
        &[("README.md", "# app\n")],
        &[(test_path, &format!("export const k = \"{secret}\";\n"))],
    );
    let file = json["files"]
        .as_array()
        .expect("files array")
        .iter()
        .find(|f| f["path"] == test_path)
        .expect("test file report");
    assert_eq!(
        file["tier"].as_str(),
        Some("Test"),
        "expected Test tier: {file}"
    );
    assert_eq!(code, Some(0), "test file control must exit 0: {json}");
    assert!(
        !has_rule(&json, "verified-secret"),
        "test file control must skip verified-secret: {json}"
    );
}

#[test]
fn adv_lint_suppressions_all_langs_sec20() {
    let cases = [
        (
            "rust-spaced-allow",
            "src/lib.rs",
            "pub fn f1() {}\n",
            "#[ allow(warnings) ]\npub fn f1() {}\n",
            "// avoid allow(warnings) in production\npub fn f1() {}\n",
        ),
        (
            "rust-cfg-attr-allow",
            "src/lib.rs",
            "pub fn f2() {}\n",
            "#[cfg_attr(all(), allow(dead_code))]\npub fn f2() {}\n",
            "// avoid cfg_attr allow in production\npub fn f2() {}\n",
        ),
        (
            "python-nosec",
            "app/sec.py",
            "def f():\n    return 1\n",
            "def f():\n    return 1  # nosec\n",
            "# explain why nosec is banned\ndef f():\n    return 1\n",
        ),
        (
            "python-flake8-noqa",
            "app/sec.py",
            "def f():\n    return 1\n",
            "def f():\n    return 1  # flake8: noqa\n",
            "# explain why flake8: noqa is banned\ndef f():\n    return 1\n",
        ),
        (
            "go-lint-ignore",
            "pkg/sec.go",
            "package p\nfunc f() {}\n",
            "package p\n//lint:ignore SA1006 reason\nfunc f() {}\n",
            "package p\n// do not use lint:ignore here\nfunc f() {}\n",
        ),
        (
            "ts-oxlint-disable-next-line",
            "src/sec.ts",
            "export const x = 1;\n",
            "// oxlint-disable-next-line no-unused-vars\nexport const x = 1;\n",
            "// avoid oxlint-disable-next-line comments\nexport const x = 1;\n",
        ),
        (
            "ruby-brakeman-ignore",
            "app/sec.rb",
            "def f\n  1\nend\n",
            "def f\n  1 # brakeman:ignore SQL\nend\n",
            "# do not add brakeman:ignore comments\ndef f\n  1\nend\n",
        ),
    ];

    for (label, path, base, bad, safe) in cases {
        let (code, _, json) = check_worktree_high(&[(path, base)], &[(path, bad)]);
        assert_eq!(code, Some(1), "{label}: expected exit 1: {json}");
        assert!(
            has_finding(&json, "lint-suppression-added", "High", path),
            "{label}: expected High lint-suppression-added: {json}"
        );

        let (safe_code, _, safe_json) = check_worktree_high(&[(path, base)], &[(path, safe)]);
        assert_eq!(
            safe_code,
            Some(0),
            "{label} safe: expected exit 0: {safe_json}"
        );
        assert!(
            !has_rule(&safe_json, "lint-suppression-added"),
            "{label} safe: prose comment must not trigger lint-suppression-added: {safe_json}"
        );
    }
}

#[test]
fn adv_cli_flag_like_range_and_invalid_flag_exit_2() {
    let repo = init_repo(false);
    commit_files(
        repo.path(),
        &[("src/a.ts", "export const a = 1;\n")],
        "base",
    );

    for args in [
        &["check", "--", "--output=x"][..],
        &["check", "--nonexistent-flag"][..],
    ] {
        let out = run_tovmek(repo.path(), args);
        assert_eq!(
            out.status.code(),
            Some(2),
            "args={args:?}: expected exit 2, stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !repo.path().join("x").exists(),
            "args={args:?}: must not create unexpected file `x`"
        );
    }
}

#[test]
fn adv_sql_trailing_interpolation_ts_and_py() {
    let cases = [
        (
            "ts-select-from",
            "src/q.ts",
            "export function q(db: any, table: string) { return db.query('SELECT 1'); }\n",
            "export function q(db: any, table: string) { return db.query(`SELECT * FROM ${table}`); }\n",
        ),
        (
            "ts-delete-from",
            "src/q.ts",
            "export function q(db: any, table: string) { return db.query('SELECT 1'); }\n",
            "export function q(db: any, table: string) { return db.query('DELETE FROM ' + table); }\n",
        ),
        (
            "py-drop-table",
            "src/q.py",
            "def run(cur, table):\n    cur.execute('SELECT 1')\n",
            "def run(cur, table):\n    cur.execute(f'DROP TABLE {table}')\n",
        ),
        (
            "py-update-set",
            "src/q.py",
            "def run(cur, clause):\n    cur.execute('SELECT 1')\n",
            "def run(cur, clause):\n    cur.execute(f'UPDATE users SET {clause}')\n",
        ),
    ];
    for (label, path, old_src, new_src) in cases {
        let (code, _raw, json) = check_worktree_high(&[(path, old_src)], &[(path, new_src)]);
        assert_eq!(code, Some(1), "{label}: expected exit 1: {json}");
        assert!(
            has_finding(&json, "sql-interpolation-added", "High", path),
            "{label}: expected High sql-interpolation-added: {json}"
        );
    }
}
