use std::fs;
use std::path::Path;
use std::process::Command;

use tempfile::TempDir;
use tovmek::classify::FileTier;
use tovmek::config::Config;
use tovmek::delta::compute_diff_deltas;
use tovmek::group::ReviewBucket;
use tovmek::ingest::DiffTarget;
use tovmek::line_diff::diff_lines;
use tovmek::report::{
    CoverageSummary, ReportSummary, ReviewReport, SARIF_SCHEMA_URI, SARIF_VERSION, Timings,
    render_sarif,
};
use tovmek::rules::{
    Finding, FindingKind, RuleFileInput, Severity, evaluate_file_rules, sort_findings,
};
use tovmek::{analyze, analyze_with_config};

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

fn eval_raw(
    path: &str,
    tier: FileTier,
    old_src: Option<&str>,
    new_src: Option<&str>,
) -> Vec<Finding> {
    let deltas = compute_diff_deltas(&[(path.to_string(), None, None)]);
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
        new_bytes: new_src.map(str::as_bytes),
        line_diff: &ld,
        delta: &deltas[0],
        new_parsed: false,
    });
    sort_findings(&mut findings);
    findings
}

#[test]
fn verified_secret_new_token_prefixes_and_boundaries() {
    let sg = concat!(
        "SG",
        ".AbCdEfGhIjKlMnOpQrStUv",
        ".1234567890abcdefghijKLMNOP"
    );
    let npm = concat!("npm", "_AbCdEfGhIjKlMnOpQrStUvWxYz123456");
    let pypi = concat!("pypi", "-AgEIcHlwaS5vcmcCJGRlYWQ1YmVlZi1hYmNkLWVmZ2g");
    let stripe_rk = concat!("rk_live", "_51AbCdEfGhIjKlMnOpQrStUv");
    let slack_p = concat!("xoxp", "-123456789012-1234567890123-abcdef");
    let slack_a = concat!("xoxa", "-2-123456789012-abcdefghijkl");
    let gh_s = concat!("ghs", "_1234567890abcdefghijklmno");
    let gh_r = concat!("ghr", "_1234567890abcdefghijklmno");
    let hf = concat!("hf", "_AbCdEfGhIjKlMnOpQrStUvWxYz123456");

    let cases = [
        (sg, "sendgrid-key", "SG....MNOP"),
        (npm, "npm-token", "npm_...3456"),
        (pypi, "pypi-token", "pypi-...mZ2g"),
        (stripe_rk, "stripe-restricted-key", "rk_live_...StUv"),
        (slack_p, "slack-token", "xoxp-...cdef"),
        (slack_a, "slack-token", "xoxa-...ijkl"),
        (gh_s, "github-token", "ghs_...lmno"),
        (gh_r, "github-token", "ghr_...lmno"),
        (hf, "huggingface-token", "hf_...3456"),
    ];

    for (secret, label, expected_ev) in cases {
        let content = format!("export const k = \"{secret}\";\n");
        let findings = eval_raw("src/keys.ts", FileTier::Prod, None, Some(&content));
        assert_eq!(
            findings.len(),
            1,
            "expected 1 finding for {label}: {findings:?}"
        );
        let f = &findings[0];
        assert_eq!(f.rule_id, "verified-secret");
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.kind, FindingKind::Alert);
        assert!(f.message.contains(label), "msg={}", f.message);
        assert_eq!(f.evidence.as_deref(), Some(expected_ev));
        assert!(
            !f.evidence.as_deref().unwrap_or("").contains(secret),
            "raw secret leaked in evidence"
        );
    }

    // Negatives: GCP AIza public keys, short tokens, missing word boundaries.
    let gcp = concat!("AIza", "SyAbCdEfGhIjKlMnOpQrStUvWxYz1234567");
    let short_sg = concat!("SG", ".short12345", ".short67890");
    let short_npm = concat!("npm", "_tooShort123456");
    let short_pypi = concat!("pypi", "-tooShort1234567890");
    let short_hf = concat!("hf", "_tooShort123456");
    let bad_boundary_sg = format!("M{sg}");
    let bad_boundary_npm = format!("x{npm}");
    let neg_content = format!(
        "const a = \"{gcp}\";\n\
         const b = \"{short_sg}\";\n\
         const c = \"{short_npm}\";\n\
         const d = \"{short_pypi}\";\n\
         const e = \"{short_hf}\";\n\
         const f = \"{bad_boundary_sg}\";\n\
         const g = \"{bad_boundary_npm}\";\n"
    );
    let neg = eval_raw("src/safe.ts", FileTier::Prod, None, Some(&neg_content));
    assert!(neg.is_empty(), "unexpected secret FP: {neg:?}");
}

#[test]
fn verified_secret_db_url_passwords_and_fp_suppressions() {
    let pw = concat!("k9Vx2mQ8", "pL4zR7wN");
    let positives = [
        (
            format!("postgres://app:{pw}@db.acme.io:5432/prod"),
            "postgres://app:***@db.acme.io",
        ),
        (
            format!("postgresql://admin:{pw}@rds.us-east-1.amazonaws.com/app"),
            "postgresql://admin:***@rds.us-east-1.amazonaws.com",
        ),
        (
            format!("mysql://writer:{pw}@mysql.acme.internal:3306/shop"),
            "mysql://writer:***@mysql.acme.internal",
        ),
        (
            format!("mongodb://svc:{pw}@mongo.acme.io:27017/db"),
            "mongodb://svc:***@mongo.acme.io",
        ),
        (
            format!("mongodb+srv://svc:{pw}@cluster0.acme.mongodb.net/db"),
            "mongodb+srv://svc:***@cluster0.acme.mongodb.net",
        ),
        (
            format!("redis://:{pw}@cache.acme.io:6379/0"),
            "redis://:***@cache.acme.io",
        ),
        (
            format!("rediss://default:{pw}@cache.acme.io:6380/1"),
            "rediss://default:***@cache.acme.io",
        ),
        (
            format!("amqp://broker:{pw}@mq.acme.io:5672/vh"),
            "amqp://broker:***@mq.acme.io",
        ),
        (
            format!("amqps://broker:{pw}@mq.acme.io:5671/vh"),
            "amqps://broker:***@mq.acme.io",
        ),
    ];

    for (url, expected_ev) in positives {
        let src = format!("DATABASE_URL=\"{url}\"\n");
        let findings = eval_raw("config/prod.env", FileTier::Config, None, Some(&src));
        let hits: Vec<&Finding> = findings
            .iter()
            .filter(|f| f.rule_id == "verified-secret")
            .collect();
        assert_eq!(hits.len(), 1, "expected hit for {url}: {findings:?}");
        assert!(hits[0].message.contains("db-url-password"));
        assert_eq!(hits[0].evidence.as_deref(), Some(expected_ev));
        assert!(
            !hits[0].evidence.as_deref().unwrap_or("").contains(pw),
            "password leaked in evidence: {:?}",
            hits[0]
        );
        assert!(
            !hits[0].message.contains(pw),
            "password leaked in message: {:?}",
            hits[0]
        );
    }

    // Skipped file names for DB URLs, while API tokens still fire.
    let db_line = format!("DATABASE_URL=postgres://app:{pw}@db.acme.io:5432/prod\n");
    for skip_path in [
        ".env.example",
        ".env.sample",
        ".env.template",
        "docker-compose.yml",
        "docker-compose.override.yaml",
        "compose.yaml",
        "compose.prod.yml",
    ] {
        let f = eval_raw(skip_path, FileTier::Config, None, Some(&db_line));
        assert!(
            !f.iter().any(|x| x.rule_id == "verified-secret"),
            "should skip DB URL in {skip_path}: {f:?}"
        );
    }
    let npm = concat!("npm", "_AbCdEfGhIjKlMnOpQrStUvWxYz123456");
    let env_ex_with_token = format!("{db_line}NPM_TOKEN={npm}\n");
    let f = eval_raw(
        ".env.example",
        FileTier::Config,
        None,
        Some(&env_ex_with_token),
    );
    let secs: Vec<&Finding> = f
        .iter()
        .filter(|x| x.rule_id == "verified-secret")
        .collect();
    assert_eq!(
        secs.len(),
        1,
        "API token should still flag in .env.example: {secs:?}"
    );
    assert!(secs[0].message.contains("npm-token"));

    // Negatives: local/docker hosts, single-label hosts, templates, short passwords, placeholders, empty user on non-redis.
    let neg_lines = [
        format!("postgres://app:{pw}@localhost:5432/app"),
        format!("postgres://app:{pw}@127.0.0.1:5432/app"),
        format!("postgres://app:{pw}@0.0.0.0:5432/app"),
        format!("postgres://app:{pw}@[::1]:5432/app"),
        format!("postgres://app:{pw}@host.docker.internal:5432/app"),
        format!("postgres://app:{pw}@db.local:5432/app"),
        format!("postgres://app:{pw}@db.localhost:5432/app"),
        format!("postgres://app:{pw}@db.test:5432/app"),
        format!("postgres://app:{pw}@db.example:5432/app"),
        format!("postgres://app:{pw}@db.example.com:5432/app"),
        format!("postgres://app:{pw}@postgres:5432/app"),
        format!("mysql://app:{pw}@db:3306/app"),
        format!("redis://:{pw}@redis:6379/0"),
        "postgres://app:${DB_PASSWORD}@db.acme.io:5432/app".to_string(),
        "postgres://app:{db_pw}@db.acme.io:5432/app".to_string(),
        "postgres://app:%s@db.acme.io:5432/app".to_string(),
        "postgres://app:<yourpw>@db.acme.io:5432/app".to_string(),
        format!("postgres://app:{pw}@${{DB_HOST}}:5432/app"),
        "postgres://app:1234567@db.acme.io:5432/app".to_string(),
        format!("postgres://:{pw}@db.acme.io:5432/app"),
        "postgres://app:password123@db.acme.io:5432/app".to_string(),
        "postgres://app:passwd1234@db.acme.io:5432/app".to_string(),
        "postgres://app:superpass99@db.acme.io:5432/app".to_string(),
        "postgres://app:secret1234@db.acme.io:5432/app".to_string(),
        "postgres://app:postgres12@db.acme.io:5432/app".to_string(),
        "postgres://app:mysql98765@db.acme.io:5432/app".to_string(),
        "postgres://app:root123456@db.acme.io:5432/app".to_string(),
        "postgres://app:admin12345@db.acme.io:5432/app".to_string(),
        "postgres://app:test123456@db.acme.io:5432/app".to_string(),
        "postgres://app:changeme12@db.acme.io:5432/app".to_string(),
        "postgres://app:your_token@db.acme.io:5432/app".to_string(),
        "postgres://app:my_pw_1234@db.acme.io:5432/app".to_string(),
        "postgres://app:12345678@db.acme.io:5432/app".to_string(),
        "postgres://app:xxxx9999@db.acme.io:5432/app".to_string(),
        "postgres://app:00009999@db.acme.io:5432/app".to_string(),
        "postgres://app:dummy_9999@db.acme.io:5432/app".to_string(),
    ];
    let neg_src = neg_lines.join("\n") + "\n";
    let neg = eval_raw("config/app.env", FileTier::Config, None, Some(&neg_src));
    assert!(
        !neg.iter().any(|x| x.rule_id == "verified-secret"),
        "unexpected db-url FP: {neg:?}"
    );
}

#[test]
fn ci_gate_weakened_triggers_and_fp_suppressions() {
    let old_wf = "\
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - continue-on-error: true
      - run: cargo test
";
    let new_wf = "\
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - continue-on-error: true
      - run: cargo test
      - continue-on-error: true # flaky step
      - CONTINUE-ON-ERROR : 'true'
      - run: pytest || true
      - run: cargo clippy --all-targets -- -D warnings || :
      - run: eslint src/; true
      - run: cd web && npm run lint || true
      - run: \"vitest run || true\"
      - run: tovmek check || true
      - continue-on-error: false
      - continue-on-error: ${{ inputs.allow_fail }}
      # continue-on-error: true
      # - run: pytest || true
      - run: echo ok # pytest || true
      - run: rm -rf target || true
      - run: docker stop web || true
      - run: grep -q foo bar || true
      - run: pkill node || true
      - run: pytest && rm -rf /tmp/cache || true
      - run: black-list-check || true
      # tovmek-ignore: ci-gate-weakened
      - run: mypy src || true
";
    let findings = eval_raw(
        ".github/workflows/ci.yml",
        FileTier::Ci,
        Some(old_wf),
        Some(new_wf),
    );
    let ci_hits: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.rule_id == "ci-gate-weakened")
        .collect();
    assert_eq!(
        ci_hits.len(),
        8,
        "expected exactly 8 new ci-gate-weakened alerts: {ci_hits:?}"
    );
    assert!(
        ci_hits
            .iter()
            .all(|f| f.severity == Severity::High && f.kind == FindingKind::Alert)
    );
    let lines: Vec<Option<usize>> = ci_hits.iter().map(|f| f.line).collect();
    assert_eq!(
        lines,
        vec![
            Some(7),
            Some(8),
            Some(9),
            Some(10),
            Some(11),
            Some(12),
            Some(13),
            Some(14),
        ],
        "unexpected line numbers: {ci_hits:?}"
    );

    // Non-CI files must not trigger ci-gate-weakened.
    let non_ci = eval_raw(
        "scripts/deploy.yml",
        FileTier::Config,
        None,
        Some("continue-on-error: true\nrun: pytest || true\n"),
    );
    assert!(!non_ci.iter().any(|f| f.rule_id == "ci-gate-weakened"));

    // Config [rules].disable suppresses ci-gate-weakened.
    let repo = init_repo();
    write_file(
        repo.path(),
        ".github/workflows/ci.yml",
        "steps:\n  - run: pytest || true\n",
    );
    let mut cfg = Config::default();
    cfg.rules.disable.push("ci-gate-weakened".to_string());
    let rep = analyze_with_config(repo.path(), &DiffTarget::WorkingTree, &cfg).expect("analyze");
    assert!(
        !rep.findings.iter().any(|f| f.rule_id == "ci-gate-weakened"),
        "expected disabled rule suppressed: {:?}",
        rep.findings
    );
}

#[test]
fn destructive_sql_migration_raw_sql_edge_cases() {
    let old_sql = "\
CREATE TABLE temp_stage (id INT);
DROP TABLE legacy_preexisting;
";
    let new_sql = "\
CREATE TABLE temp_stage (id INT);
DROP TABLE legacy_preexisting;

DROP TABLE IF EXISTS \"public\".\"Users\";
ALTER TABLE accounts
  DROP COLUMN legacy_email,
  DROP CONSTRAINT fk_accounts_org;
TRUNCATE TABLE audit_logs;
WITH old_rows AS (
  SELECT id FROM sessions WHERE expired = true
)
DELETE FROM sessions;
UPDATE profiles
SET display_name = 'anon';

-- safe statements
DELETE FROM sessions WHERE expired = true;
WITH old_rows AS (SELECT id FROM sessions)
DELETE FROM sessions WHERE id IN (SELECT id FROM old_rows);
UPDATE profiles SET bio = '' WHERE bio IS NULL;
DROP TABLE temp_stage;
CREATE TEMP TABLE work_buf (x INT);
TRUNCATE work_buf;
DELETE FROM work_buf;
ALTER TABLE users ADD COLUMN nickname TEXT;
UPDATE users SET nickname = 'guest';
ALTER TABLE orders ADD COLUMN status TEXT;
UPDATE orders SET status = 'open', total = 0;

CREATE FUNCTION cleanup() RETURNS void LANGUAGE plpgsql AS $fn$
BEGIN
  DROP TABLE should_not_fire;
  DELETE FROM also_ignored;
END;
$fn$;

SELECT 'DROP TABLE in_string; ''still in string''';
/* DROP TABLE in_block_comment; */
-- DROP TABLE in_line_comment;

-- +goose Down
DROP TABLE rollback_only;
DELETE FROM rollback_only;
-- +goose Up
DROP TABLE after_up_marker;
-- tovmek-ignore: destructive-sql-migration
DROP TABLE explicitly_ignored;
";

    let findings = eval_raw(
        "migrations/001_init.sql",
        FileTier::Migration,
        Some(old_sql),
        Some(new_sql),
    );
    let sql_hits: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.rule_id == "destructive-sql-migration")
        .collect();

    let summary: Vec<(Severity, FindingKind, &str)> = sql_hits
        .iter()
        .map(|f| (f.severity, f.kind, f.evidence.as_deref().unwrap_or("")))
        .collect();

    assert_eq!(
        summary,
        vec![
            (Severity::High, FindingKind::Alert, "DROP TABLE users"),
            (
                Severity::High,
                FindingKind::Alert,
                "ALTER TABLE accounts DROP COLUMN legacy_email"
            ),
            (
                Severity::High,
                FindingKind::Alert,
                "TRUNCATE TABLE audit_logs"
            ),
            (
                Severity::High,
                FindingKind::Alert,
                "DELETE FROM sessions (no WHERE)"
            ),
            (
                Severity::High,
                FindingKind::Alert,
                "DROP TABLE after_up_marker"
            ),
            (
                Severity::Medium,
                FindingKind::Signal,
                "UPDATE profiles SET ... (no WHERE)"
            ),
            (
                Severity::Medium,
                FindingKind::Signal,
                "UPDATE orders SET ... (no WHERE)"
            ),
        ],
        "unexpected SQL findings: {summary:#?}"
    );

    // Excluded paths: tests, seeds, fixtures.
    let drop_sql = "DROP TABLE users;\n";
    for (path, tier) in [
        ("tests/sql/reset.sql", FileTier::Test),
        ("db/seeds/reset.sql", FileTier::Prod),
        ("seeds/reset.sql", FileTier::Prod),
        ("db/fixtures/reset.sql", FileTier::Prod),
        ("fixtures/reset.sql", FileTier::Prod),
    ] {
        let res = eval_raw(path, tier, None, Some(drop_sql));
        assert!(
            !res.iter().any(|f| f.rule_id == "destructive-sql-migration"),
            "should skip {path}: {res:?}"
        );
    }

    // .sql outside migrations/ still runs.
    let hotfix = eval_raw("db/hotfix.sql", FileTier::Prod, None, Some(drop_sql));
    assert_eq!(
        hotfix
            .iter()
            .filter(|f| f.rule_id == "destructive-sql-migration")
            .count(),
        1
    );
}

#[test]
fn destructive_sql_migration_orm_up_vs_down_end_to_end() {
    let repo = init_repo();
    write_file(repo.path(), "README.md", "# test\n");
    commit_all(repo.path(), "base");

    // TS migration: up() flags, down() ignored, comment ignored, `await down();` does not mask.
    write_file(
        repo.path(),
        "migrations/001_users.ts",
        "\
export async function up(queryInterface: any) {
  await down();
  // queryInterface.dropTable('commented');
  await queryInterface.dropTable('old_users');
  await queryInterface.dropColumn('users', 'phone');
}

export async function down(queryInterface: any) {
  await queryInterface.dropTable('new_users');
}
",
    );

    // Python Alembic: upgrade() flags, downgrade() ignored.
    write_file(
        repo.path(),
        "migrations/002_alembic.py",
        "\
def upgrade():
    op.drop_table('legacy')
    op.drop_column('users', 'fax')

def downgrade():
    op.drop_table('created_in_up')
",
    );

    // Ruby ActiveRecord: def up flags, def down ignored.
    write_file(
        repo.path(),
        "migrations/003_rb.rb",
        "\
class DropLegacy < ActiveRecord::Migration[7.0]
  def up
    if true
      remove_column(:users, :age)
    end
  end

  def down
    drop_table(:something_else)
  end
end
",
    );

    // PHP Laravel: Schema::dropIfExists in up() flags, down() ignored.
    write_file(
        repo.path(),
        "migrations/004_laravel.php",
        "\
<?php
class DropOld {
    public function up() {
        Schema::dropIfExists('old_sessions');
        Schema::drop('old_cache');
    }
    public function down() {
        Schema::dropIfExists('new_table');
    }
}
",
    );

    // C# EF Core: Allman brace on Down() ignored, Up() flags.
    write_file(
        repo.path(),
        "migrations/005_ef.cs",
        "\
public class Mig
{
    protected override void Up(MigrationBuilder mb)
    {
        mb.DropTable(\"Legacy\");
        mb.DropColumn(\"OldCol\", \"Users\");
    }

    protected override void Down(MigrationBuilder mb)
    {
        mb.DropTable(\"Created\");
    }
}
",
    );

    let rep = analyze(repo.path(), &DiffTarget::WorkingTree).expect("analyze");
    let hits: Vec<(&str, Option<usize>, &str)> = rep
        .findings
        .iter()
        .filter(|f| f.rule_id == "destructive-sql-migration")
        .map(|f| (f.path.as_str(), f.line, f.message.as_str()))
        .collect();

    assert_eq!(
        hits.len(),
        9,
        "expected 9 ORM up() drops across 5 files: {hits:#?}"
    );
    assert!(
        hits.iter().all(|(_, _, m)| !m.contains("commented")),
        "{hits:#?}"
    );
    assert!(
        rep.findings
            .iter()
            .filter(|f| f.rule_id == "destructive-sql-migration")
            .all(|f| f.severity == Severity::High && f.kind == FindingKind::Alert)
    );

    let per_file = |p: &str| hits.iter().filter(|(fp, _, _)| *fp == p).count();
    assert_eq!(per_file("migrations/001_users.ts"), 2, "{hits:#?}");
    assert_eq!(per_file("migrations/002_alembic.py"), 2, "{hits:#?}");
    assert_eq!(per_file("migrations/003_rb.rb"), 1, "{hits:#?}");
    assert_eq!(per_file("migrations/004_laravel.php"), 2, "{hits:#?}");
    assert_eq!(per_file("migrations/005_ef.cs"), 2, "{hits:#?}");
}

#[test]
fn v02b_ts_six_rules_recall_and_fp_traps() {
    let repo = init_repo();
    write_file(
        repo.path(),
        "src/existing.ts",
        "\
export function legacy() {
  debugger;
}
",
    );
    write_file(
        repo.path(),
        "src/move_src.ts",
        "\
export function movedTls() {
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = 0;
}
",
    );
    commit_all(repo.path(), "base");

    // Pre-existing untouched debugger stays; add new risky code.
    write_file(
        repo.path(),
        "src/existing.ts",
        "\
export function legacy() {
  debugger;
}
export function helper() {
  return 42;
}
",
    );
    // Cross-file move: remove from move_src.ts, place identical snippet in move_dst.ts.
    write_file(repo.path(), "src/move_src.ts", "export const ok = 1;\n");
    write_file(
        repo.path(),
        "src/move_dst.ts",
        "\
export function movedTls() {
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = 0;
}
",
    );

    write_file(
        repo.path(),
        "src/bad.ts",
        "\
import { exec, execSync, spawn } from 'child_process';
import * as https from 'https';
import * as jwt from 'jsonwebtoken';

const TABLE = 'users';

export const agent = new https.Agent({ rejectUnauthorized: false });
export function disableTlsEnv() {
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
}
export function runCmd(userInput: string) {
  exec(`ls ${userInput}`);
  execSync('echo ' + userInput);
  spawn(userInput, ['status'], { shell: true });
}
export function badSql(db: any, id: string) {
  db.query(`SELECT * FROM users WHERE id = ${id}`);
  db.query('DELETE FROM users WHERE id = ' + id);
  const q = `UPDATE users SET name = ${id} WHERE id = 1`;
  db.query(q);
}
export function debugHere() {
  debugger;
}
@Public()
export class OpenController {
  @AllowAnonymous()
  index() {
    return true;
  }
}
export function badJwt(tok: string) {
  jwt.verify(tok, 'k', { algorithms: ['none'] });
  jwt.decode(tok, { verify: false });
}
export const badCors = { origin: '*', credentials: true };
export const badCorsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Credentials': 'true',
};
export function ignoredDebug() {
  // tovmek-ignore: debug-artifact-added
  debugger;
}

// --- FP traps (must NOT fire) ---
export function safeCases(db: any, prisma: any, sql: any, ids: string[], re: RegExp, str: string) {
  re.exec(str);
  /foo/.exec(str);
  execSync('git rev-parse HEAD');
  const staticCmd = 'git status';
  execSync(staticCmd);
  sql`SELECT * FROM users WHERE id = ${ids[0]}`;
  prisma.$queryRaw`SELECT * FROM users WHERE id = ${ids[0]}`;
  db.query(sql`SELECT * FROM users WHERE id = ${ids[0]}`);
  db.query(`SELECT * FROM ${TABLE}`);
  const ph = ids.map(() => '?').join(',');
  db.query(`SELECT * FROM users WHERE id IN (${ph})`);
  db.query(`select an option for ${ids[0]}`);
  db.query(`update profile ${ids[0]}`);
  return { origin: 'https://app.example.com', credentials: true };
}
",
    );

    let rep = analyze(repo.path(), &DiffTarget::WorkingTree).expect("analyze");
    let count = |path: &str, rule: &str| -> usize {
        rep.findings
            .iter()
            .filter(|f| f.path == path && f.rule_id == rule)
            .count()
    };

    assert_eq!(
        count("src/existing.ts", "debug-artifact-added"),
        0,
        "{:#?}",
        rep.findings
    );
    assert_eq!(
        count("src/move_dst.ts", "tls-verification-disabled"),
        0,
        "{:#?}",
        rep.findings
    );

    assert_eq!(
        count("src/bad.ts", "tls-verification-disabled"),
        2,
        "{:#?}",
        rep.findings
    );
    assert_eq!(
        count("src/bad.ts", "command-injection-added"),
        3,
        "{:#?}",
        rep.findings
    );
    assert_eq!(
        count("src/bad.ts", "sql-interpolation-added"),
        3,
        "{:#?}",
        rep.findings
    );
    assert_eq!(
        count("src/bad.ts", "debug-artifact-added"),
        1,
        "{:#?}",
        rep.findings
    );
    assert_eq!(
        count("src/bad.ts", "auth-bypass-added"),
        4,
        "{:#?}",
        rep.findings
    );
    assert_eq!(
        count("src/bad.ts", "cors-wildcard-credentials"),
        2,
        "{:#?}",
        rep.findings
    );

    for rule in [
        "tls-verification-disabled",
        "command-injection-added",
        "sql-interpolation-added",
        "debug-artifact-added",
        "auth-bypass-added",
        "cors-wildcard-credentials",
    ] {
        assert!(
            rep.findings
                .iter()
                .filter(|f| f.rule_id == rule)
                .all(|f| f.severity == Severity::High && f.kind == FindingKind::Alert),
            "rule {rule} must be High Alert"
        );
    }
}

#[test]
fn v02b_python_six_rules_recall_and_fp_traps() {
    let repo = init_repo();
    write_file(repo.path(), "README.md", "# test\n");
    commit_all(repo.path(), "base");

    write_file(
        repo.path(),
        "app/bad.py",
        "\
import os
import ssl
import subprocess
import pdb
import jwt
import requests

TABLE = 'users'

def bad_tls(url):
    requests.get(url, verify=False)
    return ssl.CERT_NONE, ssl._create_unverified_context()

def bad_cmd(user_arg):
    os.system(f'ls {user_arg}')
    os.popen('cat ' + user_arg)
    subprocess.run(user_arg, shell=True)

def bad_sql(cur, uid):
    cur.execute(f'SELECT * FROM users WHERE id = {uid}')
    cur.execute('SELECT * FROM users WHERE id = {}'.format(uid))
    cur.execute('SELECT * FROM users WHERE id = %s' % uid)
    q = f'DELETE FROM users WHERE id = {uid}'
    cur.execute(q)

def bad_debug():
    breakpoint()
    pdb.set_trace()

def bad_auth(tok):
    jwt.decode(tok, verify=False)
    jwt.decode(tok, options={'verify_signature': False})
    jwt.decode(tok, algorithms=['none'])

def bad_cors():
    CORSMiddleware(allow_origins=['*'], allow_credentials=True)
    return {'origins': ['*'], 'supports_credentials': True}

# --- FP traps ---
def safe(cur, uid, ids, cfg, url):
    requests.get(url, verify=cfg.tls)
    subprocess.run('echo hi', shell=True)
    cur.execute('SELECT * FROM users WHERE id = %s', (uid,))
    cur.execute(f'SELECT * FROM {TABLE}')
    ph = ','.join(['?'] * len(ids))
    cur.execute(f'SELECT * FROM users WHERE id IN ({ph})')
    cur.execute(f'select an option {uid}')
",
    );
    write_file(
        repo.path(),
        "app/settings.py",
        "\
CORS_ALLOW_ALL_ORIGINS = True
CORS_ALLOW_CREDENTIALS = True
",
    );

    let rep = analyze(repo.path(), &DiffTarget::WorkingTree).expect("analyze");
    let count = |path: &str, rule: &str| -> usize {
        rep.findings
            .iter()
            .filter(|f| f.path == path && f.rule_id == rule)
            .count()
    };

    assert_eq!(
        count("app/bad.py", "tls-verification-disabled"),
        3,
        "{:#?}",
        rep.findings
    );
    assert_eq!(
        count("app/bad.py", "command-injection-added"),
        3,
        "{:#?}",
        rep.findings
    );
    assert_eq!(
        count("app/bad.py", "sql-interpolation-added"),
        4,
        "{:#?}",
        rep.findings
    );
    assert_eq!(
        count("app/bad.py", "debug-artifact-added"),
        2,
        "{:#?}",
        rep.findings
    );
    assert_eq!(
        count("app/bad.py", "auth-bypass-added"),
        3,
        "{:#?}",
        rep.findings
    );
    assert_eq!(
        count("app/bad.py", "cors-wildcard-credentials"),
        2,
        "{:#?}",
        rep.findings
    );
    assert_eq!(
        count("app/settings.py", "cors-wildcard-credentials"),
        1,
        "{:#?}",
        rep.findings
    );
}

#[test]
fn v02b_go_rules_recall_and_fp_traps() {
    let repo = init_repo();
    write_file(repo.path(), "README.md", "# test\n");
    commit_all(repo.path(), "base");

    write_file(
        repo.path(),
        "pkg/bad.go",
        "\
package pkg

import (
    \"context\"
    \"crypto/tls\"
    \"database/sql\"
    \"fmt\"
    \"os/exec\"
)

const table = \"users\"

func BadAll(ctx context.Context, db *sql.DB, id string) {
    _ = &tls.Config{InsecureSkipVerify: true}
    _ = exec.Command(\"sh\", \"-c\", id)
    _ = exec.CommandContext(ctx, \"/bin/bash\", \"-c\", \"echo \"+id)
    _, _ = db.QueryContext(ctx, fmt.Sprintf(\"SELECT * FROM users WHERE id = %s\", id))
    q := fmt.Sprintf(\"DELETE FROM users WHERE id = %s\", id)
    _, _ = db.Exec(q)
    _, _ = db.Query(\"SELECT * FROM users WHERE id = \" + id)
    _ = jwt.SigningMethodNone
    _ = jwt.UnsafeAllowNoneSignatureType
    _ = cors.Config{AllowAllOrigins: true, AllowCredentials: true}
    _ = cors.Options{AllowedOrigins: []string{\"*\"}, AllowCredentials: true}
}

func Safe(ctx context.Context, db *sql.DB, id string) {
    _ = exec.Command(\"sh\", \"-c\", \"echo ok\")
    _, _ = db.QueryContext(ctx, \"SELECT * FROM users WHERE id = $1\", id)
    _, _ = db.QueryContext(ctx, fmt.Sprintf(\"SELECT * FROM %s\", table))
    _ = cors.Config{AllowedOrigins: []string{\"https://ok.test\"}, AllowCredentials: true}
}
",
    );

    let rep = analyze(repo.path(), &DiffTarget::WorkingTree).expect("analyze");
    let count = |rule: &str| -> usize {
        rep.findings
            .iter()
            .filter(|f| f.path == "pkg/bad.go" && f.rule_id == rule)
            .count()
    };

    assert_eq!(count("tls-verification-disabled"), 1, "{:#?}", rep.findings);
    assert_eq!(count("command-injection-added"), 2, "{:#?}", rep.findings);
    assert_eq!(count("sql-interpolation-added"), 3, "{:#?}", rep.findings);
    assert_eq!(count("auth-bypass-added"), 2, "{:#?}", rep.findings);
    assert_eq!(count("cors-wildcard-credentials"), 2, "{:#?}", rep.findings);
}

#[test]
fn v02b_rust_six_rules_recall_and_fp_traps() {
    let repo = init_repo();
    write_file(repo.path(), "README.md", "# test\n");
    commit_all(repo.path(), "base");

    write_file(
        repo.path(),
        "src/bad.rs",
        "\
use std::process::Command;

const TABLE: &str = \"users\";

pub fn bad_all(user: &str) {
    let _c = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .danger_accept_invalid_hostnames(true);
    let _ = Command::new(\"sh\").arg(\"-c\").arg(format!(\"ls {user}\"));
    let _ = Command::new(\"bash\").args([\"-c\", user]);
    let _ = sqlx::query(&format!(\"SELECT * FROM users WHERE id = {}\", user));
    let q = format!(\"DELETE FROM users WHERE id = {}\", user);
    let _ = sqlx::raw_sql(&q);
    dbg!(user);
    validation.insecure_disable_signature_validation();
    let _cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_credentials(true)
        .allow_methods(Any);
}

pub fn safe(pool: &Pool, id: &str) {
    let _ = Command::new(\"sh\").arg(\"-c\").arg(\"echo hi\");
    let _ = sqlx::query!(\"SELECT * FROM users WHERE id = $1\", id);
    let _ = sqlx::query(&format!(\"SELECT * FROM {}\", TABLE));
    let _ = pool.execute(\"SELECT 1\");
}

#[cfg(test)]
mod tests {
    #[test]
    fn dbg_in_test_is_ignored() {
        let x = 1;
        dbg!(x);
        assert_eq!(x, 1);
    }
}
",
    );

    let rep = analyze(repo.path(), &DiffTarget::WorkingTree).expect("analyze");
    let count = |rule: &str| -> usize {
        rep.findings
            .iter()
            .filter(|f| f.path == "src/bad.rs" && f.rule_id == rule)
            .count()
    };

    assert_eq!(count("tls-verification-disabled"), 2, "{:#?}", rep.findings);
    assert_eq!(count("command-injection-added"), 2, "{:#?}", rep.findings);
    assert_eq!(count("sql-interpolation-added"), 2, "{:#?}", rep.findings);
    assert_eq!(count("debug-artifact-added"), 1, "{:#?}", rep.findings);
    assert_eq!(count("auth-bypass-added"), 1, "{:#?}", rep.findings);
    assert_eq!(count("cors-wildcard-credentials"), 1, "{:#?}", rep.findings);
}

#[test]
fn v02b_php_six_rules_recall_and_fp_traps() {
    let repo = init_repo();
    write_file(repo.path(), "README.md", "# test\n");
    commit_all(repo.path(), "base");

    write_file(
        repo.path(),
        "app/bad.php",
        "\
<?php
const TABLE = 'users';

function badAll($ch, $pdo, $router, $user, $id, $ids) {
    $opts = [
        CURLOPT_SSL_VERIFYPEER => false,
        CURLOPT_SSL_VERIFYHOST => 0,
    ];
    curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
    $http->get($url, ['verify' => false]);

    shell_exec(\"ls $user\");
    exec('echo ' . $user);
    system($user);
    passthru(\"cat $user\");
    proc_open($user, [], $pipes);

    $pdo->query(\"SELECT * FROM users WHERE id = $id\");
    $pdo->exec('DELETE FROM users WHERE id = ' . $id);
    DB::raw(sprintf(\"SELECT * FROM users WHERE id = %s\", $id));
    $q = \"UPDATE users SET name = $id WHERE id = 1\";
    DB::select($q);

    dd($id);
    var_dump($id);
    ray($id);

    $router->get('/admin', fn() => 'ok')->withoutMiddleware(['auth']);
    $jwt1 = ['alg' => 'none'];
    $jwt2 = ['alg' => 'HS256', 'verify' => false];

    $cors = [
        'allowed_origins' => ['*'],
        'supports_credentials' => true,
    ];
}

function safe($pdo, $id, $ids) {
    $staticCmd = 'git status';
    shell_exec('git status');
    shell_exec($staticCmd);
    DB::select(\"SELECT * FROM users WHERE id = ?\", [$id]);
    $ph = implode(',', array_fill(0, count($ids), '?'));
    $pdo->query(\"SELECT * FROM users WHERE id IN ($ph)\");
    $pdo->query(\"SELECT * FROM \" . TABLE);
    $safeCors = [
        'allowed_origins' => ['https://app.example.com'],
        'supports_credentials' => true,
    ];
}
",
    );
    write_file(
        repo.path(),
        "config/cors.php",
        "\
<?php
return [
    'allowed_origins' => ['*'],
    'supports_credentials' => true,
];
",
    );
    write_file(
        repo.path(),
        "tests/ExampleTest.php",
        "\
<?php
class ExampleTest {
    public function testDebugSuppressed() {
        dd('ok');
        shell_exec(\"ls $x\");
    }
}
",
    );

    let rep = analyze(repo.path(), &DiffTarget::WorkingTree).expect("analyze");
    let count = |path: &str, rule: &str| -> usize {
        rep.findings
            .iter()
            .filter(|f| f.path == path && f.rule_id == rule)
            .count()
    };

    assert_eq!(
        count("app/bad.php", "tls-verification-disabled"),
        4,
        "{:#?}",
        rep.findings
    );
    assert_eq!(
        count("app/bad.php", "command-injection-added"),
        5,
        "{:#?}",
        rep.findings
    );
    assert_eq!(
        count("app/bad.php", "sql-interpolation-added"),
        4,
        "{:#?}",
        rep.findings
    );
    assert_eq!(
        count("app/bad.php", "debug-artifact-added"),
        3,
        "{:#?}",
        rep.findings
    );
    assert_eq!(
        count("app/bad.php", "auth-bypass-added"),
        3,
        "{:#?}",
        rep.findings
    );
    assert_eq!(
        count("app/bad.php", "cors-wildcard-credentials"),
        1,
        "{:#?}",
        rep.findings
    );
    assert_eq!(
        count("config/cors.php", "cors-wildcard-credentials"),
        1,
        "{:#?}",
        rep.findings
    );
    assert_eq!(
        count("tests/ExampleTest.php", "debug-artifact-added"),
        0,
        "{:#?}",
        rep.findings
    );
    assert_eq!(
        count("tests/ExampleTest.php", "command-injection-added"),
        0,
        "{:#?}",
        rep.findings
    );
}

#[test]
fn v02b_java_rules_recall_and_fp_traps() {
    let repo = init_repo();
    write_file(repo.path(), "README.md", "# test\n");
    commit_all(repo.path(), "base");

    write_file(
        repo.path(),
        "src/Bad.java",
        "\
@CrossOrigin(origins = \"*\", allowCredentials = \"true\")
public class Bad {
    private static final String TABLE = \"users\";

    @AllowAnonymous
    public void badAll(Connection conn, Statement stmt, EntityManager em, String user, String id) throws Exception {
        Object v = NoopHostnameVerifier.INSTANCE;
        Object t = new TrustAllStrategy();
        X509TrustManager tm = new X509TrustManager() {
            public void checkServerTrusted(X509Certificate[] c, String a) {}
        };

        Runtime.getRuntime().exec(\"ls \" + user);
        new ProcessBuilder(\"sh\", \"-c\", user);

        stmt.executeQuery(\"SELECT * FROM users WHERE id = \" + id);
        em.createNativeQuery(String.format(\"SELECT * FROM users WHERE id = %s\", id));
        String q = \"DELETE FROM users WHERE id = \" + id;
        stmt.executeUpdate(q);

        Algorithm alg = Algorithm.none();

        CorsConfiguration cfg = new CorsConfiguration();
        cfg.addAllowedOrigin(\"*\");
        cfg.setAllowCredentials(true);
    }

    public void safe(Connection conn, Statement stmt, String id) throws Exception {
        Runtime.getRuntime().exec(\"git status\");
        String staticCmd = \"git status\";
        Runtime.getRuntime().exec(staticCmd);
        new ProcessBuilder(\"sh\", \"-c\", \"echo ok\");
        PreparedStatement ps = conn.prepareStatement(\"SELECT * FROM users WHERE id = ?\");
        stmt.executeQuery(\"SELECT * FROM \" + TABLE);
        http.authorizeRequests().antMatchers(\"/health\").permitAll();
        CorsConfiguration ok = new CorsConfiguration();
        ok.addAllowedOrigin(\"https://app.example.com\");
        ok.setAllowCredentials(true);
    }

    @Test
    public void testSuppressed() throws Exception {
        Runtime.getRuntime().exec(\"ls \" + user);
        Algorithm.none();
    }
}
",
    );

    let rep = analyze(repo.path(), &DiffTarget::WorkingTree).expect("analyze");
    let count = |rule: &str| -> usize {
        rep.findings
            .iter()
            .filter(|f| f.path == "src/Bad.java" && f.rule_id == rule)
            .count()
    };

    assert_eq!(count("tls-verification-disabled"), 3, "{:#?}", rep.findings);
    assert_eq!(count("command-injection-added"), 2, "{:#?}", rep.findings);
    assert_eq!(count("sql-interpolation-added"), 3, "{:#?}", rep.findings);
    assert_eq!(count("auth-bypass-added"), 2, "{:#?}", rep.findings);
    assert_eq!(count("cors-wildcard-credentials"), 2, "{:#?}", rep.findings);
}

#[test]
fn v02b_csharp_six_rules_recall_and_fp_traps() {
    let repo = init_repo();
    write_file(repo.path(), "README.md", "# test\n");
    commit_all(repo.path(), "base");

    write_file(
        repo.path(),
        "src/Bad.cs",
        "\
public class BadController
{
    const string Table = \"users\";

    [AllowAnonymous]
    public void BadAll(DbContext ctx, SqlConnection conn, string user, string id)
    {
        var handler = new HttpClientHandler
        {
            ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator
        };
        handler.ServerCertificateCustomValidationCallback = (m, c, ch, e) => true;
        ServicePointManager.ServerCertificateValidationCallback = (s, c, ch, e) => { return true; };

        Process.Start(user);
        Process.Start(\"cmd.exe\", $\"/c {user}\");
        new ProcessStartInfo(\"/bin/sh\", \"-c \" + user);

        ctx.Database.ExecuteSqlRaw($\"SELECT * FROM users WHERE id = {id}\");
        ctx.Users.FromSqlRaw(string.Format(\"SELECT * FROM users WHERE id = {0}\", id));
        var cmd = new SqlCommand(\"DELETE FROM users WHERE id = \" + id, conn);
        string q = $\"UPDATE users SET name = {id} WHERE id = 1\";
        ctx.Database.ExecuteSqlRawAsync(q);

        Debugger.Break();
        Debugger.Launch();

        var tvp = new TokenValidationParameters
        {
            ValidateIssuerSigningKey = false,
            RequireSignedTokens = false
        };

        services.AddCors(o => o.AddPolicy(\"bad\", p => p.AllowAnyOrigin().AllowCredentials()));
        services.AddCors(o => o.AddPolicy(\"bad2\", p => p.WithOrigins(\"*\").AllowCredentials()));
    }

    public void Safe(DbContext ctx, string id)
    {
        Process.Start(\"git\");
        ctx.Database.ExecuteSqlInterpolated($\"SELECT * FROM users WHERE id = {id}\");
        ctx.Users.FromSqlInterpolated($\"SELECT * FROM users WHERE id = {id}\");
        ctx.Database.ExecuteSqlRaw($\"SELECT * FROM {Table}\");
        services.AddCors(o => o.AddPolicy(\"ok\", p => p.WithOrigins(\"https://app.example.com\").AllowCredentials()));
    }

    [Fact]
    public void TestSuppressed()
    {
        Debugger.Break();
        Process.Start(user);
    }
}
",
    );

    let rep = analyze(repo.path(), &DiffTarget::WorkingTree).expect("analyze");
    let count = |rule: &str| -> usize {
        rep.findings
            .iter()
            .filter(|f| f.path == "src/Bad.cs" && f.rule_id == rule)
            .count()
    };

    assert_eq!(count("tls-verification-disabled"), 3, "{:#?}", rep.findings);
    assert_eq!(count("command-injection-added"), 3, "{:#?}", rep.findings);
    assert_eq!(count("sql-interpolation-added"), 4, "{:#?}", rep.findings);
    assert_eq!(count("debug-artifact-added"), 2, "{:#?}", rep.findings);
    assert_eq!(count("auth-bypass-added"), 3, "{:#?}", rep.findings);
    assert_eq!(count("cors-wildcard-credentials"), 2, "{:#?}", rep.findings);
}

#[test]
fn v02b_ruby_six_rules_recall_and_fp_traps() {
    let repo = init_repo();
    write_file(repo.path(), "README.md", "# test\n");
    commit_all(repo.path(), "base");

    write_file(
        repo.path(),
        "app/bad.rb",
        "\
class UsersController
  skip_before_action :verify_authenticity_token

  TABLE = 'users'

  def bad_all(user, id, tok)
    http.verify_mode = OpenSSL::SSL::VERIFY_NONE
    Faraday.get('https://x', verify: false)
    Client.new(ssl_verify: false)

    system(\"ls #{user}\")
    exec(user)
    Open3.capture3(\"cat #{user}\")
    `echo #{user}`
    %x{ls #{user}}

    User.find_by_sql(\"SELECT * FROM users WHERE id = #{id}\")
    conn.execute('DELETE FROM users WHERE id = ' + id)
    q = \"UPDATE users SET name = #{id} WHERE id = 1\"
    Arel.sql(q)
    User.where(\"name = '#{id}'\")

    binding.pry
    binding.irb
    byebug
    debugger

    JWT.decode(tok, nil, false)
  end

  def safe(user, id)
    system('ls', user)
    system('git status')
    `git rev-parse HEAD`
    User.where('id = ?', id)
    User.where(id: id)
    User.find_by_sql(\"SELECT * FROM #{TABLE}\")
  end
end
",
    );
    write_file(
        repo.path(),
        "config/cors.rb",
        "\
Rails.application.config.middleware.insert_before 0, Rack::Cors do
  allow do
    origins '*'
    resource '*', headers: :any, methods: :any, credentials: true
  end
end
",
    );
    write_file(
        repo.path(),
        "spec/bad_spec.rb",
        "\
describe 'x' do
  it 'ignores debug in spec' do
    binding.pry
    system(\"ls #{user}\")
  end
end
",
    );

    let rep = analyze(repo.path(), &DiffTarget::WorkingTree).expect("analyze");
    let count = |path: &str, rule: &str| -> usize {
        rep.findings
            .iter()
            .filter(|f| f.path == path && f.rule_id == rule)
            .count()
    };

    assert_eq!(
        count("app/bad.rb", "tls-verification-disabled"),
        3,
        "{:#?}",
        rep.findings
    );
    assert_eq!(
        count("app/bad.rb", "command-injection-added"),
        5,
        "{:#?}",
        rep.findings
    );
    assert_eq!(
        count("app/bad.rb", "sql-interpolation-added"),
        4,
        "{:#?}",
        rep.findings
    );
    assert_eq!(
        count("app/bad.rb", "debug-artifact-added"),
        4,
        "{:#?}",
        rep.findings
    );
    assert_eq!(
        count("app/bad.rb", "auth-bypass-added"),
        2,
        "{:#?}",
        rep.findings
    );
    assert_eq!(
        count("config/cors.rb", "cors-wildcard-credentials"),
        1,
        "{:#?}",
        rep.findings
    );
    assert_eq!(
        count("spec/bad_spec.rb", "debug-artifact-added"),
        0,
        "{:#?}",
        rep.findings
    );
    assert_eq!(
        count("spec/bad_spec.rb", "command-injection-added"),
        0,
        "{:#?}",
        rep.findings
    );
}

#[test]
fn v02b_c_cpp_rules_recall_and_fp_traps() {
    let repo = init_repo();
    write_file(repo.path(), "README.md", "# test\n");
    commit_all(repo.path(), "base");

    write_file(
        repo.path(),
        "src/bad.c",
        "\
void bad_all(CURL *curl, SSL_CTX *ctx, sqlite3 *db, const char *user, const char *id) {
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 0);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);

    system(user);
    popen(user, \"r\");

    char sql[256];
    snprintf(sql, sizeof(sql), \"SELECT * FROM users WHERE id = %s\", id);
    sqlite3_exec(db, sql, NULL, NULL, NULL);

    __debugbreak();
    raise(SIGTRAP);
}

void safe(sqlite3 *db) {
    system(\"clear\");
    const char *cmd = \"git status\";
    system(cmd);
    sqlite3_stmt *stmt = NULL;
    sqlite3_prepare_v2(db, \"SELECT * FROM users WHERE id = ?\", -1, &stmt, NULL);
}
",
    );
    write_file(
        repo.path(),
        "src/bad.cpp",
        "\
void bad_cpp(PGconn *conn, MYSQL *mysql, const std::string& id) {
    std::string q = std::format(\"SELECT * FROM users WHERE id = {}\", id);
    PQexec(conn, q.c_str());
    mysql_query(mysql, (\"DELETE FROM users WHERE id = \" + id).c_str());
}

TEST(DebugSuite, SuppressedInGTest) {
    __debugbreak();
    raise(SIGTRAP);
}
",
    );

    let rep = analyze(repo.path(), &DiffTarget::WorkingTree).expect("analyze");
    let count = |path: &str, rule: &str| -> usize {
        rep.findings
            .iter()
            .filter(|f| f.path == path && f.rule_id == rule)
            .count()
    };

    assert_eq!(
        count("src/bad.c", "tls-verification-disabled"),
        3,
        "{:#?}",
        rep.findings
    );
    assert_eq!(
        count("src/bad.c", "command-injection-added"),
        2,
        "{:#?}",
        rep.findings
    );
    assert_eq!(
        count("src/bad.c", "sql-interpolation-added"),
        1,
        "{:#?}",
        rep.findings
    );
    assert_eq!(
        count("src/bad.c", "debug-artifact-added"),
        2,
        "{:#?}",
        rep.findings
    );
    assert_eq!(
        count("src/bad.cpp", "sql-interpolation-added"),
        2,
        "{:#?}",
        rep.findings
    );
    assert_eq!(
        count("src/bad.cpp", "debug-artifact-added"),
        0,
        "{:#?}",
        rep.findings
    );
}

#[test]
fn unsafe_html_sink_recall_and_fp_traps() {
    let repo = init_repo();
    write_file(repo.path(), "README.md", "seed\n");
    commit_all(repo.path(), "init");

    // TS / TSX positives + negatives
    write_file(
        repo.path(),
        "src/view.tsx",
        "\
import DOMPurify from 'dompurify';

export function BadView({ html, el }: { html: string; el: HTMLElement }) {
    el.innerHTML = html;
    el.outerHTML = `<span>${html}</span>`;
    document.write(html);
    return <div dangerouslySetInnerHTML={{ __html: html }} />;
}

export function GoodView({ schema, raw, el }: { schema: object; raw: string; el: HTMLElement }) {
    const clean = DOMPurify.sanitize(raw);
    el.innerHTML = clean;
    el.innerHTML = '<b>static</b>';
    el.outerHTML = `<b>no interpolation</b>`;
    document.write('plain');
    const jsonLd = JSON.stringify(schema).replace(/</g, '\\\\u003c');
    return (
        <div>
            <script type=\"application/ld+json\" dangerouslySetInnerHTML={{ __html: jsonLd }} />
            <div dangerouslySetInnerHTML={{ __html: clean }} />
            <div dangerouslySetInnerHTML={{ __html: '<p>literal</p>' }} />
            <div dangerouslySetInnerHTML={{ __html: `<span>static</span>` }} />
        </div>
    );
}
",
    );
    write_file(
        repo.path(),
        "src/view.test.tsx",
        "\
export function testRender(html: string, el: HTMLElement) {
    el.innerHTML = html;
    return <div dangerouslySetInnerHTML={{ __html: html }} />;
}
",
    );

    // Python positives + negatives
    write_file(
        repo.path(),
        "app/render.py",
        "\
import bleach
from markupsafe import Markup
from django.utils.safestring import mark_safe

def bad_render(user_html: str):
    a = mark_safe(user_html)
    b = Markup(f'<div>{user_html}</div>')
    return a + b

def good_render(user_html: str):
    static = '<p>safe</p>'
    clean = bleach.clean(user_html)
    return mark_safe(static) + mark_safe(clean) + Markup(bleach.clean(user_html)) + mark_safe('ok')
",
    );

    // Go positives + negatives
    write_file(
        repo.path(),
        "pkg/render.go",
        "\
package pkg

import (
    \"html/template\"
    \"github.com/microcosm-cc/bluemonday\"
)

func BadRender(user string) (template.HTML, template.JS, template.HTMLAttr) {
    return template.HTML(user), template.JS(user), template.HTMLAttr(user)
}

func GoodRender(user string) template.HTML {
    static := \"<b>ok</b>\"
    p := bluemonday.UGCPolicy()
    clean := p.Sanitize(user)
    _ = template.HTML(static)
    _ = template.HTML(\"<b>lit</b>\")
    _ = template.HTML(bluemonday.UGCPolicy().Sanitize(user))
    return template.HTML(clean)
}
",
    );

    // Ruby positives + negatives
    write_file(
        repo.path(),
        "app/helpers/render.rb",
        "\
def bad_render(user_html)
    a = user_html.html_safe
    b = raw(user_html)
    a + b
end

def good_render(user_html)
    a = \"<b>static</b>\".html_safe
    b = sanitize(user_html).html_safe
    c = ERB::Util.html_escape(user_html).html_safe
    d = CGI.escapeHTML(user_html).html_safe
    e = raw(\"<span>ok</span>\")
    f = raw(sanitize(user_html))
    a + b + c + d + e + f
end
",
    );

    let rep = analyze(repo.path(), &DiffTarget::WorkingTree).expect("analyze");
    let hits = |path: &str| -> Vec<&Finding> {
        rep.findings
            .iter()
            .filter(|f| f.path == path && f.rule_id == "unsafe-html-sink-added")
            .collect()
    };

    for path in [
        "src/view.tsx",
        "app/render.py",
        "pkg/render.go",
        "app/helpers/render.rb",
    ] {
        for f in hits(path) {
            assert_eq!(f.severity, Severity::Medium, "{f:?}");
            assert_eq!(f.kind, FindingKind::Signal, "{f:?}");
        }
    }

    assert_eq!(hits("src/view.tsx").len(), 4, "{:#?}", rep.findings);
    assert_eq!(hits("src/view.test.tsx").len(), 0, "{:#?}", rep.findings);
    assert_eq!(hits("app/render.py").len(), 2, "{:#?}", rep.findings);
    assert_eq!(hits("pkg/render.go").len(), 3, "{:#?}", rep.findings);
    assert_eq!(
        hits("app/helpers/render.rb").len(),
        2,
        "{:#?}",
        rep.findings
    );
}

#[test]
fn blocking_call_in_async_recall_and_fp_traps() {
    let repo = init_repo();
    write_file(repo.path(), "README.md", "seed\n");
    commit_all(repo.path(), "init");

    write_file(
        repo.path(),
        "app/worker.py",
        "\
import asyncio
import time
import requests

async def bad_handler(url: str):
    time.sleep(1)
    return requests.get(url)

def sync_handler(url: str):
    time.sleep(1)
    return requests.get(url)

async def good_offloaded(url: str):
    await asyncio.to_thread(time.sleep, 1)
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(None, requests.get, url)
",
    );

    write_file(
        repo.path(),
        "src/worker.rs",
        "\
use std::time::Duration;

pub async fn bad_async() {
    std::thread::sleep(Duration::from_millis(10));
    let _ = std::fs::read_to_string(\"a.txt\");
}

pub fn sync_ok() {
    std::thread::sleep(Duration::from_millis(10));
    let _ = std::fs::read_to_string(\"a.txt\");
}

pub async fn good_offloaded() {
    let _ = tokio::task::spawn_blocking(|| {
        std::thread::sleep(Duration::from_millis(10));
        std::fs::read_to_string(\"a.txt\")
    }).await;
}

#[cfg(test)]
mod tests {
    pub async fn test_blocking_ok() {
        std::thread::sleep(std::time::Duration::from_millis(1));
        let _ = std::fs::read_to_string(\"a.txt\");
    }
}
",
    );

    write_file(
        repo.path(),
        "src/worker.ts",
        "\
import fs from 'fs';
import { Worker } from 'worker_threads';

export async function badAsync(p: string) {
    return fs.readFileSync(p, 'utf8');
}

export function syncOk(p: string) {
    return fs.readFileSync(p, 'utf8');
}

export class Service {
    async badMethod(p: string) {
        return fs.writeFileSync(p, 'hi');
    }
}

export const badArrow = async (p: string) => fs.statSync(p);

export async function goodWorker() {
    return new Worker(() => fs.readFileSync('w.js', 'utf8'));
}
",
    );

    let rep = analyze(repo.path(), &DiffTarget::WorkingTree).expect("analyze");
    let hits = |path: &str| -> Vec<&Finding> {
        rep.findings
            .iter()
            .filter(|f| f.path == path && f.rule_id == "blocking-call-in-async")
            .collect()
    };

    for path in ["app/worker.py", "src/worker.rs", "src/worker.ts"] {
        for f in hits(path) {
            assert_eq!(f.severity, Severity::Medium, "{f:?}");
            assert_eq!(f.kind, FindingKind::Signal, "{f:?}");
        }
    }

    assert_eq!(hits("app/worker.py").len(), 2, "{:#?}", rep.findings);
    assert_eq!(hits("src/worker.rs").len(), 2, "{:#?}", rep.findings);
    assert_eq!(hits("src/worker.ts").len(), 3, "{:#?}", rep.findings);
}

#[test]
fn auth_guard_removed_recall_and_fp_traps() {
    let repo = init_repo();

    // Base state with protected endpoints + one pre-existing unprotected method.
    write_file(
        repo.path(),
        "app/views.py",
        "\
@login_required
def admin_panel(req):
    return 'secret'

def get_items(user=Depends(get_current_user)):
    return [user.id]

@require_auth
def replaced_guard(req):
    return 'ok'

def public_health():
    return 'healthy'
",
    );
    write_file(
        repo.path(),
        "app/hoisted.py",
        "\
class AdminView:
    @login_required
    def delete(self):
        return 'deleted'
",
    );
    write_file(
        repo.path(),
        "src/admin.controller.ts",
        "\
export class AdminController {
    @UseGuards(AuthGuard)
    remove(id: string) {
        return id;
    }
}
",
    );
    write_file(
        repo.path(),
        "src/AdminController.cs",
        "\
public class AdminController {
    [Authorize]
    public string Delete(int id) {
        return id.ToString();
    }
}
",
    );
    write_file(
        repo.path(),
        "src/AdminController.java",
        "\
public class AdminController {
    @PreAuthorize(\"hasRole('ADMIN')\")
    public String delete(int id) {
        return \"ok\";
    }
}
",
    );
    commit_all(repo.path(), "base");

    // Modified state: remove guards, substitute one, hoist one, edit unprotected one.
    write_file(
        repo.path(),
        "app/views.py",
        "\
def admin_panel(req):
    return 'secret'

def get_items():
    return []

@require_admin
def replaced_guard(req):
    return 'ok'

def public_health():
    return 'very healthy'
",
    );
    write_file(
        repo.path(),
        "app/hoisted.py",
        "\
@login_required
class AdminView:
    def delete(self):
        return 'deleted'
",
    );
    write_file(
        repo.path(),
        "src/admin.controller.ts",
        "\
export class AdminController {
    remove(id: string) {
        return id;
    }
}
",
    );
    write_file(
        repo.path(),
        "src/AdminController.cs",
        "\
public class AdminController {
    public string Delete(int id) {
        return id.ToString();
    }
}
",
    );
    write_file(
        repo.path(),
        "src/AdminController.java",
        "\
public class AdminController {
    public String delete(int id) {
        return \"ok\";
    }
}
",
    );

    let rep = analyze(repo.path(), &DiffTarget::WorkingTree).expect("analyze");
    let hits = |path: &str| -> Vec<&Finding> {
        rep.findings
            .iter()
            .filter(|f| f.path == path && f.rule_id == "auth-guard-removed")
            .collect()
    };

    for path in [
        "app/views.py",
        "src/admin.controller.ts",
        "src/AdminController.cs",
        "src/AdminController.java",
    ] {
        let hs = hits(path);
        assert!(
            !hs.is_empty(),
            "expected finding in {path}: {:#?}",
            rep.findings
        );
        for f in hs {
            assert_eq!(f.severity, Severity::Medium, "{f:?}");
            assert_eq!(f.kind, FindingKind::Signal, "{f:?}");
        }
    }

    assert_eq!(hits("app/views.py").len(), 2, "{:#?}", rep.findings);
    assert_eq!(hits("app/hoisted.py").len(), 0, "{:#?}", rep.findings);
    assert_eq!(
        hits("src/admin.controller.ts").len(),
        1,
        "{:#?}",
        rep.findings
    );
    assert_eq!(
        hits("src/AdminController.cs").len(),
        1,
        "{:#?}",
        rep.findings
    );
    assert_eq!(
        hits("src/AdminController.java").len(),
        1,
        "{:#?}",
        rep.findings
    );
}

#[test]
fn import_boundary_violated_delta_only_and_config() {
    let repo = init_repo();

    // Pre-existing legacy imports must NOT fire (delta-only!).
    write_file(
        repo.path(),
        "src/web/routes/legacy.ts",
        "\
import { oldDb } from '../../infra/db';
export const v = oldDb;
",
    );
    write_file(
        repo.path(),
        "src/api/handler.py",
        "\
from .local import helper
def handle():
    return helper()
",
    );
    write_file(
        repo.path(),
        "src/api/handler.rs",
        "\
pub fn handle() -> i32 { 1 }
",
    );
    commit_all(repo.path(), "base");

    // Add violating imports, one allowed import, one ignored import, and touch legacy file.
    write_file(
        repo.path(),
        "src/web/routes/legacy.ts",
        "\
import { oldDb } from '../../infra/db';
import { pub } from '../../infra/public/client';
// tovmek-ignore: import-boundary-violated
import { ignored } from '../../infra/secret';
export const v = [oldDb, pub, ignored];
",
    );
    write_file(
        repo.path(),
        "src/web/routes/new.ts",
        "\
import { db } from '../../infra/db';
export const x = db;
",
    );
    write_file(
        repo.path(),
        "src/api/handler.py",
        "\
from .local import helper
from ..infra import db
def handle():
    return helper() or db
",
    );
    write_file(
        repo.path(),
        "src/api/handler.rs",
        "\
use super::db;
pub fn handle() -> i32 { 1 }
",
    );

    // Without [[boundaries]], zero findings.
    let rep_no_cfg = analyze(repo.path(), &DiffTarget::WorkingTree).expect("analyze default");
    assert_eq!(
        rep_no_cfg
            .findings
            .iter()
            .filter(|f| f.rule_id == "import-boundary-violated")
            .count(),
        0,
        "{:#?}",
        rep_no_cfg.findings
    );

    // With [[boundaries]] in .tovmek.toml.
    let cfg = Config::parse_toml(
        r#"
[[boundaries]]
name = "no-direct-infra"
from = ["src/web/**", "src/api/**"]
deny = ["src/infra/**", "src/db/**"]
allow = ["src/infra/public/**"]
reason = "go through service layer"
"#,
    )
    .expect("parse config");
    let rep = analyze_with_config(repo.path(), &DiffTarget::WorkingTree, &cfg)
        .expect("analyze with config");
    let hits: Vec<&Finding> = rep
        .findings
        .iter()
        .filter(|f| f.rule_id == "import-boundary-violated")
        .collect();

    assert_eq!(hits.len(), 3, "{hits:#?}");
    for f in &hits {
        assert_eq!(f.severity, Severity::High, "{f:?}");
        assert_eq!(f.kind, FindingKind::Alert, "{f:?}");
        assert!(f.message.contains("go through service layer"), "{f:?}");
    }
    let hit_paths: Vec<&str> = hits.iter().map(|f| f.path.as_str()).collect();
    assert!(
        hit_paths.contains(&"src/web/routes/new.ts"),
        "{hit_paths:?}"
    );
    assert!(hit_paths.contains(&"src/api/handler.py"), "{hit_paths:?}");
    assert!(hit_paths.contains(&"src/api/handler.rs"), "{hit_paths:?}");
    assert!(
        !hit_paths.contains(&"src/web/routes/legacy.ts"),
        "legacy/allowed/ignored imports must not fire: {hit_paths:?}"
    );
}

#[test]
fn verify_false_scoped_to_http_clients_and_cert_none_comparison() {
    let repo = init_repo();
    write_file(
        repo.path(),
        "app/tls.py",
        "\
import ssl
import requests
import httpx

def safe_checks(tok, ctx):
    parse_token(tok, verify=False)
    if ctx.verify_mode == ssl.CERT_NONE:
        raise ValueError('insecure')
    if ctx.verify_mode is ssl.CERT_NONE:
        return False

def bad_checks(url, ctx):
    requests.get(url, verify=False)
    httpx.Client(verify=False)
    ctx.verify_mode = ssl.CERT_NONE
",
    );
    write_file(
        repo.path(),
        "app/tls.php",
        "\
<?php
function safeOpts() {
    $cfg = ['verify' => false];
    return $cfg;
}
function badOpts($url, $client) {
    $a = new GuzzleHttp\\Client(['verify' => false]);
    $b = Http::withOptions(['verify' => false])->get($url);
    $c = $client->request('GET', $url, ['verify' => false]);
    return [$a, $b, $c];
}
",
    );
    write_file(
        repo.path(),
        "app/tls.rb",
        "\
class TlsCheck
  def safe_opts
    opts = { verify: false }
    other = { ssl_verify: false }
    [opts, other]
  end

  def bad_opts(url)
    HTTParty.get(url, verify: false)
    Faraday.new(url, ssl: { verify: false })
  end
end
",
    );

    let rep = analyze(repo.path(), &DiffTarget::WorkingTree).expect("analyze");
    let count = |path: &str| -> usize {
        rep.findings
            .iter()
            .filter(|f| f.path == path && f.rule_id == "tls-verification-disabled")
            .count()
    };
    assert_eq!(count("app/tls.py"), 3, "{:#?}", rep.findings);
    assert_eq!(count("app/tls.php"), 3, "{:#?}", rep.findings);
    assert_eq!(count("app/tls.rb"), 2, "{:#?}", rep.findings);
}

#[test]
fn unsafe_html_json_ld_and_sanitizer_propagation() {
    let repo = init_repo();
    write_file(
        repo.path(),
        "src/seo.tsx",
        "\
import { sanitizeHtml } from './sanitize';

export function BadJson({ userObj, el }: { userObj: object; el: HTMLElement }) {
    el.innerHTML = JSON.stringify(userObj);
    return <div dangerouslySetInnerHTML={{ __html: JSON.stringify(userObj) }} />;
}

export function GoodJsonLdAndSanitize({ data, body }: { data: object; body: string | null }) {
    const clean = body
        ? sanitizeHtml(body, { directional: true }).replace(/x/g, '$1')
        : null;
    const rawJson = JSON.stringify(data);
    return (
        <div>
            <script type=\"application/ld+json\" dangerouslySetInnerHTML={{ __html: serializeJsonLd(data) }} />
            <script type=\"application/ld+json\" dangerouslySetInnerHTML={{ __html: serializeJsonLd(data).replace(/</g, '\\\\u003c') }} />
            <script type=\"application/ld+json\" dangerouslySetInnerHTML={{ __html: rawJson }} />
            <div dangerouslySetInnerHTML={{ __html: clean }} />
        </div>
    );
}
",
    );
    write_file(
        repo.path(),
        "src/legal.tsx",
        "\
import { sanitizeHtml } from './sanitize';

export function Legal({ body }: { body: string | null }) {
    const sanitizedBody = body
        ? sanitizeHtml(body, { directional: true }).replace(/xmlns/g, '$1')
        : null;
    return <div dangerouslySetInnerHTML={{ __html: sanitizedBody }} />;
}
",
    );

    let rep = analyze(repo.path(), &DiffTarget::WorkingTree).expect("analyze");
    let hits = |path: &str| -> Vec<&Finding> {
        rep.findings
            .iter()
            .filter(|f| f.path == path && f.rule_id == "unsafe-html-sink-added")
            .collect()
    };
    assert_eq!(hits("src/seo.tsx").len(), 3, "{:#?}", rep.findings);
    assert_eq!(hits("src/legal.tsx").len(), 0, "{:#?}", rep.findings);
}

#[test]
fn class_auth_guard_hoist_does_not_suppress_sibling_class() {
    let repo = init_repo();
    write_file(
        repo.path(),
        "src/controllers.ts",
        "\
export class AdminController {
    @UseGuards(AuthGuard)
    remove(id: string) {
        return id;
    }
}

export class PublicController {
    @UseGuards(AuthGuard)
    remove(id: string) {
        return id;
    }
}
",
    );
    write_file(
        repo.path(),
        "app/controllers.py",
        "\
class AdminView:
    @login_required
    def delete(self):
        return 'admin'

class SiblingView:
    @login_required
    def delete(self):
        return 'sibling'
",
    );
    write_file(
        repo.path(),
        "src/Controllers.cs",
        "\
public class AdminController {
    [Authorize]
    public string Delete() => \"admin\";
}

public class SiblingController {
    [Authorize]
    public string Delete() => \"sibling\";
}
",
    );
    write_file(
        repo.path(),
        "src/Controllers.java",
        "\
public class AdminController {
    @PreAuthorize(\"hasRole('ADMIN')\")
    public String delete() { return \"admin\"; }
}

public class SiblingController {
    @PreAuthorize(\"hasRole('ADMIN')\")
    public String delete() { return \"sibling\"; }
}
",
    );
    commit_all(repo.path(), "base");

    write_file(
        repo.path(),
        "src/controllers.ts",
        "\
@UseGuards(AuthGuard)
export class AdminController {
    remove(id: string) {
        return id;
    }
}

export class PublicController {
    remove(id: string) {
        return id;
    }
}
",
    );
    write_file(
        repo.path(),
        "app/controllers.py",
        "\
@login_required
class AdminView:
    def delete(self):
        return 'admin'

class SiblingView:
    def delete(self):
        return 'sibling'
",
    );
    write_file(
        repo.path(),
        "src/Controllers.cs",
        "\
[Authorize]
public class AdminController {
    public string Delete() => \"admin\";
}

public class SiblingController {
    public string Delete() => \"sibling\";
}
",
    );
    write_file(
        repo.path(),
        "src/Controllers.java",
        "\
@PreAuthorize(\"hasRole('ADMIN')\")
public class AdminController {
    public String delete() { return \"admin\"; }
}

public class SiblingController {
    public String delete() { return \"sibling\"; }
}
",
    );

    let rep = analyze(repo.path(), &DiffTarget::WorkingTree).expect("analyze");
    for path in [
        "src/controllers.ts",
        "app/controllers.py",
        "src/Controllers.cs",
        "src/Controllers.java",
    ] {
        let hs: Vec<&Finding> = rep
            .findings
            .iter()
            .filter(|f| f.path == path && f.rule_id == "auth-guard-removed")
            .collect();
        assert_eq!(hs.len(), 1, "expected 1 sibling hit in {path}: {hs:#?}");
    }

    // Group routing: auth-guard-removed-only file must route to ReviewBucket::Behavioral.
    let ts_group = rep
        .groups
        .iter()
        .find(|g| g.file_paths.iter().any(|p| p == "src/controllers.ts"))
        .expect("ts group");
    assert_eq!(ts_group.bucket, ReviewBucket::Behavioral);
    assert!(
        ts_group
            .reason_tags
            .iter()
            .any(|t| t == "behavioral-signal"),
        "{:?}",
        ts_group.reason_tags
    );
}

#[test]
fn sql_drop_constraints_safe_and_orm_drops_caught() {
    let sql = "\
ALTER TABLE orders DROP FOREIGN KEY fk_user;
ALTER TABLE orders DROP UNIQUE uq_code;
ALTER TABLE orders DROP CHECK chk_total;
ALTER TABLE orders DROP EXCLUDE ex_range;
ALTER TABLE orders DROP SPATIAL INDEX sp_idx;
ALTER TABLE orders DROP FULLTEXT ft_idx;
";
    let findings = eval_raw(
        "migrations/002.sql",
        FileTier::Migration,
        Some(""),
        Some(sql),
    );
    assert!(
        !findings
            .iter()
            .any(|f| f.rule_id == "destructive-sql-migration"),
        "{findings:#?}"
    );

    let orm = "\
removeColumn('users', 'legacy')
migrations.DeleteModel('OldModel')
migrations.RemoveField('user', 'phone')
";
    let orm_findings = eval_raw(
        "migrations/003.py",
        FileTier::Migration,
        Some(""),
        Some(orm),
    );
    assert_eq!(
        orm_findings
            .iter()
            .filter(|f| f.rule_id == "destructive-sql-migration")
            .count(),
        3,
        "{orm_findings:#?}"
    );
}

#[test]
fn rust_named_format_arg_and_ts_sql_prose_and_assign() {
    let repo = init_repo();
    write_file(
        repo.path(),
        "src/db.rs",
        "\
const SAFE: &str = \"active\";
pub fn bad_named(conn: &Db, user_input: &str) {
    let id = \"1\";
    let q = format!(\"SELECT * FROM users WHERE id = {id}\", id = user_input);
    conn.execute(&q);
}
pub fn good_named(conn: &Db) {
    let q = format!(\"SELECT * FROM users WHERE status = {status}\", status = SAFE);
    conn.execute(&q);
}
",
    );
    write_file(
        repo.path(),
        "src/prose.ts",
        "\
export function notSql(name: string, source: string, n: number) {
    const a = `Please update ${name} from ${source}`;
    const b = `Total values_count=${n}`;
    return a + b;
}

export function reassignedSafe(db: any, userInput: string) {
    let q = userInput;
    q = 'SELECT 1';
    return db.query(q);
}
",
    );

    let rep = analyze(repo.path(), &DiffTarget::WorkingTree).expect("analyze");
    let sql_hits = |path: &str| -> Vec<&Finding> {
        rep.findings
            .iter()
            .filter(|f| f.path == path && f.rule_id == "sql-interpolation-added")
            .collect()
    };
    assert_eq!(sql_hits("src/db.rs").len(), 1, "{:#?}", rep.findings);
    assert_eq!(sql_hits("src/prose.ts").len(), 0, "{:#?}", rep.findings);
}

#[test]
fn ci_gate_command_head_quotes_and_exit_zero() {
    let new_wf = "\
steps:
  - run: echo \"pytest failed\" || true
  - run: echo \"pytest || true\"
  - run: grep eslint log.txt || true
  - run: which ruff || true
  - run: pytest || exit 0
  - run: CI=1 npx eslint src || true
  - run: uv run pytest || true
  - run: poetry run mypy src || true
  - run: bundle exec rspec || true
  - run: python3 -m pytest || true
  - run: vendor/bin/phpunit || true
";
    let findings = eval_raw(
        ".github/workflows/ci.yml",
        FileTier::Ci,
        Some("steps:\n"),
        Some(new_wf),
    );
    let hits: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.rule_id == "ci-gate-weakened")
        .collect();
    assert_eq!(hits.len(), 7, "{hits:#?}");
}

#[test]
fn async_offload_eager_args_and_fs_receiver_precision() {
    let repo = init_repo();
    write_file(
        repo.path(),
        "app/eager.py",
        "\
import asyncio
import requests

async def bad_eager(fn, url):
    await asyncio.to_thread(fn, requests.get(url))

async def good_lambda(url):
    await asyncio.to_thread(lambda: requests.get(url))
",
    );
    write_file(
        repo.path(),
        "src/eager.ts",
        "\
import fs from 'fs';
import { Worker } from 'worker_threads';

export async function badEager(p: string, f: string) {
    return new Worker(p, { env: fs.readFileSync(f, 'utf8') });
}

export async function goodPrefs(prefs: any, k: string) {
    return prefs.existsSync(k);
}
",
    );

    let rep = analyze(repo.path(), &DiffTarget::WorkingTree).expect("analyze");
    let count = |path: &str| -> usize {
        rep.findings
            .iter()
            .filter(|f| f.path == path && f.rule_id == "blocking-call-in-async")
            .count()
    };
    assert_eq!(count("app/eager.py"), 1, "{:#?}", rep.findings);
    assert_eq!(count("src/eager.ts"), 1, "{:#?}", rep.findings);
}

#[test]
fn workspace_crate_boundary_and_sqlalchemy_dsn() {
    let repo = init_repo();
    write_file(
        repo.path(),
        "crates/api/src/handler.rs",
        "\
use crate::db;
pub fn handle() {}
",
    );
    let cfg = Config::parse_toml(
        r#"
[[boundaries]]
name = "api-no-db"
from = ["crates/api/**"]
deny = ["crates/api/src/db"]
"#,
    )
    .expect("cfg");
    let rep = analyze_with_config(repo.path(), &DiffTarget::WorkingTree, &cfg).expect("analyze");
    assert!(
        rep.findings
            .iter()
            .any(|f| f.path == "crates/api/src/handler.rs"
                && f.rule_id == "import-boundary-violated"),
        "{:#?}",
        rep.findings
    );

    let dsns = "\
URL1 = \"postgresql+asyncpg://admin:r3alP@ss99w0rd@db.acme.io/app\"
URL2 = \"postgresql+psycopg2://admin:r3alP@ss99w0rd@db.acme.io/app\"
URL3 = \"mysql+pymysql://admin:r3alP@ss99w0rd@db.acme.io/app\"
URL4 = \"mysql+aiomysql://admin:r3alP@ss99w0rd@db.acme.io/app\"
";
    let secret_hits = eval_raw("config/db.py", FileTier::Config, Some(""), Some(dsns));
    assert_eq!(
        secret_hits
            .iter()
            .filter(|f| f.rule_id == "verified-secret")
            .count(),
        4,
        "{secret_hits:#?}"
    );
}

#[test]
fn qa_round1_gitlab_ci_py_aliases_php_attr_sql_and_ts_nullish() {
    // 1. GitLab CI script list items + `cargo +toolchain test` + `pnpm run test` / `bun test`.
    let gitlab = "\
test:
  script:
    - pytest || true
    - cargo +nightly test || true
    - pnpm run test || true
    - bun test || exit 0
    - rm -rf tmp || true
";
    let ci_hits = eval_raw(".gitlab-ci.yml", FileTier::Ci, Some(""), Some(gitlab));
    assert_eq!(
        ci_hits
            .iter()
            .filter(|f| f.rule_id == "ci-gate-weakened")
            .count(),
        4,
        "{ci_hits:#?}"
    );

    // 2. Multi-table DROP TABLE / TRUNCATE (temp table + real table) + SQL backslash escape `\'`.
    let sql = "\
CREATE TEMP TABLE tmp_stage (id INT);
DROP TABLE tmp_stage, users;
TRUNCATE TABLE tmp_stage, orders;
SET @note = 'it\\'s; DROP TABLE should_not_fire;';
";
    let sql_hits = eval_raw(
        "migrations/010.sql",
        FileTier::Migration,
        Some(""),
        Some(sql),
    );
    let sql_msgs: Vec<&str> = sql_hits
        .iter()
        .filter(|f| f.rule_id == "destructive-sql-migration")
        .map(|f| f.message.as_str())
        .collect();
    assert_eq!(sql_msgs.len(), 2, "{sql_msgs:#?}");
    assert!(
        sql_msgs.iter().any(|m| m.contains("`users`")),
        "{sql_msgs:#?}"
    );
    assert!(
        sql_msgs.iter().any(|m| m.contains("`orders`")),
        "{sql_msgs:#?}"
    );

    // 3. ESM `export const down = async () => {}` masked + string literal `dropTable()` ignored.
    let esm_mig = "\
export const up = async (knex: any) => {
  console.log('do not call dropTable(users) in up');
  await knex.schema.createTable('items', () => {});
};
export const down = async (knex: any) => {
  await knex.schema.dropTable('items');
};
";
    let esm_hits = eval_raw(
        "migrations/011_esm.ts",
        FileTier::Migration,
        Some(""),
        Some(esm_mig),
    );
    assert!(
        !esm_hits
            .iter()
            .any(|f| f.rule_id == "destructive-sql-migration"),
        "{esm_hits:#?}"
    );

    // 4. Python aliased imports (`import subprocess as sp`, `from os import system`, `from time import sleep`),
    //    PHP 8 `#[Authorize]` removal, and TS `clean ?? ''` nullish coalescing.
    let repo = init_repo();
    write_file(
        repo.path(),
        "src/UserController.php",
        "<?php\nclass UserController {\n  #[Authorize]\n  public function destroy($id) { return $id; }\n}\n",
    );
    git(repo.path(), &["add", "-A"]);
    git(repo.path(), &["commit", "-q", "-m", "base"]);

    write_file(
        repo.path(),
        "src/UserController.php",
        "<?php\nclass UserController {\n  public function destroy($id) { return $id; }\n}\n",
    );
    write_file(
        repo.path(),
        "src/aliases.py",
        "\
import subprocess as sp
from os import system
from time import sleep
import requests as req

async def bad(user_input):
    sp.run(f'echo {user_input}', shell=True)
    system(user_input)
    sleep(1)
    req.get('https://api.example.org', verify=False)
",
    );
    write_file(
        repo.path(),
        "src/nullish.tsx",
        "\
export function SafeView({ raw }: { raw?: string }) {
  const clean = raw ? DOMPurify.sanitize(raw).replace(/x/g, 'y') : null;
  return <div dangerouslySetInnerHTML={{ __html: clean ?? '' }} />;
}
",
    );

    let rep = analyze(repo.path(), &DiffTarget::WorkingTree).expect("analyze");
    assert!(
        rep.findings
            .iter()
            .any(|f| f.path == "src/UserController.php" && f.rule_id == "auth-guard-removed"),
        "{:#?}",
        rep.findings
    );
    assert_eq!(
        rep.findings
            .iter()
            .filter(|f| f.path == "src/aliases.py" && f.rule_id == "command-injection-added")
            .count(),
        2,
        "{:#?}",
        rep.findings
    );
    assert!(
        rep.findings
            .iter()
            .any(|f| f.path == "src/aliases.py" && f.rule_id == "blocking-call-in-async"),
        "{:#?}",
        rep.findings
    );
    assert!(
        rep.findings
            .iter()
            .any(|f| f.path == "src/aliases.py" && f.rule_id == "tls-verification-disabled"),
        "{:#?}",
        rep.findings
    );
    assert!(
        !rep.findings
            .iter()
            .any(|f| f.path == "src/nullish.tsx" && f.rule_id == "unsafe-html-sink-added"),
        "{:#?}",
        rep.findings
    );
}

#[test]
fn qa_round2_php_array_proc_open_rails_drop_ts_exec_alias_and_py_session_var() {
    // 1. Rails paren-free `drop_table :users` caught in `up`, masked in `down`.
    let rails_mig = "\
class DropLegacy < ActiveRecord::Migration[7.0]
  def up
    drop_table :legacy_users
    remove_column :orders, :old_col
  end
  def down
    drop_table :rollback_only
  end
end
";
    let rb_hits = eval_raw(
        "migrations/012_rails.rb",
        FileTier::Migration,
        Some(""),
        Some(rails_mig),
    );
    assert_eq!(
        rb_hits
            .iter()
            .filter(|f| f.rule_id == "destructive-sql-migration")
            .count(),
        2,
        "{rb_hits:#?}"
    );

    // 2. PHP 7.4+ `proc_open(['php', $arg], ...)` array argv is safe (bypasses shell); string `proc_open($cmd)` still caught.
    // 3. TS aliased `import { execSync as runShell } from 'node:child_process'` and CJS `{ exec: runExec }` caught.
    // 4. Python 1-hop `s = requests.Session(); s.get(url, verify=False)` and `with requests.Session() as s:` caught.
    let repo = init_repo();
    write_file(
        repo.path(),
        "src/supervisor.php",
        "\
<?php
function safe_spawn($role, $slot) {
    proc_open(['php', __DIR__ . '/child.php', $role, (string) $slot], [], $pipes);
}
function bad_spawn($arg) {
    proc_open('sh -c ' . $arg, [], $pipes);
}
",
    );
    write_file(
        repo.path(),
        "src/ts_aliases.ts",
        "\
import { execSync as runShell } from 'node:child_process';
const { exec: runExec } = require('child_process');
export function bad(arg: string) {
    runShell(`rm -rf ${arg}`);
    runExec('ls ' + arg);
    runShell('git status');
}
",
    );
    write_file(
        repo.path(),
        "src/py_session.py",
        "\
import requests

def bad(url):
    s = requests.Session()
    s.get(url, verify=False)
    with requests.Session() as sess:
        sess.post(url, verify=False)
",
    );

    let rep = analyze(repo.path(), &DiffTarget::WorkingTree).expect("analyze");
    assert_eq!(
        rep.findings
            .iter()
            .filter(|f| f.path == "src/supervisor.php" && f.rule_id == "command-injection-added")
            .count(),
        1,
        "{:#?}",
        rep.findings
    );
    assert_eq!(
        rep.findings
            .iter()
            .filter(|f| f.path == "src/ts_aliases.ts" && f.rule_id == "command-injection-added")
            .count(),
        2,
        "{:#?}",
        rep.findings
    );
    assert_eq!(
        rep.findings
            .iter()
            .filter(|f| f.path == "src/py_session.py" && f.rule_id == "tls-verification-disabled")
            .count(),
        2,
        "{:#?}",
        rep.findings
    );
}

#[test]
fn sarif_format_schema_levels_redaction_paths_empty_and_exit_codes() {
    // 1. Empty report produces valid SARIF 2.1.0 with results: [].
    let empty_report = ReviewReport {
        schema_version: 1,
        target: "worktree".to_string(),
        summary: ReportSummary::default(),
        coverage: CoverageSummary::default(),
        groups: Vec::new(),
        findings: Vec::new(),
        files: Vec::new(),
        timings: Timings::default(),
    };
    let empty_sarif_str = render_sarif(&empty_report);
    let empty_val: serde_json::Value = serde_json::from_str(&empty_sarif_str).expect("valid json");
    assert_eq!(empty_val["version"], SARIF_VERSION);
    assert_eq!(empty_val["$schema"], SARIF_SCHEMA_URI);
    assert_eq!(empty_val["runs"][0]["tool"]["driver"]["name"], "tovmek");
    assert_eq!(
        empty_val["runs"][0]["tool"]["driver"]["version"],
        env!("CARGO_PKG_VERSION")
    );
    assert_eq!(
        empty_val["runs"][0]["tool"]["driver"]["rules"]
            .as_array()
            .unwrap()
            .len(),
        33
    );
    assert_eq!(empty_val["runs"][0]["results"].as_array().unwrap().len(), 0);

    // 2. Unit check: severity mapping, forward-slash URI normalization, startLine clamping (>= 1).
    let synth = ReviewReport {
        schema_version: 1,
        target: "worktree".to_string(),
        summary: ReportSummary::default(),
        coverage: CoverageSummary::default(),
        groups: Vec::new(),
        findings: vec![
            Finding {
                rule_id: "debug-artifact-added",
                severity: Severity::High,
                kind: FindingKind::Alert,
                confidence: tovmek::rules::Confidence::High,
                path: r".\src\nested\app.ts".to_string(),
                line: Some(0),
                end_line: Some(0),
                symbol: None,
                message: "Debugger artifact added".to_string(),
                evidence: Some("debugger;".to_string()),
                suppression_hint: "tovmek-ignore: debug-artifact-added".to_string(),
                context: None,
            },
            Finding {
                rule_id: "sensitive-surface-touched",
                severity: Severity::Medium,
                kind: FindingKind::Signal,
                confidence: tovmek::rules::Confidence::Low,
                path: r"src\auth\policy.ts".to_string(),
                line: None,
                end_line: None,
                symbol: None,
                message: "Sensitive surface touched (auth)".to_string(),
                evidence: None,
                suppression_hint: "tovmek-ignore: sensitive-surface-touched".to_string(),
                context: None,
            },
            Finding {
                rule_id: "scope-outlier",
                severity: Severity::Info,
                kind: FindingKind::Signal,
                confidence: tovmek::rules::Confidence::Low,
                path: "other/util.ts".to_string(),
                line: None,
                end_line: None,
                symbol: None,
                message: "Isolated prod file".to_string(),
                evidence: None,
                suppression_hint: "tovmek-ignore: scope-outlier".to_string(),
                context: None,
            },
        ],
        files: Vec::new(),
        timings: Timings::default(),
    };
    let synth_val: serde_json::Value =
        serde_json::from_str(&render_sarif(&synth)).expect("valid sarif");
    let res = synth_val["runs"][0]["results"].as_array().unwrap();
    assert_eq!(res.len(), 3);
    assert_eq!(res[0]["ruleId"], "debug-artifact-added");
    assert_eq!(res[0]["level"], "error");
    assert_eq!(
        res[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "src/nested/app.ts"
    );
    assert_eq!(
        res[0]["locations"][0]["physicalLocation"]["region"]["startLine"],
        1
    );
    assert!(
        res[0]["locations"][0]["physicalLocation"]["region"]
            .get("endLine")
            .is_none()
    );
    assert_eq!(res[1]["level"], "warning");
    assert_eq!(
        res[1]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "src/auth/policy.ts"
    );
    assert!(
        res[1]["locations"][0]["physicalLocation"]
            .get("region")
            .is_none(),
        "line-less finding should omit SARIF region: {}",
        res[1]
    );
    assert_eq!(res[2]["level"], "note");

    // 3. End-to-end CLI check: secret redaction + `tovmek check --format sarif` exit codes.
    let repo = init_repo();
    write_file(repo.path(), "src/app.ts", "export const ok = 1;\n");
    git(repo.path(), &["add", "-A"]);
    git(repo.path(), &["commit", "-q", "-m", "init"]);

    let exe = env!("CARGO_BIN_EXE_tovmek");
    // Clean repo -> exit 0 + valid SARIF with results: [].
    let clean_out = Command::new(exe)
        .args(["check", "--format", "sarif", "--repo"])
        .arg(repo.path())
        .output()
        .expect("run clean sarif");
    assert_eq!(clean_out.status.code(), Some(0));
    let clean_json: serde_json::Value =
        serde_json::from_slice(&clean_out.stdout).expect("clean sarif json");
    assert_eq!(
        clean_json["runs"][0]["results"].as_array().unwrap().len(),
        0
    );

    // Add redacted secret + DB password -> `check` exits 1, bare exits 0, raw secrets never appear.
    let raw_tok = concat!("npm_", "AbCdEfGhIjKlMnOpQrStUvWxYz1234567890");
    let raw_pw = concat!("S3cr", "3tDbP@ss99!");
    write_file(
        repo.path(),
        "src/auth/creds.ts",
        &format!(
            "export const t = \"{raw_tok}\";\nexport const db = \"postgres://svc:{raw_pw}@prod-db.acme.io:5432/app\";\n"
        ),
    );

    let check_out = Command::new(exe)
        .args(["check", "--format", "sarif", "--repo"])
        .arg(repo.path())
        .output()
        .expect("run check sarif");
    assert_eq!(check_out.status.code(), Some(1));
    let sarif_stdout = String::from_utf8_lossy(&check_out.stdout);
    assert!(
        !sarif_stdout.contains(raw_tok),
        "raw token leaked in SARIF: {sarif_stdout}"
    );
    assert!(
        !sarif_stdout.contains(raw_pw),
        "raw DB password leaked in SARIF: {sarif_stdout}"
    );
    let parsed: serde_json::Value = serde_json::from_str(&sarif_stdout).expect("valid sarif");
    let findings = parsed["runs"][0]["results"].as_array().unwrap();
    assert!(
        findings
            .iter()
            .any(|r| r["ruleId"] == "verified-secret" && r["level"] == "error"),
        "{parsed:#}"
    );
    assert!(
        findings
            .iter()
            .any(|r| r["ruleId"] == "sensitive-surface-touched" && r["level"] == "warning"),
        "{parsed:#}"
    );
    for r in findings {
        if let Some(region) = r["locations"][0]["physicalLocation"].get("region") {
            let sl = region["startLine"].as_u64().unwrap();
            assert!(sl >= 1, "startLine must be >= 1: {r}");
        }
        let uri = r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            .as_str()
            .unwrap();
        assert!(!uri.contains('\\'), "URI must use forward slashes: {uri}");
    }

    // Bare `tovmek --format sarif` defaults to `--fail-on none` -> exit 0.
    let bare_out = Command::new(exe)
        .args(["--format", "sarif", "--repo"])
        .arg(repo.path())
        .output()
        .expect("run bare sarif");
    assert_eq!(bare_out.status.code(), Some(0));
}
