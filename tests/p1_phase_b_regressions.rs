use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::process::Command;

use serde_json::Value;
use tempfile::TempDir;

use tovmek::classify::{FileTier, classify, is_binary};
use tovmek::config::Config;
use tovmek::delta::compute_diff_deltas;
use tovmek::ingest::{ChangeKind, DiffTarget, EntryKind};
use tovmek::ir::FileSemantics;
use tovmek::lang::cond::{find_boolean_witness, find_boundary_witness, parse_condition_expr};
use tovmek::lang::extract;
use tovmek::line_diff::diff_lines;
use tovmek::parse::{Lang, parse_bytes};
use tovmek::report::{render_markdown, render_prompt, render_sarif, render_text};
use tovmek::rules::{
    Finding, RuleFileInput, Severity, evaluate_file_rules, evaluate_file_rules_full,
};
use tovmek::sql::scan_sql_migration;
use tovmek::tui::actions::{query_staged_paths, stage_file};
use tovmek::tui::diff_view::{DiffRowKind, build_file_diff};
use tovmek::tui::state::AppState;
use tovmek::{analyze, analyze_with_sources};

fn extract_src(lang: Lang, src: &str) -> FileSemantics {
    let tree = parse_bytes(lang, src.as_bytes()).expect("parse");
    extract(lang, src.as_bytes(), &tree, false)
}

fn classify_tier(path: &str) -> FileTier {
    classify(path, EntryKind::Blob, &ChangeKind::Added, None, None).tier
}

fn eval_single(path: &str, lang: Lang, old_src: &str, new_src: &str) -> Vec<Finding> {
    let old_sem = extract_src(lang, old_src);
    let new_sem = extract_src(lang, new_src);
    let deltas = compute_diff_deltas(&[(path.to_string(), Some(&old_sem), Some(&new_sem))]);
    let ld = diff_lines(old_src.as_bytes(), new_src.as_bytes());
    evaluate_file_rules(&RuleFileInput {
        path,
        tier: classify_tier(path),
        change: "M",
        new_bytes: Some(new_src.as_bytes()),
        line_diff: &ld,
        delta: &deltas[0],
        new_parsed: true,
    })
}

fn eval_added(path: &str, new_src: &str) -> Vec<Finding> {
    let lang = Lang::from_path(path);
    let new_sem = lang.map(|l| extract_src(l, new_src));
    let deltas = compute_diff_deltas(&[(path.to_string(), None, new_sem.as_ref())]);
    let ld = diff_lines(b"", new_src.as_bytes());
    evaluate_file_rules(&RuleFileInput {
        path,
        tier: classify_tier(path),
        change: "A",
        new_bytes: Some(new_src.as_bytes()),
        line_diff: &ld,
        delta: &deltas[0],
        new_parsed: new_sem.is_some(),
    })
}

fn git(dir: &Path, args: &[&str]) -> std::process::Output {
    Command::new("git")
        .args(args)
        .current_dir(dir)
        .output()
        .expect("git")
}

fn git_ok(dir: &Path, args: &[&str]) {
    let out = git(dir, args);
    assert!(
        out.status.success(),
        "git {args:?} failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn init_repo() -> TempDir {
    let repo = TempDir::new().expect("tempdir");
    git_ok(repo.path(), &["init", "-q"]);
    git_ok(repo.path(), &["config", "user.name", "Test"]);
    git_ok(repo.path(), &["config", "user.email", "test@example.com"]);
    git_ok(repo.path(), &["config", "commit.gpgsign", "false"]);
    git_ok(repo.path(), &["config", "core.autocrlf", "false"]);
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
        git_ok(root, &["add", rel]);
    }
    git_ok(root, &["commit", "-q", "-m", msg]);
}

fn has_rule(findings: &[Finding], rule_id: &str) -> bool {
    findings.iter().any(|f| f.rule_id == rule_id)
}

#[test]
fn perf03_unmerged_head_path_with_spaces_missing() {
    let repo = init_repo();
    commit_files(
        repo.path(),
        &[("docs/my conflict file.ts", "export const v = 1;\n")],
        "base",
    );
    git_ok(repo.path(), &["checkout", "-q", "-b", "feat"]);
    commit_files(
        repo.path(),
        &[("docs/my conflict file.ts", "export const v = 2;\n")],
        "feat update",
    );
    git_ok(repo.path(), &["checkout", "-q", "-"]);
    git_ok(repo.path(), &["rm", "-q", "docs/my conflict file.ts"]);
    git_ok(repo.path(), &["commit", "-q", "-m", "ours delete"]);
    let merge_out = git(repo.path(), &["merge", "feat"]);
    assert!(!merge_out.status.success(), "expected DU merge conflict");

    let rep = analyze(repo.path(), &DiffTarget::WorkingTree).expect("analyze should not fail");
    assert!(
        rep.files
            .iter()
            .any(|f| f.path == "docs/my conflict file.ts"),
        "unmerged path with spaces should appear: {:?}",
        rep.files
    );
}

#[test]
fn perf06_non_utf8_latin1_line_diff_not_vanished() {
    let ld = diff_lines(b"caf\xe9\n", b"caf\xf0\n");
    assert_eq!(ld.added_lines, 1);
    assert_eq!(ld.removed_lines, 1);
    assert_eq!(ld.meaningful_lines, 2);
    assert_eq!(ld.hunks.len(), 1);
}

#[test]
fn ux03_08_13_ansi_prompt_md_escape_and_multiline_evidence() {
    let repo = init_repo();
    commit_files(
        repo.path(),
        &[("src/api.ts", "export function removedFn() { return 1; }\n")],
        "init",
    );
    write_file(repo.path(), "src/api.ts", "export const kept = 1;\n");
    let mut rep = analyze(repo.path(), &DiffTarget::WorkingTree).expect("analyze");
    assert!(!rep.findings.is_empty());
    let f = &mut rep.findings[0];
    f.path = "src/a|b\\|c.ts".to_string();
    f.message = "bad \x1b[31mred\x1b[0m \u{9B}2J msg".to_string();
    f.evidence = Some("line1\nline2\r\nline3\x1b[2J".to_string());

    let text = render_text(&rep, false, false);
    assert!(!text.contains('\x1b'), "ESC leaked in text: {text:?}");
    assert!(!text.contains('\u{9B}'), "CSI leaked in text: {text:?}");

    let md = render_markdown(&rep);
    assert!(
        md.contains(r"src/a\|b\\\|c.ts"),
        "expected doubled backslash before pipe in md: {md}"
    );
    assert!(!md.contains('\x1b'), "ESC leaked in md: {md:?}");

    let prompt = render_prompt(&rep);
    assert!(!prompt.contains('\x1b'), "ESC leaked in prompt: {prompt:?}");
    assert!(!prompt.contains('\r'), "CR leaked in prompt: {prompt:?}");
    assert!(
        prompt.contains("line1 line2 line3"),
        "multiline evidence should flatten: {prompt}"
    );
}

#[test]
fn ux04_removed_symbol_old_line_tui_diff_and_prompt_context() {
    let repo = init_repo();
    let old_src = "\
export function removeMe(x: number): number {
  return x + 1;
}
export function keep(): number {
  return 0;
}
";
    let new_src = "\
export function keep(): number {
  return 0;
}
";
    commit_files(repo.path(), &[("src/api.ts", old_src)], "init");
    write_file(repo.path(), "src/api.ts", new_src);

    let bundle = analyze_with_sources(repo.path(), &DiffTarget::WorkingTree, &Config::default())
        .expect("analyze_with_sources");
    let findings: Vec<&Finding> = bundle
        .report
        .findings
        .iter()
        .filter(|f| f.path == "src/api.ts")
        .collect();
    let api_finding = findings
        .iter()
        .find(|f| f.rule_id == "public-api-changed")
        .expect("public-api-changed");
    assert_eq!(api_finding.line, Some(1));

    let view = build_file_diff(
        Some(old_src.as_bytes()),
        Some(new_src.as_bytes()),
        &findings,
        false,
    );
    let banner = view
        .rows
        .iter()
        .find(|r| matches!(r.kind, DiffRowKind::FindingBanner(_, _)) && r.text.contains("removeMe"))
        .expect("banner for removeMe");
    assert!(banner.is_old_side, "removed symbol banner must be old-side");
    assert_eq!(banner.old_line, Some(1));

    let state = AppState::new(bundle, DiffTarget::WorkingTree);
    let prompt = state.build_prompt_for_active().expect("active prompt");
    assert!(
        prompt.contains("export function removeMe"),
        "prompt must include old-side source context: {prompt}"
    );
}

#[test]
fn ux06_sarif_210_rule_index_uri_base_fingerprints_and_help() {
    let repo = init_repo();
    commit_files(
        repo.path(),
        &[("src/api.ts", "export function gone() { return 1; }\n")],
        "init",
    );
    write_file(repo.path(), "src/api.ts", "export const ok = 1;\n");
    let mut rep = analyze(repo.path(), &DiffTarget::WorkingTree).expect("analyze");
    assert!(!rep.findings.is_empty());
    let f = &mut rep.findings[0];
    f.path = "././src\\sub file.ts".to_string();
    f.evidence = Some("e".repeat(1200));

    let sarif: Value = serde_json::from_str(&render_sarif(&rep)).expect("valid sarif json");
    let run = &sarif["runs"][0];
    assert!(run["originalUriBaseIds"]["%SRCROOT%"].is_object());
    let rules = run["tool"]["driver"]["rules"].as_array().expect("rules");
    let result = &run["results"][0];
    let rule_idx = result["ruleIndex"].as_u64().expect("ruleIndex") as usize;
    assert_eq!(rules[rule_idx]["id"], result["ruleId"]);
    assert!(
        rules[rule_idx]["help"]["text"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );

    let art = &result["locations"][0]["physicalLocation"]["artifactLocation"];
    assert_eq!(art["uri"], "src/sub%20file.ts");
    assert_eq!(art["uriBaseId"], "%SRCROOT%");
    assert!(
        result["partialFingerprints"]["primaryLocationLineHash"]
            .as_str()
            .is_some_and(|h| !h.is_empty() && h.bytes().all(|b| b.is_ascii_hexdigit())),
        "missing hash: {result}"
    );
    assert_eq!(result["properties"]["evidenceTruncated"], true);
}

#[test]
fn ux01_tui_rename_staging_and_staged_badge() {
    let repo = init_repo();
    commit_files(
        repo.path(),
        &[("src/old.ts", "export const x = 1;\n")],
        "init",
    );
    fs::remove_file(repo.path().join("src/old.ts")).expect("rm");
    write_file(repo.path(), "src/new.ts", "export const x = 1;\n");

    let bundle = analyze_with_sources(repo.path(), &DiffTarget::WorkingTree, &Config::default())
        .expect("analyze_with_sources");
    let mut state = AppState::new(bundle, DiffTarget::WorkingTree);
    assert!(!state.is_staged("src/new.ts"));

    stage_file(repo.path(), "src/new.ts", Some("src/old.ts")).expect("stage rename");
    state.staged_paths = query_staged_paths(repo.path());
    assert!(state.is_staged("src/new.ts"));
}

#[test]
fn sec02_parsed_toml_multiline_and_downgrade_detected() {
    let old_cfg = b"[rules]\nfail_on = \"medium\"\ndisable = []\n\n[paths]\nignore = []\n";
    let new_cfg = b"[rules]\nfail_on = \"high\"\ndisable = [\n  \"public-api-changed\",\n]\n\n[paths]\nignore = [\n  \"src/auth/**\",\n]\n";
    let ld = diff_lines(old_cfg, new_cfg);
    let deltas = compute_diff_deltas(&[(".tovmek.toml".to_string(), None, None)]);
    let findings = evaluate_file_rules_full(
        &RuleFileInput {
            path: ".tovmek.toml",
            tier: classify_tier(".tovmek.toml"),
            change: "M",
            new_bytes: Some(new_cfg),
            line_diff: &ld,
            delta: &deltas[0],
            new_parsed: false,
        },
        Some(old_cfg),
        &[],
        &[],
    );
    let weakened: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "ci-gate-weakened" && f.severity == Severity::High)
        .collect();
    assert!(
        weakened.len() >= 3,
        "expected downgrade + multiline disable + ignore findings: {findings:#?}"
    );
}

#[test]
fn sec06_07_windowed_secret_past_16kb_exact_db_pass_and_new_specs() {
    let padding = "x".repeat(20_000);
    let long_line = format!(
        concat!(
            "export const note = \"{}\"; const tok = \"",
            "ghp_",
            "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789\";\n"
        ),
        padding
    );
    assert!(has_rule(
        &eval_added("src/cfg.ts", &long_line),
        "verified-secret"
    ));

    let new_specs = [
        concat!("const a = \"", "ASIA", "Q3Z7X9K2M4P6R8T2\";\n"),
        concat!(
            "const b = \"",
            "dop_v1_",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\";\n"
        ),
        concat!(
            "const c = \"",
            "sbp_",
            "0123456789abcdef0123456789abcdef01234567\";\n"
        ),
        concat!(
            "const d = \"",
            "gsk_",
            "AbCdEfGhIjKlMnOpQrStUvWxYz01234567890123456789\";\n"
        ),
        concat!(
            "const e = \"",
            "lin_api_",
            "AbCdEfGhIjKlMnOpQrStUvWxYz012345678901\";\n"
        ),
        concat!(
            "const f = \"",
            "PMAK-",
            "65a1b2c3d4e5f60123456789-0123456789abcdef0123456789abcdef01\";\n"
        ),
        concat!(
            "const g = \"",
            "whsec_",
            "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789\";\n"
        ),
        concat!(
            "const h = \"",
            "ya29.",
            "a0AfH6SMBx9K3qLpR2vW8zY1cN4mT7jD6fG0\";\n"
        ),
        concat!(
            "const i = \"",
            "ghu_",
            "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789\";\n"
        ),
        concat!(
            "const j = \"",
            "xoxc-",
            "123456789012-123456789012-AbCdEfGhIjKlMnOpQrStUvWx\";\n"
        ),
        concat!(
            "const k = \"",
            "-----BEGIN ",
            "PGP PRIVATE KEY BLOCK-----\";\n"
        ),
    ];
    for sample in new_specs {
        let f = eval_added("src/secrets.ts", sample);
        assert!(has_rule(&f, "verified-secret"), "missed secret: {sample}");
    }

    let db_compose = "services:\n  db:\n    environment:\n      DATABASE_URL: postgres://app:Compass99!@db.internal:5432/app\n";
    assert!(has_rule(
        &eval_added("docker-compose.prod.yml", db_compose),
        "verified-secret"
    ));

    // UTF-16LE / UTF-32LE BOM detection
    assert!(is_binary(&[0xFF, 0xFE, b'a', 0x00]));
    assert!(is_binary(&[0xFF, 0xFE, 0x00, 0x00, b'a', 0x00, 0x00, 0x00]));
}

#[test]
fn sec08_ci_allow_failure_bash_lc_exit0_and_removed_runner() {
    assert_eq!(classify_tier(".github/actions/action.yml"), FileTier::Ci);
    assert_eq!(classify_tier(".buildkite/pipeline.yml"), FileTier::Ci);

    let old_gh = "\
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: pytest -q
";
    let new_gh = "\
jobs:
  test:
    runs-on: ubuntu-latest
    if: ${{ false }}
    steps:
      - continue-on-error: ${{ true }}
        run: bash -ce \"cargo test; exit 0\"
      - run: tovmek check --fail-on none
";
    let ld = diff_lines(old_gh.as_bytes(), new_gh.as_bytes());
    let deltas = compute_diff_deltas(&[(".github/workflows/ci.yml".to_string(), None, None)]);
    let gh_findings = evaluate_file_rules_full(
        &RuleFileInput {
            path: ".github/workflows/ci.yml",
            tier: FileTier::Ci,
            change: "M",
            new_bytes: Some(new_gh.as_bytes()),
            line_diff: &ld,
            delta: &deltas[0],
            new_parsed: false,
        },
        Some(old_gh.as_bytes()),
        &[],
        &[],
    );
    let weakened_count = gh_findings
        .iter()
        .filter(|f| f.rule_id == "ci-gate-weakened")
        .count();
    assert!(
        weakened_count >= 4,
        "expected if:false, continue-on-error, bash -lc exit 0, fail-on none, removed runner: {gh_findings:#?}"
    );

    let gitlab = "test:\n  script: cargo test\n  allow_failure: true\n";
    assert!(has_rule(
        &eval_added(".gitlab-ci.yml", gitlab),
        "ci-gate-weakened"
    ));
}

#[test]
fn sec09_weak_assertion_cannot_balance_deleted_test() {
    let old_ts = "\
test('auth works', () => {
  expect(check('a')).toBe(true);
  expect(check('b')).toBe(false);
});
";
    let new_ts = "\
test('weak replacement', () => {
  expect(check('a')).toBeDefined();
  expect(check('b')).toBeDefined();
});
";
    let f = eval_single("src/auth.test.ts", Lang::TypeScript, old_ts, new_ts);
    assert!(
        has_rule(&f, "test-assertion-weakened"),
        "weak assertions must not offset or pass silently: {f:#?}"
    );
}

#[test]
fn sec10_anchored_tovmek_ignore_and_sql_escaped_quotes() {
    let prose = "const doc = \"this doc explains tovmek-ignore: sql-interpolation-added\";\n";
    let prose_f = eval_added(
        "src/db.ts",
        &format!("{prose}db.query(`SELECT * FROM u WHERE id=${{id}}`);\n"),
    );
    assert!(
        has_rule(&prose_f, "sql-interpolation-added"),
        "prose mentioning tovmek-ignore must not suppress: {prose_f:#?}"
    );
    let comment_f = eval_added(
        "src/db.ts",
        "// tovmek-ignore: sql-interpolation-added\ndb.query(`SELECT * FROM u WHERE id=${id}`);\n",
    );
    assert!(
        !has_rule(&comment_f, "sql-interpolation-added"),
        "real comment ignore must suppress: {comment_f:#?}"
    );
    let block_wildcard_f = eval_added(
        "src/db.ts",
        "/* tovmek-ignore: * */\ndb.query(`SELECT * FROM u WHERE id=${id}`);\n",
    );
    assert!(
        has_rule(&block_wildcard_f, "sql-interpolation-added"),
        "wildcard ignore must still stay blocked on critical SQLi rule: {block_wildcard_f:#?}"
    );

    let sql_src = "SELECT 'it''s fine' FROM users; -- tovmek-ignore: destructive-sql-migration\nDROP TABLE users;\n";
    let added: HashSet<usize> = [1, 2].into_iter().collect();
    let deltas = compute_diff_deltas(&[("migrations/001.sql".to_string(), None, None)]);
    let ld = diff_lines(b"", sql_src.as_bytes());
    let f_sql = evaluate_file_rules(&RuleFileInput {
        path: "migrations/001.sql",
        tier: FileTier::Migration,
        change: "A",
        new_bytes: Some(sql_src.as_bytes()),
        line_diff: &ld,
        delta: &deltas[0],
        new_parsed: false,
    });
    assert!(
        !has_rule(&f_sql, "destructive-sql-migration"),
        "valid unquoted SQL comment after escaped '' should suppress: {f_sql:#?}"
    );
    assert!(
        scan_sql_migration(sql_src.as_bytes(), &added)
            .iter()
            .any(|s| s.message.to_ascii_lowercase().contains("drop")),
        "raw SQL scanner should still detect DROP TABLE"
    );

    let hash_inside_str = "const x = \"foo#tovmek-ignore: sql-interpolation-added\";\n";
    let ts_f = eval_added(
        "src/db.ts",
        &format!("{hash_inside_str}db.query(`SELECT * FROM u WHERE id=${{id}}`);\n"),
    );
    assert!(
        has_rule(&ts_f, "sql-interpolation-added"),
        "# inside string literal must not suppress: {ts_f:#?}"
    );
}

#[test]
fn sec11_12_13_sqli_propagation_placeholder_smuggling_and_do_block_where_1_1() {
    let ts_prop = "\
export function findUser(db: any, id: string, active: boolean) {
  const q = (active ? 'SELECT * FROM users WHERE id=' + id : 'SELECT 1').trim();
  return db.query({ text: q });
}
";
    assert!(
        has_rule(
            &eval_added("src/repo.ts", ts_prop),
            "sql-interpolation-added"
        ),
        "ternary + .trim() + {{ text: q }} must flag SQLi"
    );

    let ts_smuggle = "\
export function findMany(db: any, ids: string[]) {
  const ph = ids.map(x => \"'\" + x + \"'\").join(',');
  return db.query('SELECT * FROM users WHERE id IN (' + ph + ')');
}
export function findRepeatSmuggle(db: any, userInput: string, n: number) {
  const ph = ('?' + userInput).repeat(n);
  return db.query('SELECT * FROM users WHERE id IN (' + ph + ')');
}
";
    let smuggle_f = eval_added("src/repo.ts", ts_smuggle);
    assert!(
        smuggle_f
            .iter()
            .filter(|f| f.rule_id == "sql-interpolation-added")
            .count()
            >= 2,
        "smuggled .join() and .repeat() must both flag SQLi: {smuggle_f:#?}"
    );
    let py_smuggle = "\
def find_many(cur, user_input, n):
  ph = ','.join(['?'] * n + [user_input])
  cur.execute('SELECT * FROM users WHERE id IN (' + ph + ')')
";
    assert!(
        has_rule(
            &eval_added("app/repo.py", py_smuggle),
            "sql-interpolation-added"
        ),
        "Python ['?'] * n + [user_input] must flag SQLi"
    );

    let sql_src = "\
-- +migrate Up
DO $$ BEGIN
  DELETE FROM users WHERE 1=1;
END $$;
DELETE u FROM accounts u;
DROP SCHEMA app;
-- +migrate Down
DROP TABLE rollback_only;
";
    let added: HashSet<usize> = (1..=8).collect();
    let hits = scan_sql_migration(sql_src.as_bytes(), &added);
    let details: Vec<_> = hits
        .iter()
        .map(|h| (h.message.as_str(), h.evidence.as_str()))
        .collect();
    assert!(
        hits.len() >= 3,
        "expected DO $$ DELETE 1=1, MySQL DELETE alias, DROP SCHEMA (not +migrate Down): {details:?}"
    );
    assert!(
        !details
            .iter()
            .any(|(m, e)| m.contains("rollback_only") || e.contains("rollback_only")),
        "+migrate Down must be skipped: {details:?}"
    );
}

#[test]
fn sec05_15_16_17_auth_path_cmd_jwt_scope_tls_assign_and_jsonld_xss() {
    let old_auth = "\
export class Ctrl {
  @UseGuards(AuthGuard)
  remove(id: string) {
    return id;
  }
}
";
    let new_auth = "\
export class Ctrl {
  remove(id: string) {
    return id;
  }
}
router.use('/authGuard');
";
    assert!(
        has_rule(
            &eval_single("src/ctrl.ts", Lang::TypeScript, old_auth, new_auth),
            "auth-guard-removed"
        ),
        "string-literal router.use('/authGuard') must not count as file-level auth guard"
    );

    let cmd_inline = "\
export function runInline(user: string) {
  return require('child_process').exec('ls ' + user);
}
export function runSpawn(user: string) {
  return require('child_process').spawn('sh', ['-c', user]);
}
";
    let cmd_f = eval_added("src/cmd.ts", cmd_inline);
    assert!(
        cmd_f
            .iter()
            .filter(|f| f.rule_id == "command-injection-added")
            .count()
            >= 2,
        "expected inline require exec + shell spawn -c findings: {cmd_f:#?}"
    );

    let jwt_src = "\
import jwt from 'jsonwebtoken';
export function verified(tok: string, secret: string) {
  return jwt.verify(tok, secret);
}
export function unverified(tok: string) {
  return jwt.decode(tok);
}
";
    assert!(
        has_rule(&eval_added("src/jwt.ts", jwt_src), "auth-bypass-added"),
        "jwt.verify in sibling fn must not suppress jwt.decode in unverified()"
    );

    let xss_src = "\
export function View({ data, html, el }: any) {
  el.insertAdjacentHTML('beforeend', html);
  const raw = JSON.stringify(data);
  const fakeEscaped = JSON.stringify(data).replace('foo', 'bar');
  return (
    <div>
      <script type=\"application/ld+json\" dangerouslySetInnerHTML={{ __html: raw }} />
      <script type=\"application/ld+json\" dangerouslySetInnerHTML={{ __html: fakeEscaped }} />
    </div>
  );
}
";
    let xss_f = eval_added("src/view.tsx", xss_src);
    assert!(
        xss_f
            .iter()
            .filter(|f| f.rule_id == "unsafe-html-sink-added")
            .count()
            >= 3,
        "expected insertAdjacentHTML + raw JSON.stringify + non-escaping .replace(): {xss_f:#?}"
    );

    let go_tls = "package p\nfunc f(c *tls.Config) { c.InsecureSkipVerify = true }\n";
    assert!(has_rule(
        &eval_added("pkg/http.go", go_tls),
        "tls-verification-disabled"
    ));
    let py_tls = "import aiohttp\ndef f(): return aiohttp.TCPConnector(ssl=False)\n";
    assert!(has_rule(
        &eval_added("app/http.py", py_tls),
        "tls-verification-disabled"
    ));
    let rb_tls = "def f(http)\n  http.verify_mode = OpenSSL::SSL::VERIFY_NONE\nend\n";
    assert!(has_rule(
        &eval_added("app/http.rb", rb_tls),
        "tls-verification-disabled"
    ));
}

#[test]
fn logic03_07_strict_eq_loosening_and_unsat_witness_rejection_plus_boundary() {
    let loosen_old = "export function f(a: any) { if (a === 0) return 1; return 0; }\n";
    let loosen_new = "export function f(a: any) { if (a == 0) return 1; return 0; }\n";
    assert!(
        has_rule(
            &eval_single("src/eq.ts", Lang::TypeScript, loosen_old, loosen_new),
            "condition-replaced"
        ),
        "loosening === to == on coercible 0 must flag"
    );
    let cmp_old =
        "export function f(ok: boolean, a: any) { if (ok && a === 0) return 1; return 0; }\n";
    let cmp_new =
        "export function f(ok: boolean, a: any) { if (ok && a == 0) return 1; return 0; }\n";
    assert!(
        has_rule(
            &eval_single("src/eq.ts", Lang::TypeScript, cmp_old, cmp_new),
            "condition-replaced"
        ),
        "compound loosening ok && a === 0 -> ok && a == 0 must flag"
    );

    let tighten_old = "export function f(a: any, b: any) { if (a == b) return 1; return 0; }\n";
    let tighten_new = "export function f(a: any, b: any) { if (a === b) return 1; return 0; }\n";
    let tighten_f = eval_single("src/eq.ts", Lang::TypeScript, tighten_old, tighten_new);
    assert!(
        !has_rule(&tighten_f, "condition-replaced"),
        "tightening == to === on non-nullish stays equivalent: {tighten_f:#?}"
    );

    let parse_ts = |expr: &str| {
        let src = format!("if ({expr}) {{ return 1; }}\n");
        let tree = parse_bytes(Lang::TypeScript, src.as_bytes()).expect("parse");
        let if_node = tree.root_node().named_child(0).expect("if");
        let cond_node = if_node.child_by_field_name("condition").expect("cond");
        let inner = cond_node.named_child(0).unwrap_or(cond_node);
        parse_condition_expr(inner, src.as_bytes())
    };

    // Float NaN guard: ordered comparison complement is rejected.
    assert!(
        find_boolean_witness(&parse_ts("a && !(x > 5)"), &parse_ts("a || x <= 5")).is_none(),
        "ordered float complement must not emit NaN-broken witness"
    );
    // Boundary witness helper emits exact diverging boundary value.
    assert_eq!(
        find_boundary_witness(&parse_ts("x < 10"), &parse_ts("x <= 10")),
        Some("x = 10".to_string())
    );
    // Member-prefix validity: user=false, user.profile=true must never be produced.
    if let Some(w) = find_boolean_witness(
        &parse_ts("user && user.profile && user.profile.active"),
        &parse_ts("(user && user.profile) || user.profile.active"),
    ) {
        assert!(
            !w.assignments.iter().any(|(k, v)| k == "user" && !*v)
                || !w
                    .assignments
                    .iter()
                    .any(|(k, v)| k.starts_with("user.") && *v),
            "invalid member-prefix witness: {w:?}"
        );
    }
}

#[test]
fn core05_08_09_10_helper_overlap_barrel_alias_and_onesided_parse_fail() {
    let old_guard = "\
export function deleteUser(user: any, id: string) {
  if (!user.isAdmin) { return null; }
  return id;
}
";
    let new_guard = "\
function formatLabel(name: string) {
  return name.trim().toUpperCase();
}
export function deleteUser(user: any, id: string) {
  return formatLabel(id);
}
";
    assert!(
        has_rule(
            &eval_single("src/svc.ts", Lang::TypeScript, old_guard, new_guard),
            "guard-clause-removed"
        ),
        "unrelated helper must not suppress removed guard"
    );

    let old_pub = "\
export function run(user: any) {
  if (!user.ok) { return; }
  step();
}
";
    let new_pub = "\
export function run(user: any) {
  step();
}
export function caller(user: any) {
  if (!user.ok) { return; }
  run(user);
}
";
    assert!(
        has_rule(
            &eval_single("src/svc.ts", Lang::TypeScript, old_pub, new_pub),
            "guard-clause-removed"
        ),
        "guard on caller must not suppress removed guard on public callee"
    );

    let alias_src = "function foo() { return 1; }\nexport { foo as bar };\n";
    let alias_sem = extract_src(Lang::TypeScript, alias_src);
    assert!(
        alias_sem
            .local_export_aliases
            .iter()
            .any(|(_, _, name)| name == "bar"),
        "expected local_export_aliases to record bar: {:?}",
        alias_sem.local_export_aliases
    );
    let ns_src = "import * as mod from './foo';\nexport const x = mod;\n";
    let ns_sem = extract_src(Lang::TypeScript, ns_src);
    assert!(
        ns_sem.import_refs.iter().any(|i| i.exported_name == "*"),
        "expected namespace_import '*': {:?}",
        ns_sem.import_refs
    );

    // Syntax error recovery on Modified file must not emit bogus mass symbol-removal API alerts.
    let repo = init_repo();
    commit_files(
        repo.path(),
        &[("src/broken.ts", "export function ok() { return 1; }\n")],
        "init",
    );
    write_file(repo.path(), "src/broken.ts", "export function ((( {\n");
    let rep = analyze(repo.path(), &DiffTarget::WorkingTree).expect("analyze");
    let bf = rep
        .files
        .iter()
        .find(|f| f.path == "src/broken.ts")
        .expect("broken.ts");
    assert!(
        !rep.findings
            .iter()
            .any(|f| f.path == "src/broken.ts" && f.rule_id == "public-api-changed"),
        "broken syntax must not emit bogus mass symbol-removal API alerts (unmapped={:?}): {:?}",
        bf.unmapped_reason,
        rep.findings
    );
}

#[test]
fn lang02_03_07_08_go_rs_error_discards_compound_arith_and_closure_isolation() {
    let go_src = "\
package p
func work() {
  res, _ := save()
  _ = res
  fn := func() {
    if err := inner(); err != nil {
      log(err)
    }
  }
  fn()
}
";
    assert!(
        has_rule(&eval_added("pkg/work.go", go_src), "empty-error-swallow"),
        "Go discarded error must flag even when func_literal handles its own error"
    );

    let rs_src = "\
pub fn run(id: &str, user: &str) {
  let _ = save();
  save().ok();
  let q = \"SELECT * FROM users WHERE id=\".to_string() + id;
  db.execute(&q);
  let mut c = std::process::Command::new(\"sh\");
  c.arg(\"-c\");
  c.arg(user);
}
";
    let rs_f = eval_added("src/lib.rs", rs_src);
    assert!(
        rs_f.iter()
            .filter(|f| f.rule_id == "empty-error-swallow")
            .count()
            >= 2,
        "Rust let _ = save() and save().ok() must flag: {rs_f:#?}"
    );
    assert!(
        has_rule(&rs_f, "sql-interpolation-added"),
        "Rust String + SQLi must flag: {rs_f:#?}"
    );
    assert!(
        has_rule(&rs_f, "command-injection-added"),
        "Rust split Command::new('sh') must flag: {rs_f:#?}"
    );

    let py_src = "\
import asyncio
async def run(cmd):
  fn = lambda: None
  _ = fn
  await asyncio.create_subprocess_shell(cmd)
";
    assert!(has_rule(
        &eval_added("app/run.py", py_src),
        "command-injection-added"
    ));

    let rb_arith = extract_src(Lang::Ruby, "def f(total, fee)\n  total += fee\nend\n");
    assert!(
        rb_arith
            .symbols
            .iter()
            .any(|s| s.name == "f" && !s.arith_ops.is_empty()),
        "Ruby += arith op missing: {:?}",
        rb_arith.symbols
    );
    let java_arith = extract_src(
        Lang::Java,
        "class A { void f(int total, int fee) { total += fee; } }\n",
    );
    assert!(
        java_arith
            .symbols
            .iter()
            .any(|s| s.name == "f" && !s.arith_ops.is_empty()),
        "Java += arith op missing: {:?}",
        java_arith.symbols
    );
    let cs_arith = extract_src(Lang::CSharp, "class A { void F(int count) { count++; } }\n");
    assert!(
        cs_arith
            .symbols
            .iter()
            .any(|s| s.name == "F" && !s.arith_ops.is_empty()),
        "C# ++ arith op missing: {:?}",
        cs_arith.symbols
    );
}

#[test]
fn rel03_cli_sarif_out_single_pass_and_atomic_on_error() {
    let bin = env!("CARGO_BIN_EXE_tovmek");
    let repo = init_repo();
    commit_files(
        repo.path(),
        &[("src/api.ts", "export function removed() { return 1; }\n")],
        "init",
    );
    write_file(repo.path(), "src/api.ts", "export const kept = 1;\n");

    let sarif_path = repo.path().join("out").join("tovmek.sarif");
    let out = Command::new(bin)
        .current_dir(repo.path())
        .args([
            "check",
            "--format",
            "text",
            "--fail-on",
            "high",
            "--sarif-out",
        ])
        .arg(&sarif_path)
        .output()
        .expect("run tovmek");
    assert_eq!(
        out.status.code(),
        Some(1),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let sarif: Value =
        serde_json::from_slice(&fs::read(&sarif_path).expect("read sarif")).expect("sarif json");
    assert_eq!(sarif["version"], "2.1.0");
    assert!(
        !sarif["runs"][0]["results"]
            .as_array()
            .expect("results")
            .is_empty()
    );

    // Reject --interactive + --sarif-out with exit 2.
    let bad_mode = Command::new(bin)
        .current_dir(repo.path())
        .args(["check", "--interactive", "--sarif-out"])
        .arg(&sarif_path)
        .output()
        .expect("run tovmek interactive");
    assert_eq!(bad_mode.status.code(), Some(2));

    // Failure to write under a regular file exits 2 and preserves the existing file without leaking .tmp.
    let blocker = repo.path().join("not_a_dir");
    fs::write(&blocker, "sentinel").expect("write sentinel");
    let bad_out = Command::new(bin)
        .current_dir(repo.path())
        .args(["check", "--format", "text", "--sarif-out"])
        .arg(blocker.join("child.sarif"))
        .output()
        .expect("run tovmek bad sarif-out");
    assert_eq!(bad_out.status.code(), Some(2));
    assert_eq!(
        fs::read_to_string(&blocker).expect("read sentinel"),
        "sentinel"
    );
    let leaked_tmp = fs::read_dir(repo.path())
        .expect("readdir")
        .filter_map(Result::ok)
        .any(|e| e.file_name().to_string_lossy().contains(".tmp."));
    assert!(
        !leaked_tmp,
        "temporary file leaked on sarif-out write failure"
    );
}

#[test]
fn phase_b_p2_polish_regressions() {
    // #5: Quoted CI weakening flags caught without flagging prose commit messages;
    // UTF-8 escape inside quotes must not panic; POSIX `''` is empty string (not escape).
    let quoted_ci = "\
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: tovmek check --fail-on \"none\"
      - run: tovmek check --fail-on=\"none\"
      - run: jest \"--passWithNoTests\"
      - run: git commit -m \"avoid --no-verify\"
      - run: git commit -m \"caf\\\u{00E9}\"
      - run: git push '' --no-verify
";
    let quoted_f = eval_added(".github/workflows/ci.yml", quoted_ci);
    let quoted_hits: Vec<_> = quoted_f
        .iter()
        .filter(|f| f.rule_id == "ci-gate-weakened")
        .collect();
    assert_eq!(
        quoted_hits.len(),
        4,
        "expected 4 flag alerts (3 quoted + trailing POSIX '' --no-verify): {quoted_f:#?}"
    );

    // #6: Removing prose inside `description: |` does not emit removed runner;
    // removing flow-style `steps: [{ name: test, run: pytest }]` does.
    let old_desc = "\
jobs:
  test:
    runs-on: ubuntu-latest
    description: |
      runs pytest and eslint nightly
    steps:
      - run: cargo test
";
    let new_desc = "\
jobs:
  test:
    runs-on: ubuntu-latest
    description: |
      runs checks nightly
    steps:
      - run: cargo test
";
    let ld_desc = diff_lines(old_desc.as_bytes(), new_desc.as_bytes());
    let d_desc = compute_diff_deltas(&[(".github/workflows/ci.yml".to_string(), None, None)]);
    let desc_f = evaluate_file_rules_full(
        &RuleFileInput {
            path: ".github/workflows/ci.yml",
            tier: FileTier::Ci,
            change: "M",
            new_bytes: Some(new_desc.as_bytes()),
            line_diff: &ld_desc,
            delta: &d_desc[0],
            new_parsed: false,
        },
        Some(old_desc.as_bytes()),
        &[],
        &[],
    );
    assert!(
        !has_rule(&desc_f, "ci-gate-weakened"),
        "removing runner word in description block must not false-positive: {desc_f:#?}"
    );

    let old_flow = "\
jobs:
  test:
    runs-on: ubuntu-latest
    steps: [{ name: test, run: pytest }]
";
    let new_flow = "\
jobs:
  test:
    runs-on: ubuntu-latest
    steps: [{ name: noop, run: echo ok }]
";
    let ld_flow = diff_lines(old_flow.as_bytes(), new_flow.as_bytes());
    let d_flow = compute_diff_deltas(&[(".github/workflows/ci.yml".to_string(), None, None)]);
    let flow_f = evaluate_file_rules_full(
        &RuleFileInput {
            path: ".github/workflows/ci.yml",
            tier: FileTier::Ci,
            change: "M",
            new_bytes: Some(new_flow.as_bytes()),
            line_diff: &ld_flow,
            delta: &d_flow[0],
            new_parsed: false,
        },
        Some(old_flow.as_bytes()),
        &[],
        &[],
    );
    assert!(
        flow_f
            .iter()
            .any(|f| f.rule_id == "ci-gate-weakened" && f.message.contains("pytest")),
        "removing flow-style step runner must fire ci-gate-weakened: {flow_f:#?}"
    );

    // Sibling `run:` after sequence-item `- description: |` and non-YAML `.buildkite/test.sh`.
    let old_seq_desc = "\
steps:
  - description: |
      prose line
    run: pytest -q
";
    let new_seq_desc = "\
steps:
  - description: |
      prose line
    run: echo ok
";
    let ld_seq = diff_lines(old_seq_desc.as_bytes(), new_seq_desc.as_bytes());
    let d_seq = compute_diff_deltas(&[(".github/workflows/ci.yml".to_string(), None, None)]);
    let seq_f = evaluate_file_rules_full(
        &RuleFileInput {
            path: ".github/workflows/ci.yml",
            tier: FileTier::Ci,
            change: "M",
            new_bytes: Some(new_seq_desc.as_bytes()),
            line_diff: &ld_seq,
            delta: &d_seq[0],
            new_parsed: false,
        },
        Some(old_seq_desc.as_bytes()),
        &[],
        &[],
    );
    assert!(
        seq_f
            .iter()
            .any(|f| f.rule_id == "ci-gate-weakened" && f.message.contains("pytest")),
        "removing sibling run after - description: | must fire: {seq_f:#?}"
    );

    let old_sh = "#!/bin/sh\npytest -q\n";
    let new_sh = "#!/bin/sh\necho ok\n";
    let ld_sh = diff_lines(old_sh.as_bytes(), new_sh.as_bytes());
    let d_sh = compute_diff_deltas(&[(".buildkite/test.sh".to_string(), None, None)]);
    let sh_f = evaluate_file_rules_full(
        &RuleFileInput {
            path: ".buildkite/test.sh",
            tier: FileTier::Ci,
            change: "M",
            new_bytes: Some(new_sh.as_bytes()),
            line_diff: &ld_sh,
            delta: &d_sh[0],
            new_parsed: false,
        },
        Some(old_sh.as_bytes()),
        &[],
        &[],
    );
    assert!(
        sh_f.iter()
            .any(|f| f.rule_id == "ci-gate-weakened" && f.message.contains("pytest")),
        "removing runner from non-YAML .buildkite/test.sh must fire: {sh_f:#?}"
    );

    // #11: Placeholder PEM header on same line must not skip later real PEM header (same or different).
    let pem_line = concat!(
        "const example_key = \"-----BEGIN ",
        "PRIVATE KEY-----\"; const prod_key = \"-----BEGIN ",
        "PRIVATE KEY-----\";\n"
    );
    assert!(
        has_rule(&eval_added("src/keys.ts", pem_line), "verified-secret"),
        "later real same-header PEM after placeholder must still flag"
    );

    // #7: Rust `let _ = fallible()?;` and `let _ = async_fn().await?;` propagate Err (not swallows).
    let rs_try = "\
pub async fn propagate() -> Result<(), Box<dyn std::error::Error>> {
    let _ = fallible()?;
    let _ = async_fn().await?;
    Ok(())
}
";
    assert!(
        !has_rule(&eval_added("src/ok.rs", rs_try), "empty-error-swallow"),
        "`?` propagates errors and must not flag empty-error-swallow"
    );
    let rs_drop = "pub fn drop_it() {\n    let _ = fallible();\n}\n";
    assert!(
        has_rule(&eval_added("src/bad.rs", rs_drop), "empty-error-swallow"),
        "`let _ = fallible();` must still flag empty-error-swallow"
    );

    // #9: `find_boolean_witness` member-prefix check covers `Compare` atoms.
    let parse_ts = |expr: &str| {
        let src = format!("if ({expr}) {{ return 1; }}\n");
        let tree = parse_bytes(Lang::TypeScript, src.as_bytes()).expect("parse");
        let if_node = tree.root_node().named_child(0).expect("if");
        let cond_node = if_node.child_by_field_name("condition").expect("cond");
        let inner = cond_node.named_child(0).unwrap_or(cond_node);
        parse_condition_expr(inner, src.as_bytes())
    };
    assert!(
        find_boolean_witness(&parse_ts("user || user.age > 0"), &parse_ts("user")).is_none(),
        "only diverging mask (user=false, user.age > 0 is true) violates member-prefix dependency"
    );
    let w = find_boolean_witness(
        &parse_ts("user.age > 0 && user"),
        &parse_ts("user.age > 0 || user"),
    )
    .expect("valid witness exists when user=true, user.age > 0 is false");
    assert_eq!(
        w.assignments,
        vec![
            ("user.age > 0".to_string(), false),
            ("user".to_string(), true),
        ],
        "unexpected witness: {w:?}"
    );

    // #12: SARIF URI strips interleaved leading `/` and `./` (both `/` and `\`).
    let repo = init_repo();
    commit_files(
        repo.path(),
        &[("src/api.ts", "export function gone() { return 1; }\n")],
        "init",
    );
    write_file(repo.path(), "src/api.ts", "export const ok = 1;\n");
    let mut rep = analyze(repo.path(), &DiffTarget::WorkingTree).expect("analyze");
    assert!(!rep.findings.is_empty());
    for bad_path in ["/./src/foo.rs", r"\.\src\foo.rs"] {
        rep.findings[0].path = bad_path.to_string();
        let sarif: Value = serde_json::from_str(&render_sarif(&rep)).expect("sarif");
        let uri =
            sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]
                ["uri"]
                .as_str()
                .expect("uri");
        assert_eq!(uri, "src/foo.rs", "bad path {bad_path:?}");
    }

    // #15: Existing directory target succeeds through temp write, fails in rename, and cleans up temp.
    let bin = env!("CARGO_BIN_EXE_tovmek");
    let existing_dir = repo.path().join("existing_dir");
    fs::create_dir(&existing_dir).expect("mkdir existing_dir");
    let out = Command::new(bin)
        .current_dir(repo.path())
        .args(["check", "--format", "text", "--sarif-out"])
        .arg(&existing_dir)
        .output()
        .expect("run tovmek dir sarif-out");
    assert_eq!(out.status.code(), Some(2));
    assert!(existing_dir.is_dir(), "existing directory must stay intact");
    let leaked_tmp = fs::read_dir(repo.path())
        .expect("readdir")
        .filter_map(Result::ok)
        .any(|e| e.file_name().to_string_lossy().contains(".tmp."));
    assert!(!leaked_tmp, "temporary file leaked on fs::rename failure");
}
