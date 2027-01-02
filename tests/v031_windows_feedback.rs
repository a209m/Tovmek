use std::fs;
use std::path::Path;
use std::process::Command;

use serde_json::Value;
use tempfile::TempDir;

use tovmek::classify::FileTier;
use tovmek::delta::compute_diff_deltas;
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
    let status = Command::new("git")
        .args(args)
        .current_dir(dir)
        .status()
        .expect("git");
    assert!(status.success(), "git {args:?} failed: {status}");
}

fn run_staged_check_json(rel_path: &str, old_src: &str, new_src: &str) -> (i32, Value) {
    let repo = TempDir::new().expect("tempdir");
    git(repo.path(), &["init", "-q"]);
    git(repo.path(), &["config", "user.name", "Test"]);
    git(repo.path(), &["config", "user.email", "test@example.com"]);
    git(repo.path(), &["config", "commit.gpgsign", "false"]);

    let file = repo.path().join(rel_path);
    if let Some(parent) = file.parent() {
        fs::create_dir_all(parent).expect("mkdir");
    }
    fs::write(&file, old_src).expect("write old");
    git(repo.path(), &["add", rel_path]);
    git(repo.path(), &["commit", "-q", "-m", "base"]);

    fs::write(&file, new_src).expect("write new");
    git(repo.path(), &["add", rel_path]);

    let out = Command::new(env!("CARGO_BIN_EXE_tovmek"))
        .args([
            "check",
            "--staged",
            "--fail-on",
            "medium",
            "--format",
            "json",
            "--repo",
        ])
        .arg(repo.path())
        .output()
        .expect("run tovmek");
    let code = out.status.code().expect("exit code");
    let json: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid json ({e}): stdout={}\nstderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (code, json)
}

#[test]
fn array_callback_condition_inversions_cli_exit_1_with_single_finding() {
    let cases = [
        (
            "filter-concise",
            "export function visible(rows: Row[]) {\n  return rows.filter(row => row.ok && row.ready);\n}\n",
            "export function visible(rows: Row[]) {\n  return rows.filter(row => row.ok || row.ready);\n}\n",
            "visible",
            2u64,
        ),
        (
            "find-concise",
            "export function first(rows: Row[]) {\n  return rows.find(row => row.ok && row.ready);\n}\n",
            "export function first(rows: Row[]) {\n  return rows.find(row => row.ok || row.ready);\n}\n",
            "first",
            2u64,
        ),
        (
            "some-concise",
            "export function hasReady(rows: Row[]) {\n  return rows.some(row => row.ok && row.ready);\n}\n",
            "export function hasReady(rows: Row[]) {\n  return rows.some(row => row.ok || row.ready);\n}\n",
            "hasReady",
            2u64,
        ),
        (
            "every-concise",
            "export function allReady(rows: Row[]) {\n  return rows.every(row => row.ok && row.ready);\n}\n",
            "export function allReady(rows: Row[]) {\n  return rows.every(row => row.ok || row.ready);\n}\n",
            "allReady",
            2u64,
        ),
        (
            "filter-block-return",
            "export function visible(rows: Row[]) {\n  return rows.filter(row => {\n    return row.ok && row.ready;\n  });\n}\n",
            "export function visible(rows: Row[]) {\n  return rows.filter(row => {\n    return row.ok || row.ready;\n  });\n}\n",
            "visible",
            3u64,
        ),
        (
            "filter-fn-expr-return",
            "export function visible(rows: Row[]) {\n  return rows.filter(function(row) {\n    return row.ok && row.ready;\n  });\n}\n",
            "export function visible(rows: Row[]) {\n  return rows.filter(function(row) {\n    return row.ok || row.ready;\n  });\n}\n",
            "visible",
            3u64,
        ),
        (
            "findLast-concise",
            "export function last(rows: Row[]) {\n  return rows.findLast(row => row.ok && row.ready);\n}\n",
            "export function last(rows: Row[]) {\n  return rows.findLast(row => row.ok || row.ready);\n}\n",
            "last",
            2u64,
        ),
        (
            "findIndex-concise",
            "export function idx(rows: Row[]) {\n  return rows.findIndex(row => row.ok && row.ready);\n}\n",
            "export function idx(rows: Row[]) {\n  return rows.findIndex(row => row.ok || row.ready);\n}\n",
            "idx",
            2u64,
        ),
        (
            "findLastIndex-concise",
            "export function lastIdx(rows: Row[]) {\n  return rows.findLastIndex(row => row.ok && row.ready);\n}\n",
            "export function lastIdx(rows: Row[]) {\n  return rows.findLastIndex(row => row.ok || row.ready);\n}\n",
            "lastIdx",
            2u64,
        ),
    ];

    for (label, old_src, new_src, expected_sym, expected_line) in cases {
        let (code, json) = run_staged_check_json("src/rows.ts", old_src, new_src);
        assert_eq!(code, 1, "{label}: expected exit 1, json={json}");
        let findings = json["findings"].as_array().expect("findings array");
        assert_eq!(
            findings.len(),
            1,
            "{label}: expected exactly 1 finding, got {findings:?}"
        );
        let f = &findings[0];
        assert_eq!(f["rule_id"], "condition-inverted", "{label}: {f}");
        assert_eq!(f["severity"], "Medium", "{label}: {f}");
        assert_eq!(f["symbol"], expected_sym, "{label}: {f}");
        assert_eq!(f["line"], expected_line, "{label}: {f}");
    }
}

#[test]
fn array_callback_guardrails_stay_quiet() {
    // De Morgan equivalence in callback.
    let dm = eval_single(
        "src/rows.ts",
        Lang::TypeScript,
        "export function f(rows: Row[]) {\n  return rows.filter(r => !(r.ok && r.ready));\n}\n",
        "export function f(rows: Row[]) {\n  return rows.filter(r => !r.ok || !r.ready);\n}\n",
    );
    assert!(dm.is_empty(), "De Morgan callback should be quiet: {dm:?}");

    // Concise-to-block equivalent refactor.
    let eq = eval_single(
        "src/rows.ts",
        Lang::TypeScript,
        "export function f(rows: Row[]) {\n  return rows.filter(r => r.ok && r.ready);\n}\n",
        "export function f(rows: Row[]) {\n  return rows.filter(r => {\n    return r.ok && r.ready;\n  });\n}\n",
    );
    assert!(
        eq.is_empty(),
        "Concise-to-block refactor should be quiet: {eq:?}"
    );

    // Non-predicate callback display value change.
    let map_val = eval_single(
        "src/rows.ts",
        Lang::TypeScript,
        "export function labels(rows: Row[]) {\n  return rows.map(r => r.name || \"anon\");\n}\n",
        "export function labels(rows: Row[]) {\n  return rows.map(r => r.name || \"guest\");\n}\n",
    );
    assert!(
        map_val.is_empty(),
        "Non-predicate .map should be quiet: {map_val:?}"
    );

    // Nested helper inside block callback stays isolated.
    let nested = eval_single(
        "src/rows.ts",
        Lang::TypeScript,
        "export function f(rows: Row[]) {\n  return rows.filter(r => {\n    const h = (x: boolean) => { if (!x) return false; return true; };\n    return h(r.active) && r.ready;\n  });\n}\n",
        "export function f(rows: Row[]) {\n  return rows.filter(r => {\n    const h = (x: boolean) => { if (x) return false; return true; };\n    return h(r.active) && r.ready;\n  });\n}\n",
    );
    assert!(
        nested.is_empty(),
        "Nested non-predicate helper inside block callback should stay isolated: {nested:?}"
    );
}

#[test]
fn promise_then_empty_rejection_handler_positives() {
    // Exact v0.3.1 feedback repro via CLI.
    let (code, json) = run_staged_check_json(
        "src/task.ts",
        "export async function run(task: Promise<number>) {\n  return await task;\n}\n",
        "export async function run(task: Promise<number>) {\n  return await task.then(value => value, () => {});\n}\n",
    );
    assert_eq!(code, 1, "expected exit 1, json={json}");
    let findings = json["findings"].as_array().expect("findings array");
    assert_eq!(findings.len(), 1, "expected 1 finding: {findings:?}");
    assert_eq!(findings[0]["rule_id"], "empty-error-swallow");
    assert_eq!(findings[0]["severity"], "High");

    let cases = [
        (
            "add-empty-to-then",
            "export async function run(task: unknown) {\n  return await task.then(v => v);\n}\n",
            "export async function run(task: unknown) {\n  return await task.then(v => v, () => {});\n}\n",
        ),
        (
            "replace-logger-with-empty",
            "export async function run(task: unknown) {\n  return await task.then(v => v, err => console.warn(err));\n}\n",
            "export async function run(task: unknown) {\n  return await task.then(v => v, () => {});\n}\n",
        ),
        (
            "param-err-empty-block",
            "export async function run(task: unknown) {\n  return await task;\n}\n",
            "export async function run(task: unknown) {\n  return await task.then(v => v, (e) => {});\n}\n",
        ),
        (
            "function-expr-empty",
            "export async function run(task: unknown) {\n  return await task;\n}\n",
            "export async function run(task: unknown) {\n  return await task.then(v => v, function() {});\n}\n",
        ),
        (
            "arrow-undefined",
            "export async function run(task: unknown) {\n  return await task;\n}\n",
            "export async function run(task: unknown) {\n  return await task.then(v => v, () => undefined);\n}\n",
        ),
        (
            "arrow-void-0",
            "export async function run(task: unknown) {\n  return await task;\n}\n",
            "export async function run(task: unknown) {\n  return await task.then(v => v, () => void 0);\n}\n",
        ),
        (
            "promise-resolve",
            "export function run() {\n  return Promise.resolve(1);\n}\n",
            "export function run() {\n  return Promise.resolve(1).then(v => v, () => {});\n}\n",
        ),
        (
            "new-promise",
            "export function run() {\n  return new Promise(r => r(1));\n}\n",
            "export function run() {\n  return new Promise(r => r(1)).then(v => v, () => {});\n}\n",
        ),
        (
            "fetch-call",
            "export function run(url: string) {\n  return fetch(url);\n}\n",
            "export function run(url: string) {\n  return fetch(url).then(r => r, () => {});\n}\n",
        ),
        (
            "hoisted-async-fn",
            "export function run() {\n  return load();\n}\nasync function load() { return 1; }\n",
            "export function run() {\n  return load().then(v => v, () => {});\n}\nasync function load() { return 1; }\n",
        ),
        (
            "typed-promise-param",
            "export function run(task: Promise<void>) {\n  return task;\n}\n",
            "export function run(task: Promise<void>) {\n  return task.then(v => v, () => {});\n}\n",
        ),
        (
            "local-fetch-var",
            "export function run(url: string) {\n  const p = fetch(url);\n  return p;\n}\n",
            "export function run(url: string) {\n  const p = fetch(url);\n  return p.then(v => v, () => {});\n}\n",
        ),
        (
            "optional-chain-then",
            "export async function run(task?: Promise<void>) {\n  return await task;\n}\n",
            "export async function run(task?: Promise<void>) {\n  return await task?.then(v => v, () => {});\n}\n",
        ),
        (
            "paren-undefined",
            "export async function run(task: Promise<void>) {\n  return await task;\n}\n",
            "export async function run(task: Promise<void>) {\n  return await task.then(v => v, () => (undefined));\n}\n",
        ),
        (
            "globalthis-promise-resolve",
            "export function run() {\n  return globalThis.Promise.resolve(1);\n}\n",
            "export function run() {\n  return globalThis.Promise.resolve(1).then(v => v, () => {});\n}\n",
        ),
        (
            "globalthis-fetch",
            "export function run(url: string) {\n  return globalThis.fetch(url);\n}\n",
            "export function run(url: string) {\n  return globalThis.fetch(url).then(r => r, () => {});\n}\n",
        ),
        (
            "async-iife",
            "export function run() {\n  return (async () => 1)();\n}\n",
            "export function run() {\n  return (async () => 1)().then(v => v, () => {});\n}\n",
        ),
        (
            "this-async-method",
            "export class Svc {\n  async load() { return 1; }\n  run() { return this.load(); }\n}\n",
            "export class Svc {\n  async load() { return 1; }\n  run() { return this.load().then(v => v, () => {}); }\n}\n",
        ),
        (
            "promise-like-param",
            "export function run(task: PromiseLike<void>) {\n  return task;\n}\n",
            "export function run(task: PromiseLike<void>) {\n  return task.then(v => v, () => {});\n}\n",
        ),
        (
            "chained-promise-then-then",
            "export function run(url: string) {\n  return fetch(url).then(r => r);\n}\n",
            "export function run(url: string) {\n  return fetch(url).then(r => r).then(r => r, () => {});\n}\n",
        ),
        (
            "parent-catch-proves-promise",
            "export function run(task: any) {\n  return task.catch(log);\n}\n",
            "export function run(task: any) {\n  return task.then(v => v, () => {}).catch(log);\n}\n",
        ),
        (
            "block-shadow-preserves-outer-promise",
            "export function run(cond: boolean) {\n  const p = Promise.resolve(1);\n  if (cond) { const p = new Builder(); use(p); }\n  return p;\n}\n",
            "export function run(cond: boolean) {\n  const p = Promise.resolve(1);\n  if (cond) { const p = new Builder(); use(p); }\n  return p.then(v => v, () => {});\n}\n",
        ),
        (
            "for-of-outer-promise-survives",
            "export function run(p: Promise<void>, builders: Builder[]) {\n  for (const p of builders) { use(p); }\n  return p;\n}\n",
            "export function run(p: Promise<void>, builders: Builder[]) {\n  for (const p of builders) { use(p); }\n  return p.then(v => v, () => {});\n}\n",
        ),
    ];

    for (label, old_src, new_src) in cases {
        let findings = eval_single("src/task.ts", Lang::TypeScript, old_src, new_src);
        let swallows: Vec<_> = findings
            .iter()
            .filter(|f| f.rule_id == "empty-error-swallow")
            .collect();
        assert_eq!(
            swallows.len(),
            1,
            "{label}: expected 1 empty-error-swallow, got {findings:?}"
        );
        assert_eq!(swallows[0].severity, Severity::High, "{label}");
        // Non-empty `.then(ok, log)` counts as an error handler (matching `.catch(log)`),
        // so replacing a logger with `() => {}` drops error handlers 1 -> 0.
        if label != "replace-logger-with-empty" {
            assert!(
                !findings
                    .iter()
                    .any(|f| f.rule_id == "error-handling-weakened"),
                "{label}: should not double-fire error-handling-weakened: {findings:?}"
            );
        }
    }
}

#[test]
fn promise_then_guardrails_stay_quiet() {
    let (code, json) = run_staged_check_json(
        "src/task.ts",
        "export async function run(task: Promise<number>) {\n  return await task;\n}\n",
        "export async function run(task: Promise<number>) {\n  return await task.then(value => value, error => console.warn(error));\n}\n",
    );
    assert_eq!(code, 0, "logging handler should exit 0, json={json}");
    assert_eq!(json["findings"].as_array().unwrap().len(), 0, "{json}");

    let neg_cases = [
        (
            "commented-empty",
            "export async function run(task: Promise<void>) {\n  return await task;\n}\n",
            "export async function run(task: Promise<void>) {\n  return await task.then(v => v, () => { /* intentional */ });\n}\n",
        ),
        (
            "non-promise-builder",
            "export function run(builder: Builder) {\n  return builder;\n}\n",
            "export function run(builder: Builder) {\n  return builder.then(v => v, () => {});\n}\n",
        ),
        (
            "chained-non-promise-builder",
            "export function run(builder: Builder) {\n  return builder.then(a => a);\n}\n",
            "export function run(builder: Builder) {\n  return builder.then(a => a).then(v => v, () => {});\n}\n",
        ),
        (
            "unwrapped-await-result",
            "export async function run(url: string) {\n  const x = await fetch(url);\n  return x;\n}\n",
            "export async function run(url: string) {\n  const x = await fetch(url);\n  return x.then(v => v, () => {});\n}\n",
        ),
        (
            "async-fn-unknown-receiver",
            "export async function f(x: any) {\n  return x;\n}\n",
            "export async function f(x: any) {\n  return x.then(v => v, () => {});\n}\n",
        ),
        (
            "refactor-await-to-return",
            "export async function run(getData: () => any) {\n  await getData().then(ok => ok, log);\n}\n",
            "export async function run(getData: () => any) {\n  return getData().then(ok => ok, log);\n}\n",
        ),
        (
            "block-scope-promise-no-leak",
            "export function run(builder: Builder, cond: boolean) {\n  if (cond) { const builder = Promise.resolve(1); use(builder); }\n  return builder;\n}\n",
            "export function run(builder: Builder, cond: boolean) {\n  if (cond) { const builder = Promise.resolve(1); use(builder); }\n  return builder.then(v => v, () => {});\n}\n",
        ),
        (
            "destructured-param-shadow",
            "export function outer(x: Promise<void>) {\n  return ({ x }: { x: Builder }) => x;\n}\n",
            "export function outer(x: Promise<void>) {\n  return ({ x }: { x: Builder }) => x.then(v => v, () => {});\n}\n",
        ),
        (
            "destructured-var-shadow",
            "export function outer(x: Promise<void>) {\n  const { x } = makeBuilder();\n  return x;\n}\n",
            "export function outer(x: Promise<void>) {\n  const { x } = makeBuilder();\n  return x.then(v => v, () => {});\n}\n",
        ),
        (
            "static-async-does-not-poison-instance",
            "export class Svc {\n  static async load() { return 1; }\n  load() { return builder; }\n  run() { return this.load(); }\n}\n",
            "export class Svc {\n  static async load() { return 1; }\n  load() { return builder; }\n  run() { return this.load().then(v => v, () => {}); }\n}\n",
        ),
        (
            "async-generator-not-promise",
            "export function run() {\n  return gen();\n}\nasync function* gen() { yield 1; }\n",
            "export function run() {\n  return gen().then(v => v, () => {});\n}\nasync function* gen() { yield 1; }\n",
        ),
        (
            "async-generator-iife-not-promise",
            "export function run() {\n  return (async function*() { yield 1; })();\n}\n",
            "export function run() {\n  return (async function*() { yield 1; })().then(v => v, () => {});\n}\n",
        ),
        (
            "reassigned-promise-var-cleared",
            "export function run() {\n  let p = Promise.resolve(1);\n  p = builder;\n  return p;\n}\n",
            "export function run() {\n  let p = Promise.resolve(1);\n  p = builder;\n  return p.then(v => v, () => {});\n}\n",
        ),
        (
            "catch-param-shadows-promise",
            "export function run(err: Promise<void>) {\n  try { work(); } catch (err) { return err; }\n}\n",
            "export function run(err: Promise<void>) {\n  try { work(); } catch (err) { return err.then(v => v, () => {}); }\n}\n",
        ),
        (
            "static-method-ignores-instance-promise-methods",
            "export class Svc {\n  async load() { return 1; }\n  static load() { return builder; }\n  static run() { return this.load(); }\n}\n",
            "export class Svc {\n  async load() { return 1; }\n  static load() { return builder; }\n  static run() { return this.load().then(v => v, () => {}); }\n}\n",
        ),
        (
            "static-field-ignores-instance-promise-methods",
            "export class Svc {\n  async load() { return 1; }\n  static load() { return builder; }\n  static run = () => this.load();\n}\n",
            "export class Svc {\n  async load() { return 1; }\n  static load() { return builder; }\n  static run = () => this.load().then(v => v, () => {});\n}\n",
        ),
        (
            "defaulted-object-destructure-param-shadow",
            "export function outer(x: Promise<void>) {\n  return ({ x = makeBuilder() }: any) => x;\n}\n",
            "export function outer(x: Promise<void>) {\n  return ({ x = makeBuilder() }: any) => x.then(v => v, () => {});\n}\n",
        ),
        (
            "defaulted-object-destructure-var-shadow",
            "export function outer(x: Promise<void>, obj: any) {\n  const { x = makeBuilder() } = obj;\n  return x;\n}\n",
            "export function outer(x: Promise<void>, obj: any) {\n  const { x = makeBuilder() } = obj;\n  return x.then(v => v, () => {});\n}\n",
        ),
        (
            "object-destructure-reassignment-clears",
            "export function run() {\n  let p = Promise.resolve(1);\n  ({ p } = makeBuilder());\n  return p;\n}\n",
            "export function run() {\n  let p = Promise.resolve(1);\n  ({ p } = makeBuilder());\n  return p.then(v => v, () => {});\n}\n",
        ),
        (
            "array-destructure-reassignment-clears",
            "export function run() {\n  let p = Promise.resolve(1);\n  [p] = makeBuilders();\n  return p;\n}\n",
            "export function run() {\n  let p = Promise.resolve(1);\n  [p] = makeBuilders();\n  return p.then(v => v, () => {});\n}\n",
        ),
        (
            "for-loop-header-no-leak",
            "export function run(p: Builder, cond: boolean) {\n  for (let p = Promise.resolve(1); cond; ) { use(p); }\n  return p;\n}\n",
            "export function run(p: Builder, cond: boolean) {\n  for (let p = Promise.resolve(1); cond; ) { use(p); }\n  return p.then(v => v, () => {});\n}\n",
        ),
        (
            "for-of-binding-shadows-promise",
            "export function run(p: Promise<void>, builders: Builder[]) {\n  for (const p of builders) { use(p); }\n}\n",
            "export function run(p: Promise<void>, builders: Builder[]) {\n  for (const p of builders) { p.then(v => v, () => {}); }\n}\n",
        ),
    ];

    for (label, old_src, new_src) in neg_cases {
        let findings = eval_single("src/task.ts", Lang::TypeScript, old_src, new_src);
        assert!(
            findings.is_empty(),
            "{label}: expected 0 findings, got {findings:?}"
        );
    }
}

#[test]
fn jsx_conditional_rendering_positives_cli_exit_1() {
    let cases = [
        (
            "jsx-and-to-paren-or",
            "export function View({ ok, ready }: any) {\n  return <div>{ok && ready && <Badge />}</div>;\n}\n",
            "export function View({ ok, ready }: any) {\n  return <div>{(ok || ready) && <Badge />}</div>;\n}\n",
        ),
        (
            "jsx-and-to-unparen-or",
            "export function View({ ok, ready }: any) {\n  return <div>{ok && ready && <Badge />}</div>;\n}\n",
            "export function View({ ok, ready }: any) {\n  return <div>{ok || ready && <Badge />}</div>;\n}\n",
        ),
        (
            "jsx-fragment",
            "export function View({ ok, ready }: any) {\n  return <>{ok && ready && <Badge />}</>;\n}\n",
            "export function View({ ok, ready }: any) {\n  return <>{(ok || ready) && <Badge />}</>;\n}\n",
        ),
        (
            "jsx-negation",
            "export function View({ isOpen }: any) {\n  return <div>{isOpen && <Badge />}</div>;\n}\n",
            "export function View({ isOpen }: any) {\n  return <div>{!isOpen && <Badge />}</div>;\n}\n",
        ),
        (
            "jsx-map-nested-and",
            "export function List({ rows }: any) {\n  return <ul>{rows.map((r: any) => <li>{r.ok && r.ready && <Badge />}</li>)}</ul>;\n}\n",
            "export function List({ rows }: any) {\n  return <ul>{rows.map((r: any) => <li>{(r.ok || r.ready) && <Badge />}</li>)}</ul>;\n}\n",
        ),
        (
            "jsx-map-ternary",
            "export function List({ rows }: any) {\n  return <ul>{rows.map((r: any) => r.ok && r.ready ? <A /> : <B />)}</ul>;\n}\n",
            "export function List({ rows }: any) {\n  return <ul>{rows.map((r: any) => r.ok || r.ready ? <A /> : <B />)}</ul>;\n}\n",
        ),
        (
            "jsx-prop-edit-alongside-flip",
            "export function View({ ok, ready }: any) {\n  return <div>{ok && ready && <Badge color=\"red\" />}</div>;\n}\n",
            "export function View({ ok, ready }: any) {\n  return <div>{(ok || ready) && <Badge color=\"blue\" />}</div>;\n}\n",
        ),
        (
            "jsx-right-paren-and-to-or",
            "export function View({ ok, ready }: any) {\n  return <div>{ok && (ready && <Badge />)}</div>;\n}\n",
            "export function View({ ok, ready }: any) {\n  return <div>{ok || (ready && <Badge />)}</div>;\n}\n",
        ),
        (
            "jsx-attribute-conditional",
            "export function View({ ok, ready }: any) {\n  return <Card footer={ok && ready && <Footer />} />;\n}\n",
            "export function View({ ok, ready }: any) {\n  return <Card footer={(ok || ready) && <Footer />} />;\n}\n",
        ),
    ];

    for (label, old_src, new_src) in cases {
        let (code, json) = run_staged_check_json("src/view.tsx", old_src, new_src);
        assert_eq!(code, 1, "{label}: expected exit 1, json={json}");
        let findings = json["findings"].as_array().expect("findings array");
        assert_eq!(
            findings.len(),
            1,
            "{label}: expected 1 finding, got {findings:?}"
        );
        assert_eq!(findings[0]["rule_id"], "condition-inverted", "{label}");
        assert_eq!(findings[0]["severity"], "Medium", "{label}");
        assert_eq!(findings[0]["line"], 2, "{label}");
        if label == "jsx-map-ternary" {
            assert_eq!(findings[0]["symbol"], "List", "{label}");
            let before = findings[0]["context"]["before_snippet"]
                .as_str()
                .expect("before_snippet");
            let after = findings[0]["context"]["after_snippet"]
                .as_str()
                .expect("after_snippet");
            assert!(before.contains("? <JSX> : ..."), "{label}: {before}");
            assert!(after.contains("? <JSX> : ..."), "{label}: {after}");
        }
    }
}

#[test]
fn jsx_conditional_rendering_guardrails_stay_quiet() {
    let cases = [
        (
            "jsx-demorgan",
            "export function View({ a, b }: any) {\n  return <div>{!(a && b) && <Badge />}</div>;\n}\n",
            "export function View({ a, b }: any) {\n  return <div>{(!a || !b) && <Badge />}</div>;\n}\n",
        ),
        (
            "jsx-display-fallback",
            "export function View({ user }: any) {\n  return <span>{user.name || \"Guest\"}</span>;\n}\n",
            "export function View({ user }: any) {\n  return <span>{user.name && \"Guest\"}</span>;\n}\n",
        ),
        (
            "jsx-display-boolean-expr",
            "export function View({ a, b }: any) {\n  return <div>{a && b}</div>;\n}\n",
            "export function View({ a, b }: any) {\n  return <div>{a || b}</div>;\n}\n",
        ),
        (
            "jsx-element-or-element",
            "export function View() {\n  return <div>{<A /> || <B />}</div>;\n}\n",
            "export function View() {\n  return <div>{<A /> && <B />}</div>;\n}\n",
        ),
    ];

    for (label, old_src, new_src) in cases {
        let findings = eval_single("src/view.tsx", Lang::Tsx, old_src, new_src);
        assert!(
            findings.is_empty(),
            "{label}: expected 0 findings, got {findings:?}"
        );
    }
}

#[test]
fn condition_inverted_suggested_check_emits_concrete_witnesses_and_fallbacks() {
    let check_of = |old_src: &str, new_src: &str| -> String {
        let findings = eval_single("src/logic.ts", Lang::TypeScript, old_src, new_src);
        let inv = findings
            .iter()
            .find(|f| f.rule_id == "condition-inverted")
            .unwrap_or_else(|| panic!("missing condition-inverted in {findings:?}"));
        inv.context
            .as_ref()
            .expect("context")
            .suggested_check
            .clone()
    };

    assert_eq!(
        check_of(
            "export function visible(rows: any[]) {\n  return rows.filter(row => row.ok && row.ready);\n}\n",
            "export function visible(rows: any[]) {\n  return rows.filter(row => row.ok || row.ready);\n}\n",
        ),
        "Try row.ok=true, row.ready=false — result changes from false to true."
    );
    assert_eq!(
        check_of(
            "export function gate(a: boolean, b: boolean) {\n  if (a || b) { return 1; }\n  return 0;\n}\n",
            "export function gate(a: boolean, b: boolean) {\n  if (a && b) { return 1; }\n  return 0;\n}\n",
        ),
        "Try a=true, b=false — condition changes from true to false."
    );
    assert_eq!(
        check_of(
            "export function gate(a: boolean) {\n  if (!a) { return 1; }\n  return 0;\n}\n",
            "export function gate(a: boolean) {\n  if (a) { return 1; }\n  return 0;\n}\n",
        ),
        "Try a=true — condition changes from false to true."
    );
    assert_eq!(
        check_of(
            "export function gate(user: any) {\n  if (user && user.isAdmin) { return 1; }\n  return 0;\n}\n",
            "export function gate(user: any) {\n  if (user || user.isAdmin) { return 1; }\n  return 0;\n}\n",
        ),
        "Try user=true, user.isAdmin=false — condition changes from false to true."
    );
    assert_eq!(
        check_of(
            "export function gate(a: boolean, x: number) {\n  if (!(a && x > 5)) { return 1; }\n  return 0;\n}\n",
            "export function gate(a: boolean, x: number) {\n  if (a && x > 5) { return 1; }\n  return 0;\n}\n",
        ),
        "Try a=true, `x > 5` is false — condition changes from true to false."
    );
    assert_eq!(
        check_of(
            "export function gate(a: boolean, x: number) {\n  if (a && !(x > 5)) { return 1; }\n  return 0;\n}\n",
            "export function gate(a: boolean, x: number) {\n  if (a || x <= 5) { return 1; }\n  return 0;\n}\n",
        ),
        "Test `gate` with both truthy and falsy cases of `a || x <= 5` to verify the inverted polarity."
    );
    // 3+ atoms: safe don't-care pruning + earlier-atom null-guard preference.
    assert_eq!(
        check_of(
            "export function gate(a: boolean, b: boolean, c: boolean) {\n  if (a && b && c) { return 1; }\n  return 0;\n}\n",
            "export function gate(a: boolean, b: boolean, c: boolean) {\n  if ((a && b) || c) { return 1; }\n  return 0;\n}\n",
        ),
        "Try a=false, c=true — condition changes from false to true."
    );
    assert_eq!(
        check_of(
            "export function gate(user: any) {\n  if (user && user.profile && user.profile.active) { return 1; }\n  return 0;\n}\n",
            "export function gate(user: any) {\n  if ((user && user.profile) || user.profile.active) { return 1; }\n  return 0;\n}\n",
        ),
        "Try user.profile=true, user.profile.active=false — condition changes from false to true."
    );
    // Keyword comparison (`in`) backticked cleanly.
    assert_eq!(
        check_of(
            "export function gate(k: string, obj: any, ready: boolean) {\n  if (k in obj && ready) { return 1; }\n  return 0;\n}\n",
            "export function gate(k: string, obj: any, ready: boolean) {\n  if (k in obj || ready) { return 1; }\n  return 0;\n}\n",
        ),
        "Try `k in obj` is true, ready=false — condition changes from false to true."
    );
    // Boundary: n == 6 atoms still produces concrete witness.
    let six = check_of(
        "export function gate(a: boolean, b: boolean, c: boolean, d: boolean, e: boolean, g: boolean) {\n  if (a && b && c && d && e && g) { return 1; }\n  return 0;\n}\n",
        "export function gate(a: boolean, b: boolean, c: boolean, d: boolean, e: boolean, g: boolean) {\n  if (!(a && b && c && d && e && g)) { return 1; }\n  return 0;\n}\n",
    );
    assert!(
        six.starts_with("Try "),
        "expected 6-atom witness, got {six:?}"
    );

    // Fallbacks: > 6 atoms, overlapping compare refs, member+null compare, nullish atom, pure compare.
    let fallbacks = [
        (
            "too-many-atoms",
            "export function f(a: boolean, b: boolean, c: boolean, d: boolean, e: boolean, g: boolean, h: boolean) {\n  if (a && b && c && d && e && g && h) { return 1; }\n  return 0;\n}\n",
            "export function f(a: boolean, b: boolean, c: boolean, d: boolean, e: boolean, g: boolean, h: boolean) {\n  if (!(a && b && c && d && e && g && h)) { return 1; }\n  return 0;\n}\n",
        ),
        (
            "overlapping-compare-refs",
            "export function f(x: number) {\n  if (x > 0 && x < 10) { return 1; }\n  return 0;\n}\n",
            "export function f(x: number) {\n  if (x > 0 || x < 10) { return 1; }\n  return 0;\n}\n",
        ),
        (
            "member-and-null-compare",
            "export function f(user: any) {\n  if (user && user !== null) { return 1; }\n  return 0;\n}\n",
            "export function f(user: any) {\n  if (user || user !== null) { return 1; }\n  return 0;\n}\n",
        ),
        (
            "nullish-atom",
            "export function f(y: boolean) {\n  if (null && y) { return 1; }\n  return 0;\n}\n",
            "export function f(y: boolean) {\n  if (null || y) { return 1; }\n  return 0;\n}\n",
        ),
        (
            "pure-compare",
            "export function f(a: number, b: number) {\n  if (a > b) { return 1; }\n  return 0;\n}\n",
            "export function f(a: number, b: number) {\n  if (a <= b) { return 1; }\n  return 0;\n}\n",
        ),
    ];
    for (label, old_src, new_src) in fallbacks {
        let chk = check_of(old_src, new_src);
        assert!(
            chk.starts_with("Test `f` with both truthy and falsy cases"),
            "{label}: expected fallback template, got {chk:?}"
        );
    }
}

fn run_staged_repo_json(
    base: &[(&str, &str)],
    after: &[(&str, &str)],
    fail_on: &str,
) -> (i32, Value) {
    let repo = TempDir::new().expect("tempdir");
    git(repo.path(), &["init", "-q"]);
    git(repo.path(), &["config", "user.name", "Test"]);
    git(repo.path(), &["config", "user.email", "test@example.com"]);
    git(repo.path(), &["config", "commit.gpgsign", "false"]);

    for (rel, content) in base {
        let file = repo.path().join(rel);
        if let Some(parent) = file.parent() {
            fs::create_dir_all(parent).expect("mkdir");
        }
        fs::write(&file, content).expect("write base");
    }
    git(repo.path(), &["add", "-A"]);
    git(repo.path(), &["commit", "-q", "-m", "base"]);

    for (rel, content) in after {
        let file = repo.path().join(rel);
        if let Some(parent) = file.parent() {
            fs::create_dir_all(parent).expect("mkdir");
        }
        fs::write(&file, content).expect("write after");
    }
    git(repo.path(), &["add", "-A"]);

    let out = Command::new(env!("CARGO_BIN_EXE_tovmek"))
        .args([
            "check",
            "--staged",
            "--fail-on",
            fail_on,
            "--format",
            "json",
            "--repo",
        ])
        .arg(repo.path())
        .output()
        .expect("run tovmek");
    let code = out.status.code().expect("exit code");
    let json: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid json ({e}): stdout={}\nstderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (code, json)
}

#[test]
fn round2_return_object_field_order_and_optional_props() {
    let base_fn = "export async function read(id: string): Promise<{ total: number }> {\n  return { total: id.length };\n}\n";
    let base_reorder = "export async function read(id: string): Promise<{ total: number; note?: string }> {\n  return { total: id.length };\n}\n";

    // Case 5: add optional param -> Info (exit 0 on high and medium)
    let opt_param = "export async function read(id: string, trace?: boolean): Promise<{ total: number }> {\n  return { total: id.length };\n}\n";
    let (c_hi, j) = run_staged_repo_json(
        &[("src/api.ts", base_fn)],
        &[("src/api.ts", opt_param)],
        "high",
    );
    assert_eq!(c_hi, 0, "{j}");
    assert_eq!(j["findings"][0]["rule_id"], "public-api-changed", "{j}");
    assert_eq!(j["findings"][0]["severity"], "Info", "{j}");

    // Case 6: add optional return prop -> Info (exit 0 on high and medium)
    let opt_ret = "export async function read(id: string): Promise<{ total: number; note?: string }> {\n  return { total: id.length };\n}\n";
    let (c_hi, j) = run_staged_repo_json(
        &[("src/api.ts", base_fn)],
        &[("src/api.ts", opt_ret)],
        "high",
    );
    assert_eq!(c_hi, 0, "{j}");
    let (c_med, _) = run_staged_repo_json(
        &[("src/api.ts", base_fn)],
        &[("src/api.ts", opt_ret)],
        "medium",
    );
    assert_eq!(c_med, 0);
    assert_eq!(j["findings"].as_array().unwrap().len(), 1, "{j}");
    assert_eq!(j["findings"][0]["rule_id"], "public-api-changed", "{j}");
    assert_eq!(j["findings"][0]["severity"], "Info", "{j}");

    // Case 7: add both optional param and optional return prop -> single Info
    let opt_both = "export async function read(id: string, trace?: boolean): Promise<{ total: number; note?: string }> {\n  return { total: id.length };\n}\n";
    let (c_med, j) = run_staged_repo_json(
        &[("src/api.ts", base_fn)],
        &[("src/api.ts", opt_both)],
        "medium",
    );
    assert_eq!(c_med, 0, "{j}");
    assert_eq!(j["findings"].as_array().unwrap().len(), 1, "{j}");
    assert_eq!(j["findings"][0]["severity"], "Info", "{j}");

    // Case 8: reorder fields (plus ; vs , and trailing comma) -> 0 findings
    let reordered = "export async function read(id: string): Promise<{ note?: string, total: number, }> {\n  return { total: id.length };\n}\n";
    let (c_med, j) = run_staged_repo_json(
        &[("src/api.ts", base_reorder)],
        &[("src/api.ts", reordered)],
        "medium",
    );
    assert_eq!(c_med, 0, "{j}");
    assert_eq!(j["findings"].as_array().unwrap().len(), 0, "{j}");

    // Case 9: change required field type -> High (exit 1 on high and medium)
    let breaking_cases = [
        (
            "req-type-change",
            base_fn,
            "export async function read(id: string): Promise<{ total: string }> {\n  return { total: id };\n}\n",
        ),
        (
            "req-to-optional",
            base_fn,
            "export async function read(id: string): Promise<{ total?: number }> {\n  return { total: id.length };\n}\n",
        ),
        (
            "remove-required",
            "export async function read(id: string): Promise<{ total: number; ok: boolean }> {\n  return { total: id.length, ok: true };\n}\n",
            "export async function read(id: string): Promise<{ total: number }> {\n  return { total: id.length };\n}\n",
        ),
        ("remove-optional", base_reorder, base_fn),
        (
            "wrapper-change",
            base_fn,
            "export async function read(id: string): Promise<Array<{ total: number }>> {\n  return [{ total: id.length }];\n}\n",
        ),
        (
            "rest-hash-change",
            base_fn,
            "export async function read(id: string): Promise<{ total: number; [k: string]: unknown }> {\n  return { total: id.length };\n}\n",
        ),
    ];
    for (label, old_src, new_src) in breaking_cases {
        let (code, j) = run_staged_repo_json(
            &[("src/api.ts", old_src)],
            &[("src/api.ts", new_src)],
            "high",
        );
        assert_eq!(code, 1, "{label}: expected exit 1, json={j}");
        assert!(
            j["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["rule_id"] == "public-api-changed" && f["severity"] == "High"),
            "{label}: expected High public-api-changed, got {j}"
        );
    }

    // Extra wrappers: Readonly, PromiseLike, globalThis.Promise, intersection.
    let quiet_wrappers = [
        (
            "direct-obj-reorder",
            "export function r(): { a: number; b?: string } { return { a: 1 }; }\n",
            "export function r(): { b?: string; a: number } { return { a: 1 }; }\n",
        ),
        (
            "promise-readonly-reorder",
            "export async function r(): Promise<Readonly<{ a: number; b?: string }>> { return { a: 1 }; }\n",
            "export async function r(): Promise<Readonly<{ b?: string; a: number }>> { return { a: 1 }; }\n",
        ),
        (
            "globalthis-promise-async-toggle",
            "export function r(): globalThis.Promise<{ a: number }> { return Promise.resolve({ a: 1 }); }\n",
            "export async function r(): Promise<{ a: number }> { return { a: 1 }; }\n",
        ),
        (
            "promise-like-reorder",
            "export function r(): PromiseLike<{ a: number; b?: string }> { return Promise.resolve({ a: 1 }); }\n",
            "export function r(): PromiseLike<{ b?: string; a: number }> { return Promise.resolve({ a: 1 }); }\n",
        ),
        (
            "intersection-reorder",
            "export async function r(): Promise<({ a: number } & { b?: string })> { return { a: 1 }; }\n",
            "export async function r(): Promise<({ b?: string } & { a: number })> { return { a: 1 }; }\n",
        ),
    ];
    for (label, old_src, new_src) in quiet_wrappers {
        let findings = eval_single("src/api.ts", Lang::TypeScript, old_src, new_src);
        assert!(
            findings.is_empty(),
            "{label}: expected quiet, got {findings:?}"
        );
    }
}

#[test]
fn round2_sort_reversed_comparator_cli_exit_codes() {
    let old_src =
        "export function top(values: number[]) {\n  return values.sort((a, b) => b - a)[0];\n}\n";
    let new_src =
        "export function top(values: number[]) {\n  return values.sort((a, b) => a - b)[0];\n}\n";
    let (c_hi, j_hi) = run_staged_repo_json(
        &[("src/sort.ts", old_src)],
        &[("src/sort.ts", new_src)],
        "high",
    );
    assert_eq!(c_hi, 0, "{j_hi}");
    let (c_med, j_med) = run_staged_repo_json(
        &[("src/sort.ts", old_src)],
        &[("src/sort.ts", new_src)],
        "medium",
    );
    assert_eq!(c_med, 1, "{j_med}");
    assert_eq!(
        j_med["findings"].as_array().unwrap().len(),
        1,
        "expected single finding (no arithmetic-operator-changed): {j_med}"
    );
    assert_eq!(
        j_med["findings"][0]["rule_id"], "data-selection-changed",
        "{j_med}"
    );
    assert_eq!(j_med["findings"][0]["severity"], "Medium", "{j_med}");

    // Parameter rename -> exit 0 even on --fail-on medium.
    let renamed =
        "export function top(values: number[]) {\n  return values.sort((x, y) => y - x)[0];\n}\n";
    let (c_ren, j_ren) = run_staged_repo_json(
        &[("src/sort.ts", old_src)],
        &[("src/sort.ts", renamed)],
        "medium",
    );
    assert_eq!(c_ren, 0, "{j_ren}");
    assert_eq!(j_ren["findings"].as_array().unwrap().len(), 0, "{j_ren}");
}

#[test]
fn round2_moved_export_without_reexport_and_guardrails() {
    let index_old = "export function ok(): number {\n  return 1;\n}\nexport function read(id: string): number {\n  const base = id.trim().length;\n  return base + 1;\n}\n";
    let read_pub = "export function read(id: string): number {\n  const base = id.trim().length;\n  return base + 1;\n}\n";
    let read_priv = "function read(id: string): number {\n  const base = id.trim().length;\n  return base + 1;\n}\n";
    let index_ok_only = "export function ok(): number {\n  return 1;\n}\n";
    let consumer_old = "import { read } from './index';\nexport const n = read('abc');\n";
    let consumer_new = "import { read } from './impl';\nexport const n = read('abc');\n";

    // Case 1: Delete exported read -> High public-api-changed (exit 1 on high & medium).
    let (c_hi, j) = run_staged_repo_json(
        &[
            ("src/index.ts", index_old),
            ("src/consumer.ts", consumer_old),
        ],
        &[
            ("src/index.ts", index_ok_only),
            ("src/consumer.ts", consumer_old),
        ],
        "high",
    );
    assert_eq!(c_hi, 1, "delete: {j}");
    assert_eq!(j["findings"][0]["rule_id"], "public-api-changed", "{j}");
    assert_eq!(j["findings"][0]["severity"], "High", "{j}");

    // Case 2: Move read without re-export, consumer untouched -> High public-api-changed (NOT pure-move).
    let (c_hi, j) = run_staged_repo_json(
        &[
            ("src/index.ts", index_old),
            ("src/consumer.ts", consumer_old),
        ],
        &[("src/index.ts", index_ok_only), ("src/impl.ts", read_pub)],
        "high",
    );
    assert_eq!(c_hi, 1, "move without re-export: {j}");
    assert_eq!(j["findings"][0]["rule_id"], "public-api-changed", "{j}");
    assert_eq!(j["findings"][0]["severity"], "High", "{j}");
    assert_eq!(j["findings"][0]["path"], "src/index.ts", "{j}");
    assert!(
        j["findings"][0]["message"]
            .as_str()
            .unwrap_or("")
            .contains("without re-export"),
        "{j}"
    );
    let (c_med, _) = run_staged_repo_json(
        &[
            ("src/index.ts", index_old),
            ("src/consumer.ts", consumer_old),
        ],
        &[("src/index.ts", index_ok_only), ("src/impl.ts", read_pub)],
        "medium",
    );
    assert_eq!(c_med, 1);

    // Case 3: Move with valid re-export (named, .js ESM specifier, star) -> 0 findings (exit 0).
    let reexport_cases = [
        (
            "named",
            "export function ok(): number {\n  return 1;\n}\nexport { read } from './impl';\n",
        ),
        (
            "esm-js",
            "export function ok(): number {\n  return 1;\n}\nexport { read } from './impl.js';\n",
        ),
        (
            "star",
            "export function ok(): number {\n  return 1;\n}\nexport * from './impl';\n",
        ),
    ];
    for (label, index_new) in reexport_cases {
        let (code, j) = run_staged_repo_json(
            &[
                ("src/index.ts", index_old),
                ("src/consumer.ts", consumer_old),
            ],
            &[("src/index.ts", index_new), ("src/impl.ts", read_pub)],
            "medium",
        );
        assert_eq!(code, 0, "{label}: {j}");
        assert_eq!(j["findings"].as_array().unwrap().len(), 0, "{label}: {j}");
    }

    // Case 4: Move without re-export, prod consumer updated (direct and aliased) -> exit 0.
    let consumer_alias_old = "import { read as r } from './index';\nexport const n = r('abc');\n";
    let consumer_alias_new = "import { read as r } from './impl';\nexport const n = r('abc');\n";
    for (label, co, cn) in [
        ("direct-consumer", consumer_old, consumer_new),
        ("aliased-consumer", consumer_alias_old, consumer_alias_new),
    ] {
        let (code, j) = run_staged_repo_json(
            &[("src/index.ts", index_old), ("src/consumer.ts", co)],
            &[
                ("src/index.ts", index_ok_only),
                ("src/impl.ts", read_pub),
                ("src/consumer.ts", cn),
            ],
            "medium",
        );
        assert_eq!(code, 0, "{label}: {j}");
        assert_eq!(j["findings"].as_array().unwrap().len(), 0, "{label}: {j}");
    }

    // Test-only consumer update MUST NOT suppress broken prod export.
    let (code, j) = run_staged_repo_json(
        &[
            ("src/index.ts", index_old),
            ("tests/read.test.ts", consumer_old),
        ],
        &[
            ("src/index.ts", index_ok_only),
            ("src/impl.ts", read_pub),
            ("tests/read.test.ts", consumer_new),
        ],
        "high",
    );
    assert_eq!(code, 1, "test-only consumer update must still fail: {j}");

    // Traps that MUST still fire High:
    let broken_reexports = [
        (
            "star-wrong-module",
            "export function ok(): number {\n  return 1;\n}\nexport * from './other';\n",
            read_pub,
        ),
        (
            "star-as-namespace",
            "export function ok(): number {\n  return 1;\n}\nexport * as ns from './impl';\n",
            read_pub,
        ),
        (
            "renamed-reexport",
            "export function ok(): number {\n  return 1;\n}\nexport { read as r } from './impl';\n",
            read_pub,
        ),
        (
            "type-only-reexport-of-value",
            "export function ok(): number {\n  return 1;\n}\nexport type { read } from './impl';\n",
            read_pub,
        ),
        (
            "reexport-of-private-moved-fn",
            "export function ok(): number {\n  return 1;\n}\nexport { read } from './impl';\n",
            read_priv,
        ),
    ];
    for (label, index_new, impl_src) in broken_reexports {
        let (code, j) = run_staged_repo_json(
            &[
                ("src/index.ts", index_old),
                ("src/other.ts", "export const x = 1;\n"),
            ],
            &[
                ("src/index.ts", index_new),
                ("src/impl.ts", impl_src),
                ("src/other.ts", "export const x = 1;\n"),
            ],
            "high",
        );
        assert_eq!(code, 1, "{label}: expected exit 1, json={j}");
        assert!(
            j["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["rule_id"] == "public-api-changed" && f["severity"] == "High"),
            "{label}: expected High public-api-changed, got {j}"
        );
    }

    // `export *` must NOT preserve a moved default export.
    let def_old = "export function ok(): number {\n  return 1;\n}\nexport default function read(id: string): number {\n  const base = id.trim().length;\n  return base + 1;\n}\n";
    let (code, j) = run_staged_repo_json(
        &[("src/index.ts", def_old)],
        &[
            (
                "src/index.ts",
                "export function ok(): number {\n  return 1;\n}\nexport * from './impl';\n",
            ),
            (
                "src/impl.ts",
                "export default function read(id: string): number {\n  const base = id.trim().length;\n  return base + 1;\n}\n",
            ),
        ],
        "high",
    );
    assert_eq!(code, 1, "export * must not preserve default: {j}");

    // Private helper moved across files -> 0 findings.
    let priv_old = "export function ok(): number {\n  return 1;\n}\nfunction helper(id: string): number {\n  const base = id.trim().length;\n  return base + 1;\n}\n";
    let priv_impl = "function helper(id: string): number {\n  const base = id.trim().length;\n  return base + 1;\n}\n";
    let (code, j) = run_staged_repo_json(
        &[("src/index.ts", priv_old)],
        &[("src/index.ts", index_ok_only), ("src/impl.ts", priv_impl)],
        "medium",
    );
    assert_eq!(code, 0, "private move should be quiet: {j}");
    assert_eq!(j["findings"].as_array().unwrap().len(), 0, "{j}");

    // Named re-export to wrong module (other.ts lacks `read`) -> High.
    let (code, j) = run_staged_repo_json(
        &[
            ("src/index.ts", index_old),
            ("src/other.ts", "export const x = 1;\n"),
        ],
        &[
            (
                "src/index.ts",
                "export function ok(): number {\n  return 1;\n}\nexport { read } from './other';\n",
            ),
            ("src/impl.ts", read_pub),
            ("src/other.ts", "export const x = 1;\n"),
        ],
        "high",
    );
    assert_eq!(code, 1, "named re-export to wrong module: {j}");

    // Consumer updated to private unexported moved fn -> High.
    let (code, j) = run_staged_repo_json(
        &[
            ("src/index.ts", index_old),
            ("src/consumer.ts", consumer_old),
        ],
        &[
            ("src/index.ts", index_ok_only),
            ("src/impl.ts", read_priv),
            ("src/consumer.ts", consumer_new),
        ],
        "high",
    );
    assert_eq!(code, 1, "consumer updated to private fn: {j}");

    // Consumer updated while sibling non-test barrel in the diff still re-exports from old path -> High.
    let barrel_old = "export { read } from './index';\n";
    let barrel_new = "export { read } from './index';\nexport const b = 1;\n";
    let (code, j) = run_staged_repo_json(
        &[
            ("src/index.ts", index_old),
            ("src/consumer.ts", consumer_old),
            ("src/barrel.ts", barrel_old),
        ],
        &[
            ("src/index.ts", index_ok_only),
            ("src/impl.ts", read_pub),
            ("src/consumer.ts", consumer_new),
            ("src/barrel.ts", barrel_new),
        ],
        "high",
    );
    assert_eq!(code, 1, "stale sibling barrel re-export: {j}");

    // Destination barrel with private `read` + unrelated `export * from './other'` -> High.
    let impl_priv_star = "export * from './other';\nfunction read(id: string): number {\n  const base = id.trim().length;\n  return base + 1;\n}\n";
    let (code, j) = run_staged_repo_json(
        &[
            ("src/index.ts", index_old),
            ("src/other.ts", "export const x = 1;\n"),
        ],
        &[
            (
                "src/index.ts",
                "export function ok(): number {\n  return 1;\n}\nexport { read } from './impl';\n",
            ),
            ("src/impl.ts", impl_priv_star),
            ("src/other.ts", "export const x = 1;\n"),
        ],
        "high",
    );
    assert_eq!(code, 1, "dest barrel unrelated export *: {j}");

    // Named `export default class Service`: `export *` must fail High; `export { default }` stays quiet.
    let def_cls_old = "export function ok(): number {\n  return 1;\n}\nexport default class Service {\n  run(x: number): number {\n    return x + 1;\n  }\n}\n";
    let def_cls_impl =
        "export default class Service {\n  run(x: number): number {\n    return x + 1;\n  }\n}\n";
    let (code, j) = run_staged_repo_json(
        &[("src/index.ts", def_cls_old)],
        &[
            (
                "src/index.ts",
                "export function ok(): number {\n  return 1;\n}\nexport * from './impl';\n",
            ),
            ("src/impl.ts", def_cls_impl),
        ],
        "high",
    );
    assert_eq!(code, 1, "export * must not preserve default class: {j}");
    let (code, j) = run_staged_repo_json(
        &[("src/index.ts", def_cls_old)],
        &[
            (
                "src/index.ts",
                "export function ok(): number {\n  return 1;\n}\nexport { default } from './impl';\n",
            ),
            ("src/impl.ts", def_cls_impl),
        ],
        "medium",
    );
    assert_eq!(
        code, 0,
        "export {{ default }} must preserve default class: {j}"
    );

    // Moving a class method between internal classes must NOT trigger "without re-export".
    let cls_a_old = "class Internal {\n  keep(): number { return 0; }\n  helper(id: string): number {\n    const base = id.trim().length;\n    return base + 1;\n  }\n}\n";
    let cls_a_new = "class Internal {\n  keep(): number { return 0; }\n}\n";
    let cls_b_new = "class Target {\n  helper(id: string): number {\n    const base = id.trim().length;\n    return base + 1;\n  }\n}\n";
    let (code, j) = run_staged_repo_json(
        &[("src/a.ts", cls_a_old)],
        &[("src/a.ts", cls_a_new), ("src/b.ts", cls_b_new)],
        "medium",
    );
    assert_eq!(code, 0, "class method move must stay quiet: {j}");
    assert_eq!(j["findings"].as_array().unwrap().len(), 0, "{j}");

    // Same-line unrelated re-export + local `export default function` stays preserved;
    // same-line `export { default } from './other'; export function read` moved without re-export MUST fail High;
    // excess `../../index` and explicit `./impl.ts` -> `src/impl/index.ts` do NOT falsely match.
    let (code, j) = run_staged_repo_json(
        &[
            ("src/index.ts", def_old),
            ("src/other.ts", "export const x = 1;\n"),
        ],
        &[
            (
                "src/index.ts",
                "export function ok(): number {\n  return 1;\n}\nexport { x } from './other'; export default function fallback(id: string): number { return 0; }\n",
            ),
            (
                "src/impl.ts",
                "export default function read(id: string): number {\n  const base = id.trim().length;\n  return base + 1;\n}\n",
            ),
            ("src/other.ts", "export const x = 1;\n"),
        ],
        "medium",
    );
    assert_eq!(
        code, 0,
        "same-line unrelated re-export + local default fn: {j}"
    );

    let (code, j) = run_staged_repo_json(
        &[
            (
                "src/index.ts",
                "export function ok(): number {\n  return 1;\n}\nexport { default } from './other'; export function read(id: string): number {\n  const base = id.trim().length;\n  return base + 1;\n}\n",
            ),
            ("src/other.ts", "export default 1;\n"),
        ],
        &[
            (
                "src/index.ts",
                "export function ok(): number {\n  return 1;\n}\nexport { default } from './other';\n",
            ),
            ("src/impl.ts", read_pub),
            ("src/other.ts", "export default 1;\n"),
        ],
        "high",
    );
    assert_eq!(
        code, 1,
        "same-line default re-export must not mask moved named export: {j}"
    );
    assert!(
        j["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule_id"] == "public-api-changed" && f["severity"] == "High"),
        "expected High public-api-changed for same-line named move: {j}"
    );

    let (code, j) = run_staged_repo_json(
        &[("src/index.ts", index_old)],
        &[
            (
                "src/index.ts",
                "export function ok(): number {\n  return 1;\n}\nexport { read } from './impl.ts';\n",
            ),
            ("src/impl/index.ts", read_pub),
        ],
        "high",
    );
    assert_eq!(
        code, 1,
        "explicit ./impl.ts must not match src/impl/index.ts: {j}"
    );
}

#[test]
fn r2_pure_move_export_edge_cases() {
    let ok_only = "export function ok(): number {\n  return 1;\n}\n";
    let read_named = "export function read(id: string): number {\n  const base = id.trim().length;\n  return base + 1;\n}\n";
    let index_old = format!("{ok_only}{read_named}");
    let read_default_named = "export default function read(id: string): number {\n  const base = id.trim().length;\n  return base + 1;\n}\n";
    let read_default_anon = "export default function (id: string): number {\n  const base = id.trim().length;\n  return base + 1;\n}\n";

    // 1. Moving named `export function read` -> `export default function read` must NOT satisfy named lookups.
    let named_to_default_fail_cases = [
        (
            "named-reexport-of-default",
            vec![
                ("src/index.ts", index_old.as_str()),
                (
                    "src/consumer.ts",
                    "import { read } from './index';\nexport const v = read('a');\n",
                ),
            ],
            vec![
                (
                    "src/index.ts",
                    "export function ok(): number {\n  return 1;\n}\nexport { read } from './impl';\n",
                ),
                ("src/impl.ts", read_default_named),
                (
                    "src/consumer.ts",
                    "import { read } from './index';\nexport const v = read('a');\n",
                ),
            ],
        ),
        (
            "star-reexport-of-default",
            vec![("src/index.ts", index_old.as_str())],
            vec![
                (
                    "src/index.ts",
                    "export function ok(): number {\n  return 1;\n}\nexport * from './impl';\n",
                ),
                ("src/impl.ts", read_default_named),
            ],
        ),
        (
            "consumer-named-import-of-default",
            vec![
                ("src/index.ts", index_old.as_str()),
                (
                    "src/consumer.ts",
                    "import { read } from './index';\nexport const v = read('a');\n",
                ),
            ],
            vec![
                ("src/index.ts", ok_only),
                ("src/impl.ts", read_default_named),
                (
                    "src/consumer.ts",
                    "import { read } from './impl';\nexport const v = read('a');\n",
                ),
            ],
        ),
    ];
    for (label, before, after) in named_to_default_fail_cases {
        let (code, j) = run_staged_repo_json(&before, &after, "high");
        assert_eq!(code, 1, "{label}: expected exit 1, got {j}");
        assert!(
            j["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["rule_id"] == "public-api-changed" && f["severity"] == "High"),
            "{label}: expected High public-api-changed, got {j}"
        );
    }

    // 2. Positive controls: default import update and `export { default as read }` preserve `read`.
    let (code, j) = run_staged_repo_json(
        &[
            ("src/index.ts", index_old.as_str()),
            (
                "src/consumer.ts",
                "import { read } from './index';\nexport const v = read('a');\n",
            ),
        ],
        &[
            ("src/index.ts", ok_only),
            ("src/impl.ts", read_default_named),
            (
                "src/consumer.ts",
                "import read from './impl';\nexport const v = read('a');\n",
            ),
        ],
        "high",
    );
    assert_eq!(code, 0, "updated default import should stay quiet: {j}");

    let (code, j) = run_staged_repo_json(
        &[("src/index.ts", index_old.as_str())],
        &[
            (
                "src/index.ts",
                "export function ok(): number {\n  return 1;\n}\nexport { default as read } from './impl';\n",
            ),
            ("src/impl.ts", read_default_named),
        ],
        "high",
    );
    assert_eq!(
        code, 0,
        "export {{ default as read }} should preserve read: {j}"
    );

    // 3. Named `export class Service` -> `export default class Service` with `export { Service }` fails High.
    let (code, j) = run_staged_repo_json(
        &[(
            "src/index.ts",
            "export function ok(): number {\n  return 1;\n}\nexport class Service {\n  run(x: number): number {\n    return x + 1;\n  }\n}\n",
        )],
        &[
            (
                "src/index.ts",
                "export function ok(): number {\n  return 1;\n}\nexport { Service } from './impl';\n",
            ),
            (
                "src/impl.ts",
                "export default class Service {\n  run(x: number): number {\n    return x + 1;\n  }\n}\n",
            ),
        ],
        "high",
    );
    assert_eq!(
        code, 1,
        "export {{ Service }} must not match default class: {j}"
    );
    assert!(
        j["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule_id"] == "public-api-changed" && f["severity"] == "High"),
        "expected High public-api-changed for default class move: {j}"
    );

    // 4. Cycle guard keyed by (file_idx, sym_name): `export * from './impl'; export { default as read } from './impl';`
    let (code, j) = run_staged_repo_json(
        &[("src/index.ts", index_old.as_str())],
        &[
            (
                "src/index.ts",
                "export function ok(): number {\n  return 1;\n}\nexport * from './impl';\nexport { default as read } from './impl';\n",
            ),
            ("src/impl.ts", read_default_anon),
        ],
        "medium",
    );
    assert_eq!(
        code, 0,
        "star + default-as-read cycle guard must stay quiet: {j}"
    );
    assert_eq!(j["findings"].as_array().unwrap().len(), 0, "{j}");

    // 5a. Stale sibling barrel `export * as ns from './index';` (touched so git diff --staged includes it).
    let (code, j) = run_staged_repo_json(
        &[
            ("src/index.ts", index_old.as_str()),
            (
                "src/consumer.ts",
                "import { read } from './index';\nexport const v = read('a');\n",
            ),
            ("src/barrel.ts", "export * as ns from './index';\n"),
        ],
        &[
            ("src/index.ts", ok_only),
            ("src/impl.ts", read_named),
            (
                "src/consumer.ts",
                "import { read } from './impl';\nexport const v = read('a');\n",
            ),
            (
                "src/barrel.ts",
                "// barrel\nexport * as ns from './index';\n",
            ),
        ],
        "high",
    );
    assert_eq!(
        code, 1,
        "stale namespace re-export barrel must fail High: {j}"
    );
    assert!(
        j["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule_id"] == "public-api-changed" && f["severity"] == "High"),
        "expected High public-api-changed for stale namespace barrel: {j}"
    );

    // 5b. `export * as ns from './impl';` in `src/index.ts` does NOT preserve named `read`.
    let (code, j) = run_staged_repo_json(
        &[("src/index.ts", index_old.as_str())],
        &[
            (
                "src/index.ts",
                "export function ok(): number {\n  return 1;\n}\nexport * as ns from './impl';\n",
            ),
            ("src/impl.ts", read_named),
        ],
        "high",
    );
    assert_eq!(
        code, 1,
        "namespace re-export must not preserve named read: {j}"
    );
    assert!(
        j["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule_id"] == "public-api-changed" && f["severity"] == "High"),
        "expected High public-api-changed for namespace re-export: {j}"
    );
}
