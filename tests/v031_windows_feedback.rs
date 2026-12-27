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
        assert!(
            !findings
                .iter()
                .any(|f| f.rule_id == "error-handling-weakened"),
            "{label}: should not double-fire error-handling-weakened: {findings:?}"
        );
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
        "Try a=true, `x > 5` is true — condition changes from false to true."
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
        "Try user=false, user.profile.active=true — condition changes from false to true."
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
