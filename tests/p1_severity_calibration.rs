use tovmek::classify::FileTier;
use tovmek::delta::compute_diff_deltas;
use tovmek::ir::FileSemantics;
use tovmek::lang::extract;
use tovmek::line_diff::diff_lines;
use tovmek::parse::{Lang, parse_bytes};
use tovmek::rules::{Finding, FindingKind, RuleFileInput, Severity, evaluate_file_rules};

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

fn api_findings(findings: &[Finding]) -> Vec<&Finding> {
    findings
        .iter()
        .filter(|f| f.rule_id == "public-api-changed")
        .collect()
}

fn inv_findings(findings: &[Finding]) -> Vec<&Finding> {
    findings
        .iter()
        .filter(|f| f.rule_id == "condition-inverted")
        .collect()
}

#[test]
fn interface_severity_calibration_and_noops() {
    let base = "export interface User {\n  id: number;\n  name: string;\n  bio?: string;\n}\n";

    // Add optional prop -> Info Signal.
    let f = eval_single(
        "src/types.ts",
        Lang::TypeScript,
        base,
        "export interface User {\n  id: number;\n  name: string;\n  bio?: string;\n  email?: string;\n}\n",
    );
    let api = api_findings(&f);
    assert_eq!(api.len(), 1, "{f:?}");
    assert_eq!(api[0].severity, Severity::Info);
    assert_eq!(api[0].kind, FindingKind::Signal);
    assert!(api[0].message.contains("email"), "{}", api[0].message);
    assert!(api[0].context.is_none());

    // Add required prop -> Medium Signal.
    let f = eval_single(
        "src/types.ts",
        Lang::TypeScript,
        base,
        "export interface User {\n  id: number;\n  name: string;\n  bio?: string;\n  email: string;\n}\n",
    );
    let api = api_findings(&f);
    assert_eq!(api.len(), 1, "{f:?}");
    assert_eq!(api[0].severity, Severity::Medium);
    assert_eq!(api[0].kind, FindingKind::Signal);

    // Remove required prop -> High Alert.
    let f = eval_single(
        "src/types.ts",
        Lang::TypeScript,
        base,
        "export interface User {\n  name: string;\n  bio?: string;\n}\n",
    );
    let api = api_findings(&f);
    assert_eq!(api.len(), 1, "{f:?}");
    assert_eq!(api[0].severity, Severity::High);
    assert_eq!(api[0].kind, FindingKind::Alert);
    assert!(api[0].message.contains("id"), "{}", api[0].message);

    // Remove optional prop -> Medium Signal.
    let f = eval_single(
        "src/types.ts",
        Lang::TypeScript,
        base,
        "export interface User {\n  id: number;\n  name: string;\n}\n",
    );
    let api = api_findings(&f);
    assert_eq!(api.len(), 1, "{f:?}");
    assert_eq!(api[0].severity, Severity::Medium);
    assert_eq!(api[0].kind, FindingKind::Signal);

    // Tighten optional to required -> Medium Signal.
    let f = eval_single(
        "src/types.ts",
        Lang::TypeScript,
        base,
        "export interface User {\n  id: number;\n  name: string;\n  bio: string;\n}\n",
    );
    let api = api_findings(&f);
    assert_eq!(api.len(), 1, "{f:?}");
    assert_eq!(api[0].severity, Severity::Medium);
    assert_eq!(api[0].kind, FindingKind::Signal);

    // Toggle readonly on prop -> Medium Signal.
    let f = eval_single(
        "src/types.ts",
        Lang::TypeScript,
        base,
        "export interface User {\n  readonly id: number;\n  name: string;\n  bio?: string;\n}\n",
    );
    let api = api_findings(&f);
    assert_eq!(api.len(), 1, "{f:?}");
    assert_eq!(api[0].severity, Severity::Medium);
    assert_eq!(api[0].kind, FindingKind::Signal);

    // Comment, formatting, and member-reorder-only edits -> 0 public-api-changed.
    let reformatted = "\
export interface User {
  // reordered members
  bio?: string;
  name: string; /* inline comment */
  id: number
}
";
    let f = eval_single("src/types.ts", Lang::TypeScript, base, reformatted);
    assert!(
        api_findings(&f).is_empty(),
        "comment/format/reorder should emit 0 public-api-changed: {f:?}"
    );
}

#[test]
fn type_alias_inline_props_and_param_calibration() {
    let props_base = "export type Props = {\n  title: string;\n  subtitle?: string;\n};\n";

    // Type alias: add optional prop -> Info Signal.
    let f = eval_single(
        "src/props.ts",
        Lang::TypeScript,
        props_base,
        "export type Props = {\n  title: string;\n  subtitle?: string;\n  icon?: string;\n};\n",
    );
    let api = api_findings(&f);
    assert_eq!(api.len(), 1, "{f:?}");
    assert_eq!(api[0].severity, Severity::Info);
    assert_eq!(api[0].kind, FindingKind::Signal);

    // Type alias: add required prop -> Medium Signal.
    let f = eval_single(
        "src/props.ts",
        Lang::TypeScript,
        props_base,
        "export type Props = {\n  title: string;\n  subtitle?: string;\n  id: string;\n};\n",
    );
    let api = api_findings(&f);
    assert_eq!(api.len(), 1, "{f:?}");
    assert_eq!(api[0].severity, Severity::Medium);
    assert_eq!(api[0].kind, FindingKind::Signal);

    // Type alias: remove required prop -> High Alert.
    let f = eval_single(
        "src/props.ts",
        Lang::TypeScript,
        props_base,
        "export type Props = {\n  subtitle?: string;\n};\n",
    );
    let api = api_findings(&f);
    assert_eq!(api.len(), 1, "{f:?}");
    assert_eq!(api[0].severity, Severity::High);
    assert_eq!(api[0].kind, FindingKind::Alert);

    // Type alias intersection reorder + comment -> 0 public-api-changed.
    let f = eval_single(
        "src/props.ts",
        Lang::TypeScript,
        "export type Extended = Base & { a: string; b?: number };\n",
        "export type Extended = { /* c */ b?: number; a: string } & Base;\n",
    );
    assert!(api_findings(&f).is_empty(), "{f:?}");

    // Inline function component props: loosen refresh -> optional (Info Signal).
    let sources_old = "\
export function Sources({ game, feed, refresh }: { game: Game; feed: Feed; refresh: () => void }) {
  return refresh();
}
";
    let sources_loosen = "\
export function Sources({ game, feed, refresh }: { game: Game; feed: Feed; refresh?: () => void }) {
  return refresh?.();
}
";
    let f = eval_single("src/Sources.tsx", Lang::Tsx, sources_old, sources_loosen);
    let api = api_findings(&f);
    assert_eq!(api.len(), 1, "{f:?}");
    assert_eq!(api[0].severity, Severity::Info);
    assert_eq!(api[0].kind, FindingKind::Signal);

    // Inline function component props: add optional prop -> Info Signal.
    let f = eval_single(
        "src/Sources.tsx",
        Lang::Tsx,
        sources_old,
        "\
export function Sources({ game, feed, refresh, dense }: { game: Game; feed: Feed; refresh: () => void; dense?: boolean }) {
  return refresh();
}
",
    );
    let api = api_findings(&f);
    assert_eq!(api.len(), 1, "{f:?}");
    assert_eq!(api[0].severity, Severity::Info);
    assert_eq!(api[0].kind, FindingKind::Signal);

    // Inline function component props: add required prop -> Medium Signal.
    let f = eval_single(
        "src/Sources.tsx",
        Lang::Tsx,
        sources_old,
        "\
export function Sources({ game, feed, refresh, locale }: { game: Game; feed: Feed; refresh: () => void; locale: string }) {
  return refresh();
}
",
    );
    let api = api_findings(&f);
    assert_eq!(api.len(), 1, "{f:?}");
    assert_eq!(api[0].severity, Severity::Medium);
    assert_eq!(api[0].kind, FindingKind::Signal);

    // Inline function component props: remove required prop -> High Alert.
    let f = eval_single(
        "src/Sources.tsx",
        Lang::Tsx,
        sources_old,
        "\
export function Sources({ feed, refresh }: { feed: Feed; refresh: () => void }) {
  return refresh();
}
",
    );
    let api = api_findings(&f);
    assert_eq!(api.len(), 1, "{f:?}");
    assert_eq!(api[0].severity, Severity::High);
    assert_eq!(api[0].kind, FindingKind::Alert);

    // Arrow component `export const Card = ({ title }: { title: string }) => ...`:
    // add optional prop (even with destructuring binding change) -> Info Signal.
    let card_old = "export const Card = ({ title }: { title: string }) => <div>{title}</div>;\n";
    let card_opt = "export const Card = ({ title, sub }: { title: string; sub?: string }) => <div>{title}{sub}</div>;\n";
    let f = eval_single("src/Card.tsx", Lang::Tsx, card_old, card_opt);
    let api = api_findings(&f);
    assert_eq!(api.len(), 1, "{f:?}");
    assert_eq!(api[0].severity, Severity::Info);
    assert_eq!(api[0].kind, FindingKind::Signal);

    // Append optional `?`, default `= false`, and rest `...rest: string[]` params -> Info Signal.
    let fn_old = "export function load(id: string): boolean { return Boolean(id); }\n";
    for fn_new in [
        "export function load(id: string, strict?: boolean): boolean { return Boolean(id); }\n",
        "export function load(id: string, strict = false): boolean { return Boolean(id); }\n",
        "export function load(id: string, ...rest: string[]): boolean { return Boolean(id); }\n",
    ] {
        let f = eval_single("src/load.ts", Lang::TypeScript, fn_old, fn_new);
        let api = api_findings(&f);
        assert_eq!(api.len(), 1, "case={fn_new} findings={f:?}");
        assert_eq!(api[0].severity, Severity::Info, "case={fn_new}");
        assert_eq!(api[0].kind, FindingKind::Signal, "case={fn_new}");
    }

    // Append required param -> Medium Signal.
    let f = eval_single(
        "src/load.ts",
        Lang::TypeScript,
        fn_old,
        "export function load(id: string, strict: boolean): boolean { return Boolean(id); }\n",
    );
    let api = api_findings(&f);
    assert_eq!(api.len(), 1, "{f:?}");
    assert_eq!(api[0].severity, Severity::Medium);
    assert_eq!(api[0].kind, FindingKind::Signal);

    // Outer variable type annotation change on assigned arrow fn stays Medium,
    // even when parameter union types only differ non-canonically.
    let f = eval_single(
        "src/handler.ts",
        Lang::TypeScript,
        "export const handle: OldHandler = (x) => x;\n",
        "export const handle: NewHandler = (x) => x;\n",
    );
    let api = api_findings(&f);
    assert_eq!(api.len(), 1, "{f:?}");
    assert_eq!(api[0].severity, Severity::Medium);
    assert_eq!(api[0].kind, FindingKind::Signal);

    let f = eval_single(
        "src/handler.ts",
        Lang::TypeScript,
        "export const handle: OldHandler = (x: string | number) => x;\n",
        "export const handle: NewHandler = (x: number | string) => x;\n",
    );
    let api = api_findings(&f);
    assert_eq!(api.len(), 1, "{f:?}");
    assert_eq!(api[0].severity, Severity::Medium);
    assert_eq!(api[0].kind, FindingKind::Signal);

    // Outer variable type annotation change stays Medium even when an optional param is also added.
    let f = eval_single(
        "src/handler.ts",
        Lang::TypeScript,
        "export const handle: OldHandler = (x: string) => x;\n",
        "export const handle: NewHandler = (x: string, opts?: Opts) => x;\n",
    );
    let api = api_findings(&f);
    assert_eq!(api.len(), 1, "{f:?}");
    assert_eq!(api[0].severity, Severity::Medium);
    assert_eq!(api[0].kind, FindingKind::Signal);

    // Bare arrow param formatting/rename on default export -> 0 public-api-changed.
    for (label, old_src, new_src) in [
        (
            "bare_to_paren_arrow",
            "export default x => x;\n",
            "export default (x) => x;\n",
        ),
        (
            "bare_arrow_param_rename",
            "export default x => x;\n",
            "export default y => y;\n",
        ),
    ] {
        let f = eval_single("src/handler.ts", Lang::TypeScript, old_src, new_src);
        assert!(api_findings(&f).is_empty(), "{label}: {f:?}");
    }

    // Non-canonical params and return with unchanged outer callable prefix -> 0 findings.
    let f = eval_single(
        "src/handler.ts",
        Lang::TypeScript,
        "export function f(x: string | number): string[] { return []; }\n",
        "export function f(x: number | string): Array<string> { return []; }\n",
    );
    assert!(api_findings(&f).is_empty(), "{f:?}");
}

#[test]
fn return_type_changes_and_canonical_noops() {
    let breaking_cases = [
        (
            "concrete_change",
            "export function get(): number { return 1; }\n",
            "export function get(): string { return '1'; }\n",
        ),
        (
            "nullable_widening",
            "export function find(): User { return u; }\n",
            "export function find(): User | null { return u; }\n",
        ),
        (
            "undefined_widening",
            "export function find(): T { return u; }\n",
            "export function find(): T | undefined { return u; }\n",
        ),
        (
            "to_void",
            "export function run(): User { return u; }\n",
            "export function run(): void { return; }\n",
        ),
        (
            "wrap_promise",
            "export function fetchUser(): User { return u; }\n",
            "export function fetchUser(): Promise<User> { return Promise.resolve(u); }\n",
        ),
        (
            "sync_to_async",
            "export function load(): User { return u; }\n",
            "export async function load(): Promise<User> { return u; }\n",
        ),
        (
            "async_to_sync",
            "export async function load(): Promise<User> { return u; }\n",
            "export function load(): User { return u; }\n",
        ),
        (
            "sync_to_async_promise_inner_change",
            "export function fetchUser(): Promise<User> { return Promise.resolve(u); }\n",
            "export async function fetchUser(): Promise<string> { return ''; }\n",
        ),
    ];
    for (label, old_src, new_src) in breaking_cases {
        let f = eval_single("src/api.ts", Lang::TypeScript, old_src, new_src);
        let api = api_findings(&f);
        assert_eq!(api.len(), 1, "{label}: {f:?}");
        assert_eq!(api[0].severity, Severity::High, "{label}: {api:?}");
        assert_eq!(api[0].kind, FindingKind::Alert, "{label}: {api:?}");
    }

    let non_breaking_cases = [
        (
            "add_return_annotation",
            "export function calc(x: number) { return x + 1; }\n",
            "export function calc(x: number): number { return x + 1; }\n",
        ),
        (
            "narrow_nullish",
            "export function find(): User | null { return u; }\n",
            "export function find(): User { return u; }\n",
        ),
        (
            "narrow_undefined",
            "export function find(): T | undefined { return u; }\n",
            "export function find(): T { return u; }\n",
        ),
        (
            "void_to_value",
            "export function run(): void { return; }\n",
            "export function run(): number { return 1; }\n",
        ),
    ];
    for (label, old_src, new_src) in non_breaking_cases {
        let f = eval_single("src/api.ts", Lang::TypeScript, old_src, new_src);
        let api = api_findings(&f);
        assert_eq!(api.len(), 1, "{label}: {f:?}");
        assert_eq!(api[0].severity, Severity::Medium, "{label}: {api:?}");
        assert_eq!(api[0].kind, FindingKind::Signal, "{label}: {api:?}");
    }

    // Canonical no-ops -> 0 public-api-changed (both unchanged and modified body).
    let noop_cases = [
        (
            "union_reorder",
            "export function parse(): string | number { return 1; }\n",
            "export function parse(): number | string { return 1; }\n",
        ),
        (
            "escaped_backslash_union_reorder",
            "export function f(): '\\\\' | string { return ''; }\n",
            "export function f(): string | '\\\\' { return ''; }\n",
        ),
        (
            "sync_to_async_same_promise",
            "export function fetchUser(): Promise<User> { return Promise.resolve(u); }\n",
            "export async function fetchUser(): Promise<User> { return u; }\n",
        ),
        (
            "async_to_sync_same_promise",
            "export async function fetchUser(): Promise<User> { return u; }\n",
            "export function fetchUser(): Promise<User> { return Promise.resolve(u); }\n",
        ),
        (
            "array_syntax",
            "export function list(): string[] { return []; }\n",
            "export function list(): Array<string> { return []; }\n",
        ),
        (
            "readonly_array_syntax",
            "export function items(): readonly string[] { return []; }\n",
            "export function items(): ReadonlyArray<string> { return []; }\n",
        ),
        (
            "promise_array_syntax",
            "export function fetchAll(): Promise<string[]> { return Promise.resolve([]); }\n",
            "export function fetchAll(): Promise<Array<string>> { return Promise.resolve([]); }\n",
        ),
        (
            "union_reorder_with_body_edit",
            "export function parse(): string | number { return 1; }\n",
            "export function parse(): number | string { return 2; }\n",
        ),
    ];
    for (label, old_src, new_src) in noop_cases {
        let f = eval_single("src/api.ts", Lang::TypeScript, old_src, new_src);
        assert!(
            api_findings(&f).is_empty(),
            "{label} should emit 0 public-api-changed: {f:?}"
        );
    }

    // Function returning array `() => string[]` must not be conflated with `Array<() => string>`.
    let f = eval_single(
        "src/api.ts",
        Lang::TypeScript,
        "export function factory(): () => string[] { return () => []; }\n",
        "export function factory(): Array<() => string> { return []; }\n",
    );
    let api = api_findings(&f);
    assert_eq!(api.len(), 1, "{f:?}");
    assert_eq!(api[0].severity, Severity::High);
    assert_eq!(api[0].kind, FindingKind::Alert);
}

#[test]
fn arithmetic_operator_change_stays_medium_signal() {
    let f = eval_single(
        "src/math.ts",
        Lang::TypeScript,
        "export function total(price: number, tax: number): number { return price + tax; }\n",
        "export function total(price: number, tax: number): number { return price - tax; }\n",
    );
    let arith: Vec<&Finding> = f
        .iter()
        .filter(|x| x.rule_id == "arithmetic-operator-changed")
        .collect();
    assert_eq!(arith.len(), 1, "{f:?}");
    assert_eq!(arith[0].severity, Severity::Medium);
    assert_eq!(arith[0].kind, FindingKind::Signal);
}

#[test]
fn condition_inversion_sensitivity_calibration() {
    // Sensitive branch inversion -> High Alert.
    let f = eval_single(
        "src/panel.ts",
        Lang::TypeScript,
        "export function render(user: any) {\n  if (user.isAdmin) { grant(); }\n  return 1;\n}\n",
        "export function render(user: any) {\n  if (!user.isAdmin) { grant(); }\n  return 1;\n}\n",
    );
    let inv = inv_findings(&f);
    assert_eq!(inv.len(), 1, "{f:?}");
    assert_eq!(inv[0].severity, Severity::High);
    assert_eq!(inv[0].kind, FindingKind::Alert);
    assert!(inv[0].message.starts_with("Branch "), "{}", inv[0].message);

    // Sensitive symbol name alone triggers High Alert even on generic branch condition.
    let f = eval_single(
        "src/panel.ts",
        Lang::TypeScript,
        "export function validateFlag(flag: boolean) {\n  if (flag) { run(); }\n}\n",
        "export function validateFlag(flag: boolean) {\n  if (!flag) { run(); }\n}\n",
    );
    let inv = inv_findings(&f);
    assert_eq!(inv.len(), 1, "{f:?}");
    assert_eq!(inv[0].severity, Severity::High);
    assert_eq!(inv[0].kind, FindingKind::Alert);

    // Guard inversion -> High Alert.
    let f = eval_single(
        "src/panel.ts",
        Lang::TypeScript,
        "export function render(flag: boolean) {\n  if (!flag) return;\n  draw();\n}\n",
        "export function render(flag: boolean) {\n  if (flag) return;\n  draw();\n}\n",
    );
    let inv = inv_findings(&f);
    assert_eq!(inv.len(), 1, "{f:?}");
    assert_eq!(inv[0].severity, Severity::High);
    assert_eq!(inv[0].kind, FindingKind::Alert);
    assert!(inv[0].message.starts_with("Guard "), "{}", inv[0].message);

    // Generic branch inversion even inside src/auth/LoginView.tsx -> Medium Signal.
    let f = eval_single(
        "src/auth/LoginView.tsx",
        Lang::Tsx,
        "export function toggle(open: boolean) {\n  if (open) { render(); }\n  return null;\n}\n",
        "export function toggle(open: boolean) {\n  if (!open) { render(); }\n  return null;\n}\n",
    );
    let inv = inv_findings(&f);
    assert_eq!(inv.len(), 1, "{f:?}");
    assert_eq!(inv[0].severity, Severity::Medium);
    assert_eq!(inv[0].kind, FindingKind::Signal);

    // Word-boundary traps -> Medium Signal (must NOT promote to High).
    for (label, old_src, new_src) in [
        (
            "framerate",
            "export function step(framerate: number) {\n  if (framerate > 60) { clamp(); }\n  return 1;\n}\n",
            "export function step(framerate: number) {\n  if (framerate <= 60) { clamp(); }\n  return 1;\n}\n",
        ),
        (
            "iterate",
            "export function walk(iterate: boolean) {\n  if (iterate) { next(); }\n  return 1;\n}\n",
            "export function walk(iterate: boolean) {\n  if (!iterate) { next(); }\n  return 1;\n}\n",
        ),
        (
            "author",
            "export function show(author: boolean) {\n  if (author) { render(); }\n  return 1;\n}\n",
            "export function show(author: boolean) {\n  if (!author) { render(); }\n  return 1;\n}\n",
        ),
    ] {
        let f = eval_single("src/misc.ts", Lang::TypeScript, old_src, new_src);
        let inv = inv_findings(&f);
        assert_eq!(inv.len(), 1, "{label}: {f:?}");
        assert_eq!(inv[0].severity, Severity::Medium, "{label}: {inv:?}");
        assert_eq!(inv[0].kind, FindingKind::Signal, "{label}: {inv:?}");
    }
}
