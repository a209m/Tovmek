use tovmek::classify::FileTier;
use tovmek::delta::compute_diff_deltas;
use tovmek::ir::{FileSemantics, SymbolKind, Visibility};
use tovmek::lang::extract;
use tovmek::line_diff::diff_lines;
use tovmek::parse::{Lang, parse_bytes};
use tovmek::rules::{Finding, FindingKind, RuleFileInput, Severity, evaluate_file_rules};

fn extract_src(lang: Lang, src: &str, is_test: bool) -> FileSemantics {
    let tree = parse_bytes(lang, src.as_bytes()).expect("parse");
    extract(lang, src.as_bytes(), &tree, is_test)
}

fn eval_single(path: &str, lang: Lang, old_src: &str, new_src: &str) -> Vec<Finding> {
    let old_sem = extract_src(lang, old_src, false);
    let new_sem = extract_src(lang, new_src, false);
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

fn five_forms(body_old: &str, body_new: &str) -> Vec<(&'static str, String, String)> {
    vec![
        (
            "run",
            format!("function run(input) {{\n  {body_old}\n  return true;\n}}\n"),
            format!("function run(input) {{\n  {body_new}\n  return true;\n}}\n"),
        ),
        (
            "run",
            format!("const run = function(input) {{\n  {body_old}\n  return true;\n}};\n"),
            format!("const run = function(input) {{\n  {body_new}\n  return true;\n}};\n"),
        ),
        (
            "Router.run",
            format!("Router.run = function(input) {{\n  {body_old}\n  return true;\n}};\n"),
            format!("Router.run = function(input) {{\n  {body_new}\n  return true;\n}};\n"),
        ),
        (
            "run",
            format!("const run = (input) => {{\n  {body_old}\n  return true;\n}};\n"),
            format!("const run = (input) => {{\n  {body_new}\n  return true;\n}};\n"),
        ),
        (
            "Router.run",
            format!("Router.run = (input) => {{\n  {body_old}\n  return true;\n}};\n"),
            format!("Router.run = (input) => {{\n  {body_new}\n  return true;\n}};\n"),
        ),
    ]
}

#[test]
fn js_ts_five_forms_detect_guard_removal() {
    for lang in [Lang::TypeScript, Lang::Tsx] {
        for (idx, (qname, old_src, new_src)) in
            five_forms("if (!input.ready) return false;", "// guard removed")
                .into_iter()
                .enumerate()
        {
            let findings = eval_single("src/router.js", lang, &old_src, &new_src);
            let guards: Vec<&Finding> = findings
                .iter()
                .filter(|f| f.rule_id == "guard-clause-removed")
                .collect();
            assert_eq!(
                guards.len(),
                1,
                "lang={lang:?} form #{idx} ({qname}) missing guard-clause-removed: {findings:?}\nsrc:\n{old_src}"
            );
            assert_eq!(guards[0].symbol.as_deref(), Some(qname));
            assert!(
                !findings.iter().any(|f| f.rule_id == "public-api-changed"),
                "lang={lang:?} form #{idx} ({qname}) unexported fn must stay Private: {findings:?}"
            );
        }
    }

    // TS typed variants + wrappers + subscript + class field + export default + multi-declarator
    let ts_cases = [
        (
            "run",
            Visibility::Private,
            "type Fn = (input: { ready: boolean }) => boolean;\nconst run: Fn = (input: { ready: boolean }): boolean => {\n  if (!input.ready) return false;\n  return true;\n};\n",
            "type Fn = (input: { ready: boolean }) => boolean;\nconst run: Fn = (input: { ready: boolean }): boolean => {\n  return true;\n};\n",
        ),
        (
            "run",
            Visibility::Private,
            "type Fn = (input: any) => boolean;\nconst run = ((input: any) => {\n  if (!input.ready) return false;\n  return true;\n}) as Fn;\n",
            "type Fn = (input: any) => boolean;\nconst run = ((input: any) => {\n  return true;\n}) as Fn;\n",
        ),
        (
            "run",
            Visibility::Private,
            "type Fn = (input: any) => boolean;\nconst run = ((input: any) => {\n  if (!input.ready) return false;\n  return true;\n}) satisfies Fn;\n",
            "type Fn = (input: any) => boolean;\nconst run = ((input: any) => {\n  return true;\n}) satisfies Fn;\n",
        ),
        (
            "run",
            Visibility::Private,
            "type Fn = (input: any) => boolean;\nconst run = <Fn>((input: any) => {\n  if (!input.ready) return false;\n  return true;\n});\n",
            "type Fn = (input: any) => boolean;\nconst run = <Fn>((input: any) => {\n  return true;\n});\n",
        ),
        (
            "run",
            Visibility::Private,
            "const run = ((input: any) => {\n  if (!input.ready) return false;\n  return true;\n})!;\n",
            "const run = ((input: any) => {\n  return true;\n})!;\n",
        ),
        (
            "run",
            Visibility::Public,
            "export const run = (input: any) => {\n  if (!input.ready) return false;\n  return true;\n};\n",
            "export const run = (input: any) => {\n  return true;\n};\n",
        ),
        (
            "Router.run",
            Visibility::Private,
            "Router[\"run\"] = (input: any) => {\n  if (!input.ready) return false;\n  return true;\n};\n",
            "Router[\"run\"] = (input: any) => {\n  return true;\n};\n",
        ),
        (
            "Router.run",
            Visibility::Private,
            "Router . run = function(input: any) {\n  if (!input.ready) return false;\n  return true;\n};\n",
            "Router . run = function(input: any) {\n  return true;\n};\n",
        ),
        (
            "Router.prototype.run",
            Visibility::Private,
            "Router.prototype.run = function(input: any) {\n  if (!input.ready) return false;\n  return true;\n};\n",
            "Router.prototype.run = function(input: any) {\n  return true;\n};\n",
        ),
        (
            "exports.run",
            Visibility::Public,
            "exports.run = (input: any) => {\n  if (!input.ready) return false;\n  return true;\n};\n",
            "exports.run = (input: any) => {\n  return true;\n};\n",
        ),
        (
            "module.exports.run",
            Visibility::Public,
            "module.exports.run = function(input: any) {\n  if (!input.ready) return false;\n  return true;\n};\n",
            "module.exports.run = function(input: any) {\n  return true;\n};\n",
        ),
        (
            "module.exports",
            Visibility::Public,
            "module.exports = function(input: any) {\n  if (!input.ready) return false;\n  return true;\n};\n",
            "module.exports = function(input: any) {\n  return true;\n};\n",
        ),
        (
            "Svc::run",
            Visibility::Public,
            "class Svc {\n  run = (input: any) => {\n    if (!input.ready) return false;\n    return true;\n  };\n}\n",
            "class Svc {\n  run = (input: any) => {\n    return true;\n  };\n}\n",
        ),
        (
            "default",
            Visibility::Public,
            "export default (input: any) => {\n  if (!input.ready) return false;\n  return true;\n};\n",
            "export default (input: any) => {\n  return true;\n};\n",
        ),
        (
            "default",
            Visibility::Public,
            "export default function(input: any) {\n  if (!input.ready) return false;\n  return true;\n}\n",
            "export default function(input: any) {\n  return true;\n}\n",
        ),
    ];

    for (idx, (qname, vis, old_src, new_src)) in ts_cases.into_iter().enumerate() {
        let sem = extract_src(Lang::TypeScript, old_src, false);
        let sym = sem
            .symbols
            .iter()
            .find(|s| s.qualified_name == qname)
            .unwrap_or_else(|| {
                panic!(
                    "case #{idx} missing {qname}; found: {:?}",
                    sem.symbols
                        .iter()
                        .map(|s| (&s.qualified_name, s.kind, s.visibility))
                        .collect::<Vec<_>>()
                )
            });
        assert_eq!(sym.visibility, vis, "case #{idx} ({qname}) visibility");
        if qname == "Svc::run" {
            assert_eq!(sym.kind, SymbolKind::Method);
        }
        if qname == "default" {
            assert_eq!(
                sem.exports.iter().filter(|e| e.name == "default").count(),
                1,
                "default export must not be double-emitted: {:?}",
                sem.exports
            );
        }
        let findings = eval_single("src/case.ts", Lang::TypeScript, old_src, new_src);
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == "guard-clause-removed" && f.symbol.as_deref() == Some(qname)),
            "case #{idx} ({qname}) missing guard-clause-removed: {findings:?}"
        );
    }

    // Multi-declarator + HOF/dynamic-subscript exclusions + export default named check
    let multi = "\
const a = (x: any) => { if (!x) return 0; return 1; }, b = (y: any) => { if (!y) return 0; return 2; };
const wrapped = memo(() => { if (!ok) return 0; return 1; });
obj[dynamicKey] = (x: any) => { if (!x) return 0; return 1; };
";
    let sem = extract_src(Lang::TypeScript, multi, false);
    assert!(sem.symbols.iter().any(|s| s.qualified_name == "a"));
    assert!(sem.symbols.iter().any(|s| s.qualified_name == "b"));
    assert!(!sem.symbols.iter().any(|s| s.qualified_name == "wrapped"));
    assert!(
        !sem.symbols
            .iter()
            .any(|s| s.qualified_name.contains("dynamicKey"))
    );
}

#[test]
fn condition_inverted_matrix_across_forms_and_ops() {
    let guard_pairs = [
        (
            "if (!input.ready) return false;",
            "if (input.ready) return false;",
        ),
        (
            "if (input.ready) return false;",
            "if (!input.ready) return false;",
        ),
        ("if (a < b) return false;", "if (a >= b) return false;"),
        ("if (a >= b) return false;", "if (a < b) return false;"),
        ("if (a > b) return false;", "if (a <= b) return false;"),
        ("if (a <= b) return false;", "if (a > b) return false;"),
        ("if (a === b) return false;", "if (a !== b) return false;"),
        ("if (a !== b) return false;", "if (a === b) return false;"),
        ("if (a == b) return false;", "if (a != b) return false;"),
        ("if (a != b) return false;", "if (a == b) return false;"),
        ("if (a < b) return false;", "if (a > b) return false;"),
        ("if (a <= b) return false;", "if (a >= b) return false;"),
        ("if (a && b) return false;", "if (a || b) return false;"),
        ("if (a || b) return false;", "if (a && b) return false;"),
        (
            "if (input.ready === false) return false;",
            "if (input.ready === true) return false;",
        ),
        ("if (a && !b) return false;", "if (a && b) return false;"),
    ];

    for (old_stmt, new_stmt) in guard_pairs {
        let old_src = format!(
            "export function check(input: any, a: any, b: any) {{\n  {old_stmt}\n  return true;\n}}\n"
        );
        let new_src = format!(
            "export function check(input: any, a: any, b: any) {{\n  {new_stmt}\n  return true;\n}}\n"
        );
        let findings = eval_single("src/check.ts", Lang::TypeScript, &old_src, &new_src);
        let inv: Vec<&Finding> = findings
            .iter()
            .filter(|f| f.rule_id == "condition-inverted")
            .collect();
        assert_eq!(
            inv.len(),
            1,
            "expected 1 condition-inverted for `{old_stmt}` -> `{new_stmt}`, got: {findings:?}"
        );
        assert_eq!(inv[0].severity, Severity::High);
        assert_eq!(inv[0].kind, FindingKind::Alert);
        assert!(inv[0].evidence.as_deref().unwrap_or("").contains("->"));
        if old_stmt == "if (a && b) return false;" {
            assert!(
                inv[0].message.contains("broadens"),
                "msg={}",
                inv[0].message
            );
        } else if old_stmt == "if (a || b) return false;" {
            assert!(inv[0].message.contains("narrows"), "msg={}", inv[0].message);
        }
    }

    // Inversion inside ALL 5 JS/TS function forms under both TypeScript and Tsx.
    for lang in [Lang::TypeScript, Lang::Tsx] {
        for (idx, (qname, old_src, new_src)) in five_forms(
            "if (!input.ready) return false;",
            "if (input.ready) return false;",
        )
        .into_iter()
        .enumerate()
        {
            let findings = eval_single("src/router.js", lang, &old_src, &new_src);
            assert!(
                findings.iter().any(|f| {
                    f.rule_id == "condition-inverted"
                        && f.severity == Severity::High
                        && f.kind == FindingKind::Alert
                        && f.symbol.as_deref() == Some(qname)
                }),
                "lang={lang:?} form #{idx} ({qname}) missing condition-inverted: {findings:?}"
            );
        }
    }

    // Branch (non-guard) inversion -> Medium Signal.
    let br_old = "export function pick(ok: boolean) {\n  if (ok) { logA(); }\n  return 1;\n}\n";
    let br_new = "export function pick(ok: boolean) {\n  if (!ok) { logA(); }\n  return 1;\n}\n";
    let br_findings = eval_single("src/pick.ts", Lang::TypeScript, br_old, br_new);
    let br_inv: Vec<&Finding> = br_findings
        .iter()
        .filter(|f| f.rule_id == "condition-inverted")
        .collect();
    assert_eq!(br_inv.len(), 1, "{br_findings:?}");
    assert_eq!(br_inv[0].severity, Severity::Medium);
    assert_eq!(br_inv[0].kind, FindingKind::Signal);
}

#[test]
fn condition_inverted_fp_negatives_and_nested_isolation() {
    let negatives = [
        (
            "de_morgan_basic",
            "export function f(a: boolean, b: boolean) {\n  if (!(a && b)) return false;\n  return true;\n}\n",
            "export function f(a: boolean, b: boolean) {\n  if (!a || !b) return false;\n  return true;\n}\n",
        ),
        (
            "de_morgan_compare",
            "export function f(a: number, b: number) {\n  if (!(a > 0 && b > 0)) return false;\n  return true;\n}\n",
            "export function f(a: number, b: number) {\n  if (a <= 0 || b <= 0) return false;\n  return true;\n}\n",
        ),
        (
            "operand_swap",
            "export function f(a: number, b: number) {\n  if (a < b) return false;\n  return true;\n}\n",
            "export function f(a: number, b: number) {\n  if (b > a) return false;\n  return true;\n}\n",
        ),
        (
            "negated_compare_equiv",
            "export function f(a: number, b: number) {\n  if (!(a < b)) return false;\n  return true;\n}\n",
            "export function f(a: number, b: number) {\n  if (a >= b) return false;\n  return true;\n}\n",
        ),
        (
            "strict_eq_upgrade",
            "export function f(a: any, b: any) {\n  if (a == b) return false;\n  return true;\n}\n",
            "export function f(a: any, b: any) {\n  if (a === b) return false;\n  return true;\n}\n",
        ),
        (
            "strict_neq_upgrade",
            "export function f(a: any, b: any) {\n  if (a != b) return false;\n  return true;\n}\n",
            "export function f(a: any, b: any) {\n  if (a !== b) return false;\n  return true;\n}\n",
        ),
        (
            "if_else_arm_swap",
            "export function f(ok: boolean) {\n  if (ok) { a(); } else { b(); }\n}\n",
            "export function f(ok: boolean) {\n  if (!ok) { b(); } else { a(); }\n}\n",
        ),
        (
            "guard_to_branch_action_changed",
            "export function f(ok: boolean) {\n  if (!ok) return false;\n  return true;\n}\n",
            "export function f(ok: boolean) {\n  if (ok) { log(); }\n  return true;\n}\n",
        ),
    ];

    for (label, old_src, new_src) in negatives {
        let findings = eval_single("src/neg.ts", Lang::TypeScript, old_src, new_src);
        assert!(
            !findings.iter().any(|f| f.rule_id == "condition-inverted"),
            "FP on {label}: {findings:?}"
        );
    }

    // Nested function condition must NOT leak into outer symbol.
    let nested_old = "\
export function outer(x: boolean) {
  function inner(y: boolean) {
    if (!y) return 0;
    return 1;
  }
  return inner(x);
}
";
    let nested_new = "\
export function outer(x: boolean) {
  function inner(y: boolean) {
    if (y) return 0;
    return 1;
  }
  return inner(x);
}
";
    let sem = extract_src(Lang::TypeScript, nested_old, false);
    let outer = sem
        .symbols
        .iter()
        .find(|s| s.qualified_name == "outer")
        .expect("outer");
    assert!(
        outer.conditions.is_empty(),
        "nested condition leaked into outer: {:?}",
        outer.conditions
    );
    let findings = eval_single("src/nested.ts", Lang::TypeScript, nested_old, nested_new);
    assert!(
        !findings
            .iter()
            .any(|f| f.rule_id == "condition-inverted" && f.symbol.as_deref() == Some("outer")),
        "nested inversion leaked onto outer: {findings:?}"
    );
}

#[test]
fn condition_inverted_python_rust_go_smoke() {
    let cases = [
        (
            "src/auth.py",
            Lang::Python,
            "def check(a, b):\n    if a and not b:\n        return False\n    return True\n",
            "def check(a, b):\n    if a or not b:\n        return False\n    return True\n",
        ),
        (
            "src/auth.py",
            Lang::Python,
            "def check(a, b):\n    if a < b:\n        return False\n    return True\n",
            "def check(a, b):\n    if a >= b:\n        return False\n    return True\n",
        ),
        (
            "src/auth.rs",
            Lang::Rust,
            "pub fn check(ready: bool) -> bool {\n    if !ready { return false; }\n    true\n}\n",
            "pub fn check(ready: bool) -> bool {\n    if ready { return false; }\n    true\n}\n",
        ),
        (
            "src/auth.go",
            Lang::Go,
            "package auth\nfunc Check(a, b int) bool {\n    if a <= b { return false }\n    return true\n}\n",
            "package auth\nfunc Check(a, b int) bool {\n    if a > b { return false }\n    return true\n}\n",
        ),
    ];

    for (path, lang, old_src, new_src) in cases {
        let findings = eval_single(path, lang, old_src, new_src);
        assert!(
            findings.iter().any(|f| {
                f.rule_id == "condition-inverted"
                    && f.severity == Severity::High
                    && f.kind == FindingKind::Alert
            }),
            "missing condition-inverted for {path}: {findings:?}"
        );
    }

    // Python FP negative: `not (a and b)` -> `not a or not b`
    let py_fp = eval_single(
        "src/auth.py",
        Lang::Python,
        "def check(a, b):\n    if not (a and b):\n        return False\n    return True\n",
        "def check(a, b):\n    if not a or not b:\n        return False\n    return True\n",
    );
    assert!(
        !py_fp.iter().any(|f| f.rule_id == "condition-inverted"),
        "python De Morgan FP: {py_fp:?}"
    );
}

#[test]
fn regression_comments_arm_swaps_mixed_eq_gen_and_python_elif() {
    // Leading comment inside parens (condition & arrow wrapper).
    let c_inv = eval_single(
        "src/c.ts",
        Lang::TypeScript,
        "export function run(input: any) {\n  if (/* note */ !input.ready) return false;\n  return true;\n}\n",
        "export function run(input: any) {\n  if (/* note */ input.ready) return false;\n  return true;\n}\n",
    );
    assert_eq!(
        c_inv
            .iter()
            .filter(|f| f.rule_id == "condition-inverted")
            .count(),
        1,
        "comment-in-parens inversion dropped: {c_inv:?}"
    );

    let c_wrap = eval_single(
        "src/w.ts",
        Lang::TypeScript,
        "const run = (/* note */ (input: any) => {\n  if (!input.ready) return false;\n  return true;\n});\n",
        "const run = (/* note */ (input: any) => {\n  return true;\n});\n",
    );
    assert_eq!(
        c_wrap
            .iter()
            .filter(|f| f.rule_id == "guard-clause-removed" && f.symbol.as_deref() == Some("run"))
            .count(),
        1,
        "comment-in-parens wrapper dropped: {c_wrap:?}"
    );

    // Broken if/else arm swaps must NOT be suppressed.
    let broken_swaps = [
        (
            "and_or",
            "export function f(a: boolean, b: boolean) {\n  if (a && b) { x(); } else { y(); }\n}\n",
            "export function f(a: boolean, b: boolean) {\n  if (a || b) { y(); } else { x(); }\n}\n",
        ),
        (
            "lt_gt",
            "export function f(a: number, b: number) {\n  if (a < b) { x(); } else { y(); }\n}\n",
            "export function f(a: number, b: number) {\n  if (a > b) { y(); } else { x(); }\n}\n",
        ),
        (
            "lt10_gte20",
            "export function f(a: number) {\n  if (a < 10) { x(); } else { y(); }\n}\n",
            "export function f(a: number) {\n  if (a >= 20) { y(); } else { x(); }\n}\n",
        ),
    ];
    for (label, old_src, new_src) in broken_swaps {
        let findings = eval_single("src/swap.ts", Lang::TypeScript, old_src, new_src);
        assert!(
            findings.iter().any(|f| f.rule_id == "condition-inverted"),
            "broken arm-swap {label} wrongly suppressed: {findings:?}"
        );
    }

    // Mixed loose/strict polarity flips (incl. nullish literals) must fire condition-inverted.
    let mixed_flips = [
        (
            "if (a == b) return false;",
            "if (a !== b) return false;",
            "mixed_eq_strict_neq",
        ),
        (
            "if (flag == false) return false;",
            "if (flag === true) return false;",
            "mixed_bool_flip",
        ),
        (
            "if (a == null) return false;",
            "if (a !== null) return false;",
            "null_loose_eq_strict_neq",
        ),
        (
            "if (a === null) return false;",
            "if (a != null) return false;",
            "null_strict_eq_loose_neq",
        ),
        (
            "if (a != undefined) return false;",
            "if (a === undefined) return false;",
            "undef_loose_neq_strict_eq",
        ),
        (
            "if (!(a == null)) return false;",
            "if (a === null) return false;",
            "null_neg_loose_eq_strict_eq",
        ),
    ];
    for (old_stmt, new_stmt, label) in mixed_flips {
        let old_src = format!(
            "export function f(a: any, b: any, flag: any) {{\n  {old_stmt}\n  return true;\n}}\n"
        );
        let new_src = format!(
            "export function f(a: any, b: any, flag: any) {{\n  {new_stmt}\n  return true;\n}}\n"
        );
        let findings = eval_single("src/mixed.ts", Lang::TypeScript, &old_src, &new_src);
        assert_eq!(
            findings
                .iter()
                .filter(|f| {
                    f.rule_id == "condition-inverted"
                        && f.severity == Severity::High
                        && f.kind == FindingKind::Alert
                })
                .count(),
            1,
            "{label} missing High condition-inverted: {findings:?}"
        );
    }

    // Broken nullish arm-swap must NOT be suppressed.
    let null_swap = eval_single(
        "src/null_swap.ts",
        Lang::TypeScript,
        "export function f(x: any) {\n  if (x == null) { a(); } else { b(); }\n}\n",
        "export function f(x: any) {\n  if (x !== null) { b(); } else { a(); }\n}\n",
    );
    assert!(
        null_swap.iter().any(|f| f.rule_id == "condition-inverted"),
        "broken nullish arm-swap wrongly suppressed: {null_swap:?}"
    );

    // Nested generator function conditions must NOT leak into outer symbol.
    let gen_old = "\
export function outer(x: boolean) {
  function* inner(y: boolean) {
    if (!y) return 0;
    yield 1;
  }
  return inner(x);
}
";
    let gen_new = "\
export function outer(x: boolean) {
  function* inner(y: boolean) {
    if (y) return 0;
    yield 1;
  }
  return inner(x);
}
";
    let gen_sem = extract_src(Lang::TypeScript, gen_old, false);
    let gen_outer = gen_sem
        .symbols
        .iter()
        .find(|s| s.qualified_name == "outer")
        .expect("outer");
    assert!(
        gen_outer.conditions.is_empty(),
        "nested generator condition leaked: {:?}",
        gen_outer.conditions
    );
    let gen_findings = eval_single("src/gen.ts", Lang::TypeScript, gen_old, gen_new);
    assert!(
        !gen_findings
            .iter()
            .any(|f| f.rule_id == "condition-inverted" && f.symbol.as_deref() == Some("outer")),
        "nested generator inversion leaked onto outer: {gen_findings:?}"
    );

    // Python elif guard inversion.
    let py_elif = eval_single(
        "src/elif.py",
        Lang::Python,
        "def check(a, b):\n    if a:\n        return 1\n    elif b:\n        return 2\n    return 3\n",
        "def check(a, b):\n    if a:\n        return 1\n    elif not b:\n        return 2\n    return 3\n",
    );
    assert!(
        py_elif.iter().any(|f| f.rule_id == "condition-inverted"
            && f.severity == Severity::High
            && f.kind == FindingKind::Alert),
        "missing python elif inversion: {py_elif:?}"
    );
}
