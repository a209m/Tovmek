use tovmek::classify::FileTier;
use tovmek::delta::compute_diff_deltas;
use tovmek::ir::{FileSemantics, SelectionKind};
use tovmek::lang::expr::has_domain_arith_word;
use tovmek::lang::extract;
use tovmek::line_diff::diff_lines;
use tovmek::parse::{Lang, parse_bytes};
use tovmek::rules::{
    Confidence, Finding, FindingKind, RuleFileInput, Severity, evaluate_file_rules,
};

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

fn of_rule<'a>(findings: &'a [Finding], rule_id: &str) -> Vec<&'a Finding> {
    findings.iter().filter(|f| f.rule_id == rule_id).collect()
}

#[test]
fn positive_arithmetic_ts_variants_and_context() {
    let old_src =
        "export function calc(value: number, discount: number) {\n  return value - discount;\n}\n";
    let new_src =
        "export function calc(value: number, discount: number) {\n  return value + discount;\n}\n";
    let findings = eval_single("src/calc.ts", Lang::TypeScript, old_src, new_src);
    let hits = of_rule(&findings, "arithmetic-operator-changed");
    assert_eq!(hits.len(), 1, "{findings:?}");
    let f = hits[0];
    assert_eq!(f.severity, Severity::Medium);
    assert_eq!(f.kind, FindingKind::Signal);
    assert_eq!(f.confidence, Confidence::High);
    assert_eq!(
        f.evidence.as_deref(),
        Some("value - discount -> value + discount")
    );
    let ctx = f.context.as_ref().expect("context populated");
    assert_eq!(
        ctx.before_snippet.as_deref(),
        Some("return value - discount;")
    );
    assert_eq!(
        ctx.after_snippet.as_deref(),
        Some("return value + discount;")
    );
    assert_eq!(ctx.old_line, Some(2));
    assert_eq!(ctx.new_line, Some(2));
    assert!(ctx.guard_context.is_some());

    let cases = [
        (
            "compound_sub_to_add",
            "export function f(total: number, fee: number) {\n  total -= fee;\n  return total;\n}\n",
            "export function f(total: number, fee: number) {\n  total += fee;\n  return total;\n}\n",
            Confidence::High,
            "total -= fee -> total += fee",
        ),
        (
            "update_inc_to_dec",
            "export function f(count: number) {\n  count++;\n  return count;\n}\n",
            "export function f(count: number) {\n  count--;\n  return count;\n}\n",
            Confidence::High,
            "count++ -> count--",
        ),
        (
            "mul_to_div",
            "export function f(a: number, b: number) {\n  return a * b;\n}\n",
            "export function f(a: number, b: number) {\n  return a / b;\n}\n",
            Confidence::High,
            "a * b -> a / b",
        ),
        (
            "rem_to_div",
            "export function f(a: number, b: number) {\n  return a % b;\n}\n",
            "export function f(a: number, b: number) {\n  return a / b;\n}\n",
            Confidence::Medium,
            "a % b -> a / b",
        ),
        (
            "pow_to_mul",
            "export function f(a: number, b: number) {\n  return a ** b;\n}\n",
            "export function f(a: number, b: number) {\n  return a * b;\n}\n",
            Confidence::Medium,
            "a ** b -> a * b",
        ),
        (
            "non_commutative_swap",
            "export function f(a: number, b: number) {\n  return a - b;\n}\n",
            "export function f(a: number, b: number) {\n  return b - a;\n}\n",
            Confidence::Medium,
            "a - b -> b - a",
        ),
        (
            "nested_fires_once",
            "export function f(price: number, discount: number, qty: number) {\n  return (price - discount) * qty;\n}\n",
            "export function f(price: number, discount: number, qty: number) {\n  return (price + discount) * qty;\n}\n",
            Confidence::High,
            "price - discount -> price + discount",
        ),
        (
            "concise_arrow_fn",
            "export const f = (value: number, discount: number) => value - discount;\n",
            "export const f = (value: number, discount: number) => value + discount;\n",
            Confidence::High,
            "value - discount -> value + discount",
        ),
    ];

    for (label, old_s, new_s, expected_conf, expected_ev) in cases {
        let res = eval_single("src/case.ts", Lang::TypeScript, old_s, new_s);
        let hits = of_rule(&res, "arithmetic-operator-changed");
        assert_eq!(hits.len(), 1, "{label}: {res:?}");
        assert_eq!(hits[0].severity, Severity::Medium, "{label}");
        assert_eq!(hits[0].kind, FindingKind::Signal, "{label}");
        assert_eq!(hits[0].confidence, expected_conf, "{label}: {:?}", hits[0]);
        assert_eq!(hits[0].evidence.as_deref(), Some(expected_ev), "{label}");
    }

    // Operand swap message differs from operator change message.
    let swap_res = eval_single(
        "src/swap.ts",
        Lang::TypeScript,
        "export function diff(a: number, b: number) {\n  return a - b;\n}\n",
        "export function diff(a: number, b: number) {\n  return b - a;\n}\n",
    );
    let swap_hit = of_rule(&swap_res, "arithmetic-operator-changed")[0];
    assert!(
        swap_hit.message.contains("swapped"),
        "expected swap message: {}",
        swap_hit.message
    );
}

#[test]
fn positive_arithmetic_python_rust_go_smoke() {
    let py = eval_single(
        "app.py",
        Lang::Python,
        "def calc(price, tax):\n    return price + tax\n",
        "def calc(price, tax):\n    return price - tax\n",
    );
    assert_eq!(
        of_rule(&py, "arithmetic-operator-changed").len(),
        1,
        "{py:?}"
    );
    assert_eq!(
        of_rule(&py, "arithmetic-operator-changed")[0].confidence,
        Confidence::High
    );

    let py_floor = eval_single(
        "app.py",
        Lang::Python,
        "def div(a, b):\n    return a // b\n",
        "def div(a, b):\n    return a / b\n",
    );
    assert_eq!(
        of_rule(&py_floor, "arithmetic-operator-changed").len(),
        1,
        "{py_floor:?}"
    );

    let rs = eval_single(
        "lib.rs",
        Lang::Rust,
        "pub fn calc(price: i64, fee: i64) -> i64 {\n    price + fee\n}\n",
        "pub fn calc(price: i64, fee: i64) -> i64 {\n    price - fee\n}\n",
    );
    assert_eq!(
        of_rule(&rs, "arithmetic-operator-changed").len(),
        1,
        "{rs:?}"
    );

    let rs_cmp = eval_single(
        "lib.rs",
        Lang::Rust,
        "pub fn apply(mut total: i64, delta: i64) -> i64 {\n    total -= delta;\n    total\n}\n",
        "pub fn apply(mut total: i64, delta: i64) -> i64 {\n    total += delta;\n    total\n}\n",
    );
    assert_eq!(
        of_rule(&rs_cmp, "arithmetic-operator-changed").len(),
        1,
        "{rs_cmp:?}"
    );

    let go = eval_single(
        "calc.go",
        Lang::Go,
        "func Calc(price, discount int) int {\n\treturn price - discount\n}\n",
        "func Calc(price, discount int) int {\n\treturn price + discount\n}\n",
    );
    assert_eq!(
        of_rule(&go, "arithmetic-operator-changed").len(),
        1,
        "{go:?}"
    );

    let go_inc = eval_single(
        "calc.go",
        Lang::Go,
        "func Step(count int) int {\n\tcount++\n\treturn count\n}\n",
        "func Step(count int) int {\n\tcount--\n\treturn count\n}\n",
    );
    assert_eq!(
        of_rule(&go_inc, "arithmetic-operator-changed").len(),
        1,
        "{go_inc:?}"
    );

    let go_cmp = eval_single(
        "calc.go",
        Lang::Go,
        "func Apply(total, fee int) int {\n\ttotal -= fee\n\treturn total\n}\n",
        "func Apply(total, fee int) int {\n\ttotal += fee\n\treturn total\n}\n",
    );
    assert_eq!(
        of_rule(&go_cmp, "arithmetic-operator-changed").len(),
        1,
        "{go_cmp:?}"
    );

    let rs_tail = eval_single(
        "lib.rs",
        Lang::Rust,
        "pub fn f(a: i64, b: i64) -> i64 { a * b }\n",
        "pub fn f(a: i64, b: i64) -> i64 { a / b }\n",
    );
    let rs_tail_hits = of_rule(&rs_tail, "arithmetic-operator-changed");
    assert_eq!(rs_tail_hits.len(), 1, "{rs_tail:?}");
    assert_eq!(rs_tail_hits[0].confidence, Confidence::High);

    for (label, old_s, new_s) in [
        (
            "rs_tail_mutator",
            "pub fn apply(x: &mut i64, y: i64) { *x += y }\n",
            "pub fn apply(x: &mut i64, y: i64) { *x -= y }\n",
        ),
        (
            "rs_match_scrutinee",
            "pub fn handle(a: i64, b: i64) -> i64 { match a * b { 0 => 1, _ => 2 } }\n",
            "pub fn handle(a: i64, b: i64) -> i64 { match a / b { 0 => 1, _ => 2 } }\n",
        ),
    ] {
        let res = eval_single("lib.rs", Lang::Rust, old_s, new_s);
        let hits = of_rule(&res, "arithmetic-operator-changed");
        assert_eq!(hits.len(), 1, "{label}: {res:?}");
        assert_eq!(
            hits[0].confidence,
            Confidence::Medium,
            "{label}: {:?}",
            hits[0]
        );
        let guard = hits[0]
            .context
            .as_ref()
            .and_then(|c| c.guard_context.as_deref())
            .unwrap_or("");
        assert!(
            !guard.contains("return expression"),
            "{label}: unexpected guard_context={guard:?}"
        );
    }
}

#[test]
fn positive_selection_ts_py_rs_go() {
    let old_ts =
        "export function pick(prices: number[]) {\n  return prices[prices.length - 1];\n}\n";
    let new_ts = "export function pick(prices: number[]) {\n  return Math.min(...prices);\n}\n";
    let res = eval_single("src/pick.ts", Lang::TypeScript, old_ts, new_ts);
    let hits = of_rule(&res, "data-selection-changed");
    assert_eq!(hits.len(), 1, "{res:?}");
    let f = hits[0];
    assert_eq!(f.severity, Severity::Medium);
    assert_eq!(f.kind, FindingKind::Signal);
    assert_eq!(f.confidence, Confidence::Medium);
    assert_eq!(
        f.evidence.as_deref(),
        Some("prices[prices.length - 1] -> Math.min(...prices)")
    );
    let ctx = f.context.as_ref().expect("context populated");
    assert_eq!(
        ctx.before_snippet.as_deref(),
        Some("return prices[prices.length - 1];")
    );
    assert_eq!(
        ctx.after_snippet.as_deref(),
        Some("return Math.min(...prices);")
    );

    let ts_cases = [
        (
            "first_to_last",
            "export function p(xs: number[]) { return xs[0]; }\n",
            "export function p(xs: number[]) { return xs.at(-1); }\n",
            "first element -> last element",
        ),
        (
            "min_to_max",
            "export function p(xs: number[]) { return Math.min(...xs); }\n",
            "export function p(xs: number[]) { return Math.max(...xs); }\n",
            "min -> max",
        ),
        (
            "last_to_average",
            "export function p(prices: number[]) { return prices[prices.length - 1]; }\n",
            "export function p(prices: number[]) { return prices.reduce((a, b) => a + b, 0) / prices.length; }\n",
            "last element -> average",
        ),
        (
            "find_to_filter",
            "export function p(items: any[]) { return items.find(x => x.ok); }\n",
            "export function p(items: any[]) { return items.filter(x => x.ok); }\n",
            "find -> filter",
        ),
        (
            "some_to_every",
            "export function p(items: any[]) { return items.some(x => x.ok); }\n",
            "export function p(items: any[]) { return items.every(x => x.ok); }\n",
            "some -> every",
        ),
        (
            "concise_arrow_selection",
            "export const p = (prices: number[]) => prices[prices.length - 1];\n",
            "export const p = (prices: number[]) => Math.min(...prices);\n",
            "last element -> min",
        ),
    ];
    for (label, old_s, new_s, expected_frag) in ts_cases {
        let r = eval_single("src/sel.ts", Lang::TypeScript, old_s, new_s);
        let hits = of_rule(&r, "data-selection-changed");
        assert_eq!(hits.len(), 1, "{label}: {r:?}");
        assert!(
            hits[0].message.contains(expected_frag),
            "{label}: unexpected msg {}",
            hits[0].message
        );
    }

    let py_min = eval_single(
        "sel.py",
        Lang::Python,
        "def pick(prices):\n    return prices[-1]\n",
        "def pick(prices):\n    return min(prices)\n",
    );
    assert_eq!(
        of_rule(&py_min, "data-selection-changed").len(),
        1,
        "{py_min:?}"
    );

    let py_avg = eval_single(
        "sel.py",
        Lang::Python,
        "def pick(prices):\n    return prices[-1]\n",
        "def pick(prices):\n    return sum(prices)/len(prices)\n",
    );
    let py_avg_hits = of_rule(&py_avg, "data-selection-changed");
    assert_eq!(py_avg_hits.len(), 1, "{py_avg:?}");
    assert!(py_avg_hits[0].message.contains("last element -> average"));

    let rs_sel = eval_single(
        "sel.rs",
        Lang::Rust,
        "pub fn pick(prices: &[i32]) -> Option<i32> {\n    prices.last().copied()\n}\n",
        "pub fn pick(prices: &[i32]) -> Option<i32> {\n    prices.iter().copied().min()\n}\n",
    );
    assert_eq!(
        of_rule(&rs_sel, "data-selection-changed").len(),
        1,
        "{rs_sel:?}"
    );

    let rs_avg = eval_single(
        "sel.rs",
        Lang::Rust,
        "pub fn pick(prices: &[f64]) -> f64 {\n    prices[prices.len() - 1]\n}\n",
        "pub fn pick(prices: &[f64]) -> f64 {\n    prices.iter().copied().sum::<f64>() / prices.len() as f64\n}\n",
    );
    let rs_avg_hits = of_rule(&rs_avg, "data-selection-changed");
    assert_eq!(rs_avg_hits.len(), 1, "{rs_avg:?}");
    assert!(rs_avg_hits[0].message.contains("last element -> average"));

    let go_sel = eval_single(
        "sel.go",
        Lang::Go,
        "func Pick(prices []int) int {\n\treturn prices[len(prices)-1]\n}\n",
        "func Pick(prices []int) int {\n\treturn slices.Min(prices)\n}\n",
    );
    assert_eq!(
        of_rule(&go_sel, "data-selection-changed").len(),
        1,
        "{go_sel:?}"
    );

    let smoke_cases = [
        (
            "ts_math_min_apply",
            "sel.ts",
            Lang::TypeScript,
            "export function p(prices: number[]) { return prices[prices.length - 1]; }\n",
            "export function p(prices: number[]) { return Math.min.apply(null, prices); }\n",
        ),
        (
            "py_statistics_mean",
            "sel.py",
            Lang::Python,
            "import statistics\ndef p(prices):\n    return prices[-1]\n",
            "import statistics\ndef p(prices):\n    return statistics.mean(prices)\n",
        ),
        (
            "py_statistics_median",
            "sel.py",
            Lang::Python,
            "import statistics\ndef p(prices):\n    return prices[-1]\n",
            "import statistics\ndef p(prices):\n    return statistics.median(prices)\n",
        ),
        (
            "py_functools_reduce",
            "sel.py",
            Lang::Python,
            "import functools\ndef p(prices):\n    return prices[-1]\n",
            "import functools\ndef p(prices):\n    return functools.reduce(lambda a, b: a + b, prices)\n",
        ),
        (
            "py_next_iter",
            "sel.py",
            Lang::Python,
            "def p(prices):\n    return prices[-1]\n",
            "def p(prices):\n    return next(iter(prices))\n",
        ),
        (
            "go_slices_max",
            "sel.go",
            Lang::Go,
            "func Pick(prices []int) int {\n\treturn prices[0]\n}\n",
            "func Pick(prices []int) int {\n\treturn slices.Max(prices)\n}\n",
        ),
        (
            "rs_first_to_next_back",
            "sel.rs",
            Lang::Rust,
            "pub fn pick(prices: &[i32]) -> Option<i32> {\n    prices.first().copied()\n}\n",
            "pub fn pick(prices: &[i32]) -> Option<i32> {\n    prices.iter().copied().next_back()\n}\n",
        ),
    ];
    for (label, path, lang, old_s, new_s) in smoke_cases {
        let r = eval_single(path, lang, old_s, new_s);
        let hits = of_rule(&r, "data-selection-changed");
        assert_eq!(hits.len(), 1, "{label}: {r:?}");
    }
}

#[test]
fn negative_arithmetic_false_positives_and_word_boundaries() {
    // String / path operations must NOT emit arithmetic-operator-changed.
    let ts_str = eval_single(
        "s.ts",
        Lang::TypeScript,
        "export function f(a: string, b: string, c: string) {\n  const x = \"a\" + b;\n  const y = x + \"px\";\n  const z = \"a\" + b + c;\n  return x + y + z;\n}\n",
        "export function f(a: string, b: string, c: string) {\n  const x = \"a\" + b;\n  const y = x + \"em\";\n  const z = \"a\" + b + c;\n  return x + y + z;\n}\n",
    );
    assert!(
        of_rule(&ts_str, "arithmetic-operator-changed").is_empty(),
        "{ts_str:?}"
    );
    let sem_str = extract_src(
        Lang::TypeScript,
        "export function f(a: string, b: string, c: string) { return \"a\" + b + c; }\n",
    );
    assert!(
        sem_str.symbols[0].arith_ops.is_empty(),
        "string chain extracted: {:?}",
        sem_str.symbols[0].arith_ops
    );
    let sem_fmt = extract_src(
        Lang::Rust,
        "pub fn f(a: &str, b: &str) -> String { format!(\"{a}\") + b }\n",
    );
    assert!(
        sem_fmt.symbols[0].arith_ops.is_empty(),
        "format! extracted: {:?}",
        sem_fmt.symbols[0].arith_ops
    );
    let sem_path = extract_src(
        Lang::Python,
        "from pathlib import Path\ndef f(a, b):\n    return Path(a) / b\n",
    );
    assert!(
        sem_path.symbols[0].arith_ops.is_empty(),
        "Path / extracted: {:?}",
        sem_path.symbols[0].arith_ops
    );

    // Formatting-only, algebraic sign, compound/binary, update/compound equivalences.
    let equiv_cases = [
        (
            "ws_parens",
            "export function f(value: number, discount: number) { return value - discount; }\n",
            "export function f(value: number, discount: number) { return value  -  (discount); }\n",
        ),
        (
            "plus_neg_no_parens",
            "export function f(a: number, b: number) { return a + -b; }\n",
            "export function f(a: number, b: number) { return a - b; }\n",
        ),
        (
            "plus_neg_parens",
            "export function f(a: number, b: number) { return a + (-b); }\n",
            "export function f(a: number, b: number) { return a - b; }\n",
        ),
        (
            "minus_neg_parens",
            "export function f(a: number, b: number) { return a - (-b); }\n",
            "export function f(a: number, b: number) { return a + b; }\n",
        ),
        (
            "compound_vs_binary",
            "export function f(x: number, y: number) { x += y; return x; }\n",
            "export function f(x: number, y: number) { x = x + y; return x; }\n",
        ),
        (
            "inc_vs_compound_one",
            "export function f(count: number) { count++; return count; }\n",
            "export function f(count: number) { count += 1; return count; }\n",
        ),
    ];
    for (label, old_s, new_s) in equiv_cases {
        let r = eval_single("src/eq.ts", Lang::TypeScript, old_s, new_s);
        assert!(
            of_rule(&r, "arithmetic-operator-changed").is_empty(),
            "{label} FP: {r:?}"
        );
    }

    // Word-boundary domain checks.
    for non_domain in [
        "iterate",
        "framerate",
        "escape",
        "capture",
        "feedback",
        "syntax",
        "account",
        "delimit",
    ] {
        assert!(!has_domain_arith_word(non_domain), "{non_domain} matched");
    }
    for domain in [
        "price",
        "unitPrice",
        "total_cost",
        "MAX_RETRIES",
        "discount",
        "count",
    ] {
        assert!(has_domain_arith_word(domain), "{domain} missed");
    }
    let non_dom_res = eval_single(
        "src/nd.ts",
        Lang::TypeScript,
        "export function run(iterate: number, escape: number, feedback: number, syntax: number, account: number) {\n  const out = iterate + escape;\n  const rem = feedback % syntax;\n  return out + rem + account;\n}\n",
        "export function run(iterate: number, escape: number, feedback: number, syntax: number, account: number) {\n  const out = iterate - escape;\n  const rem = feedback / syntax;\n  return out + rem + account;\n}\n",
    );
    let nd_hits = of_rule(&non_dom_res, "arithmetic-operator-changed");
    assert_eq!(nd_hits.len(), 2, "{non_dom_res:?}");
    assert!(nd_hits.iter().all(|f| f.confidence == Confidence::Medium));
}

#[test]
fn negative_selection_equiv_consumed_lhs_destructuring_and_diff_collections() {
    let equiv_cases = [
        (
            "last_index_vs_at_neg_one",
            "export function p(prices: number[]) { return prices[prices.length - 1]; }\n",
            "export function p(prices: number[]) { return prices.at(-1); }\n",
        ),
        (
            "zero_index_vs_at_zero",
            "export function p(prices: number[]) { return prices[0]; }\n",
            "export function p(prices: number[]) { return prices.at(0); }\n",
        ),
        (
            "filter_zero_vs_find",
            "export function p(prices: number[]) { return prices.filter(x => x > 0)[0]; }\n",
            "export function p(prices: number[]) { return prices.find(x => x > 0); }\n",
        ),
        (
            "filter_at_zero_vs_find",
            "export function p(prices: number[]) { return prices.filter(x => x > 0).at(0); }\n",
            "export function p(prices: number[]) { return prices.find(x => x > 0); }\n",
        ),
        (
            "slice_neg_one_zero_vs_at_neg_one",
            "export function p(prices: number[]) { return prices.slice(-1)[0]; }\n",
            "export function p(prices: number[]) { return prices.at(-1); }\n",
        ),
        (
            "different_collections",
            "export function p(a: number[], b: number[]) { return a[0]; }\n",
            "export function p(a: number[], b: number[]) { return Math.min(...b); }\n",
        ),
        (
            "lhs_mutation",
            "export function p(prices: number[]) { prices[0] = 1; return prices; }\n",
            "export function p(prices: number[]) { prices[0] = 2; return prices; }\n",
        ),
        (
            "destructuring",
            "export function p(prices: number[]) { const [a] = prices; return a; }\n",
            "export function p(prices: number[]) { const [b] = prices; return b; }\n",
        ),
        (
            "condition_vs_non_condition",
            "export function p(prices: number[]) { if (prices[0] > 0) { return 1; } return 0; }\n",
            "export function p(prices: number[]) { return Math.min(...prices); }\n",
        ),
        (
            "string_key_lookup",
            "export function p(obj: Record<string, number>) { return obj[\"key\"]; }\n",
            "export function p(obj: Record<string, number>) { return obj[\"other\"]; }\n",
        ),
    ];
    for (label, old_s, new_s) in equiv_cases {
        let r = eval_single("src/eq_sel.ts", Lang::TypeScript, old_s, new_s);
        assert!(
            of_rule(&r, "data-selection-changed").is_empty(),
            "{label} FP: {r:?}"
        );
    }

    // Verify compound filter(...)[0] emits ONLY Find (no Filter / First double-emission).
    let sem_slice_last = extract_src(
        Lang::TypeScript,
        "export function p(prices: number[]) { return prices.slice(-1)[0]; }\n",
    );
    assert_eq!(
        sem_slice_last.symbols[0].selections.len(),
        1,
        "{:?}",
        sem_slice_last.symbols[0].selections
    );
    assert_eq!(
        sem_slice_last.symbols[0].selections[0].kind,
        SelectionKind::Last
    );
    let slice_to_min = eval_single(
        "src/sel.ts",
        Lang::TypeScript,
        "export function p(prices: number[]) { return prices.slice(-1)[0]; }\n",
        "export function p(prices: number[]) { return Math.min(...prices); }\n",
    );
    assert_eq!(
        of_rule(&slice_to_min, "data-selection-changed").len(),
        1,
        "{slice_to_min:?}"
    );

    // Scalar clamp .min(hi) / .max(hi) must NOT emit data-selection-changed.
    let rs_clamp = eval_single(
        "src/clamp.rs",
        Lang::Rust,
        "pub fn clamp(x: i32, hi: i32) -> i32 { x.min(hi) }\n",
        "pub fn clamp(x: i32, hi: i32) -> i32 { x.max(hi) }\n",
    );
    assert!(
        of_rule(&rs_clamp, "data-selection-changed").is_empty(),
        "rust scalar clamp FP: {rs_clamp:?}"
    );
    let ts_clamp = eval_single(
        "src/clamp.ts",
        Lang::TypeScript,
        "export function clamp(decimal: any, cap: any, floor: any) { return decimal.min(cap); }\n",
        "export function clamp(decimal: any, cap: any, floor: any) { return decimal.max(floor); }\n",
    );
    assert!(
        of_rule(&ts_clamp, "data-selection-changed").is_empty(),
        "ts scalar clamp FP: {ts_clamp:?}"
    );

    let sem_fz = extract_src(
        Lang::TypeScript,
        "export function p(prices: number[]) { return prices.filter(x => x > 0)[0]; }\n",
    );
    assert_eq!(
        sem_fz.symbols[0].selections.len(),
        1,
        "{:?}",
        sem_fz.symbols[0].selections
    );
    assert_eq!(sem_fz.symbols[0].selections[0].kind, SelectionKind::Find);

    let sem_fa = extract_src(
        Lang::TypeScript,
        "export function p(prices: number[]) { return prices.filter(x => x > 0).at(0); }\n",
    );
    assert_eq!(
        sem_fa.symbols[0].selections.len(),
        1,
        "{:?}",
        sem_fa.symbols[0].selections
    );
    assert_eq!(sem_fa.symbols[0].selections[0].kind, SelectionKind::Find);

    let sem_avg = extract_src(
        Lang::TypeScript,
        "export function p(prices: number[]) { return prices.reduce((a, b) => a + b, 0) / prices.length; }\n",
    );
    assert_eq!(
        sem_avg.symbols[0].selections.len(),
        1,
        "{:?}",
        sem_avg.symbols[0].selections
    );
    assert_eq!(
        sem_avg.symbols[0].selections[0].kind,
        SelectionKind::Average
    );

    // LHS mutation and destructuring extract zero selections.
    let sem_lhs = extract_src(
        Lang::TypeScript,
        "export function p(prices: number[]) { prices[0] = 1; prices[0] += 1; prices[0]++; const [a] = prices; return a; }\n",
    );
    assert!(
        sem_lhs.symbols[0].selections.is_empty(),
        "LHS/destructuring leaked: {:?}",
        sem_lhs.symbols[0].selections
    );
}

#[test]
fn nested_function_isolation_across_languages() {
    let ts = eval_single(
        "nest.ts",
        Lang::TypeScript,
        "export function outer(items: number[]) {\n  const inner = (a: number, b: number) => a - b;\n  function helper() { return items[0]; }\n  return inner(1, 2) + helper();\n}\n",
        "export function outer(items: number[]) {\n  const inner = (a: number, b: number) => a + b;\n  function helper() { return Math.min(...items); }\n  return inner(1, 2) + helper();\n}\n",
    );
    assert!(
        of_rule(&ts, "arithmetic-operator-changed").is_empty(),
        "{ts:?}"
    );
    assert!(of_rule(&ts, "data-selection-changed").is_empty(), "{ts:?}");

    let py = eval_single(
        "nest.py",
        Lang::Python,
        "def outer(items):\n    def inner(a, b):\n        return a - b + items[0]\n    return inner(1, 2)\n",
        "def outer(items):\n    def inner(a, b):\n        return a + b + min(items)\n    return inner(1, 2)\n",
    );
    assert!(
        of_rule(&py, "arithmetic-operator-changed").is_empty(),
        "{py:?}"
    );
    assert!(of_rule(&py, "data-selection-changed").is_empty(), "{py:?}");

    let rs = eval_single(
        "nest.rs",
        Lang::Rust,
        "pub fn outer(items: &[i32]) -> i32 {\n    let inner = |a: i32, b: i32| a - b + items[0];\n    fn helper(xs: &[i32]) -> i32 { xs[0] }\n    inner(1, 2) + helper(items)\n}\n",
        "pub fn outer(items: &[i32]) -> i32 {\n    let inner = |a: i32, b: i32| a + b + items.iter().copied().min().unwrap_or(0);\n    fn helper(xs: &[i32]) -> i32 { xs.iter().copied().max().unwrap_or(0) }\n    inner(1, 2) + helper(items)\n}\n",
    );
    assert!(
        of_rule(&rs, "arithmetic-operator-changed").is_empty(),
        "{rs:?}"
    );
    assert!(of_rule(&rs, "data-selection-changed").is_empty(), "{rs:?}");

    let go = eval_single(
        "nest.go",
        Lang::Go,
        "func Outer(items []int) int {\n\tinner := func(a, b int) int {\n\t\treturn a - b + items[0]\n\t}\n\treturn inner(1, 2)\n}\n",
        "func Outer(items []int) int {\n\tinner := func(a, b int) int {\n\t\treturn a + b + slices.Min(items)\n\t}\n\treturn inner(1, 2)\n}\n",
    );
    assert!(
        of_rule(&go, "arithmetic-operator-changed").is_empty(),
        "{go:?}"
    );
    assert!(of_rule(&go, "data-selection-changed").is_empty(), "{go:?}");
}

#[test]
fn sort_comparator_with_first_last_selection_positives_and_guardrails() {
    let positives = [
        (
            "sort-bracket-0",
            "export function top(values: number[]) {\n  return values.sort((a, b) => b - a)[0];\n}\n",
            "export function top(values: number[]) {\n  return values.sort((a, b) => a - b)[0];\n}\n",
        ),
        (
            "to-sorted-bracket-0",
            "export function top(values: number[]) {\n  return values.toSorted((a, b) => b - a)[0];\n}\n",
            "export function top(values: number[]) {\n  return values.toSorted((a, b) => a - b)[0];\n}\n",
        ),
        (
            "sort-at-0",
            "export function top(values: number[]) {\n  return values.sort((a, b) => b - a).at(0);\n}\n",
            "export function top(values: number[]) {\n  return values.sort((a, b) => a - b).at(0);\n}\n",
        ),
        (
            "sort-at-neg-1",
            "export function top(values: number[]) {\n  return values.sort((a, b) => a - b).at(-1);\n}\n",
            "export function top(values: number[]) {\n  return values.sort((a, b) => b - a).at(-1);\n}\n",
        ),
        (
            "sort-len-minus-1",
            "export function top(values: number[]) {\n  return values.sort((a, b) => a - b)[values.length - 1];\n}\n",
            "export function top(values: number[]) {\n  return values.sort((a, b) => b - a)[values.length - 1];\n}\n",
        ),
        (
            "spread-copy-sort",
            "export function top(values: number[]) {\n  return [...values].sort((a, b) => b - a)[0];\n}\n",
            "export function top(values: number[]) {\n  return [...values].sort((a, b) => a - b)[0];\n}\n",
        ),
        (
            "slice-copy-sort",
            "export function top(values: number[]) {\n  return values.slice().sort((a, b) => b - a)[0];\n}\n",
            "export function top(values: number[]) {\n  return values.slice().sort((a, b) => a - b)[0];\n}\n",
        ),
        (
            "block-arrow-return",
            "export function top(values: number[]) {\n  return values.sort((a, b) => { return b - a; })[0];\n}\n",
            "export function top(values: number[]) {\n  return values.sort((a, b) => { return a - b; })[0];\n}\n",
        ),
        (
            "function-expr-return",
            "export function top(values: number[]) {\n  return values.sort(function(a, b) { return b - a; })[0];\n}\n",
            "export function top(values: number[]) {\n  return values.sort(function(a, b) { return a - b; })[0];\n}\n",
        ),
        (
            "member-score-sort",
            "export function top(users: User[]) {\n  return users.sort((a, b) => b.score - a.score)[0];\n}\n",
            "export function top(users: User[]) {\n  return users.sort((a, b) => a.score - b.score)[0];\n}\n",
        ),
        (
            "unary-negation",
            "export function top(values: number[]) {\n  return values.sort((a, b) => -(a - b))[0];\n}\n",
            "export function top(values: number[]) {\n  return values.sort((a, b) => a - b)[0];\n}\n",
        ),
        (
            "optional-chain-at-0",
            "export function top(values?: number[]) {\n  return values?.sort((a, b) => b - a)?.at(0);\n}\n",
            "export function top(values?: number[]) {\n  return values?.sort((a, b) => a - b)?.at(0);\n}\n",
        ),
        (
            "same-dir-flip-endpoint",
            "export function top(values: number[]) {\n  return values.sort((a, b) => a - b)[0];\n}\n",
            "export function top(values: number[]) {\n  return values.sort((a, b) => a - b).at(-1);\n}\n",
        ),
    ];

    for (label, old_src, new_src) in positives {
        let findings = eval_single("src/sort.ts", Lang::TypeScript, old_src, new_src);
        let hits = of_rule(&findings, "data-selection-changed");
        assert_eq!(hits.len(), 1, "{label}: {findings:?}");
        assert_eq!(hits[0].severity, Severity::Medium, "{label}: {hits:?}");
    }

    let negatives = [
        (
            "param-rename",
            "export function top(values: number[]) {\n  return values.sort((a, b) => b - a)[0];\n}\n",
            "export function top(values: number[]) {\n  return values.sort((x, y) => y - x)[0];\n}\n",
        ),
        (
            "member-param-rename",
            "export function top(users: User[]) {\n  return users.sort((a, b) => b.score - a.score)[0];\n}\n",
            "export function top(users: User[]) {\n  return users.sort((x, y) => y.score - x.score)[0];\n}\n",
        ),
        (
            "double-flip-equiv",
            "export function top(values: number[]) {\n  return values.sort((a, b) => b - a)[0];\n}\n",
            "export function top(values: number[]) {\n  return values.sort((a, b) => a - b).at(-1);\n}\n",
        ),
        (
            "sort-equiv-math-max",
            "export function top(values: number[]) {\n  return values.sort((a, b) => b - a)[0];\n}\n",
            "export function top(values: number[]) {\n  return Math.max(...values);\n}\n",
        ),
        (
            "different-prop-key-no-cross-pair",
            "export function top(users: User[]) {\n  return users.sort((a, b) => b.score - a.score)[0];\n}\n",
            "export function top(users: User[]) {\n  return users.sort((a, b) => a.age - b.age)[0];\n}\n",
        ),
        (
            "standalone-sort",
            "export function order(values: number[]) {\n  return values.sort((a, b) => b - a);\n}\n",
            "export function order(values: number[]) {\n  return values.sort((a, b) => a - b);\n}\n",
        ),
        (
            "zero-arg-sort",
            "export function first(values: string[]) {\n  return values.sort()[0];\n}\n",
            "export function first(values: string[]) {\n  return values.toSorted()[0];\n}\n",
        ),
        (
            "non-first-last-index-1",
            "export function second(values: number[]) {\n  return values.sort((a, b) => b - a)[1];\n}\n",
            "export function second(values: number[]) {\n  return values.sort((a, b) => a - b)[1];\n}\n",
        ),
        (
            "non-first-last-at-neg-2",
            "export function penult(values: number[]) {\n  return values.sort((a, b) => b - a).at(-2);\n}\n",
            "export function penult(values: number[]) {\n  return values.sort((a, b) => a - b).at(-2);\n}\n",
        ),
    ];

    for (label, old_src, new_src) in negatives {
        let findings = eval_single("src/sort.ts", Lang::TypeScript, old_src, new_src);
        let hits = of_rule(&findings, "data-selection-changed");
        assert!(hits.is_empty(), "{label}: expected 0 hits, got {hits:?}");
        if label == "double-flip-equiv" {
            assert!(
                findings.is_empty(),
                "{label}: expected 0 total findings (no arithmetic-operator-changed), got {findings:?}"
            );
        }
    }

    // Ensure single emission (no duplicate selection entries from inner sort/copy).
    let sem = extract_src(
        Lang::TypeScript,
        "export function top(values: number[]) {\n  return [...values].sort((a, b) => b - a)[0];\n}\n",
    );
    assert_eq!(
        sem.symbols[0].selections.len(),
        1,
        "{:?}",
        sem.symbols[0].selections
    );
    assert_eq!(sem.symbols[0].selections[0].kind, SelectionKind::Max);
    assert_eq!(sem.symbols[0].selections[0].collection, "values");
}
