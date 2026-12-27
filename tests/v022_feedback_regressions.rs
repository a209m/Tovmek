use tovmek::classify::FileTier;
use tovmek::delta::compute_diff_deltas;
use tovmek::ir::FileSemantics;
use tovmek::lang::extract;
use tovmek::line_diff::diff_lines;
use tovmek::parse::{Lang, parse_bytes};
use tovmek::report::{
    CoverageSummary, ReportSummary, ReviewReport, SCHEMA_VERSION, Timings, render_json,
    render_prompt, render_sarif, render_text,
};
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

fn api_findings(findings: &[Finding]) -> Vec<&Finding> {
    findings
        .iter()
        .filter(|f| f.rule_id == "public-api-changed")
        .collect()
}

fn percent_decode_uri_path(uri: &str) -> String {
    let bytes = uri.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hi = (bytes[i + 1] as char).to_digit(16).expect("hex digit") as u8;
            let lo = (bytes[i + 2] as char).to_digit(16).expect("hex digit") as u8;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).expect("valid utf-8")
}

#[test]
fn sarif_uri_percent_encodes_segments_while_json_and_text_stay_raw() {
    let paths = [
        "src/مواعيد الفريق/Calendar #1.ts",
        "src/routes/[id]/page?v=1&x=100%:draft.ts",
        "./src\\dir name\\file #2.ts",
    ];
    let findings: Vec<Finding> = paths
        .iter()
        .enumerate()
        .map(|(idx, p)| Finding {
            rule_id: "public-api-changed",
            severity: Severity::Medium,
            kind: FindingKind::Signal,
            confidence: Confidence::High,
            path: (*p).to_string(),
            line: Some(idx + 1),
            end_line: Some(idx + 1),
            symbol: Some("f".to_string()),
            message: "Public signature changed".to_string(),
            evidence: None,
            suppression_hint: "tovmek-ignore: public-api-changed".to_string(),
            context: None,
        })
        .collect();
    let report = ReviewReport {
        schema_version: SCHEMA_VERSION,
        target: "HEAD".to_string(),
        summary: ReportSummary {
            signals_medium: findings.len(),
            ..Default::default()
        },
        coverage: CoverageSummary::default(),
        groups: Vec::new(),
        findings,
        files: Vec::new(),
        timings: Timings::default(),
    };

    let sarif: serde_json::Value = serde_json::from_str(&render_sarif(&report)).expect("sarif");
    let results = sarif["runs"][0]["results"].as_array().expect("results");
    assert_eq!(results.len(), paths.len());

    let expected_raw = [
        "src/مواعيد الفريق/Calendar #1.ts",
        "src/routes/[id]/page?v=1&x=100%:draft.ts",
        "src/dir name/file #2.ts",
    ];
    for ((res, raw_path), expected_decoded) in results.iter().zip(paths).zip(expected_raw) {
        let uri = res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            .as_str()
            .expect("uri");
        assert!(
            uri.is_ascii() && !uri.contains([' ', '#', '?', '[', ']', ':', '\\']),
            "unencoded char in SARIF URI for {raw_path}: {uri}"
        );
        assert_eq!(percent_decode_uri_path(uri), expected_decoded);
    }

    let first_uri = results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        .as_str()
        .expect("first uri");
    assert!(first_uri.ends_with("%20%231.ts"), "{first_uri}");
    let second_uri = results[1]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        .as_str()
        .expect("second uri");
    assert!(second_uri.contains("%5Bid%5D"), "{second_uri}");
    assert!(second_uri.contains("%3F"), "{second_uri}");
    assert!(second_uri.contains("%25"), "{second_uri}");
    assert!(second_uri.contains("%3A"), "{second_uri}");

    let json: serde_json::Value = serde_json::from_str(&render_json(&report)).expect("json");
    let json_findings = json["findings"].as_array().expect("json findings");
    for (jf, raw_path) in json_findings.iter().zip(paths) {
        assert_eq!(jf["path"].as_str(), Some(raw_path));
    }

    let text = render_text(&report, false, false);
    for raw_path in paths {
        assert!(
            text.contains(raw_path),
            "text missing raw path {raw_path}: {text}"
        );
    }
}

#[test]
fn ts_intersection_param_severity_and_merge_regressions() {
    let cases = [
        (
            "add optional prop to intersection",
            "export function Intersect(props: { id: string } & Options) { return props; }\n",
            "export function Intersect(props: { id: string; label?: string } & Options) { return props; }\n",
            Some((Severity::Info, FindingKind::Signal)),
        ),
        (
            "combined destructuring and optional prop",
            "export function Combined({id,open}: { id: string } & Options) { return open ? id : ''; }\n",
            "export function Combined({id,open,label}: { id: string; label?: string } & Options) { return open ? (label ?? id) : ''; }\n",
            Some((Severity::Info, FindingKind::Signal)),
        ),
        (
            "destructured default empty object",
            "export function Def({ id }: { id: string } & Options = {}) { return id; }\n",
            "export function Def({ id, label }: { id: string; label?: string } & Options = {}) { return label ?? id; }\n",
            Some((Severity::Info, FindingKind::Signal)),
        ),
        (
            "add required prop to intersection",
            "export function Req(props: { id: string } & Options) { return props; }\n",
            "export function Req(props: { id: string; label: string } & Options) { return props; }\n",
            Some((Severity::Medium, FindingKind::Signal)),
        ),
        (
            "change intersection rest member",
            "export function RestChange(props: { id: string } & Options) { return props; }\n",
            "export function RestChange(props: { id: string; label?: string } & OtherOptions) { return props; }\n",
            Some((Severity::Medium, FindingKind::Signal)),
        ),
        (
            "add intersection rest member to plain object",
            "export function AddRest(props: { id: string }) { return props; }\n",
            "export function AddRest(props: { id: string; label?: string } & Options) { return props; }\n",
            Some((Severity::Medium, FindingKind::Signal)),
        ),
        (
            "reordered intersection is unchanged",
            "export function Reorder(props: Options & { id: string }) { return props; }\n",
            "export function Reorder(props: { id: string } & Options) { return props; }\n",
            None,
        ),
        (
            "duplicate intersected prop removed emits high alert",
            "export function DupRm(props: { a: string } & { a?: string }) { return props; }\n",
            "export function DupRm(props: {}) { return props; }\n",
            Some((Severity::High, FindingKind::Alert)),
        ),
        (
            "duplicate intersected prop loosened in type alias emits medium",
            "export type DupAlias = { a: string } & { a?: string };\n",
            "export type DupAlias = { a?: string };\n",
            Some((Severity::Medium, FindingKind::Signal)),
        ),
        (
            "duplicate intersected prop conflicting types order independent",
            "export function DupType(props: { a: string } & { a: number }) { return props; }\n",
            "export function DupType(props: { a: number } & { a: string }) { return props; }\n",
            None,
        ),
        (
            "empty object gaining optional prop",
            "export function Empty(props: {}) { return props; }\n",
            "export function Empty(props: { label?: string }) { return props; }\n",
            Some((Severity::Info, FindingKind::Signal)),
        ),
    ];

    for (label, old_src, new_src, expected) in cases {
        let findings = eval_single("src/api.ts", Lang::TypeScript, old_src, new_src);
        let api = api_findings(&findings);
        match expected {
            None => assert!(api.is_empty(), "{label}: expected 0 findings, got {api:?}"),
            Some((severity, kind)) => {
                assert_eq!(api.len(), 1, "{label}: {api:?}");
                assert_eq!(api[0].severity, severity, "{label}: {api:?}");
                assert_eq!(api[0].kind, kind, "{label}: {api:?}");
                if label == "duplicate intersected prop removed emits high alert" {
                    assert!(
                        api[0].message.contains("removed required member(s) (a)"),
                        "{label}: {:?}",
                        api[0].message
                    );
                }
            }
        }
    }
}

#[test]
fn int_domain_boundary_calibration_and_non_numeric_inclusivity() {
    // Unknown domain guard: score > 0 -> score >= 1 is Info / Low with integer-only note & 0.5 sample.
    let score_findings = eval_single(
        "src/score.ts",
        Lang::TypeScript,
        "export function f(score: number) {\n  if (score > 0) return false;\n  return true;\n}\n",
        "export function f(score: number) {\n  if (score >= 1) return false;\n  return true;\n}\n",
    );
    let score_thr: Vec<&Finding> = score_findings
        .iter()
        .filter(|f| f.rule_id == "threshold-changed")
        .collect();
    assert_eq!(score_thr.len(), 1, "{score_findings:?}");
    assert_eq!(score_thr[0].severity, Severity::Info);
    assert_eq!(score_thr[0].confidence, Confidence::Low);
    assert!(
        score_thr[0]
            .message
            .contains("equivalent for integers only"),
        "{:?}",
        score_thr[0].message
    );
    let score_ctx = score_thr[0].context.as_ref().expect("context");
    assert!(
        score_ctx.rationale.contains("equivalent only for integer"),
        "{score_ctx:?}"
    );
    assert!(score_ctx.suggested_check.contains("0.5"), "{score_ctx:?}");

    // Negative range: delta > -1 -> delta >= 0 suggests -0.5.
    let neg_findings = eval_single(
        "src/delta.ts",
        Lang::TypeScript,
        "export function f(delta: number) {\n  if (delta > -1) return false;\n  return true;\n}\n",
        "export function f(delta: number) {\n  if (delta >= 0) return false;\n  return true;\n}\n",
    );
    let neg_thr = neg_findings
        .iter()
        .find(|f| f.rule_id == "threshold-changed")
        .expect("threshold-changed");
    assert_eq!(neg_thr.severity, Severity::Info);
    assert_eq!(neg_thr.confidence, Confidence::Low);
    assert!(
        neg_thr
            .context
            .as_ref()
            .is_some_and(|c| c.suggested_check.contains("-0.5")),
        "{neg_thr:?}"
    );

    // Explicit float literals: score > 0.0 -> score >= 1.0 stays Medium (NOT int-only Info).
    let float_findings = eval_single(
        "src/float.ts",
        Lang::TypeScript,
        "export function f(score: number) {\n  if (score > 0.0) return false;\n  return true;\n}\n",
        "export function f(score: number) {\n  if (score >= 1.0) return false;\n  return true;\n}\n",
    );
    let float_thr = float_findings
        .iter()
        .find(|f| f.rule_id == "threshold-changed")
        .expect("threshold-changed");
    assert_eq!(float_thr.severity, Severity::Medium);
    assert!(
        !float_thr.message.contains("equivalent for integers only"),
        "{float_thr:?}"
    );

    // Provably integer-domain expressions suppressed (0 findings).
    let suppressed_cases = [
        (
            "src/arr.ts",
            Lang::TypeScript,
            "export function f(arr: number[]) {\n  if (arr.length > 0) return false;\n  return true;\n}\n",
            "export function f(arr: number[]) {\n  if (arr.length >= 1) return false;\n  return true;\n}\n",
        ),
        (
            "src/len.py",
            Lang::Python,
            "def f(xs):\n    if len(xs) > 0:\n        return False\n    return True\n",
            "def f(xs):\n    if len(xs) >= 1:\n        return False\n    return True\n",
        ),
        (
            "src/len.rs",
            Lang::Rust,
            "pub fn f(xs: &[i32]) -> bool {\n    if xs.len() > 0 { return false; }\n    true\n}\n",
            "pub fn f(xs: &[i32]) -> bool {\n    if xs.len() >= 1 { return false; }\n    true\n}\n",
        ),
        (
            "src/usize.rs",
            Lang::Rust,
            "pub fn f(n: usize) -> bool {\n    if n > 0usize { return false; }\n    true\n}\n",
            "pub fn f(n: usize) -> bool {\n    if n >= 1usize { return false; }\n    true\n}\n",
        ),
        (
            "src/retries.ts",
            Lang::TypeScript,
            "export function f(retries: number) {\n  if (retries > 0) return false;\n  return true;\n}\n",
            "export function f(retries: number) {\n  if (retries >= 1) return false;\n  return true;\n}\n",
        ),
        (
            "src/size.ts",
            Lang::TypeScript,
            "export function f(items: Set<string>) {\n  if (items.size > 0) return false;\n  return true;\n}\n",
            "export function f(items: Set<string>) {\n  if (items.size >= 1) return false;\n  return true;\n}\n",
        ),
    ];
    for (path, lang, old_src, new_src) in suppressed_cases {
        let findings = eval_single(path, lang, old_src, new_src);
        assert!(
            !findings.iter().any(|f| matches!(
                f.rule_id,
                "threshold-changed" | "condition-inverted" | "guard-clause-removed"
            )),
            "{path}: expected 0 condition findings, got {findings:?}"
        );
    }

    // Compound float-name traps are NOT suppressed (Info emitted).
    for ident in ["retry_rate", "line_height", "font_size", "x_pos"] {
        let old_src = format!(
            "export function f({ident}: number) {{\n  if ({ident} > 0) return false;\n  return true;\n}}\n"
        );
        let new_src = format!(
            "export function f({ident}: number) {{\n  if ({ident} >= 1) return false;\n  return true;\n}}\n"
        );
        let findings = eval_single("src/trap.ts", Lang::TypeScript, &old_src, &new_src);
        let thr = findings
            .iter()
            .find(|f| f.rule_id == "threshold-changed")
            .unwrap_or_else(|| panic!("{ident}: expected threshold-changed, got {findings:?}"));
        assert_eq!(thr.severity, Severity::Info, "{ident}: {thr:?}");
        assert_eq!(thr.confidence, Confidence::Low, "{ident}: {thr:?}");
    }

    // Non-numeric inclusivity flips (direct & swapped).
    for (label, new_expr) in [("direct", "today >= end"), ("swapped", "end <= today")] {
        let old_src = "export function f(today: Date, end: Date) {\n  if (today > end) return false;\n  return true;\n}\n";
        let new_src = format!(
            "export function f(today: Date, end: Date) {{\n  if ({new_expr}) return false;\n  return true;\n}}\n"
        );
        let findings = eval_single("src/date.ts", Lang::TypeScript, old_src, &new_src);
        let thr = findings
            .iter()
            .find(|f| f.rule_id == "threshold-changed")
            .unwrap_or_else(|| panic!("{label}: expected threshold-changed, got {findings:?}"));
        assert_eq!(thr.severity, Severity::Medium, "{label}: {thr:?}");
        let ev = thr.evidence.as_deref().unwrap_or("");
        assert!(
            ev.contains("boundary-shifted") && ev.contains("> -> >="),
            "{label}: unexpected evidence {ev}"
        );
    }

    // Pure swap today > end -> end < today is equivalent (0 findings).
    let swap_findings = eval_single(
        "src/date_eq.ts",
        Lang::TypeScript,
        "export function f(today: Date, end: Date) {\n  if (today > end) return false;\n  return true;\n}\n",
        "export function f(today: Date, end: Date) {\n  if (end < today) return false;\n  return true;\n}\n",
    );
    assert!(
        !swap_findings
            .iter()
            .any(|f| matches!(f.rule_id, "threshold-changed" | "condition-inverted")),
        "pure swap should emit 0 findings: {swap_findings:?}"
    );
}

#[test]
fn boolean_return_expressions_across_languages() {
    // TS plain return predicate -> Medium Signal.
    let ts_plain = eval_single(
        "src/ret.ts",
        Lang::TypeScript,
        "export function check(ok: boolean, ready: boolean) {\n  return ok && ready;\n}\n",
        "export function check(ok: boolean, ready: boolean) {\n  return ok || ready;\n}\n",
    );
    let inv = ts_plain
        .iter()
        .find(|f| f.rule_id == "condition-inverted")
        .unwrap_or_else(|| panic!("expected condition-inverted: {ts_plain:?}"));
    assert_eq!(inv.severity, Severity::Medium);
    assert_eq!(inv.kind, FindingKind::Signal);
    assert!(
        inv.message.starts_with("Return logical operator flipped"),
        "{:?}",
        inv.message
    );
    let ctx = inv.context.as_ref().expect("context");
    assert_eq!(ctx.before_snippet.as_deref(), Some("return ok && ready"));
    assert_eq!(ctx.after_snippet.as_deref(), Some("return ok || ready"));
    assert!(
        ctx.rationale.contains("in the returned predicate"),
        "{ctx:?}"
    );

    // TS sensitive function return -> High Alert.
    let ts_sens = eval_single(
        "src/auth.ts",
        Lang::TypeScript,
        "export function isAllowed(ok: boolean, ready: boolean) {\n  return ok && ready;\n}\n",
        "export function isAllowed(ok: boolean, ready: boolean) {\n  return ok || ready;\n}\n",
    );
    let sens_inv = ts_sens
        .iter()
        .find(|f| f.rule_id == "condition-inverted")
        .unwrap_or_else(|| panic!("expected High Alert: {ts_sens:?}"));
    assert_eq!(sens_inv.severity, Severity::High);
    assert_eq!(sens_inv.kind, FindingKind::Alert);

    // TS arrow expression body -> High Alert.
    let ts_arrow = eval_single(
        "src/valid.ts",
        Lang::TypeScript,
        "export const isValid = (a: boolean, b: boolean) => a && b;\n",
        "export const isValid = (a: boolean, b: boolean) => a || b;\n",
    );
    let arrow_inv = ts_arrow
        .iter()
        .find(|f| f.rule_id == "condition-inverted")
        .unwrap_or_else(|| panic!("expected arrow High Alert: {ts_arrow:?}"));
    assert_eq!(arrow_inv.severity, Severity::High);
    assert_eq!(arrow_inv.kind, FindingKind::Alert);

    // TS De Morgan return -> 0 findings.
    let dm = eval_single(
        "src/dm.ts",
        Lang::TypeScript,
        "export function check(ok: boolean, ready: boolean) {\n  return !(ok && ready);\n}\n",
        "export function check(ok: boolean, ready: boolean) {\n  return !ok || !ready;\n}\n",
    );
    assert!(
        !dm.iter()
            .any(|f| matches!(f.rule_id, "condition-inverted" | "threshold-changed")),
        "De Morgan should emit 0 findings: {dm:?}"
    );

    // TS/TSX value-coalescing & JSX conditional-rendering return negatives -> 0 findings.
    let neg_cases = [
        (
            "src/modal.tsx",
            Lang::Tsx,
            "export function View({ isOpen }: { isOpen: boolean }) {\n  return isOpen && <Modal />;\n}\n",
            "export function View({ isOpen }: { isOpen: boolean }) {\n  return isOpen || <Modal />;\n}\n",
        ),
        (
            "src/name.ts",
            Lang::TypeScript,
            "export function label(name: string) {\n  return name || \"anon\";\n}\n",
            "export function label(name: string) {\n  return name || \"guest\";\n}\n",
        ),
        (
            "src/fb.ts",
            Lang::TypeScript,
            "export function pick(a: string, fallback1: string) {\n  return a || fallback1;\n}\n",
            "export function pick(a: string, fallback2: string) {\n  return a || fallback2;\n}\n",
        ),
        (
            "src/cb.ts",
            Lang::TypeScript,
            "export function f(items: any[]) {\n  return items.map(x => x.name || \"anon\");\n}\n",
            "export function f(items: any[]) {\n  return items.map(x => x.name || \"guest\");\n}\n",
        ),
    ];
    for (path, lang, old_src, new_src) in neg_cases {
        let findings = eval_single(path, lang, old_src, new_src);
        assert!(
            !findings.iter().any(|f| matches!(
                f.rule_id,
                "condition-inverted" | "condition-replaced" | "threshold-changed"
            )),
            "{path}: expected 0 condition findings, got {findings:?}"
        );
    }

    // Python return predicate.
    let py = eval_single(
        "src/ret.py",
        Lang::Python,
        "def check(ok, ready):\n    return ok and ready\n",
        "def check(ok, ready):\n    return ok or ready\n",
    );
    assert!(
        py.iter().any(|f| f.rule_id == "condition-inverted"
            && f.severity == Severity::Medium
            && f.message.starts_with("Return logical operator flipped")),
        "Python return predicate missing finding: {py:?}"
    );

    // Rust explicit return.
    let rs_exp = eval_single(
        "src/ret.rs",
        Lang::Rust,
        "pub fn check(ok: bool, ready: bool) -> bool {\n    return ok && ready;\n}\n",
        "pub fn check(ok: bool, ready: bool) -> bool {\n    return ok || ready;\n}\n",
    );
    assert!(
        rs_exp.iter().any(|f| f.rule_id == "condition-inverted"
            && f.severity == Severity::Medium
            && f.message.starts_with("Return logical operator flipped")),
        "Rust explicit return missing finding: {rs_exp:?}"
    );

    // Rust implicit tail expression.
    let rs_tail = eval_single(
        "src/tail.rs",
        Lang::Rust,
        "pub fn check(ok: bool, ready: bool) -> bool {\n    ok && ready\n}\n",
        "pub fn check(ok: bool, ready: bool) -> bool {\n    ok || ready\n}\n",
    );
    assert!(
        rs_tail.iter().any(|f| f.rule_id == "condition-inverted"
            && f.severity == Severity::Medium
            && f.message.starts_with("Return logical operator flipped")),
        "Rust tail return missing finding: {rs_tail:?}"
    );

    // Rust non-tail block expression must NOT be extracted as return predicate.
    let rs_nontail = eval_single(
        "src/nontail.rs",
        Lang::Rust,
        "pub fn check(a: bool, b: bool) -> bool {\n    let v = { a && b };\n    v\n}\n",
        "pub fn check(a: bool, b: bool) -> bool {\n    let v = { a || b };\n    v\n}\n",
    );
    assert!(
        !rs_nontail.iter().any(|f| matches!(
            f.rule_id,
            "condition-inverted" | "condition-replaced" | "threshold-changed"
        )),
        "Rust non-tail let block should be ignored: {rs_nontail:?}"
    );

    // Go return predicate.
    let go = eval_single(
        "src/ret.go",
        Lang::Go,
        "package p\nfunc check(ok, ready bool) bool {\n\treturn ok && ready\n}\n",
        "package p\nfunc check(ok, ready bool) bool {\n\treturn ok || ready\n}\n",
    );
    assert!(
        go.iter().any(|f| f.rule_id == "condition-inverted"
            && f.severity == Severity::Medium
            && f.message.starts_with("Return logical operator flipped")),
        "Go return predicate missing finding: {go:?}"
    );
}

fn make_test_finding(rule_id: &'static str, severity: Severity, kind: FindingKind) -> Finding {
    Finding {
        rule_id,
        severity,
        kind,
        confidence: Confidence::High,
        path: "src/a.ts".to_string(),
        line: Some(1),
        end_line: Some(1),
        symbol: None,
        message: "test finding".to_string(),
        evidence: None,
        suppression_hint: format!("tovmek-ignore: {rule_id}"),
        context: None,
    }
}

fn make_test_report(findings: Vec<Finding>) -> ReviewReport {
    ReviewReport {
        schema_version: SCHEMA_VERSION,
        target: "HEAD".to_string(),
        summary: ReportSummary::default(),
        coverage: CoverageSummary {
            files_read: 3,
            files_behavioral: 2,
            files_with_function_changes: 1,
            files_without_function_changes: 2,
            ..Default::default()
        },
        groups: Vec::new(),
        findings,
        files: Vec::new(),
        timings: Timings::default(),
    }
}

#[test]
fn phase3_catch_receiver_context_and_callee_chain_fingerprinting() {
    // Receiver context in evidence and --format prompt.
    let added = eval_single(
        "src/ui.ts",
        Lang::TypeScript,
        "export function init() {}\n",
        "export function init() {\n  loadFont(\"Inter\").catch(() => {});\n}\n",
    );
    let swallows: Vec<_> = added
        .iter()
        .filter(|f| f.rule_id == "empty-error-swallow")
        .collect();
    assert_eq!(swallows.len(), 1, "{added:?}");
    let expected = "empty .catch() handler on `loadFont(\"Inter\")`";
    assert_eq!(swallows[0].evidence.as_deref(), Some(expected));
    let prompt = render_prompt(&make_test_report(added));
    assert!(prompt.contains(expected), "{prompt}");

    // Editing args on pre-existing receiver keeps callee-chain fingerprint -> 0 findings.
    let args_changed = eval_single(
        "src/ui.ts",
        Lang::TypeScript,
        "export function init() {\n  loadFont(\"Inter\").catch(() => {});\n}\n",
        "export function init() {\n  loadFont(\"Roboto\").catch(() => {});\n}\n",
    );
    assert!(
        !args_changed
            .iter()
            .any(|f| f.rule_id == "empty-error-swallow"),
        "arg edit must not emit false positive: {args_changed:?}"
    );

    // Optional chaining and chained calls normalize to callee chain (0 FP on arg edits).
    let chain_args_changed = eval_single(
        "src/ui.ts",
        Lang::TypeScript,
        "export async function init() {\n  this.api?.loadFont(\"Inter\").catch(() => {});\n  fetch(\"/a\").then(r => r.json()).catch(() => {});\n  (await getTask(\"a\")).catch(() => {});\n}\n",
        "export async function init() {\n  this.api?.loadFont(\"Roboto\").catch(() => {});\n  fetch(\"/b\").then(r => r.text()).catch(() => {});\n  (await getTask(\"b\")).catch(() => {});\n}\n",
    );
    assert!(
        !chain_args_changed
            .iter()
            .any(|f| f.rule_id == "empty-error-swallow"),
        "chained/optional-chain/await arg edit must not emit FP: {chain_args_changed:?}"
    );

    // Inserting new catch above pre-existing one attributes finding to the inserted line/receiver.
    let inserted_above = eval_single(
        "src/ui.ts",
        Lang::TypeScript,
        "export function init() {\n  loadFont(\"Inter\").catch(() => {});\n}\n",
        "export function init() {\n  abortJob().catch(() => {});\n  loadFont(\"Inter\").catch(() => {});\n}\n",
    );
    let swallows: Vec<_> = inserted_above
        .iter()
        .filter(|f| f.rule_id == "empty-error-swallow")
        .collect();
    assert_eq!(swallows.len(), 1, "{inserted_above:?}");
    assert_eq!(swallows[0].line, Some(2), "{swallows:?}");
    assert_eq!(
        swallows[0].evidence.as_deref(),
        Some("empty .catch() handler on `abortJob()`")
    );

    // Long multibyte UTF-8 receiver truncates safely by char count to 60 chars ending in "...".
    let utf8_src = "export function init() {\n  loadFont(\"مواعيد الفريق الأسبوعية والتقارير التفصيلية الخاصة بالمشروع الحالي\").catch(() => {});\n}\n";
    let utf8_findings = eval_single(
        "src/ui.ts",
        Lang::TypeScript,
        "export function init() {}\n",
        utf8_src,
    );
    let utf8_swallow = utf8_findings
        .iter()
        .find(|f| f.rule_id == "empty-error-swallow")
        .expect("utf8 swallow");
    let ev = utf8_swallow.evidence.as_deref().expect("evidence");
    let recv = ev
        .strip_prefix("empty .catch() handler on `")
        .and_then(|s| s.strip_suffix('`'))
        .expect("receiver backticks");
    assert!(recv.ends_with("..."), "{recv:?}");
    assert_eq!(recv.chars().count(), 60, "{recv:?}");

    // Anonymous IIFE omits body noise from evidence.
    let iife_findings = eval_single(
        "src/ui.ts",
        Lang::TypeScript,
        "export function init() {}\n",
        "export function init() {\n  (async () => { await x(); })().catch(() => {});\n}\n",
    );
    let iife_swallow = iife_findings
        .iter()
        .find(|f| f.rule_id == "empty-error-swallow")
        .expect("iife swallow");
    assert_eq!(
        iife_swallow.evidence.as_deref(),
        Some("empty .catch() handler")
    );
}

#[test]
fn phase3_prompt_omitted_info_count() {
    let cov = "3 read, 2 behavioral, 1 with fn changes, 2 without fn changes";

    // 5 Info + 0 High/Med.
    let five_info: Vec<Finding> = (0..5)
        .map(|_| make_test_finding("info-sig", Severity::Info, FindingKind::Signal))
        .collect();
    let prompt_info_only = render_prompt(&make_test_report(five_info));
    assert!(
        prompt_info_only.starts_with(&format!(
            "No actionable tovmek findings (5 info omitted; coverage: {cov}).\n"
        )),
        "{prompt_info_only}"
    );

    // 1 High + 2 Med + 5 Info.
    let mut mixed = vec![
        make_test_finding("empty-error-swallow", Severity::High, FindingKind::Alert),
        make_test_finding("threshold-changed", Severity::Medium, FindingKind::Signal),
        make_test_finding(
            "guard-clause-removed",
            Severity::Medium,
            FindingKind::Signal,
        ),
    ];
    mixed
        .extend((0..5).map(|_| make_test_finding("info-sig", Severity::Info, FindingKind::Signal)));
    let prompt_mixed = render_prompt(&make_test_report(mixed));
    assert!(
        prompt_mixed.contains(&format!("Coverage: {cov} (5 info omitted).\n")),
        "{prompt_mixed}"
    );

    // 0 Info omits suffix in both branches.
    let prompt_none = render_prompt(&make_test_report(Vec::new()));
    assert!(!prompt_none.contains("info omitted"), "{prompt_none}");
    assert!(
        prompt_none.starts_with(&format!(
            "No actionable tovmek findings (coverage: {cov}).\n"
        )),
        "{prompt_none}"
    );
    let prompt_no_info = render_prompt(&make_test_report(vec![make_test_finding(
        "empty-error-swallow",
        Severity::High,
        FindingKind::Alert,
    )]));
    assert!(!prompt_no_info.contains("info omitted"), "{prompt_no_info}");
    assert!(
        prompt_no_info.contains(&format!("Coverage: {cov}.\n")),
        "{prompt_no_info}"
    );
}

#[test]
fn review_followup_regressions() {
    // 1. Compound float-domain `Other` traps are NOT suppressed (Info/Low threshold-changed).
    let compound_other_cases = [
        (
            "src/half.py",
            Lang::Python,
            "def f(xs):\n    if len(xs) / 2 > 0:\n        return False\n    return True\n",
            "def f(xs):\n    if len(xs) / 2 >= 1:\n        return False\n    return True\n",
        ),
        (
            "src/ratio.ts",
            Lang::TypeScript,
            "export function f(total: number, items: Set<string>) {\n  if (total / items.size() > 0) return false;\n  return true;\n}\n",
            "export function f(total: number, items: Set<string>) {\n  if (total / items.size() >= 1) return false;\n  return true;\n}\n",
        ),
        (
            "src/floor_add.ts",
            Lang::TypeScript,
            "export function f(x: number, y: number) {\n  if (Math.floor(x) + y > 0) return false;\n  return true;\n}\n",
            "export function f(x: number, y: number) {\n  if (Math.floor(x) + y >= 1) return false;\n  return true;\n}\n",
        ),
        (
            "src/parse_div.ts",
            Lang::TypeScript,
            "export function f(s: string) {\n  if (parseInt(s, 10) / 100 > 0) return false;\n  return true;\n}\n",
            "export function f(s: string) {\n  if (parseInt(s, 10) / 100 >= 1) return false;\n  return true;\n}\n",
        ),
    ];
    for (path, lang, old_src, new_src) in compound_other_cases {
        let findings = eval_single(path, lang, old_src, new_src);
        let thr = findings
            .iter()
            .find(|f| f.rule_id == "threshold-changed")
            .unwrap_or_else(|| panic!("{path}: expected threshold-changed, got {findings:?}"));
        assert_eq!(thr.severity, Severity::Info, "{path}: {thr:?}");
        assert_eq!(thr.confidence, Confidence::Low, "{path}: {thr:?}");
    }

    // Rust `::` integer-domain path (`Config::size > 0` -> `>= 1`) IS suppressed.
    let rs_path = eval_single(
        "src/cfg.rs",
        Lang::Rust,
        "pub fn f() -> bool {\n    if Config::size > 0 { return false; }\n    true\n}\n",
        "pub fn f() -> bool {\n    if Config::size >= 1 { return false; }\n    true\n}\n",
    );
    assert!(
        !rs_path.iter().any(|f| matches!(
            f.rule_id,
            "threshold-changed" | "condition-inverted" | "guard-clause-removed"
        )),
        "Config::size should be suppressed: {rs_path:?}"
    );

    // 2. Mixed Logical int-boundary emits Info/Low threshold-changed (not replaced/suppressed).
    let mixed_logical = eval_single(
        "src/mixed.ts",
        Lang::TypeScript,
        "export function f(score: number, count: number) {\n  if (score > 0 && count > 0) return false;\n  return true;\n}\n",
        "export function f(score: number, count: number) {\n  if (score >= 1 && count >= 1) return false;\n  return true;\n}\n",
    );
    let mixed_thr = mixed_logical
        .iter()
        .find(|f| f.rule_id == "threshold-changed")
        .unwrap_or_else(|| panic!("expected threshold-changed: {mixed_logical:?}"));
    assert_eq!(mixed_thr.severity, Severity::Info, "{mixed_thr:?}");
    assert_eq!(mixed_thr.confidence, Confidence::Low, "{mixed_thr:?}");
    assert!(
        !mixed_logical
            .iter()
            .any(|f| f.rule_id == "condition-replaced"),
        "should not emit condition-replaced: {mixed_logical:?}"
    );

    // 3. Huge integer int-step omits fake midpoint / inf.
    let huge = eval_single(
        "src/huge.ts",
        Lang::TypeScript,
        "export function f(x: number) {\n  if (x > 10000000000000000) return false;\n  return true;\n}\n",
        "export function f(x: number) {\n  if (x >= 10000000000000001) return false;\n  return true;\n}\n",
    );
    let huge_thr = huge
        .iter()
        .find(|f| f.rule_id == "threshold-changed")
        .unwrap_or_else(|| panic!("expected threshold-changed: {huge:?}"));
    let huge_check = &huge_thr.context.as_ref().expect("context").suggested_check;
    assert_eq!(huge_check, "Verify whether `x` can be fractional.");
    assert!(!huge_check.contains("inf"), "{huge_check}");
    assert!(!huge_check.contains(".0"), "{huge_check}");

    // 4. Duplicate intersected readonly merge emits Medium public-api-changed.
    let ro = eval_single(
        "src/ro.ts",
        Lang::TypeScript,
        "export function f(p: { readonly a: string } & { a: string }) { return p; }\n",
        "export function f(p: { a: string }) { return p; }\n",
    );
    let ro_api = api_findings(&ro);
    assert_eq!(ro_api.len(), 1, "{ro:?}");
    assert_eq!(ro_api[0].severity, Severity::Medium, "{ro_api:?}");

    // 5. Go multi-value return & Python tuple return exclusions.
    let go_multi = eval_single(
        "src/multi.go",
        Lang::Go,
        "package p\nfunc f(ok, ready bool) (bool, error) {\n\treturn ok && ready, nil\n}\n",
        "package p\nfunc f(ok, ready bool) (bool, error) {\n\treturn ok || ready, nil\n}\n",
    );
    assert!(
        !go_multi.iter().any(|f| matches!(
            f.rule_id,
            "condition-inverted" | "condition-replaced" | "threshold-changed"
        )),
        "Go multi-value return should be excluded: {go_multi:?}"
    );
    let py_tuple = eval_single(
        "src/tuple.py",
        Lang::Python,
        "def f(ok, ready, other):\n    return ok and ready, other\n",
        "def f(ok, ready, other):\n    return ok or ready, other\n",
    );
    assert!(
        !py_tuple.iter().any(|f| matches!(
            f.rule_id,
            "condition-inverted" | "condition-replaced" | "threshold-changed"
        )),
        "Python tuple return should be excluded: {py_tuple:?}"
    );

    // 6. ConditionKind::Return isolation & threshold-changed behavior.
    let ret_shrink = eval_single(
        "src/ret_shrink.ts",
        Lang::TypeScript,
        "export function f(a: boolean, ok: boolean, ready: boolean) {\n  if (!a) return false;\n  return ok && ready;\n}\n",
        "export function f(a: boolean, ok: boolean, ready: boolean) {\n  if (!a) return false;\n  return ok;\n}\n",
    );
    assert!(
        !ret_shrink
            .iter()
            .any(|f| f.rule_id == "guard-clause-removed"),
        "shrinking return predicate must not emit guard-clause-removed: {ret_shrink:?}"
    );

    let guard_vs_ret = eval_single(
        "src/cross_pair.ts",
        Lang::TypeScript,
        "export function f(a: boolean, b: boolean, c: boolean) {\n  if (!a) return false;\n  return b && c;\n}\n",
        "export function f(a: boolean, b: boolean, c: boolean) {\n  return !a && b && c;\n}\n",
    );
    assert!(
        guard_vs_ret
            .iter()
            .any(|f| f.rule_id == "guard-clause-removed"),
        "guard removal should not cross-pair with return predicate: {guard_vs_ret:?}"
    );

    let ret_date = eval_single(
        "src/ret_date.ts",
        Lang::TypeScript,
        "export function f(today: Date, end: Date) {\n  return today > end;\n}\n",
        "export function f(today: Date, end: Date) {\n  return today >= end;\n}\n",
    );
    let ret_date_thr = ret_date
        .iter()
        .find(|f| f.rule_id == "threshold-changed")
        .unwrap_or_else(|| panic!("expected return threshold-changed: {ret_date:?}"));
    assert_eq!(ret_date_thr.severity, Severity::Medium, "{ret_date_thr:?}");

    let ret_score = eval_single(
        "src/ret_score.ts",
        Lang::TypeScript,
        "export function f(score: number) {\n  return score > 0;\n}\n",
        "export function f(score: number) {\n  return score >= 1;\n}\n",
    );
    let ret_score_thr = ret_score
        .iter()
        .find(|f| f.rule_id == "threshold-changed")
        .unwrap_or_else(|| panic!("expected return int-only threshold-changed: {ret_score:?}"));
    assert_eq!(ret_score_thr.severity, Severity::Info, "{ret_score_thr:?}");
    assert_eq!(
        ret_score_thr.confidence,
        Confidence::Low,
        "{ret_score_thr:?}"
    );

    // 7. `.catch()` receiver chain edge cases.
    let new_ctor_edit = eval_single(
        "src/promise.ts",
        Lang::TypeScript,
        "export function init(fn1: any) {\n  new Promise(fn1).catch(() => {});\n}\n",
        "export function init(fn2: any) {\n  new Promise(fn2).catch(() => {});\n}\n",
    );
    assert!(
        !new_ctor_edit
            .iter()
            .any(|f| f.rule_id == "empty-error-swallow"),
        "new Promise arg edit must not emit FP: {new_ctor_edit:?}"
    );

    let new_ctor_insert = eval_single(
        "src/promise.ts",
        Lang::TypeScript,
        "export function init(fn: any) {\n  new Promise(fn).catch(() => {});\n}\n",
        "export function init(fn: any) {\n  new Other(fn).catch(() => {});\n  new Promise(fn).catch(() => {});\n}\n",
    );
    let new_swallows: Vec<_> = new_ctor_insert
        .iter()
        .filter(|f| f.rule_id == "empty-error-swallow")
        .collect();
    assert_eq!(new_swallows.len(), 1, "{new_ctor_insert:?}");
    assert_eq!(new_swallows[0].line, Some(2), "{new_swallows:?}");
    assert_eq!(
        new_swallows[0].evidence.as_deref(),
        Some("empty .catch() handler on `new Other(fn)`")
    );

    let subscript_edit = eval_single(
        "src/sub.ts",
        Lang::TypeScript,
        "export function init(handlers: any, a: string) {\n  handlers[a]().catch(() => {});\n}\n",
        "export function init(handlers: any, b: string) {\n  handlers[b]().catch(() => {});\n}\n",
    );
    assert!(
        !subscript_edit
            .iter()
            .any(|f| f.rule_id == "empty-error-swallow"),
        "subscript receiver key edit must not emit FP: {subscript_edit:?}"
    );

    let iife_then_insert = eval_single(
        "src/iife.ts",
        Lang::TypeScript,
        "export function init(f: any) {\n  fetch(\"/x\").then(f).catch(() => {});\n}\n",
        "export function init(f: any, a: () => void) {\n  (async () => { a(); })().then(f).catch(() => {});\n  fetch(\"/x\").then(f).catch(() => {});\n}\n",
    );
    let iife_swallows: Vec<_> = iife_then_insert
        .iter()
        .filter(|f| f.rule_id == "empty-error-swallow")
        .collect();
    assert_eq!(iife_swallows.len(), 1, "{iife_then_insert:?}");
    assert_eq!(iife_swallows[0].line, Some(2), "{iife_swallows:?}");
    assert!(
        iife_swallows[0]
            .evidence
            .as_deref()
            .is_some_and(|e| e.contains(".then(f)") && !e.contains("fetch")),
        "{iife_swallows:?}"
    );
}
