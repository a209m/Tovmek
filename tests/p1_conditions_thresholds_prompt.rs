use tovmek::classify::FileTier;
use tovmek::delta::compute_diff_deltas;
use tovmek::ir::{ConditionExpr, FileSemantics};
use tovmek::lang::cond::{
    is_int_boundary_equivalent, is_strictness_equivalent, parse_condition_expr, parse_numeric,
};
use tovmek::lang::extract;
use tovmek::line_diff::diff_lines;
use tovmek::parse::{Lang, parse_bytes};
use tovmek::report::{
    CoverageSummary, ReportSummary, ReviewReport, SCHEMA_VERSION, Timings, render_prompt,
    render_sarif,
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

fn parse_rs_cond(src: &str) -> ConditionExpr {
    let tree = parse_bytes(Lang::Rust, src.as_bytes()).expect("parse rust");
    let root = tree.root_node();
    let fn_node = root.named_child(0).expect("fn");
    let body = fn_node.child_by_field_name("body").expect("body");
    let expr_stmt = body.named_child(0).expect("stmt");
    let if_node = if expr_stmt.kind() == "if_expression" {
        expr_stmt
    } else {
        expr_stmt.named_child(0).expect("if")
    };
    let cond = if_node.child_by_field_name("condition").expect("cond");
    parse_condition_expr(cond, src.as_bytes())
}

#[test]
fn condition_replaced_ts_and_js_and_rename_fp_suppression() {
    let old_ts =
        "export function run(input: any) {\n  if (!input.ready) return false;\n  return true;\n}\n";
    let new_ts =
        "export function run(input: any) {\n  if (!input.valid) return false;\n  return true;\n}\n";
    for (path, lang) in [("src/run.ts", Lang::TypeScript), ("src/run.js", Lang::Tsx)] {
        let findings = eval_single(path, lang, old_ts, new_ts);
        let rep: Vec<&Finding> = findings
            .iter()
            .filter(|f| f.rule_id == "condition-replaced")
            .collect();
        assert_eq!(rep.len(), 1, "{path}: {findings:?}");
        assert_eq!(rep[0].severity, Severity::Medium);
        assert_eq!(rep[0].kind, FindingKind::Signal);
        assert_eq!(rep[0].confidence, Confidence::Medium);
        assert!(
            !findings.iter().any(|f| f.rule_id == "guard-clause-removed"),
            "{path} double-fired guard-clause-removed: {findings:?}"
        );
    }

    let admin_old = "export function allow(user: any) {\n  if (user.isAdmin) return true;\n  return false;\n}\n";
    let admin_new = "export function allow(user: any) {\n  if (user.isActive) return true;\n  return false;\n}\n";
    let admin_findings = eval_single("src/allow.ts", Lang::TypeScript, admin_old, admin_new);
    assert_eq!(
        admin_findings
            .iter()
            .filter(|f| f.rule_id == "condition-replaced")
            .count(),
        1,
        "{admin_findings:?}"
    );

    let state_old = "export function check(status: string, state: string) {\n  if (status === 'ready') return state;\n  return '';\n}\n";
    let state_new = "export function check(status: string, state: string) {\n  if (state === 'ready') return state;\n  return '';\n}\n";
    let state_findings = eval_single("src/state.ts", Lang::TypeScript, state_old, state_new);
    assert_eq!(
        state_findings
            .iter()
            .filter(|f| f.rule_id == "condition-replaced")
            .count(),
        1,
        "{state_findings:?}"
    );

    // FP negative: pure consistent 1-to-1 parameter/variable rename `user` -> `acct`.
    let rename_old =
        "export function check(user: any) {\n  if (!user.ok) return false;\n  return user.id;\n}\n";
    let rename_new =
        "export function check(acct: any) {\n  if (!acct.ok) return false;\n  return acct.id;\n}\n";
    let rename_findings = eval_single("src/rename.ts", Lang::TypeScript, rename_old, rename_new);
    assert!(
        !rename_findings
            .iter()
            .any(|f| f.rule_id == "condition-replaced"),
        "FP on pure rename: {rename_findings:?}"
    );

    // Property change on same root still fires.
    let prop_old =
        "export function check(user: any) {\n  if (!user.ready) return false;\n  return true;\n}\n";
    let prop_new =
        "export function check(user: any) {\n  if (!user.valid) return false;\n  return true;\n}\n";
    let prop_findings = eval_single("src/prop.ts", Lang::TypeScript, prop_old, prop_new);
    assert_eq!(
        prop_findings
            .iter()
            .filter(|f| f.rule_id == "condition-replaced")
            .count(),
        1,
        "{prop_findings:?}"
    );

    // Unused-param swap, callee swap, and outer identifier swap must ALL fire condition-replaced.
    let must_fire = [
        (
            "unused_param_swap",
            "function allow(isAdmin: boolean, isStaff: boolean) {\n  if (isAdmin) return true;\n  return false;\n}\n",
            "function allow(isAdmin: boolean, isStaff: boolean) {\n  if (isStaff) return true;\n  return false;\n}\n",
        ),
        (
            "callee_swap",
            "export function guard(req: any) {\n  if (!verifyAuth(req)) return false;\n  return true;\n}\n",
            "export function guard(req: any) {\n  if (!isPublicRoute(req)) return false;\n  return true;\n}\n",
        ),
        (
            "outer_swap",
            "export function f(user: any) {\n  if (!user.ready) return false;\n  return true;\n}\n",
            "export function f(user: any) {\n  if (!fallback.ready) return false;\n  return true;\n}\n",
        ),
    ];
    for (label, old_src, new_src) in must_fire {
        let findings = eval_single("src/rename_pos.ts", Lang::TypeScript, old_src, new_src);
        assert_eq!(
            findings
                .iter()
                .filter(|f| f.rule_id == "condition-replaced")
                .count(),
            1,
            "{label} wrongly suppressed: {findings:?}"
        );
    }
}

#[test]
fn numeric_thresholds_magnitudes_boundaries_and_precedence() {
    let cases = [
        (
            "guard_10x",
            "export function f(input: any) {\n  if (input.count > 8) return false;\n  return true;\n}\n",
            "export function f(input: any) {\n  if (input.count > 80) return false;\n  return true;\n}\n",
            Severity::Medium,
            &["increased", "10x"][..],
        ),
        (
            "swapped_operand_10x",
            "export function f(input: any) {\n  if (8 < input.count) return false;\n  return true;\n}\n",
            "export function f(input: any) {\n  if (input.count > 80) return false;\n  return true;\n}\n",
            Severity::Medium,
            &["increased", "10x"][..],
        ),
        (
            "halved_0_5x",
            "export function f(x: number) {\n  if (x > 100) return false;\n  return true;\n}\n",
            "export function f(x: number) {\n  if (x > 50) return false;\n  return true;\n}\n",
            Severity::Medium,
            &["decreased", "0.5x"][..],
        ),
        (
            "quarter_0_25x",
            "export function f(x: number) {\n  if (x > 100) return false;\n  return true;\n}\n",
            "export function f(x: number) {\n  if (x > 25) return false;\n  return true;\n}\n",
            Severity::Medium,
            &["decreased", "0.25x"][..],
        ),
        (
            "tenth_0_1x",
            "export function f(x: number) {\n  if (x > 100) return false;\n  return true;\n}\n",
            "export function f(x: number) {\n  if (x > 10) return false;\n  return true;\n}\n",
            Severity::Medium,
            &["decreased", "0.1x"][..],
        ),
        (
            "boundary_shift",
            "export function f(x: number) {\n  if (x < 10) return false;\n  return true;\n}\n",
            "export function f(x: number) {\n  if (x <= 10) return false;\n  return true;\n}\n",
            Severity::Medium,
            &["boundary-shifted", "< -> <="][..],
        ),
        (
            "zero_safe",
            "export function f(x: number) {\n  if (x > 0) return false;\n  return true;\n}\n",
            "export function f(x: number) {\n  if (x > 5) return false;\n  return true;\n}\n",
            Severity::Medium,
            &["increased", "delta +5"][..],
        ),
        (
            "sign_flip",
            "export function f(x: number) {\n  if (x > -5) return false;\n  return true;\n}\n",
            "export function f(x: number) {\n  if (x > 5) return false;\n  return true;\n}\n",
            Severity::Medium,
            &["increased", "sign-flip"][..],
        ),
        (
            "limit_named_equality",
            "export function f(retries: number) {\n  if (retries === 3) return false;\n  return true;\n}\n",
            "export function f(retries: number) {\n  if (retries === 30) return false;\n  return true;\n}\n",
            Severity::Medium,
            &["increased", "10x"][..],
        ),
        (
            "non_guard_small_branch_info",
            "export function f(col: number) {\n  if (col < 3) { draw(); }\n  return 1;\n}\n",
            "export function f(col: number) {\n  if (col < 4) { draw(); }\n  return 1;\n}\n",
            Severity::Info,
            &["increased", "+33%"][..],
        ),
    ];

    for (label, old_src, new_src, expected_sev, needles) in cases {
        let findings = eval_single("src/thr.ts", Lang::TypeScript, old_src, new_src);
        let thr: Vec<&Finding> = findings
            .iter()
            .filter(|f| f.rule_id == "threshold-changed")
            .collect();
        assert_eq!(thr.len(), 1, "{label}: {findings:?}");
        assert_eq!(thr[0].severity, expected_sev, "{label}: {:?}", thr[0]);
        assert_eq!(thr[0].kind, FindingKind::Signal, "{label}");
        let expected_conf = if expected_sev == Severity::Info {
            Confidence::Low
        } else {
            Confidence::Medium
        };
        assert_eq!(thr[0].confidence, expected_conf, "{label}");
        let ev = thr[0].evidence.as_deref().unwrap_or("");
        assert!(
            !ev.contains("NaN") && !ev.contains("inf"),
            "{label} invalid numeric evidence: {ev}"
        );
        for needle in needles {
            assert!(ev.contains(needle), "{label} missing `{needle}` in `{ev}`");
        }
    }

    // Integer off-by-one equivalence suppressed.
    let int_eq_old =
        "export function f(count: number) {\n  if (count > 0) return false;\n  return true;\n}\n";
    let int_eq_new =
        "export function f(count: number) {\n  if (count >= 1) return false;\n  return true;\n}\n";
    let int_eq_findings = eval_single("src/inteq.ts", Lang::TypeScript, int_eq_old, int_eq_new);
    assert!(
        !int_eq_findings.iter().any(|f| matches!(
            f.rule_id,
            "threshold-changed" | "condition-inverted" | "guard-clause-removed"
        )),
        "FP on int boundary equivalence: {int_eq_findings:?}"
    );

    // Non-limit equality (status === 200 -> 201) suppressed.
    let status_old = "export function f(status: number) {\n  if (status === 200) return false;\n  return true;\n}\n";
    let status_new = "export function f(status: number) {\n  if (status === 201) return false;\n  return true;\n}\n";
    let status_findings = eval_single("src/status.ts", Lang::TypeScript, status_old, status_new);
    assert!(
        !status_findings
            .iter()
            .any(|f| f.rule_id == "threshold-changed"),
        "FP on status code equality: {status_findings:?}"
    );

    // Precedence: `a < 10` -> `a > 20` fires ONLY `condition-inverted` with rationale note.
    let prec_old =
        "export function f(a: number) {\n  if (a < 10) return false;\n  return true;\n}\n";
    let prec_new =
        "export function f(a: number) {\n  if (a > 20) return false;\n  return true;\n}\n";
    let prec_findings = eval_single("src/prec.ts", Lang::TypeScript, prec_old, prec_new);
    let prec_inv: Vec<&Finding> = prec_findings
        .iter()
        .filter(|f| f.rule_id == "condition-inverted")
        .collect();
    assert_eq!(prec_inv.len(), 1, "{prec_findings:?}");
    assert!(
        prec_inv[0]
            .context
            .as_ref()
            .is_some_and(|c| c.rationale.contains("threshold literal also changed")),
        "missing threshold literal note: {:?}",
        prec_inv[0].context
    );
    assert_eq!(
        prec_findings
            .iter()
            .filter(|f| f.rule_id == "threshold-changed")
            .count(),
        0,
        "must not emit threshold-changed on inversion: {prec_findings:?}"
    );

    // Dual range-guard edit must pair as TWO threshold-changed, ZERO inversions.
    let dual_old = "export function f(x: number) {\n  if (x < 0) return false;\n  if (x > 100) return false;\n  return true;\n}\n";
    let dual_new = "export function f(x: number) {\n  if (x < 10) return false;\n  if (x > 200) return false;\n  return true;\n}\n";
    let dual_findings = eval_single("src/dual.ts", Lang::TypeScript, dual_old, dual_new);
    assert_eq!(
        dual_findings
            .iter()
            .filter(|f| f.rule_id == "threshold-changed")
            .count(),
        2,
        "expected 2 threshold-changed: {dual_findings:?}"
    );
    assert_eq!(
        dual_findings
            .iter()
            .filter(|f| f.rule_id == "condition-inverted")
            .count(),
        0,
        "must not cross-pair range guards as inversions: {dual_findings:?}"
    );

    // calc_magnitude extremes: no "inf", no "0x".
    let extreme_findings = eval_single(
        "src/ext.ts",
        Lang::TypeScript,
        "export function f(x: number) {\n  if (x > 1e-200) return false;\n  return true;\n}\n",
        "export function f(x: number) {\n  if (x > 1e200) return false;\n  return true;\n}\n",
    );
    let ext_ev = extreme_findings
        .iter()
        .find(|f| f.rule_id == "threshold-changed")
        .and_then(|f| f.evidence.as_deref())
        .unwrap_or("");
    assert!(
        !ext_ev.is_empty() && !ext_ev.contains("inf"),
        "bad extreme magnitude: {extreme_findings:?}"
    );

    let tiny_findings = eval_single(
        "src/tiny.ts",
        Lang::TypeScript,
        "export function f(x: number) {\n  if (x > 5000) return false;\n  return true;\n}\n",
        "export function f(x: number) {\n  if (x > 10) return false;\n  return true;\n}\n",
    );
    let tiny_ev = tiny_findings
        .iter()
        .find(|f| f.rule_id == "threshold-changed")
        .and_then(|f| f.evidence.as_deref())
        .unwrap_or("");
    assert!(
        tiny_ev.contains("1/500x") && !tiny_ev.contains("(decreased, 0x)"),
        "bad tiny ratio magnitude: {tiny_findings:?}"
    );

    // Python negative threshold.
    let py_neg = eval_single(
        "src/neg.py",
        Lang::Python,
        "def check(x):\n    if x > -5:\n        return False\n    return True\n",
        "def check(x):\n    if x > 5:\n        return False\n    return True\n",
    );
    assert!(
        py_neg.iter().any(|f| f.rule_id == "threshold-changed"
            && f.evidence.as_deref().unwrap_or("").contains("sign-flip")),
        "missing python negative threshold: {py_neg:?}"
    );

    // 1000 -> 1_000 is equivalent (Pass 1).
    let sep_findings = eval_single(
        "src/sep.ts",
        Lang::TypeScript,
        "export function f(x: number) {\n  if (x > 1000) return false;\n  return true;\n}\n",
        "export function f(x: number) {\n  if (x > 1_000) return false;\n  return true;\n}\n",
    );
    assert!(
        !sep_findings
            .iter()
            .any(|f| matches!(f.rule_id, "threshold-changed" | "condition-inverted")),
        "1000 vs 1_000 should be equivalent: {sep_findings:?}"
    );

    // Rust typed integer suffix threshold.
    let rs_suffix = eval_single(
        "src/lim.rs",
        Lang::Rust,
        "pub fn f(n: usize) -> bool {\n    if n > 8usize { return false; }\n    true\n}\n",
        "pub fn f(n: usize) -> bool {\n    if n > 80usize { return false; }\n    true\n}\n",
    );
    assert!(
        rs_suffix.iter().any(|f| f.rule_id == "threshold-changed"
            && f.evidence.as_deref().unwrap_or("").contains("10x")),
        "Rust 8usize -> 80usize missing threshold-changed: {rs_suffix:?}"
    );
}

#[test]
fn cond_helpers_rust_bool_numeric_strictness_and_int_boundary() {
    assert_eq!(parse_numeric("1_000"), Some(1000.0));
    assert_eq!(parse_numeric("-0x10"), Some(-16.0));
    assert_eq!(parse_numeric("+0X1A"), Some(26.0));
    assert_eq!(parse_numeric("1.5e2"), Some(150.0));
    assert_eq!(parse_numeric("inf"), None);
    assert_eq!(parse_numeric("NaN"), None);
    assert_eq!(parse_numeric("--5"), None);

    assert_eq!(
        parse_rs_cond("fn f() { if true { return; } }"),
        ConditionExpr::Bool(true)
    );
    assert_eq!(
        parse_rs_cond("fn f() { if false { return; } }"),
        ConditionExpr::Bool(false)
    );

    let eq_a = ConditionExpr::Compare {
        op: tovmek::ir::CompareOp::Eq,
        left: Box::new(ConditionExpr::MemberOrIdent("a".into())),
        right: Box::new(ConditionExpr::MemberOrIdent("b".into())),
    };
    let eq_b = ConditionExpr::Compare {
        op: tovmek::ir::CompareOp::StrictEq,
        left: Box::new(ConditionExpr::MemberOrIdent("b".into())),
        right: Box::new(ConditionExpr::MemberOrIdent("a".into())),
    };
    assert!(is_strictness_equivalent(&eq_a, &eq_b));

    let gt0 = ConditionExpr::Compare {
        op: tovmek::ir::CompareOp::Gt,
        left: Box::new(ConditionExpr::MemberOrIdent("count".into())),
        right: Box::new(ConditionExpr::Number {
            raw: "0".into(),
            is_int: true,
        }),
    };
    let gte1_float = ConditionExpr::Compare {
        op: tovmek::ir::CompareOp::GtEq,
        left: Box::new(ConditionExpr::MemberOrIdent("count".into())),
        right: Box::new(ConditionExpr::Number {
            raw: "1.0".into(),
            is_int: false,
        }),
    };
    assert!(!is_int_boundary_equivalent(&gt0, &gte1_float));

    let not_gt0 = ConditionExpr::Not(Box::new(gt0));
    let lt1 = ConditionExpr::Compare {
        op: tovmek::ir::CompareOp::Lt,
        left: Box::new(ConditionExpr::MemberOrIdent("count".into())),
        right: Box::new(ConditionExpr::Number {
            raw: "1".into(),
            is_int: true,
        }),
    };
    assert!(is_int_boundary_equivalent(&not_gt0, &lt1));

    // Nullish loose vs strict equality is NOT strictness-equivalent in JS/TS.
    let eq_null = ConditionExpr::Compare {
        op: tovmek::ir::CompareOp::Eq,
        left: Box::new(ConditionExpr::MemberOrIdent("x".into())),
        right: Box::new(ConditionExpr::Other {
            normalized: "null".into(),
            refs: Vec::new(),
        }),
    };
    let seq_null = ConditionExpr::Compare {
        op: tovmek::ir::CompareOp::StrictEq,
        left: Box::new(ConditionExpr::MemberOrIdent("x".into())),
        right: Box::new(ConditionExpr::Other {
            normalized: "null".into(),
            refs: Vec::new(),
        }),
    };
    assert!(!is_strictness_equivalent(&eq_null, &seq_null));

    // Hex literal containing `e` parses as integer.
    assert_eq!(
        parse_rs_cond("fn f() { if x == 0x1e { return; } }"),
        ConditionExpr::Compare {
            op: tovmek::ir::CompareOp::Eq,
            left: Box::new(ConditionExpr::MemberOrIdent("x".into())),
            right: Box::new(ConditionExpr::Number {
                raw: "0x1e".into(),
                is_int: true,
            }),
        }
    );
}

#[test]
fn prompt_framing_and_sarif_confidence_and_rule_count() {
    let empty_report = ReviewReport {
        schema_version: SCHEMA_VERSION,
        target: "HEAD".to_string(),
        summary: ReportSummary {
            files_total: 3,
            ..Default::default()
        },
        coverage: CoverageSummary {
            files_read: 3,
            files_behavioral: 2,
            files_with_function_changes: 2,
            files_without_function_changes: 1,
            unmapped_files: Vec::new(),
        },
        groups: Vec::new(),
        findings: Vec::new(),
        files: Vec::new(),
        timings: Timings::default(),
    };
    let empty_prompt = render_prompt(&empty_report);
    assert!(
        empty_prompt.contains(
            "No actionable tovmek findings (coverage: 3 read, 2 behavioral, 2 with fn changes, 1 without fn changes)."
        ),
        "{empty_prompt}"
    );
    assert!(
        empty_prompt.contains("static structural checks only; verify behavioral intent manually.")
    );

    let report = ReviewReport {
        schema_version: SCHEMA_VERSION,
        target: "HEAD".to_string(),
        summary: ReportSummary {
            files_total: 2,
            alerts_high: 1,
            signals_medium: 2,
            signals_info: 1,
            ..Default::default()
        },
        coverage: CoverageSummary::default(),
        groups: Vec::new(),
        findings: vec![
            Finding {
                rule_id: "empty-error-swallow",
                severity: Severity::High,
                kind: FindingKind::Alert,
                confidence: Confidence::High,
                path: "src/a.ts".to_string(),
                line: Some(4),
                end_line: Some(4),
                symbol: None,
                message: "Empty error swallow".to_string(),
                evidence: None,
                suppression_hint: "tovmek-ignore: empty-error-swallow".to_string(),
                context: None,
            },
            Finding {
                rule_id: "threshold-changed",
                severity: Severity::Medium,
                kind: FindingKind::Signal,
                confidence: Confidence::Medium,
                path: "src/a.ts".to_string(),
                line: Some(2),
                end_line: Some(2),
                symbol: Some("run".to_string()),
                message: "Numeric threshold increased (10x) in `run`".to_string(),
                evidence: Some("count > 8 -> count > 80 (increased, 10x)".to_string()),
                suppression_hint: "tovmek-ignore: threshold-changed".to_string(),
                context: None,
            },
            Finding {
                rule_id: "sensitive-surface-touched",
                severity: Severity::Medium,
                kind: FindingKind::Signal,
                confidence: Confidence::Low,
                path: "src/auth.ts".to_string(),
                line: None,
                end_line: None,
                symbol: None,
                message: "Sensitive surface touched (auth)".to_string(),
                evidence: None,
                suppression_hint: "tovmek-ignore: sensitive-surface-touched".to_string(),
                context: None,
            },
        ],
        files: Vec::new(),
        timings: Timings::default(),
    };

    let prompt = render_prompt(&report);
    assert!(!prompt.contains("Fix these verified"), "{prompt}");
    assert!(prompt.contains("verify intent"), "{prompt}");
    let alerts_pos = prompt.find("High-Risk Alerts").expect("alerts header");
    let deltas_pos = prompt.find("Structural Deltas").expect("deltas header");
    assert!(alerts_pos < deltas_pos, "{prompt}");
    assert!(prompt.contains("confidence: high"), "{prompt}");
    assert!(prompt.contains("confidence: medium"), "{prompt}");
    assert!(prompt.contains("confidence: low"), "{prompt}");

    let sarif: serde_json::Value =
        serde_json::from_str(&render_sarif(&report)).expect("valid sarif");
    assert_eq!(
        sarif["runs"][0]["tool"]["driver"]["rules"]
            .as_array()
            .unwrap()
            .len(),
        29
    );
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    assert_eq!(results[0]["properties"]["confidence"], "high");
    assert_eq!(results[1]["properties"]["confidence"], "medium");
    assert_eq!(results[2]["properties"]["confidence"], "low");
}
