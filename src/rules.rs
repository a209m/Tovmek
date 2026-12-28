use std::collections::HashSet;

use serde::Serialize;

use crate::classify::FileTier;
use crate::config::{BoundaryRule, glob_match};
use crate::delta::{ApiChangeKind, ConditionChangeKind, DeltaKind, FileDelta};
use crate::ir::{
    ArithOp, ConditionExpr, ConditionInfo, ConditionKind, ExprSlot, IgnoreDirective, LogicalOp,
    PrimitiveKind, Visibility,
};
use crate::lang::cond::{
    InversionKind, detect_literal_changing_range_inversion, expr_refs, find_boolean_witness,
};
use crate::lang::expr::{has_any_word, has_domain_arith_word};
use crate::line_diff::LineDiffSummary;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub enum Severity {
    Info,
    Medium,
    High,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Info => "info",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub enum FindingKind {
    Alert,
    Signal,
}

impl FindingKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Alert => "alert",
            Self::Signal => "signal",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    High,
    Medium,
    Low,
}

impl Confidence {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct RuleMeta {
    pub id: &'static str,
    pub default_severity: Severity,
    pub default_kind: FindingKind,
    pub summary: &'static str,
}

pub const RULE_CATALOG: &[RuleMeta] = &[
    RuleMeta {
        id: "merge-conflict-marker",
        default_severity: Severity::High,
        default_kind: FindingKind::Alert,
        summary: "Added git merge conflict marker",
    },
    RuleMeta {
        id: "verified-secret",
        default_severity: Severity::High,
        default_kind: FindingKind::Alert,
        summary: "Added verified secret token, private key, or remote database password",
    },
    RuleMeta {
        id: "ci-gate-weakened",
        default_severity: Severity::High,
        default_kind: FindingKind::Alert,
        summary: "CI workflow gate weakened via continue-on-error or ignored test/lint failure",
    },
    RuleMeta {
        id: "destructive-sql-migration",
        default_severity: Severity::High,
        default_kind: FindingKind::Alert,
        summary: "Destructive SQL or ORM migration operation added",
    },
    RuleMeta {
        id: "deleted-test-assertions",
        default_severity: Severity::High,
        default_kind: FindingKind::Alert,
        summary: "Test case lost assertions or was removed with assertions present",
    },
    RuleMeta {
        id: "skipped-test-added",
        default_severity: Severity::High,
        default_kind: FindingKind::Alert,
        summary: "Test skip or ignore directive added",
    },
    RuleMeta {
        id: "empty-error-swallow",
        default_severity: Severity::High,
        default_kind: FindingKind::Alert,
        summary: "Uncommented empty error handler added in production code",
    },
    RuleMeta {
        id: "lint-suppression-added",
        default_severity: Severity::High,
        default_kind: FindingKind::Alert,
        summary: "Lint or type suppression directive added",
    },
    RuleMeta {
        id: "prod-stub-added",
        default_severity: Severity::High,
        default_kind: FindingKind::Alert,
        summary: "Unimplemented stub or placeholder added in production code",
    },
    RuleMeta {
        id: "tls-verification-disabled",
        default_severity: Severity::High,
        default_kind: FindingKind::Alert,
        summary: "TLS certificate or hostname verification disabled in production code",
    },
    RuleMeta {
        id: "command-injection-added",
        default_severity: Severity::High,
        default_kind: FindingKind::Alert,
        summary: "Potential command injection via dynamic shell execution",
    },
    RuleMeta {
        id: "sql-interpolation-added",
        default_severity: Severity::High,
        default_kind: FindingKind::Alert,
        summary: "Potential SQL injection via dynamic string interpolation",
    },
    RuleMeta {
        id: "debug-artifact-added",
        default_severity: Severity::High,
        default_kind: FindingKind::Alert,
        summary: "Debugger artifact added in production code",
    },
    RuleMeta {
        id: "auth-bypass-added",
        default_severity: Severity::High,
        default_kind: FindingKind::Alert,
        summary: "Explicit authentication or JWT signature verification bypass added",
    },
    RuleMeta {
        id: "cors-wildcard-credentials",
        default_severity: Severity::High,
        default_kind: FindingKind::Alert,
        summary: "CORS wildcard or reflected origin combined with credentials enabled",
    },
    RuleMeta {
        id: "import-boundary-violated",
        default_severity: Severity::High,
        default_kind: FindingKind::Alert,
        summary: "Newly added import violates configured architectural boundary",
    },
    RuleMeta {
        id: "condition-inverted",
        default_severity: Severity::High,
        default_kind: FindingKind::Alert,
        summary: "Condition logic inverted or logical operator flipped in modified production symbol",
    },
    RuleMeta {
        id: "public-api-changed",
        default_severity: Severity::Medium,
        default_kind: FindingKind::Signal,
        summary: "Public symbol signature changed or removed",
    },
    RuleMeta {
        id: "error-handling-weakened",
        default_severity: Severity::Medium,
        default_kind: FindingKind::Signal,
        summary: "Error handler count decreased in modified production symbol",
    },
    RuleMeta {
        id: "guard-clause-removed",
        default_severity: Severity::Medium,
        default_kind: FindingKind::Signal,
        summary: "Early-return or throw guard clause removed in modified production symbol",
    },
    RuleMeta {
        id: "auth-guard-removed",
        default_severity: Severity::Medium,
        default_kind: FindingKind::Signal,
        summary: "Auth guard decorator or parameter removed in modified production symbol",
    },
    RuleMeta {
        id: "test-assertion-weakened",
        default_severity: Severity::Medium,
        default_kind: FindingKind::Signal,
        summary: "Test assertion replaced with a weaker or tautological matcher",
    },
    RuleMeta {
        id: "unsafe-html-sink-added",
        default_severity: Severity::Medium,
        default_kind: FindingKind::Signal,
        summary: "Unsafe HTML sink added with dynamic input",
    },
    RuleMeta {
        id: "blocking-call-in-async",
        default_severity: Severity::Medium,
        default_kind: FindingKind::Signal,
        summary: "Blocking synchronous I/O or sleep call added inside async function",
    },
    RuleMeta {
        id: "condition-replaced",
        default_severity: Severity::Medium,
        default_kind: FindingKind::Signal,
        summary: "Guard or branch condition expression replaced with different identifiers",
    },
    RuleMeta {
        id: "threshold-changed",
        default_severity: Severity::Medium,
        default_kind: FindingKind::Signal,
        summary: "Numeric threshold or boundary literal changed in condition",
    },
    RuleMeta {
        id: "arithmetic-operator-changed",
        default_severity: Severity::Medium,
        default_kind: FindingKind::Signal,
        summary: "Binary arithmetic operator changed in modified production symbol",
    },
    RuleMeta {
        id: "data-selection-changed",
        default_severity: Severity::Medium,
        default_kind: FindingKind::Signal,
        summary: "Collection data-selection or aggregation strategy changed in modified production symbol",
    },
    RuleMeta {
        id: "sensitive-surface-touched",
        default_severity: Severity::Medium,
        default_kind: FindingKind::Signal,
        summary: "Migration, CI workflow, manifest, env, or sensitive path modified",
    },
    RuleMeta {
        id: "scope-outlier",
        default_severity: Severity::Info,
        default_kind: FindingKind::Signal,
        summary: "Isolated production file changed outside the main scope directory",
    },
    RuleMeta {
        id: "syntax-error",
        default_severity: Severity::Info,
        default_kind: FindingKind::Signal,
        summary: "Tree-sitter syntax error detected in modified file",
    },
];

#[must_use]
pub fn rule_meta(id: &str) -> Option<&'static RuleMeta> {
    RULE_CATALOG.iter().find(|r| r.id == id)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FindingContext {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before_snippet: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub after_snippet: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guard_context: Option<String>,
    pub rationale: String,
    pub suggested_check: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub rule_id: &'static str,
    pub severity: Severity,
    pub kind: FindingKind,
    pub confidence: Confidence,
    pub path: String,
    pub line: Option<usize>,
    pub end_line: Option<usize>,
    pub symbol: Option<String>,
    pub message: String,
    pub evidence: Option<String>,
    pub suppression_hint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<FindingContext>,
}

impl Finding {
    pub fn with_context(mut self, ctx: FindingContext) -> Self {
        self.context = Some(ctx);
        self
    }

    pub fn with_confidence(mut self, confidence: Confidence) -> Self {
        self.confidence = confidence;
        self
    }
}

const SENSITIVE_COND_WORDS: &[&str] = &[
    "auth",
    "authenticated",
    "authorized",
    "authorize",
    "admin",
    "permission",
    "permissions",
    "role",
    "roles",
    "token",
    "verified",
    "verify",
    "allowed",
    "allow",
    "allowlist",
    "denylist",
    "blocklist",
    "valid",
    "validate",
    "csrf",
    "owner",
    "secret",
    "encrypt",
    "encrypted",
    "tls",
    "ssl",
    "price",
    "discount",
    "limit",
    "quota",
    "budget",
    "balance",
    "payment",
    "charge",
    "refund",
    "enabled",
    "disabled",
];

fn is_sensitive_condition(
    old_expr: &ConditionExpr,
    new_expr: &ConditionExpr,
    sym_name: &str,
) -> bool {
    has_any_word(sym_name, SENSITIVE_COND_WORDS)
        || expr_refs(old_expr)
            .iter()
            .any(|r| has_any_word(r, SENSITIVE_COND_WORDS))
        || expr_refs(new_expr)
            .iter()
            .any(|r| has_any_word(r, SENSITIVE_COND_WORDS))
}

fn format_expr_slot(slot: &ExprSlot, sym_name: &str) -> String {
    match slot {
        ExprSlot::Return => format!("return expression in `{sym_name}`"),
        ExprSlot::Assign(Some(lhs)) => format!("assignment to `{lhs}` in `{sym_name}`"),
        ExprSlot::Assign(None) => format!("assignment in `{sym_name}`"),
        ExprSlot::Condition => format!("condition expression in `{sym_name}`"),
        ExprSlot::CallArg => format!("call argument in `{sym_name}`"),
        ExprSlot::Other => format!("expression in `{sym_name}`"),
    }
}

fn guard_moved_to_helper_or_caller(
    sym: &crate::delta::SymbolDelta,
    all: &[crate::delta::SymbolDelta],
) -> bool {
    let dropped = i64::from(sym.old_guards) - i64::from(sym.new_guards);
    if dropped <= 0 {
        return false;
    }
    let added_in_helpers: i64 = all
        .iter()
        .filter(|h| {
            h.name != sym.name
                && matches!(
                    h.change,
                    DeltaKind::Added | DeltaKind::BodyChanged | DeltaKind::SignatureChanged { .. }
                )
                && h.guard_delta > 0
                && sym.new_call_targets.get(&h.name).copied().unwrap_or(0)
                    > sym.old_call_targets.get(&h.name).copied().unwrap_or(0)
        })
        .map(|h| h.guard_delta)
        .sum();
    if added_in_helpers >= dropped {
        return true;
    }
    if sym.visibility != Visibility::Public {
        let callers: Vec<&crate::delta::SymbolDelta> = all
            .iter()
            .filter(|c| c.name != sym.name && c.new_call_targets.contains_key(&sym.name))
            .collect();
        if !callers.is_empty() && callers.iter().all(|c| c.guard_delta >= dropped) {
            return true;
        }
    }
    false
}

fn error_handler_moved_to_helper(
    sym: &crate::delta::SymbolDelta,
    all: &[crate::delta::SymbolDelta],
) -> bool {
    let dropped = i64::from(sym.old_error_handlers) - i64::from(sym.new_error_handlers);
    if dropped <= 0 {
        return false;
    }
    let added_in_helpers: i64 = all
        .iter()
        .filter(|h| {
            h.name != sym.name
                && matches!(
                    h.change,
                    DeltaKind::Added | DeltaKind::BodyChanged | DeltaKind::SignatureChanged { .. }
                )
                && h.error_handler_delta > 0
                && sym.new_call_targets.get(&h.name).copied().unwrap_or(0)
                    > sym.old_call_targets.get(&h.name).copied().unwrap_or(0)
        })
        .map(|h| h.error_handler_delta)
        .sum();
    added_in_helpers >= dropped
}

fn format_condition_snippet(c: &ConditionInfo) -> String {
    match c.kind {
        ConditionKind::Guard => format!("if ({}) -> {}", c.raw, c.action),
        ConditionKind::Branch if c.action == "render" && c.alternative_hash.is_some() => {
            format!("{} ? <JSX> : ...", c.raw)
        }
        ConditionKind::Branch if c.action == "render" => format!("{} && <JSX>", c.raw),
        ConditionKind::Branch => format!("if ({})", c.raw),
        ConditionKind::Return if c.action != "return" => {
            format!(".{}(... => {})", c.action, c.raw)
        }
        ConditionKind::Return => format!("return {}", c.raw),
    }
}

fn format_guard_context(c: &ConditionInfo, sym_name: &str) -> String {
    match c.kind {
        ConditionKind::Guard => format!("early-exit guard (`{}`) in `{sym_name}`", c.action),
        ConditionKind::Branch if c.action == "render" => {
            format!("JSX conditional render in `{sym_name}`")
        }
        ConditionKind::Branch => format!("conditional branch in `{sym_name}`"),
        ConditionKind::Return if c.action != "return" => {
            format!(".{}() callback predicate in `{sym_name}`", c.action)
        }
        ConditionKind::Return => format!("return predicate in `{sym_name}`"),
    }
}

fn format_inversion_check(sym_name: &str, old: &ConditionInfo, new: &ConditionInfo) -> String {
    if let Some(w) = find_boolean_witness(&old.expr, &new.expr) {
        let parts: Vec<String> = w
            .assignments
            .iter()
            .map(|(atom, val)| {
                if atom.contains(['=', '<', '>', ' ']) {
                    format!("`{atom}` is {val}")
                } else {
                    format!("{atom}={val}")
                }
            })
            .collect();
        let subject = if new.kind == ConditionKind::Return {
            "result"
        } else {
            "condition"
        };
        return format!(
            "Try {} — {subject} changes from {} to {}.",
            parts.join(", "),
            w.old_result,
            w.new_result
        );
    }
    format!(
        "Test `{sym_name}` with both truthy and falsy cases of `{}` to verify the inverted polarity.",
        new.raw
    )
}

pub struct RuleFileInput<'a> {
    pub path: &'a str,
    pub tier: FileTier,
    pub change: &'a str,
    pub new_bytes: Option<&'a [u8]>,
    pub line_diff: &'a LineDiffSummary,
    pub delta: &'a FileDelta,
    pub new_parsed: bool,
}

pub fn is_dependency_manifest(path: &str) -> bool {
    let norm = path.replace('\\', "/").to_ascii_lowercase();
    let name = norm.rsplit('/').next().unwrap_or(&norm);
    matches!(
        name,
        "cargo.toml"
            | "package.json"
            | "go.mod"
            | "pyproject.toml"
            | "composer.json"
            | "gemfile"
            | "pom.xml"
            | "build.gradle"
            | "build.gradle.kts"
    ) || name.ends_with(".csproj")
        || (name.starts_with("requirements") && name.ends_with(".txt"))
}

pub fn is_sensitive_path(path: &str, tier: FileTier) -> Option<&'static str> {
    if tier == FileTier::Migration {
        return Some("migration");
    }
    if tier == FileTier::Ci {
        return Some("ci-workflow");
    }
    if is_dependency_manifest(path) {
        return Some("dependency-manifest");
    }
    let norm = path.replace('\\', "/").to_ascii_lowercase();
    let name = norm.rsplit('/').next().unwrap_or(&norm);
    if name == ".env" || name.starts_with(".env.") {
        return Some("env-file");
    }
    if !matches!(tier, FileTier::Prod | FileTier::Config) {
        return None;
    }
    for kw in ["security", "permission", "rbac", "crypto"] {
        if norm.contains(kw) {
            return Some(kw);
        }
    }
    let has_auth_seg = norm.split(|c: char| !c.is_ascii_alphanumeric()).any(|seg| {
        matches!(
            seg,
            "auth"
                | "authn"
                | "authz"
                | "oauth"
                | "authorize"
                | "authorized"
                | "authenticate"
                | "authenticated"
        )
    });
    if has_auth_seg {
        return Some("auth");
    }
    None
}

pub fn evaluate_file_rules(input: &RuleFileInput<'_>) -> Vec<Finding> {
    evaluate_file_rules_with_config(input, &[], &[])
}

pub fn evaluate_file_rules_with_sensitive(
    input: &RuleFileInput<'_>,
    extra_sensitive_globs: &[String],
) -> Vec<Finding> {
    evaluate_file_rules_with_config(input, extra_sensitive_globs, &[])
}

pub fn evaluate_file_rules_with_config(
    input: &RuleFileInput<'_>,
    extra_sensitive_globs: &[String],
    boundaries: &[BoundaryRule],
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let raw_ignores = if !input.new_parsed {
        input.new_bytes.map(extract_raw_ignores).unwrap_or_default()
    } else {
        Vec::new()
    };
    let ignores = if input.new_parsed {
        input.delta.ignores.as_slice()
    } else {
        raw_ignores.as_slice()
    };

    let push_if_allowed = |out: &mut Vec<Finding>, f: Finding| {
        if !is_suppressed(ignores, f.rule_id, f.line) {
            out.push(f);
        }
    };

    // Tier 0: added-line checks (skip deleted files).
    if let Some(new_bytes) = input.new_bytes
        && input.change != "D"
    {
        let added = extract_added_lines(new_bytes, input.line_diff);

        // Rule 1: merge-conflict-marker
        let has_open_or_close = added
            .iter()
            .any(|(_, l)| is_conflict_open(l) || is_conflict_close(l));
        for &(line_no, ref line) in &added {
            let marker = if is_conflict_open(line) {
                Some("<<<<<<<")
            } else if is_conflict_close(line) {
                Some(">>>>>>>")
            } else if has_open_or_close && is_conflict_sep(line) {
                Some("=======")
            } else {
                None
            };
            if let Some(m) = marker {
                push_if_allowed(
                    &mut findings,
                    make_finding(
                        "merge-conflict-marker",
                        Severity::High,
                        FindingKind::Alert,
                        input.path,
                        Some(line_no),
                        Some(line_no),
                        None,
                        format!("Added merge conflict marker `{m}`"),
                        Some(line.trim().to_string()),
                    ),
                );
            }
        }

        // Rule 2: verified-secret (skip Test/Generated/Lockfile tiers and inline test spans like #[cfg(test)]).
        if !matches!(
            input.tier,
            FileTier::Test | FileTier::Generated | FileTier::Lockfile
        ) {
            for &(line_no, ref line) in &added {
                let in_inline_test = input
                    .delta
                    .new_test_spans
                    .iter()
                    .any(|&(s, e)| line_no >= s && line_no <= e);
                if in_inline_test {
                    continue;
                }
                if let Some((label, redacted)) = scan_verified_secret(line, input.path) {
                    push_if_allowed(
                        &mut findings,
                        make_finding(
                            "verified-secret",
                            Severity::High,
                            FindingKind::Alert,
                            input.path,
                            Some(line_no),
                            Some(line_no),
                            None,
                            format!("Added likely secret ({label})"),
                            Some(redacted),
                        ),
                    );
                }
            }
        }

        // Rule: ci-gate-weakened (Tier 0, CI workflows only).
        if input.tier == FileTier::Ci {
            for &(line_no, ref line) in &added {
                if let Some((reason, evidence)) = scan_ci_gate_weakened(line) {
                    push_if_allowed(
                        &mut findings,
                        make_finding(
                            "ci-gate-weakened",
                            Severity::High,
                            FindingKind::Alert,
                            input.path,
                            Some(line_no),
                            Some(line_no),
                            None,
                            format!("CI gate weakened ({reason})"),
                            Some(evidence),
                        ),
                    );
                }
            }
        }

        // Rule: destructive-sql-migration (Tier 0, .sql files and non-.sql Migration files).
        if !crate::sql::should_skip_sql_path(input.path, input.tier) {
            let sql_findings = if crate::sql::is_sql_file(input.path) {
                let added_set: HashSet<usize> = added.iter().map(|&(ln, _)| ln).collect();
                crate::sql::scan_sql_migration(new_bytes, &added_set)
            } else if input.tier == FileTier::Migration {
                let added_set: HashSet<usize> = added.iter().map(|&(ln, _)| ln).collect();
                crate::sql::scan_orm_migration(input.path, new_bytes, &added_set)
            } else {
                Vec::new()
            };
            for sf in sql_findings {
                push_if_allowed(
                    &mut findings,
                    make_finding(
                        "destructive-sql-migration",
                        sf.severity,
                        sf.kind,
                        input.path,
                        Some(sf.line),
                        Some(sf.end_line),
                        None,
                        sf.message,
                        Some(sf.evidence),
                    ),
                );
            }
        }
    }

    // Rule 11: sensitive-surface-touched (Tier 0).
    let custom_sensitive = extra_sensitive_globs
        .iter()
        .find(|pat| crate::config::glob_match(pat, input.path));
    if let Some(reason) = is_sensitive_path(input.path, input.tier) {
        push_if_allowed(
            &mut findings,
            make_finding(
                "sensitive-surface-touched",
                Severity::Medium,
                FindingKind::Signal,
                input.path,
                None,
                None,
                None,
                format!("Sensitive surface touched ({reason})"),
                None,
            ),
        );
    } else if let Some(pat) = custom_sensitive {
        push_if_allowed(
            &mut findings,
            make_finding(
                "sensitive-surface-touched",
                Severity::Medium,
                FindingKind::Signal,
                input.path,
                None,
                None,
                None,
                format!("Sensitive surface touched (config:{pat})"),
                None,
            ),
        );
    }

    // AST delta-only rules.
    let file_is_test = input.tier == FileTier::Test;

    // Precompute file-level test assertion balance so table-driven / parameterized
    // test refactors (`it("a")` -> `for (...) { it(`a-${x}`, ...) }`) do not false-positive.
    let has_added_test_with_assertions = input.delta.symbols.iter().any(|s| {
        s.is_test
            && s.kind == crate::ir::SymbolKind::Test
            && matches!(s.change, DeltaKind::Added)
            && s.new_assertions > 0
    });
    let net_test_assertion_delta: i64 = input
        .delta
        .symbols
        .iter()
        .filter(|s| s.is_test && s.kind == crate::ir::SymbolKind::Test)
        .map(|s| s.assertion_delta)
        .sum();

    for sym in &input.delta.symbols {
        if sym.overlaps_error {
            continue;
        }
        let target_line = sym.new_line.or(sym.old_line);
        let end_line = sym
            .new_span
            .map(|s| s.end_line)
            .or_else(|| sym.old_span.map(|s| s.end_line));

        // Rule 3: deleted-test-assertions (actual test cases, not helper functions).
        if sym.is_test && sym.kind == crate::ir::SymbolKind::Test {
            let is_moved_dest = matches!(sym.change, DeltaKind::Moved { .. })
                && sym.new_line.is_some()
                && (sym.assertion_delta < 0 || sym.new_weak_assertions > sym.old_weak_assertions);
            match &sym.change {
                DeltaKind::SignatureChanged { .. }
                | DeltaKind::BodyChanged
                | DeltaKind::Moved { .. }
                    if (!matches!(sym.change, DeltaKind::Moved { .. }) || is_moved_dest)
                        && sym.new_assertions < sym.old_assertions
                        && !(sym.new_assertions > 0
                            && sym.new_weak_assertions <= sym.old_weak_assertions
                            && has_added_test_with_assertions
                            && net_test_assertion_delta >= 0) =>
                {
                    let lost = sym.old_assertions - sym.new_assertions;
                    // Single-assertion trim when >=2 assertions remain and no assertion was
                    // weakened (e.g. 3 -> 2, 17 -> 16) is usually setup/spec churn rather than
                    // gutted coverage: surface as Medium signal instead of blocking High alert.
                    // Dropping all assertions (N -> 0), losing >=2 assertions, halving a
                    // 2-assertion test (2 -> 1), or weakening while trimming stays High.
                    let (severity, kind) = if sym.new_assertions >= 2
                        && lost == 1
                        && sym.new_weak_assertions <= sym.old_weak_assertions
                    {
                        (Severity::Medium, FindingKind::Signal)
                    } else {
                        (Severity::High, FindingKind::Alert)
                    };
                    let msg = if sym.new_assertions == 0 {
                        format!(
                            "Test `{}` dropped all assertions ({} -> 0)",
                            sym.qualified_name, sym.old_assertions
                        )
                    } else {
                        format!(
                            "Test `{}` lost assertions ({} -> {})",
                            sym.qualified_name, sym.old_assertions, sym.new_assertions
                        )
                    };
                    push_if_allowed(
                        &mut findings,
                        make_finding(
                            "deleted-test-assertions",
                            severity,
                            kind,
                            input.path,
                            target_line,
                            end_line,
                            Some(sym.qualified_name.clone()),
                            msg,
                            Some(format!(
                                "{} -> {} assertions",
                                sym.old_assertions, sym.new_assertions
                            )),
                        ),
                    );
                }
                DeltaKind::SignatureChanged { .. }
                | DeltaKind::BodyChanged
                | DeltaKind::Moved { .. }
                    if (!matches!(sym.change, DeltaKind::Moved { .. }) || is_moved_dest)
                        && sym.new_weak_assertions > sym.old_weak_assertions
                        && sym.new_assertions <= sym.old_assertions =>
                {
                    push_if_allowed(
                        &mut findings,
                        make_finding(
                            "test-assertion-weakened",
                            Severity::Medium,
                            FindingKind::Signal,
                            input.path,
                            target_line,
                            end_line,
                            Some(sym.qualified_name.clone()),
                            format!(
                                "Test `{}` weakened assertion matcher ({} -> {} weak)",
                                sym.qualified_name,
                                sym.old_weak_assertions,
                                sym.new_weak_assertions
                            ),
                            Some(
                                "replaced value assertion with weaker/tautological check"
                                    .to_string(),
                            ),
                        ),
                    );
                }
                DeltaKind::Removed
                    if sym.old_assertions > 0
                        && !(has_added_test_with_assertions && net_test_assertion_delta >= 0) =>
                {
                    push_if_allowed(
                        &mut findings,
                        make_finding(
                            "deleted-test-assertions",
                            Severity::High,
                            FindingKind::Alert,
                            input.path,
                            sym.old_line,
                            sym.old_span.map(|s| s.end_line),
                            Some(sym.qualified_name.clone()),
                            format!(
                                "Test `{}` removed with {} assertion(s)",
                                sym.qualified_name, sym.old_assertions
                            ),
                            Some(format!("{} -> 0 assertions (removed)", sym.old_assertions)),
                        ),
                    );
                }
                _ => {}
            }
        }

        // Non-test prod/api/weakening rules.
        if !file_is_test && !sym.is_test {
            // Rule 8: public-api-changed
            if sym.visibility == Visibility::Public {
                match &sym.change {
                    DeltaKind::SignatureChanged { old_sig, new_sig } => {
                        let api_emit = match sym.api_change.as_ref() {
                            Some(ApiChangeKind::Unchanged) => None,
                            Some(ApiChangeKind::OptionalPropAdded(names)) => Some((
                                Severity::Info,
                                FindingKind::Signal,
                                format!(
                                    "Public signature extended with optional member(s) ({}) for `{}`",
                                    names.join(", "),
                                    sym.qualified_name
                                ),
                            )),
                            Some(ApiChangeKind::RequiredPropAdded(_)) => Some((
                                Severity::Medium,
                                FindingKind::Signal,
                                format!("Public signature changed for `{}`", sym.qualified_name),
                            )),
                            Some(ApiChangeKind::RequiredPropRemoved(names)) => Some((
                                Severity::High,
                                FindingKind::Alert,
                                format!(
                                    "Public signature removed required member(s) ({}) for `{}`",
                                    names.join(", "),
                                    sym.qualified_name
                                ),
                            )),
                            Some(ApiChangeKind::ReturnTypeChanged {
                                breaking: true,
                                detail,
                            }) => Some((
                                Severity::High,
                                FindingKind::Alert,
                                format!(
                                    "Public return type changed ({detail}) for `{}`",
                                    sym.qualified_name
                                ),
                            )),
                            Some(ApiChangeKind::ReturnTypeChanged {
                                breaking: false,
                                detail,
                            }) => Some((
                                Severity::Medium,
                                FindingKind::Signal,
                                format!(
                                    "Public return type changed ({detail}) for `{}`",
                                    sym.qualified_name
                                ),
                            )),
                            Some(ApiChangeKind::OptionalPropRemoved(_))
                            | Some(ApiChangeKind::Other)
                            | None => Some((
                                Severity::Medium,
                                FindingKind::Signal,
                                format!("Public signature changed for `{}`", sym.qualified_name),
                            )),
                        };
                        if let Some((severity, kind, msg)) = api_emit {
                            push_if_allowed(
                                &mut findings,
                                make_finding(
                                    "public-api-changed",
                                    severity,
                                    kind,
                                    input.path,
                                    target_line,
                                    end_line,
                                    Some(sym.qualified_name.clone()),
                                    msg,
                                    Some(format!("{old_sig} -> {new_sig}")),
                                ),
                            );
                        }
                    }
                    DeltaKind::Removed => {
                        push_if_allowed(
                            &mut findings,
                            make_finding(
                                "public-api-changed",
                                Severity::High,
                                FindingKind::Alert,
                                input.path,
                                sym.old_line,
                                sym.old_span.map(|s| s.end_line),
                                Some(sym.qualified_name.clone()),
                                format!("Public symbol `{}` removed", sym.qualified_name),
                                Some(format!("removed {:?} {}", sym.kind, sym.qualified_name)),
                            ),
                        );
                    }
                    DeltaKind::Moved {
                        other_path: Some(dst),
                        ..
                    } if sym.new_line.is_none() && sym.export_dropped => {
                        push_if_allowed(
                            &mut findings,
                            make_finding(
                                "public-api-changed",
                                Severity::High,
                                FindingKind::Alert,
                                input.path,
                                sym.old_line,
                                sym.old_span.map(|s| s.end_line),
                                Some(sym.qualified_name.clone()),
                                format!(
                                    "Public symbol `{}` moved to `{dst}` without re-export",
                                    sym.qualified_name
                                ),
                                Some(format!(
                                    "moved {} -> {dst} (export removed)",
                                    sym.qualified_name
                                )),
                            ),
                        );
                    }
                    _ => {}
                }
            }

            let is_moved_with_regression = matches!(sym.change, DeltaKind::Moved { .. })
                && sym.new_line.is_some()
                && (!sym.condition_changes.is_empty()
                    || !sym.arith_changes.is_empty()
                    || !sym.selection_changes.is_empty()
                    || sym.guard_delta < 0
                    || sym.error_handler_delta < 0
                    || sym.auth_guard_delta < 0);
            if matches!(
                sym.change,
                DeltaKind::SignatureChanged { .. } | DeltaKind::BodyChanged
            ) || is_moved_with_regression
            {
                // Rule 9: error-handling-weakened
                if sym.new_error_handlers < sym.old_error_handlers
                    && !error_handler_moved_to_helper(sym, &input.delta.symbols)
                {
                    push_if_allowed(
                        &mut findings,
                        make_finding(
                            "error-handling-weakened",
                            Severity::Medium,
                            FindingKind::Signal,
                            input.path,
                            target_line,
                            end_line,
                            Some(sym.qualified_name.clone()),
                            format!(
                                "Error handling weakened in `{}` ({} -> {})",
                                sym.qualified_name, sym.old_error_handlers, sym.new_error_handlers
                            ),
                            Some(format!(
                                "{} -> {} error handlers",
                                sym.old_error_handlers, sym.new_error_handlers
                            )),
                        ),
                    );
                }

                // Rule 10: guard-clause-removed
                if sym.new_guards < sym.old_guards
                    && !guard_moved_to_helper_or_caller(sym, &input.delta.symbols)
                {
                    let rationale = "Removed early-exit guard may allow previously rejected inputs to continue down the main execution path.".to_string();
                    let (evidence, context) = if let Some(first) = sym.removed_guards.first() {
                        let extra = sym.removed_guards.len().saturating_sub(1);
                        let snippet = format_condition_snippet(first);
                        let (before_snippet, ev) = if extra == 0 {
                            (
                                Some(snippet.clone()),
                                format!(
                                    "{} -> {} guards; removed: {snippet} (was line {})",
                                    sym.old_guards, sym.new_guards, first.line
                                ),
                            )
                        } else {
                            (
                                Some(format!("{snippet} (+{extra} more)")),
                                format!(
                                    "{} -> {} guards; removed: {snippet} (+{extra} more, first was line {})",
                                    sym.old_guards, sym.new_guards, first.line
                                ),
                            )
                        };
                        (
                            ev,
                            FindingContext {
                                before_snippet,
                                after_snippet: None,
                                old_line: Some(first.line),
                                new_line: sym.new_line,
                                guard_context: Some(format_guard_context(
                                    first,
                                    &sym.qualified_name,
                                )),
                                rationale,
                                suggested_check: format!(
                                    "Add or run a test for `{}` with input satisfying `{}` to confirm guard removal is intended.",
                                    sym.qualified_name, first.raw
                                ),
                            },
                        )
                    } else {
                        (
                            format!("{} -> {} guard clauses", sym.old_guards, sym.new_guards),
                            FindingContext {
                                before_snippet: None,
                                after_snippet: None,
                                old_line: sym.old_line,
                                new_line: sym.new_line,
                                guard_context: Some(format!(
                                    "early-exit guard(s) in `{}`",
                                    sym.qualified_name
                                )),
                                rationale,
                                suggested_check: format!(
                                    "Verify boundary/error inputs for `{}` after guard count dropped ({} -> {}).",
                                    sym.qualified_name, sym.old_guards, sym.new_guards
                                ),
                            },
                        )
                    };
                    push_if_allowed(
                        &mut findings,
                        make_finding(
                            "guard-clause-removed",
                            Severity::Medium,
                            FindingKind::Signal,
                            input.path,
                            target_line,
                            end_line,
                            Some(sym.qualified_name.clone()),
                            format!(
                                "Guard clause removed in `{}` ({} -> {})",
                                sym.qualified_name, sym.old_guards, sym.new_guards
                            ),
                            Some(evidence),
                        )
                        .with_context(context),
                    );
                }

                // Rules: condition-inverted, condition-replaced, threshold-changed
                for cc in &sym.condition_changes {
                    match &cc.kind {
                        ConditionChangeKind::Inverted(inv) => {
                            let is_guard = cc.old.kind == ConditionKind::Guard
                                && cc.new.kind == ConditionKind::Guard;
                            let is_sensitive = is_guard
                                || is_sensitive_condition(
                                    &cc.old.expr,
                                    &cc.new.expr,
                                    &sym.qualified_name,
                                );
                            let (severity, kind) = if is_sensitive {
                                (Severity::High, FindingKind::Alert)
                            } else {
                                (Severity::Medium, FindingKind::Signal)
                            };
                            let is_return = cc.new.kind == ConditionKind::Return;
                            let label = if is_guard {
                                "Guard"
                            } else if is_return {
                                "Return"
                            } else {
                                "Branch"
                            };
                            let (msg, mut rationale) = match inv {
                                InversionKind::LogicalOpFlipped => {
                                    let effect = match (&cc.old.expr, &cc.new.expr) {
                                        (
                                            ConditionExpr::Logical {
                                                op: LogicalOp::And, ..
                                            },
                                            ConditionExpr::Logical {
                                                op: LogicalOp::Or, ..
                                            },
                                        ) => "broadens condition",
                                        (
                                            ConditionExpr::Logical {
                                                op: LogicalOp::Or, ..
                                            },
                                            ConditionExpr::Logical {
                                                op: LogicalOp::And, ..
                                            },
                                        ) => "narrows condition",
                                        _ => "broadens/narrows condition",
                                    };
                                    let rationale = if is_return {
                                        format!(
                                            "Logical operator flipped (`&&` <-> `||`, {effect}) in the returned predicate."
                                        )
                                    } else {
                                        format!(
                                            "Logical operator flipped (`&&` <-> `||`, {effect}) while preserving the same control path."
                                        )
                                    };
                                    (
                                        format!(
                                            "{label} logical operator flipped (`&&` <-> `||`, {effect}) in `{}`",
                                            sym.qualified_name
                                        ),
                                        rationale,
                                    )
                                }
                                _ => {
                                    let rationale = match (is_return, inv) {
                                        (true, InversionKind::NegationToggled) => {
                                            "Negation was toggled in the returned predicate, reversing the return outcome."
                                        }
                                        (true, InversionKind::ComparisonFlipped) => {
                                            "Comparison operator was flipped in the returned predicate, inverting the return outcome."
                                        }
                                        (true, InversionKind::DirectionFlipped) => {
                                            "Comparison direction was flipped in the returned predicate, inverting the return outcome."
                                        }
                                        (true, InversionKind::BoolLiteralFlipped) => {
                                            "Boolean literal was flipped in the returned predicate, reversing the return outcome."
                                        }
                                        (false, InversionKind::NegationToggled) => {
                                            "Negation was toggled while preserving the same control path, reversing which inputs take this branch."
                                        }
                                        (false, InversionKind::ComparisonFlipped) => {
                                            "Comparison operator was flipped while preserving the same control path, inverting the branch outcome."
                                        }
                                        (false, InversionKind::DirectionFlipped) => {
                                            "Comparison direction was flipped while preserving the same control path, inverting the branch outcome."
                                        }
                                        (false, InversionKind::BoolLiteralFlipped) => {
                                            "Boolean literal was flipped while preserving the same control path, reversing branch execution."
                                        }
                                        (_, InversionKind::LogicalOpFlipped) => unreachable!(),
                                    };
                                    (
                                        format!(
                                            "{label} condition inverted ({inv}) in `{}`",
                                            sym.qualified_name
                                        ),
                                        rationale.to_string(),
                                    )
                                }
                            };
                            if detect_literal_changing_range_inversion(&cc.old.expr, &cc.new.expr)
                                .is_some()
                            {
                                rationale.push_str(" (threshold literal also changed)");
                            }
                            let context = FindingContext {
                                before_snippet: Some(format_condition_snippet(&cc.old)),
                                after_snippet: Some(format_condition_snippet(&cc.new)),
                                old_line: Some(cc.old.line),
                                new_line: Some(cc.new.line),
                                guard_context: Some(format_guard_context(
                                    &cc.new,
                                    &sym.qualified_name,
                                )),
                                rationale,
                                suggested_check: format_inversion_check(
                                    &sym.qualified_name,
                                    &cc.old,
                                    &cc.new,
                                ),
                            };
                            push_if_allowed(
                                &mut findings,
                                make_finding(
                                    "condition-inverted",
                                    severity,
                                    kind,
                                    input.path,
                                    Some(cc.new.line),
                                    Some(cc.new.end_line),
                                    Some(sym.qualified_name.clone()),
                                    msg,
                                    Some(format!("{} -> {}", cc.old.raw, cc.new.raw)),
                                )
                                .with_context(context),
                            );
                        }
                        ConditionChangeKind::Replaced(rep) => {
                            let label = if cc.old.kind == ConditionKind::Guard {
                                "Guard"
                            } else {
                                "Branch"
                            };
                            let old_r = rep.old_refs.join(", ");
                            let new_r = rep.new_refs.join(", ");
                            let msg = if old_r.len() + new_r.len() <= 60 {
                                format!(
                                    "{label} condition replaced ({old_r} -> {new_r}) in `{}`",
                                    sym.qualified_name
                                )
                            } else {
                                format!("{label} condition replaced in `{}`", sym.qualified_name)
                            };
                            let context = FindingContext {
                                before_snippet: Some(format_condition_snippet(&cc.old)),
                                after_snippet: Some(format_condition_snippet(&cc.new)),
                                old_line: Some(cc.old.line),
                                new_line: Some(cc.new.line),
                                guard_context: Some(format_guard_context(
                                    &cc.new,
                                    &sym.qualified_name,
                                )),
                                rationale: format!(
                                    "Condition expression changed referenced identifiers ({old_r} -> {new_r}) on the same code path."
                                ),
                                suggested_check: format!(
                                    "Test `{}` with inputs where `{}` and `{}` evaluate differently.",
                                    sym.qualified_name, cc.old.raw, cc.new.raw
                                ),
                            };
                            push_if_allowed(
                                &mut findings,
                                make_finding(
                                    "condition-replaced",
                                    Severity::Medium,
                                    FindingKind::Signal,
                                    input.path,
                                    Some(cc.new.line),
                                    Some(cc.new.end_line),
                                    Some(sym.qualified_name.clone()),
                                    msg,
                                    Some(format!("{} -> {}", cc.old.raw, cc.new.raw)),
                                )
                                .with_context(context),
                            );
                        }
                        ConditionChangeKind::ThresholdChanged(td) => {
                            let severity = if td.is_int_only_equiv {
                                Severity::Info
                            } else if cc.old.kind == ConditionKind::Guard
                                || cc.new.kind == ConditionKind::Guard
                                || cc.old.kind == ConditionKind::Return
                                || cc.new.kind == ConditionKind::Return
                                || td.is_limit_ident
                                || td.is_large_shift
                            {
                                Severity::Medium
                            } else {
                                Severity::Info
                            };
                            let (msg, rationale, suggested_check) = if td.is_int_only_equiv {
                                let check = match &td.fractional_sample {
                                    Some(sample) => format!(
                                        "Verify whether `{}` can be fractional (e.g. test `{}` = `{}`).",
                                        td.lhs_ident, td.lhs_ident, sample
                                    ),
                                    None => format!(
                                        "Verify whether `{}` can be fractional.",
                                        td.lhs_ident
                                    ),
                                };
                                (
                                    format!(
                                        "Boundary shifted ({}; equivalent for integers only) in `{}`",
                                        td.magnitude, sym.qualified_name
                                    ),
                                    format!(
                                        "`{}` -> `{}` is equivalent only for integer `{}`; fractional values between `{}` and `{}` change behavior.",
                                        cc.old.raw,
                                        cc.new.raw,
                                        td.lhs_ident,
                                        td.old_raw,
                                        td.new_raw
                                    ),
                                    check,
                                )
                            } else if td.direction == "boundary-shifted" && td.old_raw == td.new_raw
                            {
                                (
                                    format!(
                                        "Boundary condition shifted ({}) in `{}`",
                                        td.magnitude, sym.qualified_name
                                    ),
                                    format!(
                                        "Boundary inclusivity shifted ({}) comparing `{}` against `{}`.",
                                        td.magnitude, td.lhs_ident, td.new_raw
                                    ),
                                    format!(
                                        "Test `{}` at the exact equality boundary (`{} == {}`).",
                                        sym.qualified_name, td.lhs_ident, td.new_raw
                                    ),
                                )
                            } else {
                                let msg = if td.direction == "boundary-shifted" {
                                    format!(
                                        "Boundary condition shifted ({}) in `{}`",
                                        td.magnitude, sym.qualified_name
                                    )
                                } else {
                                    format!(
                                        "Numeric threshold {} ({}) in `{}`",
                                        td.direction, td.magnitude, sym.qualified_name
                                    )
                                };
                                (
                                    msg,
                                    format!(
                                        "Threshold/boundary {} ({}) on `{}` (`{}` -> `{}`).",
                                        td.direction,
                                        td.magnitude,
                                        td.lhs_ident,
                                        td.old_raw,
                                        td.new_raw
                                    ),
                                    format!(
                                        "Test `{}` at boundary values around `{}` and `{}`.",
                                        sym.qualified_name, td.old_raw, td.new_raw
                                    ),
                                )
                            };
                            let context = FindingContext {
                                before_snippet: Some(format_condition_snippet(&cc.old)),
                                after_snippet: Some(format_condition_snippet(&cc.new)),
                                old_line: Some(cc.old.line),
                                new_line: Some(cc.new.line),
                                guard_context: Some(format_guard_context(
                                    &cc.new,
                                    &sym.qualified_name,
                                )),
                                rationale,
                                suggested_check,
                            };
                            push_if_allowed(
                                &mut findings,
                                make_finding(
                                    "threshold-changed",
                                    severity,
                                    FindingKind::Signal,
                                    input.path,
                                    Some(cc.new.line),
                                    Some(cc.new.end_line),
                                    Some(sym.qualified_name.clone()),
                                    msg,
                                    Some(format!(
                                        "{} -> {} ({}, {})",
                                        cc.old.raw, cc.new.raw, td.direction, td.magnitude
                                    )),
                                )
                                .with_context(context),
                            );
                        }
                    }
                }

                // Rule: arithmetic-operator-changed
                for ch in &sym.arith_changes {
                    let domain_sensitive = has_domain_arith_word(&sym.qualified_name)
                        || has_domain_arith_word(&ch.old.left)
                        || has_domain_arith_word(&ch.old.right)
                        || ch
                            .new
                            .target_name
                            .as_deref()
                            .is_some_and(has_domain_arith_word);
                    let sign_or_inverse_flip = matches!(
                        (ch.old.op, ch.new.op),
                        (ArithOp::Add, ArithOp::Sub)
                            | (ArithOp::Sub, ArithOp::Add)
                            | (ArithOp::Mul, ArithOp::Div)
                            | (ArithOp::Div, ArithOp::Mul)
                    );
                    let confidence = if domain_sensitive
                        || (ch.new.slot == ExprSlot::Return && sign_or_inverse_flip)
                    {
                        Confidence::High
                    } else {
                        Confidence::Medium
                    };
                    let (msg, rationale) = if ch.operand_swapped && ch.old.op == ch.new.op {
                        (
                            format!(
                                "Non-commutative arithmetic operands swapped (`{}`) in `{}`",
                                ch.old.op.as_str(),
                                sym.qualified_name
                            ),
                            format!(
                                "Operands of non-commutative operator `{}` were reversed (`{}` -> `{}`).",
                                ch.old.op.as_str(),
                                ch.old.raw,
                                ch.new.raw
                            ),
                        )
                    } else {
                        (
                            format!(
                                "Arithmetic operator changed (`{}` -> `{}`) in `{}`",
                                ch.old.op.as_str(),
                                ch.new.op.as_str(),
                                sym.qualified_name
                            ),
                            format!(
                                "Arithmetic operator changed from `{}` to `{}` on matching operands in `{}`.",
                                ch.old.op.as_str(),
                                ch.new.op.as_str(),
                                sym.qualified_name
                            ),
                        )
                    };
                    let context = FindingContext {
                        before_snippet: Some(ch.old.stmt_raw.clone()),
                        after_snippet: Some(ch.new.stmt_raw.clone()),
                        old_line: Some(ch.old.line),
                        new_line: Some(ch.new.line),
                        guard_context: Some(format_expr_slot(&ch.new.slot, &sym.qualified_name)),
                        rationale,
                        suggested_check: format!(
                            "Test `{}` with concrete non-zero inputs and verify `{}` matches intended calculation.",
                            sym.qualified_name, ch.new.raw
                        ),
                    };
                    push_if_allowed(
                        &mut findings,
                        make_finding(
                            "arithmetic-operator-changed",
                            Severity::Medium,
                            FindingKind::Signal,
                            input.path,
                            Some(ch.new.line),
                            Some(ch.new.end_line),
                            Some(sym.qualified_name.clone()),
                            msg,
                            Some(format!("{} -> {}", ch.old.raw, ch.new.raw)),
                        )
                        .with_confidence(confidence)
                        .with_context(context),
                    );
                }

                // Rule: data-selection-changed
                for ch in &sym.selection_changes {
                    let msg = format!(
                        "Collection selection on `{}` changed ({} -> {}) in `{}`",
                        ch.new.collection,
                        ch.old.kind.label(),
                        ch.new.kind.label(),
                        sym.qualified_name
                    );
                    let context = FindingContext {
                        before_snippet: Some(ch.old.stmt_raw.clone()),
                        after_snippet: Some(ch.new.stmt_raw.clone()),
                        old_line: Some(ch.old.line),
                        new_line: Some(ch.new.line),
                        guard_context: Some(format_expr_slot(&ch.new.slot, &sym.qualified_name)),
                        rationale: format!(
                            "Selection/aggregation on `{}` changed from {} to {}. Verify intent on representative multi-element inputs.",
                            ch.new.collection,
                            ch.old.kind.label(),
                            ch.new.kind.label()
                        ),
                        suggested_check: format!(
                            "Test `{}` with representative multi-element `{}` inputs (including unsorted and empty cases).",
                            sym.qualified_name, ch.new.collection
                        ),
                    };
                    push_if_allowed(
                        &mut findings,
                        make_finding(
                            "data-selection-changed",
                            Severity::Medium,
                            FindingKind::Signal,
                            input.path,
                            Some(ch.new.line),
                            Some(ch.new.end_line),
                            Some(sym.qualified_name.clone()),
                            msg,
                            Some(format!("{} -> {}", ch.old.raw, ch.new.raw)),
                        )
                        .with_confidence(Confidence::Medium)
                        .with_context(context),
                    );
                }

                // Rule: auth-guard-removed
                if sym.new_auth_guards < sym.old_auth_guards
                    && !input.delta.file_level_auth_guards_added
                {
                    push_if_allowed(
                        &mut findings,
                        make_finding(
                            "auth-guard-removed",
                            Severity::Medium,
                            FindingKind::Signal,
                            input.path,
                            target_line,
                            end_line,
                            Some(sym.qualified_name.clone()),
                            format!(
                                "Auth guard removed from `{}` ({} -> {})",
                                sym.qualified_name, sym.old_auth_guards, sym.new_auth_guards
                            ),
                            Some(format!(
                                "{} -> {} auth guards",
                                sym.old_auth_guards, sym.new_auth_guards
                            )),
                        ),
                    );
                }
            }
        }
    }

    // Introduced risk primitives (Rules 4, 5, 6, 7).
    for prim in &input.delta.introduced_primitives {
        if prim.moved || prim.overlaps_error {
            continue;
        }
        let line = Some(prim.span.start_line);
        let end_line = Some(prim.span.end_line);
        match prim.kind {
            PrimitiveKind::SkippedTest => {
                push_if_allowed(
                    &mut findings,
                    make_finding(
                        "skipped-test-added",
                        Severity::High,
                        FindingKind::Alert,
                        input.path,
                        line,
                        end_line,
                        None,
                        "Skipped test added".to_string(),
                        Some(prim.detail.clone()),
                    ),
                );
            }
            PrimitiveKind::EmptyErrorSwallow if !prim.in_test && !file_is_test => {
                push_if_allowed(
                    &mut findings,
                    make_finding(
                        "empty-error-swallow",
                        Severity::High,
                        FindingKind::Alert,
                        input.path,
                        line,
                        end_line,
                        None,
                        "Empty error swallow introduced in production code".to_string(),
                        Some(prim.detail.clone()),
                    ),
                );
            }
            PrimitiveKind::LintSuppression => {
                // Lint suppressions inside test files/cfg(test) modules are routine
                // (e.g. #[allow(dead_code)], //nolint:staticcheck); keep High for prod.
                let (sev, kind, msg) = if prim.in_test || file_is_test {
                    (
                        Severity::Medium,
                        FindingKind::Signal,
                        "Lint or type suppression added in test code",
                    )
                } else {
                    (
                        Severity::High,
                        FindingKind::Alert,
                        "Lint or type suppression added",
                    )
                };
                push_if_allowed(
                    &mut findings,
                    make_finding(
                        "lint-suppression-added",
                        sev,
                        kind,
                        input.path,
                        line,
                        end_line,
                        None,
                        msg.to_string(),
                        Some(prim.detail.clone()),
                    ),
                );
            }
            PrimitiveKind::ProdStub if !prim.in_test && !file_is_test => {
                push_if_allowed(
                    &mut findings,
                    make_finding(
                        "prod-stub-added",
                        Severity::High,
                        FindingKind::Alert,
                        input.path,
                        line,
                        end_line,
                        None,
                        "Production stub/placeholder added".to_string(),
                        Some(prim.detail.clone()),
                    ),
                );
            }
            PrimitiveKind::TlsVerificationDisabled if !prim.in_test && !file_is_test => {
                push_if_allowed(
                    &mut findings,
                    make_finding(
                        "tls-verification-disabled",
                        Severity::High,
                        FindingKind::Alert,
                        input.path,
                        line,
                        end_line,
                        None,
                        "TLS certificate/hostname verification disabled".to_string(),
                        Some(prim.detail.clone()),
                    ),
                );
            }
            PrimitiveKind::CommandInjection if !prim.in_test && !file_is_test => {
                push_if_allowed(
                    &mut findings,
                    make_finding(
                        "command-injection-added",
                        Severity::High,
                        FindingKind::Alert,
                        input.path,
                        line,
                        end_line,
                        None,
                        "Potential command injection via dynamic shell execution".to_string(),
                        Some(prim.detail.clone()),
                    ),
                );
            }
            PrimitiveKind::SqlInterpolation if !prim.in_test && !file_is_test => {
                push_if_allowed(
                    &mut findings,
                    make_finding(
                        "sql-interpolation-added",
                        Severity::High,
                        FindingKind::Alert,
                        input.path,
                        line,
                        end_line,
                        None,
                        "Potential SQL injection via dynamic string interpolation".to_string(),
                        Some(prim.detail.clone()),
                    ),
                );
            }
            PrimitiveKind::DebugArtifact if !prim.in_test && !file_is_test => {
                push_if_allowed(
                    &mut findings,
                    make_finding(
                        "debug-artifact-added",
                        Severity::High,
                        FindingKind::Alert,
                        input.path,
                        line,
                        end_line,
                        None,
                        "Debugger artifact added in production code".to_string(),
                        Some(prim.detail.clone()),
                    ),
                );
            }
            PrimitiveKind::AuthBypass if !prim.in_test && !file_is_test => {
                push_if_allowed(
                    &mut findings,
                    make_finding(
                        "auth-bypass-added",
                        Severity::High,
                        FindingKind::Alert,
                        input.path,
                        line,
                        end_line,
                        None,
                        "Authentication or signature verification bypass added".to_string(),
                        Some(prim.detail.clone()),
                    ),
                );
            }
            PrimitiveKind::CorsWildcardCredentials if !prim.in_test && !file_is_test => {
                push_if_allowed(
                    &mut findings,
                    make_finding(
                        "cors-wildcard-credentials",
                        Severity::High,
                        FindingKind::Alert,
                        input.path,
                        line,
                        end_line,
                        None,
                        "CORS wildcard origin combined with credentials enabled".to_string(),
                        Some(prim.detail.clone()),
                    ),
                );
            }
            PrimitiveKind::UnsafeHtmlSink if !prim.in_test && !file_is_test => {
                push_if_allowed(
                    &mut findings,
                    make_finding(
                        "unsafe-html-sink-added",
                        Severity::Medium,
                        FindingKind::Signal,
                        input.path,
                        line,
                        end_line,
                        None,
                        "Unsafe HTML sink added with dynamic input".to_string(),
                        Some(prim.detail.clone()),
                    ),
                );
            }
            PrimitiveKind::BlockingInAsync if !prim.in_test && !file_is_test => {
                push_if_allowed(
                    &mut findings,
                    make_finding(
                        "blocking-call-in-async",
                        Severity::Medium,
                        FindingKind::Signal,
                        input.path,
                        line,
                        end_line,
                        None,
                        "Blocking call inside async function".to_string(),
                        Some(prim.detail.clone()),
                    ),
                );
            }
            _ => {}
        }
    }

    // Rule: import-boundary-violated (opt-in via [[boundaries]], delta-only).
    if !boundaries.is_empty() && !input.delta.added_imports.is_empty() {
        for imp in &input.delta.added_imports {
            let candidates = resolve_import_candidates(input.path, &imp.source);
            for rule in boundaries {
                if !rule.from.iter().any(|p| glob_match(p, input.path)) {
                    continue;
                }
                let allowed = candidates
                    .iter()
                    .any(|cand| rule.allow.iter().any(|p| boundary_glob_match(p, cand)));
                if allowed {
                    continue;
                }
                let denied = candidates
                    .iter()
                    .find_map(|cand| rule.deny.iter().find(|p| boundary_glob_match(p, cand)));
                if let Some(deny_pat) = denied {
                    let rule_label = rule
                        .name
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .unwrap_or(deny_pat.as_str());
                    let msg = match rule.reason.as_deref().filter(|s| !s.is_empty()) {
                        Some(reason) => format!(
                            "Import `{}` violates boundary `{rule_label}`: {reason}",
                            imp.source
                        ),
                        None => {
                            format!("Import `{}` violates boundary `{rule_label}`", imp.source)
                        }
                    };
                    push_if_allowed(
                        &mut findings,
                        make_finding(
                            "import-boundary-violated",
                            Severity::High,
                            FindingKind::Alert,
                            input.path,
                            Some(imp.line),
                            Some(imp.line),
                            None,
                            msg,
                            Some(format!(
                                "{} -> {} (denied by {deny_pat})",
                                input.path, imp.source
                            )),
                        ),
                    );
                }
            }
        }
    }

    // Rule 13: syntax-error (Info signal per file with new syntax errors).
    if input.new_parsed && !input.delta.new_syntax_errors.is_empty() {
        let first = input.delta.new_syntax_errors[0];
        let count = input.delta.new_syntax_errors.len();
        let msg = if count == 1 {
            format!(
                "Syntax error near line {}; structural checks skipped for local scope",
                first.start_line
            )
        } else {
            format!(
                "Syntax errors near line {} ({} spans); structural checks skipped for local scope",
                first.start_line, count
            )
        };
        push_if_allowed(
            &mut findings,
            make_finding(
                "syntax-error",
                Severity::Info,
                FindingKind::Signal,
                input.path,
                Some(first.start_line),
                Some(first.end_line),
                None,
                msg,
                None,
            ),
        );
    }

    findings
}

fn boundary_glob_match(pattern: &str, candidate: &str) -> bool {
    glob_match(pattern, candidate)
        || (pattern.ends_with("/**") && glob_match(pattern, &format!("{candidate}/_")))
}

fn normalize_lexical_path(base_dir: &str, rel: &str) -> String {
    let mut parts: Vec<&str> = base_dir
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    for seg in rel.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    parts.join("/")
}

fn resolve_import_candidates(file_path: &str, raw_source: &str) -> Vec<String> {
    let norm_file = file_path.replace('\\', "/");
    let parent = match norm_file.rsplit_once('/') {
        Some((dir, _)) => dir,
        None => "",
    };
    let file_name = norm_file.rsplit('/').next().unwrap_or(&norm_file);
    let src = raw_source.trim().replace('\\', "/");
    let mut out = Vec::new();
    let mut push_unique = |cand: String| {
        if !cand.is_empty() && !out.contains(&cand) {
            out.push(cand);
        }
    };

    if src.starts_with("./") || src.starts_with("../") {
        push_unique(normalize_lexical_path(parent, &src));
    } else if src.starts_with('.') {
        // Python relative import: `.foo`, `..infra.db`, `...`
        let dots = src.bytes().take_while(|&b| b == b'.').count();
        let mut base_parts: Vec<&str> = parent
            .split('/')
            .filter(|s| !s.is_empty() && *s != ".")
            .collect();
        let pops = dots.saturating_sub(1);
        for _ in 0..pops {
            base_parts.pop();
        }
        let rest = src[dots..].trim_start_matches('.').replace('.', "/");
        if !rest.is_empty() {
            for seg in rest.split('/').filter(|s| !s.is_empty()) {
                base_parts.push(seg);
            }
        }
        push_unique(base_parts.join("/"));
    } else if src.starts_with("super::") {
        let mut rest = src.as_str();
        let mut super_count = 0usize;
        while let Some(after) = rest.strip_prefix("super::") {
            super_count += 1;
            rest = after;
        }
        let mut base_parts: Vec<&str> = parent
            .split('/')
            .filter(|s| !s.is_empty() && *s != ".")
            .collect();
        let _ = file_name;
        for _ in 0..super_count {
            base_parts.pop();
        }
        let tail = rest.replace("::", "/");
        for seg in tail.split('/').filter(|s| !s.is_empty()) {
            base_parts.push(seg);
        }
        push_unique(base_parts.join("/"));
    } else if let Some(rest) = src.strip_prefix("crate::") {
        let tail = rest.replace("::", "/");
        if let Some((crate_prefix, _)) = norm_file.split_once("/src/") {
            push_unique(format!("{crate_prefix}/src/{tail}"));
        }
        push_unique(format!("src/{tail}"));
        push_unique(tail);
    } else if let Some(rest) = src.strip_prefix("self::") {
        let tail = rest.replace("::", "/");
        push_unique(normalize_lexical_path(parent, &tail));
    } else {
        push_unique(src.clone());
        if src.contains('.') {
            push_unique(src.replace('.', "/"));
        }
        if src.contains("::") {
            push_unique(src.replace("::", "/"));
        }
    }

    out
}

pub fn make_scope_outlier_finding(path: &str, top_dir: &str, main_dir: &str) -> Finding {
    let dir_label = if top_dir.is_empty() { "root" } else { top_dir };
    let main_label = if main_dir.is_empty() {
        "root"
    } else {
        main_dir
    };
    make_finding(
        "scope-outlier",
        Severity::Info,
        FindingKind::Signal,
        path,
        None,
        None,
        None,
        format!("Isolated prod file outside main cluster (`{dir_label}` vs `{main_label}`)"),
        Some(format!("{dir_label} (0 edges to {main_label} cluster)")),
    )
}

pub fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.line.unwrap_or(0).cmp(&b.line.unwrap_or(0)))
            .then_with(|| a.rule_id.cmp(b.rule_id))
            .then_with(|| a.message.cmp(&b.message))
    });
}

pub fn default_confidence(rule_id: &str, severity: Severity, kind: FindingKind) -> Confidence {
    match rule_id {
        "merge-conflict-marker"
        | "verified-secret"
        | "ci-gate-weakened"
        | "skipped-test-added"
        | "empty-error-swallow"
        | "lint-suppression-added"
        | "prod-stub-added"
        | "tls-verification-disabled"
        | "debug-artifact-added"
        | "auth-bypass-added"
        | "cors-wildcard-credentials"
        | "import-boundary-violated"
        | "public-api-changed"
        | "guard-clause-removed" => Confidence::High,
        "destructive-sql-migration" | "deleted-test-assertions" | "condition-inverted" => {
            if severity == Severity::High {
                Confidence::High
            } else {
                Confidence::Medium
            }
        }
        "command-injection-added"
        | "sql-interpolation-added"
        | "unsafe-html-sink-added"
        | "blocking-call-in-async"
        | "error-handling-weakened"
        | "auth-guard-removed"
        | "test-assertion-weakened"
        | "condition-replaced"
        | "arithmetic-operator-changed"
        | "data-selection-changed" => Confidence::Medium,
        "threshold-changed" => {
            if severity == Severity::Info {
                Confidence::Low
            } else {
                Confidence::Medium
            }
        }
        "sensitive-surface-touched" | "scope-outlier" | "syntax-error" => Confidence::Low,
        _ => match kind {
            FindingKind::Alert => Confidence::High,
            FindingKind::Signal => Confidence::Medium,
        },
    }
}

#[allow(clippy::too_many_arguments)]
fn make_finding(
    rule_id: &'static str,
    severity: Severity,
    kind: FindingKind,
    path: &str,
    line: Option<usize>,
    end_line: Option<usize>,
    symbol: Option<String>,
    message: String,
    evidence: Option<String>,
) -> Finding {
    debug_assert!(
        rule_meta(rule_id).is_some(),
        "unregistered rule_id `{rule_id}` — add it to RULE_CATALOG"
    );
    Finding {
        rule_id,
        severity,
        kind,
        confidence: default_confidence(rule_id, severity, kind),
        path: path.to_string(),
        line,
        end_line,
        symbol,
        message,
        evidence,
        suppression_hint: format!("tovmek-ignore: {rule_id}"),
        context: None,
    }
}

pub fn is_file_finding_suppressed(
    new_parsed: bool,
    delta: &FileDelta,
    new_bytes: Option<&[u8]>,
    rule_id: &str,
) -> bool {
    if new_parsed {
        is_suppressed(&delta.ignores, rule_id, None)
    } else {
        let raw_ignores = new_bytes.map(extract_raw_ignores).unwrap_or_default();
        is_suppressed(&raw_ignores, rule_id, None)
    }
}

fn is_suppressed(ignores: &[IgnoreDirective], rule_id: &str, line: Option<usize>) -> bool {
    let Some(target_line) = line else {
        return ignores
            .iter()
            .any(|ig| ig.line == 1 && (ig.rule_id == "*" || ig.rule_id == rule_id));
    };
    ignores.iter().any(|ig| {
        (ig.line == target_line || ig.line + 1 == target_line)
            && (ig.rule_id == "*" || ig.rule_id == rule_id)
    })
}

fn extract_raw_ignores(bytes: &[u8]) -> Vec<IgnoreDirective> {
    let text = String::from_utf8_lossy(bytes);
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let Some(pos) = line.find("tovmek-ignore:") else {
            continue;
        };
        if !has_unquoted_comment_before(&line[..pos]) {
            continue;
        }
        let rest = line[pos + "tovmek-ignore:".len()..].trim_start();
        let end = rest
            .find(|c: char| {
                !(c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_' | '*'))
            })
            .unwrap_or(rest.len());
        if end > 0 {
            out.push(IgnoreDirective {
                line: idx + 1,
                rule_id: rest[..end].to_string(),
            });
        }
    }
    out
}

fn has_unquoted_comment_before(prefix: &str) -> bool {
    let bytes = prefix.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' | b'"' | b'`' => quote = Some(b),
            b'#' if bytes.get(i + 1) != Some(&b'[')
                && !(bytes.get(i + 1) == Some(&b'!') && bytes.get(i + 2) == Some(&b'[')) =>
            {
                return true;
            }
            b'/' if i + 1 < bytes.len() && matches!(bytes[i + 1], b'/' | b'*') => return true,
            b'-' if i + 1 < bytes.len()
                && bytes[i + 1] == b'-'
                && (i == 0
                    || (!bytes[i - 1].is_ascii_alphanumeric()
                        && !matches!(bytes[i - 1], b'_' | b')' | b']' | b'-' | b'+')))
                && bytes
                    .get(i + 2)
                    .is_none_or(|c| c.is_ascii_whitespace() || *c == b'-') =>
            {
                return true;
            }
            _ => {}
        }
        i += 1;
    }
    false
}

fn extract_added_lines(new_bytes: &[u8], diff: &LineDiffSummary) -> Vec<(usize, String)> {
    let text = String::from_utf8_lossy(new_bytes);
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for hunk in &diff.hunks {
        if hunk.new_count == 0 {
            continue;
        }
        let start_idx = hunk.new_start.saturating_sub(1) as usize;
        let end_idx = (start_idx + hunk.new_count as usize).min(lines.len());
        for (i, line) in lines[start_idx..end_idx].iter().enumerate() {
            let line_no = start_idx + i + 1;
            if seen.insert(line_no) {
                out.push((line_no, (*line).to_string()));
            }
        }
    }
    out
}

fn is_conflict_open(line: &str) -> bool {
    line.starts_with("<<<<<<< ") || line == "<<<<<<<"
}

fn is_conflict_close(line: &str) -> bool {
    line.starts_with(">>>>>>> ") || line == ">>>>>>>"
}

fn is_conflict_sep(line: &str) -> bool {
    line == "======="
}

fn scan_verified_secret(line: &str, path: &str) -> Option<(&'static str, String)> {
    // 2.1 B12: Check placeholder hints on matched token & immediate assignment key (not whole line).
    let lower_line = line.to_ascii_lowercase();

    // PEM private key header.
    for header in [
        "-----BEGIN PRIVATE KEY-----",
        "-----BEGIN RSA PRIVATE KEY-----",
        "-----BEGIN EC PRIVATE KEY-----",
        "-----BEGIN OPENSSH PRIVATE KEY-----",
    ] {
        if line.contains(header) {
            if !has_placeholder_assignment_key(line, line.find(header).unwrap_or(0))
                && !is_placeholder_comment_prefix(&lower_line)
            {
                return Some(("private-key", header.to_string()));
            }
            return None;
        }
    }

    struct SecretSpec {
        label: &'static str,
        prefix: &'static str,
        min_len: usize,
        exact_len: Option<usize>,
        allow_underscore: bool,
        allow_dash: bool,
    }
    const SPECS: &[SecretSpec] = &[
        SecretSpec {
            label: "github-pat",
            prefix: "ghp_",
            min_len: 20,
            exact_len: None,
            allow_underscore: false,
            allow_dash: false,
        },
        SecretSpec {
            label: "github-oauth",
            prefix: "gho_",
            min_len: 20,
            exact_len: None,
            allow_underscore: false,
            allow_dash: false,
        },
        SecretSpec {
            label: "github-fine-pat",
            prefix: "github_pat_",
            min_len: 20,
            exact_len: None,
            allow_underscore: true,
            allow_dash: false,
        },
        SecretSpec {
            label: "aws-access-key",
            prefix: "AKIA",
            min_len: 16,
            exact_len: Some(16),
            allow_underscore: false,
            allow_dash: false,
        },
        SecretSpec {
            label: "openai-key",
            prefix: "sk-proj-",
            min_len: 20,
            exact_len: None,
            allow_underscore: true,
            allow_dash: true,
        },
        SecretSpec {
            label: "anthropic-key",
            prefix: "sk-ant-",
            min_len: 20,
            exact_len: None,
            allow_underscore: true,
            allow_dash: true,
        },
        SecretSpec {
            label: "gitlab-pat",
            prefix: "glpat-",
            min_len: 20,
            exact_len: None,
            allow_underscore: true,
            allow_dash: true,
        },
        SecretSpec {
            label: "slack-token",
            prefix: "xoxb-",
            min_len: 20,
            exact_len: None,
            allow_underscore: false,
            allow_dash: true,
        },
        SecretSpec {
            label: "stripe-live-key",
            prefix: "sk_live_",
            min_len: 20,
            exact_len: None,
            allow_underscore: false,
            allow_dash: false,
        },
        SecretSpec {
            label: "stripe-restricted-key",
            prefix: "rk_live_",
            min_len: 20,
            exact_len: None,
            allow_underscore: false,
            allow_dash: false,
        },
        SecretSpec {
            label: "npm-token",
            prefix: "npm_",
            min_len: 30,
            exact_len: None,
            allow_underscore: false,
            allow_dash: false,
        },
        SecretSpec {
            label: "pypi-token",
            prefix: "pypi-",
            min_len: 40,
            exact_len: None,
            allow_underscore: true,
            allow_dash: true,
        },
        SecretSpec {
            label: "slack-token",
            prefix: "xoxp-",
            min_len: 20,
            exact_len: None,
            allow_underscore: false,
            allow_dash: true,
        },
        SecretSpec {
            label: "slack-token",
            prefix: "xoxa-",
            min_len: 20,
            exact_len: None,
            allow_underscore: false,
            allow_dash: true,
        },
        SecretSpec {
            label: "github-token",
            prefix: "ghs_",
            min_len: 20,
            exact_len: None,
            allow_underscore: false,
            allow_dash: false,
        },
        SecretSpec {
            label: "github-token",
            prefix: "ghr_",
            min_len: 20,
            exact_len: None,
            allow_underscore: false,
            allow_dash: false,
        },
        SecretSpec {
            label: "huggingface-token",
            prefix: "hf_",
            min_len: 30,
            exact_len: None,
            allow_underscore: false,
            allow_dash: false,
        },
    ];

    let bytes = line.as_bytes();
    for spec in SPECS {
        let mut search_from = 0;
        while let Some(rel) = line[search_from..].find(spec.prefix) {
            let start = search_from + rel;
            let body_start = start + spec.prefix.len();
            search_from = body_start;

            // Boundary check before prefix for AKIA / tokens.
            if start > 0 && bytes[start - 1].is_ascii_alphanumeric() {
                continue;
            }

            let mut end = body_start;
            while end < bytes.len() {
                let b = bytes[end];
                let ok = if spec.label == "aws-access-key" {
                    b.is_ascii_uppercase() || b.is_ascii_digit()
                } else {
                    b.is_ascii_alphanumeric()
                        || (spec.allow_underscore && b == b'_')
                        || (spec.allow_dash && b == b'-')
                };
                if !ok {
                    break;
                }
                end += 1;
            }

            let tail_len = end - body_start;
            let valid_len = match spec.exact_len {
                Some(exact) => {
                    tail_len == exact && (end == bytes.len() || !bytes[end].is_ascii_alphanumeric())
                }
                None => tail_len >= spec.min_len,
            };
            if !valid_len {
                continue;
            }

            let token = &line[start..end];
            if is_placeholder_token(&token.to_ascii_lowercase())
                || has_placeholder_assignment_key(line, start)
            {
                continue;
            }
            return Some((spec.label, redact_secret(spec.prefix, token)));
        }
    }

    if let Some(hit) = scan_sendgrid_key(line) {
        return Some(hit);
    }

    if !skip_db_url_path(path)
        && let Some(hit) = scan_db_url_password(line)
    {
        return Some(hit);
    }

    None
}

fn scan_sendgrid_key(line: &str) -> Option<(&'static str, String)> {
    const PREFIX: &str = "SG.";
    let bytes = line.as_bytes();
    let is_seg = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-';
    let mut search_from = 0;

    while let Some(rel) = line[search_from..].find(PREFIX) {
        let start = search_from + rel;
        let seg1_start = start + PREFIX.len();
        search_from = seg1_start;

        if start > 0 && bytes[start - 1].is_ascii_alphanumeric() {
            continue;
        }

        let mut i = seg1_start;
        while i < bytes.len() && is_seg(bytes[i]) {
            i += 1;
        }
        if i - seg1_start < 20 || i >= bytes.len() || bytes[i] != b'.' {
            continue;
        }

        let seg2_start = i + 1;
        let mut j = seg2_start;
        while j < bytes.len() && is_seg(bytes[j]) {
            j += 1;
        }
        if j - seg2_start < 20 {
            continue;
        }

        let token = &line[start..j];
        if is_placeholder_token(&token.to_ascii_lowercase())
            || has_placeholder_assignment_key(line, start)
        {
            continue;
        }
        return Some(("sendgrid-key", redact_secret(PREFIX, token)));
    }

    None
}

fn skip_db_url_path(path: &str) -> bool {
    let norm = path.replace('\\', "/").to_ascii_lowercase();
    let name = norm.rsplit('/').next().unwrap_or(&norm);
    matches!(name, ".env.example" | ".env.sample" | ".env.template")
        || name.starts_with("docker-compose")
        || name.starts_with("compose.")
}

fn scan_db_url_password(line: &str) -> Option<(&'static str, String)> {
    const SCHEMES: &[&str] = &[
        "postgres://",
        "postgresql://",
        "postgresql+asyncpg://",
        "postgresql+psycopg2://",
        "mysql://",
        "mysql+pymysql://",
        "mysql+aiomysql://",
        "mongodb://",
        "mongodb+srv://",
        "redis://",
        "rediss://",
        "amqp://",
        "amqps://",
    ];
    let lower = line.to_ascii_lowercase();
    let bytes = lower.as_bytes();

    for &scheme in SCHEMES {
        let mut search_from = 0;
        while let Some(rel) = lower[search_from..].find(scheme) {
            let start = search_from + rel;
            let after_scheme = start + scheme.len();
            search_from = after_scheme;

            if start > 0
                && (bytes[start - 1].is_ascii_alphanumeric()
                    || matches!(bytes[start - 1], b'+' | b'-' | b'.'))
            {
                continue;
            }

            let rest = &line[after_scheme..];
            let url_end = rest
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, '"' | '\'' | '`' | ',' | ';' | ')' | ']')
                })
                .unwrap_or(rest.len());
            let url_body = &rest[..url_end];
            let authority_end = url_body.find(['/', '?', '#']).unwrap_or(url_body.len());
            let authority = &url_body[..authority_end];

            let Some((userinfo, hostport)) = authority.rsplit_once('@') else {
                continue;
            };
            let Some((user, password)) = userinfo.split_once(':') else {
                continue;
            };
            let is_redis = scheme.starts_with("redis");
            if (!is_redis && user.is_empty()) || password.len() < 8 {
                continue;
            }

            let host = if let Some(stripped) = hostport.strip_prefix('[') {
                let Some(close) = stripped.find(']') else {
                    continue;
                };
                &stripped[..close]
            } else {
                hostport.split(':').next().unwrap_or("")
            };
            if host.is_empty() {
                continue;
            }

            if has_template_marker(password) || has_template_marker(host) {
                continue;
            }
            if is_placeholder_db_password(&password.to_ascii_lowercase()) {
                continue;
            }
            if is_local_or_docker_host(&host.to_ascii_lowercase()) {
                continue;
            }

            let redacted = if user.is_empty() {
                format!("{scheme}:***@{host}")
            } else {
                format!("{scheme}{user}:***@{host}")
            };
            return Some(("db-url-password", redacted));
        }
    }

    None
}

fn has_template_marker(s: &str) -> bool {
    let bare_dollar_var = s.starts_with('$')
        && s.len() > 1
        && (s.as_bytes()[1].is_ascii_alphabetic() || s.as_bytes()[1] == b'_')
        && s[1..]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_');
    s.contains("${")
        || s.contains("$(")
        || bare_dollar_var
        || (s.contains('{') && s.contains('}'))
        || (s.contains('<') && s.contains('>'))
        || s.contains("%s")
}

fn is_placeholder_db_password(lower_pw: &str) -> bool {
    const PLACEHOLDERS: &[&str] = &[
        "password",
        "passwd",
        "pass",
        "secret",
        "postgres",
        "mysql",
        "root",
        "admin",
        "test",
        "changeme",
        "example",
        "dummy",
        "fake",
        "placeholder",
        "xxxx",
        "0000",
        "12345678",
        "your_",
        "my_",
    ];
    PLACEHOLDERS.iter().any(|p| lower_pw.contains(p))
}

fn is_local_or_docker_host(lower_host: &str) -> bool {
    if matches!(
        lower_host,
        "localhost" | "127.0.0.1" | "0.0.0.0" | "::1" | "host.docker.internal"
    ) {
        return true;
    }
    if lower_host.ends_with(".local")
        || lower_host.ends_with(".localhost")
        || lower_host.ends_with(".test")
        || lower_host.ends_with(".example")
        || lower_host.ends_with(".example.com")
    {
        return true;
    }
    !lower_host.contains('.')
}

fn scan_ci_cmd_for_ignored_failure(cmd_line: &str) -> bool {
    let unquoted = strip_quoted_strings(cmd_line);
    let lower = unquoted.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'|' && i + 1 < bytes.len() && bytes[i + 1] == b'|' {
            let after = lower[i + 2..].trim_start();
            let is_exit_zero = after.strip_prefix("exit").is_some_and(|r| {
                r.starts_with(|c: char| c.is_ascii_whitespace())
                    && starts_with_shell_token(r.trim_start(), "0")
            });
            if starts_with_shell_token(after, "true")
                || starts_with_shell_token(after, ":")
                || is_exit_zero
            {
                let seg = last_command_segment(&lower[..i]);
                if segment_invokes_runner(seg) {
                    return true;
                }
            }
            i += 2;
            continue;
        }
        if bytes[i] == b';' {
            let after = lower[i + 1..].trim_start();
            if starts_with_shell_token(after, "true") {
                let seg = last_command_segment(&lower[..i]);
                if segment_invokes_runner(seg) {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

fn extract_shell_c_bodies(cmd_line: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = cmd_line.as_bytes();
    let lower = cmd_line.to_ascii_lowercase();
    for shell in ["bash -c ", "sh -c ", "zsh -c ", "cmd /c ", "pwsh -c "] {
        let mut from = 0;
        while let Some(rel) = lower[from..].find(shell) {
            let start = from + rel + shell.len();
            from = start;
            let rest = &cmd_line[start..];
            let trimmed_start = rest.len() - rest.trim_start().len();
            let body_start = start + trimmed_start;
            if body_start >= bytes.len() {
                continue;
            }
            let q = bytes[body_start];
            if q == b'"' || q == b'\'' {
                let mut i = body_start + 1;
                while i < bytes.len() {
                    if q == b'"' && bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == q {
                        out.push(&cmd_line[body_start + 1..i]);
                        break;
                    }
                    i += 1;
                }
            }
        }
    }
    out
}

fn scan_ci_gate_weakened(line: &str) -> Option<(&'static str, String)> {
    let trimmed_raw = line.trim();
    if trimmed_raw.is_empty() || trimmed_raw.starts_with('#') {
        return None;
    }
    let code = strip_yaml_comment(line).trim();
    if code.is_empty() {
        return None;
    }

    // Trigger A: continue-on-error: true
    let kv_candidate = code
        .strip_prefix('-')
        .and_then(|r| r.strip_prefix(' ').or_else(|| r.strip_prefix('\t')))
        .map(str::trim_start)
        .unwrap_or(code);
    if let Some((key, val)) = kv_candidate.split_once(':') {
        let key_clean = strip_matching_quotes(key.trim()).to_ascii_lowercase();
        let val_clean = strip_matching_quotes(val.trim()).to_ascii_lowercase();
        if key_clean == "continue-on-error" && val_clean == "true" {
            return Some(("continue-on-error: true", code.to_string()));
        }
    }

    // Trigger B: runner command followed by `|| true`, `|| :`, `|| exit 0`, or `; true`
    let cmd_line = if let Some((key, val)) = kv_candidate.split_once(':')
        && strip_matching_quotes(key.trim()).eq_ignore_ascii_case("run")
    {
        strip_matching_quotes(val.trim())
    } else {
        kv_candidate
    };
    if scan_ci_cmd_for_ignored_failure(cmd_line) {
        return Some(("ignored runner failure", code.to_string()));
    }
    for nested in extract_shell_c_bodies(cmd_line) {
        if scan_ci_cmd_for_ignored_failure(nested) {
            return Some(("ignored runner failure", code.to_string()));
        }
    }

    None
}

fn strip_yaml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if q == b'"' && b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                if q == b'\'' && i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'\'' || b == b'"' {
            quote = Some(b);
        } else if b == b'#' && (i == 0 || bytes[i - 1].is_ascii_whitespace()) {
            return &line[..i];
        }
        i += 1;
    }
    line
}

fn strip_matching_quotes(s: &str) -> &str {
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

fn starts_with_shell_token(s: &str, tok: &str) -> bool {
    let Some(rest) = s.strip_prefix(tok) else {
        return false;
    };
    rest.is_empty()
        || rest.as_bytes()[0].is_ascii_whitespace()
        || matches!(
            rest.as_bytes()[0],
            b';' | b'|' | b'&' | b')' | b'"' | b'\'' | b'`'
        )
}

fn last_command_segment(before: &str) -> &str {
    let bytes = before.as_bytes();
    let mut start = 0;
    let mut i = 0;
    while i < bytes.len() {
        if i + 1 < bytes.len()
            && ((bytes[i] == b'&' && bytes[i + 1] == b'&')
                || (bytes[i] == b'|' && bytes[i + 1] == b'|'))
        {
            start = i + 2;
            i += 2;
            continue;
        }
        if bytes[i] == b';' {
            start = i + 1;
        }
        i += 1;
    }
    &before[start..]
}

fn strip_quoted_strings(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut quote: Option<u8> = None;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if q == b'"' && b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                if q == b'\'' && i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                quote = None;
                out.push(' ');
            }
            i += 1;
            continue;
        }
        if b == b'\'' || b == b'"' {
            quote = Some(b);
            out.push(' ');
            i += 1;
            continue;
        }
        let ch = s[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn strip_cmd_prefix(seg: &str) -> &str {
    const WORD_WRAPPERS: &[&str] = &[
        "npx",
        "pnpx",
        "uv run",
        "poetry run",
        "bundle exec",
        "python -m",
        "python3 -m",
        "php artisan",
    ];
    let mut cur = seg.trim_start();
    loop {
        // Strip leading shell env assignment like `FOO=1`.
        if let Some(tok_end) = cur.find(|c: char| c.is_ascii_whitespace()) {
            let tok = &cur[..tok_end];
            if let Some((name, _val)) = tok.split_once('=')
                && !name.is_empty()
                && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                && !name.as_bytes()[0].is_ascii_digit()
            {
                cur = cur[tok_end..].trim_start();
                continue;
            }
        }
        if let Some(rest) = cur.strip_prefix("./") {
            cur = rest;
            continue;
        }
        if let Some(rest) = cur.strip_prefix("vendor/bin/") {
            cur = rest;
            continue;
        }
        let mut stripped = false;
        for &w in WORD_WRAPPERS {
            if let Some(rest) = cur.strip_prefix(w)
                && rest.starts_with(|c: char| c.is_ascii_whitespace())
            {
                cur = rest.trim_start();
                stripped = true;
                break;
            }
        }
        if !stripped {
            break;
        }
    }
    cur
}

fn segment_invokes_runner(seg: &str) -> bool {
    const RUNNERS: &[&str] = &[
        "pytest",
        "jest",
        "vitest",
        "mocha",
        "playwright",
        "cypress",
        "cargo test",
        "cargo clippy",
        "cargo check",
        "go test",
        "go vet",
        "npm test",
        "npm run test",
        "npm run lint",
        "npm run typecheck",
        "pnpm test",
        "pnpm run test",
        "pnpm lint",
        "pnpm run lint",
        "yarn test",
        "yarn run test",
        "yarn lint",
        "yarn run lint",
        "bun test",
        "tsc",
        "eslint",
        "biome",
        "ruff",
        "mypy",
        "pyright",
        "flake8",
        "black",
        "phpunit",
        "phpstan",
        "psalm",
        "mvn test",
        "gradle test",
        "dotnet test",
        "rspec",
        "rubocop",
        "tovmek",
    ];
    let head = strip_cmd_prefix(seg);
    let bytes = head.as_bytes();
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-';
    // Handle `cargo +<toolchain> test|clippy|check`
    if let Some(after_cargo) = head.strip_prefix("cargo ") {
        let rest = after_cargo.trim_start();
        if let Some(after_plus) = rest.strip_prefix('+')
            && let Some(ws) = after_plus.find(|c: char| c.is_ascii_whitespace())
        {
            let sub = after_plus[ws..].trim_start();
            for subcmd in ["test", "clippy", "check"] {
                if sub.starts_with(subcmd) {
                    let end = subcmd.len();
                    if end == sub.len() || !is_word(sub.as_bytes()[end]) {
                        return true;
                    }
                }
            }
        }
    }
    for &runner in RUNNERS {
        if head.starts_with(runner) {
            let end = runner.len();
            if end == bytes.len() || !is_word(bytes[end]) {
                return true;
            }
        }
    }
    false
}

fn is_placeholder_word(lower: &str) -> bool {
    lower.contains("example")
        || lower.contains("dummy")
        || lower.contains("fake")
        || lower.contains("placeholder")
        || lower.contains("test_key")
        || lower.contains("xxxx")
}

fn is_placeholder_token(lower_tok: &str) -> bool {
    if is_placeholder_word(lower_tok) || lower_tok.contains("0000") {
        return true;
    }
    let zeros = lower_tok.bytes().filter(|&b| b == b'0').count();
    lower_tok.len() >= 12 && zeros * 2 >= lower_tok.len()
}

fn is_placeholder_comment_prefix(lower_line: &str) -> bool {
    let trimmed = lower_line.trim_start();
    (trimmed.starts_with("//") || trimmed.starts_with('#') || trimmed.starts_with("/*"))
        && is_placeholder_word(trimmed)
}

fn has_placeholder_assignment_key(line: &str, token_start: usize) -> bool {
    let mut before = line[..token_start].trim_end();
    // Strip a single opening quote directly wrapping the token (e.g. `exampleKey = "ghp_..."`).
    if let Some(stripped) = before.strip_suffix(['"', '\'', '`']) {
        before = stripped.trim_end();
    }
    let Some(lhs) = before
        .strip_suffix('=')
        .or_else(|| before.strip_suffix(':'))
    else {
        return false;
    };
    let lhs = lhs.trim_end();
    // Reject comparison operators (`==`, `!=`, `<=`, `>=`) and ternary/URL fragments.
    if lhs.ends_with(['=', '!', '<', '>']) {
        return false;
    }
    let key_trimmed = lhs.trim_end_matches(['"', '\'']);
    let key_start = key_trimmed
        .rfind(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-')))
        .map_or(0, |p| p + 1);
    let key = &key_trimmed[key_start..];
    !key.is_empty() && is_placeholder_word(&key.to_ascii_lowercase())
}

fn redact_secret(prefix: &str, token: &str) -> String {
    let suffix_len = 4.min(token.len().saturating_sub(prefix.len()));
    let suffix = &token[token.len() - suffix_len..];
    format!("{prefix}...{suffix}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_catalog_invariants() {
        assert_eq!(RULE_CATALOG.len(), 31);

        let mut seen = HashSet::new();
        let mut high = 0usize;
        let mut medium = 0usize;
        let mut info = 0usize;

        for meta in RULE_CATALOG {
            assert!(!meta.id.is_empty(), "empty rule id");
            assert!(
                meta.id.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'),
                "rule id must be ASCII lowercase kebab-case: {}",
                meta.id
            );
            assert!(seen.insert(meta.id), "duplicate rule id: {}", meta.id);
            assert!(
                !meta.summary.is_empty() && meta.summary == meta.summary.trim(),
                "summary must be non-empty and trimmed for {}",
                meta.id
            );
            assert_eq!(rule_meta(meta.id), Some(meta));

            match meta.default_severity {
                Severity::High => {
                    assert_eq!(meta.default_kind, FindingKind::Alert, "{}", meta.id);
                    high += 1;
                }
                Severity::Medium => {
                    assert_eq!(meta.default_kind, FindingKind::Signal, "{}", meta.id);
                    medium += 1;
                }
                Severity::Info => {
                    assert_eq!(meta.default_kind, FindingKind::Signal, "{}", meta.id);
                    info += 1;
                }
            }
        }

        assert_eq!(rule_meta("nonexistent-rule"), None);
        assert_eq!((high, medium, info), (17, 12, 2));

        let readme = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/README.md"))
            .expect("read README.md");
        let total = RULE_CATALOG.len();
        let signals = medium + info;
        assert!(readme.contains(&format!(
            "{total} deterministic rules ({high} high alerts, {signals} review signals)"
        )));
        assert!(readme.contains(&format!(
            "**{total} rules**: **{high} high-severity alerts**"
        )));
        assert!(readme.contains(&format!(
            "**{signals} review signals** ({medium} medium, {info} info)"
        )));
        assert!(readme.contains(&format!("### High alerts ({high})")));
        assert!(readme.contains(&format!("### Review signals ({signals})")));
        for meta in RULE_CATALOG {
            assert!(
                readme.contains(&format!("| `{}` |", meta.id)),
                "README.md missing rule row for `{}`",
                meta.id
            );
        }
    }
}
