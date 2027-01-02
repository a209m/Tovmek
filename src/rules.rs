use std::collections::{HashMap, HashSet};

use serde::Serialize;

use crate::classify::FileTier;
use crate::config::{BoundaryRule, Config, ConfigFailOn, glob_match};
use crate::delta::{ApiChangeKind, ConditionChangeKind, DeltaKind, FileDelta};
use crate::ir::{
    ArithOp, ConditionExpr, ConditionInfo, ConditionKind, ExprSlot, IgnoreDirective, LogicalOp,
    PrimitiveKind, Visibility,
};
use crate::lang::cond::{
    InversionKind, detect_literal_changing_range_inversion, expr_refs, find_boolean_witness,
    find_boundary_witness,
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
        id: "unsafe-eval-added",
        default_severity: Severity::High,
        default_kind: FindingKind::Alert,
        summary: "Dynamic eval or code execution added in production code",
    },
    RuleMeta {
        id: "unsafe-deserialization-added",
        default_severity: Severity::High,
        default_kind: FindingKind::Alert,
        summary: "Unsafe deserialization added in production code",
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

fn is_guard_stop_word(tok: &str) -> bool {
    matches!(
        tok,
        "this"
            | "self"
            | "req"
            | "res"
            | "ctx"
            | "true"
            | "false"
            | "null"
            | "none"
            | "nil"
            | "undefined"
            | "return"
            | "throw"
            | "raise"
            | "panic"
            | "new"
            | "error"
            | "err"
            | "break"
            | "continue"
            | "ok"
            | "void"
            | "exit"
            | "unit"
    )
}

fn helper_overlaps_guards(
    removed_guards: &[ConditionInfo],
    helper: &crate::delta::SymbolDelta,
    old_bytes: Option<&[u8]>,
    new_bytes: Option<&[u8]>,
) -> bool {
    if removed_guards.is_empty() {
        return false;
    }
    let Some(new_span) = helper.new_span else {
        return false;
    };
    let Some(new_slice) = new_bytes.and_then(|b| b.get(new_span.start_byte..new_span.end_byte))
    else {
        return false;
    };
    let new_text = String::from_utf8_lossy(new_slice);
    let old_lines: HashSet<&str> = if matches!(
        helper.change,
        DeltaKind::Added
            | DeltaKind::Moved {
                other_path: Some(_),
                ..
            }
    ) {
        HashSet::new()
    } else {
        old_bytes
            .and_then(|b| {
                helper
                    .old_span
                    .and_then(|s| b.get(s.start_byte..s.end_byte))
            })
            .map(|b| {
                std::str::from_utf8(b)
                    .unwrap_or("")
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .collect()
            })
            .unwrap_or_default()
    };

    let mut helper_tokens: HashSet<String> = HashSet::new();
    for line in new_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || old_lines.contains(trimmed) {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        for tok in lower
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.'))
            .filter(|t| !t.is_empty())
        {
            helper_tokens.insert(tok.trim_matches('.').to_string());
        }
        for tok in lower
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .filter(|t| !t.is_empty())
        {
            helper_tokens.insert(tok.to_string());
        }
    }
    if helper_tokens.is_empty() {
        return false;
    }

    for g in removed_guards {
        for r in expr_refs(&g.expr) {
            let lower_ref = r.to_ascii_lowercase();
            if !lower_ref.is_empty()
                && !is_guard_stop_word(&lower_ref)
                && helper_tokens.contains(&lower_ref)
            {
                return true;
            }
            for seg in lower_ref
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .filter(|s| s.len() >= 2 && !is_guard_stop_word(s))
            {
                if helper_tokens.contains(seg) {
                    return true;
                }
            }
        }
        let lower_action = g.action.to_ascii_lowercase();
        for seg in lower_action
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .filter(|s| s.len() >= 2 && !is_guard_stop_word(s))
        {
            if helper_tokens.contains(seg) {
                return true;
            }
        }
    }
    false
}

fn guard_moved_to_helper_or_caller(
    sym: &crate::delta::SymbolDelta,
    all: &[crate::delta::SymbolDelta],
    old_bytes: Option<&[u8]>,
    new_bytes: Option<&[u8]>,
) -> bool {
    let dropped = i64::from(sym.old_guards) - i64::from(sym.new_guards);
    if dropped <= 0 {
        return false;
    }
    let added_in_helpers: i64 = all
        .iter()
        .filter(|h| {
            h.name != sym.name
                && (matches!(
                    h.change,
                    DeltaKind::Added | DeltaKind::BodyChanged | DeltaKind::SignatureChanged { .. }
                ) || (matches!(h.change, DeltaKind::Moved { .. }) && h.new_line.is_some()))
                && h.guard_delta > 0
                && sym.new_call_targets.get(&h.name).copied().unwrap_or(0)
                    > sym.old_call_targets.get(&h.name).copied().unwrap_or(0)
                && helper_overlaps_guards(&sym.removed_guards, h, old_bytes, new_bytes)
        })
        .map(|h| h.guard_delta)
        .sum();
    if added_in_helpers >= dropped {
        return true;
    }
    if sym.visibility == Visibility::Private {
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

fn is_test_stop_word(tok: &str) -> bool {
    is_guard_stop_word(tok)
        || matches!(
            tok,
            "test"
                | "tests"
                | "testing"
                | "spec"
                | "it"
                | "describe"
                | "case"
                | "should"
                | "when"
                | "given"
                | "then"
                | "with"
                | "from"
                | "that"
                | "for"
                | "and"
                | "not"
                | "are"
                | "can"
                | "does"
                | "will"
                | "def"
                | "fn"
                | "func"
                | "function"
                | "pub"
                | "let"
                | "const"
                | "var"
                | "mut"
                | "async"
                | "await"
                | "assert"
                | "assert_eq"
                | "assert_ne"
                | "assert_true"
                | "assert_false"
                | "assert_raises"
                | "asserteq"
                | "assertne"
                | "assertequal"
                | "asserttrue"
                | "assertfalse"
                | "expect"
                | "tobe"
                | "toequal"
                | "to_be"
                | "to_equal"
                | "equal"
                | "equals"
                | "eq"
                | "ne"
                | "gt"
                | "lt"
                | "ge"
                | "le"
                | "to"
                | "be"
                | "is"
                | "in"
                | "of"
                | "as"
                | "if"
                | "or"
                | "by"
                | "on"
                | "at"
                | "an"
                | "else"
                | "pass"
                | "cls"
                | "result"
                | "got"
                | "want"
                | "actual"
                | "expected"
                | "val"
                | "value"
                | "data"
                | "check"
                | "verify"
                | "setup"
                | "teardown"
                | "mock"
                | "stub"
                | "fake"
                | "spy"
                | "try"
                | "catch"
                | "except"
                | "finally"
                | "some"
                | "len"
                | "str"
                | "int"
                | "bool"
                | "any"
                | "type"
                | "typeof"
                | "instanceof"
                | "require"
                | "import"
                | "export"
                | "fatal"
                | "fatalf"
                | "errorf"
                | "fail"
                | "todo"
                | "works"
                | "valid"
                | "invalid"
                | "basic"
                | "simple"
                | "default"
                | "empty"
                | "handles"
                | "returns"
                | "throws"
                | "raises"
                | "calls"
                | "has"
                | "have"
                | "been"
                | "called"
        )
}

fn is_test_header_or_trivial_line(trimmed: &str) -> bool {
    trimmed.is_empty()
        || matches!(trimmed, "{" | "}" | "pass" | ");" | ")" | "});" | "end")
        || trimmed.starts_with("def ")
        || trimmed.starts_with("async def ")
        || trimmed.starts_with("fn ")
        || trimmed.starts_with("async fn ")
        || trimmed.starts_with("func ")
        || trimmed.starts_with("#[test")
        || trimmed.starts_with("@pytest")
        || trimmed.starts_with("@unittest")
        || (trimmed.contains("=>") && (trimmed.starts_with("it(") || trimmed.starts_with("test(")))
}

fn line_has_non_stop_token(line: &str) -> bool {
    line.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|t| !t.is_empty() && !t.chars().all(|c| c.is_ascii_digit()))
        .any(|t| !is_test_stop_word(&t.to_ascii_lowercase()))
}

fn extract_test_tokens(text: &str, out: &mut HashSet<String>) {
    for raw in text
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|t| !t.is_empty())
    {
        if raw.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let lower = raw.to_ascii_lowercase();
        if lower.len() >= 2 && !is_test_stop_word(&lower) {
            out.insert(lower.clone());
        }
        for seg in lower
            .split('_')
            .filter(|s| s.len() >= 2 && !s.chars().all(|c| c.is_ascii_digit()))
        {
            if !is_test_stop_word(seg) {
                out.insert(seg.to_string());
            }
        }
        let mut start = 0;
        let bytes = raw.as_bytes();
        for i in 1..bytes.len() {
            let prev = bytes[i - 1];
            let cur = bytes[i];
            let next = bytes.get(i + 1).copied();
            let boundary = (prev.is_ascii_lowercase() && cur.is_ascii_uppercase())
                || (prev.is_ascii_uppercase()
                    && cur.is_ascii_uppercase()
                    && next.is_some_and(|n| n.is_ascii_lowercase()));
            if boundary {
                let seg = raw[start..i].to_ascii_lowercase();
                if seg.len() >= 2
                    && !seg.chars().all(|c| c.is_ascii_digit())
                    && !is_test_stop_word(&seg)
                {
                    out.insert(seg);
                }
                start = i;
            }
        }
        if start > 0 {
            let seg = raw[start..].to_ascii_lowercase();
            if seg.len() >= 2
                && !seg.chars().all(|c| c.is_ascii_digit())
                && !is_test_stop_word(&seg)
            {
                out.insert(seg);
            }
        }
    }
}

fn test_overlaps_added(
    sym: &crate::delta::SymbolDelta,
    added_tests: &[&crate::delta::SymbolDelta],
    old_bytes: Option<&[u8]>,
    new_bytes: Option<&[u8]>,
) -> bool {
    let is_cross_file_move = matches!(
        sym.change,
        DeltaKind::Moved {
            other_path: Some(_),
            ..
        }
    );
    let sym_old_slice = if is_cross_file_move {
        None
    } else {
        old_bytes.and_then(|b| sym.old_span.and_then(|s| b.get(s.start_byte..s.end_byte)))
    };
    // If old_bytes is omitted (e.g. legacy evaluate_file_rules callers) and the test was
    // modified rather than removed, old body tokens are unavailable; keep balance suppression
    // instead of flagging splits whose old assertions cannot be inspected.
    // For cross-file moves, old_bytes belongs to the destination file, so fall back to matching
    // sym.name/qualified_name/new_text tokens instead of unconditionally suppressing.
    if !is_cross_file_move && old_bytes.is_none() && !matches!(sym.change, DeltaKind::Removed) {
        return true;
    }

    let sym_old_text = sym_old_slice
        .map(String::from_utf8_lossy)
        .unwrap_or_default();
    let sym_new_text = if matches!(sym.change, DeltaKind::Removed) {
        None
    } else {
        new_bytes
            .and_then(|b| sym.new_span.and_then(|s| b.get(s.start_byte..s.end_byte)))
            .map(String::from_utf8_lossy)
    };
    let sym_new_lines: HashSet<&str> = sym_new_text
        .as_deref()
        .map(|t| t.lines().map(str::trim).filter(|l| !l.is_empty()).collect())
        .unwrap_or_default();

    let mut sym_tokens: HashSet<String> = HashSet::new();
    extract_test_tokens(&sym.name, &mut sym_tokens);
    extract_test_tokens(&sym.qualified_name, &mut sym_tokens);
    if is_cross_file_move && let Some(ref new_text) = sym_new_text {
        extract_test_tokens(new_text, &mut sym_tokens);
    }
    let sym_removed_lines: Vec<&str> = sym_old_text
        .lines()
        .map(str::trim)
        .filter(|l| !is_test_header_or_trivial_line(l) && !sym_new_lines.contains(l))
        .collect();
    if sym_removed_lines.is_empty() {
        extract_test_tokens(&sym_old_text, &mut sym_tokens);
    } else {
        for line in &sym_removed_lines {
            extract_test_tokens(line, &mut sym_tokens);
        }
    }
    let sym_exact_lines: HashSet<&str> = sym_removed_lines
        .into_iter()
        .filter(|l| line_has_non_stop_token(l))
        .collect();

    for add in added_tests {
        let add_text = new_bytes
            .and_then(|b| add.new_span.and_then(|s| b.get(s.start_byte..s.end_byte)))
            .map(String::from_utf8_lossy)
            .unwrap_or_default();
        let mut add_tokens: HashSet<String> = HashSet::new();
        extract_test_tokens(&add.name, &mut add_tokens);
        extract_test_tokens(&add.qualified_name, &mut add_tokens);
        extract_test_tokens(&add_text, &mut add_tokens);
        if sym_tokens.iter().any(|t| add_tokens.contains(t)) {
            return true;
        }
        if !sym_exact_lines.is_empty()
            && add_text
                .lines()
                .map(str::trim)
                .any(|l| sym_exact_lines.contains(l))
        {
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
    if let Some(boundary) = find_boundary_witness(&old.expr, &new.expr) {
        return format!(
            "Test `{sym_name}` with boundary input `{boundary}` where old and new conditions diverge."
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
    if name == ".tovmek.toml" {
        return Some("tovmek-config");
    }
    if crate::baseline::is_baseline_filename(path) {
        return Some("tovmek-baseline");
    }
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

pub fn evaluate_file_rules_full(
    input: &RuleFileInput<'_>,
    old_bytes: Option<&[u8]>,
    extra_sensitive_globs: &[String],
    boundaries: &[BoundaryRule],
) -> Vec<Finding> {
    evaluate_file_rules_inner(input, old_bytes, extra_sensitive_globs, boundaries)
}

pub fn evaluate_file_rules_with_config(
    input: &RuleFileInput<'_>,
    extra_sensitive_globs: &[String],
    boundaries: &[BoundaryRule],
) -> Vec<Finding> {
    evaluate_file_rules_inner(input, None, extra_sensitive_globs, boundaries)
}

fn evaluate_file_rules_inner(
    input: &RuleFileInput<'_>,
    old_bytes: Option<&[u8]>,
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
            let added_set: HashSet<usize> = added.iter().map(|&(ln, _)| ln).collect();
            for (line_no, logical_line) in build_ci_logical_lines(new_bytes, &added_set) {
                if let Some((reason, evidence)) = scan_ci_gate_weakened(&logical_line) {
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
            if let Some(old_b) = old_bytes {
                let base = input
                    .path
                    .rsplit(['/', '\\'])
                    .next()
                    .unwrap_or(input.path)
                    .to_ascii_lowercase();
                let is_yaml = base.ends_with(".yml") || base.ends_with(".yaml");
                for (runner, old_line) in find_removed_ci_runners(old_b, new_bytes, is_yaml) {
                    push_if_allowed(
                        &mut findings,
                        make_finding(
                            "ci-gate-weakened",
                            Severity::High,
                            FindingKind::Alert,
                            input.path,
                            Some(1),
                            Some(1),
                            None,
                            format!("CI gate weakened (removed runner `{runner}`)"),
                            Some(format!("removed `{runner}` (was line {old_line})")),
                        ),
                    );
                }
            }
        }

        // Rule: ci-gate-weakened (Tier 0, `.tovmek.toml` relaxations).
        let base_name = input.path.rsplit(['/', '\\']).next().unwrap_or(input.path);
        if base_name.eq_ignore_ascii_case(crate::config::DEFAULT_CONFIG_FILE) {
            let added_set: HashSet<usize> = added.iter().map(|&(ln, _)| ln).collect();
            for (line_no, reason, evidence) in
                diff_tovmek_config_weakened(old_bytes, new_bytes, &added_set)
            {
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
                        format!("Tovmek config weakened in `.tovmek.toml` ({reason})"),
                        Some(evidence),
                    ),
                );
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
    // Exclude weak assertions from credit so adding `assert True` cannot offset real deletions.
    let added_tests: Vec<&crate::delta::SymbolDelta> = input
        .delta
        .symbols
        .iter()
        .filter(|s| {
            s.is_test
                && s.kind == crate::ir::SymbolKind::Test
                && matches!(s.change, DeltaKind::Added)
                && s.new_assertions.saturating_sub(s.new_weak_assertions) > 0
        })
        .collect();
    let has_added_test_with_assertions = !added_tests.is_empty();
    let net_test_assertion_delta: i64 = input
        .delta
        .symbols
        .iter()
        .filter(|s| s.is_test && s.kind == crate::ir::SymbolKind::Test)
        .map(|s| {
            let strong_old = i64::from(s.old_assertions.saturating_sub(s.old_weak_assertions));
            let strong_new = i64::from(s.new_assertions.saturating_sub(s.new_weak_assertions));
            strong_new - strong_old
        })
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
                        && sym.new_assertions < sym.old_assertions =>
                {
                    let balanced = sym.new_assertions > 0
                        && sym.new_weak_assertions <= sym.old_weak_assertions
                        && has_added_test_with_assertions
                        && net_test_assertion_delta >= 0;
                    let balanced_by_overlap = balanced
                        && test_overlaps_added(sym, &added_tests, old_bytes, input.new_bytes);
                    if !balanced_by_overlap {
                        let lost = sym.old_assertions - sym.new_assertions;
                        // Single-assertion trim when >=2 assertions remain and no assertion was
                        // weakened (e.g. 3 -> 2, 17 -> 16), or loss offset only by unrelated added
                        // test(s), surfaces as Medium signal instead of blocking High alert.
                        let (severity, kind) = if balanced
                            || (sym.new_assertions >= 2
                                && lost == 1
                                && sym.new_weak_assertions <= sym.old_weak_assertions)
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
                        } else if balanced {
                            format!(
                                "Test `{}` lost assertions ({} -> {}), offset only by unrelated added test(s)",
                                sym.qualified_name, sym.old_assertions, sym.new_assertions
                            )
                        } else {
                            format!(
                                "Test `{}` lost assertions ({} -> {})",
                                sym.qualified_name, sym.old_assertions, sym.new_assertions
                            )
                        };
                        let evidence = if balanced {
                            format!(
                                "{} -> {} assertions (unrelated added test)",
                                sym.old_assertions, sym.new_assertions
                            )
                        } else {
                            format!(
                                "{} -> {} assertions",
                                sym.old_assertions, sym.new_assertions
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
                                Some(evidence),
                            ),
                        );
                    }
                }
                DeltaKind::Removed if sym.old_assertions > 0 => {
                    let balanced = has_added_test_with_assertions && net_test_assertion_delta >= 0;
                    let balanced_by_overlap = balanced
                        && test_overlaps_added(sym, &added_tests, old_bytes, input.new_bytes);
                    if !balanced_by_overlap {
                        let (severity, kind, msg, evidence) = if balanced {
                            (
                                Severity::Medium,
                                FindingKind::Signal,
                                format!(
                                    "Test `{}` removed with {} assertion(s), offset only by unrelated added test(s)",
                                    sym.qualified_name, sym.old_assertions
                                ),
                                format!(
                                    "{} -> 0 assertions (removed; unrelated added test)",
                                    sym.old_assertions
                                ),
                            )
                        } else {
                            (
                                Severity::High,
                                FindingKind::Alert,
                                format!(
                                    "Test `{}` removed with {} assertion(s)",
                                    sym.qualified_name, sym.old_assertions
                                ),
                                format!("{} -> 0 assertions (removed)", sym.old_assertions),
                            )
                        };
                        push_if_allowed(
                            &mut findings,
                            make_finding(
                                "deleted-test-assertions",
                                severity,
                                kind,
                                input.path,
                                sym.old_line,
                                sym.old_span.map(|s| s.end_line),
                                Some(sym.qualified_name.clone()),
                                msg,
                                Some(evidence),
                            ),
                        );
                    }
                }
                _ => {}
            }
            // Check assertion weakening independently of total assertion count so adding
            // extra assertions cannot bypass `test-assertion-weakened`.
            let is_weak_eligible = matches!(
                sym.change,
                DeltaKind::SignatureChanged { .. } | DeltaKind::BodyChanged
            ) || is_moved_dest;
            if is_weak_eligible && sym.new_weak_assertions > sym.old_weak_assertions {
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
                            sym.qualified_name, sym.old_weak_assertions, sym.new_weak_assertions
                        ),
                        Some("replaced value assertion with weaker/tautological check".to_string()),
                    ),
                );
            }
        }

        // Non-test prod/api/weakening rules.
        if !file_is_test && !sym.is_test {
            // Rule 8: public-api-changed
            if sym.visibility == Visibility::Public {
                let api_emit = || -> Option<(Severity, FindingKind, String)> {
                    match sym.api_change.as_ref() {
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
                    }
                };
                match &sym.change {
                    DeltaKind::SignatureChanged { old_sig, new_sig } => {
                        if let Some((severity, kind, msg)) = api_emit() {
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
                        if sym.export_dropped {
                            push_if_allowed(
                                &mut findings,
                                make_finding(
                                    "public-api-changed",
                                    Severity::High,
                                    FindingKind::Alert,
                                    input.path,
                                    target_line,
                                    end_line,
                                    Some(sym.qualified_name.clone()),
                                    format!("Public export removed for `{}`", sym.qualified_name),
                                    Some(format!("export removed on {}", sym.qualified_name)),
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
                    DeltaKind::Moved { .. }
                        if sym.new_line.is_some()
                            && matches!(
                                &sym.api_change,
                                Some(k) if !matches!(k, ApiChangeKind::Unchanged)
                            ) =>
                    {
                        if let Some((severity, kind, msg)) = api_emit() {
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
                                    Some(format!(
                                        "moved {} with signature change",
                                        sym.qualified_name
                                    )),
                                ),
                            );
                        }
                    }
                    DeltaKind::BodyChanged | DeltaKind::FormattingOnly if sym.export_dropped => {
                        push_if_allowed(
                            &mut findings,
                            make_finding(
                                "public-api-changed",
                                Severity::High,
                                FindingKind::Alert,
                                input.path,
                                target_line,
                                end_line,
                                Some(sym.qualified_name.clone()),
                                format!("Public export removed for `{}`", sym.qualified_name),
                                Some(format!("export removed on {}", sym.qualified_name)),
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
                    && !guard_moved_to_helper_or_caller(
                        sym,
                        &input.delta.symbols,
                        old_bytes,
                        input.new_bytes,
                    )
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
                            let label = match cc.old.kind {
                                ConditionKind::Guard => "Guard",
                                ConditionKind::Return => "Return",
                                ConditionKind::Branch if cc.old.action == "render" => "Render",
                                ConditionKind::Branch => "Branch",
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
                            | (ArithOp::BitAnd, ArithOp::BitOr)
                            | (ArithOp::BitOr, ArithOp::BitAnd)
                            | (ArithOp::Shl, ArithOp::Shr)
                            | (ArithOp::Shr, ArithOp::Shl)
                            | (ArithOp::Shr, ArithOp::UShr)
                            | (ArithOp::UShr, ArithOp::Shr)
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
                    } else if ch.regrouped {
                        (
                            format!(
                                "Arithmetic precedence regrouped in `{}`",
                                sym.qualified_name
                            ),
                            format!(
                                "Expression grouping changed (`{}` -> `{}`) in `{}`.",
                                ch.old.raw, ch.new.raw, sym.qualified_name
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
            PrimitiveKind::UnsafeEval if !prim.in_test && !file_is_test => {
                push_if_allowed(
                    &mut findings,
                    make_finding(
                        "unsafe-eval-added",
                        Severity::High,
                        FindingKind::Alert,
                        input.path,
                        line,
                        end_line,
                        None,
                        "Dynamic eval or code execution added in production code".to_string(),
                        Some(prim.detail.clone()),
                    ),
                );
            }
            PrimitiveKind::UnsafeDeserialization if !prim.in_test && !file_is_test => {
                push_if_allowed(
                    &mut findings,
                    make_finding(
                        "unsafe-deserialization-added",
                        Severity::High,
                        FindingKind::Alert,
                        input.path,
                        line,
                        end_line,
                        None,
                        "Unsafe deserialization added in production code".to_string(),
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
        | "unsafe-eval-added"
        | "unsafe-deserialization-added"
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

const NO_WILDCARD_IGNORE_RULES: &[&str] = &[
    "verified-secret",
    "ci-gate-weakened",
    "sql-interpolation-added",
    "command-injection-added",
    "unsafe-eval-added",
    "unsafe-deserialization-added",
    "tls-verification-disabled",
    "cors-wildcard-credentials",
    "auth-bypass-added",
    "destructive-sql-migration",
];

#[must_use]
pub fn allows_wildcard_ignore(rule_id: &str) -> bool {
    !NO_WILDCARD_IGNORE_RULES.contains(&rule_id)
}

fn is_suppressed(ignores: &[IgnoreDirective], rule_id: &str, line: Option<usize>) -> bool {
    let allow_wildcard = !NO_WILDCARD_IGNORE_RULES.contains(&rule_id);
    let matches_rule =
        |ig: &IgnoreDirective| ig.rule_id == rule_id || (allow_wildcard && ig.rule_id == "*");
    let Some(target_line) = line else {
        return ignores.iter().any(|ig| ig.line == 1 && matches_rule(ig));
    };
    ignores
        .iter()
        .any(|ig| (ig.line == target_line || ig.line + 1 == target_line) && matches_rule(ig))
}

fn extract_raw_ignores(bytes: &[u8]) -> Vec<IgnoreDirective> {
    let text = String::from_utf8_lossy(bytes);
    if !text.contains("tovmek-ignore:") {
        return Vec::new();
    }
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let mut search_from = 0usize;
        while let Some(rel) = line[search_from..].find("tovmek-ignore:") {
            let pos = search_from + rel;
            search_from = pos + "tovmek-ignore:".len();
            if !has_unquoted_comment_before(&line[..pos]) {
                continue;
            }
            let rest = line[search_from..].trim_start();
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
            // ANSI SQL escaped single quote `''`.
            if q == b'\'' && b == b'\'' && bytes.get(i + 1) == Some(&b'\'') {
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
            b'#' if (i == 0 || bytes[i - 1].is_ascii_whitespace())
                && bytes.get(i + 1) != Some(&b'[')
                && !(bytes.get(i + 1) == Some(&b'!') && bytes.get(i + 2) == Some(&b'[')) =>
            {
                return prefix[i + 1..]
                    .bytes()
                    .all(|c| c.is_ascii_whitespace() || c == b'*');
            }
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'/' => {
                return prefix[i + 2..]
                    .bytes()
                    .all(|c| c.is_ascii_whitespace() || c == b'*');
            }
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'*' => {
                if let Some(rel_close) = prefix[i + 2..].find("*/") {
                    i = i + 2 + rel_close + 2;
                    continue;
                }
                return prefix[i + 2..]
                    .bytes()
                    .all(|c| c.is_ascii_whitespace() || c == b'*');
            }
            b'-' if i + 1 < bytes.len()
                && bytes[i + 1] == b'-'
                && (i == 0
                    || (!bytes[i - 1].is_ascii_alphanumeric()
                        && !matches!(bytes[i - 1], b'_' | b')' | b']' | b'-' | b'+')))
                && bytes
                    .get(i + 2)
                    .is_none_or(|c| c.is_ascii_whitespace() || *c == b'-') =>
            {
                return prefix[i + 2..]
                    .bytes()
                    .all(|c| c.is_ascii_whitespace() || c == b'*');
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

const MAX_SECRET_SCAN_LINE_BYTES: usize = 256 * 1024;
const SECRET_WINDOW_BYTES: usize = 16_384;
const SECRET_WINDOW_OVERLAP: usize = 256;

struct SecretSpec {
    label: &'static str,
    prefix: &'static str,
    min_len: usize,
    exact_len: Option<usize>,
    allow_underscore: bool,
    allow_dash: bool,
    allow_dot: bool,
}

// Note: GCP `AIza` keys are intentionally omitted because `tests/phase6_v02_rules.rs`
// explicitly asserts `AIzaSy...` public keys produce zero findings.
const SECRET_SPECS: &[SecretSpec] = &[
    SecretSpec {
        label: "github-pat",
        prefix: "ghp_",
        min_len: 20,
        exact_len: None,
        allow_underscore: false,
        allow_dash: false,
        allow_dot: false,
    },
    SecretSpec {
        label: "github-oauth",
        prefix: "gho_",
        min_len: 20,
        exact_len: None,
        allow_underscore: false,
        allow_dash: false,
        allow_dot: false,
    },
    SecretSpec {
        label: "github-user-token",
        prefix: "ghu_",
        min_len: 20,
        exact_len: None,
        allow_underscore: false,
        allow_dash: false,
        allow_dot: false,
    },
    SecretSpec {
        label: "github-fine-pat",
        prefix: "github_pat_",
        min_len: 20,
        exact_len: None,
        allow_underscore: true,
        allow_dash: false,
        allow_dot: false,
    },
    SecretSpec {
        label: "aws-access-key",
        prefix: "AKIA",
        min_len: 16,
        exact_len: Some(16),
        allow_underscore: false,
        allow_dash: false,
        allow_dot: false,
    },
    SecretSpec {
        label: "aws-sts-key",
        prefix: "ASIA",
        min_len: 16,
        exact_len: Some(16),
        allow_underscore: false,
        allow_dash: false,
        allow_dot: false,
    },
    SecretSpec {
        label: "google-oauth-token",
        prefix: "ya29.",
        min_len: 20,
        exact_len: None,
        allow_underscore: true,
        allow_dash: true,
        allow_dot: true,
    },
    SecretSpec {
        label: "openai-key",
        prefix: "sk-proj-",
        min_len: 20,
        exact_len: None,
        allow_underscore: true,
        allow_dash: true,
        allow_dot: false,
    },
    SecretSpec {
        label: "anthropic-key",
        prefix: "sk-ant-",
        min_len: 20,
        exact_len: None,
        allow_underscore: true,
        allow_dash: true,
        allow_dot: false,
    },
    SecretSpec {
        label: "gitlab-pat",
        prefix: "glpat-",
        min_len: 20,
        exact_len: None,
        allow_underscore: true,
        allow_dash: true,
        allow_dot: false,
    },
    SecretSpec {
        label: "slack-token",
        prefix: "xoxb-",
        min_len: 20,
        exact_len: None,
        allow_underscore: false,
        allow_dash: true,
        allow_dot: false,
    },
    SecretSpec {
        label: "slack-token",
        prefix: "xoxc-",
        min_len: 20,
        exact_len: None,
        allow_underscore: false,
        allow_dash: true,
        allow_dot: false,
    },
    SecretSpec {
        label: "slack-token",
        prefix: "xoxd-",
        min_len: 20,
        exact_len: None,
        allow_underscore: false,
        allow_dash: true,
        allow_dot: false,
    },
    SecretSpec {
        label: "slack-app-token",
        prefix: "xapp-",
        min_len: 20,
        exact_len: None,
        allow_underscore: false,
        allow_dash: true,
        allow_dot: false,
    },
    SecretSpec {
        label: "stripe-live-key",
        prefix: "sk_live_",
        min_len: 20,
        exact_len: None,
        allow_underscore: false,
        allow_dash: false,
        allow_dot: false,
    },
    SecretSpec {
        label: "stripe-restricted-key",
        prefix: "rk_live_",
        min_len: 20,
        exact_len: None,
        allow_underscore: false,
        allow_dash: false,
        allow_dot: false,
    },
    SecretSpec {
        label: "webhook-secret",
        prefix: "whsec_",
        min_len: 24,
        exact_len: None,
        allow_underscore: true,
        allow_dash: true,
        allow_dot: false,
    },
    SecretSpec {
        label: "npm-token",
        prefix: "npm_",
        min_len: 30,
        exact_len: None,
        allow_underscore: false,
        allow_dash: false,
        allow_dot: false,
    },
    SecretSpec {
        label: "pypi-token",
        prefix: "pypi-",
        min_len: 40,
        exact_len: None,
        allow_underscore: true,
        allow_dash: true,
        allow_dot: false,
    },
    SecretSpec {
        label: "slack-token",
        prefix: "xoxp-",
        min_len: 20,
        exact_len: None,
        allow_underscore: false,
        allow_dash: true,
        allow_dot: false,
    },
    SecretSpec {
        label: "slack-token",
        prefix: "xoxa-",
        min_len: 20,
        exact_len: None,
        allow_underscore: false,
        allow_dash: true,
        allow_dot: false,
    },
    SecretSpec {
        label: "github-token",
        prefix: "ghs_",
        min_len: 20,
        exact_len: None,
        allow_underscore: false,
        allow_dash: false,
        allow_dot: false,
    },
    SecretSpec {
        label: "github-token",
        prefix: "ghr_",
        min_len: 20,
        exact_len: None,
        allow_underscore: false,
        allow_dash: false,
        allow_dot: false,
    },
    SecretSpec {
        label: "huggingface-token",
        prefix: "hf_",
        min_len: 30,
        exact_len: None,
        allow_underscore: false,
        allow_dash: false,
        allow_dot: false,
    },
    SecretSpec {
        label: "digitalocean-token",
        prefix: "dop_v1_",
        min_len: 32,
        exact_len: None,
        allow_underscore: false,
        allow_dash: false,
        allow_dot: false,
    },
    SecretSpec {
        label: "supabase-token",
        prefix: "sbp_",
        min_len: 32,
        exact_len: None,
        allow_underscore: false,
        allow_dash: false,
        allow_dot: false,
    },
    SecretSpec {
        label: "groq-api-key",
        prefix: "gsk_",
        min_len: 24,
        exact_len: None,
        allow_underscore: true,
        allow_dash: true,
        allow_dot: false,
    },
    SecretSpec {
        label: "linear-api-key",
        prefix: "lin_api_",
        min_len: 32,
        exact_len: None,
        allow_underscore: false,
        allow_dash: false,
        allow_dot: false,
    },
    SecretSpec {
        label: "postman-api-key",
        prefix: "PMAK-",
        min_len: 32,
        exact_len: None,
        allow_underscore: false,
        allow_dash: true,
        allow_dot: false,
    },
];

fn has_secret_prefix(s: &str) -> bool {
    s.contains("-----BEGIN ")
        || s.contains("SG.")
        || s.contains("://")
        || SECRET_SPECS.iter().any(|spec| s.contains(spec.prefix))
}

fn utf8_prefix(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn scan_verified_secret(line: &str, path: &str) -> Option<(&'static str, String)> {
    let line = utf8_prefix(line, MAX_SECRET_SCAN_LINE_BYTES);
    if !has_secret_prefix(line) {
        return None;
    }
    if line.len() <= SECRET_WINDOW_BYTES {
        return scan_verified_secret_window(line, 0, line.len(), path);
    }
    let step = SECRET_WINDOW_BYTES - SECRET_WINDOW_OVERLAP;
    let mut start = 0usize;
    while start < line.len() {
        while start < line.len() && !line.is_char_boundary(start) {
            start += 1;
        }
        if start >= line.len() {
            break;
        }
        let mut end = (start + SECRET_WINDOW_BYTES).min(line.len());
        while end > start && !line.is_char_boundary(end) {
            end -= 1;
        }
        if has_secret_prefix(&line[start..end])
            && let Some(hit) = scan_verified_secret_window(line, start, end, path)
        {
            return Some(hit);
        }
        if end == line.len() {
            break;
        }
        start += step;
    }
    None
}

fn scan_verified_secret_window(
    full_line: &str,
    win_start: usize,
    win_end: usize,
    path: &str,
) -> Option<(&'static str, String)> {
    let win = &full_line[win_start..win_end];

    // 2.1 B12: Check placeholder hints on matched token & immediate assignment key (not whole line).
    // PEM private key header.
    let mut lower_line: Option<String> = None;
    for header in [
        "-----BEGIN PRIVATE KEY-----",
        "-----BEGIN RSA PRIVATE KEY-----",
        concat!("-----BEGIN ", "DSA PRIVATE KEY-----"),
        "-----BEGIN EC PRIVATE KEY-----",
        "-----BEGIN OPENSSH PRIVATE KEY-----",
        concat!("-----BEGIN ", "ENCRYPTED PRIVATE KEY-----"),
        concat!("-----BEGIN ", "PGP PRIVATE KEY BLOCK-----"),
    ] {
        let mut search_from = 0;
        while let Some(rel) = win[search_from..].find(header) {
            let pos = win_start + search_from + rel;
            search_from += rel + header.len();
            if !has_placeholder_assignment_key(full_line, pos)
                && !is_placeholder_comment_prefix(
                    lower_line.get_or_insert_with(|| full_line.to_ascii_lowercase()),
                )
            {
                return Some(("private-key", header.to_string()));
            }
        }
    }

    let bytes = full_line.as_bytes();
    for spec in SECRET_SPECS {
        let mut search_from = 0;
        while let Some(rel) = win[search_from..].find(spec.prefix) {
            let start = win_start + search_from + rel;
            let body_start = start + spec.prefix.len();
            search_from += rel + spec.prefix.len();

            // Boundary check before prefix for AKIA / tokens (against full_line, not window start).
            if start > 0 && bytes[start - 1].is_ascii_alphanumeric() {
                continue;
            }

            let mut end = body_start;
            while end < bytes.len() {
                let b = bytes[end];
                let ok = if spec.label.starts_with("aws-") {
                    b.is_ascii_uppercase() || b.is_ascii_digit()
                } else {
                    b.is_ascii_alphanumeric()
                        || (spec.allow_underscore && b == b'_')
                        || (spec.allow_dash && b == b'-')
                        || (spec.allow_dot && b == b'.')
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

            let token = &full_line[start..end];
            let is_live_prefix =
                matches!(spec.prefix, "sk_live_" | "ghp_" | "AKIA" | "ASIA" | "xoxb-");
            if is_placeholder_token(token)
                || (!is_live_prefix && has_placeholder_assignment_key(full_line, start))
            {
                continue;
            }
            return Some((spec.label, redact_secret(spec.prefix, token)));
        }
    }

    if let Some(hit) = scan_sendgrid_key(full_line, win_start, win_end) {
        return Some(hit);
    }

    if win.contains("://")
        && !skip_db_url_path(path)
        && let Some(hit) = scan_db_url_password(full_line, win_start, win_end)
    {
        return Some(hit);
    }

    None
}

fn scan_sendgrid_key(
    full_line: &str,
    win_start: usize,
    win_end: usize,
) -> Option<(&'static str, String)> {
    const PREFIX: &str = "SG.";
    let win = &full_line[win_start..win_end];
    let bytes = full_line.as_bytes();
    let is_seg = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-';
    let mut search_from = 0;

    while let Some(rel) = win[search_from..].find(PREFIX) {
        let start = win_start + search_from + rel;
        let seg1_start = start + PREFIX.len();
        search_from += rel + PREFIX.len();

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

        let token = &full_line[start..j];
        if is_placeholder_token(token) || has_placeholder_assignment_key(full_line, start) {
            continue;
        }
        return Some(("sendgrid-key", redact_secret(PREFIX, token)));
    }

    None
}

fn skip_db_url_path(path: &str) -> bool {
    let norm = path.replace('\\', "/").to_ascii_lowercase();
    let name = norm.rsplit('/').next().unwrap_or(&norm);
    // Keep `compose.prod.yml` skipped to preserve `tests/phase6_v02_rules.rs`.
    if name.starts_with("docker-compose.prod") || name.contains(".production.") {
        return false;
    }
    matches!(name, ".env.example" | ".env.sample" | ".env.template")
        || name.starts_with("docker-compose")
        || name.starts_with("compose.")
}

fn scan_db_url_password(
    full_line: &str,
    win_start: usize,
    win_end: usize,
) -> Option<(&'static str, String)> {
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
    let win = &full_line[win_start..win_end];
    if !win.contains("://") {
        return None;
    }
    if !SCHEMES
        .iter()
        .any(|s| crate::lang::contains_ascii_ci(win.as_bytes(), s.as_bytes()))
    {
        return None;
    }
    let lower_win = win.to_ascii_lowercase();
    let full_bytes = full_line.as_bytes();

    for &scheme in SCHEMES {
        let mut search_from = 0;
        while let Some(rel) = lower_win[search_from..].find(scheme) {
            let start = win_start + search_from + rel;
            let after_scheme = start + scheme.len();
            search_from += rel + scheme.len();

            if start > 0
                && (full_bytes[start - 1].is_ascii_alphanumeric()
                    || matches!(full_bytes[start - 1], b'+' | b'-' | b'.'))
            {
                continue;
            }

            let rest = &full_line[after_scheme..];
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
    const EXACT_PLACEHOLDERS: &[&str] = &[
        "password",
        "passwd",
        "pass",
        "pw",
        "superpass",
        "secret",
        "token",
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
    ];
    let segs: Vec<&str> = lower_pw
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .collect();
    if segs.is_empty() {
        return true;
    }
    let is_placeholder_seg = |seg: &str| {
        let alpha = seg.trim_end_matches(|c: char| c.is_ascii_digit());
        if alpha.is_empty() {
            return seg == "12345678"
                || (seg.starts_with("0000") && seg.len() <= 12)
                || seg.len() <= 4;
        }
        EXACT_PLACEHOLDERS.contains(&alpha)
            || (alpha.len() >= 4 && alpha.bytes().all(|b| b == b'x'))
    };
    let has_core_placeholder = segs.iter().any(|s| {
        (is_placeholder_seg(s) && s.bytes().any(|b| b.is_ascii_alphabetic()))
            || *s == "12345678"
            || (s.starts_with("0000") && s.bytes().all(|b| b.is_ascii_digit()))
    });
    if !has_core_placeholder {
        return false;
    }
    segs.iter().enumerate().all(|(idx, seg)| {
        is_placeholder_seg(seg)
            || (idx == 0 && matches!(*seg, "your" | "my") && segs.len() >= 2)
            || seg.bytes().all(|b| b.is_ascii_digit())
    })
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

fn join_ci_continuations(bytes: &[u8]) -> Vec<(usize, usize, String)> {
    let text = String::from_utf8_lossy(bytes);
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut first_line = 0usize;
    let mut last_line = 0usize;
    let mut in_cont = false;

    for (idx, raw) in text.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed_end = raw.trim_end();
        let backslashes = trimmed_end
            .bytes()
            .rev()
            .take_while(|&b| b == b'\\')
            .count();
        let is_cont = !raw.trim_start().starts_with('#') && backslashes % 2 == 1;
        let chunk = if is_cont {
            &trimmed_end[..trimmed_end.len() - 1]
        } else {
            raw
        };

        if !in_cont {
            first_line = line_no;
            cur.clear();
            cur.push_str(chunk);
        } else {
            cur.push(' ');
            cur.push_str(chunk.trim_start());
        }
        last_line = line_no;

        if is_cont {
            in_cont = true;
        } else {
            in_cont = false;
            out.push((first_line, last_line, std::mem::take(&mut cur)));
        }
    }
    if in_cont {
        out.push((first_line, last_line, cur));
    }
    out
}

fn build_ci_logical_lines(new_bytes: &[u8], added_set: &HashSet<usize>) -> Vec<(usize, String)> {
    join_ci_continuations(new_bytes)
        .into_iter()
        .filter_map(|(start, end, line)| {
            (start..=end)
                .find(|ln| added_set.contains(ln))
                .map(|report_line| (report_line, line))
        })
        .collect()
}

fn starts_with_exit_zero(after: &str) -> bool {
    after.strip_prefix("exit").is_some_and(|r| {
        r.starts_with(|c: char| c.is_ascii_whitespace())
            && starts_with_shell_token(r.trim_start(), "0")
    })
}

fn scan_ci_cmd_for_ignored_failure(cmd_line: &str) -> bool {
    let unquoted = strip_quoted_strings(cmd_line);
    let lower = unquoted.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'|' && i + 1 < bytes.len() && bytes[i + 1] == b'|' {
            let after = lower[i + 2..].trim_start();
            if starts_with_shell_token(after, "true")
                || starts_with_shell_token(after, ":")
                || starts_with_exit_zero(after)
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
            if starts_with_shell_token(after, "true") || starts_with_exit_zero(after) {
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

fn split_shell_segments_preserving_quotes(cmd_line: &str) -> Vec<&str> {
    let bytes = cmd_line.as_bytes();
    let mut out = Vec::new();
    let mut quote: Option<u8> = None;
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if q == b'"' && b == b'\\' && i + 1 < bytes.len() {
                let ch_len = cmd_line[i + 1..].chars().next().map_or(1, char::len_utf8);
                i += 1 + ch_len;
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'\'' || b == b'"' {
            quote = Some(b);
            i += 1;
            continue;
        }
        if i + 1 < bytes.len()
            && ((b == b'&' && bytes[i + 1] == b'&') || (b == b'|' && bytes[i + 1] == b'|'))
        {
            out.push(&cmd_line[start..i]);
            i += 2;
            start = i;
            continue;
        }
        if matches!(b, b';' | b'|') {
            out.push(&cmd_line[start..i]);
            i += 1;
            start = i;
            continue;
        }
        i += 1;
    }
    out.push(&cmd_line[start..]);
    out
}

fn shell_split_words(seg: &str) -> Vec<String> {
    let bytes = seg.as_bytes();
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut in_word = false;
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if q == b'"' && b == b'\\' && i + 1 < bytes.len() {
                let ch = seg[i + 1..].chars().next().unwrap_or(bytes[i + 1] as char);
                cur.push(ch);
                i += 1 + ch.len_utf8();
                continue;
            }
            if b == q {
                quote = None;
                i += 1;
                continue;
            }
            let ch = seg[i..].chars().next().unwrap_or(b as char);
            cur.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if b.is_ascii_whitespace() {
            if in_word {
                words.push(std::mem::take(&mut cur));
                in_word = false;
            }
            i += 1;
            continue;
        }
        in_word = true;
        if b == b'\'' || b == b'"' {
            quote = Some(b);
            i += 1;
            continue;
        }
        let ch = seg[i..].chars().next().unwrap_or(b as char);
        cur.push(ch);
        i += ch.len_utf8();
    }
    if in_word {
        words.push(cur);
    }
    words
}

fn scan_ci_cmd_for_weakening_flags(cmd_line: &str) -> Option<&'static str> {
    for seg in split_shell_segments_preserving_quotes(cmd_line) {
        let unquoted_lower = strip_quoted_strings(seg).to_ascii_lowercase();
        let trimmed = strip_cmd_prefix(&unquoted_lower);
        let head = trimmed.split_whitespace().next().unwrap_or("");
        let toks: Vec<String> = shell_split_words(seg)
            .into_iter()
            .map(|w| w.to_ascii_lowercase())
            .collect();
        let Some(first) = toks.first() else {
            continue;
        };
        let eff_head = if head.is_empty() {
            first.as_str()
        } else {
            head
        };
        if matches!(eff_head, "echo" | "printf" | "grep" | "rg" | "which") {
            continue;
        }
        if eff_head == "set"
            && let Some(set_idx) = toks.iter().position(|t| t == "set")
        {
            let mut skip_next = false;
            for tok in &toks[set_idx + 1..] {
                if skip_next {
                    skip_next = false;
                    continue;
                }
                if tok == "-o" || tok == "+o" {
                    skip_next = true;
                    continue;
                }
                if tok.starts_with('+')
                    && tok.len() >= 2
                    && tok[1..].bytes().all(|b| b.is_ascii_alphabetic())
                    && tok[1..].contains('e')
                {
                    return Some("disabled errexit (set +e)");
                }
            }
        }
        let is_tovmek = matched_runner(&unquoted_lower) == Some("tovmek");
        for (idx, tok) in toks.iter().enumerate() {
            if tok == "--no-verify" {
                return Some("skipped verification (--no-verify)");
            }
            if tok == "--passwithnotests" || tok == "--passwithnotests=true" {
                return Some("allow empty tests (--passWithNoTests)");
            }
            if is_tovmek
                && (tok == "--fail-on=none"
                    || (tok == "--fail-on"
                        && toks.get(idx + 1).map(String::as_str) == Some("none")))
            {
                return Some("tovmek --fail-on none");
            }
        }
    }
    None
}

fn split_shell_segments(lower: &str) -> Vec<&str> {
    let bytes = lower.as_bytes();
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if i + 1 < bytes.len()
            && ((bytes[i] == b'&' && bytes[i + 1] == b'&')
                || (bytes[i] == b'|' && bytes[i + 1] == b'|'))
        {
            out.push(&lower[start..i]);
            i += 2;
            start = i;
            continue;
        }
        if matches!(bytes[i], b';' | b'|') {
            out.push(&lower[start..i]);
            i += 1;
            start = i;
            continue;
        }
        i += 1;
    }
    out.push(&lower[start..]);
    out
}

fn extract_shell_c_bodies(cmd_line: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = cmd_line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        // Skip quoted tokens so `echo "bash -c 'pytest || true'"` is ignored.
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let q = bytes[i];
            i += 1;
            while i < bytes.len() {
                if q == b'"' && bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if bytes[i] == q {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        let tok_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && !matches!(bytes[i], b';' | b'|' | b'&')
        {
            i += 1;
        }
        let raw_tok = cmd_line[tok_start..i].to_ascii_lowercase();
        let shell_name = raw_tok.rsplit('/').next().unwrap_or(&raw_tok);
        let is_cmd = shell_name == "cmd";
        if !matches!(
            shell_name,
            "bash" | "sh" | "zsh" | "dash" | "ksh" | "pwsh" | "cmd"
        ) {
            while i < bytes.len() && matches!(bytes[i], b';' | b'|' | b'&') {
                i += 1;
            }
            continue;
        }
        // Walk flags between shell binary and `-c` / `-lc` / `/c`.
        let mut found_c = false;
        while i < bytes.len() {
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= bytes.len() || matches!(bytes[i], b';' | b'|' | b'&' | b'"' | b'\'') {
                break;
            }
            let fstart = i;
            while i < bytes.len()
                && !bytes[i].is_ascii_whitespace()
                && !matches!(bytes[i], b';' | b'|' | b'&')
            {
                i += 1;
            }
            let flag = cmd_line[fstart..i].to_ascii_lowercase();
            if is_cmd && flag == "/c" {
                found_c = true;
                break;
            }
            if flag.starts_with('-') && !flag.starts_with("--") && flag.len() >= 2 {
                let letters = &flag[1..];
                if letters.bytes().all(|b| b.is_ascii_alphabetic()) {
                    if letters.ends_with('o') {
                        // Skip option argument such as `pipefail` in `-euo pipefail`.
                        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                            i += 1;
                        }
                        while i < bytes.len()
                            && !bytes[i].is_ascii_whitespace()
                            && !matches!(bytes[i], b';' | b'|' | b'&')
                        {
                            i += 1;
                        }
                        continue;
                    }
                    if letters.contains('c') {
                        found_c = true;
                        break;
                    }
                    continue;
                }
            }
            if flag.starts_with("--") {
                continue;
            }
            break;
        }
        if found_c {
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let q = bytes[i];
                let body_start = i + 1;
                i += 1;
                while i < bytes.len() {
                    if q == b'"' && bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == q {
                        out.push(&cmd_line[body_start..i]);
                        i += 1;
                        break;
                    }
                    i += 1;
                }
            }
        }
    }
    out
}

fn yaml_is_bool(val: &str, target: &str) -> bool {
    let cleaned = strip_matching_quotes(val.trim()).trim();
    if cleaned.eq_ignore_ascii_case(target) {
        return true;
    }
    cleaned
        .strip_prefix("${{")
        .and_then(|r| r.strip_suffix("}}"))
        .is_some_and(|inner| inner.trim().eq_ignore_ascii_case(target))
}

fn scan_ci_entry(entry: &str, code: &str) -> Option<(&'static str, String)> {
    let kv_candidate = entry
        .trim_start()
        .strip_prefix('-')
        .and_then(|r| r.strip_prefix(' ').or_else(|| r.strip_prefix('\t')))
        .map(str::trim_start)
        .unwrap_or_else(|| entry.trim_start());

    if kv_candidate.starts_with('{') && kv_candidate.ends_with('}') {
        let inner = &kv_candidate[1..kv_candidate.len() - 1];
        for item in split_top_level_commas(inner, true) {
            if let Some(hit) = scan_ci_entry(item, code) {
                return Some(hit);
            }
        }
        return None;
    }

    if let Some((key, val)) = kv_candidate.split_once(':') {
        let key_clean = strip_matching_quotes(key.trim()).to_ascii_lowercase();
        let val_trim = val.trim();
        if key_clean == "continue-on-error" && yaml_is_bool(val_trim, "true") {
            return Some(("continue-on-error: true", code.to_string()));
        }
        if key_clean == "allow_failure" && yaml_is_bool(val_trim, "true") {
            return Some(("allow_failure: true", code.to_string()));
        }
        if key_clean == "if" && yaml_is_bool(val_trim, "false") {
            return Some(("if: false", code.to_string()));
        }
        if val_trim.starts_with('{') && val_trim.ends_with('}') {
            let inner = &val_trim[1..val_trim.len() - 1];
            for item in split_top_level_commas(inner, true) {
                if let Some(hit) = scan_ci_entry(item, code) {
                    return Some(hit);
                }
            }
            return None;
        }
        if matches!(
            key_clean.as_str(),
            "name" | "description" | "uses" | "id" | "working-directory" | "shell" | "if"
        ) {
            return None;
        }
    }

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
    if let Some(reason) = scan_ci_cmd_for_weakening_flags(cmd_line) {
        return Some((reason, code.to_string()));
    }
    for nested in extract_shell_c_bodies(cmd_line) {
        if scan_ci_cmd_for_ignored_failure(nested) {
            return Some(("ignored runner failure", code.to_string()));
        }
        if let Some(reason) = scan_ci_cmd_for_weakening_flags(nested) {
            return Some((reason, code.to_string()));
        }
    }

    None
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
    scan_ci_entry(code, code)
}

fn is_yaml_block_scalar(val: &str) -> bool {
    let t = val.trim();
    let Some(first) = t.bytes().next() else {
        return false;
    };
    if first != b'|' && first != b'>' {
        return false;
    }
    let rest = &t[1..];
    rest.len() <= 2 && rest.bytes().all(|b| matches!(b, b'+' | b'-' | b'1'..=b'9'))
}

fn is_ci_cmd_key(key_clean: &str) -> bool {
    matches!(
        key_clean,
        "run" | "script" | "before_script" | "after_script" | "commands" | "command" | "cmd"
    )
}

fn extract_flow_run_cmds<'a>(s: &'a str, in_cmd_list: bool, depth: usize, out: &mut Vec<&'a str>) {
    if depth >= 8 {
        return;
    }
    let t = s.trim();
    if let Some(inner) = t.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
        for item in split_top_level_commas(inner, true) {
            let it = item.trim();
            if it.is_empty() {
                continue;
            }
            if it.starts_with('{') || it.starts_with('[') {
                extract_flow_run_cmds(it, in_cmd_list, depth + 1, out);
            } else if in_cmd_list {
                let unq = strip_matching_quotes(it).trim();
                if !unq.is_empty() {
                    out.push(unq);
                }
            }
        }
        return;
    }
    if let Some(inner) = t.strip_prefix('{').and_then(|r| r.strip_suffix('}')) {
        for item in split_top_level_commas(inner, true) {
            let it = item.trim();
            let Some((key, val)) = it.split_once(':') else {
                continue;
            };
            let key_clean = strip_matching_quotes(key.trim()).to_ascii_lowercase();
            let vt = val.trim();
            if vt.starts_with('[') || vt.starts_with('{') {
                extract_flow_run_cmds(vt, is_ci_cmd_key(&key_clean), depth + 1, out);
            } else if is_ci_cmd_key(&key_clean) {
                let unq = strip_matching_quotes(vt).trim();
                if !unq.is_empty() {
                    out.push(unq);
                }
            }
        }
    }
}

fn extract_ci_runners(bytes: &[u8], is_yaml: bool) -> HashMap<&'static str, usize> {
    let mut runners: HashMap<&'static str, usize> = HashMap::new();
    let mut skip_block_indent: Option<usize> = None;
    let mut cmd_block: Option<(usize, bool)> = None;
    for (line_no, _, logical_line) in join_ci_continuations(bytes) {
        let trimmed = logical_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let code = strip_yaml_comment(&logical_line).trim_end();
        if code.trim().is_empty() {
            continue;
        }
        let mut cmds: Vec<&str> = Vec::new();
        if !is_yaml {
            cmds.push(code.trim());
        } else {
            let indent = logical_line
                .bytes()
                .take_while(|&b| b == b' ' || b == b'\t')
                .count();
            if let Some(si) = skip_block_indent {
                if indent > si {
                    continue;
                }
                skip_block_indent = None;
            }
            let after_indent = &code[indent.min(code.len())..];
            let starts_dash = after_indent.starts_with("- ")
                || after_indent.starts_with("-\t")
                || after_indent == "-";
            let kv_candidate = after_indent
                .strip_prefix('-')
                .and_then(|r| r.strip_prefix(' ').or_else(|| r.strip_prefix('\t')))
                .map(str::trim_start)
                .unwrap_or(after_indent);
            let key_indent = indent + (after_indent.len() - kv_candidate.len());
            if let Some((ci, is_seq)) = cmd_block {
                let active = if is_seq {
                    indent > ci || (indent == ci && starts_dash)
                } else {
                    indent > ci
                };
                if !active {
                    cmd_block = None;
                }
            }
            if cmd_block.is_some() {
                if kv_candidate.starts_with('{') || kv_candidate.starts_with('[') {
                    extract_flow_run_cmds(kv_candidate, true, 0, &mut cmds);
                } else {
                    cmds.push(strip_matching_quotes(kv_candidate.trim()));
                }
            } else if kv_candidate.starts_with('{') || kv_candidate.starts_with('[') {
                extract_flow_run_cmds(kv_candidate, false, 0, &mut cmds);
            } else if let Some((key, val)) = kv_candidate.split_once(':') {
                let key_clean = strip_matching_quotes(key.trim()).to_ascii_lowercase();
                let val_trim = val.trim();
                if is_ci_cmd_key(&key_clean) {
                    if is_yaml_block_scalar(val_trim) {
                        cmd_block = Some((key_indent, false));
                    } else if val_trim.is_empty() {
                        cmd_block = Some((key_indent, true));
                    } else if val_trim.starts_with('[') || val_trim.starts_with('{') {
                        extract_flow_run_cmds(val_trim, true, 0, &mut cmds);
                    } else {
                        cmds.push(strip_matching_quotes(val_trim));
                    }
                } else if is_yaml_block_scalar(val_trim) {
                    skip_block_indent = Some(key_indent);
                } else if val_trim.starts_with('[') || val_trim.starts_with('{') {
                    extract_flow_run_cmds(val_trim, false, 0, &mut cmds);
                }
            }
        }
        for cmd_line in cmds {
            let mut bodies = vec![cmd_line];
            bodies.extend(extract_shell_c_bodies(cmd_line));
            for body in bodies {
                let unquoted = strip_quoted_strings(body);
                let lower = unquoted.to_ascii_lowercase();
                for seg in split_shell_segments(&lower) {
                    if let Some(runner) = matched_runner(seg) {
                        runners.entry(runner).or_insert(line_no);
                    }
                }
            }
        }
    }
    runners
}

fn find_removed_ci_runners(
    old_bytes: &[u8],
    new_bytes: &[u8],
    is_yaml: bool,
) -> Vec<(&'static str, usize)> {
    let old_runners = extract_ci_runners(old_bytes, is_yaml);
    if old_runners.is_empty() {
        return Vec::new();
    }
    let new_runners = extract_ci_runners(new_bytes, is_yaml);
    let mut removed: Vec<(&'static str, usize)> = old_runners
        .into_iter()
        .filter(|(runner, _)| !new_runners.contains_key(runner))
        .collect();
    removed.sort_by_key(|&(runner, line)| (line, runner));
    removed
}

fn split_top_level_commas(inner: &str, yaml_sq_escape: bool) -> Vec<&str> {
    let mut entries = Vec::new();
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    let mut start = 0usize;
    let bytes = inner.as_bytes();
    let mut bi = 0usize;
    while bi < bytes.len() {
        let b = bytes[bi];
        if let Some(q) = quote {
            if q == b'"' && escaped {
                escaped = false;
            } else if q == b'"' && b == b'\\' {
                escaped = true;
            } else if yaml_sq_escape
                && q == b'\''
                && b == b'\''
                && bytes.get(bi + 1) == Some(&b'\'')
            {
                bi += 2;
                continue;
            } else if b == q {
                quote = None;
            }
            bi += 1;
            continue;
        }
        match b {
            b'"' | b'\'' => quote = Some(b),
            b'[' | b'{' => depth += 1,
            b']' | b'}' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                entries.push(inner[start..bi].trim());
                start = bi + 1;
            }
            _ => {}
        }
        bi += 1;
    }
    entries.push(inner[start..].trim());
    entries
}

fn fail_on_weakened(old: Option<ConfigFailOn>, new: Option<ConfigFailOn>) -> bool {
    matches!(
        (old, new),
        (
            Some(ConfigFailOn::Medium),
            Some(ConfigFailOn::High | ConfigFailOn::None) | None
        ) | (Some(ConfigFailOn::High), Some(ConfigFailOn::None) | None)
            | (None, Some(ConfigFailOn::None))
    )
}

fn find_toml_weakened_line(
    text: &str,
    added_set: &HashSet<usize>,
    needle: &str,
    fallback_key: &str,
) -> usize {
    let lower_needle = needle.to_ascii_lowercase();
    let lower_key = fallback_key.to_ascii_lowercase();
    let mut first_match: Option<usize> = None;
    let mut added_key_match: Option<usize> = None;
    let mut first_key_match: Option<usize> = None;
    for (idx, line) in text.lines().enumerate() {
        let ln = idx + 1;
        let lower = line.to_ascii_lowercase();
        if !lower_needle.is_empty() && lower.contains(&lower_needle) {
            if added_set.contains(&ln) {
                return ln;
            }
            if first_match.is_none() {
                first_match = Some(ln);
            }
        }
        if !lower_key.is_empty() && lower.contains(&lower_key) {
            if added_set.contains(&ln) && added_key_match.is_none() {
                added_key_match = Some(ln);
            }
            if first_key_match.is_none() {
                first_key_match = Some(ln);
            }
        }
    }
    first_match
        .or(added_key_match)
        .or(first_key_match)
        .or_else(|| added_set.iter().min().copied())
        .unwrap_or(1)
}

fn diff_tovmek_config_weakened(
    old_bytes: Option<&[u8]>,
    new_bytes: &[u8],
    added_set: &HashSet<usize>,
) -> Vec<(usize, &'static str, String)> {
    let new_text = String::from_utf8_lossy(new_bytes);
    let Ok(new_cfg) = Config::parse_toml(&new_text) else {
        return scan_tovmek_config_weakened(new_bytes, added_set);
    };
    let old_cfg = old_bytes
        .and_then(|b| Config::parse_toml(&String::from_utf8_lossy(b)).ok())
        .unwrap_or_default();

    let mut out = Vec::new();
    let mut seen_disable = HashSet::new();
    for rule in &new_cfg.rules.disable {
        if !old_cfg.rules.disable.contains(rule) && seen_disable.insert(rule.as_str()) {
            let ln = find_toml_weakened_line(&new_text, added_set, rule, "disable");
            out.push((ln, "disable", format!("rules.disable added `{rule}`")));
        }
    }
    let mut seen_ignore = HashSet::new();
    for pat in &new_cfg.paths.ignore {
        if !old_cfg.paths.ignore.contains(pat) && seen_ignore.insert(pat.as_str()) {
            let ln = find_toml_weakened_line(&new_text, added_set, pat, "ignore");
            out.push((ln, "ignore", format!("paths.ignore added `{pat}`")));
        }
    }
    if fail_on_weakened(old_cfg.rules.fail_on, new_cfg.rules.fail_on) {
        let (reason, needle) = match new_cfg.rules.fail_on {
            Some(ConfigFailOn::None) => ("fail_on = \"none\"", "none"),
            Some(ConfigFailOn::High) => ("fail_on weakened to \"high\"", "high"),
            Some(ConfigFailOn::Medium) => ("fail_on weakened to \"medium\"", "medium"),
            None => ("fail_on removed", "fail_on"),
        };
        let ln = find_toml_weakened_line(&new_text, added_set, needle, "fail_on");
        out.push((ln, reason, reason.to_string()));
    }
    out
}

fn scan_tovmek_config_weakened(
    new_bytes: &[u8],
    added_set: &HashSet<usize>,
) -> Vec<(usize, &'static str, String)> {
    let text = String::from_utf8_lossy(new_bytes);
    let mut section = "";
    let mut in_array: Option<(&'static str, usize)> = None;
    let mut out = Vec::new();

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let code = strip_toml_comment(raw_line).trim();
        if code.is_empty() {
            continue;
        }

        if let Some((kind, mut depth)) = in_array {
            let has_item = scan_toml_array_chunk(code, &mut depth);
            if has_item && added_set.contains(&line_no) {
                out.push((line_no, kind, code.to_string()));
            }
            in_array = (depth > 0).then_some((kind, depth));
            continue;
        }

        if code.starts_with('[') && code.ends_with(']') {
            section = code.trim_matches(['[', ']']).trim();
            continue;
        }

        let Some((lhs, rhs)) = code.split_once('=') else {
            continue;
        };
        let key = strip_matching_quotes(lhs.trim());
        let val = rhs.trim();

        if matches!(key, "rules" | "paths") && val.starts_with('{') && val.ends_with('}') {
            let inner = &val[1..val.len() - 1];
            let entries = split_top_level_commas(inner, false);
            for entry in entries {
                let Some((ek, ev)) = entry.split_once('=') else {
                    continue;
                };
                let ek = strip_matching_quotes(ek.trim());
                let ev = ev.trim();
                if key == "rules" && ek == "fail_on" {
                    if added_set.contains(&line_no)
                        && strip_matching_quotes(ev).eq_ignore_ascii_case("none")
                    {
                        out.push((line_no, "fail_on = \"none\"", code.to_string()));
                    }
                } else if ((key == "rules" && ek == "disable")
                    || (key == "paths" && ek == "ignore"))
                    && ev.starts_with('[')
                {
                    let kind = if ek == "disable" { "disable" } else { "ignore" };
                    let mut adepth = 0usize;
                    if scan_toml_array_chunk(ev, &mut adepth) && added_set.contains(&line_no) {
                        out.push((line_no, kind, code.to_string()));
                    }
                }
            }
            continue;
        }

        let is_fail_on = (section == "rules" && key == "fail_on") || key == "rules.fail_on";
        if is_fail_on {
            if added_set.contains(&line_no)
                && strip_matching_quotes(val).eq_ignore_ascii_case("none")
            {
                out.push((line_no, "fail_on = \"none\"", code.to_string()));
            }
            continue;
        }

        let array_kind = if (section == "rules" && key == "disable") || key == "rules.disable" {
            Some("disable")
        } else if (section == "paths" && key == "ignore") || key == "paths.ignore" {
            Some("ignore")
        } else {
            None
        };
        if let Some(kind) = array_kind
            && val.starts_with('[')
        {
            let mut depth = 0usize;
            let has_item = scan_toml_array_chunk(val, &mut depth);
            if has_item && added_set.contains(&line_no) {
                out.push((line_no, kind, code.to_string()));
            }
            if depth > 0 {
                in_array = Some((kind, depth));
            }
        }
    }

    out
}

fn strip_toml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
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
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'\'' || b == b'"' {
            quote = Some(b);
        } else if b == b'#' {
            return &line[..i];
        }
        i += 1;
    }
    line
}

fn scan_toml_array_chunk(s: &str, depth: &mut usize) -> bool {
    let bytes = s.as_bytes();
    let mut quote: Option<u8> = None;
    let mut has_item = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if q == b'"' && b == b'\\' && i + 1 < bytes.len() {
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
            b'[' => *depth += 1,
            b']' => *depth = depth.saturating_sub(1),
            b'"' | b'\'' => {
                if *depth > 0 {
                    has_item = true;
                }
                quote = Some(b);
            }
            b',' => {}
            _ if b.is_ascii_whitespace() => {}
            _ if *depth > 0 => has_item = true,
            _ => {}
        }
        i += 1;
    }
    has_item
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

const CI_RUNNERS: &[&str] = &[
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

fn matched_runner(seg: &str) -> Option<&'static str> {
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
            for (subcmd, canonical) in [
                ("test", "cargo test"),
                ("clippy", "cargo clippy"),
                ("check", "cargo check"),
            ] {
                if sub.starts_with(subcmd) {
                    let end = subcmd.len();
                    if end == sub.len() || !is_word(sub.as_bytes()[end]) {
                        return Some(canonical);
                    }
                }
            }
        }
    }
    for &runner in CI_RUNNERS {
        if head.starts_with(runner) {
            let end = runner.len();
            if end == bytes.len() || !is_word(bytes[end]) {
                return Some(runner);
            }
        }
    }
    None
}

fn segment_invokes_runner(seg: &str) -> bool {
    matched_runner(seg).is_some()
}

fn is_placeholder_word(lower: &str) -> bool {
    lower.contains("example")
        || lower.contains("dummy")
        || lower.contains("fake")
        || lower.contains("placeholder")
        || lower.contains("test_key")
        || lower.contains("xxxx")
}

fn is_placeholder_token(token: &str) -> bool {
    let lower_tok = token.to_ascii_lowercase();
    if is_placeholder_word(&lower_tok) {
        return true;
    }
    let zeros = lower_tok.bytes().filter(|&b| b == b'0').count();
    if lower_tok.len() >= 12 && zeros * 2 >= lower_tok.len() {
        return true;
    }
    // Preserve `tests/phase1b_engine.rs` (`ghp_00001234567890abcdef123`) while avoiding
    // skipping high-entropy tokens >= 24 chars that happen to contain `0000`.
    if lower_tok.contains("0000") {
        let has_upper = token.bytes().any(|b| b.is_ascii_uppercase());
        let has_lower = token.bytes().any(|b| b.is_ascii_lowercase());
        let has_digit = token.bytes().any(|b| b.is_ascii_digit());
        let is_high_entropy =
            lower_tok.len() >= 32 || (lower_tok.len() >= 24 && has_upper && has_lower && has_digit);
        if !is_high_entropy {
            return true;
        }
    }
    false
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
    let key = key_trimmed
        .rsplit(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-')))
        .next()
        .unwrap_or("");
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
        assert_eq!(RULE_CATALOG.len(), 33);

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
        assert_eq!((high, medium, info), (19, 12, 2));
        for &id in NO_WILDCARD_IGNORE_RULES {
            assert!(
                rule_meta(id).is_some(),
                "NO_WILDCARD_IGNORE_RULES contains unknown rule `{id}`"
            );
        }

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

    #[test]
    fn sensitive_path_detects_baseline_files() {
        for p in [
            "tovmek-baseline.json",
            ".tovmek-baseline.json",
            "ci.tovmek-baseline.json",
            "config/CI.TOVMEK-BASELINE.JSON",
            "config\\.tovmek-baseline.json",
        ] {
            assert_eq!(
                is_sensitive_path(p, FileTier::Config),
                Some("tovmek-baseline"),
                "path={p}"
            );
        }
        assert_eq!(is_sensitive_path("notes.json", FileTier::Config), None);
    }

    #[test]
    fn unsafe_eval_and_deserialization_rule_properties() {
        for rule_id in ["unsafe-eval-added", "unsafe-deserialization-added"] {
            assert!(!allows_wildcard_ignore(rule_id), "{rule_id}");
            assert_eq!(
                default_confidence(rule_id, Severity::High, FindingKind::Alert),
                Confidence::Medium,
                "{rule_id}"
            );
        }
    }

    #[test]
    fn has_placeholder_assignment_key_handles_multibyte_utf8_without_panic() {
        let pem = concat!("-----BEGIN ", "PRIVATE KEY-----");
        let gho = concat!("gho", "_123456789012345678901234567890123456");
        let sg = concat!("SG", ".abcdefghijklmnopqrstuv", ".0123456789abcdefghijkl");

        let cases = [
            (format!("const café = \"{pem}\""), pem, false),
            (format!("const key—id = \"{gho}\""), gho, false),
            (format!("const 🔑 = \"{sg}\""), sg, false),
            (format!("const café_example = \"{gho}\""), gho, true),
            (format!("const example_key = \"{gho}\""), gho, true),
            (format!("const api_key = \"{gho}\""), gho, false),
        ];

        for (line, token, expected) in cases {
            let token_start = line.find(token).expect("token present");
            assert_eq!(
                has_placeholder_assignment_key(&line, token_start),
                expected,
                "line={line}"
            );
        }
    }

    #[test]
    fn scan_verified_secret_handles_non_ascii_lhs_and_placeholder_suppression() {
        let pem = concat!("-----BEGIN ", "PRIVATE KEY-----");
        let gho = concat!("gho", "_123456789012345678901234567890123456");
        let sg = concat!("SG", ".abcdefghijklmnopqrstuv", ".0123456789abcdefghijkl");

        for (line, expected_label) in [
            (format!("const café = \"{pem}\""), "private-key"),
            (format!("const key—id = \"{gho}\""), "github-oauth"),
            (format!("const 🔑 = \"{sg}\""), "sendgrid-key"),
        ] {
            let hit = scan_verified_secret(&line, "src/cfg.ts");
            assert_eq!(hit.as_ref().map(|(label, _)| *label), Some(expected_label));

            let ld = crate::line_diff::diff_lines(b"", format!("{line}\n").as_bytes());
            let deltas =
                crate::delta::compute_diff_deltas(&[("src/cfg.ts".to_string(), None, None)]);
            let findings = evaluate_file_rules(&RuleFileInput {
                path: "src/cfg.ts",
                tier: FileTier::Prod,
                change: "A",
                new_bytes: Some(line.as_bytes()),
                line_diff: &ld,
                delta: &deltas[0],
                new_parsed: false,
            });
            assert!(
                findings.iter().any(|f| f.rule_id == "verified-secret"),
                "expected verified-secret for {line}: {findings:?}"
            );
        }

        let placeholder_line = format!("const café_example = \"{gho}\"");
        assert_eq!(scan_verified_secret(&placeholder_line, "src/cfg.ts"), None);
    }
}
