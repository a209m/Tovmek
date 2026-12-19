use std::collections::HashSet;

use serde::Serialize;

use crate::classify::FileTier;
use crate::delta::{DeltaKind, FileDelta};
use crate::ir::{IgnoreDirective, PrimitiveKind, Visibility};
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub rule_id: &'static str,
    pub severity: Severity,
    pub kind: FindingKind,
    pub path: String,
    pub line: Option<usize>,
    pub end_line: Option<usize>,
    pub symbol: Option<String>,
    pub message: String,
    pub evidence: Option<String>,
    pub suppression_hint: String,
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
    ["auth", "security", "permission", "rbac", "crypto"]
        .into_iter()
        .find(|&kw| norm.contains(kw))
}

pub fn evaluate_file_rules(input: &RuleFileInput<'_>) -> Vec<Finding> {
    evaluate_file_rules_with_sensitive(input, &[])
}

pub fn evaluate_file_rules_with_sensitive(
    input: &RuleFileInput<'_>,
    extra_sensitive_globs: &[String],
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
                if let Some((label, redacted)) = scan_verified_secret(line) {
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
            match &sym.change {
                DeltaKind::SignatureChanged { .. } | DeltaKind::BodyChanged
                    if sym.new_assertions < sym.old_assertions =>
                {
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
                            Severity::High,
                            FindingKind::Alert,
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
                DeltaKind::SignatureChanged { .. } | DeltaKind::BodyChanged
                    if sym.new_weak_assertions > sym.old_weak_assertions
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
                        push_if_allowed(
                            &mut findings,
                            make_finding(
                                "public-api-changed",
                                Severity::Medium,
                                FindingKind::Signal,
                                input.path,
                                target_line,
                                end_line,
                                Some(sym.qualified_name.clone()),
                                format!("Public signature changed for `{}`", sym.qualified_name),
                                Some(format!("{old_sig} -> {new_sig}")),
                            ),
                        );
                    }
                    DeltaKind::Removed => {
                        push_if_allowed(
                            &mut findings,
                            make_finding(
                                "public-api-changed",
                                Severity::Medium,
                                FindingKind::Signal,
                                input.path,
                                sym.old_line,
                                sym.old_span.map(|s| s.end_line),
                                Some(sym.qualified_name.clone()),
                                format!("Public symbol `{}` removed", sym.qualified_name),
                                Some(format!("removed {:?} {}", sym.kind, sym.qualified_name)),
                            ),
                        );
                    }
                    _ => {}
                }
            }

            if matches!(
                sym.change,
                DeltaKind::SignatureChanged { .. } | DeltaKind::BodyChanged
            ) {
                // Rule 9: error-handling-weakened
                if sym.new_error_handlers < sym.old_error_handlers {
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
                if sym.new_guards < sym.old_guards {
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
                            Some(format!(
                                "{} -> {} guard clauses",
                                sym.old_guards, sym.new_guards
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
            _ => {}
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
    Finding {
        rule_id,
        severity,
        kind,
        path: path.to_string(),
        line,
        end_line,
        symbol,
        message,
        evidence,
        suppression_hint: format!("tovmek-ignore: {rule_id}"),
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

fn scan_verified_secret(line: &str) -> Option<(&'static str, String)> {
    let lower_line = line.to_ascii_lowercase();
    if is_placeholder_hint(&lower_line) {
        return None;
    }

    // PEM private key header.
    for header in [
        "-----BEGIN PRIVATE KEY-----",
        "-----BEGIN RSA PRIVATE KEY-----",
        "-----BEGIN EC PRIVATE KEY-----",
        "-----BEGIN OPENSSH PRIVATE KEY-----",
    ] {
        if line.contains(header) {
            return Some(("private-key", header.to_string()));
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
            if is_placeholder_hint(&token.to_ascii_lowercase()) {
                continue;
            }
            return Some((spec.label, redact_secret(spec.prefix, token)));
        }
    }

    None
}

fn is_placeholder_hint(lower: &str) -> bool {
    lower.contains("example")
        || lower.contains("dummy")
        || lower.contains("fake")
        || lower.contains("placeholder")
        || lower.contains("test_key")
        || lower.contains("xxxx")
        || lower.contains("0000")
}

fn redact_secret(prefix: &str, token: &str) -> String {
    let suffix_len = 4.min(token.len().saturating_sub(prefix.len()));
    let suffix = &token[token.len() - suffix_len..];
    format!("{prefix}...{suffix}")
}
