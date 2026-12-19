use std::fmt::Write;

use serde::Serialize;

use crate::classify::{FileTier, SkipReason};
use crate::delta::SymbolDelta;
use crate::group::{ReviewBucket, ReviewGroup};
use crate::line_diff::LineDiffSummary;
use crate::parse::Lang;
use crate::rules::{Finding, FindingKind, Severity};

pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Default, Serialize)]
pub struct Timings {
    pub ingest_ms: f64,
    pub diff_ms: f64,
    pub parse_ms: f64,
    pub analyze_ms: f64,
    pub total_ms: f64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ReportSummary {
    pub files_total: usize,
    pub files_meaningful: usize,
    pub files_mechanical: usize,
    pub lines_added: usize,
    pub lines_removed: usize,
    pub meaningful_added: usize,
    pub meaningful_removed: usize,
    pub alerts_high: usize,
    pub signals_medium: usize,
    pub signals_info: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct FileReport {
    pub path: String,
    pub old_path: Option<String>,
    pub change: &'static str,
    pub tier: FileTier,
    pub lang: Option<Lang>,
    pub ast_skipped: Option<SkipReason>,
    pub line_diff: LineDiffSummary,
    pub old_parsed: bool,
    pub new_parsed: bool,
    pub old_has_errors: bool,
    pub new_has_errors: bool,
    pub bucket: ReviewBucket,
    pub reason_tags: Vec<String>,
    pub symbol_deltas: Vec<SymbolDelta>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReviewReport {
    pub schema_version: u32,
    pub target: String,
    pub summary: ReportSummary,
    pub groups: Vec<ReviewGroup>,
    pub findings: Vec<Finding>,
    pub files: Vec<FileReport>,
    pub timings: Timings,
}

fn paint(text: &str, code: &str, use_color: bool) -> String {
    if use_color {
        format!("\x1b[{code}m{text}\x1b[0m")
    } else {
        text.to_string()
    }
}

pub fn render_text(report: &ReviewReport, use_color: bool, show_timings: bool) -> String {
    let mut out = String::new();
    let s = &report.summary;

    let header = format!(
        "tovmek [{}] {} file{} (+{} -{}, meaningful {} / mechanical {}) | {} alert{}, {} medium, {} info",
        report.target,
        s.files_total,
        if s.files_total == 1 { "" } else { "s" },
        s.lines_added,
        s.lines_removed,
        s.files_meaningful,
        s.files_mechanical,
        s.alerts_high,
        if s.alerts_high == 1 { "" } else { "s" },
        s.signals_medium,
        s.signals_info,
    );
    let _ = writeln!(out, "{}", paint(&header, "1", use_color));

    let alerts: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|f| f.severity == Severity::High && f.kind == FindingKind::Alert)
        .collect();
    if !alerts.is_empty() {
        let _ = writeln!(out, "\n{}", paint("High-Risk Alerts", "1;31", use_color));
        for f in alerts {
            let loc = format_loc(&f.path, f.line);
            let _ = writeln!(
                out,
                "  {} [{}] {loc} — {}",
                paint("HIGH", "31", use_color),
                f.rule_id,
                f.message
            );
            if let Some(ev) = &f.evidence {
                let compact = truncate_evidence(ev, MAX_TEXT_EVIDENCE_CHARS);
                let _ = writeln!(out, "       {}", paint(&compact, "2", use_color));
            }
        }
    }

    let signals: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|f| f.kind == FindingKind::Signal)
        .collect();
    if !signals.is_empty() {
        let _ = writeln!(out, "\n{}", paint("Review Signals", "1;33", use_color));
        for f in signals {
            let loc = format_loc(&f.path, f.line);
            let badge = match f.severity {
                Severity::Medium => paint("MED ", "33", use_color),
                Severity::Info => paint("INFO", "36", use_color),
                Severity::High => paint("HIGH", "31", use_color),
            };
            let _ = writeln!(out, "  {badge} [{}] {loc} — {}", f.rule_id, f.message);
            if let Some(ev) = &f.evidence {
                let compact = truncate_evidence(ev, MAX_TEXT_EVIDENCE_CHARS);
                let _ = writeln!(out, "       {}", paint(&compact, "2", use_color));
            }
        }
    }

    if !report.groups.is_empty() {
        let _ = writeln!(out, "\n{}", paint("Review Queue", "1", use_color));
        for g in &report.groups {
            if g.collapsed_by_default {
                let tags = if g.reason_tags.is_empty() {
                    String::new()
                } else {
                    format!(" [{}]", g.reason_tags.join(", "))
                };
                let _ = writeln!(
                    out,
                    "  {} {}{}",
                    paint("·", "2", use_color),
                    paint(&g.title, "2", use_color),
                    paint(&tags, "2", use_color)
                );
            } else {
                let _ = writeln!(out, "  {} {}", paint("•", "34", use_color), g.title);
                for p in &g.file_paths {
                    let _ = writeln!(out, "      {p}");
                }
            }
        }
    }

    if show_timings {
        let t = &report.timings;
        let _ = writeln!(
            out,
            "timings: ingest_ms={:.2} diff_ms={:.2} parse_ms={:.2} analyze_ms={:.2} total_ms={:.2}",
            t.ingest_ms, t.diff_ms, t.parse_ms, t.analyze_ms, t.total_ms
        );
    }

    out
}

pub fn render_json(report: &ReviewReport) -> String {
    serde_json::to_string_pretty(report).expect("ReviewReport JSON serialization")
}

pub const SARIF_SCHEMA_URI: &str = "https://json.schemastore.org/sarif-2.1.0.json";
pub const SARIF_VERSION: &str = "2.1.0";
const TOOL_INFO_URI: &str = "https://github.com/a209m/Tovmek";

#[derive(Serialize)]
struct SarifLog {
    #[serde(rename = "$schema")]
    schema: &'static str,
    version: &'static str,
    runs: Vec<SarifRun>,
}

#[derive(Serialize)]
struct SarifRun {
    tool: SarifTool,
    results: Vec<SarifResult>,
}

#[derive(Serialize)]
struct SarifTool {
    driver: SarifDriver,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifDriver {
    name: &'static str,
    version: &'static str,
    information_uri: &'static str,
    rules: Vec<SarifRuleDescriptor>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRuleDescriptor {
    id: &'static str,
    short_description: SarifMessage,
    default_configuration: SarifDefaultConfiguration,
}

#[derive(Serialize)]
struct SarifDefaultConfiguration {
    level: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifResult {
    rule_id: &'static str,
    level: &'static str,
    message: SarifMessage,
    locations: Vec<SarifLocation>,
}

#[derive(Serialize)]
struct SarifMessage {
    text: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifLocation {
    physical_location: SarifPhysicalLocation,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifPhysicalLocation {
    artifact_location: SarifArtifactLocation,
    region: SarifRegion,
}

#[derive(Serialize)]
struct SarifArtifactLocation {
    uri: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRegion {
    start_line: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    end_line: Option<usize>,
}

fn sarif_level(sev: Severity) -> &'static str {
    match sev {
        Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Info => "note",
    }
}

fn sarif_rule_catalog() -> Vec<SarifRuleDescriptor> {
    const RULES: &[(&str, &str, &str)] = &[
        (
            "merge-conflict-marker",
            "error",
            "Added git merge conflict marker",
        ),
        (
            "verified-secret",
            "error",
            "Added verified secret token, private key, or remote database password",
        ),
        (
            "ci-gate-weakened",
            "error",
            "CI workflow gate weakened via continue-on-error or ignored test/lint failure",
        ),
        (
            "destructive-sql-migration",
            "error",
            "Destructive SQL or ORM migration operation added",
        ),
        (
            "deleted-test-assertions",
            "error",
            "Test case lost assertions or was removed with assertions present",
        ),
        (
            "skipped-test-added",
            "error",
            "Test skip or ignore directive added",
        ),
        (
            "empty-error-swallow",
            "error",
            "Uncommented empty error handler added in production code",
        ),
        (
            "lint-suppression-added",
            "error",
            "Lint or type suppression directive added",
        ),
        (
            "prod-stub-added",
            "error",
            "Unimplemented stub or placeholder added in production code",
        ),
        (
            "tls-verification-disabled",
            "error",
            "TLS certificate or hostname verification disabled in production code",
        ),
        (
            "command-injection-added",
            "error",
            "Potential command injection via dynamic shell execution",
        ),
        (
            "sql-interpolation-added",
            "error",
            "Potential SQL injection via dynamic string interpolation",
        ),
        (
            "debug-artifact-added",
            "error",
            "Debugger artifact added in production code",
        ),
        (
            "auth-bypass-added",
            "error",
            "Explicit authentication or JWT signature verification bypass added",
        ),
        (
            "cors-wildcard-credentials",
            "error",
            "CORS wildcard or reflected origin combined with credentials enabled",
        ),
        (
            "import-boundary-violated",
            "error",
            "Newly added import violates configured architectural boundary",
        ),
        (
            "public-api-changed",
            "warning",
            "Public symbol signature changed or removed",
        ),
        (
            "error-handling-weakened",
            "warning",
            "Error handler count decreased in modified production symbol",
        ),
        (
            "guard-clause-removed",
            "warning",
            "Early-return or throw guard clause removed in modified production symbol",
        ),
        (
            "auth-guard-removed",
            "warning",
            "Auth guard decorator or parameter removed in modified production symbol",
        ),
        (
            "test-assertion-weakened",
            "warning",
            "Test assertion replaced with a weaker or tautological matcher",
        ),
        (
            "unsafe-html-sink-added",
            "warning",
            "Unsafe HTML sink added with dynamic input",
        ),
        (
            "blocking-call-in-async",
            "warning",
            "Blocking synchronous I/O or sleep call added inside async function",
        ),
        (
            "sensitive-surface-touched",
            "warning",
            "Migration, CI workflow, manifest, env, or sensitive path modified",
        ),
        (
            "scope-outlier",
            "note",
            "Isolated production file changed outside the main scope directory",
        ),
        (
            "syntax-error",
            "note",
            "Tree-sitter syntax error detected in modified file",
        ),
    ];

    RULES
        .iter()
        .map(|&(id, level, desc)| SarifRuleDescriptor {
            id,
            short_description: SarifMessage {
                text: desc.to_string(),
            },
            default_configuration: SarifDefaultConfiguration { level },
        })
        .collect()
}

pub fn render_sarif(report: &ReviewReport) -> String {
    let mut rules = sarif_rule_catalog();
    for f in &report.findings {
        if !rules.iter().any(|r| r.id == f.rule_id) {
            rules.push(SarifRuleDescriptor {
                id: f.rule_id,
                short_description: SarifMessage {
                    text: f.message.clone(),
                },
                default_configuration: SarifDefaultConfiguration {
                    level: sarif_level(f.severity),
                },
            });
        }
    }

    let results = report
        .findings
        .iter()
        .map(|f| {
            let text = match &f.evidence {
                Some(ev) => format!(
                    "{} ({})",
                    f.message,
                    truncate_evidence(ev, MAX_TEXT_EVIDENCE_CHARS)
                ),
                None => f.message.clone(),
            };
            let uri = f
                .path
                .replace('\\', "/")
                .trim_start_matches("./")
                .to_string();
            let start_line = f.line.unwrap_or(1).max(1);
            let end_line = f.end_line.filter(|&e| e >= start_line);
            SarifResult {
                rule_id: f.rule_id,
                level: sarif_level(f.severity),
                message: SarifMessage { text },
                locations: vec![SarifLocation {
                    physical_location: SarifPhysicalLocation {
                        artifact_location: SarifArtifactLocation { uri },
                        region: SarifRegion {
                            start_line,
                            end_line,
                        },
                    },
                }],
            }
        })
        .collect();

    let log = SarifLog {
        schema: SARIF_SCHEMA_URI,
        version: SARIF_VERSION,
        runs: vec![SarifRun {
            tool: SarifTool {
                driver: SarifDriver {
                    name: "tovmek",
                    version: env!("CARGO_PKG_VERSION"),
                    information_uri: TOOL_INFO_URI,
                    rules,
                },
            },
            results,
        }],
    };

    serde_json::to_string_pretty(&log).expect("SARIF JSON serialization")
}

pub fn render_markdown(report: &ReviewReport) -> String {
    let mut out = String::new();
    let s = &report.summary;

    let _ = writeln!(out, "## tovmek Review (`{}`)\n", report.target);
    let _ = writeln!(out, "| Metric | Value |");
    let _ = writeln!(out, "| --- | ---: |");
    let _ = writeln!(
        out,
        "| Files (meaningful / mechanical) | {} ({} / {}) |",
        s.files_total, s.files_meaningful, s.files_mechanical
    );
    let _ = writeln!(
        out,
        "| Lines (+ / -) | +{} / -{} |",
        s.lines_added, s.lines_removed
    );
    let _ = writeln!(out, "| High-Risk Alerts | {} |", s.alerts_high);
    let _ = writeln!(
        out,
        "| Review Signals (med / info) | {} / {} |",
        s.signals_medium, s.signals_info
    );

    if !report.findings.is_empty() {
        let _ = writeln!(out, "\n### Findings\n");
        let _ = writeln!(out, "| Severity | Rule | Location | Message |");
        let _ = writeln!(out, "| --- | --- | --- | --- |");
        for f in &report.findings {
            let loc = format_loc(&f.path, f.line);
            let msg = f.message.replace('|', "\\|");
            let _ = writeln!(
                out,
                "| `{}` | `{}` | `{loc}` | {msg} |",
                f.severity.as_str(),
                f.rule_id
            );
        }
    }

    if !report.groups.is_empty() {
        let _ = writeln!(out, "\n### Review Queue\n");
        for g in &report.groups {
            if g.collapsed_by_default {
                let _ = writeln!(out, "- **{}**", g.title);
            } else {
                let _ = writeln!(out, "- **{}**", g.title);
                for p in &g.file_paths {
                    let _ = writeln!(out, "  - `{p}`");
                }
            }
        }
    }

    out
}

pub fn render_prompt(report: &ReviewReport) -> String {
    let mut out = String::new();
    let actionable: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|f| f.severity != Severity::Info)
        .collect();

    if actionable.is_empty() {
        let _ = writeln!(
            out,
            "No actionable tovmek findings ({} files analyzed).",
            report.summary.files_total
        );
        return out;
    }

    let _ = writeln!(out, "Fix these verified tovmek findings before commit:");
    for (idx, f) in actionable.iter().enumerate() {
        let loc = format_loc(&f.path, f.line);
        let ev = f
            .evidence
            .as_deref()
            .map(|e| format!(" ({})", truncate_evidence(e, MAX_TEXT_EVIDENCE_CHARS)))
            .unwrap_or_default();
        let _ = writeln!(
            out,
            "{}. [{}] {loc} — {}{ev}",
            idx + 1,
            f.rule_id,
            f.message
        );
    }

    out
}

pub const MAX_TEXT_EVIDENCE_CHARS: usize = 140;

pub fn truncate_evidence(ev: &str, max_chars: usize) -> std::borrow::Cow<'_, str> {
    if ev.chars().count() <= max_chars {
        return std::borrow::Cow::Borrowed(ev);
    }
    if let Some((lhs, rhs)) = ev.split_once(" -> ") {
        let avail = max_chars.saturating_sub(4);
        let lhs_len = lhs.chars().count();
        let rhs_len = rhs.chars().count();
        let half = avail / 2;
        let (lhs_cap, rhs_cap) = if lhs_len <= half {
            (lhs_len, avail.saturating_sub(lhs_len))
        } else if rhs_len <= half {
            (avail.saturating_sub(rhs_len), rhs_len)
        } else {
            (half, avail.saturating_sub(half))
        };
        return std::borrow::Cow::Owned(format!(
            "{} -> {}",
            truncate_chars(lhs, lhs_cap),
            truncate_chars(rhs, rhs_cap)
        ));
    }
    std::borrow::Cow::Owned(truncate_chars(ev, max_chars))
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let keep = max_chars.saturating_sub(3);
    let mut out: String = s.chars().take(keep).collect();
    out.push_str("...");
    out
}

fn format_loc(path: &str, line: Option<usize>) -> String {
    match line {
        Some(l) => format!("{path}:{l}"),
        None => path.to_string(),
    }
}
