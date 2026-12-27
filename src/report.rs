use std::fmt::Write;

use serde::Serialize;

use crate::classify::{FileTier, SkipReason};
use crate::delta::SymbolDelta;
use crate::group::{ReviewBucket, ReviewGroup};
use crate::line_diff::LineDiffSummary;
use crate::parse::Lang;
use crate::rules::{Finding, FindingKind, RULE_CATALOG, Severity};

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnmappedFile {
    pub path: String,
    pub reason: String,
    pub is_behavioral: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct CoverageSummary {
    pub files_read: usize,
    pub files_behavioral: usize,
    pub files_with_function_changes: usize,
    pub files_without_function_changes: usize,
    pub unmapped_files: Vec<UnmappedFile>,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unmapped_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReviewReport {
    pub schema_version: u32,
    pub target: String,
    pub summary: ReportSummary,
    pub coverage: CoverageSummary,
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

fn write_text_finding_details(out: &mut String, f: &Finding, use_color: bool) {
    if let Some(ev) = &f.evidence {
        let compact = truncate_evidence(ev, MAX_TEXT_EVIDENCE_CHARS);
        let _ = writeln!(out, "       {}", paint(&compact, "2", use_color));
    }
    if let Some(ctx) = &f.context {
        let _ = writeln!(
            out,
            "       {}",
            paint(&format!("why: {}", ctx.rationale), "2", use_color)
        );
        let _ = writeln!(
            out,
            "       {}",
            paint(&format!("check: {}", ctx.suggested_check), "2", use_color)
        );
    }
}

fn behavioral_unmapped(cov: &CoverageSummary) -> Vec<&UnmappedFile> {
    cov.unmapped_files
        .iter()
        .filter(|u| u.is_behavioral)
        .collect()
}

pub fn render_text(report: &ReviewReport, use_color: bool, show_timings: bool) -> String {
    let mut out = String::new();
    let s = &report.summary;
    let cov = &report.coverage;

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

    let beh_unmapped = behavioral_unmapped(cov);
    let mut cov_line = format!(
        "coverage: {} read | {} behavioral | {} with fn changes | {} without fn changes",
        cov.files_read,
        cov.files_behavioral,
        cov.files_with_function_changes,
        cov.files_without_function_changes,
    );
    if !beh_unmapped.is_empty() {
        let preview: Vec<String> = beh_unmapped
            .iter()
            .take(5)
            .map(|u| format!("{} ({})", u.path, u.reason))
            .collect();
        let rem = beh_unmapped.len().saturating_sub(5);
        let more = if rem > 0 {
            format!(", +{rem} more")
        } else {
            String::new()
        };
        let _ = write!(
            cov_line,
            " ({} behavioral unmapped: {}{more})",
            beh_unmapped.len(),
            preview.join(", ")
        );
    }
    let _ = writeln!(out, "{}", paint(&cov_line, "2", use_color));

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
            write_text_finding_details(&mut out, f, use_color);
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
            write_text_finding_details(&mut out, f, use_color);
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
struct SarifLog<'a> {
    #[serde(rename = "$schema")]
    schema: &'static str,
    version: &'static str,
    runs: Vec<SarifRun<'a>>,
}

#[derive(Serialize)]
struct SarifRunProperties<'a> {
    coverage: &'a CoverageSummary,
}

#[derive(Serialize)]
struct SarifRun<'a> {
    tool: SarifTool,
    results: Vec<SarifResult<'a>>,
    properties: SarifRunProperties<'a>,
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
struct SarifResultProperties<'a> {
    confidence: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    symbol: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    old_line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    new_line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    full_evidence: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    before_snippet: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    after_snippet: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    guard_context: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rationale: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    suggested_check: Option<&'a str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifResult<'a> {
    rule_id: &'static str,
    level: &'static str,
    message: SarifMessage,
    locations: Vec<SarifLocation>,
    properties: SarifResultProperties<'a>,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    region: Option<SarifRegion>,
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
    RULE_CATALOG
        .iter()
        .map(|meta| SarifRuleDescriptor {
            id: meta.id,
            short_description: SarifMessage {
                text: meta.summary.to_string(),
            },
            default_configuration: SarifDefaultConfiguration {
                level: sarif_level(meta.default_severity),
            },
        })
        .collect()
}

fn encode_sarif_uri_path(path: &str) -> String {
    let normalized = path.replace('\\', "/");
    let stripped = normalized.trim_start_matches("./");
    let mut out = String::with_capacity(stripped.len());
    for b in stripped.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'/') {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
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
            let uri = encode_sarif_uri_path(&f.path);
            let region = f.line.map(|l| {
                let start_line = l.max(1);
                let end_line = f.end_line.filter(|&e| e >= start_line);
                SarifRegion {
                    start_line,
                    end_line,
                }
            });
            let full_evidence = f.evidence.as_deref().and_then(|ev| {
                if ev.chars().count() > MAX_TEXT_EVIDENCE_CHARS {
                    Some(truncate_evidence(ev, 1024).into_owned())
                } else {
                    None
                }
            });
            SarifResult {
                rule_id: f.rule_id,
                level: sarif_level(f.severity),
                message: SarifMessage { text },
                locations: vec![SarifLocation {
                    physical_location: SarifPhysicalLocation {
                        artifact_location: SarifArtifactLocation { uri },
                        region,
                    },
                }],
                properties: SarifResultProperties {
                    confidence: f.confidence.as_str(),
                    symbol: f.symbol.as_deref(),
                    old_line: f.context.as_ref().and_then(|c| c.old_line),
                    new_line: f.context.as_ref().and_then(|c| c.new_line),
                    full_evidence,
                    before_snippet: f.context.as_ref().and_then(|c| c.before_snippet.as_deref()),
                    after_snippet: f.context.as_ref().and_then(|c| c.after_snippet.as_deref()),
                    guard_context: f.context.as_ref().and_then(|c| c.guard_context.as_deref()),
                    rationale: f.context.as_ref().map(|c| c.rationale.as_str()),
                    suggested_check: f.context.as_ref().map(|c| c.suggested_check.as_str()),
                },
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
            properties: SarifRunProperties {
                coverage: &report.coverage,
            },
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
    let cov = &report.coverage;
    let _ = writeln!(
        out,
        "| Extraction Coverage | {} read / {} behavioral / {} with fn changes / {} without fn changes |",
        cov.files_read,
        cov.files_behavioral,
        cov.files_with_function_changes,
        cov.files_without_function_changes
    );

    let beh_unmapped = behavioral_unmapped(cov);
    if !beh_unmapped.is_empty() {
        let _ = writeln!(out, "\n### Extraction Coverage Gaps\n");
        for u in beh_unmapped {
            let _ = writeln!(out, "- `{}` ({})", u.path, u.reason);
        }
    }

    if !report.findings.is_empty() {
        let _ = writeln!(out, "\n### Findings\n");
        let _ = writeln!(out, "| Severity | Rule | Location | Message |");
        let _ = writeln!(out, "| --- | --- | --- | --- |");
        for f in &report.findings {
            let loc = escape_md_cell(&format_loc(&f.path, f.line));
            let msg = escape_md_cell(&f.message);
            let _ = writeln!(
                out,
                "| `{}` | `{}` | {} | {msg} |",
                f.severity.as_str(),
                f.rule_id,
                md_inline_code(&loc)
            );
        }
        let detailed: Vec<&Finding> = report
            .findings
            .iter()
            .filter(|f| f.context.is_some())
            .collect();
        if !detailed.is_empty() {
            let _ = writeln!(out, "\n#### Finding Details\n");
            for f in detailed {
                let ctx = f.context.as_ref().expect("filtered Some");
                let loc = format_loc(&f.path, f.line);
                let snippet = match (ctx.before_snippet.as_deref(), ctx.after_snippet.as_deref()) {
                    (Some(b), Some(a)) => {
                        format!("{} -> {} — ", md_inline_code(b), md_inline_code(a))
                    }
                    (Some(b), None) => format!("{} — ", md_inline_code(b)),
                    (None, Some(a)) => format!("{} — ", md_inline_code(a)),
                    (None, None) => String::new(),
                };
                let _ = writeln!(
                    out,
                    "- `{}` at {}: {snippet}{} *Check:* {}",
                    f.rule_id,
                    md_inline_code(&loc),
                    ctx.rationale,
                    ctx.suggested_check
                );
            }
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

fn write_prompt_line(out: &mut String, idx: usize, f: &Finding) {
    let loc = format_loc(&f.path, f.line);
    let ev = f
        .evidence
        .as_deref()
        .map(|e| format!(" ({})", truncate_evidence(e, MAX_TEXT_EVIDENCE_CHARS)))
        .unwrap_or_default();
    let _ = writeln!(
        out,
        "{idx}. [{} | confidence: {}] {loc} — {}{ev}",
        f.rule_id,
        f.confidence.as_str(),
        f.message
    );
    if let Some(ctx) = &f.context {
        if let Some(b) = &ctx.before_snippet {
            match ctx.old_line {
                Some(ol) => {
                    let _ = writeln!(out, "   before (L{ol}): {b}");
                }
                None => {
                    let _ = writeln!(out, "   before: {b}");
                }
            }
        }
        if let Some(a) = &ctx.after_snippet {
            match ctx.new_line {
                Some(nl) => {
                    let _ = writeln!(out, "   after (L{nl}): {a}");
                }
                None => {
                    let _ = writeln!(out, "   after: {a}");
                }
            }
        }
        if let Some(gc) = &ctx.guard_context {
            let _ = writeln!(out, "   path: {gc}");
        }
        let _ = writeln!(out, "   why: {}", ctx.rationale);
        let _ = writeln!(out, "   verify: {}", ctx.suggested_check);
    }
}

pub fn render_prompt(report: &ReviewReport) -> String {
    let mut out = String::new();
    let cov = &report.coverage;
    let cov_str = format!(
        "{} read, {} behavioral, {} with fn changes, {} without fn changes",
        cov.files_read,
        cov.files_behavioral,
        cov.files_with_function_changes,
        cov.files_without_function_changes
    );
    let beh_unmapped = behavioral_unmapped(cov);
    let alerts: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|f| f.severity == Severity::High && f.kind == FindingKind::Alert)
        .collect();
    let deltas: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|f| f.kind == FindingKind::Signal && f.severity != Severity::Info)
        .collect();

    let syntax_errors: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "syntax-error")
        .collect();
    let info_omitted = report
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Info)
        .count();

    if alerts.is_empty() && deltas.is_empty() {
        if info_omitted > 0 {
            let _ = writeln!(
                out,
                "No actionable tovmek findings ({info_omitted} info omitted; coverage: {cov_str})."
            );
        } else {
            let _ = writeln!(out, "No actionable tovmek findings (coverage: {cov_str}).");
        }
        if !syntax_errors.is_empty() {
            let _ = writeln!(
                out,
                "Warning: syntax errors prevented full parsing (results may be incomplete):"
            );
            for se in &syntax_errors {
                let _ = writeln!(out, "- {}", format_loc(&se.path, se.line));
            }
        }
        if !beh_unmapped.is_empty() {
            let _ = writeln!(
                out,
                "Warning: 0 findings does not guarantee safety — behavioral files with 0 extracted function changes:"
            );
            for u in beh_unmapped {
                let _ = writeln!(out, "- {} ({})", u.path, u.reason);
            }
        } else {
            let _ = writeln!(
                out,
                "Note: static structural checks only; verify behavioral intent manually."
            );
        }
        return out;
    }

    let _ = writeln!(
        out,
        "Review these tovmek findings and verify intent against task requirements before modifying code. Do not blindly revert intentional changes; fix only unintended regressions or confirmed defects."
    );
    if info_omitted > 0 {
        let _ = writeln!(out, "Coverage: {cov_str} ({info_omitted} info omitted).");
    } else {
        let _ = writeln!(out, "Coverage: {cov_str}.");
    }
    if !syntax_errors.is_empty() {
        let _ = writeln!(
            out,
            "Warning: syntax errors prevented full parsing (results may be incomplete):"
        );
        for se in &syntax_errors {
            let _ = writeln!(out, "- {}", format_loc(&se.path, se.line));
        }
    }
    if !beh_unmapped.is_empty() {
        let _ = writeln!(
            out,
            "Warning: behavioral files with 0 extracted function changes:"
        );
        for u in beh_unmapped {
            let _ = writeln!(out, "- {} ({})", u.path, u.reason);
        }
    }
    let mut idx = 0usize;
    if !alerts.is_empty() {
        let _ = writeln!(
            out,
            "\nHigh-Risk Alerts (likely defects/regressions — verify and fix unless explicitly intended):"
        );
        for f in alerts {
            idx += 1;
            write_prompt_line(&mut out, idx, f);
        }
    }
    if !deltas.is_empty() {
        let _ = writeln!(
            out,
            "\nStructural Deltas (behavioral/surface changes — verify intent, not confirmed bugs):"
        );
        for f in deltas {
            idx += 1;
            write_prompt_line(&mut out, idx, f);
        }
    }

    out
}

pub const MAX_TEXT_EVIDENCE_CHARS: usize = 140;

const DIFF_ARROW: &str = " -> ";
const DECL_PREFIXES: &[&str] = &[
    "pub ",
    "pub(",
    "fn ",
    "async ",
    "def ",
    "export ",
    "function ",
    "interface ",
    "type ",
    "class ",
    "func ",
    "const ",
    "let ",
    "if ",
];

pub fn truncate_evidence(ev: &str, max_chars: usize) -> std::borrow::Cow<'_, str> {
    if ev.chars().count() <= max_chars {
        return std::borrow::Cow::Borrowed(ev);
    }
    if max_chars < 20 {
        return std::borrow::Cow::Owned(truncate_chars(ev, max_chars));
    }
    if let Some((lhs, rhs)) = split_arrow_evidence(ev) {
        return std::borrow::Cow::Owned(truncate_diff_pair(lhs, rhs, max_chars));
    }
    std::borrow::Cow::Owned(truncate_chars(ev, max_chars))
}

fn starts_with_decl_kw(s: &str) -> bool {
    let trimmed = s.trim_start();
    DECL_PREFIXES.iter().any(|p| trimmed.starts_with(p))
}

fn md_inline_code(s: &str) -> String {
    let flat = s.replace(['\r', '\n'], " ");
    let mut max_run = 0usize;
    let mut cur_run = 0usize;
    for ch in flat.chars() {
        if ch == '`' {
            cur_run += 1;
            if cur_run > max_run {
                max_run = cur_run;
            }
        } else {
            cur_run = 0;
        }
    }
    let delim = "`".repeat(max_run + 1);
    let pad = if flat.starts_with('`') || flat.ends_with('`') {
        " "
    } else {
        ""
    };
    format!("{delim}{pad}{flat}{pad}{delim}")
}

fn escape_md_cell(s: &str) -> String {
    s.replace(['\r', '\n'], " ").replace('|', "\\|")
}

fn split_arrow_evidence(ev: &str) -> Option<(&str, &str)> {
    if ev.contains(" guards; removed: ") {
        return None;
    }
    ev.match_indices(DIFF_ARROW)
        .map(|(pos, _)| (&ev[..pos], &ev[pos + DIFF_ARROW.len()..]))
        .max_by_key(|(lhs, rhs)| {
            let both_decl = starts_with_decl_kw(lhs) && starts_with_decl_kw(rhs);
            let cp = lhs
                .chars()
                .zip(rhs.chars())
                .take_while(|(a, b)| a == b)
                .count();
            let len_diff = lhs.chars().count().abs_diff(rhs.chars().count());
            (both_decl, cp, std::cmp::Reverse(len_diff))
        })
}

fn is_window_delim(c: char) -> bool {
    c.is_whitespace()
        || matches!(
            c,
            ',' | ';' | '(' | ')' | '{' | '}' | ':' | '|' | '<' | '>' | '[' | ']'
        )
}

fn nudge_start(chars: &[char], start: usize, limit: usize) -> usize {
    if start == 0 || start >= limit {
        return start;
    }
    if is_window_delim(chars[start - 1]) && !chars[start].is_whitespace() {
        return start;
    }
    let max_end = (start + 6).min(limit);
    let mut i = start;
    if !is_window_delim(chars[start - 1]) {
        while i < max_end && !is_window_delim(chars[i]) {
            i += 1;
        }
        if i == max_end {
            return start;
        }
        i += 1;
    }
    while i < limit && chars[i].is_whitespace() {
        i += 1;
    }
    i
}

fn truncate_diff_pair(lhs: &str, rhs: &str, max_chars: usize) -> String {
    let lc: Vec<char> = lhs.chars().collect();
    let rc: Vec<char> = rhs.chars().collect();
    let avail = max_chars.saturating_sub(DIFF_ARROW.len());
    let half = avail / 2;
    let (lhs_cap, rhs_cap) = if lc.len() <= half {
        (lc.len(), avail.saturating_sub(lc.len()))
    } else if rc.len() <= half {
        (avail.saturating_sub(rc.len()), rc.len())
    } else {
        (half, avail.saturating_sub(half))
    };

    let min_len = lc.len().min(rc.len());
    let raw_cp = lc.iter().zip(rc.iter()).take_while(|(a, b)| a == b).count();
    let cp_floor = raw_cp.saturating_sub(10);
    let mut cp = raw_cp;
    for i in (cp_floor..raw_cp).rev() {
        if is_window_delim(lc[i]) {
            cp = i + 1;
            break;
        }
    }

    let max_cs = min_len - cp;
    let raw_cs = lc[cp..]
        .iter()
        .rev()
        .zip(rc[cp..].iter().rev())
        .take(max_cs)
        .take_while(|(a, b)| a == b)
        .count();
    let cs_floor = raw_cs.saturating_sub(10);
    let mut cs = raw_cs;
    for new_cs in (cs_floor..raw_cs).rev() {
        if is_window_delim(lc[lc.len() - new_cs - 1]) {
            cs = new_cs + 1;
            break;
        }
    }

    let lhs_win = window_side(&lc, cp, lc.len() - cs, lhs_cap);
    let rhs_win = window_side(&rc, cp, rc.len() - cs, rhs_cap);
    format!("{lhs_win}{DIFF_ARROW}{rhs_win}")
}

fn window_side(chars: &[char], chg_start: usize, chg_end: usize, cap: usize) -> String {
    if chars.len() <= cap {
        return chars.iter().collect();
    }
    if cap <= 3 {
        return chars.iter().take(cap).collect();
    }
    if chg_start <= 20 {
        let mut out: String = chars.iter().take(cap - 3).collect();
        out.push_str("...");
        return out;
    }

    let lead = cap.saturating_sub(6) / 3;
    let mut win_start = chg_start.saturating_sub(lead);
    let win_end;
    let initial_lead_dots = usize::from(win_start > 0) * 3;
    if chars.len() - win_start + initial_lead_dots <= cap {
        let pulled = chars.len().saturating_sub(cap - 3);
        win_start = nudge_start(chars, pulled, win_start);
        win_end = chars.len();
    } else {
        win_start = nudge_start(chars, win_start, chg_start);
        let mut lead_dots = usize::from(win_start > 0) * 3;
        if chars.len() - win_start + lead_dots <= cap {
            win_end = chars.len();
        } else {
            let inner_cap = cap.saturating_sub(lead_dots + 3);
            if inner_cap == 0 {
                return chars.iter().skip(chg_start).take(cap).collect();
            }
            if chg_end.saturating_sub(win_start) > inner_cap {
                win_start = chg_end.saturating_sub(inner_cap).min(chg_start);
                lead_dots = usize::from(win_start > 0) * 3;
            }
            if chars.len() - win_start + lead_dots <= cap {
                win_end = chars.len();
            } else {
                let trail_inner = cap.saturating_sub(lead_dots + 3);
                if trail_inner == 0 {
                    return chars.iter().skip(chg_start).take(cap).collect();
                }
                win_end = (win_start + trail_inner).min(chars.len());
            }
        }
    }

    let mut out = String::new();
    if win_start > 0 {
        out.push_str("...");
    }
    out.extend(&chars[win_start..win_end]);
    if win_end < chars.len() {
        out.push_str("...");
    }
    out
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    if max_chars <= 3 {
        return s.chars().take(max_chars).collect();
    }
    let keep = max_chars - 3;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sarif_catalog_matches_rule_catalog_and_schema() {
        let empty_report = ReviewReport {
            schema_version: SCHEMA_VERSION,
            target: "worktree".to_string(),
            summary: ReportSummary::default(),
            coverage: CoverageSummary::default(),
            groups: Vec::new(),
            findings: Vec::new(),
            files: Vec::new(),
            timings: Timings::default(),
        };

        let val: serde_json::Value =
            serde_json::from_str(&render_sarif(&empty_report)).expect("valid SARIF JSON");
        let rules = val["runs"][0]["tool"]["driver"]["rules"]
            .as_array()
            .expect("driver.rules must be an array");

        assert_eq!(rules.len(), RULE_CATALOG.len());

        for (json_rule, meta) in rules.iter().zip(RULE_CATALOG.iter()) {
            assert_eq!(json_rule["id"].as_str(), Some(meta.id));
            let text = json_rule["shortDescription"]["text"]
                .as_str()
                .expect("shortDescription.text must be a string");
            assert!(!text.is_empty(), "empty shortDescription for {}", meta.id);
            assert_eq!(text, meta.summary);

            let expected_level = match meta.default_severity {
                Severity::High => "error",
                Severity::Medium => "warning",
                Severity::Info => "note",
            };
            let level = json_rule["defaultConfiguration"]["level"]
                .as_str()
                .expect("defaultConfiguration.level must be a string");
            assert!(
                matches!(level, "error" | "warning" | "note"),
                "invalid SARIF level `{level}` for {}",
                meta.id
            );
            assert_eq!(level, expected_level, "level mismatch for {}", meta.id);
        }
    }
}
