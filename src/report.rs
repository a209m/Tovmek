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
