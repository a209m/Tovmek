pub mod classify;
pub mod config;
pub mod delta;
pub mod group;
pub mod ingest;
pub mod ir;
pub mod lang;
pub mod line_diff;
pub mod parse;
pub mod report;
pub mod rules;
pub mod sql;
pub mod tui;

use std::collections::HashMap;
use std::path::Path;
use std::time::Instant;

use rayon::prelude::*;

use crate::classify::{Classification, FileTier, SkipReason, classify};
use crate::config::Config;
use crate::delta::{DeltaKind, compute_diff_deltas};
use crate::group::{GroupFileInput, ReviewBucket, cluster_files};
use crate::ingest::{ChangeKind, DiffTarget, IngestError, ingest};
use crate::ir::{FileSemantics, SymbolKind};
use crate::line_diff::{LineDiffSummary, diff_lines_for_path};
use crate::parse::{Lang, ParseExtractJob, parallel_parse_extract};
use crate::report::{
    CoverageSummary, FileReport, ReportSummary, ReviewReport, SCHEMA_VERSION, Timings, UnmappedFile,
};
use crate::rules::{
    Finding, FindingKind, RuleFileInput, Severity, evaluate_file_rules_with_config,
    is_file_finding_suppressed, make_scope_outlier_finding, sort_findings,
};

/// Raw normalized file bytes retained for the interactive TUI diff viewer and hunk actions.
#[derive(Debug, Clone, Default)]
pub struct FileSource {
    pub old_bytes: Option<Vec<u8>>,
    pub new_bytes: Option<Vec<u8>>,
}

/// Combined report + per-file source bytes returned by [`analyze_with_sources`].
#[derive(Debug, Clone)]
pub struct AnalysisBundle {
    pub report: ReviewReport,
    pub sources: HashMap<String, FileSource>,
}

pub fn analyze(repo_root: &Path, target: &DiffTarget) -> Result<ReviewReport, IngestError> {
    analyze_with_config(repo_root, target, &Config::default())
}

pub fn analyze_with_config(
    repo_root: &Path,
    target: &DiffTarget,
    config: &Config,
) -> Result<ReviewReport, IngestError> {
    Ok(run_analysis(repo_root, target, config, false)?.report)
}

pub fn analyze_with_sources(
    repo_root: &Path,
    target: &DiffTarget,
    config: &Config,
) -> Result<AnalysisBundle, IngestError> {
    run_analysis(repo_root, target, config, true)
}

fn run_analysis(
    repo_root: &Path,
    target: &DiffTarget,
    config: &Config,
    keep_sources: bool,
) -> Result<AnalysisBundle, IngestError> {
    let total_start = Instant::now();

    let ingest_start = Instant::now();
    let mut changed = ingest(repo_root, target)?;
    if !config.paths.ignore.is_empty() {
        changed.retain(|f| !config.is_ignored_path(&f.path));
    }
    let ingest_ms = ingest_start.elapsed().as_secs_f64() * 1000.0;

    let diff_start = Instant::now();
    let mut prepared: Vec<PreparedFile> = changed
        .par_iter()
        .map(|file| {
            let old_b = file.old_bytes.as_deref();
            let new_b = file.new_bytes.as_deref();
            let cls: Classification =
                classify(&file.path, file.entry_kind, &file.kind, old_b, new_b);
            let lang = Lang::from_path_with_bytes(&file.path, new_b.or(old_b));
            let skip_diff = matches!(
                cls.ast_skipped,
                Some(
                    SkipReason::Binary
                        | SkipReason::NonBlob
                        | SkipReason::Oversized
                        | SkipReason::Minified
                )
            ) || (cls.ast_skipped == Some(SkipReason::DeletedOrUnmerged)
                && !new_b.is_some_and(|b| {
                    b.len() <= crate::classify::MAX_AST_BYTES
                        && !crate::classify::is_binary(b)
                        && !crate::classify::is_minified(b)
                }));
            let line_diff = if skip_diff {
                LineDiffSummary::default()
            } else {
                diff_lines_for_path(&file.path, old_b.unwrap_or(&[]), new_b.unwrap_or(&[]))
            };
            PreparedFile {
                path: file.path.clone(),
                old_path: file.old_path.clone(),
                change: change_label(&file.kind),
                tier: cls.tier,
                lang,
                ast_skipped: cls.ast_skipped,
                line_diff,
                old_parsed: false,
                new_parsed: false,
                old_has_errors: false,
                new_has_errors: false,
                old_sem: None,
                new_sem: None,
            }
        })
        .collect();
    let diff_ms = diff_start.elapsed().as_secs_f64() * 1000.0;

    let parse_start = Instant::now();
    let jobs: Vec<ParseExtractJob<'_>> = changed
        .iter()
        .enumerate()
        .filter_map(|(index, file)| {
            let p = &prepared[index];
            if p.ast_skipped.is_some() {
                return None;
            }
            let lang = p.lang?;
            Some(ParseExtractJob {
                index,
                lang,
                file_is_test: p.tier == FileTier::Test,
                old_bytes: file.old_bytes.as_deref(),
                new_bytes: file.new_bytes.as_deref(),
            })
        })
        .collect();

    if !jobs.is_empty() {
        for outcome in parallel_parse_extract(&jobs) {
            let p = &mut prepared[outcome.index];
            p.old_parsed = outcome.old_parsed;
            p.new_parsed = outcome.new_parsed;
            p.old_has_errors = outcome.old_has_errors;
            p.new_has_errors = outcome.new_has_errors;
            p.old_sem = outcome.old_sem;
            p.new_sem = outcome.new_sem;
        }
    }
    let parse_ms = parse_start.elapsed().as_secs_f64() * 1000.0;

    let analyze_start = Instant::now();
    let delta_inputs: Vec<(String, Option<&FileSemantics>, Option<&FileSemantics>)> = prepared
        .iter()
        .map(|p| (p.path.clone(), p.old_sem.as_ref(), p.new_sem.as_ref()))
        .collect();
    let deltas = compute_diff_deltas(&delta_inputs);

    let per_file_findings: Vec<Vec<Finding>> = prepared
        .par_iter()
        .enumerate()
        .map(|(i, p)| {
            let input = RuleFileInput {
                path: &p.path,
                tier: p.tier,
                change: p.change,
                new_bytes: changed[i].new_bytes.as_deref(),
                line_diff: &p.line_diff,
                delta: &deltas[i],
                new_parsed: p.new_parsed,
            };
            let mut findings = evaluate_file_rules_with_config(
                &input,
                &config.paths.sensitive,
                &config.boundaries,
            );
            if !config.rules.disable.is_empty() {
                findings.retain(|f| !config.is_rule_disabled(f.rule_id));
            }
            findings
        })
        .collect();

    let group_inputs: Vec<GroupFileInput<'_>> = prepared
        .iter()
        .enumerate()
        .map(|(i, p)| GroupFileInput {
            path: &p.path,
            tier: p.tier,
            lang: p.lang,
            line_diff: &p.line_diff,
            delta: &deltas[i],
            old_sem: p.old_sem.as_ref(),
            new_sem: p.new_sem.as_ref(),
            findings: &per_file_findings[i],
        })
        .collect();
    let mut grouping = cluster_files(&group_inputs);
    prepared.par_iter_mut().for_each(|p| {
        p.old_sem = None;
        p.new_sem = None;
    });

    let mut findings: Vec<Finding> = per_file_findings.into_iter().flatten().collect();
    if !config.is_rule_disabled("scope-outlier") {
        for (path, top_dir, main_dir) in grouping.outliers {
            let suppressed = prepared
                .iter()
                .position(|p| p.path == path)
                .is_some_and(|i| {
                    if is_file_finding_suppressed(
                        prepared[i].new_parsed,
                        &deltas[i],
                        changed[i].new_bytes.as_deref(),
                        "scope-outlier",
                    ) {
                        grouping.file_reason_tags[i].retain(|t| t != "scope-outlier");
                        true
                    } else {
                        false
                    }
                });
            if !suppressed {
                findings.push(make_scope_outlier_finding(&path, &top_dir, &main_dir));
            }
        }
    }
    sort_findings(&mut findings);

    let mut summary = ReportSummary {
        files_total: prepared.len(),
        ..ReportSummary::default()
    };
    let mut coverage = CoverageSummary {
        files_read: prepared.len(),
        ..CoverageSummary::default()
    };
    let mut files = Vec::with_capacity(prepared.len());

    for (((p, delta), bucket), reason_tags) in prepared
        .into_iter()
        .zip(deltas)
        .zip(grouping.file_buckets)
        .zip(grouping.file_reason_tags)
    {
        summary.lines_added += p.line_diff.added_lines;
        summary.lines_removed += p.line_diff.removed_lines;
        if bucket == ReviewBucket::MechanicalNoise {
            summary.files_mechanical += 1;
        } else {
            summary.files_meaningful += 1;
            summary.meaningful_added += p.line_diff.added_lines;
            summary.meaningful_removed += p.line_diff.removed_lines;
        }

        let has_function_change = delta.symbols.iter().any(|s| {
            matches!(
                s.kind,
                SymbolKind::Function | SymbolKind::Method | SymbolKind::Test
            ) && matches!(
                s.change,
                DeltaKind::Added
                    | DeltaKind::Removed
                    | DeltaKind::SignatureChanged { .. }
                    | DeltaKind::BodyChanged
            )
        });
        let is_behavioral = bucket == ReviewBucket::Behavioral
            || (bucket == ReviewBucket::HighRisk && p.tier == FileTier::Prod);
        if is_behavioral {
            coverage.files_behavioral += 1;
        }
        let unmapped_reason = if has_function_change {
            coverage.files_with_function_changes += 1;
            None
        } else {
            let reason = if let Some(skip) = p.ast_skipped {
                skip_reason_label(skip)
            } else if p.old_has_errors || p.new_has_errors {
                "syntax-errors"
            } else if bucket == ReviewBucket::MechanicalNoise {
                "mechanical-only"
            } else if delta.symbols.iter().any(|s| {
                !matches!(
                    s.change,
                    DeltaKind::FormattingOnly | DeltaKind::Moved { .. }
                )
            }) {
                "non-function-symbols-only"
            } else if p.line_diff.meaningful_lines > 0 {
                if delta.symbols.is_empty() {
                    "no-extracted-functions"
                } else {
                    "outside-extracted-functions"
                }
            } else {
                "no-meaningful-diff"
            };
            coverage.unmapped_files.push(UnmappedFile {
                path: p.path.clone(),
                reason: reason.to_string(),
                is_behavioral,
            });
            Some(reason.to_string())
        };

        files.push(FileReport {
            path: p.path,
            old_path: p.old_path,
            change: p.change,
            tier: p.tier,
            lang: p.lang,
            ast_skipped: p.ast_skipped,
            line_diff: p.line_diff,
            old_parsed: p.old_parsed,
            new_parsed: p.new_parsed,
            old_has_errors: p.old_has_errors,
            new_has_errors: p.new_has_errors,
            bucket,
            reason_tags,
            symbol_deltas: delta.symbols,
            unmapped_reason,
        });
    }

    coverage.files_without_function_changes = coverage
        .files_read
        .saturating_sub(coverage.files_with_function_changes);
    coverage.unmapped_files.sort_by(|a, b| a.path.cmp(&b.path));

    for f in &findings {
        match (f.severity, f.kind) {
            (Severity::High, FindingKind::Alert) => summary.alerts_high += 1,
            (Severity::Medium, _) => summary.signals_medium += 1,
            (Severity::Info, _) => summary.signals_info += 1,
            _ => {}
        }
    }

    let sources = if keep_sources {
        changed
            .into_iter()
            .map(|c| {
                (
                    c.path,
                    FileSource {
                        old_bytes: c.old_bytes,
                        new_bytes: c.new_bytes,
                    },
                )
            })
            .collect()
    } else {
        HashMap::new()
    };

    let analyze_ms = analyze_start.elapsed().as_secs_f64() * 1000.0;
    let total_ms = total_start.elapsed().as_secs_f64() * 1000.0;

    Ok(AnalysisBundle {
        report: ReviewReport {
            schema_version: SCHEMA_VERSION,
            target: target_label(target),
            summary,
            coverage,
            groups: grouping.groups,
            findings,
            files,
            timings: Timings {
                ingest_ms,
                diff_ms,
                parse_ms,
                analyze_ms,
                total_ms,
            },
        },
        sources,
    })
}

struct PreparedFile {
    path: String,
    old_path: Option<String>,
    change: &'static str,
    tier: FileTier,
    lang: Option<Lang>,
    ast_skipped: Option<SkipReason>,
    line_diff: LineDiffSummary,
    old_parsed: bool,
    new_parsed: bool,
    old_has_errors: bool,
    new_has_errors: bool,
    old_sem: Option<FileSemantics>,
    new_sem: Option<FileSemantics>,
}

fn target_label(target: &DiffTarget) -> String {
    match target {
        DiffTarget::WorkingTree => "worktree".to_string(),
        DiffTarget::Staged => "staged".to_string(),
        DiffTarget::Range(r) => r.clone(),
    }
}

fn skip_reason_label(reason: SkipReason) -> &'static str {
    match reason {
        SkipReason::Binary => "binary",
        SkipReason::Lockfile => "lockfile",
        SkipReason::Generated => "generated",
        SkipReason::Oversized => "oversized",
        SkipReason::Minified => "minified",
        SkipReason::NonBlob => "non-blob",
        SkipReason::UnsupportedLang => "unsupported-lang",
        SkipReason::DeletedOrUnmerged => "deleted-or-unmerged",
    }
}

fn change_label(kind: &ChangeKind) -> &'static str {
    match kind {
        ChangeKind::Added => "A",
        ChangeKind::Modified => "M",
        ChangeKind::Deleted => "D",
        ChangeKind::Renamed { .. } => "R",
        ChangeKind::Copied { .. } => "C",
        ChangeKind::TypeChange => "T",
        ChangeKind::Unmerged => "U",
    }
}
