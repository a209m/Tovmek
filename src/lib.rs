pub mod classify;
pub mod delta;
pub mod group;
pub mod ingest;
pub mod ir;
pub mod lang;
pub mod line_diff;
pub mod parse;
pub mod report;
pub mod rules;

use std::path::Path;
use std::time::Instant;

use rayon::prelude::*;

use crate::classify::{Classification, FileTier, SkipReason, classify};
use crate::delta::compute_diff_deltas;
use crate::group::{GroupFileInput, ReviewBucket, cluster_files};
use crate::ingest::{ChangeKind, DiffTarget, IngestError, ingest};
use crate::ir::FileSemantics;
use crate::line_diff::{LineDiffSummary, diff_lines};
use crate::parse::{Lang, ParseExtractJob, parallel_parse_extract};
use crate::report::{FileReport, ReportSummary, ReviewReport, SCHEMA_VERSION, Timings};
use crate::rules::{
    Finding, FindingKind, RuleFileInput, Severity, evaluate_file_rules, make_scope_outlier_finding,
    sort_findings,
};

pub fn analyze(repo_root: &Path, target: &DiffTarget) -> Result<ReviewReport, IngestError> {
    let total_start = Instant::now();

    let ingest_start = Instant::now();
    let changed = ingest(repo_root, target)?;
    let ingest_ms = ingest_start.elapsed().as_secs_f64() * 1000.0;

    let diff_start = Instant::now();
    let mut prepared: Vec<PreparedFile> = changed
        .par_iter()
        .map(|file| {
            let old_b = file.old_bytes.as_deref();
            let new_b = file.new_bytes.as_deref();
            let cls: Classification =
                classify(&file.path, file.entry_kind, &file.kind, old_b, new_b);
            let lang = Lang::from_path(&file.path);
            let skip_diff = matches!(
                cls.ast_skipped,
                Some(SkipReason::Binary | SkipReason::NonBlob | SkipReason::DeletedOrUnmerged)
            );
            let line_diff = if skip_diff {
                LineDiffSummary::default()
            } else {
                diff_lines(old_b.unwrap_or(&[]), new_b.unwrap_or(&[]))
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
        .iter()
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
            evaluate_file_rules(&input)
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
    let grouping = cluster_files(&group_inputs);

    let mut findings: Vec<Finding> = per_file_findings.into_iter().flatten().collect();
    for (path, top_dir, main_dir) in grouping.outliers {
        findings.push(make_scope_outlier_finding(&path, &top_dir, &main_dir));
    }
    sort_findings(&mut findings);

    let mut summary = ReportSummary {
        files_total: prepared.len(),
        ..ReportSummary::default()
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
        });
    }

    for f in &findings {
        match (f.severity, f.kind) {
            (Severity::High, FindingKind::Alert) => summary.alerts_high += 1,
            (Severity::Medium, _) => summary.signals_medium += 1,
            (Severity::Info, _) => summary.signals_info += 1,
            _ => {}
        }
    }

    let analyze_ms = analyze_start.elapsed().as_secs_f64() * 1000.0;
    let total_ms = total_start.elapsed().as_secs_f64() * 1000.0;

    Ok(ReviewReport {
        schema_version: SCHEMA_VERSION,
        target: target_label(target),
        summary,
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
