pub mod classify;
pub mod ingest;
pub mod ir;
pub mod lang;
pub mod line_diff;
pub mod parse;

use std::path::Path;
use std::time::Instant;

use rayon::prelude::*;
use serde::Serialize;

use crate::classify::{Classification, FileTier, SkipReason, classify};
use crate::ingest::{ChangeKind, DiffTarget, IngestError, ingest};
use crate::line_diff::{LineDiffSummary, diff_lines};
use crate::parse::{Lang, ParseJob, parallel_parse};

#[derive(Debug, Clone, Default, Serialize)]
pub struct Timings {
    pub ingest_ms: f64,
    pub diff_ms: f64,
    pub parse_ms: f64,
    pub total_ms: f64,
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
}

#[derive(Debug, Clone, Serialize)]
pub struct AnalysisReport {
    pub files: Vec<FileReport>,
    pub timings: Timings,
}

pub fn analyze(repo_root: &Path, target: &DiffTarget) -> Result<AnalysisReport, IngestError> {
    let total_start = Instant::now();

    let ingest_start = Instant::now();
    let changed = ingest(repo_root, target)?;
    let ingest_ms = ingest_start.elapsed().as_secs_f64() * 1000.0;

    let diff_start = Instant::now();
    let mut reports: Vec<FileReport> = changed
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
            FileReport {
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
            }
        })
        .collect();
    let diff_ms = diff_start.elapsed().as_secs_f64() * 1000.0;

    let parse_start = Instant::now();
    let jobs: Vec<ParseJob<'_>> = changed
        .iter()
        .enumerate()
        .filter_map(|(index, file)| {
            let rep = &reports[index];
            if rep.ast_skipped.is_some() {
                return None;
            }
            let lang = rep.lang?;
            Some(ParseJob {
                index,
                lang,
                old_bytes: file.old_bytes.as_deref(),
                new_bytes: file.new_bytes.as_deref(),
            })
        })
        .collect();

    if !jobs.is_empty() {
        for outcome in parallel_parse(&jobs) {
            let rep = &mut reports[outcome.index];
            rep.old_parsed = outcome.old_parsed;
            rep.new_parsed = outcome.new_parsed;
            rep.old_has_errors = outcome.old_has_errors;
            rep.new_has_errors = outcome.new_has_errors;
        }
    }
    let parse_ms = parse_start.elapsed().as_secs_f64() * 1000.0;
    let total_ms = total_start.elapsed().as_secs_f64() * 1000.0;

    Ok(AnalysisReport {
        files: reports,
        timings: Timings {
            ingest_ms,
            diff_ms,
            parse_ms,
            total_ms,
        },
    })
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
