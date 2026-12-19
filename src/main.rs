use std::env;
use std::process::ExitCode;

use clap::Parser;

use tovmek::analyze;
use tovmek::ingest::{DiffTarget, resolve_repo_root};

#[derive(Debug, Parser)]
#[command(
    name = "tovmek",
    version,
    about = "Fast, zero-LLM structural diff analyzer"
)]
struct Cli {
    /// Git revision range to diff (e.g. HEAD~1..HEAD or main..HEAD)
    #[arg(value_name = "RANGE")]
    range: Option<String>,

    /// Diff staged changes (index vs HEAD)
    #[arg(long, conflicts_with = "range")]
    staged: bool,

    /// Print stage timing breakdown
    #[arg(long)]
    timings: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let cwd = match env::current_dir() {
        Ok(dir) => dir,
        Err(e) => {
            eprintln!("error: failed to read cwd: {e}");
            return ExitCode::FAILURE;
        }
    };
    let repo_root = match resolve_repo_root(&cwd) {
        Ok(root) => root,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };

    let target = if cli.staged {
        DiffTarget::Staged
    } else if let Some(range) = cli.range {
        DiffTarget::Range(range)
    } else {
        DiffTarget::WorkingTree
    };

    let report = match analyze(&repo_root, &target) {
        Ok(rep) => rep,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };

    let parsed = report
        .files
        .iter()
        .filter(|f| f.old_parsed || f.new_parsed)
        .count();
    let skipped = report
        .files
        .iter()
        .filter(|f| f.ast_skipped.is_some())
        .count();
    let added: usize = report.files.iter().map(|f| f.line_diff.added_lines).sum();
    let removed: usize = report.files.iter().map(|f| f.line_diff.removed_lines).sum();
    let meaningful: usize = report
        .files
        .iter()
        .map(|f| f.line_diff.meaningful_lines)
        .sum();
    let mechanical: usize = report
        .files
        .iter()
        .map(|f| f.line_diff.mechanical_lines)
        .sum();

    println!(
        "{} files (+{} -{}, meaningful {}, mechanical {}, parsed {}, skipped {})",
        report.files.len(),
        added,
        removed,
        meaningful,
        mechanical,
        parsed,
        skipped
    );

    if cli.timings {
        let t = &report.timings;
        println!(
            "timings: ingest_ms={:.2} diff_ms={:.2} parse_ms={:.2} total_ms={:.2}",
            t.ingest_ms, t.diff_ms, t.parse_ms, t.total_ms
        );
    }

    ExitCode::SUCCESS
}
