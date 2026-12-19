use std::env;
use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};

use tovmek::analyze;
use tovmek::ingest::{DiffTarget, resolve_repo_root};
use tovmek::report::{render_json, render_markdown, render_prompt, render_text};

#[derive(Debug, Clone, Copy, ValueEnum)]
enum OutputFormat {
    Text,
    Json,
    Md,
    Prompt,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum FailOn {
    None,
    High,
    Medium,
}

#[derive(Debug, Args)]
struct CommonArgs {
    /// Git revision range to diff (e.g. HEAD~1..HEAD or main..HEAD)
    #[arg(value_name = "RANGE")]
    range: Option<String>,

    /// Diff staged changes (index vs HEAD)
    #[arg(long, conflicts_with = "range")]
    staged: bool,

    /// Output format
    #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
    format: OutputFormat,

    /// Exit with code 1 if findings meet or exceed severity threshold
    #[arg(long, value_enum)]
    fail_on: Option<FailOn>,

    /// Print stage timing breakdown
    #[arg(long)]
    timings: bool,

    /// Disable ANSI color output
    #[arg(long)]
    no_color: bool,

    /// Path inside the target git repository (defaults to current directory)
    #[arg(long, value_name = "PATH")]
    repo: Option<PathBuf>,
}

#[derive(Debug, Parser)]
#[command(
    name = "tovmek",
    version,
    about = "Fast, zero-LLM structural diff analyzer"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

    #[command(flatten)]
    args: CommonArgs,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// CI gate alias defaulting to --fail-on high
    Check(CommonArgs),
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let (args, default_fail_on) = match cli.command {
        Some(Commands::Check(check_args)) => (check_args, FailOn::High),
        None => (cli.args, FailOn::None),
    };
    let fail_on = args.fail_on.unwrap_or(default_fail_on);

    let start_dir = match args.repo {
        Some(dir) => dir,
        None => match env::current_dir() {
            Ok(dir) => dir,
            Err(e) => {
                eprintln!("error: failed to read cwd: {e}");
                return ExitCode::from(2);
            }
        },
    };
    let repo_root = match resolve_repo_root(&start_dir) {
        Ok(root) => root,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };

    let target = if args.staged {
        DiffTarget::Staged
    } else if let Some(range) = args.range {
        DiffTarget::Range(range)
    } else {
        DiffTarget::WorkingTree
    };

    let report = match analyze(&repo_root, &target) {
        Ok(rep) => rep,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };

    let use_color = !args.no_color
        && !env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty())
        && std::io::stdout().is_terminal();

    let rendered = match args.format {
        OutputFormat::Text => render_text(&report, use_color, args.timings),
        OutputFormat::Json => format!("{}\n", render_json(&report)),
        OutputFormat::Md => render_markdown(&report),
        OutputFormat::Prompt => render_prompt(&report),
    };
    print!("{rendered}");

    let exceeded = match fail_on {
        FailOn::None => false,
        FailOn::High => report.summary.alerts_high > 0,
        FailOn::Medium => report.summary.alerts_high > 0 || report.summary.signals_medium > 0,
    };

    if exceeded {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}
