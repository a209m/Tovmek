use std::env;
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};

use tovmek::analyze_with_config;
use tovmek::config::{Config, ConfigFailOn};
use tovmek::ingest::{DiffTarget, resolve_repo_root};
use tovmek::report::{render_json, render_markdown, render_prompt, render_sarif, render_text};
use tovmek::tui::run_tui;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum OutputFormat {
    Text,
    Json,
    Md,
    Prompt,
    Sarif,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum FailOn {
    None,
    High,
    Medium,
}

impl From<ConfigFailOn> for FailOn {
    fn from(value: ConfigFailOn) -> Self {
        match value {
            ConfigFailOn::None => Self::None,
            ConfigFailOn::High => Self::High,
            ConfigFailOn::Medium => Self::Medium,
        }
    }
}

#[derive(Debug, Args)]
struct GlobalArgs {
    /// Diff staged changes (index vs HEAD)
    #[arg(long, global = true)]
    staged: bool,

    /// Output format
    #[arg(long, value_enum, global = true, default_value_t = OutputFormat::Text)]
    format: OutputFormat,

    /// Exit with code 1 if findings meet or exceed severity threshold
    #[arg(long, value_enum, global = true)]
    fail_on: Option<FailOn>,

    /// Print stage timing breakdown
    #[arg(long, global = true)]
    timings: bool,

    /// Disable ANSI color output
    #[arg(long, global = true)]
    no_color: bool,

    /// Path inside the target git repository (defaults to current directory)
    #[arg(long, value_name = "PATH", global = true)]
    repo: Option<PathBuf>,

    /// Path to .tovmek.toml config file (defaults to <repo_root>/.tovmek.toml)
    #[arg(long, value_name = "PATH", global = true)]
    config: Option<PathBuf>,

    /// Launch interactive TUI reviewer
    #[arg(short = 'i', long, global = true)]
    interactive: bool,
}

#[derive(Debug, Args)]
struct RangeArg {
    /// Git revision range to diff (e.g. HEAD~1..HEAD or main..HEAD)
    #[arg(value_name = "RANGE")]
    range: Option<String>,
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

    /// Git revision range to diff (e.g. HEAD~1..HEAD or main..HEAD)
    #[arg(value_name = "RANGE")]
    range: Option<String>,

    #[command(flatten)]
    args: GlobalArgs,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// CI gate alias defaulting to --fail-on high
    Check(RangeArg),
    /// Launch interactive TUI diff reviewer
    Tui(RangeArg),
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let (range, is_check, force_tui) = match cli.command {
        Some(Commands::Check(check_arg)) => (check_arg.range, true, false),
        Some(Commands::Tui(tui_arg)) => (tui_arg.range, false, true),
        None => (cli.range, false, false),
    };
    let args = cli.args;

    if args.staged && range.is_some() {
        eprintln!("error: the argument '--staged' cannot be used with '[RANGE]'");
        return ExitCode::from(2);
    }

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

    let config = match Config::load(&repo_root, args.config.as_deref()) {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };

    let fail_on = args.fail_on.unwrap_or_else(|| {
        if is_check {
            config
                .rules
                .fail_on
                .map(FailOn::from)
                .unwrap_or(FailOn::High)
        } else {
            FailOn::None
        }
    });

    let target = if args.staged {
        DiffTarget::Staged
    } else if let Some(range) = range {
        DiffTarget::Range(range)
    } else {
        DiffTarget::WorkingTree
    };

    if force_tui || args.interactive {
        return match run_tui(&repo_root, &target, &config) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::from(2)
            }
        };
    }

    let report = match analyze_with_config(&repo_root, &target, &config) {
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
        OutputFormat::Sarif => format!("{}\n", render_sarif(&report)),
    };
    if let Err(e) = io::stdout().write_all(rendered.as_bytes()) {
        if e.kind() == io::ErrorKind::BrokenPipe {
            return ExitCode::SUCCESS;
        }
        eprintln!("error: failed to write output: {e}");
        return ExitCode::from(2);
    }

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
