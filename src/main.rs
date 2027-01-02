use std::env;
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};

use tovmek::analyze_with_config_and_baseline_path;
use tovmek::baseline::{
    apply_baseline, build_baseline, load_baseline, relative_path_in_repo, render_baseline,
};
use tovmek::config::{Config, ConfigFailOn};
use tovmek::ingest::{DiffTarget, resolve_repo_root};
use tovmek::report::{
    compute_compression_stats, format_compression_stats, render_json, render_markdown,
    render_prompt, render_sarif, render_text,
};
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

    /// Write SARIF 2.1.0 report to PATH in addition to stdout format
    #[arg(long, value_name = "PATH", global = true)]
    sarif_out: Option<PathBuf>,

    /// Suppress pre-existing findings recorded in baseline JSON file
    #[arg(
        long,
        value_name = "PATH",
        global = true,
        conflicts_with = "write_baseline"
    )]
    baseline: Option<PathBuf>,

    /// Write current non-secret/non-conflict findings to baseline JSON file
    #[arg(long, value_name = "PATH", global = true)]
    write_baseline: Option<PathBuf>,

    /// Print diff-vs-prompt compression stats to stderr
    #[arg(long, global = true)]
    stats: bool,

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
    /// Start local zero-LLM MCP server over stdio
    #[cfg(feature = "mcp")]
    Mcp,
}

fn cleanup_tmp_file(tmp_path: &Path) {
    if let Err(rm_err) = fs::remove_file(tmp_path)
        && rm_err.kind() != io::ErrorKind::NotFound
    {
        eprintln!(
            "warning: failed to remove temporary file {}: {rm_err}",
            tmp_path.display()
        );
    }
}

fn write_file_atomic(path: &Path, content: &str) -> io::Result<()> {
    let file_name = path.file_name().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "output path has no file name")
    })?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut tmp_path = None;
    let mut file = None;
    for attempt in 0u32..16 {
        let mut tmp_name = file_name.to_os_string();
        tmp_name.push(format!(".tmp.{pid}.{nanos}.{attempt}"));
        let cand = path.with_file_name(tmp_name);
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&cand)
        {
            Ok(f) => {
                tmp_path = Some(cand);
                file = Some(f);
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    let (Some(tmp_path), Some(mut file)) = (tmp_path, file) else {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "failed to create unique temporary output file",
        ));
    };
    if let Err(e) = file
        .write_all(content.as_bytes())
        .and_then(|()| file.flush())
    {
        drop(file);
        cleanup_tmp_file(&tmp_path);
        return Err(e);
    }
    drop(file);
    if let Err(e) = fs::rename(&tmp_path, path) {
        cleanup_tmp_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let (range, is_check, force_tui) = match cli.command {
        Some(Commands::Check(check_arg)) => (check_arg.range, true, false),
        Some(Commands::Tui(tui_arg)) => (tui_arg.range, false, true),
        #[cfg(feature = "mcp")]
        Some(Commands::Mcp) => {
            return match tovmek::mcp::run_mcp_server() {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::from(2)
                }
            };
        }
        None => (cli.range, false, false),
    };
    let args = cli.args;

    if args.staged && range.is_some() {
        eprintln!("error: the argument '--staged' cannot be used with '[RANGE]'");
        return ExitCode::from(2);
    }

    if is_check && (force_tui || args.interactive) {
        eprintln!("error: --interactive cannot be used with `tovmek check`");
        return ExitCode::from(2);
    }

    if args.sarif_out.is_some() && (force_tui || args.interactive) {
        eprintln!("error: --sarif-out cannot be used with `tovmek tui` or --interactive");
        return ExitCode::from(2);
    }

    if (args.baseline.is_some() || args.write_baseline.is_some() || args.stats)
        && (force_tui || args.interactive)
    {
        eprintln!(
            "error: --baseline, --write-baseline, and --stats cannot be used with `tovmek tui` or --interactive"
        );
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

    let baseline_rel = args
        .baseline
        .as_deref()
        .and_then(|p| relative_path_in_repo(&repo_root, p));
    let mut report = match analyze_with_config_and_baseline_path(
        &repo_root,
        &target,
        &config,
        baseline_rel.as_deref(),
    ) {
        Ok(rep) => rep,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };

    if let Some(path) = args.write_baseline.as_deref() {
        let content = render_baseline(&build_baseline(&report));
        if let Err(e) = write_file_atomic(path, &content) {
            eprintln!(
                "error: failed to write --write-baseline '{}': {e}",
                path.display()
            );
            return ExitCode::from(2);
        }
    }

    if let Some(path) = args.baseline.as_deref() {
        let baseline = match load_baseline(path) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::from(2);
            }
        };
        apply_baseline(&mut report, &baseline, baseline_rel.as_deref());
    }

    let sarif = if let Some(path) = args.sarif_out.as_deref() {
        let content = format!("{}\n", render_sarif(&report));
        if let Err(e) = write_file_atomic(path, &content) {
            eprintln!(
                "error: failed to write --sarif-out '{}': {e}",
                path.display()
            );
            return ExitCode::from(2);
        }
        Some(content)
    } else {
        None
    };

    let use_color = !args.no_color
        && !env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty())
        && std::io::stdout().is_terminal();

    let rendered = match args.format {
        OutputFormat::Text => render_text(&report, use_color, args.timings),
        OutputFormat::Json => format!("{}\n", render_json(&report)),
        OutputFormat::Md => render_markdown(&report),
        OutputFormat::Prompt => render_prompt(&report),
        OutputFormat::Sarif => sarif.unwrap_or_else(|| format!("{}\n", render_sarif(&report))),
    };
    if let Err(e) = io::stdout().write_all(rendered.as_bytes())
        && e.kind() != io::ErrorKind::BrokenPipe
    {
        eprintln!("error: failed to write output: {e}");
        return ExitCode::from(2);
    }

    if args.stats {
        let stats = compute_compression_stats(
            &report,
            matches!(args.format, OutputFormat::Prompt).then_some(rendered.as_str()),
        );
        eprintln!("{}", format_compression_stats(&stats));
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
