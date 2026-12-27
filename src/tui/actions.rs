use std::env;
use std::io::{self, Write};
use std::path::Path;
use std::process::{Command, Stdio};

use crate::ingest::DiffTarget;
use crate::rules::{Finding, FindingKind, Severity};
use crate::tui::diff_view::UnifiedHunk;

/// Resolve editor binary + arguments from `$VISUAL` or `$EDITOR`.
pub fn build_editor_command(file_path: &Path, line: usize) -> Result<Command, String> {
    let raw = env::var("VISUAL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| env::var("EDITOR").ok().filter(|s| !s.trim().is_empty()))
        .ok_or_else(|| "Set $VISUAL or $EDITOR to open files".to_string())?;

    Ok(build_editor_command_from(&raw, file_path, line))
}

pub fn build_editor_command_from(editor_spec: &str, file_path: &Path, line: usize) -> Command {
    let tokens = split_editor_spec(editor_spec);
    let mut parts = tokens.iter();
    let bin = parts.next().map(String::as_str).unwrap_or(editor_spec);
    let mut cmd = Command::new(bin);
    for arg in parts {
        cmd.arg(arg);
    }

    let file_name = bin
        .rsplit(['/', '\\'])
        .find(|s| !s.is_empty())
        .unwrap_or(bin);
    let base = Path::new(file_name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(file_name)
        .to_ascii_lowercase();
    let line = line.max(1);
    let path_str = file_path.to_string_lossy();

    match base.as_str() {
        "code" | "code-insiders" | "cursor" => {
            cmd.arg("--goto").arg(format!("{path_str}:{line}"));
        }
        "vim" | "nvim" | "vi" | "nano" | "hx" | "helix" => {
            cmd.arg(format!("+{line}")).arg(file_path);
        }
        _ => {
            cmd.arg(file_path);
        }
    }
    cmd
}

/// Split `$VISUAL` / `$EDITOR` respecting single/double quotes while leaving `\` literal
/// (so Windows paths like `"C:\Program Files\VS Code\Code.exe" --wait` stay intact).
fn split_editor_spec(spec: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    for ch in spec.chars() {
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => cur.push(ch),
            None if ch == '"' || ch == '\'' => quote = Some(ch),
            None if ch.is_whitespace() => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            None => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Stage a single hunk into the git index using `git apply --cached --unidiff-zero`.
/// For newly added/untracked files, stages the whole file with `git add -- <path>`.
pub fn stage_hunk(
    repo_root: &Path,
    path: &str,
    hunk: &UnifiedHunk,
    is_new_file: bool,
    is_deleted_file: bool,
) -> Result<String, String> {
    if is_new_file {
        return stage_file(repo_root, path);
    }
    let patch = hunk.to_patch(path, is_new_file, is_deleted_file);
    run_git_apply_with_crlf_fallback(
        repo_root,
        &["apply", "--cached", "--unidiff-zero", "-"],
        &patch,
    )?;
    Ok(format!("Staged hunk in {path}"))
}

/// Stage an entire file (modified, added, untracked, or deleted) into the git index.
pub fn stage_file(repo_root: &Path, path: &str) -> Result<String, String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["add", "-A", "--", path])
        .output()
        .map_err(|e| format!("failed to run git add: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if err.is_empty() {
            format!("git add exited {}", out.status)
        } else {
            err
        });
    }
    Ok(format!("Staged {path}"))
}

/// Discard a single worktree hunk via `git apply -R --unidiff-zero`.
/// Disallowed for `--staged` and historical `<range>` views.
pub fn discard_hunk(
    repo_root: &Path,
    target: &DiffTarget,
    path: &str,
    hunk: &UnifiedHunk,
    is_new_file: bool,
    is_deleted_file: bool,
) -> Result<String, String> {
    if !matches!(target, DiffTarget::WorkingTree) {
        return Err("Discard only supported in working-tree diff mode".to_string());
    }
    if is_new_file {
        return Err("Cannot reverse-patch new/untracked file".to_string());
    }
    let patch = hunk.to_patch(path, is_new_file, is_deleted_file);
    run_git_apply_with_crlf_fallback(repo_root, &["apply", "-R", "--unidiff-zero", "-"], &patch)?;
    Ok(format!("Discarded hunk in {path}"))
}

fn run_git_apply_with_crlf_fallback(
    repo_root: &Path,
    args: &[&str],
    patch: &str,
) -> Result<(), String> {
    match run_git_apply(repo_root, args, patch) {
        Ok(()) => Ok(()),
        Err(first_err) => {
            if !patch.contains("\r\n") {
                let crlf_patch = to_crlf_hunk_patch(patch);
                if run_git_apply(repo_root, args, &crlf_patch).is_ok() {
                    return Ok(());
                }
            }
            Err(first_err)
        }
    }
}

/// Convert only hunk body lines (`+`, `-`, ` `) to CRLF while keeping unified-diff
/// headers (`---`, `+++`, `@@`) LF so `git apply` matches CRLF files under `core.autocrlf=false`
/// without converting them to LF.
fn to_crlf_hunk_patch(patch: &str) -> String {
    let mut out = String::with_capacity(patch.len() + 32);
    let mut in_hunk = false;
    for line in patch.split_inclusive('\n') {
        let content = line.strip_suffix('\n').unwrap_or(line);
        if content.starts_with("@@ ") {
            in_hunk = true;
            out.push_str(content);
            out.push('\n');
        } else if in_hunk && content.starts_with(['+', '-', ' ']) {
            out.push_str(content);
            out.push_str("\r\n");
        } else {
            out.push_str(content);
            if line.ends_with('\n') {
                out.push('\n');
            }
        }
    }
    out
}

fn run_git_apply(repo_root: &Path, args: &[&str], patch: &str) -> Result<(), String> {
    let mut child = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn git apply: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(patch.as_bytes())
            .map_err(|e| format!("failed writing patch to git apply: {e}"))?;
    }

    let out = child
        .wait_with_output()
        .map_err(|e| format!("failed waiting for git apply: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if err.is_empty() {
            format!("git apply exited {}", out.status)
        } else {
            err
        });
    }
    Ok(())
}

/// Format a compact agent re-prompt for focused findings with ±5-line source context.
pub fn format_agent_prompt(
    path: &str,
    findings: &[&Finding],
    source_bytes: Option<&[u8]>,
    focus_line: Option<usize>,
) -> String {
    let mut out = String::new();
    let lines: Vec<String> = source_bytes
        .map(|b| {
            String::from_utf8_lossy(b)
                .lines()
                .map(|l| l.to_string())
                .collect()
        })
        .unwrap_or_default();

    if findings.is_empty() {
        let loc = match focus_line {
            Some(l) => format!("{path}:{l}"),
            None => path.to_string(),
        };
        out.push_str(&format!("Review `{loc}`:\n"));
        if let Some(line) = focus_line {
            push_context(&mut out, &lines, line, 5);
        }
        return out;
    }

    out.push_str(&format!(
        "Review these tovmek findings in `{path}` and verify intent against task requirements before modifying code. Do not blindly revert intentional changes; fix only unintended regressions or confirmed defects.\n"
    ));
    let alerts: Vec<&&Finding> = findings
        .iter()
        .filter(|f| f.severity == Severity::High && f.kind == FindingKind::Alert)
        .collect();
    let signals: Vec<&&Finding> = findings
        .iter()
        .filter(|f| !(f.severity == Severity::High && f.kind == FindingKind::Alert))
        .collect();

    let mut idx = 0usize;
    if !alerts.is_empty() {
        out.push_str(
            "\nHigh-Risk Alerts (likely defects/regressions — verify and fix unless explicitly intended):\n",
        );
        for f in alerts {
            idx += 1;
            write_tui_prompt_finding(&mut out, idx, f, &lines, focus_line);
        }
    }
    if !signals.is_empty() {
        out.push_str(
            "\nReview Signals (behavioral/surface changes — verify intent, not confirmed bugs):\n",
        );
        for f in signals {
            idx += 1;
            write_tui_prompt_finding(&mut out, idx, f, &lines, focus_line);
        }
    }
    out
}

fn write_tui_prompt_finding(
    out: &mut String,
    idx: usize,
    f: &Finding,
    lines: &[String],
    focus_line: Option<usize>,
) {
    let line_suffix = f.line.map(|l| format!(":{l}")).unwrap_or_default();
    out.push_str(&format!(
        "\n{idx}. [{} | {} | confidence: {}] {}{line_suffix} — {}\n",
        f.rule_id,
        f.severity.as_str(),
        f.confidence.as_str(),
        f.path,
        f.message
    ));
    if let Some(ev) = &f.evidence {
        let compact = crate::report::truncate_evidence(ev, crate::report::MAX_TEXT_EVIDENCE_CHARS);
        out.push_str(&format!("   evidence: {compact}\n"));
    }
    if let Some(ctx) = &f.context {
        if let Some(b) = &ctx.before_snippet {
            match ctx.old_line {
                Some(ol) => out.push_str(&format!("   before (L{ol}): {b}\n")),
                None => out.push_str(&format!("   before: {b}\n")),
            }
        }
        if let Some(a) = &ctx.after_snippet {
            match ctx.new_line {
                Some(nl) => out.push_str(&format!("   after (L{nl}): {a}\n")),
                None => out.push_str(&format!("   after: {a}\n")),
            }
        }
        out.push_str(&format!("   why: {}\n", ctx.rationale));
        out.push_str(&format!("   verify: {}\n", ctx.suggested_check));
    }
    if let Some(target_line) = f.line.or(focus_line) {
        push_context(out, lines, target_line, 5);
    }
}

fn fence_for_lines(lines: &[String], start: usize, end: usize) -> String {
    let mut max_run = 2usize;
    for line_no in start..=end {
        if let Some(text) = lines.get(line_no - 1) {
            let mut cur = 0usize;
            for ch in text.chars() {
                if ch == '`' {
                    cur += 1;
                    max_run = max_run.max(cur);
                } else {
                    cur = 0;
                }
            }
        }
    }
    "`".repeat(max_run + 1)
}

fn push_context(out: &mut String, lines: &[String], center_line: usize, radius: usize) {
    if lines.is_empty() || center_line == 0 {
        return;
    }
    let start = center_line.saturating_sub(radius).max(1);
    let end = (center_line + radius).min(lines.len());
    if start > end {
        return;
    }
    let fence = fence_for_lines(lines, start, end);
    out.push_str(&format!("{fence}\n"));
    for line_no in start..=end {
        if let Some(text) = lines.get(line_no - 1) {
            let marker = if line_no == center_line { '>' } else { ' ' };
            out.push_str(&format!("{marker} {line_no:>4} | {text}\n"));
        }
    }
    out.push_str(&format!("{fence}\n"));
}

/// Copy `text` using OS native clipboard pipe, falling back to OSC 52 only when unavailable.
pub fn copy_to_clipboard(text: &str) -> Result<String, String> {
    let char_count = text.chars().count();
    let native_ok = try_native_clipboard(text);
    let ok = native_ok || emit_osc52(text).is_ok();

    if ok {
        Ok(format!("Copied agent prompt ({char_count} chars)"))
    } else {
        Err("Clipboard copy unavailable (no native tool or OSC 52 output)".to_string())
    }
}

fn try_native_clipboard(text: &str) -> bool {
    #[cfg(windows)]
    let candidates: &[(&str, &[&str])] = &[("clip.exe", &[])];
    #[cfg(target_os = "macos")]
    let candidates: &[(&str, &[&str])] = &[("pbcopy", &[])];
    #[cfg(all(unix, not(target_os = "macos")))]
    let candidates: &[(&str, &[&str])] = &[
        ("wl-copy", &[]),
        ("xclip", &["-selection", "clipboard"]),
        ("xsel", &["--clipboard", "--input"]),
    ];

    for &(bin, args) in candidates {
        let Ok(mut child) = Command::new(bin)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        else {
            continue;
        };
        if let Some(mut stdin) = child.stdin.take() {
            let write_res = stdin.write_all(text.as_bytes());
            drop(stdin);
            if write_res.is_err() {
                let _ = child.wait();
                continue;
            }
        }
        if child.wait().is_ok_and(|s| s.success()) {
            return true;
        }
    }
    false
}

fn emit_osc52(text: &str) -> io::Result<()> {
    let encoded = base64_encode(text.as_bytes());
    let mut stdout = io::stdout().lock();
    write!(stdout, "\x1b]52;c;{encoded}\x07")?;
    stdout.flush()
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}
