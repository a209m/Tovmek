use std::collections::HashSet;
use std::env;
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;

use crate::ingest::DiffTarget;
use crate::report::{format_prompt_finding_item, sanitize_prompt_field};
use crate::rules::{Finding, FindingKind, Severity};
use crate::tui::diff_view::{UnifiedHunk, is_old_side_finding};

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

/// Return repo-relative paths that currently have staged changes in the git index.
pub fn query_staged_paths(repo_root: &Path) -> HashSet<String> {
    let Ok(out) = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args([
            "-c",
            "core.quotepath=false",
            "diff",
            "--cached",
            "--name-only",
            "-z",
        ])
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("LC_ALL", "C")
        .output()
    else {
        return HashSet::new();
    };
    if !out.status.success() {
        return HashSet::new();
    }
    out.stdout
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect()
}

/// Stage a single hunk into the git index using `git apply --cached --unidiff-zero`.
/// For newly added/untracked files, stages the whole file with `git add -A -- <path>`.
pub fn stage_hunk(
    repo_root: &Path,
    path: &str,
    hunk: &UnifiedHunk,
    is_new_file: bool,
    is_deleted_file: bool,
) -> Result<String, String> {
    if is_new_file {
        return stage_file(repo_root, path, None);
    }
    let patch = hunk.to_patch(path, is_new_file, is_deleted_file);
    run_git_apply_with_crlf_fallback(
        repo_root,
        &["apply", "--cached", "--unidiff-zero", "-"],
        &patch,
    )?;
    Ok(format!("Staged hunk in {path}"))
}

/// Stage an entire file (modified, added, untracked, deleted, or renamed) into the git index.
pub fn stage_file(repo_root: &Path, path: &str, old_path: Option<&str>) -> Result<String, String> {
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(repo_root).args(["add", "-A", "--"]);
    if let Some(op) = old_path.filter(|op| !op.is_empty() && *op != path) {
        cmd.arg(op);
    }
    cmd.arg(path);
    let out = cmd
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

const MAX_GIT_APPLY_STDERR_BYTES: usize = 64 * 1024;

fn drain_capped(reader: &mut impl Read, limit: u64) -> Vec<u8> {
    let mut buf = Vec::new();
    if let Err(e) = io::copy(&mut reader.by_ref().take(limit), &mut buf) {
        buf.extend_from_slice(format!("\n[stderr read error: {e}]").as_bytes());
    } else {
        match io::copy(reader, &mut io::sink()) {
            Ok(0) => {}
            Ok(drained) => {
                buf.extend_from_slice(
                    format!("\n[stderr truncated: {drained} more bytes]").as_bytes(),
                );
            }
            Err(e) => {
                buf.extend_from_slice(format!("\n[stderr drain error: {e}]").as_bytes());
            }
        }
    }
    buf
}

fn run_piped_command(cmd: &mut Command, input: &[u8], label: &str) -> Result<(), String> {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn {label}: {e}"))?;

    let (Some(mut stdin), Some(mut stderr)) = (child.stdin.take(), child.stderr.take()) else {
        let kill_err = child.kill().err();
        let wait_err = child.wait().err();
        return Err(format!(
            "failed to open {label} stdio pipes (kill={kill_err:?}, wait={wait_err:?})"
        ));
    };

    let (write_res, stderr_bytes) = thread::scope(|s| {
        let writer = s.spawn(move || -> io::Result<()> {
            let res = stdin.write_all(input);
            drop(stdin);
            res
        });
        let stderr_bytes = drain_capped(&mut stderr, MAX_GIT_APPLY_STDERR_BYTES as u64);
        let write_res = writer.join().unwrap_or_else(|_| {
            Err(io::Error::other(format!(
                "{label} stdin writer thread panicked"
            )))
        });
        (write_res, stderr_bytes)
    });

    let status = child
        .wait()
        .map_err(|e| format!("failed waiting for {label}: {e}"))?;
    if !status.success() {
        let err = String::from_utf8_lossy(&stderr_bytes).trim().to_string();
        if !err.is_empty() {
            return Err(err);
        }
        return match write_res {
            Err(e) if e.kind() != io::ErrorKind::BrokenPipe => {
                Err(format!("{label} exited {status} (write error: {e})"))
            }
            _ => Err(format!("{label} exited {status}")),
        };
    }
    if let Err(e) = write_res {
        return Err(format!("failed writing stdin to {label}: {e}"));
    }
    Ok(())
}

fn run_git_apply(repo_root: &Path, args: &[&str], patch: &str) -> Result<(), String> {
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(repo_root).args(args);
    run_piped_command(&mut cmd, patch.as_bytes(), "git apply")
}

/// Format a compact agent re-prompt for focused findings with ±5-line source context.
pub fn format_agent_prompt(
    path: &str,
    findings: &[&Finding],
    source_bytes: Option<&[u8]>,
    focus_line: Option<usize>,
) -> String {
    format_agent_prompt_with_sources(path, findings, None, source_bytes, focus_line, "M")
}

/// Format an agent re-prompt selecting per-finding old vs new source bytes for ±5-line context.
pub(crate) fn format_agent_prompt_with_sources(
    path: &str,
    findings: &[&Finding],
    old_bytes: Option<&[u8]>,
    new_bytes: Option<&[u8]>,
    focus_line: Option<usize>,
    change: &str,
) -> String {
    let mut out = String::new();
    let safe_path = sanitize_prompt_field(path);
    let old_lines = split_source_lines(old_bytes);
    let new_lines = split_source_lines(new_bytes);

    if findings.is_empty() {
        let loc = match focus_line {
            Some(l) => format!("{safe_path}:{l}"),
            None => safe_path.into_owned(),
        };
        out.push_str(&format!("Review `{loc}`:\n"));
        let lines = if change == "D" || new_lines.is_empty() {
            old_lines.as_slice()
        } else {
            new_lines.as_slice()
        };
        if let Some(line) = focus_line {
            push_context(&mut out, lines, line, 5);
        }
        return out;
    }

    out.push_str(&format!(
        "Review these tovmek findings in `{safe_path}` and verify intent against task requirements before modifying code. Do not blindly revert intentional changes; fix only unintended regressions or confirmed defects.\n"
    ));
    let syntax_errors: Vec<&&Finding> = findings
        .iter()
        .filter(|f| f.rule_id == "syntax-error")
        .collect();
    if !syntax_errors.is_empty() {
        out.push_str(
            "Warning: syntax errors prevented full parsing (results may be incomplete):\n",
        );
        for se in &syntax_errors {
            let loc = match se.line {
                Some(l) => format!("{}:{l}", sanitize_prompt_field(&se.path)),
                None => sanitize_prompt_field(&se.path).into_owned(),
            };
            out.push_str(&format!("- {loc}\n"));
        }
    }

    let alerts: Vec<&&Finding> = findings
        .iter()
        .filter(|f| f.severity == Severity::High && f.kind == FindingKind::Alert)
        .collect();
    let deltas: Vec<&&Finding> = findings
        .iter()
        .filter(|f| {
            !(f.severity == Severity::High && f.kind == FindingKind::Alert)
                && f.severity != Severity::Info
        })
        .collect();
    let infos: Vec<&&Finding> = findings
        .iter()
        .filter(|f| f.severity == Severity::Info)
        .collect();

    let mut idx = 0usize;
    if !alerts.is_empty() {
        out.push_str(
            "\nHigh-Risk Alerts (likely defects/regressions — verify and fix unless explicitly intended):\n",
        );
        for f in alerts {
            idx += 1;
            write_tui_prompt_finding(&mut out, idx, f, &old_lines, &new_lines, focus_line, change);
        }
    }
    if !deltas.is_empty() {
        out.push_str(
            "\nReview Signals (behavioral/surface changes — verify intent, not confirmed bugs):\n",
        );
        for f in deltas {
            idx += 1;
            write_tui_prompt_finding(&mut out, idx, f, &old_lines, &new_lines, focus_line, change);
        }
    }
    if !infos.is_empty() {
        out.push_str("\nInformational Notes (context only — not behavioral regressions):\n");
        for f in infos {
            idx += 1;
            write_tui_prompt_finding(&mut out, idx, f, &old_lines, &new_lines, focus_line, change);
        }
    }
    out
}

fn split_source_lines(source_bytes: Option<&[u8]>) -> Vec<String> {
    source_bytes
        .map(|b| {
            String::from_utf8_lossy(b)
                .lines()
                .map(|l| l.to_string())
                .collect()
        })
        .unwrap_or_default()
}

fn write_tui_prompt_finding(
    out: &mut String,
    idx: usize,
    f: &Finding,
    old_lines: &[String],
    new_lines: &[String],
    focus_line: Option<usize>,
    change: &str,
) {
    out.push('\n');
    out.push_str(&format_prompt_finding_item(idx, f, true));
    let use_old = is_old_side_finding(change, f);
    let (lines, target_line) = if use_old && !old_lines.is_empty() {
        let line = f
            .context
            .as_ref()
            .and_then(|c| c.old_line)
            .or(f.line)
            .or(focus_line);
        (old_lines, line)
    } else if !new_lines.is_empty() {
        let line = f
            .context
            .as_ref()
            .and_then(|c| c.new_line)
            .or(f.line)
            .or(focus_line);
        (new_lines, line)
    } else {
        let line = f
            .context
            .as_ref()
            .and_then(|c| c.old_line)
            .or(f.line)
            .or(focus_line);
        (old_lines, line)
    };
    if let Some(line) = target_line {
        push_context(out, lines, line, 5);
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

const MAX_OSC52_BYTES: usize = 100_000;

/// Copy `text` using OS native clipboard pipe, falling back to OSC 52 only when unavailable.
pub fn copy_to_clipboard(text: &str) -> Result<String, String> {
    let char_count = text.chars().count();
    if try_native_clipboard(text) {
        return Ok(format!("Copied agent prompt ({char_count} chars)"));
    }
    match emit_osc52(text) {
        Ok(()) => Ok("Copied agent prompt (OSC 52)".to_string()),
        Err(e) if e.kind() == io::ErrorKind::InvalidData => Err(format!(
            "Clipboard copy unavailable: prompt exceeds {MAX_OSC52_BYTES}-byte OSC 52 limit"
        )),
        Err(_) => Err("Clipboard copy unavailable (no native tool or OSC 52 output)".to_string()),
    }
}

#[cfg(windows)]
fn encode_clip_bytes(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + text.len() * 2);
    out.extend_from_slice(&[0xFF, 0xFE]);
    for unit in text.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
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
            #[cfg(windows)]
            let write_res = stdin.write_all(&encode_clip_bytes(text));
            #[cfg(not(windows))]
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
    let raw = text.as_bytes();
    if raw.len().div_ceil(3).saturating_mul(4) > MAX_OSC52_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "OSC 52 payload exceeds 100_000 bytes",
        ));
    }
    let encoded = base64_encode(raw);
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;

    fn init_temp_repo() -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("tempdir");
        let run = |args: &[&str]| {
            let out = Command::new("git")
                .arg("-C")
                .arg(dir.path())
                .args(args)
                .output()
                .expect("run git");
            assert!(
                out.status.success(),
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        run(&["init", "-q"]);
        run(&["config", "user.name", "Test"]);
        run(&["config", "user.email", "test@example.com"]);
        run(&["config", "core.autocrlf", "false"]);
        dir
    }

    #[test]
    fn run_git_apply_preserves_stderr_on_broken_pipe() {
        let repo = init_temp_repo();

        let big_payload = "x".repeat(256 * 1024);
        let err_opt = run_git_apply(
            repo.path(),
            &["apply", "--no-such-tovmek-option"],
            &big_payload,
        )
        .expect_err("unknown option must fail");
        let lower_opt = err_opt.to_ascii_lowercase();
        assert!(
            lower_opt.contains("unknown option"),
            "expected git unknown option diagnostic, got: {err_opt}"
        );
        assert!(
            !lower_opt.contains("broken pipe") && !lower_opt.contains("failed writing"),
            "stderr must not be masked by write error: {err_opt}"
        );

        let big_invalid = "not a valid diff\n".repeat(16 * 1024);
        let err_patch = run_git_apply(
            repo.path(),
            &["apply", "--cached", "--unidiff-zero", "-"],
            &big_invalid,
        )
        .expect_err("invalid patch must fail");
        let lower_patch = err_patch.to_ascii_lowercase();
        assert!(
            lower_patch.contains("unrecognized input") || lower_patch.contains("error:"),
            "expected git patch diagnostic, got: {err_patch}"
        );
        assert!(
            !lower_patch.contains("broken pipe") && !lower_patch.contains("failed writing"),
            "stderr must not be masked by write error: {err_patch}"
        );
    }

    #[test]
    fn run_git_apply_avoids_bidirectional_pipe_deadlock() {
        let repo = init_temp_repo();
        let mut patch = String::with_capacity(450 * 1024);
        for i in 0..1500 {
            let path = format!("dir_with_a_reasonably_long_segment_name/sub_segment/file_{i}.txt");
            patch.push_str(&format!(
                "diff --git a/{path} b/{path}\nnew file mode 100644\n--- /dev/null\n+++ b/{path}\n@@ -0,0 +1 @@\n+hello world\n"
            ));
        }
        assert!(patch.len() > 400 * 1024, "patch len={}", patch.len());

        let repo_path = repo.path().to_path_buf();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let res = run_git_apply(&repo_path, &["apply", "-v", "--check", "-"], &patch);
            let _ = tx.send(res);
        });
        let res = rx
            .recv_timeout(Duration::from_secs(20))
            .expect("run_git_apply deadlocked on large bidirectional pipes");
        assert_eq!(res, Ok(()));
    }

    #[test]
    fn stage_hunk_handles_large_patch_over_128kb() {
        let repo = init_temp_repo();
        let file = repo.path().join("big.txt");
        let old_content = "base\n";
        std::fs::write(&file, old_content).expect("write base");
        let add = Command::new("git")
            .arg("-C")
            .arg(repo.path())
            .args(["add", "big.txt"])
            .output()
            .expect("git add");
        assert!(add.status.success());
        let commit = Command::new("git")
            .arg("-C")
            .arg(repo.path())
            .args(["commit", "-q", "-m", "base"])
            .output()
            .expect("git commit");
        assert!(commit.status.success());

        let mut new_content = String::from(old_content);
        for i in 0..4000 {
            new_content.push_str(&format!(
                "added line {i:04} padding_to_exceed_128kb_buffer_0123456789\n"
            ));
        }
        assert!(new_content.len() > 128 * 1024);
        std::fs::write(&file, &new_content).expect("write modified");

        let view = crate::tui::diff_view::build_file_diff(
            Some(old_content.as_bytes()),
            Some(new_content.as_bytes()),
            &[],
            false,
        );
        assert_eq!(view.hunks.len(), 1);
        let msg = stage_hunk(repo.path(), "big.txt", &view.hunks[0], false, false)
            .expect("stage large hunk");
        assert!(msg.contains("big.txt"), "{msg}");

        let cached = Command::new("git")
            .arg("-C")
            .arg(repo.path())
            .args(["diff", "--cached"])
            .output()
            .expect("git diff --cached");
        assert!(cached.status.success());
        assert!(!cached.stdout.is_empty(), "staged diff must be non-empty");
    }
}
