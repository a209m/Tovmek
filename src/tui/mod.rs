pub mod actions;
pub mod diff_view;
pub mod state;
pub mod ui;

use std::io::{self, Stdout};
use std::panic;
use std::path::Path;

use crossterm::event::{self, Event, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;

use crate::analyze_with_sources;
use crate::config::Config;
use crate::ingest::DiffTarget;
use crate::tui::state::{ActionRequest, AppState};

struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = restore_terminal();
    }
}

fn enter_terminal() -> io::Result<Terminal<CrosstermBackend<Stdout>>> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    Terminal::new(backend)
}

fn restore_terminal() -> io::Result<()> {
    disable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, LeaveAlternateScreen)?;
    Ok(())
}

/// Launch the interactive ratatui diff reviewer.
pub fn run_tui(repo_root: &Path, target: &DiffTarget, config: &Config) -> Result<(), String> {
    let bundle = analyze_with_sources(repo_root, target, config).map_err(|e| e.to_string())?;
    let mut state = AppState::new(bundle, target.clone());
    if matches!(target, DiffTarget::WorkingTree) {
        state.staged_paths = actions::query_staged_paths(repo_root);
    }

    let prev_hook = panic::take_hook();
    panic::set_hook(Box::new(move |info| {
        let _ = restore_terminal();
        prev_hook(info);
    }));

    let mut terminal = enter_terminal().map_err(|e| format!("terminal init failed: {e}"))?;
    let _guard = TerminalGuard;

    let result = run_loop(&mut terminal, &mut state, repo_root, target, config);

    let _ = restore_terminal();
    let _ = panic::take_hook();
    result
}

fn run_loop(
    terminal: &mut Terminal<CrosstermBackend<Stdout>>,
    state: &mut AppState,
    repo_root: &Path,
    target: &DiffTarget,
    config: &Config,
) -> Result<(), String> {
    loop {
        terminal
            .draw(|frame| ui::render(frame, state))
            .map_err(|e| format!("render failed: {e}"))?;

        let ev = event::read().map_err(|e| format!("input read failed: {e}"))?;
        let Event::Key(key) = ev else {
            continue;
        };
        // Windows emits both Press and Release events; ignore Release/Repeat noise.
        if key.kind != KeyEventKind::Press {
            continue;
        }

        match state.handle_key(key) {
            ActionRequest::None => {}
            ActionRequest::Quit => break,
            ActionRequest::Reload => reload(state, repo_root, target, config, "Reloaded diff"),
            ActionRequest::Edit { path, line } => {
                let full_path = repo_root.join(&path);
                match actions::build_editor_command(&full_path, line) {
                    Ok(mut cmd) => {
                        let _ = restore_terminal();
                        let status = cmd.status();
                        let _ = enable_raw_mode();
                        let mut stdout = io::stdout();
                        let _ = execute!(stdout, EnterAlternateScreen);
                        let _ = terminal.clear();

                        match status {
                            Ok(s) if s.success() => {
                                reload(
                                    state,
                                    repo_root,
                                    target,
                                    config,
                                    &format!("Returned from editor ({path})"),
                                );
                            }
                            Ok(s) => {
                                reload(
                                    state,
                                    repo_root,
                                    target,
                                    config,
                                    &format!("Editor exited {s}"),
                                );
                            }
                            Err(e) => {
                                state.set_toast(format!("Failed to launch editor: {e}"));
                            }
                        }
                    }
                    Err(e) => state.set_toast(e),
                }
            }
            ActionRequest::StageFile { path } => {
                let old_path = state
                    .file_report(&path)
                    .and_then(|f| f.old_path.as_deref())
                    .map(str::to_string);
                match actions::stage_file(repo_root, &path, old_path.as_deref()) {
                    Ok(msg) => reload(state, repo_root, target, config, &msg),
                    Err(e) => state.set_toast(format!("Stage failed: {e}")),
                }
            }
            ActionRequest::StageHunk { path, hunk_index } => {
                let file_rep = state.file_report(&path);
                let is_rename = file_rep.is_some_and(|f| f.change == "R");
                if is_rename {
                    let old_path = file_rep
                        .and_then(|f| f.old_path.as_deref())
                        .map(str::to_string);
                    match actions::stage_file(repo_root, &path, old_path.as_deref()) {
                        Ok(msg) => reload(
                            state,
                            repo_root,
                            target,
                            config,
                            &format!("{msg} (renamed file staged whole)"),
                        ),
                        Err(e) => state.set_toast(format!("Stage failed: {e}")),
                    }
                    continue;
                }
                let Some(hunk) = state.active_diff.hunks.get(hunk_index).cloned() else {
                    state.set_toast("No hunk at cursor");
                    continue;
                };
                match actions::stage_hunk(
                    repo_root,
                    &path,
                    &hunk,
                    state.active_diff.is_new_file,
                    state.active_diff.is_deleted_file,
                ) {
                    Ok(msg) => reload(state, repo_root, target, config, &msg),
                    Err(e) => state.set_toast(format!("Stage failed: {e}")),
                }
            }
            ActionRequest::DiscardHunk { path, hunk_index } => {
                let Some(hunk) = state.active_diff.hunks.get(hunk_index).cloned() else {
                    state.set_toast("No hunk at cursor");
                    continue;
                };
                match actions::discard_hunk(
                    repo_root,
                    target,
                    &path,
                    &hunk,
                    state.active_diff.is_new_file,
                    state.active_diff.is_deleted_file,
                ) {
                    Ok(msg) => reload(state, repo_root, target, config, &msg),
                    Err(e) => state.set_toast(format!("Discard failed: {e}")),
                }
            }
            ActionRequest::CopyPrompt => match state.build_prompt_for_active() {
                Some(prompt) => match actions::copy_to_clipboard(&prompt) {
                    Ok(msg) => state.set_toast(msg),
                    Err(e) => state.set_toast(e),
                },
                None => state.set_toast("No file selected"),
            },
        }
    }

    Ok(())
}

fn reload(
    state: &mut AppState,
    repo_root: &Path,
    target: &DiffTarget,
    config: &Config,
    toast: &str,
) {
    match analyze_with_sources(repo_root, target, config) {
        Ok(bundle) => {
            state.apply_bundle(bundle);
            if matches!(target, DiffTarget::WorkingTree) {
                state.staged_paths = actions::query_staged_paths(repo_root);
            } else {
                state.staged_paths.clear();
            }
            state.set_toast(toast.to_string());
        }
        Err(e) => {
            state.set_toast(format!("Reload failed: {e}"));
        }
    }
}
