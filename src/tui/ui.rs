use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph};
use unicode_width::UnicodeWidthChar;

use crate::group::ReviewBucket;
use crate::rules::{FindingKind, Severity};
use crate::tui::diff_view::{DiffRowKind, HighlightSpan, highlight_byte_range, style_line};
use crate::tui::state::{AppState, ListItem, Modal, Pane};

const NARROW_WIDTH: u16 = 90;

pub fn render(frame: &mut Frame<'_>, state: &mut AppState) {
    let area = frame.area();
    if area.width == 0 || area.height < 3 {
        return;
    }

    let outer = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Min(1),
            Constraint::Length(1),
        ])
        .split(area);

    render_top_bar(frame, outer[0], state);

    let (left_area, right_area) = if area.width < NARROW_WIDTH {
        let stacked = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Percentage(38), Constraint::Percentage(62)])
            .split(outer[1]);
        (stacked[0], stacked[1])
    } else {
        let split = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(34), Constraint::Percentage(66)])
            .split(outer[1]);
        (split[0], split[1])
    };

    render_left_pane(frame, left_area, state);
    render_right_pane(frame, right_area, state);
    render_bottom_bar(frame, outer[2], state);

    match &state.modal {
        Modal::None => {}
        Modal::Help => render_help_modal(frame, area),
        Modal::ConfirmDiscard { path, hunk_index } => {
            render_confirm_discard_modal(frame, area, path, *hunk_index);
        }
    }
}

fn render_top_bar(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let s = &state.report.summary;
    let mech_add = s.lines_added.saturating_sub(s.meaningful_added);
    let mech_rem = s.lines_removed.saturating_sub(s.meaningful_removed);
    let text = format!(
        " tovmek [{}] | meaningful +{}/-{} (mech +{}/-{}) | Reviewed {}/{} | Alerts {} | Signals {} | Filter: {}",
        state.report.target,
        s.meaningful_added,
        s.meaningful_removed,
        mech_add,
        mech_rem,
        state.reviewed_count(),
        s.files_total,
        s.alerts_high,
        s.signals_medium,
        state.filter.label(),
    );
    let clipped = truncate_display(&text, area.width as usize);
    let bar = Paragraph::new(Line::from(Span::styled(
        clipped,
        Style::default()
            .bg(Color::DarkGray)
            .fg(Color::White)
            .add_modifier(Modifier::BOLD),
    )));
    frame.render_widget(bar, area);
}

fn render_left_pane(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let border_style = if state.active_pane == Pane::Left {
        Style::default().fg(Color::Cyan)
    } else {
        Style::default().fg(Color::DarkGray)
    };
    let block = Block::default()
        .title(" Queue ")
        .borders(Borders::ALL)
        .border_style(border_style);
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.width == 0 || inner.height == 0 {
        return;
    }
    if state.items.is_empty() {
        let empty = Paragraph::new(Line::from(Span::styled(
            "No files match current filter.",
            Style::default().fg(Color::DarkGray),
        )));
        frame.render_widget(empty, inner);
        return;
    }

    let visible_height = inner.height as usize;
    if state.cursor < state.list_scroll {
        state.list_scroll = state.cursor;
    } else if state.cursor >= state.list_scroll + visible_height {
        state.list_scroll = state.cursor + 1 - visible_height;
    }

    let max_width = inner.width as usize;
    let lines: Vec<Line<'static>> = state
        .items
        .iter()
        .enumerate()
        .skip(state.list_scroll)
        .take(visible_height)
        .map(|(idx, item)| {
            let selected = idx == state.cursor;
            let base_bg = if selected {
                if state.active_pane == Pane::Left {
                    Style::default().bg(Color::Blue).fg(Color::White)
                } else {
                    Style::default().bg(Color::DarkGray).fg(Color::White)
                }
            } else {
                Style::default()
            };

            match item {
                ListItem::Group {
                    title,
                    bucket,
                    collapsed,
                    file_count,
                    ..
                } => {
                    let caret = if *collapsed { "▸" } else { "▾" };
                    let color = match bucket {
                        ReviewBucket::HighRisk => Color::Red,
                        ReviewBucket::Behavioral => Color::Yellow,
                        ReviewBucket::ApiAndConfig => Color::Cyan,
                        ReviewBucket::Tests => Color::Green,
                        ReviewBucket::MechanicalNoise => Color::DarkGray,
                    };
                    let raw = format!("{caret} {title} [{file_count}]");
                    let clipped = truncate_display(&raw, max_width);
                    Line::from(Span::styled(
                        clipped,
                        base_bg
                            .fg(if selected { Color::White } else { color })
                            .add_modifier(Modifier::BOLD),
                    ))
                }
                ListItem::File {
                    path,
                    change,
                    reviewed,
                    alerts_high,
                    signals_other,
                } => {
                    let check = if *reviewed { "[x]" } else { "[ ]" };
                    let mut badges = String::new();
                    if *alerts_high > 0 {
                        badges.push_str(&format!(" !{alerts_high}"));
                    }
                    if *signals_other > 0 {
                        badges.push_str(&format!(" ~{signals_other}"));
                    }
                    let prefix = format!("  {check} {change} ");
                    let budget = max_width
                        .saturating_sub(display_width(&prefix))
                        .saturating_sub(display_width(&badges));
                    let name = truncate_display(path, budget);

                    let check_style = if *reviewed && !selected {
                        base_bg.fg(Color::Green)
                    } else {
                        base_bg
                    };
                    let badge_color = if *alerts_high > 0 {
                        Color::Red
                    } else {
                        Color::Yellow
                    };
                    let mut spans = vec![
                        Span::styled(prefix, check_style),
                        Span::styled(name, base_bg),
                    ];
                    if !badges.is_empty() {
                        spans.push(Span::styled(
                            badges,
                            base_bg.fg(if selected { Color::White } else { badge_color }),
                        ));
                    }
                    Line::from(spans)
                }
            }
        })
        .collect();

    frame.render_widget(Paragraph::new(lines), inner);
}

fn render_right_pane(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let border_style = if state.active_pane == Pane::Right {
        Style::default().fg(Color::Cyan)
    } else {
        Style::default().fg(Color::DarkGray)
    };
    let title = match &state.active_file_path {
        Some(path) => {
            let max_t = area.width.saturating_sub(6) as usize;
            let clipped = truncate_display(path, max_t);
            format!(" {clipped} ")
        }
        None => " Diff ".to_string(),
    };
    let block = Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_style(border_style);
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.width == 0 || inner.height == 0 {
        return;
    }

    if state.active_diff.rows.is_empty() {
        let msg = Paragraph::new(Line::from(Span::styled(
            "Select a file to inspect its diff.",
            Style::default().fg(Color::DarkGray),
        )));
        frame.render_widget(msg, inner);
        return;
    }

    let visible_height = inner.height as usize;
    if state.diff_scroll >= state.active_diff.rows.len() {
        state.diff_scroll = state.active_diff.rows.len().saturating_sub(1);
    }
    let slice_end = (state.diff_scroll + visible_height).min(state.active_diff.rows.len());
    let visible_rows = &state.active_diff.rows[state.diff_scroll..slice_end];

    // Viewport-only CST highlighting: compute byte range strictly across visible lines.
    let (new_spans, old_spans) = match state.active_file_path.as_deref() {
        Some(path) => {
            let (mut new_min, mut new_max) = (usize::MAX, 0usize);
            let (mut old_min, mut old_max) = (usize::MAX, 0usize);
            for row in visible_rows {
                if let Some((s, e)) = row.byte_range {
                    if row.is_old_side {
                        old_min = old_min.min(s);
                        old_max = old_max.max(e);
                    } else {
                        new_min = new_min.min(s);
                        new_max = new_max.max(e);
                    }
                }
            }
            let ns = if new_min < new_max {
                state
                    .syntax_cache
                    .get(path, false)
                    .map(|(lang, _, tree)| highlight_byte_range(lang, tree, new_min, new_max))
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            let os = if old_min < old_max {
                state
                    .syntax_cache
                    .get(path, true)
                    .map(|(lang, _, tree)| highlight_byte_range(lang, tree, old_min, old_max))
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            (ns, os)
        }
        None => (Vec::new(), Vec::new()),
    };

    let max_width = inner.width as usize;
    let lines: Vec<Line<'_>> = visible_rows
        .iter()
        .map(|row| format_diff_row(row, max_width, &new_spans, &old_spans))
        .collect();

    frame.render_widget(Paragraph::new(lines), inner);
}

fn format_diff_row(
    row: &crate::tui::diff_view::DiffRow,
    max_width: usize,
    new_spans: &[HighlightSpan],
    old_spans: &[HighlightSpan],
) -> Line<'static> {
    match row.kind {
        DiffRowKind::HunkHeader => {
            let clipped = truncate_display(&row.text, max_width);
            Line::from(Span::styled(
                clipped,
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ))
        }
        DiffRowKind::FindingBanner(sev, kind) => {
            let (fg, bg) = match (sev, kind) {
                (Severity::High, FindingKind::Alert) => (Color::White, Color::Red),
                (Severity::Medium, _) => (Color::Black, Color::Yellow),
                _ => (Color::Black, Color::Cyan),
            };
            let padded = truncate_display(&format!(" {text} ", text = row.text), max_width);
            Line::from(Span::styled(
                padded,
                Style::default().fg(fg).bg(bg).add_modifier(Modifier::BOLD),
            ))
        }
        DiffRowKind::Notice => {
            let clipped = truncate_display(&row.text, max_width);
            Line::from(Span::styled(clipped, Style::default().fg(Color::DarkGray)))
        }
        DiffRowKind::Context | DiffRowKind::Added | DiffRowKind::Removed => {
            let old_s = row
                .old_line
                .map(|n| format!("{n:>4}"))
                .unwrap_or_else(|| "    ".to_string());
            let new_s = row
                .new_line
                .map(|n| format!("{n:>4}"))
                .unwrap_or_else(|| "    ".to_string());
            let (prefix, line_style, gutter_style) = match row.kind {
                DiffRowKind::Added => (
                    "+",
                    Style::default().bg(Color::Rgb(16, 48, 24)).fg(Color::White),
                    Style::default().fg(Color::Green),
                ),
                DiffRowKind::Removed => (
                    "-",
                    Style::default().bg(Color::Rgb(56, 20, 20)).fg(Color::White),
                    Style::default().fg(Color::Red),
                ),
                _ => (" ", Style::default(), Style::default().fg(Color::DarkGray)),
            };

            let gutter = format!("{old_s} {new_s} {prefix} ");
            let gutter_w = display_width(&gutter);
            let body_budget = max_width.saturating_sub(gutter_w);
            let normalized = row.text.replace('\t', "    ");

            let mut spans = vec![Span::styled(gutter, gutter_style)];
            if body_budget > 0 {
                // Only apply byte-offset syntax spans directly when no tabs expanded.
                let active_spans = if normalized.len() == row.text.len() {
                    if row.is_old_side {
                        old_spans
                    } else {
                        new_spans
                    }
                } else {
                    &[]
                };
                if let Some(br) = row.byte_range
                    && !active_spans.is_empty()
                {
                    let styled = style_line(&normalized, br, active_spans, line_style);
                    let mut remaining = body_budget;
                    for sp in styled {
                        if remaining == 0 {
                            break;
                        }
                        let w = display_width(sp.content.as_ref());
                        if w <= remaining {
                            spans.push(Span::styled(sp.content.into_owned(), sp.style));
                            remaining -= w;
                        } else {
                            let part = truncate_display(sp.content.as_ref(), remaining);
                            if !part.is_empty() {
                                spans.push(Span::styled(part, sp.style));
                            }
                            break;
                        }
                    }
                } else {
                    let clipped = truncate_display(&normalized, body_budget);
                    spans.push(Span::styled(clipped, line_style));
                }
            }
            Line::from(spans)
        }
    }
}

fn render_bottom_bar(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let content = match &state.status_toast {
        Some(toast) => Line::from(vec![Span::styled(
            truncate_display(&format!(" {toast} "), area.width as usize),
            Style::default()
                .bg(Color::Blue)
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        )]),
        None => Line::from(Span::styled(
            truncate_display(
                " j/k move | Tab/h/l pane | Space review | n/N finding | ]/[ hunk | f filter | s stage | x discard | e edit | y copy | ? help | q quit",
                area.width as usize,
            ),
            Style::default().fg(Color::Gray),
        )),
    };
    frame.render_widget(Paragraph::new(content), area);
}

fn render_help_modal(frame: &mut Frame<'_>, area: Rect) {
    let popup = centered_rect(area, 64, 18);
    frame.render_widget(Clear, popup);
    let block = Block::default()
        .title(" Help — Keybindings (Esc/? to close) ")
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Cyan));
    let lines = vec![
        Line::from("  j/k, Down/Up     Move cursor / scroll diff"),
        Line::from("  g / G            Jump to top / bottom"),
        Line::from("  Tab / h / l      Switch Queue / Diff pane"),
        Line::from("  Enter / c        Expand/collapse group (Enter opens diff)"),
        Line::from("  Space            Toggle reviewed & advance"),
        Line::from("  n / N            Next / previous finding across files"),
        Line::from("  ] / [            Next / previous hunk (or finding)"),
        Line::from("  f                Cycle filter: All / Findings / Unreviewed"),
        Line::from("  s                Stage hunk (Diff) or file (Queue)"),
        Line::from("  x                Discard hunk (worktree, confirm modal)"),
        Line::from("  e                Open file:line in $VISUAL / $EDITOR"),
        Line::from("  y                Copy agent re-prompt to clipboard"),
        Line::from("  r                Manual reload"),
        Line::from("  q / Ctrl+C       Quit"),
    ];
    frame.render_widget(Paragraph::new(lines).block(block), popup);
}

fn render_confirm_discard_modal(frame: &mut Frame<'_>, area: Rect, path: &str, hunk_index: usize) {
    let popup = centered_rect(area, 60, 7);
    frame.render_widget(Clear, popup);
    let block = Block::default()
        .title(" Confirm Discard ")
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Red));
    let prompt = truncate_display(
        &format!("Discard hunk in {path}? [y/N]"),
        popup.width.saturating_sub(4) as usize,
    );
    let lines = vec![
        Line::from(""),
        Line::from(Span::styled(
            format!("  {prompt}"),
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(
            format!(
                "  (Hunk #{} — reverses worktree changes via git apply -R)",
                hunk_index + 1
            ),
            Style::default().fg(Color::Gray),
        )),
    ];
    frame.render_widget(Paragraph::new(lines).block(block), popup);
}

fn centered_rect(area: Rect, width: u16, height: u16) -> Rect {
    let w = width.min(area.width);
    let h = height.min(area.height);
    let x = area.x + (area.width.saturating_sub(w)) / 2;
    let y = area.y + (area.height.saturating_sub(h)) / 2;
    Rect::new(x, y, w, h)
}

pub fn display_width(s: &str) -> usize {
    s.chars()
        .map(|c| UnicodeWidthChar::width(c).unwrap_or(0))
        .sum()
}

/// Safely truncate `s` to at most `max_cols` terminal display columns without
/// slicing mid-character or overflowing wide CJK/emoji glyphs.
pub fn truncate_display(s: &str, max_cols: usize) -> String {
    if max_cols == 0 {
        return String::new();
    }
    let mut out = String::new();
    let mut used = 0usize;
    for ch in s.chars() {
        if matches!(ch, '\n' | '\r') {
            break;
        }
        let w = UnicodeWidthChar::width(ch).unwrap_or(0);
        if used + w > max_cols {
            break;
        }
        out.push(ch);
        used += w;
    }
    out
}
