use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph};
use unicode_width::UnicodeWidthChar;

use crate::group::ReviewBucket;
use crate::report::sanitize_terminal_text;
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
            render_confirm_discard_modal(frame, area, path, *hunk_index, state.is_staged(path));
        }
    }
}

fn render_top_bar(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let s = &state.report.summary;
    let mech_add = s.lines_added.saturating_sub(s.meaningful_added);
    let mech_rem = s.lines_removed.saturating_sub(s.meaningful_removed);
    let sig_part = if s.signals_info > 0 {
        format!("Signals {} (+{} info)", s.signals_medium, s.signals_info)
    } else {
        format!("Signals {}", s.signals_medium)
    };
    let text = format!(
        " tovmek [{}] | meaningful +{}/-{} (mech +{}/-{}) | Reviewed {}/{} | Alerts {} | {sig_part} | Filter: {}",
        state.report.target,
        s.meaningful_added,
        s.meaningful_removed,
        mech_add,
        mech_rem,
        state.reviewed_count(),
        s.files_total,
        s.alerts_high,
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
    let mut active_group_dir: Option<String> = state.items
        [..=state.list_scroll.min(state.items.len() - 1)]
        .iter()
        .rev()
        .find_map(|it| match it {
            ListItem::Group { title, .. } => Some(strip_group_count_suffix(title).to_string()),
            ListItem::File { .. } => None,
        });

    let mut lines: Vec<Line<'static>> = Vec::with_capacity(visible_height);
    for (idx, item) in state
        .items
        .iter()
        .enumerate()
        .skip(state.list_scroll)
        .take(visible_height)
    {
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

        let line = match item {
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
                let clean = strip_group_count_suffix(title);
                active_group_dir = Some(clean.to_string());
                let prefix = format!("{caret} ");
                let suffix = format!(" [{file_count}]");
                let title_budget = max_width
                    .saturating_sub(display_width(&prefix))
                    .saturating_sub(display_width(&suffix));
                let header = if title_budget == 0 {
                    truncate_display(&format!("{prefix}{clean}{suffix}"), max_width)
                } else {
                    let clipped_title = if clean.contains('/') {
                        truncate_left_display(clean, title_budget)
                    } else {
                        truncate_display(clean, title_budget)
                    };
                    format!("{prefix}{clipped_title}{suffix}")
                };
                Line::from(Span::styled(
                    header,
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
                let staged_badge = if state.is_staged(path) {
                    " [staged]"
                } else {
                    ""
                };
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
                    .saturating_sub(display_width(staged_badge))
                    .saturating_sub(display_width(&badges));
                let display_path = active_group_dir
                    .as_deref()
                    .and_then(|dir| path.strip_prefix(dir))
                    .and_then(|rest| rest.strip_prefix('/'))
                    .unwrap_or(path.as_str());
                let name = truncate_left_display(display_path, budget);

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
                if !staged_badge.is_empty() {
                    spans.push(Span::styled(
                        staged_badge,
                        base_bg.fg(if selected { Color::White } else { Color::Green }),
                    ));
                }
                if !badges.is_empty() {
                    spans.push(Span::styled(
                        badges,
                        base_bg.fg(if selected { Color::White } else { badge_color }),
                    ));
                }
                Line::from(spans)
            }
        };
        lines.push(line);
    }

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
            let badge = if state.is_staged(path) {
                " [staged]"
            } else {
                ""
            };
            let max_t = area
                .width
                .saturating_sub(6)
                .saturating_sub(display_width(badge) as u16) as usize;
            let clipped = truncate_left_display(path, max_t);
            format!(" {clipped}{badge} ")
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
    let mut lines: Vec<Line<'static>> = Vec::with_capacity(visible_height);
    for row in visible_rows {
        let remaining = visible_height.saturating_sub(lines.len());
        if remaining == 0 {
            break;
        }
        lines.extend(format_diff_row(
            row, max_width, remaining, &new_spans, &old_spans,
        ));
    }

    frame.render_widget(Paragraph::new(lines), inner);
}

fn format_diff_row(
    row: &crate::tui::diff_view::DiffRow,
    max_width: usize,
    max_lines: usize,
    new_spans: &[HighlightSpan],
    old_spans: &[HighlightSpan],
) -> Vec<Line<'static>> {
    match row.kind {
        DiffRowKind::HunkHeader => {
            let style = Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD);
            wrap_styled_spans(
                vec![Span::styled(row.text.clone(), style)],
                max_width,
                max_lines,
            )
            .into_iter()
            .map(Line::from)
            .collect()
        }
        DiffRowKind::FindingBanner(sev, kind) => {
            let (fg, bg) = match (sev, kind) {
                (Severity::High, FindingKind::Alert) => (Color::White, Color::Red),
                (Severity::Medium, _) => (Color::Black, Color::Yellow),
                _ => (Color::Black, Color::Cyan),
            };
            let style = Style::default().fg(fg).bg(bg).add_modifier(Modifier::BOLD);
            wrap_styled_spans(
                vec![Span::styled(format!(" {} ", row.text), style)],
                max_width,
                max_lines,
            )
            .into_iter()
            .map(Line::from)
            .collect()
        }
        DiffRowKind::Notice => {
            let style = Style::default().fg(Color::DarkGray);
            wrap_styled_spans(
                vec![Span::styled(row.text.clone(), style)],
                max_width,
                max_lines,
            )
            .into_iter()
            .map(Line::from)
            .collect()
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
            if body_budget == 0 {
                return vec![Line::from(Span::styled(
                    truncate_display(&gutter, max_width),
                    gutter_style,
                ))];
            }

            let active_spans = if row.is_old_side {
                old_spans
            } else {
                new_spans
            };
            let styled_body: Vec<Span<'static>> = if let Some(br) = row.byte_range
                && !active_spans.is_empty()
            {
                style_line(&row.text, br, active_spans, line_style)
                    .into_iter()
                    .map(|sp| Span::styled(sp.content.replace('\t', "    "), sp.style))
                    .collect()
            } else {
                vec![Span::styled(row.text.replace('\t', "    "), line_style)]
            };

            let cont_gutter = format!("{}↳ ", " ".repeat(gutter_w.saturating_sub(2)));
            wrap_styled_spans(styled_body, body_budget, max_lines)
                .into_iter()
                .enumerate()
                .map(|(i, chunk)| {
                    let mut spans = Vec::with_capacity(chunk.len() + 1);
                    if i == 0 {
                        spans.push(Span::styled(gutter.clone(), gutter_style));
                    } else {
                        spans.push(Span::styled(
                            cont_gutter.clone(),
                            Style::default().fg(Color::DarkGray),
                        ));
                    }
                    spans.extend(chunk);
                    Line::from(spans)
                })
                .collect()
        }
    }
}

fn wrap_styled_spans(
    spans: Vec<Span<'static>>,
    width: usize,
    max_lines: usize,
) -> Vec<Vec<Span<'static>>> {
    if max_lines == 0 {
        return Vec::new();
    }
    if width == 0 {
        return vec![Vec::new()];
    }

    let mut out: Vec<Vec<Span<'static>>> = Vec::new();
    let mut cur_line: Vec<Span<'static>> = Vec::new();
    let mut cur_w = 0usize;

    'outer: for span in spans {
        let style = span.style;
        let safe = sanitize_terminal_text(&span.content);
        let mut buf = String::new();
        for ch in safe.chars() {
            if ch == '\n' {
                break;
            }
            let w = UnicodeWidthChar::width(ch).unwrap_or(0);
            if cur_w > 0 && cur_w + w > width {
                if !buf.is_empty() {
                    cur_line.push(Span::styled(std::mem::take(&mut buf), style));
                }
                out.push(std::mem::take(&mut cur_line));
                cur_w = 0;
                if out.len() >= max_lines {
                    break 'outer;
                }
            }
            buf.push(ch);
            cur_w += w;
        }
        if !buf.is_empty() {
            cur_line.push(Span::styled(buf, style));
        }
    }

    if out.len() < max_lines && (!cur_line.is_empty() || out.is_empty()) {
        out.push(cur_line);
    }
    out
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

fn render_confirm_discard_modal(
    frame: &mut Frame<'_>,
    area: Rect,
    path: &str,
    hunk_index: usize,
    is_staged: bool,
) {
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
    let detail = if is_staged {
        format!(
            "  (Hunk #{} — WARN: staged changes; reverses worktree)",
            hunk_index + 1
        )
    } else {
        format!(
            "  (Hunk #{} — reverses worktree changes via git apply -R)",
            hunk_index + 1
        )
    };
    let detail_color = if is_staged {
        Color::Yellow
    } else {
        Color::Gray
    };
    let lines = vec![
        Line::from(""),
        Line::from(Span::styled(
            format!("  {prompt}"),
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(
            truncate_display(&detail, popup.width.saturating_sub(2) as usize),
            Style::default().fg(detail_color),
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

fn strip_group_count_suffix(title: &str) -> &str {
    let Some((prefix, tail)) = title.rsplit_once(" (") else {
        return title;
    };
    if prefix.is_empty() {
        return title;
    }
    let count = tail
        .strip_suffix(" files)")
        .or_else(|| tail.strip_suffix(" file)"))
        .or_else(|| tail.strip_suffix(" collapsed)"));
    match count {
        Some(n) if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) => prefix,
        _ => title,
    }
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
    let safe = sanitize_terminal_text(s);
    let mut out = String::new();
    let mut used = 0usize;
    for ch in safe.chars() {
        if ch == '\n' {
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

/// Safely left-truncate `s` to at most `max_cols` terminal display columns,
/// prefixing with `…` so trailing filenames remain visible.
pub fn truncate_left_display(s: &str, max_cols: usize) -> String {
    let safe = sanitize_terminal_text(s);
    let line = safe.split('\n').next().unwrap_or("");
    if max_cols == 0 {
        return String::new();
    }
    if display_width(line) <= max_cols {
        return line.to_string();
    }
    if max_cols == 1 {
        return "…".to_string();
    }
    let budget = max_cols - 1;
    let mut kept = Vec::new();
    let mut used = 0usize;
    for ch in line.chars().rev() {
        let w = UnicodeWidthChar::width(ch).unwrap_or(0);
        if used + w > budget || (w == 0 && used == budget) {
            break;
        }
        kept.push(ch);
        used += w;
    }
    kept.reverse();
    let mut out = String::with_capacity(3 + kept.len() * 2);
    out.push('…');
    out.extend(kept);
    out
}
