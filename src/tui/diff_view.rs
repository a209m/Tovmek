use std::collections::HashMap;

use imara_diff::{Algorithm, Diff, InternedInput};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::Span;
use tree_sitter::{Node, Tree, TreeCursor};

use crate::parse::{Lang, parse_bytes};
use crate::rules::{Finding, FindingKind, Severity};

const CONTEXT_LINES: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenKind {
    Keyword,
    String,
    Comment,
    Number,
    Type,
    Function,
    Constant,
}

impl TokenKind {
    pub fn style(self) -> Style {
        match self {
            Self::Keyword => Style::default()
                .fg(Color::Magenta)
                .add_modifier(Modifier::BOLD),
            Self::String => Style::default().fg(Color::Green),
            Self::Comment => Style::default()
                .fg(Color::DarkGray)
                .add_modifier(Modifier::ITALIC),
            Self::Number => Style::default().fg(Color::Cyan),
            Self::Type => Style::default().fg(Color::Yellow),
            Self::Function => Style::default().fg(Color::Blue),
            Self::Constant => Style::default().fg(Color::LightCyan),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HighlightSpan {
    pub start: usize,
    pub end: usize,
    pub kind: TokenKind,
}

#[derive(Debug, Clone)]
struct CachedTree {
    path: String,
    lang: Lang,
    bytes: Vec<u8>,
    tree: Tree,
}

/// Lazy single-file CST cache used only by the interactive TUI viewport highlighter.
#[derive(Debug, Default)]
pub struct SyntaxCache {
    new_cache: Option<CachedTree>,
    old_cache: Option<CachedTree>,
}

impl SyntaxCache {
    pub fn clear(&mut self) {
        self.new_cache = None;
        self.old_cache = None;
    }

    pub fn ensure(&mut self, path: &str, lang: Lang, bytes: &[u8], is_old: bool) -> Option<&Tree> {
        let slot = if is_old {
            &mut self.old_cache
        } else {
            &mut self.new_cache
        };
        let needs_parse = match slot {
            Some(c) => c.path != path || c.lang != lang || c.bytes.as_slice() != bytes,
            None => true,
        };
        if needs_parse {
            let tree = parse_bytes(lang, bytes)?;
            *slot = Some(CachedTree {
                path: path.to_string(),
                lang,
                bytes: bytes.to_vec(),
                tree,
            });
        }
        slot.as_ref().map(|c| &c.tree)
    }

    pub fn get(&self, path: &str, is_old: bool) -> Option<(Lang, &[u8], &Tree)> {
        let slot = if is_old {
            &self.old_cache
        } else {
            &self.new_cache
        };
        slot.as_ref()
            .filter(|c| c.path == path)
            .map(|c| (c.lang, c.bytes.as_slice(), &c.tree))
    }
}

/// Highlight only tree-sitter leaf nodes intersecting `[start_byte, end_byte)`.
pub fn highlight_byte_range(
    lang: Lang,
    tree: &Tree,
    start_byte: usize,
    end_byte: usize,
) -> Vec<HighlightSpan> {
    if start_byte >= end_byte {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut cursor = tree.walk();
    collect_viewport_spans(&mut cursor, lang, start_byte, end_byte, &mut out);
    out
}

fn collect_viewport_spans(
    cursor: &mut TreeCursor<'_>,
    lang: Lang,
    start_byte: usize,
    end_byte: usize,
    out: &mut Vec<HighlightSpan>,
) {
    let node = cursor.node();
    if node.end_byte() <= start_byte || node.start_byte() >= end_byte {
        return;
    }

    // Treat comments and simple string tokens atomically when they contain escape/fragment children.
    let kind = node.kind();
    if node.child_count() == 0 || is_atomic_highlight_node(kind) {
        if let Some(tok_kind) = classify_node(lang, node) {
            out.push(HighlightSpan {
                start: node.start_byte().max(start_byte),
                end: node.end_byte().min(end_byte),
                kind: tok_kind,
            });
        }
        return;
    }

    if cursor.goto_first_child_for_byte(start_byte).is_some() {
        loop {
            let child = cursor.node();
            if child.start_byte() >= end_byte {
                break;
            }
            if child.end_byte() > start_byte {
                collect_viewport_spans(cursor, lang, start_byte, end_byte, out);
            }
            if !cursor.goto_next_sibling() {
                break;
            }
        }
        cursor.goto_parent();
    }
}

fn is_atomic_highlight_node(kind: &str) -> bool {
    matches!(
        kind,
        "comment"
            | "line_comment"
            | "block_comment"
            | "string"
            | "string_literal"
            | "raw_string_literal"
            | "interpreted_string_literal"
            | "char_literal"
    )
}

fn classify_node(_lang: Lang, node: Node<'_>) -> Option<TokenKind> {
    let kind = node.kind();
    if is_comment_kind(kind) {
        return Some(TokenKind::Comment);
    }
    if is_string_kind(kind) {
        return Some(TokenKind::String);
    }
    if is_number_kind(kind) {
        return Some(TokenKind::Number);
    }
    if is_type_kind(kind) {
        return Some(TokenKind::Type);
    }
    if is_constant_kind(kind) {
        return Some(TokenKind::Constant);
    }

    if !node.is_named() {
        if is_keyword(kind) {
            return Some(TokenKind::Keyword);
        }
        return None;
    }

    match kind {
        "self" | "super" | "crate" | "this" => Some(TokenKind::Keyword),
        "identifier" | "field_identifier" | "property_identifier" => {
            let parent_kind = node.parent().map(|p| p.kind()).unwrap_or("");
            if matches!(
                parent_kind,
                "function_item"
                    | "function_declaration"
                    | "function_definition"
                    | "method_definition"
                    | "method_declaration"
                    | "call_expression"
            ) {
                Some(TokenKind::Function)
            } else if matches!(
                parent_kind,
                "type_alias" | "struct_item" | "class_declaration"
            ) {
                Some(TokenKind::Type)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn is_comment_kind(kind: &str) -> bool {
    matches!(kind, "comment" | "line_comment" | "block_comment")
}

fn is_string_kind(kind: &str) -> bool {
    matches!(
        kind,
        "string"
            | "string_literal"
            | "raw_string_literal"
            | "interpreted_string_literal"
            | "string_fragment"
            | "string_content"
            | "char_literal"
            | "escape_sequence"
    )
}

fn is_number_kind(kind: &str) -> bool {
    matches!(
        kind,
        "number"
            | "integer"
            | "float"
            | "integer_literal"
            | "float_literal"
            | "int_literal"
            | "imaginary_literal"
    )
}

fn is_type_kind(kind: &str) -> bool {
    matches!(
        kind,
        "type_identifier" | "primitive_type" | "predefined_type" | "builtin_type"
    )
}

fn is_constant_kind(kind: &str) -> bool {
    matches!(
        kind,
        "boolean" | "boolean_literal" | "true" | "false" | "none" | "null" | "nil"
    )
}

fn is_keyword(kind: &str) -> bool {
    matches!(
        kind,
        "fn" | "pub"
            | "let"
            | "mut"
            | "const"
            | "static"
            | "struct"
            | "enum"
            | "trait"
            | "impl"
            | "type"
            | "use"
            | "mod"
            | "where"
            | "if"
            | "else"
            | "match"
            | "for"
            | "while"
            | "loop"
            | "in"
            | "return"
            | "break"
            | "continue"
            | "async"
            | "await"
            | "unsafe"
            | "extern"
            | "def"
            | "class"
            | "from"
            | "import"
            | "as"
            | "with"
            | "try"
            | "except"
            | "finally"
            | "raise"
            | "yield"
            | "lambda"
            | "pass"
            | "elif"
            | "and"
            | "or"
            | "not"
            | "is"
            | "func"
            | "package"
            | "var"
            | "interface"
            | "map"
            | "chan"
            | "go"
            | "defer"
            | "select"
            | "case"
            | "default"
            | "switch"
            | "fallthrough"
            | "range"
            | "function"
            | "export"
            | "extends"
            | "implements"
            | "new"
            | "typeof"
            | "void"
            | "undefined"
            | "catch"
            | "throw"
            | "do"
            | "of"
    )
}

/// Convert a single source line into styled ratatui spans using precomputed viewport spans.
pub fn style_line<'a>(
    text: &'a str,
    line_byte_range: (usize, usize),
    spans: &[HighlightSpan],
    base_style: Style,
) -> Vec<Span<'a>> {
    let (line_start, line_end) = line_byte_range;
    if spans.is_empty() || line_start >= line_end {
        return vec![Span::styled(text, base_style)];
    }

    let mut out = Vec::new();
    let mut cursor = 0usize;
    let text_len = text.len();

    for sp in spans {
        if sp.end <= line_start {
            continue;
        }
        if sp.start >= line_end {
            break;
        }
        let rel_start = sp.start.saturating_sub(line_start).min(text_len);
        let rel_end = sp.end.saturating_sub(line_start).min(text_len);
        if rel_start >= rel_end || rel_start < cursor {
            continue;
        }
        if !text.is_char_boundary(rel_start) || !text.is_char_boundary(rel_end) {
            continue;
        }
        if rel_start > cursor && text.is_char_boundary(cursor) {
            out.push(Span::styled(&text[cursor..rel_start], base_style));
        }
        let fg = sp.kind.style();
        let merged = base_style.patch(fg);
        out.push(Span::styled(&text[rel_start..rel_end], merged));
        cursor = rel_end;
    }

    if cursor < text_len && text.is_char_boundary(cursor) {
        out.push(Span::styled(&text[cursor..], base_style));
    }
    if out.is_empty() {
        out.push(Span::styled(text, base_style));
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatchLineKind {
    Context,
    Added,
    Removed,
}

#[derive(Debug, Clone)]
pub struct PatchLine {
    pub kind: PatchLineKind,
    pub text: String,
    pub has_newline: bool,
}

#[derive(Debug, Clone)]
pub struct UnifiedHunk {
    pub old_start: usize,
    pub old_count: usize,
    pub new_start: usize,
    pub new_count: usize,
    pub display_row: usize,
    pub lines: Vec<PatchLine>,
}

impl UnifiedHunk {
    pub fn header(&self) -> String {
        format!(
            "@@ -{},{} +{},{} @@",
            self.old_start, self.old_count, self.new_start, self.new_count
        )
    }

    /// Build a standard unified git patch for this single hunk.
    pub fn to_patch(&self, path: &str, is_new_file: bool, is_deleted_file: bool) -> String {
        let mut out = String::new();
        let norm_path = path.replace('\\', "/");
        let a_path = format_patch_path('a', &norm_path);
        let b_path = format_patch_path('b', &norm_path);
        out.push_str(&format!("diff --git {a_path} {b_path}\n"));
        if is_new_file {
            out.push_str("--- /dev/null\n");
            out.push_str(&format!("+++ {b_path}\n"));
        } else if is_deleted_file {
            out.push_str("deleted file mode 100644\n");
            out.push_str(&format!("--- {a_path}\n"));
            out.push_str("+++ /dev/null\n");
        } else {
            out.push_str(&format!("--- {a_path}\n"));
            out.push_str(&format!("+++ {b_path}\n"));
        }
        out.push_str(&format!("{}\n", self.header()));
        for line in &self.lines {
            let prefix = match line.kind {
                PatchLineKind::Context => ' ',
                PatchLineKind::Added => '+',
                PatchLineKind::Removed => '-',
            };
            out.push(prefix);
            out.push_str(&line.text);
            out.push('\n');
            if !line.has_newline {
                out.push_str("\\ No newline at end of file\n");
            }
        }
        out
    }
}

fn format_patch_path(side: char, norm_path: &str) -> String {
    let raw = format!("{side}/{norm_path}");
    let needs_quote =
        norm_path.contains(['"', '\\', '\t', '\n', '\r']) || norm_path.contains(" b/");
    if !needs_quote {
        return raw;
    }
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffRowKind {
    HunkHeader,
    Context,
    Added,
    Removed,
    FindingBanner(Severity, FindingKind),
    Notice,
}

#[derive(Debug, Clone)]
pub struct DiffRow {
    pub kind: DiffRowKind,
    pub old_line: Option<usize>,
    pub new_line: Option<usize>,
    pub text: String,
    pub hunk_index: Option<usize>,
    pub byte_range: Option<(usize, usize)>,
    pub is_old_side: bool,
    pub finding_index: Option<usize>,
}

#[derive(Debug, Clone, Default)]
pub struct FileDiffView {
    pub hunks: Vec<UnifiedHunk>,
    pub rows: Vec<DiffRow>,
    pub is_new_file: bool,
    pub is_deleted_file: bool,
    pub is_binary: bool,
}

#[derive(Debug, Clone)]
struct RawLine<'a> {
    text: &'a str,
    start_byte: usize,
    end_byte: usize,
    has_newline: bool,
}

fn split_lines_with_offsets(text: &str) -> Vec<RawLine<'_>> {
    if text.is_empty() {
        return Vec::new();
    }
    let mut lines = Vec::new();
    let mut start = 0usize;
    let bytes = text.as_bytes();
    while start < bytes.len() {
        match bytes[start..].iter().position(|&b| b == b'\n') {
            Some(rel) => {
                let end = start + rel;
                let line_end = if end > start && bytes[end - 1] == b'\r' {
                    end - 1
                } else {
                    end
                };
                lines.push(RawLine {
                    text: &text[start..line_end],
                    start_byte: start,
                    end_byte: line_end,
                    has_newline: true,
                });
                start = end + 1;
            }
            None => {
                let end = bytes.len();
                let line_end = if end > start && bytes[end - 1] == b'\r' {
                    end - 1
                } else {
                    end
                };
                lines.push(RawLine {
                    text: &text[start..line_end],
                    start_byte: start,
                    end_byte: line_end,
                    has_newline: false,
                });
                break;
            }
        }
    }
    lines
}

/// Return true when a finding anchors to the old file version (deleted file,
/// old-only context line, or removed public export) rather than the new file.
pub(crate) fn is_old_side_finding(change: &str, f: &Finding) -> bool {
    change == "D"
        || f.context
            .as_ref()
            .is_some_and(|c| c.old_line.is_some() && c.new_line.is_none())
        || (f.rule_id == "public-api-changed"
            && (f.message.contains("removed") || f.message.contains("without re-export")))
}

/// Build unified diff rows with 3 context lines and inline finding banners.
pub fn build_file_diff(
    old_bytes: Option<&[u8]>,
    new_bytes: Option<&[u8]>,
    findings: &[&Finding],
    is_binary: bool,
) -> FileDiffView {
    if is_binary {
        return FileDiffView {
            is_binary: true,
            rows: vec![DiffRow {
                kind: DiffRowKind::Notice,
                old_line: None,
                new_line: None,
                text: "Binary file — diff preview unavailable.".to_string(),
                hunk_index: None,
                byte_range: None,
                is_old_side: false,
                finding_index: None,
            }],
            ..FileDiffView::default()
        };
    }

    let is_new_file = old_bytes.is_none();
    let is_deleted_file = new_bytes.is_none();
    let old_text = old_bytes
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .unwrap_or_default();
    let new_text = new_bytes
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .unwrap_or_default();

    let old_lines = split_lines_with_offsets(&old_text);
    let new_lines = split_lines_with_offsets(&new_text);

    let mut emitted_findings = vec![false; findings.len()];

    // Map findings by target line: old-side findings attach to Removed rows via old_line,
    // new-side findings attach to Context/Added rows via new_line. File-level findings go at top.
    let change = if is_deleted_file { "D" } else { "M" };
    let mut file_level_findings: Vec<(usize, &Finding, bool)> = Vec::new();
    let mut new_line_findings: HashMap<usize, Vec<(usize, &Finding)>> = HashMap::new();
    let mut old_line_findings: HashMap<usize, Vec<(usize, &Finding)>> = HashMap::new();
    for (idx, f) in findings.iter().enumerate() {
        let is_old = is_old_side_finding(change, f);
        if is_old {
            let target_line = f.context.as_ref().and_then(|c| c.old_line).or(f.line);
            match target_line {
                Some(line) if line > 0 => {
                    old_line_findings.entry(line).or_default().push((idx, f));
                }
                _ => {
                    emitted_findings[idx] = true;
                    file_level_findings.push((idx, f, true));
                }
            }
        } else {
            match f.line {
                Some(line) if line > 0 => {
                    new_line_findings.entry(line).or_default().push((idx, f));
                }
                _ => {
                    emitted_findings[idx] = true;
                    file_level_findings.push((idx, f, false));
                }
            }
        }
    }

    let mut rows = Vec::new();
    for (idx, f, is_old) in file_level_findings {
        rows.push(make_finding_banner(idx, f, None, is_old));
    }

    if old_text == new_text {
        let notice = if old_bytes == new_bytes {
            "No textual diff lines."
        } else {
            "File bytes changed (non-UTF-8 encoding difference)."
        };
        rows.push(DiffRow {
            kind: DiffRowKind::Notice,
            old_line: None,
            new_line: None,
            text: notice.to_string(),
            hunk_index: None,
            byte_range: None,
            is_old_side: false,
            finding_index: None,
        });
        return FileDiffView {
            rows,
            is_new_file,
            is_deleted_file,
            ..FileDiffView::default()
        };
    }

    let input = InternedInput::new(old_text.as_str(), new_text.as_str());
    let mut diff = Diff::compute(Algorithm::Histogram, &input);
    diff.postprocess_lines(&input);

    // Raw edit ranges (0-indexed half-open line indices).
    let raw_edits: Vec<(usize, usize, usize, usize)> = diff
        .hunks()
        .map(|h| {
            (
                h.before.start as usize,
                h.before.end as usize,
                h.after.start as usize,
                h.after.end as usize,
            )
        })
        .collect();

    // Merge edit groups whose 3-line context windows overlap or touch.
    let mut groups: Vec<Vec<(usize, usize, usize, usize)>> = Vec::new();
    for edit in raw_edits {
        if let Some(prev_group) = groups.last_mut() {
            let prev = *prev_group.last().expect("non-empty group");
            if edit.0 <= prev.1 + 2 * CONTEXT_LINES {
                prev_group.push(edit);
                continue;
            }
        }
        groups.push(vec![edit]);
    }

    let mut hunks = Vec::with_capacity(groups.len());

    for (hunk_idx, edits) in groups.into_iter().enumerate() {
        let first = edits[0];
        let last = *edits.last().expect("non-empty group");

        let win_old_start = first.0.saturating_sub(CONTEXT_LINES);
        let win_old_end = (last.1 + CONTEXT_LINES).min(old_lines.len());
        let win_new_start = first.2.saturating_sub(CONTEXT_LINES);
        let win_new_end = (last.3 + CONTEXT_LINES).min(new_lines.len());

        let old_count = win_old_end.saturating_sub(win_old_start);
        let new_count = win_new_end.saturating_sub(win_new_start);
        let header_old_start = if old_count == 0 {
            win_old_start
        } else {
            win_old_start + 1
        };
        let header_new_start = if new_count == 0 {
            win_new_start
        } else {
            win_new_start + 1
        };

        let display_row = rows.len();
        let header_text =
            format!("@@ -{header_old_start},{old_count} +{header_new_start},{new_count} @@");
        rows.push(DiffRow {
            kind: DiffRowKind::HunkHeader,
            old_line: None,
            new_line: None,
            text: header_text,
            hunk_index: Some(hunk_idx),
            byte_range: None,
            is_old_side: false,
            finding_index: None,
        });

        let mut patch_lines = Vec::new();
        let mut cur_old = win_old_start;
        let mut cur_new = win_new_start;

        for (e_old_s, e_old_e, e_new_s, e_new_e) in edits {
            // Leading / intervening context lines.
            while cur_old < e_old_s && cur_new < e_new_s {
                let ol = &old_lines[cur_old];
                let nl = &new_lines[cur_new];
                let new_no = cur_new + 1;
                if let Some(fs) = new_line_findings.get(&new_no) {
                    for &(f_idx, f) in fs {
                        emitted_findings[f_idx] = true;
                        rows.push(make_finding_banner(f_idx, f, Some(hunk_idx), false));
                    }
                }
                patch_lines.push(PatchLine {
                    kind: PatchLineKind::Context,
                    text: nl.text.to_string(),
                    has_newline: nl.has_newline,
                });
                rows.push(DiffRow {
                    kind: DiffRowKind::Context,
                    old_line: Some(cur_old + 1),
                    new_line: Some(new_no),
                    text: nl.text.to_string(),
                    hunk_index: Some(hunk_idx),
                    byte_range: Some((nl.start_byte, nl.end_byte)),
                    is_old_side: false,
                    finding_index: None,
                });
                let _ = ol;
                cur_old += 1;
                cur_new += 1;
            }

            // Removed lines.
            while cur_old < e_old_e {
                let ol = &old_lines[cur_old];
                let old_no = cur_old + 1;
                if let Some(fs) = old_line_findings.get(&old_no) {
                    for &(f_idx, f) in fs {
                        emitted_findings[f_idx] = true;
                        rows.push(make_finding_banner(f_idx, f, Some(hunk_idx), true));
                    }
                }
                patch_lines.push(PatchLine {
                    kind: PatchLineKind::Removed,
                    text: ol.text.to_string(),
                    has_newline: ol.has_newline,
                });
                rows.push(DiffRow {
                    kind: DiffRowKind::Removed,
                    old_line: Some(old_no),
                    new_line: None,
                    text: ol.text.to_string(),
                    hunk_index: Some(hunk_idx),
                    byte_range: Some((ol.start_byte, ol.end_byte)),
                    is_old_side: true,
                    finding_index: None,
                });
                cur_old += 1;
            }

            // Added lines.
            while cur_new < e_new_e {
                let nl = &new_lines[cur_new];
                let new_no = cur_new + 1;
                if let Some(fs) = new_line_findings.get(&new_no) {
                    for &(f_idx, f) in fs {
                        emitted_findings[f_idx] = true;
                        rows.push(make_finding_banner(f_idx, f, Some(hunk_idx), false));
                    }
                }
                patch_lines.push(PatchLine {
                    kind: PatchLineKind::Added,
                    text: nl.text.to_string(),
                    has_newline: nl.has_newline,
                });
                rows.push(DiffRow {
                    kind: DiffRowKind::Added,
                    old_line: None,
                    new_line: Some(new_no),
                    text: nl.text.to_string(),
                    hunk_index: Some(hunk_idx),
                    byte_range: Some((nl.start_byte, nl.end_byte)),
                    is_old_side: false,
                    finding_index: None,
                });
                cur_new += 1;
            }
        }

        // Trailing context lines.
        while cur_old < win_old_end && cur_new < win_new_end {
            let nl = &new_lines[cur_new];
            let new_no = cur_new + 1;
            if let Some(fs) = new_line_findings.get(&new_no) {
                for &(f_idx, f) in fs {
                    emitted_findings[f_idx] = true;
                    rows.push(make_finding_banner(f_idx, f, Some(hunk_idx), false));
                }
            }
            patch_lines.push(PatchLine {
                kind: PatchLineKind::Context,
                text: nl.text.to_string(),
                has_newline: nl.has_newline,
            });
            rows.push(DiffRow {
                kind: DiffRowKind::Context,
                old_line: Some(cur_old + 1),
                new_line: Some(new_no),
                text: nl.text.to_string(),
                hunk_index: Some(hunk_idx),
                byte_range: Some((nl.start_byte, nl.end_byte)),
                is_old_side: false,
                finding_index: None,
            });
            cur_old += 1;
            cur_new += 1;
        }

        hunks.push(UnifiedHunk {
            old_start: header_old_start,
            old_count,
            new_start: header_new_start,
            new_count,
            display_row,
            lines: patch_lines,
        });
    }

    // Any findings on lines outside changed hunks still surface at the top of the file view.
    let mut extra_banners = Vec::new();
    for (idx, f) in findings.iter().enumerate() {
        if !emitted_findings[idx] {
            extra_banners.push(make_finding_banner(
                idx,
                f,
                None,
                is_old_side_finding(change, f),
            ));
        }
    }
    if !extra_banners.is_empty() {
        let shift = extra_banners.len();
        for h in &mut hunks {
            h.display_row += shift;
        }
        extra_banners.extend(rows);
        rows = extra_banners;
    }

    FileDiffView {
        hunks,
        rows,
        is_new_file,
        is_deleted_file,
        is_binary: false,
    }
}

fn make_finding_banner(
    finding_idx: usize,
    f: &Finding,
    hunk_index: Option<usize>,
    is_old: bool,
) -> DiffRow {
    let badge = match f.severity {
        Severity::High => "HIGH",
        Severity::Medium => "MED",
        Severity::Info => "INFO",
    };
    let display_line = if is_old {
        f.context.as_ref().and_then(|c| c.old_line).or(f.line)
    } else {
        f.line
    };
    let loc = display_line.map(|l| format!("L{l} ")).unwrap_or_default();
    DiffRow {
        kind: DiffRowKind::FindingBanner(f.severity, f.kind),
        old_line: if is_old { display_line } else { None },
        new_line: if is_old { None } else { display_line },
        text: format!("[{badge}] {loc}{}: {}", f.rule_id, f.message),
        hunk_index,
        byte_range: None,
        is_old_side: is_old,
        finding_index: Some(finding_idx),
    }
}
