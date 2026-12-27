use std::collections::{HashMap, HashSet};

use crate::classify::FileTier;
use crate::rules::{FindingKind, Severity};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqlFinding {
    pub line: usize,
    pub end_line: usize,
    pub severity: Severity,
    pub kind: FindingKind,
    pub message: String,
    pub evidence: String,
}

pub fn is_sql_file(path: &str) -> bool {
    path.to_ascii_lowercase().ends_with(".sql")
}

pub fn should_skip_sql_path(path: &str, tier: FileTier) -> bool {
    if tier == FileTier::Test {
        return true;
    }
    let norm = path.replace('\\', "/").to_ascii_lowercase();
    norm.starts_with("seeds/")
        || norm.starts_with("seed/")
        || norm.starts_with("fixtures/")
        || norm.starts_with("fixture/")
        || norm.contains("/seeds/")
        || norm.contains("/seed/")
        || norm.contains("/fixtures/")
        || norm.contains("/fixture/")
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokKind {
    Word,
    Ident,
    String,
    Punct(char),
}

#[derive(Debug, Clone)]
struct Tok {
    kind: TokKind,
    lower: String,
    line: usize,
    depth: usize,
}

struct Statement {
    start_line: usize,
    end_line: usize,
    tokens: Vec<Tok>,
}

pub fn scan_sql_migration(bytes: &[u8], added_lines: &HashSet<usize>) -> Vec<SqlFinding> {
    if added_lines.is_empty() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(bytes);
    let statements = split_sql_statements(&text);

    // Record tables/columns created earlier in the same migration file so same-file
    // scratch tables (e.g. `CREATE TABLE temp_stage` + `DROP TABLE temp_stage`) stay suppressed,
    // while keeping schema qualifiers and TEMP/TEMPORARY isolation intact.
    let mut created_tables: HashSet<(Option<String>, String, bool)> = HashSet::new();
    let mut added_columns: HashMap<(Option<String>, String), HashSet<String>> = HashMap::new();
    let mut findings = Vec::new();

    for stmt in &statements {
        if stmt.tokens.is_empty() {
            continue;
        }
        let overlaps_added = added_lines
            .iter()
            .any(|&ln| ln >= stmt.start_line && ln <= stmt.end_line);

        record_created_or_added(&stmt.tokens, &mut created_tables, &mut added_columns);

        if !overlaps_added {
            continue;
        }

        analyze_statement(stmt, &created_tables, &added_columns, &mut findings);
    }

    findings
}

fn split_sql_statements(text: &str) -> Vec<Statement> {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut in_down = false;
    let mut depth = 0usize;
    let mut cur: Vec<Tok> = Vec::new();
    let mut out: Vec<Statement> = Vec::new();

    let flush = |cur: &mut Vec<Tok>, out: &mut Vec<Statement>| {
        if let (Some(first), Some(last)) = (cur.first(), cur.last()) {
            out.push(Statement {
                start_line: first.line,
                end_line: last.line,
                tokens: std::mem::take(cur),
            });
        } else {
            cur.clear();
        }
    };

    while i < len {
        let b = bytes[i];
        if b == b'\n' {
            line += 1;
            i += 1;
            continue;
        }
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }

        // Line comment: `-- ...`
        if b == b'-' && i + 1 < len && bytes[i + 1] == b'-' {
            let start = i + 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            let comment = text[start..i].trim().to_ascii_lowercase();
            if is_down_marker(&comment) {
                flush(&mut cur, &mut out);
                depth = 0;
                in_down = true;
            } else if is_up_marker(&comment) {
                flush(&mut cur, &mut out);
                depth = 0;
                in_down = false;
            }
            continue;
        }

        // Block comment: `/* ... */`
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            while i < len {
                if bytes[i] == b'\n' {
                    line += 1;
                }
                if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                    i += 2;
                    break;
                }
                i += 1;
            }
            continue;
        }

        // Dollar-quoted block: `$$...$$` or `$tag$...$tag$`
        if b == b'$'
            && let Some(tag_end) = match_dollar_quote_tag(bytes, i)
        {
            let tag = &bytes[i..=tag_end];
            let tok_line = line;
            i = tag_end + 1;
            while i < len {
                if bytes[i] == b'\n' {
                    line += 1;
                }
                if bytes[i] == b'$' && bytes[i..].starts_with(tag) {
                    i += tag.len();
                    break;
                }
                i += 1;
            }
            if !in_down {
                cur.push(Tok {
                    kind: TokKind::String,
                    lower: String::new(),
                    line: tok_line,
                    depth,
                });
            }
            continue;
        }

        // Single-quoted string literal:
        // - Postgres E'...' strings always treat backslash as escape.
        // - Plain strings follow ANSI/Postgres default (literal `\`), except MySQL-style
        //   `\'` when another quote closes the string on the same line.
        if b == b'\'' {
            let postgres_escape = i > 0
                && matches!(bytes[i - 1], b'E' | b'e')
                && (i == 1 || !(bytes[i - 2].is_ascii_alphanumeric() || bytes[i - 2] == b'_'));
            let tok_line = line;
            i += 1;
            while i < len {
                if bytes[i] == b'\n' {
                    line += 1;
                }
                if bytes[i] == b'\\' && i + 1 < len {
                    if postgres_escape {
                        if bytes[i + 1] == b'\n' {
                            line += 1;
                        }
                        i += 2;
                        continue;
                    }
                    if bytes[i + 1] == b'\'' && is_mysql_escaped_quote(&bytes[i + 2..]) {
                        i += 2;
                        continue;
                    }
                }
                if bytes[i] == b'\'' {
                    if i + 1 < len && bytes[i + 1] == b'\'' {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            if !in_down {
                cur.push(Tok {
                    kind: TokKind::String,
                    lower: String::new(),
                    line: tok_line,
                    depth,
                });
            }
            continue;
        }

        // Quoted identifier: `"..."` or `` `...` ``
        if b == b'"' || b == b'`' {
            let quote = b;
            let tok_line = line;
            let mut val = String::new();
            i += 1;
            let mut start = i;
            while i < len {
                if bytes[i] == b'\n' {
                    line += 1;
                }
                if bytes[i] == quote {
                    val.push_str(&text[start..i]);
                    if i + 1 < len && bytes[i + 1] == quote {
                        val.push(quote as char);
                        i += 2;
                        start = i;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            if !in_down {
                cur.push(Tok {
                    kind: TokKind::Ident,
                    lower: val.to_ascii_lowercase(),
                    line: tok_line,
                    depth,
                });
            }
            continue;
        }

        // Top-level statement terminator and structural punctuation
        if matches!(b, b';' | b'(' | b')' | b',' | b'.' | b'=') {
            if b == b';' && depth == 0 {
                flush(&mut cur, &mut out);
                i += 1;
                continue;
            }
            if b == b'(' {
                if !in_down {
                    cur.push(Tok {
                        kind: TokKind::Punct('('),
                        lower: "(".to_string(),
                        line,
                        depth,
                    });
                }
                depth += 1;
            } else if b == b')' {
                depth = depth.saturating_sub(1);
                if !in_down {
                    cur.push(Tok {
                        kind: TokKind::Punct(')'),
                        lower: ")".to_string(),
                        line,
                        depth,
                    });
                }
            } else if !in_down {
                let ch = b as char;
                cur.push(Tok {
                    kind: TokKind::Punct(ch),
                    lower: ch.to_string(),
                    line,
                    depth,
                });
            }
            i += 1;
            continue;
        }

        // Bare word / identifier
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            let tok_line = line;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            if !in_down {
                cur.push(Tok {
                    kind: TokKind::Word,
                    lower: text[start..i].to_ascii_lowercase(),
                    line: tok_line,
                    depth,
                });
            }
            continue;
        }

        // Skip numbers, operators, and UTF-8 bytes cleanly.
        if let Some(ch) = text[i..].chars().next() {
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    flush(&mut cur, &mut out);
    out
}

fn match_dollar_quote_tag(bytes: &[u8], pos: usize) -> Option<usize> {
    let len = bytes.len();
    let mut i = pos + 1;
    if i >= len {
        return None;
    }
    if bytes[i] == b'$' {
        return Some(i);
    }
    if !(bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') {
        return None;
    }
    i += 1;
    while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
        i += 1;
    }
    if i < len && bytes[i] == b'$' {
        Some(i)
    } else {
        None
    }
}

fn is_down_marker(comment: &str) -> bool {
    comment.starts_with("+goose down")
        || comment.starts_with("migrate:down")
        || comment.starts_with("@migrate:down")
        || comment.starts_with("down migration")
        || comment == "down"
}

fn is_up_marker(comment: &str) -> bool {
    comment.starts_with("+goose up")
        || comment.starts_with("migrate:up")
        || comment.starts_with("@migrate:up")
        || comment.starts_with("up migration")
        || comment == "up"
}

fn is_word(tok: &Tok, kw: &str) -> bool {
    tok.kind == TokKind::Word && tok.lower == kw
}

fn is_ident(tok: &Tok) -> bool {
    matches!(tok.kind, TokKind::Word | TokKind::Ident)
}

type QualifiedName = (Option<String>, String);

fn is_mysql_escaped_quote(rest: &[u8]) -> bool {
    let mut i = 0usize;
    let mut quotes = 0usize;
    while i < rest.len() && rest[i] != b'\n' {
        if rest[i] == b'\'' {
            if rest.get(i + 1) == Some(&b'\'') {
                i += 2;
                continue;
            }
            quotes += 1;
        }
        i += 1;
    }
    quotes % 2 == 1
}

fn parse_qualified_name(tokens: &[Tok], mut idx: usize) -> Option<(QualifiedName, usize)> {
    let first = tokens.get(idx)?;
    if !is_ident(first) {
        return None;
    }
    let mut parts = vec![first.lower.clone()];
    idx += 1;
    while idx + 1 < tokens.len()
        && tokens[idx].kind == TokKind::Punct('.')
        && is_ident(&tokens[idx + 1])
    {
        parts.push(tokens[idx + 1].lower.clone());
        idx += 2;
    }
    let table = parts.pop()?;
    let schema = if parts.is_empty() {
        None
    } else {
        Some(parts.join("."))
    };
    Some(((schema, table), idx))
}

fn format_qname(q: &QualifiedName) -> &str {
    &q.1
}

fn is_created_table(
    created: &HashSet<(Option<String>, String, bool)>,
    target: &QualifiedName,
) -> bool {
    created.iter().any(|(cs, ct, is_temp)| {
        if ct != &target.1 {
            return false;
        }
        if *is_temp {
            return target.0.is_none() || target.0.as_deref() == Some("pg_temp");
        }
        match (cs, &target.0) {
            (Some(a), Some(b)) => a == b,
            (None, None) => true,
            _ => false,
        }
    })
}

fn added_cols_for_table<'a>(
    added_columns: &'a HashMap<QualifiedName, HashSet<String>>,
    target: &QualifiedName,
) -> Option<&'a HashSet<String>> {
    added_columns.get(target)
}

fn skip_optional_words(tokens: &[Tok], mut idx: usize, seq: &[&str]) -> usize {
    for kw in seq {
        if tokens.get(idx).is_some_and(|t| is_word(t, kw)) {
            idx += 1;
        } else {
            return idx;
        }
    }
    idx
}

fn skip_cte_prefix(tokens: &[Tok]) -> usize {
    if !tokens.first().is_some_and(|t| is_word(t, "with")) {
        return 0;
    }
    let mut i = 1;
    if tokens.get(i).is_some_and(|t| is_word(t, "recursive")) {
        i += 1;
    }
    while i < tokens.len() {
        // CTE name
        if !tokens.get(i).is_some_and(is_ident) {
            break;
        }
        i += 1;
        // Optional column list (...)
        if tokens.get(i).is_some_and(|t| t.kind == TokKind::Punct('(')) {
            i = skip_balanced_parens(tokens, i);
        }
        // AS [NOT] [MATERIALIZED] (...)
        if !tokens.get(i).is_some_and(|t| is_word(t, "as")) {
            break;
        }
        i += 1;
        if tokens.get(i).is_some_and(|t| is_word(t, "not")) {
            i += 1;
        }
        if tokens.get(i).is_some_and(|t| is_word(t, "materialized")) {
            i += 1;
        }
        if tokens.get(i).is_some_and(|t| t.kind == TokKind::Punct('(')) {
            i = skip_balanced_parens(tokens, i);
        } else {
            break;
        }
        if tokens.get(i).is_some_and(|t| t.kind == TokKind::Punct(',')) {
            i += 1;
        } else {
            break;
        }
    }
    i
}

fn skip_balanced_parens(tokens: &[Tok], open_idx: usize) -> usize {
    let base = tokens[open_idx].depth;
    let mut i = open_idx + 1;
    while i < tokens.len() {
        if tokens[i].kind == TokKind::Punct(')') && tokens[i].depth == base {
            return i + 1;
        }
        i += 1;
    }
    tokens.len()
}

fn record_created_or_added(
    tokens: &[Tok],
    created_tables: &mut HashSet<(Option<String>, String, bool)>,
    added_columns: &mut HashMap<QualifiedName, HashSet<String>>,
) {
    if tokens.first().is_some_and(|t| is_word(t, "create")) {
        let mut i = 1;
        let mut is_temp = false;
        while tokens.get(i).is_some_and(|t| {
            t.kind == TokKind::Word
                && matches!(
                    t.lower.as_str(),
                    "temp" | "temporary" | "global" | "local" | "unlogged"
                )
        }) {
            if matches!(tokens[i].lower.as_str(), "temp" | "temporary") {
                is_temp = true;
            }
            i += 1;
        }
        if tokens.get(i).is_some_and(|t| is_word(t, "table")) {
            i += 1;
            i = skip_optional_words(tokens, i, &["if", "not", "exists"]);
            if let Some(((schema, table), _)) = parse_qualified_name(tokens, i) {
                created_tables.insert((schema, table, is_temp));
            }
        }
        return;
    }

    if let Some((table, mut i)) = parse_alter_table_header(tokens) {
        while i < tokens.len() {
            if tokens[i].depth == 0 && is_word(&tokens[i], "add") {
                let mut j = i + 1;
                let has_column_kw = tokens.get(j).is_some_and(|t| is_word(t, "column"));
                if has_column_kw {
                    j += 1;
                }
                if !has_column_kw
                    && tokens.get(j).is_some_and(|t| {
                        t.kind == TokKind::Word
                            && matches!(
                                t.lower.as_str(),
                                "constraint"
                                    | "primary"
                                    | "unique"
                                    | "foreign"
                                    | "check"
                                    | "index"
                                    | "key"
                                    | "exclude"
                            )
                    })
                {
                    i = advance_to_next_top_comma(tokens, j);
                    continue;
                }
                j = skip_optional_words(tokens, j, &["if", "not", "exists"]);
                if let Some(((_, col), next)) = parse_qualified_name(tokens, j) {
                    added_columns.entry(table.clone()).or_default().insert(col);
                    i = advance_to_next_top_comma(tokens, next);
                    continue;
                }
            }
            i = advance_to_next_top_comma(tokens, i + 1);
        }
    }
}

fn parse_alter_table_header(tokens: &[Tok]) -> Option<(QualifiedName, usize)> {
    if !tokens.first().is_some_and(|t| is_word(t, "alter")) {
        return None;
    }
    if !tokens.get(1).is_some_and(|t| is_word(t, "table")) {
        return None;
    }
    let mut i = 2;
    i = skip_optional_words(tokens, i, &["if", "exists"]);
    if tokens.get(i).is_some_and(|t| is_word(t, "only")) {
        i += 1;
    }
    parse_qualified_name(tokens, i)
}

fn advance_to_next_top_comma(tokens: &[Tok], mut idx: usize) -> usize {
    while idx < tokens.len() {
        if tokens[idx].depth == 0 && tokens[idx].kind == TokKind::Punct(',') {
            return idx + 1;
        }
        idx += 1;
    }
    tokens.len()
}

fn analyze_statement(
    stmt: &Statement,
    created_tables: &HashSet<(Option<String>, String, bool)>,
    added_columns: &HashMap<QualifiedName, HashSet<String>>,
    out: &mut Vec<SqlFinding>,
) {
    let tokens = &stmt.tokens;
    let start = skip_cte_prefix(tokens);
    let Some(first) = tokens.get(start) else {
        return;
    };

    // DROP TABLE [IF EXISTS] <t1> [, <t2> ...]
    if is_word(first, "drop") && tokens.get(start + 1).is_some_and(|t| is_word(t, "table")) {
        let mut i = start + 2;
        i = skip_optional_words(tokens, i, &["if", "exists"]);
        while let Some((table, next)) = parse_qualified_name(tokens, i) {
            if !is_created_table(created_tables, &table) {
                let tname = format_qname(&table);
                out.push(SqlFinding {
                    line: stmt.start_line,
                    end_line: stmt.end_line,
                    severity: Severity::High,
                    kind: FindingKind::Alert,
                    message: format!("Destructive SQL migration: DROP TABLE `{tname}`"),
                    evidence: format!("DROP TABLE {tname}"),
                });
            }
            if tokens
                .get(next)
                .is_some_and(|t| t.depth == 0 && t.kind == TokKind::Punct(','))
            {
                i = next + 1;
            } else {
                break;
            }
        }
        return;
    }

    // TRUNCATE [TABLE] [ONLY] <t1> [, <t2> ...]
    if is_word(first, "truncate") {
        let mut i = start + 1;
        if tokens.get(i).is_some_and(|t| is_word(t, "table")) {
            i += 1;
        }
        loop {
            if tokens.get(i).is_some_and(|t| is_word(t, "only")) {
                i += 1;
            }
            let Some((table, next)) = parse_qualified_name(tokens, i) else {
                break;
            };
            if !is_created_table(created_tables, &table) {
                let tname = format_qname(&table);
                out.push(SqlFinding {
                    line: stmt.start_line,
                    end_line: stmt.end_line,
                    severity: Severity::High,
                    kind: FindingKind::Alert,
                    message: format!("Destructive SQL migration: TRUNCATE `{tname}`"),
                    evidence: format!("TRUNCATE TABLE {tname}"),
                });
            }
            if tokens
                .get(next)
                .is_some_and(|t| t.depth == 0 && t.kind == TokKind::Punct(','))
            {
                i = next + 1;
            } else {
                break;
            }
        }
        return;
    }

    // ALTER TABLE <t> DROP [COLUMN] [IF EXISTS] <c>
    if start == 0
        && let Some((table, mut i)) = parse_alter_table_header(tokens)
    {
        if is_created_table(created_tables, &table) {
            return;
        }
        let tname = format_qname(&table);
        while i < tokens.len() {
            if tokens[i].depth == 0 && is_word(&tokens[i], "drop") {
                let mut j = i + 1;
                let has_column_kw = tokens.get(j).is_some_and(|t| is_word(t, "column"));
                if has_column_kw {
                    j += 1;
                }
                if !has_column_kw
                    && tokens.get(j).is_some_and(|t| {
                        t.kind == TokKind::Word
                            && matches!(
                                t.lower.as_str(),
                                "constraint"
                                    | "primary"
                                    | "unique"
                                    | "foreign"
                                    | "check"
                                    | "exclude"
                                    | "spatial"
                                    | "fulltext"
                                    | "index"
                                    | "key"
                                    | "default"
                                    | "not"
                            )
                    })
                {
                    i = advance_to_next_top_comma(tokens, j);
                    continue;
                }
                j = skip_optional_words(tokens, j, &["if", "exists"]);
                if let Some(((_, col), next)) = parse_qualified_name(tokens, j) {
                    out.push(SqlFinding {
                        line: tokens[i].line,
                        end_line: tokens[i].line,
                        severity: Severity::High,
                        kind: FindingKind::Alert,
                        message: format!(
                            "Destructive SQL migration: ALTER TABLE `{tname}` DROP COLUMN `{col}`"
                        ),
                        evidence: format!("ALTER TABLE {tname} DROP COLUMN {col}"),
                    });
                    i = advance_to_next_top_comma(tokens, next);
                    continue;
                }
            }
            i = advance_to_next_top_comma(tokens, i + 1);
        }
        return;
    }

    // DELETE FROM [ONLY] <t> without top-level WHERE
    if is_word(first, "delete") && tokens.get(start + 1).is_some_and(|t| is_word(t, "from")) {
        let mut i = start + 2;
        if tokens.get(i).is_some_and(|t| is_word(t, "only")) {
            i += 1;
        }
        if let Some((table, after_table)) = parse_qualified_name(tokens, i)
            && !is_created_table(created_tables, &table)
        {
            let has_where = tokens[after_table..]
                .iter()
                .any(|t| t.depth == 0 && is_word(t, "where"));
            if !has_where {
                let tname = format_qname(&table);
                out.push(SqlFinding {
                    line: first.line,
                    end_line: stmt.end_line,
                    severity: Severity::High,
                    kind: FindingKind::Alert,
                    message: format!(
                        "Destructive SQL migration: DELETE FROM `{tname}` without WHERE"
                    ),
                    evidence: format!("DELETE FROM {tname} (no WHERE)"),
                });
            }
        }
        return;
    }

    // UPDATE [ONLY] <t> SET <col> = ... without top-level WHERE
    if is_word(first, "update") {
        let mut i = start + 1;
        if tokens.get(i).is_some_and(|t| is_word(t, "only")) {
            i += 1;
        }
        if let Some((table, after_table)) = parse_qualified_name(tokens, i)
            && !is_created_table(created_tables, &table)
        {
            let has_where = tokens[after_table..]
                .iter()
                .any(|t| t.depth == 0 && is_word(t, "where"));
            if !has_where {
                let set_cols = extract_update_set_columns(&tokens[after_table..]);
                let is_new_col_backfill = !set_cols.is_empty()
                    && added_cols_for_table(added_columns, &table)
                        .is_some_and(|cols| set_cols.iter().all(|c| cols.contains(c)));
                if !is_new_col_backfill {
                    let tname = format_qname(&table);
                    out.push(SqlFinding {
                        line: first.line,
                        end_line: stmt.end_line,
                        severity: Severity::Medium,
                        kind: FindingKind::Signal,
                        message: format!("Broad SQL migration: UPDATE `{tname}` without WHERE"),
                        evidence: format!("UPDATE {tname} SET ... (no WHERE)"),
                    });
                }
            }
        }
    }
}

fn extract_update_set_columns(tokens: &[Tok]) -> Vec<String> {
    let Some(set_pos) = tokens
        .iter()
        .position(|t| t.depth == 0 && is_word(t, "set"))
    else {
        return Vec::new();
    };
    let mut cols = Vec::new();
    let mut i = set_pos + 1;
    while i < tokens.len() {
        let tok = &tokens[i];
        if tok.depth == 0
            && tok.kind == TokKind::Word
            && matches!(
                tok.lower.as_str(),
                "from" | "where" | "returning" | "order" | "limit"
            )
        {
            break;
        }
        if let Some(((_, col), next)) = parse_qualified_name(tokens, i)
            && tokens
                .get(next)
                .is_some_and(|t| t.kind == TokKind::Punct('='))
        {
            cols.push(col);
            i = advance_to_next_top_comma(tokens, next + 1);
            continue;
        }
        // Unrecognized SET target (e.g. tuple assignment `(a, b) = (...)`): do not suppress.
        return Vec::new();
    }
    cols
}

const ORM_DROP_PATTERNS: &[&str] = &[
    "dropTable(",
    "dropColumn(",
    "removeColumn(",
    "drop_table(",
    "drop_column(",
    "remove_column(",
    "Schema::drop(",
    "Schema::dropIfExists(",
    "DropTable(",
    "DropColumn(",
    "DeleteModel(",
    "RemoveField(",
];

pub fn scan_orm_migration(
    path: &str,
    bytes: &[u8],
    added_lines: &HashSet<usize>,
) -> Vec<SqlFinding> {
    if added_lines.is_empty() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(bytes);
    let lines: Vec<&str> = text.lines().collect();
    let ext = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    let is_py = ext == "py";
    let is_rb = ext == "rb";
    let down_mask = compute_down_mask(&lines, is_py, is_rb);
    let mut in_block_comment = false;
    let mut findings = Vec::new();

    for (idx, &raw_line) in lines.iter().enumerate() {
        let line_no = idx + 1;
        let code = strip_line_comments_and_blocks(raw_line, is_py || is_rb, &mut in_block_comment);
        if down_mask[idx] || !added_lines.contains(&line_no) {
            continue;
        }
        let trimmed = code.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(pat) = find_orm_drop_call(trimmed, is_rb) {
            findings.push(SqlFinding {
                line: line_no,
                end_line: line_no,
                severity: Severity::High,
                kind: FindingKind::Alert,
                message: format!("Destructive migration call `{pat}()`"),
                evidence: trimmed.to_string(),
            });
        }
    }

    findings
}

fn find_orm_drop_call(line: &str, is_rb: bool) -> Option<&'static str> {
    let masked = mask_string_literals(line);
    let bytes = masked.as_bytes();
    for &pat in ORM_DROP_PATTERNS {
        let mut from = 0;
        while let Some(rel) = masked[from..].find(pat) {
            let start = from + rel;
            from = start + pat.len();
            if start > 0 && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_') {
                continue;
            }
            return Some(pat.trim_end_matches('('));
        }
    }
    if is_rb {
        for &kw in &["drop_table", "remove_column", "drop_column"] {
            let mut from = 0;
            while let Some(rel) = masked[from..].find(kw) {
                let start = from + rel;
                let after = start + kw.len();
                from = after;
                if start > 0
                    && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_')
                {
                    continue;
                }
                let rest = masked[after..].trim_start();
                if masked[after..].starts_with(|c: char| c.is_ascii_whitespace())
                    && rest.starts_with([':', '\'', '"'])
                {
                    return Some(kw);
                }
            }
        }
    }
    None
}

fn mask_string_literals(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' && i + 1 < bytes.len() {
                out.push(' ');
                out.push(' ');
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
                out.push(b as char);
            } else {
                out.push(' ');
            }
            i += 1;
            continue;
        }
        if matches!(b, b'\'' | b'"' | b'`') {
            quote = Some(b);
            out.push(b as char);
            i += 1;
            continue;
        }
        if let Some(ch) = line[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn compute_down_mask(lines: &[&str], is_py: bool, is_rb: bool) -> Vec<bool> {
    let mut mask = vec![false; lines.len()];
    if is_py {
        let mut down_indent: Option<usize> = None;
        for (i, &raw) in lines.iter().enumerate() {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                mask[i] = down_indent.is_some();
                continue;
            }
            let indent = leading_indent(raw);
            if let Some(base) = down_indent {
                if indent <= base {
                    down_indent = None;
                } else {
                    mask[i] = true;
                    continue;
                }
            }
            if is_py_down_header(trimmed) {
                down_indent = Some(indent);
                mask[i] = true;
            }
        }
        return mask;
    }

    if is_rb {
        let mut rb_depth = 0usize;
        for (i, &raw) in lines.iter().enumerate() {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                mask[i] = rb_depth > 0;
                continue;
            }
            if rb_depth > 0 {
                mask[i] = true;
                rb_depth = update_ruby_depth(rb_depth, trimmed);
                continue;
            }
            if is_rb_down_header(trimmed) {
                rb_depth = 1;
                mask[i] = true;
            }
        }
        return mask;
    }

    // Brace-delimited languages (TS/JS/PHP/C#/Go/Java/etc.)
    let mut in_down = false;
    let mut awaiting_open = false;
    let mut brace_depth = 0i32;
    let mut in_block_comment = false;

    for (i, &raw) in lines.iter().enumerate() {
        let code = strip_line_comments_and_blocks(raw, false, &mut in_block_comment);
        let trimmed = code.trim();
        if !in_down && is_brace_down_header(trimmed) {
            in_down = true;
            awaiting_open = true;
            brace_depth = 0;
        }
        if in_down {
            mask[i] = true;
            let (opens, closes) = count_braces_outside_strings(trimmed);
            if awaiting_open && opens > 0 {
                awaiting_open = false;
            }
            if awaiting_open && trimmed.ends_with(';') {
                in_down = false;
                awaiting_open = false;
                continue;
            }
            brace_depth += opens - closes;
            if !awaiting_open && brace_depth <= 0 {
                in_down = false;
                brace_depth = 0;
            }
        }
    }
    mask
}

fn leading_indent(line: &str) -> usize {
    let mut width = 0;
    for b in line.bytes() {
        match b {
            b' ' => width += 1,
            b'\t' => width += 4,
            _ => break,
        }
    }
    width
}

fn is_py_down_header(trimmed: &str) -> bool {
    let rest = trimmed
        .strip_prefix("async ")
        .unwrap_or(trimmed)
        .strip_prefix("def ");
    rest.is_some_and(|r| r.starts_with("downgrade(") || r.starts_with("downgrade "))
}

fn is_rb_down_header(trimmed: &str) -> bool {
    let Some(rest) = trimmed.strip_prefix("def ") else {
        return false;
    };
    let rest = rest.strip_prefix("self.").unwrap_or(rest);
    rest == "down"
        || rest.starts_with("down(")
        || rest.starts_with("down ")
        || rest.starts_with("down;")
}

fn update_ruby_depth(mut depth: usize, trimmed: &str) -> usize {
    let first = trimmed
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .next()
        .unwrap_or("");
    if matches!(
        first,
        "def" | "class" | "module" | "if" | "unless" | "case" | "begin" | "while" | "until" | "for"
    ) || trimmed.ends_with(" do")
        || trimmed.contains(" do |")
    {
        depth += 1;
    }
    if first == "end" {
        depth = depth.saturating_sub(1);
    }
    depth
}

fn is_brace_down_header(trimmed: &str) -> bool {
    for needle in [
        "down(",
        "Down(",
        "down:",
        "down =",
        "Down =",
        "down=",
        "Down=",
        "exports.down",
        "module.exports.down",
    ] {
        let mut from = 0;
        while let Some(rel) = trimmed[from..].find(needle) {
            let start = from + rel;
            from = start + needle.len();
            let before_ok = start == 0
                || !(trimmed.as_bytes()[start - 1].is_ascii_alphanumeric()
                    || trimmed.as_bytes()[start - 1] == b'_');
            if !before_ok {
                continue;
            }
            // Avoid matching plain calls like `obj.down()` or `obj.down = ...` inside `up()`.
            if !needle.starts_with("exports.")
                && !needle.starts_with("module.")
                && start > 0
                && trimmed.as_bytes()[start - 1] == b'.'
            {
                continue;
            }
            // Avoid matching `down == ...` comparison.
            if (needle.ends_with('='))
                && trimmed.as_bytes().get(start + needle.len()) == Some(&b'=')
            {
                continue;
            }
            return true;
        }
    }
    false
}

fn count_braces_outside_strings(line: &str) -> (i32, i32) {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut quote: Option<u8> = None;
    let mut opens = 0;
    let mut closes = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if matches!(b, b'\'' | b'"' | b'`') {
            quote = Some(b);
        } else if b == b'{' {
            opens += 1;
        } else if b == b'}' {
            closes += 1;
        }
        i += 1;
    }
    (opens, closes)
}

fn strip_line_comments_and_blocks(line: &str, hash_comment: bool, in_block: &mut bool) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    let mut quote: Option<u8> = None;

    while i < bytes.len() {
        if *in_block {
            if bytes[i] == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                *in_block = false;
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' && i + 1 < bytes.len() {
                out.push('\\');
                i += 1;
                if let Some(ch) = line[i..].chars().next() {
                    out.push(ch);
                    i += ch.len_utf8();
                }
                continue;
            }
            if b == q {
                out.push(b as char);
                quote = None;
                i += 1;
                continue;
            }
            if let Some(ch) = line[i..].chars().next() {
                out.push(ch);
                i += ch.len_utf8();
            } else {
                break;
            }
            continue;
        }
        if hash_comment && b == b'#' {
            break;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            break;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            *in_block = true;
            i += 2;
            continue;
        }
        if matches!(b, b'\'' | b'"' | b'`') {
            quote = Some(b);
        }
        if let Some(ch) = line[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}
