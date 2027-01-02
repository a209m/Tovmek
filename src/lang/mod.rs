pub mod c_cpp;
pub mod cond;
pub mod csharp;
pub mod expr;
pub mod go;
pub mod java;
pub mod php;
pub mod py;
pub mod rs;
pub mod ruby;
pub mod ts;

use tree_sitter::{Node, Tree};

use crate::ir::{
    ErrorSpan, FileSemantics, IgnoreDirective, PrimitiveKind, RiskPrimitive, Span,
    primitive_fingerprint,
};
use crate::parse::Lang;

pub fn extract(lang: Lang, bytes: &[u8], tree: &Tree, file_is_test: bool) -> FileSemantics {
    let mut sem = FileSemantics {
        syntax_errors: collect_error_spans(tree),
        ignores: collect_ignores(tree, bytes),
        ..FileSemantics::default()
    };

    match lang {
        Lang::TypeScript | Lang::Tsx => ts::extract(bytes, tree, file_is_test, &mut sem),
        Lang::Python => py::extract(bytes, tree, file_is_test, &mut sem),
        Lang::Go => go::extract(bytes, tree, file_is_test, &mut sem),
        Lang::Rust => rs::extract(bytes, tree, file_is_test, &mut sem),
        Lang::Php => php::extract(bytes, tree, file_is_test, &mut sem),
        Lang::Java => java::extract(bytes, tree, file_is_test, &mut sem),
        Lang::CSharp => csharp::extract(bytes, tree, file_is_test, &mut sem),
        Lang::Ruby => ruby::extract(bytes, tree, file_is_test, &mut sem),
        Lang::C => c_cpp::extract(bytes, tree, file_is_test, false, &mut sem),
        Lang::Cpp => c_cpp::extract(bytes, tree, file_is_test, true, &mut sem),
    }

    sem
}

pub(crate) fn node_span(node: Node<'_>) -> Span {
    let sp = node.start_position();
    let ep = node.end_position();
    Span {
        start_line: sp.row + 1,
        end_line: ep.row + 1,
        start_byte: node.start_byte(),
        end_byte: node.end_byte(),
    }
}

pub(crate) fn node_text<'a>(node: Node<'_>, bytes: &'a [u8]) -> &'a str {
    let slice = bytes.get(node.start_byte()..node.end_byte()).unwrap_or(&[]);
    std::str::from_utf8(slice).unwrap_or("")
}

pub(crate) fn is_comment_kind(kind: &str) -> bool {
    matches!(kind, "comment" | "line_comment" | "block_comment")
}

pub(crate) fn normalize_ws(s: &str) -> String {
    if s.is_ascii() {
        let bytes = s.as_bytes();
        let mut prev_space = true;
        let mut clean = true;
        for &b in bytes {
            match b {
                b' ' => {
                    if prev_space {
                        clean = false;
                        break;
                    }
                    prev_space = true;
                }
                b'\t' | b'\r' | b'\n' | b'\x0b' | b'\x0c' => {
                    clean = false;
                    break;
                }
                _ => prev_space = false,
            }
        }
        if clean && !bytes.last().is_some_and(|&b| b == b' ') {
            return s.to_string();
        }
    }
    let mut out = String::with_capacity(s.len());
    for part in s.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(part);
    }
    out
}

pub(crate) fn extract_signature(node: Node<'_>, body: Option<Node<'_>>, bytes: &[u8]) -> String {
    let start = node.start_byte();
    let end = body.map_or_else(|| node.end_byte(), |b| b.start_byte());
    let slice = bytes.get(start..end).unwrap_or(&[]);
    let raw = std::str::from_utf8(slice).unwrap_or("");
    normalize_ws(raw)
}

pub(crate) fn has_comment_inside(node: Node<'_>) -> bool {
    let mut cursor = node.walk();
    let mut stack = vec![node];
    while let Some(cur) = stack.pop() {
        if is_comment_kind(cur.kind()) {
            return true;
        }
        if cur.child_count() > 0 {
            for child in cur.children(&mut cursor) {
                stack.push(child);
            }
        }
    }
    false
}

/// Checks if any comment node exists strictly within the byte range `(start, end)`
/// as a sibling/descendant of `parent` (handles tree-sitter attaching trailing block comments
/// slightly differently across grammars).
pub(crate) fn has_comment_in_range(parent: Node<'_>, start: usize, end: usize) -> bool {
    let mut cursor = parent.walk();
    let mut stack = vec![parent];
    while let Some(cur) = stack.pop() {
        if cur.end_byte() <= start || cur.start_byte() >= end {
            continue;
        }
        if is_comment_kind(cur.kind()) && cur.start_byte() >= start && cur.end_byte() <= end {
            return true;
        }
        if cur.child_count() > 0 {
            for child in cur.children(&mut cursor) {
                stack.push(child);
            }
        }
    }
    false
}

pub(crate) const MAX_AST_DEPTH: usize = 128;

pub(crate) fn collect_error_spans(tree: &Tree) -> Vec<ErrorSpan> {
    let mut out = Vec::new();
    let mut stack: Vec<(Node<'_>, bool, usize)> = vec![(tree.root_node(), false, 0)];
    while let Some((node, exiting, before)) = stack.pop() {
        if exiting {
            if out.len() == before {
                let sp = node.start_position();
                let ep = node.end_position();
                out.push(ErrorSpan {
                    start_line: sp.row + 1,
                    end_line: ep.row + 1,
                    start_byte: node.start_byte(),
                    end_byte: node.end_byte(),
                });
            }
            continue;
        }

        if node.is_missing() {
            let sp = node.start_position();
            let ep = node.end_position();
            out.push(ErrorSpan {
                start_line: sp.row + 1,
                end_line: ep.row + 1,
                start_byte: node.start_byte(),
                end_byte: node.end_byte(),
            });
            continue;
        }

        if node.is_error() {
            let before = out.len();
            stack.push((node, true, before));
            let mut cursor = node.walk();
            let children: Vec<Node<'_>> = node
                .children(&mut cursor)
                .filter(|c| c.has_error())
                .collect();
            for child in children.into_iter().rev() {
                stack.push((child, false, 0));
            }
            continue;
        }

        if !node.has_error() {
            continue;
        }

        let mut cursor = node.walk();
        let children: Vec<Node<'_>> = node
            .children(&mut cursor)
            .filter(|c| c.has_error())
            .collect();
        for child in children.into_iter().rev() {
            stack.push((child, false, 0));
        }
    }
    out
}

pub(crate) fn contains_ascii_ci(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    if haystack.len() < needle_lower.len() {
        return false;
    }
    haystack.windows(needle_lower.len()).any(|w| {
        w.iter()
            .zip(needle_lower)
            .all(|(a, b)| a.to_ascii_lowercase() == *b)
    })
}

pub(crate) fn collect_ignores(tree: &Tree, bytes: &[u8]) -> Vec<IgnoreDirective> {
    if std::str::from_utf8(bytes).is_ok_and(|s| !s.contains("tovmek-ignore:")) {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut cursor = tree.walk();
    let mut stack = vec![tree.root_node()];
    while let Some(cur) = stack.pop() {
        if is_comment_kind(cur.kind()) {
            let text = node_text(cur, bytes);
            let start_line = cur.start_position().row + 1;
            for (offset, line) in text.lines().enumerate() {
                if let Some(rule_id) = parse_ignore_directive(line) {
                    out.push(IgnoreDirective {
                        line: start_line + offset,
                        rule_id,
                    });
                }
            }
            continue;
        }
        if cur.child_count() > 0 {
            let start_len = stack.len();
            for child in cur.children(&mut cursor) {
                stack.push(child);
            }
            stack[start_len..].reverse();
        }
    }
    out
}

fn parse_ignore_directive(line: &str) -> Option<String> {
    const MARKER: &str = "tovmek-ignore:";
    let mut s = line.trim();
    if let Some(rest) = s.strip_prefix("/*") {
        s = rest.strip_suffix("*/").unwrap_or(rest).trim_start();
        s = s.trim_start_matches('*').trim_start();
    } else if let Some(rest) = s.strip_prefix("//") {
        s = rest.trim_start_matches('/').trim_start();
    } else if let Some(rest) = s.strip_prefix('#') {
        s = rest.trim_start();
    } else if let Some(rest) = s.strip_prefix("--") {
        s = rest.trim_start_matches('-').trim_start();
    } else if let Some(rest) = s.strip_prefix('*') {
        s = rest.trim_start_matches('*').trim_start();
    }
    let rest = s.strip_prefix(MARKER)?.trim_start();
    let end = rest
        .find(|c: char| {
            !(c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_' | '*'))
        })
        .unwrap_or(rest.len());
    if end == 0 {
        return None;
    }
    Some(rest[..end].to_string())
}

pub(crate) fn collect_normalized_tokens(node: Node<'_>, bytes: &[u8]) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cursor = node.walk();
    let mut depth = 0usize;
    loop {
        let cur = cursor.node();
        if !is_comment_kind(cur.kind()) {
            if cur.child_count() == 0 {
                let tok = node_text(cur, bytes).trim();
                if !tok.is_empty() && !matches!(tok, ";" | ",") {
                    tokens.push(tok.to_string());
                }
            } else if cursor.goto_first_child() {
                depth += 1;
                continue;
            }
        }
        loop {
            if depth == 0 {
                return tokens;
            }
            if cursor.goto_next_sibling() {
                break;
            }
            cursor.goto_parent();
            depth -= 1;
        }
    }
}

pub(crate) fn make_primitive(
    kind: PrimitiveKind,
    span: Span,
    in_test: bool,
    detail: impl Into<String>,
) -> RiskPrimitive {
    let detail = detail.into();
    let fingerprint = primitive_fingerprint(kind, &detail);
    RiskPrimitive {
        kind,
        fingerprint,
        span,
        in_test,
        detail,
    }
}

pub(crate) fn make_primitive_with_fp_key(
    kind: PrimitiveKind,
    span: Span,
    in_test: bool,
    fp_key: &str,
    detail: impl Into<String>,
) -> RiskPrimitive {
    let detail = detail.into();
    let fingerprint = primitive_fingerprint(kind, fp_key);
    RiskPrimitive {
        kind,
        fingerprint,
        span,
        in_test,
        detail,
    }
}

pub(crate) fn is_stub_message(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("not implemented") || lower.contains("todo")
}

/// Strips leading comment delimiters (`//`, `/*`, `*`, `#`) and whitespace so
/// lint/type suppression directives are anchored at directive position instead of
/// matching prose comments that merely mention `"@ts-ignore"` or `noqa`.
pub(crate) fn comment_directive_body(raw: &str) -> &str {
    let s = raw.trim();
    if let Some(rest) = s.strip_prefix("//") {
        rest.trim_start_matches('/').trim_start()
    } else if let Some(rest) = s.strip_prefix("/*") {
        rest.strip_suffix("*/")
            .unwrap_or(rest)
            .trim_start_matches('*')
            .trim_start()
    } else if let Some(rest) = s.strip_prefix('#') {
        rest.trim_start()
    } else {
        s
    }
}

/// Returns true if an `if` condition is statically falsy (`false`, `false && ...`,
/// `False`, `False and ...`, `0`), meaning the guard clause is effectively neutered.
pub(crate) fn is_statically_falsy_condition(cond_text: &str) -> bool {
    let mut s = cond_text.trim();
    while s.starts_with('(') && s.ends_with(')') && s.len() >= 2 {
        let inner = &s[1..s.len() - 1];
        let mut depth = 0i32;
        let mut balanced = true;
        for ch in inner.chars() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth < 0 {
                        balanced = false;
                        break;
                    }
                }
                _ => {}
            }
        }
        if balanced && depth == 0 {
            s = inner.trim();
        } else {
            break;
        }
    }

    if matches!(s, "false" | "False" | "0") {
        return true;
    }
    if s.contains("||") || s.contains(" or ") {
        return false;
    }
    if s.contains("&&") {
        return s.split("&&").any(|part| {
            matches!(
                part.trim().trim_matches(|c| c == '(' || c == ')').trim(),
                "false" | "0"
            )
        });
    }
    if s.contains(" and ") {
        return s.split(" and ").any(|part| {
            matches!(
                part.trim().trim_matches(|c| c == '(' || c == ')').trim(),
                "False" | "0"
            )
        });
    }
    false
}

/// Counts direct child nodes of `body` that are non-comment named statements.
/// Useful for checking empty catch/except/if blocks.
pub(crate) fn first_non_comment_named_child<'a>(node: Node<'a>) -> Option<Node<'a>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .find(|c| !is_comment_kind(c.kind()))
}

pub(crate) fn all_non_comment_named_children<'a>(node: Node<'a>) -> Vec<Node<'a>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .filter(|c| !is_comment_kind(c.kind()))
        .collect()
}

/// Classification for 1-hop per-function local variable tracking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LocalVarKind {
    StaticLiteral,
    PlaceholderOnly,
    DynamicSql,
    DynamicString,
    SanitizedHtml,
    JsonLd,
    RawJson,
}

/// Case-insensitive match for auth/authorization guard identifiers used in
/// decorators, attributes, dependencies, and middleware.
pub(crate) fn is_auth_guard_name(name: &str) -> bool {
    const MULTI: &[&str] = &[
        "login_required",
        "role_required",
        "require_auth",
        "require_user",
        "require_admin",
        "require_role",
        "current_user",
        "get_current_user",
        "jwt_required",
        "auth_required",
        "admin_only",
        "auth_middleware",
        "useguards",
        "preauthorize",
        "postauthorize",
        "rolesallowed",
    ];
    const SINGLE: &[&str] = &[
        "auth",
        "authorize",
        "authorized",
        "authenticated",
        "authenticate",
        "permission",
        "permissions",
        "roles",
        "csrf",
        "verified",
        "secured",
        "useguards",
        "preauthorize",
        "postauthorize",
        "rolesallowed",
    ];
    let trimmed = name
        .trim()
        .trim_start_matches(['@', ':', '#'])
        .trim_end_matches('!');
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    let compact: String = lower
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    if MULTI
        .iter()
        .any(|&p| lower.contains(p) || compact.contains(&p.replace('_', "")))
    {
        return true;
    }
    if SINGLE.iter().any(|&p| compact == p) {
        return true;
    }
    // Split camelCase and punctuation delimiters so `AuthGuard` and `requireAuth`
    // match `auth`, while `author` does not.
    let mut seg = String::new();
    let mut prev_lower = false;
    let mut prev_alnum = false;
    for ch in trimmed.chars() {
        if !ch.is_ascii_alphanumeric() {
            if !seg.is_empty() {
                if SINGLE.iter().any(|&p| seg == p) {
                    return true;
                }
                seg.clear();
            }
            prev_lower = false;
            prev_alnum = false;
            continue;
        }
        if ch.is_ascii_uppercase() && prev_lower && prev_alnum && !seg.is_empty() {
            if SINGLE.iter().any(|&p| seg == p) {
                return true;
            }
            seg.clear();
        }
        seg.push(ch.to_ascii_lowercase());
        prev_lower = ch.is_ascii_lowercase() || ch.is_ascii_digit();
        prev_alnum = true;
    }
    !seg.is_empty() && SINGLE.iter().any(|&p| seg == p)
}

fn contains_phrase_bounded(haystack: &str, needle: &str) -> bool {
    find_phrase_bounded(haystack, needle).is_some()
}

/// Returns true if `s` looks like a SQL statement: requires an ordered
/// SQL verb->clause pair (word-bounded) so prose like `"Please update x from y"`
/// or `"Please select ${item} from list"` or identifiers like `"values_count"` do not match.
pub(crate) fn looks_like_sql_text(s: &str) -> bool {
    let norm = normalize_ws(s).to_ascii_lowercase();
    let has_verb_then_clause = |verb: &str, clauses: &[&str]| -> bool {
        let Some(pos) = find_phrase_bounded(&norm, verb) else {
            return false;
        };
        let rest = &norm[pos + verb.len()..];
        clauses.iter().any(|c| contains_phrase_bounded(rest, c))
    };
    let preceded_by_please = |pos: usize| -> bool {
        norm[..pos]
            .rsplit(|c: char| !c.is_ascii_alphabetic())
            .find(|w| !w.is_empty())
            == Some("please")
    };
    let has_select_from = || -> bool {
        let mut search_from = 0;
        while let Some(rel) = find_phrase_bounded(&norm[search_from..], "select ") {
            let pos = search_from + rel;
            let after = pos + "select ".len();
            search_from = after;
            if preceded_by_please(pos) {
                continue;
            }
            let Some(from_rel) = find_phrase_bounded(&norm[after..], "from") else {
                break;
            };
            let between = norm[after..after + from_rel].trim();
            if between.is_empty() {
                return true;
            }
            let has_sql_punct = between.bytes().any(|b| {
                matches!(
                    b,
                    b'*' | b','
                        | b'('
                        | b')'
                        | b'.'
                        | b'`'
                        | b'"'
                        | b'\''
                        | b'['
                        | b']'
                        | b'$'
                        | b'{'
                        | b'}'
                        | b'%'
                        | b'?'
                        | b':'
                        | b'+'
                        | b'-'
                        | b'/'
                        | b'='
                )
            });
            if has_sql_punct {
                return true;
            }
            let words: Vec<&str> = between.split_whitespace().collect();
            let has_prose_word = words.len() >= 2
                && words.iter().any(|&w| {
                    matches!(
                        w,
                        "the"
                            | "an"
                            | "your"
                            | "my"
                            | "our"
                            | "their"
                            | "his"
                            | "her"
                            | "this"
                            | "that"
                            | "these"
                            | "those"
                            | "to"
                            | "want"
                            | "you"
                            | "please"
                            | "from"
                    )
                });
            let has_sql_kw = words
                .iter()
                .any(|&w| matches!(w, "distinct" | "all" | "top" | "as"));
            if !has_prose_word && (words.len() < 4 || has_sql_kw) {
                return true;
            }
        }
        false
    };
    let has_update_set = || -> bool {
        let mut search_from = 0;
        while let Some(rel) = find_phrase_bounded(&norm[search_from..], "update ") {
            let pos = search_from + rel;
            let after = pos + "update ".len();
            search_from = after;
            if preceded_by_please(pos) {
                continue;
            }
            let Some(set_rel) = find_phrase_bounded(&norm[after..], "set") else {
                break;
            };
            let between = norm[after..after + set_rel].trim();
            if between.is_empty() {
                return true;
            }
            let has_sql_punct = between.bytes().any(|b| {
                matches!(
                    b,
                    b'.' | b'`' | b'"' | b'[' | b']' | b'$' | b'{' | b'}' | b'(' | b')'
                )
            });
            if has_sql_punct {
                return true;
            }
            let words: Vec<&str> = between.split_whitespace().collect();
            let has_prose_word = words.len() >= 2
                && words.iter().any(|&w| {
                    matches!(
                        w,
                        "the"
                            | "an"
                            | "your"
                            | "my"
                            | "our"
                            | "their"
                            | "his"
                            | "her"
                            | "this"
                            | "that"
                            | "to"
                            | "and"
                            | "with"
                            | "for"
                            | "please"
                            | "before"
                            | "after"
                            | "when"
                            | "will"
                    )
                });
            let has_sql_mod = words
                .iter()
                .any(|&w| matches!(w, "or" | "ignore" | "low_priority" | "only" | "top"));
            if !has_prose_word && (words.len() < 3 || has_sql_mod) {
                return true;
            }
        }
        false
    };
    let has_truncate_target = || -> bool {
        if contains_phrase_bounded(&norm, "truncate table") {
            return true;
        }
        let is_sql_ident = |part: &str| -> bool {
            let p = part
                .trim()
                .trim_matches(|c| matches!(c, '`' | '"' | '[' | ']'));
            !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        };
        let mut search_from = 0;
        while let Some(rel) = find_phrase_bounded(&norm[search_from..], "truncate ") {
            let after = search_from + rel + "truncate ".len();
            search_from = after;
            let Some(tok) = norm[after..].split_whitespace().next() else {
                break;
            };
            let target = tok.trim_end_matches(';');
            if let Some((schema, table)) = target.split_once('.')
                && !table.contains('.')
                && is_sql_ident(schema)
                && is_sql_ident(table)
            {
                return true;
            }
        }
        false
    };
    has_select_from()
        || has_verb_then_clause("insert into", &["values", "select"])
        || has_update_set()
        || contains_phrase_bounded(&norm, "delete from")
        || contains_phrase_bounded(&norm, "drop table")
        || contains_phrase_bounded(&norm, "alter table")
        || has_truncate_target()
}

fn find_phrase_bounded(haystack: &str, needle: &str) -> Option<usize> {
    let bytes = haystack.as_bytes();
    let ends_word = needle
        .as_bytes()
        .last()
        .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_');
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(needle) {
        let abs = start + pos;
        let end = abs + needle.len();
        let before_ok =
            abs == 0 || (!bytes[abs - 1].is_ascii_alphanumeric() && bytes[abs - 1] != b'_');
        let after_ok = !ends_word
            || end == bytes.len()
            || (!bytes[end].is_ascii_alphanumeric() && bytes[end] != b'_');
        if before_ok && after_ok {
            return Some(abs);
        }
        start = abs + needle.len();
    }
    None
}

pub(crate) fn is_sql_sink_method(name: &str) -> bool {
    matches!(
        name,
        "query"
            | "execute"
            | "executemany"
            | "exec"
            | "exec_raw"
            | "exec_driver_sql"
            | "raw"
            | "rawQuery"
            | "raw_query"
            | "$queryRawUnsafe"
            | "$executeRawUnsafe"
            | "queryRow"
            | "query_row"
            | "Query"
            | "QueryRow"
            | "Exec"
            | "QueryContext"
            | "ExecContext"
            | "QueryRowContext"
            | "exec_sql"
            | "execute_sql"
            | "raw_sql"
            | "sql_query"
            | "select_all"
            | "find_by_sql"
            | "exec_query"
            | "ExecuteSqlRaw"
            | "FromSqlRaw"
            | "createNativeQuery"
            | "executeQuery"
            | "executeUpdate"
            | "Raw"
            | "whereRaw"
            | "andWhereRaw"
            | "orWhereRaw"
            | "orderByRaw"
            | "havingRaw"
            | "selectRaw"
            | "ExecuteAsync"
            | "QueryAsync"
            | "QueryFirstOrDefaultAsync"
            | "prepareStatement"
            | "queryForObject"
            | "queryForList"
            | "createQuery"
            | "query_as"
            | "query_scalar"
            | "execute_batch"
    )
}

fn is_placeholder_marker_lit(tok: &str) -> bool {
    let t = tok.trim();
    let inner = if let Some(r) = t.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        r
    } else if let Some(r) = t.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        r
    } else if let Some(r) = t.strip_prefix('`').and_then(|s| s.strip_suffix('`')) {
        r
    } else {
        return false;
    };
    matches!(inner, "?" | "%s")
        || (inner.starts_with('$')
            && inner.len() >= 2
            && inner[1..].bytes().all(|b| b.is_ascii_digit()))
}

fn is_pure_placeholder_elements(inner: &str) -> bool {
    let inner = inner.trim();
    if inner.is_empty() {
        return false;
    }
    let parts: Vec<&str> = inner.split(',').collect();
    let mut saw_elem = false;
    for (i, part) in parts.iter().enumerate() {
        let p = part.trim();
        if p.is_empty() {
            if i + 1 == parts.len() && saw_elem {
                continue;
            }
            return false;
        }
        if !is_placeholder_marker_lit(p) {
            return false;
        }
        saw_elem = true;
    }
    saw_elem
}

fn find_matching_close_paren(s: &str, open_idx: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut in_quote: Option<u8> = None;
    let bytes = s.as_bytes();
    let mut i = open_idx;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                in_quote = None;
            }
        } else if matches!(b, b'\'' | b'"' | b'`') {
            in_quote = Some(b);
        } else if b == b'(' {
            depth += 1;
        } else if b == b')' {
            depth = depth.checked_sub(1)?;
            if depth == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn is_arrow_placeholder_body(arg: &str) -> bool {
    let Some((params_raw, body_raw)) = arg.split_once("=>") else {
        return false;
    };
    let mut body = body_raw.trim();
    if let Some(inner) = body.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
        let inner = inner.trim().trim_end_matches(';').trim();
        let Some(ret) = inner.strip_prefix("return ") else {
            return false;
        };
        body = ret.trim();
    }
    if is_placeholder_marker_lit(body) {
        return true;
    }
    let params: Vec<&str> = params_raw
        .trim()
        .trim_start_matches('(')
        .trim_end_matches(')')
        .split(',')
        .map(str::trim)
        .collect();
    if params.len() >= 2 {
        let idx_param = params[1].split(':').next().unwrap_or("").trim();
        if !idx_param.is_empty()
            && idx_param
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();
            let tpl = format!("`$${{{idx_param}+1}}`");
            let add_s = format!("'$'+({idx_param}+1)");
            let add_d = format!("\"$\"+({idx_param}+1)");
            if compact == tpl || compact == add_s || compact == add_d {
                return true;
            }
        }
    }
    false
}

/// Returns true for explicit placeholder-only SQL interpolation expressions
/// (explicit placeholder variable names, or expressions building `?`/`$N`/`%s` joins/repeats).
pub(crate) fn is_placeholder_expr(text: &str) -> bool {
    let s = normalize_ws(text).to_ascii_lowercase();
    if s.is_empty() {
        return false;
    }
    let is_explicit_ident = |id: &str| -> bool {
        matches!(
            id,
            "placeholder"
                | "placeholders"
                | "qmark"
                | "qmarks"
                | "bind_vars"
                | "bind_params"
                | "sql_placeholders"
                | "in_placeholders"
                | "param_placeholders"
        ) || id.ends_with("_placeholder")
            || id.ends_with("_placeholders")
            || id.ends_with("_qmarks")
    };
    if let Some(join_pos) = s.find(".join(") {
        let open_idx = join_pos + ".join(".len() - 1;
        let Some(close_idx) = find_matching_close_paren(&s, open_idx) else {
            return false;
        };
        let tail = s[close_idx + 1..].trim();
        if !tail.is_empty() && tail != ".trim()" {
            return false;
        }
        let receiver = s[..join_pos].trim();
        let join_arg = s[open_idx + 1..close_idx].trim();
        let unq_recv = receiver
            .strip_prefix('\'')
            .and_then(|r| r.strip_suffix('\''))
            .or_else(|| receiver.strip_prefix('"').and_then(|r| r.strip_suffix('"')));
        if unq_recv.is_some_and(|r| r.trim() == ",") {
            if let Some(inner) = join_arg.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
                return is_pure_placeholder_elements(inner);
            }
            if let Some((lhs, rhs)) = join_arg.split_once('*') {
                let lhs = lhs.trim();
                let rhs = rhs.trim();
                let pure_rhs = !rhs.is_empty()
                    && rhs.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'_' | b'(' | b')' | b'.' | b' ')
                    });
                if pure_rhs
                    && let Some(inner) = lhs
                        .strip_prefix('[')
                        .and_then(|r| r.strip_suffix(']'))
                        .or_else(|| lhs.strip_prefix('(').and_then(|r| r.strip_suffix(')')))
                {
                    return is_pure_placeholder_elements(inner);
                }
            }
            if let Some((gen_expr, _)) = join_arg.split_once(" for ") {
                return is_placeholder_marker_lit(gen_expr);
            }
            let arg_ident = join_arg.rsplit('.').next().unwrap_or(join_arg).trim();
            return is_explicit_ident(arg_ident);
        }
        if let Some(inner) = receiver.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
            return is_pure_placeholder_elements(inner);
        }
        if let Some(fill_pos) = receiver.rfind(".fill(") {
            let f_open = fill_pos + ".fill(".len() - 1;
            if let Some(f_close) = find_matching_close_paren(receiver, f_open)
                && receiver[f_close + 1..].trim().is_empty()
            {
                let fill_arg = receiver[f_open + 1..f_close].trim();
                return is_placeholder_marker_lit(fill_arg);
            }
        }
        if let Some(map_pos) = receiver.rfind(".map(") {
            let m_open = map_pos + ".map(".len() - 1;
            if let Some(m_close) = find_matching_close_paren(receiver, m_open)
                && receiver[m_close + 1..].trim().is_empty()
            {
                let map_arg = receiver[m_open + 1..m_close].trim();
                return is_arrow_placeholder_body(map_arg);
            }
        }
        let recv_ident = receiver.rsplit('.').next().unwrap_or(receiver).trim();
        return is_explicit_ident(recv_ident);
    }
    if let Some(rep_pos) = s.rfind(".repeat(") {
        let r_open = rep_pos + ".repeat(".len() - 1;
        if let Some(r_close) = find_matching_close_paren(&s, r_open) {
            let tail = s[r_close + 1..].trim();
            if tail.is_empty() || tail == ".trim()" {
                let mut recv = s[..rep_pos].trim();
                while let Some(inner) = recv.strip_prefix('(').and_then(|r| r.strip_suffix(')')) {
                    recv = inner.trim();
                }
                let unq = recv
                    .strip_prefix('\'')
                    .and_then(|r| r.strip_suffix('\''))
                    .or_else(|| recv.strip_prefix('"').and_then(|r| r.strip_suffix('"')));
                if let Some(lit) = unq {
                    let core = lit.trim().trim_end_matches(',').trim();
                    return is_placeholder_marker_lit(&format!("'{core}'"));
                }
            }
        }
        return false;
    }
    if let Some((lhs, rhs)) = s.split_once('*') {
        let lhs = lhs.trim();
        let rhs = rhs.trim();
        let pure_rhs = !rhs.is_empty()
            && rhs.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'_' | b'(' | b')' | b'.' | b' ')
            });
        if pure_rhs && matches!(lhs, "[\"?\"]" | "['?']" | "[\"%s\"]" | "['%s']") {
            return true;
        }
    }
    if s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return is_explicit_ident(&s);
    }
    false
}
