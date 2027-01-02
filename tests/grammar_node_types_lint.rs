use std::fs;
use std::path::Path;

use tovmek::parse::Lang;
use tree_sitter::Language;

const LANG_FILES: &[(&str, &[Lang])] = &[
    ("ts.rs", &[Lang::TypeScript, Lang::Tsx]),
    ("py.rs", &[Lang::Python]),
    ("rs.rs", &[Lang::Rust]),
    ("go.rs", &[Lang::Go]),
    ("java.rs", &[Lang::Java]),
    ("csharp.rs", &[Lang::CSharp]),
    ("c_cpp.rs", &[Lang::C, Lang::Cpp]),
    ("php.rs", &[Lang::Php]),
    ("ruby.rs", &[Lang::Ruby]),
];

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokKind {
    Ident(String),
    Str(String),
    Punct(String),
    Other,
}

#[derive(Debug, Clone)]
struct Tok {
    kind: TokKind,
    line: usize,
}

impl Tok {
    fn is_ident(&self, s: &str) -> bool {
        matches!(&self.kind, TokKind::Ident(v) if v == s)
    }

    fn is_punct(&self, s: &str) -> bool {
        matches!(&self.kind, TokKind::Punct(v) if v == s)
    }

    fn as_str(&self) -> Option<&str> {
        match &self.kind {
            TokKind::Str(v) => Some(v.as_str()),
            _ => None,
        }
    }
}

#[derive(Debug, Default)]
struct Lookups {
    kinds: Vec<(String, usize)>,
    fields: Vec<(String, usize)>,
}

fn consume_char_literal(bytes: &[u8], i: &mut usize, line: &mut usize) -> bool {
    let start = *i;
    if bytes.get(start) != Some(&b'\'') {
        return false;
    }
    let mut j = start + 1;
    if j >= bytes.len() {
        return false;
    }
    if bytes[j] == b'\\' {
        j += 1;
        if j >= bytes.len() {
            return false;
        }
        match bytes[j] {
            b'x' if j + 3 < bytes.len() && bytes[j + 3] == b'\'' => {
                *i = j + 4;
                return true;
            }
            b'u' if bytes.get(j + 1) == Some(&b'{') => {
                let mut k = j + 2;
                while k < bytes.len() && bytes[k] != b'}' && bytes[k] != b'\n' {
                    k += 1;
                }
                if k + 1 < bytes.len() && bytes[k] == b'}' && bytes[k + 1] == b'\'' {
                    *i = k + 2;
                    return true;
                }
            }
            _ if bytes.get(j + 1) == Some(&b'\'') => {
                if bytes[j] == b'\n' {
                    *line += 1;
                }
                *i = j + 2;
                return true;
            }
            _ => {}
        }
        return false;
    }
    // Single UTF-8 scalar followed by closing quote (distinguishes char literals from lifetimes).
    let rest = std::str::from_utf8(&bytes[j..]).unwrap_or("");
    if let Some(ch) = rest.chars().next() {
        let after = j + ch.len_utf8();
        if bytes.get(after) == Some(&b'\'') {
            if ch == '\n' {
                *line += 1;
            }
            *i = after + 1;
            return true;
        }
    }
    false
}

fn consume_raw_string(bytes: &[u8], start: usize, line: &mut usize) -> Option<(String, usize)> {
    let mut j = start;
    let mut hashes = 0usize;
    while bytes.get(j) == Some(&b'#') {
        hashes += 1;
        j += 1;
    }
    if bytes.get(j) != Some(&b'"') {
        return None;
    }
    j += 1;
    let content_start = j;
    let mut tmp_line = *line;
    while j < bytes.len() {
        if bytes[j] == b'\n' {
            tmp_line += 1;
        }
        if bytes[j] == b'"' {
            let tail_ok = (0..hashes).all(|h| bytes.get(j + 1 + h) == Some(&b'#'));
            if tail_ok {
                *line = tmp_line;
                let text = String::from_utf8_lossy(&bytes[content_start..j]).into_owned();
                return Some((text, j + 1 + hashes));
            }
        }
        j += 1;
    }
    None
}

fn consume_normal_string(bytes: &[u8], start: usize, line: &mut usize) -> (String, usize) {
    let mut i = start + 1;
    let mut out = String::new();
    while i < bytes.len() && bytes[i] != b'"' {
        if bytes[i] == b'\n' {
            *line += 1;
        }
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            let nxt = bytes[i + 1];
            match nxt {
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'\\' => out.push('\\'),
                b'"' => out.push('"'),
                b'\'' => out.push('\''),
                b'0' => out.push('\0'),
                b'\n' => {
                    *line += 1;
                }
                b'x' if i + 3 < bytes.len() => {
                    if let Ok(hex) = std::str::from_utf8(&bytes[i + 2..i + 4])
                        && let Ok(val) = u8::from_str_radix(hex, 16)
                    {
                        out.push(val as char);
                        i += 4;
                        continue;
                    }
                }
                b'u' if bytes.get(i + 2) == Some(&b'{') => {
                    let mut k = i + 3;
                    while k < bytes.len() && bytes[k] != b'}' {
                        k += 1;
                    }
                    if k < bytes.len()
                        && let Ok(hex) = std::str::from_utf8(&bytes[i + 3..k])
                        && let Ok(val) = u32::from_str_radix(hex, 16)
                        && let Some(ch) = char::from_u32(val)
                    {
                        out.push(ch);
                        i = k + 1;
                        continue;
                    }
                }
                other => out.push(other as char),
            }
            i += 2;
            continue;
        }
        let rest = std::str::from_utf8(&bytes[i..]).unwrap_or("");
        if let Some(ch) = rest.chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            i += 1;
        }
    }
    if i < bytes.len() {
        i += 1;
    }
    (out, i)
}

fn tokenize(src: &str) -> Vec<Tok> {
    let bytes = src.as_bytes();
    let mut toks = Vec::new();
    let mut i = 0usize;
    let mut line = 1usize;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\n' {
            line += 1;
            i += 1;
            continue;
        }
        if matches!(b, b' ' | b'\t' | b'\r') {
            i += 1;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            let mut depth = 1usize;
            while i < bytes.len() && depth > 0 {
                if bytes[i] == b'\n' {
                    line += 1;
                    i += 1;
                } else if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        // Byte literals (b'...', b"...", br#"..."#) must never be parsed as AST strings or desync quotes.
        if b == b'b' && i + 1 < bytes.len() {
            let start_line = line;
            if bytes[i + 1] == b'\'' {
                let mut j = i + 1;
                if consume_char_literal(bytes, &mut j, &mut line) {
                    toks.push(Tok {
                        kind: TokKind::Other,
                        line: start_line,
                    });
                    i = j;
                    continue;
                }
            } else if bytes[i + 1] == b'"' {
                let (_, next) = consume_normal_string(bytes, i + 1, &mut line);
                toks.push(Tok {
                    kind: TokKind::Other,
                    line: start_line,
                });
                i = next;
                continue;
            } else if bytes[i + 1] == b'r'
                && let Some((_, next)) = consume_raw_string(bytes, i + 2, &mut line)
            {
                toks.push(Tok {
                    kind: TokKind::Other,
                    line: start_line,
                });
                i = next;
                continue;
            }
        }
        if b == b'r' && matches!(bytes.get(i + 1), Some(b'#' | b'"')) {
            let start_line = line;
            if let Some((val, next)) = consume_raw_string(bytes, i + 1, &mut line) {
                toks.push(Tok {
                    kind: TokKind::Str(val),
                    line: start_line,
                });
                i = next;
                continue;
            }
        }
        if b == b'"' {
            let start_line = line;
            let (val, next) = consume_normal_string(bytes, i, &mut line);
            toks.push(Tok {
                kind: TokKind::Str(val),
                line: start_line,
            });
            i = next;
            continue;
        }
        if b == b'\'' {
            let start_line = line;
            if consume_char_literal(bytes, &mut i, &mut line) {
                toks.push(Tok {
                    kind: TokKind::Other,
                    line: start_line,
                });
                continue;
            }
            toks.push(Tok {
                kind: TokKind::Punct("'".to_string()),
                line: start_line,
            });
            i += 1;
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let ident = String::from_utf8_lossy(&bytes[start..i]).into_owned();
            toks.push(Tok {
                kind: TokKind::Ident(ident),
                line,
            });
            continue;
        }
        if i + 1 < bytes.len() {
            let pair = &bytes[i..i + 2];
            if matches!(pair, b"==" | b"!=" | b"=>" | b"::" | b"&&" | b"||" | b"->") {
                toks.push(Tok {
                    kind: TokKind::Punct(String::from_utf8_lossy(pair).into_owned()),
                    line,
                });
                i += 2;
                continue;
            }
        }
        if b.is_ascii() {
            toks.push(Tok {
                kind: TokKind::Punct((b as char).to_string()),
                line,
            });
            i += 1;
        } else {
            let rest = std::str::from_utf8(&bytes[i..]).unwrap_or("");
            i += rest.chars().next().map_or(1, char::len_utf8);
            toks.push(Tok {
                kind: TokKind::Other,
                line,
            });
        }
    }

    toks
}

fn find_matching(toks: &[Tok], open_idx: usize, open_ch: &str, close_ch: &str) -> Option<usize> {
    let mut depth = 0usize;
    for (idx, tok) in toks.iter().enumerate().skip(open_idx) {
        if tok.is_punct(open_ch) {
            depth += 1;
        } else if tok.is_punct(close_ch) {
            depth -= 1;
            if depth == 0 {
                return Some(idx);
            }
        }
    }
    None
}

fn ends_with_dot_kind_call(toks: &[Tok]) -> bool {
    let len = toks.len();
    len >= 4
        && toks[len - 4].is_punct(".")
        && toks[len - 3].is_ident("kind")
        && toks[len - 2].is_punct("(")
        && toks[len - 1].is_punct(")")
}

fn is_kind_scrutinee(toks: &[Tok]) -> bool {
    if ends_with_dot_kind_call(toks) {
        return true;
    }
    // Support Option::map wrappers such as `ty_node.map(|n| n.kind())`.
    if toks.len() >= 5 && toks[toks.len() - 1].is_punct(")") {
        let mut depth = 0usize;
        for idx in (0..toks.len()).rev() {
            if toks[idx].is_punct(")") {
                depth += 1;
            } else if toks[idx].is_punct("(") {
                depth -= 1;
                if depth == 0 {
                    if idx >= 2
                        && toks[idx - 2].is_punct(".")
                        && toks[idx - 1].is_ident("map")
                        && ends_with_dot_kind_call(&toks[idx + 1..toks.len() - 1])
                    {
                        return true;
                    }
                    break;
                }
            }
        }
    }
    false
}

fn collect_pattern_strs(toks: &[Tok], out: &mut Vec<(String, usize)>) {
    let mut dp = 0isize;
    let mut db = 0isize;
    let mut dk = 0isize;
    for tok in toks {
        match &tok.kind {
            TokKind::Punct(p) => match p.as_str() {
                "(" => dp += 1,
                ")" => dp -= 1,
                "{" => db += 1,
                "}" => db -= 1,
                "[" => dk += 1,
                "]" => dk -= 1,
                _ => {}
            },
            TokKind::Ident(id) if dp == 0 && db == 0 && dk == 0 && id == "if" => break,
            TokKind::Str(s) => out.push((s.clone(), tok.line)),
            _ => {}
        }
    }
}

fn scan_range(toks: &[Tok], start: usize, end: usize, out: &mut Lookups) {
    let mut i = start;
    while i < end {
        let t = &toks[i];
        // `child_by_field_name("...")`
        if t.is_ident("child_by_field_name")
            && i + 3 < end
            && toks[i + 1].is_punct("(")
            && let Some(field) = toks[i + 2].as_str()
            && toks[i + 3].is_punct(")")
        {
            out.fields.push((field.to_string(), toks[i + 2].line));
            i += 4;
            continue;
        }
        // `.kind() == "..."` or `.kind() != "..."`
        if t.is_punct(".")
            && i + 5 < end
            && toks[i + 1].is_ident("kind")
            && toks[i + 2].is_punct("(")
            && toks[i + 3].is_punct(")")
            && (toks[i + 4].is_punct("==") || toks[i + 4].is_punct("!="))
            && let Some(kind) = toks[i + 5].as_str()
        {
            out.kinds.push((kind.to_string(), toks[i + 5].line));
            i += 6;
            continue;
        }
        // `"..." == <expr>.kind()` or `"..." != <expr>.kind()`
        if let Some(kind) = t.as_str()
            && i + 6 < end
            && (toks[i + 1].is_punct("==") || toks[i + 1].is_punct("!="))
        {
            let mut k = i + 2;
            while k < end
                && !toks[k].is_punct(";")
                && !toks[k].is_punct(",")
                && !toks[k].is_punct("&&")
                && !toks[k].is_punct("||")
                && !toks[k].is_punct("{")
                && !toks[k].is_punct("}")
            {
                if toks[k].is_punct(".")
                    && k + 3 < end
                    && toks[k + 1].is_ident("kind")
                    && toks[k + 2].is_punct("(")
                    && toks[k + 3].is_punct(")")
                {
                    let tail_end = k + 4;
                    let ends_rhs = tail_end == end
                        || toks[tail_end].is_punct(";")
                        || toks[tail_end].is_punct(",")
                        || toks[tail_end].is_punct("&&")
                        || toks[tail_end].is_punct("||")
                        || toks[tail_end].is_punct(")")
                        || toks[tail_end].is_punct("{");
                    if ends_rhs {
                        out.kinds.push((kind.to_string(), t.line));
                    }
                    break;
                }
                k += 1;
            }
        }
        // `matches!(<expr ending in .kind()>, <pattern>)`
        if t.is_ident("matches")
            && i + 2 < end
            && toks[i + 1].is_punct("!")
            && toks[i + 2].is_punct("(")
            && let Some(close) = find_matching(toks, i + 2, "(", ")")
            && close < end
        {
            let mut dp = 0isize;
            let mut db = 0isize;
            let mut dk = 0isize;
            let mut comma = None;
            for (j, tok) in toks.iter().enumerate().take(close).skip(i + 3) {
                if let TokKind::Punct(p) = &tok.kind {
                    match p.as_str() {
                        "(" => dp += 1,
                        ")" => dp -= 1,
                        "{" => db += 1,
                        "}" => db -= 1,
                        "[" => dk += 1,
                        "]" => dk -= 1,
                        "," if dp == 0 && db == 0 && dk == 0 => {
                            comma = Some(j);
                            break;
                        }
                        _ => {}
                    }
                }
            }
            if let Some(comma_idx) = comma
                && is_kind_scrutinee(&toks[i + 3..comma_idx])
            {
                collect_pattern_strs(&toks[comma_idx + 1..close], &mut out.kinds);
            }
            i = close + 1;
            continue;
        }
        // `match <expr ending in .kind() or .map(|...| ...kind())> { ... }`
        if t.is_ident("match") {
            let mut dp = 0isize;
            let mut dk = 0isize;
            let mut brace = None;
            for (j, tok) in toks.iter().enumerate().take(end).skip(i + 1) {
                if let TokKind::Punct(p) = &tok.kind {
                    match p.as_str() {
                        "(" => dp += 1,
                        ")" => dp -= 1,
                        "[" => dk += 1,
                        "]" => dk -= 1,
                        ";" if dp == 0 && dk == 0 => break,
                        "{" if dp == 0 && dk == 0 => {
                            brace = Some(j);
                            break;
                        }
                        _ => {}
                    }
                }
            }
            if let Some(brace_idx) = brace
                && let Some(close) = find_matching(toks, brace_idx, "{", "}")
                && close < end
                && is_kind_scrutinee(&toks[i + 1..brace_idx])
            {
                scan_match_arms(toks, brace_idx + 1, close, out);
                i = close + 1;
                continue;
            }
        }
        i += 1;
    }
}

fn scan_match_arms(toks: &[Tok], start: usize, close: usize, out: &mut Lookups) {
    let mut j = start;
    while j < close {
        let mut dp = 0isize;
        let mut db = 0isize;
        let mut dk = 0isize;
        let mut arrow = None;
        for (k, tok) in toks.iter().enumerate().take(close).skip(j) {
            if let TokKind::Punct(p) = &tok.kind {
                match p.as_str() {
                    "(" => dp += 1,
                    ")" => dp -= 1,
                    "{" => db += 1,
                    "}" => db -= 1,
                    "[" => dk += 1,
                    "]" => dk -= 1,
                    "=>" if dp == 0 && db == 0 && dk == 0 => {
                        arrow = Some(k);
                        break;
                    }
                    _ => {}
                }
            }
        }
        let Some(arrow_idx) = arrow else {
            break;
        };
        collect_pattern_strs(&toks[j..arrow_idx], &mut out.kinds);
        let body_start = arrow_idx + 1;
        if body_start < close && toks[body_start].is_punct("{") {
            let Some(bclose) = find_matching(toks, body_start, "{", "}") else {
                break;
            };
            scan_range(toks, body_start + 1, bclose, out);
            j = bclose + 1;
            if j < close && toks[j].is_punct(",") {
                j += 1;
            }
        } else {
            let mut dp = 0isize;
            let mut db = 0isize;
            let mut dk = 0isize;
            let mut k = body_start;
            while k < close {
                if let TokKind::Punct(p) = &toks[k].kind {
                    match p.as_str() {
                        "(" => dp += 1,
                        ")" => dp -= 1,
                        "{" => db += 1,
                        "}" => db -= 1,
                        "[" => dk += 1,
                        "]" => dk -= 1,
                        "," if dp == 0 && db == 0 && dk == 0 => break,
                        _ => {}
                    }
                }
                k += 1;
            }
            scan_range(toks, body_start, k, out);
            j = if k < close { k + 1 } else { close };
        }
    }
}

fn extract_lookups(src: &str) -> Lookups {
    let toks = tokenize(src);
    let mut out = Lookups::default();
    scan_range(&toks, 0, toks.len(), &mut out);
    out
}

#[test]
fn lang_extractors_reference_only_valid_grammar_nodes_and_fields() {
    let lang_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/lang");
    let mut failures = Vec::new();

    for &(file, langs) in LANG_FILES {
        let path = lang_dir.join(file);
        let src = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
        let lookups = extract_lookups(&src);
        assert!(
            !lookups.kinds.is_empty(),
            "expected node-kind lookups in {file}"
        );
        assert!(
            !lookups.fields.is_empty(),
            "expected field lookups in {file}"
        );

        let grammars: Vec<Language> = langs.iter().map(|l| l.ts_language()).collect();

        for (kind, line) in lookups.kinds {
            let valid = grammars.iter().any(|g| {
                g.id_for_node_kind(&kind, true) != 0 || g.id_for_node_kind(&kind, false) != 0
            });
            if !valid {
                failures.push(format!(
                    "src/lang/{file}:{line}: unknown node kind {kind:?} for {langs:?}"
                ));
            }
        }

        for (field, line) in lookups.fields {
            let valid = grammars
                .iter()
                .any(|g| g.field_id_for_name(&field).is_some());
            if !valid {
                failures.push(format!(
                    "src/lang/{file}:{line}: unknown field name {field:?} for {langs:?}"
                ));
            }
        }
    }

    assert!(
        failures.is_empty(),
        "dead tree-sitter node kinds or field names detected:\n{}",
        failures.join("\n")
    );
}

#[test]
fn grammar_lint_extractor_filters_non_ast_strings() {
    let sample = r#"
        // node.kind() == "comment_ignored"
        /* child_by_field_name("block_comment_ignored") */
        fn demo(node: Node<'_>, action: &str, opt: Option<Node<'_>>) {
            let byte_quote = b'"';
            let _ = (byte_quote, matches!(action, "not_a_node_kind"));
            if node.kind() == "identifier" && node.kind() != "type_identifier" {
                let _ = node.child_by_field_name("name");
            }
            if matches!(node.kind(), "string" | "template_string" if action == "guard_str") {
                let _ = match opt.map(|n| n.kind()) {
                    Some("struct_type") => "arm_body_ignored",
                    Some("interface_type") => {
                        match node.kind() {
                            "comment" => "nested_body_ignored",
                            _ => "fallback_ignored",
                        }
                    }
                    _ => "default_ignored",
                };
            }
        }
    "#;
    let lookups = extract_lookups(sample);
    let kinds: Vec<&str> = lookups.kinds.iter().map(|(k, _)| k.as_str()).collect();
    let fields: Vec<&str> = lookups.fields.iter().map(|(f, _)| f.as_str()).collect();
    assert_eq!(
        kinds,
        vec![
            "identifier",
            "type_identifier",
            "string",
            "template_string",
            "struct_type",
            "interface_type",
            "comment",
        ]
    );
    assert_eq!(fields, vec!["name"]);
}
