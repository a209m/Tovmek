use tree_sitter::{Node, Tree};

use crate::ir::{
    Export, FileSemantics, Import, PrimitiveKind, Symbol, SymbolKind, Visibility, fnv1a_64_str,
    fnv1a_64_tokens,
};
use crate::lang::{
    all_non_comment_named_children, collect_normalized_tokens, extract_signature,
    first_non_comment_named_child, has_comment_in_range, has_comment_inside, is_comment_kind,
    is_stub_message, make_primitive, node_span, node_text, normalize_ws,
};

#[derive(Default)]
struct BodyStats {
    assertion_count: u32,
    guard_count: u32,
    error_handler_count: u32,
}

pub fn extract(bytes: &[u8], tree: &Tree, file_is_test: bool, sem: &mut FileSemantics) {
    let root = tree.root_node();
    collect_comments(root, bytes, file_is_test, sem);

    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        match child.kind() {
            "import_declaration" => parse_import(child, bytes, sem),
            "function_declaration" => extract_function(child, bytes, file_is_test, None, sem),
            "method_declaration" => {
                let owner = extract_receiver_type(child, bytes);
                extract_function(child, bytes, file_is_test, owner.as_deref(), sem);
            }
            "type_declaration" => extract_type_decl(child, bytes, file_is_test, sem),
            "const_declaration" => extract_const_decl(child, bytes, file_is_test, sem),
            _ => {}
        }
    }
}

fn collect_comments(root: Node<'_>, bytes: &[u8], file_is_test: bool, sem: &mut FileSemantics) {
    let mut cursor = root.walk();
    let mut stack = vec![root];
    while let Some(cur) = stack.pop() {
        if is_comment_kind(cur.kind()) {
            let text = node_text(cur, bytes);
            let body = super::comment_directive_body(text);
            if body.starts_with("nolint") {
                sem.primitives.push(make_primitive(
                    PrimitiveKind::LintSuppression,
                    node_span(cur),
                    file_is_test,
                    normalize_ws(text),
                ));
            }
            continue;
        }
        if cur.child_count() > 0 {
            let start = stack.len();
            for child in cur.children(&mut cursor) {
                stack.push(child);
            }
            stack[start..].reverse();
        }
    }
}

fn parse_import(node: Node<'_>, bytes: &[u8], sem: &mut FileSemantics) {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        match child.kind() {
            "import_spec" => {
                if let Some(imp) = parse_import_spec(child, bytes) {
                    sem.imports.push(imp);
                }
            }
            "import_spec_list" => {
                let mut sc = child.walk();
                for spec in child.named_children(&mut sc) {
                    if spec.kind() == "import_spec"
                        && let Some(imp) = parse_import_spec(spec, bytes)
                    {
                        sem.imports.push(imp);
                    }
                }
            }
            _ => {}
        }
    }
}

fn parse_import_spec(spec: Node<'_>, bytes: &[u8]) -> Option<Import> {
    let path_node = spec.child_by_field_name("path")?;
    let source = unquote(node_text(path_node, bytes)).to_string();
    let names = spec
        .child_by_field_name("name")
        .map(|n| vec![node_text(n, bytes).to_string()])
        .unwrap_or_default();
    Some(Import {
        source,
        names,
        line: spec.start_position().row + 1,
    })
}

fn go_visibility(name: &str) -> Visibility {
    match name.chars().next() {
        Some(c) if c.is_ascii_uppercase() => Visibility::Public,
        _ => Visibility::Internal,
    }
}

fn extract_receiver_type(node: Node<'_>, bytes: &[u8]) -> Option<String> {
    let recv = node.child_by_field_name("receiver")?;
    let mut cursor = recv.walk();
    for param in recv.named_children(&mut cursor) {
        if param.kind() == "parameter_declaration"
            && let Some(ty) = param.child_by_field_name("type")
        {
            let raw = node_text(ty, bytes).trim().trim_start_matches('*');
            let base = raw.split('[').next().unwrap_or(raw).trim();
            if !base.is_empty() {
                return Some(base.to_string());
            }
        }
    }
    None
}

fn extract_function(
    node: Node<'_>,
    bytes: &[u8],
    file_is_test: bool,
    owner: Option<&str>,
    sem: &mut FileSemantics,
) {
    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };
    let name = node_text(name_node, bytes).to_string();
    let is_test = file_is_test && (name.starts_with("Test") || name.starts_with("Benchmark"));
    let kind = if is_test {
        SymbolKind::Test
    } else if owner.is_some() {
        SymbolKind::Method
    } else {
        SymbolKind::Function
    };
    let qualified_name = match owner {
        Some(recv) => format!("{recv}::{name}"),
        None => name.clone(),
    };
    let vis = go_visibility(&name);
    let body = node.child_by_field_name("body");
    let signature = extract_signature(node, body, bytes);
    let mut stats = BodyStats::default();
    let (tokens, body_hash) = if let Some(b) = body {
        scan_body_stats(b, bytes, is_test || file_is_test, &mut stats, sem);
        let t = collect_normalized_tokens(b, bytes);
        let h = fnv1a_64_tokens(&t);
        (t, h)
    } else {
        (Vec::new(), fnv1a_64_str(""))
    };
    let span = node_span(node);
    if vis == Visibility::Public && owner.is_none() {
        sem.exports.push(Export {
            name: name.clone(),
            line: span.start_line,
        });
    }
    sem.symbols.push(Symbol {
        name,
        qualified_name,
        kind,
        visibility: vis,
        is_test,
        span,
        sig_hash: fnv1a_64_str(&signature),
        signature,
        body_hash,
        normalized_tokens: tokens,
        assertion_count: stats.assertion_count,
        weak_assertion_count: 0,
        guard_count: stats.guard_count,
        error_handler_count: stats.error_handler_count,
    });
}

fn extract_type_decl(node: Node<'_>, bytes: &[u8], file_is_test: bool, sem: &mut FileSemantics) {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() != "type_spec" {
            continue;
        }
        let Some(name_node) = child.child_by_field_name("name") else {
            continue;
        };
        let name = node_text(name_node, bytes).to_string();
        let vis = go_visibility(&name);
        let ty_node = child.child_by_field_name("type");
        let kind = match ty_node.map(|n| n.kind()) {
            Some("struct_type") => SymbolKind::Struct,
            Some("interface_type") => SymbolKind::Interface,
            _ => SymbolKind::TypeAlias,
        };
        let signature = normalize_ws(node_text(child, bytes));
        let tokens = collect_normalized_tokens(child, bytes);
        let body_hash = fnv1a_64_tokens(&tokens);
        let span = node_span(child);
        if vis == Visibility::Public {
            sem.exports.push(Export {
                name: name.clone(),
                line: span.start_line,
            });
        }
        sem.symbols.push(Symbol {
            name: name.clone(),
            qualified_name: name,
            kind,
            visibility: vis,
            is_test: file_is_test,
            span,
            sig_hash: fnv1a_64_str(&signature),
            signature,
            body_hash,
            normalized_tokens: tokens,
            assertion_count: 0,
            weak_assertion_count: 0,
            guard_count: 0,
            error_handler_count: 0,
        });
    }
}

fn extract_const_decl(node: Node<'_>, bytes: &[u8], file_is_test: bool, sem: &mut FileSemantics) {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() != "const_spec" {
            continue;
        }
        let mut nc = child.walk();
        for name_node in child.children_by_field_name("name", &mut nc) {
            let name = node_text(name_node, bytes).to_string();
            let vis = go_visibility(&name);
            let signature = normalize_ws(node_text(child, bytes));
            let tokens = collect_normalized_tokens(child, bytes);
            let body_hash = fnv1a_64_tokens(&tokens);
            let span = node_span(child);
            if vis == Visibility::Public {
                sem.exports.push(Export {
                    name: name.clone(),
                    line: span.start_line,
                });
            }
            sem.symbols.push(Symbol {
                name: name.clone(),
                qualified_name: name,
                kind: SymbolKind::Const,
                visibility: vis,
                is_test: file_is_test,
                span,
                sig_hash: fnv1a_64_str(&signature),
                signature,
                body_hash,
                normalized_tokens: tokens,
                assertion_count: 0,
                weak_assertion_count: 0,
                guard_count: 0,
                error_handler_count: 0,
            });
        }
    }
}

fn scan_body_stats(
    body: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    stats: &mut BodyStats,
    sem: &mut FileSemantics,
) {
    let mut cursor = body.walk();
    for child in body.named_children(&mut cursor) {
        scan_node_for_stats(child, bytes, in_test, stats, sem);
    }
}

fn scan_node_for_stats(
    node: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    stats: &mut BodyStats,
    sem: &mut FileSemantics,
) {
    match node.kind() {
        "if_statement" => {
            let cond = node.child_by_field_name("condition");
            let cons = node.child_by_field_name("consequence");
            if let Some(c) = cons {
                let falsy = cond
                    .is_some_and(|cd| super::is_statically_falsy_condition(node_text(cd, bytes)));
                if !falsy && block_ends_with_exit(c, bytes) {
                    stats.guard_count += 1;
                }
                if cond.is_some_and(|cd| is_err_not_nil(cd, bytes)) {
                    let empty = first_non_comment_named_child(c).is_none();
                    let commented = has_comment_inside(c)
                        || has_comment_in_range(node, c.start_byte(), c.end_byte());
                    if empty && !commented {
                        sem.primitives.push(make_primitive(
                            PrimitiveKind::EmptyErrorSwallow,
                            node_span(node),
                            in_test,
                            "empty if err != nil block",
                        ));
                    } else if !empty {
                        stats.error_handler_count += 1;
                    }
                }
            }
        }
        "assignment_statement" => {
            if is_discard_err_assignment(node, bytes) {
                sem.primitives.push(make_primitive(
                    PrimitiveKind::EmptyErrorSwallow,
                    node_span(node),
                    in_test,
                    normalize_ws(node_text(node, bytes)),
                ));
            }
        }
        "call_expression" => {
            if let Some(func) = node.child_by_field_name("function") {
                let callee = normalize_ws(node_text(func, bytes));
                if matches!(
                    callee.as_str(),
                    "t.Error" | "t.Errorf" | "t.Fatal" | "t.Fatalf" | "t.Fail" | "t.FailNow"
                ) || callee.starts_with("assert.")
                    || callee.starts_with("require.")
                {
                    stats.assertion_count += 1;
                }
                if matches!(callee.as_str(), "t.Skip" | "t.Skipf" | "t.SkipNow") {
                    sem.primitives.push(make_primitive(
                        PrimitiveKind::SkippedTest,
                        node_span(node),
                        true,
                        callee,
                    ));
                } else if callee == "panic"
                    && let Some(args) = node.child_by_field_name("arguments")
                    && is_stub_message(node_text(args, bytes))
                {
                    sem.primitives.push(make_primitive(
                        PrimitiveKind::ProdStub,
                        node_span(node),
                        in_test,
                        normalize_ws(node_text(node, bytes)),
                    ));
                }
            }
        }
        _ => {}
    }

    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if !is_comment_kind(child.kind()) {
            scan_node_for_stats(child, bytes, in_test, stats, sem);
        }
    }
}

fn block_ends_with_exit(block: Node<'_>, bytes: &[u8]) -> bool {
    let stmts = all_non_comment_named_children(block);
    let Some(last) = stmts.last() else {
        return false;
    };
    let stmt = if last.kind() == "statement_list" {
        let inner = all_non_comment_named_children(*last);
        let Some(inner_last) = inner.last() else {
            return false;
        };
        *inner_last
    } else {
        *last
    };
    match stmt.kind() {
        "return_statement" => true,
        "expression_statement" => stmt.named_child(0).is_some_and(|e| {
            e.kind() == "call_expression"
                && e.child_by_field_name("function")
                    .is_some_and(|f| node_text(f, bytes) == "panic")
        }),
        _ => false,
    }
}

fn is_err_not_nil(cond: Node<'_>, bytes: &[u8]) -> bool {
    if cond.kind() != "binary_expression" {
        return false;
    }
    let Some(op) = cond.child_by_field_name("operator") else {
        return false;
    };
    if node_text(op, bytes) != "!=" {
        return false;
    }
    let (Some(left), Some(right)) = (
        cond.child_by_field_name("left"),
        cond.child_by_field_name("right"),
    ) else {
        return false;
    };
    let lt = node_text(left, bytes).trim();
    let rt = node_text(right, bytes).trim();
    (rt == "nil" && (lt == "err" || lt.ends_with("Err")))
        || (lt == "nil" && (rt == "err" || rt.ends_with("Err")))
}

fn is_discard_err_assignment(node: Node<'_>, bytes: &[u8]) -> bool {
    let (Some(left), Some(right)) = (
        node.child_by_field_name("left"),
        node.child_by_field_name("right"),
    ) else {
        return false;
    };
    let lt = normalize_ws(node_text(left, bytes));
    let rt = normalize_ws(node_text(right, bytes));
    lt == "_" && (rt == "err" || rt.ends_with("Err"))
}

fn unquote(s: &str) -> &str {
    s.trim().trim_matches(|c| matches!(c, '"' | '`'))
}
