use tree_sitter::{Node, Tree};

use crate::ir::{
    Export, FileSemantics, Import, PrimitiveKind, Symbol, SymbolKind, Visibility, fnv1a_64_str,
    fnv1a_64_tokens,
};

use super::{
    collect_normalized_tokens, comment_directive_body, extract_signature,
    first_non_comment_named_child, has_comment_in_range, has_comment_inside, is_comment_kind,
    is_statically_falsy_condition, is_stub_message, make_primitive, node_span, node_text,
    normalize_ws,
};

#[derive(Default)]
struct BodyStats {
    assertion_count: u32,
    weak_assertion_count: u32,
    guard_count: u32,
    error_handler_count: u32,
}

pub fn extract(bytes: &[u8], tree: &Tree, file_is_test: bool, sem: &mut FileSemantics) {
    let root = tree.root_node();
    collect_comments(root, bytes, file_is_test, sem);
    walk_statements(root, bytes, file_is_test, None, sem);
}

fn collect_comments(root: Node<'_>, bytes: &[u8], file_is_test: bool, sem: &mut FileSemantics) {
    let mut cursor = root.walk();
    let mut stack = vec![root];
    while let Some(cur) = stack.pop() {
        if is_comment_kind(cur.kind()) {
            let text = node_text(cur, bytes);
            let body = comment_directive_body(text);
            for line in body.lines() {
                let l = line
                    .trim()
                    .trim_start_matches('*')
                    .trim_start()
                    .to_ascii_lowercase();
                if [
                    "@phpstan-ignore",
                    "phpstan-ignore",
                    "@psalm-suppress",
                    "psalm-suppress",
                    "phpcs:ignore",
                    "phpcs:disable",
                ]
                .iter()
                .any(|m| l.starts_with(m))
                {
                    sem.primitives.push(make_primitive(
                        PrimitiveKind::LintSuppression,
                        node_span(cur),
                        file_is_test,
                        normalize_ws(text),
                    ));
                    break;
                }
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

fn walk_statements(
    container: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    owner: Option<&str>,
    sem: &mut FileSemantics,
) {
    let mut cursor = container.walk();
    for child in container.named_children(&mut cursor) {
        match child.kind() {
            "namespace_definition" => {
                if let Some(body) = child.child_by_field_name("body") {
                    walk_statements(body, bytes, in_test, owner, sem);
                }
            }
            "namespace_use_declaration" => parse_use(child, bytes, sem),
            "function_definition" => extract_function(child, bytes, in_test, owner, sem),
            "class_declaration"
            | "interface_declaration"
            | "trait_declaration"
            | "enum_declaration" => extract_type_decl(child, bytes, in_test, sem),
            "method_declaration" => extract_method(child, bytes, in_test, owner, sem),
            "expression_statement" => {
                if let Some(expr) = child.named_child(0)
                    && !try_extract_pest_test(expr, bytes, in_test, owner, sem)
                {
                    let mut dummy = BodyStats::default();
                    scan_node_for_stats(expr, bytes, in_test, &mut dummy, sem);
                }
            }
            "try_statement" | "if_statement" => {
                let mut dummy = BodyStats::default();
                scan_node_for_stats(child, bytes, in_test, &mut dummy, sem);
            }
            _ => {}
        }
    }
}

fn parse_use(node: Node<'_>, bytes: &[u8], sem: &mut FileSemantics) {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() == "namespace_use_clause" {
            let src = normalize_ws(node_text(child, bytes));
            let name = src.rsplit('\\').next().unwrap_or(&src).to_string();
            sem.imports.push(Import {
                source: src,
                names: vec![name],
                line: child.start_position().row + 1,
            });
        }
    }
}

fn extract_type_decl(node: Node<'_>, bytes: &[u8], in_test: bool, sem: &mut FileSemantics) {
    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };
    let name = node_text(name_node, bytes).to_string();
    let kind = match node.kind() {
        "interface_declaration" => SymbolKind::Interface,
        "enum_declaration" => SymbolKind::Enum,
        _ => SymbolKind::Class,
    };
    let body = node.child_by_field_name("body");
    let signature = extract_signature(node, body, bytes);
    let tokens = body
        .map(|b| collect_normalized_tokens(b, bytes))
        .unwrap_or_default();
    let body_hash = fnv1a_64_tokens(&tokens);
    let span = node_span(node);
    sem.exports.push(Export {
        name: name.clone(),
        line: span.start_line,
    });
    sem.symbols.push(Symbol {
        name: name.clone(),
        qualified_name: name.clone(),
        kind,
        visibility: Visibility::Public,
        is_test: in_test,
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
    if let Some(b) = body {
        walk_statements(b, bytes, in_test, Some(&name), sem);
    }
}

fn extract_function(
    node: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    owner: Option<&str>,
    sem: &mut FileSemantics,
) {
    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };
    let name = node_text(name_node, bytes).to_string();
    let qualified_name = match owner {
        Some(o) => format!("{o}::{name}"),
        None => name.clone(),
    };
    let is_test_fn = in_test && (name.starts_with("test") || has_test_attribute(node, bytes));
    let kind = if is_test_fn {
        SymbolKind::Test
    } else {
        SymbolKind::Function
    };
    let body = node.child_by_field_name("body");
    let signature = extract_signature(node, body, bytes);
    let mut stats = BodyStats::default();
    let (tokens, body_hash) = if let Some(b) = body {
        scan_body_stats(b, bytes, in_test || is_test_fn, &mut stats, sem);
        let t = collect_normalized_tokens(b, bytes);
        let h = fnv1a_64_tokens(&t);
        (t, h)
    } else {
        (Vec::new(), fnv1a_64_str(""))
    };
    let span = node_span(node);
    if !is_test_fn {
        sem.exports.push(Export {
            name: name.clone(),
            line: span.start_line,
        });
    }
    sem.symbols.push(Symbol {
        name,
        qualified_name,
        kind,
        visibility: Visibility::Public,
        is_test: in_test || is_test_fn,
        span,
        sig_hash: fnv1a_64_str(&signature),
        signature,
        body_hash,
        normalized_tokens: tokens,
        assertion_count: stats.assertion_count,
        weak_assertion_count: stats.weak_assertion_count,
        guard_count: stats.guard_count,
        error_handler_count: stats.error_handler_count,
    });
}

fn extract_method(
    node: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    owner: Option<&str>,
    sem: &mut FileSemantics,
) {
    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };
    let name = node_text(name_node, bytes).to_string();
    let qualified_name = match owner {
        Some(o) => format!("{o}::{name}"),
        None => name.clone(),
    };
    let vis = method_visibility(node, bytes);
    let has_test_attr = has_test_attribute(node, bytes);
    let is_test_method = in_test && (name.starts_with("test") || has_test_attr);
    let kind = if is_test_method {
        SymbolKind::Test
    } else {
        SymbolKind::Method
    };
    if let Some((attr_node, attr_txt)) = find_skip_attribute(node, bytes) {
        sem.primitives.push(make_primitive(
            PrimitiveKind::SkippedTest,
            node_span(attr_node),
            true,
            attr_txt,
        ));
    }
    let body = node.child_by_field_name("body");
    let signature = extract_signature(node, body, bytes);
    let mut stats = BodyStats::default();
    let (tokens, body_hash) = if let Some(b) = body {
        scan_body_stats(b, bytes, in_test || is_test_method, &mut stats, sem);
        let t = collect_normalized_tokens(b, bytes);
        let h = fnv1a_64_tokens(&t);
        (t, h)
    } else {
        (Vec::new(), fnv1a_64_str(""))
    };
    sem.symbols.push(Symbol {
        name,
        qualified_name,
        kind,
        visibility: vis,
        is_test: in_test || is_test_method,
        span: node_span(node),
        sig_hash: fnv1a_64_str(&signature),
        signature,
        body_hash,
        normalized_tokens: tokens,
        assertion_count: stats.assertion_count,
        weak_assertion_count: stats.weak_assertion_count,
        guard_count: stats.guard_count,
        error_handler_count: stats.error_handler_count,
    });
}

fn try_extract_pest_test(
    expr: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    owner: Option<&str>,
    sem: &mut FileSemantics,
) -> bool {
    if !in_test {
        return false;
    }
    // Pest: `test('name', function () { ... })` or `it('name', ...)->skip(...)`
    let (call, skipped_node) = if expr.kind() == "member_call_expression" {
        let method_name = expr
            .child_by_field_name("name")
            .map(|n| node_text(n, bytes))
            .unwrap_or("");
        let obj = expr.child_by_field_name("object");
        if method_name == "skip"
            && let Some(o) = obj
            && o.kind() == "function_call_expression"
        {
            (o, Some(expr))
        } else {
            return false;
        }
    } else if expr.kind() == "function_call_expression" {
        (expr, None)
    } else {
        return false;
    };

    let Some(func) = call.child_by_field_name("function") else {
        return false;
    };
    let callee = normalize_ws(node_text(func, bytes));
    if !matches!(callee.as_str(), "test" | "it") {
        return false;
    }
    let Some(args) = call.child_by_field_name("arguments") else {
        return false;
    };
    let mut ac = args.walk();
    let arg_nodes: Vec<Node<'_>> = args
        .named_children(&mut ac)
        .filter(|c| c.kind() == "argument")
        .collect();
    if arg_nodes.len() < 2 {
        return false;
    }
    let title = node_text(arg_nodes[0], bytes)
        .trim()
        .trim_matches(|c| c == '\'' || c == '"')
        .to_string();
    let qualified = match owner {
        Some(o) => format!("{o}::{title}"),
        None => title.clone(),
    };
    if let Some(sn) = skipped_node {
        sem.primitives.push(make_primitive(
            PrimitiveKind::SkippedTest,
            node_span(sn),
            true,
            format!("{callee}->skip"),
        ));
    }
    let mut stats = BodyStats::default();
    let cb = arg_nodes[1];
    scan_node_for_stats(cb, bytes, true, &mut stats, sem);
    let tokens = collect_normalized_tokens(cb, bytes);
    let body_hash = fnv1a_64_tokens(&tokens);
    let signature = format!("{callee}('{title}')");
    sem.symbols.push(Symbol {
        name: title,
        qualified_name: qualified,
        kind: SymbolKind::Test,
        visibility: Visibility::Private,
        is_test: true,
        span: node_span(expr),
        sig_hash: fnv1a_64_str(&signature),
        signature,
        body_hash,
        normalized_tokens: tokens,
        assertion_count: stats.assertion_count,
        weak_assertion_count: stats.weak_assertion_count,
        guard_count: stats.guard_count,
        error_handler_count: stats.error_handler_count,
    });
    true
}

fn method_visibility(node: Node<'_>, bytes: &[u8]) -> Visibility {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() == "visibility_modifier" {
            return match node_text(child, bytes).trim() {
                "private" => Visibility::Private,
                "protected" => Visibility::Internal,
                _ => Visibility::Public,
            };
        }
    }
    // Missing visibility modifier in PHP defaults to public.
    Visibility::Public
}

fn has_test_attribute(node: Node<'_>, bytes: &[u8]) -> bool {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() == "attribute_list" {
            let txt = node_text(child, bytes);
            if txt.contains("Test") {
                return true;
            }
        }
    }
    false
}

fn find_skip_attribute<'a>(node: Node<'a>, bytes: &[u8]) -> Option<(Node<'a>, String)> {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() == "attribute_list" {
            let txt = normalize_ws(node_text(child, bytes));
            if txt.contains("Skip") || txt.contains("Ignore") {
                return Some((child, txt));
            }
        }
    }
    None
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
        "catch_clause" => {
            if let Some(body) = node.child_by_field_name("body") {
                let empty = first_non_comment_named_child(body).is_none();
                let commented = has_comment_inside(body)
                    || has_comment_in_range(node, body.start_byte(), body.end_byte());
                if empty && !commented {
                    sem.primitives.push(make_primitive(
                        PrimitiveKind::EmptyErrorSwallow,
                        node_span(node),
                        in_test,
                        "empty catch clause",
                    ));
                } else if !empty {
                    stats.error_handler_count += 1;
                }
                scan_body_stats(body, bytes, in_test, stats, sem);
            }
            return;
        }
        "if_statement" => {
            let falsy = node
                .child_by_field_name("condition")
                .is_some_and(|c| is_statically_falsy_condition(node_text(c, bytes)));
            if !falsy
                && let Some(cons) = node.child_by_field_name("body")
                && block_directly_exits(cons)
            {
                stats.guard_count += 1;
            }
        }
        "throw_expression" => {
            let text = node_text(node, bytes);
            if text.contains("NotImplemented")
                || (text.contains("Exception") && is_stub_message(text))
            {
                sem.primitives.push(make_primitive(
                    PrimitiveKind::ProdStub,
                    node_span(node),
                    in_test,
                    normalize_ws(text),
                ));
            }
        }
        "member_call_expression" | "scoped_call_expression" => {
            if let Some(name_node) = node.child_by_field_name("name") {
                let name = node_text(name_node, bytes);
                if name.starts_with("assert") {
                    stats.assertion_count += 1;
                    if name == "assertTrue" && first_arg_is_true(node, bytes) {
                        stats.weak_assertion_count += 1;
                    }
                } else if matches!(name, "markTestSkipped" | "markTestIncomplete") {
                    sem.primitives.push(make_primitive(
                        PrimitiveKind::SkippedTest,
                        node_span(node),
                        true,
                        format!("$this->{name}"),
                    ));
                } else if matches!(name, "toBeTruthy" | "toBeDefined") {
                    stats.weak_assertion_count += 1;
                }
            }
        }
        "function_call_expression" => {
            if let Some(func) = node.child_by_field_name("function") {
                let callee = normalize_ws(node_text(func, bytes));
                if matches!(callee.as_str(), "assert" | "expect") {
                    stats.assertion_count += 1;
                    if callee == "assert" && first_arg_is_true(node, bytes) {
                        stats.weak_assertion_count += 1;
                    }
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

fn block_directly_exits(cons: Node<'_>) -> bool {
    match cons.kind() {
        "return_statement" | "throw_expression" => true,
        "expression_statement" => cons
            .named_child(0)
            .is_some_and(|e| e.kind() == "throw_expression"),
        "compound_statement" => {
            let mut cursor = cons.walk();
            cons.named_children(&mut cursor)
                .filter(|c| !is_comment_kind(c.kind()))
                .any(block_directly_exits)
        }
        _ => false,
    }
}

fn first_arg_is_true(call: Node<'_>, bytes: &[u8]) -> bool {
    let Some(args) = call.child_by_field_name("arguments") else {
        return false;
    };
    let mut cursor = args.walk();
    let Some(arg) = args
        .named_children(&mut cursor)
        .find(|c| c.kind() == "argument")
    else {
        return false;
    };
    node_text(arg, bytes)
        .trim()
        .trim_matches(|c| c == '(' || c == ')')
        .trim()
        .eq_ignore_ascii_case("true")
}
