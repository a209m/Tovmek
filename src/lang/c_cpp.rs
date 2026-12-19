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

pub fn extract(
    bytes: &[u8],
    tree: &Tree,
    file_is_test: bool,
    is_cpp: bool,
    sem: &mut FileSemantics,
) {
    let root = tree.root_node();
    collect_comments_and_pragmas(root, bytes, file_is_test, sem);
    walk_items(
        root,
        bytes,
        file_is_test,
        is_cpp,
        Visibility::Public,
        None,
        sem,
    );
}

fn collect_comments_and_pragmas(
    root: Node<'_>,
    bytes: &[u8],
    file_is_test: bool,
    sem: &mut FileSemantics,
) {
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
                if l.starts_with("nolint")
                    || l.starts_with("cppcheck-suppress")
                    || l.starts_with("coverity[")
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
        if cur.kind() == "preproc_call" {
            let text = normalize_ws(node_text(cur, bytes));
            let lower = text.to_ascii_lowercase();
            if lower.contains("pragma")
                && (lower.contains("warning(disable")
                    || lower.contains("diagnostic ignored")
                    || lower.contains("warning (disable"))
            {
                sem.primitives.push(make_primitive(
                    PrimitiveKind::LintSuppression,
                    node_span(cur),
                    file_is_test,
                    text,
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

fn walk_items(
    container: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    is_cpp: bool,
    default_vis: Visibility,
    owner: Option<&str>,
    sem: &mut FileSemantics,
) {
    let mut current_vis = default_vis;
    let mut cursor = container.walk();
    for child in container.named_children(&mut cursor) {
        match child.kind() {
            "preproc_include" => {
                if let Some(p) = child.child_by_field_name("path") {
                    let src = node_text(p, bytes)
                        .trim()
                        .trim_matches(|c| matches!(c, '"' | '<' | '>'))
                        .to_string();
                    let name = src.rsplit('/').next().unwrap_or(&src).to_string();
                    sem.imports.push(Import {
                        source: src,
                        names: vec![name],
                        line: child.start_position().row + 1,
                    });
                }
            }
            "access_specifier" => {
                let txt = node_text(child, bytes).trim();
                if txt.starts_with("public") {
                    current_vis = Visibility::Public;
                } else if txt.starts_with("protected") {
                    current_vis = Visibility::Internal;
                } else if txt.starts_with("private") {
                    current_vis = Visibility::Private;
                }
            }
            "namespace_definition" => {
                let ns_name = child
                    .child_by_field_name("name")
                    .map(|n| node_text(n, bytes).to_string());
                let ns_vis = if ns_name.is_none() {
                    // Anonymous namespace has internal linkage.
                    Visibility::Private
                } else {
                    current_vis
                };
                let next_owner = match (owner, ns_name) {
                    (Some(o), Some(n)) => Some(format!("{o}::{n}")),
                    (None, Some(n)) => Some(n),
                    (Some(o), None) => Some(o.to_string()),
                    (None, None) => None,
                };
                if let Some(body) = child.child_by_field_name("body") {
                    walk_items(
                        body,
                        bytes,
                        in_test,
                        is_cpp,
                        ns_vis,
                        next_owner.as_deref(),
                        sem,
                    );
                }
            }
            "template_declaration" | "linkage_specification" => {
                walk_items(child, bytes, in_test, is_cpp, current_vis, owner, sem);
            }
            "class_specifier" | "struct_specifier" | "enum_specifier" => {
                extract_type_specifier(child, bytes, in_test, is_cpp, current_vis, owner, sem);
            }
            "function_definition" => {
                extract_function(child, bytes, in_test, is_cpp, current_vis, owner, sem);
            }
            "declaration" => {
                // Handle `class Foo { ... };` / `struct Bar { ... };` wrapped in a declaration.
                let mut dc = child.walk();
                for sub in child.named_children(&mut dc) {
                    if matches!(
                        sub.kind(),
                        "class_specifier" | "struct_specifier" | "enum_specifier"
                    ) {
                        extract_type_specifier(
                            sub,
                            bytes,
                            in_test,
                            is_cpp,
                            current_vis,
                            owner,
                            sem,
                        );
                    }
                }
            }
            "type_definition" | "alias_declaration" => {
                extract_type_alias(child, bytes, in_test, current_vis, owner, sem);
            }
            _ => {}
        }
    }
}

fn extract_type_specifier(
    node: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    is_cpp: bool,
    vis: Visibility,
    owner: Option<&str>,
    sem: &mut FileSemantics,
) {
    let Some(body) = node.child_by_field_name("body") else {
        // Forward declaration (`class Foo;`) — skip.
        return;
    };
    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };
    let name = node_text(name_node, bytes).to_string();
    let qualified = match owner {
        Some(o) => format!("{o}::{name}"),
        None => name.clone(),
    };
    let kind = match node.kind() {
        "class_specifier" => SymbolKind::Class,
        "enum_specifier" => SymbolKind::Enum,
        _ => SymbolKind::Struct,
    };
    let signature = extract_signature(node, Some(body), bytes);
    let tokens = collect_normalized_tokens(body, bytes);
    let body_hash = fnv1a_64_tokens(&tokens);
    let span = node_span(node);
    if vis == Visibility::Public {
        sem.exports.push(Export {
            name: name.clone(),
            line: span.start_line,
        });
    }
    sem.symbols.push(Symbol {
        name,
        qualified_name: qualified.clone(),
        kind,
        visibility: vis,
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
    if node.kind() != "enum_specifier" {
        let member_default = if node.kind() == "class_specifier" {
            Visibility::Private
        } else {
            Visibility::Public
        };
        walk_items(
            body,
            bytes,
            in_test,
            is_cpp,
            member_default,
            Some(&qualified),
            sem,
        );
    }
}

fn extract_type_alias(
    node: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    vis: Visibility,
    owner: Option<&str>,
    sem: &mut FileSemantics,
) {
    let name_node = node
        .child_by_field_name("name")
        .or_else(|| node.child_by_field_name("declarator"));
    let Some(nn) = name_node else {
        return;
    };
    let name =
        unwrap_declarator_name(nn, bytes).unwrap_or_else(|| node_text(nn, bytes).to_string());
    if name.is_empty() {
        return;
    }
    let qualified = match owner {
        Some(o) => format!("{o}::{name}"),
        None => name.clone(),
    };
    let signature = normalize_ws(node_text(node, bytes));
    let tokens = collect_normalized_tokens(node, bytes);
    let body_hash = fnv1a_64_tokens(&tokens);
    let span = node_span(node);
    if vis == Visibility::Public {
        sem.exports.push(Export {
            name: name.clone(),
            line: span.start_line,
        });
    }
    sem.symbols.push(Symbol {
        name,
        qualified_name: qualified,
        kind: SymbolKind::TypeAlias,
        visibility: vis,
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
}

fn extract_function(
    node: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    _is_cpp: bool,
    inherited_vis: Visibility,
    owner: Option<&str>,
    sem: &mut FileSemantics,
) {
    let Some(decl) = node.child_by_field_name("declarator") else {
        return;
    };
    let Some(raw_name) = unwrap_declarator_name(decl, bytes) else {
        return;
    };

    // GoogleTest / Catch2 macro definitions: `TEST(Suite, Case) { ... }`
    let is_macro_test = matches!(
        raw_name.as_str(),
        "TEST" | "TEST_F" | "TEST_P" | "TYPED_TEST" | "TEST_CASE"
    );
    let (name, qualified, is_test_fn) = if is_macro_test {
        let decl_txt = normalize_ws(node_text(decl, bytes));
        if decl_txt.contains("DISABLED_") {
            sem.primitives.push(make_primitive(
                PrimitiveKind::SkippedTest,
                node_span(decl),
                true,
                decl_txt.clone(),
            ));
        }
        (decl_txt.clone(), decl_txt, true)
    } else {
        let q = match owner {
            Some(o) => format!("{o}::{raw_name}"),
            None => raw_name.clone(),
        };
        let t = in_test && (raw_name.starts_with("test_") || raw_name.starts_with("Test"));
        (raw_name, q, t)
    };

    let vis = if has_static_storage(node, bytes) {
        Visibility::Private
    } else {
        inherited_vis
    };
    let kind = if is_test_fn {
        SymbolKind::Test
    } else if owner.is_some() {
        SymbolKind::Method
    } else {
        SymbolKind::Function
    };

    let body = node.child_by_field_name("body").or_else(|| {
        let mut c = node.walk();
        node.named_children(&mut c)
            .find(|n| n.kind() == "function_try_block")
    });
    let signature = extract_signature(node, body, bytes);
    let mut stats = BodyStats::default();
    let (tokens, body_hash) = if let Some(b) = body {
        scan_node_for_stats(b, bytes, in_test || is_test_fn, &mut stats, sem);
        let t = collect_normalized_tokens(b, bytes);
        let h = fnv1a_64_tokens(&t);
        (t, h)
    } else {
        (Vec::new(), fnv1a_64_str(""))
    };

    let span = node_span(node);
    if is_test_fn {
        sem.test_spans.push((span.start_line, span.end_line));
    } else if vis == Visibility::Public && owner.is_none() {
        sem.exports.push(Export {
            name: name.clone(),
            line: span.start_line,
        });
    }
    sem.symbols.push(Symbol {
        name,
        qualified_name: qualified,
        kind,
        visibility: vis,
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

fn unwrap_declarator_name(node: Node<'_>, bytes: &[u8]) -> Option<String> {
    match node.kind() {
        "identifier"
        | "field_identifier"
        | "type_identifier"
        | "qualified_identifier"
        | "destructor_name"
        | "operator_name" => Some(normalize_ws(node_text(node, bytes))),
        _ => {
            if let Some(inner) = node.child_by_field_name("declarator") {
                return unwrap_declarator_name(inner, bytes);
            }
            let mut c = node.walk();
            for ch in node.named_children(&mut c) {
                if let Some(found) = unwrap_declarator_name(ch, bytes) {
                    return Some(found);
                }
            }
            None
        }
    }
}

fn has_static_storage(node: Node<'_>, bytes: &[u8]) -> bool {
    let mut c = node.walk();
    for ch in node.named_children(&mut c) {
        if ch.kind() == "storage_class_specifier" && node_text(ch, bytes).trim() == "static" {
            return true;
        }
    }
    false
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
                let mut bc = body.walk();
                for ch in body.named_children(&mut bc) {
                    if !is_comment_kind(ch.kind()) {
                        scan_node_for_stats(ch, bytes, in_test, stats, sem);
                    }
                }
            }
            return;
        }
        "if_statement" => {
            let falsy = node
                .child_by_field_name("condition")
                .is_some_and(|c| is_statically_falsy_condition(node_text(c, bytes)));
            if !falsy
                && let Some(cons) = node.child_by_field_name("consequence")
                && block_directly_exits(cons)
            {
                stats.guard_count += 1;
            }
        }
        "throw_statement" => {
            let text = node_text(node, bytes);
            if is_stub_message(text) {
                sem.primitives.push(make_primitive(
                    PrimitiveKind::ProdStub,
                    node_span(node),
                    in_test,
                    normalize_ws(text),
                ));
            }
        }
        "call_expression" => {
            if let Some(func) = node.child_by_field_name("function") {
                let callee = normalize_ws(node_text(func, bytes));
                if callee == "GTEST_SKIP" || callee == "SKIP" {
                    sem.primitives.push(make_primitive(
                        PrimitiveKind::SkippedTest,
                        node_span(node),
                        true,
                        callee,
                    ));
                } else if callee == "UNIMPLEMENTED" || callee == "NOTIMPLEMENTED" {
                    sem.primitives.push(make_primitive(
                        PrimitiveKind::ProdStub,
                        node_span(node),
                        in_test,
                        normalize_ws(node_text(node, bytes)),
                    ));
                } else if callee == "assert"
                    || callee.starts_with("EXPECT_")
                    || callee.starts_with("ASSERT_")
                    || callee.starts_with("REQUIRE")
                    || callee.starts_with("CHECK")
                {
                    stats.assertion_count += 1;
                    if matches!(callee.as_str(), "assert" | "EXPECT_TRUE" | "ASSERT_TRUE")
                        && first_arg_is_true_or_one(node, bytes)
                    {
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
        "return_statement" | "throw_statement" => true,
        "compound_statement" => {
            let mut cursor = cons.walk();
            cons.named_children(&mut cursor)
                .filter(|c| !is_comment_kind(c.kind()))
                .any(|c| matches!(c.kind(), "return_statement" | "throw_statement"))
        }
        _ => false,
    }
}

fn first_arg_is_true_or_one(call: Node<'_>, bytes: &[u8]) -> bool {
    let Some(args) = call.child_by_field_name("arguments") else {
        return false;
    };
    let Some(first) = args.named_child(0) else {
        return false;
    };
    matches!(
        node_text(first, bytes)
            .trim()
            .trim_matches(|c| c == '(' || c == ')')
            .trim(),
        "true" | "1"
    )
}
