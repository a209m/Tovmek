use std::collections::HashSet;

use tree_sitter::{Node, Tree};

use crate::ir::{
    Export, FileSemantics, Import, PrimitiveKind, Symbol, SymbolKind, Visibility, fnv1a_64_str,
    fnv1a_64_tokens,
};
use crate::lang::{
    all_non_comment_named_children, collect_normalized_tokens, extract_signature,
    has_comment_in_range, has_comment_inside, is_comment_kind, make_primitive, node_span,
    node_text, normalize_ws,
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
    let dunder_all = collect_dunder_all(root, bytes);
    walk_body(root, bytes, file_is_test, None, &dunder_all, sem);
}

fn collect_comments(root: Node<'_>, bytes: &[u8], file_is_test: bool, sem: &mut FileSemantics) {
    let mut cursor = root.walk();
    let mut stack = vec![root];
    while let Some(cur) = stack.pop() {
        if is_comment_kind(cur.kind()) {
            let text = node_text(cur, bytes);
            let body = super::comment_directive_body(text).to_ascii_lowercase();
            if body.starts_with("noqa")
                || body.starts_with("ruff: noqa")
                || body.starts_with("ruff:noqa")
                || body.starts_with("type: ignore")
                || body.starts_with("type:ignore")
                || body.starts_with("pylint: disable")
                || body.starts_with("pylint:disable")
            {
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

fn collect_dunder_all(root: Node<'_>, bytes: &[u8]) -> Option<HashSet<String>> {
    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        if child.kind() != "expression_statement" {
            continue;
        }
        let Some(assign) = child.named_child(0) else {
            continue;
        };
        if assign.kind() != "assignment" {
            continue;
        }
        let Some(left) = assign.child_by_field_name("left") else {
            continue;
        };
        if node_text(left, bytes) != "__all__" {
            continue;
        }
        let Some(right) = assign.child_by_field_name("right") else {
            continue;
        };
        if !matches!(right.kind(), "list" | "tuple") {
            continue;
        }
        let mut names = HashSet::new();
        let mut rc = right.walk();
        for elem in right.named_children(&mut rc) {
            if elem.kind() == "string" {
                let s = unquote(node_text(elem, bytes));
                if !s.is_empty() {
                    names.insert(s.to_string());
                }
            }
        }
        return Some(names);
    }
    None
}

fn walk_body(
    container: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    owner: Option<&str>,
    dunder_all: &Option<HashSet<String>>,
    sem: &mut FileSemantics,
) {
    let mut cursor = container.walk();
    for child in container.named_children(&mut cursor) {
        match child.kind() {
            "import_statement" => parse_import(child, bytes, sem),
            "import_from_statement" => {
                if let Some(imp) = parse_import_from(child, bytes) {
                    sem.imports.push(imp);
                }
            }
            "decorated_definition" => {
                let decorators = collect_decorators(child, bytes);
                if let Some(def) = child.child_by_field_name("definition") {
                    match def.kind() {
                        "function_definition" => {
                            extract_function(
                                def,
                                &decorators,
                                bytes,
                                in_test,
                                owner,
                                dunder_all,
                                sem,
                            );
                        }
                        "class_definition" => {
                            extract_class(def, &decorators, bytes, in_test, dunder_all, sem);
                        }
                        _ => {}
                    }
                }
            }
            "function_definition" => {
                extract_function(child, &[], bytes, in_test, owner, dunder_all, sem);
            }
            "class_definition" => {
                extract_class(child, &[], bytes, in_test, dunder_all, sem);
            }
            _ => {
                let mut dummy = BodyStats::default();
                scan_node_for_stats(child, bytes, in_test, &mut dummy, sem);
            }
        }
    }
}

fn collect_decorators<'a>(node: Node<'a>, bytes: &'a [u8]) -> Vec<(Node<'a>, String)> {
    let mut out = Vec::new();
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() == "decorator" {
            out.push((child, normalize_ws(node_text(child, bytes))));
        }
    }
    out
}

fn parse_import(node: Node<'_>, bytes: &[u8], sem: &mut FileSemantics) {
    let line = node.start_position().row + 1;
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        match child.kind() {
            "dotted_name" => {
                let source = node_text(child, bytes).to_string();
                sem.imports.push(Import {
                    source,
                    names: Vec::new(),
                    line,
                });
            }
            "aliased_import" => {
                let source = child
                    .child_by_field_name("name")
                    .map(|n| node_text(n, bytes).to_string())
                    .unwrap_or_default();
                let alias = child
                    .child_by_field_name("alias")
                    .map(|n| vec![node_text(n, bytes).to_string()])
                    .unwrap_or_default();
                sem.imports.push(Import {
                    source,
                    names: alias,
                    line,
                });
            }
            _ => {}
        }
    }
}

fn parse_import_from(node: Node<'_>, bytes: &[u8]) -> Option<Import> {
    let module_node = node.child_by_field_name("module_name")?;
    let source = node_text(module_node, bytes).to_string();
    let mut names = Vec::new();
    let mut cursor = node.walk();
    for child in node.children_by_field_name("name", &mut cursor) {
        match child.kind() {
            "dotted_name" | "identifier" => names.push(node_text(child, bytes).to_string()),
            "aliased_import" => {
                if let Some(n) = child
                    .child_by_field_name("alias")
                    .or_else(|| child.child_by_field_name("name"))
                {
                    names.push(node_text(n, bytes).to_string());
                }
            }
            _ => {}
        }
    }
    Some(Import {
        source,
        names,
        line: node.start_position().row + 1,
    })
}

fn python_visibility(
    name: &str,
    owner: Option<&str>,
    dunder_all: &Option<HashSet<String>>,
) -> Visibility {
    if owner.is_none()
        && let Some(all) = dunder_all
    {
        return if all.contains(name) {
            Visibility::Public
        } else {
            Visibility::Private
        };
    }
    if name.starts_with('_') && !(name.starts_with("__") && name.ends_with("__")) {
        Visibility::Private
    } else {
        Visibility::Public
    }
}

fn is_skip_decorator(dec: &str) -> bool {
    dec.contains("pytest.mark.skip")
        || dec.contains("pytest.mark.xfail")
        || dec.contains("unittest.skip")
}

fn extract_function(
    node: Node<'_>,
    decorators: &[(Node<'_>, String)],
    bytes: &[u8],
    parent_in_test: bool,
    owner: Option<&str>,
    dunder_all: &Option<HashSet<String>>,
    sem: &mut FileSemantics,
) {
    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };
    let name = node_text(name_node, bytes).to_string();
    let is_test = parent_in_test || name.starts_with("test_");
    let qualified_name = match owner {
        Some(cls) => format!("{cls}::{name}"),
        None => name.clone(),
    };
    let kind = if name.starts_with("test_") && (owner.is_none() || parent_in_test) {
        SymbolKind::Test
    } else if owner.is_some() {
        SymbolKind::Method
    } else {
        SymbolKind::Function
    };
    let vis = python_visibility(&name, owner, dunder_all);

    for (dec_node, dec_text) in decorators {
        if is_skip_decorator(dec_text) {
            sem.primitives.push(make_primitive(
                PrimitiveKind::SkippedTest,
                node_span(*dec_node),
                true,
                dec_text.clone(),
            ));
        }
    }

    let body = node.child_by_field_name("body");
    let signature = extract_signature(node, body, bytes);
    let mut stats = BodyStats::default();
    let (tokens, body_hash) = if let Some(b) = body {
        scan_body_stats(b, bytes, is_test, &mut stats, sem);
        let t = collect_normalized_tokens(b, bytes);
        let h = fnv1a_64_tokens(&t);
        (t, h)
    } else {
        (Vec::new(), fnv1a_64_str(""))
    };
    let span = node_span(node);
    if owner.is_none() && vis == Visibility::Public {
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
        weak_assertion_count: stats.weak_assertion_count,
        guard_count: stats.guard_count,
        error_handler_count: stats.error_handler_count,
    });
}

fn extract_class(
    node: Node<'_>,
    decorators: &[(Node<'_>, String)],
    bytes: &[u8],
    parent_in_test: bool,
    dunder_all: &Option<HashSet<String>>,
    sem: &mut FileSemantics,
) {
    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };
    let name = node_text(name_node, bytes).to_string();
    let is_test = parent_in_test || name.starts_with("Test");
    let vis = python_visibility(&name, None, dunder_all);

    for (dec_node, dec_text) in decorators {
        if is_skip_decorator(dec_text) {
            sem.primitives.push(make_primitive(
                PrimitiveKind::SkippedTest,
                node_span(*dec_node),
                true,
                dec_text.clone(),
            ));
        }
    }

    let body = node.child_by_field_name("body");
    let signature = extract_signature(node, body, bytes);
    let tokens = body
        .map(|b| collect_normalized_tokens(b, bytes))
        .unwrap_or_default();
    let body_hash = fnv1a_64_tokens(&tokens);
    let span = node_span(node);
    if vis == Visibility::Public {
        sem.exports.push(Export {
            name: name.clone(),
            line: span.start_line,
        });
    }
    sem.symbols.push(Symbol {
        name: name.clone(),
        qualified_name: name.clone(),
        kind: SymbolKind::Class,
        visibility: vis,
        is_test,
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
        walk_body(b, bytes, is_test, Some(&name), dunder_all, sem);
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
        "assert_statement" => {
            stats.assertion_count += 1;
            if is_tautological_py_assert(node) {
                stats.weak_assertion_count += 1;
            }
        }
        "call" => {
            if let Some(func) = node.child_by_field_name("function") {
                let callee = normalize_ws(node_text(func, bytes));
                if callee.starts_with("self.assert") || callee == "pytest.raises" {
                    stats.assertion_count += 1;
                }
                if in_test && matches!(callee.as_str(), "pytest.skip" | "self.skipTest") {
                    sem.primitives.push(make_primitive(
                        PrimitiveKind::SkippedTest,
                        node_span(node),
                        true,
                        callee,
                    ));
                }
            }
        }
        "if_statement" => {
            let falsy = node
                .child_by_field_name("condition")
                .is_some_and(|c| super::is_statically_falsy_condition(node_text(c, bytes)));
            if !falsy
                && let Some(cons) = node.child_by_field_name("consequence")
                && all_non_comment_named_children(cons)
                    .iter()
                    .any(|c| matches!(c.kind(), "return_statement" | "raise_statement"))
            {
                stats.guard_count += 1;
            }
        }
        "except_clause" => {
            if let Some(block) = find_child_by_kind(node, "block") {
                let stmts = all_non_comment_named_children(block);
                let only_noop = stmts.iter().all(|s| is_pass_or_ellipsis(*s));
                let commented = has_comment_inside(block)
                    || has_comment_in_range(node, block.start_byte(), block.end_byte())
                    || has_comment_inside(node);
                if only_noop && !commented {
                    sem.primitives.push(make_primitive(
                        PrimitiveKind::EmptyErrorSwallow,
                        node_span(node),
                        in_test,
                        "empty except clause",
                    ));
                } else if !only_noop {
                    stats.error_handler_count += 1;
                }
                scan_body_stats(block, bytes, in_test, stats, sem);
                return;
            }
        }
        "raise_statement" => {
            let text = node_text(node, bytes);
            if text.contains("NotImplementedError") {
                sem.primitives.push(make_primitive(
                    PrimitiveKind::ProdStub,
                    node_span(node),
                    in_test,
                    normalize_ws(text),
                ));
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

fn find_child_by_kind<'a>(node: Node<'a>, kind: &str) -> Option<Node<'a>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor).find(|c| c.kind() == kind)
}

fn is_pass_or_ellipsis(node: Node<'_>) -> bool {
    if node.kind() == "pass_statement" {
        return true;
    }
    if node.kind() == "expression_statement"
        && let Some(expr) = node.named_child(0)
    {
        return expr.kind() == "ellipsis";
    }
    false
}

fn is_tautological_py_assert(node: Node<'_>) -> bool {
    let Some(mut expr) = node.named_child(0) else {
        return false;
    };
    while expr.kind() == "parenthesized_expression" {
        let Some(inner) = expr.named_child(0) else {
            return false;
        };
        expr = inner;
    }
    expr.kind() == "true"
}

fn unquote(s: &str) -> &str {
    s.trim().trim_matches(|c| matches!(c, '\'' | '"'))
}
