use tree_sitter::{Node, Tree};

use crate::ir::{
    Export, FileSemantics, Import, PrimitiveKind, Symbol, SymbolKind, Visibility, fnv1a_64_str,
    fnv1a_64_tokens,
};
use crate::lang::{
    collect_normalized_tokens, extract_signature, first_non_comment_named_child,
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
    walk_items(root, bytes, file_is_test, None, sem);
}

fn walk_items(
    container: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    owner: Option<&str>,
    sem: &mut FileSemantics,
) {
    let mut pending_attrs: Vec<(Node<'_>, String)> = Vec::new();
    let mut cursor = container.walk();

    for child in container.named_children(&mut cursor) {
        if is_comment_kind(child.kind()) {
            continue;
        }
        match child.kind() {
            "inner_attribute_item" => {
                let text = normalize_ws(node_text(child, bytes));
                if text.starts_with("#![allow(") {
                    sem.primitives.push(make_primitive(
                        PrimitiveKind::LintSuppression,
                        node_span(child),
                        in_test,
                        text,
                    ));
                }
            }
            "attribute_item" => {
                let text = normalize_ws(node_text(child, bytes));
                if text.starts_with("#[allow(") {
                    sem.primitives.push(make_primitive(
                        PrimitiveKind::LintSuppression,
                        node_span(child),
                        in_test,
                        text.clone(),
                    ));
                }
                pending_attrs.push((child, text));
            }
            "use_declaration" => {
                pending_attrs.clear();
                parse_use(child, bytes, sem);
            }
            "mod_item" => {
                let mod_is_test = in_test || attrs_have_cfg_test(&pending_attrs);
                pending_attrs.clear();
                if mod_is_test {
                    let sp = node_span(child);
                    sem.test_spans.push((sp.start_line, sp.end_line));
                }
                if let Some(body) = child.child_by_field_name("body") {
                    walk_items(body, bytes, mod_is_test, None, sem);
                }
            }
            "impl_item" => {
                let impl_is_test = in_test || attrs_have_cfg_test(&pending_attrs);
                pending_attrs.clear();
                if impl_is_test {
                    let sp = node_span(child);
                    sem.test_spans.push((sp.start_line, sp.end_line));
                }
                let impl_type = extract_impl_type(child, bytes);
                if let Some(body) = child.child_by_field_name("body") {
                    walk_items(body, bytes, impl_is_test, impl_type.as_deref(), sem);
                }
            }
            "function_item" => {
                let item_is_test = in_test || attrs_have_test(&pending_attrs);
                let is_ignored = attrs_find_ignore(&pending_attrs);
                pending_attrs.clear();
                if item_is_test {
                    let sp = node_span(child);
                    sem.test_spans.push((sp.start_line, sp.end_line));
                }

                if let Some((ign_node, ign_text)) = is_ignored {
                    sem.primitives.push(make_primitive(
                        PrimitiveKind::SkippedTest,
                        node_span(ign_node),
                        true,
                        ign_text,
                    ));
                }

                extract_function(child, bytes, item_is_test, owner, sem);
            }
            "struct_item" => {
                let item_is_test = in_test || attrs_have_cfg_test(&pending_attrs);
                pending_attrs.clear();
                extract_simple_item(child, bytes, SymbolKind::Struct, item_is_test, sem);
            }
            "enum_item" => {
                let item_is_test = in_test || attrs_have_cfg_test(&pending_attrs);
                pending_attrs.clear();
                extract_simple_item(child, bytes, SymbolKind::Enum, item_is_test, sem);
            }
            "trait_item" => {
                let item_is_test = in_test || attrs_have_cfg_test(&pending_attrs);
                pending_attrs.clear();
                extract_simple_item(child, bytes, SymbolKind::Trait, item_is_test, sem);
            }
            "type_item" => {
                let item_is_test = in_test || attrs_have_cfg_test(&pending_attrs);
                pending_attrs.clear();
                extract_simple_item(child, bytes, SymbolKind::TypeAlias, item_is_test, sem);
            }
            "const_item" => {
                let item_is_test = in_test || attrs_have_cfg_test(&pending_attrs);
                pending_attrs.clear();
                extract_simple_item(child, bytes, SymbolKind::Const, item_is_test, sem);
            }
            _ => {
                pending_attrs.clear();
            }
        }
    }
}

fn attrs_have_cfg_test(attrs: &[(Node<'_>, String)]) -> bool {
    attrs.iter().any(|(_, t)| {
        t.contains("cfg(test)") || t.contains("cfg( all(test") || t.contains("cfg(all(test")
    })
}

fn attrs_have_test(attrs: &[(Node<'_>, String)]) -> bool {
    attrs.iter().any(|(_, t)| {
        let inner = t
            .strip_prefix("#[")
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or("")
            .trim();
        inner == "test"
            || inner.ends_with("::test")
            || inner == "rstest"
            || inner.starts_with("test(")
            || inner.starts_with("tokio::test(")
    })
}

fn attrs_find_ignore<'a>(attrs: &[(Node<'a>, String)]) -> Option<(Node<'a>, String)> {
    attrs.iter().find_map(|(n, t)| {
        let inner = t
            .strip_prefix("#[")
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or("")
            .trim();
        if inner == "ignore"
            || inner.starts_with("ignore ")
            || inner.starts_with("ignore=")
            || inner.starts_with("ignore(")
        {
            Some((*n, t.clone()))
        } else {
            None
        }
    })
}

fn rust_visibility(node: Node<'_>, bytes: &[u8]) -> Visibility {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() == "visibility_modifier" {
            let text = normalize_ws(node_text(child, bytes));
            return if text == "pub" {
                Visibility::Public
            } else {
                Visibility::Internal
            };
        }
    }
    Visibility::Private
}

fn parse_use(node: Node<'_>, bytes: &[u8], sem: &mut FileSemantics) {
    let vis = rust_visibility(node, bytes);
    let Some(arg) = node.child_by_field_name("argument") else {
        return;
    };
    let source = normalize_ws(node_text(arg, bytes));
    let line = node.start_position().row + 1;
    if vis == Visibility::Public {
        sem.exports.push(Export {
            name: source.clone(),
            line,
        });
    }
    sem.imports.push(Import {
        source,
        names: Vec::new(),
        line,
    });
}

fn extract_impl_type(node: Node<'_>, bytes: &[u8]) -> Option<String> {
    let ty = node.child_by_field_name("type")?;
    let raw = node_text(ty, bytes).trim().trim_start_matches('&');
    let base = raw.split('<').next().unwrap_or(raw).trim();
    if base.is_empty() {
        None
    } else {
        Some(base.to_string())
    }
}

fn extract_function(
    node: Node<'_>,
    bytes: &[u8],
    is_test: bool,
    owner: Option<&str>,
    sem: &mut FileSemantics,
) {
    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };
    let name = node_text(name_node, bytes).to_string();
    let vis = rust_visibility(node, bytes);
    let kind = if is_test {
        SymbolKind::Test
    } else if owner.is_some() {
        SymbolKind::Method
    } else {
        SymbolKind::Function
    };
    let qualified_name = match owner {
        Some(ty) => format!("{ty}::{name}"),
        None => name.clone(),
    };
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

fn extract_simple_item(
    node: Node<'_>,
    bytes: &[u8],
    kind: SymbolKind,
    is_test: bool,
    sem: &mut FileSemantics,
) {
    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };
    let name = node_text(name_node, bytes).to_string();
    let vis = rust_visibility(node, bytes);
    let body = node.child_by_field_name("body");
    let signature = if matches!(kind, SymbolKind::TypeAlias | SymbolKind::Const) {
        normalize_ws(node_text(node, bytes))
    } else {
        extract_signature(node, body, bytes)
    };
    let tokens = body
        .map(|b| collect_normalized_tokens(b, bytes))
        .unwrap_or_else(|| collect_normalized_tokens(node, bytes));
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
        qualified_name: name,
        kind,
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
        "try_expression" => {
            stats.error_handler_count += 1;
        }
        "macro_invocation" => {
            if let Some(m) = node.child_by_field_name("macro") {
                let mname = normalize_ws(node_text(m, bytes));
                if is_rust_assert_macro(&mname) {
                    stats.assertion_count += 1;
                    if mname == "assert" && is_tautological_rs_assert(node, bytes) {
                        stats.weak_assertion_count += 1;
                    }
                } else if mname == "todo" || mname == "unimplemented" {
                    sem.primitives.push(make_primitive(
                        PrimitiveKind::ProdStub,
                        node_span(node),
                        in_test,
                        normalize_ws(node_text(node, bytes)),
                    ));
                }
            }
        }
        "call_expression" => {
            if let Some(func) = node.child_by_field_name("function")
                && func.kind() == "field_expression"
                && let Some(field) = func.child_by_field_name("field")
                && matches!(
                    node_text(field, bytes),
                    "map_err"
                        | "unwrap_or"
                        | "unwrap_or_else"
                        | "unwrap_or_default"
                        | "ok_or"
                        | "ok_or_else"
                )
            {
                stats.error_handler_count += 1;
            }
        }
        "if_expression" => {
            let cond = node.child_by_field_name("condition");
            if let Some(cons) = node.child_by_field_name("consequence") {
                let falsy =
                    cond.is_some_and(|c| super::is_statically_falsy_condition(node_text(c, bytes)));
                if !falsy && block_directly_returns(cons) {
                    stats.guard_count += 1;
                }
                if cond.is_some_and(|c| is_err_let_condition(c, bytes)) {
                    let empty = first_non_comment_named_child(cons).is_none();
                    let commented = has_comment_inside(cons)
                        || has_comment_in_range(node, cons.start_byte(), cons.end_byte());
                    if empty && !commented {
                        sem.primitives.push(make_primitive(
                            PrimitiveKind::EmptyErrorSwallow,
                            node_span(node),
                            in_test,
                            "empty if let Err block",
                        ));
                    } else if !empty {
                        stats.error_handler_count += 1;
                    }
                }
            }
        }
        "let_declaration" => {
            if let Some(alt) = node.child_by_field_name("alternative")
                && block_directly_returns(alt)
            {
                stats.guard_count += 1;
            }
        }
        "match_arm" => {
            if let Some(pat) = node.child_by_field_name("pattern")
                && is_err_pattern(node_text(pat, bytes))
                && let Some(val) = node.child_by_field_name("value")
            {
                if val.kind() == "block" {
                    let empty = first_non_comment_named_child(val).is_none();
                    let commented = has_comment_inside(val)
                        || has_comment_in_range(node, val.start_byte(), val.end_byte());
                    if empty && !commented {
                        sem.primitives.push(make_primitive(
                            PrimitiveKind::EmptyErrorSwallow,
                            node_span(node),
                            in_test,
                            "empty Err match arm",
                        ));
                    } else if !empty {
                        stats.error_handler_count += 1;
                    }
                } else if val.kind() == "unit_expression" {
                    let commented = has_comment_inside(node);
                    if !commented {
                        sem.primitives.push(make_primitive(
                            PrimitiveKind::EmptyErrorSwallow,
                            node_span(node),
                            in_test,
                            "empty Err match arm",
                        ));
                    }
                } else {
                    stats.error_handler_count += 1;
                }
            }
        }
        "attribute_item" => {
            let text = normalize_ws(node_text(node, bytes));
            if text.starts_with("#[allow(") {
                sem.primitives.push(make_primitive(
                    PrimitiveKind::LintSuppression,
                    node_span(node),
                    in_test,
                    text,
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

fn is_rust_assert_macro(name: &str) -> bool {
    matches!(
        name,
        "assert"
            | "assert_eq"
            | "assert_ne"
            | "debug_assert"
            | "debug_assert_eq"
            | "debug_assert_ne"
    ) || name.starts_with("insta::assert")
}

fn block_directly_returns(block: Node<'_>) -> bool {
    let mut cursor = block.walk();
    block
        .named_children(&mut cursor)
        .filter(|c| !is_comment_kind(c.kind()))
        .any(|c| {
            c.kind() == "return_expression"
                || (c.kind() == "expression_statement"
                    && c.named_child(0)
                        .is_some_and(|e| e.kind() == "return_expression"))
        })
}

fn is_err_let_condition(cond: Node<'_>, bytes: &[u8]) -> bool {
    cond.kind() == "let_condition"
        && cond
            .child_by_field_name("pattern")
            .is_some_and(|p| is_err_pattern(node_text(p, bytes)))
}

fn is_err_pattern(pat: &str) -> bool {
    let trimmed = pat.trim();
    trimmed.starts_with("Err(")
        || trimmed.contains(" Err(")
        || trimmed.contains("|Err(")
        || trimmed.contains("| Err(")
}

fn is_tautological_rs_assert(node: Node<'_>, bytes: &[u8]) -> bool {
    let mut cursor = node.walk();
    let Some(tt) = node
        .named_children(&mut cursor)
        .find(|c| c.kind() == "token_tree")
    else {
        return false;
    };
    let text = normalize_ws(node_text(tt, bytes));
    let inner = text
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .unwrap_or(&text)
        .trim();
    let first = inner.split(',').next().unwrap_or("").trim();
    first.trim_matches(|c| c == '(' || c == ')').trim() == "true"
}
