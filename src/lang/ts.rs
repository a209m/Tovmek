use tree_sitter::{Node, Tree};

use crate::ir::{
    Export, FileSemantics, Import, PrimitiveKind, Symbol, SymbolKind, Visibility, fnv1a_64_str,
    fnv1a_64_tokens,
};
use crate::lang::{
    collect_normalized_tokens, extract_signature, first_non_comment_named_child,
    has_comment_in_range, has_comment_inside, is_comment_kind, is_stub_message, make_primitive,
    node_span, node_text, normalize_ws,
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
    walk_statements(root, bytes, file_is_test, false, None, sem);
}

fn collect_comments(root: Node<'_>, bytes: &[u8], file_is_test: bool, sem: &mut FileSemantics) {
    let mut cursor = root.walk();
    let mut stack = vec![root];
    while let Some(cur) = stack.pop() {
        if is_comment_kind(cur.kind()) {
            let text = node_text(cur, bytes);
            let body = super::comment_directive_body(text);
            let mut matched = false;
            for line in body.lines() {
                let l = line.trim().trim_start_matches('*').trim_start();
                for marker in [
                    "@ts-ignore",
                    "@ts-expect-error",
                    "@ts-nocheck",
                    "eslint-disable",
                    "biome-ignore",
                ] {
                    if marker == "@ts-expect-error" && file_is_test {
                        continue;
                    }
                    if l.starts_with(marker) {
                        sem.primitives.push(make_primitive(
                            PrimitiveKind::LintSuppression,
                            node_span(cur),
                            file_is_test,
                            normalize_ws(text),
                        ));
                        matched = true;
                        break;
                    }
                }
                if matched {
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
    exported: bool,
    owner: Option<&str>,
    sem: &mut FileSemantics,
) {
    let mut cursor = container.walk();
    for child in container.named_children(&mut cursor) {
        match child.kind() {
            "import_statement" => {
                if let Some(imp) = parse_import(child, bytes) {
                    sem.imports.push(imp);
                }
            }
            "export_statement" => handle_export(child, bytes, in_test, owner, sem),
            "function_declaration" | "generator_function_declaration" => {
                let vis = if exported {
                    Visibility::Public
                } else {
                    Visibility::Private
                };
                if let Some(sym) = extract_function(child, bytes, vis, in_test, owner, sem) {
                    if vis == Visibility::Public {
                        sem.exports.push(Export {
                            name: sym.name.clone(),
                            line: sym.span.start_line,
                        });
                    }
                    sem.symbols.push(sym);
                }
            }
            "method_definition" => {
                let vis = if exported {
                    Visibility::Public
                } else {
                    method_visibility(child, bytes)
                };
                if let Some(sym) = extract_method(child, bytes, vis, in_test, owner, sem) {
                    sem.symbols.push(sym);
                }
            }
            "class_declaration" => {
                let vis = if exported {
                    Visibility::Public
                } else {
                    Visibility::Private
                };
                extract_class(child, bytes, vis, in_test, sem);
            }
            "interface_declaration" => {
                let vis = if exported {
                    Visibility::Public
                } else {
                    Visibility::Private
                };
                if let Some(sym) =
                    extract_simple_decl(child, bytes, SymbolKind::Interface, vis, in_test)
                {
                    if vis == Visibility::Public {
                        sem.exports.push(Export {
                            name: sym.name.clone(),
                            line: sym.span.start_line,
                        });
                    }
                    sem.symbols.push(sym);
                }
            }
            "type_alias_declaration" => {
                let vis = if exported {
                    Visibility::Public
                } else {
                    Visibility::Private
                };
                if let Some(sym) =
                    extract_simple_decl(child, bytes, SymbolKind::TypeAlias, vis, in_test)
                {
                    if vis == Visibility::Public {
                        sem.exports.push(Export {
                            name: sym.name.clone(),
                            line: sym.span.start_line,
                        });
                    }
                    sem.symbols.push(sym);
                }
            }
            "enum_declaration" => {
                let vis = if exported {
                    Visibility::Public
                } else {
                    Visibility::Private
                };
                if let Some(sym) = extract_simple_decl(child, bytes, SymbolKind::Enum, vis, in_test)
                {
                    if vis == Visibility::Public {
                        sem.exports.push(Export {
                            name: sym.name.clone(),
                            line: sym.span.start_line,
                        });
                    }
                    sem.symbols.push(sym);
                }
            }
            "lexical_declaration" | "variable_declaration" => {
                extract_lexical_decls(child, bytes, exported, in_test, sem);
            }
            "expression_statement" => {
                if let Some(expr) = child.named_child(0) {
                    if expr.kind() == "call_expression" {
                        handle_call_statement(expr, bytes, in_test, owner, sem);
                    } else {
                        let mut dummy = BodyStats::default();
                        scan_node_for_stats(expr, bytes, in_test, &mut dummy, sem);
                    }
                }
            }
            "for_statement" | "for_in_statement" => {
                if let Some(body) = child.child_by_field_name("body") {
                    if body.kind() == "statement_block" {
                        walk_statements(body, bytes, in_test, false, owner, sem);
                    } else if body.kind() == "expression_statement"
                        && let Some(expr) = body.named_child(0)
                        && expr.kind() == "call_expression"
                    {
                        handle_call_statement(expr, bytes, in_test, owner, sem);
                    }
                }
            }
            "try_statement" | "if_statement" | "throw_statement" => {
                let mut dummy = BodyStats::default();
                scan_node_for_stats(child, bytes, in_test, &mut dummy, sem);
            }
            _ => {}
        }
    }
}

fn handle_export(
    node: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    owner: Option<&str>,
    sem: &mut FileSemantics,
) {
    let mut handled_decl = false;
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        match child.kind() {
            "function_declaration"
            | "generator_function_declaration"
            | "class_declaration"
            | "interface_declaration"
            | "type_alias_declaration"
            | "enum_declaration"
            | "lexical_declaration"
            | "variable_declaration" => {
                handled_decl = true;
                walk_single_exported(child, bytes, in_test, owner, sem);
            }
            "export_clause" => {
                handled_decl = true;
                let mut ec = child.walk();
                for spec in child.named_children(&mut ec) {
                    if spec.kind() == "export_specifier" {
                        let name_node = spec.child_by_field_name("alias").or_else(|| {
                            spec.child_by_field_name("name")
                                .or_else(|| spec.named_child(0))
                        });
                        if let Some(n) = name_node {
                            sem.exports.push(Export {
                                name: node_text(n, bytes).to_string(),
                                line: n.start_position().row + 1,
                            });
                        }
                    }
                }
            }
            _ => {}
        }
    }
    if !handled_decl {
        let text = node_text(node, bytes);
        if text.starts_with("export default") {
            sem.exports.push(Export {
                name: "default".to_string(),
                line: node.start_position().row + 1,
            });
        }
    }
}

fn walk_single_exported(
    child: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    owner: Option<&str>,
    sem: &mut FileSemantics,
) {
    match child.kind() {
        "function_declaration" | "generator_function_declaration" => {
            if let Some(sym) =
                extract_function(child, bytes, Visibility::Public, in_test, owner, sem)
            {
                sem.exports.push(Export {
                    name: sym.name.clone(),
                    line: sym.span.start_line,
                });
                sem.symbols.push(sym);
            }
        }
        "class_declaration" => {
            extract_class(child, bytes, Visibility::Public, in_test, sem);
        }
        "interface_declaration" => {
            if let Some(sym) = extract_simple_decl(
                child,
                bytes,
                SymbolKind::Interface,
                Visibility::Public,
                in_test,
            ) {
                sem.exports.push(Export {
                    name: sym.name.clone(),
                    line: sym.span.start_line,
                });
                sem.symbols.push(sym);
            }
        }
        "type_alias_declaration" => {
            if let Some(sym) = extract_simple_decl(
                child,
                bytes,
                SymbolKind::TypeAlias,
                Visibility::Public,
                in_test,
            ) {
                sem.exports.push(Export {
                    name: sym.name.clone(),
                    line: sym.span.start_line,
                });
                sem.symbols.push(sym);
            }
        }
        "enum_declaration" => {
            if let Some(sym) =
                extract_simple_decl(child, bytes, SymbolKind::Enum, Visibility::Public, in_test)
            {
                sem.exports.push(Export {
                    name: sym.name.clone(),
                    line: sym.span.start_line,
                });
                sem.symbols.push(sym);
            }
        }
        "lexical_declaration" | "variable_declaration" => {
            extract_lexical_decls(child, bytes, true, in_test, sem);
        }
        _ => {}
    }
}

fn parse_import(node: Node<'_>, bytes: &[u8]) -> Option<Import> {
    let source_node = node.child_by_field_name("source")?;
    let source = unquote(node_text(source_node, bytes)).to_string();
    let mut names = Vec::new();
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() == "import_clause" {
            collect_import_names(child, bytes, &mut names);
        }
    }
    Some(Import {
        source,
        names,
        line: node.start_position().row + 1,
    })
}

fn collect_import_names(node: Node<'_>, bytes: &[u8], out: &mut Vec<String>) {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        match child.kind() {
            "identifier" => out.push(node_text(child, bytes).to_string()),
            "namespace_import" => {
                if let Some(id) = child.named_child(0) {
                    out.push(format!("* as {}", node_text(id, bytes)));
                }
            }
            "named_imports" => {
                let mut nc = child.walk();
                for spec in child.named_children(&mut nc) {
                    if spec.kind() == "import_specifier" {
                        let name_node = spec
                            .child_by_field_name("alias")
                            .or_else(|| spec.child_by_field_name("name"))
                            .or_else(|| spec.named_child(0));
                        if let Some(n) = name_node {
                            out.push(node_text(n, bytes).to_string());
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

fn extract_function(
    node: Node<'_>,
    bytes: &[u8],
    vis: Visibility,
    in_test: bool,
    owner: Option<&str>,
    sem: &mut FileSemantics,
) -> Option<Symbol> {
    let name_node = node.child_by_field_name("name")?;
    let name = node_text(name_node, bytes).to_string();
    let qualified_name = match owner {
        Some(cls) => format!("{cls}::{name}"),
        None => name.clone(),
    };
    let body = node.child_by_field_name("body");
    let signature = extract_signature(node, body, bytes);
    let mut stats = BodyStats::default();
    let (tokens, body_hash) = if let Some(b) = body {
        scan_body_stats(b, bytes, in_test, &mut stats, sem);
        let t = collect_normalized_tokens(b, bytes);
        let h = fnv1a_64_tokens(&t);
        (t, h)
    } else {
        (Vec::new(), fnv1a_64_str(""))
    };
    Some(Symbol {
        name,
        qualified_name,
        kind: SymbolKind::Function,
        visibility: vis,
        is_test: in_test,
        span: node_span(node),
        sig_hash: fnv1a_64_str(&signature),
        signature,
        body_hash,
        normalized_tokens: tokens,
        assertion_count: stats.assertion_count,
        weak_assertion_count: stats.weak_assertion_count,
        guard_count: stats.guard_count,
        error_handler_count: stats.error_handler_count,
    })
}

fn extract_method(
    node: Node<'_>,
    bytes: &[u8],
    vis: Visibility,
    in_test: bool,
    owner: Option<&str>,
    sem: &mut FileSemantics,
) -> Option<Symbol> {
    let name_node = node.child_by_field_name("name")?;
    let name = node_text(name_node, bytes).to_string();
    let qualified_name = match owner {
        Some(cls) => format!("{cls}::{name}"),
        None => name.clone(),
    };
    let body = node.child_by_field_name("body");
    let signature = extract_signature(node, body, bytes);
    let mut stats = BodyStats::default();
    let (tokens, body_hash) = if let Some(b) = body {
        scan_body_stats(b, bytes, in_test, &mut stats, sem);
        let t = collect_normalized_tokens(b, bytes);
        let h = fnv1a_64_tokens(&t);
        (t, h)
    } else {
        (Vec::new(), fnv1a_64_str(""))
    };
    Some(Symbol {
        name,
        qualified_name,
        kind: SymbolKind::Method,
        visibility: vis,
        is_test: in_test,
        span: node_span(node),
        sig_hash: fnv1a_64_str(&signature),
        signature,
        body_hash,
        normalized_tokens: tokens,
        assertion_count: stats.assertion_count,
        weak_assertion_count: stats.weak_assertion_count,
        guard_count: stats.guard_count,
        error_handler_count: stats.error_handler_count,
    })
}

fn method_visibility(node: Node<'_>, bytes: &[u8]) -> Visibility {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() == "accessibility_modifier" {
            return match node_text(child, bytes).trim() {
                "public" => Visibility::Public,
                "protected" => Visibility::Internal,
                "private" => Visibility::Private,
                _ => Visibility::Public,
            };
        }
    }
    if let Some(name_node) = node.child_by_field_name("name")
        && node_text(name_node, bytes).starts_with('#')
    {
        return Visibility::Private;
    }
    Visibility::Public
}

fn extract_class(
    node: Node<'_>,
    bytes: &[u8],
    vis: Visibility,
    in_test: bool,
    sem: &mut FileSemantics,
) {
    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };
    let name = node_text(name_node, bytes).to_string();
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
        walk_statements(b, bytes, in_test, false, Some(&name), sem);
    }
}

fn extract_simple_decl(
    node: Node<'_>,
    bytes: &[u8],
    kind: SymbolKind,
    vis: Visibility,
    in_test: bool,
) -> Option<Symbol> {
    let name_node = node.child_by_field_name("name")?;
    let name = node_text(name_node, bytes).to_string();
    let body = node.child_by_field_name("body");
    let signature = if kind == SymbolKind::TypeAlias {
        normalize_ws(node_text(node, bytes))
    } else {
        extract_signature(node, body, bytes)
    };
    let tokens = body
        .map(|b| collect_normalized_tokens(b, bytes))
        .unwrap_or_else(|| collect_normalized_tokens(node, bytes));
    let body_hash = fnv1a_64_tokens(&tokens);
    Some(Symbol {
        name: name.clone(),
        qualified_name: name,
        kind,
        visibility: vis,
        is_test: in_test,
        span: node_span(node),
        sig_hash: fnv1a_64_str(&signature),
        signature,
        body_hash,
        normalized_tokens: tokens,
        assertion_count: 0,
        weak_assertion_count: 0,
        guard_count: 0,
        error_handler_count: 0,
    })
}

fn extract_lexical_decls(
    node: Node<'_>,
    bytes: &[u8],
    exported: bool,
    in_test: bool,
    sem: &mut FileSemantics,
) {
    let vis = if exported {
        Visibility::Public
    } else {
        Visibility::Private
    };
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() != "variable_declarator" {
            continue;
        }
        let Some(name_node) = child.child_by_field_name("name") else {
            continue;
        };
        let Some(val) = child.child_by_field_name("value") else {
            continue;
        };
        if !matches!(val.kind(), "arrow_function" | "function_expression") {
            let mut dummy = BodyStats::default();
            scan_node_for_stats(val, bytes, in_test, &mut dummy, sem);
            continue;
        }
        if !exported && !in_test {
            let mut dummy = BodyStats::default();
            scan_node_for_stats(val, bytes, in_test, &mut dummy, sem);
            continue;
        }
        let name = node_text(name_node, bytes).to_string();
        let body = val.child_by_field_name("body");
        let signature = extract_signature(child, body, bytes);
        let mut stats = BodyStats::default();
        let (tokens, body_hash) = if let Some(b) = body {
            scan_body_stats(b, bytes, in_test, &mut stats, sem);
            let t = collect_normalized_tokens(b, bytes);
            let h = fnv1a_64_tokens(&t);
            (t, h)
        } else {
            (Vec::new(), fnv1a_64_str(""))
        };
        if !exported && stats.assertion_count == 0 {
            continue;
        }
        let span = node_span(child);
        if exported {
            sem.exports.push(Export {
                name: name.clone(),
                line: span.start_line,
            });
        }
        sem.symbols.push(Symbol {
            name: name.clone(),
            qualified_name: name,
            kind: SymbolKind::Function,
            visibility: vis,
            is_test: in_test,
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
}

fn handle_call_statement(
    call: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    owner: Option<&str>,
    sem: &mut FileSemantics,
) {
    let Some(func) = call.child_by_field_name("function") else {
        return;
    };
    let callee = normalize_ws(node_text(func, bytes));
    let is_skip = matches!(
        callee.as_str(),
        "it.skip" | "test.skip" | "describe.skip" | "xit" | "xdescribe" | "test.fixme" | "it.fixme"
    );
    let is_test_call = is_skip
        || matches!(
            callee.as_str(),
            "describe" | "it" | "test" | "describe.only" | "it.only" | "test.only"
        );

    if is_skip {
        sem.primitives.push(make_primitive(
            PrimitiveKind::SkippedTest,
            node_span(call),
            true,
            normalize_ws(&callee),
        ));
    }

    if is_test_call {
        let Some(args) = call.child_by_field_name("arguments") else {
            return;
        };
        let title = args
            .named_child(0)
            .map(|n| unquote(node_text(n, bytes)).to_string())
            .unwrap_or_else(|| callee.clone());
        let qualified = match owner {
            Some(parent) => format!("{parent}::{title}"),
            None => title.clone(),
        };
        let callback = args.named_child(1);
        let is_suite = matches!(
            callee.as_str(),
            "describe" | "describe.skip" | "xdescribe" | "describe.only"
        );
        let mut stats = BodyStats::default();
        let (tokens, body_hash) = if let Some(cb) = callback {
            let body = cb.child_by_field_name("body").unwrap_or(cb);
            if is_suite {
                walk_statements(body, bytes, true, false, Some(&qualified), sem);
            } else {
                scan_body_stats(body, bytes, true, &mut stats, sem);
            }
            let t = collect_normalized_tokens(body, bytes);
            let h = fnv1a_64_tokens(&t);
            (t, h)
        } else {
            (Vec::new(), fnv1a_64_str(""))
        };
        let signature = format!("{callee}(\"{title}\")");
        sem.symbols.push(Symbol {
            name: title,
            qualified_name: qualified,
            kind: SymbolKind::Test,
            visibility: Visibility::Private,
            is_test: true,
            span: node_span(call),
            sig_hash: fnv1a_64_str(&signature),
            signature,
            body_hash,
            normalized_tokens: tokens,
            assertion_count: stats.assertion_count,
            weak_assertion_count: stats.weak_assertion_count,
            guard_count: stats.guard_count,
            error_handler_count: stats.error_handler_count,
        });
        return;
    }

    if in_test
        && callee.ends_with(".forEach")
        && let Some(args) = call.child_by_field_name("arguments")
        && let Some(cb) = args.named_child(0)
        && let Some(body) = cb.child_by_field_name("body")
        && body.kind() == "statement_block"
    {
        walk_statements(body, bytes, true, false, owner, sem);
        return;
    }

    let mut dummy = BodyStats::default();
    scan_node_for_stats(call, bytes, in_test, &mut dummy, sem);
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
    // Do not leak nested named declarations' internal stats, though still scan nested functions'
    // primitives inside test callbacks / inline closures.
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
                .is_some_and(|c| super::is_statically_falsy_condition(node_text(c, bytes)));
            if !falsy
                && let Some(cons) = node.child_by_field_name("consequence")
                && block_directly_exits(cons)
            {
                stats.guard_count += 1;
            }
        }
        "throw_statement" => {
            let text = node_text(node, bytes);
            if text.contains("Error") && is_stub_message(text) {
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
                if func.kind() == "member_expression"
                    && let Some(prop) = func.child_by_field_name("property")
                {
                    let prop_name = node_text(prop, bytes);
                    if prop_name == "catch" {
                        if is_empty_promise_catch(node, bytes) {
                            sem.primitives.push(make_primitive(
                                PrimitiveKind::EmptyErrorSwallow,
                                node_span(node),
                                in_test,
                                "empty .catch() handler",
                            ));
                        } else {
                            stats.error_handler_count += 1;
                        }
                    } else if let Some(obj) = func.child_by_field_name("object") {
                        let obj_text = normalize_ws(node_text(obj, bytes));
                        let is_weak_matcher = matches!(prop_name, "toBeDefined" | "toBeTruthy")
                            || (matches!(prop_name, "toBeNull" | "toBeUndefined")
                                && obj_text.ends_with(".not"));
                        if is_weak_matcher && obj_text.starts_with("expect(") {
                            stats.weak_assertion_count += 1;
                        }
                    }
                }
                if is_assertion_callee(&callee) {
                    stats.assertion_count += 1;
                }
                if matches!(
                    callee.as_str(),
                    "it.skip"
                        | "test.skip"
                        | "describe.skip"
                        | "xit"
                        | "xdescribe"
                        | "test.fixme"
                        | "it.fixme"
                ) {
                    sem.primitives.push(make_primitive(
                        PrimitiveKind::SkippedTest,
                        node_span(node),
                        true,
                        callee,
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

fn block_directly_exits(cons: Node<'_>) -> bool {
    match cons.kind() {
        "return_statement" | "throw_statement" => true,
        "statement_block" => {
            let mut cursor = cons.walk();
            cons.named_children(&mut cursor)
                .filter(|c| !is_comment_kind(c.kind()))
                .any(|c| matches!(c.kind(), "return_statement" | "throw_statement"))
        }
        _ => false,
    }
}

fn is_assertion_callee(callee: &str) -> bool {
    callee == "expect"
        || callee == "assert"
        || callee == "assertEquals"
        || callee == "assertStrictEquals"
        || callee.starts_with("assert.")
        || callee.starts_with("chai.")
}

fn is_empty_promise_catch(call: Node<'_>, bytes: &[u8]) -> bool {
    let Some(args) = call.child_by_field_name("arguments") else {
        return false;
    };
    let Some(cb) = args.named_child(0) else {
        return false;
    };
    if !matches!(
        cb.kind(),
        "arrow_function" | "function_expression" | "function"
    ) {
        return false;
    }
    let Some(body) = cb.child_by_field_name("body") else {
        return false;
    };
    if body.kind() == "statement_block" {
        let empty = first_non_comment_named_child(body).is_none();
        let commented = has_comment_inside(body)
            || has_comment_in_range(cb, body.start_byte(), body.end_byte());
        return empty && !commented;
    }
    // `.catch(() => undefined)` / `.catch(() => void 0)`
    matches!(
        normalize_ws(node_text(body, bytes)).as_str(),
        "undefined" | "void 0"
    )
}

fn unquote(s: &str) -> &str {
    s.trim().trim_matches(|c| matches!(c, '\'' | '"' | '`'))
}
