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
    collect_comments_and_pragmas(root, bytes, file_is_test, sem);
    walk_members(root, bytes, file_is_test, false, None, sem);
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
                if l.starts_with("resharper disable") || l.starts_with("noinspection") {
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
        if cur.kind().contains("pragma") || cur.kind().starts_with("preproc") {
            let text = normalize_ws(node_text(cur, bytes));
            let lower = text.to_ascii_lowercase();
            if lower.contains("pragma") && lower.contains("warning") && lower.contains("disable") {
                sem.primitives.push(make_primitive(
                    PrimitiveKind::LintSuppression,
                    node_span(cur),
                    file_is_test,
                    text,
                ));
                continue;
            }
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

fn walk_members(
    container: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    in_interface: bool,
    owner: Option<&str>,
    sem: &mut FileSemantics,
) {
    let mut cursor = container.walk();
    for child in container.named_children(&mut cursor) {
        match child.kind() {
            "using_directive" => {
                let src = normalize_ws(node_text(child, bytes))
                    .trim_start_matches("global")
                    .trim()
                    .trim_start_matches("using")
                    .trim()
                    .trim_start_matches("static")
                    .trim()
                    .trim_end_matches(';')
                    .trim()
                    .to_string();
                let name = src.rsplit('.').next().unwrap_or(&src).to_string();
                sem.imports.push(Import {
                    source: src,
                    names: vec![name],
                    line: child.start_position().row + 1,
                });
            }
            "namespace_declaration" => {
                if let Some(body) = child.child_by_field_name("body") {
                    walk_members(body, bytes, in_test, false, owner, sem);
                }
            }
            "file_scoped_namespace_declaration" => {
                walk_members(child, bytes, in_test, false, owner, sem);
            }
            "class_declaration"
            | "struct_declaration"
            | "interface_declaration"
            | "record_declaration"
            | "enum_declaration" => extract_type_decl(child, bytes, in_test, owner, sem),
            "method_declaration" | "constructor_declaration" => {
                extract_method(child, bytes, in_test, in_interface, owner, sem);
            }
            "global_statement" => {
                let mut dummy = BodyStats::default();
                scan_node_for_stats(child, bytes, in_test, &mut dummy, sem);
            }
            _ => {}
        }
    }
}

fn extract_type_decl(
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
    let is_iface = node.kind() == "interface_declaration";
    let kind = match node.kind() {
        "interface_declaration" => SymbolKind::Interface,
        "struct_declaration" => SymbolKind::Struct,
        "enum_declaration" => SymbolKind::Enum,
        _ => SymbolKind::Class,
    };
    let mods = parse_modifiers_and_attrs(node, bytes, Visibility::Internal, in_test, sem);
    let body = node.child_by_field_name("body");
    let signature = extract_signature(node, body, bytes);
    let tokens = body
        .map(|b| collect_normalized_tokens(b, bytes))
        .unwrap_or_default();
    let body_hash = fnv1a_64_tokens(&tokens);
    let span = node_span(node);
    if mods.vis == Visibility::Public {
        sem.exports.push(Export {
            name: name.clone(),
            line: span.start_line,
        });
    }
    sem.symbols.push(Symbol {
        name,
        qualified_name: qualified_name.clone(),
        kind,
        visibility: mods.vis,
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
        walk_members(b, bytes, in_test, is_iface, Some(&qualified_name), sem);
    }
}

fn extract_method(
    node: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    in_interface: bool,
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
    let default_vis = if in_interface {
        Visibility::Public
    } else {
        Visibility::Private
    };
    let mods = parse_modifiers_and_attrs(node, bytes, default_vis, in_test, sem);
    let is_test_method = mods.is_test || (in_test && name.starts_with("Test"));
    let kind = if is_test_method {
        SymbolKind::Test
    } else {
        SymbolKind::Method
    };

    // Body may be `block` (`body` field) OR `arrow_expression_clause` (`=> ...`).
    let body = node.child_by_field_name("body").or_else(|| {
        let mut c = node.walk();
        node.named_children(&mut c)
            .find(|n| n.kind() == "arrow_expression_clause")
    });
    let signature = extract_signature(node, body, bytes);
    let mut stats = BodyStats::default();
    let (tokens, body_hash) = if let Some(b) = body {
        scan_node_for_stats(b, bytes, in_test || is_test_method, &mut stats, sem);
        let t = collect_normalized_tokens(b, bytes);
        let h = fnv1a_64_tokens(&t);
        (t, h)
    } else {
        (Vec::new(), fnv1a_64_str(""))
    };
    let span = node_span(node);
    if is_test_method {
        sem.test_spans.push((span.start_line, span.end_line));
    }
    sem.symbols.push(Symbol {
        name,
        qualified_name,
        kind,
        visibility: mods.vis,
        is_test: in_test || is_test_method,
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

struct ModInfo {
    vis: Visibility,
    is_test: bool,
}

fn parse_modifiers_and_attrs(
    node: Node<'_>,
    bytes: &[u8],
    default_vis: Visibility,
    in_test: bool,
    sem: &mut FileSemantics,
) -> ModInfo {
    let mut vis = default_vis;
    let mut is_test = false;
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        match child.kind() {
            "modifier" => match node_text(child, bytes).trim() {
                "public" => vis = Visibility::Public,
                "protected" | "internal" => vis = Visibility::Internal,
                "private" => vis = Visibility::Private,
                _ => {}
            },
            "attribute_list" => {
                let mut ac = child.walk();
                for attr in child.named_children(&mut ac) {
                    if attr.kind() != "attribute" {
                        continue;
                    }
                    let txt = normalize_ws(node_text(attr, bytes));
                    let name = attr
                        .child_by_field_name("name")
                        .map(|n| node_text(n, bytes))
                        .unwrap_or("");
                    let short = name.rsplit('.').next().unwrap_or(name);
                    if matches!(
                        short,
                        "Fact" | "Theory" | "Test" | "TestMethod" | "TestCase" | "DataTestMethod"
                    ) {
                        is_test = true;
                        if txt.contains("Skip") {
                            sem.primitives.push(make_primitive(
                                PrimitiveKind::SkippedTest,
                                node_span(attr),
                                true,
                                txt,
                            ));
                        }
                    } else if matches!(short, "Ignore" | "Skip") {
                        sem.primitives.push(make_primitive(
                            PrimitiveKind::SkippedTest,
                            node_span(attr),
                            true,
                            txt,
                        ));
                    } else if short == "SuppressMessage" {
                        sem.primitives.push(make_primitive(
                            PrimitiveKind::LintSuppression,
                            node_span(attr),
                            in_test || is_test,
                            txt,
                        ));
                    }
                }
            }
            _ => {}
        }
    }
    ModInfo { vis, is_test }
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
        "throw_statement" | "throw_expression" => {
            let text = node_text(node, bytes);
            if text.contains("NotImplementedException")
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
        "invocation_expression" => {
            if let Some(func) = node.child_by_field_name("function") {
                let callee = normalize_ws(node_text(func, bytes));
                if callee.starts_with("Assert.")
                    || callee.contains(".Should")
                    || callee.starts_with("Expect.")
                {
                    stats.assertion_count += 1;
                    if matches!(callee.as_str(), "Assert.True" | "Assert.IsTrue")
                        && first_arg_is_true(node, bytes)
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
        "block" => {
            let mut cursor = cons.walk();
            cons.named_children(&mut cursor)
                .filter(|c| !is_comment_kind(c.kind()))
                .any(|c| matches!(c.kind(), "return_statement" | "throw_statement"))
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
        == "true"
}
