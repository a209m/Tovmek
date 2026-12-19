use tree_sitter::{Node, Tree};

use crate::ir::{
    Export, FileSemantics, Import, PrimitiveKind, Symbol, SymbolKind, Visibility, fnv1a_64_str,
    fnv1a_64_tokens,
};

use super::{
    collect_normalized_tokens, comment_directive_body, extract_signature, has_comment_in_range,
    has_comment_inside, is_comment_kind, is_stub_message, make_primitive, node_span, node_text,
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
            let body = comment_directive_body(text).to_ascii_lowercase();
            if body.starts_with("rubocop:disable")
                || body.starts_with("rubocop:todo")
                || body.starts_with("standard:disable")
                || body.starts_with("reek:")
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

fn walk_statements(
    container: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    owner: Option<&str>,
    sem: &mut FileSemantics,
) {
    let mut current_vis = Visibility::Public;
    let mut cursor = container.walk();
    for child in container.named_children(&mut cursor) {
        match child.kind() {
            "identifier" => match node_text(child, bytes).trim() {
                "private" => current_vis = Visibility::Private,
                "protected" => current_vis = Visibility::Internal,
                "public" => current_vis = Visibility::Public,
                _ => {}
            },
            "class" | "module" => extract_class_or_module(child, bytes, in_test, owner, sem),
            "singleton_class" => {
                if let Some(body) = child.child_by_field_name("body") {
                    walk_statements(body, bytes, in_test, owner, sem);
                }
            }
            "method" | "singleton_method" => {
                extract_method(child, bytes, current_vis, in_test, owner, sem);
            }
            "call" => handle_call_statement(child, bytes, in_test, owner, sem),
            _ => {
                let mut dummy = BodyStats::default();
                scan_node_for_stats(child, bytes, in_test, &mut dummy, sem);
            }
        }
    }
}

fn extract_class_or_module(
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
    let qualified = match owner {
        Some(o) => format!("{o}::{name}"),
        None => name.clone(),
    };
    let kind = SymbolKind::Class;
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
        name,
        qualified_name: qualified.clone(),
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
        walk_statements(b, bytes, in_test, Some(&qualified), sem);
    }
}

fn extract_method(
    node: Node<'_>,
    bytes: &[u8],
    vis: Visibility,
    in_test: bool,
    owner: Option<&str>,
    sem: &mut FileSemantics,
) {
    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };
    let raw_name = node_text(name_node, bytes).to_string();
    let name = if node.kind() == "singleton_method" {
        format!("self.{raw_name}")
    } else {
        raw_name
    };
    let qualified = match owner {
        Some(o) => format!("{o}::{name}"),
        None => name.clone(),
    };
    let is_test_method = in_test && name.starts_with("test_");
    let kind = if is_test_method {
        SymbolKind::Test
    } else if owner.is_some() {
        SymbolKind::Method
    } else {
        SymbolKind::Function
    };
    let body = node.child_by_field_name("body");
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
    if vis == Visibility::Public && owner.is_none() && !is_test_method {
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

fn handle_call_statement(
    call: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    owner: Option<&str>,
    sem: &mut FileSemantics,
) {
    let Some(method_node) = call.child_by_field_name("method") else {
        let mut dummy = BodyStats::default();
        scan_node_for_stats(call, bytes, in_test, &mut dummy, sem);
        return;
    };
    let method_name = node_text(method_node, bytes);
    let args = call.child_by_field_name("arguments");

    // `require 'foo'` / `require_relative 'bar'`
    if matches!(method_name, "require" | "require_relative") {
        if let Some(a) = args
            && let Some(first) = a.named_child(0)
        {
            let src = node_text(first, bytes)
                .trim()
                .trim_matches(|c| c == '\'' || c == '"')
                .to_string();
            let name = src.rsplit('/').next().unwrap_or(&src).to_string();
            sem.imports.push(Import {
                source: src,
                names: vec![name],
                line: call.start_position().row + 1,
            });
        }
        return;
    }

    // `private def foo` or `private :foo`
    if matches!(method_name, "private" | "protected" | "public") {
        let vis = match method_name {
            "private" => Visibility::Private,
            "protected" => Visibility::Internal,
            _ => Visibility::Public,
        };
        if let Some(a) = args {
            let mut ac = a.walk();
            for arg in a.named_children(&mut ac) {
                if matches!(arg.kind(), "method" | "singleton_method") {
                    extract_method(arg, bytes, vis, in_test, owner, sem);
                } else if arg.kind() == "simple_symbol" {
                    let sym_name = node_text(arg, bytes).trim_start_matches(':');
                    for s in sem.symbols.iter_mut().rev() {
                        if s.name == sym_name {
                            s.visibility = vis;
                            break;
                        }
                    }
                }
            }
        }
        return;
    }

    // RSpec suites & examples
    let is_skip_dsl = matches!(
        method_name,
        "xit" | "xspecify" | "xexample" | "xdescribe" | "xcontext" | "pending"
    );
    if is_skip_dsl {
        sem.primitives.push(make_primitive(
            PrimitiveKind::SkippedTest,
            node_span(call),
            true,
            method_name.to_string(),
        ));
    }

    if matches!(
        method_name,
        "describe" | "context" | "xdescribe" | "xcontext"
    ) && let Some(block) = call.child_by_field_name("block")
    {
        let title = first_arg_text(args, bytes).unwrap_or_else(|| method_name.to_string());
        let qualified = match owner {
            Some(o) => format!("{o}::{title}"),
            None => title,
        };
        if let Some(body) = block.child_by_field_name("body") {
            walk_statements(body, bytes, true, Some(&qualified), sem);
        }
        return;
    }

    if matches!(
        method_name,
        "it" | "specify" | "example" | "xit" | "xspecify" | "xexample"
    ) {
        let title = first_arg_text(args, bytes).unwrap_or_else(|| method_name.to_string());
        let qualified = match owner {
            Some(o) => format!("{o}::{title}"),
            None => title.clone(),
        };
        let mut stats = BodyStats::default();
        let (tokens, body_hash) = if let Some(block) = call.child_by_field_name("block") {
            let body = block.child_by_field_name("body").unwrap_or(block);
            scan_node_for_stats(body, bytes, true, &mut stats, sem);
            let t = collect_normalized_tokens(body, bytes);
            let h = fnv1a_64_tokens(&t);
            (t, h)
        } else {
            (Vec::new(), fnv1a_64_str(""))
        };
        let signature = format!("{method_name}(\"{title}\")");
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

    let mut dummy = BodyStats::default();
    scan_node_for_stats(call, bytes, in_test, &mut dummy, sem);
}

fn scan_node_for_stats(
    node: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    stats: &mut BodyStats,
    sem: &mut FileSemantics,
) {
    match node.kind() {
        "rescue" => {
            let body = node.child_by_field_name("body");
            let empty = match body {
                Some(b) => {
                    let mut bc = b.walk();
                    b.named_children(&mut bc).all(|c| is_comment_kind(c.kind()))
                }
                None => true,
            };
            let commented = has_comment_inside(node)
                || body.is_some_and(|b| has_comment_in_range(node, b.start_byte(), b.end_byte()));
            if empty && !commented {
                sem.primitives.push(make_primitive(
                    PrimitiveKind::EmptyErrorSwallow,
                    node_span(node),
                    in_test,
                    "empty rescue clause",
                ));
            } else if !empty {
                stats.error_handler_count += 1;
                if let Some(b) = body {
                    let mut bc = b.walk();
                    for ch in b.named_children(&mut bc) {
                        if !is_comment_kind(ch.kind()) {
                            scan_node_for_stats(ch, bytes, in_test, stats, sem);
                        }
                    }
                }
            }
            return;
        }
        "rescue_modifier" => {
            if let Some(handler) = node.child_by_field_name("handler") {
                if node_text(handler, bytes).trim() == "nil" && !has_comment_inside(node) {
                    sem.primitives.push(make_primitive(
                        PrimitiveKind::EmptyErrorSwallow,
                        node_span(node),
                        in_test,
                        "inline rescue nil",
                    ));
                } else {
                    stats.error_handler_count += 1;
                }
            }
        }
        "if" | "if_modifier" => {
            let falsy = node
                .child_by_field_name("condition")
                .is_some_and(|c| is_ruby_falsy_cond(node_text(c, bytes)));
            let exits = node
                .child_by_field_name("consequence")
                .or_else(|| node.child_by_field_name("body"))
                .is_some_and(|c| ruby_node_exits(c, bytes));
            if !falsy && exits {
                stats.guard_count += 1;
            }
        }
        "unless" | "unless_modifier" => {
            let always_truthy = node
                .child_by_field_name("condition")
                .is_some_and(|c| is_ruby_truthy_cond(node_text(c, bytes)));
            let exits = node
                .child_by_field_name("consequence")
                .or_else(|| node.child_by_field_name("body"))
                .is_some_and(|c| ruby_node_exits(c, bytes));
            if !always_truthy && exits {
                stats.guard_count += 1;
            }
        }
        "call" => {
            if let Some(m) = node.child_by_field_name("method") {
                let mname = node_text(m, bytes);
                if matches!(mname, "raise" | "fail") {
                    let txt = node_text(node, bytes);
                    if txt.contains("NotImplementedError") || is_stub_message(txt) {
                        sem.primitives.push(make_primitive(
                            PrimitiveKind::ProdStub,
                            node_span(node),
                            in_test,
                            normalize_ws(txt),
                        ));
                    }
                } else if in_test && matches!(mname, "skip" | "pending") {
                    sem.primitives.push(make_primitive(
                        PrimitiveKind::SkippedTest,
                        node_span(node),
                        true,
                        mname.to_string(),
                    ));
                } else if mname.starts_with("assert")
                    || mname.starts_with("refute")
                    || mname == "expect"
                {
                    stats.assertion_count += 1;
                    if mname == "assert"
                        && let Some(args) = node.child_by_field_name("arguments")
                        && let Some(first) = args.named_child(0)
                        && node_text(first, bytes).trim() == "true"
                    {
                        stats.weak_assertion_count += 1;
                    }
                } else if mname == "to" {
                    let txt = normalize_ws(node_text(node, bytes));
                    if txt.contains("be_truthy") || txt.contains("be_present") {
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

fn ruby_node_exits(node: Node<'_>, bytes: &[u8]) -> bool {
    match node.kind() {
        "return" => true,
        "call" => node
            .child_by_field_name("method")
            .is_some_and(|m| matches!(node_text(m, bytes), "raise" | "fail")),
        "then" | "body_statement" => {
            let mut cursor = node.walk();
            node.named_children(&mut cursor)
                .filter(|c| !is_comment_kind(c.kind()))
                .any(|c| ruby_node_exits(c, bytes))
        }
        _ => false,
    }
}

fn strip_balanced_parens(mut s: &str) -> &str {
    s = s.trim();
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
    s
}

/// Ruby falsy values are strictly `false` and `nil` (`0` is truthy in Ruby!).
fn is_ruby_falsy_cond(cond: &str) -> bool {
    let s = strip_balanced_parens(cond);
    if matches!(s, "false" | "nil") {
        return true;
    }
    if s.contains("||") || s.contains(" or ") {
        return false;
    }
    if s.contains("&&") {
        return s
            .split("&&")
            .any(|p| matches!(strip_balanced_parens(p), "false" | "nil"));
    }
    if s.contains(" and ") {
        return s
            .split(" and ")
            .any(|p| matches!(strip_balanced_parens(p), "false" | "nil"));
    }
    false
}

fn is_ruby_truthy_cond(cond: &str) -> bool {
    let s = strip_balanced_parens(cond);
    if s == "true" {
        return true;
    }
    if s.contains("&&") || s.contains(" and ") {
        return false;
    }
    if s.contains("||") {
        return s.split("||").any(|p| strip_balanced_parens(p) == "true");
    }
    if s.contains(" or ") {
        return s.split(" or ").any(|p| strip_balanced_parens(p) == "true");
    }
    false
}

fn first_arg_text(args: Option<Node<'_>>, bytes: &[u8]) -> Option<String> {
    let first = args?.named_child(0)?;
    Some(
        node_text(first, bytes)
            .trim()
            .trim_matches(|c| c == '\'' || c == '"')
            .to_string(),
    )
}
