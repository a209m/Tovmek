use std::collections::{HashMap, HashSet};

use tree_sitter::{Node, Tree};

use crate::ir::{
    ArithOpInfo, ConditionExpr, ConditionInfo, Export, FileSemantics, Import, PrimitiveKind,
    SelectionInfo, Symbol, SymbolKind, Visibility, fnv1a_64_str, fnv1a_64_tokens,
};

use super::{
    LocalVarKind, collect_normalized_tokens, comment_directive_body,
    cond::{extract_condition_info, extract_return_condition_info},
    expr, extract_signature, first_non_comment_named_child, has_comment_in_range,
    has_comment_inside, is_comment_kind, is_placeholder_expr, is_sql_sink_method, is_stub_message,
    looks_like_sql_text, make_primitive, node_span, node_text, normalize_ws,
};

#[derive(Default)]
struct BodyStats {
    assertion_count: u32,
    weak_assertion_count: u32,
    guard_count: u32,
    auth_guard_count: u16,
    error_handler_count: u32,
    conditions: Vec<ConditionInfo>,
    arith_ops: Vec<ArithOpInfo>,
    selections: Vec<SelectionInfo>,
    consumed_selection_spans: HashSet<(usize, usize)>,
}

#[derive(Clone, Default)]
struct RbCtx {
    vars: HashMap<String, LocalVarKind>,
}

pub fn extract(bytes: &[u8], tree: &Tree, file_is_test: bool, sem: &mut FileSemantics) {
    let root = tree.root_node();
    collect_comments(root, bytes, file_is_test, sem);
    let mut ctx = RbCtx::default();
    walk_statements(root, bytes, file_is_test, None, &mut ctx, sem);
}

fn collect_comments(root: Node<'_>, bytes: &[u8], file_is_test: bool, sem: &mut FileSemantics) {
    if !bytes.contains(&b'#')
        || (!super::contains_ascii_ci(bytes, b"rubocop:")
            && !super::contains_ascii_ci(bytes, b"standard:disable")
            && !super::contains_ascii_ci(bytes, b"reek:")
            && !super::contains_ascii_ci(bytes, b"brakeman:ignore")
            && !super::contains_ascii_ci(bytes, b"nosec"))
    {
        return;
    }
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
                || body.starts_with("brakeman:ignore")
                || body.starts_with("nosec")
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
    ctx: &mut RbCtx,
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
                _ => {
                    let mut dummy = BodyStats::default();
                    scan_node_for_stats(child, bytes, in_test, &mut dummy, ctx, sem, 0);
                }
            },
            "class" | "module" => extract_class_or_module(child, bytes, in_test, owner, ctx, sem),
            "singleton_class" => {
                if let Some(body) = child.child_by_field_name("body") {
                    walk_statements(body, bytes, in_test, owner, ctx, sem);
                }
            }
            "method" | "singleton_method" => {
                let mut fn_ctx = ctx.clone();
                extract_method(child, bytes, current_vis, in_test, owner, &mut fn_ctx, sem);
            }
            "call" => handle_call_statement(child, bytes, in_test, owner, ctx, sem),
            _ => {
                let mut dummy = BodyStats::default();
                scan_node_for_stats(child, bytes, in_test, &mut dummy, ctx, sem, 0);
            }
        }
    }
}

fn extract_class_or_module(
    node: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    owner: Option<&str>,
    ctx: &RbCtx,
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
        auth_guard_count: 0,
        error_handler_count: 0,
        conditions: Vec::new(),
        arith_ops: Vec::new(),
        selections: Vec::new(),
        api_surface: None,
    });
    if let Some(b) = body {
        let mut class_ctx = ctx.clone();
        walk_statements(b, bytes, in_test, Some(&qualified), &mut class_ctx, sem);
    }
}

fn extract_method(
    node: Node<'_>,
    bytes: &[u8],
    vis: Visibility,
    in_test: bool,
    owner: Option<&str>,
    ctx: &mut RbCtx,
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
        scan_node_for_stats(b, bytes, in_test || is_test_method, &mut stats, ctx, sem, 0);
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
        auth_guard_count: stats.auth_guard_count,
        error_handler_count: stats.error_handler_count,
        conditions: stats.conditions,
        arith_ops: stats.arith_ops,
        selections: stats.selections,
        api_surface: None,
    });
}

fn handle_call_statement(
    call: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    owner: Option<&str>,
    ctx: &mut RbCtx,
    sem: &mut FileSemantics,
) {
    let Some(method_node) = call.child_by_field_name("method") else {
        let mut dummy = BodyStats::default();
        scan_node_for_stats(call, bytes, in_test, &mut dummy, ctx, sem, 0);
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
                    let mut fn_ctx = ctx.clone();
                    extract_method(arg, bytes, vis, in_test, owner, &mut fn_ctx, sem);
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
            let mut blk_ctx = ctx.clone();
            walk_statements(body, bytes, true, Some(&qualified), &mut blk_ctx, sem);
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
            let mut blk_ctx = ctx.clone();
            scan_node_for_stats(body, bytes, true, &mut stats, &mut blk_ctx, sem, 0);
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
            auth_guard_count: 0,
            error_handler_count: stats.error_handler_count,
            conditions: stats.conditions,
            arith_ops: stats.arith_ops,
            selections: stats.selections,
            api_surface: None,
        });
        return;
    }

    let mut dummy = BodyStats::default();
    scan_node_for_stats(call, bytes, in_test, &mut dummy, ctx, sem, 0);
}

fn scan_node_for_stats(
    node: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    stats: &mut BodyStats,
    ctx: &mut RbCtx,
    sem: &mut FileSemantics,
    depth: usize,
) {
    if depth >= super::MAX_AST_DEPTH {
        return;
    }
    if !in_test {
        expr::scan_selection_node(
            node,
            bytes,
            &mut stats.selections,
            &mut stats.consumed_selection_spans,
        );
        if !expr::is_within_consumed_spans(node, &stats.consumed_selection_spans) {
            expr::scan_arith_node(node, bytes, &mut stats.arith_ops);
        }
    }
    match node.kind() {
        "lambda" => {
            let saved_guards = stats.guard_count;
            let saved_conds = stats.conditions.len();
            let saved_arith = stats.arith_ops.len();
            let saved_sel = stats.selections.len();
            let mut inner_ctx = ctx.clone();
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                if !is_comment_kind(child.kind()) {
                    scan_node_for_stats(
                        child,
                        bytes,
                        in_test,
                        stats,
                        &mut inner_ctx,
                        sem,
                        depth + 1,
                    );
                }
            }
            stats.guard_count = saved_guards;
            stats.conditions.truncate(saved_conds);
            stats.arith_ops.truncate(saved_arith);
            stats.selections.truncate(saved_sel);
            return;
        }
        "assignment" => {
            record_rb_assign(node, bytes, &mut ctx.vars);
            if let (Some(left), Some(right)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) {
                let lhs = normalize_ws(node_text(left, bytes));
                let rhs = normalize_ws(node_text(right, bytes));
                if (lhs == "verify_mode" || lhs.ends_with(".verify_mode"))
                    && matches!(
                        rhs.as_str(),
                        "OpenSSL::SSL::VERIFY_NONE" | "::OpenSSL::SSL::VERIFY_NONE" | "VERIFY_NONE"
                    )
                {
                    sem.primitives.push(make_primitive(
                        PrimitiveKind::TlsVerificationDisabled,
                        node_span(node),
                        in_test,
                        normalize_ws(node_text(node, bytes)),
                    ));
                }
            }
        }
        "scope_resolution" => {
            let txt = normalize_ws(node_text(node, bytes));
            let in_verify_mode_assign = node.parent().is_some_and(|p| {
                p.kind() == "assignment"
                    && p.child_by_field_name("left").is_some_and(|l| {
                        let lhs = normalize_ws(node_text(l, bytes));
                        lhs == "verify_mode" || lhs.ends_with(".verify_mode")
                    })
            });
            let nested_in_scope = node
                .parent()
                .is_some_and(|p| p.kind() == "scope_resolution");
            if !in_verify_mode_assign
                && !nested_in_scope
                && matches!(
                    txt.as_str(),
                    "OpenSSL::SSL::VERIFY_NONE" | "::OpenSSL::SSL::VERIFY_NONE"
                )
            {
                sem.primitives.push(make_primitive(
                    PrimitiveKind::TlsVerificationDisabled,
                    node_span(node),
                    in_test,
                    txt,
                ));
            }
        }
        "pair" => {
            check_rb_pair(node, bytes, in_test, sem);
        }
        "subshell" => {
            if ruby_node_has_interpolation(node) {
                sem.primitives.push(make_primitive(
                    PrimitiveKind::CommandInjection,
                    node_span(node),
                    in_test,
                    normalize_ws(node_text(node, bytes)),
                ));
            }
        }
        "identifier" => {
            let txt = node_text(node, bytes).trim();
            if matches!(txt, "byebug" | "debugger") && is_bare_rb_debug_ident(node) {
                sem.primitives.push(make_primitive(
                    PrimitiveKind::DebugArtifact,
                    node_span(node),
                    in_test,
                    txt.to_string(),
                ));
            }
        }
        "do_block" | "block" => {
            check_rb_cors_block(node, bytes, in_test, sem);
            let saved_guards = stats.guard_count;
            let saved_conds = stats.conditions.len();
            let saved_arith = stats.arith_ops.len();
            let saved_sel = stats.selections.len();
            let mut inner_ctx = ctx.clone();
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                if !is_comment_kind(child.kind()) {
                    scan_node_for_stats(
                        child,
                        bytes,
                        in_test,
                        stats,
                        &mut inner_ctx,
                        sem,
                        depth + 1,
                    );
                }
            }
            stats.guard_count = saved_guards;
            stats.conditions.truncate(saved_conds);
            stats.arith_ops.truncate(saved_arith);
            stats.selections.truncate(saved_sel);
            return;
        }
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
                            scan_node_for_stats(ch, bytes, in_test, stats, ctx, sem, depth + 1);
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
        "while" | "while_modifier" => {
            if let (Some(cd), Some(cs)) = (
                node.child_by_field_name("condition"),
                node.child_by_field_name("body"),
            ) {
                stats
                    .conditions
                    .push(extract_condition_info(node, cd, cs, None, false, bytes));
            }
        }
        "conditional" => {
            if let (Some(cd), Some(cs), Some(alt)) = (
                node.child_by_field_name("condition"),
                node.child_by_field_name("consequence"),
                node.child_by_field_name("alternative"),
            ) {
                stats.conditions.push(extract_condition_info(
                    node,
                    cd,
                    cs,
                    Some(alt),
                    false,
                    bytes,
                ));
            }
        }
        "return" => {
            if !in_test
                && let Some(arg_list) = first_non_comment_named_child(node)
                && let Some(arg) = if arg_list.kind() == "argument_list" {
                    first_non_comment_named_child(arg_list)
                } else {
                    Some(arg_list)
                }
                && let Some(cond) = extract_return_condition_info(node, arg, bytes)
            {
                stats.conditions.push(cond);
            }
        }
        "if" | "if_modifier" => {
            let cond = node.child_by_field_name("condition");
            let cons = node
                .child_by_field_name("consequence")
                .or_else(|| node.child_by_field_name("body"));
            let falsy = cond.is_some_and(|c| is_ruby_falsy_cond(node_text(c, bytes)));
            let is_guard = !falsy && cons.is_some_and(|c| ruby_node_exits(c, bytes));
            if is_guard {
                stats.guard_count += 1;
            }
            if let (Some(cd), Some(cs)) = (cond, cons) {
                let alt = node.child_by_field_name("alternative");
                stats
                    .conditions
                    .push(extract_condition_info(node, cd, cs, alt, is_guard, bytes));
            }
        }
        "unless" | "unless_modifier" => {
            let cond = node.child_by_field_name("condition");
            let cons = node
                .child_by_field_name("consequence")
                .or_else(|| node.child_by_field_name("body"));
            let always_truthy = cond.is_some_and(|c| is_ruby_truthy_cond(node_text(c, bytes)));
            let is_guard = !always_truthy && cons.is_some_and(|c| ruby_node_exits(c, bytes));
            if is_guard {
                stats.guard_count += 1;
            }
            if let (Some(cd), Some(cs)) = (cond, cons) {
                let alt = node.child_by_field_name("alternative");
                let mut info = extract_condition_info(node, cd, cs, alt, is_guard, bytes);
                info.expr = ConditionExpr::Not(Box::new(info.expr));
                info.raw = format!("!({})", info.raw);
                stats.conditions.push(info);
            }
        }
        "call" => {
            check_rb_security_call(node, bytes, in_test, ctx, sem);
            if let Some(m) = node.child_by_field_name("method") {
                let mname = node_text(m, bytes);
                if !in_test
                    && matches!(
                        mname,
                        "authorize!"
                            | "authenticate_user!"
                            | "authenticate!"
                            | "require_auth!"
                            | "require_admin!"
                            | "require_user!"
                    )
                {
                    stats.auth_guard_count = stats.auth_guard_count.saturating_add(1);
                }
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
            scan_node_for_stats(child, bytes, in_test, stats, ctx, sem, depth + 1);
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

fn unquote_rb(s: &str) -> &str {
    s.trim().trim_matches(|c| c == '\'' || c == '"')
}

fn rb_pair_key<'a>(pair: Node<'a>, bytes: &'a [u8]) -> &'a str {
    let Some(k) = pair.child_by_field_name("key") else {
        return "";
    };
    node_text(k, bytes)
        .trim()
        .trim_end_matches(':')
        .trim_start_matches(':')
        .trim_matches(|c| c == '\'' || c == '"')
}

fn is_bare_rb_debug_ident(node: Node<'_>) -> bool {
    let Some(parent) = node.parent() else {
        return true;
    };
    matches!(
        parent.kind(),
        "program" | "body_statement" | "then" | "else" | "do_block" | "block_body"
    )
}

fn ruby_node_has_interpolation(node: Node<'_>) -> bool {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .any(|c| c.kind() == "interpolation")
}

fn split_rb_string<'a>(node: Node<'a>, bytes: &'a [u8]) -> (String, Vec<Node<'a>>) {
    let mut static_text = String::new();
    let mut interps = Vec::new();
    let mut cursor = node.walk();
    for ch in node.named_children(&mut cursor) {
        match ch.kind() {
            "interpolation" => {
                if let Some(expr) = ch.named_child(0) {
                    interps.push(expr);
                }
                static_text.push(' ');
            }
            "string_content" | "escape_sequence" => {
                static_text.push_str(node_text(ch, bytes));
            }
            _ => {}
        }
    }
    (static_text, interps)
}

fn record_rb_assign(node: Node<'_>, bytes: &[u8], vars: &mut HashMap<String, LocalVarKind>) {
    let (Some(left), Some(right)) = (
        node.child_by_field_name("left"),
        node.child_by_field_name("right"),
    ) else {
        return;
    };
    if matches!(left.kind(), "identifier" | "constant") {
        let name = node_text(left, bytes).trim().to_string();
        let kind = classify_rb_expr(right, bytes, vars);
        vars.insert(name, kind);
    }
}

fn is_rb_static_or_placeholder(
    node: Node<'_>,
    bytes: &[u8],
    vars: &HashMap<String, LocalVarKind>,
) -> bool {
    match classify_rb_expr(node, bytes, vars) {
        LocalVarKind::StaticLiteral | LocalVarKind::PlaceholderOnly => true,
        _ => is_placeholder_expr(node_text(node, bytes)),
    }
}

fn flatten_rb_plus<'a>(node: Node<'a>, bytes: &'a [u8], out: &mut Vec<Node<'a>>) -> bool {
    if node.kind() == "binary"
        && node
            .child_by_field_name("operator")
            .is_some_and(|op| node_text(op, bytes).trim() == "+")
        && let (Some(l), Some(r)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        )
    {
        flatten_rb_plus(l, bytes, out);
        flatten_rb_plus(r, bytes, out);
        return true;
    }
    out.push(node);
    false
}

fn classify_rb_expr(
    node: Node<'_>,
    bytes: &[u8],
    vars: &HashMap<String, LocalVarKind>,
) -> LocalVarKind {
    match node.kind() {
        "integer" | "float" | "true" | "false" | "nil" | "simple_symbol" => {
            LocalVarKind::StaticLiteral
        }
        "string" => {
            let (static_text, interps) = split_rb_string(node, bytes);
            if interps.is_empty() {
                return LocalVarKind::StaticLiteral;
            }
            if interps.iter().all(|e| {
                matches!(
                    classify_rb_expr(*e, bytes, vars),
                    LocalVarKind::StaticLiteral
                )
            }) {
                return LocalVarKind::StaticLiteral;
            }
            if looks_like_sql_text(&static_text) {
                if interps
                    .iter()
                    .all(|e| is_rb_static_or_placeholder(*e, bytes, vars))
                {
                    LocalVarKind::StaticLiteral
                } else {
                    LocalVarKind::DynamicSql
                }
            } else {
                LocalVarKind::DynamicString
            }
        }
        "binary" => {
            let mut parts = Vec::new();
            if flatten_rb_plus(node, bytes, &mut parts) {
                let mut static_text = String::new();
                let mut has_dynamic = false;
                for p in &parts {
                    if p.kind() == "string" {
                        let (st, interps) = split_rb_string(*p, bytes);
                        static_text.push_str(&st);
                        if !interps
                            .iter()
                            .all(|e| is_rb_static_or_placeholder(*e, bytes, vars))
                        {
                            has_dynamic = true;
                        }
                    } else if !is_rb_static_or_placeholder(*p, bytes, vars) {
                        has_dynamic = true;
                    }
                }
                if !has_dynamic
                    && parts.iter().all(|p| {
                        matches!(
                            classify_rb_expr(*p, bytes, vars),
                            LocalVarKind::StaticLiteral
                        )
                    })
                {
                    LocalVarKind::StaticLiteral
                } else if has_dynamic && looks_like_sql_text(&static_text) {
                    LocalVarKind::DynamicSql
                } else if !has_dynamic && looks_like_sql_text(&static_text) {
                    LocalVarKind::StaticLiteral
                } else {
                    LocalVarKind::DynamicString
                }
            } else {
                LocalVarKind::DynamicString
            }
        }
        "identifier" | "constant" => {
            let name = node_text(node, bytes).trim();
            if let Some(&k) = vars.get(name) {
                k
            } else if is_placeholder_expr(name) {
                LocalVarKind::PlaceholderOnly
            } else {
                LocalVarKind::DynamicString
            }
        }
        "call" => {
            let mname = node
                .child_by_field_name("method")
                .map(|m| node_text(m, bytes).trim())
                .unwrap_or("");
            let recv = node
                .child_by_field_name("receiver")
                .map(|r| normalize_ws(node_text(r, bytes)));
            if matches!(
                (recv.as_deref(), mname),
                (None, "sanitize" | "html_escape" | "h")
                    | (Some("ERB::Util"), "html_escape" | "h")
                    | (Some("CGI"), "escapeHTML")
                    | (Some("ActionController::Base.helpers"), "sanitize")
            ) {
                LocalVarKind::SanitizedHtml
            } else if is_placeholder_expr(node_text(node, bytes)) {
                LocalVarKind::PlaceholderOnly
            } else {
                LocalVarKind::DynamicString
            }
        }
        _ => {
            if is_placeholder_expr(node_text(node, bytes)) {
                LocalVarKind::PlaceholderOnly
            } else {
                LocalVarKind::DynamicString
            }
        }
    }
}

fn looks_like_rb_where_sql(static_text: &str) -> bool {
    if looks_like_sql_text(static_text) {
        return true;
    }
    let lower = static_text.to_ascii_lowercase();
    let lb = lower.as_bytes();
    let has_sql_eq = lb.iter().enumerate().any(|(i, &b)| {
        b == b'='
            && lb.get(i.wrapping_sub(1)) != Some(&b'=')
            && lb.get(i + 1) != Some(&b'=')
            && lb.get(i + 1) != Some(&b'>')
    });
    has_sql_eq
        || [
            " like ",
            " ilike ",
            " in ",
            " in(",
            " is ",
            " between ",
            "<>",
            " > ",
            " < ",
        ]
        .iter()
        .any(|kw| lower.contains(kw))
}

fn is_rb_dynamic_where_arg(
    node: Node<'_>,
    bytes: &[u8],
    vars: &HashMap<String, LocalVarKind>,
) -> bool {
    match node.kind() {
        "string" => {
            let (static_text, interps) = split_rb_string(node, bytes);
            !interps.is_empty()
                && interps
                    .iter()
                    .any(|e| !is_rb_static_or_placeholder(*e, bytes, vars))
                && looks_like_rb_where_sql(&static_text)
        }
        "binary" => {
            let mut parts = Vec::new();
            if !flatten_rb_plus(node, bytes, &mut parts) {
                return false;
            }
            let mut static_text = String::new();
            let mut has_dynamic = false;
            for p in &parts {
                if p.kind() == "string" {
                    let (st, interps) = split_rb_string(*p, bytes);
                    static_text.push_str(&st);
                    if !interps
                        .iter()
                        .all(|e| is_rb_static_or_placeholder(*e, bytes, vars))
                    {
                        has_dynamic = true;
                    }
                } else if !is_rb_static_or_placeholder(*p, bytes, vars) {
                    has_dynamic = true;
                }
            }
            has_dynamic && looks_like_rb_where_sql(&static_text)
        }
        "identifier" => matches!(
            vars.get(node_text(node, bytes).trim()),
            Some(LocalVarKind::DynamicSql)
        ),
        _ => false,
    }
}

fn check_rb_pair(pair: Node<'_>, bytes: &[u8], in_test: bool, sem: &mut FileSemantics) {
    let key = rb_pair_key(pair, bytes);
    let Some(val) = pair.child_by_field_name("value") else {
        return;
    };
    if matches!(key, "verify" | "ssl_verify")
        && val.kind() == "false"
        && is_inside_rb_http_call(pair, key, bytes)
    {
        sem.primitives.push(make_primitive(
            PrimitiveKind::TlsVerificationDisabled,
            node_span(pair),
            in_test,
            normalize_ws(node_text(pair, bytes)),
        ));
    }
}

fn is_inside_rb_http_call(pair: Node<'_>, key: &str, bytes: &[u8]) -> bool {
    let mut cur = pair.parent();
    while let Some(n) = cur {
        match n.kind() {
            "pair" => {
                if rb_pair_key(n, bytes) == "ssl" {
                    return true;
                }
            }
            "call" => {
                let recv = n
                    .child_by_field_name("receiver")
                    .map(|r| normalize_ws(node_text(r, bytes)))
                    .unwrap_or_default();
                let method = n
                    .child_by_field_name("method")
                    .map(|m| node_text(m, bytes))
                    .unwrap_or("");
                if matches!(
                    recv.as_str(),
                    "HTTParty" | "Faraday" | "Net::HTTP" | "RestClient" | "Excon" | "Typhoeus"
                ) || recv.ends_with("::HTTParty")
                    || recv.ends_with("::Faraday")
                    || recv.ends_with("::Net::HTTP")
                    || recv.ends_with("::RestClient")
                    || recv.ends_with("::Excon")
                    || recv.ends_with("::Typhoeus")
                    || (key == "ssl_verify"
                        && method == "new"
                        && (recv == "Client" || recv.ends_with("::Client")))
                    || matches!(method, "ssl_options" | "ssl" | "http")
                {
                    return true;
                }
            }
            "method" | "singleton_method" | "class" | "module" | "program" | "assignment" => {
                break;
            }
            _ => {}
        }
        cur = n.parent();
    }
    false
}

fn check_rb_cors_block(block: Node<'_>, bytes: &[u8], in_test: bool, sem: &mut FileSemantics) {
    let Some(body) = block.child_by_field_name("body") else {
        return;
    };
    let mut has_origins_star = false;
    let mut has_creds_true = false;
    let mut cursor = body.walk();
    for stmt in body.named_children(&mut cursor) {
        if stmt.kind() != "call" {
            continue;
        }
        let mname = stmt
            .child_by_field_name("method")
            .map(|m| node_text(m, bytes))
            .unwrap_or("");
        if mname == "origins"
            && let Some(args) = stmt.child_by_field_name("arguments")
        {
            let mut ac = args.walk();
            if args
                .named_children(&mut ac)
                .any(|a| a.kind() == "string" && unquote_rb(node_text(a, bytes)) == "*")
            {
                has_origins_star = true;
            }
        }
        if let Some(args) = stmt.child_by_field_name("arguments") {
            let mut ac = args.walk();
            for a in args.named_children(&mut ac) {
                if a.kind() == "pair"
                    && rb_pair_key(a, bytes) == "credentials"
                    && a.child_by_field_name("value")
                        .is_some_and(|v| v.kind() == "true")
                {
                    has_creds_true = true;
                }
            }
        }
    }
    if has_origins_star && has_creds_true {
        sem.primitives.push(make_primitive(
            PrimitiveKind::CorsWildcardCredentials,
            node_span(block),
            in_test,
            "Rack::Cors wildcard origins with credentials: true",
        ));
    }
}

fn check_rb_security_call(
    call: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    ctx: &RbCtx,
    sem: &mut FileSemantics,
) {
    let Some(m) = call.child_by_field_name("method") else {
        return;
    };
    let mname = node_text(m, bytes).trim();
    let recv = call
        .child_by_field_name("receiver")
        .map(|r| normalize_ws(node_text(r, bytes)));
    let args: Vec<Node<'_>> = call
        .child_by_field_name("arguments")
        .map(|a| {
            let mut ac = a.walk();
            a.named_children(&mut ac).collect()
        })
        .unwrap_or_default();

    // DebugArtifact: binding.pry, binding.irb, byebug(), debugger()
    if (recv.as_deref() == Some("binding") && matches!(mname, "pry" | "irb"))
        || (recv.is_none() && matches!(mname, "byebug" | "debugger"))
    {
        sem.primitives.push(make_primitive(
            PrimitiveKind::DebugArtifact,
            node_span(call),
            in_test,
            normalize_ws(node_text(call, bytes)),
        ));
        return;
    }

    // File-level auth guard: unscoped before_action :authenticate_user! / :require_admin / etc.
    if !in_test && mname == "before_action" {
        let is_scoped = args
            .iter()
            .any(|a| a.kind() == "pair" && matches!(rb_pair_key(*a, bytes), "only" | "except"));
        let auth_match = !is_scoped
            && args.iter().any(|a| {
                a.kind() != "pair" && crate::lang::is_auth_guard_name(node_text(*a, bytes))
            });
        if auth_match {
            sem.file_auth_guard_count = sem.file_auth_guard_count.saturating_add(1);
        }
    }

    // UnsafeHtmlSink: expr.html_safe / raw(expr)
    if !in_test {
        if mname == "html_safe"
            && let Some(recv_node) = call.child_by_field_name("receiver")
            && !matches!(
                classify_rb_expr(recv_node, bytes, &ctx.vars),
                LocalVarKind::StaticLiteral | LocalVarKind::SanitizedHtml
            )
        {
            sem.primitives.push(make_primitive(
                PrimitiveKind::UnsafeHtmlSink,
                node_span(call),
                false,
                normalize_ws(node_text(call, bytes)),
            ));
        } else if mname == "raw"
            && recv.is_none()
            && let Some(&first_arg) = args.first()
            && !matches!(
                classify_rb_expr(first_arg, bytes, &ctx.vars),
                LocalVarKind::StaticLiteral | LocalVarKind::SanitizedHtml
            )
        {
            sem.primitives.push(make_primitive(
                PrimitiveKind::UnsafeHtmlSink,
                node_span(call),
                false,
                normalize_ws(node_text(call, bytes)),
            ));
        }
    }

    // AuthBypass: skip_before_action
    if mname == "skip_before_action" {
        let lower = normalize_ws(node_text(call, bytes)).to_ascii_lowercase();
        if [
            "auth",
            "login",
            "verify_authenticity_token",
            "csrf",
            "admin",
            "permission",
        ]
        .iter()
        .any(|kw| lower.contains(kw))
        {
            sem.primitives.push(make_primitive(
                PrimitiveKind::AuthBypass,
                node_span(call),
                in_test,
                normalize_ws(node_text(call, bytes)),
            ));
        }
    }

    // AuthBypass: JWT.decode(..., nil, false)
    if recv
        .as_deref()
        .is_some_and(|r| r == "JWT" || r.ends_with("::JWT"))
        && mname == "decode"
        && args.get(2).is_some_and(|v| v.kind() == "false")
    {
        sem.primitives.push(make_primitive(
            PrimitiveKind::AuthBypass,
            node_span(call),
            in_test,
            normalize_ws(node_text(call, bytes)),
        ));
    }

    // CommandInjection: single-arg system(arg) / exec(arg) / Open3.capture*(arg)
    let positional: Vec<Node<'_>> = args
        .iter()
        .copied()
        .filter(|a| a.kind() != "pair")
        .collect();
    let eval_positional: Vec<Node<'_>> = positional
        .iter()
        .copied()
        .filter(|a| a.kind() != "block_argument")
        .collect();

    // UnsafeEval: eval/instance_eval/class_eval/module_eval with non-literal positional arg
    let is_eval_callee = match mname {
        "eval" => {
            recv.is_none() || matches!(recv.as_deref(), Some("Kernel" | "::Kernel" | "binding"))
        }
        "instance_eval" | "class_eval" | "module_eval" => true,
        _ => false,
    };
    if is_eval_callee
        && let Some(&first_arg) = eval_positional.first()
        && !matches!(
            classify_rb_expr(first_arg, bytes, &ctx.vars),
            LocalVarKind::StaticLiteral
        )
    {
        sem.primitives.push(make_primitive(
            PrimitiveKind::UnsafeEval,
            node_span(call),
            in_test,
            normalize_ws(node_text(call, bytes)),
        ));
    }

    // UnsafeDeserialization: Marshal.load/restore, YAML.load/unsafe_load, Psych.load/unsafe_load
    let is_unsafe_deser = !positional.is_empty()
        && recv.as_deref().is_some_and(|r| {
            let is_marshal = r == "Marshal" || r.ends_with("::Marshal");
            let is_yaml = r == "YAML" || r.ends_with("::YAML");
            let is_psych = r == "Psych" || r.ends_with("::Psych");
            (is_marshal && matches!(mname, "load" | "restore"))
                || ((is_yaml || is_psych)
                    && matches!(
                        mname,
                        "load" | "unsafe_load" | "load_file" | "unsafe_load_file" | "load_stream"
                    ))
        });
    if is_unsafe_deser {
        sem.primitives.push(make_primitive(
            PrimitiveKind::UnsafeDeserialization,
            node_span(call),
            in_test,
            normalize_ws(node_text(call, bytes)),
        ));
    }
    let is_cmd_call = (matches!(mname, "system" | "exec")
        && (recv.is_none() || recv.as_deref() == Some("Kernel")))
        || (recv
            .as_deref()
            .is_some_and(|r| r == "Open3" || r.ends_with("::Open3"))
            && mname.starts_with("capture"));
    if is_cmd_call
        && positional.len() == 1
        && !matches!(
            classify_rb_expr(positional[0], bytes, &ctx.vars),
            LocalVarKind::StaticLiteral
        )
    {
        sem.primitives.push(make_primitive(
            PrimitiveKind::CommandInjection,
            node_span(call),
            in_test,
            normalize_ws(node_text(call, bytes)),
        ));
    }

    // SqlInterpolation
    let is_arel_sql = recv.as_deref() == Some("Arel") && mname == "sql";
    if mname == "where" {
        if let Some(&first) = positional.first()
            && is_rb_dynamic_where_arg(first, bytes, &ctx.vars)
        {
            sem.primitives.push(make_primitive(
                PrimitiveKind::SqlInterpolation,
                node_span(call),
                in_test,
                normalize_ws(node_text(call, bytes)),
            ));
        }
    } else if (is_arel_sql || is_sql_sink_method(mname))
        && let Some(&first) = positional.first()
        && matches!(
            classify_rb_expr(first, bytes, &ctx.vars),
            LocalVarKind::DynamicSql
        )
    {
        sem.primitives.push(make_primitive(
            PrimitiveKind::SqlInterpolation,
            node_span(call),
            in_test,
            normalize_ws(node_text(call, bytes)),
        ));
    }

    // CorsWildcardCredentials in single call kwargs (e.g. origins: '*', credentials: true)
    let has_origins_star = args.iter().any(|a| {
        a.kind() == "pair"
            && rb_pair_key(*a, bytes) == "origins"
            && a.child_by_field_name("value")
                .is_some_and(|v| v.kind() == "string" && unquote_rb(node_text(v, bytes)) == "*")
    });
    let has_creds_true = args.iter().any(|a| {
        a.kind() == "pair"
            && rb_pair_key(*a, bytes) == "credentials"
            && a.child_by_field_name("value")
                .is_some_and(|v| v.kind() == "true")
    });
    if has_origins_star && has_creds_true {
        sem.primitives.push(make_primitive(
            PrimitiveKind::CorsWildcardCredentials,
            node_span(call),
            in_test,
            normalize_ws(node_text(call, bytes)),
        ));
    }
}
