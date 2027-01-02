use std::collections::{HashMap, HashSet};

use tree_sitter::{Node, Tree};

use crate::ir::{
    ArithOpInfo, ConditionInfo, Export, FileSemantics, Import, PrimitiveKind, SelectionInfo,
    Symbol, SymbolKind, Visibility, fnv1a_64_str, fnv1a_64_tokens,
};

use super::{
    LocalVarKind, collect_normalized_tokens, comment_directive_body,
    cond::{extract_condition_info, extract_return_condition_info},
    expr, extract_signature, first_non_comment_named_child, has_comment_in_range,
    has_comment_inside, is_comment_kind, is_placeholder_expr, is_sql_sink_method,
    is_statically_falsy_condition, is_stub_message, looks_like_sql_text, make_primitive, node_span,
    node_text, normalize_ws,
};

#[derive(Default)]
struct BodyStats {
    assertion_count: u32,
    weak_assertion_count: u32,
    guard_count: u32,
    error_handler_count: u32,
    conditions: Vec<ConditionInfo>,
    arith_ops: Vec<ArithOpInfo>,
    selections: Vec<SelectionInfo>,
    consumed_selection_spans: HashSet<(usize, usize)>,
}

#[derive(Clone, Default)]
struct PhpCtx {
    vars: HashMap<String, LocalVarKind>,
    sql_vars: HashSet<String>,
    class_auth_guards: u16,
}

pub fn extract(bytes: &[u8], tree: &Tree, file_is_test: bool, sem: &mut FileSemantics) {
    let root = tree.root_node();
    collect_comments(root, bytes, file_is_test, sem);
    let mut ctx = PhpCtx::default();
    walk_statements(root, bytes, file_is_test, None, &mut ctx, sem);
}

fn collect_comments(root: Node<'_>, bytes: &[u8], file_is_test: bool, sem: &mut FileSemantics) {
    if !super::contains_ascii_ci(bytes, b"phpstan-ignore")
        && !super::contains_ascii_ci(bytes, b"psalm-suppress")
        && !super::contains_ascii_ci(bytes, b"phpcs:ignore")
        && !super::contains_ascii_ci(bytes, b"phpcs:disable")
    {
        return;
    }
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
    ctx: &mut PhpCtx,
    sem: &mut FileSemantics,
) {
    let mut cursor = container.walk();
    for child in container.named_children(&mut cursor) {
        match child.kind() {
            "namespace_definition" => {
                if let Some(body) = child.child_by_field_name("body") {
                    walk_statements(body, bytes, in_test, owner, ctx, sem);
                }
            }
            "namespace_use_declaration" => parse_use(child, bytes, sem),
            "const_declaration" => {
                record_php_consts(child, bytes, ctx);
                let mut dummy = BodyStats::default();
                scan_node_for_stats(child, bytes, in_test, &mut dummy, ctx, sem, 0);
            }
            "function_definition" => {
                let mut fn_ctx = ctx.clone();
                extract_function(child, bytes, in_test, owner, &mut fn_ctx, sem);
            }
            "class_declaration"
            | "interface_declaration"
            | "trait_declaration"
            | "enum_declaration" => extract_type_decl(child, bytes, in_test, ctx, sem),
            "method_declaration" => {
                let mut fn_ctx = ctx.clone();
                extract_method(child, bytes, in_test, owner, &mut fn_ctx, sem);
            }
            "expression_statement" => {
                if let Some(expr) = child.named_child(0)
                    && !try_extract_pest_test(expr, bytes, in_test, owner, ctx, sem)
                {
                    let mut dummy = BodyStats::default();
                    scan_node_for_stats(expr, bytes, in_test, &mut dummy, ctx, sem, 0);
                }
            }
            "try_statement" | "if_statement" | "return_statement" | "property_declaration" => {
                let mut dummy = BodyStats::default();
                scan_node_for_stats(child, bytes, in_test, &mut dummy, ctx, sem, 0);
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

fn extract_type_decl(
    node: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    ctx: &PhpCtx,
    sem: &mut FileSemantics,
) {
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
    let auth_guards = if !in_test {
        count_auth_attributes(node, bytes)
    } else {
        0
    };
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
        auth_guard_count: auth_guards,
        error_handler_count: 0,
        conditions: Vec::new(),
        arith_ops: Vec::new(),
        selections: Vec::new(),
        api_surface: None,
    });
    if let Some(b) = body {
        let mut class_ctx = ctx.clone();
        class_ctx.class_auth_guards = class_ctx.class_auth_guards.saturating_add(auth_guards);
        walk_statements(b, bytes, in_test, Some(&name), &mut class_ctx, sem);
    }
}

fn extract_function(
    node: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    owner: Option<&str>,
    ctx: &mut PhpCtx,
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
        scan_body_stats(b, bytes, in_test || is_test_fn, &mut stats, ctx, sem, 0);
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
    let auth_guards = if !in_test && !is_test_fn {
        count_auth_attributes(node, bytes)
    } else {
        0
    };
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
        auth_guard_count: auth_guards,
        error_handler_count: stats.error_handler_count,
        conditions: stats.conditions,
        arith_ops: stats.arith_ops,
        selections: stats.selections,
        api_surface: None,
    });
}

fn extract_method(
    node: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    owner: Option<&str>,
    ctx: &mut PhpCtx,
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
        scan_body_stats(b, bytes, in_test || is_test_method, &mut stats, ctx, sem, 0);
        let t = collect_normalized_tokens(b, bytes);
        let h = fnv1a_64_tokens(&t);
        (t, h)
    } else {
        (Vec::new(), fnv1a_64_str(""))
    };
    let auth_guards = if !in_test && !is_test_method {
        ctx.class_auth_guards
            .saturating_add(count_auth_attributes(node, bytes))
    } else {
        0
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
        auth_guard_count: auth_guards,
        error_handler_count: stats.error_handler_count,
        conditions: stats.conditions,
        arith_ops: stats.arith_ops,
        selections: stats.selections,
        api_surface: None,
    });
}

fn try_extract_pest_test(
    expr: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    owner: Option<&str>,
    ctx: &PhpCtx,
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
    let mut cb_ctx = ctx.clone();
    scan_node_for_stats(cb, bytes, true, &mut stats, &mut cb_ctx, sem, 0);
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
        auth_guard_count: 0,
        error_handler_count: stats.error_handler_count,
        conditions: stats.conditions,
        arith_ops: stats.arith_ops,
        selections: stats.selections,
        api_surface: None,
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
        if child.kind() != "attribute_list" {
            continue;
        }
        let mut lc = child.walk();
        for group in child.named_children(&mut lc) {
            if group.kind() != "attribute_group" {
                continue;
            }
            let mut gc = group.walk();
            for attr in group.named_children(&mut gc) {
                if attr.kind() != "attribute" {
                    continue;
                }
                let name = attr
                    .named_child(0)
                    .map(|n| node_text(n, bytes).trim())
                    .unwrap_or("");
                let short = name.rsplit('\\').next().unwrap_or(name);
                if short == "Test" || short == "TestCase" {
                    return true;
                }
            }
        }
    }
    false
}

fn count_auth_attributes(node: Node<'_>, bytes: &[u8]) -> u16 {
    let mut count = 0u16;
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() != "attribute_list" {
            continue;
        }
        let mut lc = child.walk();
        for group in child.named_children(&mut lc) {
            if group.kind() != "attribute_group" {
                continue;
            }
            let mut gc = group.walk();
            for attr in group.named_children(&mut gc) {
                if attr.kind() != "attribute" {
                    continue;
                }
                let txt = normalize_ws(node_text(attr, bytes));
                let name = attr
                    .named_child(0)
                    .map(|n| node_text(n, bytes))
                    .unwrap_or("");
                let short = name.rsplit('\\').next().unwrap_or(name);
                if crate::lang::is_auth_guard_name(short)
                    || (short.eq_ignore_ascii_case("middleware")
                        && crate::lang::is_auth_guard_name(&txt))
                {
                    count = count.saturating_add(1);
                }
            }
        }
    }
    count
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
    ctx: &mut PhpCtx,
    sem: &mut FileSemantics,
    depth: usize,
) {
    if depth >= super::MAX_AST_DEPTH {
        return;
    }
    let mut cursor = body.walk();
    for child in body.named_children(&mut cursor) {
        scan_node_for_stats(child, bytes, in_test, stats, ctx, sem, depth);
    }
}

fn scan_node_for_stats(
    node: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    stats: &mut BodyStats,
    ctx: &mut PhpCtx,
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
        "anonymous_function" | "arrow_function" => {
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
        "assignment_expression" => {
            record_php_assign(node, bytes, ctx);
        }
        "augmented_assignment_expression" => {
            if let (Some(left), Some(op), Some(right)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("operator"),
                node.child_by_field_name("right"),
            ) && left.kind() == "variable_name"
                && node_text(op, bytes).trim() == ".="
            {
                let name = node_text(left, bytes).trim().to_string();
                let lhs_kind = ctx
                    .vars
                    .get(&name)
                    .copied()
                    .unwrap_or(LocalVarKind::DynamicString);
                let rhs_dynamic = !is_php_static_or_placeholder(right, bytes, &ctx.vars);
                let rhs_kind = classify_php_expr(right, bytes, &ctx.vars);
                let merged = if rhs_kind == LocalVarKind::DynamicSql
                    || lhs_kind == LocalVarKind::DynamicSql
                    || (ctx.sql_vars.contains(&name) && rhs_dynamic)
                {
                    LocalVarKind::DynamicSql
                } else if ctx.sql_vars.contains(&name) {
                    LocalVarKind::StaticLiteral
                } else if rhs_dynamic {
                    LocalVarKind::DynamicString
                } else {
                    lhs_kind
                };
                if merged == LocalVarKind::DynamicSql
                    || (!ctx.sql_vars.contains(&name)
                        && php_static_string_text(right, bytes)
                            .is_some_and(|t| looks_like_sql_text(&t)))
                {
                    ctx.sql_vars.insert(name.clone());
                }
                ctx.vars.insert(name, merged);
            }
        }
        "array_creation_expression" => {
            check_php_array(node, bytes, in_test, sem);
        }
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
                scan_body_stats(body, bytes, in_test, stats, ctx, sem, depth + 1);
            }
            return;
        }
        "while_statement" => {
            if let (Some(cd), Some(cs)) = (
                node.child_by_field_name("condition"),
                node.child_by_field_name("body"),
            ) {
                stats
                    .conditions
                    .push(extract_condition_info(node, cd, cs, None, false, bytes));
            }
        }
        "conditional_expression" => {
            if let (Some(cd), Some(cs), Some(alt)) = (
                node.child_by_field_name("condition"),
                node.child_by_field_name("body"),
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
        "return_statement" => {
            if !in_test
                && let Some(arg) = first_non_comment_named_child(node)
                && let Some(cond) = extract_return_condition_info(node, arg, bytes)
            {
                stats.conditions.push(cond);
            }
        }
        "if_statement" => {
            let cond = node.child_by_field_name("condition");
            let cons = node.child_by_field_name("body");
            let falsy = cond.is_some_and(|c| is_statically_falsy_condition(node_text(c, bytes)));
            let is_guard = !falsy && cons.is_some_and(block_directly_exits);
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
        "member_call_expression" | "nullsafe_member_call_expression" | "scoped_call_expression" => {
            check_php_method_call(node, bytes, in_test, ctx, sem);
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
            check_php_fn_call(node, bytes, in_test, ctx, sem);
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
            scan_node_for_stats(child, bytes, in_test, stats, ctx, sem, depth + 1);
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

fn unquote_php(s: &str) -> &str {
    s.trim().trim_matches(|c| c == '\'' || c == '"')
}

fn unwrap_php_parens<'a>(mut node: Node<'a>) -> Node<'a> {
    while node.kind() == "parenthesized_expression" {
        let Some(inner) = node.named_child(0) else {
            break;
        };
        node = inner;
    }
    node
}

fn php_arg_expr(arg: Node<'_>) -> Option<Node<'_>> {
    if arg.kind() == "argument" {
        let name_id = arg.child_by_field_name("name").map(|n| n.id());
        let ref_id = arg
            .child_by_field_name("reference_modifier")
            .map(|n| n.id());
        let mut cursor = arg.walk();
        arg.named_children(&mut cursor)
            .find(|ch| Some(ch.id()) != name_id && Some(ch.id()) != ref_id)
    } else {
        Some(arg)
    }
}

fn php_call_args<'a>(call: Node<'a>) -> Vec<Node<'a>> {
    let Some(args) = call.child_by_field_name("arguments") else {
        return Vec::new();
    };
    let mut cursor = args.walk();
    args.named_children(&mut cursor)
        .filter_map(php_arg_expr)
        .collect()
}

fn is_php_false_or_zero(node: Node<'_>, bytes: &[u8], allow_zero: bool) -> bool {
    let n = unwrap_php_parens(node);
    let txt = node_text(n, bytes).trim();
    txt.eq_ignore_ascii_case("false") || (allow_zero && txt == "0")
}

fn is_php_true(node: Node<'_>, bytes: &[u8]) -> bool {
    node_text(unwrap_php_parens(node), bytes)
        .trim()
        .eq_ignore_ascii_case("true")
}

fn is_php_string_node(node: Node<'_>) -> bool {
    matches!(node.kind(), "string" | "nowdoc")
}

fn php_static_string_text(node: Node<'_>, bytes: &[u8]) -> Option<String> {
    if is_php_string_node(node) {
        return Some(unquote_php(node_text(node, bytes)).to_string());
    }
    if node.kind() == "encapsed_string" {
        let (static_text, interps) = split_php_encapsed(node, bytes);
        if interps.is_empty() {
            return Some(static_text);
        }
    }
    if node.kind() == "heredoc" {
        let (static_text, interps) = split_php_heredoc(node, bytes);
        if interps.is_empty() {
            return Some(static_text);
        }
    }
    None
}

fn update_php_sql_var(name: &str, val_n: Node<'_>, bytes: &[u8], ctx: &mut PhpCtx) {
    if php_static_string_text(val_n, bytes).is_some_and(|t| looks_like_sql_text(&t)) {
        ctx.sql_vars.insert(name.to_string());
    } else {
        ctx.sql_vars.remove(name);
    }
}

fn record_php_consts(node: Node<'_>, bytes: &[u8], ctx: &mut PhpCtx) {
    let mut cursor = node.walk();
    for ch in node.named_children(&mut cursor) {
        if ch.kind() == "const_element"
            && let (Some(name_n), Some(val_n)) = (ch.named_child(0), ch.named_child(1))
        {
            let name = node_text(name_n, bytes).trim().to_string();
            let kind = classify_php_expr(val_n, bytes, &ctx.vars);
            update_php_sql_var(&name, val_n, bytes, ctx);
            ctx.vars.insert(name, kind);
        }
    }
}

fn record_php_assign(node: Node<'_>, bytes: &[u8], ctx: &mut PhpCtx) {
    let (Some(left), Some(right)) = (
        node.child_by_field_name("left"),
        node.child_by_field_name("right"),
    ) else {
        return;
    };
    if left.kind() == "variable_name" {
        let name = node_text(left, bytes).trim().to_string();
        let kind = classify_php_expr(right, bytes, &ctx.vars);
        update_php_sql_var(&name, right, bytes, ctx);
        ctx.vars.insert(name, kind);
    }
}

fn split_php_heredoc<'a>(node: Node<'a>, bytes: &'a [u8]) -> (String, Vec<Node<'a>>) {
    let mut static_text = String::new();
    let mut interps = Vec::new();
    let mut bc = node.walk();
    let body = node
        .child_by_field_name("value")
        .or_else(|| {
            node.named_children(&mut bc)
                .find(|c| c.kind() == "heredoc_body")
        })
        .unwrap_or(node);
    let mut cursor = body.walk();
    for child in body.named_children(&mut cursor) {
        match child.kind() {
            "string_content" | "escape_sequence" => {
                static_text.push_str(node_text(child, bytes));
            }
            "heredoc_start" | "heredoc_end" => {}
            _ => {
                interps.push(child);
                static_text.push(' ');
            }
        }
    }
    (static_text, interps)
}

fn split_php_encapsed<'a>(node: Node<'a>, bytes: &'a [u8]) -> (String, Vec<Node<'a>>) {
    let mut static_text = String::new();
    let mut interps = Vec::new();
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        match child.kind() {
            "string_content" | "escape_sequence" => {
                static_text.push_str(node_text(child, bytes));
            }
            _ => {
                interps.push(child);
                static_text.push(' ');
            }
        }
    }
    (static_text, interps)
}

fn is_php_static_or_placeholder(
    node: Node<'_>,
    bytes: &[u8],
    vars: &HashMap<String, LocalVarKind>,
) -> bool {
    let n = unwrap_php_parens(node);
    match classify_php_expr(n, bytes, vars) {
        LocalVarKind::StaticLiteral | LocalVarKind::PlaceholderOnly => true,
        _ => {
            let txt = node_text(n, bytes);
            is_placeholder_expr(txt) || is_php_placeholder_expr(txt)
        }
    }
}

fn split_top_level_args(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut in_quote: Option<u8> = None;
    let mut start = 0usize;
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                in_quote = None;
            }
        } else {
            match b {
                b'\'' | b'"' => in_quote = Some(b),
                b'(' | b'[' => depth += 1,
                b')' | b']' => depth = depth.saturating_sub(1),
                b',' if depth == 0 => {
                    out.push(s[start..i].trim());
                    start = i + 1;
                }
                _ => {}
            }
        }
        i += 1;
    }
    let tail = s[start..].trim();
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}

fn is_php_marker_lit(tok: &str) -> bool {
    let t = tok.trim();
    let inner = if let Some(r) = t.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        r
    } else if let Some(r) = t.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        r
    } else {
        return false;
    };
    matches!(inner, "?" | "%s")
        || (inner.starts_with('$')
            && inner.len() >= 2
            && inner[1..].bytes().all(|b| b.is_ascii_digit()))
}

fn is_php_array_fill_placeholder(s: &str) -> bool {
    let Some(rest) = s
        .strip_prefix("array_fill(")
        .and_then(|r| r.strip_suffix(')'))
    else {
        return false;
    };
    let args = split_top_level_args(rest);
    args.len() >= 3 && is_php_marker_lit(args[2])
}

fn is_php_placeholder_expr(text: &str) -> bool {
    let s = normalize_ws(text).to_ascii_lowercase();
    if is_php_array_fill_placeholder(&s) {
        return true;
    }
    if let Some(rest) = s
        .strip_prefix("str_repeat(")
        .and_then(|r| r.strip_suffix(')'))
    {
        let args = split_top_level_args(rest);
        if let Some(first) = args.first()
            && !first.contains('$')
            && (first.contains('?') || first.contains("%s"))
        {
            return true;
        }
        return false;
    }
    if let Some(rest) = s.strip_prefix("implode(").and_then(|r| r.strip_suffix(')')) {
        let args = split_top_level_args(rest);
        let Some(&arr) = args.get(1).or_else(|| args.first()) else {
            return false;
        };
        if is_php_array_fill_placeholder(arr) {
            return true;
        }
        if let Some(inner) = arr
            .strip_prefix('[')
            .and_then(|r| r.strip_suffix(']'))
            .or_else(|| arr.strip_prefix("array(").and_then(|r| r.strip_suffix(')')))
        {
            let elems = split_top_level_args(inner);
            return !elems.is_empty() && elems.iter().all(|e| is_php_marker_lit(e));
        }
        return is_placeholder_expr(arr.trim_start_matches('$'));
    }
    false
}

fn flatten_php_concat<'a>(node: Node<'a>, bytes: &'a [u8], out: &mut Vec<Node<'a>>) -> bool {
    let n = unwrap_php_parens(node);
    if n.kind() == "binary_expression"
        && n.child_by_field_name("operator")
            .is_some_and(|op| node_text(op, bytes).trim() == ".")
        && let (Some(l), Some(r)) = (
            n.child_by_field_name("left"),
            n.child_by_field_name("right"),
        )
    {
        flatten_php_concat(l, bytes, out);
        flatten_php_concat(r, bytes, out);
        return true;
    }
    out.push(n);
    false
}

fn classify_php_expr(
    node: Node<'_>,
    bytes: &[u8],
    vars: &HashMap<String, LocalVarKind>,
) -> LocalVarKind {
    let n = unwrap_php_parens(node);
    match n.kind() {
        "string" | "nowdoc" | "integer" | "float" | "boolean" | "null" => {
            LocalVarKind::StaticLiteral
        }
        "encapsed_string" | "heredoc" => {
            let (static_text, interps) = if n.kind() == "heredoc" {
                split_php_heredoc(n, bytes)
            } else {
                split_php_encapsed(n, bytes)
            };
            if interps.is_empty() {
                return LocalVarKind::StaticLiteral;
            }
            if interps.iter().all(|e| {
                matches!(
                    classify_php_expr(*e, bytes, vars),
                    LocalVarKind::StaticLiteral
                )
            }) {
                return LocalVarKind::StaticLiteral;
            }
            if looks_like_sql_text(&static_text) {
                if interps
                    .iter()
                    .all(|e| is_php_static_or_placeholder(*e, bytes, vars))
                {
                    LocalVarKind::StaticLiteral
                } else {
                    LocalVarKind::DynamicSql
                }
            } else {
                LocalVarKind::DynamicString
            }
        }
        "binary_expression" => {
            let mut parts = Vec::new();
            if flatten_php_concat(n, bytes, &mut parts) {
                let mut static_text = String::new();
                let mut has_dynamic = false;
                for p in &parts {
                    if is_php_string_node(*p) {
                        static_text.push_str(unquote_php(node_text(*p, bytes)));
                    } else if p.kind() == "encapsed_string" {
                        let (st, interps) = split_php_encapsed(*p, bytes);
                        static_text.push_str(&st);
                        if !interps
                            .iter()
                            .all(|e| is_php_static_or_placeholder(*e, bytes, vars))
                        {
                            has_dynamic = true;
                        }
                    } else if !is_php_static_or_placeholder(*p, bytes, vars) {
                        has_dynamic = true;
                    }
                }
                if !has_dynamic
                    && parts.iter().all(|p| {
                        matches!(
                            classify_php_expr(*p, bytes, vars),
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
        "function_call_expression" => {
            if let Some(func) = n.child_by_field_name("function") {
                let callee = normalize_ws(node_text(func, bytes));
                let bare = callee.trim_start_matches('\\');
                if bare == "sprintf" {
                    let args = php_call_args(n);
                    if let Some(&fmt) = args.first()
                        && let Some(fmt_text) =
                            php_static_string_text(unwrap_php_parens(fmt), bytes)
                        && looks_like_sql_text(&fmt_text)
                    {
                        let any_dynamic = args
                            .iter()
                            .skip(1)
                            .any(|a| !is_php_static_or_placeholder(*a, bytes, vars));
                        return if any_dynamic {
                            LocalVarKind::DynamicSql
                        } else {
                            LocalVarKind::StaticLiteral
                        };
                    }
                }
            }
            let txt = node_text(n, bytes);
            if is_placeholder_expr(txt) || is_php_placeholder_expr(txt) {
                LocalVarKind::PlaceholderOnly
            } else {
                LocalVarKind::DynamicString
            }
        }
        "variable_name" | "name" => {
            let name = node_text(n, bytes).trim();
            if let Some(&k) = vars.get(name) {
                k
            } else if is_placeholder_expr(name) {
                LocalVarKind::PlaceholderOnly
            } else {
                LocalVarKind::DynamicString
            }
        }
        _ => {
            let txt = node_text(n, bytes);
            if is_placeholder_expr(txt) || is_php_placeholder_expr(txt) {
                LocalVarKind::PlaceholderOnly
            } else {
                LocalVarKind::DynamicString
            }
        }
    }
}

fn php_array_kv<'a>(elem: Node<'a>, bytes: &'a [u8]) -> (Option<&'a str>, Option<Node<'a>>) {
    let mut cursor = elem.walk();
    let children: Vec<Node<'_>> = elem.named_children(&mut cursor).collect();
    if children.len() >= 2 {
        let key = unquote_php(node_text(children[0], bytes));
        (Some(key), Some(children[1]))
    } else {
        (None, children.first().copied())
    }
}

fn php_array_contains_star(node: Node<'_>, bytes: &[u8]) -> bool {
    let n = unwrap_php_parens(node);
    if n.kind() != "array_creation_expression" {
        return false;
    }
    let mut cursor = n.walk();
    n.named_children(&mut cursor).any(|elem| {
        if elem.kind() != "array_element_initializer" {
            return false;
        }
        let (_, val) = php_array_kv(elem, bytes);
        val.is_some_and(|v| {
            php_static_string_text(unwrap_php_parens(v), bytes).as_deref() == Some("*")
        })
    })
}

fn is_inside_php_http_call(arr: Node<'_>, bytes: &[u8]) -> bool {
    let mut cur = arr.parent();
    while let Some(n) = cur {
        match n.kind() {
            "object_creation_expression" => {
                let text = normalize_ws(node_text(n, bytes));
                let head = text.split('(').next().unwrap_or("");
                let class_name = head
                    .strip_prefix("new ")
                    .unwrap_or(head)
                    .trim()
                    .trim_start_matches('\\');
                let short = class_name.rsplit('\\').next().unwrap_or(class_name);
                if short == "Client" {
                    return true;
                }
                return false;
            }
            "scoped_call_expression" => {
                let scope = n
                    .child_by_field_name("scope")
                    .map(|s| normalize_ws(node_text(s, bytes)))
                    .unwrap_or_default();
                let short_scope = scope.rsplit('\\').next().unwrap_or(&scope);
                let name = n
                    .child_by_field_name("name")
                    .map(|m| node_text(m, bytes))
                    .unwrap_or("");
                if short_scope == "Http" && name == "withOptions" {
                    return true;
                }
                return false;
            }
            "member_call_expression" => {
                let name = n
                    .child_by_field_name("name")
                    .map(|m| node_text(m, bytes))
                    .unwrap_or("");
                if matches!(
                    name,
                    "request"
                        | "get"
                        | "post"
                        | "put"
                        | "patch"
                        | "delete"
                        | "send"
                        | "withOptions"
                ) {
                    return true;
                }
                return false;
            }
            "argument"
            | "arguments"
            | "parenthesized_expression"
            | "array_element_initializer"
            | "array_creation_expression" => {}
            _ => return false,
        }
        cur = n.parent();
    }
    false
}

fn check_php_array(arr: Node<'_>, bytes: &[u8], in_test: bool, sem: &mut FileSemantics) {
    let mut has_alg_key = false;
    let mut has_wildcard_origins = false;
    let mut has_supports_creds = false;
    let mut entries: Vec<(Node<'_>, &str, Node<'_>)> = Vec::new();

    let mut cursor = arr.walk();
    for elem in arr.named_children(&mut cursor) {
        if elem.kind() != "array_element_initializer" {
            continue;
        }
        let (Some(key), Some(val)) = php_array_kv(elem, bytes) else {
            continue;
        };
        if key == "alg" {
            has_alg_key = true;
        }
        entries.push((elem, key, val));
    }

    for (elem, key, val) in entries {
        let v = unwrap_php_parens(val);
        match key {
            "CURLOPT_SSL_VERIFYPEER" | "CURLOPT_SSL_VERIFYHOST"
                if is_php_false_or_zero(v, bytes, true) =>
            {
                sem.primitives.push(make_primitive(
                    PrimitiveKind::TlsVerificationDisabled,
                    node_span(elem),
                    in_test,
                    normalize_ws(node_text(elem, bytes)),
                ));
            }
            "verify" if is_php_false_or_zero(v, bytes, false) => {
                if has_alg_key {
                    sem.primitives.push(make_primitive(
                        PrimitiveKind::AuthBypass,
                        node_span(elem),
                        in_test,
                        normalize_ws(node_text(elem, bytes)),
                    ));
                } else if is_inside_php_http_call(arr, bytes) {
                    sem.primitives.push(make_primitive(
                        PrimitiveKind::TlsVerificationDisabled,
                        node_span(elem),
                        in_test,
                        normalize_ws(node_text(elem, bytes)),
                    ));
                }
            }
            "alg"
                if php_static_string_text(v, bytes)
                    .is_some_and(|s| s.eq_ignore_ascii_case("none")) =>
            {
                sem.primitives.push(make_primitive(
                    PrimitiveKind::AuthBypass,
                    node_span(elem),
                    in_test,
                    normalize_ws(node_text(elem, bytes)),
                ));
            }
            "allowed_origins"
                if php_static_string_text(v, bytes).as_deref() == Some("*")
                    || php_array_contains_star(v, bytes) =>
            {
                has_wildcard_origins = true;
            }
            "supports_credentials" if is_php_true(v, bytes) => {
                has_supports_creds = true;
            }
            _ => {}
        }
    }

    if has_wildcard_origins && has_supports_creds {
        sem.primitives.push(make_primitive(
            PrimitiveKind::CorsWildcardCredentials,
            node_span(arr),
            in_test,
            normalize_ws(node_text(arr, bytes)),
        ));
    }
}

fn contains_bounded_word_ci(haystack: &str, needle: &str) -> bool {
    let lower = haystack.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut start = 0;
    while let Some(pos) = lower[start..].find(needle) {
        let abs = start + pos;
        let end = abs + needle.len();
        let before_ok = abs == 0 || !bytes[abs - 1].is_ascii_alphabetic();
        let after_ok = end == bytes.len() || !bytes[end].is_ascii_alphabetic();
        if before_ok && after_ok {
            return true;
        }
        start = abs + needle.len();
    }
    false
}

fn check_php_method_call(
    call: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    ctx: &PhpCtx,
    sem: &mut FileSemantics,
) {
    let Some(name_node) = call.child_by_field_name("name") else {
        return;
    };
    let name = node_text(name_node, bytes).trim();
    let args = php_call_args(call);

    // File-level auth middleware: $this->middleware(...auth...) / Route::middleware(...auth...)
    if !in_test
        && name == "middleware"
        && let Some(args_node) = call.child_by_field_name("arguments")
        && crate::lang::is_auth_guard_name(node_text(args_node, bytes))
    {
        sem.file_auth_guard_count = sem.file_auth_guard_count.saturating_add(1);
    }

    // AuthBypass: ->withoutMiddleware(...)
    if name == "withoutMiddleware"
        && let Some(args_node) = call.child_by_field_name("arguments")
    {
        let txt = node_text(args_node, bytes);
        let lower = txt.to_ascii_lowercase();
        if lower.contains("auth")
            || lower.contains("verified")
            || lower.contains("csrf")
            || contains_bounded_word_ci(txt, "can")
        {
            sem.primitives.push(make_primitive(
                PrimitiveKind::AuthBypass,
                node_span(call),
                in_test,
                normalize_ws(node_text(call, bytes)),
            ));
        }
    }

    // SqlInterpolation: query/exec/raw/select/statement/unprepared
    if (is_sql_sink_method(name) || matches!(name, "select" | "statement" | "unprepared"))
        && let Some(&sql_arg) = args.first()
        && matches!(
            classify_php_expr(sql_arg, bytes, &ctx.vars),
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
}

fn php_array_disables_allowed_classes(node: Node<'_>, bytes: &[u8]) -> bool {
    let arr = unwrap_php_parens(node);
    if arr.kind() != "array_creation_expression" {
        return false;
    }
    let mut disabled = false;
    let mut cursor = arr.walk();
    for elem in arr.named_children(&mut cursor) {
        if is_comment_kind(elem.kind()) {
            continue;
        }
        if elem.kind() != "array_element_initializer" {
            disabled = false;
            continue;
        }
        let mut ec = elem.walk();
        let has_unpack = elem
            .named_children(&mut ec)
            .any(|c| c.kind() == "variadic_unpacking");
        if has_unpack {
            disabled = false;
            continue;
        }
        if let (Some(key), Some(val)) = php_array_kv(elem, bytes)
            && key == "allowed_classes"
        {
            let v = unwrap_php_parens(val);
            disabled =
                v.kind() == "boolean" && node_text(v, bytes).trim().eq_ignore_ascii_case("false");
        }
    }
    disabled
}

fn check_php_fn_call(
    call: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    ctx: &PhpCtx,
    sem: &mut FileSemantics,
) {
    let Some(func) = call.child_by_field_name("function") else {
        return;
    };
    let callee = normalize_ws(node_text(func, bytes));
    let bare = callee.trim_start_matches('\\');
    let args = php_call_args(call);

    // DebugArtifact
    if matches!(bare, "dd" | "var_dump" | "ray") {
        sem.primitives.push(make_primitive(
            PrimitiveKind::DebugArtifact,
            node_span(call),
            in_test,
            normalize_ws(node_text(call, bytes)),
        ));
        return;
    }

    // TlsVerificationDisabled: curl_setopt(..., CURLOPT_SSL_VERIFYPEER|HOST, false|0)
    if bare == "curl_setopt"
        && let (Some(&opt), Some(&val)) = (args.get(1), args.get(2))
    {
        let opt_txt = node_text(opt, bytes).trim();
        if matches!(opt_txt, "CURLOPT_SSL_VERIFYPEER" | "CURLOPT_SSL_VERIFYHOST")
            && is_php_false_or_zero(val, bytes, true)
        {
            sem.primitives.push(make_primitive(
                PrimitiveKind::TlsVerificationDisabled,
                node_span(call),
                in_test,
                normalize_ws(node_text(call, bytes)),
            ));
        }
    }

    // SqlInterpolation: procedural mysqli_query($conn, $sql) / pg_query($conn, $sql)
    if matches!(bare, "mysqli_query" | "pg_query")
        && let Some(&sql_arg) = args.get(1)
        && matches!(
            classify_php_expr(sql_arg, bytes, &ctx.vars),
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

    // UnsafeEval: eval($expr) (parsed as function_call_expression in tree-sitter-php)
    if bare.eq_ignore_ascii_case("eval")
        && let Some(&expr) = args.first()
        && !matches!(
            classify_php_expr(expr, bytes, &ctx.vars),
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

    // UnsafeDeserialization: unserialize($data) unless 2nd arg sets 'allowed_classes' => false
    if bare.eq_ignore_ascii_case("unserialize")
        && !args.is_empty()
        && !args
            .get(1)
            .is_some_and(|opts| php_array_disables_allowed_classes(*opts, bytes))
    {
        sem.primitives.push(make_primitive(
            PrimitiveKind::UnsafeDeserialization,
            node_span(call),
            in_test,
            normalize_ws(node_text(call, bytes)),
        ));
    }

    // CommandInjection (PHP 7.4+ `proc_open([...])` with an argv array bypasses the shell).
    if matches!(
        bare,
        "shell_exec" | "exec" | "system" | "passthru" | "proc_open"
    ) && let Some(&cmd) = args.first()
        && !(bare == "proc_open" && unwrap_php_parens(cmd).kind() == "array_creation_expression")
        && !matches!(
            classify_php_expr(cmd, bytes, &ctx.vars),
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
}
