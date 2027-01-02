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
    has_comment_inside, is_comment_kind, is_placeholder_expr, is_statically_falsy_condition,
    is_stub_message, looks_like_sql_text, make_primitive, node_span, node_text, normalize_ws,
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
struct CCtx {
    vars: HashMap<String, LocalVarKind>,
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
    let mut ctx = CCtx::default();
    walk_items(
        root,
        bytes,
        file_is_test,
        is_cpp,
        Visibility::Public,
        None,
        &mut ctx,
        sem,
    );
}

fn collect_comments_and_pragmas(
    root: Node<'_>,
    bytes: &[u8],
    file_is_test: bool,
    sem: &mut FileSemantics,
) {
    if !super::contains_ascii_ci(bytes, b"nolint")
        && !super::contains_ascii_ci(bytes, b"cppcheck-suppress")
        && !super::contains_ascii_ci(bytes, b"coverity[")
        && !super::contains_ascii_ci(bytes, b"pragma")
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

#[allow(clippy::too_many_arguments)]
fn walk_items(
    container: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    is_cpp: bool,
    default_vis: Visibility,
    owner: Option<&str>,
    ctx: &mut CCtx,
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
                        ctx,
                        sem,
                    );
                }
            }
            "template_declaration" => {
                walk_items(child, bytes, in_test, is_cpp, current_vis, owner, ctx, sem);
            }
            "linkage_specification" => {
                if let Some(body) = child.child_by_field_name("body") {
                    if body.kind() == "declaration_list" {
                        walk_items(body, bytes, in_test, is_cpp, current_vis, owner, ctx, sem);
                    } else {
                        walk_items(child, bytes, in_test, is_cpp, current_vis, owner, ctx, sem);
                    }
                } else {
                    walk_items(child, bytes, in_test, is_cpp, current_vis, owner, ctx, sem);
                }
            }
            "preproc_ifdef" | "preproc_if" | "preproc_else" | "preproc_elif" => {
                walk_items(child, bytes, in_test, is_cpp, current_vis, owner, ctx, sem);
            }
            "class_specifier" | "struct_specifier" | "enum_specifier" => {
                extract_type_specifier(child, bytes, in_test, is_cpp, current_vis, owner, ctx, sem);
            }
            "function_definition" => {
                let mut fn_ctx = ctx.clone();
                extract_function(
                    child,
                    bytes,
                    in_test,
                    is_cpp,
                    current_vis,
                    owner,
                    &mut fn_ctx,
                    sem,
                );
            }
            "declaration" => {
                // Handle `class Foo { ... };` / `struct Bar { ... };` wrapped in a declaration,
                // and seed top-level/class-level initialized variables/constants.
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
                            ctx,
                            sem,
                        );
                    } else if sub.kind() == "init_declarator" {
                        record_c_init_decl(sub, bytes, &mut ctx.vars);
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

#[allow(clippy::too_many_arguments)]
fn extract_type_specifier(
    node: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    is_cpp: bool,
    vis: Visibility,
    owner: Option<&str>,
    ctx: &CCtx,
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
        auth_guard_count: 0,
        error_handler_count: 0,
        conditions: Vec::new(),
        arith_ops: Vec::new(),
        selections: Vec::new(),
        api_surface: None,
    });
    if node.kind() != "enum_specifier" {
        let member_default = if node.kind() == "class_specifier" {
            Visibility::Private
        } else {
            Visibility::Public
        };
        let mut class_ctx = ctx.clone();
        walk_items(
            body,
            bytes,
            in_test,
            is_cpp,
            member_default,
            Some(&qualified),
            &mut class_ctx,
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
        auth_guard_count: 0,
        error_handler_count: 0,
        conditions: Vec::new(),
        arith_ops: Vec::new(),
        selections: Vec::new(),
        api_surface: None,
    });
}

#[allow(clippy::too_many_arguments)]
fn extract_function(
    node: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    _is_cpp: bool,
    inherited_vis: Visibility,
    owner: Option<&str>,
    ctx: &mut CCtx,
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

    let body = node.child_by_field_name("body");
    let signature = extract_signature(node, body, bytes);
    let mut stats = BodyStats::default();
    let (tokens, body_hash) = if let Some(b) = body {
        scan_node_for_stats(b, bytes, in_test || is_test_fn, &mut stats, ctx, sem, 0);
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
        auth_guard_count: 0,
        error_handler_count: stats.error_handler_count,
        conditions: stats.conditions,
        arith_ops: stats.arith_ops,
        selections: stats.selections,
        api_surface: None,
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
    ctx: &mut CCtx,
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
        "lambda_expression" => {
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
        "init_declarator" => {
            record_c_init_decl(node, bytes, &mut ctx.vars);
        }
        "assignment_expression" => {
            record_c_assign(node, bytes, &mut ctx.vars);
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
                let mut bc = body.walk();
                for ch in body.named_children(&mut bc) {
                    if !is_comment_kind(ch.kind()) {
                        scan_node_for_stats(ch, bytes, in_test, stats, ctx, sem, depth + 1);
                    }
                }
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
            let cons = node.child_by_field_name("consequence");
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
            check_c_security_call(node, bytes, in_test, ctx, sem);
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
            scan_node_for_stats(child, bytes, in_test, stats, ctx, sem, depth + 1);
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

fn unquote_c(s: &str) -> &str {
    s.trim().trim_matches('"')
}

fn unwrap_c_expr<'a>(mut node: Node<'a>) -> Node<'a> {
    loop {
        match node.kind() {
            "parenthesized_expression" => {
                let Some(inner) = node.named_child(0) else {
                    break;
                };
                node = inner;
            }
            "cast_expression" => {
                let Some(inner) = node.child_by_field_name("value") else {
                    break;
                };
                node = inner;
            }
            _ => break,
        }
    }
    node
}

fn is_c_string_lit(node: Node<'_>) -> bool {
    matches!(node.kind(), "string_literal" | "concatenated_string")
}

fn c_call_args<'a>(call: Node<'a>) -> Vec<Node<'a>> {
    let Some(args) = call.child_by_field_name("arguments") else {
        return Vec::new();
    };
    let mut cursor = args.walk();
    args.named_children(&mut cursor).collect()
}

fn record_c_init_decl(decl: Node<'_>, bytes: &[u8], vars: &mut HashMap<String, LocalVarKind>) {
    let (Some(d), Some(val)) = (
        decl.child_by_field_name("declarator"),
        decl.child_by_field_name("value"),
    ) else {
        return;
    };
    if let Some(name) = unwrap_declarator_name(d, bytes) {
        let kind = classify_c_expr(val, bytes, vars);
        vars.insert(name, kind);
    }
}

fn record_c_assign(assign: Node<'_>, bytes: &[u8], vars: &mut HashMap<String, LocalVarKind>) {
    let (Some(left), Some(right)) = (
        assign.child_by_field_name("left"),
        assign.child_by_field_name("right"),
    ) else {
        return;
    };
    if left.kind() == "identifier" {
        let name = node_text(left, bytes).trim().to_string();
        let kind = classify_c_expr(right, bytes, vars);
        vars.insert(name, kind);
    }
}

fn is_c_static_or_placeholder(
    node: Node<'_>,
    bytes: &[u8],
    vars: &HashMap<String, LocalVarKind>,
) -> bool {
    let n = unwrap_c_expr(node);
    match classify_c_expr(n, bytes, vars) {
        LocalVarKind::StaticLiteral | LocalVarKind::PlaceholderOnly => true,
        _ => is_placeholder_expr(node_text(n, bytes)),
    }
}

fn flatten_c_plus<'a>(node: Node<'a>, bytes: &'a [u8], out: &mut Vec<Node<'a>>) -> bool {
    let n = unwrap_c_expr(node);
    if n.kind() == "binary_expression"
        && n.child_by_field_name("operator")
            .is_some_and(|op| node_text(op, bytes).trim() == "+")
        && let (Some(l), Some(r)) = (
            n.child_by_field_name("left"),
            n.child_by_field_name("right"),
        )
    {
        flatten_c_plus(l, bytes, out);
        flatten_c_plus(r, bytes, out);
        return true;
    }
    out.push(n);
    false
}

fn classify_c_expr(
    node: Node<'_>,
    bytes: &[u8],
    vars: &HashMap<String, LocalVarKind>,
) -> LocalVarKind {
    let n = unwrap_c_expr(node);
    match n.kind() {
        "string_literal" | "concatenated_string" | "number_literal" | "true" | "false" | "null" => {
            LocalVarKind::StaticLiteral
        }
        "binary_expression" => {
            let mut parts = Vec::new();
            if flatten_c_plus(n, bytes, &mut parts) {
                let mut static_text = String::new();
                let mut has_dynamic = false;
                for p in &parts {
                    if is_c_string_lit(*p) {
                        static_text.push_str(unquote_c(node_text(*p, bytes)));
                    } else if !is_c_static_or_placeholder(*p, bytes, vars) {
                        has_dynamic = true;
                    }
                }
                if !has_dynamic
                    && parts.iter().all(|p| {
                        matches!(
                            classify_c_expr(*p, bytes, vars),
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
        "call_expression" => {
            if let Some(func) = n.child_by_field_name("function") {
                let callee = normalize_ws(node_text(func, bytes));
                if matches!(callee.as_str(), "std::format" | "format") {
                    let args = c_call_args(n);
                    if let Some(&fmt) = args.first()
                        && is_c_string_lit(unwrap_c_expr(fmt))
                        && looks_like_sql_text(unquote_c(node_text(fmt, bytes)))
                    {
                        let any_dynamic = args
                            .iter()
                            .skip(1)
                            .any(|a| !is_c_static_or_placeholder(*a, bytes, vars));
                        return if any_dynamic {
                            LocalVarKind::DynamicSql
                        } else {
                            LocalVarKind::StaticLiteral
                        };
                    }
                }
                if func.kind() == "field_expression"
                    && func
                        .child_by_field_name("field")
                        .is_some_and(|f| node_text(f, bytes) == "c_str")
                    && let Some(arg) = func.child_by_field_name("argument")
                {
                    return classify_c_expr(arg, bytes, vars);
                }
            }
            if is_placeholder_expr(node_text(n, bytes)) {
                LocalVarKind::PlaceholderOnly
            } else {
                LocalVarKind::DynamicString
            }
        }
        "identifier" => {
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
            if is_placeholder_expr(node_text(n, bytes)) {
                LocalVarKind::PlaceholderOnly
            } else {
                LocalVarKind::DynamicString
            }
        }
    }
}

fn is_c_zero_or_false(node: Node<'_>, bytes: &[u8]) -> bool {
    let txt = node_text(unwrap_c_expr(node), bytes)
        .trim()
        .to_ascii_lowercase();
    matches!(txt.as_str(), "0" | "0l" | "0ll" | "0u" | "0ul" | "false")
}

fn check_c_security_call(
    call: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    ctx: &mut CCtx,
    sem: &mut FileSemantics,
) {
    let Some(func) = call.child_by_field_name("function") else {
        return;
    };
    let callee = normalize_ws(node_text(func, bytes));
    let bare = callee.trim_start_matches("::");
    let args = c_call_args(call);

    // 1-hop buffer tracking: snprintf(buf, n, fmt, ...) / sprintf(buf, fmt, ...)
    if matches!(
        bare,
        "snprintf" | "sprintf" | "std::snprintf" | "std::sprintf"
    ) {
        let fmt_idx = if bare.ends_with("snprintf") { 2 } else { 1 };
        if let (Some(&buf), Some(&fmt)) = (args.first(), args.get(fmt_idx)) {
            let buf_u = unwrap_c_expr(buf);
            let fmt_u = unwrap_c_expr(fmt);
            if buf_u.kind() == "identifier"
                && is_c_string_lit(fmt_u)
                && looks_like_sql_text(unquote_c(node_text(fmt_u, bytes)))
            {
                let any_dynamic = args
                    .iter()
                    .skip(fmt_idx + 1)
                    .any(|a| !is_c_static_or_placeholder(*a, bytes, &ctx.vars));
                let kind = if any_dynamic {
                    LocalVarKind::DynamicSql
                } else {
                    LocalVarKind::StaticLiteral
                };
                ctx.vars
                    .insert(node_text(buf_u, bytes).trim().to_string(), kind);
            }
        }
        return;
    }

    // DebugArtifact: __debugbreak() / raise(SIGTRAP)
    if bare == "__debugbreak"
        || (matches!(bare, "raise" | "std::raise")
            && args
                .first()
                .is_some_and(|a| node_text(unwrap_c_expr(*a), bytes).trim() == "SIGTRAP"))
    {
        sem.primitives.push(make_primitive(
            PrimitiveKind::DebugArtifact,
            node_span(call),
            in_test,
            normalize_ws(node_text(call, bytes)),
        ));
        return;
    }

    // TlsVerificationDisabled: curl_easy_setopt / SSL_CTX_set_verify
    if bare == "curl_easy_setopt"
        && let (Some(&opt), Some(&val)) = (args.get(1), args.get(2))
    {
        let opt_txt = node_text(unwrap_c_expr(opt), bytes).trim();
        if matches!(opt_txt, "CURLOPT_SSL_VERIFYPEER" | "CURLOPT_SSL_VERIFYHOST")
            && is_c_zero_or_false(val, bytes)
        {
            sem.primitives.push(make_primitive(
                PrimitiveKind::TlsVerificationDisabled,
                node_span(call),
                in_test,
                normalize_ws(node_text(call, bytes)),
            ));
        }
    } else if matches!(bare, "SSL_CTX_set_verify" | "SSL_set_verify")
        && args
            .iter()
            .any(|a| node_text(unwrap_c_expr(*a), bytes).trim() == "SSL_VERIFY_NONE")
    {
        sem.primitives.push(make_primitive(
            PrimitiveKind::TlsVerificationDisabled,
            node_span(call),
            in_test,
            normalize_ws(node_text(call, bytes)),
        ));
    }

    // CommandInjection: system(arg) / popen(arg, ...)
    if matches!(bare, "system" | "popen" | "std::system")
        && let Some(&cmd) = args.first()
        && !matches!(
            classify_c_expr(cmd, bytes, &ctx.vars),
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

    // SqlInterpolation: sqlite3_exec / PQexec / mysql_query (SQL is arg[1])
    if matches!(bare, "sqlite3_exec" | "PQexec" | "mysql_query")
        && let Some(&sql_arg) = args.get(1)
        && matches!(
            classify_c_expr(sql_arg, bytes, &ctx.vars),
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
