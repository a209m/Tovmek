use std::collections::{HashMap, HashSet};

use tree_sitter::{Node, Tree};

use crate::ir::{
    ArithOpInfo, ConditionInfo, Export, FileSemantics, Import, PrimitiveKind, SelectionInfo, Span,
    Symbol, SymbolKind, Visibility, fnv1a_64_str, fnv1a_64_tokens,
};
use crate::lang::{
    LocalVarKind, all_non_comment_named_children, collect_normalized_tokens,
    cond::{extract_condition_info, extract_return_condition_info},
    expr, extract_signature, has_comment_in_range, has_comment_inside, is_comment_kind,
    is_placeholder_expr, is_sql_sink_method, looks_like_sql_text, make_primitive, node_span,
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
struct PyCtx {
    vars: HashMap<String, LocalVarKind>,
    import_aliases: HashMap<String, String>,
    http_client_vars: HashSet<String>,
    in_async: bool,
    class_auth_guards: u16,
    django_cors_all: bool,
    django_cors_creds_span: Option<Span>,
    django_cors_all_span: Option<Span>,
}

pub fn extract(bytes: &[u8], tree: &Tree, file_is_test: bool, sem: &mut FileSemantics) {
    let root = tree.root_node();
    collect_comments(root, bytes, file_is_test, sem);
    let dunder_all = collect_dunder_all(root, bytes);
    let mut ctx = PyCtx::default();
    seed_py_top_vars(root, bytes, &mut ctx);
    walk_body(root, bytes, file_is_test, None, &dunder_all, &mut ctx, sem);
    if ctx.django_cors_all
        && let Some(span) = ctx.django_cors_creds_span
    {
        let span = match ctx.django_cors_all_span {
            Some(a) if a.start_line > span.start_line => a,
            _ => span,
        };
        sem.primitives.push(make_primitive(
            PrimitiveKind::CorsWildcardCredentials,
            span,
            file_is_test,
            "CORS_ALLOW_ALL_ORIGINS=True + CORS_ALLOW_CREDENTIALS=True",
        ));
    }
}

fn collect_comments(root: Node<'_>, bytes: &[u8], file_is_test: bool, sem: &mut FileSemantics) {
    if !bytes.contains(&b'#')
        || (!super::contains_ascii_ci(bytes, b"noqa")
            && !super::contains_ascii_ci(bytes, b"ignore")
            && !super::contains_ascii_ci(bytes, b"disable"))
    {
        return;
    }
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
    ctx: &mut PyCtx,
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
                                ctx,
                                sem,
                            );
                        }
                        "class_definition" => {
                            extract_class(def, &decorators, bytes, in_test, dunder_all, ctx, sem);
                        }
                        _ => {}
                    }
                }
            }
            "function_definition" => {
                extract_function(child, &[], bytes, in_test, owner, dunder_all, ctx, sem);
            }
            "class_definition" => {
                extract_class(child, &[], bytes, in_test, dunder_all, ctx, sem);
            }
            _ => {
                let mut dummy = BodyStats::default();
                scan_node_for_stats(child, bytes, in_test, &mut dummy, ctx, sem);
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

#[allow(clippy::too_many_arguments)]
fn extract_function(
    node: Node<'_>,
    decorators: &[(Node<'_>, String)],
    bytes: &[u8],
    parent_in_test: bool,
    owner: Option<&str>,
    dunder_all: &Option<HashSet<String>>,
    ctx: &PyCtx,
    sem: &mut FileSemantics,
) {
    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };
    let name = node_text(name_node, bytes).to_string();
    let is_test = parent_in_test || (name.starts_with("test_") && owner.is_none());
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

    let mut auth_guards = 0u16;
    for (dec_node, dec_text) in decorators {
        if is_skip_decorator(dec_text) {
            sem.primitives.push(make_primitive(
                PrimitiveKind::SkippedTest,
                node_span(*dec_node),
                true,
                dec_text.clone(),
            ));
        } else if !is_test && is_py_auth_decorator(dec_text) {
            auth_guards = auth_guards.saturating_add(1);
        }
    }
    if !is_test {
        if owner.is_some() {
            auth_guards = auth_guards.saturating_add(ctx.class_auth_guards);
        }
        auth_guards = auth_guards.saturating_add(count_py_param_auth_guards(node, bytes));
    }

    let body = node.child_by_field_name("body");
    let signature = extract_signature(node, body, bytes);
    let mut stats = BodyStats::default();
    let (tokens, body_hash) = if let Some(b) = body {
        let mut fn_ctx = ctx.clone();
        fn_ctx.in_async = has_py_async_modifier(node);
        scan_body_stats(b, bytes, is_test, &mut stats, &mut fn_ctx, sem);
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
        auth_guard_count: auth_guards,
        error_handler_count: stats.error_handler_count,
        conditions: stats.conditions,
        arith_ops: stats.arith_ops,
        selections: stats.selections,
        api_surface: None,
    });
}

fn extract_class(
    node: Node<'_>,
    decorators: &[(Node<'_>, String)],
    bytes: &[u8],
    parent_in_test: bool,
    dunder_all: &Option<HashSet<String>>,
    ctx: &mut PyCtx,
    sem: &mut FileSemantics,
) {
    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };
    let name = node_text(name_node, bytes).to_string();
    let is_test = parent_in_test || name.starts_with("Test");
    let vis = python_visibility(&name, None, dunder_all);

    let mut auth_guards = 0u16;
    for (dec_node, dec_text) in decorators {
        if is_skip_decorator(dec_text) {
            sem.primitives.push(make_primitive(
                PrimitiveKind::SkippedTest,
                node_span(*dec_node),
                true,
                dec_text.clone(),
            ));
        } else if !is_test && is_py_auth_decorator(dec_text) {
            auth_guards = auth_guards.saturating_add(1);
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
        walk_body(
            b,
            bytes,
            is_test,
            Some(&name),
            dunder_all,
            &mut class_ctx,
            sem,
        );
    }
}

fn scan_body_stats(
    body: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    stats: &mut BodyStats,
    ctx: &mut PyCtx,
    sem: &mut FileSemantics,
) {
    let mut cursor = body.walk();
    for child in body.named_children(&mut cursor) {
        scan_node_for_stats(child, bytes, in_test, stats, ctx, sem);
    }
}

fn scan_node_for_stats(
    node: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    stats: &mut BodyStats,
    ctx: &mut PyCtx,
    sem: &mut FileSemantics,
) {
    if !in_test {
        expr::scan_arith_node(node, bytes, &mut stats.arith_ops);
        expr::scan_selection_node(
            node,
            bytes,
            &mut stats.selections,
            &mut stats.consumed_selection_spans,
        );
    }
    match node.kind() {
        "assignment" => {
            record_py_var(node, bytes, ctx);
        }
        "as_pattern" => {
            // Handle `with requests.Session() as s:` / `async with httpx.AsyncClient() as c:`.
            if let Some(expr) = node.named_child(0)
                && let Some(alias) = node.child_by_field_name("alias")
                && let Some(target) = alias.named_child(0)
                && target.kind() == "identifier"
                && is_py_http_client_ctor(expr, bytes, &ctx.import_aliases)
            {
                ctx.http_client_vars
                    .insert(node_text(target, bytes).to_string());
            }
        }
        "identifier" => {
            let ident = node_text(node, bytes).trim();
            if matches!(ident, "CERT_NONE" | "_create_unverified_context")
                && let Some(resolved) = ctx.import_aliases.get(ident)
                && matches!(
                    resolved.as_str(),
                    "ssl.CERT_NONE" | "ssl._create_unverified_context"
                )
                && (resolved != "ssl.CERT_NONE" || !is_inside_py_comparison(node))
                && node.parent().is_none_or(|p| {
                    p.kind() != "import_from_statement" && p.kind() != "aliased_import"
                })
            {
                sem.primitives.push(make_primitive(
                    PrimitiveKind::TlsVerificationDisabled,
                    node_span(node),
                    in_test,
                    resolved.clone(),
                ));
            }
        }
        "attribute" => {
            let text = resolve_py_alias(&normalize_ws(node_text(node, bytes)), &ctx.import_aliases);
            if text == "ssl._create_unverified_context"
                || (text == "ssl.CERT_NONE" && !is_inside_py_comparison(node))
            {
                sem.primitives.push(make_primitive(
                    PrimitiveKind::TlsVerificationDisabled,
                    node_span(node),
                    in_test,
                    text,
                ));
            }
        }
        "keyword_argument" => {
            if let (Some(name), Some(val)) = (
                node.child_by_field_name("name"),
                node.child_by_field_name("value"),
            ) && node_text(name, bytes) == "verify"
                && unwrap_py_parens(val).kind() == "false"
            {
                // Only emit for HTTP client/session/request calls (skips jwt.decode and arbitrary funcs).
                let is_http_call = node
                    .parent()
                    .and_then(|p| p.parent())
                    .filter(|p| p.kind() == "call")
                    .and_then(|c| c.child_by_field_name("function"))
                    .is_some_and(|f| {
                        let callee = resolve_py_alias(
                            &normalize_ws(node_text(f, bytes)),
                            &ctx.import_aliases,
                        );
                        is_py_http_verify_callee(&callee, &ctx.http_client_vars)
                    });
                if is_http_call {
                    sem.primitives.push(make_primitive(
                        PrimitiveKind::TlsVerificationDisabled,
                        node_span(node),
                        in_test,
                        normalize_ws(node_text(node, bytes)),
                    ));
                }
            }
        }
        "dictionary" => {
            if is_py_cors_wildcard_dict(node, bytes) {
                sem.primitives.push(make_primitive(
                    PrimitiveKind::CorsWildcardCredentials,
                    node_span(node),
                    in_test,
                    normalize_ws(node_text(node, bytes)),
                ));
            }
        }
        "assert_statement" => {
            stats.assertion_count += 1;
            if is_tautological_py_assert(node) {
                stats.weak_assertion_count += 1;
            }
        }
        "call" => {
            check_py_security_call(node, bytes, in_test, ctx, sem);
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
                        callee.clone(),
                    ));
                }
                if is_py_offload_callee(&callee) {
                    let mut cursor = node.walk();
                    for child in node.named_children(&mut cursor) {
                        if is_comment_kind(child.kind()) {
                            continue;
                        }
                        if child.kind() == "argument_list" {
                            let mut ac = child.walk();
                            for arg in child.named_children(&mut ac) {
                                if is_comment_kind(arg.kind()) {
                                    continue;
                                }
                                if unwrap_py_parens(arg).kind() == "lambda" {
                                    let mut sync_ctx = ctx.clone();
                                    sync_ctx.in_async = false;
                                    scan_node_for_stats(
                                        arg,
                                        bytes,
                                        in_test,
                                        stats,
                                        &mut sync_ctx,
                                        sem,
                                    );
                                } else {
                                    scan_node_for_stats(arg, bytes, in_test, stats, ctx, sem);
                                }
                            }
                        } else {
                            scan_node_for_stats(child, bytes, in_test, stats, ctx, sem);
                        }
                    }
                    return;
                }
            }
        }
        "function_definition" => {
            let mut fn_ctx = ctx.clone();
            fn_ctx.in_async = has_py_async_modifier(node);
            if let Some(b) = node.child_by_field_name("body") {
                let saved = stats.conditions.len();
                let saved_arith = stats.arith_ops.len();
                let saved_sel = stats.selections.len();
                scan_body_stats(b, bytes, in_test, stats, &mut fn_ctx, sem);
                stats.conditions.truncate(saved);
                stats.arith_ops.truncate(saved_arith);
                stats.selections.truncate(saved_sel);
            }
            return;
        }
        "while_statement" => {
            if let (Some(cd), Some(cs)) = (
                node.child_by_field_name("condition"),
                node.child_by_field_name("body"),
            ) {
                let alt = node.child_by_field_name("alternative");
                stats
                    .conditions
                    .push(extract_condition_info(node, cd, cs, alt, false, bytes));
            }
        }
        "conditional_expression" => {
            let parts = all_non_comment_named_children(node);
            if parts.len() == 3 {
                stats.conditions.push(extract_condition_info(
                    node,
                    parts[1],
                    parts[0],
                    Some(parts[2]),
                    false,
                    bytes,
                ));
            }
        }
        "if_statement" | "elif_clause" => {
            let cond = node.child_by_field_name("condition");
            let cons = node.child_by_field_name("consequence");
            let falsy =
                cond.is_some_and(|c| super::is_statically_falsy_condition(node_text(c, bytes)));
            let is_guard = !falsy
                && cons.is_some_and(|c| {
                    all_non_comment_named_children(c)
                        .iter()
                        .any(|n| matches!(n.kind(), "return_statement" | "raise_statement"))
                });
            if is_guard {
                stats.guard_count += 1;
            }
            if let (Some(cd), Some(cs)) = (cond, cons) {
                let alt = if node.kind() == "if_statement" {
                    node.child_by_field_name("alternative")
                } else {
                    None
                };
                stats
                    .conditions
                    .push(extract_condition_info(node, cd, cs, alt, is_guard, bytes));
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
                scan_body_stats(block, bytes, in_test, stats, ctx, sem);
                return;
            }
        }
        "return_statement" => {
            if !in_test {
                let children = all_non_comment_named_children(node);
                if children.len() == 1
                    && children[0].kind() != "expression_list"
                    && let Some(cond) = extract_return_condition_info(node, children[0], bytes)
                {
                    stats.conditions.push(cond);
                }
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
            scan_node_for_stats(child, bytes, in_test, stats, ctx, sem);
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
    let mut t = s.trim();
    let bytes = t.as_bytes();
    let mut prefix_len = 0;
    while prefix_len < 2
        && prefix_len < bytes.len()
        && matches!(
            bytes[prefix_len],
            b'f' | b'F' | b'r' | b'R' | b'b' | b'B' | b'u' | b'U'
        )
    {
        prefix_len += 1;
    }
    if prefix_len > 0 && t[prefix_len..].starts_with(['"', '\'']) {
        t = &t[prefix_len..];
    }
    if let Some(inner) = t
        .strip_prefix("\"\"\"")
        .and_then(|x| x.strip_suffix("\"\"\""))
    {
        return inner;
    }
    if let Some(inner) = t.strip_prefix("'''").and_then(|x| x.strip_suffix("'''")) {
        return inner;
    }
    t.trim_matches(|c| matches!(c, '\'' | '"'))
}

fn unwrap_py_parens<'a>(mut node: Node<'a>) -> Node<'a> {
    while node.kind() == "parenthesized_expression" {
        let Some(inner) = node.named_child(0) else {
            break;
        };
        node = inner;
    }
    node
}

fn seed_py_top_vars(root: Node<'_>, bytes: &[u8], ctx: &mut PyCtx) {
    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        match child.kind() {
            "import_statement" => {
                let mut ic = child.walk();
                for item in child.named_children(&mut ic) {
                    if item.kind() == "aliased_import"
                        && let (Some(name), Some(alias)) = (
                            item.child_by_field_name("name"),
                            item.child_by_field_name("alias"),
                        )
                    {
                        ctx.import_aliases.insert(
                            node_text(alias, bytes).to_string(),
                            node_text(name, bytes).to_string(),
                        );
                    }
                }
            }
            "import_from_statement" => {
                if let Some(mod_node) = child.child_by_field_name("module_name") {
                    let module = node_text(mod_node, bytes);
                    let mut ic = child.walk();
                    for item in child.children_by_field_name("name", &mut ic) {
                        match item.kind() {
                            "dotted_name" | "identifier" => {
                                let name = node_text(item, bytes);
                                ctx.import_aliases
                                    .insert(name.to_string(), format!("{module}.{name}"));
                            }
                            "aliased_import" => {
                                if let Some(orig) = item.child_by_field_name("name") {
                                    let orig_s = node_text(orig, bytes);
                                    let local = item
                                        .child_by_field_name("alias")
                                        .map(|a| node_text(a, bytes))
                                        .unwrap_or(orig_s);
                                    ctx.import_aliases
                                        .insert(local.to_string(), format!("{module}.{orig_s}"));
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            "expression_statement" => {
                if let Some(assign) = child.named_child(0)
                    && assign.kind() == "assignment"
                {
                    record_py_var(assign, bytes, ctx);
                    if let (Some(left), Some(right)) = (
                        assign.child_by_field_name("left"),
                        assign.child_by_field_name("right"),
                    ) {
                        let name = node_text(left, bytes).trim();
                        let is_true = unwrap_py_parens(right).kind() == "true";
                        if is_true && name == "CORS_ALLOW_ALL_ORIGINS" {
                            ctx.django_cors_all = true;
                            ctx.django_cors_all_span = Some(node_span(assign));
                        } else if is_true && name == "CORS_ALLOW_CREDENTIALS" {
                            ctx.django_cors_creds_span = Some(node_span(assign));
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

fn resolve_py_alias(callee: &str, aliases: &HashMap<String, String>) -> String {
    if let Some(target) = aliases.get(callee) {
        return target.clone();
    }
    if let Some((head, tail)) = callee.split_once('.')
        && let Some(target) = aliases.get(head)
    {
        return format!("{target}.{tail}");
    }
    callee.to_string()
}

fn is_py_http_client_ctor(expr: Node<'_>, bytes: &[u8], aliases: &HashMap<String, String>) -> bool {
    let n = unwrap_py_parens(expr);
    if n.kind() != "call" {
        return false;
    }
    let Some(func) = n.child_by_field_name("function") else {
        return false;
    };
    let callee = resolve_py_alias(&normalize_ws(node_text(func, bytes)), aliases);
    matches!(
        callee.as_str(),
        "requests.Session"
            | "requests.sessions.Session"
            | "httpx.Client"
            | "httpx.AsyncClient"
            | "aiohttp.ClientSession"
            | "urllib3.PoolManager"
    )
}

fn record_py_var(assign: Node<'_>, bytes: &[u8], ctx: &mut PyCtx) {
    let (Some(left), Some(right)) = (
        assign.child_by_field_name("left"),
        assign.child_by_field_name("right"),
    ) else {
        return;
    };
    if left.kind() != "identifier" {
        return;
    }
    let name = node_text(left, bytes).to_string();
    if is_py_http_client_ctor(right, bytes, &ctx.import_aliases) {
        ctx.http_client_vars.insert(name.clone());
    } else {
        ctx.http_client_vars.remove(&name);
    }
    let kind = classify_py_expr(right, bytes, &ctx.vars);
    ctx.vars.insert(name, kind);
}

fn split_py_fstring<'a>(node: Node<'a>, bytes: &'a [u8]) -> (String, Vec<Node<'a>>) {
    let mut static_text = String::new();
    let mut interps = Vec::new();
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        match child.kind() {
            "interpolation" => {
                if let Some(expr) = child
                    .child_by_field_name("expression")
                    .or_else(|| child.named_child(0))
                {
                    interps.push(expr);
                }
                static_text.push(' ');
            }
            "string_content" => {
                static_text.push_str(node_text(child, bytes));
            }
            _ => {}
        }
    }
    (static_text, interps)
}

fn is_py_static_or_placeholder(
    node: Node<'_>,
    bytes: &[u8],
    vars: &HashMap<String, LocalVarKind>,
) -> bool {
    let n = unwrap_py_parens(node);
    match classify_py_expr(n, bytes, vars) {
        LocalVarKind::StaticLiteral | LocalVarKind::PlaceholderOnly => true,
        _ => is_placeholder_expr(node_text(n, bytes)),
    }
}

fn flatten_py_plus<'a>(node: Node<'a>, bytes: &'a [u8], out: &mut Vec<Node<'a>>) -> bool {
    let n = unwrap_py_parens(node);
    if n.kind() == "binary_operator"
        && n.child_by_field_name("operator")
            .is_some_and(|op| node_text(op, bytes).trim() == "+")
        && let (Some(l), Some(r)) = (
            n.child_by_field_name("left"),
            n.child_by_field_name("right"),
        )
    {
        flatten_py_plus(l, bytes, out);
        flatten_py_plus(r, bytes, out);
        return true;
    }
    out.push(n);
    false
}

fn classify_py_expr(
    node: Node<'_>,
    bytes: &[u8],
    vars: &HashMap<String, LocalVarKind>,
) -> LocalVarKind {
    let n = unwrap_py_parens(node);
    match n.kind() {
        "concatenated_string" => {
            let mut static_text = String::new();
            let mut has_dynamic = false;
            let mut has_static_only = true;
            let mut cc = n.walk();
            for part in n.named_children(&mut cc) {
                if is_comment_kind(part.kind()) {
                    continue;
                }
                if part.kind() != "string" {
                    has_dynamic = true;
                    has_static_only = false;
                    continue;
                }
                let (st, interps) = split_py_fstring(part, bytes);
                if interps.is_empty() {
                    static_text.push_str(unquote(node_text(part, bytes)));
                } else {
                    static_text.push_str(&st);
                    if !interps.iter().all(|e| {
                        matches!(
                            classify_py_expr(*e, bytes, vars),
                            LocalVarKind::StaticLiteral
                        )
                    }) {
                        has_static_only = false;
                    }
                    if !interps
                        .iter()
                        .all(|e| is_py_static_or_placeholder(*e, bytes, vars))
                    {
                        has_dynamic = true;
                    }
                }
            }
            if has_static_only || (!has_dynamic && looks_like_sql_text(&static_text)) {
                LocalVarKind::StaticLiteral
            } else if has_dynamic && looks_like_sql_text(&static_text) {
                LocalVarKind::DynamicSql
            } else {
                LocalVarKind::DynamicString
            }
        }
        "string" => {
            let (static_text, interps) = split_py_fstring(n, bytes);
            if interps.is_empty() {
                return LocalVarKind::StaticLiteral;
            }
            if interps.iter().all(|e| {
                matches!(
                    classify_py_expr(*e, bytes, vars),
                    LocalVarKind::StaticLiteral
                )
            }) {
                return LocalVarKind::StaticLiteral;
            }
            if looks_like_sql_text(&static_text) {
                if interps
                    .iter()
                    .all(|e| is_py_static_or_placeholder(*e, bytes, vars))
                {
                    LocalVarKind::StaticLiteral
                } else {
                    LocalVarKind::DynamicSql
                }
            } else {
                LocalVarKind::DynamicString
            }
        }
        "integer" | "float" | "true" | "false" | "none" => LocalVarKind::StaticLiteral,
        "binary_operator" => {
            let op = n
                .child_by_field_name("operator")
                .map(|o| node_text(o, bytes).trim())
                .unwrap_or("");
            if op == "%" {
                let (Some(left), Some(right)) = (
                    n.child_by_field_name("left"),
                    n.child_by_field_name("right"),
                ) else {
                    return LocalVarKind::DynamicString;
                };
                let left = unwrap_py_parens(left);
                let right = unwrap_py_parens(right);
                let left_text = unquote(node_text(left, bytes));
                let rhs_static_or_ph = if right.kind() == "tuple" || right.kind() == "list" {
                    let mut rc = right.walk();
                    right
                        .named_children(&mut rc)
                        .all(|e| is_py_static_or_placeholder(e, bytes, vars))
                } else {
                    is_py_static_or_placeholder(right, bytes, vars)
                };
                if left.kind() == "string" && looks_like_sql_text(left_text) && !rhs_static_or_ph {
                    LocalVarKind::DynamicSql
                } else if rhs_static_or_ph && left.kind() == "string" {
                    LocalVarKind::StaticLiteral
                } else {
                    LocalVarKind::DynamicString
                }
            } else if op == "+" {
                let mut parts = Vec::new();
                flatten_py_plus(n, bytes, &mut parts);
                let mut static_text = String::new();
                let mut has_dynamic = false;
                for p in &parts {
                    if p.kind() == "string" {
                        let (st, interps) = split_py_fstring(*p, bytes);
                        if interps.is_empty() {
                            static_text.push_str(unquote(node_text(*p, bytes)));
                        } else {
                            static_text.push_str(&st);
                            if !interps
                                .iter()
                                .all(|e| is_py_static_or_placeholder(*e, bytes, vars))
                            {
                                has_dynamic = true;
                            }
                        }
                    } else if !is_py_static_or_placeholder(*p, bytes, vars) {
                        has_dynamic = true;
                    }
                }
                if !has_dynamic
                    && parts.iter().all(|p| {
                        matches!(
                            classify_py_expr(*p, bytes, vars),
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
            } else if is_placeholder_expr(node_text(n, bytes)) {
                LocalVarKind::PlaceholderOnly
            } else {
                LocalVarKind::DynamicString
            }
        }
        "call" => {
            if let Some(func) = n.child_by_field_name("function") {
                let callee = normalize_ws(node_text(func, bytes));
                if matches!(
                    callee.as_str(),
                    "bleach.clean"
                        | "nh3.clean"
                        | "escape"
                        | "html.escape"
                        | "markupsafe.escape"
                        | "django.utils.html.escape"
                ) {
                    return LocalVarKind::SanitizedHtml;
                }
                if func.kind() == "attribute"
                    && func
                        .child_by_field_name("attribute")
                        .is_some_and(|a| node_text(a, bytes) == "format")
                    && let Some(obj) = func.child_by_field_name("object")
                {
                    let obj = unwrap_py_parens(obj);
                    if obj.kind() == "string" && looks_like_sql_text(unquote(node_text(obj, bytes)))
                    {
                        let any_dynamic = n.child_by_field_name("arguments").is_some_and(|args| {
                            let mut ac = args.walk();
                            args.named_children(&mut ac).any(|a| {
                                let val = if a.kind() == "keyword_argument" {
                                    a.child_by_field_name("value").unwrap_or(a)
                                } else {
                                    a
                                };
                                !is_py_static_or_placeholder(val, bytes, vars)
                            })
                        });
                        return if any_dynamic {
                            LocalVarKind::DynamicSql
                        } else {
                            LocalVarKind::StaticLiteral
                        };
                    }
                }
            }
            if is_placeholder_expr(node_text(n, bytes)) {
                LocalVarKind::PlaceholderOnly
            } else {
                LocalVarKind::DynamicString
            }
        }
        "identifier" => {
            let name = node_text(n, bytes);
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

fn is_py_wildcard_origin(node: Node<'_>, bytes: &[u8]) -> bool {
    let n = unwrap_py_parens(node);
    match n.kind() {
        "string" => unquote(node_text(n, bytes)) == "*",
        "list" | "tuple" | "set" => {
            let mut cursor = n.walk();
            n.named_children(&mut cursor).any(|elem| {
                let e = unwrap_py_parens(elem);
                e.kind() == "string" && unquote(node_text(e, bytes)) == "*"
            })
        }
        _ => false,
    }
}

fn py_seq_contains_ci(node: Node<'_>, bytes: &[u8], target_lower: &str) -> bool {
    let n = unwrap_py_parens(node);
    if !matches!(n.kind(), "list" | "tuple" | "set") {
        return false;
    }
    let mut cursor = n.walk();
    n.named_children(&mut cursor).any(|elem| {
        let e = unwrap_py_parens(elem);
        e.kind() == "string" && unquote(node_text(e, bytes)).eq_ignore_ascii_case(target_lower)
    })
}

fn is_py_cors_wildcard_dict(dict: Node<'_>, bytes: &[u8]) -> bool {
    let mut has_origin = false;
    let mut has_creds = false;
    let mut cursor = dict.walk();
    for child in dict.named_children(&mut cursor) {
        if child.kind() != "pair" {
            continue;
        }
        let (Some(k), Some(v)) = (
            child.child_by_field_name("key"),
            child.child_by_field_name("value"),
        ) else {
            continue;
        };
        let key = unquote(node_text(k, bytes));
        let val = unwrap_py_parens(v);
        if matches!(key, "allow_origins" | "origins") && is_py_wildcard_origin(val, bytes) {
            has_origin = true;
        } else if matches!(key, "allow_credentials" | "supports_credentials")
            && val.kind() == "true"
        {
            has_creds = true;
        }
    }
    has_origin && has_creds
}

fn has_py_async_modifier(node: Node<'_>) -> bool {
    let mut cursor = node.walk();
    node.children(&mut cursor).any(|c| c.kind() == "async")
}

fn is_inside_py_comparison(node: Node<'_>) -> bool {
    let mut cur = node.parent();
    while let Some(n) = cur {
        if n.kind() == "comparison_operator" {
            return true;
        }
        if matches!(
            n.kind(),
            "expression_statement" | "assignment" | "return_statement" | "argument_list" | "call"
        ) {
            break;
        }
        cur = n.parent();
    }
    false
}

fn is_py_http_verify_callee(callee: &str, http_client_vars: &HashSet<String>) -> bool {
    let short = callee.rsplit('.').next().unwrap_or(callee);
    if matches!(short, "Client" | "AsyncClient" | "Session" | "PoolManager") {
        return true;
    }
    if callee.starts_with("requests.")
        || callee.starts_with("httpx.")
        || callee.starts_with("aiohttp.")
        || callee.starts_with("urllib3.")
        || callee.starts_with("session.")
        || callee.starts_with("client.")
        || callee.starts_with("http.")
    {
        return true;
    }
    let Some((recv, _method)) = callee.rsplit_once('.') else {
        return false;
    };
    if http_client_vars.contains(recv) {
        return true;
    }
    let recv_short = recv.rsplit('.').next().unwrap_or(recv);
    http_client_vars.contains(recv_short)
        || matches!(
            recv_short,
            "requests" | "httpx" | "aiohttp" | "urllib3" | "session" | "client" | "http"
        )
        || recv_short.ends_with("_session")
        || recv_short.ends_with("_client")
        || recv_short.ends_with("_http")
        || recv_short.ends_with("Session")
        || recv_short.ends_with("Client")
}

fn is_py_offload_callee(callee: &str) -> bool {
    callee == "asyncio.to_thread"
        || callee.ends_with(".to_thread")
        || callee == "run_in_executor"
        || callee.ends_with(".run_in_executor")
        || callee == "ThreadPoolExecutor"
        || callee.ends_with(".ThreadPoolExecutor")
}

fn is_py_auth_decorator(dec_text: &str) -> bool {
    let head = dec_text
        .trim()
        .trim_start_matches('@')
        .split('(')
        .next()
        .unwrap_or("")
        .trim();
    crate::lang::is_auth_guard_name(head)
}

fn count_py_param_auth_guards(fn_node: Node<'_>, bytes: &[u8]) -> u16 {
    let Some(params) = fn_node.child_by_field_name("parameters") else {
        return 0;
    };
    count_py_depends_auth_in_node(params, bytes)
}

fn count_py_depends_auth_in_node(root: Node<'_>, bytes: &[u8]) -> u16 {
    let mut count = 0u16;
    let mut cursor = root.walk();
    let mut stack = vec![root];
    while let Some(cur) = stack.pop() {
        if cur.kind() == "call"
            && let Some(func) = cur.child_by_field_name("function")
        {
            let callee = normalize_ws(node_text(func, bytes));
            let short = callee.rsplit('.').next().unwrap_or(&callee);
            if matches!(short, "Depends" | "Security")
                && let Some(args) = cur.child_by_field_name("arguments")
            {
                let mut ac = args.walk();
                let is_auth = args
                    .named_children(&mut ac)
                    .any(|a| crate::lang::is_auth_guard_name(node_text(a, bytes)));
                if is_auth {
                    count = count.saturating_add(1);
                }
            }
        }
        if cur.child_count() > 0 {
            for child in cur.named_children(&mut cursor) {
                stack.push(child);
            }
        }
    }
    count
}

fn check_py_security_call(
    call: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    ctx: &PyCtx,
    sem: &mut FileSemantics,
) {
    let Some(func) = call.child_by_field_name("function") else {
        return;
    };
    let callee = resolve_py_alias(&normalize_ws(node_text(func, bytes)), &ctx.import_aliases);
    let Some(args) = call.child_by_field_name("arguments") else {
        return;
    };

    // DebugArtifact
    if matches!(
        callee.as_str(),
        "breakpoint" | "pdb.set_trace" | "ipdb.set_trace" | "pudb.set_trace"
    ) {
        sem.primitives.push(make_primitive(
            PrimitiveKind::DebugArtifact,
            node_span(call),
            in_test,
            callee,
        ));
        return;
    }

    let mut ac = args.walk();
    let mut positional = Vec::new();
    let mut kwargs: Vec<(&str, Node<'_>)> = Vec::new();
    for arg in args.named_children(&mut ac) {
        if arg.kind() == "keyword_argument" {
            if let (Some(k), Some(v)) = (
                arg.child_by_field_name("name"),
                arg.child_by_field_name("value"),
            ) {
                kwargs.push((node_text(k, bytes), v));
            }
        } else {
            positional.push(arg);
        }
    }

    // APIRouter(dependencies=[Depends(...auth...)]) -> file-level auth guard
    if !in_test
        && (callee == "APIRouter" || callee.ends_with(".APIRouter"))
        && let Some((_, deps_node)) = kwargs.iter().find(|(k, _)| *k == "dependencies")
    {
        let auth_deps = count_py_depends_auth_in_node(*deps_node, bytes);
        sem.file_auth_guard_count = sem.file_auth_guard_count.saturating_add(auth_deps);
    }

    // UnsafeHtmlSink: mark_safe(expr) / Markup(expr)
    if !in_test
        && matches!(
            callee.as_str(),
            "mark_safe" | "Markup" | "markupsafe.Markup" | "django.utils.safestring.mark_safe"
        )
        && let Some(&arg) = positional.first()
        && !matches!(
            classify_py_expr(arg, bytes, &ctx.vars),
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

    // BlockingInAsync: time.sleep / requests.{get,post,put,patch,delete,head,request}
    if ctx.in_async
        && !in_test
        && matches!(
            callee.as_str(),
            "time.sleep"
                | "requests.get"
                | "requests.post"
                | "requests.put"
                | "requests.patch"
                | "requests.delete"
                | "requests.head"
                | "requests.request"
        )
    {
        sem.primitives.push(make_primitive(
            PrimitiveKind::BlockingInAsync,
            node_span(call),
            false,
            normalize_ws(node_text(call, bytes)),
        ));
    }

    // CommandInjection
    if matches!(callee.as_str(), "os.system" | "os.popen") {
        if let Some(&cmd) = positional.first()
            && !matches!(
                classify_py_expr(cmd, bytes, &ctx.vars),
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
    } else if matches!(
        callee.as_str(),
        "subprocess.run"
            | "subprocess.Popen"
            | "subprocess.call"
            | "subprocess.check_call"
            | "subprocess.check_output"
    ) {
        let shell_true = kwargs
            .iter()
            .any(|(k, v)| *k == "shell" && unwrap_py_parens(*v).kind() == "true");
        let cmd_arg = positional
            .first()
            .copied()
            .or_else(|| kwargs.iter().find(|(k, _)| *k == "args").map(|(_, v)| *v));
        if shell_true
            && let Some(cmd) = cmd_arg
            && !matches!(
                classify_py_expr(cmd, bytes, &ctx.vars),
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

    // SqlInterpolation
    let resolved_callee = resolve_py_alias(&callee, &ctx.import_aliases);
    let is_sql_sink = if func.kind() == "attribute" {
        func.child_by_field_name("attribute")
            .is_some_and(|a| is_sql_sink_method(node_text(a, bytes)))
            || matches!(resolved_callee.as_str(), "sqlalchemy.text" | "sa.text")
    } else {
        matches!(
            resolved_callee.as_str(),
            "text" | "sqlalchemy.text" | "sa.text"
        ) || callee == "text"
    };
    if is_sql_sink
        && let Some(&sql_arg) = positional.first()
        && matches!(
            classify_py_expr(sql_arg, bytes, &ctx.vars),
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

    // AuthBypass: jwt.decode
    if callee == "jwt.decode" || callee.ends_with(".jwt.decode") {
        let bypass = kwargs.iter().any(|(k, v)| {
            let val = unwrap_py_parens(*v);
            match *k {
                "verify" => val.kind() == "false",
                "algorithms" => py_seq_contains_ci(val, bytes, "none"),
                "options" if val.kind() == "dictionary" => {
                    let mut dc = val.walk();
                    val.named_children(&mut dc).any(|pair| {
                        pair.kind() == "pair"
                            && pair.child_by_field_name("key").is_some_and(|pk| {
                                unquote(node_text(pk, bytes)) == "verify_signature"
                            })
                            && pair
                                .child_by_field_name("value")
                                .is_some_and(|pv| unwrap_py_parens(pv).kind() == "false")
                    })
                }
                _ => false,
            }
        });
        if bypass {
            sem.primitives.push(make_primitive(
                PrimitiveKind::AuthBypass,
                node_span(call),
                in_test,
                normalize_ws(node_text(call, bytes)),
            ));
        }
    }

    // CorsWildcardCredentials in call kwargs
    let has_origin = kwargs.iter().any(|(k, v)| {
        matches!(*k, "allow_origins" | "origins") && is_py_wildcard_origin(*v, bytes)
    });
    let has_creds = kwargs.iter().any(|(k, v)| {
        matches!(*k, "allow_credentials" | "supports_credentials")
            && unwrap_py_parens(*v).kind() == "true"
    });
    if has_origin && has_creds {
        sem.primitives.push(make_primitive(
            PrimitiveKind::CorsWildcardCredentials,
            node_span(call),
            in_test,
            normalize_ws(node_text(call, bytes)),
        ));
    }
}
