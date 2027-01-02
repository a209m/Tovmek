use std::collections::{HashMap, HashSet};

use tree_sitter::{Node, Tree};

use crate::ir::{
    ApiParam, ApiSurface, ArithOpInfo, ConditionInfo, Export, FileSemantics, Import, ParamPassMode,
    PrimitiveKind, SelectionInfo, Symbol, SymbolKind, Visibility, fnv1a_64_str, fnv1a_64_tokens,
};
use crate::lang::{
    LocalVarKind, all_non_comment_named_children, collect_normalized_tokens,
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
    error_handler_count: u32,
    conditions: Vec<ConditionInfo>,
    arith_ops: Vec<ArithOpInfo>,
    selections: Vec<SelectionInfo>,
    consumed_selection_spans: HashSet<(usize, usize)>,
}

#[derive(Clone, Default)]
struct GoCtx {
    vars: HashMap<String, LocalVarKind>,
}

pub fn extract(bytes: &[u8], tree: &Tree, file_is_test: bool, sem: &mut FileSemantics) {
    let root = tree.root_node();
    collect_comments(root, bytes, file_is_test, sem);
    let mut ctx = GoCtx::default();
    seed_go_top_vars(root, bytes, &mut ctx.vars);

    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        match child.kind() {
            "import_declaration" => parse_import(child, bytes, sem),
            "function_declaration" => extract_function(child, bytes, file_is_test, None, &ctx, sem),
            "method_declaration" => {
                let owner = extract_receiver_type(child, bytes);
                extract_function(child, bytes, file_is_test, owner.as_deref(), &ctx, sem);
            }
            "type_declaration" => extract_type_decl(child, bytes, file_is_test, sem),
            "const_declaration" => extract_const_decl(child, bytes, file_is_test, sem),
            "var_declaration" => {
                let mut dummy = BodyStats::default();
                scan_node_for_stats(child, bytes, file_is_test, &mut dummy, &mut ctx, sem, 0);
            }
            _ => {}
        }
    }
}

fn collect_comments(root: Node<'_>, bytes: &[u8], file_is_test: bool, sem: &mut FileSemantics) {
    if std::str::from_utf8(bytes)
        .is_ok_and(|s| !s.contains("nolint") && !s.contains("lint:ignore") && !s.contains("nosec"))
    {
        return;
    }
    let mut cursor = root.walk();
    let mut stack = vec![root];
    while let Some(cur) = stack.pop() {
        if is_comment_kind(cur.kind()) {
            let text = node_text(cur, bytes);
            let body = super::comment_directive_body(text);
            if body.starts_with("nolint")
                || body.starts_with("lint:ignore")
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

fn parse_import(node: Node<'_>, bytes: &[u8], sem: &mut FileSemantics) {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        match child.kind() {
            "import_spec" => {
                if let Some(imp) = parse_import_spec(child, bytes) {
                    sem.imports.push(imp);
                }
            }
            "import_spec_list" => {
                let mut sc = child.walk();
                for spec in child.named_children(&mut sc) {
                    if spec.kind() == "import_spec"
                        && let Some(imp) = parse_import_spec(spec, bytes)
                    {
                        sem.imports.push(imp);
                    }
                }
            }
            _ => {}
        }
    }
}

fn parse_import_spec(spec: Node<'_>, bytes: &[u8]) -> Option<Import> {
    let path_node = spec.child_by_field_name("path")?;
    let source = unquote(node_text(path_node, bytes)).to_string();
    let names = spec
        .child_by_field_name("name")
        .map(|n| vec![node_text(n, bytes).to_string()])
        .unwrap_or_default();
    Some(Import {
        source,
        names,
        line: spec.start_position().row + 1,
    })
}

fn go_visibility(name: &str) -> Visibility {
    match name.chars().next() {
        Some(c) if c.is_ascii_uppercase() => Visibility::Public,
        _ => Visibility::Internal,
    }
}

fn extract_receiver_type(node: Node<'_>, bytes: &[u8]) -> Option<String> {
    let recv = node.child_by_field_name("receiver")?;
    let mut cursor = recv.walk();
    for param in recv.named_children(&mut cursor) {
        if param.kind() == "parameter_declaration"
            && let Some(ty) = param.child_by_field_name("type")
        {
            let raw = node_text(ty, bytes).trim().trim_start_matches('*');
            let base = raw.split('[').next().unwrap_or(raw).trim();
            if !base.is_empty() {
                return Some(base.to_string());
            }
        }
    }
    None
}

fn extract_function(
    node: Node<'_>,
    bytes: &[u8],
    file_is_test: bool,
    owner: Option<&str>,
    ctx: &GoCtx,
    sem: &mut FileSemantics,
) {
    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };
    let name = node_text(name_node, bytes).to_string();
    let is_test = file_is_test && (name.starts_with("Test") || name.starts_with("Benchmark"));
    let kind = if is_test {
        SymbolKind::Test
    } else if owner.is_some() {
        SymbolKind::Method
    } else {
        SymbolKind::Function
    };
    let qualified_name = match owner {
        Some(recv) => format!("{recv}::{name}"),
        None => name.clone(),
    };
    let vis = go_visibility(&name);
    let body = node.child_by_field_name("body");
    let signature = extract_signature(node, body, bytes);
    let mut stats = BodyStats::default();
    let (tokens, body_hash) = if let Some(b) = body {
        let mut fn_ctx = ctx.clone();
        scan_body_stats(
            b,
            bytes,
            is_test || file_is_test,
            &mut stats,
            &mut fn_ctx,
            sem,
        );
        let t = collect_normalized_tokens(b, bytes);
        let h = fnv1a_64_tokens(&t);
        (t, h)
    } else {
        (Vec::new(), fnv1a_64_str(""))
    };
    let span = node_span(node);
    let api_surface =
        (vis == Visibility::Public && !is_test).then(|| extract_callable_api_surface(node, bytes));
    if vis == Visibility::Public && owner.is_none() {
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
        auth_guard_count: 0,
        error_handler_count: stats.error_handler_count,
        conditions: stats.conditions,
        arith_ops: stats.arith_ops,
        selections: stats.selections,
        api_surface,
    });
}

fn extract_callable_api_surface(fn_node: Node<'_>, bytes: &[u8]) -> ApiSurface {
    let mut params = Vec::new();
    if let Some(recv) = fn_node.child_by_field_name("receiver") {
        let mut cursor = recv.walk();
        for param in recv.named_children(&mut cursor) {
            if param.kind() == "parameter_declaration"
                && let Some(ty) = param.child_by_field_name("type")
            {
                let recv_ty = expr::comment_free_text(ty, bytes);
                if !recv_ty.is_empty() {
                    params.push(ApiParam {
                        name: "$receiver".to_string(),
                        optional: false,
                        type_text: recv_ty,
                        object_props: Vec::new(),
                        object_rest_hash: None,
                        pass_mode: ParamPassMode::Positional,
                    });
                    break;
                }
            }
        }
    }
    if let Some(fp) = fn_node.child_by_field_name("parameters") {
        let mut cursor = fp.walk();
        for child in fp.named_children(&mut cursor) {
            match child.kind() {
                "parameter_declaration" => {
                    let type_text = child
                        .child_by_field_name("type")
                        .map(|n| expr::comment_free_text(n, bytes))
                        .unwrap_or_default();
                    let mut nc = child.walk();
                    let names: Vec<_> = child
                        .children_by_field_name("name", &mut nc)
                        .map(|n| expr::comment_free_text(n, bytes))
                        .collect();
                    if names.is_empty() {
                        params.push(ApiParam {
                            name: String::new(),
                            optional: false,
                            type_text,
                            object_props: Vec::new(),
                            object_rest_hash: None,
                            pass_mode: ParamPassMode::Positional,
                        });
                    } else {
                        for name in names {
                            params.push(ApiParam {
                                name,
                                optional: false,
                                type_text: type_text.clone(),
                                object_props: Vec::new(),
                                object_rest_hash: None,
                                pass_mode: ParamPassMode::Positional,
                            });
                        }
                    }
                }
                "variadic_parameter_declaration" => {
                    let name = child
                        .child_by_field_name("name")
                        .map(|n| expr::comment_free_text(n, bytes))
                        .unwrap_or_default();
                    let raw_ty = child
                        .child_by_field_name("type")
                        .map(|n| expr::comment_free_text(n, bytes))
                        .unwrap_or_default();
                    let type_text = if raw_ty.starts_with("...") {
                        raw_ty
                    } else {
                        format!("...{raw_ty}")
                    };
                    params.push(ApiParam {
                        name,
                        optional: true,
                        type_text,
                        object_props: Vec::new(),
                        object_rest_hash: None,
                        pass_mode: ParamPassMode::Positional,
                    });
                }
                _ => {}
            }
        }
    }
    let return_type = fn_node
        .child_by_field_name("result")
        .map(|n| expr::comment_free_text(n, bytes))
        .filter(|s| !s.is_empty());
    let type_params = fn_node
        .child_by_field_name("type_parameters")
        .map(|n| expr::comment_free_text(n, bytes))
        .filter(|s| !s.is_empty());
    ApiSurface::Callable {
        params,
        return_type,
        return_object: None,
        type_params,
        is_async: false,
    }
}

fn extract_type_decl(node: Node<'_>, bytes: &[u8], file_is_test: bool, sem: &mut FileSemantics) {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() != "type_spec" {
            continue;
        }
        let Some(name_node) = child.child_by_field_name("name") else {
            continue;
        };
        let name = node_text(name_node, bytes).to_string();
        let vis = go_visibility(&name);
        let ty_node = child.child_by_field_name("type");
        let kind = match ty_node.map(|n| n.kind()) {
            Some("struct_type") => SymbolKind::Struct,
            Some("interface_type") => SymbolKind::Interface,
            _ => SymbolKind::TypeAlias,
        };
        let signature = normalize_ws(node_text(child, bytes));
        let tokens = collect_normalized_tokens(child, bytes);
        let body_hash = fnv1a_64_tokens(&tokens);
        let span = node_span(child);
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
            is_test: file_is_test,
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
}

fn extract_const_decl(node: Node<'_>, bytes: &[u8], file_is_test: bool, sem: &mut FileSemantics) {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() != "const_spec" {
            continue;
        }
        let mut nc = child.walk();
        for name_node in child.children_by_field_name("name", &mut nc) {
            let name = node_text(name_node, bytes).to_string();
            let vis = go_visibility(&name);
            let signature = normalize_ws(node_text(child, bytes));
            let tokens = collect_normalized_tokens(child, bytes);
            let body_hash = fnv1a_64_tokens(&tokens);
            let span = node_span(child);
            if vis == Visibility::Public {
                sem.exports.push(Export {
                    name: name.clone(),
                    line: span.start_line,
                });
            }
            sem.symbols.push(Symbol {
                name: name.clone(),
                qualified_name: name,
                kind: SymbolKind::Const,
                visibility: vis,
                is_test: file_is_test,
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
    }
}

fn scan_body_stats(
    body: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    stats: &mut BodyStats,
    ctx: &mut GoCtx,
    sem: &mut FileSemantics,
) {
    let mut cursor = body.walk();
    for child in body.named_children(&mut cursor) {
        scan_node_for_stats(child, bytes, in_test, stats, ctx, sem, 0);
    }
}

fn scan_node_for_stats(
    node: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    stats: &mut BodyStats,
    ctx: &mut GoCtx,
    sem: &mut FileSemantics,
    depth: usize,
) {
    if depth >= super::MAX_AST_DEPTH {
        return;
    }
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
        "short_var_declaration" => {
            record_go_assign(node, bytes, &mut ctx.vars);
            if !in_test && is_discard_call_assignment(node, bytes) {
                sem.primitives.push(make_primitive(
                    PrimitiveKind::EmptyErrorSwallow,
                    node_span(node),
                    false,
                    normalize_ws(node_text(node, bytes)),
                ));
            }
        }
        "var_spec" => {
            record_go_var_spec(node, bytes, &mut ctx.vars);
        }
        "keyed_element" => {
            if let (Some(k), Some(v)) = go_keyed_kv(node, bytes)
                && k == "InsecureSkipVerify"
                && unwrap_go_parens(v).kind() == "true"
            {
                sem.primitives.push(make_primitive(
                    PrimitiveKind::TlsVerificationDisabled,
                    node_span(node),
                    in_test,
                    normalize_ws(node_text(node, bytes)),
                ));
            }
        }
        "composite_literal" => {
            if is_go_cors_wildcard_composite(node, bytes) {
                sem.primitives.push(make_primitive(
                    PrimitiveKind::CorsWildcardCredentials,
                    node_span(node),
                    in_test,
                    normalize_ws(node_text(node, bytes)),
                ));
            }
        }
        "selector_expression" => {
            let sel = normalize_ws(node_text(node, bytes));
            if matches!(
                sel.as_str(),
                "jwt.SigningMethodNone" | "jwt.UnsafeAllowNoneSignatureType"
            ) {
                sem.primitives.push(make_primitive(
                    PrimitiveKind::AuthBypass,
                    node_span(node),
                    in_test,
                    sel,
                ));
            }
        }
        "func_literal" => {
            let saved = stats.conditions.len();
            let saved_arith = stats.arith_ops.len();
            let saved_sel = stats.selections.len();
            let saved_guards = stats.guard_count;
            let saved_err = stats.error_handler_count;
            let saved_assert = stats.assertion_count;
            let saved_weak_assert = stats.weak_assertion_count;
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
            stats.conditions.truncate(saved);
            stats.arith_ops.truncate(saved_arith);
            stats.selections.truncate(saved_sel);
            stats.guard_count = saved_guards;
            stats.error_handler_count = saved_err;
            stats.assertion_count = saved_assert;
            stats.weak_assertion_count = saved_weak_assert;
            return;
        }
        "for_statement" => {
            if let Some(body) = node.child_by_field_name("body") {
                let non_body: Vec<_> = all_non_comment_named_children(node)
                    .into_iter()
                    .filter(|c| c.id() != body.id())
                    .collect();
                let cond = if let Some(clause) = non_body.iter().find(|c| c.kind() == "for_clause")
                {
                    clause.child_by_field_name("condition")
                } else if non_body.len() == 1 && non_body[0].kind() != "range_clause" {
                    Some(non_body[0])
                } else {
                    None
                };
                if let Some(cond) = cond {
                    stats
                        .conditions
                        .push(extract_condition_info(node, cond, body, None, false, bytes));
                }
            }
        }
        "if_statement" => {
            let cond = node.child_by_field_name("condition");
            let cons = node.child_by_field_name("consequence");
            if let Some(c) = cons {
                let falsy = cond
                    .is_some_and(|cd| super::is_statically_falsy_condition(node_text(cd, bytes)));
                let is_guard = !falsy && block_ends_with_exit(c, bytes);
                if is_guard {
                    stats.guard_count += 1;
                }
                if let Some(cd) = cond {
                    let alt = node.child_by_field_name("alternative");
                    stats
                        .conditions
                        .push(extract_condition_info(node, cd, c, alt, is_guard, bytes));
                }
                if cond.is_some_and(|cd| is_err_not_nil(cd, bytes)) {
                    let empty = first_non_comment_named_child(c).is_none();
                    let commented = has_comment_inside(c)
                        || has_comment_in_range(node, c.start_byte(), c.end_byte());
                    if empty && !commented {
                        sem.primitives.push(make_primitive(
                            PrimitiveKind::EmptyErrorSwallow,
                            node_span(node),
                            in_test,
                            "empty if err != nil block",
                        ));
                    } else if !empty {
                        stats.error_handler_count += 1;
                    }
                }
            }
        }
        "return_statement" => {
            if !in_test {
                let children = all_non_comment_named_children(node);
                if children.len() == 1 {
                    let arg = if children[0].kind() == "expression_list" {
                        let list = all_non_comment_named_children(children[0]);
                        if list.len() == 1 { Some(list[0]) } else { None }
                    } else {
                        Some(children[0])
                    };
                    if let Some(arg) = arg
                        && let Some(cond) = extract_return_condition_info(node, arg, bytes)
                    {
                        stats.conditions.push(cond);
                    }
                }
            }
        }
        "assignment_statement" => {
            record_go_assign(node, bytes, &mut ctx.vars);
            if let (Some(left), Some(right)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) {
                let lhs = if left.kind() == "expression_list" {
                    left.named_child(0).unwrap_or(left)
                } else {
                    left
                };
                let rhs = if right.kind() == "expression_list" {
                    right.named_child(0).unwrap_or(right)
                } else {
                    right
                };
                if lhs.kind() == "selector_expression"
                    && lhs
                        .child_by_field_name("field")
                        .is_some_and(|f| node_text(f, bytes).trim() == "InsecureSkipVerify")
                    && unwrap_go_parens(rhs).kind() == "true"
                {
                    sem.primitives.push(make_primitive(
                        PrimitiveKind::TlsVerificationDisabled,
                        node_span(node),
                        in_test,
                        normalize_ws(node_text(node, bytes)),
                    ));
                }
            }
            if is_discard_err_assignment(node, bytes)
                || (!in_test && is_discard_call_assignment(node, bytes))
            {
                sem.primitives.push(make_primitive(
                    PrimitiveKind::EmptyErrorSwallow,
                    node_span(node),
                    in_test,
                    normalize_ws(node_text(node, bytes)),
                ));
            }
        }
        "call_expression" => {
            check_go_security_call(node, bytes, in_test, ctx, sem);
            if let Some(func) = node.child_by_field_name("function") {
                let callee = normalize_ws(node_text(func, bytes));
                if matches!(
                    callee.as_str(),
                    "t.Error" | "t.Errorf" | "t.Fatal" | "t.Fatalf" | "t.Fail" | "t.FailNow"
                ) || callee.starts_with("assert.")
                    || callee.starts_with("require.")
                {
                    stats.assertion_count += 1;
                    if is_weak_go_assertion(&callee, node, bytes) {
                        stats.weak_assertion_count += 1;
                    }
                }
                if matches!(callee.as_str(), "t.Skip" | "t.Skipf" | "t.SkipNow") {
                    sem.primitives.push(make_primitive(
                        PrimitiveKind::SkippedTest,
                        node_span(node),
                        true,
                        callee,
                    ));
                } else if callee == "panic"
                    && let Some(args) = node.child_by_field_name("arguments")
                    && is_stub_message(node_text(args, bytes))
                {
                    sem.primitives.push(make_primitive(
                        PrimitiveKind::ProdStub,
                        node_span(node),
                        in_test,
                        normalize_ws(node_text(node, bytes)),
                    ));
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

fn is_weak_go_assertion(callee: &str, call: Node<'_>, bytes: &[u8]) -> bool {
    let Some(args_node) = call.child_by_field_name("arguments") else {
        return false;
    };
    let args = all_non_comment_named_children(args_node);
    match callee {
        "assert.NotNil" | "require.NotNil" => true,
        "assert.True" | "require.True" => {
            let val = if args.len() >= 2 {
                Some(args[1])
            } else {
                args.first().copied()
            };
            val.is_some_and(|v| unwrap_go_parens(v).kind() == "true")
        }
        "assert.Equal" | "require.Equal" => {
            if args.len() < 3 {
                return false;
            }
            let a = unwrap_go_parens(args[1]);
            let b = unwrap_go_parens(args[2]);
            let is_comparable = matches!(
                a.kind(),
                "identifier"
                    | "selector_expression"
                    | "int_literal"
                    | "float_literal"
                    | "interpreted_string_literal"
                    | "raw_string_literal"
                    | "rune_literal"
                    | "true"
                    | "false"
                    | "nil"
            );
            if !is_comparable || a.kind() != b.kind() {
                return false;
            }
            let at = expr::comment_free_text(a, bytes);
            !at.is_empty() && at == expr::comment_free_text(b, bytes)
        }
        _ => false,
    }
}

fn block_ends_with_exit(block: Node<'_>, bytes: &[u8]) -> bool {
    let stmts = all_non_comment_named_children(block);
    let Some(last) = stmts.last() else {
        return false;
    };
    let stmt = if last.kind() == "statement_list" {
        let inner = all_non_comment_named_children(*last);
        let Some(inner_last) = inner.last() else {
            return false;
        };
        *inner_last
    } else {
        *last
    };
    match stmt.kind() {
        "return_statement" => true,
        "expression_statement" => stmt.named_child(0).is_some_and(|e| {
            e.kind() == "call_expression"
                && e.child_by_field_name("function")
                    .is_some_and(|f| node_text(f, bytes) == "panic")
        }),
        _ => false,
    }
}

fn is_err_not_nil(cond: Node<'_>, bytes: &[u8]) -> bool {
    if cond.kind() != "binary_expression" {
        return false;
    }
    let Some(op) = cond.child_by_field_name("operator") else {
        return false;
    };
    if node_text(op, bytes) != "!=" {
        return false;
    }
    let (Some(left), Some(right)) = (
        cond.child_by_field_name("left"),
        cond.child_by_field_name("right"),
    ) else {
        return false;
    };
    let lt = node_text(left, bytes).trim();
    let rt = node_text(right, bytes).trim();
    (rt == "nil" && (lt == "err" || lt.ends_with("Err")))
        || (lt == "nil" && (rt == "err" || rt.ends_with("Err")))
}

fn is_discard_err_assignment(node: Node<'_>, bytes: &[u8]) -> bool {
    let (Some(left), Some(right)) = (
        node.child_by_field_name("left"),
        node.child_by_field_name("right"),
    ) else {
        return false;
    };
    let lt = normalize_ws(node_text(left, bytes));
    let rt = normalize_ws(node_text(right, bytes));
    lt == "_" && (rt == "err" || rt.ends_with("Err"))
}

fn is_discard_call_assignment(node: Node<'_>, bytes: &[u8]) -> bool {
    let (Some(left), Some(right)) = (
        node.child_by_field_name("left"),
        node.child_by_field_name("right"),
    ) else {
        return false;
    };
    let mut lc = left.walk();
    let lhs: Vec<Node<'_>> = if left.kind() == "expression_list" {
        left.named_children(&mut lc).collect()
    } else {
        vec![left]
    };
    let mut rc = right.walk();
    let rhs: Vec<Node<'_>> = if right.kind() == "expression_list" {
        right.named_children(&mut rc).collect()
    } else {
        vec![right]
    };
    if lhs.is_empty() || rhs.len() != 1 || rhs[0].kind() != "call_expression" {
        return false;
    }
    let discards_last = lhs
        .last()
        .is_some_and(|n| n.kind() == "identifier" && node_text(*n, bytes).trim() == "_");
    if !discards_last {
        return false;
    }
    if let Some(func) = rhs[0].child_by_field_name("function") {
        let callee = normalize_ws(node_text(func, bytes));
        if callee.starts_with("fmt.Print")
            || callee.starts_with("fmt.Fprint")
            || callee.starts_with("log.Print")
        {
            return false;
        }
    }
    true
}

fn unquote(s: &str) -> &str {
    s.trim().trim_matches(|c| matches!(c, '"' | '`'))
}

fn unwrap_go_parens<'a>(mut node: Node<'a>) -> Node<'a> {
    while matches!(node.kind(), "parenthesized_expression" | "literal_element") {
        let Some(inner) = node.named_child(0) else {
            break;
        };
        node = inner;
    }
    node
}

fn is_go_string_lit(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "interpreted_string_literal" | "raw_string_literal"
    )
}

fn seed_go_top_vars(root: Node<'_>, bytes: &[u8], vars: &mut HashMap<String, LocalVarKind>) {
    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        match child.kind() {
            "const_declaration" | "var_declaration" => {
                let mut sc = child.walk();
                for spec in child.named_children(&mut sc) {
                    if matches!(spec.kind(), "const_spec" | "var_spec") {
                        record_go_var_spec(spec, bytes, vars);
                    }
                }
            }
            _ => {}
        }
    }
}

fn record_go_var_spec(spec: Node<'_>, bytes: &[u8], vars: &mut HashMap<String, LocalVarKind>) {
    let mut nc = spec.walk();
    let names: Vec<Node<'_>> = spec.children_by_field_name("name", &mut nc).collect();
    let Some(val_list) = spec.child_by_field_name("value") else {
        return;
    };
    let vals: Vec<Node<'_>> = if val_list.kind() == "expression_list" {
        let mut vc = val_list.walk();
        val_list.named_children(&mut vc).collect()
    } else {
        vec![val_list]
    };
    for (name_node, val_node) in names.into_iter().zip(vals) {
        let name = node_text(name_node, bytes).trim().to_string();
        if name != "_" {
            let kind = classify_go_expr(val_node, bytes, vars);
            vars.insert(name, kind);
        }
    }
}

fn record_go_assign(node: Node<'_>, bytes: &[u8], vars: &mut HashMap<String, LocalVarKind>) {
    let (Some(left), Some(right)) = (
        node.child_by_field_name("left"),
        node.child_by_field_name("right"),
    ) else {
        return;
    };
    let mut lc = left.walk();
    let lhs: Vec<Node<'_>> = if left.kind() == "expression_list" {
        left.named_children(&mut lc).collect()
    } else {
        vec![left]
    };
    let mut rc = right.walk();
    let rhs: Vec<Node<'_>> = if right.kind() == "expression_list" {
        right.named_children(&mut rc).collect()
    } else {
        vec![right]
    };
    for (l, r) in lhs.into_iter().zip(rhs) {
        if l.kind() == "identifier" {
            let name = node_text(l, bytes).trim().to_string();
            if name != "_" {
                let kind = classify_go_expr(r, bytes, vars);
                vars.insert(name, kind);
            }
        }
    }
}

fn is_go_static_or_placeholder(
    node: Node<'_>,
    bytes: &[u8],
    vars: &HashMap<String, LocalVarKind>,
) -> bool {
    let n = unwrap_go_parens(node);
    match classify_go_expr(n, bytes, vars) {
        LocalVarKind::StaticLiteral | LocalVarKind::PlaceholderOnly => true,
        _ => is_placeholder_expr(node_text(n, bytes)),
    }
}

fn flatten_go_plus<'a>(node: Node<'a>, bytes: &'a [u8], out: &mut Vec<Node<'a>>) -> bool {
    let n = unwrap_go_parens(node);
    if n.kind() == "binary_expression"
        && n.child_by_field_name("operator")
            .is_some_and(|op| node_text(op, bytes).trim() == "+")
        && let (Some(l), Some(r)) = (
            n.child_by_field_name("left"),
            n.child_by_field_name("right"),
        )
    {
        flatten_go_plus(l, bytes, out);
        flatten_go_plus(r, bytes, out);
        return true;
    }
    out.push(n);
    false
}

fn classify_go_expr(
    node: Node<'_>,
    bytes: &[u8],
    vars: &HashMap<String, LocalVarKind>,
) -> LocalVarKind {
    let n = unwrap_go_parens(node);
    match n.kind() {
        "interpreted_string_literal"
        | "raw_string_literal"
        | "int_literal"
        | "float_literal"
        | "true"
        | "false"
        | "nil" => LocalVarKind::StaticLiteral,
        "binary_expression" => {
            let mut parts = Vec::new();
            if flatten_go_plus(n, bytes, &mut parts) {
                let mut static_text = String::new();
                let mut has_dynamic = false;
                for p in &parts {
                    if is_go_string_lit(*p) {
                        static_text.push_str(unquote(node_text(*p, bytes)));
                    } else if !is_go_static_or_placeholder(*p, bytes, vars) {
                        has_dynamic = true;
                    }
                }
                if !has_dynamic
                    && parts.iter().all(|p| {
                        matches!(
                            classify_go_expr(*p, bytes, vars),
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
                if callee.contains("bluemonday")
                    || callee.ends_with(".Sanitize")
                    || callee.ends_with(".SanitizeBytes")
                    || matches!(
                        callee.as_str(),
                        "html.EscapeString" | "template.HTMLEscapeString"
                    )
                {
                    return LocalVarKind::SanitizedHtml;
                }
                if callee == "fmt.Sprintf"
                    && let Some(args) = n.child_by_field_name("arguments")
                {
                    let mut ac = args.walk();
                    let arg_list: Vec<Node<'_>> = args.named_children(&mut ac).collect();
                    if let Some(&fmt) = arg_list.first()
                        && is_go_string_lit(unwrap_go_parens(fmt))
                        && looks_like_sql_text(unquote(node_text(fmt, bytes)))
                    {
                        let any_dynamic = arg_list
                            .iter()
                            .skip(1)
                            .any(|a| !is_go_static_or_placeholder(*a, bytes, vars));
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

fn go_keyed_kv<'a>(elem: Node<'a>, bytes: &'a [u8]) -> (Option<&'a str>, Option<Node<'a>>) {
    let key_node = elem
        .child_by_field_name("key")
        .or_else(|| elem.named_child(0));
    let val_node = elem
        .child_by_field_name("value")
        .or_else(|| elem.named_child(1));
    let key = key_node.map(|k| node_text(unwrap_go_parens(k), bytes).trim());
    (key, val_node)
}

fn go_slice_has_star(node: Node<'_>, bytes: &[u8]) -> bool {
    let n = unwrap_go_parens(node);
    if n.kind() != "composite_literal" {
        return false;
    }
    let Some(body) = n.child_by_field_name("body") else {
        return false;
    };
    let mut cursor = body.walk();
    body.named_children(&mut cursor).any(|elem| {
        let e = unwrap_go_parens(elem);
        is_go_string_lit(e) && unquote(node_text(e, bytes)) == "*"
    })
}

fn is_go_cors_wildcard_composite(comp: Node<'_>, bytes: &[u8]) -> bool {
    let Some(body) = comp.child_by_field_name("body") else {
        return false;
    };
    let mut has_origin = false;
    let mut has_creds = false;
    let mut cursor = body.walk();
    for elem in body.named_children(&mut cursor) {
        if elem.kind() != "keyed_element" {
            continue;
        }
        let (Some(key), Some(val)) = go_keyed_kv(elem, bytes) else {
            continue;
        };
        let v = unwrap_go_parens(val);
        match key {
            "AllowAllOrigins" if v.kind() == "true" => has_origin = true,
            "AllowedOrigins" if go_slice_has_star(v, bytes) => has_origin = true,
            "AllowOrigins"
                if (is_go_string_lit(v) && unquote(node_text(v, bytes)) == "*")
                    || go_slice_has_star(v, bytes) =>
            {
                has_origin = true;
            }
            "AllowCredentials" if v.kind() == "true" => has_creds = true,
            _ => {}
        }
    }
    has_origin && has_creds
}

fn check_go_security_call(
    call: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    ctx: &GoCtx,
    sem: &mut FileSemantics,
) {
    let Some(func) = call.child_by_field_name("function") else {
        return;
    };
    let Some(args) = call.child_by_field_name("arguments") else {
        return;
    };
    let mut ac = args.walk();
    let arg_list: Vec<Node<'_>> = args.named_children(&mut ac).collect();
    let callee = normalize_ws(node_text(func, bytes));

    // CommandInjection: exec.Command / exec.CommandContext
    if matches!(callee.as_str(), "exec.Command" | "exec.CommandContext") {
        let base = if callee == "exec.CommandContext" {
            1
        } else {
            0
        };
        if let (Some(&shell_n), Some(&flag_n), Some(&cmd_n)) = (
            arg_list.get(base),
            arg_list.get(base + 1),
            arg_list.get(base + 2),
        ) {
            let shell = unquote(node_text(unwrap_go_parens(shell_n), bytes));
            let flag = unquote(node_text(unwrap_go_parens(flag_n), bytes));
            let is_shell = matches!(
                shell,
                "sh" | "bash" | "/bin/sh" | "/bin/bash" | "cmd" | "cmd.exe"
            );
            let is_flag = matches!(flag, "-c" | "/c" | "/C");
            if is_shell
                && is_flag
                && !matches!(
                    classify_go_expr(cmd_n, bytes, &ctx.vars),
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
    }

    // UnsafeHtmlSink: template.HTML / template.JS / template.HTMLAttr
    if !in_test
        && matches!(
            callee.as_str(),
            "template.HTML" | "template.JS" | "template.HTMLAttr"
        )
        && let Some(&arg) = arg_list.first()
        && !matches!(
            classify_go_expr(arg, bytes, &ctx.vars),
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

    // SqlInterpolation
    if func.kind() == "selector_expression"
        && let Some(field) = func.child_by_field_name("field")
    {
        let method = node_text(field, bytes).trim();
        if is_sql_sink_method(method) {
            let sql_idx = if matches!(method, "QueryContext" | "ExecContext" | "QueryRowContext") {
                1
            } else {
                0
            };
            if let Some(&sql_arg) = arg_list.get(sql_idx)
                && matches!(
                    classify_go_expr(sql_arg, bytes, &ctx.vars),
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
    }
}
