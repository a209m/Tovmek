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
struct JavaCtx {
    vars: HashMap<String, LocalVarKind>,
    class_auth_guards: u16,
}

pub fn extract(bytes: &[u8], tree: &Tree, file_is_test: bool, sem: &mut FileSemantics) {
    let root = tree.root_node();
    collect_comments(root, bytes, file_is_test, sem);
    let mut ctx = JavaCtx::default();
    walk_declarations(root, bytes, file_is_test, false, None, &mut ctx, sem);
}

fn collect_comments(root: Node<'_>, bytes: &[u8], file_is_test: bool, sem: &mut FileSemantics) {
    if !super::contains_ascii_ci(bytes, b"checkstyle:off")
        && !super::contains_ascii_ci(bytes, b"nopmd")
        && !super::contains_ascii_ci(bytes, b"nosonar")
        && !super::contains_ascii_ci(bytes, b"noinspection")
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
                if ["checkstyle:off", "nopmd", "nosonar", "noinspection"]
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

fn walk_declarations(
    container: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    in_interface: bool,
    owner: Option<&str>,
    ctx: &mut JavaCtx,
    sem: &mut FileSemantics,
) {
    let mut cursor = container.walk();
    for child in container.named_children(&mut cursor) {
        match child.kind() {
            "import_declaration" => {
                let src = normalize_ws(node_text(child, bytes))
                    .trim_start_matches("import")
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
            "field_declaration" => {
                let mut fc = child.walk();
                for ch in child.named_children(&mut fc) {
                    if ch.kind() == "variable_declarator" {
                        record_java_var_decl(ch, bytes, &mut ctx.vars);
                        if let Some(val) = ch.child_by_field_name("value") {
                            let mut dummy = BodyStats::default();
                            scan_node_for_stats(val, bytes, in_test, &mut dummy, ctx, sem, 0);
                        }
                    }
                }
            }
            "class_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "record_declaration"
            | "annotation_type_declaration" => {
                extract_type_decl(child, bytes, in_test, owner, ctx, sem);
            }
            "method_declaration"
            | "constructor_declaration"
            | "compact_constructor_declaration" => {
                let mut fn_ctx = ctx.clone();
                extract_method(child, bytes, in_test, in_interface, owner, &mut fn_ctx, sem);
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
    ctx: &JavaCtx,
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
        "interface_declaration" | "annotation_type_declaration" => SymbolKind::Interface,
        "enum_declaration" => SymbolKind::Enum,
        _ => SymbolKind::Class,
    };
    let mods = parse_modifiers(node, bytes, false, in_test, sem);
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
        auth_guard_count: mods.auth_guards,
        error_handler_count: 0,
        conditions: Vec::new(),
        arith_ops: Vec::new(),
        selections: Vec::new(),
        api_surface: None,
    });
    if let Some(b) = body {
        let mut class_ctx = ctx.clone();
        if !in_test {
            class_ctx.class_auth_guards =
                class_ctx.class_auth_guards.saturating_add(mods.auth_guards);
        }
        // Enum body has `enum_body_declarations` nested inside.
        let mut bc = b.walk();
        for ch in b.named_children(&mut bc) {
            if ch.kind() == "enum_body_declarations" {
                walk_declarations(
                    ch,
                    bytes,
                    in_test,
                    is_iface,
                    Some(&qualified_name),
                    &mut class_ctx,
                    sem,
                );
            }
        }
        walk_declarations(
            b,
            bytes,
            in_test,
            is_iface,
            Some(&qualified_name),
            &mut class_ctx,
            sem,
        );
    }
}

fn extract_method(
    node: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    in_interface: bool,
    owner: Option<&str>,
    ctx: &mut JavaCtx,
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
    let mods = parse_modifiers(node, bytes, in_interface, in_test, sem);
    let is_test_method = mods.is_test || (in_test && name.starts_with("test"));
    let auth_guards = if !in_test && !is_test_method {
        ctx.class_auth_guards.saturating_add(mods.auth_guards)
    } else {
        0
    };
    let kind = if is_test_method {
        SymbolKind::Test
    } else {
        SymbolKind::Method
    };
    let body = node.child_by_field_name("body");
    if name == "checkServerTrusted"
        && let Some(b) = body
        && first_non_comment_named_child(b).is_none()
    {
        sem.primitives.push(make_primitive(
            PrimitiveKind::TlsVerificationDisabled,
            node_span(node),
            in_test || is_test_method,
            "empty checkServerTrusted",
        ));
    }
    let signature = extract_signature(node, body, bytes);
    let mut stats = BodyStats::default();
    let (tokens, body_hash) = if let Some(b) = body {
        check_java_cors_block(b, bytes, in_test || is_test_method, sem);
        scan_body_stats(b, bytes, in_test || is_test_method, &mut stats, ctx, sem, 0);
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
        auth_guard_count: auth_guards,
        error_handler_count: stats.error_handler_count,
        conditions: stats.conditions,
        arith_ops: stats.arith_ops,
        selections: stats.selections,
        api_surface: None,
    });
}

struct ModInfo {
    vis: Visibility,
    is_test: bool,
    auth_guards: u16,
}

fn parse_modifiers(
    node: Node<'_>,
    bytes: &[u8],
    in_interface: bool,
    in_test: bool,
    sem: &mut FileSemantics,
) -> ModInfo {
    let mut vis = if in_interface {
        Visibility::Public
    } else {
        Visibility::Internal
    };
    let mut is_test = false;
    let mut auth_guards = 0u16;
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.kind() != "modifiers" {
            continue;
        }
        let mut mc = child.walk();
        for m in child.children(&mut mc) {
            match m.kind() {
                "public" => vis = Visibility::Public,
                "protected" => vis = Visibility::Internal,
                "private" => vis = Visibility::Private,
                "marker_annotation" | "annotation" => {
                    let ann = normalize_ws(node_text(m, bytes));
                    let ann_name = m
                        .child_by_field_name("name")
                        .map(|n| node_text(n, bytes))
                        .unwrap_or("");
                    let short = ann_name.rsplit('.').next().unwrap_or(ann_name);
                    if matches!(short, "Test" | "ParameterizedTest" | "RepeatedTest") {
                        is_test = true;
                    } else if crate::lang::is_auth_guard_name(short) {
                        auth_guards = auth_guards.saturating_add(1);
                    } else if matches!(short, "Disabled" | "Ignore") {
                        sem.primitives.push(make_primitive(
                            PrimitiveKind::SkippedTest,
                            node_span(m),
                            true,
                            ann,
                        ));
                    } else if short == "SuppressWarnings" {
                        sem.primitives.push(make_primitive(
                            PrimitiveKind::LintSuppression,
                            node_span(m),
                            in_test || is_test,
                            ann,
                        ));
                    } else if short == "AllowAnonymous" {
                        sem.primitives.push(make_primitive(
                            PrimitiveKind::AuthBypass,
                            node_span(m),
                            in_test || is_test,
                            ann,
                        ));
                    } else if short == "CrossOrigin" && is_java_cross_origin_wildcard_creds(&ann) {
                        sem.primitives.push(make_primitive(
                            PrimitiveKind::CorsWildcardCredentials,
                            node_span(m),
                            in_test || is_test,
                            ann,
                        ));
                    }
                }
                _ => {}
            }
        }
    }
    ModInfo {
        vis,
        is_test,
        auth_guards,
    }
}

fn scan_body_stats(
    body: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    stats: &mut BodyStats,
    ctx: &mut JavaCtx,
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
    ctx: &mut JavaCtx,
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
        k if matches!(k, "lambda_expression" | "class_declaration")
            || (k == "class_body"
                && node
                    .parent()
                    .is_some_and(|p| p.kind() == "object_creation_expression")) =>
        {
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
        "variable_declarator" => {
            record_java_var_decl(node, bytes, &mut ctx.vars);
        }
        "assignment_expression" => {
            record_java_assign(node, bytes, &mut ctx.vars);
        }
        "block" => {
            // Check nested blocks (e.g. if/try) without double-checking method root body.
            if node.parent().is_none_or(|p| {
                !matches!(p.kind(), "method_declaration" | "constructor_declaration")
            }) {
                check_java_cors_block(node, bytes, in_test, sem);
            }
        }
        "method_declaration" => {
            if node
                .child_by_field_name("name")
                .is_some_and(|n| node_text(n, bytes) == "checkServerTrusted")
                && node
                    .child_by_field_name("body")
                    .is_some_and(|b| first_non_comment_named_child(b).is_none())
            {
                sem.primitives.push(make_primitive(
                    PrimitiveKind::TlsVerificationDisabled,
                    node_span(node),
                    in_test,
                    "empty checkServerTrusted",
                ));
            }
        }
        "field_access" => {
            let txt = normalize_ws(node_text(node, bytes));
            if txt == "NoopHostnameVerifier.INSTANCE"
                || txt.ends_with(".NoopHostnameVerifier.INSTANCE")
            {
                sem.primitives.push(make_primitive(
                    PrimitiveKind::TlsVerificationDisabled,
                    node_span(node),
                    in_test,
                    txt,
                ));
            }
        }
        "method_reference" => {
            let txt = normalize_ws(node_text(node, bytes));
            if txt.contains("NoopHostnameVerifier") || txt.contains("TrustAll") {
                sem.primitives.push(make_primitive(
                    PrimitiveKind::TlsVerificationDisabled,
                    node_span(node),
                    in_test,
                    txt,
                ));
            }
        }
        "object_creation_expression" => {
            check_java_new_expr(node, bytes, in_test, ctx, sem);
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
        "ternary_expression" => {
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
            if text.contains("NotImplementedException")
                || (text.contains("UnsupportedOperationException")
                    && (is_stub_message(text)
                        || normalize_ws(text).contains("UnsupportedOperationException()")))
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
        "assert_statement" => {
            stats.assertion_count += 1;
            if let Some(expr) = node.named_child(0)
                && node_text(expr, bytes)
                    .trim()
                    .trim_matches(|c| c == '(' || c == ')')
                    .trim()
                    == "true"
            {
                stats.weak_assertion_count += 1;
            }
        }
        "method_invocation" => {
            check_java_security_call(node, bytes, in_test, ctx, sem);
            if let Some(name_node) = node.child_by_field_name("name") {
                let name = node_text(name_node, bytes);
                if name.starts_with("assert") || name == "verify" || name == "fail" {
                    stats.assertion_count += 1;
                    if name == "assertTrue" && first_arg_is_true(node, bytes) {
                        stats.weak_assertion_count += 1;
                    }
                }
            }
        }
        "annotation" | "marker_annotation" => {
            let ann_name = node
                .child_by_field_name("name")
                .map(|n| node_text(n, bytes))
                .unwrap_or("");
            let short = ann_name.rsplit('.').next().unwrap_or(ann_name);
            let ann = normalize_ws(node_text(node, bytes));
            if short == "SuppressWarnings" {
                sem.primitives.push(make_primitive(
                    PrimitiveKind::LintSuppression,
                    node_span(node),
                    in_test,
                    ann,
                ));
            } else if short == "AllowAnonymous"
                && !node.parent().is_some_and(|p| p.kind() == "modifiers")
            {
                sem.primitives.push(make_primitive(
                    PrimitiveKind::AuthBypass,
                    node_span(node),
                    in_test,
                    ann,
                ));
            } else if short == "CrossOrigin"
                && !node.parent().is_some_and(|p| p.kind() == "modifiers")
                && is_java_cross_origin_wildcard_creds(&ann)
            {
                sem.primitives.push(make_primitive(
                    PrimitiveKind::CorsWildcardCredentials,
                    node_span(node),
                    in_test,
                    ann,
                ));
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
    let Some(first) = args.named_child(0) else {
        return false;
    };
    node_text(first, bytes)
        .trim()
        .trim_matches(|c| c == '(' || c == ')')
        .trim()
        == "true"
}

fn unquote_java(s: &str) -> &str {
    s.trim().trim_matches('"')
}

fn unwrap_java_parens<'a>(mut node: Node<'a>) -> Node<'a> {
    while node.kind() == "parenthesized_expression" {
        let Some(inner) = node.named_child(0) else {
            break;
        };
        node = inner;
    }
    node
}

fn is_java_string_lit(node: Node<'_>) -> bool {
    node.kind() == "string_literal"
}

fn java_call_args<'a>(node: Node<'a>) -> Vec<Node<'a>> {
    let Some(args) = node.child_by_field_name("arguments") else {
        return Vec::new();
    };
    let mut cursor = args.walk();
    args.named_children(&mut cursor).collect()
}

fn record_java_var_decl(decl: Node<'_>, bytes: &[u8], vars: &mut HashMap<String, LocalVarKind>) {
    let (Some(name_n), Some(val_n)) = (
        decl.child_by_field_name("name"),
        decl.child_by_field_name("value"),
    ) else {
        return;
    };
    let name = node_text(name_n, bytes).trim().to_string();
    if !name.is_empty() {
        let kind = classify_java_expr(val_n, bytes, vars);
        vars.insert(name, kind);
    }
}

fn record_java_assign(assign: Node<'_>, bytes: &[u8], vars: &mut HashMap<String, LocalVarKind>) {
    let (Some(left), Some(right)) = (
        assign.child_by_field_name("left"),
        assign.child_by_field_name("right"),
    ) else {
        return;
    };
    if left.kind() == "identifier" {
        let name = node_text(left, bytes).trim().to_string();
        let kind = classify_java_expr(right, bytes, vars);
        vars.insert(name, kind);
    }
}

fn is_java_static_or_placeholder(
    node: Node<'_>,
    bytes: &[u8],
    vars: &HashMap<String, LocalVarKind>,
) -> bool {
    let n = unwrap_java_parens(node);
    match classify_java_expr(n, bytes, vars) {
        LocalVarKind::StaticLiteral | LocalVarKind::PlaceholderOnly => true,
        _ => is_placeholder_expr(node_text(n, bytes)),
    }
}

fn flatten_java_plus<'a>(node: Node<'a>, bytes: &'a [u8], out: &mut Vec<Node<'a>>) -> bool {
    let n = unwrap_java_parens(node);
    if n.kind() == "binary_expression"
        && n.child_by_field_name("operator")
            .is_some_and(|op| node_text(op, bytes).trim() == "+")
        && let (Some(l), Some(r)) = (
            n.child_by_field_name("left"),
            n.child_by_field_name("right"),
        )
    {
        flatten_java_plus(l, bytes, out);
        flatten_java_plus(r, bytes, out);
        return true;
    }
    out.push(n);
    false
}

fn classify_java_expr(
    node: Node<'_>,
    bytes: &[u8],
    vars: &HashMap<String, LocalVarKind>,
) -> LocalVarKind {
    let n = unwrap_java_parens(node);
    match n.kind() {
        "string_literal"
        | "decimal_integer_literal"
        | "hex_integer_literal"
        | "decimal_floating_point_literal"
        | "true"
        | "false"
        | "null_literal" => LocalVarKind::StaticLiteral,
        "binary_expression" => {
            let mut parts = Vec::new();
            if flatten_java_plus(n, bytes, &mut parts) {
                let mut static_text = String::new();
                let mut has_dynamic = false;
                for p in &parts {
                    if is_java_string_lit(*p) {
                        static_text.push_str(unquote_java(node_text(*p, bytes)));
                    } else if !is_java_static_or_placeholder(*p, bytes, vars) {
                        has_dynamic = true;
                    }
                }
                if !has_dynamic
                    && parts.iter().all(|p| {
                        matches!(
                            classify_java_expr(*p, bytes, vars),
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
        "method_invocation" => {
            let obj = n
                .child_by_field_name("object")
                .map(|o| normalize_ws(node_text(o, bytes)));
            let name = n
                .child_by_field_name("name")
                .map(|m| node_text(m, bytes))
                .unwrap_or("");
            if name == "format" && matches!(obj.as_deref(), Some("String" | "java.lang.String")) {
                let args = java_call_args(n);
                if let Some(&fmt) = args.first()
                    && is_java_string_lit(unwrap_java_parens(fmt))
                    && looks_like_sql_text(unquote_java(node_text(fmt, bytes)))
                {
                    let any_dynamic = args
                        .iter()
                        .skip(1)
                        .any(|a| !is_java_static_or_placeholder(*a, bytes, vars));
                    return if any_dynamic {
                        LocalVarKind::DynamicSql
                    } else {
                        LocalVarKind::StaticLiteral
                    };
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

fn is_shell_cmd_args(
    args: &[Node<'_>],
    bytes: &[u8],
    vars: &HashMap<String, LocalVarKind>,
) -> bool {
    let (Some(&shell_n), Some(&flag_n), Some(&cmd_n)) = (args.first(), args.get(1), args.get(2))
    else {
        return false;
    };
    let shell_u = unwrap_java_parens(shell_n);
    let flag_u = unwrap_java_parens(flag_n);
    if !is_java_string_lit(shell_u) || !is_java_string_lit(flag_u) {
        return false;
    }
    let shell = unquote_java(node_text(shell_u, bytes));
    let flag = unquote_java(node_text(flag_u, bytes));
    matches!(
        shell,
        "sh" | "bash" | "/bin/sh" | "/bin/bash" | "cmd" | "cmd.exe"
    ) && matches!(flag, "-c" | "/c" | "/C")
        && !matches!(
            classify_java_expr(cmd_n, bytes, vars),
            LocalVarKind::StaticLiteral
        )
}

fn check_java_new_expr(
    node: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    ctx: &JavaCtx,
    sem: &mut FileSemantics,
) {
    let Some(ty) = node.child_by_field_name("type") else {
        return;
    };
    let ty_txt = normalize_ws(node_text(ty, bytes));
    let short_ty = ty_txt.rsplit('.').next().unwrap_or(&ty_txt);

    // TlsVerificationDisabled: new NoopHostnameVerifier() / new TrustAllStrategy() / TrustAllManager
    if short_ty.contains("NoopHostnameVerifier") || short_ty.contains("TrustAll") {
        sem.primitives.push(make_primitive(
            PrimitiveKind::TlsVerificationDisabled,
            node_span(node),
            in_test,
            normalize_ws(node_text(node, bytes)),
        ));
    }

    // CommandInjection: new ProcessBuilder("sh", "-c", arg)
    if short_ty == "ProcessBuilder" && is_shell_cmd_args(&java_call_args(node), bytes, &ctx.vars) {
        sem.primitives.push(make_primitive(
            PrimitiveKind::CommandInjection,
            node_span(node),
            in_test,
            normalize_ws(node_text(node, bytes)),
        ));
    }
}

fn check_java_security_call(
    call: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    ctx: &JavaCtx,
    sem: &mut FileSemantics,
) {
    let Some(name_node) = call.child_by_field_name("name") else {
        return;
    };
    let name = node_text(name_node, bytes).trim();
    let obj_txt = call
        .child_by_field_name("object")
        .map(|o| normalize_ws(node_text(o, bytes)))
        .unwrap_or_default();
    let args = java_call_args(call);

    // AuthBypass: Algorithm.none()
    if name == "none" && (obj_txt == "Algorithm" || obj_txt.ends_with(".Algorithm")) {
        sem.primitives.push(make_primitive(
            PrimitiveKind::AuthBypass,
            node_span(call),
            in_test,
            normalize_ws(node_text(call, bytes)),
        ));
        return;
    }

    // CommandInjection: Runtime.getRuntime().exec(arg) or pb.command("sh", "-c", arg)
    if name == "exec"
        && (obj_txt == "Runtime.getRuntime()" || obj_txt.ends_with(".getRuntime()"))
        && let Some(&cmd) = args.first()
        && !matches!(
            classify_java_expr(cmd, bytes, &ctx.vars),
            LocalVarKind::StaticLiteral
        )
    {
        sem.primitives.push(make_primitive(
            PrimitiveKind::CommandInjection,
            node_span(call),
            in_test,
            normalize_ws(node_text(call, bytes)),
        ));
    } else if name == "command" && is_shell_cmd_args(&args, bytes, &ctx.vars) {
        sem.primitives.push(make_primitive(
            PrimitiveKind::CommandInjection,
            node_span(call),
            in_test,
            normalize_ws(node_text(call, bytes)),
        ));
    }

    // SqlInterpolation: executeQuery/executeUpdate/execute/createNativeQuery/nativeQuery
    if (is_sql_sink_method(name) || name == "nativeQuery")
        && let Some(&sql_arg) = args.first()
        && matches!(
            classify_java_expr(sql_arg, bytes, &ctx.vars),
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

fn is_java_cross_origin_wildcard_creds(ann: &str) -> bool {
    let has_star = ann.contains("\"*\"");
    let compact: String = ann.chars().filter(|c| !c.is_whitespace()).collect();
    let has_creds =
        compact.contains("allowCredentials=\"true\"") || compact.contains("allowCredentials=true");
    has_star && has_creds
}

fn check_java_cors_block(block: Node<'_>, bytes: &[u8], in_test: bool, sem: &mut FileSemantics) {
    let mut has_cors_cfg = false;
    let mut has_wildcard = false;
    let mut has_creds = false;
    let mut cursor = block.walk();
    for stmt in block.named_children(&mut cursor) {
        if matches!(
            stmt.kind(),
            "block" | "if_statement" | "try_statement" | "for_statement" | "while_statement"
        ) {
            continue;
        }
        let txt = normalize_ws(node_text(stmt, bytes));
        if txt.contains("CorsConfiguration") {
            has_cors_cfg = true;
        }
        let compact: String = txt.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.contains("addAllowedOrigin(\"*\")")
            || (compact.contains("setAllowedOrigins(") && compact.contains("\"*\""))
        {
            has_wildcard = true;
        }
        if compact.contains("setAllowCredentials(true)") {
            has_creds = true;
        }
    }
    if has_cors_cfg && has_wildcard && has_creds {
        sem.primitives.push(make_primitive(
            PrimitiveKind::CorsWildcardCredentials,
            node_span(block),
            in_test,
            "CorsConfiguration wildcard origin with allowCredentials(true)",
        ));
    }
}
