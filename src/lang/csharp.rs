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
struct CsCtx {
    vars: HashMap<String, LocalVarKind>,
    binary_formatter_fields: HashSet<String>,
    binary_formatter_locals: HashSet<String>,
    shadowed_bf_locals: HashSet<String>,
    class_auth_guards: u16,
    in_async: bool,
}

pub fn extract(bytes: &[u8], tree: &Tree, file_is_test: bool, sem: &mut FileSemantics) {
    let root = tree.root_node();
    collect_comments_and_pragmas(root, bytes, file_is_test, sem);
    let mut ctx = CsCtx::default();
    walk_members(root, bytes, file_is_test, false, None, &mut ctx, sem);
}

fn collect_comments_and_pragmas(
    root: Node<'_>,
    bytes: &[u8],
    file_is_test: bool,
    sem: &mut FileSemantics,
) {
    if !super::contains_ascii_ci(bytes, b"resharper disable")
        && !super::contains_ascii_ci(bytes, b"noinspection")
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
    ctx: &mut CsCtx,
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
                    walk_members(body, bytes, in_test, false, owner, ctx, sem);
                }
            }
            "file_scoped_namespace_declaration" => {
                walk_members(child, bytes, in_test, false, owner, ctx, sem);
            }
            "field_declaration" => {
                let mut fc = child.walk();
                for sub in child.named_children(&mut fc) {
                    if sub.kind() == "variable_declaration" {
                        let mut vc = sub.walk();
                        for d in sub.named_children(&mut vc) {
                            if d.kind() == "variable_declarator" {
                                record_cs_field_decl(d, bytes, ctx);
                                if let Some(val) = cs_var_decl_value(d) {
                                    let mut dummy = BodyStats::default();
                                    scan_node_for_stats(
                                        val, bytes, in_test, &mut dummy, ctx, sem, 0,
                                    );
                                }
                            }
                        }
                    }
                }
            }
            "class_declaration"
            | "struct_declaration"
            | "interface_declaration"
            | "record_declaration"
            | "enum_declaration" => extract_type_decl(child, bytes, in_test, owner, ctx, sem),
            "method_declaration" | "constructor_declaration" => {
                let mut fn_ctx = ctx.clone();
                extract_method(child, bytes, in_test, in_interface, owner, &mut fn_ctx, sem);
            }
            "global_statement" => {
                let mut dummy = BodyStats::default();
                scan_node_for_stats(child, bytes, in_test, &mut dummy, ctx, sem, 0);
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
    ctx: &CsCtx,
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
        walk_members(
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
    ctx: &mut CsCtx,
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
    ctx.in_async = has_cs_async_modifier(node, bytes);
    seed_cs_params_binary_formatters(node, bytes, ctx);
    let is_test_method = mods.is_test || (in_test && name.starts_with("Test"));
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

    // Body may be `block` (`body` field) OR `arrow_expression_clause` (`=> ...`).
    let body = node.child_by_field_name("body").or_else(|| {
        let mut c = node.walk();
        node.named_children(&mut c)
            .find(|n| n.kind() == "arrow_expression_clause")
    });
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

fn has_cs_skip_named_arg(txt: &str) -> bool {
    let bytes = txt.as_bytes();
    let mut i = 0;
    let mut in_str = false;
    let mut in_verbatim = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if in_verbatim {
                if b == b'"' {
                    if bytes.get(i + 1) == Some(&b'"') {
                        i += 2;
                        continue;
                    }
                    in_str = false;
                    in_verbatim = false;
                }
                i += 1;
                continue;
            }
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_str = true;
            in_verbatim = i > 0 && bytes[i - 1] == b'@';
            i += 1;
            continue;
        }
        if bytes[i..].starts_with(b"Skip") {
            let before_ok =
                i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_');
            let mut j = i + 4;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if before_ok && j < bytes.len() && bytes[j] == b'=' && bytes.get(j + 1) != Some(&b'=') {
                return true;
            }
        }
        i += 1;
    }
    false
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
    let mut auth_guards = 0u16;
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
                        if has_cs_skip_named_arg(&txt) {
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
                    } else if short == "AllowAnonymous" {
                        sem.primitives.push(make_primitive(
                            PrimitiveKind::AuthBypass,
                            node_span(attr),
                            in_test || is_test,
                            txt,
                        ));
                    } else if crate::lang::is_auth_guard_name(
                        short.strip_suffix("Attribute").unwrap_or(short),
                    ) {
                        auth_guards = auth_guards.saturating_add(1);
                    }
                }
            }
            _ => {}
        }
    }
    ModInfo {
        vis,
        is_test,
        auth_guards,
    }
}

fn scan_node_for_stats(
    node: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    stats: &mut BodyStats,
    ctx: &mut CsCtx,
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
        "lambda_expression" | "anonymous_method_expression" | "local_function_statement" => {
            let saved_guards = stats.guard_count;
            let saved_conds = stats.conditions.len();
            let saved_arith = stats.arith_ops.len();
            let saved_sel = stats.selections.len();
            let mut inner_ctx = ctx.clone();
            inner_ctx.in_async = has_cs_async_modifier(node, bytes);
            seed_cs_params_binary_formatters(node, bytes, &mut inner_ctx);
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
            record_cs_var_decl(node, bytes, ctx);
        }
        "assignment_expression" => {
            record_cs_assign(node, bytes, ctx);
            check_cs_assignment(node, bytes, in_test, sem);
        }
        "member_access_expression" => {
            if let Some(name_n) = node.child_by_field_name("name") {
                let mname = node_text(name_n, bytes);
                if mname == "DangerousAcceptAnyServerCertificateValidator" {
                    sem.primitives.push(make_primitive(
                        PrimitiveKind::TlsVerificationDisabled,
                        node_span(node),
                        in_test,
                        normalize_ws(node_text(node, bytes)),
                    ));
                } else if ctx.in_async
                    && !in_test
                    && mname == "Result"
                    && !node.parent().is_some_and(|p| {
                        p.kind() == "invocation_expression"
                            && p.child_by_field_name("function")
                                .is_some_and(|f| f.id() == node.id())
                    })
                    && node
                        .child_by_field_name("expression")
                        .is_some_and(|recv| is_cs_async_or_task_receiver(recv, bytes))
                {
                    sem.primitives.push(make_primitive(
                        PrimitiveKind::BlockingInAsync,
                        node_span(node),
                        false,
                        normalize_ws(node_text(node, bytes)),
                    ));
                }
            }
        }
        "object_creation_expression" => {
            check_cs_object_creation(node, bytes, in_test, ctx, sem);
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
            check_cs_security_call(node, bytes, in_test, ctx, sem);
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
            if is_cs_task_run_call(node, bytes) {
                let args_id = node.child_by_field_name("arguments").map(|a| a.id());
                let mut sync_ctx = ctx.clone();
                sync_ctx.in_async = false;
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    if is_comment_kind(child.kind()) {
                        continue;
                    }
                    let child_ctx: &mut CsCtx = if Some(child.id()) == args_id {
                        &mut sync_ctx
                    } else {
                        &mut *ctx
                    };
                    scan_node_for_stats(child, bytes, in_test, stats, child_ctx, sem, depth + 1);
                }
                return;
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

fn unquote_cs(s: &str) -> &str {
    let mut t = s.trim();
    if let Some(rest) = t.strip_prefix("$@").or_else(|| t.strip_prefix("@$")) {
        t = rest;
    } else if let Some(rest) = t.strip_prefix('$').or_else(|| t.strip_prefix('@')) {
        t = rest;
    }
    if let Some(inner) = t
        .strip_prefix("\"\"\"")
        .and_then(|x| x.strip_suffix("\"\"\""))
    {
        return inner;
    }
    t.trim_matches('"')
}

fn unwrap_cs_parens<'a>(mut node: Node<'a>) -> Node<'a> {
    while node.kind() == "parenthesized_expression" {
        let Some(inner) = node.named_child(0) else {
            break;
        };
        node = inner;
    }
    node
}

fn is_cs_string_lit(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "string_literal" | "verbatim_string_literal" | "raw_string_literal"
    )
}

fn cs_call_args<'a>(node: Node<'a>) -> Vec<Node<'a>> {
    let Some(args) = node.child_by_field_name("arguments") else {
        return Vec::new();
    };
    let mut cursor = args.walk();
    args.named_children(&mut cursor)
        .filter_map(|c| {
            if c.kind() == "argument" {
                let mut ac = c.walk();
                c.named_children(&mut ac).last()
            } else {
                Some(c)
            }
        })
        .collect()
}

fn cs_var_decl_value<'a>(decl: Node<'a>) -> Option<Node<'a>> {
    if let Some(v) = decl.child_by_field_name("value") {
        return Some(v);
    }
    let name_id = decl.child_by_field_name("name").map(|n| n.id());
    let mut cursor = decl.walk();
    for ch in decl.named_children(&mut cursor) {
        if Some(ch.id()) == name_id || ch.kind() == "bracketed_argument_list" {
            continue;
        }
        return Some(ch);
    }
    None
}

fn is_cs_binary_formatter_type_text(ty_txt: &str) -> bool {
    let norm = ty_txt.trim().trim_end_matches('?').trim();
    let short = norm.rsplit(['.', ':']).next().unwrap_or(norm).trim();
    short == "BinaryFormatter"
}

fn is_cs_binary_formatter_ctor(node: Node<'_>, bytes: &[u8]) -> bool {
    let n = unwrap_cs_parens(node);
    n.kind() == "object_creation_expression"
        && n.child_by_field_name("type")
            .is_some_and(|ty| is_cs_binary_formatter_type_text(&normalize_ws(node_text(ty, bytes))))
}

fn is_cs_binary_formatter_receiver(recv: Node<'_>, bytes: &[u8], ctx: &CsCtx) -> bool {
    let r = unwrap_cs_parens(recv);
    match r.kind() {
        "identifier" => {
            let name = node_text(r, bytes).trim();
            ctx.binary_formatter_locals.contains(name)
                || (!ctx.shadowed_bf_locals.contains(name)
                    && ctx.binary_formatter_fields.contains(name))
        }
        "member_access_expression" => {
            let text = normalize_ws(node_text(r, bytes));
            text.strip_prefix("this.")
                .is_some_and(|rest| ctx.binary_formatter_fields.contains(rest.trim()))
        }
        _ => false,
    }
}

fn mark_cs_local_bf(ctx: &mut CsCtx, name: String, is_bf: bool) {
    if is_bf {
        ctx.shadowed_bf_locals.remove(&name);
        ctx.binary_formatter_locals.insert(name);
    } else {
        ctx.binary_formatter_locals.remove(&name);
        ctx.shadowed_bf_locals.insert(name);
    }
}

fn seed_cs_params_binary_formatters(fn_node: Node<'_>, bytes: &[u8], ctx: &mut CsCtx) {
    let Some(params) = fn_node.child_by_field_name("parameters") else {
        return;
    };
    if params.kind() == "implicit_parameter" {
        let name = node_text(params, bytes).trim().to_string();
        if !name.is_empty() {
            mark_cs_local_bf(ctx, name, false);
        }
        return;
    }
    let mut cursor = params.walk();
    for param in params.named_children(&mut cursor) {
        match param.kind() {
            "implicit_parameter" => {
                let name = node_text(param, bytes).trim().to_string();
                if !name.is_empty() {
                    mark_cs_local_bf(ctx, name, false);
                }
            }
            "parameter" => {
                let Some(name_n) = param.child_by_field_name("name") else {
                    continue;
                };
                let name = node_text(name_n, bytes).trim().to_string();
                if name.is_empty() {
                    continue;
                }
                let is_bf = param.child_by_field_name("type").is_some_and(|ty| {
                    is_cs_binary_formatter_type_text(&normalize_ws(node_text(ty, bytes)))
                });
                mark_cs_local_bf(ctx, name, is_bf);
            }
            _ => {}
        }
    }
}

fn record_cs_field_decl(decl: Node<'_>, bytes: &[u8], ctx: &mut CsCtx) {
    let Some(name_n) = decl.child_by_field_name("name") else {
        return;
    };
    let name = node_text(name_n, bytes).trim().to_string();
    if name.is_empty() {
        return;
    }
    let decl_has_bf_type = decl
        .parent()
        .filter(|p| p.kind() == "variable_declaration")
        .and_then(|p| p.child_by_field_name("type"))
        .is_some_and(|ty| is_cs_binary_formatter_type_text(&normalize_ws(node_text(ty, bytes))));
    let val_n = cs_var_decl_value(decl);
    let init_is_bf = val_n.is_some_and(|v| {
        is_cs_binary_formatter_ctor(v, bytes) || is_cs_binary_formatter_receiver(v, bytes, ctx)
    });
    if decl_has_bf_type || init_is_bf {
        ctx.binary_formatter_fields.insert(name.clone());
    } else {
        ctx.binary_formatter_fields.remove(&name);
    }
    if let Some(v) = val_n {
        let kind = classify_cs_expr(v, bytes, &ctx.vars);
        ctx.vars.insert(name, kind);
    }
}

fn record_cs_var_decl(decl: Node<'_>, bytes: &[u8], ctx: &mut CsCtx) {
    let Some(name_n) = decl.child_by_field_name("name") else {
        return;
    };
    let name = node_text(name_n, bytes).trim().to_string();
    if name.is_empty() {
        return;
    }
    let decl_has_bf_type = decl
        .parent()
        .filter(|p| p.kind() == "variable_declaration")
        .and_then(|p| p.child_by_field_name("type"))
        .is_some_and(|ty| is_cs_binary_formatter_type_text(&normalize_ws(node_text(ty, bytes))));
    let Some(val_n) = cs_var_decl_value(decl) else {
        mark_cs_local_bf(ctx, name, decl_has_bf_type);
        return;
    };
    let is_bf = decl_has_bf_type
        || is_cs_binary_formatter_ctor(val_n, bytes)
        || is_cs_binary_formatter_receiver(val_n, bytes, ctx);
    mark_cs_local_bf(ctx, name.clone(), is_bf);
    let kind = classify_cs_expr(val_n, bytes, &ctx.vars);
    ctx.vars.insert(name, kind);
}

fn record_cs_assign(assign: Node<'_>, bytes: &[u8], ctx: &mut CsCtx) {
    let (Some(left), Some(right)) = (
        assign.child_by_field_name("left"),
        assign.child_by_field_name("right"),
    ) else {
        return;
    };
    let is_bf = is_cs_binary_formatter_ctor(right, bytes)
        || is_cs_binary_formatter_receiver(right, bytes, ctx);
    if left.kind() == "identifier" {
        let name = node_text(left, bytes).trim().to_string();
        mark_cs_local_bf(ctx, name.clone(), is_bf);
        let kind = classify_cs_expr(right, bytes, &ctx.vars);
        ctx.vars.insert(name, kind);
    } else if left.kind() == "member_access_expression" {
        let text = normalize_ws(node_text(left, bytes));
        if let Some(field) = text.strip_prefix("this.").map(str::trim)
            && !field.is_empty()
        {
            if is_bf {
                ctx.binary_formatter_fields.insert(field.to_string());
            } else {
                ctx.binary_formatter_fields.remove(field);
            }
        }
    }
}

fn split_cs_interpolated<'a>(node: Node<'a>, bytes: &'a [u8]) -> (String, Vec<Node<'a>>) {
    let mut static_text = String::new();
    let mut interps = Vec::new();
    let mut cursor = node.walk();
    for ch in node.named_children(&mut cursor) {
        match ch.kind() {
            "interpolation" => {
                let expr = ch.child_by_field_name("expression").or_else(|| {
                    let mut ic = ch.walk();
                    ch.named_children(&mut ic).find(|c| {
                        !is_comment_kind(c.kind())
                            && !matches!(
                                c.kind(),
                                "interpolation_brace"
                                    | "interpolation_alignment_clause"
                                    | "interpolation_format_clause"
                            )
                    })
                });
                if let Some(expr) = expr {
                    interps.push(expr);
                }
                static_text.push(' ');
            }
            "string_content" => {
                static_text.push_str(node_text(ch, bytes));
            }
            _ => {}
        }
    }
    (static_text, interps)
}

fn is_cs_static_or_placeholder(
    node: Node<'_>,
    bytes: &[u8],
    vars: &HashMap<String, LocalVarKind>,
) -> bool {
    let n = unwrap_cs_parens(node);
    match classify_cs_expr(n, bytes, vars) {
        LocalVarKind::StaticLiteral | LocalVarKind::PlaceholderOnly => true,
        _ => is_placeholder_expr(node_text(n, bytes)),
    }
}

fn flatten_cs_plus<'a>(node: Node<'a>, bytes: &'a [u8], out: &mut Vec<Node<'a>>) -> bool {
    let n = unwrap_cs_parens(node);
    if n.kind() == "binary_expression"
        && n.child_by_field_name("operator")
            .is_some_and(|op| node_text(op, bytes).trim() == "+")
        && let (Some(l), Some(r)) = (
            n.child_by_field_name("left"),
            n.child_by_field_name("right"),
        )
    {
        flatten_cs_plus(l, bytes, out);
        flatten_cs_plus(r, bytes, out);
        return true;
    }
    out.push(n);
    false
}

fn classify_cs_expr(
    node: Node<'_>,
    bytes: &[u8],
    vars: &HashMap<String, LocalVarKind>,
) -> LocalVarKind {
    let n = unwrap_cs_parens(node);
    match n.kind() {
        "string_literal"
        | "verbatim_string_literal"
        | "raw_string_literal"
        | "integer_literal"
        | "real_literal"
        | "boolean_literal"
        | "null_literal" => LocalVarKind::StaticLiteral,
        "interpolated_string_expression" => {
            let (static_text, interps) = split_cs_interpolated(n, bytes);
            if interps.is_empty() {
                return LocalVarKind::StaticLiteral;
            }
            if interps.iter().all(|e| {
                matches!(
                    classify_cs_expr(*e, bytes, vars),
                    LocalVarKind::StaticLiteral
                )
            }) {
                return LocalVarKind::StaticLiteral;
            }
            if looks_like_sql_text(&static_text) {
                if interps
                    .iter()
                    .all(|e| is_cs_static_or_placeholder(*e, bytes, vars))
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
            if flatten_cs_plus(n, bytes, &mut parts) {
                let mut static_text = String::new();
                let mut has_dynamic = false;
                for p in &parts {
                    if is_cs_string_lit(*p) {
                        static_text.push_str(unquote_cs(node_text(*p, bytes)));
                    } else if p.kind() == "interpolated_string_expression" {
                        let (st, interps) = split_cs_interpolated(*p, bytes);
                        static_text.push_str(&st);
                        if !interps
                            .iter()
                            .all(|e| is_cs_static_or_placeholder(*e, bytes, vars))
                        {
                            has_dynamic = true;
                        }
                    } else if !is_cs_static_or_placeholder(*p, bytes, vars) {
                        has_dynamic = true;
                    }
                }
                if !has_dynamic
                    && parts.iter().all(|p| {
                        matches!(
                            classify_cs_expr(*p, bytes, vars),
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
        "invocation_expression" => {
            if let Some(func) = n.child_by_field_name("function") {
                let callee = normalize_ws(node_text(func, bytes));
                if matches!(
                    callee.as_str(),
                    "string.Format" | "String.Format" | "System.String.Format"
                ) {
                    let args = cs_call_args(n);
                    if let Some(&fmt) = args.first()
                        && is_cs_string_lit(unwrap_cs_parens(fmt))
                        && looks_like_sql_text(unquote_cs(node_text(fmt, bytes)))
                    {
                        let any_dynamic = args
                            .iter()
                            .skip(1)
                            .any(|a| !is_cs_static_or_placeholder(*a, bytes, vars));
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

fn lambda_returns_literal_true(node: Node<'_>, bytes: &[u8]) -> bool {
    let n = unwrap_cs_parens(node);
    if !matches!(
        n.kind(),
        "lambda_expression" | "anonymous_method_expression"
    ) {
        return false;
    }
    let Some(body) = n.child_by_field_name("body").or_else(|| {
        let mut c = n.walk();
        n.named_children(&mut c).find(|ch| ch.kind() == "block")
    }) else {
        return false;
    };
    let b = unwrap_cs_parens(body);
    if node_text(b, bytes).trim() == "true" {
        return true;
    }
    if b.kind() == "block" {
        let mut cursor = b.walk();
        let stmts: Vec<Node<'_>> = b
            .named_children(&mut cursor)
            .filter(|c| !is_comment_kind(c.kind()))
            .collect();
        if stmts.len() == 1
            && stmts[0].kind() == "return_statement"
            && let Some(ret_expr) = stmts[0].named_child(0)
        {
            return node_text(unwrap_cs_parens(ret_expr), bytes).trim() == "true";
        }
    }
    false
}

fn check_cs_assignment(assign: Node<'_>, bytes: &[u8], in_test: bool, sem: &mut FileSemantics) {
    let (Some(left), Some(right)) = (
        assign.child_by_field_name("left"),
        assign.child_by_field_name("right"),
    ) else {
        return;
    };
    let lhs = normalize_ws(node_text(left, bytes));
    let prop = lhs.rsplit('.').next().unwrap_or(&lhs);

    // TlsVerificationDisabled: ServerCertificateCustomValidationCallback / ServerCertificateValidationCallback = (...) => true
    if matches!(
        prop,
        "ServerCertificateCustomValidationCallback" | "ServerCertificateValidationCallback"
    ) && lambda_returns_literal_true(right, bytes)
    {
        sem.primitives.push(make_primitive(
            PrimitiveKind::TlsVerificationDisabled,
            node_span(assign),
            in_test,
            normalize_ws(node_text(assign, bytes)),
        ));
    }

    // AuthBypass: ValidateIssuerSigningKey = false / RequireSignedTokens = false
    if matches!(prop, "ValidateIssuerSigningKey" | "RequireSignedTokens")
        && node_text(unwrap_cs_parens(right), bytes).trim() == "false"
    {
        sem.primitives.push(make_primitive(
            PrimitiveKind::AuthBypass,
            node_span(assign),
            in_test,
            normalize_ws(node_text(assign, bytes)),
        ));
    }
}

fn check_cs_object_creation(
    node: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    ctx: &CsCtx,
    sem: &mut FileSemantics,
) {
    let Some(ty) = node.child_by_field_name("type") else {
        return;
    };
    let ty_txt = normalize_ws(node_text(ty, bytes));
    let short_ty = ty_txt.rsplit('.').next().unwrap_or(&ty_txt);

    // UnsafeDeserialization: new BinaryFormatter(...)
    if is_cs_binary_formatter_type_text(&ty_txt) {
        sem.primitives.push(make_primitive(
            PrimitiveKind::UnsafeDeserialization,
            node_span(node),
            in_test,
            normalize_ws(node_text(node, bytes)),
        ));
    }

    // SqlInterpolation: new SqlCommand(sql, ...)
    if short_ty == "SqlCommand" {
        let args = cs_call_args(node);
        if let Some(&sql_arg) = args.first()
            && matches!(
                classify_cs_expr(sql_arg, bytes, &ctx.vars),
                LocalVarKind::DynamicSql
            )
        {
            sem.primitives.push(make_primitive(
                PrimitiveKind::SqlInterpolation,
                node_span(node),
                in_test,
                normalize_ws(node_text(node, bytes)),
            ));
        }
    }

    // CommandInjection: new ProcessStartInfo("cmd.exe" | "/bin/sh", non_literal_arg)
    if short_ty == "ProcessStartInfo" {
        let args = cs_call_args(node);
        if let (Some(&shell), Some(&cmd_arg)) = (args.first(), args.get(1))
            && is_cs_shell_exe(shell, bytes)
            && !matches!(
                classify_cs_expr(cmd_arg, bytes, &ctx.vars),
                LocalVarKind::StaticLiteral
            )
        {
            sem.primitives.push(make_primitive(
                PrimitiveKind::CommandInjection,
                node_span(node),
                in_test,
                normalize_ws(node_text(node, bytes)),
            ));
        }
    }
}

fn is_cs_shell_exe(node: Node<'_>, bytes: &[u8]) -> bool {
    let n = unwrap_cs_parens(node);
    if !is_cs_string_lit(n) {
        return false;
    }
    let s = unquote_cs(node_text(n, bytes)).to_ascii_lowercase();
    matches!(
        s.as_str(),
        "cmd" | "cmd.exe" | "sh" | "/bin/sh" | "bash" | "/bin/bash"
    )
}

fn is_outermost_cs_call_in_chain(call: Node<'_>) -> bool {
    let Some(parent) = call.parent() else {
        return true;
    };
    !(parent.kind() == "member_access_expression"
        && parent
            .parent()
            .is_some_and(|gp| gp.kind() == "invocation_expression"))
}

fn check_cs_cors_chain(call: Node<'_>, bytes: &[u8], in_test: bool, sem: &mut FileSemantics) {
    if !is_outermost_cs_call_in_chain(call) {
        return;
    }
    let mut has_wildcard_origin = false;
    let mut has_allow_creds = false;
    let mut cur = call;
    loop {
        if cur.kind() == "invocation_expression"
            && let Some(func) = cur.child_by_field_name("function")
            && func.kind() == "member_access_expression"
        {
            let method = func
                .child_by_field_name("name")
                .map(|n| node_text(n, bytes))
                .unwrap_or("");
            match method {
                "AllowAnyOrigin" => has_wildcard_origin = true,
                "WithOrigins" => {
                    if cs_call_args(cur).iter().any(|a| {
                        let u = unwrap_cs_parens(*a);
                        is_cs_string_lit(u) && unquote_cs(node_text(u, bytes)) == "*"
                    }) {
                        has_wildcard_origin = true;
                    }
                }
                "AllowCredentials" => has_allow_creds = true,
                _ => {}
            }
            if let Some(expr) = func.child_by_field_name("expression") {
                cur = expr;
                continue;
            }
        }
        break;
    }
    if has_wildcard_origin && has_allow_creds {
        sem.primitives.push(make_primitive(
            PrimitiveKind::CorsWildcardCredentials,
            node_span(call),
            in_test,
            normalize_ws(node_text(call, bytes)),
        ));
    }
}

fn has_cs_async_modifier(node: Node<'_>, bytes: &[u8]) -> bool {
    let mut cursor = node.walk();
    node.children(&mut cursor).any(|ch| {
        ch.kind() == "async" || (ch.kind() == "modifier" && node_text(ch, bytes).trim() == "async")
    })
}

fn is_cs_task_run_call(call: Node<'_>, bytes: &[u8]) -> bool {
    let Some(func) = call.child_by_field_name("function") else {
        return false;
    };
    if func.kind() != "member_access_expression" {
        return false;
    }
    let (Some(expr), Some(name_n)) = (
        func.child_by_field_name("expression"),
        func.child_by_field_name("name"),
    ) else {
        return false;
    };
    let recv = normalize_ws(node_text(expr, bytes));
    let method_name = if name_n.kind() == "generic_name" {
        name_n
            .named_child(0)
            .map(|n| node_text(n, bytes))
            .unwrap_or("")
    } else {
        node_text(name_n, bytes)
    };
    method_name.trim() == "Run"
        && matches!(
            recv.as_str(),
            "Task" | "System.Threading.Tasks.Task" | "global::System.Threading.Tasks.Task"
        )
}

fn is_cs_async_or_task_receiver(recv: Node<'_>, bytes: &[u8]) -> bool {
    let r = unwrap_cs_parens(recv);
    match r.kind() {
        "invocation_expression" => true,
        "identifier" => {
            let name = node_text(r, bytes).trim();
            name.ends_with("Async") || name.ends_with("Task")
        }
        "member_access_expression" => r.child_by_field_name("name").is_some_and(|n| {
            let name = node_text(n, bytes).trim();
            name.ends_with("Async") || name.ends_with("Task")
        }),
        _ => false,
    }
}

fn check_cs_security_call(
    call: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    ctx: &CsCtx,
    sem: &mut FileSemantics,
) {
    check_cs_cors_chain(call, bytes, in_test, sem);

    let Some(func) = call.child_by_field_name("function") else {
        return;
    };
    let callee = normalize_ws(node_text(func, bytes));
    let method = if func.kind() == "member_access_expression" {
        func.child_by_field_name("name")
            .map(|n| node_text(n, bytes))
            .unwrap_or("")
    } else {
        callee.as_str()
    };
    let args = cs_call_args(call);

    // BlockingInAsync: .GetAwaiter().GetResult(), .Wait(), Thread.Sleep(...)
    if ctx.in_async && !in_test {
        let is_get_awaiter_result = method == "GetResult"
            && func.kind() == "member_access_expression"
            && func.child_by_field_name("expression").is_some_and(|recv| {
                let r = unwrap_cs_parens(recv);
                r.kind() == "invocation_expression"
                    && r.child_by_field_name("function").is_some_and(|rf| {
                        rf.kind() == "member_access_expression"
                            && rf
                                .child_by_field_name("name")
                                .is_some_and(|n| node_text(n, bytes).trim() == "GetAwaiter")
                    })
            });
        let is_wait = method == "Wait" && func.kind() == "member_access_expression";
        let is_sleep = matches!(
            callee.as_str(),
            "Thread.Sleep" | "System.Threading.Thread.Sleep"
        );
        if is_get_awaiter_result || is_wait || is_sleep {
            sem.primitives.push(make_primitive(
                PrimitiveKind::BlockingInAsync,
                node_span(call),
                false,
                normalize_ws(node_text(call, bytes)),
            ));
        }
    }

    // DebugArtifact: Debugger.Break() / Debugger.Launch()
    if matches!(
        callee.as_str(),
        "Debugger.Break"
            | "Debugger.Launch"
            | "System.Diagnostics.Debugger.Break"
            | "System.Diagnostics.Debugger.Launch"
    ) {
        sem.primitives.push(make_primitive(
            PrimitiveKind::DebugArtifact,
            node_span(call),
            in_test,
            callee,
        ));
        return;
    }

    // CommandInjection: Process.Start(arg) or Process.Start(shell, arg)
    if matches!(
        callee.as_str(),
        "Process.Start" | "System.Diagnostics.Process.Start"
    ) {
        let hit = match (args.first(), args.get(1)) {
            (Some(&shell), Some(&cmd_arg)) if is_cs_shell_exe(shell, bytes) => !matches!(
                classify_cs_expr(cmd_arg, bytes, &ctx.vars),
                LocalVarKind::StaticLiteral
            ),
            (Some(&first), None) => !matches!(
                classify_cs_expr(first, bytes, &ctx.vars),
                LocalVarKind::StaticLiteral
            ),
            _ => false,
        };
        if hit {
            sem.primitives.push(make_primitive(
                PrimitiveKind::CommandInjection,
                node_span(call),
                in_test,
                normalize_ws(node_text(call, bytes)),
            ));
        }
    }

    // UnsafeDeserialization: bf.Deserialize(...) on a BinaryFormatter var/param/field
    // (inline `new BinaryFormatter().Deserialize(...)` is emitted once on object_creation_expression)
    if method == "Deserialize"
        && func.kind() == "member_access_expression"
        && func
            .child_by_field_name("expression")
            .is_some_and(|recv| is_cs_binary_formatter_receiver(recv, bytes, ctx))
    {
        sem.primitives.push(make_primitive(
            PrimitiveKind::UnsafeDeserialization,
            node_span(call),
            in_test,
            normalize_ws(node_text(call, bytes)),
        ));
    }

    // SqlInterpolation (CRITICAL FP GUARD: never flag *Interpolated!)
    if !method.contains("Interpolated")
        && matches!(
            method,
            "ExecuteSqlRaw"
                | "FromSqlRaw"
                | "ExecuteSqlRawAsync"
                | "FromSqlRawAsync"
                | "ExecuteNonQuery"
                | "ExecuteNonQueryAsync"
                | "ExecuteReader"
                | "ExecuteReaderAsync"
                | "ExecuteScalar"
                | "ExecuteScalarAsync"
        )
        && let Some(&sql_arg) = args.first()
        && matches!(
            classify_cs_expr(sql_arg, bytes, &ctx.vars),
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
