use std::collections::{HashMap, HashSet};

use tree_sitter::{Node, Tree};

use crate::ir::{
    ApiParam, ApiSurface, ArithOpInfo, ConditionInfo, Export, FileSemantics, Import, ParamPassMode,
    PrimitiveKind, Reexport, SelectionInfo, Symbol, SymbolKind, Visibility, fnv1a_64_str,
    fnv1a_64_tokens,
};
use crate::lang::{
    LocalVarKind, collect_normalized_tokens,
    cond::{extract_condition_info, extract_return_condition_info},
    expr, extract_signature, first_non_comment_named_child, has_comment_in_range,
    has_comment_inside, is_comment_kind, is_placeholder_expr, is_sql_sink_method,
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
struct RsCtx {
    vars: HashMap<String, LocalVarKind>,
    shell_cmd_vars: HashSet<String>,
    shell_flag_vars: HashSet<String>,
    in_async: bool,
    imports_async_fs: bool,
}

pub fn extract(bytes: &[u8], tree: &Tree, file_is_test: bool, sem: &mut FileSemantics) {
    let root = tree.root_node();
    let mut ctx = RsCtx::default();
    seed_rs_consts(root, bytes, &mut ctx.vars);
    if let Some(is_async) = container_fs_async_override(root, bytes) {
        ctx.imports_async_fs = is_async;
    }
    walk_items(root, bytes, file_is_test, None, &ctx, sem);
}

fn walk_items(
    container: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    owner: Option<&str>,
    ctx: &RsCtx,
    sem: &mut FileSemantics,
) {
    let mut pending_attrs: Vec<(Node<'_>, String)> = Vec::new();
    let mut cursor = container.walk();

    for child in container.named_children(&mut cursor) {
        if is_comment_kind(child.kind()) {
            continue;
        }
        match child.kind() {
            "inner_attribute_item" => {
                let text = normalize_ws(node_text(child, bytes));
                if is_rs_allow_attr(&text) {
                    sem.primitives.push(make_primitive(
                        PrimitiveKind::LintSuppression,
                        node_span(child),
                        in_test,
                        text,
                    ));
                }
            }
            "attribute_item" => {
                let text = normalize_ws(node_text(child, bytes));
                if is_rs_allow_attr(&text) {
                    sem.primitives.push(make_primitive(
                        PrimitiveKind::LintSuppression,
                        node_span(child),
                        in_test,
                        text.clone(),
                    ));
                }
                pending_attrs.push((child, text));
            }
            "use_declaration" => {
                pending_attrs.clear();
                parse_use(child, bytes, sem);
            }
            "mod_item" => {
                let mod_is_test = in_test || attrs_have_cfg_test(&pending_attrs);
                pending_attrs.clear();
                if mod_is_test {
                    let sp = node_span(child);
                    sem.test_spans.push((sp.start_line, sp.end_line));
                }
                if let Some(body) = child.child_by_field_name("body") {
                    let mut mod_ctx = ctx.clone();
                    seed_rs_consts(body, bytes, &mut mod_ctx.vars);
                    if let Some(is_async) = container_fs_async_override(body, bytes) {
                        mod_ctx.imports_async_fs = is_async;
                    }
                    walk_items(body, bytes, mod_is_test, None, &mod_ctx, sem);
                }
            }
            "impl_item" => {
                let impl_is_test = in_test || attrs_have_cfg_test(&pending_attrs);
                pending_attrs.clear();
                if impl_is_test {
                    let sp = node_span(child);
                    sem.test_spans.push((sp.start_line, sp.end_line));
                }
                let impl_type = extract_impl_type(child, bytes);
                if let Some(body) = child.child_by_field_name("body") {
                    walk_items(body, bytes, impl_is_test, impl_type.as_deref(), ctx, sem);
                }
            }
            "function_item" => {
                let item_is_test = in_test || attrs_have_test(&pending_attrs);
                let is_ignored = attrs_find_ignore(&pending_attrs);
                pending_attrs.clear();
                if item_is_test {
                    let sp = node_span(child);
                    sem.test_spans.push((sp.start_line, sp.end_line));
                }

                if let Some((ign_node, ign_text)) = is_ignored {
                    sem.primitives.push(make_primitive(
                        PrimitiveKind::SkippedTest,
                        node_span(ign_node),
                        true,
                        ign_text,
                    ));
                }

                extract_function(child, bytes, item_is_test, owner, ctx, sem);
            }
            "struct_item" => {
                let item_is_test = in_test || attrs_have_cfg_test(&pending_attrs);
                pending_attrs.clear();
                extract_simple_item(child, bytes, SymbolKind::Struct, item_is_test, sem);
            }
            "enum_item" => {
                let item_is_test = in_test || attrs_have_cfg_test(&pending_attrs);
                pending_attrs.clear();
                extract_simple_item(child, bytes, SymbolKind::Enum, item_is_test, sem);
            }
            "trait_item" => {
                let item_is_test = in_test || attrs_have_cfg_test(&pending_attrs);
                pending_attrs.clear();
                extract_simple_item(child, bytes, SymbolKind::Trait, item_is_test, sem);
            }
            "type_item" => {
                let item_is_test = in_test || attrs_have_cfg_test(&pending_attrs);
                pending_attrs.clear();
                extract_simple_item(child, bytes, SymbolKind::TypeAlias, item_is_test, sem);
            }
            "const_item" => {
                let item_is_test = in_test || attrs_have_cfg_test(&pending_attrs);
                pending_attrs.clear();
                extract_simple_item(child, bytes, SymbolKind::Const, item_is_test, sem);
            }
            _ => {
                pending_attrs.clear();
            }
        }
    }
}

fn attrs_have_cfg_test(attrs: &[(Node<'_>, String)]) -> bool {
    attrs.iter().any(|(_, t)| {
        t.contains("cfg(test)") || t.contains("cfg( all(test") || t.contains("cfg(all(test")
    })
}

fn attrs_have_test(attrs: &[(Node<'_>, String)]) -> bool {
    attrs.iter().any(|(_, t)| {
        let inner = t
            .strip_prefix("#[")
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or("")
            .trim();
        inner == "test"
            || inner.ends_with("::test")
            || inner == "rstest"
            || inner.starts_with("test(")
            || inner.starts_with("tokio::test(")
    })
}

fn attrs_find_ignore<'a>(attrs: &[(Node<'a>, String)]) -> Option<(Node<'a>, String)> {
    attrs.iter().find_map(|(n, t)| {
        let inner = t
            .strip_prefix("#[")
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or("")
            .trim();
        if inner == "ignore"
            || inner.starts_with("ignore ")
            || inner.starts_with("ignore=")
            || inner.starts_with("ignore(")
        {
            Some((*n, t.clone()))
        } else {
            None
        }
    })
}

fn rust_visibility(node: Node<'_>, bytes: &[u8]) -> Visibility {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() == "visibility_modifier" {
            let text = normalize_ws(node_text(child, bytes));
            return if text == "pub" {
                Visibility::Public
            } else {
                Visibility::Internal
            };
        }
    }
    Visibility::Private
}

fn is_rs_allow_attr(text: &str) -> bool {
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.starts_with("#[allow(") || compact.starts_with("#![allow(") {
        return true;
    }
    let Some(rest) = compact
        .strip_prefix("#[cfg_attr(")
        .or_else(|| compact.strip_prefix("#![cfg_attr("))
    else {
        return false;
    };
    let Some(inner) = rest.strip_suffix(")]") else {
        return false;
    };
    let mut depth = 0usize;
    let mut seen_cond_comma = false;
    let mut seg_start = 0usize;
    for (idx, ch) in inner.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                if seen_cond_comma && inner[seg_start..idx].starts_with("allow(") {
                    return true;
                }
                seen_cond_comma = true;
                seg_start = idx + 1;
            }
            _ => {}
        }
    }
    seen_cond_comma && inner[seg_start..].starts_with("allow(")
}

fn join_rs_path(prefix: &str, seg: &str) -> String {
    if prefix.is_empty() {
        seg.to_string()
    } else if seg.is_empty() {
        prefix.to_string()
    } else {
        format!("{prefix}::{seg}")
    }
}

fn split_rs_path(full: &str) -> (&str, &str) {
    match full.rsplit_once("::") {
        Some((src, name)) => (src, name),
        None => ("", full),
    }
}

fn collect_rs_reexports(
    node: Node<'_>,
    prefix: &str,
    bytes: &[u8],
    line: usize,
    out: &mut Vec<Reexport>,
) {
    match node.kind() {
        "identifier" => {
            let name = node_text(node, bytes).trim().to_string();
            if !name.is_empty() {
                out.push(Reexport {
                    exported_name: name.clone(),
                    orig_name: Some(name),
                    source: prefix.to_string(),
                    is_star: false,
                    is_namespace: false,
                    is_type: false,
                    line,
                });
            }
        }
        "self" => {
            if !prefix.is_empty() {
                let (_, last) = split_rs_path(prefix);
                let exported_name = if last.is_empty() { prefix } else { last };
                out.push(Reexport {
                    exported_name: exported_name.to_string(),
                    orig_name: Some("self".to_string()),
                    source: prefix.to_string(),
                    is_star: false,
                    is_namespace: false,
                    is_type: false,
                    line,
                });
            }
        }
        "scoped_identifier" => {
            let full = join_rs_path(prefix, &normalize_ws(node_text(node, bytes)));
            let (source, name) = split_rs_path(&full);
            if !name.is_empty() {
                out.push(Reexport {
                    exported_name: name.to_string(),
                    orig_name: Some(name.to_string()),
                    source: source.to_string(),
                    is_star: false,
                    is_namespace: false,
                    is_type: false,
                    line,
                });
            }
        }
        "use_as_clause" => {
            let (Some(path_n), Some(alias_n)) = (
                node.child_by_field_name("path"),
                node.child_by_field_name("alias"),
            ) else {
                return;
            };
            let alias = node_text(alias_n, bytes).trim();
            if alias.is_empty() || alias == "_" {
                return;
            }
            let full = join_rs_path(prefix, &normalize_ws(node_text(path_n, bytes)));
            let (source, orig) = split_rs_path(&full);
            out.push(Reexport {
                exported_name: alias.to_string(),
                orig_name: (!orig.is_empty()).then(|| orig.to_string()),
                source: source.to_string(),
                is_star: false,
                is_namespace: false,
                is_type: false,
                line,
            });
        }
        "use_wildcard" => {
            let mut cursor = node.walk();
            let sub = node
                .named_children(&mut cursor)
                .find(|c| !is_comment_kind(c.kind()))
                .map(|c| normalize_ws(node_text(c, bytes)))
                .unwrap_or_default();
            let source = join_rs_path(prefix, &sub);
            out.push(Reexport {
                exported_name: "*".to_string(),
                orig_name: None,
                source,
                is_star: true,
                is_namespace: false,
                is_type: false,
                line,
            });
        }
        "scoped_use_list" => {
            let next_prefix = match node.child_by_field_name("path") {
                Some(p) => join_rs_path(prefix, &normalize_ws(node_text(p, bytes))),
                None => prefix.to_string(),
            };
            if let Some(list) = node.child_by_field_name("list") {
                collect_rs_reexports(list, &next_prefix, bytes, line, out);
            }
        }
        "use_list" => {
            let mut cursor = node.walk();
            for item in node.named_children(&mut cursor) {
                if !is_comment_kind(item.kind()) {
                    collect_rs_reexports(item, prefix, bytes, line, out);
                }
            }
        }
        _ => {}
    }
}

fn container_fs_async_override(container: Node<'_>, bytes: &[u8]) -> Option<bool> {
    let mut cursor = container.walk();
    let mut items = Vec::new();
    for child in container.named_children(&mut cursor) {
        if child.kind() != "use_declaration" {
            continue;
        }
        let Some(arg) = child.child_by_field_name("argument") else {
            continue;
        };
        items.clear();
        collect_rs_reexports(arg, "", bytes, 0, &mut items);
        for item in &items {
            if item.exported_name == "fs" {
                if matches!(item.source.as_str(), "std" | "std::fs") {
                    return Some(false);
                }
                if matches!(
                    item.source.as_str(),
                    "tokio"
                        | "tokio::fs"
                        | "async_std"
                        | "async_std::fs"
                        | "smol"
                        | "smol::fs"
                        | "futures"
                        | "futures::fs"
                ) {
                    return Some(true);
                }
            }
        }
    }
    None
}

fn parse_use(node: Node<'_>, bytes: &[u8], sem: &mut FileSemantics) {
    let vis = rust_visibility(node, bytes);
    let Some(arg) = node.child_by_field_name("argument") else {
        return;
    };
    let source = normalize_ws(node_text(arg, bytes));
    let line = node.start_position().row + 1;
    if vis == Visibility::Public {
        sem.exports.push(Export {
            name: source.clone(),
            line,
        });
        collect_rs_reexports(arg, "", bytes, line, &mut sem.reexports);
    }
    sem.imports.push(Import {
        source,
        names: Vec::new(),
        line,
    });
}

fn extract_impl_type(node: Node<'_>, bytes: &[u8]) -> Option<String> {
    let ty = node.child_by_field_name("type")?;
    let raw = node_text(ty, bytes).trim().trim_start_matches('&');
    let base = raw.split('<').next().unwrap_or(raw).trim();
    if base.is_empty() {
        None
    } else {
        Some(base.to_string())
    }
}

fn extract_function(
    node: Node<'_>,
    bytes: &[u8],
    is_test: bool,
    owner: Option<&str>,
    ctx: &RsCtx,
    sem: &mut FileSemantics,
) {
    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };
    let name = node_text(name_node, bytes).to_string();
    let vis = rust_visibility(node, bytes);
    let kind = if is_test {
        SymbolKind::Test
    } else if owner.is_some() {
        SymbolKind::Method
    } else {
        SymbolKind::Function
    };
    let qualified_name = match owner {
        Some(ty) => format!("{ty}::{name}"),
        None => name.clone(),
    };
    let body = node.child_by_field_name("body");
    let signature = extract_signature(node, body, bytes);
    let mut stats = BodyStats::default();
    let (tokens, body_hash) = if let Some(b) = body {
        let mut fn_ctx = ctx.clone();
        fn_ctx.in_async = has_rs_async_modifier(node, bytes);
        scan_body_stats(b, bytes, is_test, &mut stats, &mut fn_ctx, sem, 0);
        if !is_test
            && let Some(last) = {
                let mut cursor = b.walk();
                b.named_children(&mut cursor)
                    .filter(|c| !is_comment_kind(c.kind()))
                    .last()
            }
            && !matches!(
                last.kind(),
                "expression_statement"
                    | "let_declaration"
                    | "return_expression"
                    | "if_expression"
                    | "match_expression"
                    | "for_expression"
                    | "while_expression"
                    | "loop_expression"
                    | "assignment_expression"
                    | "compound_assignment_expr"
                    | "macro_invocation"
                    | "use_declaration"
                    | "mod_item"
            )
            && !last.kind().ends_with("_item")
            && let Some(cond) = extract_return_condition_info(last, last, bytes)
        {
            stats.conditions.push(cond);
        }
        let t = collect_normalized_tokens(b, bytes);
        let h = fnv1a_64_tokens(&t);
        (t, h)
    } else {
        (Vec::new(), fnv1a_64_str(""))
    };
    let span = node_span(node);
    let api_surface =
        (vis == Visibility::Public && !is_test).then(|| extract_callable_api_surface(node, bytes));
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
    if let Some(fp) = fn_node.child_by_field_name("parameters") {
        let mut cursor = fp.walk();
        for child in fp.named_children(&mut cursor) {
            if is_comment_kind(child.kind()) {
                continue;
            }
            match child.kind() {
                "self_parameter" => params.push(ApiParam {
                    name: "self".to_string(),
                    optional: false,
                    type_text: expr::comment_free_text(child, bytes),
                    object_props: Vec::new(),
                    object_rest_hash: None,
                    pass_mode: ParamPassMode::Positional,
                }),
                "variadic_parameter" => params.push(ApiParam {
                    name: "...".to_string(),
                    optional: true,
                    type_text: "...".to_string(),
                    object_props: Vec::new(),
                    object_rest_hash: None,
                    pass_mode: ParamPassMode::Positional,
                }),
                "parameter" => {
                    let name = child
                        .child_by_field_name("pattern")
                        .map(|n| expr::comment_free_text(n, bytes))
                        .unwrap_or_default();
                    let type_text = child
                        .child_by_field_name("type")
                        .map(|n| expr::comment_free_text(n, bytes))
                        .unwrap_or_default();
                    params.push(ApiParam {
                        name,
                        optional: false,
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
        .child_by_field_name("return_type")
        .map(|n| expr::comment_free_text(n, bytes))
        .filter(|s| !s.is_empty());
    let tp_only = fn_node
        .child_by_field_name("type_parameters")
        .map(|n| expr::comment_free_text(n, bytes))
        .filter(|s| !s.is_empty());
    let where_clause = {
        let mut cursor = fn_node.walk();
        fn_node
            .named_children(&mut cursor)
            .find(|c| c.kind() == "where_clause")
            .map(|n| expr::comment_free_text(n, bytes))
            .filter(|s| !s.is_empty())
    };
    let type_params = match (tp_only, where_clause) {
        (Some(tp), Some(wc)) => Some(format!("{tp} {wc}")),
        (Some(tp), None) => Some(tp),
        (None, Some(wc)) => Some(wc),
        (None, None) => None,
    };
    ApiSurface::Callable {
        params,
        return_type,
        return_object: None,
        type_params,
        is_async: has_rs_async_modifier(fn_node, bytes),
    }
}

fn has_rs_async_modifier(node: Node<'_>, bytes: &[u8]) -> bool {
    let mut cursor = node.walk();
    node.named_children(&mut cursor).any(|ch| {
        ch.kind() == "function_modifiers"
            && node_text(ch, bytes)
                .split_whitespace()
                .any(|t| t == "async")
    })
}

fn is_rs_offload_call(call: Node<'_>, bytes: &[u8]) -> bool {
    let Some(func) = call.child_by_field_name("function") else {
        return false;
    };
    let callee = normalize_ws(node_text(func, bytes));
    callee == "spawn_blocking"
        || callee.ends_with("::spawn_blocking")
        || callee == "thread::spawn"
        || callee == "std::thread::spawn"
}

fn extract_simple_item(
    node: Node<'_>,
    bytes: &[u8],
    kind: SymbolKind,
    is_test: bool,
    sem: &mut FileSemantics,
) {
    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };
    let name = node_text(name_node, bytes).to_string();
    let vis = rust_visibility(node, bytes);
    let body = node.child_by_field_name("body");
    let signature = if matches!(kind, SymbolKind::TypeAlias | SymbolKind::Const) {
        normalize_ws(node_text(node, bytes))
    } else {
        extract_signature(node, body, bytes)
    };
    let tokens = body
        .map(|b| collect_normalized_tokens(b, bytes))
        .unwrap_or_else(|| collect_normalized_tokens(node, bytes));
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
        qualified_name: name,
        kind,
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
        auth_guard_count: 0,
        error_handler_count: 0,
        conditions: Vec::new(),
        arith_ops: Vec::new(),
        selections: Vec::new(),
        api_surface: None,
    });
}

fn scan_body_stats(
    body: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    stats: &mut BodyStats,
    ctx: &mut RsCtx,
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
    ctx: &mut RsCtx,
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
        "try_expression" => {
            stats.error_handler_count += 1;
        }
        "macro_invocation" => {
            if let Some(m) = node.child_by_field_name("macro") {
                let mname = normalize_ws(node_text(m, bytes));
                if is_rust_assert_macro(&mname) {
                    stats.assertion_count += 1;
                    if mname == "assert" && is_tautological_rs_assert(node, bytes) {
                        stats.weak_assertion_count += 1;
                    }
                } else if mname == "todo" || mname == "unimplemented" {
                    sem.primitives.push(make_primitive(
                        PrimitiveKind::ProdStub,
                        node_span(node),
                        in_test,
                        normalize_ws(node_text(node, bytes)),
                    ));
                } else if mname == "dbg" {
                    sem.primitives.push(make_primitive(
                        PrimitiveKind::DebugArtifact,
                        node_span(node),
                        in_test,
                        normalize_ws(node_text(node, bytes)),
                    ));
                }
            }
        }
        "call_expression" => {
            check_rs_security_call(node, bytes, in_test, ctx, sem);
            if let Some(func) = node.child_by_field_name("function")
                && func.kind() == "field_expression"
                && let Some(field) = func.child_by_field_name("field")
                && matches!(
                    node_text(field, bytes),
                    "map_err"
                        | "unwrap_or"
                        | "unwrap_or_else"
                        | "unwrap_or_default"
                        | "ok_or"
                        | "ok_or_else"
                )
            {
                stats.error_handler_count += 1;
            }
            if is_rs_offload_call(node, bytes) {
                let mut sync_ctx = ctx.clone();
                sync_ctx.in_async = false;
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    if !is_comment_kind(child.kind()) {
                        scan_node_for_stats(
                            child,
                            bytes,
                            in_test,
                            stats,
                            &mut sync_ctx,
                            sem,
                            depth + 1,
                        );
                    }
                }
                return;
            }
        }
        "async_block" => {
            let mut async_ctx = ctx.clone();
            async_ctx.in_async = true;
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                if !is_comment_kind(child.kind()) {
                    scan_node_for_stats(
                        child,
                        bytes,
                        in_test,
                        stats,
                        &mut async_ctx,
                        sem,
                        depth + 1,
                    );
                }
            }
            return;
        }
        "function_item" => {
            let mut fn_ctx = ctx.clone();
            fn_ctx.in_async = has_rs_async_modifier(node, bytes);
            if let Some(body) = node.child_by_field_name("body") {
                let saved = stats.conditions.len();
                let saved_arith = stats.arith_ops.len();
                let saved_sel = stats.selections.len();
                scan_body_stats(body, bytes, in_test, stats, &mut fn_ctx, sem, depth + 1);
                stats.conditions.truncate(saved);
                stats.arith_ops.truncate(saved_arith);
                stats.selections.truncate(saved_sel);
            }
            return;
        }
        "closure_expression" => {
            let mut cl_ctx = ctx.clone();
            if node_text(node, bytes).trim_start().starts_with("async") {
                cl_ctx.in_async = true;
            }
            let saved = stats.conditions.len();
            let saved_arith = stats.arith_ops.len();
            let saved_sel = stats.selections.len();
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                if !is_comment_kind(child.kind()) {
                    scan_node_for_stats(child, bytes, in_test, stats, &mut cl_ctx, sem, depth + 1);
                }
            }
            stats.conditions.truncate(saved);
            stats.arith_ops.truncate(saved_arith);
            stats.selections.truncate(saved_sel);
            return;
        }
        "while_expression" => {
            if let Some(cond) = node.child_by_field_name("condition")
                && cond.kind() != "let_condition"
                && let Some(body) = node.child_by_field_name("body")
            {
                stats
                    .conditions
                    .push(extract_condition_info(node, cond, body, None, false, bytes));
            }
        }
        "if_expression" => {
            let cond = node.child_by_field_name("condition");
            if let Some(cons) = node.child_by_field_name("consequence") {
                let falsy =
                    cond.is_some_and(|c| super::is_statically_falsy_condition(node_text(c, bytes)));
                let is_guard = !falsy && block_directly_returns(cons);
                if is_guard {
                    stats.guard_count += 1;
                }
                if let Some(cd) = cond {
                    let alt = node.child_by_field_name("alternative");
                    stats
                        .conditions
                        .push(extract_condition_info(node, cd, cons, alt, is_guard, bytes));
                }
                if cond.is_some_and(|c| is_err_let_condition(c, bytes)) {
                    let empty = first_non_comment_named_child(cons).is_none();
                    let commented = has_comment_inside(cons)
                        || has_comment_in_range(node, cons.start_byte(), cons.end_byte());
                    if empty && !commented {
                        sem.primitives.push(make_primitive(
                            PrimitiveKind::EmptyErrorSwallow,
                            node_span(node),
                            in_test,
                            "empty if let Err block",
                        ));
                    } else if !empty {
                        stats.error_handler_count += 1;
                    }
                }
            }
        }
        "return_expression" => {
            if !in_test
                && let Some(arg) = first_non_comment_named_child(node)
                && let Some(cond) = extract_return_condition_info(node, arg, bytes)
            {
                stats.conditions.push(cond);
            }
        }
        "let_declaration" => {
            record_rs_let(node, bytes, ctx);
            if !in_test
                && let (Some(pat), Some(val)) = (
                    node.child_by_field_name("pattern"),
                    node.child_by_field_name("value"),
                )
                && node_text(pat, bytes).trim() == "_"
            {
                let inner = unwrap_rs_expr(val);
                let discards_call = inner.kind() == "call_expression"
                    || (inner.kind() == "await_expression"
                        && inner
                            .named_child(0)
                            .is_some_and(|c| unwrap_rs_expr(c).kind() == "call_expression"));
                if discards_call {
                    sem.primitives.push(make_primitive(
                        PrimitiveKind::EmptyErrorSwallow,
                        node_span(node),
                        false,
                        normalize_ws(node_text(node, bytes)),
                    ));
                }
            }
            if let Some(alt) = node.child_by_field_name("alternative")
                && block_directly_returns(alt)
            {
                stats.guard_count += 1;
            }
        }
        "expression_statement" => {
            if !in_test && let Some(expr) = first_non_comment_named_child(node) {
                let inner = unwrap_rs_expr(expr);
                if inner.kind() == "call_expression"
                    && let Some(func) = inner.child_by_field_name("function")
                    && func.kind() == "field_expression"
                    && func
                        .child_by_field_name("field")
                        .is_some_and(|f| node_text(f, bytes).trim() == "ok")
                    && rs_call_args(inner).is_empty()
                {
                    sem.primitives.push(make_primitive(
                        PrimitiveKind::EmptyErrorSwallow,
                        node_span(node),
                        false,
                        normalize_ws(node_text(node, bytes)),
                    ));
                }
            }
        }
        "match_arm" => {
            if let Some(pat) = node.child_by_field_name("pattern")
                && is_err_pattern(node_text(pat, bytes))
                && let Some(val) = node.child_by_field_name("value")
            {
                if val.kind() == "block" {
                    let empty = first_non_comment_named_child(val).is_none();
                    let commented = has_comment_inside(val)
                        || has_comment_in_range(node, val.start_byte(), val.end_byte());
                    if empty && !commented {
                        sem.primitives.push(make_primitive(
                            PrimitiveKind::EmptyErrorSwallow,
                            node_span(node),
                            in_test,
                            "empty Err match arm",
                        ));
                    } else if !empty {
                        stats.error_handler_count += 1;
                    }
                } else if val.kind() == "unit_expression" {
                    let commented = has_comment_inside(node);
                    if !commented {
                        sem.primitives.push(make_primitive(
                            PrimitiveKind::EmptyErrorSwallow,
                            node_span(node),
                            in_test,
                            "empty Err match arm",
                        ));
                    }
                } else {
                    stats.error_handler_count += 1;
                }
            }
        }
        "attribute_item" => {
            let text = normalize_ws(node_text(node, bytes));
            if is_rs_allow_attr(&text) {
                sem.primitives.push(make_primitive(
                    PrimitiveKind::LintSuppression,
                    node_span(node),
                    in_test,
                    text,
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

fn is_rust_assert_macro(name: &str) -> bool {
    matches!(
        name,
        "assert"
            | "assert_eq"
            | "assert_ne"
            | "debug_assert"
            | "debug_assert_eq"
            | "debug_assert_ne"
    ) || name.starts_with("insta::assert")
}

fn block_directly_returns(block: Node<'_>) -> bool {
    let mut cursor = block.walk();
    block
        .named_children(&mut cursor)
        .filter(|c| !is_comment_kind(c.kind()))
        .any(|c| {
            c.kind() == "return_expression"
                || (c.kind() == "expression_statement"
                    && c.named_child(0)
                        .is_some_and(|e| e.kind() == "return_expression"))
        })
}

fn is_err_let_condition(cond: Node<'_>, bytes: &[u8]) -> bool {
    cond.kind() == "let_condition"
        && cond
            .child_by_field_name("pattern")
            .is_some_and(|p| is_err_pattern(node_text(p, bytes)))
}

fn is_err_pattern(pat: &str) -> bool {
    let trimmed = pat.trim();
    trimmed.starts_with("Err(")
        || trimmed.contains(" Err(")
        || trimmed.contains("|Err(")
        || trimmed.contains("| Err(")
}

fn is_tautological_rs_assert(node: Node<'_>, bytes: &[u8]) -> bool {
    let mut cursor = node.walk();
    let Some(tt) = node
        .named_children(&mut cursor)
        .find(|c| c.kind() == "token_tree")
    else {
        return false;
    };
    let text = normalize_ws(node_text(tt, bytes));
    let inner = text
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .unwrap_or(&text)
        .trim();
    let first = inner.split(',').next().unwrap_or("").trim();
    first.trim_matches(|c| c == '(' || c == ')').trim() == "true"
}

fn seed_rs_consts(container: Node<'_>, bytes: &[u8], vars: &mut HashMap<String, LocalVarKind>) {
    let mut cursor = container.walk();
    for child in container.named_children(&mut cursor) {
        if child.kind() == "const_item"
            && let (Some(name_n), Some(val_n)) = (
                child.child_by_field_name("name"),
                child.child_by_field_name("value"),
            )
        {
            let name = node_text(name_n, bytes).trim().to_string();
            let kind = classify_rs_expr(val_n, bytes, vars);
            vars.insert(name, kind);
        }
    }
}

fn record_rs_let(node: Node<'_>, bytes: &[u8], ctx: &mut RsCtx) {
    let (Some(pat), Some(val)) = (
        node.child_by_field_name("pattern"),
        node.child_by_field_name("value"),
    ) else {
        return;
    };
    let name = node_text(pat, bytes)
        .trim()
        .strip_prefix("mut ")
        .unwrap_or_else(|| node_text(pat, bytes).trim())
        .trim();
    if name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') && !name.is_empty() {
        let kind = classify_rs_expr(val, bytes, &ctx.vars);
        ctx.vars.insert(name.to_string(), kind);
        if rs_expr_is_shell_cmd_root(val, bytes, ctx) {
            ctx.shell_cmd_vars.insert(name.to_string());
        } else {
            ctx.shell_cmd_vars.remove(name);
        }
        if rs_expr_has_shell_flag(val, bytes, ctx) {
            ctx.shell_flag_vars.insert(name.to_string());
        } else {
            ctx.shell_flag_vars.remove(name);
        }
    }
}

fn unwrap_rs_expr<'a>(mut node: Node<'a>) -> Node<'a> {
    loop {
        match node.kind() {
            "parenthesized_expression" => {
                let Some(inner) = node.named_child(0) else {
                    break;
                };
                node = inner;
            }
            "reference_expression" => {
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

fn unquote_rs(s: &str) -> &str {
    let t = s.trim();
    if let Some(rest) = t.strip_prefix("r#") {
        return rest.strip_suffix("#").unwrap_or(rest).trim_matches('"');
    }
    if let Some(rest) = t.strip_prefix('r')
        && rest.starts_with('"')
    {
        return rest.trim_matches('"');
    }
    t.trim_matches('"')
}

fn is_rs_string_lit(node: Node<'_>) -> bool {
    matches!(node.kind(), "string_literal" | "raw_string_literal")
}

fn split_token_tree_args(tt_text: &str) -> Vec<String> {
    let s = tt_text.trim();
    let inner = s
        .strip_prefix('(')
        .and_then(|x| x.strip_suffix(')'))
        .or_else(|| s.strip_prefix('[').and_then(|x| x.strip_suffix(']')))
        .or_else(|| s.strip_prefix('{').and_then(|x| x.strip_suffix('}')))
        .unwrap_or(s);
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut depth = 0i32;
    let mut in_str = false;
    let mut escape = false;
    for ch in inner.chars() {
        if in_str {
            cur.push(ch);
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => {
                in_str = true;
                cur.push(ch);
            }
            '(' | '[' | '{' => {
                depth += 1;
                cur.push(ch);
            }
            ')' | ']' | '}' => {
                depth -= 1;
                cur.push(ch);
            }
            ',' if depth == 0 => {
                let part = cur.trim();
                if !part.is_empty() {
                    out.push(part.to_string());
                }
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    let tail = cur.trim();
    if !tail.is_empty() {
        out.push(tail.to_string());
    }
    out
}

fn is_rs_static_or_placeholder_text(text: &str, vars: &HashMap<String, LocalVarKind>) -> bool {
    let t = text.trim().trim_start_matches('&').trim();
    if t.is_empty() {
        return true;
    }
    if t.starts_with('"') || t.starts_with("r\"") || t.starts_with("r#") {
        return true;
    }
    if is_placeholder_expr(t) {
        return true;
    }
    let ident = t.split_once('=').map(|(_, rhs)| rhs.trim()).unwrap_or(t);
    !ident.is_empty()
        && ident
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && matches!(
            vars.get(ident),
            Some(LocalVarKind::StaticLiteral | LocalVarKind::PlaceholderOnly)
        )
}

fn classify_rs_format_macro(
    mac: Node<'_>,
    bytes: &[u8],
    vars: &HashMap<String, LocalVarKind>,
) -> LocalVarKind {
    let mut cursor = mac.walk();
    let Some(tt) = mac
        .named_children(&mut cursor)
        .find(|c| c.kind() == "token_tree")
    else {
        return LocalVarKind::DynamicString;
    };
    let args = split_token_tree_args(node_text(tt, bytes));
    let Some(fmt) = args.first() else {
        return LocalVarKind::DynamicString;
    };
    let fmt_text = unquote_rs(fmt);
    if !looks_like_sql_text(fmt_text) {
        return LocalVarKind::DynamicString;
    }
    // Check inline named/captured format args like `{user_id}` across both 1-arg and multi-arg calls.
    let named_args: Vec<&str> = args[1..]
        .iter()
        .filter_map(|a| {
            let (lhs, _) = a.split_once('=')?;
            if lhs.ends_with(['!', '<', '>']) {
                return None;
            }
            Some(lhs.trim())
        })
        .collect();
    let mut rest = fmt_text;
    while let Some(open) = rest.find('{') {
        rest = &rest[open + 1..];
        if rest.starts_with('{') {
            rest = &rest[1..];
            continue;
        }
        if let Some(close) = rest.find('}') {
            let captured = rest[..close].split(':').next().unwrap_or("").trim();
            let is_positional = captured.is_empty() || captured.bytes().all(|b| b.is_ascii_digit());
            if !is_positional
                && !named_args.contains(&captured)
                && !is_rs_static_or_placeholder_text(captured, vars)
            {
                return LocalVarKind::DynamicSql;
            }
            rest = &rest[close + 1..];
        } else {
            break;
        }
    }
    if args.len() == 1 {
        return LocalVarKind::StaticLiteral;
    }
    let any_dynamic = args[1..]
        .iter()
        .any(|a| !is_rs_static_or_placeholder_text(a, vars));
    if any_dynamic {
        LocalVarKind::DynamicSql
    } else {
        LocalVarKind::StaticLiteral
    }
}

fn classify_rs_expr(
    node: Node<'_>,
    bytes: &[u8],
    vars: &HashMap<String, LocalVarKind>,
) -> LocalVarKind {
    let n = unwrap_rs_expr(node);
    match n.kind() {
        "string_literal" | "raw_string_literal" | "integer_literal" | "float_literal"
        | "boolean_literal" => LocalVarKind::StaticLiteral,
        "macro_invocation" => {
            let mname = n
                .child_by_field_name("macro")
                .map(|m| normalize_ws(node_text(m, bytes)))
                .unwrap_or_default();
            if mname == "format" || mname == "std::format" {
                classify_rs_format_macro(n, bytes, vars)
            } else if is_placeholder_expr(node_text(n, bytes)) {
                LocalVarKind::PlaceholderOnly
            } else {
                LocalVarKind::DynamicString
            }
        }
        "call_expression" => {
            if let Some(func) = n.child_by_field_name("function")
                && func.kind() == "field_expression"
                && func.child_by_field_name("field").is_some_and(|f| {
                    matches!(node_text(f, bytes), "as_str" | "to_string" | "to_owned")
                })
                && let Some(val) = func.child_by_field_name("value")
            {
                return classify_rs_expr(val, bytes, vars);
            }
            if is_placeholder_expr(node_text(n, bytes)) {
                LocalVarKind::PlaceholderOnly
            } else {
                LocalVarKind::DynamicString
            }
        }
        "binary_expression" => {
            let mut parts = Vec::new();
            if flatten_rs_plus(n, bytes, &mut parts) {
                let mut static_text = String::new();
                let mut has_dynamic = false;
                let mut all_static = true;
                for p in &parts {
                    let unwrapped = unwrap_rs_str_conv(*p, bytes);
                    if is_rs_string_lit(unwrapped) {
                        static_text.push_str(unquote_rs(node_text(unwrapped, bytes)));
                    } else {
                        let k = classify_rs_expr(unwrapped, bytes, vars);
                        if !matches!(k, LocalVarKind::StaticLiteral) {
                            all_static = false;
                        }
                        if !matches!(
                            k,
                            LocalVarKind::StaticLiteral | LocalVarKind::PlaceholderOnly
                        ) {
                            has_dynamic = true;
                        }
                    }
                }
                if !has_dynamic && all_static {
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

fn rs_call_args<'a>(call: Node<'a>) -> Vec<Node<'a>> {
    let Some(args) = call.child_by_field_name("arguments") else {
        return Vec::new();
    };
    let mut ac = args.walk();
    args.named_children(&mut ac).collect()
}

fn unwrap_rs_str_conv<'a>(mut node: Node<'a>, bytes: &[u8]) -> Node<'a> {
    loop {
        let n = unwrap_rs_expr(node);
        if n.kind() == "call_expression"
            && let Some(func) = n.child_by_field_name("function")
            && func.kind() == "field_expression"
            && func
                .child_by_field_name("field")
                .is_some_and(|f| matches!(node_text(f, bytes), "as_str" | "to_string" | "to_owned"))
            && let Some(val) = func.child_by_field_name("value")
        {
            node = val;
            continue;
        }
        return n;
    }
}

fn flatten_rs_plus<'a>(node: Node<'a>, bytes: &'a [u8], out: &mut Vec<Node<'a>>) -> bool {
    let n = unwrap_rs_expr(node);
    if n.kind() == "binary_expression"
        && n.child_by_field_name("operator")
            .is_some_and(|op| node_text(op, bytes).trim() == "+")
        && let (Some(l), Some(r)) = (
            n.child_by_field_name("left"),
            n.child_by_field_name("right"),
        )
    {
        flatten_rs_plus(l, bytes, out);
        flatten_rs_plus(r, bytes, out);
        return true;
    }
    out.push(n);
    false
}

fn rs_expr_is_shell_cmd_root(mut node: Node<'_>, bytes: &[u8], ctx: &RsCtx) -> bool {
    loop {
        let n = unwrap_rs_expr(node);
        match n.kind() {
            "identifier" => return ctx.shell_cmd_vars.contains(node_text(n, bytes).trim()),
            "call_expression" => {
                let Some(func) = n.child_by_field_name("function") else {
                    return false;
                };
                match func.kind() {
                    "scoped_identifier" => {
                        let fname = normalize_ws(node_text(func, bytes));
                        if matches!(
                            fname.as_str(),
                            "Command::new"
                                | "std::process::Command::new"
                                | "tokio::process::Command::new"
                        ) {
                            let args = rs_call_args(n);
                            if let Some(&first) = args.first()
                                && is_rs_string_lit(unwrap_rs_expr(first))
                            {
                                let shell = unquote_rs(node_text(unwrap_rs_expr(first), bytes));
                                return matches!(
                                    shell,
                                    "sh" | "bash" | "/bin/sh" | "/bin/bash" | "cmd" | "cmd.exe"
                                );
                            }
                        }
                        return false;
                    }
                    "field_expression" => {
                        let Some(val) = func.child_by_field_name("value") else {
                            return false;
                        };
                        node = val;
                    }
                    _ => return false,
                }
            }
            _ => return false,
        }
    }
}

fn rs_expr_has_shell_flag(mut node: Node<'_>, bytes: &[u8], ctx: &RsCtx) -> bool {
    loop {
        let n = unwrap_rs_expr(node);
        match n.kind() {
            "identifier" => return ctx.shell_flag_vars.contains(node_text(n, bytes).trim()),
            "call_expression" => {
                let Some(func) = n.child_by_field_name("function") else {
                    return false;
                };
                if func.kind() != "field_expression" {
                    return false;
                }
                let Some(prev) = func.child_by_field_name("value") else {
                    return false;
                };
                let method = func
                    .child_by_field_name("field")
                    .map(|f| node_text(f, bytes))
                    .unwrap_or("");
                if method == "arg"
                    && let Some(&flag_arg) = rs_call_args(n).first()
                    && is_rs_string_lit(unwrap_rs_expr(flag_arg))
                    && is_shell_flag_str(unquote_rs(node_text(unwrap_rs_expr(flag_arg), bytes)))
                    && rs_expr_is_shell_cmd_root(prev, bytes, ctx)
                {
                    return true;
                }
                node = prev;
            }
            _ => return false,
        }
    }
}

fn is_shell_flag_str(s: &str) -> bool {
    matches!(s, "-c" | "/c" | "/C")
}

fn is_outermost_call_in_chain(call: Node<'_>) -> bool {
    let Some(parent) = call.parent() else {
        return true;
    };
    !(parent.kind() == "field_expression"
        && parent
            .parent()
            .is_some_and(|gp| gp.kind() == "call_expression"))
}

fn check_rs_cors_chain(call: Node<'_>, bytes: &[u8], in_test: bool, sem: &mut FileSemantics) {
    if !is_outermost_call_in_chain(call) {
        return;
    }
    let mut has_origin_any = false;
    let mut has_creds_true = false;
    let mut is_cors_layer = false;
    let mut cur = call;
    loop {
        if cur.kind() == "call_expression"
            && let Some(func) = cur.child_by_field_name("function")
        {
            match func.kind() {
                "field_expression" => {
                    let method = func
                        .child_by_field_name("field")
                        .map(|f| node_text(f, bytes))
                        .unwrap_or("");
                    let args = rs_call_args(cur);
                    if method == "allow_origin"
                        && let Some(&first) = args.first()
                    {
                        let txt = normalize_ws(node_text(first, bytes));
                        if txt == "Any"
                            || txt.ends_with("::Any")
                            || txt == "AllowOrigin::any()"
                            || txt == "\"*\""
                        {
                            has_origin_any = true;
                        }
                    } else if method == "allow_credentials"
                        && let Some(&first) = args.first()
                        && node_text(unwrap_rs_expr(first), bytes).trim() == "true"
                    {
                        has_creds_true = true;
                    }
                    if let Some(val) = func.child_by_field_name("value") {
                        cur = val;
                        continue;
                    }
                }
                "scoped_identifier" => {
                    let fname = normalize_ws(node_text(func, bytes));
                    if fname.contains("CorsLayer") {
                        is_cors_layer = true;
                    }
                }
                _ => {}
            }
        }
        break;
    }
    if is_cors_layer && has_origin_any && has_creds_true {
        sem.primitives.push(make_primitive(
            PrimitiveKind::CorsWildcardCredentials,
            node_span(call),
            in_test,
            normalize_ws(node_text(call, bytes)),
        ));
    }
}

fn check_rs_security_call(
    call: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    ctx: &mut RsCtx,
    sem: &mut FileSemantics,
) {
    let Some(func) = call.child_by_field_name("function") else {
        return;
    };
    let args = rs_call_args(call);

    // CorsLayer builder chain
    check_rs_cors_chain(call, bytes, in_test, sem);

    // BlockingInAsync: std::thread::sleep / thread::sleep / std::fs::* / imported fs::* inside async fn
    if ctx.in_async && !in_test {
        let callee = normalize_ws(node_text(func, bytes));
        let is_std_fs_blocking = matches!(
            callee.as_str(),
            "std::thread::sleep"
                | "thread::sleep"
                | "std::fs::read"
                | "std::fs::read_to_string"
                | "std::fs::write"
                | "std::fs::copy"
                | "std::fs::remove_file"
                | "std::fs::create_dir_all"
                | "std::fs::metadata"
                | "std::fs::OpenOptions"
        ) || callee.starts_with("std::fs::OpenOptions::");
        let is_imported_fs_blocking = !ctx.imports_async_fs
            && (matches!(
                callee.as_str(),
                "fs::read" | "fs::read_to_string" | "fs::write" | "fs::OpenOptions"
            ) || callee.starts_with("fs::OpenOptions::"));
        if is_std_fs_blocking || is_imported_fs_blocking {
            sem.primitives.push(make_primitive(
                PrimitiveKind::BlockingInAsync,
                node_span(call),
                false,
                normalize_ws(node_text(call, bytes)),
            ));
        }
    }

    match func.kind() {
        "field_expression" => {
            let method = func
                .child_by_field_name("field")
                .map(|f| node_text(f, bytes))
                .unwrap_or("");
            match method {
                "danger_accept_invalid_certs" | "danger_accept_invalid_hostnames" => {
                    if let Some(&first) = args.first()
                        && node_text(unwrap_rs_expr(first), bytes).trim() == "true"
                    {
                        sem.primitives.push(make_primitive(
                            PrimitiveKind::TlsVerificationDisabled,
                            node_span(call),
                            in_test,
                            normalize_ws(node_text(call, bytes)),
                        ));
                    }
                }
                "insecure_disable_signature_validation" => {
                    sem.primitives.push(make_primitive(
                        PrimitiveKind::AuthBypass,
                        node_span(call),
                        in_test,
                        normalize_ws(node_text(call, bytes)),
                    ));
                }
                "arg" => {
                    if let Some(&cmd_arg) = args.first()
                        && let Some(prev_node) = func.child_by_field_name("value")
                    {
                        let prev_unwrapped = unwrap_rs_expr(prev_node);
                        let cmd_unwrapped = unwrap_rs_expr(cmd_arg);
                        if prev_unwrapped.kind() == "identifier"
                            && ctx
                                .shell_cmd_vars
                                .contains(node_text(prev_unwrapped, bytes).trim())
                            && is_rs_string_lit(cmd_unwrapped)
                            && is_shell_flag_str(unquote_rs(node_text(cmd_unwrapped, bytes)))
                        {
                            ctx.shell_flag_vars
                                .insert(node_text(prev_unwrapped, bytes).trim().to_string());
                        } else if rs_expr_has_shell_flag(prev_node, bytes, ctx)
                            && !matches!(
                                classify_rs_expr(cmd_arg, bytes, &ctx.vars),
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
                "args" => {
                    if let Some(&first) = args.first()
                        && rs_expr_is_shell_cmd_root(call, bytes, ctx)
                    {
                        let inner = unwrap_rs_expr(first);
                        let elems = match inner.kind() {
                            "array_expression" => {
                                let mut ec = inner.walk();
                                inner
                                    .named_children(&mut ec)
                                    .map(|e| normalize_ws(node_text(e, bytes)))
                                    .collect::<Vec<_>>()
                            }
                            "macro_invocation" => {
                                let mut mc = inner.walk();
                                inner
                                    .named_children(&mut mc)
                                    .find(|c| c.kind() == "token_tree")
                                    .map(|tt| split_token_tree_args(node_text(tt, bytes)))
                                    .unwrap_or_default()
                            }
                            _ => Vec::new(),
                        };
                        if elems.len() >= 2
                            && is_shell_flag_str(unquote_rs(&elems[0]))
                            && !is_rs_static_or_placeholder_text(&elems[1], &ctx.vars)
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
                m if is_sql_sink_method(m) => {
                    if let Some(&sql_arg) = args.first()
                        && matches!(
                            classify_rs_expr(sql_arg, bytes, &ctx.vars),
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
                _ => {}
            }
        }
        "scoped_identifier" => {
            let fname = normalize_ws(node_text(func, bytes));
            let last = fname.rsplit("::").next().unwrap_or(&fname);
            if is_sql_sink_method(last)
                && let Some(&sql_arg) = args.first()
                && matches!(
                    classify_rs_expr(sql_arg, bytes, &ctx.vars),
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
        _ => {}
    }
}
