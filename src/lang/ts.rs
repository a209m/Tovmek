use std::collections::{HashMap, HashSet};

use tree_sitter::{Node, Tree};

use crate::ir::{
    ApiParam, ApiProp, ApiReturnObject, ApiSurface, ArithOpInfo, ConditionExpr, ConditionInfo,
    ConditionKind, Export, FileSemantics, Import, ImportRef, LogicalOp, ParamPassMode,
    PrimitiveKind, Reexport, SelectionInfo, Symbol, SymbolKind, Visibility, fnv1a_64_str,
    fnv1a_64_tokens,
};
use crate::lang::{
    LocalVarKind, collect_normalized_tokens,
    cond::{
        extract_condition_info, extract_predicate_return_info, extract_return_condition_info,
        parse_condition_expr, strip_outer_parens,
    },
    expr, extract_signature, first_non_comment_named_child, has_comment_in_range,
    has_comment_inside, is_comment_kind, is_placeholder_expr, is_sql_sink_method, is_stub_message,
    looks_like_sql_text, make_primitive, make_primitive_with_fp_key, node_span, node_text,
    normalize_ws,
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
struct TsCtx {
    cp_ns_aliases: std::collections::HashSet<String>,
    cp_exec_aliases: std::collections::HashSet<String>,
    imports_jwt_decode_pkg: bool,
    fn_calls_jwt_verify: bool,
    in_async: bool,
    in_predicate: bool,
    class_auth_guards: u16,
    vars: HashMap<String, LocalVarKind>,
    sql_vars: std::collections::HashSet<String>,
    promise_vars: HashSet<String>,
    promise_fns: HashSet<String>,
    promise_methods: HashSet<String>,
}

pub fn extract(bytes: &[u8], tree: &Tree, file_is_test: bool, sem: &mut FileSemantics) {
    let root = tree.root_node();
    collect_comments(root, bytes, file_is_test, sem);
    let (cp_ns_aliases, cp_exec_aliases, imports_jwt_decode_pkg) =
        detect_child_process_import(root, bytes);
    let mut ctx = TsCtx {
        cp_ns_aliases,
        cp_exec_aliases,
        imports_jwt_decode_pkg,
        fn_calls_jwt_verify: body_calls_jwt_verify(root, bytes),
        in_async: false,
        in_predicate: false,
        class_auth_guards: 0,
        vars: HashMap::new(),
        sql_vars: std::collections::HashSet::new(),
        promise_vars: HashSet::new(),
        promise_fns: HashSet::new(),
        promise_methods: HashSet::new(),
    };
    seed_scope_vars(root, bytes, &mut ctx);
    walk_statements(root, bytes, file_is_test, false, None, &mut ctx, sem);
    promote_local_exports(root, bytes, sem);
}

fn has_local_export(sem: &FileSemantics, name: &str) -> bool {
    sem.exports.iter().any(|e| {
        e.name == name
            && !sem
                .reexports
                .iter()
                .any(|r| r.line == e.line && r.exported_name == e.name)
    })
}

fn promote_local_exports(root: Node<'_>, bytes: &[u8], sem: &mut FileSemantics) {
    let mut cursor = root.walk();
    for stmt in root.named_children(&mut cursor) {
        if stmt.kind() != "export_statement" || stmt.child_by_field_name("source").is_some() {
            continue;
        }
        let mut sc = stmt.walk();
        let mut is_default = false;
        let mut stmt_is_type = false;
        for c in stmt.children(&mut sc) {
            match c.kind() {
                "default" => is_default = true,
                "type" => stmt_is_type = true,
                _ => {}
            }
        }
        let mut cc = stmt.walk();
        let mut saw_clause = false;
        for child in stmt.named_children(&mut cc) {
            if child.kind() != "export_clause" {
                continue;
            }
            saw_clause = true;
            let mut ec = child.walk();
            for spec in child.named_children(&mut ec) {
                if spec.kind() != "export_specifier" {
                    continue;
                }
                let mut spc = spec.walk();
                let spec_is_type =
                    stmt_is_type || spec.children(&mut spc).any(|c| c.kind() == "type");
                let Some(orig_node) = spec
                    .child_by_field_name("name")
                    .or_else(|| spec.named_child(0))
                else {
                    continue;
                };
                let exported_node = spec.child_by_field_name("alias").unwrap_or(orig_node);
                let orig_name = node_text(orig_node, bytes);
                let exported_name = node_text(exported_node, bytes);
                let line = exported_node.start_position().row + 1;
                for sym in &mut sem.symbols {
                    if sym.qualified_name == orig_name
                        && sym.name == orig_name
                        && (!spec_is_type
                            || matches!(sym.kind, SymbolKind::Interface | SymbolKind::TypeAlias))
                    {
                        sym.visibility = Visibility::Public;
                        if !spec_is_type && exported_name == "default" {
                            let span_pair = (sym.span.start_byte, sym.span.end_byte);
                            if !sem.default_export_spans.contains(&span_pair) {
                                sem.default_export_spans.push(span_pair);
                            }
                        }
                        if !spec_is_type && exported_name != orig_name && exported_name != "default"
                        {
                            let entry = (
                                sym.span.start_byte,
                                sym.span.end_byte,
                                exported_name.to_string(),
                            );
                            if !sem.local_export_aliases.contains(&entry) {
                                sem.local_export_aliases.push(entry);
                            }
                        }
                    }
                }
                if !spec_is_type && !has_local_export(sem, exported_name) {
                    sem.exports.push(Export {
                        name: exported_name.to_string(),
                        line,
                    });
                }
            }
        }
        if !saw_clause && is_default && !stmt_is_type {
            let val_opt = stmt.child_by_field_name("value").or_else(|| {
                let mut vc = stmt.walk();
                stmt.named_children(&mut vc)
                    .find(|ch| !is_comment_kind(ch.kind()) && ch.kind() != "decorator")
            });
            if let Some(val) = val_opt {
                let unwrapped = unwrap_ts_fn_value(val);
                if unwrapped.kind() == "identifier" {
                    let orig_name = node_text(unwrapped, bytes);
                    let line = unwrapped.start_position().row + 1;
                    for sym in &mut sem.symbols {
                        if sym.qualified_name == orig_name && sym.name == orig_name {
                            sym.visibility = Visibility::Public;
                            let span_pair = (sym.span.start_byte, sym.span.end_byte);
                            if !sem.default_export_spans.contains(&span_pair) {
                                sem.default_export_spans.push(span_pair);
                            }
                        }
                    }
                    if !has_local_export(sem, "default") {
                        sem.exports.push(Export {
                            name: "default".to_string(),
                            line,
                        });
                    }
                }
            }
        }
    }
}

fn collect_comments(root: Node<'_>, bytes: &[u8], file_is_test: bool, sem: &mut FileSemantics) {
    if std::str::from_utf8(bytes).is_ok_and(|s| {
        !s.contains("@ts-")
            && !s.contains("eslint-disable")
            && !s.contains("biome-ignore")
            && !s.contains("oxlint-disable")
            && !s.contains("istanbul ignore")
            && !s.contains("c8 ignore")
            && !s.contains("v8 ignore")
            && !s.contains("nosemgrep")
    }) {
        return;
    }
    let mut cursor = root.walk();
    let mut stack = vec![root];
    while let Some(cur) = stack.pop() {
        if is_comment_kind(cur.kind()) {
            let text = node_text(cur, bytes);
            let body = super::comment_directive_body(text);
            let mut matched = false;
            for line in body.lines() {
                let l = line.trim().trim_start_matches('*').trim_start();
                for marker in [
                    "@ts-ignore",
                    "@ts-expect-error",
                    "@ts-nocheck",
                    "eslint-disable",
                    "biome-ignore",
                    "oxlint-disable",
                    "istanbul ignore",
                    "c8 ignore",
                    "v8 ignore",
                    "nosemgrep",
                ] {
                    if marker == "@ts-expect-error" && file_is_test {
                        continue;
                    }
                    if l.starts_with(marker) {
                        sem.primitives.push(make_primitive(
                            PrimitiveKind::LintSuppression,
                            node_span(cur),
                            file_is_test,
                            normalize_ws(text),
                        ));
                        matched = true;
                        break;
                    }
                }
                if matched {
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
    exported: bool,
    owner: Option<&str>,
    ctx: &mut TsCtx,
    sem: &mut FileSemantics,
) {
    let mut pending_auth_guards = 0u16;
    let mut cursor = container.walk();
    for child in container.named_children(&mut cursor) {
        if is_comment_kind(child.kind()) {
            continue;
        }
        if child.kind() == "decorator" {
            check_ts_decorator(child, bytes, in_test, sem);
            if !in_test && is_ts_auth_decorator(child, bytes) {
                pending_auth_guards = pending_auth_guards.saturating_add(1);
            }
            continue;
        }
        let extra = std::mem::take(&mut pending_auth_guards);
        match child.kind() {
            "import_statement" => {
                if let Some(imp) = parse_import(child, bytes) {
                    collect_import_refs(child, &imp.source, bytes, &mut sem.import_refs);
                    sem.imports.push(imp);
                }
            }
            "export_statement" => {
                handle_export(child, bytes, in_test, owner, extra, ctx, sem);
            }
            "function_declaration" | "generator_function_declaration" => {
                let vis = if exported {
                    Visibility::Public
                } else {
                    Visibility::Private
                };
                if let Some(sym) =
                    extract_function(child, bytes, vis, in_test, owner, extra, ctx, sem)
                {
                    if vis == Visibility::Public {
                        sem.exports.push(Export {
                            name: sym.name.clone(),
                            line: sym.span.start_line,
                        });
                    }
                    sem.symbols.push(sym);
                }
            }
            "method_definition" => {
                check_child_decorators(child, bytes, in_test, sem);
                let vis = if exported {
                    Visibility::Public
                } else {
                    method_visibility(child, bytes)
                };
                if let Some(sym) =
                    extract_method(child, bytes, vis, in_test, owner, extra, ctx, sem)
                {
                    sem.symbols.push(sym);
                }
            }
            "class_declaration" | "abstract_class_declaration" => {
                let vis = if exported {
                    Visibility::Public
                } else {
                    Visibility::Private
                };
                extract_class(child, bytes, vis, in_test, extra, ctx, sem);
            }
            "interface_declaration" => {
                let vis = if exported {
                    Visibility::Public
                } else {
                    Visibility::Private
                };
                if let Some(sym) =
                    extract_simple_decl(child, bytes, SymbolKind::Interface, vis, in_test)
                {
                    if vis == Visibility::Public {
                        sem.exports.push(Export {
                            name: sym.name.clone(),
                            line: sym.span.start_line,
                        });
                    }
                    sem.symbols.push(sym);
                }
            }
            "type_alias_declaration" => {
                let vis = if exported {
                    Visibility::Public
                } else {
                    Visibility::Private
                };
                if let Some(sym) =
                    extract_simple_decl(child, bytes, SymbolKind::TypeAlias, vis, in_test)
                {
                    if vis == Visibility::Public {
                        sem.exports.push(Export {
                            name: sym.name.clone(),
                            line: sym.span.start_line,
                        });
                    }
                    sem.symbols.push(sym);
                }
            }
            "enum_declaration" => {
                let vis = if exported {
                    Visibility::Public
                } else {
                    Visibility::Private
                };
                if let Some(sym) = extract_simple_decl(child, bytes, SymbolKind::Enum, vis, in_test)
                {
                    if vis == Visibility::Public {
                        sem.exports.push(Export {
                            name: sym.name.clone(),
                            line: sym.span.start_line,
                        });
                    }
                    sem.symbols.push(sym);
                }
            }
            "lexical_declaration" | "variable_declaration" => {
                extract_lexical_decls(
                    child,
                    bytes,
                    DeclScope {
                        exported,
                        in_test,
                        owner,
                        extra_auth_guards: extra,
                    },
                    ctx,
                    sem,
                );
            }
            "public_field_definition" => {
                if let Some(cls) = owner {
                    extract_class_field(child, bytes, in_test, cls, extra, ctx, sem);
                } else {
                    let mut dummy = BodyStats::default();
                    scan_node_for_stats(child, bytes, in_test, &mut dummy, ctx, sem);
                }
            }
            "expression_statement" => {
                if let Some(expr) = first_non_comment_named_child(child) {
                    if expr.kind() == "call_expression" {
                        handle_call_statement(expr, bytes, in_test, owner, ctx, sem);
                    } else if expr.kind() == "assignment_expression" {
                        handle_assignment_statement(expr, bytes, in_test, owner, extra, ctx, sem);
                    } else {
                        let mut dummy = BodyStats::default();
                        scan_node_for_stats(expr, bytes, in_test, &mut dummy, ctx, sem);
                    }
                }
            }
            "for_statement" | "for_in_statement" => {
                let saved_promise_vars = ctx.promise_vars.clone();
                let saved_promise_fns = ctx.promise_fns.clone();
                if child.kind() == "for_in_statement"
                    && let Some(left) = child.child_by_field_name("left")
                {
                    clear_pattern_promise_bindings(left, bytes, ctx);
                }
                if let Some(body) = child.child_by_field_name("body") {
                    if body.kind() == "statement_block" {
                        walk_statements(body, bytes, in_test, false, owner, ctx, sem);
                    } else if body.kind() == "expression_statement"
                        && let Some(expr) = first_non_comment_named_child(body)
                        && expr.kind() == "call_expression"
                    {
                        handle_call_statement(expr, bytes, in_test, owner, ctx, sem);
                    }
                }
                ctx.promise_vars = saved_promise_vars;
                ctx.promise_fns = saved_promise_fns;
            }
            "try_statement" | "if_statement" | "throw_statement" | "debugger_statement" => {
                let mut dummy = BodyStats::default();
                scan_node_for_stats(child, bytes, in_test, &mut dummy, ctx, sem);
            }
            _ => {}
        }
    }
}

fn handle_export(
    node: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    owner: Option<&str>,
    extra_auth_guards: u16,
    ctx: &mut TsCtx,
    sem: &mut FileSemantics,
) {
    let mut handled_decl = false;
    let source = node
        .child_by_field_name("source")
        .map(|s| unquote(node_text(s, bytes)).to_string());
    let (is_default, stmt_is_type, has_star, ns_export_name) = {
        let mut dc = node.walk();
        let mut def = false;
        let mut ty = false;
        let mut star = false;
        let mut ns = None;
        for c in node.children(&mut dc) {
            match c.kind() {
                "default" => def = true,
                "type" => ty = true,
                "*" => star = true,
                "namespace_export" => {
                    ns = Some(
                        c.named_child(0)
                            .map(|id| node_text(id, bytes).to_string())
                            .unwrap_or_else(|| "*".to_string()),
                    );
                }
                _ => {}
            }
        }
        (def, ty, star, ns)
    };
    if let Some(ref src) = source {
        let line = node.start_position().row + 1;
        if let Some(ns_name) = ns_export_name {
            sem.reexports.push(Reexport {
                exported_name: ns_name,
                orig_name: None,
                source: src.clone(),
                is_star: false,
                is_namespace: true,
                is_type: stmt_is_type,
                line,
            });
            handled_decl = true;
        } else if has_star {
            sem.reexports.push(Reexport {
                exported_name: "*".to_string(),
                orig_name: None,
                source: src.clone(),
                is_star: true,
                is_namespace: false,
                is_type: stmt_is_type,
                line,
            });
            if !stmt_is_type {
                sem.exports.push(Export {
                    name: "*".to_string(),
                    line,
                });
            }
            handled_decl = true;
        }
    }
    let mut export_auth_guards = extra_auth_guards;
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        match child.kind() {
            "decorator" => {
                check_ts_decorator(child, bytes, in_test, sem);
                if !in_test && is_ts_auth_decorator(child, bytes) {
                    export_auth_guards = export_auth_guards.saturating_add(1);
                }
            }
            "function_declaration" | "generator_function_declaration" => {
                handled_decl = true;
                if is_default && child.child_by_field_name("name").is_none() {
                    let name = "default".to_string();
                    let qualified_name = match owner {
                        Some(o) => format!("{o}::{name}"),
                        None => name.clone(),
                    };
                    if let Some(sym) = extract_assigned_function(
                        AssignedFn {
                            name: name.clone(),
                            qualified_name,
                            span_node: child,
                            fn_node: child,
                            kind: SymbolKind::Function,
                            vis: Visibility::Public,
                            in_test,
                            extra_auth_guards: export_auth_guards,
                        },
                        bytes,
                        ctx,
                        sem,
                    ) {
                        sem.default_export_spans
                            .push((sym.span.start_byte, sym.span.end_byte));
                        sem.exports.push(Export {
                            name,
                            line: sym.span.start_line,
                        });
                        sem.symbols.push(sym);
                    }
                } else {
                    walk_single_exported(
                        child,
                        bytes,
                        DeclScope {
                            exported: true,
                            in_test,
                            owner,
                            extra_auth_guards: export_auth_guards,
                        },
                        is_default,
                        ctx,
                        sem,
                    );
                }
                export_auth_guards = 0;
            }
            "class_declaration"
            | "abstract_class_declaration"
            | "interface_declaration"
            | "type_alias_declaration"
            | "enum_declaration"
            | "lexical_declaration"
            | "variable_declaration" => {
                handled_decl = true;
                walk_single_exported(
                    child,
                    bytes,
                    DeclScope {
                        exported: true,
                        in_test,
                        owner,
                        extra_auth_guards: export_auth_guards,
                    },
                    is_default,
                    ctx,
                    sem,
                );
                export_auth_guards = 0;
            }
            "export_clause" => {
                handled_decl = true;
                let mut ec = child.walk();
                for spec in child.named_children(&mut ec) {
                    if spec.kind() == "export_specifier" {
                        let mut sc = spec.walk();
                        let spec_is_type =
                            stmt_is_type || spec.children(&mut sc).any(|c| c.kind() == "type");
                        let orig_node = spec
                            .child_by_field_name("name")
                            .or_else(|| spec.named_child(0));
                        let exported_node = spec.child_by_field_name("alias").or(orig_node);
                        if let Some(n) = exported_node {
                            let exported_name = node_text(n, bytes).to_string();
                            let line = n.start_position().row + 1;
                            if let Some(ref src) = source {
                                sem.reexports.push(Reexport {
                                    exported_name: exported_name.clone(),
                                    orig_name: orig_node.map(|o| node_text(o, bytes).to_string()),
                                    source: src.clone(),
                                    is_star: false,
                                    is_namespace: false,
                                    is_type: spec_is_type,
                                    line,
                                });
                            }
                            if !spec_is_type
                                && (source.is_some() || !has_local_export(sem, &exported_name))
                            {
                                sem.exports.push(Export {
                                    name: exported_name,
                                    line,
                                });
                            }
                        }
                    }
                }
            }
            _ => {
                if is_default {
                    let unwrapped = unwrap_ts_fn_value(child);
                    if unwrapped.kind() == "class" {
                        handled_decl = true;
                        extract_class_named(
                            unwrapped,
                            bytes,
                            DeclAttrs {
                                vis: Visibility::Public,
                                in_test,
                                extra_auth_guards: export_auth_guards,
                            },
                            Some("default"),
                            true,
                            ctx,
                            sem,
                        );
                        export_auth_guards = 0;
                        continue;
                    }
                    if unwrapped.kind() == "object" {
                        handled_decl = true;
                        extract_object_literal_methods(
                            unwrapped,
                            "default",
                            DeclAttrs {
                                vis: Visibility::Public,
                                in_test,
                                extra_auth_guards: export_auth_guards,
                            },
                            bytes,
                            ctx,
                            sem,
                        );
                        export_auth_guards = 0;
                        continue;
                    }
                    if is_ts_fn_value(unwrapped) {
                        handled_decl = true;
                        let name = unwrapped
                            .child_by_field_name("name")
                            .map(|n| node_text(n, bytes).to_string())
                            .unwrap_or_else(|| "default".to_string());
                        let qualified_name = match owner {
                            Some(o) => format!("{o}::{name}"),
                            None => name.clone(),
                        };
                        if let Some(sym) = extract_assigned_function(
                            AssignedFn {
                                name: name.clone(),
                                qualified_name,
                                span_node: child,
                                fn_node: unwrapped,
                                kind: SymbolKind::Function,
                                vis: Visibility::Public,
                                in_test,
                                extra_auth_guards: export_auth_guards,
                            },
                            bytes,
                            ctx,
                            sem,
                        ) {
                            sem.default_export_spans
                                .push((sym.span.start_byte, sym.span.end_byte));
                            sem.exports.push(Export {
                                name: "default".to_string(),
                                line: sym.span.start_line,
                            });
                            sem.symbols.push(sym);
                        }
                        export_auth_guards = 0;
                        continue;
                    }
                }
                let mut dummy = BodyStats::default();
                scan_node_for_stats(child, bytes, in_test, &mut dummy, ctx, sem);
            }
        }
    }
    if !handled_decl {
        let text = node_text(node, bytes);
        if text.starts_with("export default") && !has_local_export(sem, "default") {
            sem.exports.push(Export {
                name: "default".to_string(),
                line: node.start_position().row + 1,
            });
        }
    }
}

fn walk_single_exported(
    child: Node<'_>,
    bytes: &[u8],
    scope: DeclScope<'_>,
    is_default: bool,
    ctx: &mut TsCtx,
    sem: &mut FileSemantics,
) {
    let DeclScope {
        in_test,
        owner,
        extra_auth_guards,
        ..
    } = scope;
    match child.kind() {
        "function_declaration" | "generator_function_declaration" => {
            if let Some(sym) = extract_function(
                child,
                bytes,
                Visibility::Public,
                in_test,
                owner,
                extra_auth_guards,
                ctx,
                sem,
            ) {
                if is_default {
                    sem.default_export_spans
                        .push((sym.span.start_byte, sym.span.end_byte));
                    sem.exports.push(Export {
                        name: "default".to_string(),
                        line: sym.span.start_line,
                    });
                } else {
                    sem.exports.push(Export {
                        name: sym.name.clone(),
                        line: sym.span.start_line,
                    });
                }
                sem.symbols.push(sym);
            }
        }
        "class_declaration" | "abstract_class_declaration" => {
            extract_class_named(
                child,
                bytes,
                DeclAttrs {
                    vis: Visibility::Public,
                    in_test,
                    extra_auth_guards,
                },
                if is_default { Some("default") } else { None },
                is_default,
                ctx,
                sem,
            );
        }
        "interface_declaration" => {
            if let Some(sym) = extract_simple_decl(
                child,
                bytes,
                SymbolKind::Interface,
                Visibility::Public,
                in_test,
            ) {
                if is_default {
                    sem.default_export_spans
                        .push((sym.span.start_byte, sym.span.end_byte));
                    sem.exports.push(Export {
                        name: "default".to_string(),
                        line: sym.span.start_line,
                    });
                } else {
                    sem.exports.push(Export {
                        name: sym.name.clone(),
                        line: sym.span.start_line,
                    });
                }
                sem.symbols.push(sym);
            }
        }
        "type_alias_declaration" => {
            if let Some(sym) = extract_simple_decl(
                child,
                bytes,
                SymbolKind::TypeAlias,
                Visibility::Public,
                in_test,
            ) {
                sem.exports.push(Export {
                    name: sym.name.clone(),
                    line: sym.span.start_line,
                });
                sem.symbols.push(sym);
            }
        }
        "enum_declaration" => {
            if let Some(sym) =
                extract_simple_decl(child, bytes, SymbolKind::Enum, Visibility::Public, in_test)
            {
                sem.exports.push(Export {
                    name: sym.name.clone(),
                    line: sym.span.start_line,
                });
                sem.symbols.push(sym);
            }
        }
        "lexical_declaration" | "variable_declaration" => {
            extract_lexical_decls(child, bytes, scope, ctx, sem);
        }
        _ => {}
    }
}

fn parse_import(node: Node<'_>, bytes: &[u8]) -> Option<Import> {
    let source_node = node.child_by_field_name("source")?;
    let source = unquote(node_text(source_node, bytes)).to_string();
    let mut names = Vec::new();
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() == "import_clause" {
            collect_import_names(child, bytes, &mut names);
        }
    }
    Some(Import {
        source,
        names,
        line: node.start_position().row + 1,
    })
}

fn collect_import_refs(node: Node<'_>, source: &str, bytes: &[u8], out: &mut Vec<ImportRef>) {
    let mut dc = node.walk();
    let stmt_is_type = node.children(&mut dc).any(|c| c.kind() == "type");
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() != "import_clause" {
            continue;
        }
        let mut cc = child.walk();
        for item in child.named_children(&mut cc) {
            match item.kind() {
                "identifier" => {
                    out.push(ImportRef {
                        source: source.to_string(),
                        exported_name: "default".to_string(),
                        is_type: stmt_is_type,
                    });
                }
                "namespace_import" => {
                    out.push(ImportRef {
                        source: source.to_string(),
                        exported_name: "*".to_string(),
                        is_type: stmt_is_type,
                    });
                }
                "named_imports" => {
                    let mut nc = item.walk();
                    for spec in item.named_children(&mut nc) {
                        if spec.kind() == "import_specifier" {
                            let mut sc = spec.walk();
                            let spec_is_type =
                                stmt_is_type || spec.children(&mut sc).any(|c| c.kind() == "type");
                            let orig_node = spec
                                .child_by_field_name("name")
                                .or_else(|| spec.named_child(0));
                            if let Some(n) = orig_node {
                                out.push(ImportRef {
                                    source: source.to_string(),
                                    exported_name: node_text(n, bytes).to_string(),
                                    is_type: spec_is_type,
                                });
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

fn collect_import_names(node: Node<'_>, bytes: &[u8], out: &mut Vec<String>) {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        match child.kind() {
            "identifier" => out.push(node_text(child, bytes).to_string()),
            "namespace_import" => {
                if let Some(id) = child.named_child(0) {
                    out.push(format!("* as {}", node_text(id, bytes)));
                }
            }
            "named_imports" => {
                let mut nc = child.walk();
                for spec in child.named_children(&mut nc) {
                    if spec.kind() == "import_specifier" {
                        let name_node = spec
                            .child_by_field_name("alias")
                            .or_else(|| spec.child_by_field_name("name"))
                            .or_else(|| spec.named_child(0));
                        if let Some(n) = name_node {
                            out.push(node_text(n, bytes).to_string());
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn extract_function(
    node: Node<'_>,
    bytes: &[u8],
    vis: Visibility,
    in_test: bool,
    owner: Option<&str>,
    extra_auth_guards: u16,
    ctx: &TsCtx,
    sem: &mut FileSemantics,
) -> Option<Symbol> {
    let name_node = node.child_by_field_name("name")?;
    let name = node_text(name_node, bytes).to_string();
    let qualified_name = match owner {
        Some(cls) => format!("{cls}::{name}"),
        None => name.clone(),
    };
    let auth_guards = if !in_test {
        ctx.class_auth_guards
            .saturating_add(extra_auth_guards)
            .saturating_add(count_child_auth_decorators(node, bytes))
    } else {
        0
    };
    let body = node.child_by_field_name("body");
    let signature = extract_signature(node, body, bytes);
    let api_surface = (!in_test).then(|| extract_callable_api_surface(node, bytes));
    let mut stats = BodyStats::default();
    let (tokens, body_hash) = if let Some(b) = body {
        let mut fn_ctx = ctx.clone();
        fn_ctx.in_async = has_ts_async_modifier(node);
        fn_ctx.fn_calls_jwt_verify = body_calls_jwt_verify(b, bytes);
        if has_ts_static_modifier(node) {
            fn_ctx.promise_methods.clear();
        }
        seed_fn_params_promise_vars(node, bytes, &mut fn_ctx);
        scan_body_stats(b, bytes, in_test, &mut stats, &mut fn_ctx, sem);
        let t = collect_normalized_tokens(b, bytes);
        let h = fnv1a_64_tokens(&t);
        (t, h)
    } else {
        (Vec::new(), fnv1a_64_str(""))
    };
    Some(Symbol {
        name,
        qualified_name,
        kind: SymbolKind::Function,
        visibility: vis,
        is_test: in_test,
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
        api_surface,
    })
}

#[allow(clippy::too_many_arguments)]
fn extract_method(
    node: Node<'_>,
    bytes: &[u8],
    vis: Visibility,
    in_test: bool,
    owner: Option<&str>,
    extra_auth_guards: u16,
    ctx: &TsCtx,
    sem: &mut FileSemantics,
) -> Option<Symbol> {
    let name_node = node.child_by_field_name("name")?;
    let name = node_text(name_node, bytes).to_string();
    let qualified_name = match owner {
        Some(cls) => format!("{cls}::{name}"),
        None => name.clone(),
    };
    let auth_guards = if !in_test {
        ctx.class_auth_guards
            .saturating_add(extra_auth_guards)
            .saturating_add(count_child_auth_decorators(node, bytes))
    } else {
        0
    };
    let body = node.child_by_field_name("body");
    let signature = extract_signature(node, body, bytes);
    let api_surface = (!in_test).then(|| extract_callable_api_surface(node, bytes));
    let mut stats = BodyStats::default();
    let (tokens, body_hash) = if let Some(b) = body {
        let mut fn_ctx = ctx.clone();
        fn_ctx.in_async = has_ts_async_modifier(node);
        fn_ctx.fn_calls_jwt_verify = body_calls_jwt_verify(b, bytes);
        if has_ts_static_modifier(node) {
            fn_ctx.promise_methods.clear();
        }
        seed_fn_params_promise_vars(node, bytes, &mut fn_ctx);
        scan_body_stats(b, bytes, in_test, &mut stats, &mut fn_ctx, sem);
        let t = collect_normalized_tokens(b, bytes);
        let h = fnv1a_64_tokens(&t);
        (t, h)
    } else {
        (Vec::new(), fnv1a_64_str(""))
    };
    Some(Symbol {
        name,
        qualified_name,
        kind: SymbolKind::Method,
        visibility: vis,
        is_test: in_test,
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
        api_surface,
    })
}

fn method_visibility(node: Node<'_>, bytes: &[u8]) -> Visibility {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() == "accessibility_modifier" {
            return match node_text(child, bytes).trim() {
                "public" => Visibility::Public,
                "protected" => Visibility::Internal,
                "private" => Visibility::Private,
                _ => Visibility::Public,
            };
        }
    }
    if let Some(name_node) = node.child_by_field_name("name")
        && node_text(name_node, bytes).starts_with('#')
    {
        return Visibility::Private;
    }
    Visibility::Public
}

fn extract_class(
    node: Node<'_>,
    bytes: &[u8],
    vis: Visibility,
    in_test: bool,
    extra_auth_guards: u16,
    ctx: &mut TsCtx,
    sem: &mut FileSemantics,
) {
    extract_class_named(
        node,
        bytes,
        DeclAttrs {
            vis,
            in_test,
            extra_auth_guards,
        },
        None,
        false,
        ctx,
        sem,
    );
}

#[derive(Clone, Copy)]
struct DeclAttrs {
    vis: Visibility,
    in_test: bool,
    extra_auth_guards: u16,
}

fn extract_class_named(
    node: Node<'_>,
    bytes: &[u8],
    attrs: DeclAttrs,
    fallback_name: Option<&str>,
    is_default: bool,
    ctx: &mut TsCtx,
    sem: &mut FileSemantics,
) {
    let DeclAttrs {
        vis,
        in_test,
        extra_auth_guards,
    } = attrs;
    check_child_decorators(node, bytes, in_test, sem);
    let auth_guards = if !in_test {
        extra_auth_guards.saturating_add(count_child_auth_decorators(node, bytes))
    } else {
        0
    };
    let name = match node.child_by_field_name("name") {
        Some(n) => node_text(n, bytes).to_string(),
        None => match fallback_name {
            Some(fb) => fb.to_string(),
            None => return,
        },
    };
    let body = node.child_by_field_name("body");
    let signature = extract_signature(node, body, bytes);
    let tokens = body
        .map(|b| collect_normalized_tokens(b, bytes))
        .unwrap_or_default();
    let body_hash = fnv1a_64_tokens(&tokens);
    let span = node_span(node);
    if vis == Visibility::Public {
        if is_default {
            sem.default_export_spans
                .push((span.start_byte, span.end_byte));
            sem.exports.push(Export {
                name: "default".to_string(),
                line: span.start_line,
            });
        } else {
            sem.exports.push(Export {
                name: name.clone(),
                line: span.start_line,
            });
        }
    }
    sem.symbols.push(Symbol {
        name: name.clone(),
        qualified_name: name.clone(),
        kind: SymbolKind::Class,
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
        class_ctx.promise_methods.clear();
        seed_class_promise_methods(b, bytes, &mut class_ctx.promise_methods);
        walk_statements(b, bytes, in_test, false, Some(&name), &mut class_ctx, sem);
    }
}

fn type_annotation_info<'a>(node: Node<'a>, bytes: &[u8]) -> (String, Option<Node<'a>>) {
    if let Some(inner) = first_non_comment_named_child(node) {
        (expr::comment_free_text(inner, bytes), Some(inner))
    } else {
        let raw = expr::comment_free_text(node, bytes);
        let trimmed = raw.trim();
        let stripped = trimmed.strip_prefix(':').unwrap_or(trimmed).trim();
        (stripped.to_string(), None)
    }
}

fn unwrap_ts_type_parens<'a>(mut node: Node<'a>) -> Node<'a> {
    while node.kind() == "parenthesized_type" {
        let Some(inner) = first_non_comment_named_child(node) else {
            break;
        };
        node = inner;
    }
    node
}

fn compute_rest_hash(mut rest_parts: Vec<String>) -> u64 {
    rest_parts.retain(|s| !s.is_empty());
    if rest_parts.is_empty() {
        return 0;
    }
    rest_parts.sort();
    rest_parts.dedup();
    fnv1a_64_str(&rest_parts.join("\n"))
}

fn unquote_matching_key(name_node: Node<'_>, raw: String) -> String {
    if name_node.kind() == "string" {
        let s = raw.trim();
        if s.len() >= 2
            && ((s.starts_with('"') && s.ends_with('"'))
                || (s.starts_with('\'') && s.ends_with('\'')))
        {
            return s[1..s.len() - 1].to_string();
        }
    }
    raw
}

fn extract_object_type_members(
    body: Node<'_>,
    bytes: &[u8],
    props: &mut Vec<ApiProp>,
    rest_parts: &mut Vec<String>,
) {
    let mut cursor = body.walk();
    for child in body.named_children(&mut cursor) {
        if is_comment_kind(child.kind()) {
            continue;
        }
        match child.kind() {
            "property_signature" => {
                let Some(name_node) = child.child_by_field_name("name") else {
                    rest_parts.push(expr::comment_free_text(child, bytes));
                    continue;
                };
                let name =
                    unquote_matching_key(name_node, expr::comment_free_text(name_node, bytes));
                let mut tc = child.walk();
                let mut optional = false;
                let mut readonly = false;
                for tok in child.children(&mut tc) {
                    if tok.kind() == "?" {
                        optional = true;
                    } else if tok != name_node
                        && (tok.kind() == "readonly"
                            || (!tok.is_named() && node_text(tok, bytes).trim() == "readonly"))
                    {
                        readonly = true;
                    }
                }
                let type_text = child
                    .child_by_field_name("type")
                    .map(|t| type_annotation_info(t, bytes).0)
                    .unwrap_or_default();
                props.push(ApiProp {
                    name,
                    optional,
                    readonly,
                    type_text,
                });
            }
            "method_signature" => {
                let Some(name_node) = child.child_by_field_name("name") else {
                    rest_parts.push(expr::comment_free_text(child, bytes));
                    continue;
                };
                let name =
                    unquote_matching_key(name_node, expr::comment_free_text(name_node, bytes));
                let mut tc = child.walk();
                let optional = child.children(&mut tc).any(|tok| tok.kind() == "?");
                let tp = child
                    .child_by_field_name("type_parameters")
                    .map(|n| expr::comment_free_text(n, bytes))
                    .unwrap_or_default();
                let params = child
                    .child_by_field_name("parameters")
                    .map(|n| expr::comment_free_text(n, bytes))
                    .unwrap_or_default();
                let ret = child
                    .child_by_field_name("return_type")
                    .map(|t| type_annotation_info(t, bytes).0)
                    .unwrap_or_default();
                let type_text = if ret.is_empty() {
                    format!("{tp}{params}")
                } else {
                    format!("{tp}{params}: {ret}")
                };
                props.push(ApiProp {
                    name,
                    optional,
                    readonly: false,
                    type_text,
                });
            }
            _ => {
                rest_parts.push(expr::comment_free_text(child, bytes));
            }
        }
    }
}

fn extract_interface_api_surface(node: Node<'_>, bytes: &[u8]) -> ApiSurface {
    let mut props = Vec::new();
    let mut rest_parts = Vec::new();
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if matches!(child.kind(), "extends_type_clause" | "type_parameters") {
            rest_parts.push(expr::comment_free_text(child, bytes));
        }
    }
    if let Some(body) = node.child_by_field_name("body") {
        extract_object_type_members(body, bytes, &mut props, &mut rest_parts);
    }
    ApiSurface::ObjectType {
        props,
        rest_hash: compute_rest_hash(rest_parts),
    }
}

fn collect_alias_object_type(
    node: Node<'_>,
    bytes: &[u8],
    props: &mut Vec<ApiProp>,
    rest_parts: &mut Vec<String>,
    saw_object: &mut bool,
) {
    collect_alias_object_type_depth(node, bytes, props, rest_parts, saw_object, 0);
}

fn collect_alias_object_type_depth(
    node: Node<'_>,
    bytes: &[u8],
    props: &mut Vec<ApiProp>,
    rest_parts: &mut Vec<String>,
    saw_object: &mut bool,
    depth: usize,
) {
    if depth >= super::MAX_AST_DEPTH {
        return;
    }
    let n = unwrap_ts_type_parens(node);
    match n.kind() {
        "object_type" => {
            *saw_object = true;
            extract_object_type_members(n, bytes, props, rest_parts);
        }
        "intersection_type" => {
            let mut cursor = n.walk();
            for child in n.named_children(&mut cursor) {
                if !is_comment_kind(child.kind()) {
                    collect_alias_object_type_depth(
                        child,
                        bytes,
                        props,
                        rest_parts,
                        saw_object,
                        depth + 1,
                    );
                }
            }
        }
        _ => {
            rest_parts.push(expr::comment_free_text(n, bytes));
        }
    }
}

fn extract_type_alias_api_surface(node: Node<'_>, bytes: &[u8]) -> Option<ApiSurface> {
    let val = node.child_by_field_name("value")?;
    let mut props = Vec::new();
    let mut rest_parts = Vec::new();
    let mut saw_object = false;
    collect_alias_object_type(val, bytes, &mut props, &mut rest_parts, &mut saw_object);
    if !saw_object {
        return None;
    }
    if let Some(tp) = node.child_by_field_name("type_parameters") {
        rest_parts.push(expr::comment_free_text(tp, bytes));
    }
    Some(ApiSurface::ObjectType {
        props,
        rest_hash: compute_rest_hash(rest_parts),
    })
}

fn extract_api_param(param: Node<'_>, bytes: &[u8]) -> ApiParam {
    let pattern = param.child_by_field_name("pattern");
    let mut tc = param.walk();
    let has_rest_child = param
        .named_children(&mut tc)
        .any(|c| c.kind() == "rest_pattern");
    let is_rest = param.kind() == "rest_pattern"
        || pattern.is_some_and(|p| p.kind() == "rest_pattern")
        || has_rest_child;
    let mut dc = param.walk();
    let has_eq = param.children(&mut dc).any(|c| c.kind() == "=");
    let has_default = param.child_by_field_name("value").is_some() || has_eq;
    let optional = param.kind() == "optional_parameter" || is_rest || has_default;
    let name_node = pattern.or_else(|| {
        if matches!(param.kind(), "identifier" | "rest_pattern") {
            Some(param)
        } else {
            first_non_comment_named_child(param)
        }
    });
    let name = name_node
        .map(|n| expr::comment_free_text(n, bytes))
        .unwrap_or_default();
    let (type_text, object_props, object_rest_hash) = if let Some(type_ann) =
        param.child_by_field_name("type")
    {
        let (tt, inner_opt) = type_annotation_info(type_ann, bytes);
        let (obj_props, obj_rest_hash) = if let Some(inner) = inner_opt {
            let mut props = Vec::new();
            let mut rest_parts = Vec::new();
            let mut saw_object = false;
            collect_alias_object_type(inner, bytes, &mut props, &mut rest_parts, &mut saw_object);
            if saw_object {
                (props, Some(compute_rest_hash(rest_parts)))
            } else {
                (Vec::new(), None)
            }
        } else {
            (Vec::new(), None)
        };
        (tt, obj_props, obj_rest_hash)
    } else {
        (String::new(), Vec::new(), None)
    };
    ApiParam {
        name,
        optional,
        type_text,
        object_props,
        object_rest_hash,
        pass_mode: ParamPassMode::Positional,
    }
}

fn is_ts_nullish_type(node: Node<'_>, bytes: &[u8]) -> Option<&'static str> {
    let n = unwrap_ts_type_parens(node);
    let target = if n.kind() == "literal_type" {
        unwrap_ts_type_parens(first_non_comment_named_child(n)?)
    } else {
        n
    };
    match target.kind() {
        "null" => Some("|null"),
        "undefined" => Some("|undefined"),
        "predefined_type" => match node_text(target, bytes).trim() {
            "undefined" => Some("|undefined"),
            "null" => Some("|null"),
            _ => None,
        },
        _ => None,
    }
}

fn extract_return_object_type(node: Node<'_>, bytes: &[u8]) -> Option<ApiReturnObject> {
    let mut wrappers = Vec::new();
    let mut cur = node;
    for _ in 0..8 {
        cur = unwrap_ts_type_parens(cur);
        match cur.kind() {
            "generic_type" => {
                let raw_name = cur
                    .child_by_field_name("name")
                    .or_else(|| first_non_comment_named_child(cur))
                    .map(|n| expr::comment_free_text(n, bytes))
                    .unwrap_or_default();
                let compact: String = raw_name.chars().filter(|c| !c.is_whitespace()).collect();
                let mut cursor = cur.walk();
                let Some(type_args) = cur
                    .named_children(&mut cursor)
                    .find(|c| c.kind() == "type_arguments")
                else {
                    break;
                };
                let mut ac = type_args.walk();
                let args: Vec<Node<'_>> = type_args
                    .named_children(&mut ac)
                    .filter(|c| !is_comment_kind(c.kind()))
                    .collect();
                match compact.as_str() {
                    "Promise" | "globalThis.Promise" if args.len() == 1 => {
                        wrappers.push("Promise".to_string());
                        cur = args[0];
                    }
                    "PromiseLike" | "globalThis.PromiseLike" if args.len() == 1 => {
                        wrappers.push("PromiseLike".to_string());
                        cur = args[0];
                    }
                    "Readonly" if args.len() == 1 => {
                        wrappers.push("Readonly".to_string());
                        cur = args[0];
                    }
                    "Array" | "globalThis.Array" if args.len() == 1 => {
                        wrappers.push("Array".to_string());
                        cur = args[0];
                    }
                    "ReadonlyArray" | "globalThis.ReadonlyArray" if args.len() == 1 => {
                        wrappers.push("ReadonlyArray".to_string());
                        cur = args[0];
                    }
                    "Record" | "globalThis.Record" if args.len() == 2 => {
                        let key_text = expr::comment_free_text(args[0], bytes);
                        wrappers.push(format!("Record<{}>", normalize_ws(&key_text)));
                        cur = args[1];
                    }
                    _ => break,
                }
            }
            "array_type" => {
                let Some(elem) = first_non_comment_named_child(cur) else {
                    break;
                };
                wrappers.push("Array".to_string());
                cur = elem;
            }
            "readonly_type" => {
                let Some(inner) = first_non_comment_named_child(cur) else {
                    break;
                };
                let inner_u = unwrap_ts_type_parens(inner);
                if inner_u.kind() == "array_type"
                    && let Some(elem) = first_non_comment_named_child(inner_u)
                {
                    wrappers.push("ReadonlyArray".to_string());
                    cur = elem;
                } else {
                    break;
                }
            }
            "union_type" => {
                let mut cursor = cur.walk();
                let mut has_null = false;
                let mut has_undefined = false;
                let mut non_nullish = Vec::new();
                for arm in cur.named_children(&mut cursor) {
                    if is_comment_kind(arm.kind()) {
                        continue;
                    }
                    match is_ts_nullish_type(arm, bytes) {
                        Some("|null") => has_null = true,
                        Some("|undefined") => has_undefined = true,
                        _ => non_nullish.push(arm),
                    }
                }
                if (has_null || has_undefined) && non_nullish.len() == 1 {
                    if has_null {
                        wrappers.push("|null".to_string());
                    }
                    if has_undefined {
                        wrappers.push("|undefined".to_string());
                    }
                    cur = non_nullish[0];
                } else {
                    break;
                }
            }
            _ => break,
        }
    }
    let mut props = Vec::new();
    let mut rest_parts = Vec::new();
    let mut saw_object = false;
    collect_alias_object_type(cur, bytes, &mut props, &mut rest_parts, &mut saw_object);
    saw_object.then(|| ApiReturnObject {
        wrappers,
        props,
        rest_hash: compute_rest_hash(rest_parts),
    })
}

fn extract_callable_api_surface(fn_node: Node<'_>, bytes: &[u8]) -> ApiSurface {
    let mut params = Vec::new();
    if let Some(fp) = fn_node.child_by_field_name("parameters") {
        let mut cursor = fp.walk();
        for child in fp.named_children(&mut cursor) {
            if !is_comment_kind(child.kind()) {
                params.push(extract_api_param(child, bytes));
            }
        }
    } else if let Some(p) = fn_node.child_by_field_name("parameter") {
        params.push(extract_api_param(p, bytes));
    }
    let (return_type, return_object) = match fn_node.child_by_field_name("return_type") {
        Some(n) => {
            let (rt, inner) = type_annotation_info(n, bytes);
            let ro = inner.and_then(|t| extract_return_object_type(t, bytes));
            ((!rt.is_empty()).then_some(rt), ro)
        }
        None => (None, None),
    };
    let type_params = fn_node
        .child_by_field_name("type_parameters")
        .map(|n| expr::comment_free_text(n, bytes))
        .filter(|s| !s.is_empty());
    let is_async = has_ts_async_modifier(fn_node);
    ApiSurface::Callable {
        params,
        return_type,
        return_object,
        type_params,
        is_async,
    }
}

fn extract_simple_decl(
    node: Node<'_>,
    bytes: &[u8],
    kind: SymbolKind,
    vis: Visibility,
    in_test: bool,
) -> Option<Symbol> {
    let name_node = node.child_by_field_name("name")?;
    let name = node_text(name_node, bytes).to_string();
    let body = node.child_by_field_name("body");
    let (signature, api_surface) = match kind {
        SymbolKind::Interface => (
            expr::comment_free_text(node, bytes),
            Some(extract_interface_api_surface(node, bytes)),
        ),
        SymbolKind::TypeAlias => (
            expr::comment_free_text(node, bytes),
            extract_type_alias_api_surface(node, bytes),
        ),
        _ => (extract_signature(node, body, bytes), None),
    };
    let tokens = body
        .map(|b| collect_normalized_tokens(b, bytes))
        .unwrap_or_else(|| collect_normalized_tokens(node, bytes));
    let body_hash = fnv1a_64_tokens(&tokens);
    Some(Symbol {
        name: name.clone(),
        qualified_name: name,
        kind,
        visibility: vis,
        is_test: in_test,
        span: node_span(node),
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
        api_surface,
    })
}

fn is_ts_fn_value(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "arrow_function" | "function_expression" | "generator_function"
    )
}

fn unwrap_ts_fn_value<'a>(mut node: Node<'a>) -> Node<'a> {
    loop {
        match node.kind() {
            "parenthesized_expression"
            | "as_expression"
            | "satisfies_expression"
            | "non_null_expression" => {
                let Some(inner) = first_non_comment_named_child(node) else {
                    break;
                };
                node = inner;
            }
            "type_assertion" => {
                let mut c = node.walk();
                let Some(inner) = node
                    .named_children(&mut c)
                    .filter(|ch| !is_comment_kind(ch.kind()))
                    .last()
                else {
                    break;
                };
                node = inner;
            }
            _ => break,
        }
    }
    node
}

struct AssignedFn<'a> {
    name: String,
    qualified_name: String,
    span_node: Node<'a>,
    fn_node: Node<'a>,
    kind: SymbolKind,
    vis: Visibility,
    in_test: bool,
    extra_auth_guards: u16,
}

struct DeclScope<'a> {
    exported: bool,
    in_test: bool,
    owner: Option<&'a str>,
    extra_auth_guards: u16,
}

fn extract_assigned_function(
    spec: AssignedFn<'_>,
    bytes: &[u8],
    ctx: &TsCtx,
    sem: &mut FileSemantics,
) -> Option<Symbol> {
    let auth_guards = if !spec.in_test {
        ctx.class_auth_guards
            .saturating_add(spec.extra_auth_guards)
            .saturating_add(count_child_auth_decorators(spec.span_node, bytes))
    } else {
        0
    };
    let body = spec.fn_node.child_by_field_name("body");
    let signature = extract_signature(spec.span_node, body, bytes);
    let api_surface = (!spec.in_test).then(|| extract_callable_api_surface(spec.fn_node, bytes));
    let mut stats = BodyStats::default();
    let (tokens, body_hash) = if let Some(b) = body {
        let mut fn_ctx = ctx.clone();
        fn_ctx.in_async = has_ts_async_modifier(spec.fn_node);
        fn_ctx.fn_calls_jwt_verify = body_calls_jwt_verify(b, bytes);
        seed_fn_params_promise_vars(spec.fn_node, bytes, &mut fn_ctx);
        if b.kind() == "statement_block" {
            scan_body_stats(b, bytes, spec.in_test, &mut stats, &mut fn_ctx, sem);
        } else {
            if !spec.in_test {
                if let Some(cond) = extract_return_condition_info(b, b, bytes) {
                    stats.conditions.push(cond);
                } else if contains_jsx_node_bounded(b, 0)
                    && let Some(cond) = extract_jsx_render_condition(b, bytes)
                {
                    stats.conditions.push(cond);
                }
            }
            scan_node_for_stats(b, bytes, spec.in_test, &mut stats, &mut fn_ctx, sem);
        }
        let t = collect_normalized_tokens(b, bytes);
        let h = fnv1a_64_tokens(&t);
        (t, h)
    } else {
        (Vec::new(), fnv1a_64_str(""))
    };
    Some(Symbol {
        name: spec.name,
        qualified_name: spec.qualified_name,
        kind: spec.kind,
        visibility: spec.vis,
        is_test: spec.in_test,
        span: node_span(spec.span_node),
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
        api_surface,
    })
}

fn parse_ts_assignment_lhs(node: Node<'_>, bytes: &[u8]) -> Option<(String, String)> {
    let n = unwrap_ts_parens(node);
    match n.kind() {
        "identifier" => {
            let s = node_text(n, bytes).trim().to_string();
            if s.is_empty() {
                None
            } else {
                Some((s.clone(), s))
            }
        }
        "this" => Some(("this".to_string(), "this".to_string())),
        "member_expression" => {
            let obj = n.child_by_field_name("object")?;
            let prop = n.child_by_field_name("property")?;
            if !matches!(
                prop.kind(),
                "property_identifier" | "private_property_identifier" | "identifier"
            ) {
                return None;
            }
            let between = bytes
                .get(obj.end_byte()..prop.start_byte())
                .and_then(|s| std::str::from_utf8(s).ok())
                .unwrap_or(".");
            if between.contains('?') {
                return None;
            }
            let (_, base_path) = parse_ts_assignment_lhs(obj, bytes)?;
            let leaf = node_text(prop, bytes).trim().to_string();
            if leaf.is_empty() {
                return None;
            }
            Some((leaf.clone(), format!("{base_path}.{leaf}")))
        }
        "subscript_expression" => {
            let obj = n.child_by_field_name("object")?;
            let idx = unwrap_ts_parens(n.child_by_field_name("index")?);
            if idx.kind() != "string" {
                return None;
            }
            let leaf = unquote(node_text(idx, bytes)).to_string();
            if leaf.is_empty() {
                return None;
            }
            let (_, base_path) = parse_ts_assignment_lhs(obj, bytes)?;
            Some((leaf.clone(), format!("{base_path}.{leaf}")))
        }
        _ => None,
    }
}

fn handle_assignment_statement(
    expr: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    owner: Option<&str>,
    extra_auth_guards: u16,
    ctx: &mut TsCtx,
    sem: &mut FileSemantics,
) {
    if let (Some(left), Some(right)) = (
        expr.child_by_field_name("left"),
        expr.child_by_field_name("right"),
    ) {
        let unwrapped = unwrap_ts_fn_value(right);
        if unwrapped.kind() == "object"
            && let Some((_, path)) = parse_ts_assignment_lhs(left, bytes)
            && (path == "module.exports" || path == "exports")
        {
            extract_object_literal_methods(
                unwrapped,
                &path,
                DeclAttrs {
                    vis: Visibility::Public,
                    in_test,
                    extra_auth_guards,
                },
                bytes,
                ctx,
                sem,
            );
            return;
        }
        let fn_node = unwrapped;
        if is_ts_fn_value(fn_node)
            && let Some((leaf, path)) = parse_ts_assignment_lhs(left, bytes)
        {
            let span = node_span(expr);
            let (name, mut qualified_name, vis, export_name) = if path == "module.exports" {
                let n = fn_node
                    .child_by_field_name("name")
                    .map(|id| node_text(id, bytes).to_string())
                    .unwrap_or_else(|| "default".to_string());
                (
                    n.clone(),
                    "module.exports".to_string(),
                    Visibility::Public,
                    Some(n),
                )
            } else if path.starts_with("exports.") || path.starts_with("module.exports.") {
                (leaf.clone(), path, Visibility::Public, Some(leaf))
            } else {
                (leaf, path, Visibility::Private, None)
            };
            if let Some(o) = owner {
                qualified_name = format!("{o}::{qualified_name}");
            }
            if let Some(sym) = extract_assigned_function(
                AssignedFn {
                    name,
                    qualified_name,
                    span_node: expr,
                    fn_node,
                    kind: SymbolKind::Function,
                    vis,
                    in_test,
                    extra_auth_guards,
                },
                bytes,
                ctx,
                sem,
            ) {
                if let Some(exp_name) = export_name {
                    sem.exports.push(Export {
                        name: exp_name,
                        line: span.start_line,
                    });
                }
                sem.symbols.push(sym);
            }
            return;
        }
    }
    let mut dummy = BodyStats::default();
    scan_node_for_stats(expr, bytes, in_test, &mut dummy, ctx, sem);
}

fn extract_class_field(
    node: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    cls: &str,
    extra_auth_guards: u16,
    ctx: &mut TsCtx,
    sem: &mut FileSemantics,
) {
    check_child_decorators(node, bytes, in_test, sem);
    let Some(val) = node.child_by_field_name("value") else {
        return;
    };
    let mut static_ctx;
    let field_ctx = if has_ts_static_modifier(node) {
        static_ctx = ctx.clone();
        static_ctx.promise_methods.clear();
        &mut static_ctx
    } else {
        ctx
    };
    let name_node = node.child_by_field_name("name");
    let fn_node = unwrap_ts_fn_value(val);
    if is_ts_fn_value(fn_node)
        && let Some(nn) = name_node
        && nn.kind() != "computed_property_name"
    {
        let name = node_text(nn, bytes).trim().to_string();
        if !name.is_empty() {
            let qualified_name = format!("{cls}::{name}");
            let vis = method_visibility(node, bytes);
            if let Some(sym) = extract_assigned_function(
                AssignedFn {
                    name,
                    qualified_name,
                    span_node: node,
                    fn_node,
                    kind: SymbolKind::Method,
                    vis,
                    in_test,
                    extra_auth_guards,
                },
                bytes,
                field_ctx,
                sem,
            ) {
                sem.symbols.push(sym);
            }
            return;
        }
    }
    let mut dummy = BodyStats::default();
    scan_node_for_stats(val, bytes, in_test, &mut dummy, field_ctx, sem);
}

fn extract_lexical_decls(
    node: Node<'_>,
    bytes: &[u8],
    scope: DeclScope<'_>,
    ctx: &mut TsCtx,
    sem: &mut FileSemantics,
) {
    let vis = if scope.exported {
        Visibility::Public
    } else {
        Visibility::Private
    };
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() != "variable_declarator" {
            continue;
        }
        let Some(name_node) = child.child_by_field_name("name") else {
            continue;
        };
        let Some(val) = child.child_by_field_name("value") else {
            continue;
        };
        let fn_node = unwrap_ts_fn_value(val);
        if !is_ts_fn_value(fn_node) {
            record_ts_var(child, bytes, ctx);
            if scope.owner.is_none()
                && name_node.kind() == "identifier"
                && fn_node.kind() == "object"
            {
                let obj_owner = node_text(name_node, bytes).to_string();
                extract_object_literal_methods(
                    fn_node,
                    &obj_owner,
                    DeclAttrs {
                        vis,
                        in_test: scope.in_test,
                        extra_auth_guards: scope.extra_auth_guards,
                    },
                    bytes,
                    ctx,
                    sem,
                );
                continue;
            }
            let mut dummy = BodyStats::default();
            scan_node_for_stats(val, bytes, scope.in_test, &mut dummy, ctx, sem);
            continue;
        }
        if name_node.kind() != "identifier" {
            let mut dummy = BodyStats::default();
            let mut fn_ctx = ctx.clone();
            fn_ctx.in_async = has_ts_async_modifier(fn_node);
            scan_node_for_stats(fn_node, bytes, scope.in_test, &mut dummy, &mut fn_ctx, sem);
            continue;
        }
        let name = node_text(name_node, bytes).to_string();
        let qualified_name = match scope.owner {
            Some(o) => format!("{o}::{name}"),
            None => name.clone(),
        };
        if let Some(sym) = extract_assigned_function(
            AssignedFn {
                name: name.clone(),
                qualified_name,
                span_node: child,
                fn_node,
                kind: SymbolKind::Function,
                vis,
                in_test: scope.in_test,
                extra_auth_guards: scope.extra_auth_guards,
            },
            bytes,
            ctx,
            sem,
        ) {
            if scope.exported {
                sem.exports.push(Export {
                    name,
                    line: sym.span.start_line,
                });
            }
            sem.symbols.push(sym);
        }
    }
}

fn extract_object_literal_methods(
    obj_node: Node<'_>,
    owner_name: &str,
    attrs: DeclAttrs,
    bytes: &[u8],
    ctx: &mut TsCtx,
    sem: &mut FileSemantics,
) {
    let DeclAttrs {
        vis,
        in_test,
        extra_auth_guards,
    } = attrs;
    if is_cors_wildcard_credentials_object(obj_node, bytes) {
        sem.primitives.push(make_primitive(
            PrimitiveKind::CorsWildcardCredentials,
            node_span(obj_node),
            in_test,
            normalize_ws(node_text(obj_node, bytes)),
        ));
    }
    let mut cursor = obj_node.walk();
    for member in obj_node.named_children(&mut cursor) {
        match member.kind() {
            "method_definition" => {
                check_child_decorators(member, bytes, in_test, sem);
                if let Some(sym) = extract_method(
                    member,
                    bytes,
                    vis,
                    in_test,
                    Some(owner_name),
                    extra_auth_guards,
                    ctx,
                    sem,
                ) {
                    sem.symbols.push(sym);
                }
            }
            "pair" => {
                if let (Some(key_node), Some(val_node)) = (
                    member.child_by_field_name("key"),
                    member.child_by_field_name("value"),
                ) {
                    let fn_node = unwrap_ts_fn_value(val_node);
                    if is_ts_fn_value(fn_node) {
                        let prop_name = unquote(node_text(key_node, bytes)).to_string();
                        if !prop_name.is_empty() {
                            let qualified_name = format!("{owner_name}.{prop_name}");
                            if let Some(sym) = extract_assigned_function(
                                AssignedFn {
                                    name: prop_name,
                                    qualified_name,
                                    span_node: member,
                                    fn_node,
                                    kind: SymbolKind::Method,
                                    vis,
                                    in_test,
                                    extra_auth_guards,
                                },
                                bytes,
                                ctx,
                                sem,
                            ) {
                                sem.symbols.push(sym);
                            }
                            continue;
                        }
                    }
                }
                let mut dummy = BodyStats::default();
                scan_node_for_stats(member, bytes, in_test, &mut dummy, ctx, sem);
            }
            _ => {
                let mut dummy = BodyStats::default();
                scan_node_for_stats(member, bytes, in_test, &mut dummy, ctx, sem);
            }
        }
    }
}

fn handle_call_statement(
    call: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    owner: Option<&str>,
    ctx: &mut TsCtx,
    sem: &mut FileSemantics,
) {
    let Some(func) = call.child_by_field_name("function") else {
        return;
    };
    let callee = normalize_ws(node_text(func, bytes));
    let is_skip = matches!(
        callee.as_str(),
        "it.skip"
            | "test.skip"
            | "describe.skip"
            | "it.skip.each"
            | "test.skip.each"
            | "describe.skip.each"
            | "xit"
            | "xdescribe"
            | "xtest"
            | "test.fixme"
            | "it.fixme"
            | "it.todo"
            | "test.todo"
            | "it.only"
            | "test.only"
            | "describe.only"
            | "fit"
            | "fdescribe"
    );
    let is_test_call = is_skip
        || matches!(
            callee.as_str(),
            "describe" | "it" | "test" | "describe.only" | "it.only" | "test.only"
        );

    if is_skip {
        sem.primitives.push(make_primitive(
            PrimitiveKind::SkippedTest,
            node_span(call),
            true,
            normalize_ws(&callee),
        ));
    }

    if is_test_call {
        let Some(args) = call.child_by_field_name("arguments") else {
            return;
        };
        let title = args
            .named_child(0)
            .map(|n| unquote(node_text(n, bytes)).to_string())
            .unwrap_or_else(|| callee.clone());
        let qualified = match owner {
            Some(parent) => format!("{parent}::{title}"),
            None => title.clone(),
        };
        let callback = args.named_child(1);
        let is_suite = matches!(
            callee.as_str(),
            "describe"
                | "describe.skip"
                | "describe.skip.each"
                | "xdescribe"
                | "describe.only"
                | "fdescribe"
        );
        let mut stats = BodyStats::default();
        let (tokens, body_hash) = if let Some(cb) = callback {
            let body = cb.child_by_field_name("body").unwrap_or(cb);
            let mut cb_ctx = ctx.clone();
            if is_suite {
                walk_statements(body, bytes, true, false, Some(&qualified), &mut cb_ctx, sem);
            } else {
                scan_body_stats(body, bytes, true, &mut stats, &mut cb_ctx, sem);
            }
            let t = collect_normalized_tokens(body, bytes);
            let h = fnv1a_64_tokens(&t);
            (t, h)
        } else {
            (Vec::new(), fnv1a_64_str(""))
        };
        let signature = format!("{callee}(\"{title}\")");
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

    if in_test
        && callee.ends_with(".forEach")
        && let Some(args) = call.child_by_field_name("arguments")
        && let Some(cb) = args.named_child(0)
        && let Some(body) = cb.child_by_field_name("body")
        && body.kind() == "statement_block"
    {
        let mut cb_ctx = ctx.clone();
        walk_statements(body, bytes, true, false, owner, &mut cb_ctx, sem);
        return;
    }

    let mut dummy = BodyStats::default();
    scan_node_for_stats(call, bytes, in_test, &mut dummy, ctx, sem);
}

fn scan_body_stats(
    body: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    stats: &mut BodyStats,
    ctx: &mut TsCtx,
    sem: &mut FileSemantics,
) {
    scan_body_stats_depth(body, bytes, in_test, stats, ctx, sem, 0);
}

fn scan_body_stats_depth(
    body: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    stats: &mut BodyStats,
    ctx: &mut TsCtx,
    sem: &mut FileSemantics,
    depth: usize,
) {
    if depth >= super::MAX_AST_DEPTH {
        return;
    }
    seed_scope_promise_fns(body, bytes, ctx);
    let mut cursor = body.walk();
    for child in body.named_children(&mut cursor) {
        scan_node_for_stats_depth(child, bytes, in_test, stats, ctx, sem, depth);
    }
}

fn scan_node_for_stats(
    node: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    stats: &mut BodyStats,
    ctx: &mut TsCtx,
    sem: &mut FileSemantics,
) {
    scan_node_for_stats_depth(node, bytes, in_test, stats, ctx, sem, 0);
}

fn scan_node_for_stats_depth(
    node: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    stats: &mut BodyStats,
    ctx: &mut TsCtx,
    sem: &mut FileSemantics,
    depth: usize,
) {
    if depth >= super::MAX_AST_DEPTH {
        return;
    }
    // Do not leak nested named declarations' internal stats, though still scan nested functions'
    // primitives inside test callbacks / inline closures.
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
        "variable_declarator" => {
            record_ts_var(node, bytes, ctx);
        }
        "debugger_statement" => {
            sem.primitives.push(make_primitive(
                PrimitiveKind::DebugArtifact,
                node_span(node),
                in_test,
                "debugger",
            ));
            return;
        }
        "decorator" => {
            check_ts_decorator(node, bytes, in_test, sem);
            return;
        }
        "pair" => {
            if is_reject_unauthorized_false(node, bytes) {
                sem.primitives.push(make_primitive(
                    PrimitiveKind::TlsVerificationDisabled,
                    node_span(node),
                    in_test,
                    normalize_ws(node_text(node, bytes)),
                ));
            }
        }
        "jsx_attribute" => {
            if !in_test {
                check_ts_dangerous_jsx_attr(node, bytes, ctx, sem);
            }
        }
        "jsx_expression" => {
            if !in_test
                && node
                    .parent()
                    .is_some_and(|p| matches!(p.kind(), "jsx_element" | "jsx_attribute"))
                && let Some(inner) = first_non_comment_named_child(node)
                && !matches!(inner.kind(), "spread_element" | "sequence_expression")
                && let Some(cond) = extract_jsx_render_condition(inner, bytes)
            {
                stats.conditions.push(cond);
            }
        }
        "augmented_assignment_expression" => {
            if let (Some(left), Some(op), Some(right)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("operator"),
                node.child_by_field_name("right"),
            ) && unwrap_ts_parens(left).kind() == "identifier"
                && node_text(op, bytes).trim() == "+="
            {
                let name = node_text(unwrap_ts_parens(left), bytes).to_string();
                let lhs_kind = ctx
                    .vars
                    .get(&name)
                    .copied()
                    .unwrap_or(LocalVarKind::DynamicString);
                let rhs_dynamic = !is_ts_static_or_placeholder(right, bytes, &ctx.vars);
                let rhs_kind = classify_ts_expr(right, bytes, &ctx.vars);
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
                    || (!ctx.sql_vars.contains(&name) && ts_static_sql_text(right, bytes).is_some())
                {
                    ctx.sql_vars.insert(name.clone());
                }
                ctx.vars.insert(name, merged);
            }
        }
        "while_statement" => {
            if let (Some(cond), Some(body)) = (
                node.child_by_field_name("condition"),
                node.child_by_field_name("body"),
            ) {
                stats
                    .conditions
                    .push(extract_condition_info(node, cond, body, None, false, bytes));
            }
        }
        "ternary_expression" => {
            if let (Some(cond), Some(cons), Some(alt)) = (
                node.child_by_field_name("condition"),
                node.child_by_field_name("consequence"),
                node.child_by_field_name("alternative"),
            ) {
                let mut info = extract_condition_info(node, cond, cons, Some(alt), false, bytes);
                if contains_jsx_node(cons) || contains_jsx_node(alt) {
                    info.action = "render".to_string();
                }
                stats.conditions.push(info);
            }
        }
        "assignment_expression" => {
            if is_node_tls_reject_unauthorized_zero(node, bytes) {
                sem.primitives.push(make_primitive(
                    PrimitiveKind::TlsVerificationDisabled,
                    node_span(node),
                    in_test,
                    normalize_ws(node_text(node, bytes)),
                ));
            }
            if !in_test {
                check_ts_inner_html_assign(node, bytes, ctx, sem);
            }
            if let (Some(left), Some(right)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) {
                let uleft = unwrap_ts_parens(left);
                if uleft.kind() == "identifier" {
                    let name = node_text(uleft, bytes).to_string();
                    let kind = classify_ts_expr(right, bytes, &ctx.vars);
                    if ts_static_sql_text(right, bytes).is_some() {
                        ctx.sql_vars.insert(name.clone());
                    } else {
                        ctx.sql_vars.remove(&name);
                    }
                    if is_promise_expr(right, bytes, ctx, 0) {
                        ctx.promise_vars.insert(name.clone());
                    } else {
                        ctx.promise_vars.remove(&name);
                    }
                    let rhs_fn = unwrap_ts_fn_value(right);
                    if is_ts_fn_value(rhs_fn) && is_promise_fn_node(rhs_fn, bytes) {
                        ctx.promise_fns.insert(name.clone());
                    } else {
                        ctx.promise_fns.remove(&name);
                    }
                    ctx.vars.insert(name, kind);
                } else {
                    clear_pattern_promise_bindings(uleft, bytes, ctx);
                }
            }
        }
        "new_expression" => {
            check_ts_new_expr(node, bytes, in_test, ctx, sem);
            if let Some(ctor) = node.child_by_field_name("constructor") {
                let cname = normalize_ws(node_text(ctor, bytes));
                if cname == "Worker" || cname.ends_with(".Worker") {
                    scan_ts_offload_call(node, bytes, in_test, stats, ctx, sem, depth + 1);
                    return;
                }
            }
        }
        "function_declaration" | "generator_function_declaration" | "method_definition" => {
            let mut fn_ctx = ctx.clone();
            fn_ctx.in_async = has_ts_async_modifier(node);
            fn_ctx.in_predicate = false;
            if node.kind() == "method_definition" && has_ts_static_modifier(node) {
                fn_ctx.promise_methods.clear();
            }
            seed_fn_params_promise_vars(node, bytes, &mut fn_ctx);
            if let Some(b) = node.child_by_field_name("body") {
                fn_ctx.fn_calls_jwt_verify = body_calls_jwt_verify(b, bytes);
                let saved = stats.conditions.len();
                let saved_arith = stats.arith_ops.len();
                let saved_sel = stats.selections.len();
                scan_body_stats_depth(b, bytes, in_test, stats, &mut fn_ctx, sem, depth + 1);
                stats.conditions.truncate(saved);
                stats.arith_ops.truncate(saved_arith);
                stats.selections.truncate(saved_sel);
            }
            return;
        }
        "arrow_function" | "function_expression" | "generator_function" => {
            let mut fn_ctx = ctx.clone();
            if has_ts_async_modifier(node) {
                fn_ctx.in_async = true;
            }
            fn_ctx.in_predicate = false;
            fn_ctx.fn_calls_jwt_verify = node
                .child_by_field_name("body")
                .is_some_and(|b| body_calls_jwt_verify(b, bytes));
            seed_fn_params_promise_vars(node, bytes, &mut fn_ctx);
            let saved = stats.conditions.len();
            let saved_arith = stats.arith_ops.len();
            let saved_sel = stats.selections.len();
            if !in_test
                && let Some(body) = node.child_by_field_name("body")
                && body.kind() != "statement_block"
                && let Some(cond) = extract_jsx_render_condition(body, bytes)
            {
                stats.conditions.push(cond);
            }
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                if !is_comment_kind(child.kind()) {
                    scan_node_for_stats_depth(
                        child,
                        bytes,
                        in_test,
                        stats,
                        &mut fn_ctx,
                        sem,
                        depth + 1,
                    );
                }
            }
            let retained: Vec<ConditionInfo> = stats
                .conditions
                .drain(saved..)
                .filter(|c| c.kind == ConditionKind::Branch && c.action == "render")
                .collect();
            stats.conditions.extend(retained);
            stats.arith_ops.truncate(saved_arith);
            stats.selections.truncate(saved_sel);
            return;
        }
        "object" => {
            if is_cors_wildcard_credentials_object(node, bytes) {
                sem.primitives.push(make_primitive(
                    PrimitiveKind::CorsWildcardCredentials,
                    node_span(node),
                    in_test,
                    normalize_ws(node_text(node, bytes)),
                ));
            }
        }
        "catch_clause" => {
            if let Some(body) = node.child_by_field_name("body") {
                let saved_promise_vars = ctx.promise_vars.clone();
                let saved_promise_fns = ctx.promise_fns.clone();
                if let Some(param) = node.child_by_field_name("parameter") {
                    clear_pattern_promise_bindings(param, bytes, ctx);
                }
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
                scan_body_stats_depth(body, bytes, in_test, stats, ctx, sem, depth + 1);
                ctx.promise_vars = saved_promise_vars;
                ctx.promise_fns = saved_promise_fns;
            }
            return;
        }
        "statement_block" => {
            let saved_promise_vars = ctx.promise_vars.clone();
            let saved_promise_fns = ctx.promise_fns.clone();
            scan_body_stats_depth(node, bytes, in_test, stats, ctx, sem, depth + 1);
            ctx.promise_vars = saved_promise_vars;
            ctx.promise_fns = saved_promise_fns;
            return;
        }
        "for_statement" | "for_in_statement" => {
            let saved_promise_vars = ctx.promise_vars.clone();
            let saved_promise_fns = ctx.promise_fns.clone();
            if node.kind() == "for_in_statement" {
                let left = node.child_by_field_name("left");
                let body = node.child_by_field_name("body");
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    if is_comment_kind(child.kind()) {
                        continue;
                    }
                    if left.is_some_and(|l| l.id() == child.id())
                        || body.is_some_and(|b| b.id() == child.id())
                    {
                        continue;
                    }
                    scan_node_for_stats_depth(child, bytes, in_test, stats, ctx, sem, depth + 1);
                }
                if let Some(l) = left {
                    clear_pattern_promise_bindings(l, bytes, ctx);
                    scan_node_for_stats_depth(l, bytes, in_test, stats, ctx, sem, depth + 1);
                }
                if let Some(b) = body {
                    scan_node_for_stats_depth(b, bytes, in_test, stats, ctx, sem, depth + 1);
                }
            } else {
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    if !is_comment_kind(child.kind()) {
                        scan_node_for_stats_depth(
                            child,
                            bytes,
                            in_test,
                            stats,
                            ctx,
                            sem,
                            depth + 1,
                        );
                    }
                }
            }
            ctx.promise_vars = saved_promise_vars;
            ctx.promise_fns = saved_promise_fns;
            return;
        }
        "class_declaration" | "class" => {
            let saved_methods = std::mem::take(&mut ctx.promise_methods);
            if let Some(b) = node.child_by_field_name("body") {
                seed_class_promise_methods(b, bytes, &mut ctx.promise_methods);
            }
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                if !is_comment_kind(child.kind()) {
                    scan_node_for_stats_depth(child, bytes, in_test, stats, ctx, sem, depth + 1);
                }
            }
            ctx.promise_methods = saved_methods;
            return;
        }
        "if_statement" => {
            let cond = node.child_by_field_name("condition");
            let cons = node.child_by_field_name("consequence");
            let falsy =
                cond.is_some_and(|c| super::is_statically_falsy_condition(node_text(c, bytes)));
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
        "return_statement" => {
            if !in_test && let Some(arg) = first_non_comment_named_child(node) {
                if ctx.in_predicate {
                    push_predicate_return_conditions(node, arg, bytes, &mut stats.conditions, 0);
                } else if let Some(cond) = extract_return_condition_info(node, arg, bytes) {
                    stats.conditions.push(cond);
                } else if contains_jsx_node_bounded(arg, 0)
                    && let Some(cond) = extract_jsx_render_condition(arg, bytes)
                {
                    stats.conditions.push(cond);
                }
            }
        }
        "throw_statement" => {
            let text = node_text(node, bytes);
            if text.contains("Error") && is_stub_message(text) {
                sem.primitives.push(make_primitive(
                    PrimitiveKind::ProdStub,
                    node_span(node),
                    in_test,
                    normalize_ws(text),
                ));
            }
        }
        "call_expression" => {
            check_ts_security_call(node, bytes, in_test, ctx, sem);
            if let Some(func) = node.child_by_field_name("function") {
                let callee = normalize_ws(node_text(func, bytes));
                if callee.contains("worker_threads") {
                    scan_ts_offload_call(node, bytes, in_test, stats, ctx, sem, depth + 1);
                    return;
                }
                if func.kind() == "member_expression"
                    && let Some(prop) = func.child_by_field_name("property")
                {
                    let prop_name = node_text(prop, bytes);
                    if prop_name == "catch" {
                        if is_empty_promise_catch(node, bytes) {
                            let (display_recv, fp_key) = func.child_by_field_name("object").map_or(
                                (None, "empty .catch() handler".to_string()),
                                |obj| {
                                    extract_promise_handler_receiver(
                                        obj,
                                        "empty .catch() handler",
                                        bytes,
                                    )
                                },
                            );
                            let detail = match display_recv {
                                Some(r) => format!("empty .catch() handler on `{r}`"),
                                None => "empty .catch() handler".to_string(),
                            };
                            sem.primitives.push(make_primitive_with_fp_key(
                                PrimitiveKind::EmptyErrorSwallow,
                                node_span(node),
                                in_test,
                                &fp_key,
                                detail,
                            ));
                        } else {
                            stats.error_handler_count += 1;
                        }
                    } else if prop_name == "then" {
                        if let Some(args) = node.child_by_field_name("arguments")
                            && let Some(on_rejected) = nth_non_comment_named_child(args, 1)
                            && let Some(obj) = func.child_by_field_name("object")
                        {
                            if is_empty_uncommented_error_callback(on_rejected, bytes) {
                                if is_promise_then_call(node, obj, bytes, ctx) {
                                    let prefix = "empty .then() onRejected handler";
                                    let (display_recv, fp_key) =
                                        extract_promise_handler_receiver(obj, prefix, bytes);
                                    let detail = match display_recv {
                                        Some(r) => format!("{prefix} on `{r}`"),
                                        None => prefix.to_string(),
                                    };
                                    sem.primitives.push(make_primitive_with_fp_key(
                                        PrimitiveKind::EmptyErrorSwallow,
                                        node_span(node),
                                        in_test,
                                        &fp_key,
                                        detail,
                                    ));
                                }
                            } else {
                                let rej_unwrapped = unwrap_ts_fn_value(on_rejected);
                                let is_nullish =
                                    matches!(rej_unwrapped.kind(), "undefined" | "null")
                                        || normalize_ws(node_text(rej_unwrapped, bytes))
                                            == "void 0";
                                if !is_nullish {
                                    stats.error_handler_count += 1;
                                }
                            }
                        }
                    } else if !in_test
                        && is_predicate_array_method(prop_name)
                        && let Some(args) = node.child_by_field_name("arguments")
                        && let Some(first_arg) = nth_non_comment_named_child(args, 0)
                        && is_ts_fn_value(unwrap_ts_fn_value(first_arg))
                    {
                        scan_node_for_stats_depth(func, bytes, in_test, stats, ctx, sem, depth + 1);
                        scan_predicate_callback(
                            (prop_name, first_arg),
                            bytes,
                            in_test,
                            stats,
                            ctx,
                            sem,
                            depth + 1,
                        );
                        let mut ac = args.walk();
                        let mut seen_first = false;
                        for arg in args.named_children(&mut ac) {
                            if is_comment_kind(arg.kind()) {
                                continue;
                            }
                            if !seen_first {
                                seen_first = true;
                                continue;
                            }
                            scan_node_for_stats_depth(
                                arg,
                                bytes,
                                in_test,
                                stats,
                                ctx,
                                sem,
                                depth + 1,
                            );
                        }
                        return;
                    } else if let Some(obj) = func.child_by_field_name("object") {
                        let obj_text = normalize_ws(node_text(obj, bytes));
                        let is_weak_matcher = matches!(prop_name, "toBeDefined" | "toBeTruthy")
                            || (matches!(prop_name, "toBeNull" | "toBeUndefined")
                                && obj_text.ends_with(".not"));
                        if is_weak_matcher && obj_text.starts_with("expect(") {
                            stats.weak_assertion_count += 1;
                        }
                    }
                }
                if is_assertion_callee(&callee) {
                    stats.assertion_count += 1;
                }
                if matches!(
                    callee.as_str(),
                    "it.skip"
                        | "test.skip"
                        | "describe.skip"
                        | "it.skip.each"
                        | "test.skip.each"
                        | "describe.skip.each"
                        | "xit"
                        | "xdescribe"
                        | "xtest"
                        | "test.fixme"
                        | "it.fixme"
                        | "it.todo"
                        | "test.todo"
                        | "it.only"
                        | "test.only"
                        | "describe.only"
                        | "fit"
                        | "fdescribe"
                ) {
                    sem.primitives.push(make_primitive(
                        PrimitiveKind::SkippedTest,
                        node_span(node),
                        true,
                        callee,
                    ));
                }
            }
        }
        _ => {}
    }

    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if !is_comment_kind(child.kind()) {
            scan_node_for_stats_depth(child, bytes, in_test, stats, ctx, sem, depth + 1);
        }
    }
}

fn block_directly_exits(cons: Node<'_>) -> bool {
    match cons.kind() {
        "return_statement" | "throw_statement" => true,
        "statement_block" => {
            let mut cursor = cons.walk();
            cons.named_children(&mut cursor)
                .filter(|c| !is_comment_kind(c.kind()))
                .any(|c| matches!(c.kind(), "return_statement" | "throw_statement"))
        }
        _ => false,
    }
}

fn is_assertion_callee(callee: &str) -> bool {
    callee == "expect"
        || callee == "assert"
        || callee == "assertEquals"
        || callee == "assertStrictEquals"
        || callee.starts_with("assert.")
        || callee.starts_with("chai.")
}

fn nth_non_comment_named_child<'a>(node: Node<'a>, idx: usize) -> Option<Node<'a>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .filter(|c| !is_comment_kind(c.kind()))
        .nth(idx)
}

fn contains_jsx_node(node: Node<'_>) -> bool {
    contains_jsx_node_bounded(node, 0)
}

fn contains_jsx_node_bounded(node: Node<'_>, depth: u16) -> bool {
    if depth > 64 {
        return false;
    }
    if matches!(node.kind(), "jsx_element" | "jsx_self_closing_element") {
        return true;
    }
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .any(|c| contains_jsx_node_bounded(c, depth + 1))
}

fn is_jsx_display_literal(node: Node<'_>) -> bool {
    matches!(
        unwrap_ts_parens(node).kind(),
        "string"
            | "template_string"
            | "number"
            | "object"
            | "array"
            | "null"
            | "undefined"
            | "arrow_function"
            | "function_expression"
    )
}

fn jsx_root_tag_hash(node: Node<'_>, bytes: &[u8]) -> u64 {
    let n = unwrap_ts_parens(node);
    let tag_text = match n.kind() {
        "jsx_self_closing_element" => n
            .child_by_field_name("name")
            .map(|t| normalize_ws(node_text(t, bytes))),
        "jsx_element" => n
            .child_by_field_name("open_tag")
            .and_then(|o| o.child_by_field_name("name"))
            .map(|t| normalize_ws(node_text(t, bytes))),
        _ => None,
    };
    let key = tag_text
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| normalize_ws(node_text(n, bytes)));
    fnv1a_64_str(&key)
}

fn peel_jsx_logical_cond<'a>(
    node: Node<'a>,
    bytes: &[u8],
) -> Option<(ConditionExpr, String, Node<'a>)> {
    peel_jsx_logical_cond_depth(node, bytes, 0)
}

fn peel_jsx_logical_cond_depth<'a>(
    node: Node<'a>,
    bytes: &[u8],
    depth: usize,
) -> Option<(ConditionExpr, String, Node<'a>)> {
    if depth >= super::MAX_AST_DEPTH {
        return None;
    }
    let n = unwrap_ts_parens(node);
    if n.kind() != "binary_expression" {
        return None;
    }
    let (Some(op_n), Some(left), Some(right)) = (
        n.child_by_field_name("operator"),
        n.child_by_field_name("left"),
        n.child_by_field_name("right"),
    ) else {
        return None;
    };
    let op = node_text(op_n, bytes).trim();
    if matches!(op, "&&" | "||")
        && let Some((rhs_expr, rhs_raw, jsx_leaf)) =
            peel_jsx_logical_cond_depth(right, bytes, depth + 1)
    {
        if contains_jsx_node(left) || is_jsx_display_literal(left) {
            return None;
        }
        let left_norm = normalize_ws(node_text(left, bytes));
        let left_raw = strip_outer_parens(&left_norm);
        let logical_op = if op == "&&" {
            LogicalOp::And
        } else {
            LogicalOp::Or
        };
        return Some((
            ConditionExpr::Logical {
                op: logical_op,
                left: Box::new(parse_condition_expr(left, bytes)),
                right: Box::new(rhs_expr),
            },
            format!("{left_raw} {op} {rhs_raw}"),
            jsx_leaf,
        ));
    }
    if op == "&&" && contains_jsx_node_bounded(right, 0) {
        if contains_jsx_node(left) || is_jsx_display_literal(left) {
            return None;
        }
        let raw = strip_outer_parens(&normalize_ws(node_text(left, bytes))).to_string();
        return Some((parse_condition_expr(left, bytes), raw, right));
    }
    None
}

fn extract_jsx_render_condition(expr_node: Node<'_>, bytes: &[u8]) -> Option<ConditionInfo> {
    let (expr, raw, jsx_leaf) = peel_jsx_logical_cond(expr_node, bytes)?;
    Some(ConditionInfo {
        line: expr_node.start_position().row + 1,
        end_line: expr_node.end_position().row + 1,
        kind: ConditionKind::Branch,
        raw,
        action: "render".to_string(),
        consequence_hash: jsx_root_tag_hash(jsx_leaf, bytes),
        alternative_hash: None,
        fallthrough_hash: None,
        has_trailing_sibling: false,
        expr,
    })
}

fn is_predicate_array_method(name: &str) -> bool {
    matches!(
        name,
        "filter" | "find" | "findLast" | "findIndex" | "findLastIndex" | "some" | "every"
    )
}

fn is_predicate_action(action: &str) -> bool {
    [
        "filter:",
        "find:",
        "findLast:",
        "findIndex:",
        "findLastIndex:",
        "some:",
        "every:",
    ]
    .iter()
    .any(|p| action.starts_with(p))
}

fn scan_predicate_callback(
    (method, cb): (&str, Node<'_>),
    bytes: &[u8],
    in_test: bool,
    stats: &mut BodyStats,
    ctx: &TsCtx,
    sem: &mut FileSemantics,
    depth: usize,
) {
    if depth >= super::MAX_AST_DEPTH {
        return;
    }
    let fn_node = unwrap_ts_fn_value(cb);
    if !is_ts_fn_value(fn_node) {
        return;
    }
    let Some(body) = fn_node.child_by_field_name("body") else {
        return;
    };
    let mut cb_ctx = ctx.clone();
    cb_ctx.in_async = has_ts_async_modifier(fn_node);
    cb_ctx.in_predicate = true;
    seed_fn_params_promise_vars(fn_node, bytes, &mut cb_ctx);
    let saved_conds = stats.conditions.len();
    let saved_arith = stats.arith_ops.len();
    let saved_sel = stats.selections.len();
    let saved_guards = stats.guard_count;
    if body.kind() == "statement_block" {
        scan_body_stats_depth(body, bytes, in_test, stats, &mut cb_ctx, sem, depth + 1);
    } else {
        if !in_test {
            push_predicate_return_conditions(body, body, bytes, &mut stats.conditions, 0);
        }
        scan_node_for_stats_depth(body, bytes, in_test, stats, &mut cb_ctx, sem, depth + 1);
    }
    let mut retained = Vec::new();
    for mut cond in stats.conditions.drain(saved_conds..) {
        match cond.kind {
            ConditionKind::Return => {
                if cond.action == "return" {
                    cond.action = method.to_string();
                }
                retained.push(cond);
            }
            ConditionKind::Guard | ConditionKind::Branch => {
                if cond.action != "render" && !is_predicate_action(&cond.action) {
                    cond.action = format!("{method}:{}", cond.action);
                }
                retained.push(cond);
            }
        }
    }
    stats.conditions.extend(retained);
    stats.arith_ops.truncate(saved_arith);
    stats.selections.truncate(saved_sel);
    stats.guard_count = saved_guards;
}

fn push_predicate_return_conditions(
    stmt_node: Node<'_>,
    expr_node: Node<'_>,
    bytes: &[u8],
    out: &mut Vec<ConditionInfo>,
    depth: usize,
) {
    if depth >= super::MAX_AST_DEPTH {
        return;
    }
    let n = unwrap_ts_parens(expr_node);
    if n.kind() == "ternary_expression"
        && let (Some(cons), Some(alt)) = (
            n.child_by_field_name("consequence"),
            n.child_by_field_name("alternative"),
        )
    {
        push_predicate_return_conditions(stmt_node, cons, bytes, out, depth + 1);
        push_predicate_return_conditions(stmt_node, alt, bytes, out, depth + 1);
        return;
    }
    if let Some(cond) = extract_predicate_return_info(stmt_node, expr_node, bytes) {
        out.push(cond);
    }
}

fn is_empty_uncommented_error_callback(cb: Node<'_>, bytes: &[u8]) -> bool {
    let node = unwrap_ts_fn_value(cb);
    if !matches!(node.kind(), "arrow_function" | "function_expression") {
        return false;
    }
    let Some(body) = node.child_by_field_name("body") else {
        return false;
    };
    if body.kind() == "statement_block" {
        let commented = has_comment_inside(body)
            || has_comment_in_range(node, body.start_byte(), body.end_byte());
        if commented {
            return false;
        }
        let mut cursor = body.walk();
        let mut stmts = body
            .named_children(&mut cursor)
            .filter(|c| !is_comment_kind(c.kind()));
        let Some(first) = stmts.next() else {
            return true;
        };
        if stmts.next().is_some() {
            return false;
        }
        if first.kind() == "return_statement" {
            return match first_non_comment_named_child(first) {
                None => true,
                Some(arg) => matches!(
                    normalize_ws(node_text(unwrap_ts_fn_value(arg), bytes)).as_str(),
                    "undefined" | "void 0"
                ),
            };
        }
        return false;
    }
    let unwrapped_body = unwrap_ts_fn_value(body);
    matches!(
        normalize_ws(node_text(unwrapped_body, bytes)).as_str(),
        "undefined" | "void 0"
    )
}

fn is_empty_promise_catch(call: Node<'_>, bytes: &[u8]) -> bool {
    let Some(args) = call.child_by_field_name("arguments") else {
        return false;
    };
    let Some(cb) = nth_non_comment_named_child(args, 0) else {
        return false;
    };
    is_empty_uncommented_error_callback(cb, bytes)
}

fn is_promise_type_annotation(type_ann: Node<'_>, bytes: &[u8]) -> bool {
    let (_, inner_opt) = type_annotation_info(type_ann, bytes);
    let Some(inner) = inner_opt else {
        return false;
    };
    let ty = unwrap_ts_type_parens(inner);
    let name_text = match ty.kind() {
        "generic_type" => ty
            .child_by_field_name("name")
            .or_else(|| first_non_comment_named_child(ty))
            .map(|n| normalize_ws(node_text(n, bytes)))
            .unwrap_or_default(),
        "type_identifier" | "nested_type_identifier" => normalize_ws(node_text(ty, bytes)),
        _ => return false,
    };
    matches!(
        name_text.as_str(),
        "Promise" | "PromiseLike" | "globalThis.Promise" | "globalThis.PromiseLike"
    )
}

fn is_ts_generator_node(node: Node<'_>) -> bool {
    if matches!(
        node.kind(),
        "generator_function_declaration" | "generator_function"
    ) {
        return true;
    }
    if node.kind() == "method_definition" {
        let mut cursor = node.walk();
        return node.children(&mut cursor).any(|c| c.kind() == "*");
    }
    false
}

fn has_ts_static_modifier(node: Node<'_>) -> bool {
    let mut cursor = node.walk();
    node.children(&mut cursor).any(|c| c.kind() == "static")
}

fn is_promise_fn_node(fn_node: Node<'_>, bytes: &[u8]) -> bool {
    if is_ts_generator_node(fn_node) {
        return false;
    }
    if has_ts_async_modifier(fn_node) {
        return true;
    }
    fn_node
        .child_by_field_name("return_type")
        .is_some_and(|rt| is_promise_type_annotation(rt, bytes))
}

fn seed_class_promise_methods(class_body: Node<'_>, bytes: &[u8], out: &mut HashSet<String>) {
    let mut cursor = class_body.walk();
    for child in class_body.named_children(&mut cursor) {
        if has_ts_static_modifier(child) {
            continue;
        }
        match child.kind() {
            "method_definition" => {
                if is_promise_fn_node(child, bytes)
                    && let Some(name_node) = child.child_by_field_name("name")
                {
                    let name = normalize_ws(node_text(name_node, bytes));
                    if !name.is_empty() {
                        out.insert(name);
                    }
                }
            }
            "public_field_definition" => {
                if let (Some(name_node), Some(val)) = (
                    child.child_by_field_name("name"),
                    child.child_by_field_name("value"),
                ) {
                    let fn_node = unwrap_ts_fn_value(val);
                    if is_ts_fn_value(fn_node) && is_promise_fn_node(fn_node, bytes) {
                        let name = normalize_ws(node_text(name_node, bytes));
                        if !name.is_empty() {
                            out.insert(name);
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

fn seed_scope_promise_fns(container: Node<'_>, bytes: &[u8], ctx: &mut TsCtx) {
    let mut cursor = container.walk();
    for child in container.named_children(&mut cursor) {
        let target = if child.kind() == "export_statement" {
            let mut ec = child.walk();
            child.named_children(&mut ec).find(|c| {
                matches!(
                    c.kind(),
                    "function_declaration"
                        | "generator_function_declaration"
                        | "lexical_declaration"
                        | "variable_declaration"
                )
            })
        } else {
            Some(child)
        };
        let Some(decl) = target else {
            continue;
        };
        match decl.kind() {
            "function_declaration" | "generator_function_declaration" => {
                if let Some(name_node) = decl.child_by_field_name("name") {
                    let name = node_text(name_node, bytes).to_string();
                    if is_promise_fn_node(decl, bytes) {
                        ctx.promise_fns.insert(name);
                    } else {
                        ctx.promise_fns.remove(&name);
                    }
                }
            }
            "lexical_declaration" | "variable_declaration" => {
                let mut dc = decl.walk();
                for item in decl.named_children(&mut dc) {
                    if item.kind() != "variable_declarator" {
                        continue;
                    }
                    let (Some(name_node), Some(val)) = (
                        item.child_by_field_name("name"),
                        item.child_by_field_name("value"),
                    ) else {
                        continue;
                    };
                    if name_node.kind() != "identifier" {
                        continue;
                    }
                    let fn_node = unwrap_ts_fn_value(val);
                    if is_ts_fn_value(fn_node) {
                        let name = node_text(name_node, bytes).to_string();
                        if is_promise_fn_node(fn_node, bytes) {
                            ctx.promise_fns.insert(name);
                        } else {
                            ctx.promise_fns.remove(&name);
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

fn clear_pattern_promise_bindings(node: Node<'_>, bytes: &[u8], ctx: &mut TsCtx) {
    clear_pattern_promise_bindings_depth(node, bytes, ctx, 0);
}

fn clear_pattern_promise_bindings_depth(
    node: Node<'_>,
    bytes: &[u8],
    ctx: &mut TsCtx,
    depth: usize,
) {
    if depth >= super::MAX_AST_DEPTH {
        return;
    }
    match node.kind() {
        "identifier" | "shorthand_property_identifier_pattern" => {
            let name = node_text(node, bytes);
            ctx.promise_vars.remove(name);
            ctx.promise_fns.remove(name);
        }
        "pair_pattern" => {
            if let Some(val) = node.child_by_field_name("value") {
                clear_pattern_promise_bindings_depth(val, bytes, ctx, depth + 1);
            }
        }
        "assignment_pattern" | "object_assignment_pattern" => {
            if let Some(left) = node.child_by_field_name("left") {
                clear_pattern_promise_bindings_depth(left, bytes, ctx, depth + 1);
            }
        }
        "required_parameter" | "optional_parameter" => {
            if let Some(pat) = node.child_by_field_name("pattern") {
                clear_pattern_promise_bindings_depth(pat, bytes, ctx, depth + 1);
            }
        }
        "object_pattern" | "array_pattern" | "rest_pattern" => {
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                if !is_comment_kind(child.kind()) {
                    clear_pattern_promise_bindings_depth(child, bytes, ctx, depth + 1);
                }
            }
        }
        _ => {}
    }
}

fn seed_fn_params_promise_vars(fn_node: Node<'_>, bytes: &[u8], ctx: &mut TsCtx) {
    if let Some(param) = fn_node.child_by_field_name("parameter") {
        clear_pattern_promise_bindings(param, bytes, ctx);
    }
    let Some(params) = fn_node.child_by_field_name("parameters") else {
        return;
    };
    let mut cursor = params.walk();
    for param in params.named_children(&mut cursor) {
        if is_comment_kind(param.kind()) {
            continue;
        }
        let pat = param.child_by_field_name("pattern").unwrap_or(param);
        if pat.kind() != "identifier" {
            clear_pattern_promise_bindings(pat, bytes, ctx);
            continue;
        }
        let name = node_text(pat, bytes).to_string();
        let is_promise = param
            .child_by_field_name("type")
            .is_some_and(|t| is_promise_type_annotation(t, bytes));
        if is_promise {
            ctx.promise_vars.insert(name.clone());
        } else {
            ctx.promise_vars.remove(&name);
        }
        ctx.promise_fns.remove(&name);
    }
}

fn parent_proves_promise(call: Node<'_>, bytes: &[u8]) -> bool {
    let mut cur = call;
    while let Some(parent) = cur.parent() {
        match parent.kind() {
            "parenthesized_expression"
            | "as_expression"
            | "satisfies_expression"
            | "non_null_expression"
            | "type_assertion" => {
                cur = parent;
            }
            "await_expression" => return true,
            "member_expression" => {
                return parent
                    .child_by_field_name("object")
                    .is_some_and(|o| o.id() == cur.id())
                    && parent
                        .child_by_field_name("property")
                        .is_some_and(|p| matches!(node_text(p, bytes), "catch" | "finally"));
            }
            _ => return false,
        }
    }
    false
}

fn is_promise_expr(node: Node<'_>, bytes: &[u8], ctx: &TsCtx, depth: u8) -> bool {
    if depth > 8 {
        return false;
    }
    let n = unwrap_ts_fn_value(node);
    match n.kind() {
        "identifier" => ctx.promise_vars.contains(node_text(n, bytes)),
        "new_expression" => n.child_by_field_name("constructor").is_some_and(|ctor| {
            let text = normalize_ws(node_text(unwrap_ts_fn_value(ctor), bytes));
            matches!(text.as_str(), "Promise" | "globalThis.Promise")
        }),
        "call_expression" => {
            let Some(func) = n.child_by_field_name("function") else {
                return false;
            };
            let uf = unwrap_ts_fn_value(func);
            if is_ts_fn_value(uf) {
                return is_promise_fn_node(uf, bytes);
            }
            match uf.kind() {
                "identifier" => {
                    let name = node_text(uf, bytes);
                    name == "fetch" || ctx.promise_fns.contains(name)
                }
                "member_expression" => {
                    let (Some(obj), Some(prop)) = (
                        uf.child_by_field_name("object"),
                        uf.child_by_field_name("property"),
                    ) else {
                        return false;
                    };
                    let uobj = unwrap_ts_fn_value(obj);
                    let obj_text = normalize_ws(node_text(uobj, bytes));
                    let prop_name = node_text(prop, bytes);
                    if matches!(obj_text.as_str(), "Promise" | "globalThis.Promise")
                        && matches!(
                            prop_name,
                            "resolve" | "reject" | "all" | "allSettled" | "any" | "race" | "try"
                        )
                    {
                        return true;
                    }
                    if matches!(obj_text.as_str(), "globalThis" | "window" | "self")
                        && prop_name == "fetch"
                    {
                        return true;
                    }
                    if uobj.kind() == "this" && ctx.promise_methods.contains(prop_name) {
                        return true;
                    }
                    if matches!(prop_name, "catch" | "finally") {
                        return true;
                    }
                    if prop_name == "then" {
                        return is_promise_expr(uobj, bytes, ctx, depth + 1);
                    }
                    false
                }
                _ => false,
            }
        }
        _ => false,
    }
}

fn is_promise_then_call(call: Node<'_>, obj: Node<'_>, bytes: &[u8], ctx: &TsCtx) -> bool {
    parent_proves_promise(call, bytes) || is_promise_expr(obj, bytes, ctx, 0)
}

fn extract_promise_handler_receiver(
    obj: Node<'_>,
    prefix: &str,
    bytes: &[u8],
) -> (Option<String>, String) {
    let unwrapped = unwrap_ts_parens(obj);
    let mut parts = Vec::new();
    collect_catch_callee_chain(unwrapped, bytes, &mut parts);
    let fp_key = if parts.is_empty() || parts.as_slice() == ["<iife>"] {
        prefix.to_string()
    } else {
        format!("{prefix}:{}", parts.join("."))
    };
    let is_anon_iife = unwrapped.kind() == "call_expression"
        && unwrapped.child_by_field_name("function").is_some_and(|f| {
            matches!(
                unwrap_ts_parens(f).kind(),
                "arrow_function" | "function_expression" | "generator_function"
            )
        });
    let display_recv = if is_anon_iife {
        None
    } else {
        let norm = normalize_ws(node_text(unwrapped, bytes));
        let truncated = if norm.chars().count() > 60 {
            format!("{}...", norm.chars().take(57).collect::<String>())
        } else {
            norm
        };
        if truncated.is_empty() {
            None
        } else {
            Some(truncated)
        }
    };
    (display_recv, fp_key)
}

fn collect_catch_callee_chain(node: Node<'_>, bytes: &[u8], out: &mut Vec<String>) {
    collect_catch_callee_chain_depth(node, bytes, out, 0);
}

fn collect_catch_callee_chain_depth(
    node: Node<'_>,
    bytes: &[u8],
    out: &mut Vec<String>,
    depth: usize,
) {
    if depth >= super::MAX_AST_DEPTH {
        return;
    }
    let n = unwrap_ts_parens(node);
    match n.kind() {
        "call_expression" => {
            if let Some(f) = n.child_by_field_name("function") {
                let uf = unwrap_ts_parens(f);
                if matches!(
                    uf.kind(),
                    "arrow_function" | "function_expression" | "generator_function"
                ) {
                    out.push("<iife>".to_string());
                } else {
                    collect_catch_callee_chain_depth(uf, bytes, out, depth + 1);
                }
            }
        }
        "new_expression" => {
            out.push("new".to_string());
            if let Some(ctor) = n.child_by_field_name("constructor") {
                collect_catch_callee_chain_depth(ctor, bytes, out, depth + 1);
            }
        }
        "subscript_expression" => {
            if let Some(obj) = n.child_by_field_name("object") {
                collect_catch_callee_chain_depth(obj, bytes, out, depth + 1);
            }
        }
        "member_expression" => {
            if let Some(obj) = n.child_by_field_name("object") {
                collect_catch_callee_chain_depth(obj, bytes, out, depth + 1);
            }
            if let Some(prop) = n.child_by_field_name("property") {
                let p = normalize_ws(node_text(prop, bytes));
                if !p.is_empty() {
                    out.push(p);
                }
            }
        }
        "await_expression" => {
            if let Some(inner) = first_non_comment_named_child(n) {
                collect_catch_callee_chain_depth(inner, bytes, out, depth + 1);
            }
        }
        "identifier" | "this" | "super" => {
            let s = normalize_ws(node_text(n, bytes));
            if !s.is_empty() {
                out.push(s);
            }
        }
        _ => {}
    }
}

fn unquote(s: &str) -> &str {
    s.trim().trim_matches(|c| matches!(c, '\'' | '"' | '`'))
}

fn unwrap_ts_parens<'a>(mut node: Node<'a>) -> Node<'a> {
    while node.kind() == "parenthesized_expression" {
        let Some(inner) = first_non_comment_named_child(node) else {
            break;
        };
        node = inner;
    }
    node
}

fn body_calls_jwt_verify(root: Node<'_>, bytes: &[u8]) -> bool {
    if std::str::from_utf8(bytes).is_ok_and(|s| !s.contains("jwt")) {
        return false;
    }
    let mut cursor = root.walk();
    let mut stack = vec![root];
    while let Some(cur) = stack.pop() {
        if cur.id() != root.id()
            && matches!(
                cur.kind(),
                "function_declaration"
                    | "generator_function_declaration"
                    | "method_definition"
                    | "arrow_function"
                    | "function_expression"
                    | "generator_function"
                    | "class_declaration"
                    | "class"
            )
        {
            continue;
        }
        if cur.kind() == "call_expression"
            && let Some(func) = cur.child_by_field_name("function")
            && func.kind() == "member_expression"
            && let (Some(obj), Some(prop)) = (
                func.child_by_field_name("object"),
                func.child_by_field_name("property"),
            )
        {
            let r = normalize_ws(node_text(obj, bytes));
            if (r == "jwt" || r.ends_with(".jwt")) && node_text(prop, bytes) == "verify" {
                return true;
            }
        }
        if cur.child_count() > 0 {
            for child in cur.named_children(&mut cursor) {
                stack.push(child);
            }
        }
    }
    false
}

fn detect_child_process_import(
    root: Node<'_>,
    bytes: &[u8],
) -> (
    std::collections::HashSet<String>,
    std::collections::HashSet<String>,
    bool,
) {
    let mut ns_aliases = std::collections::HashSet::new();
    let mut exec_aliases = std::collections::HashSet::new();
    if std::str::from_utf8(bytes).is_ok_and(|s| !s.contains("child_process") && !s.contains("jwt"))
    {
        return (ns_aliases, exec_aliases, false);
    }
    let mut imports_jwt_decode_pkg = false;
    let mut cursor = root.walk();
    let mut stack = vec![root];
    while let Some(cur) = stack.pop() {
        match cur.kind() {
            "import_statement" => {
                if let Some(src) = cur.child_by_field_name("source") {
                    let s = unquote(node_text(src, bytes));
                    if matches!(s, "child_process" | "node:child_process") {
                        collect_ts_exec_aliases(cur, bytes, &mut ns_aliases, &mut exec_aliases);
                    } else if s == "jwt-decode" || s.starts_with("jwt-decode/") {
                        imports_jwt_decode_pkg = true;
                    }
                }
                continue;
            }
            "call_expression" => {
                if let Some(func) = cur.child_by_field_name("function") {
                    let fn_txt = normalize_ws(node_text(func, bytes));
                    if fn_txt == "require"
                        && let Some(args) = cur.child_by_field_name("arguments")
                        && let Some(first) = args.named_child(0)
                    {
                        let s = unquote(node_text(first, bytes));
                        if matches!(s, "child_process" | "node:child_process") {
                            if let Some(decl) = cur.parent()
                                && decl.kind() == "variable_declarator"
                                && let Some(lhs) = decl.child_by_field_name("name")
                            {
                                if lhs.kind() == "identifier" {
                                    ns_aliases.insert(node_text(lhs, bytes).to_string());
                                } else {
                                    collect_ts_exec_aliases(
                                        lhs,
                                        bytes,
                                        &mut ns_aliases,
                                        &mut exec_aliases,
                                    );
                                }
                            }
                        } else if s == "jwt-decode" || s.starts_with("jwt-decode/") {
                            imports_jwt_decode_pkg = true;
                        }
                    }
                }
            }
            _ => {}
        }
        if cur.child_count() > 0 {
            for child in cur.named_children(&mut cursor) {
                stack.push(child);
            }
        }
    }
    (ns_aliases, exec_aliases, imports_jwt_decode_pkg)
}

fn collect_ts_exec_aliases(
    node: Node<'_>,
    bytes: &[u8],
    ns_aliases: &mut std::collections::HashSet<String>,
    exec_aliases: &mut std::collections::HashSet<String>,
) {
    let mut cursor = node.walk();
    let mut stack = vec![node];
    while let Some(cur) = stack.pop() {
        match cur.kind() {
            "import_clause" => {
                let mut ic = cur.walk();
                for ch in cur.named_children(&mut ic) {
                    if ch.kind() == "identifier" {
                        ns_aliases.insert(node_text(ch, bytes).to_string());
                    } else {
                        stack.push(ch);
                    }
                }
            }
            "namespace_import" => {
                let mut nc = cur.walk();
                for ch in cur.named_children(&mut nc) {
                    if ch.kind() == "identifier" {
                        ns_aliases.insert(node_text(ch, bytes).to_string());
                    }
                }
            }
            "import_specifier" => {
                let orig = cur
                    .child_by_field_name("name")
                    .map(|n| node_text(n, bytes))
                    .unwrap_or("");
                if matches!(orig, "exec" | "execSync") {
                    let local = cur
                        .child_by_field_name("alias")
                        .map(|n| node_text(n, bytes))
                        .unwrap_or(orig);
                    exec_aliases.insert(local.to_string());
                }
            }
            "shorthand_property_identifier_pattern" => {
                let name = node_text(cur, bytes);
                if matches!(name, "exec" | "execSync") {
                    exec_aliases.insert(name.to_string());
                }
            }
            "pair_pattern" => {
                let orig = cur
                    .child_by_field_name("key")
                    .map(|n| node_text(n, bytes))
                    .unwrap_or("");
                if matches!(orig, "exec" | "execSync")
                    && let Some(val) = cur.child_by_field_name("value")
                    && val.kind() == "identifier"
                {
                    exec_aliases.insert(node_text(val, bytes).to_string());
                }
            }
            _ => {
                if cur.child_count() > 0 {
                    for child in cur.named_children(&mut cursor) {
                        stack.push(child);
                    }
                }
            }
        }
    }
}

fn ts_static_sql_text(node: Node<'_>, bytes: &[u8]) -> Option<String> {
    let n = unwrap_ts_parens(node);
    match n.kind() {
        "string" => {
            let txt = unquote(node_text(n, bytes));
            looks_like_sql_text(txt).then(|| txt.to_string())
        }
        "template_string" => {
            let (static_text, subs) = split_ts_template(n, bytes);
            (subs.is_empty() && looks_like_sql_text(&static_text)).then_some(static_text)
        }
        _ => None,
    }
}

fn seed_scope_vars(container: Node<'_>, bytes: &[u8], ctx: &mut TsCtx) {
    seed_scope_promise_fns(container, bytes, ctx);
    let mut cursor = container.walk();
    for child in container.named_children(&mut cursor) {
        let decl = match child.kind() {
            "lexical_declaration" | "variable_declaration" => Some(child),
            "export_statement" => {
                let mut ec = child.walk();
                child
                    .named_children(&mut ec)
                    .find(|c| matches!(c.kind(), "lexical_declaration" | "variable_declaration"))
            }
            _ => None,
        };
        if let Some(d) = decl {
            let mut dc = d.walk();
            for item in d.named_children(&mut dc) {
                if item.kind() == "variable_declarator" {
                    record_ts_var(item, bytes, ctx);
                }
            }
        }
    }
}

fn record_ts_var(declarator: Node<'_>, bytes: &[u8], ctx: &mut TsCtx) {
    let Some(name_node) = declarator.child_by_field_name("name") else {
        return;
    };
    if name_node.kind() != "identifier" {
        clear_pattern_promise_bindings(name_node, bytes, ctx);
        return;
    }
    let name = node_text(name_node, bytes).to_string();
    let typed_promise = declarator
        .child_by_field_name("type")
        .is_some_and(|t| is_promise_type_annotation(t, bytes));
    let Some(val) = declarator.child_by_field_name("value") else {
        if typed_promise {
            ctx.promise_vars.insert(name.clone());
        } else {
            ctx.promise_vars.remove(&name);
        }
        ctx.promise_fns.remove(&name);
        return;
    };
    let kind = classify_ts_expr(val, bytes, &ctx.vars);
    if ts_static_sql_text(val, bytes).is_some() {
        ctx.sql_vars.insert(name.clone());
    } else {
        ctx.sql_vars.remove(&name);
    }
    if typed_promise || is_promise_expr(val, bytes, ctx, 0) {
        ctx.promise_vars.insert(name.clone());
    } else {
        ctx.promise_vars.remove(&name);
    }
    let fn_node = unwrap_ts_fn_value(val);
    if is_ts_fn_value(fn_node) && is_promise_fn_node(fn_node, bytes) {
        ctx.promise_fns.insert(name.clone());
    } else {
        ctx.promise_fns.remove(&name);
    }
    ctx.vars.insert(name, kind);
}

fn is_ts_static_or_placeholder(
    node: Node<'_>,
    bytes: &[u8],
    vars: &HashMap<String, LocalVarKind>,
) -> bool {
    is_ts_static_or_placeholder_depth(node, bytes, vars, 0)
}

fn is_ts_static_or_placeholder_depth(
    node: Node<'_>,
    bytes: &[u8],
    vars: &HashMap<String, LocalVarKind>,
    depth: usize,
) -> bool {
    if depth >= super::MAX_AST_DEPTH {
        return false;
    }
    let n = unwrap_ts_parens(node);
    match classify_ts_expr_depth(n, bytes, vars, depth + 1) {
        LocalVarKind::StaticLiteral | LocalVarKind::PlaceholderOnly => true,
        _ => is_placeholder_expr(node_text(n, bytes)),
    }
}

fn classify_ts_expr(
    node: Node<'_>,
    bytes: &[u8],
    vars: &HashMap<String, LocalVarKind>,
) -> LocalVarKind {
    classify_ts_expr_depth(node, bytes, vars, 0)
}

fn classify_ts_expr_depth(
    node: Node<'_>,
    bytes: &[u8],
    vars: &HashMap<String, LocalVarKind>,
    depth: usize,
) -> LocalVarKind {
    if depth >= super::MAX_AST_DEPTH {
        return LocalVarKind::DynamicString;
    }
    let n = unwrap_ts_parens(node);
    match n.kind() {
        "string" => LocalVarKind::StaticLiteral,
        "number" | "true" | "false" | "null" | "undefined" => LocalVarKind::StaticLiteral,
        "template_string" => {
            let (static_text, subs) = split_ts_template(n, bytes);
            if subs.is_empty() {
                return LocalVarKind::StaticLiteral;
            }
            if subs.iter().all(|s| {
                matches!(
                    classify_ts_expr_depth(*s, bytes, vars, depth + 1),
                    LocalVarKind::StaticLiteral
                )
            }) {
                return LocalVarKind::StaticLiteral;
            }
            if looks_like_sql_text(&static_text) {
                if subs
                    .iter()
                    .all(|s| is_ts_static_or_placeholder_depth(*s, bytes, vars, depth + 1))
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
            if flatten_ts_plus_depth(n, bytes, &mut parts, depth + 1) {
                let mut static_text = String::new();
                let mut has_dynamic = false;
                for p in &parts {
                    if p.kind() == "string" {
                        static_text.push_str(unquote(node_text(*p, bytes)));
                    } else if p.kind() == "template_string" {
                        let (st, subs) = split_ts_template(*p, bytes);
                        static_text.push_str(&st);
                        if !subs
                            .iter()
                            .all(|s| is_ts_static_or_placeholder_depth(*s, bytes, vars, depth + 1))
                        {
                            has_dynamic = true;
                        }
                    } else if !is_ts_static_or_placeholder_depth(*p, bytes, vars, depth + 1) {
                        has_dynamic = true;
                    }
                }
                if !has_dynamic
                    && parts.iter().all(|p| {
                        matches!(
                            classify_ts_expr_depth(*p, bytes, vars, depth + 1),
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
            } else if let (Some(op), Some(left), Some(right)) = (
                n.child_by_field_name("operator"),
                n.child_by_field_name("left"),
                n.child_by_field_name("right"),
            ) && matches!(node_text(op, bytes).trim(), "??" | "||")
            {
                let lk = classify_ts_expr_depth(left, bytes, vars, depth + 1);
                let rk = classify_ts_expr_depth(right, bytes, vars, depth + 1);
                match (lk, rk) {
                    (LocalVarKind::DynamicSql, _) | (_, LocalVarKind::DynamicSql) => {
                        LocalVarKind::DynamicSql
                    }
                    (LocalVarKind::StaticLiteral, LocalVarKind::StaticLiteral) => {
                        LocalVarKind::StaticLiteral
                    }
                    (
                        LocalVarKind::SanitizedHtml | LocalVarKind::StaticLiteral,
                        LocalVarKind::SanitizedHtml | LocalVarKind::StaticLiteral,
                    ) => LocalVarKind::SanitizedHtml,
                    (
                        LocalVarKind::JsonLd | LocalVarKind::StaticLiteral,
                        LocalVarKind::JsonLd | LocalVarKind::StaticLiteral,
                    ) => LocalVarKind::JsonLd,
                    _ => LocalVarKind::DynamicString,
                }
            } else {
                LocalVarKind::DynamicString
            }
        }
        "ternary_expression" => {
            let (Some(cons), Some(alt)) = (
                n.child_by_field_name("consequence"),
                n.child_by_field_name("alternative"),
            ) else {
                return LocalVarKind::DynamicString;
            };
            let ck = classify_ts_expr_depth(cons, bytes, vars, depth + 1);
            let ak = classify_ts_expr_depth(alt, bytes, vars, depth + 1);
            match (ck, ak) {
                (LocalVarKind::DynamicSql, _) | (_, LocalVarKind::DynamicSql) => {
                    LocalVarKind::DynamicSql
                }
                (LocalVarKind::StaticLiteral, LocalVarKind::StaticLiteral) => {
                    LocalVarKind::StaticLiteral
                }
                (
                    LocalVarKind::SanitizedHtml | LocalVarKind::StaticLiteral,
                    LocalVarKind::SanitizedHtml | LocalVarKind::StaticLiteral,
                ) => LocalVarKind::SanitizedHtml,
                (
                    LocalVarKind::JsonLd | LocalVarKind::StaticLiteral,
                    LocalVarKind::JsonLd | LocalVarKind::StaticLiteral,
                ) => LocalVarKind::JsonLd,
                _ => LocalVarKind::DynamicString,
            }
        }
        "call_expression" => {
            if let Some(func) = n.child_by_field_name("function") {
                let callee = normalize_ws(node_text(func, bytes));
                let short = callee.rsplit('.').next().unwrap_or(&callee);
                if callee == "JSON.stringify" {
                    return LocalVarKind::RawJson;
                }
                if callee.to_ascii_lowercase().contains("jsonld") {
                    return LocalVarKind::JsonLd;
                }
                if matches!(
                    callee.as_str(),
                    "DOMPurify.sanitize" | "sanitizeHtml" | "escapeHtml"
                ) {
                    return LocalVarKind::SanitizedHtml;
                }
                if func.kind() == "member_expression"
                    && matches!(short, "replace" | "replaceAll" | "trim")
                    && let Some(obj) = func.child_by_field_name("object")
                {
                    let obj_kind = classify_ts_expr_depth(obj, bytes, vars, depth + 1);
                    if matches!(obj_kind, LocalVarKind::SanitizedHtml | LocalVarKind::JsonLd)
                        || (short == "trim" && obj_kind == LocalVarKind::DynamicSql)
                    {
                        return obj_kind;
                    }
                    if matches!(short, "replace" | "replaceAll")
                        && obj_kind == LocalVarKind::RawJson
                        && let Some(args_node) = n.child_by_field_name("arguments")
                    {
                        let mut ac = args_node.walk();
                        let mut args_it = args_node.named_children(&mut ac);
                        if let (Some(pat), Some(rep)) = (args_it.next(), args_it.next()) {
                            let pat_txt = node_text(pat, bytes);
                            let rep_txt = node_text(rep, bytes);
                            let escapes_lt = pat_txt.contains('<')
                                || pat_txt.to_ascii_lowercase().contains("\\x3c")
                                || pat_txt.to_ascii_lowercase().contains("\\u003c");
                            let rep_safe = !rep_txt.is_empty()
                                && !rep_txt.contains('<')
                                && rep_txt != "''"
                                && rep_txt != "\"\"";
                            if escapes_lt && rep_safe {
                                return LocalVarKind::JsonLd;
                            }
                        }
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

fn split_ts_template<'a>(node: Node<'a>, bytes: &'a [u8]) -> (String, Vec<Node<'a>>) {
    let mut static_text = String::new();
    let mut subs = Vec::new();
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() == "template_substitution" {
            if let Some(expr) = child.named_child(0) {
                subs.push(expr);
            }
            static_text.push(' ');
        } else if child.kind() == "string_fragment" {
            static_text.push_str(node_text(child, bytes));
        }
    }
    (static_text, subs)
}

fn flatten_ts_plus_depth<'a>(
    node: Node<'a>,
    bytes: &'a [u8],
    out: &mut Vec<Node<'a>>,
    depth: usize,
) -> bool {
    let n = unwrap_ts_parens(node);
    if depth >= super::MAX_AST_DEPTH {
        out.push(n);
        return false;
    }
    if n.kind() == "binary_expression"
        && n.child_by_field_name("operator")
            .is_some_and(|op| node_text(op, bytes).trim() == "+")
        && let (Some(l), Some(r)) = (
            n.child_by_field_name("left"),
            n.child_by_field_name("right"),
        )
    {
        flatten_ts_plus_depth(l, bytes, out, depth + 1);
        flatten_ts_plus_depth(r, bytes, out, depth + 1);
        return true;
    }
    out.push(n);
    false
}

fn has_ts_async_modifier(node: Node<'_>) -> bool {
    let mut cursor = node.walk();
    node.children(&mut cursor).any(|c| c.kind() == "async")
}

fn ts_decorator_name(node: Node<'_>, bytes: &[u8]) -> String {
    let Some(expr) = node.named_child(0) else {
        return String::new();
    };
    match expr.kind() {
        "call_expression" => expr
            .child_by_field_name("function")
            .map(|f| normalize_ws(node_text(f, bytes)))
            .unwrap_or_default(),
        _ => normalize_ws(node_text(expr, bytes)),
    }
}

fn is_ts_auth_decorator(node: Node<'_>, bytes: &[u8]) -> bool {
    let name = ts_decorator_name(node, bytes);
    crate::lang::is_auth_guard_name(&name)
}

fn count_child_auth_decorators(node: Node<'_>, bytes: &[u8]) -> u16 {
    let mut count = 0u16;
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() == "decorator" && is_ts_auth_decorator(child, bytes) {
            count = count.saturating_add(1);
        }
    }
    count
}

fn check_ts_dangerous_jsx_attr(attr: Node<'_>, bytes: &[u8], ctx: &TsCtx, sem: &mut FileSemantics) {
    let Some(name_node) = attr.named_child(0) else {
        return;
    };
    if node_text(name_node, bytes).trim() != "dangerouslySetInnerHTML" {
        return;
    }
    let Some(val_node) = attr.named_child(1) else {
        return;
    };
    let mut target = val_node;
    if target.kind() == "jsx_expression"
        && let Some(inner) = target.named_child(0)
    {
        target = inner;
    }
    target = unwrap_ts_parens(target);
    if target.kind() == "object" {
        let is_json_ld_script = is_json_ld_script_tag(attr, bytes);
        let mut cursor = target.walk();
        for pair in target.named_children(&mut cursor) {
            if pair.kind() == "pair"
                && pair_key_name(pair, bytes) == "__html"
                && let Some(html_expr) = pair.child_by_field_name("value")
            {
                let kind = classify_ts_expr(html_expr, bytes, &ctx.vars);
                let safe = matches!(
                    kind,
                    LocalVarKind::StaticLiteral | LocalVarKind::SanitizedHtml
                ) || (is_json_ld_script && kind == LocalVarKind::JsonLd);
                if !safe {
                    sem.primitives.push(make_primitive(
                        PrimitiveKind::UnsafeHtmlSink,
                        node_span(attr),
                        false,
                        normalize_ws(node_text(attr, bytes)),
                    ));
                }
            }
        }
    }
}

fn is_json_ld_script_tag(attr: Node<'_>, bytes: &[u8]) -> bool {
    let Some(elem) = attr.parent() else {
        return false;
    };
    if !matches!(
        elem.kind(),
        "jsx_opening_element" | "jsx_self_closing_element"
    ) {
        return false;
    }
    let is_script = elem
        .child_by_field_name("name")
        .is_some_and(|n| node_text(n, bytes).trim() == "script");
    if !is_script {
        return false;
    }
    let mut cursor = elem.walk();
    elem.named_children(&mut cursor).any(|child| {
        if child.kind() != "jsx_attribute" {
            return false;
        }
        let is_type = child
            .named_child(0)
            .is_some_and(|n| node_text(n, bytes).trim() == "type");
        if !is_type {
            return false;
        }
        let Some(val) = child.named_child(1) else {
            return false;
        };
        let raw = if val.kind() == "jsx_expression" {
            val.named_child(0)
                .map(|c| node_text(c, bytes))
                .unwrap_or("")
        } else {
            node_text(val, bytes)
        };
        unquote(raw.trim()).eq_ignore_ascii_case("application/ld+json")
    })
}

fn scan_ts_offload_call(
    node: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    stats: &mut BodyStats,
    ctx: &mut TsCtx,
    sem: &mut FileSemantics,
    depth: usize,
) {
    if depth >= super::MAX_AST_DEPTH {
        return;
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if is_comment_kind(child.kind()) {
            continue;
        }
        if child.kind() == "arguments" {
            let mut ac = child.walk();
            for arg in child.named_children(&mut ac) {
                if is_comment_kind(arg.kind()) {
                    continue;
                }
                let unwrapped = unwrap_ts_parens(arg);
                if matches!(unwrapped.kind(), "arrow_function" | "function_expression") {
                    let mut sync_ctx = ctx.clone();
                    sync_ctx.in_async = false;
                    scan_node_for_stats_depth(
                        arg,
                        bytes,
                        in_test,
                        stats,
                        &mut sync_ctx,
                        sem,
                        depth + 1,
                    );
                } else {
                    scan_node_for_stats_depth(arg, bytes, in_test, stats, ctx, sem, depth + 1);
                }
            }
        } else {
            scan_node_for_stats_depth(child, bytes, in_test, stats, ctx, sem, depth + 1);
        }
    }
}

fn check_ts_inner_html_assign(
    assign: Node<'_>,
    bytes: &[u8],
    ctx: &TsCtx,
    sem: &mut FileSemantics,
) {
    let (Some(left), Some(right)) = (
        assign.child_by_field_name("left"),
        assign.child_by_field_name("right"),
    ) else {
        return;
    };
    let left_n = unwrap_ts_parens(left);
    if left_n.kind() != "member_expression" {
        return;
    }
    let prop = left_n
        .child_by_field_name("property")
        .map(|p| node_text(p, bytes).trim())
        .unwrap_or("");
    if matches!(prop, "innerHTML" | "outerHTML")
        && !matches!(
            classify_ts_expr(right, bytes, &ctx.vars),
            LocalVarKind::StaticLiteral | LocalVarKind::SanitizedHtml
        )
    {
        sem.primitives.push(make_primitive(
            PrimitiveKind::UnsafeHtmlSink,
            node_span(assign),
            false,
            normalize_ws(node_text(assign, bytes)),
        ));
    }
}

fn check_child_decorators(node: Node<'_>, bytes: &[u8], in_test: bool, sem: &mut FileSemantics) {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() == "decorator" {
            check_ts_decorator(child, bytes, in_test, sem);
        }
    }
}

fn check_ts_decorator(node: Node<'_>, bytes: &[u8], in_test: bool, sem: &mut FileSemantics) {
    let Some(expr) = node.named_child(0) else {
        return;
    };
    let name = match expr.kind() {
        "call_expression" => expr
            .child_by_field_name("function")
            .map(|f| normalize_ws(node_text(f, bytes)))
            .unwrap_or_default(),
        _ => normalize_ws(node_text(expr, bytes)),
    };
    if matches!(name.as_str(), "Public" | "AllowAnonymous") {
        sem.primitives.push(make_primitive(
            PrimitiveKind::AuthBypass,
            node_span(node),
            in_test,
            normalize_ws(node_text(node, bytes)),
        ));
    }
}

fn pair_key_name<'a>(pair: Node<'a>, bytes: &'a [u8]) -> &'a str {
    pair.child_by_field_name("key")
        .map(|k| unquote(node_text(k, bytes)))
        .unwrap_or("")
}

fn is_reject_unauthorized_false(pair: Node<'_>, bytes: &[u8]) -> bool {
    pair_key_name(pair, bytes) == "rejectUnauthorized"
        && pair
            .child_by_field_name("value")
            .is_some_and(|v| unwrap_ts_parens(v).kind() == "false")
}

fn is_node_tls_reject_unauthorized_zero(assign: Node<'_>, bytes: &[u8]) -> bool {
    let (Some(left), Some(right)) = (
        assign.child_by_field_name("left"),
        assign.child_by_field_name("right"),
    ) else {
        return false;
    };
    if !node_text(left, bytes).contains("NODE_TLS_REJECT_UNAUTHORIZED") {
        return false;
    }
    let r = unwrap_ts_parens(right);
    match r.kind() {
        "string" => unquote(node_text(r, bytes)).trim() == "0",
        "number" => node_text(r, bytes).trim() == "0",
        _ => false,
    }
}

fn array_contains_ci_string(node: Node<'_>, bytes: &[u8], target_lower: &str) -> bool {
    let n = unwrap_ts_parens(node);
    if n.kind() != "array" {
        return false;
    }
    let mut cursor = n.walk();
    n.named_children(&mut cursor).any(|elem| {
        let e = unwrap_ts_parens(elem);
        e.kind() == "string" && unquote(node_text(e, bytes)).eq_ignore_ascii_case(target_lower)
    })
}

fn is_inline_cp_require(node: Node<'_>, bytes: &[u8]) -> bool {
    let n = unwrap_ts_parens(node);
    if n.kind() != "call_expression" {
        return false;
    }
    let Some(func) = n.child_by_field_name("function") else {
        return false;
    };
    if normalize_ws(node_text(func, bytes)) != "require" {
        return false;
    }
    n.child_by_field_name("arguments")
        .and_then(|a| a.named_child(0))
        .is_some_and(|first| {
            matches!(
                unquote(node_text(first, bytes)),
                "child_process" | "node:child_process"
            )
        })
}

fn object_enables_shell(obj: Node<'_>, bytes: &[u8]) -> bool {
    let n = unwrap_ts_parens(obj);
    if n.kind() != "object" {
        return false;
    }
    let mut cursor = n.walk();
    n.named_children(&mut cursor).any(|child| {
        child.kind() == "pair"
            && pair_key_name(child, bytes) == "shell"
            && child.child_by_field_name("value").is_some_and(|v| {
                let v = unwrap_ts_parens(v);
                v.kind() == "true"
                    || (v.kind() == "string" && !unquote(node_text(v, bytes)).is_empty())
            })
    })
}

fn is_cors_wildcard_credentials_object(obj: Node<'_>, bytes: &[u8]) -> bool {
    let mut has_wildcard_origin = false;
    let mut has_credentials_true = false;
    let mut cursor = obj.walk();
    for child in obj.named_children(&mut cursor) {
        if child.kind() != "pair" {
            continue;
        }
        let key = pair_key_name(child, bytes);
        let Some(val) = child.child_by_field_name("value").map(unwrap_ts_parens) else {
            continue;
        };
        if key == "origin" {
            if val.kind() == "true"
                || (val.kind() == "string" && unquote(node_text(val, bytes)) == "*")
                || array_contains_ci_string(val, bytes, "*")
            {
                has_wildcard_origin = true;
            }
        } else if key.eq_ignore_ascii_case("access-control-allow-origin") {
            if val.kind() == "string" && unquote(node_text(val, bytes)) == "*" {
                has_wildcard_origin = true;
            }
        } else if key == "credentials" {
            if val.kind() == "true" {
                has_credentials_true = true;
            }
        } else if key.eq_ignore_ascii_case("access-control-allow-credentials")
            && (val.kind() == "true"
                || (val.kind() == "string"
                    && unquote(node_text(val, bytes)).eq_ignore_ascii_case("true")))
        {
            has_credentials_true = true;
        }
    }
    has_wildcard_origin && has_credentials_true
}

fn unwrap_ts_callee<'a>(mut node: Node<'a>) -> Node<'a> {
    loop {
        match node.kind() {
            "parenthesized_expression" => {
                let Some(inner) = first_non_comment_named_child(node) else {
                    break;
                };
                node = inner;
            }
            "sequence_expression" => {
                let mut cursor = node.walk();
                let Some(last) = node
                    .named_children(&mut cursor)
                    .filter(|c| !is_comment_kind(c.kind()))
                    .last()
                else {
                    break;
                };
                node = last;
            }
            _ => break,
        }
    }
    node
}

fn check_ts_new_expr(
    node: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    ctx: &TsCtx,
    sem: &mut FileSemantics,
) {
    let Some(ctor) = node.child_by_field_name("constructor") else {
        return;
    };
    let ctor_txt = normalize_ws(node_text(unwrap_ts_callee(ctor), bytes));
    if !matches!(
        ctor_txt.as_str(),
        "Function"
            | "globalThis.Function"
            | "window.Function"
            | "global.Function"
            | "self.Function"
    ) {
        return;
    }
    let Some(args) = node.child_by_field_name("arguments") else {
        return;
    };
    let mut ac = args.walk();
    let has_dynamic_arg = args.named_children(&mut ac).any(|arg| {
        !is_comment_kind(arg.kind())
            && !matches!(
                classify_ts_expr(arg, bytes, &ctx.vars),
                LocalVarKind::StaticLiteral
            )
    });
    if has_dynamic_arg {
        sem.primitives.push(make_primitive(
            PrimitiveKind::UnsafeEval,
            node_span(node),
            in_test,
            normalize_ws(node_text(node, bytes)),
        ));
    }
}

fn check_ts_security_call(
    call: Node<'_>,
    bytes: &[u8],
    in_test: bool,
    ctx: &TsCtx,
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

    let func = unwrap_ts_callee(func);
    let (recv, method) = if func.kind() == "member_expression" {
        let obj = func
            .child_by_field_name("object")
            .map(|o| normalize_ws(node_text(unwrap_ts_parens(o), bytes)));
        let prop = func
            .child_by_field_name("property")
            .map(|p| node_text(p, bytes).to_string())
            .unwrap_or_default();
        (obj, prop)
    } else if func.kind() == "identifier" {
        (None, node_text(func, bytes).to_string())
    } else {
        return;
    };

    // UnsafeEval: eval / globalThis.eval / window.eval / global.eval / self.eval / Function(..., body)
    let is_global_recv = recv.is_none()
        || matches!(
            recv.as_deref(),
            Some("globalThis" | "window" | "global" | "self")
        );
    let is_unsafe_eval = is_global_recv
        && match method.as_str() {
            "eval" => arg_list.first().is_some_and(|arg| {
                !matches!(
                    classify_ts_expr(*arg, bytes, &ctx.vars),
                    LocalVarKind::StaticLiteral
                )
            }),
            "Function" => arg_list.iter().any(|arg| {
                !is_comment_kind(arg.kind())
                    && !matches!(
                        classify_ts_expr(*arg, bytes, &ctx.vars),
                        LocalVarKind::StaticLiteral
                    )
            }),
            _ => false,
        };
    if is_unsafe_eval {
        sem.primitives.push(make_primitive(
            PrimitiveKind::UnsafeEval,
            node_span(call),
            in_test,
            normalize_ws(node_text(call, bytes)),
        ));
    }

    // CommandInjection
    let is_cp_recv = recv.as_deref().is_some_and(|r| {
        matches!(r, "child_process" | "childProcess") || ctx.cp_ns_aliases.contains(r)
    }) || func
        .child_by_field_name("object")
        .is_some_and(|o| is_inline_cp_require(o, bytes));
    let is_exec_cmd = (matches!(method.as_str(), "exec" | "execSync") && is_cp_recv)
        || (recv.is_none() && ctx.cp_exec_aliases.contains(method.as_str()));
    let is_spawn_like = matches!(
        method.as_str(),
        "spawn" | "spawnSync" | "execFile" | "execFileSync"
    );
    let has_shell_opt = is_spawn_like
        && arg_list
            .iter()
            .skip(1)
            .any(|a| object_enables_shell(*a, bytes));
    let is_spawn_shell_flag_cmd = is_spawn_like
        && arg_list.first().is_some_and(|cmd| {
            let c = unwrap_ts_parens(*cmd);
            c.kind() == "string"
                && matches!(
                    unquote(node_text(c, bytes)),
                    "sh" | "bash"
                        | "zsh"
                        | "/bin/sh"
                        | "/bin/bash"
                        | "/bin/zsh"
                        | "cmd"
                        | "cmd.exe"
                )
        })
        && arg_list.get(1).is_some_and(|arr| {
            let a = unwrap_ts_parens(*arr);
            if a.kind() != "array" {
                return false;
            }
            let mut ec = a.walk();
            let elems: Vec<Node<'_>> = a.named_children(&mut ec).collect();
            if elems.len() < 2 {
                return false;
            }
            let flag = unwrap_ts_parens(elems[0]);
            flag.kind() == "string"
                && matches!(unquote(node_text(flag, bytes)), "-c" | "-lc" | "/c" | "/C")
                && !matches!(
                    classify_ts_expr(elems[1], bytes, &ctx.vars),
                    LocalVarKind::StaticLiteral
                )
        });
    let has_dynamic_shell_arg = ((is_exec_cmd || has_shell_opt)
        && arg_list.first().is_some_and(|cmd| {
            !matches!(
                classify_ts_expr(*cmd, bytes, &ctx.vars),
                LocalVarKind::StaticLiteral
            )
        }))
        || (has_shell_opt
            && arg_list.get(1).is_some_and(|args_node| {
                let a = unwrap_ts_parens(*args_node);
                if a.kind() == "array" {
                    let mut ec = a.walk();
                    a.named_children(&mut ec).any(|elem| {
                        !matches!(
                            classify_ts_expr(elem, bytes, &ctx.vars),
                            LocalVarKind::StaticLiteral
                        )
                    })
                } else {
                    a.kind() != "object"
                        && !matches!(
                            classify_ts_expr(a, bytes, &ctx.vars),
                            LocalVarKind::StaticLiteral
                        )
                }
            }));
    if has_dynamic_shell_arg || is_spawn_shell_flag_cmd {
        sem.primitives.push(make_primitive(
            PrimitiveKind::CommandInjection,
            node_span(call),
            in_test,
            normalize_ws(node_text(call, bytes)),
        ));
    }

    // SqlInterpolation
    if recv.is_some()
        && is_sql_sink_method(&method)
        && let Some(&sql_arg) = arg_list.first()
    {
        let arg = unwrap_ts_parens(sql_arg);
        let sql_expr = if arg.kind() == "object" {
            let mut oc = arg.walk();
            arg.named_children(&mut oc)
                .find(|p| p.kind() == "pair" && pair_key_name(*p, bytes) == "text")
                .and_then(|p| p.child_by_field_name("value"))
                .map(unwrap_ts_parens)
        } else {
            Some(arg)
        };
        if let Some(expr) = sql_expr
            && matches!(
                classify_ts_expr(expr, bytes, &ctx.vars),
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

    // File-level auth middleware: router.use(auth...) / app.use(auth...)
    if !in_test
        && method == "use"
        && recv.as_deref().is_some_and(|r| {
            let rl = r.to_ascii_lowercase();
            rl == "app"
                || rl == "router"
                || rl.ends_with(".app")
                || rl.ends_with(".router")
                || rl.contains("router")
        })
        && arg_list.iter().any(|a| {
            let arg = unwrap_ts_parens(*a);
            !matches!(arg.kind(), "string" | "template_string")
                && crate::lang::is_auth_guard_name(node_text(arg, bytes))
        })
    {
        sem.file_auth_guard_count = sem.file_auth_guard_count.saturating_add(1);
    }

    // UnsafeHtmlSink: document.write / document.writeln
    if !in_test
        && recv.as_deref() == Some("document")
        && matches!(method.as_str(), "write" | "writeln")
        && let Some(&arg) = arg_list.first()
        && !matches!(
            classify_ts_expr(arg, bytes, &ctx.vars),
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

    // UnsafeHtmlSink: el.insertAdjacentHTML(position, html)
    if !in_test
        && recv.is_some()
        && method == "insertAdjacentHTML"
        && let Some(&html_arg) = arg_list.get(1)
        && !matches!(
            classify_ts_expr(html_arg, bytes, &ctx.vars),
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

    // BlockingInAsync: fs.*Sync inside async fn/method/arrow
    if ctx.in_async
        && !in_test
        && matches!(
            method.as_str(),
            "readFileSync"
                | "writeFileSync"
                | "readdirSync"
                | "statSync"
                | "existsSync"
                | "mkdirSync"
                | "rmSync"
                | "unlinkSync"
                | "copyFileSync"
                | "appendFileSync"
        )
        && recv
            .as_deref()
            .is_none_or(|r| r == "fs" || r == "node:fs" || r.ends_with(".fs"))
    {
        sem.primitives.push(make_primitive(
            PrimitiveKind::BlockingInAsync,
            node_span(call),
            false,
            normalize_ws(node_text(call, bytes)),
        ));
    }

    // AuthBypass: jwt.verify / jwt.decode
    if let Some(ref r) = recv
        && (r == "jwt" || r.ends_with(".jwt"))
        && matches!(method.as_str(), "verify" | "decode")
    {
        let mut has_complete_true = false;
        for &arg in arg_list.iter().skip(1) {
            let n = unwrap_ts_parens(arg);
            if n.kind() != "object" {
                continue;
            }
            let mut oc = n.walk();
            for pair in n.named_children(&mut oc) {
                if pair.kind() != "pair" {
                    continue;
                }
                let key = pair_key_name(pair, bytes);
                let Some(val) = pair.child_by_field_name("value").map(unwrap_ts_parens) else {
                    continue;
                };
                if key == "complete" && val.kind() == "true" {
                    has_complete_true = true;
                }
                if (key == "algorithms" && array_contains_ci_string(val, bytes, "none"))
                    || (key == "verify" && val.kind() == "false")
                    || (method == "verify" && key == "ignoreExpiration" && val.kind() == "true")
                {
                    sem.primitives.push(make_primitive(
                        PrimitiveKind::AuthBypass,
                        node_span(call),
                        in_test,
                        normalize_ws(node_text(call, bytes)),
                    ));
                    return;
                }
            }
        }
        if method == "decode"
            && !in_test
            && !ctx.imports_jwt_decode_pkg
            && !ctx.fn_calls_jwt_verify
            && !has_complete_true
        {
            sem.primitives.push(make_primitive(
                PrimitiveKind::AuthBypass,
                node_span(call),
                in_test,
                normalize_ws(node_text(call, bytes)),
            ));
        }
    }
}
