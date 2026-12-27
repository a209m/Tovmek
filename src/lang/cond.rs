use std::collections::HashSet;
use std::fmt;

use tree_sitter::Node;

use crate::ir::{
    CompareOp, ConditionExpr, ConditionInfo, ConditionKind, LogicalOp, fnv1a_64_tokens,
};
use crate::lang::{
    collect_normalized_tokens, first_non_comment_named_child, is_comment_kind, node_text,
    normalize_ws,
};

const MAX_ACTION_CHARS: usize = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InversionKind {
    NegationToggled,
    ComparisonFlipped,
    DirectionFlipped,
    BoolLiteralFlipped,
    LogicalOpFlipped,
}

impl InversionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NegationToggled => "negation toggled",
            Self::ComparisonFlipped => "comparison flipped",
            Self::DirectionFlipped => "direction flipped",
            Self::BoolLiteralFlipped => "boolean literal flipped",
            Self::LogicalOpFlipped => "logical operator flipped",
        }
    }
}

impl fmt::Display for InversionKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

fn unwrap_parens<'a>(mut node: Node<'a>) -> Node<'a> {
    while node.kind() == "parenthesized_expression" {
        let Some(inner) = first_non_comment_named_child(node) else {
            break;
        };
        node = inner;
    }
    node
}

pub(crate) fn strip_outer_parens(s: &str) -> &str {
    let mut cur = s.trim();
    while cur.starts_with('(') && cur.ends_with(')') && cur.len() >= 2 {
        let inner = &cur[1..cur.len() - 1];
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
            cur = inner.trim();
        } else {
            break;
        }
    }
    cur
}

fn is_number_kind(kind: &str) -> bool {
    matches!(
        kind,
        "number"
            | "integer"
            | "float"
            | "integer_literal"
            | "float_literal"
            | "int_literal"
            | "decimal_integer_literal"
            | "hex_integer_literal"
            | "octal_integer_literal"
            | "binary_integer_literal"
            | "decimal_floating_point_literal"
            | "hex_floating_point_literal"
            | "number_literal"
            | "real_literal"
    )
}

fn strip_rust_numeric_suffix(s: &str) -> (&str, Option<bool>) {
    for suffix in [
        "usize", "isize", "u128", "u64", "u32", "u16", "u8", "i128", "i64", "i32", "i16", "i8",
    ] {
        if let Some(stem) = s.strip_suffix(suffix)
            && !stem.is_empty()
        {
            return (stem, Some(true));
        }
    }
    if !(s.starts_with("0x") || s.starts_with("0X")) {
        for suffix in ["f64", "f32"] {
            if let Some(stem) = s.strip_suffix(suffix)
                && !stem.is_empty()
            {
                return (stem, Some(false));
            }
        }
    }
    (s, None)
}

fn parse_number(node: Node<'_>, bytes: &[u8]) -> ConditionExpr {
    let raw = node_text(node, bytes).trim().to_string();
    let unsigned = raw.trim_start_matches(['+', '-']);
    let (stem, suffix_is_int) = strip_rust_numeric_suffix(unsigned);
    let is_hex = stem.starts_with("0x") || stem.starts_with("0X");
    let is_int = match suffix_is_int {
        Some(v) => v,
        None => {
            !matches!(
                node.kind(),
                "float"
                    | "float_literal"
                    | "decimal_floating_point_literal"
                    | "hex_floating_point_literal"
                    | "real_literal"
            ) && !stem.contains('.')
                && (is_hex || (!stem.contains('e') && !stem.contains('E')))
        }
    };
    ConditionExpr::Number { raw, is_int }
}

fn member_chain_path(node: Node<'_>, bytes: &[u8]) -> Option<String> {
    match node.kind() {
        "identifier"
        | "property_identifier"
        | "field_identifier"
        | "private_property_identifier"
        | "variable_name"
        | "this"
        | "self" => {
            let text = node_text(node, bytes).trim();
            if text.is_empty() {
                None
            } else {
                Some(text.to_string())
            }
        }
        "member_expression"
        | "attribute"
        | "field_expression"
        | "selector_expression"
        | "member_access_expression"
        | "field_access" => {
            let base = node
                .child_by_field_name("object")
                .or_else(|| node.child_by_field_name("value"))
                .or_else(|| node.child_by_field_name("operand"))
                .or_else(|| node.child_by_field_name("expression"))
                .or_else(|| first_non_comment_named_child(node))?;
            let prop = node
                .child_by_field_name("property")
                .or_else(|| node.child_by_field_name("attribute"))
                .or_else(|| node.child_by_field_name("field"))
                .or_else(|| node.child_by_field_name("name"))
                .or_else(|| {
                    let mut cursor = node.walk();
                    node.named_children(&mut cursor)
                        .filter(|c| !is_comment_kind(c.kind()))
                        .nth(1)
                })?;
            if !matches!(
                prop.kind(),
                "property_identifier"
                    | "field_identifier"
                    | "private_property_identifier"
                    | "identifier"
                    | "name"
            ) {
                return None;
            }
            let base_unwrapped = unwrap_parens(base);
            let base_path = member_chain_path(base_unwrapped, bytes).or_else(|| {
                matches!(
                    base_unwrapped.kind(),
                    "subscript_expression"
                        | "subscript"
                        | "index_expression"
                        | "element_access_expression"
                        | "non_null_expression"
                        | "call_expression"
                        | "call"
                        | "invocation_expression"
                )
                .then(|| {
                    let t = normalize_ws(node_text(base_unwrapped, bytes));
                    (!t.is_empty()).then_some(t)
                })
                .flatten()
            })?;
            let prop_text = node_text(prop, bytes).trim();
            if prop_text.is_empty() {
                return None;
            }
            let between = bytes
                .get(base.end_byte()..prop.start_byte())
                .and_then(|s| std::str::from_utf8(s).ok())
                .unwrap_or(".");
            let sep = if between.contains('?') { "?." } else { "." };
            Some(format!("{base_path}{sep}{prop_text}"))
        }
        _ => None,
    }
}

fn collect_refs(node: Node<'_>, bytes: &[u8], out: &mut Vec<String>) {
    if is_comment_kind(node.kind()) {
        return;
    }
    if matches!(
        node.kind(),
        "member_expression"
            | "attribute"
            | "field_expression"
            | "selector_expression"
            | "member_access_expression"
            | "field_access"
    ) && let Some(path) = member_chain_path(node, bytes)
    {
        out.push(path);
        return;
    }
    if matches!(
        node.kind(),
        "identifier" | "variable_name" | "this" | "self"
    ) {
        let text = node_text(node, bytes).trim();
        if !text.is_empty() {
            out.push(text.to_string());
        }
        return;
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        collect_refs(child, bytes, out);
    }
}

fn other_expr(node: Node<'_>, bytes: &[u8]) -> ConditionExpr {
    let normalized = normalize_ws(node_text(node, bytes));
    let mut refs = Vec::new();
    collect_refs(node, bytes, &mut refs);
    refs.sort();
    refs.dedup();
    ConditionExpr::Other { normalized, refs }
}

fn parse_compare_op(op: &str) -> Option<CompareOp> {
    match op {
        "==" => Some(CompareOp::Eq),
        "!=" => Some(CompareOp::NotEq),
        "===" => Some(CompareOp::StrictEq),
        "!==" => Some(CompareOp::StrictNotEq),
        "<" => Some(CompareOp::Lt),
        "<=" => Some(CompareOp::LtEq),
        ">" => Some(CompareOp::Gt),
        ">=" => Some(CompareOp::GtEq),
        "in" => Some(CompareOp::In),
        "not in" => Some(CompareOp::NotIn),
        "is" => Some(CompareOp::Is),
        "is not" => Some(CompareOp::IsNot),
        _ => None,
    }
}

pub fn parse_condition_expr(node: Node<'_>, bytes: &[u8]) -> ConditionExpr {
    let n = unwrap_parens(node);
    match n.kind() {
        "not_operator" => {
            if let Some(arg) = n
                .child_by_field_name("argument")
                .or_else(|| first_non_comment_named_child(n))
            {
                ConditionExpr::Not(Box::new(parse_condition_expr(arg, bytes)))
            } else {
                other_expr(n, bytes)
            }
        }
        "unary_expression" | "prefix_unary_expression" | "unary_operator" => {
            let op = n
                .child_by_field_name("operator")
                .map(|o| node_text(o, bytes).trim())
                .or_else(|| {
                    let mut cursor = n.walk();
                    n.children(&mut cursor)
                        .find(|c| !is_comment_kind(c.kind()))
                        .map(|o| node_text(o, bytes).trim())
                })
                .unwrap_or("");
            let arg = n
                .child_by_field_name("argument")
                .or_else(|| n.child_by_field_name("operand"))
                .or_else(|| n.child_by_field_name("value"))
                .or_else(|| first_non_comment_named_child(n));
            if let Some(arg_node) = arg {
                if op == "!" {
                    return ConditionExpr::Not(Box::new(parse_condition_expr(arg_node, bytes)));
                }
                if matches!(op, "-" | "+") {
                    let inner = unwrap_parens(arg_node);
                    if is_number_kind(inner.kind())
                        && let ConditionExpr::Number { raw, is_int } = parse_number(inner, bytes)
                    {
                        let signed = if op == "-" { format!("-{raw}") } else { raw };
                        return ConditionExpr::Number {
                            raw: signed,
                            is_int,
                        };
                    }
                }
            }
            other_expr(n, bytes)
        }
        "boolean_operator" => {
            let (Some(op_n), Some(left), Some(right)) = (
                n.child_by_field_name("operator"),
                n.child_by_field_name("left"),
                n.child_by_field_name("right"),
            ) else {
                return other_expr(n, bytes);
            };
            let op = match node_text(op_n, bytes).trim() {
                "and" => LogicalOp::And,
                "or" => LogicalOp::Or,
                _ => return other_expr(n, bytes),
            };
            ConditionExpr::Logical {
                op,
                left: Box::new(parse_condition_expr(left, bytes)),
                right: Box::new(parse_condition_expr(right, bytes)),
            }
        }
        "condition_clause" => {
            if let Some(val) = n
                .child_by_field_name("value")
                .or_else(|| first_non_comment_named_child(n))
            {
                parse_condition_expr(val, bytes)
            } else {
                other_expr(n, bytes)
            }
        }
        "is_pattern_expression" => {
            if let (Some(expr_n), Some(pat_n)) = (
                n.child_by_field_name("expression"),
                n.child_by_field_name("pattern"),
            ) {
                let pat_txt = normalize_ws(node_text(pat_n, bytes));
                if pat_txt == "null" {
                    ConditionExpr::Compare {
                        op: CompareOp::Eq,
                        left: Box::new(parse_condition_expr(expr_n, bytes)),
                        right: Box::new(ConditionExpr::MemberOrIdent("null".to_string())),
                    }
                } else if pat_txt == "not null" {
                    ConditionExpr::Compare {
                        op: CompareOp::NotEq,
                        left: Box::new(parse_condition_expr(expr_n, bytes)),
                        right: Box::new(ConditionExpr::MemberOrIdent("null".to_string())),
                    }
                } else {
                    other_expr(n, bytes)
                }
            } else {
                other_expr(n, bytes)
            }
        }
        "binary_expression" | "binary" => {
            let (Some(op_n), Some(left), Some(right)) = (
                n.child_by_field_name("operator"),
                n.child_by_field_name("left"),
                n.child_by_field_name("right"),
            ) else {
                return other_expr(n, bytes);
            };
            let op_text = node_text(op_n, bytes).trim();
            match op_text {
                "&&" | "and" => ConditionExpr::Logical {
                    op: LogicalOp::And,
                    left: Box::new(parse_condition_expr(left, bytes)),
                    right: Box::new(parse_condition_expr(right, bytes)),
                },
                "||" | "or" => ConditionExpr::Logical {
                    op: LogicalOp::Or,
                    left: Box::new(parse_condition_expr(left, bytes)),
                    right: Box::new(parse_condition_expr(right, bytes)),
                },
                _ => {
                    if let Some(op) = parse_compare_op(op_text) {
                        ConditionExpr::Compare {
                            op,
                            left: Box::new(parse_condition_expr(left, bytes)),
                            right: Box::new(parse_condition_expr(right, bytes)),
                        }
                    } else {
                        other_expr(n, bytes)
                    }
                }
            }
        }
        "comparison_operator" => {
            let mut cursor = n.walk();
            let named: Vec<Node<'_>> = n
                .named_children(&mut cursor)
                .filter(|c| !is_comment_kind(c.kind()))
                .collect();
            if named.len() != 2 {
                return other_expr(n, bytes);
            }
            let between = bytes
                .get(named[0].end_byte()..named[1].start_byte())
                .and_then(|s| std::str::from_utf8(s).ok())
                .unwrap_or("");
            let op_text = normalize_ws(between);
            if let Some(op) = parse_compare_op(&op_text) {
                ConditionExpr::Compare {
                    op,
                    left: Box::new(parse_condition_expr(named[0], bytes)),
                    right: Box::new(parse_condition_expr(named[1], bytes)),
                }
            } else {
                other_expr(n, bytes)
            }
        }
        "true" => ConditionExpr::Bool(true),
        "false" => ConditionExpr::Bool(false),
        "boolean_literal" | "boolean" => match node_text(n, bytes).trim() {
            "true" => ConditionExpr::Bool(true),
            "false" => ConditionExpr::Bool(false),
            _ => other_expr(n, bytes),
        },
        k if is_number_kind(k) => parse_number(n, bytes),
        "identifier"
        | "property_identifier"
        | "field_identifier"
        | "scoped_identifier"
        | "variable_name"
        | "this"
        | "self" => ConditionExpr::MemberOrIdent(node_text(n, bytes).trim().to_string()),
        "member_expression"
        | "attribute"
        | "field_expression"
        | "selector_expression"
        | "member_access_expression"
        | "field_access" => {
            if let Some(path) = member_chain_path(n, bytes) {
                ConditionExpr::MemberOrIdent(path)
            } else {
                other_expr(n, bytes)
            }
        }
        _ => other_expr(n, bytes),
    }
}

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max.saturating_sub(3)).collect();
        out.push_str("...");
        out
    }
}

fn find_first_exit_action(cons: Node<'_>, bytes: &[u8]) -> Option<String> {
    let is_exit = |n: Node<'_>| match n.kind() {
        "return_statement" | "throw_statement" | "raise_statement" | "return_expression" => true,
        "expression_statement" => n.named_child(0).is_some_and(|e| {
            e.kind() == "return_expression"
                || (e.kind() == "call_expression"
                    && e.child_by_field_name("function")
                        .is_some_and(|f| node_text(f, bytes).trim() == "panic"))
        }),
        _ => false,
    };

    if is_exit(cons) {
        return Some(truncate_chars(
            &normalize_ws(node_text(cons, bytes)),
            MAX_ACTION_CHARS,
        ));
    }

    let mut cursor = cons.walk();
    for child in cons.named_children(&mut cursor) {
        if is_comment_kind(child.kind()) {
            continue;
        }
        if is_exit(child) {
            return Some(truncate_chars(
                &normalize_ws(node_text(child, bytes)),
                MAX_ACTION_CHARS,
            ));
        }
        if child.kind() == "statement_list"
            && let Some(found) = find_first_exit_action(child, bytes)
        {
            return Some(found);
        }
    }
    None
}

fn unwrap_else_branch<'a>(alt: Node<'a>) -> Option<Node<'a>> {
    match alt.kind() {
        "elif_clause" | "else_if_clause" | "if_statement" | "if_expression" => None,
        "else_clause" => {
            let body = alt.child_by_field_name("body").or_else(|| {
                let mut cursor = alt.walk();
                alt.named_children(&mut cursor)
                    .find(|c| !is_comment_kind(c.kind()))
            })?;
            if matches!(
                body.kind(),
                "if_statement" | "if_expression" | "elif_clause" | "else_if_clause"
            ) {
                None
            } else {
                Some(body)
            }
        }
        _ => Some(alt),
    }
}

fn hash_branch_statements(node: Node<'_>, bytes: &[u8]) -> u64 {
    let mut tokens = collect_normalized_tokens(node, bytes);
    if matches!(
        node.kind(),
        "statement_block" | "block" | "compound_statement"
    ) && tokens.len() >= 2
        && tokens.first().map(String::as_str) == Some("{")
        && tokens.last().map(String::as_str) == Some("}")
    {
        tokens.pop();
        tokens.remove(0);
    }
    fnv1a_64_tokens(&tokens)
}

fn compute_fallthrough_hash(if_node: Node<'_>, bytes: &[u8]) -> Option<u64> {
    let mut tokens = Vec::new();
    let mut next = if_node.next_named_sibling();
    while let Some(sib) = next {
        if !is_comment_kind(sib.kind()) {
            let mut sib_toks = collect_normalized_tokens(sib, bytes);
            if matches!(
                sib.kind(),
                "statement_block" | "block" | "compound_statement"
            ) && sib_toks.len() >= 2
                && sib_toks.first().map(String::as_str) == Some("{")
                && sib_toks.last().map(String::as_str) == Some("}")
            {
                sib_toks.pop();
                sib_toks.remove(0);
            }
            tokens.extend(sib_toks);
        }
        next = sib.next_named_sibling();
    }
    if tokens.is_empty() {
        None
    } else {
        Some(fnv1a_64_tokens(&tokens))
    }
}

pub fn extract_condition_info(
    if_node: Node<'_>,
    cond_node: Node<'_>,
    cons_node: Node<'_>,
    alt_node: Option<Node<'_>>,
    is_guard: bool,
    bytes: &[u8],
) -> ConditionInfo {
    let raw = strip_outer_parens(&normalize_ws(node_text(cond_node, bytes))).to_string();
    let kind = if is_guard {
        ConditionKind::Guard
    } else {
        ConditionKind::Branch
    };
    let action = if is_guard {
        find_first_exit_action(cons_node, bytes).unwrap_or_else(|| "exit".to_string())
    } else {
        "branch".to_string()
    };
    let consequence_hash = hash_branch_statements(cons_node, bytes);
    let alternative_hash = alt_node
        .and_then(unwrap_else_branch)
        .map(|body| hash_branch_statements(body, bytes));
    let fallthrough_hash = if is_guard && alt_node.is_none() {
        compute_fallthrough_hash(if_node, bytes)
    } else {
        None
    };
    let expr = parse_condition_expr(cond_node, bytes);
    ConditionInfo {
        line: if_node.start_position().row + 1,
        end_line: if_node.end_position().row + 1,
        kind,
        raw,
        action,
        consequence_hash,
        alternative_hash,
        fallthrough_hash,
        expr,
    }
}

fn has_value_coalescing_operand(node: Node<'_>, bytes: &[u8]) -> bool {
    let n = unwrap_parens(node);
    if matches!(
        n.kind(),
        "binary_expression" | "boolean_operator" | "binary"
    ) && let (Some(op_n), Some(left), Some(right)) = (
        n.child_by_field_name("operator"),
        n.child_by_field_name("left"),
        n.child_by_field_name("right"),
    ) && matches!(node_text(op_n, bytes).trim(), "&&" | "||" | "and" | "or")
    {
        return has_value_coalescing_operand(left, bytes)
            || has_value_coalescing_operand(right, bytes);
    }
    matches!(
        n.kind(),
        // TS/JS
        "jsx_element"
            | "jsx_self_closing_element"
            | "jsx_fragment"
            | "string"
            | "template_string"
            | "number"
            | "object"
            | "array"
            | "null"
            | "undefined"
            | "new_expression"
            | "arrow_function"
            | "function_expression"
            // Python
            | "concatenated_string"
            | "integer"
            | "float"
            | "list"
            | "dictionary"
            | "hash"
            | "set"
            | "tuple"
            | "none"
            | "lambda"
            // Rust
            | "string_literal"
            | "raw_string_literal"
            | "char_literal"
            | "integer_literal"
            | "float_literal"
            | "struct_expression"
            | "array_expression"
            | "tuple_expression"
            | "closure_expression"
            // Go
            | "interpreted_string_literal"
            | "rune_literal"
            | "int_literal"
            | "composite_literal"
            | "nil"
            | "func_literal"
    )
}

pub fn extract_return_condition_info(
    stmt_node: Node<'_>,
    expr_node: Node<'_>,
    bytes: &[u8],
) -> Option<ConditionInfo> {
    let n = unwrap_parens(expr_node);
    match n.kind() {
        "not_operator" | "comparison_operator" | "boolean_operator" | "is_pattern_expression" => {}
        "unary_expression" | "prefix_unary_expression" | "unary_operator" => {
            let op = n
                .child_by_field_name("operator")
                .map(|o| node_text(o, bytes).trim())
                .or_else(|| {
                    let mut cursor = n.walk();
                    n.children(&mut cursor)
                        .find(|c| !is_comment_kind(c.kind()))
                        .map(|o| node_text(o, bytes).trim())
                })
                .unwrap_or("");
            if op != "!" {
                return None;
            }
        }
        "binary_expression" | "binary" => {
            let op_n = n.child_by_field_name("operator")?;
            let op_text = node_text(op_n, bytes).trim();
            if !matches!(op_text, "&&" | "||" | "and" | "or") && parse_compare_op(op_text).is_none()
            {
                return None;
            }
        }
        _ => return None,
    }
    let expr = parse_condition_expr(expr_node, bytes);
    if !matches!(
        expr,
        ConditionExpr::Logical { .. } | ConditionExpr::Compare { .. } | ConditionExpr::Not(_)
    ) {
        return None;
    }
    if matches!(expr, ConditionExpr::Logical { .. })
        && has_value_coalescing_operand(expr_node, bytes)
    {
        return None;
    }
    let raw = strip_outer_parens(&normalize_ws(node_text(expr_node, bytes))).to_string();
    Some(ConditionInfo {
        line: stmt_node.start_position().row + 1,
        end_line: stmt_node.end_position().row + 1,
        kind: ConditionKind::Return,
        raw,
        action: "return".to_string(),
        consequence_hash: 0,
        alternative_hash: None,
        fallthrough_hash: None,
        expr,
    })
}

fn strict_complement(op: CompareOp) -> CompareOp {
    match op {
        CompareOp::Eq => CompareOp::NotEq,
        CompareOp::NotEq => CompareOp::Eq,
        CompareOp::StrictEq => CompareOp::StrictNotEq,
        CompareOp::StrictNotEq => CompareOp::StrictEq,
        CompareOp::Lt => CompareOp::GtEq,
        CompareOp::GtEq => CompareOp::Lt,
        CompareOp::Gt => CompareOp::LtEq,
        CompareOp::LtEq => CompareOp::Gt,
        CompareOp::In => CompareOp::NotIn,
        CompareOp::NotIn => CompareOp::In,
        CompareOp::Is => CompareOp::IsNot,
        CompareOp::IsNot => CompareOp::Is,
    }
}

fn swap_op_opt(op: CompareOp) -> Option<CompareOp> {
    match op {
        CompareOp::Eq => Some(CompareOp::Eq),
        CompareOp::NotEq => Some(CompareOp::NotEq),
        CompareOp::StrictEq => Some(CompareOp::StrictEq),
        CompareOp::StrictNotEq => Some(CompareOp::StrictNotEq),
        CompareOp::Lt => Some(CompareOp::Gt),
        CompareOp::Gt => Some(CompareOp::Lt),
        CompareOp::LtEq => Some(CompareOp::GtEq),
        CompareOp::GtEq => Some(CompareOp::LtEq),
        CompareOp::Is => Some(CompareOp::Is),
        CompareOp::IsNot => Some(CompareOp::IsNot),
        CompareOp::In | CompareOp::NotIn => None,
    }
}

fn swap_op(op: CompareOp) -> CompareOp {
    swap_op_opt(op).unwrap_or(op)
}

fn direction_flip(op: CompareOp) -> Option<CompareOp> {
    match op {
        CompareOp::Lt => Some(CompareOp::Gt),
        CompareOp::Gt => Some(CompareOp::Lt),
        CompareOp::LtEq => Some(CompareOp::GtEq),
        CompareOp::GtEq => Some(CompareOp::LtEq),
        _ => None,
    }
}

fn to_nnf(expr: &ConditionExpr) -> ConditionExpr {
    match expr {
        ConditionExpr::Not(inner) => match inner.as_ref() {
            ConditionExpr::Not(x) => to_nnf(x),
            ConditionExpr::Bool(b) => ConditionExpr::Bool(!b),
            ConditionExpr::Logical { op, left, right } => {
                let flipped = match op {
                    LogicalOp::And => LogicalOp::Or,
                    LogicalOp::Or => LogicalOp::And,
                };
                ConditionExpr::Logical {
                    op: flipped,
                    left: Box::new(to_nnf(&ConditionExpr::Not(left.clone()))),
                    right: Box::new(to_nnf(&ConditionExpr::Not(right.clone()))),
                }
            }
            ConditionExpr::Compare { op, left, right } => ConditionExpr::Compare {
                op: strict_complement(*op),
                left: Box::new(to_nnf(left)),
                right: Box::new(to_nnf(right)),
            },
            other => ConditionExpr::Not(Box::new(to_nnf(other))),
        },
        ConditionExpr::Logical { op, left, right } => ConditionExpr::Logical {
            op: *op,
            left: Box::new(to_nnf(left)),
            right: Box::new(to_nnf(right)),
        },
        ConditionExpr::Compare { op, left, right } => ConditionExpr::Compare {
            op: *op,
            left: Box::new(to_nnf(left)),
            right: Box::new(to_nnf(right)),
        },
        leaf => leaf.clone(),
    }
}

fn eq_nnf(a: &ConditionExpr, b: &ConditionExpr) -> bool {
    match (a, b) {
        (
            ConditionExpr::Compare {
                op: oa,
                left: la,
                right: ra,
            },
            ConditionExpr::Compare {
                op: ob,
                left: lb,
                right: rb,
            },
        ) => {
            (*oa == *ob && eq_nnf(la, lb) && eq_nnf(ra, rb))
                || (swap_op_opt(*oa) == Some(*ob) && eq_nnf(la, rb) && eq_nnf(ra, lb))
        }
        (
            ConditionExpr::Logical {
                op: oa,
                left: la,
                right: ra,
            },
            ConditionExpr::Logical {
                op: ob,
                left: lb,
                right: rb,
            },
        ) => *oa == *ob && eq_nnf(la, lb) && eq_nnf(ra, rb),
        (ConditionExpr::Not(x), ConditionExpr::Not(y)) => eq_nnf(x, y),
        (ConditionExpr::Number { raw: ra, .. }, ConditionExpr::Number { raw: rb, .. }) => {
            match (parse_numeric(ra), parse_numeric(rb)) {
                (Some(va), Some(vb)) => va == vb,
                _ => ra == rb,
            }
        }
        (ConditionExpr::Bool(ba), ConditionExpr::Bool(bb)) => ba == bb,
        (ConditionExpr::MemberOrIdent(sa), ConditionExpr::MemberOrIdent(sb)) => sa == sb,
        (
            ConditionExpr::Other { normalized: na, .. },
            ConditionExpr::Other { normalized: nb, .. },
        ) => na == nb,
        _ => false,
    }
}

pub fn are_logically_equivalent(a: &ConditionExpr, b: &ConditionExpr) -> bool {
    eq_nnf(&to_nnf(a), &to_nnf(b))
}

fn effective_compare_op_strictness(
    la: &ConditionExpr,
    ra: &ConditionExpr,
    ob: CompareOp,
    lb: &ConditionExpr,
    rb: &ConditionExpr,
) -> Option<CompareOp> {
    if is_strictness_equivalent_nnf(la, lb) && is_strictness_equivalent_nnf(ra, rb) {
        Some(ob)
    } else if is_strictness_equivalent_nnf(la, rb) && is_strictness_equivalent_nnf(ra, lb) {
        Some(swap_op(ob))
    } else {
        None
    }
}

fn is_bool_literal_flip(
    oa: CompareOp,
    la: &ConditionExpr,
    ra: &ConditionExpr,
    ob: CompareOp,
    lb: &ConditionExpr,
    rb: &ConditionExpr,
) -> bool {
    let flipped = |a: &ConditionExpr, b: &ConditionExpr| matches!((a, b), (ConditionExpr::Bool(x), ConditionExpr::Bool(y)) if *x == !*y);
    let same_dir = ops_strictness_compat(oa, ob, la, ra, lb, rb)
        && ((eq_nnf(la, lb) && flipped(ra, rb)) || (eq_nnf(ra, rb) && flipped(la, lb)));
    let swapped = ops_strictness_compat(swap_op(oa), ob, la, ra, lb, rb)
        && ((eq_nnf(la, rb) && flipped(ra, lb)) || (eq_nnf(ra, lb) && flipped(la, rb)));
    same_dir || swapped
}

fn detect_exact_inversion_nnf(o: &ConditionExpr, n: &ConditionExpr) -> Option<InversionKind> {
    if eq_nnf(o, n) || is_strictness_equivalent_nnf(o, n) {
        return None;
    }

    let neg_o = to_nnf(&ConditionExpr::Not(Box::new(o.clone())));
    if is_strictness_equivalent_nnf(&neg_o, n) {
        if let (
            ConditionExpr::Compare {
                op: oa,
                left: la,
                right: ra,
            },
            ConditionExpr::Compare {
                op: ob,
                left: lb,
                right: rb,
            },
        ) = (o, n)
            && effective_compare_op_strictness(la, ra, *ob, lb, rb)
                .is_some_and(|eff_ob| eq_class(eff_ob) == eq_class(strict_complement(*oa)))
        {
            return Some(InversionKind::ComparisonFlipped);
        }
        return Some(InversionKind::NegationToggled);
    }

    if let (
        ConditionExpr::Compare {
            op: oa,
            left: la,
            right: ra,
        },
        ConditionExpr::Compare {
            op: ob,
            left: lb,
            right: rb,
        },
    ) = (o, n)
    {
        if let Some(eff_ob) = effective_compare_op_strictness(la, ra, *ob, lb, rb) {
            if eq_class(eff_ob) == eq_class(strict_complement(*oa)) {
                return Some(InversionKind::ComparisonFlipped);
            }
            if direction_flip(*oa) == Some(eff_ob) {
                return Some(InversionKind::DirectionFlipped);
            }
        }
        if is_bool_literal_flip(*oa, la, ra, *ob, lb, rb) {
            return Some(InversionKind::BoolLiteralFlipped);
        }
    }

    if let (
        ConditionExpr::Logical {
            op: oa,
            left: la,
            right: ra,
        },
        ConditionExpr::Logical {
            op: ob,
            left: lb,
            right: rb,
        },
    ) = (o, n)
    {
        if *oa != *ob
            && ((is_strictness_equivalent_nnf(la, lb) && is_strictness_equivalent_nnf(ra, rb))
                || (is_strictness_equivalent_nnf(la, rb) && is_strictness_equivalent_nnf(ra, lb)))
        {
            return Some(InversionKind::LogicalOpFlipped);
        }
        if *oa == *ob {
            if is_strictness_equivalent_nnf(la, lb) {
                return detect_exact_inversion_nnf(ra, rb);
            }
            if is_strictness_equivalent_nnf(ra, rb) {
                return detect_exact_inversion_nnf(la, lb);
            }
        }
    }

    None
}

fn detect_literal_changing_range_inversion_nnf(
    o: &ConditionExpr,
    n: &ConditionExpr,
) -> Option<InversionKind> {
    if let (
        ConditionExpr::Compare {
            op: oa,
            left: la,
            right: ra,
        },
        ConditionExpr::Compare {
            op: ob,
            left: lb,
            right: rb,
        },
    ) = (o, n)
    {
        if let (Some((lhs_a, oa_c, _, val_a)), Some((lhs_b, ob_c, _, val_b))) = (
            canon_num_compare(*oa, la, ra),
            canon_num_compare(*ob, lb, rb),
        ) && eq_nnf(lhs_a, lhs_b)
            && is_range_op(oa_c)
            && is_range_op(ob_c)
            && val_a != val_b
        {
            if direction_flip(oa_c) == Some(ob_c) {
                return Some(InversionKind::DirectionFlipped);
            }
            if strict_complement(oa_c) == ob_c {
                return Some(InversionKind::ComparisonFlipped);
            }
        }
        return None;
    }

    match (o, n) {
        (ConditionExpr::Not(x), ConditionExpr::Not(y)) => {
            detect_literal_changing_range_inversion_nnf(x, y)
        }
        (
            ConditionExpr::Logical {
                op: oa,
                left: la,
                right: ra,
            },
            ConditionExpr::Logical {
                op: ob,
                left: lb,
                right: rb,
            },
        ) if *oa == *ob => {
            if is_strictness_equivalent_nnf(la, lb) {
                detect_literal_changing_range_inversion_nnf(ra, rb)
            } else if is_strictness_equivalent_nnf(ra, rb) {
                detect_literal_changing_range_inversion_nnf(la, lb)
            } else {
                None
            }
        }
        _ => None,
    }
}

pub fn detect_exact_inversion(old: &ConditionExpr, new: &ConditionExpr) -> Option<InversionKind> {
    detect_exact_inversion_nnf(&to_nnf(old), &to_nnf(new))
}

pub fn detect_literal_changing_range_inversion(
    old: &ConditionExpr,
    new: &ConditionExpr,
) -> Option<InversionKind> {
    detect_literal_changing_range_inversion_nnf(&to_nnf(old), &to_nnf(new))
}

pub fn detect_inversion(old: &ConditionExpr, new: &ConditionExpr) -> Option<InversionKind> {
    detect_exact_inversion(old, new).or_else(|| detect_literal_changing_range_inversion(old, new))
}

pub fn is_true_logical_complement(old: &ConditionExpr, new: &ConditionExpr) -> bool {
    let o = to_nnf(old);
    let n = to_nnf(new);
    let neg_o = to_nnf(&ConditionExpr::Not(Box::new(o.clone())));
    if is_strictness_equivalent_nnf(&neg_o, &n) {
        return true;
    }
    if let (
        ConditionExpr::Compare {
            op: oa,
            left: la,
            right: ra,
        },
        ConditionExpr::Compare {
            op: ob,
            left: lb,
            right: rb,
        },
    ) = (&o, &n)
    {
        return is_bool_literal_flip(*oa, la, ra, *ob, lb, rb);
    }
    false
}

pub fn expr_refs(expr: &ConditionExpr) -> HashSet<&str> {
    fn walk<'a>(e: &'a ConditionExpr, out: &mut HashSet<&'a str>) {
        match e {
            ConditionExpr::Not(inner) => walk(inner, out),
            ConditionExpr::Logical { left, right, .. }
            | ConditionExpr::Compare { left, right, .. } => {
                walk(left, out);
                walk(right, out);
            }
            ConditionExpr::MemberOrIdent(s) => {
                out.insert(s.as_str());
            }
            ConditionExpr::Other { refs, .. } => {
                for r in refs {
                    out.insert(r.as_str());
                }
            }
            ConditionExpr::Number { .. } | ConditionExpr::Bool(_) => {}
        }
    }
    let mut out = HashSet::new();
    walk(expr, &mut out);
    out
}

pub fn parse_numeric(raw: &str) -> Option<f64> {
    let cleaned: String = raw.trim().chars().filter(|&c| c != '_').collect();
    let (neg, rest) = if let Some(r) = cleaned.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = cleaned.strip_prefix('+') {
        (false, r)
    } else {
        (false, cleaned.as_str())
    };
    if rest.is_empty() || rest.starts_with(['+', '-']) {
        return None;
    }
    let (stem, suffix_is_int) = strip_rust_numeric_suffix(rest);
    if stem.is_empty() {
        return None;
    }
    let val = if let Some(hex) = stem.strip_prefix("0x").or_else(|| stem.strip_prefix("0X")) {
        if suffix_is_int == Some(false)
            || hex.is_empty()
            || !hex.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return None;
        }
        let mag = u128::from_str_radix(hex, 16).ok()? as f64;
        if neg { -mag } else { mag }
    } else if let Some(bin) = stem.strip_prefix("0b").or_else(|| stem.strip_prefix("0B")) {
        if suffix_is_int == Some(false)
            || bin.is_empty()
            || !bin.bytes().all(|b| matches!(b, b'0' | b'1'))
        {
            return None;
        }
        let mag = u128::from_str_radix(bin, 2).ok()? as f64;
        if neg { -mag } else { mag }
    } else if let Some(oct) = stem.strip_prefix("0o").or_else(|| stem.strip_prefix("0O")) {
        if suffix_is_int == Some(false)
            || oct.is_empty()
            || !oct.bytes().all(|b| (b'0'..=b'7').contains(&b))
        {
            return None;
        }
        let mag = u128::from_str_radix(oct, 8).ok()? as f64;
        if neg { -mag } else { mag }
    } else {
        let mag = stem.parse::<f64>().ok()?;
        if neg { -mag } else { mag }
    };
    if !val.is_finite() {
        None
    } else if val == 0.0 {
        Some(0.0)
    } else {
        Some(val)
    }
}

fn parse_int_i128(raw: &str) -> Option<i128> {
    let cleaned: String = raw.trim().chars().filter(|&c| c != '_').collect();
    let (neg, rest) = if let Some(r) = cleaned.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = cleaned.strip_prefix('+') {
        (false, r)
    } else {
        (false, cleaned.as_str())
    };
    if rest.is_empty() || rest.starts_with(['+', '-']) {
        return None;
    }
    let (stem, suffix_is_int) = strip_rust_numeric_suffix(rest);
    if suffix_is_int == Some(false) || stem.is_empty() {
        return None;
    }
    let mag = if let Some(hex) = stem.strip_prefix("0x").or_else(|| stem.strip_prefix("0X")) {
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        i128::from_str_radix(hex, 16).ok()?
    } else if let Some(bin) = stem.strip_prefix("0b").or_else(|| stem.strip_prefix("0B")) {
        if bin.is_empty() || !bin.bytes().all(|b| matches!(b, b'0' | b'1')) {
            return None;
        }
        i128::from_str_radix(bin, 2).ok()?
    } else if let Some(oct) = stem.strip_prefix("0o").or_else(|| stem.strip_prefix("0O")) {
        if oct.is_empty() || !oct.bytes().all(|b| matches!(b, b'0'..=b'7')) {
            return None;
        }
        i128::from_str_radix(oct, 8).ok()?
    } else {
        stem.parse::<i128>().ok()?
    };
    if neg { mag.checked_neg() } else { Some(mag) }
}

fn eq_class(op: CompareOp) -> CompareOp {
    match op {
        CompareOp::StrictEq => CompareOp::Eq,
        CompareOp::StrictNotEq => CompareOp::NotEq,
        CompareOp::In => CompareOp::In,
        CompareOp::NotIn => CompareOp::NotIn,
        CompareOp::Is => CompareOp::Is,
        CompareOp::IsNot => CompareOp::IsNot,
        other => other,
    }
}

fn is_nullish_expr(e: &ConditionExpr) -> bool {
    match e {
        ConditionExpr::MemberOrIdent(s) => {
            matches!(s.as_str(), "null" | "undefined" | "None" | "nil")
        }
        ConditionExpr::Other { normalized, .. } => {
            matches!(normalized.as_str(), "null" | "undefined" | "None" | "nil")
        }
        _ => false,
    }
}

fn ops_strictness_compat(
    oa: CompareOp,
    ob: CompareOp,
    la: &ConditionExpr,
    ra: &ConditionExpr,
    lb: &ConditionExpr,
    rb: &ConditionExpr,
) -> bool {
    if oa == ob {
        return true;
    }
    if eq_class(oa) != eq_class(ob) {
        return false;
    }
    !(is_nullish_expr(la) || is_nullish_expr(ra) || is_nullish_expr(lb) || is_nullish_expr(rb))
}

fn is_strictness_equivalent_nnf(a: &ConditionExpr, b: &ConditionExpr) -> bool {
    match (a, b) {
        (
            ConditionExpr::Compare {
                op: oa,
                left: la,
                right: ra,
            },
            ConditionExpr::Compare {
                op: ob,
                left: lb,
                right: rb,
            },
        ) => {
            (ops_strictness_compat(*oa, *ob, la, ra, lb, rb)
                && is_strictness_equivalent_nnf(la, lb)
                && is_strictness_equivalent_nnf(ra, rb))
                || (ops_strictness_compat(swap_op(*oa), *ob, la, ra, lb, rb)
                    && is_strictness_equivalent_nnf(la, rb)
                    && is_strictness_equivalent_nnf(ra, lb))
        }
        (
            ConditionExpr::Logical {
                op: oa,
                left: la,
                right: ra,
            },
            ConditionExpr::Logical {
                op: ob,
                left: lb,
                right: rb,
            },
        ) => {
            *oa == *ob
                && is_strictness_equivalent_nnf(la, lb)
                && is_strictness_equivalent_nnf(ra, rb)
        }
        (ConditionExpr::Not(x), ConditionExpr::Not(y)) => is_strictness_equivalent_nnf(x, y),
        _ => eq_nnf(a, b),
    }
}

pub fn is_strictness_equivalent(a: &ConditionExpr, b: &ConditionExpr) -> bool {
    is_strictness_equivalent_nnf(&to_nnf(a), &to_nnf(b))
}

const INT_DOMAIN_LAST_WORDS: &[&str] = &[
    "len", "length", "count", "counts", "index", "idx", "retry", "retries", "attempt", "attempts",
    "page", "pages", "depth", "argc", "items", "entries", "elements", "nodes", "children", "chars",
    "bytes", "bits", "lines", "cols", "columns", "rows",
];

fn has_int_literal_suffix(raw: &str) -> bool {
    let unsigned = raw.trim_start_matches(['+', '-']);
    strip_rust_numeric_suffix(unsigned).1 == Some(true)
}

fn is_whole_call(s: &str, prefix: &str) -> bool {
    if !s.starts_with(prefix) || !s.ends_with(')') {
        return false;
    }
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    for (i, &b) in bytes.iter().enumerate().skip(prefix.len() - 1) {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == q {
                quote = None;
            }
            continue;
        }
        match b {
            b'\'' | b'"' | b'`' => quote = Some(b),
            b'(' => depth += 1,
            b')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return i == bytes.len() - 1;
                }
            }
            _ => {}
        }
    }
    false
}

fn is_simple_receiver_suffix(s: &str, suffix: &str) -> bool {
    let Some(receiver) = s.strip_suffix(suffix) else {
        return false;
    };
    if receiver.is_empty() {
        return false;
    }
    let mut stack: Vec<u8> = Vec::new();
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    for &b in receiver.as_bytes() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == q {
                quote = None;
            }
            continue;
        }
        if !stack.is_empty() && matches!(b, b'\'' | b'"' | b'`') {
            quote = Some(b);
            continue;
        }
        match b {
            b'(' => stack.push(b')'),
            b'[' => stack.push(b']'),
            b')' | b']' => {
                if stack.pop() != Some(b) {
                    return false;
                }
            }
            _ if !stack.is_empty() => {}
            _ if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'?' | b':') => {}
            _ => return false,
        }
    }
    stack.is_empty() && quote.is_none()
}

fn is_integer_domain_expr(expr: &ConditionExpr) -> bool {
    match expr {
        ConditionExpr::MemberOrIdent(s) => {
            let seg = s.rsplit('.').next().unwrap_or(s);
            let seg = seg.rsplit("::").next().unwrap_or(seg);
            if matches!(
                seg.to_ascii_lowercase().as_str(),
                "size" | "line" | "col" | "column" | "row"
            ) {
                return true;
            }
            split_ident_words(seg)
                .last()
                .is_some_and(|w| INT_DOMAIN_LAST_WORDS.contains(&w.as_str()))
        }
        ConditionExpr::Other { normalized, .. } => {
            const PREFIXES: &[&str] = &[
                "len(",
                "int(",
                "parseInt(",
                "Math.floor(",
                "Math.ceil(",
                "Math.round(",
                "Math.trunc(",
            ];
            const SUFFIXES: &[&str] = &[".len()", ".length()", ".size()", ".count()"];
            PREFIXES.iter().any(|p| is_whole_call(normalized, p))
                || SUFFIXES
                    .iter()
                    .any(|s| is_simple_receiver_suffix(normalized, s))
        }
        _ => false,
    }
}

fn canon_int_compare<'a>(
    op: CompareOp,
    left: &'a ConditionExpr,
    right: &'a ConditionExpr,
) -> Option<(&'a ConditionExpr, CompareOp, &'a str, i128)> {
    match (left, right) {
        (_, ConditionExpr::Number { raw, is_int: true }) => {
            Some((left, op, raw.as_str(), parse_int_i128(raw)?))
        }
        (ConditionExpr::Number { raw, is_int: true }, _) => {
            Some((right, swap_op(op), raw.as_str(), parse_int_i128(raw)?))
        }
        _ => None,
    }
}

fn int_step_boundary_match<'a>(
    a: &'a ConditionExpr,
    b: &'a ConditionExpr,
) -> Option<(&'a ConditionExpr, &'a str, &'a str)> {
    let (
        ConditionExpr::Compare {
            op: oa,
            left: la,
            right: ra,
        },
        ConditionExpr::Compare {
            op: ob,
            left: lb,
            right: rb,
        },
    ) = (a, b)
    else {
        return None;
    };
    let (Some((xa, oa_c, raw_a, na)), Some((xb, ob_c, raw_b, nb))) = (
        canon_int_compare(*oa, la, ra),
        canon_int_compare(*ob, lb, rb),
    ) else {
        return None;
    };
    if !is_strictness_equivalent_nnf(xa, xb) {
        return None;
    }
    let is_step = match (oa_c, ob_c) {
        (CompareOp::Gt, CompareOp::GtEq) => na.checked_add(1) == Some(nb),
        (CompareOp::GtEq, CompareOp::Gt) => nb.checked_add(1) == Some(na),
        (CompareOp::Lt, CompareOp::LtEq) => na.checked_sub(1) == Some(nb),
        (CompareOp::LtEq, CompareOp::Lt) => nb.checked_sub(1) == Some(na),
        _ => false,
    };
    is_step.then_some((xa, raw_a, raw_b))
}

fn is_int_step_boundary_pair_nnf(a: &ConditionExpr, b: &ConditionExpr) -> bool {
    int_step_boundary_match(a, b).is_some()
}

fn is_int_boundary_pair_nnf(a: &ConditionExpr, b: &ConditionExpr) -> bool {
    let Some((xa, raw_a, raw_b)) = int_step_boundary_match(a, b) else {
        return false;
    };
    (has_int_literal_suffix(raw_a) && has_int_literal_suffix(raw_b)) || is_integer_domain_expr(xa)
}

fn is_int_boundary_equivalent_nnf(a: &ConditionExpr, b: &ConditionExpr) -> bool {
    if is_int_boundary_pair_nnf(a, b) {
        return true;
    }
    match (a, b) {
        (ConditionExpr::Not(x), ConditionExpr::Not(y)) => is_int_boundary_equivalent_nnf(x, y),
        (
            ConditionExpr::Logical {
                op: oa,
                left: la,
                right: ra,
            },
            ConditionExpr::Logical {
                op: ob,
                left: lb,
                right: rb,
            },
        ) if *oa == *ob => {
            let l_int = is_int_boundary_equivalent_nnf(la, lb);
            let r_int = is_int_boundary_equivalent_nnf(ra, rb);
            let l_eq = l_int || is_strictness_equivalent_nnf(la, lb);
            let r_eq = r_int || is_strictness_equivalent_nnf(ra, rb);
            (l_int && r_eq) || (l_eq && r_int)
        }
        _ => false,
    }
}

pub fn is_int_boundary_equivalent(a: &ConditionExpr, b: &ConditionExpr) -> bool {
    is_int_boundary_equivalent_nnf(&to_nnf(a), &to_nnf(b))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThresholdDelta {
    pub old_op: CompareOp,
    pub new_op: CompareOp,
    pub old_raw: String,
    pub new_raw: String,
    pub direction: &'static str,
    pub magnitude: String,
    pub is_large_shift: bool,
    pub is_limit_ident: bool,
    pub lhs_ident: String,
    pub is_int_only_equiv: bool,
    pub fractional_sample: Option<String>,
}

const LIMIT_WORDS: &[&str] = &[
    "max",
    "min",
    "limit",
    "budget",
    "count",
    "len",
    "length",
    "size",
    "retry",
    "retries",
    "timeout",
    "ttl",
    "rate",
    "quota",
    "cap",
    "threshold",
    "depth",
    "attempts",
    "ms",
    "sec",
    "bytes",
    "mb",
    "kb",
    "percent",
    "ratio",
    "window",
    "batch",
    "concurrency",
    "pool",
];

fn split_ident_words(ident: &str) -> Vec<String> {
    let chars: Vec<char> = ident.chars().collect();
    let mut words = Vec::new();
    let mut word = String::new();
    let flush = |w: &mut String, out: &mut Vec<String>| {
        if !w.is_empty() {
            out.push(std::mem::take(w));
        }
    };
    for (i, &ch) in chars.iter().enumerate() {
        if !ch.is_ascii_alphanumeric() {
            flush(&mut word, &mut words);
            continue;
        }
        if ch.is_ascii_uppercase() && i > 0 {
            let prev = chars[i - 1];
            let next_lower = chars.get(i + 1).is_some_and(|c| c.is_ascii_lowercase());
            if prev.is_ascii_lowercase()
                || prev.is_ascii_digit()
                || (prev.is_ascii_uppercase() && next_lower)
            {
                flush(&mut word, &mut words);
            }
        }
        word.push(ch.to_ascii_lowercase());
    }
    flush(&mut word, &mut words);
    words
}

fn is_limit_identifier(ident: &str) -> bool {
    split_ident_words(ident)
        .iter()
        .any(|w| LIMIT_WORDS.contains(&w.as_str()))
}

fn op_str(op: CompareOp) -> &'static str {
    match op {
        CompareOp::Eq => "==",
        CompareOp::NotEq => "!=",
        CompareOp::StrictEq => "===",
        CompareOp::StrictNotEq => "!==",
        CompareOp::Lt => "<",
        CompareOp::LtEq => "<=",
        CompareOp::Gt => ">",
        CompareOp::GtEq => ">=",
        CompareOp::In => "in",
        CompareOp::NotIn => "not in",
        CompareOp::Is => "is",
        CompareOp::IsNot => "is not",
    }
}

fn is_inclusivity_tweak(a: CompareOp, b: CompareOp) -> bool {
    matches!(
        (a, b),
        (CompareOp::Lt, CompareOp::LtEq)
            | (CompareOp::LtEq, CompareOp::Lt)
            | (CompareOp::Gt, CompareOp::GtEq)
            | (CompareOp::GtEq, CompareOp::Gt)
    )
}

fn is_range_op(op: CompareOp) -> bool {
    matches!(
        op,
        CompareOp::Lt | CompareOp::LtEq | CompareOp::Gt | CompareOp::GtEq
    )
}

fn canon_num_compare<'a>(
    op: CompareOp,
    left: &'a ConditionExpr,
    right: &'a ConditionExpr,
) -> Option<(&'a ConditionExpr, CompareOp, &'a str, f64)> {
    match (left, right) {
        (ConditionExpr::Number { .. }, ConditionExpr::Number { .. }) => None,
        (_, ConditionExpr::Number { raw, .. }) if !matches!(left, ConditionExpr::Bool(_)) => {
            Some((left, op, raw.as_str(), parse_numeric(raw)?))
        }
        (ConditionExpr::Number { raw, .. }, _) if !matches!(right, ConditionExpr::Bool(_)) => {
            Some((right, swap_op(op), raw.as_str(), parse_numeric(raw)?))
        }
        _ => None,
    }
}

fn expr_ident_label(e: &ConditionExpr) -> String {
    match e {
        ConditionExpr::MemberOrIdent(s) => s.clone(),
        ConditionExpr::Other { normalized, .. } => normalized.clone(),
        _ => String::new(),
    }
}

fn format_trimmed_fixed(val: f64, decimals: usize) -> String {
    let s = format!("{val:.decimals$}");
    if s.contains('.') {
        s.trim_end_matches('0').trim_end_matches('.').to_string()
    } else {
        s
    }
}

fn calc_magnitude(old_val: f64, new_val: f64) -> (String, bool) {
    if old_val == 0.0 || new_val == 0.0 {
        let delta = new_val - old_val;
        let mag = if delta.fract().abs() < 1e-9 && delta.abs() < 1e15 {
            format!("delta {:+}", delta.round() as i64)
        } else {
            format!("delta {delta:+}")
        };
        return (mag, true);
    }
    if (old_val > 0.0) != (new_val > 0.0) {
        return ("sign-flip".to_string(), true);
    }
    let ratio = new_val.abs() / old_val.abs();
    if !ratio.is_finite() {
        return ("extreme-shift".to_string(), true);
    }
    if ratio < 0.01 {
        let inv = 1.0 / ratio;
        let mag = if inv.is_finite() && inv < 1e9 {
            format!("1/{:.0}x", inv.round())
        } else {
            "<0.01x".to_string()
        };
        return (mag, true);
    }
    if ratio >= 2.0 {
        let mag = if ratio.fract().abs() < 1e-9 && ratio < 1e15 {
            format!("{:.0}x", ratio)
        } else {
            format!("{:.1}x", ratio)
        };
        (mag, true)
    } else if ratio <= 0.5 {
        let mag = format!("{}x", format_trimmed_fixed(ratio, 2));
        (mag, true)
    } else {
        let pct = ((ratio - 1.0) * 100.0).round() as i64;
        let mag = if pct == 0 {
            "0%".to_string()
        } else {
            format!("{pct:+}%")
        };
        (mag, false)
    }
}

fn detect_threshold_change_nnf(o: &ConditionExpr, n: &ConditionExpr) -> Option<ThresholdDelta> {
    if is_strictness_equivalent_nnf(o, n) || is_int_boundary_equivalent_nnf(o, n) {
        return None;
    }

    if let (
        ConditionExpr::Compare {
            op: oa,
            left: la,
            right: ra,
        },
        ConditionExpr::Compare {
            op: ob,
            left: lb,
            right: rb,
        },
    ) = (o, n)
    {
        let (Some((lhs_a, oa_c, old_raw, old_val)), Some((lhs_b, ob_c, new_raw, new_val))) = (
            canon_num_compare(*oa, la, ra),
            canon_num_compare(*ob, lb, rb),
        ) else {
            let (lhs, rhs, old_op, new_op) = if eq_nnf(la, lb)
                && eq_nnf(ra, rb)
                && is_inclusivity_tweak(*oa, *ob)
            {
                (la, ra, *oa, *ob)
            } else if eq_nnf(la, rb) && eq_nnf(ra, lb) && is_inclusivity_tweak(*oa, swap_op(*ob)) {
                (la, ra, *oa, swap_op(*ob))
            } else {
                return None;
            };
            let lhs_ident = expr_ident_label(lhs);
            let rhs_label = expr_ident_label(rhs);
            if lhs_ident.is_empty() || rhs_label.is_empty() {
                return None;
            }
            return Some(ThresholdDelta {
                old_op,
                new_op,
                old_raw: rhs_label.clone(),
                new_raw: rhs_label.clone(),
                direction: "boundary-shifted",
                magnitude: format!("{} -> {}", op_str(old_op), op_str(new_op)),
                is_large_shift: false,
                is_limit_ident: is_limit_identifier(&lhs_ident) || is_limit_identifier(&rhs_label),
                lhs_ident,
                is_int_only_equiv: false,
                fractional_sample: None,
            });
        };
        if !eq_nnf(lhs_a, lhs_b) {
            return None;
        }
        let lhs_ident = expr_ident_label(lhs_a);
        let is_limit_ident = is_limit_identifier(&lhs_ident);

        if is_int_step_boundary_pair_nnf(o, n) {
            let fractional_sample = if old_val.abs() < 1e15 && new_val.abs() < 1e15 {
                Some(format_trimmed_fixed((old_val + new_val) / 2.0, 1))
            } else {
                None
            };
            return Some(ThresholdDelta {
                old_op: oa_c,
                new_op: ob_c,
                old_raw: old_raw.to_string(),
                new_raw: new_raw.to_string(),
                direction: "boundary-shifted",
                magnitude: format!(
                    "{} {} -> {} {}",
                    op_str(oa_c),
                    old_raw,
                    op_str(ob_c),
                    new_raw
                ),
                is_large_shift: false,
                is_limit_ident,
                lhs_ident,
                is_int_only_equiv: true,
                fractional_sample,
            });
        }

        if new_val != old_val {
            let compatible = eq_class(oa_c) == eq_class(ob_c) || is_inclusivity_tweak(oa_c, ob_c);
            if !compatible {
                return None;
            }
            if !is_range_op(oa_c) && !is_limit_ident {
                return None;
            }
            let direction = if new_val > old_val {
                "increased"
            } else {
                "decreased"
            };
            let (magnitude, is_large_shift) = calc_magnitude(old_val, new_val);
            return Some(ThresholdDelta {
                old_op: oa_c,
                new_op: ob_c,
                old_raw: old_raw.to_string(),
                new_raw: new_raw.to_string(),
                direction,
                magnitude,
                is_large_shift,
                is_limit_ident,
                lhs_ident,
                is_int_only_equiv: false,
                fractional_sample: None,
            });
        }

        if is_inclusivity_tweak(oa_c, ob_c) {
            return Some(ThresholdDelta {
                old_op: oa_c,
                new_op: ob_c,
                old_raw: old_raw.to_string(),
                new_raw: new_raw.to_string(),
                direction: "boundary-shifted",
                magnitude: format!("{} -> {}", op_str(oa_c), op_str(ob_c)),
                is_large_shift: false,
                is_limit_ident,
                lhs_ident,
                is_int_only_equiv: false,
                fractional_sample: None,
            });
        }
        return None;
    }

    match (o, n) {
        (ConditionExpr::Not(x), ConditionExpr::Not(y)) => detect_threshold_change_nnf(x, y),
        (
            ConditionExpr::Logical {
                op: oa,
                left: la,
                right: ra,
            },
            ConditionExpr::Logical {
                op: ob,
                left: lb,
                right: rb,
            },
        ) if *oa == *ob => {
            if is_strictness_equivalent_nnf(la, lb) || is_int_boundary_equivalent_nnf(la, lb) {
                detect_threshold_change_nnf(ra, rb)
            } else if is_strictness_equivalent_nnf(ra, rb) || is_int_boundary_equivalent_nnf(ra, rb)
            {
                detect_threshold_change_nnf(la, lb)
            } else {
                None
            }
        }
        _ => None,
    }
}

pub fn detect_threshold_change(old: &ConditionExpr, new: &ConditionExpr) -> Option<ThresholdDelta> {
    if is_int_boundary_equivalent(old, new) {
        return None;
    }
    detect_threshold_change_nnf(&to_nnf(old), &to_nnf(new))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplacementDelta {
    pub old_refs: Vec<String>,
    pub new_refs: Vec<String>,
}

fn same_skeleton_nnf(a: &ConditionExpr, b: &ConditionExpr) -> bool {
    match (a, b) {
        (ConditionExpr::Not(x), ConditionExpr::Not(y)) => same_skeleton_nnf(x, y),
        (
            ConditionExpr::Logical {
                op: oa,
                left: la,
                right: ra,
            },
            ConditionExpr::Logical {
                op: ob,
                left: lb,
                right: rb,
            },
        ) => *oa == *ob && same_skeleton_nnf(la, lb) && same_skeleton_nnf(ra, rb),
        (
            ConditionExpr::Compare {
                op: oa,
                left: la,
                right: ra,
            },
            ConditionExpr::Compare {
                op: ob,
                left: lb,
                right: rb,
            },
        ) => {
            (eq_class(*oa) == eq_class(*ob)
                && same_skeleton_nnf(la, lb)
                && same_skeleton_nnf(ra, rb))
                || (eq_class(swap_op(*oa)) == eq_class(*ob)
                    && same_skeleton_nnf(la, rb)
                    && same_skeleton_nnf(ra, lb))
        }
        (ConditionExpr::MemberOrIdent(_), ConditionExpr::MemberOrIdent(_)) => true,
        (ConditionExpr::Number { .. }, ConditionExpr::Number { .. }) => true,
        (ConditionExpr::Bool(ba), ConditionExpr::Bool(bb)) => ba == bb,
        (
            ConditionExpr::Other {
                normalized: na,
                refs: ra,
            },
            ConditionExpr::Other {
                normalized: nb,
                refs: rb,
            },
        ) => {
            if ra.is_empty() && rb.is_empty() {
                na == nb
            } else {
                !ra.is_empty() && !rb.is_empty()
            }
        }
        _ => false,
    }
}

pub fn same_skeleton(a: &ConditionExpr, b: &ConditionExpr) -> bool {
    same_skeleton_nnf(&to_nnf(a), &to_nnf(b))
}

fn split_root_suffix(r: &str) -> (&str, &str) {
    match (r.find("?."), r.find('.')) {
        (Some(q), Some(d)) if q < d => (&r[..q], &r[q..]),
        (_, Some(d)) => (&r[..d], &r[d..]),
        (Some(q), None) => (&r[..q], &r[q..]),
        (None, None) => (r, ""),
    }
}

fn sig_idents(sig: &str) -> HashSet<&str> {
    let bytes = sig.as_bytes();
    let mut out = HashSet::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            out.insert(&sig[start..i]);
        } else {
            i += 1;
        }
    }
    out
}

fn token_ident_stats(tokens: &[String]) -> (std::collections::HashMap<&str, usize>, HashSet<&str>) {
    let mut counts = std::collections::HashMap::new();
    let mut callees = HashSet::new();
    for (i, tok) in tokens.iter().enumerate() {
        let is_ident = tok
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
            && tok.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
        if !is_ident {
            continue;
        }
        if tokens.get(i + 1).is_some_and(|next| next == "(") {
            callees.insert(tok.as_str());
        } else {
            *counts.entry(tok.as_str()).or_insert(0) += 1;
        }
    }
    (counts, callees)
}

fn is_pure_root_rename(
    only_old: &[&str],
    only_new: &[&str],
    old_sig: &str,
    new_sig: &str,
    old_sym_tokens: &[String],
    new_sym_tokens: &[String],
) -> bool {
    if only_old.is_empty() || only_old.len() != only_new.len() {
        return false;
    }
    let mut old_parts: Vec<(&str, &str)> = only_old.iter().map(|r| split_root_suffix(r)).collect();
    let mut new_parts: Vec<(&str, &str)> = only_new.iter().map(|r| split_root_suffix(r)).collect();
    // ponytail: multi-root identical-suffix pairing assumes sorted order; use AST-position pairing if swapped same-suffix renames appear.
    old_parts.sort_by_key(|&(root, suffix)| (suffix, root));
    new_parts.sort_by_key(|&(root, suffix)| (suffix, root));

    let mut old_to_new = std::collections::HashMap::new();
    let mut new_to_old = std::collections::HashMap::new();
    for (&(old_root, old_suffix), &(new_root, new_suffix)) in old_parts.iter().zip(new_parts.iter())
    {
        if old_suffix != new_suffix || old_root == new_root {
            return false;
        }
        if let Some(&prev) = old_to_new.get(old_root) {
            if prev != new_root {
                return false;
            }
        } else {
            old_to_new.insert(old_root, new_root);
        }
        if let Some(&prev) = new_to_old.get(new_root) {
            if prev != old_root {
                return false;
            }
        } else {
            new_to_old.insert(new_root, old_root);
        }
    }

    let old_sig_idents = sig_idents(old_sig);
    let new_sig_idents = sig_idents(new_sig);
    let old_tok_set: HashSet<&str> = old_sym_tokens.iter().map(String::as_str).collect();
    let new_tok_set: HashSet<&str> = new_sym_tokens.iter().map(String::as_str).collect();
    let (old_counts, old_callees) = token_ident_stats(old_sym_tokens);
    let (new_counts, new_callees) = token_ident_stats(new_sym_tokens);

    if old_to_new
        .keys()
        .any(|r| new_sig_idents.contains(r) || new_tok_set.contains(r) || old_callees.contains(r))
    {
        return false;
    }
    if new_to_old
        .keys()
        .any(|r| old_sig_idents.contains(r) || old_tok_set.contains(r) || new_callees.contains(r))
    {
        return false;
    }

    old_to_new.iter().all(|(or, nr)| {
        (old_sig_idents.contains(or) && new_sig_idents.contains(nr))
            || (old_counts.get(or).copied().unwrap_or(0) >= 2
                && new_counts.get(nr).copied().unwrap_or(0) >= 2)
    })
}

pub fn detect_replacement(
    old: &ConditionInfo,
    new: &ConditionInfo,
    old_sig: &str,
    new_sig: &str,
    old_sym_tokens: &[String],
    new_sym_tokens: &[String],
) -> Option<ReplacementDelta> {
    if old.kind != new.kind {
        return None;
    }
    let eligible = old.consequence_hash == new.consequence_hash
        || (old.kind == ConditionKind::Guard && old.action == new.action)
        || same_skeleton(&old.expr, &new.expr);
    if !eligible {
        return None;
    }

    let old_set = expr_refs(&old.expr);
    let new_set = expr_refs(&new.expr);
    let mut old_refs: Vec<String> = old_set.iter().map(|s| (*s).to_string()).collect();
    let mut new_refs: Vec<String> = new_set.iter().map(|s| (*s).to_string()).collect();
    old_refs.sort();
    new_refs.sort();
    if old_refs.is_empty() || new_refs.is_empty() {
        return None;
    }
    if old_refs == new_refs {
        // Catch string-literal equality replacements such as `status === 'paid'` -> `'pending'`.
        if let (
            ConditionExpr::Compare {
                op: oa,
                left: la,
                right: ra,
            },
            ConditionExpr::Compare {
                op: ob,
                left: lb,
                right: rb,
            },
        ) = (&old.expr, &new.expr)
            && matches!(
                oa,
                CompareOp::Eq | CompareOp::NotEq | CompareOp::StrictEq | CompareOp::StrictNotEq
            )
            && oa == ob
            && eq_nnf(la, lb)
            && let (
                ConditionExpr::Other {
                    normalized: na,
                    refs: r_a,
                },
                ConditionExpr::Other {
                    normalized: nb,
                    refs: r_b,
                },
            ) = (ra.as_ref(), rb.as_ref())
            && r_a.is_empty()
            && r_b.is_empty()
            && na != nb
            && matches!(na.as_bytes().first(), Some(b'\'' | b'"' | b'`'))
            && matches!(nb.as_bytes().first(), Some(b'\'' | b'"' | b'`'))
        {
            return Some(ReplacementDelta {
                old_refs: vec![na.clone()],
                new_refs: vec![nb.clone()],
            });
        }
        return None;
    }

    let only_old: Vec<&str> = old_set.difference(&new_set).copied().collect();
    let only_new: Vec<&str> = new_set.difference(&old_set).copied().collect();
    if is_pure_root_rename(
        &only_old,
        &only_new,
        old_sig,
        new_sig,
        old_sym_tokens,
        new_sym_tokens,
    ) {
        return None;
    }

    Some(ReplacementDelta { old_refs, new_refs })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoolWitness {
    pub assignments: Vec<(String, bool)>,
    pub old_result: bool,
    pub new_result: bool,
}

const MAX_WITNESS_ATOMS: usize = 6;
const MAX_WITNESS_ATOM_CHARS: usize = 40;

fn has_logical_or_not(expr: &ConditionExpr) -> bool {
    match expr {
        ConditionExpr::Logical { .. } | ConditionExpr::Not(_) => true,
        ConditionExpr::Compare { left, right, .. } => {
            has_logical_or_not(left) || has_logical_or_not(right)
        }
        _ => false,
    }
}

fn is_compare_complement(
    oa: CompareOp,
    la: &ConditionExpr,
    ra: &ConditionExpr,
    ob: CompareOp,
    lb: &ConditionExpr,
    rb: &ConditionExpr,
) -> bool {
    let comp = strict_complement(oa);
    let same_dir = comp == ob && eq_nnf(la, lb) && eq_nnf(ra, rb);
    let swapped = swap_op_opt(comp) == Some(ob) && eq_nnf(la, rb) && eq_nnf(ra, lb);
    same_dir || swapped
}

fn format_witness_subexpr(expr: &ConditionExpr) -> Option<String> {
    match expr {
        ConditionExpr::MemberOrIdent(s) => (!s.contains('\n')).then(|| s.clone()),
        ConditionExpr::Number { raw, .. } => Some(raw.clone()),
        ConditionExpr::Bool(b) => Some(b.to_string()),
        ConditionExpr::Other { normalized, .. } => {
            (!normalized.contains('\n') && normalized.chars().count() <= MAX_WITNESS_ATOM_CHARS)
                .then(|| normalized.clone())
        }
        ConditionExpr::Compare { op, left, right } => {
            let l = format_witness_subexpr(left)?;
            let r = format_witness_subexpr(right)?;
            let s = format!("{l} {} {r}", op_str(*op));
            (!s.contains('\n') && s.chars().count() <= MAX_WITNESS_ATOM_CHARS).then_some(s)
        }
        ConditionExpr::Not(_) | ConditionExpr::Logical { .. } => None,
    }
}

fn format_witness_atom(expr: &ConditionExpr) -> Option<String> {
    if is_nullish_expr(expr) {
        return None;
    }
    match expr {
        ConditionExpr::MemberOrIdent(s) => (!s.contains('\n')).then(|| s.clone()),
        ConditionExpr::Other { normalized, .. } => {
            (!normalized.contains('\n') && normalized.chars().count() <= MAX_WITNESS_ATOM_CHARS)
                .then(|| normalized.clone())
        }
        ConditionExpr::Compare { .. } => format_witness_subexpr(expr),
        _ => None,
    }
}

fn lookup_witness_atom(atoms: &[ConditionExpr], expr: &ConditionExpr) -> Option<(usize, bool)> {
    for (idx, atom) in atoms.iter().enumerate() {
        if eq_nnf(atom, expr) {
            return Some((idx, false));
        }
        if let (
            ConditionExpr::Compare {
                op: oa,
                left: la,
                right: ra,
            },
            ConditionExpr::Compare {
                op: ob,
                left: lb,
                right: rb,
            },
        ) = (atom, expr)
            && is_compare_complement(*oa, la, ra, *ob, lb, rb)
        {
            return Some((idx, true));
        }
    }
    None
}

fn collect_witness_atoms(
    expr: &ConditionExpr,
    atoms: &mut Vec<ConditionExpr>,
    labels: &mut Vec<String>,
) -> Option<()> {
    match expr {
        ConditionExpr::Bool(_) => Some(()),
        ConditionExpr::Not(inner) => collect_witness_atoms(inner, atoms, labels),
        ConditionExpr::Logical { left, right, .. } => {
            collect_witness_atoms(left, atoms, labels)?;
            collect_witness_atoms(right, atoms, labels)
        }
        ConditionExpr::Number { .. } => None,
        ConditionExpr::MemberOrIdent(_)
        | ConditionExpr::Other { .. }
        | ConditionExpr::Compare { .. } => {
            if lookup_witness_atom(atoms, expr).is_some() {
                return Some(());
            }
            let label = format_witness_atom(expr)?;
            if atoms.len() >= MAX_WITNESS_ATOMS {
                return None;
            }
            atoms.push(expr.clone());
            labels.push(label);
            Some(())
        }
    }
}

fn eval_witness_bool(expr: &ConditionExpr, atoms: &[ConditionExpr], mask: u64) -> Option<bool> {
    match expr {
        ConditionExpr::Bool(b) => Some(*b),
        ConditionExpr::Not(inner) => eval_witness_bool(inner, atoms, mask).map(|v| !v),
        ConditionExpr::Logical { op, left, right } => {
            let l = eval_witness_bool(left, atoms, mask)?;
            let r = eval_witness_bool(right, atoms, mask)?;
            Some(match op {
                LogicalOp::And => l && r,
                LogicalOp::Or => l || r,
            })
        }
        _ => {
            let (idx, negated) = lookup_witness_atom(atoms, expr)?;
            let val = ((mask >> idx) & 1) == 1;
            Some(if negated { !val } else { val })
        }
    }
}

fn prune_dont_care_keep_mask(
    old: &ConditionExpr,
    new: &ConditionExpr,
    atoms: &[ConditionExpr],
    best_mask: u64,
    target_old: bool,
    target_new: bool,
) -> u64 {
    let n = atoms.len();
    let full_mask = (1u64 << n) - 1;
    let mut best_keep = full_mask;
    let mut best_size = n;
    for keep in 1..full_mask {
        let size = keep.count_ones() as usize;
        if size > best_size {
            continue;
        }
        if size == best_size && keep > best_keep {
            continue;
        }
        let fixed_bits = best_mask & keep;
        let all_match = (0..(1u64 << n)).all(|cand| {
            if (cand & keep) != fixed_bits {
                return true;
            }
            eval_witness_bool(old, atoms, cand) == Some(target_old)
                && eval_witness_bool(new, atoms, cand) == Some(target_new)
        });
        if all_match {
            best_keep = keep;
            best_size = size;
        }
    }
    best_keep
}

pub fn find_boolean_witness(old: &ConditionExpr, new: &ConditionExpr) -> Option<BoolWitness> {
    if !has_logical_or_not(old) && !has_logical_or_not(new) {
        return None;
    }
    let mut atoms = Vec::new();
    let mut labels = Vec::new();
    collect_witness_atoms(old, &mut atoms, &mut labels)?;
    collect_witness_atoms(new, &mut atoms, &mut labels)?;
    if atoms.is_empty() || atoms.len() > MAX_WITNESS_ATOMS {
        return None;
    }
    // Reject conflicting atom pairs sharing refs (e.g. x > 0 and x < 0, or user && user !== null).
    for (i, atom_i) in atoms.iter().enumerate() {
        let refs_i = expr_refs(atom_i);
        for atom_j in atoms.iter().skip(i + 1) {
            let conflicts = match (atom_i, atom_j) {
                (ConditionExpr::Compare { .. }, ConditionExpr::Compare { .. }) => true,
                (
                    ConditionExpr::MemberOrIdent(_),
                    ConditionExpr::Compare { left, right, .. },
                )
                | (
                    ConditionExpr::Compare { left, right, .. },
                    ConditionExpr::MemberOrIdent(_),
                ) => is_nullish_expr(left) || is_nullish_expr(right),
                _ => false,
            };
            if conflicts && !refs_i.is_disjoint(&expr_refs(atom_j)) {
                return None;
            }
        }
    }
    let n = atoms.len();
    type WitnessRank = (bool, usize, Vec<bool>);
    let mut best: Option<(WitnessRank, u64, bool, bool)> = None;
    for mask in 0..(1u64 << n) {
        let old_res = eval_witness_bool(old, &atoms, mask)?;
        let new_res = eval_witness_bool(new, &atoms, mask)?;
        if old_res == new_res {
            continue;
        }
        let ones = mask.count_ones() as usize;
        let has_mixed = n >= 2 && ones > 0 && ones < n;
        let ones_penalty = if ones == 0 { usize::MAX } else { ones };
        // Prefer earlier atoms true first (preserves null-guard ordering like user && user.isAdmin).
        let order_key: Vec<bool> = (0..n).map(|i| ((mask >> i) & 1) == 0).collect();
        let rank = (!has_mixed, ones_penalty, order_key);
        if best.as_ref().is_none_or(|(b_rank, _, _, _)| rank < *b_rank) {
            best = Some((rank, mask, old_res, new_res));
        }
    }
    let (_, best_mask, old_result, new_result) = best?;
    let keep_mask = if n >= 3 {
        prune_dont_care_keep_mask(old, new, &atoms, best_mask, old_result, new_result)
    } else {
        (1u64 << n) - 1
    };
    let assignments = labels
        .into_iter()
        .enumerate()
        .filter(|(i, _)| ((keep_mask >> i) & 1) == 1)
        .map(|(i, label)| (label, ((best_mask >> i) & 1) == 1))
        .collect();
    Some(BoolWitness {
        assignments,
        old_result,
        new_result,
    })
}
