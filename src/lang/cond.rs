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

fn is_zero_arg_ruby_call(node: Node<'_>) -> bool {
    node.kind() == "call"
        && node.child_by_field_name("arguments").is_none()
        && node.child_by_field_name("block").is_none()
        && node.child_by_field_name("receiver").is_some()
        && node.child_by_field_name("method").is_some()
}

fn is_member_chain_node(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "member_expression"
            | "attribute"
            | "field_expression"
            | "selector_expression"
            | "member_access_expression"
            | "nullsafe_member_access_expression"
            | "field_access"
    ) || is_zero_arg_ruby_call(node)
}

fn extract_unary_op<'a>(node: Node<'a>, bytes: &'a [u8]) -> &'a str {
    node.child_by_field_name("operator")
        .map(|o| node_text(o, bytes).trim())
        .or_else(|| {
            let mut cursor = node.walk();
            node.children(&mut cursor)
                .find(|c| !is_comment_kind(c.kind()))
                .map(|o| node_text(o, bytes).trim())
        })
        .unwrap_or("")
}

fn extract_unary_arg<'a>(node: Node<'a>) -> Option<Node<'a>> {
    match node.kind() {
        "unary_op_expression" => node.child_by_field_name("argument"),
        "unary" => node.child_by_field_name("operand"),
        _ => node
            .child_by_field_name("argument")
            .or_else(|| node.child_by_field_name("operand"))
            .or_else(|| node.child_by_field_name("value")),
    }
    .or_else(|| {
        let mut cursor = node.walk();
        node.named_children(&mut cursor)
            .filter(|c| !is_comment_kind(c.kind()))
            .last()
    })
}

fn member_chain_path_depth(node: Node<'_>, bytes: &[u8], depth: usize) -> Option<String> {
    if depth >= super::MAX_AST_DEPTH {
        return None;
    }
    if is_zero_arg_ruby_call(node) {
        let base = node.child_by_field_name("receiver")?;
        let prop = node.child_by_field_name("method")?;
        if !matches!(
            prop.kind(),
            "identifier"
                | "constant"
                | "property_identifier"
                | "field_identifier"
                | "private_property_identifier"
                | "name"
        ) {
            return None;
        }
        let base_unwrapped = unwrap_parens(base);
        let base_path =
            member_chain_path_depth(base_unwrapped, bytes, depth + 1).or_else(|| {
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
        let sep = if between.contains('?') || between.contains("&.") {
            "?."
        } else {
            "."
        };
        return Some(format!("{base_path}{sep}{prop_text}"));
    }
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
        | "nullsafe_member_access_expression"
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
            let base_path =
                member_chain_path_depth(base_unwrapped, bytes, depth + 1).or_else(|| {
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

fn collect_refs_depth(node: Node<'_>, bytes: &[u8], out: &mut Vec<String>, depth: usize) {
    if depth >= super::MAX_AST_DEPTH || is_comment_kind(node.kind()) {
        return;
    }
    if is_member_chain_node(node)
        && let Some(path) = member_chain_path_depth(node, bytes, depth)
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
        collect_refs_depth(child, bytes, out, depth + 1);
    }
}

fn other_expr(node: Node<'_>, bytes: &[u8], depth: usize) -> ConditionExpr {
    let normalized = normalize_ws(node_text(node, bytes));
    let mut refs = Vec::new();
    collect_refs_depth(node, bytes, &mut refs, depth);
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
    parse_condition_expr_depth(node, bytes, 0)
}

fn parse_condition_expr_depth(node: Node<'_>, bytes: &[u8], depth: usize) -> ConditionExpr {
    if depth >= super::MAX_AST_DEPTH {
        return ConditionExpr::Other {
            normalized: normalize_ws(node_text(node, bytes)),
            refs: Vec::new(),
        };
    }
    let n = unwrap_parens(node);
    match n.kind() {
        "not_operator" => {
            if let Some(arg) = n
                .child_by_field_name("argument")
                .or_else(|| first_non_comment_named_child(n))
            {
                ConditionExpr::Not(Box::new(parse_condition_expr_depth(arg, bytes, depth + 1)))
            } else {
                other_expr(n, bytes, depth)
            }
        }
        "unary_expression"
        | "prefix_unary_expression"
        | "unary_operator"
        | "unary_op_expression"
        | "unary" => {
            let op = extract_unary_op(n, bytes);
            if let Some(arg_node) = extract_unary_arg(n) {
                if matches!(op, "!" | "not") {
                    return ConditionExpr::Not(Box::new(parse_condition_expr_depth(
                        arg_node,
                        bytes,
                        depth + 1,
                    )));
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
            other_expr(n, bytes, depth)
        }
        "boolean_operator" => {
            let (Some(op_n), Some(left), Some(right)) = (
                n.child_by_field_name("operator"),
                n.child_by_field_name("left"),
                n.child_by_field_name("right"),
            ) else {
                return other_expr(n, bytes, depth);
            };
            let op = match node_text(op_n, bytes).trim() {
                "and" => LogicalOp::And,
                "or" => LogicalOp::Or,
                _ => return other_expr(n, bytes, depth),
            };
            ConditionExpr::Logical {
                op,
                left: Box::new(parse_condition_expr_depth(left, bytes, depth + 1)),
                right: Box::new(parse_condition_expr_depth(right, bytes, depth + 1)),
            }
        }
        "condition_clause" => {
            if let Some(val) = n
                .child_by_field_name("value")
                .or_else(|| first_non_comment_named_child(n))
            {
                parse_condition_expr_depth(val, bytes, depth + 1)
            } else {
                other_expr(n, bytes, depth)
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
                        left: Box::new(parse_condition_expr_depth(expr_n, bytes, depth + 1)),
                        right: Box::new(ConditionExpr::MemberOrIdent("null".to_string())),
                    }
                } else if pat_txt == "not null" {
                    ConditionExpr::Compare {
                        op: CompareOp::NotEq,
                        left: Box::new(parse_condition_expr_depth(expr_n, bytes, depth + 1)),
                        right: Box::new(ConditionExpr::MemberOrIdent("null".to_string())),
                    }
                } else {
                    other_expr(n, bytes, depth)
                }
            } else {
                other_expr(n, bytes, depth)
            }
        }
        "binary_expression" | "binary" => {
            let (Some(op_n), Some(left), Some(right)) = (
                n.child_by_field_name("operator"),
                n.child_by_field_name("left"),
                n.child_by_field_name("right"),
            ) else {
                return other_expr(n, bytes, depth);
            };
            let op_text = node_text(op_n, bytes).trim();
            match op_text {
                "&&" | "and" => ConditionExpr::Logical {
                    op: LogicalOp::And,
                    left: Box::new(parse_condition_expr_depth(left, bytes, depth + 1)),
                    right: Box::new(parse_condition_expr_depth(right, bytes, depth + 1)),
                },
                "||" | "or" => ConditionExpr::Logical {
                    op: LogicalOp::Or,
                    left: Box::new(parse_condition_expr_depth(left, bytes, depth + 1)),
                    right: Box::new(parse_condition_expr_depth(right, bytes, depth + 1)),
                },
                _ => {
                    if let Some(op) = parse_compare_op(op_text) {
                        ConditionExpr::Compare {
                            op,
                            left: Box::new(parse_condition_expr_depth(left, bytes, depth + 1)),
                            right: Box::new(parse_condition_expr_depth(right, bytes, depth + 1)),
                        }
                    } else {
                        other_expr(n, bytes, depth)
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
                return other_expr(n, bytes, depth);
            }
            let between = bytes
                .get(named[0].end_byte()..named[1].start_byte())
                .and_then(|s| std::str::from_utf8(s).ok())
                .unwrap_or("");
            let op_text = normalize_ws(between);
            if let Some(op) = parse_compare_op(&op_text) {
                ConditionExpr::Compare {
                    op,
                    left: Box::new(parse_condition_expr_depth(named[0], bytes, depth + 1)),
                    right: Box::new(parse_condition_expr_depth(named[1], bytes, depth + 1)),
                }
            } else {
                other_expr(n, bytes, depth)
            }
        }
        "true" => ConditionExpr::Bool(true),
        "false" => ConditionExpr::Bool(false),
        "boolean_literal" | "boolean" => match node_text(n, bytes).trim() {
            "true" => ConditionExpr::Bool(true),
            "false" => ConditionExpr::Bool(false),
            _ => other_expr(n, bytes, depth),
        },
        k if is_number_kind(k) => parse_number(n, bytes),
        "identifier"
        | "property_identifier"
        | "field_identifier"
        | "scoped_identifier"
        | "variable_name"
        | "this"
        | "self" => ConditionExpr::MemberOrIdent(node_text(n, bytes).trim().to_string()),
        _ if is_member_chain_node(n) => {
            if let Some(path) = member_chain_path_depth(n, bytes, depth) {
                ConditionExpr::MemberOrIdent(path)
            } else {
                other_expr(n, bytes, depth)
            }
        }
        _ => other_expr(n, bytes, depth),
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
    find_first_exit_action_depth(cons, bytes, 0)
}

fn find_first_exit_action_depth(cons: Node<'_>, bytes: &[u8], depth: usize) -> Option<String> {
    if depth >= super::MAX_AST_DEPTH {
        return None;
    }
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
            && let Some(found) = find_first_exit_action_depth(child, bytes, depth + 1)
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

fn has_non_comment_following_sibling(node: Node<'_>) -> bool {
    let mut next = node.next_named_sibling();
    while let Some(sib) = next {
        if !is_comment_kind(sib.kind()) {
            return true;
        }
        next = sib.next_named_sibling();
    }
    false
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
        has_trailing_sibling: has_non_comment_following_sibling(if_node),
        expr,
    }
}

fn has_value_coalescing_operand(node: Node<'_>, bytes: &[u8], depth: usize) -> bool {
    if depth >= super::MAX_AST_DEPTH {
        return false;
    }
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
        return has_value_coalescing_operand(left, bytes, depth + 1)
            || has_value_coalescing_operand(right, bytes, depth + 1);
    }
    matches!(
        n.kind(),
        // TS/JS
        "jsx_element"
            | "jsx_self_closing_element"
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
    let is_bare_member_or_ident = match n.kind() {
        "not_operator" | "comparison_operator" | "boolean_operator" | "is_pattern_expression" => {
            false
        }
        "unary_expression"
        | "prefix_unary_expression"
        | "unary_operator"
        | "unary_op_expression"
        | "unary" => {
            if !matches!(extract_unary_op(n, bytes), "!" | "not") {
                return None;
            }
            false
        }
        "binary_expression" | "binary" => {
            let op_n = n.child_by_field_name("operator")?;
            let op_text = node_text(op_n, bytes).trim();
            if !matches!(op_text, "&&" | "||" | "and" | "or") && parse_compare_op(op_text).is_none()
            {
                return None;
            }
            false
        }
        "identifier"
        | "variable_name"
        | "scoped_identifier"
        | "member_expression"
        | "attribute"
        | "field_expression"
        | "selector_expression"
        | "member_access_expression"
        | "nullsafe_member_access_expression"
        | "field_access" => true,
        _ if is_zero_arg_ruby_call(n) => true,
        _ => return None,
    };
    let expr = parse_condition_expr(expr_node, bytes);
    if is_bare_member_or_ident {
        if !matches!(expr, ConditionExpr::MemberOrIdent(_)) {
            return None;
        }
    } else {
        if !matches!(
            expr,
            ConditionExpr::Logical { .. } | ConditionExpr::Compare { .. } | ConditionExpr::Not(_)
        ) {
            return None;
        }
        if matches!(expr, ConditionExpr::Logical { .. })
            && has_value_coalescing_operand(expr_node, bytes, 0)
        {
            return None;
        }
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
        has_trailing_sibling: false,
        expr,
    })
}

pub fn extract_predicate_return_info(
    stmt_node: Node<'_>,
    expr_node: Node<'_>,
    bytes: &[u8],
) -> Option<ConditionInfo> {
    if let Some(info) = extract_return_condition_info(stmt_node, expr_node, bytes) {
        return Some(info);
    }
    let n = unwrap_parens(expr_node);
    if !matches!(
        n.kind(),
        "identifier"
            | "variable_name"
            | "scoped_identifier"
            | "member_expression"
            | "optional_chain"
            | "call_expression"
            | "call"
            | "subscript_expression"
            | "subscript"
            | "index_expression"
            | "element_access_expression"
            | "non_null_expression"
            | "attribute"
            | "field_expression"
            | "selector_expression"
            | "member_access_expression"
            | "member_call_expression"
            | "nullsafe_member_access_expression"
            | "nullsafe_member_call_expression"
            | "field_access"
            | "method_invocation"
            | "invocation_expression"
    ) {
        return None;
    }
    let expr = parse_condition_expr(expr_node, bytes);
    if !matches!(
        expr,
        ConditionExpr::MemberOrIdent(_) | ConditionExpr::Other { .. }
    ) {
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
        has_trailing_sibling: false,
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
    to_nnf_depth(expr, false, 0)
}

fn to_nnf_depth(expr: &ConditionExpr, preserve_double_neg: bool, depth: usize) -> ConditionExpr {
    if depth >= super::MAX_AST_DEPTH {
        return expr.clone();
    }
    match expr {
        ConditionExpr::Not(inner) => match inner.as_ref() {
            ConditionExpr::Not(x) if !preserve_double_neg => {
                to_nnf_depth(x, preserve_double_neg, depth + 1)
            }
            ConditionExpr::Not(x) => ConditionExpr::Not(Box::new(ConditionExpr::Not(Box::new(
                to_nnf_depth(x, preserve_double_neg, depth + 1),
            )))),
            ConditionExpr::Bool(b) => ConditionExpr::Bool(!b),
            ConditionExpr::Logical { op, left, right } => {
                let flipped = match op {
                    LogicalOp::And => LogicalOp::Or,
                    LogicalOp::Or => LogicalOp::And,
                };
                ConditionExpr::Logical {
                    op: flipped,
                    left: Box::new(to_nnf_depth(
                        &ConditionExpr::Not(left.clone()),
                        preserve_double_neg,
                        depth + 1,
                    )),
                    right: Box::new(to_nnf_depth(
                        &ConditionExpr::Not(right.clone()),
                        preserve_double_neg,
                        depth + 1,
                    )),
                }
            }
            ConditionExpr::Compare { op, left, right } => ConditionExpr::Compare {
                op: strict_complement(*op),
                left: Box::new(to_nnf_depth(left, preserve_double_neg, depth + 1)),
                right: Box::new(to_nnf_depth(right, preserve_double_neg, depth + 1)),
            },
            other => ConditionExpr::Not(Box::new(to_nnf_depth(
                other,
                preserve_double_neg,
                depth + 1,
            ))),
        },
        ConditionExpr::Logical { op, left, right } => ConditionExpr::Logical {
            op: *op,
            left: Box::new(to_nnf_depth(left, preserve_double_neg, depth + 1)),
            right: Box::new(to_nnf_depth(right, preserve_double_neg, depth + 1)),
        },
        ConditionExpr::Compare { op, left, right } => ConditionExpr::Compare {
            op: *op,
            left: Box::new(to_nnf_depth(left, preserve_double_neg, depth + 1)),
            right: Box::new(to_nnf_depth(right, preserve_double_neg, depth + 1)),
        },
        leaf => leaf.clone(),
    }
}

fn eq_nnf(a: &ConditionExpr, b: &ConditionExpr) -> bool {
    eq_nnf_depth(a, b, 0)
}

fn eq_nnf_depth(a: &ConditionExpr, b: &ConditionExpr, depth: usize) -> bool {
    if depth >= super::MAX_AST_DEPTH {
        return false;
    }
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
            (*oa == *ob && eq_nnf_depth(la, lb, depth + 1) && eq_nnf_depth(ra, rb, depth + 1))
                || (swap_op_opt(*oa) == Some(*ob)
                    && eq_nnf_depth(la, rb, depth + 1)
                    && eq_nnf_depth(ra, lb, depth + 1))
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
        ) => *oa == *ob && eq_nnf_depth(la, lb, depth + 1) && eq_nnf_depth(ra, rb, depth + 1),
        (ConditionExpr::Not(x), ConditionExpr::Not(y)) => eq_nnf_depth(x, y, depth + 1),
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

/// Checks condition equivalence while preserving double negation (`!!x` vs `x`)
/// for JSX render conditions (`action == "render"`), where `0 && <X />` renders `0`
/// whereas `!!0 && <X />` renders nothing.
pub fn are_conditions_equivalent(old: &ConditionInfo, new: &ConditionInfo) -> bool {
    if old.action == "render" || new.action == "render" {
        let o = to_nnf_depth(&old.expr, true, 0);
        let n = to_nnf_depth(&new.expr, true, 0);
        return eq_nnf_depth(&o, &n, 0)
            || is_strictness_equivalent_nnf_depth(&o, &n, 0)
            || is_int_boundary_equivalent_nnf_depth(&o, &n, 0);
    }
    are_logically_equivalent(&old.expr, &new.expr)
        || is_strictness_equivalent(&old.expr, &new.expr)
        || is_int_boundary_equivalent(&old.expr, &new.expr)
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
        swap_op_opt(ob)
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
    let swapped = swap_op_opt(oa).is_some_and(|so| {
        ops_strictness_compat(so, ob, la, ra, lb, rb)
            && ((eq_nnf(la, rb) && flipped(ra, lb)) || (eq_nnf(ra, lb) && flipped(la, rb)))
    });
    same_dir || swapped
}

fn detect_exact_inversion_nnf(
    o: &ConditionExpr,
    n: &ConditionExpr,
    depth: usize,
) -> Option<InversionKind> {
    if depth >= super::MAX_AST_DEPTH {
        return None;
    }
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
                return detect_exact_inversion_nnf(ra, rb, depth + 1);
            }
            if is_strictness_equivalent_nnf(ra, rb) {
                return detect_exact_inversion_nnf(la, lb, depth + 1);
            }
            if let Some(kind) = detect_partial_negation_reorder_nnf(*oa, o, n) {
                return Some(kind);
            }
        }
    }

    None
}

fn flatten_logical_atoms<'a>(
    expr: &'a ConditionExpr,
    op: LogicalOp,
    out: &mut Vec<&'a ConditionExpr>,
    depth: usize,
) {
    if depth >= super::MAX_AST_DEPTH {
        out.push(expr);
        return;
    }
    if let ConditionExpr::Logical {
        op: child_op,
        left,
        right,
    } = expr
        && *child_op == op
    {
        flatten_logical_atoms(left, op, out, depth + 1);
        flatten_logical_atoms(right, op, out, depth + 1);
    } else {
        out.push(expr);
    }
}

/// Detects partial/total atom negation combined with operand reordering when the
/// top-level NNF logical operator matches and the atom multiset matches modulo
/// polarity (e.g. `!(a && b)` -> `!b || a`, `a && b` -> `!b && a`).
/// Returns `None` for pure reorder / De Morgan equivalences (`flipped == 0`).
fn detect_partial_negation_reorder_nnf(
    op: LogicalOp,
    o: &ConditionExpr,
    n: &ConditionExpr,
) -> Option<InversionKind> {
    let mut old_atoms = Vec::new();
    let mut new_atoms = Vec::new();
    flatten_logical_atoms(o, op, &mut old_atoms, 0);
    flatten_logical_atoms(n, op, &mut new_atoms, 0);
    if old_atoms.len() != new_atoms.len() || old_atoms.len() < 2 || old_atoms.len() > 64 {
        return None;
    }

    let mut old_used = vec![false; old_atoms.len()];
    let mut new_used = vec![false; new_atoms.len()];

    // Match identical-polarity atoms first so duplicates like `a && !a` -> `!a && a`
    // are recognized as pure reorders (`flipped == 0`).
    for (oi, oa) in old_atoms.iter().enumerate() {
        for (ni, na) in new_atoms.iter().enumerate() {
            if !new_used[ni] && is_strictness_equivalent_nnf(oa, na) {
                old_used[oi] = true;
                new_used[ni] = true;
                break;
            }
        }
    }

    let mut flipped_pairs: Vec<(&ConditionExpr, &ConditionExpr)> = Vec::new();
    for (oi, oa) in old_atoms.iter().enumerate() {
        if old_used[oi] {
            continue;
        }
        let neg_oa = to_nnf(&ConditionExpr::Not(Box::new((*oa).clone())));
        let mut matched = false;
        for (ni, na) in new_atoms.iter().enumerate() {
            if !new_used[ni] && is_strictness_equivalent_nnf(&neg_oa, na) {
                old_used[oi] = true;
                new_used[ni] = true;
                flipped_pairs.push((oa, na));
                matched = true;
                break;
            }
        }
        if !matched {
            return None;
        }
    }

    if flipped_pairs.is_empty() {
        return None;
    }
    if let [(first, second)] = flipped_pairs.as_slice()
        && let (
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
        ) = (*first, *second)
        && effective_compare_op_strictness(la, ra, *ob, lb, rb)
            .is_some_and(|eff_ob| eq_class(eff_ob) == eq_class(strict_complement(*oa)))
    {
        return Some(InversionKind::ComparisonFlipped);
    }
    Some(InversionKind::NegationToggled)
}

fn detect_literal_changing_range_inversion_nnf(
    o: &ConditionExpr,
    n: &ConditionExpr,
    depth: usize,
) -> Option<InversionKind> {
    if depth >= super::MAX_AST_DEPTH {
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
            detect_literal_changing_range_inversion_nnf(x, y, depth + 1)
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
                detect_literal_changing_range_inversion_nnf(ra, rb, depth + 1)
            } else if is_strictness_equivalent_nnf(ra, rb) {
                detect_literal_changing_range_inversion_nnf(la, lb, depth + 1)
            } else {
                None
            }
        }
        _ => None,
    }
}

pub fn detect_exact_inversion(old: &ConditionExpr, new: &ConditionExpr) -> Option<InversionKind> {
    detect_exact_inversion_nnf(&to_nnf(old), &to_nnf(new), 0)
}

pub fn detect_literal_changing_range_inversion(
    old: &ConditionExpr,
    new: &ConditionExpr,
) -> Option<InversionKind> {
    detect_literal_changing_range_inversion_nnf(&to_nnf(old), &to_nnf(new), 0)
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
    fn walk<'a>(e: &'a ConditionExpr, out: &mut HashSet<&'a str>, depth: usize) {
        if depth >= super::MAX_AST_DEPTH {
            return;
        }
        match e {
            ConditionExpr::Not(inner) => walk(inner, out, depth + 1),
            ConditionExpr::Logical { left, right, .. }
            | ConditionExpr::Compare { left, right, .. } => {
                walk(left, out, depth + 1);
                walk(right, out, depth + 1);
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
    walk(expr, &mut out, 0);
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
            matches!(s.as_str(), "null" | "undefined" | "None" | "nil" | "void 0")
        }
        ConditionExpr::Other { normalized, .. } => {
            matches!(
                normalized.as_str(),
                "null" | "undefined" | "None" | "nil" | "void 0"
            )
        }
        _ => false,
    }
}

fn is_loosening(oa: CompareOp, ob: CompareOp) -> bool {
    matches!(
        (oa, ob),
        (CompareOp::StrictEq, CompareOp::Eq) | (CompareOp::StrictNotEq, CompareOp::NotEq)
    )
}

fn is_non_coercing_string_literal(e: &ConditionExpr) -> bool {
    let ConditionExpr::Other { normalized, refs } = e else {
        return false;
    };
    if !refs.is_empty() {
        return false;
    }
    let s = normalized.as_str();
    let Some(inner) = s
        .strip_prefix('\'')
        .and_then(|r| r.strip_suffix('\''))
        .or_else(|| s.strip_prefix('"').and_then(|r| r.strip_suffix('"')))
        .or_else(|| s.strip_prefix('`').and_then(|r| r.strip_suffix('`')))
    else {
        return false;
    };
    !inner.trim().is_empty() && !inner.contains("${") && parse_numeric(inner).is_none()
}

fn can_coerce_in_loose_eq(e: &ConditionExpr) -> bool {
    match e {
        ConditionExpr::Other { .. } => !is_non_coercing_string_literal(e),
        _ => true,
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
    if is_nullish_expr(la) || is_nullish_expr(ra) || is_nullish_expr(lb) || is_nullish_expr(rb) {
        return false;
    }
    if is_loosening(oa, ob)
        && (can_coerce_in_loose_eq(la)
            || can_coerce_in_loose_eq(ra)
            || can_coerce_in_loose_eq(lb)
            || can_coerce_in_loose_eq(rb))
    {
        return false;
    }
    true
}

fn has_strictness_loosening_nnf(a: &ConditionExpr, b: &ConditionExpr, depth: usize) -> bool {
    if depth >= super::MAX_AST_DEPTH {
        return false;
    }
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
            !is_nullish_expr(la)
                && !is_nullish_expr(ra)
                && !is_nullish_expr(lb)
                && !is_nullish_expr(rb)
                && (can_coerce_in_loose_eq(la)
                    || can_coerce_in_loose_eq(ra)
                    || can_coerce_in_loose_eq(lb)
                    || can_coerce_in_loose_eq(rb))
                && ((is_loosening(*oa, *ob)
                    && eq_nnf_depth(la, lb, depth + 1)
                    && eq_nnf_depth(ra, rb, depth + 1))
                    || (swap_op_opt(*oa).is_some_and(|so| is_loosening(so, *ob))
                        && eq_nnf_depth(la, rb, depth + 1)
                        && eq_nnf_depth(ra, lb, depth + 1)))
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
            let check_pair = |x1, y1, x2, y2| {
                let l_eq = eq_nnf_depth(x1, y1, depth + 1);
                let l_loose = has_strictness_loosening_nnf(x1, y1, depth + 1);
                let r_eq = eq_nnf_depth(x2, y2, depth + 1);
                let r_loose = has_strictness_loosening_nnf(x2, y2, depth + 1);
                (l_loose && (r_eq || r_loose)) || (r_loose && (l_eq || l_loose))
            };
            check_pair(la, lb, ra, rb) || check_pair(la, rb, ra, lb)
        }
        (ConditionExpr::Not(x), ConditionExpr::Not(y)) => {
            has_strictness_loosening_nnf(x, y, depth + 1)
        }
        _ => false,
    }
}

fn is_strictness_equivalent_nnf(a: &ConditionExpr, b: &ConditionExpr) -> bool {
    is_strictness_equivalent_nnf_depth(a, b, 0)
}

fn is_strictness_equivalent_nnf_depth(a: &ConditionExpr, b: &ConditionExpr, depth: usize) -> bool {
    if depth >= super::MAX_AST_DEPTH {
        return false;
    }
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
                && is_strictness_equivalent_nnf_depth(la, lb, depth + 1)
                && is_strictness_equivalent_nnf_depth(ra, rb, depth + 1))
                || (swap_op_opt(*oa)
                    .is_some_and(|so| ops_strictness_compat(so, *ob, la, ra, lb, rb))
                    && is_strictness_equivalent_nnf_depth(la, rb, depth + 1)
                    && is_strictness_equivalent_nnf_depth(ra, lb, depth + 1))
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
                && is_strictness_equivalent_nnf_depth(la, lb, depth + 1)
                && is_strictness_equivalent_nnf_depth(ra, rb, depth + 1)
        }
        (ConditionExpr::Not(x), ConditionExpr::Not(y)) => {
            is_strictness_equivalent_nnf_depth(x, y, depth + 1)
        }
        _ => eq_nnf_depth(a, b, depth),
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
            Some((right, swap_op_opt(op)?, raw.as_str(), parse_int_i128(raw)?))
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

fn is_int_boundary_equivalent_nnf_depth(
    a: &ConditionExpr,
    b: &ConditionExpr,
    depth: usize,
) -> bool {
    if depth >= super::MAX_AST_DEPTH {
        return false;
    }
    if is_int_boundary_pair_nnf(a, b) {
        return true;
    }
    match (a, b) {
        (ConditionExpr::Not(x), ConditionExpr::Not(y)) => {
            is_int_boundary_equivalent_nnf_depth(x, y, depth + 1)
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
            let l_int = is_int_boundary_equivalent_nnf_depth(la, lb, depth + 1);
            let r_int = is_int_boundary_equivalent_nnf_depth(ra, rb, depth + 1);
            let l_eq = l_int || is_strictness_equivalent_nnf(la, lb);
            let r_eq = r_int || is_strictness_equivalent_nnf(ra, rb);
            (l_int && r_eq) || (l_eq && r_int)
        }
        _ => false,
    }
}

pub fn is_int_boundary_equivalent(a: &ConditionExpr, b: &ConditionExpr) -> bool {
    is_int_boundary_equivalent_nnf_depth(&to_nnf(a), &to_nnf(b), 0)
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
            Some((right, swap_op_opt(op)?, raw.as_str(), parse_numeric(raw)?))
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

fn detect_threshold_change_nnf(
    o: &ConditionExpr,
    n: &ConditionExpr,
    depth: usize,
) -> Option<ThresholdDelta> {
    if depth >= super::MAX_AST_DEPTH {
        return None;
    }
    if is_strictness_equivalent_nnf(o, n) || is_int_boundary_equivalent_nnf_depth(o, n, 0) {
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
            let (lhs, rhs, old_op, new_op) =
                if eq_nnf(la, lb) && eq_nnf(ra, rb) && is_inclusivity_tweak(*oa, *ob) {
                    (la, ra, *oa, *ob)
                } else if let Some(swapped_ob) = swap_op_opt(*ob)
                    && eq_nnf(la, rb)
                    && eq_nnf(ra, lb)
                    && is_inclusivity_tweak(*oa, swapped_ob)
                {
                    (la, ra, *oa, swapped_ob)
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
        (ConditionExpr::Not(x), ConditionExpr::Not(y)) => {
            detect_threshold_change_nnf(x, y, depth + 1)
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
            if is_strictness_equivalent_nnf(la, lb)
                || is_int_boundary_equivalent_nnf_depth(la, lb, 0)
            {
                detect_threshold_change_nnf(ra, rb, depth + 1)
            } else if is_strictness_equivalent_nnf(ra, rb)
                || is_int_boundary_equivalent_nnf_depth(ra, rb, 0)
            {
                detect_threshold_change_nnf(la, lb, depth + 1)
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
    detect_threshold_change_nnf(&to_nnf(old), &to_nnf(new), 0)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplacementDelta {
    pub old_refs: Vec<String>,
    pub new_refs: Vec<String>,
}

fn same_skeleton_nnf(a: &ConditionExpr, b: &ConditionExpr, depth: usize) -> bool {
    if depth >= super::MAX_AST_DEPTH {
        return false;
    }
    match (a, b) {
        (ConditionExpr::Not(x), ConditionExpr::Not(y)) => same_skeleton_nnf(x, y, depth + 1),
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
                && same_skeleton_nnf(la, lb, depth + 1)
                && same_skeleton_nnf(ra, rb, depth + 1)
        }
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
                && same_skeleton_nnf(la, lb, depth + 1)
                && same_skeleton_nnf(ra, rb, depth + 1))
                || (swap_op_opt(*oa).is_some_and(|so| eq_class(so) == eq_class(*ob))
                    && same_skeleton_nnf(la, rb, depth + 1)
                    && same_skeleton_nnf(ra, lb, depth + 1))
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
    same_skeleton_nnf(&to_nnf(a), &to_nnf(b), 0)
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
    if let (
        ConditionExpr::Compare {
            op: oa @ (CompareOp::In | CompareOp::NotIn),
            left: la,
            right: ra,
        },
        ConditionExpr::Compare {
            op: ob,
            left: lb,
            right: rb,
        },
    ) = (&old.expr, &new.expr)
        && oa == ob
        && eq_nnf(la, rb)
        && eq_nnf(ra, lb)
        && !eq_nnf(la, ra)
    {
        return Some(ReplacementDelta {
            old_refs: vec![old.raw.clone()],
            new_refs: vec![new.raw.clone()],
        });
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
        // Catch strict-to-loose equality loosening (`===` -> `==`, `!==` -> `!=`) on coercible operands,
        // including inside compound logical expressions (e.g. `ok && a === 0` -> `ok && a == 0`).
        if has_strictness_loosening_nnf(&to_nnf(&old.expr), &to_nnf(&new.expr), 0) {
            return Some(ReplacementDelta {
                old_refs: vec![old.raw.clone()],
                new_refs: vec![new.raw.clone()],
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

fn has_logical_or_not(expr: &ConditionExpr, depth: usize) -> bool {
    if depth >= super::MAX_AST_DEPTH {
        return false;
    }
    match expr {
        ConditionExpr::Logical { .. } | ConditionExpr::Not(_) => true,
        ConditionExpr::Compare { left, right, .. } => {
            has_logical_or_not(left, depth + 1) || has_logical_or_not(right, depth + 1)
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
    // Float NaN breaks ordered complements (NaN makes both `x > 5` and `x <= 5` false).
    if is_range_op(oa) {
        let is_int_safe = |e: &ConditionExpr| {
            is_integer_domain_expr(e) || matches!(e, ConditionExpr::Number { is_int: true, .. })
        };
        if !(is_int_safe(la) && is_int_safe(ra)) {
            return false;
        }
    }
    let comp = strict_complement(oa);
    let same_dir = comp == ob && eq_nnf(la, lb) && eq_nnf(ra, rb);
    let swapped = swap_op_opt(comp) == Some(ob) && eq_nnf(la, rb) && eq_nnf(ra, lb);
    same_dir || swapped
}

/// Returns a concrete distinguishing boundary assignment (e.g. `"x = 10"`) when
/// a single ordered comparison flips inclusivity (`<` <-> `<=` or `>` <-> `>=`)
/// on the same expression and numeric literal.
pub fn find_boundary_witness(old: &ConditionExpr, new: &ConditionExpr) -> Option<String> {
    let o = to_nnf(old);
    let n = to_nnf(new);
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
    ) = (&o, &n)
    else {
        return None;
    };
    let (lhs_a, oa_c, raw_a, val_a) = canon_num_compare(*oa, la, ra)?;
    let (lhs_b, ob_c, _, val_b) = canon_num_compare(*ob, lb, rb)?;
    if !eq_nnf(lhs_a, lhs_b) || val_a != val_b || !is_inclusivity_tweak(oa_c, ob_c) {
        return None;
    }
    let label = expr_ident_label(lhs_a);
    (!label.is_empty()).then(|| format!("{label} = {raw_a}"))
}

fn is_member_prefix(prefix: &str, path: &str) -> bool {
    path.strip_prefix(prefix).is_some_and(|rest| {
        rest.starts_with('.') || rest.starts_with("?.") || rest.starts_with('[')
    })
}

fn root_receiver(r: &str) -> &str {
    let root = split_root_suffix(r).0;
    root.split('[').next().unwrap_or(root)
}

fn atom_has_other_or_subscript(expr: &ConditionExpr, label: &str) -> bool {
    if label.contains('[') {
        return true;
    }
    matches!(expr, ConditionExpr::Other { .. })
        || matches!(
            expr,
            ConditionExpr::Compare { left, right, .. }
                if matches!(left.as_ref(), ConditionExpr::Other { refs, .. } if !refs.is_empty())
                    || matches!(right.as_ref(), ConditionExpr::Other { refs, .. } if !refs.is_empty())
        )
}

fn is_valid_witness_mask(mask: u64, prefix_deps: &[(usize, usize)]) -> bool {
    prefix_deps
        .iter()
        .all(|&(i, j)| !((((mask >> i) & 1) == 0) && (((mask >> j) & 1) == 1)))
}

fn format_witness_subexpr(expr: &ConditionExpr, depth: usize) -> Option<String> {
    if depth >= super::MAX_AST_DEPTH {
        return None;
    }
    match expr {
        ConditionExpr::MemberOrIdent(s) => (!s.contains('\n')).then(|| s.clone()),
        ConditionExpr::Number { raw, .. } => Some(raw.clone()),
        ConditionExpr::Bool(b) => Some(b.to_string()),
        ConditionExpr::Other { normalized, .. } => (!normalized.contains('\n')
            && normalized.chars().count() <= MAX_WITNESS_ATOM_CHARS)
            .then(|| normalized.clone()),
        ConditionExpr::Compare { op, left, right } => {
            let l = format_witness_subexpr(left, depth + 1)?;
            let r = format_witness_subexpr(right, depth + 1)?;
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
        ConditionExpr::Other { normalized, .. } => (!normalized.contains('\n')
            && normalized.chars().count() <= MAX_WITNESS_ATOM_CHARS)
            .then(|| normalized.clone()),
        ConditionExpr::Compare { .. } => format_witness_subexpr(expr, 0),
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
    depth: usize,
) -> Option<()> {
    if depth >= super::MAX_AST_DEPTH {
        return None;
    }
    match expr {
        ConditionExpr::Bool(_) => Some(()),
        ConditionExpr::Not(inner) => collect_witness_atoms(inner, atoms, labels, depth + 1),
        ConditionExpr::Logical { left, right, .. } => {
            collect_witness_atoms(left, atoms, labels, depth + 1)?;
            collect_witness_atoms(right, atoms, labels, depth + 1)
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

fn eval_witness_bool(
    expr: &ConditionExpr,
    atoms: &[ConditionExpr],
    mask: u64,
    depth: usize,
) -> Option<bool> {
    if depth >= super::MAX_AST_DEPTH {
        return None;
    }
    match expr {
        ConditionExpr::Bool(b) => Some(*b),
        ConditionExpr::Not(inner) => eval_witness_bool(inner, atoms, mask, depth + 1).map(|v| !v),
        ConditionExpr::Logical { op, left, right } => {
            let l = eval_witness_bool(left, atoms, mask, depth + 1)?;
            let r = eval_witness_bool(right, atoms, mask, depth + 1)?;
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
    prefix_deps: &[(usize, usize)],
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
            if (cand & keep) != fixed_bits || !is_valid_witness_mask(cand, prefix_deps) {
                return true;
            }
            eval_witness_bool(old, atoms, cand, 0) == Some(target_old)
                && eval_witness_bool(new, atoms, cand, 0) == Some(target_new)
        });
        if all_match {
            best_keep = keep;
            best_size = size;
        }
    }
    best_keep
}

pub fn find_boolean_witness(old: &ConditionExpr, new: &ConditionExpr) -> Option<BoolWitness> {
    if !has_logical_or_not(old, 0) && !has_logical_or_not(new, 0) {
        return None;
    }
    let mut atoms = Vec::new();
    let mut labels = Vec::new();
    collect_witness_atoms(old, &mut atoms, &mut labels, 0)?;
    collect_witness_atoms(new, &mut atoms, &mut labels, 0)?;
    if atoms.is_empty() || atoms.len() > MAX_WITNESS_ATOMS {
        return None;
    }
    // Reject conflicting atom pairs sharing refs (e.g. x > 0 and x < 0, or user && user !== null),
    // or pairs sharing a root receiver when at least one is `Other` or subscripted (`[`).
    for (i, atom_i) in atoms.iter().enumerate() {
        let refs_i = expr_refs(atom_i);
        let roots_i: HashSet<&str> = refs_i
            .iter()
            .map(|r| root_receiver(r))
            .filter(|r| !r.is_empty())
            .collect();
        let other_or_sub_i = atom_has_other_or_subscript(atom_i, &labels[i]);
        for (j, atom_j) in atoms.iter().enumerate().skip(i + 1) {
            let refs_j = expr_refs(atom_j);
            let conflicts = match (atom_i, atom_j) {
                (ConditionExpr::Compare { .. }, ConditionExpr::Compare { .. }) => true,
                (ConditionExpr::MemberOrIdent(_), ConditionExpr::Compare { left, right, .. })
                | (ConditionExpr::Compare { left, right, .. }, ConditionExpr::MemberOrIdent(_)) => {
                    is_nullish_expr(left) || is_nullish_expr(right)
                }
                _ => false,
            };
            if conflicts && !refs_i.is_disjoint(&refs_j) {
                return None;
            }
            if (other_or_sub_i || atom_has_other_or_subscript(atom_j, &labels[j]))
                && refs_j.iter().any(|r| {
                    let root = root_receiver(r);
                    !root.is_empty() && roots_i.contains(root)
                })
            {
                return None;
            }
        }
    }
    // Record (prefix, member) pairs so masks with prefix=false and member=true are rejected.
    let mut prefix_deps: Vec<(usize, usize)> = Vec::new();
    for (i, atom_i) in atoms.iter().enumerate() {
        let ConditionExpr::MemberOrIdent(pi) = atom_i else {
            continue;
        };
        for (j, atom_j) in atoms.iter().enumerate() {
            if i == j {
                continue;
            }
            let dep = match atom_j {
                ConditionExpr::MemberOrIdent(pj) => is_member_prefix(pi, pj),
                ConditionExpr::Compare { .. } => {
                    expr_refs(atom_j).iter().any(|r| is_member_prefix(pi, r))
                }
                _ => false,
            };
            if dep {
                prefix_deps.push((i, j));
            }
        }
    }
    let n = atoms.len();
    type WitnessRank = (bool, usize, Vec<bool>);
    let mut best: Option<(WitnessRank, u64, bool, bool)> = None;
    for mask in 0..(1u64 << n) {
        if !is_valid_witness_mask(mask, &prefix_deps) {
            continue;
        }
        let old_res = eval_witness_bool(old, &atoms, mask, 0)?;
        let new_res = eval_witness_bool(new, &atoms, mask, 0)?;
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
        prune_dont_care_keep_mask(
            old,
            new,
            &atoms,
            &prefix_deps,
            best_mask,
            old_result,
            new_result,
        )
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
