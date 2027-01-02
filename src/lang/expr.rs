use std::collections::HashSet;

use tree_sitter::Node;

use crate::ir::{ArithOp, ArithOpInfo, ArithTree, ExprSlot, SelectionInfo, SelectionKind};
use crate::lang::{first_non_comment_named_child, is_comment_kind, node_text, normalize_ws};

const MAX_STMT_CHARS: usize = 180;

const DOMAIN_ARITH_WORDS: &[&str] = &[
    "price",
    "prices",
    "cost",
    "costs",
    "discount",
    "discounts",
    "total",
    "totals",
    "subtotal",
    "tax",
    "taxes",
    "fee",
    "fees",
    "profit",
    "profits",
    "margin",
    "revenue",
    "balance",
    "amount",
    "amounts",
    "credit",
    "debit",
    "refund",
    "payout",
    "salary",
    "wage",
    "rate",
    "rates",
    "interest",
    "commission",
    "limit",
    "limits",
    "quota",
    "budget",
    "cap",
    "caps",
    "count",
    "counter",
    "offset",
    "remaining",
    "delta",
    "score",
    "weight",
    "qty",
    "quantity",
    "timeout",
    "ttl",
    "retry",
    "retries",
    "size",
    "len",
    "length",
    "min",
    "max",
    "avg",
    "sum",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArithChange {
    pub old: ArithOpInfo,
    pub new: ArithOpInfo,
    pub operand_swapped: bool,
    pub regrouped: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectionChange {
    pub old: SelectionInfo,
    pub new: SelectionInfo,
}

/// Splits `text` on camelCase, snake_case, and non-alphanumeric boundaries and
/// checks whether any whole lowercase token appears in `words`.
pub fn has_any_word(text: &str, words: &[&str]) -> bool {
    let chars: Vec<char> = text.chars().collect();
    let mut word = String::new();
    let mut found = false;
    let mut flush = |w: &mut String| {
        if !w.is_empty() && words.contains(&w.as_str()) {
            found = true;
        }
        w.clear();
    };
    for (i, &ch) in chars.iter().enumerate() {
        if !ch.is_ascii_alphanumeric() {
            flush(&mut word);
            continue;
        }
        if ch.is_ascii_uppercase() && i > 0 {
            let prev = chars[i - 1];
            let next_lower = chars.get(i + 1).is_some_and(|c| c.is_ascii_lowercase());
            if prev.is_ascii_lowercase()
                || prev.is_ascii_digit()
                || (prev.is_ascii_uppercase() && next_lower)
            {
                flush(&mut word);
            }
        }
        word.push(ch.to_ascii_lowercase());
    }
    flush(&mut word);
    found
}

pub fn has_domain_arith_word(text: &str) -> bool {
    has_any_word(text, DOMAIN_ARITH_WORDS)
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

fn unwrap_rust_expr<'a>(mut node: Node<'a>) -> Node<'a> {
    loop {
        match node.kind() {
            "parenthesized_expression" => {
                let Some(inner) = first_non_comment_named_child(node) else {
                    break;
                };
                node = inner;
            }
            "type_cast_expression" => {
                let Some(inner) = node
                    .child_by_field_name("value")
                    .or_else(|| first_non_comment_named_child(node))
                else {
                    break;
                };
                node = inner;
            }
            "reference_expression" => {
                let Some(inner) = node
                    .child_by_field_name("value")
                    .or_else(|| first_non_comment_named_child(node))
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

fn strip_outer_parens(s: &str) -> &str {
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

fn collect_comment_ranges(node: Node<'_>, out: &mut Vec<(usize, usize)>) {
    if is_comment_kind(node.kind()) {
        out.push((node.start_byte(), node.end_byte()));
        return;
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_comment_ranges(child, out);
    }
}

pub(crate) fn comment_free_text(node: Node<'_>, bytes: &[u8]) -> String {
    let raw = node_text(node, bytes);
    if !raw.contains("//") && !raw.contains("/*") && !raw.contains('#') {
        return normalize_ws(raw);
    }
    let mut ranges = Vec::new();
    collect_comment_ranges(node, &mut ranges);
    if ranges.is_empty() {
        return normalize_ws(raw);
    }
    ranges.sort_by_key(|&(s, e)| (s, e));
    let start = node.start_byte();
    let end = node.end_byte();
    let mut buf = String::with_capacity(end.saturating_sub(start));
    let mut pos = start;
    for (cs, ce) in ranges {
        if cs > pos
            && let Some(slice) = bytes.get(pos..cs)
        {
            buf.push_str(std::str::from_utf8(slice).unwrap_or(""));
            buf.push(' ');
        }
        pos = pos.max(ce);
    }
    if pos < end
        && let Some(slice) = bytes.get(pos..end)
    {
        buf.push_str(std::str::from_utf8(slice).unwrap_or(""));
    }
    normalize_ws(&buf)
}

fn norm_expr_text(node: Node<'_>, bytes: &[u8]) -> String {
    let raw = comment_free_text(node, bytes);
    strip_outer_parens(&raw).to_string()
}

fn truncate_chars_owned(s: String, max: usize) -> String {
    if s.len() <= max || s.chars().count() <= max {
        s
    } else {
        let mut out: String = s.chars().take(max.saturating_sub(3)).collect();
        out.push_str("...");
        out
    }
}

fn is_string_like_kind(kind: &str) -> bool {
    matches!(
        kind,
        "string"
            | "template_string"
            | "string_literal"
            | "raw_string_literal"
            | "interpreted_string_literal"
            | "concatenated_string"
            | "encapsed_string"
            | "heredoc"
            | "nowdoc"
            | "verbatim_string_literal"
            | "interpolated_string_expression"
    )
}

fn call_positional_args_opt<'a>(args_node: Option<Node<'a>>) -> Vec<Node<'a>> {
    match args_node {
        Some(a) => call_positional_args(a),
        None => Vec::new(),
    }
}

fn extract_call_info<'a>(node: Node<'a>) -> Option<(Node<'a>, Option<Node<'a>>)> {
    match node.kind() {
        "call_expression" | "invocation_expression" => {
            let func = node.child_by_field_name("function")?;
            let args = node.child_by_field_name("arguments")?;
            Some((func, Some(args)))
        }
        "call" => {
            if let Some(func) = node.child_by_field_name("function") {
                let args = node.child_by_field_name("arguments")?;
                return Some((func, Some(args)));
            }
            if node.child_by_field_name("receiver").is_some()
                && node.child_by_field_name("method").is_some()
            {
                return Some((node, node.child_by_field_name("arguments")));
            }
            if let (Some(method), Some(args)) = (
                node.child_by_field_name("method"),
                node.child_by_field_name("arguments"),
            ) {
                return Some((method, Some(args)));
            }
            None
        }
        "method_invocation" | "member_call_expression" | "nullsafe_member_call_expression" => {
            node.child_by_field_name("object")?;
            node.child_by_field_name("name")?;
            Some((node, node.child_by_field_name("arguments")))
        }
        _ => None,
    }
}

fn member_parts<'a, 'b>(node: Node<'a>, bytes: &'b [u8]) -> Option<(Node<'a>, &'b str)> {
    let n = unwrap_parens(node);
    let (obj, prop) = match n.kind() {
        "member_expression"
        | "attribute"
        | "field_expression"
        | "selector_expression"
        | "field_access"
        | "member_access_expression"
        | "nullsafe_member_access_expression" => {
            let obj = n
                .child_by_field_name("object")
                .or_else(|| n.child_by_field_name("value"))
                .or_else(|| n.child_by_field_name("operand"))
                .or_else(|| n.child_by_field_name("argument"))
                .or_else(|| n.child_by_field_name("expression"))
                .or_else(|| first_non_comment_named_child(n))?;
            let prop = n
                .child_by_field_name("property")
                .or_else(|| n.child_by_field_name("attribute"))
                .or_else(|| n.child_by_field_name("field"))
                .or_else(|| n.child_by_field_name("name"))
                .or_else(|| {
                    let mut cursor = n.walk();
                    n.named_children(&mut cursor)
                        .filter(|c| !is_comment_kind(c.kind()))
                        .nth(1)
                })?;
            (obj, prop)
        }
        "method_invocation" | "member_call_expression" | "nullsafe_member_call_expression" => (
            n.child_by_field_name("object")?,
            n.child_by_field_name("name")?,
        ),
        "call" => (
            n.child_by_field_name("receiver")?,
            n.child_by_field_name("method")?,
        ),
        _ => return None,
    };
    let prop_name_node = if prop.kind() == "generic_name" {
        first_non_comment_named_child(prop).unwrap_or(prop)
    } else {
        prop
    };
    let name = node_text(prop_name_node, bytes).trim();
    if name.is_empty() {
        None
    } else {
        Some((obj, name))
    }
}

fn is_string_producing_call(node: Node<'_>, bytes: &[u8]) -> bool {
    if node.kind() == "macro_invocation"
        && let Some(m) = node.child_by_field_name("macro")
    {
        let name = node_text(m, bytes).trim();
        return name == "format" || name.ends_with("::format");
    }
    let Some((func, _)) = extract_call_info(node) else {
        return false;
    };
    let f = unwrap_parens(func);
    if f.kind() == "identifier" {
        return matches!(node_text(f, bytes).trim(), "String" | "str");
    }
    if let Some((_, method)) = member_parts(f, bytes) {
        return matches!(
            method,
            "toString"
                | "to_string"
                | "join"
                | "trim"
                | "trimStart"
                | "trimEnd"
                | "toLowerCase"
                | "toUpperCase"
                | "substring"
                | "substr"
                | "padStart"
                | "padEnd"
                | "lower"
                | "upper"
                | "strip"
                | "lstrip"
                | "rstrip"
                | "format"
                | "to_lowercase"
                | "to_uppercase"
        );
    }
    false
}

fn binary_parts<'a, 'b>(node: Node<'a>, bytes: &'b [u8]) -> Option<(Node<'a>, &'b str, Node<'a>)> {
    if !matches!(
        node.kind(),
        "binary_expression" | "binary_operator" | "binary"
    ) {
        return None;
    }
    let left = node.child_by_field_name("left")?;
    let op = node.child_by_field_name("operator")?;
    let right = node.child_by_field_name("right")?;
    Some((left, node_text(op, bytes).trim(), right))
}

fn is_string_like_expr(node: Node<'_>, bytes: &[u8]) -> bool {
    let n = unwrap_parens(node);
    if is_string_like_kind(n.kind()) || is_string_producing_call(n, bytes) {
        return true;
    }
    if let Some((left, "+", right)) = binary_parts(n, bytes) {
        return is_string_like_expr(left, bytes) || is_string_like_expr(right, bytes);
    }
    false
}

fn last_ident_word(text: &str) -> Option<String> {
    let mut word = String::new();
    let mut last = None;
    let chars: Vec<char> = text.chars().collect();
    for (i, &ch) in chars.iter().enumerate() {
        if !ch.is_ascii_alphanumeric() {
            if !word.is_empty() {
                last = Some(std::mem::take(&mut word));
            }
            continue;
        }
        if ch.is_ascii_uppercase() && i > 0 {
            let prev = chars[i - 1];
            let next_lower = chars.get(i + 1).is_some_and(|c| c.is_ascii_lowercase());
            if (prev.is_ascii_lowercase()
                || prev.is_ascii_digit()
                || (prev.is_ascii_uppercase() && next_lower))
                && !word.is_empty()
            {
                last = Some(std::mem::take(&mut word));
            }
        }
        word.push(ch.to_ascii_lowercase());
    }
    if !word.is_empty() {
        last = Some(word);
    }
    last
}

fn is_path_div(left: Node<'_>, right: Node<'_>, bytes: &[u8]) -> bool {
    if is_path_expr(left, bytes) {
        return true;
    }
    let left_txt = node_text(unwrap_parens(left), bytes);
    let left_ok = last_ident_word(left_txt).is_some_and(|w| {
        matches!(
            w.as_str(),
            "path"
                | "dir"
                | "root"
                | "folder"
                | "basedir"
                | "workdir"
                | "tmpdir"
                | "homedir"
                | "parent"
        )
    }) || matches!(
        left_txt.trim().to_ascii_lowercase().as_str(),
        "basedir" | "workdir" | "tmpdir" | "homedir"
    );
    if !left_ok {
        return false;
    }
    let r = unwrap_parens(right);
    if is_string_like_expr(r, bytes) {
        return true;
    }
    let right_txt = node_text(r, bytes);
    last_ident_word(right_txt).is_some_and(|w| {
        matches!(
            w.as_str(),
            "path" | "dir" | "file" | "filename" | "name" | "ext" | "subdir" | "segment"
        )
    })
}

fn is_path_expr(node: Node<'_>, bytes: &[u8]) -> bool {
    let n = unwrap_parens(node);
    if let Some((func, _)) = extract_call_info(n) {
        let f = unwrap_parens(func);
        let name = if f.kind() == "identifier" {
            Some(node_text(f, bytes).trim())
        } else {
            member_parts(f, bytes).map(|(_, m)| m)
        };
        if matches!(
            name,
            Some("Path" | "PurePath" | "PosixPath" | "WindowsPath")
        ) {
            return true;
        }
    }
    if let Some((left, "/", _)) = binary_parts(n, bytes) {
        return is_path_expr(left, bytes);
    }
    false
}

fn parse_arith_op(op: &str) -> Option<ArithOp> {
    match op {
        "+" => Some(ArithOp::Add),
        "-" => Some(ArithOp::Sub),
        "*" => Some(ArithOp::Mul),
        "/" => Some(ArithOp::Div),
        "//" => Some(ArithOp::FloorDiv),
        "%" => Some(ArithOp::Rem),
        "**" => Some(ArithOp::Pow),
        "&" => Some(ArithOp::BitAnd),
        "|" => Some(ArithOp::BitOr),
        "^" => Some(ArithOp::BitXor),
        "<<" => Some(ArithOp::Shl),
        ">>" => Some(ArithOp::Shr),
        ">>>" => Some(ArithOp::UShr),
        _ => None,
    }
}

fn parse_compound_arith_op(op: &str) -> Option<ArithOp> {
    match op {
        "+=" => Some(ArithOp::Add),
        "-=" => Some(ArithOp::Sub),
        "*=" => Some(ArithOp::Mul),
        "/=" => Some(ArithOp::Div),
        "//=" => Some(ArithOp::FloorDiv),
        "%=" => Some(ArithOp::Rem),
        "**=" => Some(ArithOp::Pow),
        "&=" => Some(ArithOp::BitAnd),
        "|=" => Some(ArithOp::BitOr),
        "^=" => Some(ArithOp::BitXor),
        "<<=" => Some(ArithOp::Shl),
        ">>=" => Some(ArithOp::Shr),
        ">>>=" => Some(ArithOp::UShr),
        _ => None,
    }
}

fn is_cpp_stream_receiver_name(name: &str) -> bool {
    matches!(
        name,
        "cout"
            | "cerr"
            | "clog"
            | "cin"
            | "wcout"
            | "wcerr"
            | "os"
            | "oss"
            | "iss"
            | "ss"
            | "stream"
    )
}

fn is_cpp_stream_expr(node: Node<'_>, bytes: &[u8], depth: usize) -> bool {
    if depth >= super::MAX_AST_DEPTH {
        return false;
    }
    let n = unwrap_parens(node);
    if let Some((left, op, right)) = binary_parts(n, bytes)
        && n.kind() == "binary_expression"
        && matches!(op, "<<" | ">>")
    {
        return is_cpp_stream_expr(left, bytes, depth + 1) || is_string_like_expr(right, bytes);
    }
    if n.kind() == "identifier" {
        return is_cpp_stream_receiver_name(node_text(n, bytes).trim());
    }
    if n.kind() == "qualified_identifier" {
        let name_node = n.child_by_field_name("name");
        let name = name_node
            .map(|c| node_text(c, bytes).trim())
            .unwrap_or_else(|| node_text(n, bytes).rsplit("::").next().unwrap_or("").trim());
        return is_cpp_stream_receiver_name(name);
    }
    if let Some((_, field)) = member_parts(n, bytes) {
        return is_cpp_stream_receiver_name(field);
    }
    false
}

fn is_py_non_arith_pipe_operand(node: Node<'_>, bytes: &[u8], depth: usize) -> bool {
    if depth >= super::MAX_AST_DEPTH {
        return false;
    }
    let n = unwrap_parens(node);
    if matches!(
        n.kind(),
        "dictionary" | "set" | "subscript" | "type" | "list" | "tuple" | "none"
    ) || is_string_like_expr(n, bytes)
    {
        return true;
    }
    if n.kind() == "binary_operator"
        && let Some((left, "|", right)) = binary_parts(n, bytes)
    {
        return is_py_non_arith_pipe_operand(left, bytes, depth + 1)
            || is_py_non_arith_pipe_operand(right, bytes, depth + 1);
    }
    false
}

fn is_py_type_annotation_node(node: Node<'_>) -> bool {
    let mut cur = node.parent();
    while let Some(p) = cur {
        match p.kind() {
            "type" | "union_type" | "generic_type" => return true,
            "binary_operator" | "parenthesized_expression" => cur = p.parent(),
            _ => return false,
        }
    }
    false
}

fn unwrap_unary_minus<'a>(node: Node<'a>, bytes: &[u8]) -> Option<Node<'a>> {
    let n = unwrap_parens(node);
    if !matches!(
        n.kind(),
        "unary_expression" | "prefix_unary_expression" | "unary_operator" | "unary"
    ) {
        return None;
    }
    let op = n
        .child_by_field_name("operator")
        .map(|o| node_text(o, bytes).trim())
        .or_else(|| {
            let mut cursor = n.walk();
            n.children(&mut cursor)
                .find(|c| !is_comment_kind(c.kind()))
                .map(|o| node_text(o, bytes).trim())
        })?;
    if op != "-" {
        return None;
    }
    n.child_by_field_name("argument")
        .or_else(|| n.child_by_field_name("operand"))
        .or_else(|| n.child_by_field_name("value"))
        .or_else(|| {
            let mut cursor = n.walk();
            n.named_children(&mut cursor)
                .find(|c| !is_comment_kind(c.kind()))
        })
}

fn canonicalize_arith_pair(
    op: ArithOp,
    left: Node<'_>,
    right: Node<'_>,
    bytes: &[u8],
) -> (ArithOp, String, String) {
    let left_s = norm_expr_text(left, bytes);
    if matches!(op, ArithOp::Add | ArithOp::Sub)
        && let Some(inner) = unwrap_unary_minus(right, bytes)
    {
        let flipped = match op {
            ArithOp::Add => ArithOp::Sub,
            ArithOp::Sub => ArithOp::Add,
            _ => unreachable!(),
        };
        return (flipped, left_s, norm_expr_text(inner, bytes));
    }
    (op, left_s, norm_expr_text(right, bytes))
}

fn single_expr_list_item<'a>(node: Node<'a>) -> Option<Node<'a>> {
    if node.kind() != "expression_list" {
        return Some(node);
    }
    let mut cursor = node.walk();
    let items: Vec<Node<'a>> = node
        .named_children(&mut cursor)
        .filter(|c| !is_comment_kind(c.kind()))
        .collect();
    if items.len() == 1 {
        Some(items[0])
    } else {
        None
    }
}

fn find_go_compound_op<'a>(node: Node<'a>, bytes: &'a [u8]) -> Option<&'a str> {
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if !child.is_named() {
            let t = node_text(child, bytes).trim();
            if parse_compound_arith_op(t).is_some() {
                return Some(t);
            }
        }
    }
    None
}

fn find_update_op<'a>(node: Node<'a>, bytes: &'a [u8]) -> Option<&'a str> {
    if let Some(op) = node.child_by_field_name("operator") {
        let t = node_text(op, bytes).trim();
        if matches!(t, "++" | "--") {
            return Some(t);
        }
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if !child.is_named() {
            let t = node_text(child, bytes).trim();
            if matches!(t, "++" | "--") {
                return Some(t);
            }
        }
    }
    None
}

fn assign_lhs_name(node: Node<'_>, bytes: &[u8]) -> Option<String> {
    let n = unwrap_parens(single_expr_list_item(node)?);
    let txt = norm_expr_text(n, bytes);
    if txt.is_empty() { None } else { Some(txt) }
}

fn extract_slot_and_stmt(
    node: Node<'_>,
    bytes: &[u8],
    direct_target: Option<&str>,
) -> (ExprSlot, Option<String>, String) {
    let mut slot: Option<ExprSlot> = None;
    let mut target_name = direct_target.map(str::to_string);
    let mut stmt_node = node;
    let mut cur = node;

    while let Some(parent) = cur.parent() {
        let pk = parent.kind();
        if matches!(pk, "arguments" | "argument_list") {
            if slot.is_none() {
                slot = Some(ExprSlot::CallArg);
            }
            cur = parent;
            continue;
        }
        if matches!(pk, "return_statement" | "return_expression") {
            if slot.is_none() {
                slot = Some(ExprSlot::Return);
            }
            stmt_node = parent;
            break;
        }
        if pk == "arrow_function" && parent.child_by_field_name("body") == Some(cur) {
            if slot.is_none() {
                slot = Some(ExprSlot::Return);
            }
            stmt_node = parent;
            break;
        }
        if matches!(
            pk,
            "if_statement"
                | "if_expression"
                | "elif_clause"
                | "while_statement"
                | "while_expression"
        ) {
            if parent.child_by_field_name("condition") == Some(cur) {
                if slot.is_none() {
                    slot = Some(ExprSlot::Condition);
                }
                stmt_node = cur;
            } else {
                stmt_node = cur;
            }
            break;
        }
        if matches!(pk, "variable_declarator" | "var_spec") {
            if parent.child_by_field_name("value") == Some(cur) {
                let lhs = parent
                    .child_by_field_name("name")
                    .and_then(|n| assign_lhs_name(n, bytes));
                if slot.is_none() {
                    slot = Some(ExprSlot::Assign(lhs.clone()));
                }
                if target_name.is_none() {
                    target_name = lhs;
                }
            }
            stmt_node = parent;
            break;
        }
        if matches!(pk, "let_declaration" | "short_var_declaration") {
            let lhs = parent
                .child_by_field_name("pattern")
                .or_else(|| parent.child_by_field_name("left"))
                .and_then(|n| assign_lhs_name(n, bytes));
            if slot.is_none() {
                slot = Some(ExprSlot::Assign(lhs.clone()));
            }
            if target_name.is_none() {
                target_name = lhs;
            }
            stmt_node = parent;
            break;
        }
        if matches!(
            pk,
            "assignment_expression"
                | "augmented_assignment_expression"
                | "assignment"
                | "augmented_assignment"
                | "compound_assignment_expr"
                | "assignment_statement"
        ) {
            if parent.child_by_field_name("right") == Some(cur) {
                let lhs = parent
                    .child_by_field_name("left")
                    .and_then(|n| assign_lhs_name(n, bytes));
                if slot.is_none() {
                    slot = Some(ExprSlot::Assign(lhs.clone()));
                }
                if target_name.is_none() {
                    target_name = lhs;
                }
            }
            stmt_node = parent;
            break;
        }
        if pk == "match_expression" && parent.child_by_field_name("value") == Some(cur) {
            if slot.is_none() {
                slot = Some(ExprSlot::Condition);
            }
            stmt_node = cur;
            break;
        }
        if matches!(
            pk,
            "expression_statement"
                | "throw_statement"
                | "raise_statement"
                | "statement_block"
                | "block"
                | "source_file"
                | "program"
                | "module"
                | "function_declaration"
                | "function_definition"
                | "function_item"
                | "method_definition"
                | "closure_expression"
                | "func_literal"
                | "inc_statement"
                | "dec_statement"
        ) {
            if pk == "expression_statement" {
                stmt_node = parent;
            } else if pk == "block"
                && slot.is_none()
                && target_name.is_none()
                && !matches!(
                    cur.kind(),
                    "expression_statement" | "compound_assignment_expr" | "assignment_expression"
                )
                && parent
                    .parent()
                    .is_some_and(|gp| matches!(gp.kind(), "function_item" | "closure_expression"))
            {
                let mut cursor = parent.walk();
                let is_tail = parent
                    .named_children(&mut cursor)
                    .filter(|c| !is_comment_kind(c.kind()))
                    .last()
                    .is_some_and(|last| last.id() == cur.id());
                if is_tail {
                    slot = Some(ExprSlot::Return);
                }
            }
            break;
        }
        if matches!(pk, "for_statement" | "for_in_statement" | "for_expression") {
            stmt_node = cur;
            break;
        }
        cur = parent;
        stmt_node = cur;
    }

    let final_slot = slot.unwrap_or_else(|| {
        if let Some(ref name) = target_name {
            ExprSlot::Assign(Some(name.clone()))
        } else {
            ExprSlot::Other
        }
    });
    let stmt_raw = truncate_chars_owned(comment_free_text(stmt_node, bytes), MAX_STMT_CHARS);
    (final_slot, target_name, stmt_raw)
}

pub fn scan_arith_node(node: Node<'_>, bytes: &[u8], out: &mut Vec<ArithOpInfo>) {
    match node.kind() {
        "binary_expression" | "binary_operator" | "binary" => {
            let Some(op_n) = node.child_by_field_name("operator") else {
                return;
            };
            let Some(op) = parse_arith_op(node_text(op_n, bytes).trim()) else {
                return;
            };
            let (Some(left), Some(right)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) else {
                return;
            };
            if is_string_like_expr(left, bytes) || is_string_like_expr(right, bytes) {
                return;
            }
            if node.kind() == "binary" && op == ArithOp::Shl {
                return;
            }
            if node.kind() == "binary_expression"
                && matches!(op, ArithOp::Shl | ArithOp::Shr)
                && is_cpp_stream_expr(left, bytes, 0)
            {
                return;
            }
            if node.kind() == "binary_operator"
                && op == ArithOp::BitOr
                && (is_py_type_annotation_node(node)
                    || is_py_non_arith_pipe_operand(left, bytes, 0)
                    || is_py_non_arith_pipe_operand(right, bytes, 0))
            {
                return;
            }
            if op == ArithOp::Mul
                && (matches!(unwrap_parens(left).kind(), "list" | "tuple")
                    || matches!(unwrap_parens(right).kind(), "list" | "tuple"))
            {
                return;
            }
            if op == ArithOp::Div
                && node.kind() == "binary_operator"
                && is_path_div(left, right, bytes)
            {
                return;
            }
            let (canon_op, left_s, right_s) = canonicalize_arith_pair(op, left, right, bytes);
            let raw = norm_expr_text(node, bytes);
            let (slot, target_name, stmt_raw) = extract_slot_and_stmt(node, bytes, None);
            let arith_tree =
                if is_binary_arith_node(left, bytes) || is_binary_arith_node(right, bytes) {
                    build_arith_tree_from_ast(node, bytes, 0)
                } else {
                    None
                };
            out.push(ArithOpInfo {
                line: node.start_position().row + 1,
                end_line: node.end_position().row + 1,
                op: canon_op,
                left: left_s,
                right: right_s,
                raw,
                stmt_raw,
                slot,
                is_compound: false,
                target_name,
                arith_tree,
            });
        }
        "augmented_assignment_expression"
        | "augmented_assignment"
        | "compound_assignment_expr"
        | "operator_assignment"
        | "assignment_expression" => {
            let (Some(left), Some(right)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) else {
                return;
            };
            let op_str = node
                .child_by_field_name("operator")
                .map(|o| node_text(o, bytes).trim())
                .or_else(|| find_go_compound_op(node, bytes));
            let Some(op) = op_str.and_then(parse_compound_arith_op) else {
                return;
            };
            if is_string_like_expr(left, bytes) || is_string_like_expr(right, bytes) {
                return;
            }
            if node.kind() == "augmented_assignment"
                && op == ArithOp::BitOr
                && (is_py_non_arith_pipe_operand(left, bytes, 0)
                    || is_py_non_arith_pipe_operand(right, bytes, 0))
            {
                return;
            }
            if op == ArithOp::Div
                && node.kind() == "augmented_assignment"
                && is_path_expr(left, bytes)
            {
                return;
            }
            let (canon_op, left_s, right_s) = canonicalize_arith_pair(op, left, right, bytes);
            let raw = norm_expr_text(node, bytes);
            let (slot, target_name, stmt_raw) =
                extract_slot_and_stmt(node, bytes, Some(left_s.as_str()));
            out.push(ArithOpInfo {
                line: node.start_position().row + 1,
                end_line: node.end_position().row + 1,
                op: canon_op,
                left: left_s,
                right: right_s,
                raw,
                stmt_raw,
                slot,
                is_compound: true,
                target_name,
                arith_tree: None,
            });
        }
        "assignment_statement" => {
            let Some(op_str) = find_go_compound_op(node, bytes) else {
                return;
            };
            let Some(op) = parse_compound_arith_op(op_str) else {
                return;
            };
            let (Some(left_list), Some(right_list)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) else {
                return;
            };
            let (Some(left), Some(right)) = (
                single_expr_list_item(left_list),
                single_expr_list_item(right_list),
            ) else {
                return;
            };
            if is_string_like_expr(left, bytes) || is_string_like_expr(right, bytes) {
                return;
            }
            let (canon_op, left_s, right_s) = canonicalize_arith_pair(op, left, right, bytes);
            let raw = norm_expr_text(node, bytes);
            let (slot, target_name, stmt_raw) =
                extract_slot_and_stmt(node, bytes, Some(left_s.as_str()));
            out.push(ArithOpInfo {
                line: node.start_position().row + 1,
                end_line: node.end_position().row + 1,
                op: canon_op,
                left: left_s,
                right: right_s,
                raw,
                stmt_raw,
                slot,
                is_compound: true,
                target_name,
                arith_tree: None,
            });
        }
        "update_expression" | "postfix_unary_expression" | "prefix_unary_expression" => {
            let Some(op_str) = find_update_op(node, bytes) else {
                return;
            };
            let Some(arg) = node
                .child_by_field_name("argument")
                .or_else(|| node.child_by_field_name("operand"))
                .or_else(|| first_non_comment_named_child(node))
            else {
                return;
            };
            let op = if op_str == "++" {
                ArithOp::Add
            } else {
                ArithOp::Sub
            };
            let left_s = norm_expr_text(arg, bytes);
            let raw = norm_expr_text(node, bytes);
            let (slot, target_name, stmt_raw) =
                extract_slot_and_stmt(node, bytes, Some(left_s.as_str()));
            out.push(ArithOpInfo {
                line: node.start_position().row + 1,
                end_line: node.end_position().row + 1,
                op,
                left: left_s,
                right: "1".to_string(),
                raw,
                stmt_raw,
                slot,
                is_compound: true,
                target_name,
                arith_tree: None,
            });
        }
        "inc_statement" | "dec_statement" => {
            let Some(arg) = first_non_comment_named_child(node) else {
                return;
            };
            let op = if node.kind() == "inc_statement" {
                ArithOp::Add
            } else {
                ArithOp::Sub
            };
            let left_s = norm_expr_text(arg, bytes);
            let raw = norm_expr_text(node, bytes);
            let (slot, target_name, stmt_raw) =
                extract_slot_and_stmt(node, bytes, Some(left_s.as_str()));
            out.push(ArithOpInfo {
                line: node.start_position().row + 1,
                end_line: node.end_position().row + 1,
                op,
                left: left_s,
                right: "1".to_string(),
                raw,
                stmt_raw,
                slot,
                is_compound: true,
                target_name,
                arith_tree: None,
            });
        }
        _ => {}
    }
}

fn call_positional_args<'a>(args_node: Node<'a>) -> Vec<Node<'a>> {
    let mut cursor = args_node.walk();
    args_node
        .named_children(&mut cursor)
        .filter(|c| !is_comment_kind(c.kind()) && c.kind() != "keyword_argument")
        .filter_map(|c| {
            if c.kind() == "argument" {
                let mut ic = c.walk();
                c.named_children(&mut ic)
                    .filter(|ch| !is_comment_kind(ch.kind()))
                    .last()
            } else {
                Some(c)
            }
        })
        .collect()
}

fn unwrap_generic_func<'a>(node: Node<'a>) -> Node<'a> {
    let n = unwrap_parens(node);
    if n.kind() == "generic_function"
        && let Some(inner) = n
            .child_by_field_name("function")
            .or_else(|| first_non_comment_named_child(n))
    {
        inner
    } else {
        n
    }
}

/// Strips Rust iterator/slice adapters (`.iter()`, `.into_iter()`, `.iter_mut()`,
/// `.copied()`, `.cloned()`, `.as_slice()`) so `items.last()` and
/// `items.iter().copied().min()` yield the same collection string `"items"`.
fn normalize_collection_text(mut node: Node<'_>, bytes: &[u8]) -> String {
    loop {
        node = unwrap_rust_expr(node);
        if let Some((func, args_opt)) = extract_call_info(node) {
            let f = unwrap_generic_func(func);
            if let Some((obj, method)) = member_parts(f, bytes)
                && matches!(
                    method,
                    "iter" | "into_iter" | "iter_mut" | "copied" | "cloned" | "as_slice" | "stream"
                )
                && call_positional_args_opt(args_opt).is_empty()
            {
                node = obj;
                continue;
            }
        }
        break;
    }
    norm_expr_text(node, bytes)
}

fn is_lhs_write(node: Node<'_>) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    let pk = parent.kind();
    if matches!(
        pk,
        "assignment_expression"
            | "augmented_assignment_expression"
            | "assignment"
            | "augmented_assignment"
            | "compound_assignment_expr"
            | "operator_assignment"
    ) && parent.child_by_field_name("left") == Some(node)
    {
        return true;
    }
    if pk == "update_expression" && parent.child_by_field_name("argument") == Some(node) {
        return true;
    }
    if matches!(pk, "inc_statement" | "dec_statement") {
        return true;
    }
    if pk == "expression_list"
        && let Some(gp) = parent.parent()
        && gp.kind() == "assignment_statement"
        && gp.child_by_field_name("left") == Some(parent)
    {
        return true;
    }
    matches!(
        pk,
        "pattern_list" | "tuple_pattern" | "array_pattern" | "slice_pattern"
    )
}

fn single_named_child<'a>(node: Node<'a>) -> Option<Node<'a>> {
    let mut cursor = node.walk();
    let mut items = node
        .named_children(&mut cursor)
        .filter(|c| !is_comment_kind(c.kind()));
    let first = items.next()?;
    if items.next().is_some() {
        return None;
    }
    Some(first)
}

fn subscript_parts<'a>(node: Node<'a>) -> Option<(Node<'a>, Node<'a>)> {
    match node.kind() {
        "subscript_expression" => {
            if let (Some(obj), Some(idx)) = (
                node.child_by_field_name("object"),
                node.child_by_field_name("index"),
            ) {
                return Some((obj, idx));
            }
            if let Some(obj) = node.child_by_field_name("argument") {
                if let Some(idx) = node.child_by_field_name("index") {
                    return Some((obj, idx));
                }
                if let Some(indices) = node.child_by_field_name("indices") {
                    let idx = single_named_child(indices)?;
                    return Some((obj, idx));
                }
            }
            // PHP `subscript_expression` has positional children `[obj, idx]`.
            let mut cursor = node.walk();
            let named: Vec<Node<'a>> = node
                .named_children(&mut cursor)
                .filter(|c| !is_comment_kind(c.kind()))
                .collect();
            if named.len() == 2 {
                Some((named[0], named[1]))
            } else {
                None
            }
        }
        "subscript" => Some((
            node.child_by_field_name("value")?,
            node.child_by_field_name("subscript")?,
        )),
        "index_expression" => {
            let obj = node
                .child_by_field_name("operand")
                .or_else(|| node.child_by_field_name("object"))
                .or_else(|| first_non_comment_named_child(node))?;
            let idx = node.child_by_field_name("index").or_else(|| {
                let mut cursor = node.walk();
                node.named_children(&mut cursor)
                    .filter(|c| !is_comment_kind(c.kind()))
                    .nth(1)
            })?;
            Some((obj, idx))
        }
        "array_access" => Some((
            node.child_by_field_name("array")?,
            node.child_by_field_name("index")?,
        )),
        "element_access_expression" => {
            let obj = node.child_by_field_name("expression")?;
            let sub = node.child_by_field_name("subscript")?;
            let item = single_named_child(sub)?;
            let idx = if item.kind() == "argument" {
                let mut ic = item.walk();
                item.named_children(&mut ic)
                    .filter(|c| !is_comment_kind(c.kind()))
                    .last()?
            } else {
                item
            };
            Some((obj, idx))
        }
        "element_reference" => {
            let obj = node.child_by_field_name("object")?;
            let mut cursor = node.walk();
            let args: Vec<Node<'a>> = node
                .named_children(&mut cursor)
                .filter(|c| {
                    !is_comment_kind(c.kind())
                        && c.id() != obj.id()
                        && !matches!(c.kind(), "block" | "do_block")
                })
                .collect();
            if args.len() == 1 {
                Some((obj, args[0]))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn is_index_zero(idx: Node<'_>, bytes: &[u8]) -> bool {
    norm_expr_text(unwrap_parens(idx), bytes) == "0"
}

fn is_index_neg_one(idx: Node<'_>, bytes: &[u8]) -> bool {
    if let Some(inner) = unwrap_unary_minus(idx, bytes) {
        return norm_expr_text(unwrap_parens(inner), bytes) == "1";
    }
    false
}

fn extract_len_collection(node: Node<'_>, bytes: &[u8]) -> Option<String> {
    let n = unwrap_rust_expr(node);
    if let Some((func, args_opt)) = extract_call_info(n) {
        let f = unwrap_generic_func(func);
        if f.kind() == "identifier" && matches!(node_text(f, bytes).trim(), "len" | "count") {
            let pos = call_positional_args_opt(args_opt);
            if pos.len() == 1 {
                return Some(normalize_collection_text(pos[0], bytes));
            }
        }
        if let Some((obj, method)) = member_parts(f, bytes)
            && matches!(method, "len" | "size" | "length" | "Count")
            && call_positional_args_opt(args_opt).is_empty()
        {
            return Some(normalize_collection_text(obj, bytes));
        }
        return None;
    }
    if let Some((obj, prop)) = member_parts(n, bytes)
        && matches!(prop, "length" | "Length" | "Count")
    {
        return Some(normalize_collection_text(obj, bytes));
    }
    None
}

fn is_index_last(idx: Node<'_>, collection: &str, bytes: &[u8]) -> bool {
    if is_index_neg_one(idx, bytes) {
        return true;
    }
    let n = unwrap_parens(idx);
    if let Some((left, "-", right)) = binary_parts(n, bytes)
        && norm_expr_text(unwrap_parens(right), bytes) == "1"
        && let Some(len_col) = extract_len_collection(left, bytes)
    {
        return len_col == collection;
    }
    false
}

fn extract_method_call_on<'a, 'b>(
    node: Node<'a>,
    bytes: &'b [u8],
) -> Option<(Node<'a>, &'b str, Vec<Node<'a>>)> {
    let (func, args_opt) = extract_call_info(unwrap_rust_expr(node))?;
    let f = unwrap_generic_func(func);
    let (obj, method) = member_parts(f, bytes)?;
    Some((obj, method, call_positional_args_opt(args_opt)))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SortDir {
    Asc,
    Desc,
}

fn unwrap_ts_sort_expr<'a>(mut node: Node<'a>) -> Node<'a> {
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

struct SortParam<'b> {
    local: &'b str,
    bound_prop: Option<&'b str>,
}

fn parse_sort_param<'b>(param: Node<'_>, bytes: &'b [u8]) -> Option<SortParam<'b>> {
    let pat = param.child_by_field_name("pattern").unwrap_or(param);
    match pat.kind() {
        "identifier" => {
            let local = node_text(pat, bytes).trim();
            (!local.is_empty()).then_some(SortParam {
                local,
                bound_prop: None,
            })
        }
        "object_pattern" => {
            let mut cursor = pat.walk();
            let elems: Vec<Node<'_>> = pat
                .named_children(&mut cursor)
                .filter(|c| !is_comment_kind(c.kind()))
                .collect();
            if elems.len() != 1 {
                return None;
            }
            match elems[0].kind() {
                "shorthand_property_identifier_pattern" => {
                    let name = node_text(elems[0], bytes).trim();
                    (!name.is_empty()).then_some(SortParam {
                        local: name,
                        bound_prop: Some(name),
                    })
                }
                "pair_pattern" => {
                    let key = elems[0].child_by_field_name("key")?;
                    let val = elems[0].child_by_field_name("value")?;
                    if !matches!(key.kind(), "property_identifier" | "identifier")
                        || val.kind() != "identifier"
                    {
                        return None;
                    }
                    let prop = node_text(key, bytes).trim();
                    let local = node_text(val, bytes).trim();
                    (!prop.is_empty() && !local.is_empty()).then_some(SortParam {
                        local,
                        bound_prop: Some(prop),
                    })
                }
                _ => None,
            }
        }
        _ => None,
    }
}

fn is_sort_fallback_literal(node: Node<'_>, bytes: &[u8]) -> bool {
    let n = unwrap_ts_sort_expr(node);
    let txt = norm_expr_text(n, bytes);
    matches!(txt.as_str(), "0" | "\"\"" | "''" | "``")
}

fn unwrap_sort_operand<'a>(mut node: Node<'a>, bytes: &[u8]) -> Node<'a> {
    loop {
        let n = unwrap_ts_sort_expr(node);
        if let Some((lhs, op, rhs)) = binary_parts(n, bytes)
            && matches!(op, "??" | "||")
            && is_sort_fallback_literal(rhs, bytes)
        {
            node = lhs;
            continue;
        }
        return n;
    }
}

fn unwrap_string_norm_chain<'a>(mut node: Node<'a>, bytes: &[u8]) -> Node<'a> {
    loop {
        let n = unwrap_sort_operand(node, bytes);
        if let Some((obj, method, pos_args)) = extract_method_call_on(n, bytes)
            && matches!(method, "toLowerCase" | "toUpperCase" | "trim")
            && pos_args.is_empty()
        {
            node = obj;
            continue;
        }
        return n;
    }
}

fn signed_one(node: Node<'_>, bytes: &[u8]) -> Option<i8> {
    let n = unwrap_ts_sort_expr(node);
    if let Some(inner) = unwrap_unary_minus(n, bytes) {
        return (norm_expr_text(unwrap_ts_sort_expr(inner), bytes) == "1").then_some(-1);
    }
    (norm_expr_text(n, bytes) == "1").then_some(1)
}

fn extract_param_prop_key<'a, 'b>(
    node: Node<'a>,
    p0: &SortParam<'b>,
    p1: &SortParam<'b>,
    bytes: &'b [u8],
) -> Option<(u8, Vec<&'b str>)> {
    let mut cur = unwrap_sort_operand(node, bytes);
    let mut props = Vec::new();
    while let Some((obj, prop)) = member_parts(cur, bytes) {
        props.push(prop);
        cur = unwrap_sort_operand(obj, bytes);
    }
    if cur.kind() != "identifier" {
        return None;
    }
    let name = node_text(cur, bytes).trim();
    let (idx, bound_prop) = if name == p0.local {
        (0u8, p0.bound_prop)
    } else if name == p1.local {
        (1u8, p1.bound_prop)
    } else {
        return None;
    };
    if let Some(bp) = bound_prop {
        props.push(bp);
    }
    props.reverse();
    Some((idx, props))
}

fn extract_sort_comparator_dir<'b>(
    cb: Node<'_>,
    bytes: &'b [u8],
) -> Option<(SortDir, Vec<&'b str>)> {
    let fn_node = unwrap_ts_sort_expr(cb);
    if !matches!(fn_node.kind(), "arrow_function" | "function_expression") {
        return None;
    }
    let params_node = fn_node.child_by_field_name("parameters")?;
    let mut pc = params_node.walk();
    let params: Vec<Node<'_>> = params_node
        .named_children(&mut pc)
        .filter(|c| !is_comment_kind(c.kind()))
        .collect();
    if params.len() != 2 {
        return None;
    }
    let p0 = parse_sort_param(params[0], bytes)?;
    let p1 = parse_sort_param(params[1], bytes)?;
    if p0.local == p1.local || p0.bound_prop != p1.bound_prop {
        return None;
    }
    let body = fn_node.child_by_field_name("body")?;
    let raw_expr = if body.kind() == "statement_block" {
        let mut bc = body.walk();
        let stmts: Vec<Node<'_>> = body
            .named_children(&mut bc)
            .filter(|c| !is_comment_kind(c.kind()))
            .collect();
        if stmts.len() != 1 || stmts[0].kind() != "return_statement" {
            return None;
        }
        first_non_comment_named_child(stmts[0])?
    } else {
        body
    };
    let mut expr = unwrap_ts_sort_expr(raw_expr);
    let mut negated = false;
    while expr.kind() == "unary_expression" {
        let op = expr
            .child_by_field_name("operator")
            .map(|o| node_text(o, bytes).trim())
            .unwrap_or("");
        if op != "-" {
            return None;
        }
        let arg = expr.child_by_field_name("argument")?;
        negated = !negated;
        expr = unwrap_ts_sort_expr(arg);
    }
    let (dir, key) = if let Some((lhs, "-", rhs)) = binary_parts(expr, bytes) {
        let (li, lprops) = extract_param_prop_key(lhs, &p0, &p1, bytes)?;
        let (ri, rprops) = extract_param_prop_key(rhs, &p0, &p1, bytes)?;
        if lprops != rprops {
            return None;
        }
        let dir = match (li, ri) {
            (0, 1) => SortDir::Asc,
            (1, 0) => SortDir::Desc,
            _ => return None,
        };
        (dir, lprops)
    } else if let Some((lhs_obj, "localeCompare", pos_args)) = extract_method_call_on(expr, bytes)
        && !pos_args.is_empty()
    {
        let lhs = unwrap_string_norm_chain(lhs_obj, bytes);
        let rhs = unwrap_string_norm_chain(pos_args[0], bytes);
        let (li, lprops) = extract_param_prop_key(lhs, &p0, &p1, bytes)?;
        let (ri, rprops) = extract_param_prop_key(rhs, &p0, &p1, bytes)?;
        if lprops != rprops {
            return None;
        }
        let dir = match (li, ri) {
            (0, 1) => SortDir::Asc,
            (1, 0) => SortDir::Desc,
            _ => return None,
        };
        (dir, lprops)
    } else if expr.kind() == "ternary_expression" {
        let cond = unwrap_ts_sort_expr(expr.child_by_field_name("condition")?);
        let cons_val = signed_one(expr.child_by_field_name("consequence")?, bytes)?;
        let alt_val = signed_one(expr.child_by_field_name("alternative")?, bytes)?;
        if cons_val != -alt_val {
            return None;
        }
        let (lhs, op, rhs) = binary_parts(cond, bytes)?;
        if !matches!(op, "<" | "<=" | ">" | ">=") {
            return None;
        }
        let (li, lprops) = extract_param_prop_key(lhs, &p0, &p1, bytes)?;
        let (ri, rprops) = extract_param_prop_key(rhs, &p0, &p1, bytes)?;
        if lprops != rprops || li == ri {
            return None;
        }
        let lt_dir = matches!(op, "<" | "<=");
        let p0_before_p1 = (li == 0) == lt_dir;
        let dir = if p0_before_p1 == (cons_val == -1) {
            SortDir::Asc
        } else {
            SortDir::Desc
        };
        (dir, lprops)
    } else {
        return None;
    };
    let effective = if negated {
        match dir {
            SortDir::Asc => SortDir::Desc,
            SortDir::Desc => SortDir::Asc,
        }
    } else {
        dir
    };
    Some((effective, key))
}

fn unwrap_sort_copy_collection(obj: Node<'_>, bytes: &[u8]) -> String {
    let n = unwrap_ts_sort_expr(obj);
    if n.kind() == "array" {
        let mut cursor = n.walk();
        let elems: Vec<Node<'_>> = n
            .named_children(&mut cursor)
            .filter(|c| !is_comment_kind(c.kind()))
            .collect();
        if elems.len() == 1
            && elems[0].kind() == "spread_element"
            && let Some(inner) = first_non_comment_named_child(elems[0])
        {
            return normalize_collection_text(inner, bytes);
        }
    }
    if let Some((slice_obj, "slice", slice_args)) = extract_method_call_on(n, bytes)
        && slice_args.is_empty()
    {
        return normalize_collection_text(slice_obj, bytes);
    }
    normalize_collection_text(n, bytes)
}

struct SortCallInfo<'a, 'b> {
    outer: Node<'a>,
    inner_calls: Vec<Node<'a>>,
    cb: Node<'a>,
    base_col: String,
    key: Vec<&'b str>,
    dir: SortDir,
}

fn extract_sort_call<'a, 'b>(node: Node<'a>, bytes: &'b [u8]) -> Option<SortCallInfo<'a, 'b>> {
    let outer = unwrap_ts_sort_expr(node);
    let mut cur = outer;
    let mut flipped = false;
    let mut inner_calls = Vec::new();
    loop {
        let (func, args_opt) = extract_call_info(cur)?;
        let f = unwrap_generic_func(func);
        let (obj, method) = member_parts(f, bytes)?;
        let pos = call_positional_args_opt(args_opt);
        if matches!(method, "reverse" | "toReversed") && pos.is_empty() {
            flipped = !flipped;
            if cur.id() != outer.id() {
                inner_calls.push(cur);
            }
            cur = unwrap_ts_sort_expr(obj);
            continue;
        }
        if !matches!(method, "sort" | "toSorted") || pos.len() != 1 {
            return None;
        }
        let (dir, key) = extract_sort_comparator_dir(pos[0], bytes)?;
        let base_col = unwrap_sort_copy_collection(obj, bytes);
        if base_col.is_empty() {
            return None;
        }
        if cur.id() != outer.id() {
            inner_calls.push(cur);
        }
        let eff_dir = if flipped {
            match dir {
                SortDir::Asc => SortDir::Desc,
                SortDir::Desc => SortDir::Asc,
            }
        } else {
            dir
        };
        return Some(SortCallInfo {
            outer,
            inner_calls,
            cb: pos[0],
            base_col,
            key,
            dir: eff_dir,
        });
    }
}

fn consume_sort_call(
    info: &SortCallInfo<'_, '_>,
    include_outer: bool,
    consumed: &mut HashSet<(usize, usize)>,
) {
    if include_outer {
        mark_consumed(info.outer, consumed);
    }
    for &inner in &info.inner_calls {
        mark_consumed(inner, consumed);
    }
    mark_consumed(info.cb, consumed);
}

fn sort_selection_kind(dir: SortDir, is_last: bool) -> SelectionKind {
    match (dir, is_last) {
        (SortDir::Asc, false) | (SortDir::Desc, true) => SelectionKind::Min,
        (SortDir::Desc, false) | (SortDir::Asc, true) => SelectionKind::Max,
    }
}

fn format_sort_collection(base_col: String, key: &[&str]) -> String {
    if key.is_empty() {
        base_col
    } else {
        format!("{base_col}.{}", key.join("."))
    }
}

fn extract_sum_or_reduce_collection<'a>(node: Node<'a>, bytes: &[u8]) -> Option<String> {
    let n = unwrap_rust_expr(node);
    if let Some((func, args_opt)) = extract_call_info(n) {
        let f = unwrap_generic_func(func);
        // Python sum(C)
        if f.kind() == "identifier" && node_text(f, bytes).trim() == "sum" {
            let pos = call_positional_args_opt(args_opt);
            if pos.len() == 1 {
                return Some(normalize_collection_text(pos[0], bytes));
            }
        }
        // JS C.reduce(...) / Rust C.iter()...sum() / C# C.Sum()
        if let Some((obj, method)) = member_parts(f, bytes)
            && matches!(method, "reduce" | "sum" | "Sum")
        {
            return Some(normalize_collection_text(obj, bytes));
        }
    }
    None
}

fn emit_selection(
    node: Node<'_>,
    bytes: &[u8],
    collection: String,
    kind: SelectionKind,
    out: &mut Vec<SelectionInfo>,
) {
    if collection.is_empty() {
        return;
    }
    let raw = norm_expr_text(node, bytes);
    let (slot, target_name, stmt_raw) = extract_slot_and_stmt(node, bytes, None);
    out.push(SelectionInfo {
        line: node.start_position().row + 1,
        end_line: node.end_position().row + 1,
        collection,
        kind,
        raw,
        stmt_raw,
        slot,
        target_name,
    });
}

fn mark_consumed(node: Node<'_>, consumed: &mut HashSet<(usize, usize)>) {
    consumed.insert((node.start_byte(), node.end_byte()));
}

pub fn is_within_consumed_spans(node: Node<'_>, consumed: &HashSet<(usize, usize)>) -> bool {
    let start = node.start_byte();
    let end = node.end_byte();
    consumed.iter().any(|&(s, e)| start >= s && end <= e)
}

pub fn scan_selection_node(
    node: Node<'_>,
    bytes: &[u8],
    out: &mut Vec<SelectionInfo>,
    consumed: &mut HashSet<(usize, usize)>,
) {
    let kind = node.kind();
    if !matches!(
        kind,
        "binary_expression"
            | "binary_operator"
            | "binary"
            | "subscript_expression"
            | "subscript"
            | "index_expression"
            | "array_access"
            | "element_access_expression"
            | "element_reference"
            | "call_expression"
            | "call"
            | "method_invocation"
            | "invocation_expression"
            | "member_call_expression"
            | "nullsafe_member_call_expression"
    ) {
        return;
    }
    if !consumed.is_empty() && consumed.contains(&(node.start_byte(), node.end_byte())) {
        return;
    }

    match kind {
        "binary_expression" | "binary_operator" | "binary" => {
            // Compound average: C.reduce(...)/C.length, sum(C)/len(C), C.iter()...sum()/C.len()
            let Some(op_n) = node.child_by_field_name("operator") else {
                return;
            };
            if node_text(op_n, bytes).trim() != "/" {
                return;
            }
            let (Some(left), Some(right)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) else {
                return;
            };
            if let (Some(lcol), Some(rcol)) = (
                extract_sum_or_reduce_collection(left, bytes),
                extract_len_collection(right, bytes),
            ) && lcol == rcol
            {
                mark_consumed(unwrap_rust_expr(left), consumed);
                emit_selection(node, bytes, lcol, SelectionKind::Average, out);
            }
            return;
        }
        "subscript_expression"
        | "subscript"
        | "index_expression"
        | "array_access"
        | "element_access_expression"
        | "element_reference" => {
            // Subscript / index expressions (TS/JS `subscript_expression`, Py `subscript`, Rs/Go `index_expression`)
            if let Some((obj, idx)) = subscript_parts(node) {
                if is_lhs_write(node) {
                    return;
                }
                let idx_un = unwrap_parens(idx);
                if is_string_like_kind(idx_un.kind())
                    || matches!(idx_un.kind(), "slice" | "slice_expression")
                {
                    return;
                }
                // Compound: C.sort/toSorted(cmp)[.reverse()/.toReversed()...][0 | C.length - 1] -> Min/Max
                if let Some(info) = extract_sort_call(obj, bytes) {
                    let is_last = if is_index_zero(idx, bytes) {
                        Some(false)
                    } else if is_index_last(idx, &info.base_col, bytes) {
                        Some(true)
                    } else {
                        None
                    };
                    if let Some(is_last) = is_last {
                        consume_sort_call(&info, true, consumed);
                        let col = format_sort_collection(info.base_col, &info.key);
                        emit_selection(
                            node,
                            bytes,
                            col,
                            sort_selection_kind(info.dir, is_last),
                            out,
                        );
                        return;
                    }
                }
                // Compound: C.filter(...)[0] -> Find
                if is_index_zero(idx, bytes)
                    && let Some((inner_obj, "filter", _)) = extract_method_call_on(obj, bytes)
                {
                    let col = normalize_collection_text(inner_obj, bytes);
                    mark_consumed(unwrap_rust_expr(obj), consumed);
                    emit_selection(node, bytes, col, SelectionKind::Find, out);
                    return;
                }
                // Compound: C.slice(-1)[0] -> Last
                if is_index_zero(idx, bytes)
                    && let Some((inner_obj, "slice", slice_args)) =
                        extract_method_call_on(obj, bytes)
                    && slice_args.len() == 1
                    && is_index_neg_one(slice_args[0], bytes)
                {
                    let col = normalize_collection_text(inner_obj, bytes);
                    mark_consumed(unwrap_rust_expr(obj), consumed);
                    emit_selection(node, bytes, col, SelectionKind::Last, out);
                    return;
                }

                let col = normalize_collection_text(obj, bytes);
                let kind = if is_index_zero(idx, bytes) {
                    SelectionKind::First
                } else if is_index_last(idx, &col, bytes) {
                    SelectionKind::Last
                } else {
                    SelectionKind::Index
                };
                emit_selection(node, bytes, col, kind, out);
            }
            return;
        }
        _ => {}
    }

    // Call expressions across TS/JS, Python, Rust, Go, Java, C#, C/C++, PHP, Ruby.
    let Some((func, args_opt)) = extract_call_info(node) else {
        return;
    };
    let f = unwrap_generic_func(func);
    let pos_args = call_positional_args_opt(args_opt);

    // Free function calls (Python & Go/JS builtins).
    if f.kind() == "identifier" {
        let name = node_text(f, bytes).trim();
        match name {
            "min" if pos_args.len() == 1 => {
                let col = normalize_collection_text(pos_args[0], bytes);
                emit_selection(node, bytes, col, SelectionKind::Min, out);
            }
            "max" if pos_args.len() == 1 => {
                let col = normalize_collection_text(pos_args[0], bytes);
                emit_selection(node, bytes, col, SelectionKind::Max, out);
            }
            "sum" if pos_args.len() == 1 => {
                let col = normalize_collection_text(pos_args[0], bytes);
                emit_selection(node, bytes, col, SelectionKind::Sum, out);
            }
            "mean" if pos_args.len() == 1 => {
                let col = normalize_collection_text(pos_args[0], bytes);
                emit_selection(node, bytes, col, SelectionKind::Average, out);
            }
            "median" if pos_args.len() == 1 => {
                let col = normalize_collection_text(pos_args[0], bytes);
                emit_selection(node, bytes, col, SelectionKind::Median, out);
            }
            "any" if pos_args.len() == 1 => {
                let col = normalize_collection_text(pos_args[0], bytes);
                emit_selection(node, bytes, col, SelectionKind::Some, out);
            }
            "all" if pos_args.len() == 1 => {
                let col = normalize_collection_text(pos_args[0], bytes);
                emit_selection(node, bytes, col, SelectionKind::Every, out);
            }
            "filter" if pos_args.len() == 2 => {
                let col = normalize_collection_text(pos_args[1], bytes);
                emit_selection(node, bytes, col, SelectionKind::Filter, out);
            }
            "next" if pos_args.len() == 1 => {
                if let Some((inner_f, inner_args_opt)) =
                    extract_call_info(unwrap_parens(pos_args[0]))
                    && inner_f.kind() == "identifier"
                    && node_text(inner_f, bytes).trim() == "iter"
                {
                    let inner_pos = call_positional_args_opt(inner_args_opt);
                    if inner_pos.len() == 1 {
                        let col = normalize_collection_text(inner_pos[0], bytes);
                        emit_selection(node, bytes, col, SelectionKind::First, out);
                    }
                }
            }
            _ => {}
        }
        return;
    }

    // Member / qualified calls.
    let Some((obj, method)) = member_parts(f, bytes) else {
        return;
    };
    let obj_text = norm_expr_text(obj, bytes);

    // Qualified module helpers: Math.min(...C), Math.min.apply(_, C), statistics.mean(C),
    // functools.reduce(_, C), slices.Min(C) / slices.MinFunc(C, _).
    match (obj_text.as_str(), method) {
        ("Math", "min") => {
            if pos_args.len() == 1
                && pos_args[0].kind() == "spread_element"
                && let Some(inner) = first_non_comment_named_child(pos_args[0])
            {
                let col = normalize_collection_text(inner, bytes);
                emit_selection(node, bytes, col, SelectionKind::Min, out);
            }
            return;
        }
        ("Math", "max") => {
            if pos_args.len() == 1
                && pos_args[0].kind() == "spread_element"
                && let Some(inner) = first_non_comment_named_child(pos_args[0])
            {
                let col = normalize_collection_text(inner, bytes);
                emit_selection(node, bytes, col, SelectionKind::Max, out);
            }
            return;
        }
        ("Math.min", "apply") if pos_args.len() == 2 => {
            let col = normalize_collection_text(pos_args[1], bytes);
            emit_selection(node, bytes, col, SelectionKind::Min, out);
            return;
        }
        ("Math.max", "apply") if pos_args.len() == 2 => {
            let col = normalize_collection_text(pos_args[1], bytes);
            emit_selection(node, bytes, col, SelectionKind::Max, out);
            return;
        }
        ("statistics", "mean") if pos_args.len() == 1 => {
            let col = normalize_collection_text(pos_args[0], bytes);
            emit_selection(node, bytes, col, SelectionKind::Average, out);
            return;
        }
        ("statistics", "median") if pos_args.len() == 1 => {
            let col = normalize_collection_text(pos_args[0], bytes);
            emit_selection(node, bytes, col, SelectionKind::Median, out);
            return;
        }
        ("functools", "reduce") if pos_args.len() >= 2 => {
            let col = normalize_collection_text(pos_args[1], bytes);
            emit_selection(node, bytes, col, SelectionKind::Reduce, out);
            return;
        }
        ("slices", "Min" | "MinFunc") if !pos_args.is_empty() => {
            let col = normalize_collection_text(pos_args[0], bytes);
            emit_selection(node, bytes, col, SelectionKind::Min, out);
            return;
        }
        ("slices", "Max" | "MaxFunc") if !pos_args.is_empty() => {
            let col = normalize_collection_text(pos_args[0], bytes);
            emit_selection(node, bytes, col, SelectionKind::Max, out);
            return;
        }
        _ => {}
    }

    // Compound: C.sort/toSorted(cmp)[.reverse()/.toReversed()...].at(0 | -1) -> Min/Max
    if method == "at"
        && pos_args.len() == 1
        && let Some(info) = extract_sort_call(obj, bytes)
    {
        let is_last = if is_index_zero(pos_args[0], bytes) {
            Some(false)
        } else if is_index_last(pos_args[0], &info.base_col, bytes) {
            Some(true)
        } else {
            None
        };
        if let Some(is_last) = is_last {
            consume_sort_call(&info, true, consumed);
            let col = format_sort_collection(info.base_col, &info.key);
            emit_selection(
                node,
                bytes,
                col,
                sort_selection_kind(info.dir, is_last),
                out,
            );
            return;
        }
    }

    // Standalone: C.sort/toSorted(cmp)[.reverse()/.toReversed()...] -> SortAsc/SortDesc
    if matches!(method, "sort" | "toSorted" | "reverse" | "toReversed")
        && let Some(info) = extract_sort_call(node, bytes)
    {
        consume_sort_call(&info, false, consumed);
        let col = format_sort_collection(info.base_col, &info.key);
        let sk = match info.dir {
            SortDir::Asc => SelectionKind::SortAsc,
            SortDir::Desc => SelectionKind::SortDesc,
        };
        emit_selection(node, bytes, col, sk, out);
        return;
    }

    // Compound: C.filter(...).at(0) / .filter(...).findFirst() / .Where(...).First() -> Find
    if ((method == "at" && pos_args.len() == 1 && is_index_zero(pos_args[0], bytes))
        || (kind == "method_invocation" && method == "findFirst" && pos_args.is_empty())
        || (kind == "invocation_expression" && method == "First" && pos_args.is_empty()))
        && let Some((inner_obj, inner_method, _)) = extract_method_call_on(obj, bytes)
        && ((method != "First" && inner_method == "filter")
            || (method == "First" && inner_method == "Where"))
    {
        let col = normalize_collection_text(inner_obj, bytes);
        mark_consumed(unwrap_rust_expr(obj), consumed);
        emit_selection(node, bytes, col, SelectionKind::Find, out);
        return;
    }

    let is_ruby_recv_call = kind == "call" && node.child_by_field_name("receiver").is_some();
    let is_php_call = matches!(
        kind,
        "member_call_expression" | "nullsafe_member_call_expression"
    );
    let is_java_call = kind == "method_invocation";
    let is_csharp_call = kind == "invocation_expression";
    let is_java_php_ruby_method = is_java_call || is_php_call || is_ruby_recv_call;

    // Collection method calls.
    let kind = match method {
        "at" | "get" if pos_args.len() == 1 => {
            let idx = unwrap_parens(pos_args[0]);
            if is_string_like_kind(idx.kind()) {
                return;
            }
            let col = normalize_collection_text(obj, bytes);
            if is_index_zero(idx, bytes) {
                SelectionKind::First
            } else if is_index_last(idx, &col, bytes) {
                SelectionKind::Last
            } else if method == "at" || const_int_index(&norm_expr_text(node, bytes)).is_some() {
                SelectionKind::Index
            } else {
                return;
            }
        }
        "first" | "next" | "front" if pos_args.is_empty() => SelectionKind::First,
        "findFirst" if is_java_call && pos_args.is_empty() => SelectionKind::First,
        "First" if is_csharp_call && pos_args.is_empty() => SelectionKind::First,
        "last" | "next_back" | "back" if pos_args.is_empty() => SelectionKind::Last,
        "Last" if is_csharp_call && pos_args.is_empty() => SelectionKind::Last,
        "min" if pos_args.is_empty() || (is_java_php_ruby_method && pos_args.len() == 1) => {
            SelectionKind::Min
        }
        "min_by" | "min_by_key" => SelectionKind::Min,
        "Min" if is_csharp_call && pos_args.len() <= 1 => SelectionKind::Min,
        "max" if pos_args.is_empty() || (is_java_php_ruby_method && pos_args.len() == 1) => {
            SelectionKind::Max
        }
        "max_by" | "max_by_key" => SelectionKind::Max,
        "Max" if is_csharp_call && pos_args.len() <= 1 => SelectionKind::Max,
        "sum" if pos_args.is_empty() || (is_java_php_ruby_method && pos_args.len() == 1) => {
            SelectionKind::Sum
        }
        "Sum" if is_csharp_call && pos_args.len() <= 1 => SelectionKind::Sum,
        "average" if is_java_call && pos_args.is_empty() => SelectionKind::Average,
        "avg" if is_php_call && pos_args.len() <= 1 => SelectionKind::Average,
        "Average" if is_csharp_call && pos_args.len() <= 1 => SelectionKind::Average,
        "reduce" | "fold" => SelectionKind::Reduce,
        "reduceRight" => SelectionKind::ReduceRight,
        "find" => SelectionKind::Find,
        "detect" if is_ruby_recv_call => SelectionKind::Find,
        "findLast" | "rfind" => SelectionKind::FindLast,
        "filter" => SelectionKind::Filter,
        "Where" if is_csharp_call => SelectionKind::Filter,
        "select" | "reject" if is_ruby_recv_call => SelectionKind::Filter,
        "some" | "any" => SelectionKind::Some,
        "anyMatch" if is_java_call => SelectionKind::Some,
        "Any" if is_csharp_call => SelectionKind::Some,
        "any?" if is_ruby_recv_call => SelectionKind::Some,
        "every" | "all" => SelectionKind::Every,
        "allMatch" | "noneMatch" if is_java_call => SelectionKind::Every,
        "All" if is_csharp_call => SelectionKind::Every,
        "all?" if is_ruby_recv_call => SelectionKind::Every,
        "sort" if (is_php_call || is_ruby_recv_call) && pos_args.is_empty() => {
            SelectionKind::SortAsc
        }
        "sort_by" if is_ruby_recv_call => SelectionKind::SortAsc,
        "sortBy" if is_php_call => SelectionKind::SortAsc,
        "OrderBy" if is_csharp_call => SelectionKind::SortAsc,
        "sortByDesc" if is_php_call => SelectionKind::SortDesc,
        "OrderByDescending" if is_csharp_call => SelectionKind::SortDesc,
        _ => return,
    };

    let col = normalize_collection_text(obj, bytes);
    emit_selection(node, bytes, col, kind, out);
}

fn slot_eq_for_arith(a: &ExprSlot, b: &ExprSlot) -> bool {
    matches!(
        (a, b),
        (ExprSlot::Return, ExprSlot::Return)
            | (ExprSlot::Assign(_), ExprSlot::Assign(_))
            | (ExprSlot::Condition, ExprSlot::Condition)
            | (ExprSlot::CallArg, ExprSlot::CallArg)
            | (ExprSlot::Other, ExprSlot::Other)
    )
}

fn arith_op_code(op: ArithOp) -> u8 {
    match op {
        ArithOp::Add => 1,
        ArithOp::Sub => 2,
        ArithOp::Mul => 3,
        ArithOp::Div => 4,
        ArithOp::FloorDiv => 5,
        ArithOp::Rem => 6,
        ArithOp::Pow => 7,
        ArithOp::BitAnd => 8,
        ArithOp::BitOr => 9,
        ArithOp::BitXor => 10,
        ArithOp::Shl => 11,
        ArithOp::Shr => 12,
        ArithOp::UShr => 13,
    }
}

fn is_assoc_commutative(op: ArithOp) -> bool {
    matches!(
        op,
        ArithOp::Add | ArithOp::Mul | ArithOp::BitAnd | ArithOp::BitOr | ArithOp::BitXor
    )
}

fn unwrap_arith_parens<'a>(mut node: Node<'a>) -> Node<'a> {
    loop {
        match node.kind() {
            "parenthesized_expression" => {
                let Some(inner) = first_non_comment_named_child(node) else {
                    break;
                };
                node = inner;
            }
            "parenthesized_statements" => {
                let mut cursor = node.walk();
                let mut children = node
                    .named_children(&mut cursor)
                    .filter(|c| !is_comment_kind(c.kind()));
                let Some(first) = children.next() else {
                    break;
                };
                if children.next().is_some() {
                    break;
                }
                node = first;
            }
            _ => break,
        }
    }
    node
}

fn is_binary_arith_node(node: Node<'_>, bytes: &[u8]) -> bool {
    let n = unwrap_arith_parens(node);
    matches!(n.kind(), "binary_expression" | "binary_operator" | "binary")
        && n.child_by_field_name("operator")
            .and_then(|o| parse_arith_op(node_text(o, bytes).trim()))
            .is_some()
        && n.child_by_field_name("left").is_some()
        && n.child_by_field_name("right").is_some()
}

fn make_arith_bin(op: ArithOp, left: ArithTree, right: ArithTree) -> ArithTree {
    let code = arith_op_code(op);
    if is_assoc_commutative(op) {
        let mut children = Vec::new();
        for side in [left, right] {
            match side {
                ArithTree::Bin(c, sub) if c == code => children.extend(sub),
                other => children.push(other),
            }
        }
        children.sort();
        ArithTree::Bin(code, children)
    } else {
        ArithTree::Bin(code, vec![left, right])
    }
}

fn build_arith_tree_from_ast(node: Node<'_>, bytes: &[u8], depth: usize) -> Option<ArithTree> {
    if depth >= super::MAX_AST_DEPTH {
        return None;
    }
    let n = unwrap_arith_parens(node);
    if matches!(n.kind(), "binary_expression" | "binary_operator" | "binary")
        && let Some(op) = n
            .child_by_field_name("operator")
            .and_then(|o| parse_arith_op(node_text(o, bytes).trim()))
        && let (Some(left), Some(right)) = (
            n.child_by_field_name("left"),
            n.child_by_field_name("right"),
        )
    {
        let lt = build_arith_tree_from_ast(left, bytes, depth + 1)?;
        let rt = build_arith_tree_from_ast(right, bytes, depth + 1)?;
        return Some(make_arith_bin(op, lt, rt));
    }
    let text = norm_expr_text(n, bytes);
    let leaf = strip_outer_parens(&text);
    (!leaf.is_empty()).then(|| ArithTree::Leaf(leaf.to_string()))
}

fn collect_tree_leaves_and_ops(tree: &ArithTree, leaves: &mut Vec<String>, ops: &mut Vec<u8>) {
    match tree {
        ArithTree::Leaf(s) => leaves.push(s.clone()),
        ArithTree::Bin(code, children) => {
            for _ in 1..children.len() {
                ops.push(*code);
            }
            for child in children {
                collect_tree_leaves_and_ops(child, leaves, ops);
            }
        }
    }
}

fn regrouping_leaf_count(old: &ArithOpInfo, new: &ArithOpInfo) -> Option<usize> {
    if old.is_compound || new.is_compound || !slot_eq_for_arith(&old.slot, &new.slot) {
        return None;
    }
    let ot = old.arith_tree.as_ref()?;
    let nt = new.arith_tree.as_ref()?;
    if ot == nt {
        return None;
    }
    let (mut ol, mut oo) = (Vec::new(), Vec::new());
    let (mut nl, mut no) = (Vec::new(), Vec::new());
    collect_tree_leaves_and_ops(ot, &mut ol, &mut oo);
    collect_tree_leaves_and_ops(nt, &mut nl, &mut no);
    if ol.len() < 3 || ol.len() != nl.len() || oo.len() != no.len() {
        return None;
    }
    ol.sort();
    nl.sort();
    oo.sort();
    no.sort();
    (ol == nl && oo == no).then_some(ol.len())
}

pub fn diff_arith_ops(old: &[ArithOpInfo], new: &[ArithOpInfo]) -> Vec<ArithChange> {
    if old.is_empty() || new.is_empty() {
        return Vec::new();
    }

    let exact_match = |o: &ArithOpInfo, n: &ArithOpInfo| {
        if o.op != n.op {
            return false;
        }
        (o.left == n.left && o.right == n.right)
            || (o.op.is_commutative() && o.left == n.right && o.right == n.left)
    };

    if old.len() == 1 && new.len() == 1 {
        let o = &old[0];
        let n = &new[0];
        if exact_match(o, n) {
            return Vec::new();
        }
        let same_order = o.left == n.left && o.right == n.right;
        let rev_order = o.left == n.right && o.right == n.left;
        if o.op != n.op && (same_order || rev_order) {
            return vec![ArithChange {
                old: o.clone(),
                new: n.clone(),
                operand_swapped: !same_order,
                regrouped: false,
            }];
        }
        if !o.op.is_commutative() && o.op == n.op && rev_order && o.left != o.right {
            return vec![ArithChange {
                old: o.clone(),
                new: n.clone(),
                operand_swapped: true,
                regrouped: false,
            }];
        }
        if regrouping_leaf_count(o, n).is_some() {
            return vec![ArithChange {
                old: o.clone(),
                new: n.clone(),
                operand_swapped: false,
                regrouped: true,
            }];
        }
        return Vec::new();
    }

    let mut old_used = vec![false; old.len()];
    let mut new_used = vec![false; new.len()];

    // Pass 1a: exact (op, left, right) preferring same slot.
    for (oi, o) in old.iter().enumerate() {
        for (ni, n) in new.iter().enumerate() {
            if !new_used[ni] && slot_eq_for_arith(&o.slot, &n.slot) && exact_match(o, n) {
                old_used[oi] = true;
                new_used[ni] = true;
                break;
            }
        }
    }
    // Pass 1b: exact (op, left, right) ignoring slot / is_compound.
    for (oi, o) in old.iter().enumerate() {
        if old_used[oi] {
            continue;
        }
        for (ni, n) in new.iter().enumerate() {
            if !new_used[ni] && exact_match(o, n) {
                old_used[oi] = true;
                new_used[ni] = true;
                break;
            }
        }
    }

    if old_used.iter().all(|&u| u) || new_used.iter().all(|&u| u) {
        return Vec::new();
    }

    let len_o = old.len().max(1) as f64;
    let len_n = new.len().max(1) as f64;
    let pair_score = |oi: usize, o: &ArithOpInfo, ni: usize, n: &ArithOpInfo| {
        let mut score = 0.0;
        if slot_eq_for_arith(&o.slot, &n.slot) {
            score += 100.0;
        }
        if o.target_name.is_some() && o.target_name == n.target_name {
            score += 50.0;
        }
        let rel_dist = (oi as f64 / len_o - ni as f64 / len_n).abs();
        score + (1.0 - rel_dist) * 10.0
    };

    let mut changes = Vec::new();

    // Pass 2a: operator changed on matching operands (either order).
    let mut op_cands: Vec<(f64, usize, usize, bool)> = Vec::new();
    for (oi, o) in old.iter().enumerate() {
        if old_used[oi] {
            continue;
        }
        for (ni, n) in new.iter().enumerate() {
            if new_used[ni] || o.op == n.op {
                continue;
            }
            let same_order = o.left == n.left && o.right == n.right;
            let rev_order = o.left == n.right && o.right == n.left;
            if !same_order && !rev_order {
                continue;
            }
            op_cands.push((pair_score(oi, o, ni, n), oi, ni, !same_order));
        }
    }
    op_cands.sort_by(|a, b| {
        b.0.total_cmp(&a.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
    });
    for (_, oi, ni, swapped) in op_cands {
        if old_used[oi] || new_used[ni] {
            continue;
        }
        old_used[oi] = true;
        new_used[ni] = true;
        changes.push(ArithChange {
            old: old[oi].clone(),
            new: new[ni].clone(),
            operand_swapped: swapped,
            regrouped: false,
        });
    }

    // Pass 2b: non-commutative operand swap (e.g. a - b -> b - a, a / b -> b / a).
    let mut swap_cands: Vec<(f64, usize, usize)> = Vec::new();
    for (oi, o) in old.iter().enumerate() {
        if old_used[oi] || o.op.is_commutative() {
            continue;
        }
        for (ni, n) in new.iter().enumerate() {
            if new_used[ni] || o.op != n.op {
                continue;
            }
            if o.left == n.right && o.right == n.left && o.left != o.right {
                swap_cands.push((pair_score(oi, o, ni, n), oi, ni));
            }
        }
    }
    swap_cands.sort_by(|a, b| {
        b.0.total_cmp(&a.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
    });
    for (_, oi, ni) in swap_cands {
        if old_used[oi] || new_used[ni] {
            continue;
        }
        old_used[oi] = true;
        new_used[ni] = true;
        changes.push(ArithChange {
            old: old[oi].clone(),
            new: new[ni].clone(),
            operand_swapped: true,
            regrouped: false,
        });
    }

    // Pass 2c: precedence regrouping on the same ExprSlot (e.g. `(a + b) * c` -> `a + b * c`),
    // ignoring redundant explicit parens (`a & b | c` -> `(a & b) | c`).
    let mut regroup_cands: Vec<(f64, usize, usize, usize)> = Vec::new();
    for (oi, o) in old.iter().enumerate() {
        if old_used[oi] {
            continue;
        }
        for (ni, n) in new.iter().enumerate() {
            if new_used[ni] {
                continue;
            }
            if let Some(leaf_count) = regrouping_leaf_count(o, n) {
                regroup_cands.push((pair_score(oi, o, ni, n), leaf_count, oi, ni));
            }
        }
    }
    regroup_cands.sort_by(|a, b| {
        b.0.total_cmp(&a.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| a.2.cmp(&b.2))
            .then_with(|| a.3.cmp(&b.3))
    });
    for (_, _, oi, ni) in regroup_cands {
        if old_used[oi] || new_used[ni] {
            continue;
        }
        old_used[oi] = true;
        new_used[ni] = true;
        changes.push(ArithChange {
            old: old[oi].clone(),
            new: new[ni].clone(),
            operand_swapped: false,
            regrouped: true,
        });
    }

    changes.sort_by_key(|c| (c.new.line, c.old.line));
    changes
}

fn selection_slot_exact(a: &ExprSlot, b: &ExprSlot) -> bool {
    match (a, b) {
        (ExprSlot::Return, ExprSlot::Return)
        | (ExprSlot::Condition, ExprSlot::Condition)
        | (ExprSlot::CallArg, ExprSlot::CallArg)
        | (ExprSlot::Other, ExprSlot::Other) => true,
        (ExprSlot::Assign(la), ExprSlot::Assign(lb)) => la == lb,
        _ => false,
    }
}

fn selection_slots_compatible(old: &SelectionInfo, new: &SelectionInfo) -> bool {
    match (&old.slot, &new.slot) {
        (ExprSlot::Condition, ExprSlot::Condition) => true,
        (ExprSlot::Condition, _) | (_, ExprSlot::Condition) => false,
        (ExprSlot::Return, ExprSlot::Return) => true,
        (ExprSlot::Assign(a), ExprSlot::Assign(b)) => a == b,
        (ExprSlot::CallArg, ExprSlot::CallArg) => true,
        (ExprSlot::Assign(_), ExprSlot::Return) | (ExprSlot::Return, ExprSlot::Assign(_)) => true,
        (ExprSlot::Other, ExprSlot::Return | ExprSlot::Assign(_))
        | (ExprSlot::Return | ExprSlot::Assign(_), ExprSlot::Other) => {
            old.line.abs_diff(new.line) <= 3
        }
        (ExprSlot::Other, ExprSlot::Other) => true,
        _ => false,
    }
}

fn const_int_index(raw: &str) -> Option<usize> {
    let s = raw.trim();
    let inner = if s.ends_with(']')
        && let Some(pos) = s.rfind('[')
    {
        s.strip_suffix(']')?.get(pos + 1..)?
    } else {
        let pos = s.rfind(".at(").or_else(|| s.rfind(".get("))?;
        let paren = s[pos..].find('(')? + pos;
        s.strip_suffix(')')?.get(paren + 1..)?
    };
    let trimmed = inner.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    trimmed.parse::<usize>().ok()
}

fn selection_exact_match(a: &SelectionInfo, b: &SelectionInfo) -> bool {
    if a.collection != b.collection || a.kind != b.kind {
        return false;
    }
    if a.kind == SelectionKind::Index
        && let (Some(ia), Some(ib)) = (const_int_index(&a.raw), const_int_index(&b.raw))
    {
        return ia == ib;
    }
    true
}

fn selection_pairable_info(old: &SelectionInfo, new: &SelectionInfo) -> bool {
    if old.collection != new.collection {
        return false;
    }
    if matches!(old.kind, SelectionKind::First | SelectionKind::Index)
        && matches!(new.kind, SelectionKind::First | SelectionKind::Index)
        && let (Some(oi), Some(ni)) = (const_int_index(&old.raw), const_int_index(&new.raw))
    {
        return oi != ni;
    }
    selection_kinds_pairable(old.kind, new.kind)
}

fn selection_kinds_pairable(a: SelectionKind, b: SelectionKind) -> bool {
    if a == b {
        return false;
    }
    if matches!(a, SelectionKind::SortAsc | SelectionKind::SortDesc)
        || matches!(b, SelectionKind::SortAsc | SelectionKind::SortDesc)
    {
        return matches!(
            (a, b),
            (SelectionKind::SortAsc, SelectionKind::SortDesc)
                | (SelectionKind::SortDesc, SelectionKind::SortAsc)
        );
    }
    !matches!(
        (a, b),
        (
            SelectionKind::Index,
            SelectionKind::First | SelectionKind::Last
        ) | (
            SelectionKind::First | SelectionKind::Last,
            SelectionKind::Index
        )
    )
}

pub fn diff_selections(old: &[SelectionInfo], new: &[SelectionInfo]) -> Vec<SelectionChange> {
    if old.is_empty() || new.is_empty() {
        return Vec::new();
    }
    if old.len() == 1 && new.len() == 1 {
        let o = &old[0];
        let n = &new[0];
        if o.collection == n.collection {
            if selection_exact_match(o, n) {
                return Vec::new();
            }
            if selection_pairable_info(o, n) && selection_slots_compatible(o, n) {
                return vec![SelectionChange {
                    old: o.clone(),
                    new: n.clone(),
                }];
            }
        }
        return Vec::new();
    }
    let mut old_used = vec![false; old.len()];
    let mut new_used = vec![false; new.len()];

    // Pass 1a: exact (collection, kind[, const index]) with same slot.
    for (oi, o) in old.iter().enumerate() {
        for (ni, n) in new.iter().enumerate() {
            if !new_used[ni]
                && selection_exact_match(o, n)
                && selection_slot_exact(&o.slot, &n.slot)
            {
                old_used[oi] = true;
                new_used[ni] = true;
                break;
            }
        }
    }
    // Pass 1b: exact (collection, kind[, const index]) across any slot.
    for (oi, o) in old.iter().enumerate() {
        if old_used[oi] {
            continue;
        }
        for (ni, n) in new.iter().enumerate() {
            if !new_used[ni] && selection_exact_match(o, n) {
                old_used[oi] = true;
                new_used[ni] = true;
                break;
            }
        }
    }

    if old_used.iter().all(|&u| u) || new_used.iter().all(|&u| u) {
        return Vec::new();
    }

    let len_o = old.len().max(1) as f64;
    let len_n = new.len().max(1) as f64;
    let mut cands: Vec<(f64, usize, usize)> = Vec::new();
    for (oi, o) in old.iter().enumerate() {
        if old_used[oi] {
            continue;
        }
        for (ni, n) in new.iter().enumerate() {
            if new_used[ni] || !selection_pairable_info(o, n) || !selection_slots_compatible(o, n) {
                continue;
            }
            let mut score = 0.0;
            if selection_slot_exact(&o.slot, &n.slot) {
                score += 100.0;
            } else if matches!(
                (&o.slot, &n.slot),
                (ExprSlot::Assign(_), ExprSlot::Return) | (ExprSlot::Return, ExprSlot::Assign(_))
            ) {
                score += 50.0;
            }
            if o.target_name.is_some() && o.target_name == n.target_name {
                score += 50.0;
            }
            let rel_dist = (oi as f64 / len_o - ni as f64 / len_n).abs();
            score += (1.0 - rel_dist) * 10.0;
            cands.push((score, oi, ni));
        }
    }
    cands.sort_by(|a, b| {
        b.0.total_cmp(&a.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
    });

    let mut changes = Vec::new();
    for (_, oi, ni) in cands {
        if old_used[oi] || new_used[ni] {
            continue;
        }
        old_used[oi] = true;
        new_used[ni] = true;
        changes.push(SelectionChange {
            old: old[oi].clone(),
            new: new[ni].clone(),
        });
    }

    changes.sort_by_key(|c| (c.new.line, c.old.line));
    changes
}
