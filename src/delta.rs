use std::collections::{BTreeSet, HashMap, HashSet};

use rayon::prelude::*;
use serde::Serialize;

use crate::classify::{FileTier, classify_path};
use crate::group::js_import_matches_path;
use crate::ir::{
    ApiProp, ApiReturnObject, ApiSurface, ConditionInfo, ConditionKind, ErrorSpan, FileSemantics,
    IgnoreDirective, Import, PrimitiveKind, RiskPrimitive, Span, Symbol, SymbolKind, Visibility,
};
use crate::lang::cond::{
    InversionKind, ReplacementDelta, ThresholdDelta, are_logically_equivalent,
    detect_exact_inversion, detect_literal_changing_range_inversion, detect_replacement,
    detect_threshold_change, expr_refs, is_int_boundary_equivalent, is_strictness_equivalent,
    is_true_logical_complement, same_skeleton,
};
use crate::lang::expr::{ArithChange, SelectionChange, diff_arith_ops, diff_selections};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConditionChangeKind {
    Inverted(InversionKind),
    ThresholdChanged(ThresholdDelta),
    Replaced(ReplacementDelta),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiChangeKind {
    Unchanged,
    OptionalPropAdded(Vec<String>),
    RequiredPropAdded(Vec<String>),
    RequiredPropRemoved(Vec<String>),
    OptionalPropRemoved(Vec<String>),
    ReturnTypeChanged { breaking: bool, detail: String },
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConditionChange {
    pub old: ConditionInfo,
    pub new: ConditionInfo,
    pub kind: ConditionChangeKind,
}

pub const SYNTAX_ERROR_PAD_LINES: usize = 3;
pub const INTRA_FILE_JACCARD_THRESHOLD: f64 = 0.70;
pub const INTRA_FILE_CONTAINMENT_THRESHOLD: f64 = 0.80;
pub const INTRA_FILE_CONTAINMENT_MIN_TOKENS: usize = 12;
pub const CROSS_FILE_JACCARD_THRESHOLD: f64 = 0.85;
pub const CROSS_FILE_MIN_TOKENS: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum DeltaKind {
    Added,
    Removed,
    Moved {
        other_path: Option<String>,
        other_line: Option<usize>,
    },
    SignatureChanged {
        old_sig: String,
        new_sig: String,
    },
    BodyChanged,
    FormattingOnly,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SymbolDelta {
    pub name: String,
    pub qualified_name: String,
    pub kind: SymbolKind,
    pub visibility: Visibility,
    pub is_test: bool,
    pub change: DeltaKind,
    pub old_line: Option<usize>,
    pub new_line: Option<usize>,
    pub old_span: Option<Span>,
    pub new_span: Option<Span>,
    pub old_assertions: u32,
    pub new_assertions: u32,
    pub assertion_delta: i64,
    #[serde(skip)]
    pub old_weak_assertions: u32,
    #[serde(skip)]
    pub new_weak_assertions: u32,
    pub old_guards: u32,
    pub new_guards: u32,
    pub guard_delta: i64,
    pub old_auth_guards: u16,
    pub new_auth_guards: u16,
    pub auth_guard_delta: i64,
    pub old_error_handlers: u32,
    pub new_error_handlers: u32,
    pub error_handler_delta: i64,
    #[serde(skip)]
    pub removed_guards: Vec<ConditionInfo>,
    #[serde(skip)]
    pub condition_changes: Vec<ConditionChange>,
    #[serde(skip)]
    pub arith_changes: Vec<ArithChange>,
    #[serde(skip)]
    pub selection_changes: Vec<SelectionChange>,
    #[serde(skip)]
    pub api_change: Option<ApiChangeKind>,
    /// Lazily populated only when the file contains a negative guard or error-handler delta.
    #[serde(skip)]
    pub old_call_targets: HashMap<String, usize>,
    /// Lazily populated only when the file contains a negative guard or error-handler delta.
    #[serde(skip)]
    pub new_call_targets: HashMap<String, usize>,
    pub overlaps_error: bool,
    #[serde(skip)]
    pub export_dropped: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PrimitiveDelta {
    pub kind: PrimitiveKind,
    pub fingerprint: u64,
    pub span: Span,
    pub in_test: bool,
    pub detail: String,
    pub moved: bool,
    pub overlaps_error: bool,
}

#[derive(Debug, Clone, Default)]
pub struct FileDelta {
    pub path: String,
    pub symbols: Vec<SymbolDelta>,
    pub introduced_primitives: Vec<PrimitiveDelta>,
    pub removed_primitives: Vec<(PrimitiveKind, u64, bool)>,
    pub old_syntax_errors: Vec<ErrorSpan>,
    pub new_syntax_errors: Vec<ErrorSpan>,
    pub ignores: Vec<IgnoreDirective>,
    pub new_test_spans: Vec<(usize, usize)>,
    pub file_level_auth_guards_added: bool,
    pub added_imports: Vec<Import>,
    pub imports_changed: bool,
    pub exports_changed: bool,
    pub had_semantics: bool,
    pub had_both_sides: bool,
    pub is_formatting_only: bool,
    pub is_pure_move: bool,
    pub has_behavioral_change: bool,
}

/// Internal record keeping token/hash data for Stage B cross-file matching.
struct CrossCandidate {
    file_idx: usize,
    sym_idx: usize,
    orig_sym_idx: usize,
    kind: SymbolKind,
    name: String,
    is_test: bool,
    body_hash: u64,
    tokens: Vec<String>,
    path: String,
    line: usize,
    span: Span,
}

/// Localized syntax-error guard: true if `span` overlaps or lies within `pad_lines`
/// of any leaf syntax error span.
pub fn overlaps_syntax_error(span: Span, errors: &[ErrorSpan], pad_lines: usize) -> bool {
    errors.iter().any(|err| {
        let start = err.start_line.saturating_sub(pad_lines);
        let end = err.end_line.saturating_add(pad_lines);
        span.start_line <= end && span.end_line >= start
    })
}

fn kinds_compatible(a: SymbolKind, b: SymbolKind) -> bool {
    a == b
        || matches!(
            (a, b),
            (SymbolKind::Function, SymbolKind::Method) | (SymbolKind::Method, SymbolKind::Function)
        )
}

/// Multiset Jaccard similarity: sum(min(c1, c2)) / sum(max(c1, c2)).
pub fn token_jaccard(a: &[String], b: &[String]) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 0.0;
    }
    let mut counts_a: HashMap<&str, usize> = HashMap::with_capacity(a.len());
    for t in a {
        *counts_a.entry(t.as_str()).or_insert(0) += 1;
    }
    let mut counts_b: HashMap<&str, usize> = HashMap::with_capacity(b.len());
    for t in b {
        *counts_b.entry(t.as_str()).or_insert(0) += 1;
    }
    let mut inter = 0usize;
    let mut union = 0usize;
    for (tok, &ca) in &counts_a {
        let cb = counts_b.get(tok).copied().unwrap_or(0);
        inter += ca.min(cb);
        union += ca.max(cb);
    }
    for (tok, &cb) in &counts_b {
        if !counts_a.contains_key(tok) {
            union += cb;
        }
    }
    if union == 0 {
        0.0
    } else {
        inter as f64 / union as f64
    }
}

/// Multiset containment of `needle` inside `haystack`: sum(min(c1, c2)) / sum(c1).
/// Used to match renamed/expanded tests whose symmetric Jaccard drops when new assertions are added.
pub fn token_containment(needle: &[String], haystack: &[String]) -> f64 {
    if needle.is_empty() {
        return 0.0;
    }
    let mut counts_h: HashMap<&str, usize> = HashMap::with_capacity(haystack.len());
    for t in haystack {
        *counts_h.entry(t.as_str()).or_insert(0) += 1;
    }
    let mut inter = 0usize;
    for t in needle {
        if let Some(c) = counts_h.get_mut(t.as_str())
            && *c > 0
        {
            *c -= 1;
            inter += 1;
        }
    }
    inter as f64 / needle.len() as f64
}

fn is_js_ts_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    [".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"]
        .iter()
        .any(|ext| lower.ends_with(ext))
}

fn is_ts_type_kind(kind: SymbolKind) -> bool {
    matches!(kind, SymbolKind::Interface | SymbolKind::TypeAlias)
}

fn is_relative_js_specifier(src: &str) -> bool {
    matches!(src, "." | "..") || src.starts_with("./") || src.starts_with("../")
}

fn is_default_sym_span(sem: &FileSemantics, span: Span) -> bool {
    sem.default_export_spans
        .iter()
        .any(|&(s, e)| s == span.start_byte && e == span.end_byte)
}

fn file_exports_symbol(
    file_idx: usize,
    sym_name: &str,
    rem_is_type: bool,
    items: &[(String, Option<&FileSemantics>, Option<&FileSemantics>)],
    visited: &mut HashSet<(usize, String)>,
) -> bool {
    if !visited.insert((file_idx, sym_name.to_string())) {
        return false;
    }
    let Some(sem) = items[file_idx].2 else {
        return false;
    };
    let has_pub_sym = sym_name != "default"
        && sem.symbols.iter().any(|s| {
            s.visibility == Visibility::Public
                && s.kind != SymbolKind::Method
                && s.name == sym_name
                && !is_default_sym_span(sem, s.span)
                && (rem_is_type || !is_ts_type_kind(s.kind))
        });
    if has_pub_sym {
        return true;
    }
    let has_local_export = sem.exports.iter().any(|e| {
        e.name == sym_name
            && !sem
                .reexports
                .iter()
                .any(|r| r.line == e.line && r.exported_name == e.name)
    });
    if has_local_export {
        return true;
    }
    let from_path = &items[file_idx].0;
    sem.reexports.iter().any(|r| {
        if r.is_namespace || (r.is_type && !rem_is_type) {
            return false;
        }
        if !r.is_star && r.exported_name == sym_name {
            if !is_relative_js_specifier(&r.source) {
                return true;
            }
            let target_name = r.orig_name.as_deref().unwrap_or(sym_name);
            return items.iter().enumerate().any(|(ti, (tpath, _, _))| {
                ti != file_idx
                    && js_import_matches_path(from_path, &r.source, tpath)
                    && file_exports_symbol(ti, target_name, rem_is_type, items, visited)
            });
        }
        r.is_star
            && sym_name != "default"
            && is_relative_js_specifier(&r.source)
            && items.iter().enumerate().any(|(ti, (tpath, _, _))| {
                ti != file_idx
                    && js_import_matches_path(from_path, &r.source, tpath)
                    && file_exports_symbol(ti, sym_name, rem_is_type, items, visited)
            })
    })
}

fn is_moved_export_preserved(
    rem: &CrossCandidate,
    add: &CrossCandidate,
    items: &[(String, Option<&FileSemantics>, Option<&FileSemantics>)],
) -> bool {
    let rem_is_type = is_ts_type_kind(rem.kind);
    let rem_is_default = rem.name == "default"
        || items[rem.file_idx]
            .1
            .is_some_and(|s| is_default_sym_span(s, rem.span));
    let rem_export_name = if rem_is_default {
        "default"
    } else {
        rem.name.as_str()
    };
    let add_is_default = add.name == "default"
        || items[add.file_idx]
            .2
            .is_some_and(|s| is_default_sym_span(s, add.span));
    let add_export_name = if add_is_default {
        "default"
    } else {
        add.name.as_str()
    };
    // 1 & 2. Local non-reexport definition/export or verified named/star re-export.
    if file_exports_symbol(
        rem.file_idx,
        rem_export_name,
        rem_is_type,
        items,
        &mut HashSet::new(),
    ) {
        return true;
    }
    // 3. Non-test local consumers in the diff updated from old path to exported destination with none left stale.
    if !file_exports_symbol(
        add.file_idx,
        add_export_name,
        rem_is_type,
        items,
        &mut HashSet::new(),
    ) {
        return false;
    }
    let mut updated_any = false;
    let mut stale_any = false;
    for (path, old_sem, new_sem) in items {
        if classify_path(path) == FileTier::Test {
            continue;
        }
        let old_has_rem = old_sem.is_some_and(|s| {
            s.import_refs.iter().any(|imp| {
                (!imp.is_type || rem_is_type)
                    && imp.exported_name == rem_export_name
                    && js_import_matches_path(path, &imp.source, &rem.path)
            })
        });
        let new_has_rem = new_sem.is_some_and(|s| {
            s.import_refs.iter().any(|imp| {
                (!imp.is_type || rem_is_type)
                    && imp.exported_name == rem_export_name
                    && js_import_matches_path(path, &imp.source, &rem.path)
            })
        });
        let new_reexports_rem = path != &rem.path
            && new_sem.is_some_and(|s| {
                s.reexports.iter().any(|r| {
                    (!r.is_type || rem_is_type)
                        && js_import_matches_path(path, &r.source, &rem.path)
                        && (r.is_namespace
                            || (!r.is_star
                                && r.orig_name.as_deref().unwrap_or(&r.exported_name)
                                    == rem_export_name)
                            || (r.is_star && !rem_is_default))
                })
            });
        let new_has_add = new_sem.is_some_and(|s| {
            s.import_refs.iter().any(|imp| {
                (!imp.is_type || rem_is_type)
                    && imp.exported_name == add_export_name
                    && js_import_matches_path(path, &imp.source, &add.path)
            })
        });
        if new_has_rem || new_reexports_rem {
            stale_any = true;
        }
        if old_has_rem && new_has_add {
            updated_any = true;
        }
    }
    updated_any && !stale_any
}

fn ident_tokens(tokens: &[String]) -> Vec<String> {
    tokens
        .iter()
        .filter(|t| t.len() >= 2 && t.bytes().any(|b| b.is_ascii_alphanumeric()))
        .cloned()
        .collect()
}

/// Compute Stage A intra-file deltas for every file, then Stage B cross-file move
/// suppression across the whole diff.
pub fn compute_diff_deltas(
    items: &[(String, Option<&FileSemantics>, Option<&FileSemantics>)],
) -> Vec<FileDelta> {
    let mut deltas = Vec::with_capacity(items.len());
    let mut pending_new_sym_indices: Vec<Option<Vec<Option<usize>>>> =
        Vec::with_capacity(items.len());
    let mut added_candidates: Vec<CrossCandidate> = Vec::new();
    let mut removed_candidates: Vec<CrossCandidate> = Vec::new();

    // Stage A: intra-file matching and primitive differencing.
    let stage_a_results: Vec<_> = items
        .par_iter()
        .enumerate()
        .map(|(file_idx, (path, old_sem, new_sem))| {
            (file_idx, stage_a_file(path, *old_sem, *new_sem))
        })
        .collect();
    for (file_idx, (delta, added_syms, removed_syms, pending_new_indices)) in stage_a_results {
        let path = &items[file_idx].0;
        for (sym_idx, orig_sym_idx, sym) in added_syms {
            added_candidates.push(CrossCandidate {
                file_idx,
                sym_idx,
                orig_sym_idx,
                kind: sym.kind,
                name: sym.name.clone(),
                is_test: sym.is_test,
                body_hash: sym.body_hash,
                tokens: sym.normalized_tokens.clone(),
                path: path.clone(),
                line: sym.span.start_line,
                span: sym.span,
            });
        }
        for (sym_idx, orig_sym_idx, sym) in removed_syms {
            removed_candidates.push(CrossCandidate {
                file_idx,
                sym_idx,
                orig_sym_idx,
                kind: sym.kind,
                name: sym.name.clone(),
                is_test: sym.is_test,
                body_hash: sym.body_hash,
                tokens: sym.normalized_tokens.clone(),
                path: path.clone(),
                line: sym.span.start_line,
                span: sym.span,
            });
        }
        deltas.push(delta);
        pending_new_sym_indices.push(pending_new_indices);
    }

    // Stage B (symbols): cross-file move suppression (greedy best-pair).
    // ponytail: O(R * A) cross-file scan; index by body_hash if >5k unmatched symbols.
    let mut pairs: Vec<(u8, f64, usize, usize)> = Vec::new();
    for (ri, rem) in removed_candidates.iter().enumerate() {
        for (ai, add) in added_candidates.iter().enumerate() {
            if rem.file_idx == add.file_idx
                || rem.is_test != add.is_test
                || !kinds_compatible(rem.kind, add.kind)
            {
                continue;
            }
            let exact_body = rem.body_hash == add.body_hash
                && (rem.tokens.len() >= 4 || (rem.name == add.name && !rem.tokens.is_empty()));
            if exact_body {
                let tier = if rem.name == add.name { 3 } else { 2 };
                pairs.push((tier, 1.0, ri, ai));
                continue;
            }
            if rem.tokens.len() >= CROSS_FILE_MIN_TOKENS
                && add.tokens.len() >= CROSS_FILE_MIN_TOKENS
            {
                let sim = token_jaccard(&rem.tokens, &add.tokens);
                if sim >= CROSS_FILE_JACCARD_THRESHOLD {
                    pairs.push((1, sim, ri, ai));
                }
            }
        }
    }

    pairs.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.total_cmp(&a.1))
            .then_with(|| a.2.cmp(&b.2))
            .then_with(|| a.3.cmp(&b.3))
    });

    let mut rem_used = vec![false; removed_candidates.len()];
    let mut add_used = vec![false; added_candidates.len()];
    let mut moved_triggered_call_targets = vec![false; deltas.len()];
    for (tier, _sim, ri, ai) in pairs {
        if rem_used[ri] || add_used[ai] {
            continue;
        }
        rem_used[ri] = true;
        add_used[ai] = true;
        let rem = &removed_candidates[ri];
        let add = &added_candidates[ai];
        deltas[rem.file_idx].symbols[rem.sym_idx].change = DeltaKind::Moved {
            other_path: Some(add.path.clone()),
            other_line: Some(add.line),
        };
        let add_delta = &mut deltas[add.file_idx].symbols[add.sym_idx];
        add_delta.change = DeltaKind::Moved {
            other_path: Some(rem.path.clone()),
            other_line: Some(rem.line),
        };
        // Non-exact cross-file move: run semantic sub-diff so stealth guard drops,
        // condition inversions, and assertion drops during a move are still caught.
        if tier == 1
            && rem.body_hash != add.body_hash
            && let (Some(old_sem), Some(new_sem)) = (items[rem.file_idx].1, items[add.file_idx].2)
            && let (Some(os), Some(ns)) = (
                old_sem.symbols.get(rem.orig_sym_idx),
                new_sem.symbols.get(add.orig_sym_idx),
            )
        {
            let (removed_guards, condition_changes) = diff_conditions(
                &os.conditions,
                &ns.conditions,
                &os.signature,
                &ns.signature,
                &os.normalized_tokens,
                &ns.normalized_tokens,
            );
            let arith_changes = diff_arith_ops(&os.arith_ops, &ns.arith_ops);
            let selection_changes = diff_selections(&os.selections, &ns.selections);
            let old_eff = effective_assertions(os, &old_sem.symbols);
            let new_eff = effective_assertions(ns, &new_sem.symbols);
            add_delta.old_line = Some(os.span.start_line);
            add_delta.old_span = Some(os.span);
            add_delta.old_assertions = old_eff;
            add_delta.new_assertions = new_eff;
            add_delta.assertion_delta = i64::from(new_eff) - i64::from(old_eff);
            add_delta.old_weak_assertions = os.weak_assertion_count;
            add_delta.new_weak_assertions = ns.weak_assertion_count;
            add_delta.old_guards = os.guard_count;
            add_delta.new_guards = ns.guard_count;
            add_delta.guard_delta = i64::from(ns.guard_count) - i64::from(os.guard_count);
            add_delta.old_auth_guards = os.auth_guard_count;
            add_delta.new_auth_guards = ns.auth_guard_count;
            add_delta.auth_guard_delta =
                i64::from(ns.auth_guard_count) - i64::from(os.auth_guard_count);
            add_delta.old_error_handlers = os.error_handler_count;
            add_delta.new_error_handlers = ns.error_handler_count;
            add_delta.error_handler_delta =
                i64::from(ns.error_handler_count) - i64::from(os.error_handler_count);
            add_delta.removed_guards = removed_guards;
            add_delta.condition_changes = condition_changes;
            add_delta.arith_changes = arith_changes;
            add_delta.selection_changes = selection_changes;
            if add_delta.guard_delta < 0 || add_delta.error_handler_delta < 0 {
                moved_triggered_call_targets[add.file_idx] = true;
                add_delta.old_call_targets =
                    call_targets_from_tokens(&os.normalized_tokens, &os.name);
                add_delta.new_call_targets =
                    call_targets_from_tokens(&ns.normalized_tokens, &ns.name);
            }
        }
        let rem_vis = deltas[rem.file_idx].symbols[rem.sym_idx].visibility;
        if is_js_ts_path(&rem.path)
            && rem_vis == Visibility::Public
            && rem.kind != SymbolKind::Method
            && items[rem.file_idx].2.is_some()
            && !is_moved_export_preserved(rem, add, items)
        {
            deltas[rem.file_idx].symbols[rem.sym_idx].export_dropped = true;
        }
    }

    for (file_idx, triggered) in moved_triggered_call_targets.into_iter().enumerate() {
        if triggered
            && let Some(new_indices) = &pending_new_sym_indices[file_idx]
            && let Some(new_sem) = items[file_idx].2
        {
            for (sym, ni) in deltas[file_idx]
                .symbols
                .iter_mut()
                .zip(new_indices.iter().copied())
            {
                if sym.new_call_targets.is_empty()
                    && let Some(ni) = ni
                    && let Some(ns) = new_sem.symbols.get(ni)
                {
                    sym.new_call_targets =
                        call_targets_from_tokens(&ns.normalized_tokens, &ns.name);
                }
            }
        }
    }

    // Stage B (primitives): cross-file `(kind, fingerprint, in_test)` move suppression.
    let mut removed_prim_counts: HashMap<(PrimitiveKind, u64, bool), usize> = HashMap::new();
    for delta in &deltas {
        for &(kind, fp, in_test) in &delta.removed_primitives {
            *removed_prim_counts.entry((kind, fp, in_test)).or_insert(0) += 1;
        }
    }

    let mut file_order: Vec<usize> = (0..deltas.len()).collect();
    file_order.sort_by(|&a, &b| deltas[a].path.cmp(&deltas[b].path));
    let mut moved_removed_prim_counts: HashMap<(PrimitiveKind, u64, bool), usize> = HashMap::new();
    for &idx in &file_order {
        for prim in &mut deltas[idx].introduced_primitives {
            if let Some(count) =
                removed_prim_counts.get_mut(&(prim.kind, prim.fingerprint, prim.in_test))
                && *count > 0
            {
                *count -= 1;
                prim.moved = true;
                *moved_removed_prim_counts
                    .entry((prim.kind, prim.fingerprint, prim.in_test))
                    .or_insert(0) += 1;
            }
        }
    }

    // Track per-file summary flags after Stage B.
    for delta in &mut deltas {
        let mut unmatched_removed_prims = 0usize;
        for &(kind, fp, in_test) in &delta.removed_primitives {
            if let Some(c) = moved_removed_prim_counts.get_mut(&(kind, fp, in_test))
                && *c > 0
            {
                *c -= 1;
            } else {
                unmatched_removed_prims += 1;
            }
        }

        let has_unmoved_prim = delta.introduced_primitives.iter().any(|p| !p.moved);
        let has_moved_regression = delta.symbols.iter().any(|s| {
            matches!(s.change, DeltaKind::Moved { .. }) && s.new_line.is_some() && has_regression(s)
        });
        let has_behavioral_sym = delta.symbols.iter().any(|s| {
            matches!(
                s.change,
                DeltaKind::Added
                    | DeltaKind::Removed
                    | DeltaKind::SignatureChanged { .. }
                    | DeltaKind::BodyChanged
            )
        });
        let has_export_dropped = delta.symbols.iter().any(|s| s.export_dropped);
        delta.has_behavioral_change =
            has_behavioral_sym || has_unmoved_prim || has_moved_regression || has_export_dropped;

        if delta.had_semantics {
            let all_moved = !delta.symbols.is_empty()
                && delta
                    .symbols
                    .iter()
                    .all(|s| matches!(s.change, DeltaKind::Moved { .. }))
                && !has_unmoved_prim
                && !has_moved_regression
                && !has_export_dropped
                && unmatched_removed_prims == 0;
            delta.is_pure_move = all_moved;

            let all_formatting = delta.had_both_sides
                && !delta.symbols.is_empty()
                && delta
                    .symbols
                    .iter()
                    .all(|s| matches!(s.change, DeltaKind::FormattingOnly))
                && delta.introduced_primitives.is_empty()
                && delta.removed_primitives.is_empty()
                && !delta.imports_changed
                && !delta.exports_changed;
            delta.is_formatting_only = all_formatting;
        }
    }

    deltas
}

fn has_regression(s: &SymbolDelta) -> bool {
    !s.condition_changes.is_empty()
        || !s.arith_changes.is_empty()
        || !s.selection_changes.is_empty()
        || s.guard_delta < 0
        || s.error_handler_delta < 0
        || s.assertion_delta < 0
        || s.new_weak_assertions > s.old_weak_assertions
        || s.auth_guard_delta < 0
}

type IndexedSymbols<'a> = Vec<(usize, usize, &'a Symbol)>;

type StageAOutput<'a> = (
    FileDelta,
    IndexedSymbols<'a>,
    IndexedSymbols<'a>,
    Option<Vec<Option<usize>>>,
);

fn stage_a_file<'a>(
    path: &str,
    old_sem: Option<&'a FileSemantics>,
    new_sem: Option<&'a FileSemantics>,
) -> StageAOutput<'a> {
    let empty_syms: &[Symbol] = &[];
    let empty_prims: &[RiskPrimitive] = &[];
    let empty_errs: &[ErrorSpan] = &[];

    let old_syms = old_sem.map_or(empty_syms, |s| s.symbols.as_slice());
    let new_syms = new_sem.map_or(empty_syms, |s| s.symbols.as_slice());
    let old_prims = old_sem.map_or(empty_prims, |s| s.primitives.as_slice());
    let new_prims = new_sem.map_or(empty_prims, |s| s.primitives.as_slice());
    let old_errs = old_sem.map_or(empty_errs, |s| s.syntax_errors.as_slice());
    let new_errs = new_sem.map_or(empty_errs, |s| s.syntax_errors.as_slice());

    let mut old_matched = vec![false; old_syms.len()];
    let mut new_matched = vec![false; new_syms.len()];
    let mut matched_pairs: Vec<(usize, usize)> = Vec::new();

    // Pass 1: exact (qualified_name, kind) match.
    let mut old_by_key: HashMap<(&str, SymbolKind), Vec<usize>> = HashMap::new();
    for (oi, s) in old_syms.iter().enumerate() {
        old_by_key
            .entry((s.qualified_name.as_str(), s.kind))
            .or_default()
            .push(oi);
    }
    for (ni, ns) in new_syms.iter().enumerate() {
        if let Some(cands) = old_by_key.get_mut(&(ns.qualified_name.as_str(), ns.kind))
            && let Some(pos) = cands
                .iter()
                .position(|&oi| !old_matched[oi] && old_syms[oi].body_hash == ns.body_hash)
                .or_else(|| cands.iter().position(|&oi| !old_matched[oi]))
        {
            let oi = cands.remove(pos);
            old_matched[oi] = true;
            new_matched[ni] = true;
            matched_pairs.push((oi, ni));
        }
    }

    // Pass 2: Jaccard >= 0.70 greedy best-pair fallback for compatible kinds,
    // plus containment >= 0.80 (all tokens + identifier/literal tokens) when an
    // existing symbol was renamed and expanded rather than deleted.
    let mut jaccard_cands: Vec<(u8, f64, usize, usize)> = Vec::new();
    for (oi, os) in old_syms.iter().enumerate() {
        if old_matched[oi] {
            continue;
        }
        let old_idents = if os.normalized_tokens.len() >= INTRA_FILE_CONTAINMENT_MIN_TOKENS {
            Some(ident_tokens(&os.normalized_tokens))
        } else {
            None
        };
        for (ni, ns) in new_syms.iter().enumerate() {
            if new_matched[ni] || !kinds_compatible(os.kind, ns.kind) {
                continue;
            }
            let sim = token_jaccard(&os.normalized_tokens, &ns.normalized_tokens);
            if sim >= INTRA_FILE_JACCARD_THRESHOLD {
                jaccard_cands.push((2, sim, oi, ni));
                continue;
            }
            if let Some(ref oid) = old_idents
                && oid.len() >= 6
                && ns.normalized_tokens.len() >= os.normalized_tokens.len()
            {
                let tc = token_containment(&os.normalized_tokens, &ns.normalized_tokens);
                if tc >= INTRA_FILE_CONTAINMENT_THRESHOLD {
                    let new_idents = ident_tokens(&ns.normalized_tokens);
                    let ic = token_containment(oid, &new_idents);
                    if ic >= INTRA_FILE_CONTAINMENT_THRESHOLD {
                        jaccard_cands.push((1, tc.min(ic), oi, ni));
                    }
                }
            }
        }
    }
    jaccard_cands.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.total_cmp(&a.1))
            .then_with(|| a.2.cmp(&b.2))
            .then_with(|| a.3.cmp(&b.3))
    });
    for (_, _, oi, ni) in jaccard_cands {
        if old_matched[oi] || new_matched[ni] {
            continue;
        }
        old_matched[oi] = true;
        new_matched[ni] = true;
        matched_pairs.push((oi, ni));
    }

    let mut symbols = Vec::with_capacity(matched_pairs.len() + old_syms.len() + new_syms.len());
    let mut sym_sources: Vec<(Option<usize>, Option<usize>)> =
        Vec::with_capacity(matched_pairs.len() + old_syms.len() + new_syms.len());
    let mut added_refs: IndexedSymbols<'a> = Vec::new();
    let mut removed_refs: IndexedSymbols<'a> = Vec::new();

    for (oi, ni) in matched_pairs {
        let os = &old_syms[oi];
        let ns = &new_syms[ni];
        let is_type_decl = matches!(ns.kind, SymbolKind::Interface | SymbolKind::TypeAlias);
        let raw_api_change = match (&os.api_surface, &ns.api_surface) {
            (Some(o), Some(n)) => {
                if os.sig_hash == ns.sig_hash && os.signature == ns.signature {
                    Some(ApiChangeKind::Unchanged)
                } else {
                    Some(classify_api_surface_change(o, n))
                }
            }
            _ => None,
        };
        let api_change = raw_api_change.map(|raw| {
            if !is_type_decl
                && os.sig_hash != ns.sig_hash
                && has_outer_callable_change(&os.signature, &ns.signature)
            {
                combine_api_changes(raw, ApiChangeKind::Other)
            } else {
                raw
            }
        });
        let sig_changed = match &api_change {
            Some(ApiChangeKind::Unchanged) => false,
            Some(_) if is_type_decl => true,
            _ => {
                os.sig_hash != ns.sig_hash && !signatures_token_equal(&os.signature, &ns.signature)
            }
        };
        let change = if (matches!(&api_change, Some(ApiChangeKind::Unchanged)) && is_type_decl
            || (!sig_changed && os.body_hash == ns.body_hash))
            && os.auth_guard_count == ns.auth_guard_count
        {
            DeltaKind::FormattingOnly
        } else if sig_changed {
            DeltaKind::SignatureChanged {
                old_sig: os.signature.clone(),
                new_sig: ns.signature.clone(),
            }
        } else {
            DeltaKind::BodyChanged
        };
        let is_body_mod = matches!(
            change,
            DeltaKind::BodyChanged | DeltaKind::SignatureChanged { .. }
        );
        let (removed_guards, condition_changes) = if is_body_mod {
            diff_conditions(
                &os.conditions,
                &ns.conditions,
                &os.signature,
                &ns.signature,
                &os.normalized_tokens,
                &ns.normalized_tokens,
            )
        } else {
            (Vec::new(), Vec::new())
        };
        let (arith_changes, selection_changes) = if is_body_mod {
            (
                diff_arith_ops(&os.arith_ops, &ns.arith_ops),
                diff_selections(&os.selections, &ns.selections),
            )
        } else {
            (Vec::new(), Vec::new())
        };
        let overlaps_error = overlaps_syntax_error(ns.span, new_errs, SYNTAX_ERROR_PAD_LINES)
            || overlaps_syntax_error(os.span, old_errs, SYNTAX_ERROR_PAD_LINES)
            || overlaps_syntax_error(os.span, new_errs, SYNTAX_ERROR_PAD_LINES);
        let old_eff = effective_assertions(os, old_syms);
        let new_eff = effective_assertions(ns, new_syms);
        // If a test increased its own direct assertions while refactoring away an old helper
        // (e.g., `assertSameSharing(x, y)` -> `expect(references(x)).toEqual(references(y))`),
        // compare against raw old assertions so valid helper refactors do not false-positive.
        let old_assertions = if ns.assertion_count > os.assertion_count
            && new_eff > 0
            && ns.weak_assertion_count <= os.weak_assertion_count
            && old_eff.saturating_sub(os.assertion_count) <= 2
        {
            os.assertion_count
        } else {
            old_eff
        };
        symbols.push(SymbolDelta {
            name: ns.name.clone(),
            qualified_name: ns.qualified_name.clone(),
            kind: ns.kind,
            visibility: if os.visibility == Visibility::Public {
                Visibility::Public
            } else {
                ns.visibility
            },
            is_test: ns.is_test || os.is_test,
            change,
            old_line: Some(os.span.start_line),
            new_line: Some(ns.span.start_line),
            old_span: Some(os.span),
            new_span: Some(ns.span),
            old_assertions,
            new_assertions: new_eff,
            assertion_delta: i64::from(new_eff) - i64::from(old_assertions),
            old_weak_assertions: os.weak_assertion_count,
            new_weak_assertions: ns.weak_assertion_count,
            old_guards: os.guard_count,
            new_guards: ns.guard_count,
            guard_delta: i64::from(ns.guard_count) - i64::from(os.guard_count),
            old_auth_guards: os.auth_guard_count,
            new_auth_guards: ns.auth_guard_count,
            auth_guard_delta: i64::from(ns.auth_guard_count) - i64::from(os.auth_guard_count),
            old_error_handlers: os.error_handler_count,
            new_error_handlers: ns.error_handler_count,
            error_handler_delta: i64::from(ns.error_handler_count)
                - i64::from(os.error_handler_count),
            removed_guards,
            condition_changes,
            arith_changes,
            selection_changes,
            api_change,
            old_call_targets: HashMap::new(),
            new_call_targets: HashMap::new(),
            overlaps_error,
            export_dropped: false,
        });
        sym_sources.push((Some(oi), Some(ni)));
    }

    for (oi, os) in old_syms.iter().enumerate() {
        if old_matched[oi] {
            continue;
        }
        let overlaps_error = overlaps_syntax_error(os.span, old_errs, SYNTAX_ERROR_PAD_LINES)
            || overlaps_syntax_error(os.span, new_errs, SYNTAX_ERROR_PAD_LINES);
        let idx = symbols.len();
        symbols.push(SymbolDelta {
            name: os.name.clone(),
            qualified_name: os.qualified_name.clone(),
            kind: os.kind,
            visibility: os.visibility,
            is_test: os.is_test,
            change: DeltaKind::Removed,
            old_line: Some(os.span.start_line),
            new_line: None,
            old_span: Some(os.span),
            new_span: None,
            old_assertions: effective_assertions(os, old_syms),
            new_assertions: 0,
            assertion_delta: -i64::from(effective_assertions(os, old_syms)),
            old_weak_assertions: os.weak_assertion_count,
            new_weak_assertions: 0,
            old_guards: os.guard_count,
            new_guards: 0,
            guard_delta: -i64::from(os.guard_count),
            old_auth_guards: os.auth_guard_count,
            new_auth_guards: 0,
            auth_guard_delta: -i64::from(os.auth_guard_count),
            old_error_handlers: os.error_handler_count,
            new_error_handlers: 0,
            error_handler_delta: -i64::from(os.error_handler_count),
            removed_guards: Vec::new(),
            condition_changes: Vec::new(),
            arith_changes: Vec::new(),
            selection_changes: Vec::new(),
            api_change: None,
            old_call_targets: HashMap::new(),
            new_call_targets: HashMap::new(),
            overlaps_error,
            export_dropped: false,
        });
        sym_sources.push((Some(oi), None));
        removed_refs.push((idx, oi, os));
    }

    for (ni, ns) in new_syms.iter().enumerate() {
        if new_matched[ni] {
            continue;
        }
        let overlaps_error = overlaps_syntax_error(ns.span, new_errs, SYNTAX_ERROR_PAD_LINES);
        let idx = symbols.len();
        symbols.push(SymbolDelta {
            name: ns.name.clone(),
            qualified_name: ns.qualified_name.clone(),
            kind: ns.kind,
            visibility: ns.visibility,
            is_test: ns.is_test,
            change: DeltaKind::Added,
            old_line: None,
            new_line: Some(ns.span.start_line),
            old_span: None,
            new_span: Some(ns.span),
            old_assertions: 0,
            new_assertions: effective_assertions(ns, new_syms),
            assertion_delta: i64::from(effective_assertions(ns, new_syms)),
            old_weak_assertions: 0,
            new_weak_assertions: ns.weak_assertion_count,
            old_guards: 0,
            new_guards: ns.guard_count,
            guard_delta: i64::from(ns.guard_count),
            old_auth_guards: 0,
            new_auth_guards: ns.auth_guard_count,
            auth_guard_delta: i64::from(ns.auth_guard_count),
            old_error_handlers: 0,
            new_error_handlers: ns.error_handler_count,
            error_handler_delta: i64::from(ns.error_handler_count),
            removed_guards: Vec::new(),
            condition_changes: Vec::new(),
            arith_changes: Vec::new(),
            selection_changes: Vec::new(),
            api_change: None,
            old_call_targets: HashMap::new(),
            new_call_targets: HashMap::new(),
            overlaps_error,
            export_dropped: false,
        });
        sym_sources.push((None, Some(ni)));
        added_refs.push((idx, ni, ns));
    }

    // Only compute call-target maps for files where a symbol actually dropped a guard or error handler.
    let pending_new_indices = if symbols
        .iter()
        .any(|s| s.guard_delta < 0 || s.error_handler_delta < 0)
    {
        for (sym, (oi, ni)) in symbols.iter_mut().zip(sym_sources.iter().copied()) {
            if let Some(oi) = oi {
                sym.old_call_targets =
                    call_targets_from_tokens(&old_syms[oi].normalized_tokens, &old_syms[oi].name);
            }
            if let Some(ni) = ni {
                sym.new_call_targets =
                    call_targets_from_tokens(&new_syms[ni].normalized_tokens, &new_syms[ni].name);
            }
        }
        None
    } else {
        Some(sym_sources.into_iter().map(|(_, ni)| ni).collect())
    };

    // Intra-file primitive multiset diff by (kind, fingerprint, in_test).
    let mut old_prim_counts: HashMap<(PrimitiveKind, u64, bool), usize> = HashMap::new();
    for p in old_prims {
        *old_prim_counts
            .entry((p.kind, p.fingerprint, p.in_test))
            .or_insert(0) += 1;
    }

    let mut introduced_primitives = Vec::new();
    for p in new_prims {
        let key = (p.kind, p.fingerprint, p.in_test);
        if let Some(count) = old_prim_counts.get_mut(&key)
            && *count > 0
        {
            *count -= 1;
            continue;
        }
        let overlaps_error = overlaps_syntax_error(p.span, new_errs, SYNTAX_ERROR_PAD_LINES);
        introduced_primitives.push(PrimitiveDelta {
            kind: p.kind,
            fingerprint: p.fingerprint,
            span: p.span,
            in_test: p.in_test,
            detail: p.detail.clone(),
            moved: false,
            overlaps_error,
        });
    }

    let mut removed_primitives = Vec::new();
    for (&(kind, fp, in_test), &count) in &old_prim_counts {
        for _ in 0..count {
            removed_primitives.push((kind, fp, in_test));
        }
    }
    // Sort for deterministic Stage B matching.
    removed_primitives.sort_by_key(|&(k, fp, in_test)| (k.as_str(), fp, in_test));

    let imports_changed = match (old_sem, new_sem) {
        (Some(o), Some(n)) => {
            let os: HashSet<(&str, &[String])> = o
                .imports
                .iter()
                .map(|i| (i.source.as_str(), i.names.as_slice()))
                .collect();
            let ns: HashSet<(&str, &[String])> = n
                .imports
                .iter()
                .map(|i| (i.source.as_str(), i.names.as_slice()))
                .collect();
            os != ns
        }
        (None, Some(n)) => !n.imports.is_empty(),
        (Some(o), None) => !o.imports.is_empty(),
        (None, None) => false,
    };

    let exports_changed = match (old_sem, new_sem) {
        (Some(o), Some(n)) => {
            let os: HashSet<&str> = o.exports.iter().map(|e| e.name.as_str()).collect();
            let ns: HashSet<&str> = n.exports.iter().map(|e| e.name.as_str()).collect();
            os != ns
        }
        (None, Some(n)) => !n.exports.is_empty(),
        (Some(o), None) => !o.exports.is_empty(),
        (None, None) => false,
    };

    let ignores = new_sem.map(|s| s.ignores.clone()).unwrap_or_default();
    let new_test_spans = new_sem.map(|s| s.test_spans.clone()).unwrap_or_default();
    let file_level_auth_guards_added = match (old_sem, new_sem) {
        (Some(o), Some(n)) => n.file_auth_guard_count > o.file_auth_guard_count,
        _ => false,
    };
    let added_imports = match new_sem {
        Some(n) => {
            let old_sources: HashSet<String> = old_sem
                .map(|o| {
                    o.imports
                        .iter()
                        .map(|i| normalize_import_source(&i.source))
                        .collect()
                })
                .unwrap_or_default();
            n.imports
                .iter()
                .filter(|i| !old_sources.contains(&normalize_import_source(&i.source)))
                .cloned()
                .collect()
        }
        None => Vec::new(),
    };

    let delta = FileDelta {
        path: path.to_string(),
        symbols,
        introduced_primitives,
        removed_primitives,
        old_syntax_errors: old_errs.to_vec(),
        new_syntax_errors: new_errs.to_vec(),
        ignores,
        new_test_spans,
        file_level_auth_guards_added,
        added_imports,
        imports_changed,
        exports_changed,
        had_semantics: old_sem.is_some() || new_sem.is_some(),
        had_both_sides: old_sem.is_some() && new_sem.is_some(),
        is_formatting_only: false,
        is_pure_move: false,
        has_behavioral_change: false,
    };

    (delta, added_refs, removed_refs, pending_new_indices)
}

fn ref_jaccard(old: &ConditionInfo, new: &ConditionInfo) -> f64 {
    let a = expr_refs(&old.expr);
    let b = expr_refs(&new.expr);
    if a.is_empty() && b.is_empty() {
        return 0.0;
    }
    let inter = a.intersection(&b).count();
    let union = a.union(&b).count();
    if union == 0 {
        0.0
    } else {
        inter as f64 / union as f64
    }
}

fn is_pass1_equiv(old: &ConditionInfo, new: &ConditionInfo) -> bool {
    are_logically_equivalent(&old.expr, &new.expr)
        || is_strictness_equivalent(&old.expr, &new.expr)
        || is_int_boundary_equivalent(&old.expr, &new.expr)
}

fn diff_conditions(
    old_conds: &[ConditionInfo],
    new_conds: &[ConditionInfo],
    old_sig: &str,
    new_sig: &str,
    old_sym_tokens: &[String],
    new_sym_tokens: &[String],
) -> (Vec<ConditionInfo>, Vec<ConditionChange>) {
    if old_conds.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let mut old_used = vec![false; old_conds.len()];
    let mut new_used = vec![false; new_conds.len()];

    // Pass 1a: exact/NNF, strictness, or integer-boundary equivalent matches with same kind and consequence_hash.
    for (oi, oc) in old_conds.iter().enumerate() {
        for (ni, nc) in new_conds.iter().enumerate() {
            if !new_used[ni]
                && oc.kind == nc.kind
                && oc.consequence_hash == nc.consequence_hash
                && is_pass1_equiv(oc, nc)
            {
                old_used[oi] = true;
                new_used[ni] = true;
                break;
            }
        }
    }

    // Pass 1b: remaining exact/NNF, strictness, or integer-boundary equivalent matches with same kind.
    for (oi, oc) in old_conds.iter().enumerate() {
        if old_used[oi] {
            continue;
        }
        for (ni, nc) in new_conds.iter().enumerate() {
            if !new_used[ni] && oc.kind == nc.kind && is_pass1_equiv(oc, nc) {
                old_used[oi] = true;
                new_used[ni] = true;
                break;
            }
        }
    }

    // Suppress if/else arm-swap and guard-to-if-return refactors: inverted condition with swapped branches/fallthrough.
    for (oi, oc) in old_conds.iter().enumerate() {
        let old_alt = oc.alternative_hash.or(oc.fallthrough_hash);
        if old_used[oi] || old_alt.is_none() {
            continue;
        }
        for (ni, nc) in new_conds.iter().enumerate() {
            if new_used[ni] {
                continue;
            }
            let new_alt = nc.alternative_hash.or(nc.fallthrough_hash);
            if old_alt == Some(nc.consequence_hash)
                && new_alt == Some(oc.consequence_hash)
                && is_true_logical_complement(&oc.expr, &nc.expr)
            {
                old_used[oi] = true;
                new_used[ni] = true;
                break;
            }
        }
    }

    let len_o = old_conds.len().max(1) as f64;
    let len_n = new_conds.len().max(1) as f64;
    let mut condition_changes = Vec::new();

    // Pass 2a: greedy deterministic pairing on exact inversions (no numeric literal changes).
    let mut inv_cands: Vec<(f64, usize, usize, InversionKind)> = Vec::new();
    for (oi, oc) in old_conds.iter().enumerate() {
        if old_used[oi] {
            continue;
        }
        for (ni, nc) in new_conds.iter().enumerate() {
            if new_used[ni] {
                continue;
            }
            // Suppress guard-to-branch refactors where the exit action also changed.
            if (oc.kind == ConditionKind::Return || nc.kind == ConditionKind::Return)
                && oc.kind != nc.kind
            {
                continue;
            }
            if oc.kind != nc.kind && oc.action != nc.action {
                continue;
            }
            let Some(inv) = detect_exact_inversion(&oc.expr, &nc.expr) else {
                continue;
            };
            let mut score = 0.0;
            if oc.kind == nc.kind {
                if oc.consequence_hash == nc.consequence_hash {
                    score += 100.0;
                }
                if oc.action == nc.action {
                    score += 50.0;
                }
            }
            score += ref_jaccard(oc, nc) * 40.0;
            let rel_dist = (oi as f64 / len_o - ni as f64 / len_n).abs();
            score += (1.0 - rel_dist) * 10.0;
            inv_cands.push((score, oi, ni, inv));
        }
    }
    inv_cands.sort_by(|a, b| {
        b.0.total_cmp(&a.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
    });
    for (_, oi, ni, inv) in inv_cands {
        if old_used[oi] || new_used[ni] {
            continue;
        }
        old_used[oi] = true;
        new_used[ni] = true;
        condition_changes.push(ConditionChange {
            old: old_conds[oi].clone(),
            new: new_conds[ni].clone(),
            kind: ConditionChangeKind::Inverted(inv),
        });
    }

    // Pass 2b: greedy deterministic pairing on remaining unmatched numeric threshold changes.
    let mut thr_cands: Vec<(f64, usize, usize, ThresholdDelta)> = Vec::new();
    for (oi, oc) in old_conds.iter().enumerate() {
        if old_used[oi] {
            continue;
        }
        for (ni, nc) in new_conds.iter().enumerate() {
            if new_used[ni] {
                continue;
            }
            if (oc.kind == ConditionKind::Return || nc.kind == ConditionKind::Return)
                && oc.kind != nc.kind
            {
                continue;
            }
            if oc.kind != nc.kind && oc.action != nc.action {
                continue;
            }
            let Some(td) = detect_threshold_change(&oc.expr, &nc.expr) else {
                continue;
            };
            let mut score = 0.0;
            if oc.kind == nc.kind {
                score += 200.0;
                if oc.consequence_hash == nc.consequence_hash {
                    score += 100.0;
                }
                if oc.action == nc.action {
                    score += 50.0;
                }
            }
            let rel_dist = (oi as f64 / len_o - ni as f64 / len_n).abs();
            score += (1.0 - rel_dist) * 10.0;
            thr_cands.push((score, oi, ni, td));
        }
    }
    thr_cands.sort_by(|a, b| {
        b.0.total_cmp(&a.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
    });
    for (_, oi, ni, td) in thr_cands {
        if old_used[oi] || new_used[ni] {
            continue;
        }
        old_used[oi] = true;
        new_used[ni] = true;
        condition_changes.push(ConditionChange {
            old: old_conds[oi].clone(),
            new: new_conds[ni].clone(),
            kind: ConditionChangeKind::ThresholdChanged(td),
        });
    }

    // Pass 2c: greedy deterministic pairing on leftover literal-changing range inversions.
    let mut range_inv_cands: Vec<(f64, usize, usize, InversionKind)> = Vec::new();
    for (oi, oc) in old_conds.iter().enumerate() {
        if old_used[oi] {
            continue;
        }
        for (ni, nc) in new_conds.iter().enumerate() {
            if new_used[ni] {
                continue;
            }
            if (oc.kind == ConditionKind::Return || nc.kind == ConditionKind::Return)
                && oc.kind != nc.kind
            {
                continue;
            }
            if oc.kind != nc.kind && oc.action != nc.action {
                continue;
            }
            let Some(inv) = detect_literal_changing_range_inversion(&oc.expr, &nc.expr) else {
                continue;
            };
            let mut score = 0.0;
            if oc.kind == nc.kind {
                if oc.consequence_hash == nc.consequence_hash {
                    score += 100.0;
                }
                if oc.action == nc.action {
                    score += 50.0;
                }
            }
            score += ref_jaccard(oc, nc) * 40.0;
            let rel_dist = (oi as f64 / len_o - ni as f64 / len_n).abs();
            score += (1.0 - rel_dist) * 10.0;
            range_inv_cands.push((score, oi, ni, inv));
        }
    }
    range_inv_cands.sort_by(|a, b| {
        b.0.total_cmp(&a.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
    });
    for (_, oi, ni, inv) in range_inv_cands {
        if old_used[oi] || new_used[ni] {
            continue;
        }
        old_used[oi] = true;
        new_used[ni] = true;
        condition_changes.push(ConditionChange {
            old: old_conds[oi].clone(),
            new: new_conds[ni].clone(),
            kind: ConditionChangeKind::Inverted(inv),
        });
    }

    // Pass 2d: greedy deterministic pairing on remaining unmatched condition replacements.
    let mut rep_cands: Vec<(f64, usize, usize, ReplacementDelta)> = Vec::new();
    for (oi, oc) in old_conds.iter().enumerate() {
        if old_used[oi] {
            continue;
        }
        for (ni, nc) in new_conds.iter().enumerate() {
            if new_used[ni] {
                continue;
            }
            if oc.kind == ConditionKind::Return || nc.kind == ConditionKind::Return {
                continue;
            }
            let Some(rep) =
                detect_replacement(oc, nc, old_sig, new_sig, old_sym_tokens, new_sym_tokens)
            else {
                continue;
            };
            let mut score = 0.0;
            if oc.consequence_hash == nc.consequence_hash {
                score += 100.0;
            }
            if oc.action == nc.action {
                score += 50.0;
            }
            if same_skeleton(&oc.expr, &nc.expr) {
                score += 40.0;
            }
            score += ref_jaccard(oc, nc) * 20.0;
            let rel_dist = (oi as f64 / len_o - ni as f64 / len_n).abs();
            score += (1.0 - rel_dist) * 10.0;
            rep_cands.push((score, oi, ni, rep));
        }
    }
    rep_cands.sort_by(|a, b| {
        b.0.total_cmp(&a.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
    });
    for (_, oi, ni, rep) in rep_cands {
        if old_used[oi] || new_used[ni] {
            continue;
        }
        old_used[oi] = true;
        new_used[ni] = true;
        condition_changes.push(ConditionChange {
            old: old_conds[oi].clone(),
            new: new_conds[ni].clone(),
            kind: ConditionChangeKind::Replaced(rep),
        });
    }

    condition_changes.sort_by_key(|c| (c.new.line, c.old.line));

    let removed_guards = old_conds
        .iter()
        .enumerate()
        .filter(|(oi, oc)| !old_used[*oi] && oc.kind == ConditionKind::Guard)
        .map(|(_, oc)| oc.clone())
        .collect();

    (removed_guards, condition_changes)
}

fn normalize_import_source(source: &str) -> String {
    source.trim().replace('\\', "/")
}

fn call_targets_from_tokens(tokens: &[String], self_name: &str) -> HashMap<String, usize> {
    let mut map = HashMap::new();
    for w in tokens.windows(2) {
        if matches!(w[1].as_str(), "(" | "!") {
            let name = w[0].as_str();
            if name != self_name
                && !name.is_empty()
                && name
                    .bytes()
                    .next()
                    .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_' || b == b'$')
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
            {
                *map.entry(name.to_string()).or_insert(0) += 1;
            }
        }
    }
    map
}

fn effective_assertions(sym: &Symbol, file_syms: &[Symbol]) -> u32 {
    if sym.kind != SymbolKind::Test {
        return sym.assertion_count;
    }
    let mut total = sym.assertion_count;
    let mut counted_helpers: HashSet<&str> = HashSet::new();
    for helper in file_syms {
        if helper.kind != SymbolKind::Test
            && helper.assertion_count > 0
            && helper.name != sym.name
            && !counted_helpers.contains(helper.name.as_str())
            && sym
                .normalized_tokens
                .windows(2)
                .any(|w| w[0] == helper.name && matches!(w[1].as_str(), "(" | "!"))
        {
            counted_helpers.insert(helper.name.as_str());
            total = total.saturating_add(helper.assertion_count);
        }
    }
    total
}

/// Compare two signatures ignoring pure formatting whitespace around punctuation and
/// trailing commas before closing delimiters (`rustfmt`, `prettier`, `black`, `gofmt`),
/// while preserving all identifier boundaries and punctuation tokens.
fn signatures_token_equal(a: &str, b: &str) -> bool {
    sig_tokens(a) == sig_tokens(b)
}

fn sig_tokens(s: &str) -> Vec<&str> {
    let bytes = s.as_bytes();
    let mut raw = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b.is_ascii_alphanumeric() || b == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            raw.push(&s[start..i]);
        } else {
            let ch_len = s[i..].chars().next().map_or(1, char::len_utf8);
            raw.push(&s[i..i + ch_len]);
            i += ch_len;
        }
    }
    // Drop trailing commas immediately preceding a closing delimiter.
    let mut out = Vec::with_capacity(raw.len());
    for (idx, &tok) in raw.iter().enumerate() {
        if tok == ","
            && raw
                .get(idx + 1)
                .is_some_and(|&next| matches!(next, ")" | "]" | "}" | ">"))
        {
            continue;
        }
        out.push(tok);
    }
    out
}

fn api_change_rank(kind: &ApiChangeKind) -> u8 {
    match kind {
        ApiChangeKind::Unchanged => 0,
        ApiChangeKind::OptionalPropAdded(_) => 1,
        ApiChangeKind::RequiredPropAdded(_)
        | ApiChangeKind::OptionalPropRemoved(_)
        | ApiChangeKind::ReturnTypeChanged {
            breaking: false, ..
        }
        | ApiChangeKind::Other => 2,
        ApiChangeKind::RequiredPropRemoved(_)
        | ApiChangeKind::ReturnTypeChanged { breaking: true, .. } => 3,
    }
}

fn merge_sorted_names(mut a: Vec<String>, b: Vec<String>) -> Vec<String> {
    a.extend(b);
    a.sort();
    a.dedup();
    a
}

fn combine_api_changes(a: ApiChangeKind, b: ApiChangeKind) -> ApiChangeKind {
    match (a, b) {
        (ApiChangeKind::Unchanged, x) | (x, ApiChangeKind::Unchanged) => x,
        (ApiChangeKind::OptionalPropAdded(x), ApiChangeKind::OptionalPropAdded(y)) => {
            ApiChangeKind::OptionalPropAdded(merge_sorted_names(x, y))
        }
        (ApiChangeKind::RequiredPropAdded(x), ApiChangeKind::RequiredPropAdded(y)) => {
            ApiChangeKind::RequiredPropAdded(merge_sorted_names(x, y))
        }
        (ApiChangeKind::RequiredPropRemoved(x), ApiChangeKind::RequiredPropRemoved(y)) => {
            ApiChangeKind::RequiredPropRemoved(merge_sorted_names(x, y))
        }
        (ApiChangeKind::OptionalPropRemoved(x), ApiChangeKind::OptionalPropRemoved(y)) => {
            ApiChangeKind::OptionalPropRemoved(merge_sorted_names(x, y))
        }
        (left, right) => {
            if api_change_rank(&right) > api_change_rank(&left) {
                right
            } else {
                left
            }
        }
    }
}

fn normalize_type_spacing(raw: &str) -> String {
    let mut collapsed = String::with_capacity(raw.len());
    for part in raw.split_whitespace() {
        if !collapsed.is_empty() {
            collapsed.push(' ');
        }
        collapsed.push_str(part);
    }
    let trimmed = collapsed.trim().trim_end_matches([',', ';']).trim();
    let chars: Vec<char> = trimmed.chars().collect();
    let mut out = String::with_capacity(trimmed.len());
    let mut quote: Option<char> = None;
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if let Some(q) = quote {
            out.push(ch);
            if ch == '\\' && i + 1 < chars.len() {
                i += 1;
                out.push(chars[i]);
            } else if ch == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if matches!(ch, '\'' | '"' | '`') {
            quote = Some(ch);
            out.push(ch);
            i += 1;
            continue;
        }
        if ch == '=' && chars.get(i + 1) == Some(&'>') {
            if !out.is_empty() && !out.ends_with(' ') {
                out.push(' ');
            }
            out.push_str("=>");
            i += 2;
            if let Some(&next) = chars.get(i)
                && next != ' '
            {
                out.push(' ');
            }
            continue;
        }
        if ch == ' ' {
            if let Some(&next) = chars.get(i + 1)
                && matches!(next, ',' | ';' | ':' | '?' | '>' | ')' | '}' | ']')
            {
                i += 1;
                continue;
            }
            if out.ends_with(['<', '(', '{', '[']) {
                i += 1;
                continue;
            }
            if !out.ends_with(' ') {
                out.push(' ');
            }
            i += 1;
            continue;
        }
        out.push(ch);
        if matches!(ch, ',' | ';' | ':')
            && let Some(&next) = chars.get(i + 1)
            && !matches!(next, ' ' | ')' | '}' | ']' | '>')
        {
            out.push(' ');
        }
        i += 1;
    }
    out.trim().trim_end_matches([',', ';']).trim().to_string()
}

fn step_brackets(
    ch: char,
    prev: Option<char>,
    paren: &mut i32,
    bracket: &mut i32,
    brace: &mut i32,
    angle: &mut i32,
) {
    match ch {
        '(' => *paren += 1,
        ')' => *paren = (*paren - 1).max(0),
        '[' => *bracket += 1,
        ']' => *bracket = (*bracket - 1).max(0),
        '{' => *brace += 1,
        '}' => *brace = (*brace - 1).max(0),
        '<' => *angle += 1,
        '>' if prev != Some('=') => *angle = (*angle - 1).max(0),
        _ => {}
    }
}

fn strip_sig_block_comments(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let chars: Vec<char> = s.chars().collect();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if quote.is_some() {
            step_quote(ch, &mut quote, &mut escaped);
            out.push(ch);
            i += 1;
            continue;
        }
        if ch == '/' && chars.get(i + 1) == Some(&'*') {
            i += 2;
            while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
                i += 1;
            }
            i = (i + 2).min(chars.len());
            out.push(' ');
            continue;
        }
        step_quote(ch, &mut quote, &mut escaped);
        out.push(ch);
        i += 1;
    }
    out
}

fn outer_callable_prefix(sig: &str) -> &str {
    let mut paren = 0i32;
    let mut bracket = 0i32;
    let mut brace = 0i32;
    let mut angle = 0i32;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut prev: Option<char> = None;
    let mut first_open_paren: Option<usize> = None;
    let mut iter = sig.char_indices().peekable();
    while let Some((idx, ch)) = iter.next() {
        if step_quote(ch, &mut quote, &mut escaped) {
            prev = Some(ch);
            continue;
        }
        if paren == 0 && bracket == 0 && brace == 0 && angle == 0 {
            if ch == '=' {
                if iter.peek().is_none_or(|&(_, next)| next != '>') {
                    return &sig[..idx];
                }
                if first_open_paren.is_none() {
                    return sig[..idx]
                        .trim_end()
                        .trim_end_matches(|c: char| c.is_alphanumeric() || c == '_' || c == '$');
                }
            }
            if ch == '(' && first_open_paren.is_none() {
                first_open_paren = Some(idx);
            }
        }
        step_brackets(ch, prev, &mut paren, &mut bracket, &mut brace, &mut angle);
        prev = Some(ch);
    }
    first_open_paren.map_or(sig, |idx| &sig[..idx])
}

fn has_outer_callable_change(old_sig: &str, new_sig: &str) -> bool {
    let old_clean = strip_sig_block_comments(old_sig);
    let new_clean = strip_sig_block_comments(new_sig);
    let old_toks: Vec<&str> = sig_tokens(outer_callable_prefix(&old_clean))
        .into_iter()
        .filter(|&t| t != "async")
        .collect();
    let new_toks: Vec<&str> = sig_tokens(outer_callable_prefix(&new_clean))
        .into_iter()
        .filter(|&t| t != "async")
        .collect();
    old_toks != new_toks
}

fn step_quote(ch: char, quote: &mut Option<char>, escaped: &mut bool) -> bool {
    if let Some(q) = *quote {
        if *escaped {
            *escaped = false;
        } else if ch == '\\' {
            *escaped = true;
        } else if ch == q {
            *quote = None;
        }
        return true;
    }
    if matches!(ch, '\'' | '"' | '`') {
        *quote = Some(ch);
        return true;
    }
    false
}

fn strip_balanced_outer_parens(mut s: &str) -> &str {
    loop {
        let t = s.trim();
        if !(t.starts_with('(') && t.ends_with(')') && t.len() >= 2) {
            return t;
        }
        let mut paren = 0i32;
        let mut bracket = 0i32;
        let mut brace = 0i32;
        let mut angle = 0i32;
        let mut quote: Option<char> = None;
        let mut escaped = false;
        let mut prev: Option<char> = None;
        let mut wraps_all = true;
        let last_idx = t.len() - 1;
        for (idx, ch) in t.char_indices() {
            if step_quote(ch, &mut quote, &mut escaped) {
                prev = Some(ch);
                continue;
            }
            step_brackets(ch, prev, &mut paren, &mut bracket, &mut brace, &mut angle);
            if paren == 0 && bracket == 0 && brace == 0 && angle == 0 && idx < last_idx {
                wraps_all = false;
                break;
            }
            prev = Some(ch);
        }
        if wraps_all && paren == 0 && bracket == 0 && brace == 0 && angle == 0 {
            s = &t[1..last_idx];
        } else {
            return t;
        }
    }
}

fn split_top_level_union(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut paren = 0i32;
    let mut bracket = 0i32;
    let mut brace = 0i32;
    let mut angle = 0i32;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut prev: Option<char> = None;
    let mut start = 0usize;
    for (idx, ch) in s.char_indices() {
        if step_quote(ch, &mut quote, &mut escaped) {
            prev = Some(ch);
            continue;
        }
        if ch == '|' && paren == 0 && bracket == 0 && brace == 0 && angle == 0 {
            let seg = s[start..idx].trim();
            if !seg.is_empty() {
                parts.push(seg);
            }
            start = idx + 1;
            prev = Some(ch);
            continue;
        }
        step_brackets(ch, prev, &mut paren, &mut bracket, &mut brace, &mut angle);
        prev = Some(ch);
    }
    let tail = s[start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    parts
}

fn has_top_level_arrow_or_intersection(s: &str) -> bool {
    let mut paren = 0i32;
    let mut bracket = 0i32;
    let mut brace = 0i32;
    let mut angle = 0i32;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut prev: Option<char> = None;
    for ch in s.chars() {
        if step_quote(ch, &mut quote, &mut escaped) {
            prev = Some(ch);
            continue;
        }
        if paren == 0
            && bracket == 0
            && brace == 0
            && angle == 0
            && (ch == '&' || (ch == '>' && prev == Some('=')))
        {
            return true;
        }
        step_brackets(ch, prev, &mut paren, &mut bracket, &mut brace, &mut angle);
        prev = Some(ch);
    }
    false
}

fn strip_generic_wrapper<'a>(s: &'a str, name: &str) -> Option<&'a str> {
    let rest = s.strip_prefix(name)?.strip_prefix('<')?;
    let mut paren = 0i32;
    let mut bracket = 0i32;
    let mut brace = 0i32;
    let mut angle = 1i32;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut prev: Option<char> = None;
    for (idx, ch) in rest.char_indices() {
        if step_quote(ch, &mut quote, &mut escaped) {
            prev = Some(ch);
            continue;
        }
        step_brackets(ch, prev, &mut paren, &mut bracket, &mut brace, &mut angle);
        if angle == 0 {
            return if idx + ch.len_utf8() == rest.len() {
                Some(rest[..idx].trim())
            } else {
                None
            };
        }
        prev = Some(ch);
    }
    None
}

fn canonical_type_text(raw: &str) -> String {
    let norm = normalize_type_spacing(raw);
    let inner = strip_balanced_outer_parens(&norm);
    if inner.is_empty() {
        return String::new();
    }
    let union_arms = split_top_level_union(inner);
    if union_arms.len() > 1 {
        let mut canon: Vec<String> = union_arms
            .into_iter()
            .map(canonical_type_text)
            .filter(|s| !s.is_empty())
            .collect();
        canon.sort();
        canon.dedup();
        return canon.join(" | ");
    }
    let single = union_arms.first().copied().unwrap_or(inner);
    if let Some(rest) = single.strip_prefix("readonly ")
        && let Some(elem) = rest.strip_suffix("[]")
        && !has_top_level_arrow_or_intersection(elem)
    {
        return format!("ReadonlyArray<{}>", canonical_type_text(elem));
    }
    if let Some(elem) = single.strip_suffix("[]")
        && !elem.trim().is_empty()
        && !has_top_level_arrow_or_intersection(elem)
    {
        return format!("Array<{}>", canonical_type_text(elem));
    }
    for wrapper in ["Promise", "Array", "ReadonlyArray"] {
        if let Some(arg) = strip_generic_wrapper(single, wrapper) {
            return format!("{wrapper}<{}>", canonical_type_text(arg));
        }
    }
    single.to_string()
}

struct ObjectPropDiff {
    removed_required: Vec<String>,
    removed_optional: Vec<String>,
    added_required: Vec<String>,
    added_optional: Vec<String>,
    tightened_to_required: Vec<String>,
    loosened_to_optional: Vec<String>,
    type_or_readonly_changed: Vec<String>,
}

struct MergedApiProp {
    optional: bool,
    readonly: bool,
    type_text: String,
}

fn merge_object_props(props: &[ApiProp]) -> HashMap<&str, MergedApiProp> {
    let mut by_name: HashMap<&str, (bool, bool, BTreeSet<String>)> = HashMap::new();
    for p in props {
        let canon = canonical_type_text(&p.type_text);
        let entry = by_name
            .entry(p.name.as_str())
            .or_insert_with(|| (p.optional, p.readonly, BTreeSet::new()));
        entry.0 &= p.optional;
        entry.1 |= p.readonly;
        entry.2.insert(canon);
    }
    by_name
        .into_iter()
        .map(|(name, (optional, readonly, types))| {
            let type_text = if types.len() == 1 {
                types.into_iter().next().unwrap_or_default()
            } else {
                types.into_iter().collect::<Vec<_>>().join(" & ")
            };
            (
                name,
                MergedApiProp {
                    optional,
                    readonly,
                    type_text,
                },
            )
        })
        .collect()
}

fn diff_object_props(old_props: &[ApiProp], new_props: &[ApiProp]) -> ObjectPropDiff {
    let old_map = merge_object_props(old_props);
    let new_map = merge_object_props(new_props);

    let mut diff = ObjectPropDiff {
        removed_required: Vec::new(),
        removed_optional: Vec::new(),
        added_required: Vec::new(),
        added_optional: Vec::new(),
        tightened_to_required: Vec::new(),
        loosened_to_optional: Vec::new(),
        type_or_readonly_changed: Vec::new(),
    };

    for (&name, op) in &old_map {
        match new_map.get(name) {
            None => {
                if op.optional {
                    diff.removed_optional.push(name.to_string());
                } else {
                    diff.removed_required.push(name.to_string());
                }
            }
            Some(np) => {
                if op.readonly != np.readonly || op.type_text != np.type_text {
                    diff.type_or_readonly_changed.push(name.to_string());
                }
                if op.optional && !np.optional {
                    diff.tightened_to_required.push(name.to_string());
                } else if !op.optional && np.optional {
                    diff.loosened_to_optional.push(name.to_string());
                }
            }
        }
    }
    for (&name, np) in &new_map {
        if !old_map.contains_key(name) {
            if np.optional {
                diff.added_optional.push(name.to_string());
            } else {
                diff.added_required.push(name.to_string());
            }
        }
    }

    diff.removed_required.sort();
    diff.removed_optional.sort();
    diff.added_required.sort();
    diff.added_optional.sort();
    diff.tightened_to_required.sort();
    diff.loosened_to_optional.sort();
    diff.type_or_readonly_changed.sort();
    diff
}

fn classify_return_change(
    old_ret: &Option<String>,
    new_ret: &Option<String>,
    old_ro: Option<&ApiReturnObject>,
    new_ro: Option<&ApiReturnObject>,
    old_async: bool,
    new_async: bool,
) -> ApiChangeKind {
    let old_canon = old_ret.as_deref().map(canonical_type_text);
    let new_canon = new_ret.as_deref().map(canonical_type_text);
    let both_promise = matches!(
        (&old_canon, &new_canon),
        (Some(co), Some(cn))
            if strip_generic_wrapper(co.trim_start_matches("globalThis."), "Promise").is_some()
                && strip_generic_wrapper(cn.trim_start_matches("globalThis."), "Promise").is_some()
    ) || matches!(
        (old_ro, new_ro),
        (Some(oro), Some(nro))
            if oro.wrappers.first().map(String::as_str) == Some("Promise")
                && nro.wrappers.first().map(String::as_str) == Some("Promise")
    );
    if old_async != new_async && !both_promise {
        let detail = if new_async {
            "sync -> async".to_string()
        } else {
            "async -> sync".to_string()
        };
        return ApiChangeKind::ReturnTypeChanged {
            breaking: true,
            detail,
        };
    }
    if let (Some(oro), Some(nro)) = (old_ro, new_ro)
        && oro.wrappers == nro.wrappers
        && oro.rest_hash == nro.rest_hash
    {
        let d = diff_object_props(&oro.props, &nro.props);
        let detail = match (&old_canon, &new_canon) {
            (Some(co), Some(cn)) => format!("{co} -> {cn}"),
            _ => "object return type changed".to_string(),
        };
        if !d.removed_required.is_empty() {
            return ApiChangeKind::RequiredPropRemoved(d.removed_required);
        }
        if !d.type_or_readonly_changed.is_empty()
            || !d.loosened_to_optional.is_empty()
            || !d.removed_optional.is_empty()
        {
            return ApiChangeKind::ReturnTypeChanged {
                breaking: true,
                detail,
            };
        }
        if !d.added_required.is_empty() || !d.tightened_to_required.is_empty() {
            return ApiChangeKind::RequiredPropAdded(merge_sorted_names(
                d.added_required,
                d.tightened_to_required,
            ));
        }
        if !d.added_optional.is_empty() {
            return ApiChangeKind::OptionalPropAdded(d.added_optional);
        }
        return ApiChangeKind::Unchanged;
    }
    match (old_canon, new_canon) {
        (None, None) => ApiChangeKind::Unchanged,
        (None, Some(cn)) => ApiChangeKind::ReturnTypeChanged {
            breaking: false,
            detail: format!("untyped -> {cn}"),
        },
        (Some(co), None) => ApiChangeKind::ReturnTypeChanged {
            breaking: false,
            detail: format!("{co} -> untyped"),
        },
        (Some(co), Some(cn)) => {
            if co == cn {
                return ApiChangeKind::Unchanged;
            }
            let old_arms: HashSet<&str> = split_top_level_union(&co).into_iter().collect();
            let new_arms: HashSet<&str> = split_top_level_union(&cn).into_iter().collect();
            let removed_only_nullish = !new_arms.is_empty()
                && new_arms.len() < old_arms.len()
                && new_arms.is_subset(&old_arms)
                && old_arms
                    .difference(&new_arms)
                    .all(|m| matches!(*m, "null" | "undefined"));
            let non_breaking = removed_only_nullish || (co == "void" && cn != "void");
            ApiChangeKind::ReturnTypeChanged {
                breaking: !non_breaking,
                detail: format!("{co} -> {cn}"),
            }
        }
    }
}

pub fn classify_api_surface_change(old: &ApiSurface, new: &ApiSurface) -> ApiChangeKind {
    match (old, new) {
        (
            ApiSurface::ObjectType {
                props: old_props,
                rest_hash: old_rest,
            },
            ApiSurface::ObjectType {
                props: new_props,
                rest_hash: new_rest,
            },
        ) => {
            let d = diff_object_props(old_props, new_props);
            if !d.removed_required.is_empty() {
                ApiChangeKind::RequiredPropRemoved(d.removed_required)
            } else if !d.added_required.is_empty() || !d.tightened_to_required.is_empty() {
                ApiChangeKind::RequiredPropAdded(merge_sorted_names(
                    d.added_required,
                    d.tightened_to_required,
                ))
            } else if !d.type_or_readonly_changed.is_empty()
                || !d.loosened_to_optional.is_empty()
                || old_rest != new_rest
            {
                ApiChangeKind::Other
            } else if !d.removed_optional.is_empty() {
                ApiChangeKind::OptionalPropRemoved(d.removed_optional)
            } else if !d.added_optional.is_empty() {
                ApiChangeKind::OptionalPropAdded(d.added_optional)
            } else {
                ApiChangeKind::Unchanged
            }
        }
        (
            ApiSurface::Callable {
                params: old_params,
                return_type: old_ret,
                return_object: old_ro,
                type_params: old_tp,
                is_async: old_async,
            },
            ApiSurface::Callable {
                params: new_params,
                return_type: new_ret,
                return_object: new_ro,
                type_params: new_tp,
                is_async: new_async,
            },
        ) => {
            let mut combined = classify_return_change(
                old_ret,
                new_ret,
                old_ro.as_ref(),
                new_ro.as_ref(),
                *old_async,
                *new_async,
            );
            if old_tp != new_tp {
                combined = combine_api_changes(combined, ApiChangeKind::Other);
            }

            let common = old_params.len().min(new_params.len());
            for (op, np) in old_params[..common].iter().zip(&new_params[..common]) {
                let p_change = if let (Some(old_rest), Some(new_rest)) =
                    (op.object_rest_hash, np.object_rest_hash)
                    && op.optional == np.optional
                {
                    let d = diff_object_props(&op.object_props, &np.object_props);
                    if !d.removed_required.is_empty() {
                        ApiChangeKind::RequiredPropRemoved(d.removed_required)
                    } else if !d.added_required.is_empty() || !d.tightened_to_required.is_empty() {
                        ApiChangeKind::RequiredPropAdded(merge_sorted_names(
                            d.added_required,
                            d.tightened_to_required,
                        ))
                    } else if !d.type_or_readonly_changed.is_empty() || old_rest != new_rest {
                        ApiChangeKind::Other
                    } else if !d.removed_optional.is_empty() {
                        ApiChangeKind::OptionalPropRemoved(d.removed_optional)
                    } else if !d.added_optional.is_empty() || !d.loosened_to_optional.is_empty() {
                        ApiChangeKind::OptionalPropAdded(merge_sorted_names(
                            d.added_optional,
                            d.loosened_to_optional,
                        ))
                    } else {
                        ApiChangeKind::Unchanged
                    }
                } else {
                    let type_same =
                        canonical_type_text(&op.type_text) == canonical_type_text(&np.type_text);
                    if op.optional && !np.optional {
                        ApiChangeKind::RequiredPropAdded(vec![np.name.clone()])
                    } else if !op.optional && np.optional {
                        if type_same {
                            ApiChangeKind::OptionalPropAdded(vec![np.name.clone()])
                        } else {
                            ApiChangeKind::Other
                        }
                    } else if !type_same {
                        ApiChangeKind::Other
                    } else {
                        ApiChangeKind::Unchanged
                    }
                };
                combined = combine_api_changes(combined, p_change);
            }

            if new_params.len() > old_params.len() {
                let extra = &new_params[old_params.len()..];
                let req_names: Vec<String> = extra
                    .iter()
                    .filter(|p| !p.optional)
                    .map(|p| p.name.clone())
                    .collect();
                if !req_names.is_empty() {
                    combined =
                        combine_api_changes(combined, ApiChangeKind::RequiredPropAdded(req_names));
                } else {
                    let opt_names: Vec<String> = extra.iter().map(|p| p.name.clone()).collect();
                    combined =
                        combine_api_changes(combined, ApiChangeKind::OptionalPropAdded(opt_names));
                }
            } else if new_params.len() < old_params.len() {
                combined = combine_api_changes(combined, ApiChangeKind::Other);
            }

            combined
        }
        _ => ApiChangeKind::Other,
    }
}
