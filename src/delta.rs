use std::collections::{HashMap, HashSet};

use serde::Serialize;

use crate::ir::{
    ErrorSpan, FileSemantics, IgnoreDirective, Import, PrimitiveKind, RiskPrimitive, Span, Symbol,
    SymbolKind, Visibility,
};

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
    pub overlaps_error: bool,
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
    pub removed_primitives: Vec<(PrimitiveKind, u64)>,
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
    kind: SymbolKind,
    name: String,
    body_hash: u64,
    tokens: Vec<String>,
    path: String,
    line: usize,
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
    let mut added_candidates: Vec<CrossCandidate> = Vec::new();
    let mut removed_candidates: Vec<CrossCandidate> = Vec::new();

    // Stage A: intra-file matching and primitive differencing.
    for (file_idx, (path, old_sem, new_sem)) in items.iter().enumerate() {
        let (delta, added_syms, removed_syms) = stage_a_file(path, *old_sem, *new_sem);
        for (sym_idx, sym) in added_syms {
            added_candidates.push(CrossCandidate {
                file_idx,
                sym_idx,
                kind: sym.kind,
                name: sym.name.clone(),
                body_hash: sym.body_hash,
                tokens: sym.normalized_tokens.clone(),
                path: path.clone(),
                line: sym.span.start_line,
            });
        }
        for (sym_idx, sym) in removed_syms {
            removed_candidates.push(CrossCandidate {
                file_idx,
                sym_idx,
                kind: sym.kind,
                name: sym.name.clone(),
                body_hash: sym.body_hash,
                tokens: sym.normalized_tokens.clone(),
                path: path.clone(),
                line: sym.span.start_line,
            });
        }
        deltas.push(delta);
    }

    // Stage B (symbols): cross-file move suppression (greedy best-pair).
    // ponytail: O(R * A) cross-file scan; index by body_hash if >5k unmatched symbols.
    let mut pairs: Vec<(u8, f64, usize, usize)> = Vec::new();
    for (ri, rem) in removed_candidates.iter().enumerate() {
        for (ai, add) in added_candidates.iter().enumerate() {
            if rem.file_idx == add.file_idx || !kinds_compatible(rem.kind, add.kind) {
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
    for (_, _, ri, ai) in pairs {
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
        deltas[add.file_idx].symbols[add.sym_idx].change = DeltaKind::Moved {
            other_path: Some(rem.path.clone()),
            other_line: Some(rem.line),
        };
    }

    // Stage B (primitives): cross-file `(kind, fingerprint)` move suppression.
    let mut removed_prim_counts: HashMap<(PrimitiveKind, u64), usize> = HashMap::new();
    for delta in &deltas {
        for &(kind, fp) in &delta.removed_primitives {
            *removed_prim_counts.entry((kind, fp)).or_insert(0) += 1;
        }
    }

    let mut file_order: Vec<usize> = (0..deltas.len()).collect();
    file_order.sort_by(|&a, &b| deltas[a].path.cmp(&deltas[b].path));
    let mut moved_removed_prim_counts: HashMap<(PrimitiveKind, u64), usize> = HashMap::new();
    for &idx in &file_order {
        for prim in &mut deltas[idx].introduced_primitives {
            if let Some(count) = removed_prim_counts.get_mut(&(prim.kind, prim.fingerprint))
                && *count > 0
            {
                *count -= 1;
                prim.moved = true;
                *moved_removed_prim_counts
                    .entry((prim.kind, prim.fingerprint))
                    .or_insert(0) += 1;
            }
        }
    }

    // Track per-file summary flags after Stage B.
    for delta in &mut deltas {
        let mut unmatched_removed_prims = 0usize;
        for &(kind, fp) in &delta.removed_primitives {
            if let Some(c) = moved_removed_prim_counts.get_mut(&(kind, fp))
                && *c > 0
            {
                *c -= 1;
            } else {
                unmatched_removed_prims += 1;
            }
        }

        let has_unmoved_prim = delta.introduced_primitives.iter().any(|p| !p.moved);
        let has_behavioral_sym = delta.symbols.iter().any(|s| {
            matches!(
                s.change,
                DeltaKind::Added
                    | DeltaKind::Removed
                    | DeltaKind::SignatureChanged { .. }
                    | DeltaKind::BodyChanged
            )
        });
        delta.has_behavioral_change = has_behavioral_sym || has_unmoved_prim;

        if delta.had_semantics {
            let all_moved = !delta.symbols.is_empty()
                && delta
                    .symbols
                    .iter()
                    .all(|s| matches!(s.change, DeltaKind::Moved { .. }))
                && !has_unmoved_prim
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

type IndexedSymbols<'a> = Vec<(usize, &'a Symbol)>;

fn stage_a_file<'a>(
    path: &str,
    old_sem: Option<&'a FileSemantics>,
    new_sem: Option<&'a FileSemantics>,
) -> (FileDelta, IndexedSymbols<'a>, IndexedSymbols<'a>) {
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
    let mut added_refs: Vec<(usize, &'a Symbol)> = Vec::new();
    let mut removed_refs: Vec<(usize, &'a Symbol)> = Vec::new();

    for (oi, ni) in matched_pairs {
        let os = &old_syms[oi];
        let ns = &new_syms[ni];
        let sig_changed =
            os.sig_hash != ns.sig_hash && !signatures_token_equal(&os.signature, &ns.signature);
        let change = if !sig_changed
            && os.body_hash == ns.body_hash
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
        let overlaps_error = overlaps_syntax_error(ns.span, new_errs, SYNTAX_ERROR_PAD_LINES)
            || overlaps_syntax_error(os.span, old_errs, SYNTAX_ERROR_PAD_LINES)
            || overlaps_syntax_error(os.span, new_errs, SYNTAX_ERROR_PAD_LINES);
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
            old_assertions: os.assertion_count,
            new_assertions: effective_assertions(ns, new_syms),
            assertion_delta: i64::from(effective_assertions(ns, new_syms))
                - i64::from(os.assertion_count),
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
            overlaps_error,
        });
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
            old_assertions: os.assertion_count,
            new_assertions: 0,
            assertion_delta: -i64::from(os.assertion_count),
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
            overlaps_error,
        });
        removed_refs.push((idx, os));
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
            overlaps_error,
        });
        added_refs.push((idx, ns));
    }

    // Intra-file primitive multiset diff by (kind, fingerprint).
    let mut old_prim_counts: HashMap<(PrimitiveKind, u64), usize> = HashMap::new();
    for p in old_prims {
        *old_prim_counts.entry((p.kind, p.fingerprint)).or_insert(0) += 1;
    }

    let mut introduced_primitives = Vec::new();
    for p in new_prims {
        let key = (p.kind, p.fingerprint);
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
    for (&(kind, fp), &count) in &old_prim_counts {
        for _ in 0..count {
            removed_primitives.push((kind, fp));
        }
    }
    // Sort for deterministic Stage B matching.
    removed_primitives.sort_by_key(|&(k, fp)| (k.as_str(), fp));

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

    (delta, added_refs, removed_refs)
}

fn normalize_import_source(source: &str) -> String {
    source.trim().replace('\\', "/")
}

fn effective_assertions(sym: &Symbol, file_syms: &[Symbol]) -> u32 {
    if sym.kind != SymbolKind::Test {
        return sym.assertion_count;
    }
    let mut total = sym.assertion_count;
    for helper in file_syms {
        if helper.kind != SymbolKind::Test
            && helper.assertion_count > 0
            && sym.normalized_tokens.iter().any(|t| t == &helper.name)
        {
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
