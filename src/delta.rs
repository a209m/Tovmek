use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use rayon::prelude::*;
use serde::Serialize;

use crate::classify::{FileTier, classify_path};
use crate::group::js_import_matches_path;
use crate::ir::{
    ApiProp, ApiReturnObject, ApiSurface, ConditionExpr, ConditionInfo, ConditionKind, ErrorSpan,
    FileSemantics, IgnoreDirective, Import, ParamPassMode, PrimitiveKind, RiskPrimitive, Span,
    Symbol, SymbolKind, Visibility,
};
use crate::lang::cond::{
    InversionKind, ReplacementDelta, ThresholdDelta, are_conditions_equivalent,
    are_logically_equivalent, detect_exact_inversion, detect_literal_changing_range_inversion,
    detect_replacement, detect_threshold_change, expr_refs, is_true_logical_complement,
    same_skeleton,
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

/// Internal record keeping borrowed token/hash data for Stage B cross-file matching.
struct CrossCandidate<'a> {
    file_idx: usize,
    sym_idx: usize,
    orig_sym_idx: usize,
    kind: SymbolKind,
    name: &'a str,
    is_test: bool,
    tier: FileTier,
    body_hash: u64,
    tokens: &'a [String],
    token_freqs: Vec<(&'a str, usize)>,
    path: &'a str,
    line: usize,
    span: Span,
}

fn sorted_token_freqs(tokens: &[String]) -> Vec<(&str, usize)> {
    if tokens.is_empty() {
        return Vec::new();
    }
    let mut refs: Vec<&str> = tokens.iter().map(String::as_str).collect();
    refs.sort_unstable();
    let mut freqs: Vec<(&str, usize)> = Vec::with_capacity(refs.len());
    for tok in refs {
        if let Some((last, count)) = freqs.last_mut()
            && *last == tok
        {
            *count += 1;
        } else {
            freqs.push((tok, 1));
        }
    }
    freqs
}

fn sorted_freq_jaccard(a: &[(&str, usize)], b: &[(&str, usize)]) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 0.0;
    }
    let (mut ia, mut ib) = (0usize, 0usize);
    let (mut inter, mut union) = (0usize, 0usize);
    while ia < a.len() && ib < b.len() {
        match a[ia].0.cmp(b[ib].0) {
            std::cmp::Ordering::Equal => {
                inter += a[ia].1.min(b[ib].1);
                union += a[ia].1.max(b[ib].1);
                ia += 1;
                ib += 1;
            }
            std::cmp::Ordering::Less => {
                union += a[ia].1;
                ia += 1;
            }
            std::cmp::Ordering::Greater => {
                union += b[ib].1;
                ib += 1;
            }
        }
    }
    for &(_, c) in &a[ia..] {
        union += c;
    }
    for &(_, c) in &b[ib..] {
        union += c;
    }
    if union == 0 {
        0.0
    } else {
        inter as f64 / union as f64
    }
}

fn cross_pair_compatible(rem: &CrossCandidate<'_>, add: &CrossCandidate<'_>) -> bool {
    rem.file_idx != add.file_idx
        && rem.is_test == add.is_test
        && kinds_compatible(rem.kind, add.kind)
        && !(matches!(
            rem.tier,
            FileTier::Prod | FileTier::Ci | FileTier::Migration
        ) && matches!(
            add.tier,
            FileTier::Docs | FileTier::Generated | FileTier::Config
        ))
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

fn is_rs_path(path: &str) -> bool {
    path.to_ascii_lowercase().ends_with(".rs")
}

fn is_go_path(path: &str) -> bool {
    path.to_ascii_lowercase().ends_with(".go")
}

fn parent_dir(path: &str) -> &str {
    let mut trimmed = path;
    while let Some(rest) = trimmed
        .strip_prefix("./")
        .or_else(|| trimmed.strip_prefix(".\\"))
    {
        trimmed = rest;
    }
    match trimmed.rsplit_once(['/', '\\']) {
        Some((dir, _)) => dir,
        None => "",
    }
}

fn same_parent_dir(a: &str, b: &str) -> bool {
    let pa = parent_dir(a);
    let pb = parent_dir(b);
    if pa == pb {
        return true;
    }
    pa.split(['/', '\\'])
        .filter(|s| !s.is_empty())
        .eq(pb.split(['/', '\\']).filter(|s| !s.is_empty()))
}

fn rust_module_stem(path: &str) -> &str {
    let mut parts = path.rsplit(['/', '\\']);
    let file = parts.next().unwrap_or(path);
    let stem = file.strip_suffix(".rs").unwrap_or(file);
    if matches!(stem, "mod" | "lib" | "main") {
        parts.next().unwrap_or(stem)
    } else {
        stem
    }
}

fn rust_reexport_preserves(
    rem_name: &str,
    rem_kind: SymbolKind,
    add_path: &str,
    sem: &FileSemantics,
) -> bool {
    let has_pub_sym = sem.symbols.iter().any(|s| {
        s.visibility == Visibility::Public && s.kind != SymbolKind::Method && s.name == rem_name
    });
    if has_pub_sym {
        return true;
    }
    let has_local_export = sem.exports.iter().any(|e| {
        e.name == rem_name
            && !sem
                .reexports
                .iter()
                .any(|r| r.line == e.line && r.exported_name == e.name)
    });
    if has_local_export {
        return true;
    }
    let rem_is_type = is_ts_type_kind(rem_kind);
    let add_stem = rust_module_stem(add_path);
    sem.reexports.iter().any(|r| {
        if r.is_namespace || (r.is_type && !rem_is_type) {
            return false;
        }
        if !r.is_star && r.exported_name == rem_name {
            return true;
        }
        if r.is_star {
            let src_clean = r
                .source
                .trim()
                .trim_end_matches("::*")
                .trim_end_matches('*')
                .trim_end_matches("::");
            let src_last = src_clean.rsplit("::").next().unwrap_or(src_clean);
            return !src_last.is_empty() && src_last == add_stem;
        }
        false
    })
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

fn resolve_export_name<'a>(
    name: &'a str,
    sem: Option<&'a FileSemantics>,
    span: Span,
) -> (&'a str, bool) {
    if name == "default" || sem.is_some_and(|s| is_default_sym_span(s, span)) {
        return ("default", true);
    }
    if let Some(alias) = sem.and_then(|s| {
        s.local_export_aliases
            .iter()
            .find(|(start, end, _)| *start == span.start_byte && *end == span.end_byte)
            .map(|(_, _, a)| a.as_str())
    }) {
        return (alias, alias == "default");
    }
    (name, false)
}

fn is_moved_export_preserved(
    rem: &CrossCandidate<'_>,
    add: &CrossCandidate<'_>,
    items: &[(String, Option<&FileSemantics>, Option<&FileSemantics>)],
) -> bool {
    let rem_is_type = is_ts_type_kind(rem.kind);
    let (rem_export_name, rem_is_default) =
        resolve_export_name(rem.name, items[rem.file_idx].1, rem.span);
    let (add_export_name, add_is_default) =
        resolve_export_name(add.name, items[add.file_idx].2, add.span);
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
    let barrel_exports_replacement = |barrel_idx: usize, barrel_path: &str, s: &FileSemantics| {
        s.reexports.iter().any(|r2| {
            if r2.is_namespace || (r2.is_type && !rem_is_type) {
                return false;
            }
            if js_import_matches_path(barrel_path, &r2.source, rem.path) {
                return false;
            }
            if js_import_matches_path(barrel_path, &r2.source, add.path) {
                return (r2.is_star && !add_is_default && add_export_name == rem_export_name)
                    || (!r2.is_star
                        && r2.orig_name.as_deref().unwrap_or(&r2.exported_name)
                            == add_export_name
                        && r2.exported_name == rem_export_name);
            }
            if !r2.is_star && r2.exported_name == rem_export_name {
                if !is_relative_js_specifier(&r2.source) {
                    return true;
                }
                let target_name = r2.orig_name.as_deref().unwrap_or(rem_export_name);
                let mut visited = HashSet::new();
                visited.insert((barrel_idx, rem_export_name.to_string()));
                visited.insert((rem.file_idx, rem_export_name.to_string()));
                return items.iter().enumerate().any(|(ti, (tpath, _, _))| {
                    ti != barrel_idx
                        && ti != rem.file_idx
                        && js_import_matches_path(barrel_path, &r2.source, tpath)
                        && file_exports_symbol(ti, target_name, rem_is_type, items, &mut visited)
                });
            }
            if r2.is_star && !rem_is_default && is_relative_js_specifier(&r2.source) {
                let mut visited = HashSet::new();
                visited.insert((barrel_idx, rem_export_name.to_string()));
                visited.insert((rem.file_idx, rem_export_name.to_string()));
                return items.iter().enumerate().any(|(ti, (tpath, _, _))| {
                    ti != barrel_idx
                        && ti != rem.file_idx
                        && js_import_matches_path(barrel_path, &r2.source, tpath)
                        && file_exports_symbol(
                            ti,
                            rem_export_name,
                            rem_is_type,
                            items,
                            &mut visited,
                        )
                });
            }
            false
        })
    };
    let mut updated_any = false;
    let mut stale_any = false;
    for (barrel_idx, (path, old_sem, new_sem)) in items.iter().enumerate() {
        if classify_path(path) == FileTier::Test {
            continue;
        }
        let old_has_rem = old_sem.is_some_and(|s| {
            s.import_refs.iter().any(|imp| {
                (!imp.is_type || rem_is_type)
                    && (imp.exported_name == rem_export_name || imp.exported_name == "*")
                    && js_import_matches_path(path, &imp.source, rem.path)
            })
        });
        let new_has_rem = new_sem.is_some_and(|s| {
            s.import_refs.iter().any(|imp| {
                (!imp.is_type || rem_is_type)
                    && (imp.exported_name == rem_export_name || imp.exported_name == "*")
                    && js_import_matches_path(path, &imp.source, rem.path)
            })
        });
        let new_reexports_rem = path.as_str() != rem.path
            && new_sem.is_some_and(|s| {
                s.reexports.iter().any(|r| {
                    (!r.is_type || rem_is_type)
                        && js_import_matches_path(path, &r.source, rem.path)
                        && (r.is_namespace
                            || (!r.is_star
                                && r.orig_name.as_deref().unwrap_or(&r.exported_name)
                                    == rem_export_name)
                            || (r.is_star
                                && !rem_is_default
                                && !barrel_exports_replacement(barrel_idx, path, s)))
                })
            });
        let new_has_add = new_sem.is_some_and(|s| {
            s.import_refs.iter().any(|imp| {
                (!imp.is_type || rem_is_type)
                    && imp.exported_name == add_export_name
                    && js_import_matches_path(path, &imp.source, add.path)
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

fn has_stale_non_test_ref(
    rem: &CrossCandidate<'_>,
    items: &[(String, Option<&FileSemantics>, Option<&FileSemantics>)],
) -> bool {
    let rem_is_type = is_ts_type_kind(rem.kind);
    let (rem_export_name, rem_is_default) =
        resolve_export_name(rem.name, items[rem.file_idx].1, rem.span);
    for (path, _old_sem, new_sem) in items {
        if classify_path(path) == FileTier::Test {
            continue;
        }
        let new_has_rem = new_sem.is_some_and(|s| {
            s.import_refs.iter().any(|imp| {
                (!imp.is_type || rem_is_type)
                    && (imp.exported_name == rem_export_name || imp.exported_name == "*")
                    && js_import_matches_path(path, &imp.source, rem.path)
            })
        });
        let new_reexports_rem = path.as_str() != rem.path
            && new_sem.is_some_and(|s| {
                s.reexports.iter().any(|r| {
                    (!r.is_type || rem_is_type)
                        && js_import_matches_path(path, &r.source, rem.path)
                        && (r.is_namespace
                            || (!r.is_star
                                && r.orig_name.as_deref().unwrap_or(&r.exported_name)
                                    == rem_export_name)
                            || (r.is_star && !rem_is_default))
                })
            });
        if new_has_rem || new_reexports_rem {
            return true;
        }
    }
    false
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
    let mut added_candidates: Vec<CrossCandidate<'_>> = Vec::new();
    let mut removed_candidates: Vec<CrossCandidate<'_>> = Vec::new();

    // Stage A: intra-file matching and primitive differencing.
    let stage_a_results: Vec<_> = items
        .par_iter()
        .enumerate()
        .map(|(file_idx, (path, old_sem, new_sem))| {
            (file_idx, stage_a_file(path, *old_sem, *new_sem))
        })
        .collect();
    for (file_idx, (delta, added_syms, removed_syms, pending_new_indices)) in stage_a_results {
        let path = items[file_idx].0.as_str();
        let tier = classify_path(path);
        for (sym_idx, orig_sym_idx, sym) in added_syms {
            let tokens = sym.normalized_tokens.as_slice();
            let token_freqs = if tokens.len() >= CROSS_FILE_MIN_TOKENS {
                sorted_token_freqs(tokens)
            } else {
                Vec::new()
            };
            added_candidates.push(CrossCandidate {
                file_idx,
                sym_idx,
                orig_sym_idx,
                kind: sym.kind,
                name: sym.name.as_str(),
                is_test: sym.is_test,
                tier,
                body_hash: sym.body_hash,
                tokens,
                token_freqs,
                path,
                line: sym.span.start_line,
                span: sym.span,
            });
        }
        for (sym_idx, orig_sym_idx, sym) in removed_syms {
            let tokens = sym.normalized_tokens.as_slice();
            let token_freqs = if tokens.len() >= CROSS_FILE_MIN_TOKENS {
                sorted_token_freqs(tokens)
            } else {
                Vec::new()
            };
            removed_candidates.push(CrossCandidate {
                file_idx,
                sym_idx,
                orig_sym_idx,
                kind: sym.kind,
                name: sym.name.as_str(),
                is_test: sym.is_test,
                tier,
                body_hash: sym.body_hash,
                tokens,
                token_freqs,
                path,
                line: sym.span.start_line,
                span: sym.span,
            });
        }
        deltas.push(delta);
        pending_new_sym_indices.push(pending_new_indices);
    }

    // Stage B (symbols): cross-file move suppression (greedy best-pair) with
    // exact body_hash bucketing, length-ratio pruning, and precomputed token frequencies.
    let mut add_by_hash: HashMap<u64, Vec<usize>> = HashMap::new();
    for (ai, add) in added_candidates.iter().enumerate() {
        add_by_hash.entry(add.body_hash).or_default().push(ai);
    }
    let mut pairs: Vec<(u8, f64, usize, usize)> = Vec::new();
    for (ri, rem) in removed_candidates.iter().enumerate() {
        if let Some(ais) = add_by_hash.get(&rem.body_hash) {
            for &ai in ais {
                let add = &added_candidates[ai];
                if !cross_pair_compatible(rem, add) {
                    continue;
                }
                if (rem.tokens.len() >= 6 && add.tokens.len() >= 6)
                    || (rem.name == add.name && !rem.tokens.is_empty())
                {
                    let tier = if rem.name == add.name { 3 } else { 2 };
                    pairs.push((tier, 1.0, ri, ai));
                }
            }
        }
        if rem.tokens.len() < CROSS_FILE_MIN_TOKENS {
            continue;
        }
        for (ai, add) in added_candidates.iter().enumerate() {
            if rem.body_hash == add.body_hash || add.tokens.len() < CROSS_FILE_MIN_TOKENS {
                continue;
            }
            let (min_len, max_len) = if rem.tokens.len() <= add.tokens.len() {
                (rem.tokens.len(), add.tokens.len())
            } else {
                (add.tokens.len(), rem.tokens.len())
            };
            if (min_len as u128) * 100 < (max_len as u128) * 85 {
                continue;
            }
            if !cross_pair_compatible(rem, add) {
                continue;
            }
            let sim = sorted_freq_jaccard(&rem.token_freqs, &add.token_freqs);
            if sim >= CROSS_FILE_JACCARD_THRESHOLD {
                pairs.push((1, sim, ri, ai));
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
    for (_tier, _sim, ri, ai) in pairs {
        if rem_used[ri] || add_used[ai] {
            continue;
        }
        rem_used[ri] = true;
        add_used[ai] = true;
        let rem = &removed_candidates[ri];
        let add = &added_candidates[ai];
        let rem_overlaps_error = deltas[rem.file_idx].symbols[rem.sym_idx].overlaps_error;
        deltas[rem.file_idx].symbols[rem.sym_idx].change = DeltaKind::Moved {
            other_path: Some(add.path.to_string()),
            other_line: Some(add.line),
        };
        let add_delta = &mut deltas[add.file_idx].symbols[add.sym_idx];
        add_delta.change = DeltaKind::Moved {
            other_path: Some(rem.path.to_string()),
            other_line: Some(rem.line),
        };
        if let (Some(old_sem), Some(new_sem)) = (items[rem.file_idx].1, items[add.file_idx].2)
            && let (Some(os), Some(ns)) = (
                old_sem.symbols.get(rem.orig_sym_idx),
                new_sem.symbols.get(add.orig_sym_idx),
            )
        {
            add_delta.old_line = Some(os.span.start_line);
            add_delta.old_span = Some(os.span);
            add_delta.old_auth_guards = os.auth_guard_count;
            add_delta.new_auth_guards = ns.auth_guard_count;
            add_delta.auth_guard_delta =
                i64::from(ns.auth_guard_count) - i64::from(os.auth_guard_count);
            let skip_outer_for_default_move = os.name == "default"
                || ns.name == "default"
                || is_default_sym_span(old_sem, os.span)
                || is_default_sym_span(new_sem, ns.span);
            add_delta.api_change =
                compute_api_change(os, ns, skip_outer_for_default_move).or_else(|| {
                    (os.name == ns.name
                        && os.sig_hash != ns.sig_hash
                        && !signatures_token_equal(&os.signature, &ns.signature))
                    .then_some(ApiChangeKind::Other)
                });
            add_delta.overlaps_error |= rem_overlaps_error;

            // Non-exact cross-file move: run semantic sub-diff so stealth guard drops,
            // condition inversions, and assertion drops during a move are still caught.
            // Always replace Stage-A Added counts (even on verbatim moves) so pre-existing
            // guards/assertions/weak assertions do not appear as 0 -> K deltas.
            let old_eff = effective_assertions(os, &old_sem.symbols);
            let new_eff = effective_assertions(ns, &new_sem.symbols);
            let (
                removed_guards,
                condition_changes,
                suppressed_guard_to_branch,
                arith_changes,
                selection_changes,
            ) = if rem.body_hash != add.body_hash {
                let (removed_guards, condition_changes, suppressed_guard_to_branch) =
                    diff_conditions(
                        &os.conditions,
                        &ns.conditions,
                        &os.signature,
                        &ns.signature,
                        &os.normalized_tokens,
                        &ns.normalized_tokens,
                    );
                let arith_changes = diff_arith_ops(&os.arith_ops, &ns.arith_ops);
                let selection_changes = diff_selections(&os.selections, &ns.selections);
                (
                    removed_guards,
                    condition_changes,
                    suppressed_guard_to_branch,
                    arith_changes,
                    selection_changes,
                )
            } else {
                (Vec::new(), Vec::new(), 0, Vec::new(), Vec::new())
            };
            let old_guards = os.guard_count.saturating_sub(suppressed_guard_to_branch);
            add_delta.old_assertions = old_eff;
            add_delta.new_assertions = new_eff;
            add_delta.assertion_delta = i64::from(new_eff) - i64::from(old_eff);
            add_delta.old_weak_assertions = os.weak_assertion_count;
            add_delta.new_weak_assertions = ns.weak_assertion_count;
            add_delta.old_guards = old_guards;
            add_delta.new_guards = ns.guard_count;
            add_delta.guard_delta = i64::from(ns.guard_count) - i64::from(old_guards);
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
        let src_deleted = items[rem.file_idx].2.is_none();
        if rem_vis == Visibility::Public && rem.kind != SymbolKind::Method {
            let export_dropped = if is_js_ts_path(rem.path) {
                if src_deleted {
                    has_stale_non_test_ref(rem, items)
                        && !is_moved_export_preserved(rem, add, items)
                } else {
                    !is_moved_export_preserved(rem, add, items)
                }
            } else if is_rs_path(rem.path) {
                items[rem.file_idx]
                    .2
                    .is_some_and(|sem| !rust_reexport_preserves(rem.name, rem.kind, add.path, sem))
            } else if is_go_path(rem.path) {
                !same_parent_dir(rem.path, add.path)
                    && !items[rem.file_idx].2.is_some_and(|sem| {
                        sem.symbols.iter().any(|s| {
                            s.visibility == Visibility::Public
                                && s.kind != SymbolKind::Method
                                && s.name == rem.name
                        })
                    })
            } else {
                false
            };
            if export_dropped {
                deltas[rem.file_idx].symbols[rem.sym_idx].export_dropped = true;
            }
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

    // Stage B (primitives): cross-file `(kind, fingerprint, in_test)` move suppression
    // attributed to the specific source file index.
    let mut file_order: Vec<usize> = (0..deltas.len()).collect();
    file_order.sort_by(|&a, &b| deltas[a].path.cmp(&deltas[b].path));
    let mut removed_prim_sources: HashMap<(PrimitiveKind, u64, bool), Vec<usize>> = HashMap::new();
    for &rem_idx in &file_order {
        for &(kind, fp, in_test) in &deltas[rem_idx].removed_primitives {
            removed_prim_sources
                .entry((kind, fp, in_test))
                .or_default()
                .push(rem_idx);
        }
    }

    let mut moved_removed_prim_counts: HashMap<(usize, PrimitiveKind, u64, bool), usize> =
        HashMap::new();
    for &idx in &file_order {
        let delta = &mut deltas[idx];
        let symbols = &delta.symbols;
        let introduced = &mut delta.introduced_primitives;
        for prim in introduced {
            if let Some(sources) =
                removed_prim_sources.get_mut(&(prim.kind, prim.fingerprint, prim.in_test))
            {
                let pos = sources
                    .iter()
                    .position(|&rem_idx| {
                        rem_idx != idx
                            && symbols.iter().any(|s| {
                                s.new_line.is_some()
                                    && matches!(
                                        &s.change,
                                        DeltaKind::Moved {
                                            other_path: Some(p),
                                            ..
                                        } if p == &items[rem_idx].0
                                    )
                            })
                    })
                    .or_else(|| sources.iter().position(|&rem_idx| rem_idx != idx));
                if let Some(pos) = pos {
                    let rem_idx = sources.remove(pos);
                    prim.moved = true;
                    *moved_removed_prim_counts
                        .entry((rem_idx, prim.kind, prim.fingerprint, prim.in_test))
                        .or_insert(0) += 1;
                }
            }
        }
    }

    // Track per-file summary flags after Stage B.
    for (file_idx, delta) in deltas.iter_mut().enumerate() {
        let mut unmatched_removed_prims = 0usize;
        for &(kind, fp, in_test) in &delta.removed_primitives {
            if let Some(c) = moved_removed_prim_counts.get_mut(&(file_idx, kind, fp, in_test))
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
        let has_sym_guard_or_api_change = delta.symbols.iter().any(|s| {
            s.new_line.is_some() && (s.auth_guard_delta < 0 || has_non_unchanged_api_change(s))
        });
        delta.has_behavioral_change = has_behavioral_sym
            || has_unmoved_prim
            || has_moved_regression
            || has_export_dropped
            || has_sym_guard_or_api_change;

        if delta.had_semantics {
            let all_moved = !delta.symbols.is_empty()
                && delta
                    .symbols
                    .iter()
                    .all(|s| matches!(s.change, DeltaKind::Moved { .. }))
                && !has_unmoved_prim
                && !has_moved_regression
                && !has_export_dropped
                && !has_sym_guard_or_api_change
                && unmatched_removed_prims == 0;
            delta.is_pure_move = all_moved && !delta.exports_changed;

            let all_formatting = delta.had_both_sides
                && !delta.symbols.is_empty()
                && delta
                    .symbols
                    .iter()
                    .all(|s| matches!(s.change, DeltaKind::FormattingOnly))
                && delta.introduced_primitives.is_empty()
                && delta.removed_primitives.is_empty()
                && !delta.imports_changed
                && !delta.exports_changed
                && !has_export_dropped
                && !has_sym_guard_or_api_change;
            delta.is_formatting_only = all_formatting;
        }
    }

    deltas
}

fn has_non_unchanged_api_change(s: &SymbolDelta) -> bool {
    s.api_change
        .as_ref()
        .is_some_and(|c| !matches!(c, ApiChangeKind::Unchanged))
}

fn compute_api_change(
    os: &Symbol,
    ns: &Symbol,
    skip_outer_for_default_move: bool,
) -> Option<ApiChangeKind> {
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
    raw_api_change.map(|raw| {
        if !is_type_decl
            && !skip_outer_for_default_move
            && os.sig_hash != ns.sig_hash
            && has_outer_callable_change(&os.signature, &ns.signature)
        {
            combine_api_changes(raw, ApiChangeKind::Other)
        } else {
            raw
        }
    })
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

pub(crate) fn is_moved_symbol_regressed(s: &SymbolDelta) -> bool {
    matches!(s.change, DeltaKind::Moved { .. })
        && s.new_line.is_some()
        && (has_regression(s) || has_non_unchanged_api_change(s))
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

    // Pass 1: exact (qualified_name, kind, is_test) sequential matching so inserting
    // a new overload above an unchanged one never cross-pairs:
    // (1a) exact body_hash (preferring exact body_hash + sig_hash first so identical/
    // empty-body overloads do not cross-pair), (1b) exact sig_hash, (1c) remaining in order.
    let mut old_by_key: HashMap<(&str, SymbolKind, bool), Vec<usize>> = HashMap::new();
    for (oi, s) in old_syms.iter().enumerate() {
        old_by_key
            .entry((s.qualified_name.as_str(), s.kind, s.is_test))
            .or_default()
            .push(oi);
    }
    let preds: [fn(&Symbol, &Symbol) -> bool; 4] = [
        |o, n| o.body_hash == n.body_hash && o.sig_hash == n.sig_hash,
        |o, n| o.body_hash == n.body_hash,
        |o, n| o.sig_hash == n.sig_hash,
        |_, _| true,
    ];
    for pred in preds {
        for (ni, ns) in new_syms.iter().enumerate() {
            if new_matched[ni] {
                continue;
            }
            if let Some(cands) =
                old_by_key.get_mut(&(ns.qualified_name.as_str(), ns.kind, ns.is_test))
                && let Some(pos) = cands
                    .iter()
                    .position(|&oi| !old_matched[oi] && pred(&old_syms[oi], ns))
            {
                let oi = cands.remove(pos);
                old_matched[oi] = true;
                new_matched[ni] = true;
                matched_pairs.push((oi, ni));
            }
        }
    }
    matched_pairs.sort_by_key(|&(_, ni)| ni);

    // Pass 2: Jaccard >= 0.70 greedy best-pair fallback for compatible kinds (>= 6 tokens
    // unless names match), plus containment >= 0.80 (all tokens + identifier/literal tokens)
    // when an existing symbol was renamed and expanded (<= 3x length) rather than deleted.
    let mut jaccard_cands: Vec<(u8, f64, usize, usize)> = Vec::new();
    for (oi, os) in old_syms.iter().enumerate() {
        if old_matched[oi] {
            continue;
        }
        let min_containment_tokens = if os.is_test {
            6
        } else {
            INTRA_FILE_CONTAINMENT_MIN_TOKENS
        };
        let old_idents = if os.normalized_tokens.len() >= min_containment_tokens {
            Some(ident_tokens(&os.normalized_tokens))
        } else {
            None
        };
        for (ni, ns) in new_syms.iter().enumerate() {
            if new_matched[ni] || os.is_test != ns.is_test || !kinds_compatible(os.kind, ns.kind) {
                continue;
            }
            let same_name = os.name == ns.name;
            let min_tokens = os.normalized_tokens.len().min(ns.normalized_tokens.len());
            if same_name || min_tokens >= 6 {
                let sim = token_jaccard(&os.normalized_tokens, &ns.normalized_tokens);
                if sim >= INTRA_FILE_JACCARD_THRESHOLD {
                    jaccard_cands.push((2, sim, oi, ni));
                    continue;
                }
            }
            if let Some(ref oid) = old_idents
                && (os.is_test || oid.len() >= 6)
                && !oid.is_empty()
                && ns.normalized_tokens.len() >= os.normalized_tokens.len()
                && ns.normalized_tokens.len() <= os.normalized_tokens.len().saturating_mul(3)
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
        let api_change = compute_api_change(os, ns, false);
        let sig_changed = match &api_change {
            Some(ApiChangeKind::Unchanged) => false,
            Some(_) if is_type_decl => true,
            _ => {
                os.sig_hash != ns.sig_hash && !signatures_token_equal(&os.signature, &ns.signature)
            }
        };
        let vis_dropped =
            os.visibility == Visibility::Public && ns.visibility != Visibility::Public;
        let change = if (matches!(&api_change, Some(ApiChangeKind::Unchanged)) && is_type_decl
            || (!sig_changed && os.body_hash == ns.body_hash))
            && os.auth_guard_count == ns.auth_guard_count
            && !vis_dropped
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
        let (removed_guards, condition_changes, suppressed_guard_to_branch) = if is_body_mod {
            diff_conditions(
                &os.conditions,
                &ns.conditions,
                &os.signature,
                &ns.signature,
                &os.normalized_tokens,
                &ns.normalized_tokens,
            )
        } else {
            (Vec::new(), Vec::new(), 0)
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
        let old_helpers = matched_assertion_helpers(os, old_syms);
        let new_helpers = matched_assertion_helpers(ns, new_syms);
        let old_eff = sum_effective_assertions(os, &old_helpers);
        let new_eff = sum_effective_assertions(ns, &new_helpers);
        let dropped_helper_still_exists = old_helpers.iter().any(|oh| {
            !new_helpers
                .iter()
                .any(|nh| nh.qualified_name == oh.qualified_name)
                && new_syms.iter().any(|nsym| {
                    nsym.kind != SymbolKind::Test
                        && nsym.assertion_count > 0
                        && nsym.qualified_name == oh.qualified_name
                })
        });
        // Only compare against raw old assertions when a test with no direct assertions
        // replaced a deleted small helper with direct assertions (e.g., `assertSameSharing`
        // refactored into `expect(references(x)).toEqual(references(y))`). Never clamp when
        // a dropped helper still exists or when the test already had direct assertions.
        let old_assertions = if os.assertion_count == 0
            && ns.assertion_count > 0
            && new_eff > 0
            && ns.weak_assertion_count <= os.weak_assertion_count
            && old_eff.saturating_sub(os.assertion_count) <= 2
            && !dropped_helper_still_exists
        {
            os.assertion_count
        } else {
            old_eff
        };
        let old_guards = os.guard_count.saturating_sub(suppressed_guard_to_branch);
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
            old_guards,
            new_guards: ns.guard_count,
            guard_delta: i64::from(ns.guard_count) - i64::from(old_guards),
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
            export_dropped: vis_dropped,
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

    fn import_map(sem: &FileSemantics) -> BTreeMap<&str, BTreeSet<&str>> {
        let mut map: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        for imp in &sem.imports {
            let names = map.entry(imp.source.as_str()).or_default();
            names.extend(imp.names.iter().map(String::as_str));
        }
        map
    }
    let imports_changed = match (old_sem, new_sem) {
        (Some(o), Some(n)) => import_map(o) != import_map(n),
        (None, Some(n)) => !n.imports.is_empty(),
        (Some(o), None) => !o.imports.is_empty(),
        (None, None) => false,
    };

    type ReexportKey<'a> = (&'a str, Option<&'a str>, &'a str, bool, bool, bool);
    fn reexport_set(sem: &FileSemantics) -> HashSet<ReexportKey<'_>> {
        sem.reexports
            .iter()
            .map(|r| {
                (
                    r.exported_name.as_str(),
                    r.orig_name.as_deref(),
                    r.source.as_str(),
                    r.is_star,
                    r.is_namespace,
                    r.is_type,
                )
            })
            .collect()
    }
    let exports_changed = match (old_sem, new_sem) {
        (Some(o), Some(n)) => {
            let os: HashSet<&str> = o.exports.iter().map(|e| e.name.as_str()).collect();
            let ns: HashSet<&str> = n.exports.iter().map(|e| e.name.as_str()).collect();
            os != ns || reexport_set(o) != reexport_set(n)
        }
        (None, Some(n)) => !n.exports.is_empty() || !n.reexports.is_empty(),
        (Some(o), None) => !o.exports.is_empty() || !o.reexports.is_empty(),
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
    are_conditions_equivalent(old, new)
}

fn diff_conditions(
    old_conds: &[ConditionInfo],
    new_conds: &[ConditionInfo],
    old_sig: &str,
    new_sig: &str,
    old_sym_tokens: &[String],
    new_sym_tokens: &[String],
) -> (Vec<ConditionInfo>, Vec<ConditionChange>, u32) {
    if old_conds.is_empty() {
        return (Vec::new(), Vec::new(), 0);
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

    // Suppress guard-to-positive-branch refactors: early-return `if (!x) return; body`
    // rewritten as `if (x) { body }` (no else arm on either side).
    let mut suppressed_guard_to_branch = 0u32;
    for (oi, oc) in old_conds.iter().enumerate() {
        if old_used[oi] || oc.kind != ConditionKind::Guard || oc.alternative_hash.is_some() {
            continue;
        }
        let is_bare_return = matches!(
            oc.action.trim_end_matches(';').trim(),
            "return" | "return ()" | "return undefined" | "return None" | "return nil"
        );
        if !is_bare_return {
            continue;
        }
        let Some(fh) = oc.fallthrough_hash else {
            continue;
        };
        for (ni, nc) in new_conds.iter().enumerate() {
            if new_used[ni]
                || nc.kind != ConditionKind::Branch
                || nc.alternative_hash.is_some()
                || nc.has_trailing_sibling
            {
                continue;
            }
            if nc.consequence_hash == fh && is_true_logical_complement(&oc.expr, &nc.expr) {
                old_used[oi] = true;
                new_used[ni] = true;
                suppressed_guard_to_branch = suppressed_guard_to_branch.saturating_add(1);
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

    // Pass 2c-render: preserve double-negation coercion changes in JSX renders (e.g. `{!!count && <Badge />}` -> `{count && <Badge />}`).
    for (oi, oc) in old_conds.iter().enumerate() {
        if old_used[oi] {
            continue;
        }
        for (ni, nc) in new_conds.iter().enumerate() {
            if new_used[ni] || oc.kind != nc.kind {
                continue;
            }
            if (oc.action == "render" || nc.action == "render")
                && are_logically_equivalent(&oc.expr, &nc.expr)
                && !are_conditions_equivalent(oc, nc)
            {
                old_used[oi] = true;
                new_used[ni] = true;
                condition_changes.push(ConditionChange {
                    old: oc.clone(),
                    new: nc.clone(),
                    kind: ConditionChangeKind::Replaced(ReplacementDelta {
                        old_refs: vec![oc.raw.clone()],
                        new_refs: vec![nc.raw.clone()],
                    }),
                });
                break;
            }
        }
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
            if oc.kind != nc.kind {
                continue;
            }
            if oc.kind == ConditionKind::Return && !is_return_replacement_eligible(oc, nc) {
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

    (
        removed_guards,
        condition_changes,
        suppressed_guard_to_branch,
    )
}

fn is_return_replacement_eligible(old_cond: &ConditionInfo, new_cond: &ConditionInfo) -> bool {
    fn unwrap_not(mut e: &ConditionExpr) -> &ConditionExpr {
        while let ConditionExpr::Not(inner) = e {
            e = inner;
        }
        e
    }
    fn is_member_ref(e: &ConditionExpr) -> bool {
        matches!(unwrap_not(e), ConditionExpr::MemberOrIdent(s) if s.contains('.'))
    }
    fn is_compare_or_logical(e: &ConditionExpr) -> bool {
        matches!(
            unwrap_not(e),
            ConditionExpr::Compare { .. } | ConditionExpr::Logical { .. }
        )
    }
    (is_compare_or_logical(&old_cond.expr) && is_compare_or_logical(&new_cond.expr))
        || (old_cond.action != "return"
            && new_cond.action != "return"
            && is_member_ref(&old_cond.expr)
            && is_member_ref(&new_cond.expr))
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

fn sym_owner(qname: &str) -> Option<&str> {
    qname
        .rsplit_once("::")
        .or_else(|| qname.rsplit_once('.'))
        .map(|(owner, _)| owner)
}

fn qualified_matches(helper_qname: &str, qual: &str, name: &str) -> bool {
    let Some((owner, hname)) = helper_qname
        .rsplit_once("::")
        .or_else(|| helper_qname.rsplit_once('.'))
    else {
        return false;
    };
    hname == name
        && (owner == qual
            || owner
                .strip_suffix(qual)
                .is_some_and(|p| p.ends_with('.') || p.ends_with("::")))
}

fn matched_assertion_helpers<'a>(sym: &Symbol, file_syms: &'a [Symbol]) -> Vec<&'a Symbol> {
    if sym.kind != SymbolKind::Test {
        return Vec::new();
    }
    let sym_own = sym_owner(&sym.qualified_name);
    let tokens = &sym.normalized_tokens;
    let mut counted: HashSet<&'a str> = HashSet::new();
    let mut matched = Vec::new();

    for i in 0..tokens.len().saturating_sub(1) {
        if !matches!(tokens[i + 1].as_str(), "(" | "!") {
            continue;
        }
        let name = tokens[i].as_str();
        let is_member = i >= 1 && matches!(tokens[i - 1].as_str(), "." | "?." | "::" | "->");
        let found = if is_member {
            i.checked_sub(2).and_then(|qi| {
                let raw_qual = tokens[qi].as_str();
                let eff_qual = if matches!(raw_qual, "this" | "self" | "Self" | "cls") {
                    sym_own
                } else {
                    Some(raw_qual)
                }?;
                file_syms.iter().find(|h| {
                    h.kind != SymbolKind::Test
                        && h.assertion_count > 0
                        && h.qualified_name != sym.qualified_name
                        && qualified_matches(&h.qualified_name, eff_qual, name)
                })
            })
        } else {
            file_syms
                .iter()
                .find(|h| {
                    h.kind != SymbolKind::Test
                        && h.assertion_count > 0
                        && h.qualified_name != sym.qualified_name
                        && h.qualified_name == name
                })
                .or_else(|| {
                    let owner = sym_own?;
                    file_syms.iter().find(|h| {
                        h.kind != SymbolKind::Test
                            && h.assertion_count > 0
                            && h.qualified_name != sym.qualified_name
                            && sym_owner(&h.qualified_name) == Some(owner)
                            && h.name == name
                    })
                })
                .or_else(|| {
                    file_syms.iter().find(|h| {
                        h.kind != SymbolKind::Test
                            && h.kind != SymbolKind::Method
                            && h.assertion_count > 0
                            && h.qualified_name != sym.qualified_name
                            && h.name == name
                    })
                })
        };
        if let Some(helper) = found
            && counted.insert(helper.qualified_name.as_str())
        {
            matched.push(helper);
        }
    }
    matched
}

fn sum_effective_assertions(sym: &Symbol, helpers: &[&Symbol]) -> u32 {
    helpers.iter().fold(sym.assertion_count, |acc, h| {
        acc.saturating_add(h.assertion_count)
    })
}

fn effective_assertions(sym: &Symbol, file_syms: &[Symbol]) -> u32 {
    if sym.kind != SymbolKind::Test {
        return sym.assertion_count;
    }
    let helpers = matched_assertion_helpers(sym, file_syms);
    sum_effective_assertions(sym, &helpers)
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

fn strip_balanced_outer(s: &str, open: char, close: char) -> Option<&str> {
    let t = s.trim();
    if !(t.starts_with(open) && t.ends_with(close) && t.len() >= 2) {
        return None;
    }
    let mut paren = 0i32;
    let mut bracket = 0i32;
    let mut brace = 0i32;
    let mut angle = 0i32;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut prev: Option<char> = None;
    let last_idx = t.len() - close.len_utf8();
    for (idx, ch) in t.char_indices() {
        if step_quote(ch, &mut quote, &mut escaped) {
            prev = Some(ch);
            continue;
        }
        step_brackets(ch, prev, &mut paren, &mut bracket, &mut brace, &mut angle);
        if paren == 0 && bracket == 0 && brace == 0 && angle == 0 && idx < last_idx {
            return None;
        }
        prev = Some(ch);
    }
    (paren == 0 && bracket == 0 && brace == 0 && angle == 0)
        .then_some(t[open.len_utf8()..last_idx].trim())
}

fn strip_balanced_outer_parens(mut s: &str) -> &str {
    s = s.trim();
    while let Some(inner) = strip_balanced_outer(s, '(', ')') {
        s = inner;
    }
    s
}

fn split_top_level_by(s: &str, sep: impl Fn(char) -> bool) -> Vec<&str> {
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
        if paren == 0 && bracket == 0 && brace == 0 && angle == 0 && sep(ch) {
            let seg = s[start..idx].trim();
            if !seg.is_empty() {
                parts.push(seg);
            }
            start = idx + ch.len_utf8();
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

fn split_top_level_union(s: &str) -> Vec<&str> {
    split_top_level_by(s, |ch| ch == '|')
}

fn find_top_level_colon(s: &str) -> Option<usize> {
    let mut paren = 0i32;
    let mut bracket = 0i32;
    let mut brace = 0i32;
    let mut angle = 0i32;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut prev: Option<char> = None;
    for (idx, ch) in s.char_indices() {
        if step_quote(ch, &mut quote, &mut escaped) {
            prev = Some(ch);
            continue;
        }
        if ch == ':' && paren == 0 && bracket == 0 && brace == 0 && angle == 0 {
            return Some(idx);
        }
        step_brackets(ch, prev, &mut paren, &mut bracket, &mut brace, &mut angle);
        prev = Some(ch);
    }
    None
}

fn unquote_prop_head(head: &str) -> String {
    let trimmed = head.trim();
    let (readonly, rest) = match trimmed.strip_prefix("readonly ") {
        Some(r) => ("readonly ", r.trim()),
        None => ("", trimmed),
    };
    let (key, opt) = match rest.strip_suffix('?') {
        Some(k) => (k.trim(), "?"),
        None => (rest, ""),
    };
    let unquoted = if key.len() >= 2
        && ((key.starts_with('"') && key.ends_with('"'))
            || (key.starts_with('\'') && key.ends_with('\'')))
    {
        &key[1..key.len() - 1]
    } else {
        key
    };
    format!("{readonly}{unquoted}{opt}")
}

fn canonical_object_type_depth(inner: &str, depth: usize) -> String {
    if depth >= crate::lang::MAX_AST_DEPTH {
        return format!("{{ {} }}", inner.trim());
    }
    let mut members: Vec<String> = split_top_level_by(inner, |ch| matches!(ch, ';' | ','))
        .into_iter()
        .map(|member| {
            if let Some(colon) = find_top_level_colon(member) {
                let head = unquote_prop_head(&member[..colon]);
                let ty = canonical_type_text_depth(&member[colon + 1..], depth + 1);
                format!("{head}: {ty}")
            } else {
                member.trim().to_string()
            }
        })
        .collect();
    if members.is_empty() {
        return "{}".to_string();
    }
    members.sort();
    format!("{{ {} }}", members.join("; "))
}

fn strip_future_output(arg: &str) -> Option<&str> {
    let (lhs, rhs) = arg.split_once('=')?;
    if lhs.trim() == "Output" && !rhs.starts_with('>') {
        Some(rhs.trim())
    } else {
        None
    }
}

fn unwrap_matching_return_wrappers<'a>(mut old: &'a str, mut new: &'a str) -> (&'a str, &'a str) {
    loop {
        let mut unwrapped = false;
        for wrapper in ["Promise", "PromiseLike", "Option", "Task"] {
            if let (Some(o_inner), Some(n_inner)) = (
                strip_generic_wrapper(old, wrapper),
                strip_generic_wrapper(new, wrapper),
            ) {
                old = o_inner;
                new = n_inner;
                unwrapped = true;
                break;
            }
        }
        if unwrapped {
            continue;
        }
        if let (Some(o_args), Some(n_args)) = (
            strip_generic_wrapper(old, "Result"),
            strip_generic_wrapper(new, "Result"),
        ) {
            let o_parts = split_top_level_by(o_args, |ch| ch == ',');
            let n_parts = split_top_level_by(n_args, |ch| ch == ',');
            if o_parts.len() == 2 && n_parts.len() == 2 && o_parts[1] == n_parts[1] {
                old = o_parts[0];
                new = n_parts[0];
                continue;
            }
            if o_parts.len() == 1 && n_parts.len() == 1 {
                old = o_parts[0];
                new = n_parts[0];
                continue;
            }
        }
        if let (Some(o_arg), Some(n_arg)) = (
            strip_generic_wrapper(old, "Future"),
            strip_generic_wrapper(new, "Future"),
        ) {
            if let (Some(o_out), Some(n_out)) =
                (strip_future_output(o_arg), strip_future_output(n_arg))
            {
                old = o_out;
                new = n_out;
                continue;
            }
            if strip_future_output(o_arg).is_none() && strip_future_output(n_arg).is_none() {
                old = o_arg;
                new = n_arg;
                continue;
            }
        }
        return (old, new);
    }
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
    canonical_type_text_depth(raw, 0)
}

fn canonical_type_text_depth(raw: &str, depth: usize) -> String {
    let norm = normalize_type_spacing(raw);
    let inner = strip_balanced_outer_parens(&norm);
    if inner.is_empty() {
        return String::new();
    }
    if depth >= crate::lang::MAX_AST_DEPTH {
        return inner.to_string();
    }
    let union_arms = split_top_level_union(inner);
    if union_arms.len() > 1 {
        let mut canon: Vec<String> = union_arms
            .into_iter()
            .map(|arm| canonical_type_text_depth(arm, depth + 1))
            .filter(|s| !s.is_empty())
            .collect();
        canon.sort();
        canon.dedup();
        return canon.join(" | ");
    }
    let single = union_arms.first().copied().unwrap_or(inner);
    let intersection_arms = split_top_level_by(single, |ch| ch == '&');
    if intersection_arms.len() > 1 {
        let mut canon: Vec<String> = intersection_arms
            .into_iter()
            .map(|arm| canonical_type_text_depth(arm, depth + 1))
            .filter(|s| !s.is_empty())
            .collect();
        canon.sort();
        canon.dedup();
        return canon.join(" & ");
    }
    if let Some(rest) = single.strip_prefix("readonly ")
        && let Some(elem) = rest.strip_suffix("[]")
        && !has_top_level_arrow_or_intersection(elem)
    {
        return format!(
            "ReadonlyArray<{}>",
            canonical_type_text_depth(elem, depth + 1)
        );
    }
    if let Some(elem) = single.strip_suffix("[]")
        && !elem.trim().is_empty()
        && !has_top_level_arrow_or_intersection(elem)
    {
        return format!("Array<{}>", canonical_type_text_depth(elem, depth + 1));
    }
    if let Some(arg) = strip_generic_wrapper(single, "globalThis.Promise")
        .or_else(|| strip_generic_wrapper(single, "Promise"))
    {
        return format!("Promise<{}>", canonical_type_text_depth(arg, depth + 1));
    }
    for wrapper in ["PromiseLike", "Array", "ReadonlyArray", "Option", "Task"] {
        if let Some(arg) = strip_generic_wrapper(single, wrapper) {
            return format!("{wrapper}<{}>", canonical_type_text_depth(arg, depth + 1));
        }
    }
    if let Some(args) = strip_generic_wrapper(single, "Result") {
        let parts = split_top_level_by(args, |ch| ch == ',');
        if parts.len() == 2 {
            return format!(
                "Result<{}, {}>",
                canonical_type_text_depth(parts[0], depth + 1),
                canonical_type_text_depth(parts[1], depth + 1)
            );
        }
        if parts.len() == 1 {
            return format!("Result<{}>", canonical_type_text_depth(parts[0], depth + 1));
        }
    }
    if let Some(arg) = strip_generic_wrapper(single, "Future") {
        if let Some(out) = strip_future_output(arg) {
            return format!(
                "Future<Output = {}>",
                canonical_type_text_depth(out, depth + 1)
            );
        }
        return format!("Future<{}>", canonical_type_text_depth(arg, depth + 1));
    }
    if let Some(args) = strip_generic_wrapper(single, "Record") {
        let parts = split_top_level_by(args, |ch| ch == ',');
        if parts.len() == 2 {
            return format!(
                "Record<{}, {}>",
                canonical_type_text_depth(parts[0], depth + 1),
                canonical_type_text_depth(parts[1], depth + 1)
            );
        }
    }
    if let Some(obj_inner) = strip_balanced_outer(single, '{', '}') {
        return canonical_object_type_depth(obj_inner, depth + 1);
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
    fn norm_wrapper(w: &str) -> &str {
        w.strip_prefix("globalThis.").unwrap_or(w)
    }
    let old_is_promise = old_canon
        .as_deref()
        .is_some_and(|t| strip_generic_wrapper(t, "Promise").is_some())
        || old_ro
            .and_then(|r| r.wrappers.first())
            .is_some_and(|w| norm_wrapper(w) == "Promise")
        || (old_async && old_canon.is_none());
    let new_is_promise = new_canon
        .as_deref()
        .is_some_and(|t| strip_generic_wrapper(t, "Promise").is_some())
        || new_ro
            .and_then(|r| r.wrappers.first())
            .is_some_and(|w| norm_wrapper(w) == "Promise")
        || (new_async && new_canon.is_none());
    let both_promise = old_is_promise && new_is_promise;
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
        && oro.wrappers.len() == nro.wrappers.len()
        && oro
            .wrappers
            .iter()
            .zip(&nro.wrappers)
            .all(|(a, b)| norm_wrapper(a) == norm_wrapper(b))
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
            let (cmp_old, cmp_new) = unwrap_matching_return_wrappers(&co, &cn);
            let old_arms: HashSet<&str> = split_top_level_union(cmp_old).into_iter().collect();
            let new_arms: HashSet<&str> = split_top_level_union(cmp_new).into_iter().collect();
            let removed_only_nullish = !new_arms.is_empty()
                && new_arms.len() < old_arms.len()
                && new_arms.is_subset(&old_arms)
                && old_arms
                    .difference(&new_arms)
                    .all(|m| matches!(*m, "null" | "undefined"));
            let non_breaking = removed_only_nullish || (cmp_old == "void" && cmp_new != "void");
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
            if old_tp.as_deref().map(normalize_type_spacing)
                != new_tp.as_deref().map(normalize_type_spacing)
            {
                combined = combine_api_changes(combined, ApiChangeKind::Other);
            }

            let common = old_params.len().min(new_params.len());
            for (op, np) in old_params[..common].iter().zip(&new_params[..common]) {
                let p_change = if op.pass_mode != np.pass_mode
                    || (matches!(
                        op.pass_mode,
                        ParamPassMode::PositionalOrKeyword | ParamPassMode::KeywordOnly
                    ) && op.name != np.name)
                {
                    ApiChangeKind::Other
                } else if let (Some(old_rest), Some(new_rest)) =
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
