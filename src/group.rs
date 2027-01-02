use std::collections::{BTreeSet, HashMap, HashSet};

use serde::Serialize;

use crate::classify::FileTier;
use crate::delta::{DeltaKind, FileDelta};
use crate::ir::FileSemantics;
use crate::line_diff::LineDiffSummary;
use crate::parse::Lang;
use crate::rules::{Finding, FindingKind, Severity, is_dependency_manifest};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub enum ReviewBucket {
    HighRisk,
    Behavioral,
    ApiAndConfig,
    Tests,
    MechanicalNoise,
}

impl ReviewBucket {
    pub fn label(self) -> &'static str {
        match self {
            Self::HighRisk => "High Risk",
            Self::Behavioral => "Behavioral",
            Self::ApiAndConfig => "API & Config",
            Self::Tests => "Tests",
            Self::MechanicalNoise => "Mechanical Noise",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReviewGroup {
    pub id: String,
    pub title: String,
    pub bucket: ReviewBucket,
    pub collapsed_by_default: bool,
    pub reason_tags: Vec<String>,
    pub file_paths: Vec<String>,
}

pub struct GroupFileInput<'a> {
    pub path: &'a str,
    pub tier: FileTier,
    pub lang: Option<Lang>,
    pub line_diff: &'a LineDiffSummary,
    pub delta: &'a FileDelta,
    pub old_sem: Option<&'a FileSemantics>,
    pub new_sem: Option<&'a FileSemantics>,
    pub findings: &'a [Finding],
}

pub struct GroupingOutput {
    pub file_buckets: Vec<ReviewBucket>,
    pub file_reason_tags: Vec<Vec<String>>,
    pub groups: Vec<ReviewGroup>,
    pub outliers: Vec<(String, String, String)>, // (path, file_top_dir, main_top_dir)
}

struct UnionFind {
    parent: Vec<usize>,
}

impl UnionFind {
    fn new(n: usize) -> Self {
        Self {
            parent: (0..n).collect(),
        }
    }

    fn find(&mut self, mut x: usize) -> usize {
        while self.parent[x] != x {
            self.parent[x] = self.parent[self.parent[x]];
            x = self.parent[x];
        }
        x
    }

    fn union(&mut self, a: usize, b: usize) -> bool {
        let ra = self.find(a);
        let rb = self.find(b);
        if ra == rb {
            return false;
        }
        if ra < rb {
            self.parent[rb] = ra;
        } else {
            self.parent[ra] = rb;
        }
        true
    }
}

pub fn cluster_files(files: &[GroupFileInput<'_>]) -> GroupingOutput {
    let n = files.len();
    let mut file_buckets = Vec::with_capacity(n);
    let mut file_reason_tags = Vec::with_capacity(n);

    for f in files {
        let (bucket, tags) = classify_bucket(f);
        file_buckets.push(bucket);
        file_reason_tags.push(tags);
    }

    let non_noise: Vec<usize> = (0..n)
        .filter(|&i| file_buckets[i] != ReviewBucket::MechanicalNoise)
        .collect();

    // Build deterministic connected components across all non-noise files using inverted indices.
    let mut uf = UnionFind::new(n);
    let mut edge_tags: Vec<BTreeSet<&'static str>> = vec![BTreeSet::new(); n];

    // Precompute normalized paths, stems, and modified/referenced symbols (len >= 5).
    let norm_paths: Vec<String> = files.iter().map(|f| normalize_path(f.path)).collect();
    let impl_stems: Vec<String> = norm_paths.iter().map(|p| canonical_impl_stem(p)).collect();
    let is_test_file: Vec<bool> = norm_paths.iter().map(|p| looks_like_test_file(p)).collect();
    let modified_syms: Vec<HashSet<&str>> = files
        .iter()
        .map(|f| {
            f.delta
                .symbols
                .iter()
                .filter(|s| {
                    s.name.len() >= 5
                        && matches!(
                            s.change,
                            DeltaKind::Added
                                | DeltaKind::Removed
                                | DeltaKind::Moved { .. }
                                | DeltaKind::SignatureChanged { .. }
                                | DeltaKind::BodyChanged
                        )
                })
                .map(|s| s.name.as_str())
                .collect()
        })
        .collect();

    let referenced_tokens: Vec<HashSet<&str>> = files
        .iter()
        .map(|f| {
            let mut set = HashSet::new();
            for sem in [f.new_sem, f.old_sem].into_iter().flatten() {
                for imp in &sem.imports {
                    for name in &imp.names {
                        if name.len() >= 5 {
                            set.insert(name.as_str());
                        }
                    }
                }
                for sym in &sem.symbols {
                    for tok in &sym.normalized_tokens {
                        if tok.len() >= 5 && is_ident_like(tok) {
                            set.insert(tok.as_str());
                        }
                    }
                }
            }
            set
        })
        .collect();

    let push_unique = |vec: &mut Vec<usize>, val: usize| {
        if vec.last() != Some(&val) {
            vec.push(val);
        }
    };

    // 1. Import-edge inverted indices.
    let mut by_js_target: HashMap<&str, Vec<usize>> = HashMap::new();
    let mut by_crate_target: HashMap<&str, Vec<usize>> = HashMap::new();
    let mut by_stem: HashMap<&str, Vec<usize>> = HashMap::new();
    let mut by_py_suffix: HashMap<&str, Vec<usize>> = HashMap::new();
    for &j in &non_noise {
        let target_path = norm_paths[j].as_str();
        let target_no_ext = strip_ext(target_path);
        let target_stem = file_stem_key(target_path);
        let target_mod_stem = target_no_ext.strip_suffix("/mod").unwrap_or(target_no_ext);
        let target_index_stem = target_no_ext
            .strip_suffix("/index")
            .unwrap_or(target_no_ext);
        let crate_target = target_no_ext.strip_prefix("src/").unwrap_or(target_no_ext);
        let crate_mod = target_mod_stem
            .strip_prefix("src/")
            .unwrap_or(target_mod_stem);

        push_unique(by_js_target.entry(target_no_ext).or_default(), j);
        push_unique(by_js_target.entry(target_index_stem).or_default(), j);
        push_unique(by_js_target.entry(target_path).or_default(), j);
        if !crate_target.is_empty() {
            push_unique(by_crate_target.entry(crate_target).or_default(), j);
        }
        if !crate_mod.is_empty() {
            push_unique(by_crate_target.entry(crate_mod).or_default(), j);
        }
        if !target_stem.is_empty() {
            push_unique(by_stem.entry(target_stem).or_default(), j);
        }
        let mut pos = 0usize;
        while let Some(slash) = target_no_ext[pos..].find('/') {
            let next = pos + slash + 1;
            if next < target_no_ext.len() {
                push_unique(by_py_suffix.entry(&target_no_ext[next..]).or_default(), j);
            }
            pos = next;
        }
    }

    for &i in &non_noise {
        let from_dir = parent_dir(&norm_paths[i]);
        let mut link_targets = |targets: &[usize]| {
            for &j in targets {
                if j != i {
                    edge_tags[i].insert("import-edge");
                    edge_tags[j].insert("import-edge");
                    uf.union(i, j);
                }
            }
        };
        for sem in [files[i].new_sem, files[i].old_sem].into_iter().flatten() {
            for imp in &sem.imports {
                let src = imp.source.as_str();
                if src.starts_with("./") || src.starts_with("../") {
                    let resolved = resolve_relative(from_dir, src);
                    if let Some(ts) = by_js_target.get(resolved.as_str()) {
                        link_targets(ts);
                    }
                }
                if let Some(rest) = src.strip_prefix("crate::") {
                    let seg_path = rest.replace("::", "/");
                    for (idx, b) in seg_path.bytes().enumerate() {
                        if b == b'/'
                            && let Some(ts) = by_crate_target.get(&seg_path[..idx])
                        {
                            link_targets(ts);
                        }
                    }
                    if let Some(ts) = by_crate_target.get(seg_path.as_str()) {
                        link_targets(ts);
                    }
                }
                if let Some(rest) = src.strip_prefix("super::") {
                    let seg = rest.split("::").next().unwrap_or("");
                    if !seg.is_empty()
                        && seg != "*"
                        && let Some(ts) = by_stem.get(seg)
                    {
                        link_targets(ts);
                    }
                }
                if src.starts_with('.') {
                    let mod_name = src.trim_start_matches('.').replace('.', "/");
                    if !mod_name.is_empty() {
                        if let Some(ts) = by_stem.get(mod_name.as_str()) {
                            link_targets(ts);
                        }
                        if let Some(ts) = by_py_suffix.get(mod_name.as_str()) {
                            link_targets(ts);
                        }
                    }
                } else if src.len() >= 3 && !src.contains("::") {
                    let last = src.rsplit(['.', '/']).next().unwrap_or(src);
                    if last != "mod"
                        && last != "index"
                        && let Some(ts) = by_stem.get(last)
                    {
                        link_targets(ts);
                    }
                }
            }
        }
    }

    // 2. Shared-symbol inverted indices (O(|mod| + |ref|) per token).
    let mut by_mod_sym: HashMap<&str, Vec<usize>> = HashMap::new();
    let mut by_ref_tok: HashMap<&str, Vec<usize>> = HashMap::new();
    for &i in &non_noise {
        for &sym in &modified_syms[i] {
            by_mod_sym.entry(sym).or_default().push(i);
        }
        for &tok in &referenced_tokens[i] {
            by_ref_tok.entry(tok).or_default().push(i);
        }
    }
    for (sym, mods) in by_mod_sym {
        let Some(refs) = by_ref_tok.get(sym) else {
            continue;
        };
        if mods.len() == 1 && refs.len() == 1 && mods[0] == refs[0] {
            continue;
        }
        let first_ref = refs[0];
        let has_second_ref = refs.len() >= 2;
        for &i in &mods {
            if first_ref != i || has_second_ref {
                edge_tags[i].insert("shared-symbol");
            }
        }
        let first_mod = mods[0];
        let has_second_mod = mods.len() >= 2;
        for &j in refs {
            if first_mod != j || has_second_mod {
                edge_tags[j].insert("shared-symbol");
            }
        }
        if mods.len() == 1 {
            let m = mods[0];
            for &j in refs {
                if j != m {
                    uf.union(m, j);
                }
            }
        } else if refs.len() == 1 {
            let r = refs[0];
            for &i in &mods {
                if i != r {
                    uf.union(r, i);
                }
            }
        } else {
            let m0 = mods[0];
            let m1 = mods[1];
            let mut r_out = None;
            for &j in refs {
                if j != m0 {
                    uf.union(m0, j);
                    if j != m1 {
                        r_out = Some(j);
                    }
                } else {
                    uf.union(m1, j);
                }
            }
            if let Some(ro) = r_out {
                for &i in &mods {
                    if i != ro {
                        uf.union(ro, i);
                    }
                }
            } else {
                // refs == {m0, m1}: union m0 and m1 directly plus remaining mods via refs[0]/refs[1].
                uf.union(m0, m1);
                for &i in &mods[2..] {
                    uf.union(m0, i);
                }
            }
        }
    }

    // 3. Test-impl pair inverted index.
    let mut by_impl_stem: HashMap<&str, (Vec<usize>, Vec<usize>)> = HashMap::new();
    for &i in &non_noise {
        let stem = impl_stems[i].as_str();
        if stem.is_empty() {
            continue;
        }
        let entry = by_impl_stem.entry(stem).or_default();
        if is_test_file[i] {
            entry.1.push(i);
        } else {
            entry.0.push(i);
        }
    }
    for (impls, tests) in by_impl_stem.into_values() {
        if impls.is_empty() || tests.is_empty() {
            continue;
        }
        let anchor = impls[0];
        for &i in &impls {
            edge_tags[i].insert("test-pair");
            uf.union(anchor, i);
        }
        for &j in &tests {
            edge_tags[j].insert("test-pair");
            uf.union(anchor, j);
        }
    }

    // 4. Same-directory inverted index (preserving exact `else` semantics vs test-pair).
    let mut by_dir: HashMap<&str, Vec<usize>> = HashMap::new();
    for &i in &non_noise {
        let dir = parent_dir(&norm_paths[i]);
        if !dir.is_empty() {
            by_dir.entry(dir).or_default().push(i);
        }
    }
    for members in by_dir.into_values() {
        if members.len() < 2 {
            continue;
        }
        let anchor = members[0];
        let mut stem_counts: HashMap<(&str, bool), usize> = HashMap::new();
        for &i in &members {
            let stem = impl_stems[i].as_str();
            if !stem.is_empty() {
                *stem_counts.entry((stem, is_test_file[i])).or_insert(0) += 1;
            }
            uf.union(anchor, i);
        }
        for &i in &members {
            let stem = impl_stems[i].as_str();
            let opp_count = if stem.is_empty() {
                0
            } else {
                stem_counts
                    .get(&(stem, !is_test_file[i]))
                    .copied()
                    .unwrap_or(0)
            };
            if members.len() - 1 > opp_count {
                edge_tags[i].insert("same-dir");
            }
        }
    }

    // Collect connected components across all non-noise files.
    let mut comp_map: HashMap<usize, Vec<usize>> = HashMap::new();
    for &i in &non_noise {
        let root = uf.find(i);
        comp_map.entry(root).or_default().push(i);
    }

    // Scope-outlier detection: >= 5 non-noise changed files, singleton Prod file
    // in a different scope directory (respecting monorepo prefixes like `services/billing`)
    // with zero edges to the largest cluster.
    let mut outliers = Vec::new();
    if non_noise.len() >= 5 && comp_map.len() >= 2 {
        let mut comps: Vec<&Vec<usize>> = comp_map.values().collect();
        comps.sort_by(|a, b| {
            b.len()
                .cmp(&a.len())
                .then_with(|| norm_paths[a[0]].cmp(&norm_paths[b[0]]))
        });
        let main_comp = comps[0];
        let main_scope_dir = dominant_scope_dir(main_comp, &norm_paths);

        for comp in &comps[1..] {
            if comp.len() == 1 {
                let idx = comp[0];
                if files[idx].tier == FileTier::Prod {
                    let file_scope_dir = scope_dir(&norm_paths[idx]);
                    if file_scope_dir != main_scope_dir {
                        outliers.push((
                            files[idx].path.to_string(),
                            file_scope_dir.to_string(),
                            main_scope_dir.to_string(),
                        ));
                        file_reason_tags[idx].push("scope-outlier".to_string());
                    }
                }
            }
        }
        outliers.sort_by(|a, b| a.0.cmp(&b.0));
    }

    // Assemble ordered ReviewGroups.
    let mut groups = Vec::new();

    let mut high_risk_indices: Vec<usize> = (0..n)
        .filter(|&i| file_buckets[i] == ReviewBucket::HighRisk)
        .collect();
    high_risk_indices.sort_by(|&a, &b| files[a].path.cmp(files[b].path));

    if !high_risk_indices.is_empty() {
        let alert_count: usize = high_risk_indices
            .iter()
            .flat_map(|&i| files[i].findings.iter())
            .filter(|f| f.severity == Severity::High && f.kind == FindingKind::Alert)
            .count();
        let mut tags = BTreeSet::new();
        for &i in &high_risk_indices {
            for t in &file_reason_tags[i] {
                tags.insert(t.clone());
            }
        }
        groups.push(ReviewGroup {
            id: "high-risk".to_string(),
            title: format!(
                "High Risk — {alert_count} alert{}",
                if alert_count == 1 { "" } else { "s" }
            ),
            bucket: ReviewBucket::HighRisk,
            collapsed_by_default: false,
            reason_tags: tags.into_iter().collect(),
            file_paths: high_risk_indices
                .iter()
                .map(|&i| files[i].path.to_string())
                .collect(),
        });
    }

    // Non-HighRisk, non-Noise components grouped by union-find component.
    // Split oversized mega-clusters (> MAX_CLUSTER_FILES) along subsystem/dir boundaries
    // so large monorepo diffs stay reviewable.
    let mut middle_comps: Vec<(ReviewBucket, Vec<usize>)> = Vec::new();
    for members in comp_map.into_values() {
        let filtered: Vec<usize> = members
            .into_iter()
            .filter(|&i| file_buckets[i] != ReviewBucket::HighRisk)
            .collect();
        if filtered.is_empty() {
            continue;
        }
        for mut sub in split_large_cluster(filtered, &norm_paths) {
            sub.sort_by(|&a, &b| files[a].path.cmp(files[b].path));
            let top_bucket = sub
                .iter()
                .map(|&i| file_buckets[i])
                .min()
                .unwrap_or(ReviewBucket::Behavioral);
            middle_comps.push((top_bucket, sub));
        }
    }

    middle_comps.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| b.1.len().cmp(&a.1.len()))
            .then_with(|| files[a.1[0]].path.cmp(files[b.1[0]].path))
    });

    for (gi, (bucket, members)) in middle_comps.into_iter().enumerate() {
        let paths: Vec<String> = members.iter().map(|&i| files[i].path.to_string()).collect();
        let title = if members.len() == 1 {
            paths[0].clone()
        } else if let Some(shared) = shared_parent_dir(&members, &norm_paths) {
            format!("{shared} ({} files)", members.len())
        } else {
            format!("{} ({} files)", bucket.label(), members.len())
        };

        let mut tags = BTreeSet::new();
        for &i in &members {
            for t in &file_reason_tags[i] {
                tags.insert(t.clone());
            }
            for &et in &edge_tags[i] {
                tags.insert(et.to_string());
            }
        }

        groups.push(ReviewGroup {
            id: format!("cluster-{}", gi + 1),
            title,
            bucket,
            collapsed_by_default: false,
            reason_tags: tags.into_iter().collect(),
            file_paths: paths,
        });
    }

    let mut noise_indices: Vec<usize> = (0..n)
        .filter(|&i| file_buckets[i] == ReviewBucket::MechanicalNoise)
        .collect();
    noise_indices.sort_by(|&a, &b| files[a].path.cmp(files[b].path));

    if !noise_indices.is_empty() {
        let mut tags = BTreeSet::new();
        for &i in &noise_indices {
            for t in &file_reason_tags[i] {
                tags.insert(t.clone());
            }
        }
        groups.push(ReviewGroup {
            id: "mechanical-noise".to_string(),
            title: format!("Mechanical Noise ({} collapsed)", noise_indices.len()),
            bucket: ReviewBucket::MechanicalNoise,
            collapsed_by_default: true,
            reason_tags: tags.into_iter().collect(),
            file_paths: noise_indices
                .iter()
                .map(|&i| files[i].path.to_string())
                .collect(),
        });
    }

    // Deduplicate tags on each file.
    for tags in &mut file_reason_tags {
        tags.sort();
        tags.dedup();
    }

    GroupingOutput {
        file_buckets,
        file_reason_tags,
        groups,
        outliers,
    }
}

fn classify_bucket(f: &GroupFileInput<'_>) -> (ReviewBucket, Vec<String>) {
    let mut tags = Vec::new();
    let high_alerts: Vec<&Finding> = f
        .findings
        .iter()
        .filter(|x| x.severity == Severity::High && x.kind == FindingKind::Alert)
        .collect();

    if !high_alerts.is_empty() {
        for a in high_alerts {
            tags.push(format!("alert:{}", a.rule_id));
        }
        return (ReviewBucket::HighRisk, tags);
    }

    match f.tier {
        FileTier::Lockfile => {
            tags.push("lockfile".to_string());
            return (ReviewBucket::MechanicalNoise, tags);
        }
        FileTier::Generated => {
            tags.push("generated".to_string());
            return (ReviewBucket::MechanicalNoise, tags);
        }
        FileTier::Docs => {
            tags.push("docs".to_string());
            return (ReviewBucket::MechanicalNoise, tags);
        }
        FileTier::Binary => {
            tags.push("binary".to_string());
            return (ReviewBucket::MechanicalNoise, tags);
        }
        FileTier::Submodule => {
            tags.push("submodule".to_string());
            return (ReviewBucket::MechanicalNoise, tags);
        }
        FileTier::Symlink => {
            tags.push("symlink".to_string());
            return (ReviewBucket::MechanicalNoise, tags);
        }
        _ => {}
    }

    let has_outside_change = has_meaningful_hunk_outside_symbols(f.line_diff, f.delta);
    let has_non_move_sym_change = f.delta.symbols.iter().any(|s| {
        s.export_dropped
            || (s.new_line.is_some()
                && (s.auth_guard_delta < 0
                    || s.api_change
                        .as_ref()
                        .is_some_and(|c| !matches!(c, crate::delta::ApiChangeKind::Unchanged))))
    });
    if f.delta.is_pure_move
        && !f.delta.exports_changed
        && !has_outside_change
        && !has_non_move_sym_change
    {
        tags.push("pure-move".to_string());
        return (ReviewBucket::MechanicalNoise, tags);
    }

    let ws_only = f.line_diff.meaningful_lines == 0 && f.line_diff.mechanical_lines > 0;
    if !f.delta.has_behavioral_change
        && (ws_only || (f.delta.is_formatting_only && !has_outside_change))
    {
        tags.push("formatting-only".to_string());
        return (ReviewBucket::MechanicalNoise, tags);
    }

    if f.tier == FileTier::Test {
        tags.push("tests".to_string());
        return (ReviewBucket::Tests, tags);
    }

    let has_public_api = f.findings.iter().any(|x| x.rule_id == "public-api-changed");
    let has_sensitive = f
        .findings
        .iter()
        .any(|x| x.rule_id == "sensitive-surface-touched");
    let has_weakening = f.findings.iter().any(|x| {
        matches!(
            x.rule_id,
            "error-handling-weakened" | "guard-clause-removed" | "auth-guard-removed"
        )
    });
    let has_body_change = f
        .delta
        .symbols
        .iter()
        .any(|s| matches!(s.change, DeltaKind::BodyChanged));

    if f.tier == FileTier::Migration {
        tags.push("migration".to_string());
        return (ReviewBucket::ApiAndConfig, tags);
    }
    if f.tier == FileTier::Ci {
        tags.push("ci".to_string());
        return (ReviewBucket::ApiAndConfig, tags);
    }
    if is_dependency_manifest(f.path) {
        tags.push("dependency-manifest".to_string());
        return (ReviewBucket::ApiAndConfig, tags);
    }
    if f.tier == FileTier::Config {
        tags.push("config".to_string());
        return (ReviewBucket::ApiAndConfig, tags);
    }
    if has_public_api && !has_body_change && !has_weakening {
        tags.push("api-change".to_string());
        return (ReviewBucket::ApiAndConfig, tags);
    }

    if f.delta.has_behavioral_change || has_weakening || has_sensitive {
        if has_weakening {
            tags.push("behavioral-signal".to_string());
        } else if has_sensitive {
            tags.push("sensitive-surface".to_string());
        } else {
            tags.push("behavioral".to_string());
        }
        if has_public_api {
            tags.push("api-change".to_string());
        }
        return (ReviewBucket::Behavioral, tags);
    }

    if has_public_api {
        tags.push("api-change".to_string());
        return (ReviewBucket::ApiAndConfig, tags);
    }

    tags.push("changed".to_string());
    (ReviewBucket::Behavioral, tags)
}

fn has_meaningful_hunk_outside_symbols(line_diff: &LineDiffSummary, delta: &FileDelta) -> bool {
    let in_any_symbol = |start: usize, count: usize, is_new: bool| -> bool {
        let end = start + count.saturating_sub(1);
        delta.symbols.iter().any(|s| {
            if !is_new
                && matches!(
                    s.change,
                    DeltaKind::Moved {
                        other_path: Some(_),
                        ..
                    }
                )
                && s.new_line.is_some()
            {
                return false;
            }
            let span = if is_new { s.new_span } else { s.old_span };
            span.is_some_and(|sp| start >= sp.start_line && end <= sp.end_line)
        })
    };
    line_diff.hunks.iter().any(|h| {
        if h.is_whitespace_only {
            return false;
        }
        let new_out =
            h.new_count > 0 && !in_any_symbol(h.new_start as usize, h.new_count as usize, true);
        let old_out =
            h.old_count > 0 && !in_any_symbol(h.old_start as usize, h.old_count as usize, false);
        new_out || old_out
    })
}

fn normalize_path(path: &str) -> String {
    path.replace('\\', "/")
}

fn parent_dir(norm: &str) -> &str {
    match norm.rsplit_once('/') {
        Some((dir, _)) => dir,
        None => "",
    }
}

const MAX_CLUSTER_FILES: usize = 12;
const MIN_SPLIT_SUBGROUP: usize = 3;
const MONOREPO_PREFIXES: &[&str] = &[
    "apps",
    "packages",
    "services",
    "crates",
    "libs",
    "modules",
    "workspaces",
];

fn scope_dir(norm: &str) -> &str {
    let dir = parent_dir(norm);
    if dir.is_empty() {
        return "";
    }
    match dir.split_once('/') {
        Some((first, rest))
            if MONOREPO_PREFIXES
                .iter()
                .any(|p| p.eq_ignore_ascii_case(first)) =>
        {
            let second = rest.split('/').next().unwrap_or("");
            if second.is_empty() {
                first
            } else {
                &dir[..first.len() + 1 + second.len()]
            }
        }
        Some((first, _)) => first,
        None => dir,
    }
}

fn dominant_scope_dir<'a>(indices: &[usize], norm_paths: &'a [String]) -> &'a str {
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for &i in indices {
        *counts.entry(scope_dir(&norm_paths[i])).or_insert(0) += 1;
    }
    counts
        .into_iter()
        .max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.cmp(a.0)))
        .map_or("", |(dir, _)| dir)
}

fn dir_prefix_at_depth(dir: &str, depth: usize) -> Option<&str> {
    if depth == 0 || dir.is_empty() {
        return None;
    }
    let mut segs = 0usize;
    for (idx, b) in dir.bytes().enumerate() {
        if b == b'/' {
            segs += 1;
            if segs == depth {
                return Some(&dir[..idx]);
            }
        }
    }
    if segs + 1 == depth { Some(dir) } else { None }
}

fn split_large_cluster(members: Vec<usize>, norm_paths: &[String]) -> Vec<Vec<usize>> {
    if members.len() <= MAX_CLUSTER_FILES {
        return vec![members];
    }

    // Pass 1: split along subsystem / workspace scope_dir boundaries.
    let mut by_scope: std::collections::BTreeMap<&str, Vec<usize>> =
        std::collections::BTreeMap::new();
    for i in members {
        by_scope
            .entry(scope_dir(&norm_paths[i]))
            .or_default()
            .push(i);
    }

    let mut out = Vec::new();
    for (scope, group) in by_scope {
        if group.len() <= MAX_CLUSTER_FILES {
            out.push(group);
        } else {
            let next_depth = if scope.is_empty() {
                1
            } else {
                scope.split('/').count() + 1
            };
            out.extend(split_by_dir_depth(group, norm_paths, next_depth));
        }
    }
    out
}

fn split_by_dir_depth(members: Vec<usize>, norm_paths: &[String], depth: usize) -> Vec<Vec<usize>> {
    if members.len() <= MAX_CLUSTER_FILES {
        return vec![members];
    }

    let mut buckets: std::collections::BTreeMap<&str, Vec<usize>> =
        std::collections::BTreeMap::new();
    let mut shallow = Vec::new();
    for &i in &members {
        let dir = parent_dir(&norm_paths[i]);
        if let Some(prefix) = dir_prefix_at_depth(dir, depth) {
            buckets.entry(prefix).or_default().push(i);
        } else {
            shallow.push(i);
        }
    }

    if buckets.is_empty() {
        return vec![members];
    }

    // All files share the exact same prefix at this depth: try one level deeper if possible.
    if buckets.len() == 1 && shallow.is_empty() {
        let only = buckets.into_values().next().unwrap();
        let can_descend = only
            .iter()
            .any(|&i| dir_prefix_at_depth(parent_dir(&norm_paths[i]), depth + 1).is_some());
        if can_descend {
            return split_by_dir_depth(only, norm_paths, depth + 1);
        }
        return vec![only];
    }

    let mut large = Vec::new();
    let mut leftover = shallow;
    for group in buckets.into_values() {
        if group.len() >= MIN_SPLIT_SUBGROUP {
            large.push(group);
        } else {
            leftover.extend(group);
        }
    }

    if large.is_empty() {
        return vec![members];
    }

    let mut out = Vec::new();
    for group in large {
        if group.len() > MAX_CLUSTER_FILES {
            out.extend(split_by_dir_depth(group, norm_paths, depth + 1));
        } else {
            out.push(group);
        }
    }
    if !leftover.is_empty() {
        out.push(leftover);
    }
    out
}

fn shared_parent_dir(indices: &[usize], norm_paths: &[String]) -> Option<String> {
    let mut common: Vec<&str> = parent_dir(&norm_paths[indices[0]])
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    for &i in &indices[1..] {
        let segs = parent_dir(&norm_paths[i])
            .split('/')
            .filter(|s| !s.is_empty());
        let matched = common
            .iter()
            .zip(segs)
            .take_while(|(a, b)| **a == *b)
            .count();
        common.truncate(matched);
        if common.is_empty() {
            return None;
        }
    }
    if common.is_empty() {
        None
    } else {
        Some(common.join("/"))
    }
}

fn file_stem_key(norm: &str) -> &str {
    let name = norm.rsplit('/').next().unwrap_or(norm);
    name.split('.').next().unwrap_or(name)
}

fn is_ident_like(tok: &str) -> bool {
    let mut chars = tok.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn has_test_suffix(orig: &str, suffix: &str) -> bool {
    if orig.ends_with(suffix) {
        return true;
    }
    let lo = orig.to_ascii_lowercase();
    let ls = suffix.to_ascii_lowercase();
    lo.strip_suffix(&ls)
        .is_some_and(|stem| stem.ends_with(['_', '-', '.']))
}

fn looks_like_test_file(norm: &str) -> bool {
    let orig = norm.rsplit('/').next().unwrap_or(norm);
    let name = orig.to_ascii_lowercase();
    name.starts_with("test_")
        || name.ends_with("_test.go")
        || name.ends_with("_test.rs")
        || name.ends_with("_test.py")
        || name.ends_with("_test.php")
        || has_test_suffix(orig, "Test.php")
        || has_test_suffix(orig, "Test.java")
        || has_test_suffix(orig, "Tests.java")
        || orig.ends_with("IT.java")
        || orig.ends_with("ITCase.java")
        || has_test_suffix(orig, "Test.cs")
        || has_test_suffix(orig, "Tests.cs")
        || has_test_suffix(orig, "Spec.cs")
        || has_test_suffix(orig, "Specs.cs")
        || name.ends_with("_test.rb")
        || name.ends_with("_spec.rb")
        || name.ends_with("_test.c")
        || name.ends_with("_test.cpp")
        || name.ends_with("_test.cc")
        || name.ends_with("_test.cxx")
        || name.ends_with("_unittest.cc")
        || name.ends_with("_unittest.cpp")
        || has_test_suffix(orig, "Test.cpp")
        || name.contains(".test.")
        || name.contains(".spec.")
}

fn strip_pascal_test_suffix<'a>(orig: &'a str, name: &'a str, suffix: &str) -> Option<&'a str> {
    has_test_suffix(orig, suffix)
        .then(|| name.strip_suffix(&suffix.to_ascii_lowercase()))
        .flatten()
}

fn canonical_impl_stem(norm: &str) -> String {
    let orig = norm.rsplit('/').next().unwrap_or(norm);
    let name = orig.to_ascii_lowercase();
    let stripped = name
        .strip_suffix(".test.ts")
        .or_else(|| name.strip_suffix(".test.tsx"))
        .or_else(|| name.strip_suffix(".test.js"))
        .or_else(|| name.strip_suffix(".test.jsx"))
        .or_else(|| name.strip_suffix(".spec.ts"))
        .or_else(|| name.strip_suffix(".spec.tsx"))
        .or_else(|| name.strip_suffix(".spec.js"))
        .or_else(|| name.strip_suffix(".spec.jsx"))
        .or_else(|| name.strip_suffix("_test.go"))
        .or_else(|| name.strip_suffix("_test.rs"))
        .or_else(|| name.strip_suffix("_test.py"))
        .or_else(|| name.strip_suffix("_test.php"))
        .or_else(|| strip_pascal_test_suffix(orig, &name, "Test.php"))
        .or_else(|| strip_pascal_test_suffix(orig, &name, "Tests.java"))
        .or_else(|| strip_pascal_test_suffix(orig, &name, "Test.java"))
        .or_else(|| {
            orig.ends_with("ITCase.java")
                .then(|| name.strip_suffix("itcase.java"))
                .flatten()
        })
        .or_else(|| {
            orig.ends_with("IT.java")
                .then(|| name.strip_suffix("it.java"))
                .flatten()
        })
        .or_else(|| strip_pascal_test_suffix(orig, &name, "Tests.cs"))
        .or_else(|| strip_pascal_test_suffix(orig, &name, "Test.cs"))
        .or_else(|| strip_pascal_test_suffix(orig, &name, "Specs.cs"))
        .or_else(|| strip_pascal_test_suffix(orig, &name, "Spec.cs"))
        .or_else(|| name.strip_suffix("_test.rb"))
        .or_else(|| name.strip_suffix("_spec.rb"))
        .or_else(|| name.strip_suffix("_unittest.cpp"))
        .or_else(|| name.strip_suffix("_unittest.cc"))
        .or_else(|| name.strip_suffix("_test.cpp"))
        .or_else(|| name.strip_suffix("_test.cxx"))
        .or_else(|| name.strip_suffix("_test.cc"))
        .or_else(|| name.strip_suffix("_test.c"))
        .or_else(|| strip_pascal_test_suffix(orig, &name, "Test.cpp"))
        .or_else(|| name.strip_prefix("test_").map(strip_ext))
        .unwrap_or_else(|| strip_ext(&name));
    stripped.to_string()
}

fn strip_ext(path: &str) -> &str {
    match path.rsplit_once('.') {
        Some((stem, _)) => stem,
        None => path,
    }
}

fn strip_js_ext(path: &str) -> &str {
    for ext in [".tsx", ".ts", ".mts", ".cts", ".jsx", ".js", ".mjs", ".cjs"] {
        if let Some(stem) = path.strip_suffix(ext) {
            return stem;
        }
    }
    path
}

pub(crate) fn js_import_matches_path(from_path: &str, import_src: &str, target_path: &str) -> bool {
    if !matches!(import_src, "." | "..")
        && !import_src.starts_with("./")
        && !import_src.starts_with("../")
    {
        return false;
    }
    let from_norm = from_path.replace('\\', "/");
    let target_norm = target_path.replace('\\', "/");
    let from_dir = parent_dir(&from_norm);
    let mut parts: Vec<&str> = if from_dir.is_empty() {
        Vec::new()
    } else {
        from_dir.split('/').collect()
    };
    for seg in import_src.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if parts.pop().is_none() {
                    return false;
                }
            }
            other => parts.push(other),
        }
    }
    let resolved = parts.join("/");
    let resolved_no_ext = strip_js_ext(&resolved);
    let has_explicit_js_ext = resolved_no_ext != resolved;
    let target_no_ext = strip_js_ext(&target_norm);
    let target_index_stem = if target_no_ext == "index" {
        Some("")
    } else {
        target_no_ext.strip_suffix("/index")
    };
    resolved_no_ext == target_no_ext
        || (!has_explicit_js_ext && target_index_stem.is_some_and(|stem| resolved_no_ext == stem))
        || resolved == target_norm
}

fn resolve_relative(from_dir: &str, rel: &str) -> String {
    let mut parts: Vec<&str> = if from_dir.is_empty() {
        Vec::new()
    } else {
        from_dir.split('/').collect()
    };
    for seg in rel.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    let joined = parts.join("/");
    strip_ext(&joined).to_string()
}

#[cfg(test)]
mod tests {
    use super::js_import_matches_path;

    #[test]
    fn js_import_matches_dot_parent_index_and_underflow() {
        assert!(js_import_matches_path(
            "src/consumer.ts",
            ".",
            "src/index.ts"
        ));
        assert!(js_import_matches_path(
            "src/consumer.ts",
            ".",
            "src/index.tsx"
        ));
        assert!(!js_import_matches_path(
            "src/consumer.ts",
            ".",
            "src/other.ts"
        ));
        assert!(js_import_matches_path(
            "src/sub/consumer.ts",
            "..",
            "src/index.ts"
        ));
        assert!(js_import_matches_path("consumer.ts", ".", "index.ts"));
        assert!(js_import_matches_path("consumer.ts", "./", "index.ts"));
        assert!(js_import_matches_path("src/consumer.ts", "..", "index.ts"));
        assert!(js_import_matches_path("src/consumer.ts", "../", "index.ts"));
        assert!(!js_import_matches_path(
            "src/consumer.ts",
            "../../index",
            "index.ts"
        ));
        assert!(js_import_matches_path(
            "src/index.ts",
            "./impl.ts",
            "src/impl.ts"
        ));
        assert!(!js_import_matches_path(
            "src/index.ts",
            "./impl.ts",
            "src/impl/index.ts"
        ));
    }
}
