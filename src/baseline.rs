use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::report::ReviewReport;
use crate::rules::{Confidence, Finding, FindingKind, Severity};

pub const BASELINE_SCHEMA_VERSION: u32 = 1;

const NEVER_BASELINED_RULES: &[&str] = &["verified-secret", "merge-conflict-marker"];

type BaselineKey = (String, String, Option<String>, String);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineEntry {
    pub rule_id: String,
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    pub fingerprint: String,
    pub count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineFile {
    pub schema_version: u32,
    pub entries: Vec<BaselineEntry>,
}

pub fn is_baseline_filename(path: &str) -> bool {
    let name = path
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(path)
        .to_ascii_lowercase();
    name == "tovmek-baseline.json"
        || name == ".tovmek-baseline.json"
        || name.ends_with(".tovmek-baseline.json")
}

fn normalize_baseline_path(path: &str) -> String {
    let replaced = path.replace('\\', "/");
    let mut rest = replaced.as_str();
    loop {
        if let Some(stripped) = rest.strip_prefix("./") {
            rest = stripped;
        } else if let Some(stripped) = rest.strip_prefix('/') {
            rest = stripped;
        } else {
            break;
        }
    }
    rest.to_string()
}

fn finding_key(finding: &Finding) -> BaselineKey {
    (
        normalize_baseline_path(&finding.path),
        finding.rule_id.to_string(),
        finding.symbol.clone(),
        finding_fingerprint(finding),
    )
}

pub fn finding_fingerprint(finding: &Finding) -> String {
    let norm_path = normalize_baseline_path(&finding.path);
    let input = format!(
        "{}\0{}\0{}\0{}",
        finding.rule_id,
        norm_path,
        finding.symbol.as_deref().unwrap_or(""),
        finding.evidence.as_deref().unwrap_or("")
    );
    format!("{:016x}", crate::ir::fnv1a_64_str(&input))
}

pub fn build_baseline(report: &ReviewReport) -> BaselineFile {
    let mut counts: BTreeMap<BaselineKey, usize> = BTreeMap::new();
    for finding in &report.findings {
        if NEVER_BASELINED_RULES.contains(&finding.rule_id) {
            continue;
        }
        *counts.entry(finding_key(finding)).or_insert(0) += 1;
    }
    let entries = counts
        .into_iter()
        .map(
            |((path, rule_id, symbol, fingerprint), count)| BaselineEntry {
                rule_id,
                path,
                symbol,
                fingerprint,
                count,
            },
        )
        .collect();
    BaselineFile {
        schema_version: BASELINE_SCHEMA_VERSION,
        entries,
    }
}

fn validate_baseline(baseline: &BaselineFile, path: &Path) -> Result<(), String> {
    if baseline.schema_version != BASELINE_SCHEMA_VERSION {
        return Err(format!(
            "unsupported baseline schema_version {} in {} (expected {})",
            baseline.schema_version,
            path.display(),
            BASELINE_SCHEMA_VERSION
        ));
    }
    for (idx, entry) in baseline.entries.iter().enumerate() {
        if entry.count == 0 {
            return Err(format!(
                "invalid baseline entry {idx} in {}: count must be >= 1",
                path.display()
            ));
        }
        if entry.rule_id.trim().is_empty() {
            return Err(format!(
                "invalid baseline entry {idx} in {}: rule_id must be non-empty",
                path.display()
            ));
        }
        if entry.path.trim().is_empty() {
            return Err(format!(
                "invalid baseline entry {idx} in {}: path must be non-empty",
                path.display()
            ));
        }
        if entry.fingerprint.trim().is_empty() {
            return Err(format!(
                "invalid baseline entry {idx} in {}: fingerprint must be non-empty",
                path.display()
            ));
        }
    }
    Ok(())
}

pub fn load_baseline(path: &Path) -> Result<BaselineFile, String> {
    let raw = fs::read_to_string(path)
        .map_err(|err| format!("failed to read baseline {}: {err}", path.display()))?;
    let baseline: BaselineFile = serde_json::from_str(&raw)
        .map_err(|err| format!("failed to parse baseline {}: {err}", path.display()))?;
    validate_baseline(&baseline, path)?;
    Ok(baseline)
}

pub fn render_baseline(baseline: &BaselineFile) -> String {
    let mut json = serde_json::to_string_pretty(baseline)
        .expect("baseline JSON serialization should never fail");
    json.push('\n');
    json
}

fn build_budget(baseline: &BaselineFile) -> HashMap<BaselineKey, usize> {
    let mut budget: HashMap<BaselineKey, usize> = HashMap::new();
    for entry in &baseline.entries {
        let key = (
            normalize_baseline_path(&entry.path),
            entry.rule_id.clone(),
            entry.symbol.clone(),
            entry.fingerprint.clone(),
        );
        let slot = budget.entry(key).or_insert(0);
        *slot = slot.saturating_add(entry.count);
    }
    budget
}

fn ensure_baseline_tamper_finding(report: &mut ReviewReport, baseline_path: &str) {
    let touched = report
        .files
        .iter()
        .any(|f| normalize_baseline_path(&f.path) == baseline_path);
    if !touched {
        return;
    }
    let already_flagged = report.findings.iter().any(|f| {
        f.rule_id == "sensitive-surface-touched"
            && normalize_baseline_path(&f.path) == baseline_path
    });
    if already_flagged {
        return;
    }
    report.findings.push(Finding {
        rule_id: "sensitive-surface-touched",
        severity: Severity::Medium,
        kind: FindingKind::Signal,
        confidence: Confidence::Low,
        path: baseline_path.to_string(),
        line: None,
        end_line: None,
        symbol: None,
        message: "Sensitive surface touched (tovmek-baseline)".to_string(),
        evidence: None,
        suppression_hint: "tovmek-ignore: sensitive-surface-touched".to_string(),
        context: None,
    });
    crate::rules::sort_findings(&mut report.findings);
}

fn recompute_summary_counts(report: &mut ReviewReport, suppressed: usize) {
    let mut alerts_high = 0usize;
    let mut signals_medium = 0usize;
    let mut signals_info = 0usize;
    for f in &report.findings {
        match (f.severity, f.kind) {
            (Severity::High, FindingKind::Alert) => alerts_high += 1,
            (Severity::Medium, _) => signals_medium += 1,
            (Severity::Info, _) => signals_info += 1,
            _ => {}
        }
    }
    report.summary.alerts_high = alerts_high;
    report.summary.signals_medium = signals_medium;
    report.summary.signals_info = signals_info;
    report.summary.baseline_suppressed = suppressed;
}

fn lexical_normalize_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                } else if !matches!(
                    out.components().next_back(),
                    Some(Component::RootDir | Component::Prefix(_))
                ) {
                    out.push(comp.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() && !path.as_os_str().is_empty() {
        out.push(".");
    }
    out
}

pub fn relative_path_in_repo(repo_root: &Path, candidate: &Path) -> Option<String> {
    if repo_root.as_os_str().is_empty() || candidate.as_os_str().is_empty() {
        return None;
    }
    let cwd = if !repo_root.is_absolute() || !candidate.is_absolute() {
        std::env::current_dir().ok()
    } else {
        None
    };
    let root_abs = if repo_root.is_absolute() {
        repo_root.to_path_buf()
    } else {
        cwd.as_deref()
            .map(|c| c.join(repo_root))
            .unwrap_or_else(|| repo_root.to_path_buf())
    };
    let root_lex = lexical_normalize_path(&root_abs);
    let root_abs_canon = fs::canonicalize(&root_abs).ok();
    let root_lex_canon = fs::canonicalize(&root_lex).ok();
    let root_canon = root_abs_canon
        .as_ref()
        .or(root_lex_canon.as_ref())
        .cloned()
        .unwrap_or_else(|| root_lex.clone());
    let allow_lex_fallback = match (&root_abs_canon, &root_lex_canon) {
        (Some(abs_c), Some(lex_c)) => abs_c == lex_c,
        (Some(_), None) => false,
        (None, _) => true,
    };
    let cand_abs = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        cwd.as_deref()
            .map(|c| c.join(candidate))
            .unwrap_or_else(|| candidate.to_path_buf())
    };
    let cand_lex = lexical_normalize_path(&cand_abs);
    // Canonicalize only the parent directory so an in-repo symlink keeps its own
    // repo-relative path instead of resolving to its target (which could escape repo_root).
    let cand_parent_canon = match (cand_lex.parent(), cand_lex.file_name()) {
        (Some(parent), Some(name)) if !parent.as_os_str().is_empty() => {
            fs::canonicalize(parent).ok().map(|p| p.join(name))
        }
        _ => None,
    };
    let cand_for_canon = cand_parent_canon.as_deref().unwrap_or(&cand_lex);

    let root_canon_norm = strip_verbatim_and_normalize(&root_canon);
    let cand_canon_norm = strip_verbatim_and_normalize(cand_for_canon);
    let rel = strip_root_prefix(&root_canon_norm, &cand_canon_norm)
        .map(str::to_string)
        .or_else(|| {
            if !allow_lex_fallback {
                return None;
            }
            let root_lex_norm = strip_verbatim_and_normalize(&root_lex);
            let cand_lex_norm = strip_verbatim_and_normalize(&cand_lex);
            strip_root_prefix(&root_lex_norm, &cand_lex_norm).map(str::to_string)
        })?;
    let trimmed = rel.trim_start_matches('/');
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn strip_verbatim_and_normalize(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('\\', "/");
    let stripped = if let Some(rest) = raw.strip_prefix("//?/UNC/") {
        format!("//{rest}")
    } else if let Some(rest) = raw.strip_prefix("//?/") {
        rest.to_string()
    } else {
        raw
    };
    stripped.trim_end_matches('/').to_string()
}

fn strip_root_prefix<'a>(root: &str, path: &'a str) -> Option<&'a str> {
    if root.is_empty() || path.len() <= root.len() {
        return None;
    }
    let root_bytes = root.as_bytes();
    let path_bytes = path.as_bytes();
    if path_bytes[root_bytes.len()] != b'/' {
        return None;
    }
    let prefix = &path[..root.len()];
    #[cfg(windows)]
    let matches = prefix.eq_ignore_ascii_case(root);
    #[cfg(not(windows))]
    let matches = prefix == root;
    if matches {
        Some(&path[root.len() + 1..])
    } else {
        None
    }
}

pub fn apply_baseline(
    report: &mut ReviewReport,
    baseline: &BaselineFile,
    baseline_rel_path: Option<&str>,
) -> usize {
    let norm_baseline_path = baseline_rel_path
        .map(normalize_baseline_path)
        .filter(|p| !p.is_empty());
    let mut budget = build_budget(baseline);
    let mut suppressed = 0usize;

    report.findings.retain(|finding| {
        if NEVER_BASELINED_RULES.contains(&finding.rule_id) {
            return true;
        }
        let norm_path = normalize_baseline_path(&finding.path);
        if norm_baseline_path.as_deref() == Some(norm_path.as_str()) {
            return true;
        }
        let key = (
            norm_path,
            finding.rule_id.to_string(),
            finding.symbol.clone(),
            finding_fingerprint(finding),
        );
        if let Some(remaining) = budget.get_mut(&key)
            && *remaining > 0
        {
            *remaining -= 1;
            suppressed += 1;
            return false;
        }
        true
    });

    if let Some(bp) = norm_baseline_path.as_deref() {
        ensure_baseline_tamper_finding(report, bp);
    }
    recompute_summary_counts(report, suppressed);
    suppressed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::classify::FileTier;
    use crate::group::ReviewBucket;
    use crate::line_diff::LineDiffSummary;
    use crate::report::{CoverageSummary, FileReport, ReportSummary, SCHEMA_VERSION, Timings};

    fn make_finding(
        rule_id: &'static str,
        severity: Severity,
        kind: FindingKind,
        path: &str,
        line: Option<usize>,
        symbol: Option<&str>,
        evidence: Option<&str>,
    ) -> Finding {
        Finding {
            rule_id,
            severity,
            kind,
            confidence: Confidence::Medium,
            path: path.to_string(),
            line,
            end_line: line,
            symbol: symbol.map(str::to_string),
            message: format!("finding for {rule_id}"),
            evidence: evidence.map(str::to_string),
            suppression_hint: format!("tovmek-ignore: {rule_id}"),
            context: None,
        }
    }

    fn make_file_report(path: &str) -> FileReport {
        FileReport {
            path: path.to_string(),
            old_path: None,
            change: "modified",
            tier: FileTier::Config,
            lang: None,
            ast_skipped: None,
            line_diff: LineDiffSummary::default(),
            old_parsed: false,
            new_parsed: false,
            old_has_errors: false,
            new_has_errors: false,
            bucket: ReviewBucket::ApiAndConfig,
            reason_tags: Vec::new(),
            symbol_deltas: Vec::new(),
            unmapped_reason: None,
        }
    }

    fn make_report(findings: Vec<Finding>, files: Vec<FileReport>) -> ReviewReport {
        let mut report = ReviewReport {
            schema_version: SCHEMA_VERSION,
            target: "HEAD".to_string(),
            summary: ReportSummary::default(),
            coverage: CoverageSummary::default(),
            groups: Vec::new(),
            findings,
            files,
            timings: Timings::default(),
        };
        recompute_summary_counts(&mut report, 0);
        report
    }

    fn write_temp_baseline(tag: &str, contents: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "tovmek-baseline-test-{}-{tag}.json",
            std::process::id()
        ));
        fs::write(&path, contents).expect("write temp baseline file");
        path
    }

    #[test]
    fn fingerprint_stable_across_line_shifts_and_path_normalization() {
        let a = make_finding(
            "unsafe-eval-added",
            Severity::High,
            FindingKind::Alert,
            "././src\\app.js",
            Some(12),
            Some("run"),
            Some("eval(userInput)"),
        );
        let b = make_finding(
            "unsafe-eval-added",
            Severity::High,
            FindingKind::Alert,
            "/src/app.js",
            Some(99),
            Some("run"),
            Some("eval(userInput)"),
        );
        let c = make_finding(
            "unsafe-eval-added",
            Severity::High,
            FindingKind::Alert,
            "src/app.js",
            Some(12),
            Some("run"),
            Some("eval(otherInput)"),
        );
        let fp_a = finding_fingerprint(&a);
        assert_eq!(fp_a.len(), 16);
        assert_eq!(fp_a, finding_fingerprint(&b));
        assert_ne!(fp_a, finding_fingerprint(&c));
    }

    #[test]
    fn multiset_count_one_suppresses_only_one_of_two_identical_findings() {
        let f1 = make_finding(
            "command-injection-added",
            Severity::High,
            FindingKind::Alert,
            "src/exec.js",
            Some(10),
            Some("run"),
            Some("exec(cmd)"),
        );
        let f2 = make_finding(
            "command-injection-added",
            Severity::High,
            FindingKind::Alert,
            "src/exec.js",
            Some(42),
            Some("run"),
            Some("exec(cmd)"),
        );
        let baseline = build_baseline(&make_report(vec![f1.clone()], Vec::new()));
        assert_eq!(baseline.entries.len(), 1);
        assert_eq!(baseline.entries[0].count, 1);

        let mut report = make_report(vec![f1, f2], Vec::new());
        let suppressed = apply_baseline(&mut report, &baseline, None);
        assert_eq!(suppressed, 1);
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.summary.alerts_high, 1);
        assert_eq!(report.summary.signals_medium, 0);
        assert_eq!(report.summary.signals_info, 0);
        assert_eq!(report.summary.baseline_suppressed, 1);
    }

    #[test]
    fn never_baselined_rules_remain_even_if_injected_into_baseline_json() {
        let secret = make_finding(
            "verified-secret",
            Severity::High,
            FindingKind::Alert,
            "src/config.rs",
            Some(4),
            None,
            Some("token"),
        );
        let conflict = make_finding(
            "merge-conflict-marker",
            Severity::High,
            FindingKind::Alert,
            "src/main.rs",
            Some(1),
            None,
            Some("<<<<<<<"),
        );
        let eval = make_finding(
            "unsafe-eval-added",
            Severity::High,
            FindingKind::Alert,
            "src/app.js",
            Some(8),
            None,
            Some("eval(x)"),
        );

        let built = build_baseline(&make_report(
            vec![secret.clone(), conflict.clone(), eval.clone()],
            Vec::new(),
        ));
        assert_eq!(built.entries.len(), 1);
        assert_eq!(built.entries[0].rule_id, "unsafe-eval-added");

        let injected = BaselineFile {
            schema_version: BASELINE_SCHEMA_VERSION,
            entries: vec![
                BaselineEntry {
                    rule_id: "verified-secret".to_string(),
                    path: "src/config.rs".to_string(),
                    symbol: None,
                    fingerprint: finding_fingerprint(&secret),
                    count: 5,
                },
                BaselineEntry {
                    rule_id: "merge-conflict-marker".to_string(),
                    path: "src/main.rs".to_string(),
                    symbol: None,
                    fingerprint: finding_fingerprint(&conflict),
                    count: 5,
                },
                BaselineEntry {
                    rule_id: "unsafe-eval-added".to_string(),
                    path: "src/app.js".to_string(),
                    symbol: None,
                    fingerprint: finding_fingerprint(&eval),
                    count: 1,
                },
            ],
        };
        let path = write_temp_baseline("never-baselined", &render_baseline(&injected));
        let loaded = load_baseline(&path).expect("load baseline with injected entries");
        fs::remove_file(&path).expect("remove temp baseline file");

        let mut report = make_report(vec![secret, conflict, eval], Vec::new());
        let suppressed = apply_baseline(&mut report, &loaded, None);
        assert_eq!(suppressed, 1);
        assert_eq!(report.findings.len(), 2);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_id == "verified-secret")
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_id == "merge-conflict-marker")
        );
        assert_eq!(report.summary.alerts_high, 2);
        assert_eq!(report.summary.baseline_suppressed, 1);
    }

    #[test]
    fn custom_baseline_tamper_emits_sensitive_surface_and_cannot_self_suppress() {
        let custom_path = "config/my-custom-ratchet.json";
        let existing_on_baseline = make_finding(
            "sensitive-surface-touched",
            Severity::Medium,
            FindingKind::Signal,
            "./config\\my-custom-ratchet.json",
            None,
            None,
            None,
        );
        let baseline = BaselineFile {
            schema_version: BASELINE_SCHEMA_VERSION,
            entries: vec![BaselineEntry {
                rule_id: "sensitive-surface-touched".to_string(),
                path: custom_path.to_string(),
                symbol: None,
                fingerprint: finding_fingerprint(&existing_on_baseline),
                count: 10,
            }],
        };

        // Case 1: no sensitive-surface-touched finding was emitted yet — guardrail injects one.
        let mut injected_report = make_report(
            Vec::new(),
            vec![make_file_report("./config\\my-custom-ratchet.json")],
        );
        let suppressed_1 = apply_baseline(&mut injected_report, &baseline, Some(custom_path));
        assert_eq!(suppressed_1, 0);
        assert_eq!(injected_report.findings.len(), 1);
        let f = &injected_report.findings[0];
        assert_eq!(f.rule_id, "sensitive-surface-touched");
        assert_eq!(f.severity, Severity::Medium);
        assert_eq!(f.kind, FindingKind::Signal);
        assert_eq!(f.confidence, Confidence::Low);
        assert_eq!(f.path, custom_path);
        assert_eq!(f.message, "Sensitive surface touched (tovmek-baseline)");
        assert_eq!(
            f.suppression_hint,
            "tovmek-ignore: sensitive-surface-touched"
        );
        assert_eq!(injected_report.summary.signals_medium, 1);

        // Case 2: existing finding on baseline path cannot be self-suppressed and is not duplicated.
        let mut existing_report = make_report(
            vec![existing_on_baseline],
            vec![make_file_report(custom_path)],
        );
        let suppressed_2 = apply_baseline(
            &mut existing_report,
            &baseline,
            Some("./config/my-custom-ratchet.json"),
        );
        assert_eq!(suppressed_2, 0);
        assert_eq!(existing_report.findings.len(), 1);
        assert_eq!(existing_report.summary.signals_medium, 1);
    }

    #[test]
    fn load_baseline_rejects_invalid_schema_and_entries() {
        let bad_schema =
            write_temp_baseline("bad-schema", r#"{"schema_version": 99, "entries": []}"#);
        let err = load_baseline(&bad_schema).expect_err("schema_version mismatch must fail");
        fs::remove_file(&bad_schema).expect("remove temp baseline file");
        assert!(err.contains("schema_version"), "unexpected err: {err}");

        let bad_count = write_temp_baseline(
            "bad-count",
            r#"{"schema_version": 1, "entries": [{"rule_id":"unsafe-eval-added","path":"a.js","fingerprint":"0123456789abcdef","count":0}]}"#,
        );
        let err = load_baseline(&bad_count).expect_err("count 0 must fail");
        fs::remove_file(&bad_count).expect("remove temp baseline file");
        assert!(err.contains("count"), "unexpected err: {err}");

        let bad_empty_rule = write_temp_baseline(
            "empty-rule",
            r#"{"schema_version": 1, "entries": [{"rule_id":" ","path":"a.js","fingerprint":"0123456789abcdef","count":1}]}"#,
        );
        let err = load_baseline(&bad_empty_rule).expect_err("empty rule_id must fail");
        fs::remove_file(&bad_empty_rule).expect("remove temp baseline file");
        assert!(err.contains("rule_id"), "unexpected err: {err}");

        let bad_empty_path = write_temp_baseline(
            "empty-path",
            r#"{"schema_version": 1, "entries": [{"rule_id":"unsafe-eval-added","path":"","fingerprint":"0123456789abcdef","count":1}]}"#,
        );
        let err = load_baseline(&bad_empty_path).expect_err("empty path must fail");
        fs::remove_file(&bad_empty_path).expect("remove temp baseline file");
        assert!(err.contains("path"), "unexpected err: {err}");

        let bad_empty_fp = write_temp_baseline(
            "empty-fp",
            r#"{"schema_version": 1, "entries": [{"rule_id":"unsafe-eval-added","path":"a.js","fingerprint":"","count":1}]}"#,
        );
        let err = load_baseline(&bad_empty_fp).expect_err("empty fingerprint must fail");
        fs::remove_file(&bad_empty_fp).expect("remove temp baseline file");
        assert!(err.contains("fingerprint"), "unexpected err: {err}");
    }

    #[test]
    fn relative_path_in_repo_handles_prefixes_dotdot_outside_and_symlinks() {
        assert_eq!(
            strip_verbatim_and_normalize(Path::new(r"\\?\C:\repo\sub")),
            "C:/repo/sub"
        );
        assert_eq!(
            strip_verbatim_and_normalize(Path::new(r"\\?\UNC\server\share\repo")),
            "//server/share/repo"
        );
        #[cfg(windows)]
        assert_eq!(
            strip_root_prefix("C:/Repo", "c:/repo/ci/debt.json"),
            Some("ci/debt.json")
        );

        let repo_dir = tempfile::tempdir().expect("temp repo");
        let outside_dir = tempfile::tempdir().expect("temp outside");
        let sub = repo_dir.path().join("ci");
        fs::create_dir_all(&sub).expect("create ci dir");

        let dotdot = repo_dir
            .path()
            .join("ci")
            .join("..")
            .join("nonexistent.json");
        assert_eq!(
            relative_path_in_repo(repo_dir.path(), &dotdot).as_deref(),
            Some("nonexistent.json")
        );
        let outside_file = outside_dir.path().join("external.json");
        fs::write(&outside_file, "{}").expect("write outside file");
        assert_eq!(relative_path_in_repo(repo_dir.path(), &outside_file), None);

        let link_path = sub.join("linked-baseline.json");
        #[cfg(unix)]
        let link_created = std::os::unix::fs::symlink(&outside_file, &link_path).is_ok();
        #[cfg(windows)]
        let link_created = std::os::windows::fs::symlink_file(&outside_file, &link_path).is_ok();
        if link_created {
            assert_eq!(
                relative_path_in_repo(repo_dir.path(), &link_path).as_deref(),
                Some("ci/linked-baseline.json")
            );
        }
    }

    #[test]
    fn relative_path_in_repo_handles_relative_dot_roots() {
        let _cwd_lock = crate::TEST_CWD_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let cwd = std::env::current_dir().expect("get cwd");
        let abs_debt = cwd.join("debt.json");
        for root in [Path::new("."), Path::new("./"), Path::new("sub/..")] {
            assert_eq!(
                relative_path_in_repo(root, Path::new("debt.json")).as_deref(),
                Some("debt.json"),
                "root={}",
                root.display()
            );
            assert_eq!(
                relative_path_in_repo(root, Path::new("./debt.json")).as_deref(),
                Some("debt.json"),
                "root={}",
                root.display()
            );
            assert_eq!(
                relative_path_in_repo(root, Path::new("ci/debt.json")).as_deref(),
                Some("ci/debt.json"),
                "root={}",
                root.display()
            );
            assert_eq!(
                relative_path_in_repo(root, Path::new("ci/../debt.json")).as_deref(),
                Some("debt.json"),
                "root={}",
                root.display()
            );
            assert_eq!(
                relative_path_in_repo(root, Path::new("../outside.json")),
                None,
                "root={}",
                root.display()
            );
            assert_eq!(
                relative_path_in_repo(root, Path::new(".")),
                None,
                "root={}",
                root.display()
            );
            assert_eq!(
                relative_path_in_repo(root, &abs_debt).as_deref(),
                Some("debt.json"),
                "root={}",
                root.display()
            );
        }
    }
}
