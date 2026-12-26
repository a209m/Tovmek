use std::fs;
use std::path::Path;
use std::process::Command;

use tempfile::TempDir;
use tovmek::analyze;
use tovmek::ingest::DiffTarget;
use tovmek::report::{
    MAX_TEXT_EVIDENCE_CHARS, render_json, render_prompt, render_sarif, render_text,
    truncate_evidence,
};

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {:?} failed:\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn init_repo() -> TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    git(dir.path(), &["init", "-q", "-b", "main"]);
    git(dir.path(), &["config", "user.email", "test@example.com"]);
    git(dir.path(), &["config", "user.name", "Tovmek Test"]);
    git(dir.path(), &["config", "core.autocrlf", "false"]);
    dir
}

fn write_file(root: &Path, rel: &str, content: &str) {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(full, content).unwrap();
}

fn commit_all(root: &Path, msg: &str) {
    git(root, &["add", "-A"]);
    git(root, &["commit", "-q", "-m", msg]);
}

#[test]
fn sources_signature_change_shows_diff_window_in_text_prompt_and_full_in_json() {
    let repo = init_repo();
    let old_sig = "export function Sources({ game, feed, status, error, items, loading, onSelect, onFilter, onRetry, sortOrder, pageSize, totalCount, selectedId, refresh }: { game: string; feed: string; status: string; error: string; items: string[]; loading: boolean; onSelect: () => void; onFilter: () => void; onRetry: () => void; sortOrder: string; pageSize: number; totalCount: number; selectedId: string; refresh: () => void })";
    let new_sig = old_sig.replace("refresh: () => void", "refresh?: () => void");
    assert_ne!(old_sig, new_sig);

    write_file(
        repo.path(),
        "src/Sources.tsx",
        &format!("{old_sig} {{ return null; }}\n"),
    );
    commit_all(repo.path(), "base");
    write_file(
        repo.path(),
        "src/Sources.tsx",
        &format!("{new_sig} {{ return null; }}\n"),
    );

    let report = analyze(repo.path(), &DiffTarget::WorkingTree).expect("analyze");
    let sig_finding = report
        .findings
        .iter()
        .find(|f| {
            f.evidence
                .as_deref()
                .is_some_and(|e| e.contains("refresh: () => void"))
        })
        .expect("expected finding with full signature evidence");
    let raw_ev = sig_finding.evidence.as_deref().unwrap();
    assert!(raw_ev.chars().count() > MAX_TEXT_EVIDENCE_CHARS);

    let truncated = truncate_evidence(raw_ev, MAX_TEXT_EVIDENCE_CHARS);
    assert!(
        truncated.chars().count() <= MAX_TEXT_EVIDENCE_CHARS,
        "len={} ev={truncated}",
        truncated.chars().count()
    );
    let (lhs, rhs) = truncated
        .split_once(" -> ")
        .expect("truncated output must retain diff arrow");
    assert_ne!(lhs, rhs, "both sides collapsed identically: {truncated}");
    assert!(lhs.contains("refresh: () => void"), "lhs={lhs}");
    assert!(rhs.contains("refresh?: () => void"), "rhs={rhs}");

    let text = render_text(&report, false, false);
    assert!(text.contains("refresh: () => void"), "text={text}");
    assert!(text.contains("refresh?: () => void"), "text={text}");
    assert!(!text.contains(raw_ev), "text should truncate full evidence");

    // Loosening a parameter prop to optional is Severity::Info, so render_prompt filters it out.
    assert_eq!(sig_finding.severity, tovmek::rules::Severity::Info);

    let sarif = render_sarif(&report);
    let sarif_val: serde_json::Value = serde_json::from_str(&sarif).expect("valid sarif");
    let sarif_msg = sarif_val["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|r| {
            let t = r["message"]["text"].as_str()?;
            t.contains("refresh?: () => void").then_some(t)
        })
        .expect("sarif message should contain truncated diff window");
    assert!(
        !sarif_msg.contains(raw_ev),
        "sarif should truncate evidence"
    );

    let json = render_json(&report);
    let json_val: serde_json::Value = serde_json::from_str(&json).expect("valid json");
    let has_full_ev = json_val["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["evidence"].as_str() == Some(raw_ev));
    assert!(has_full_ev, "JSON must preserve full untruncated evidence");

    let file_deltas = json_val["files"][0]["symbol_deltas"].as_array().unwrap();
    let has_full_delta_sig = file_deltas.iter().any(|d| {
        let sc = &d["change"]["SignatureChanged"];
        sc["old_sig"]
            .as_str()
            .is_some_and(|s| s.contains("refresh: () => void"))
            && sc["new_sig"]
                .as_str()
                .is_some_and(|s| s.contains("refresh?: () => void"))
    });
    assert!(
        has_full_delta_sig,
        "JSON symbol_deltas must preserve full signatures: {file_deltas:?}"
    );

    // Tightening optional -> required is Severity::Medium and actionable in render_prompt.
    commit_all(repo.path(), "optional-refresh");
    write_file(
        repo.path(),
        "src/Sources.tsx",
        &format!("{old_sig} {{ return null; }}\n"),
    );
    let req_report = analyze(repo.path(), &DiffTarget::WorkingTree).expect("analyze required");
    let req_finding = req_report
        .findings
        .iter()
        .find(|f| {
            f.evidence
                .as_deref()
                .is_some_and(|e| e.contains("refresh?: () => void"))
        })
        .expect("expected finding tightening refresh? -> refresh");
    assert_eq!(req_finding.severity, tovmek::rules::Severity::Medium);
    let req_raw_ev = req_finding.evidence.as_deref().unwrap();
    let req_truncated = truncate_evidence(req_raw_ev, MAX_TEXT_EVIDENCE_CHARS);
    assert!(
        req_truncated.chars().count() <= MAX_TEXT_EVIDENCE_CHARS,
        "len={} ev={req_truncated}",
        req_truncated.chars().count()
    );
    let (req_lhs, req_rhs) = req_truncated
        .split_once(" -> ")
        .expect("truncated output must retain diff arrow");
    assert_ne!(req_lhs, req_rhs, "both sides collapsed: {req_truncated}");
    assert!(
        req_lhs.contains("refresh?: () => void"),
        "req_lhs={req_lhs}"
    );
    assert!(req_rhs.contains("refresh: () => void"), "req_rhs={req_rhs}");

    let req_text = render_text(&req_report, false, false);
    assert!(
        req_text.contains("refresh?: () => void"),
        "req_text={req_text}"
    );
    assert!(
        req_text.contains("refresh: () => void"),
        "req_text={req_text}"
    );
    assert!(
        !req_text.contains(req_raw_ev),
        "text should truncate full evidence"
    );

    let prompt = render_prompt(&req_report);
    assert!(prompt.contains("refresh?: () => void"), "prompt={prompt}");
    assert!(prompt.contains("refresh: () => void"), "prompt={prompt}");
    assert!(
        !prompt.contains(req_raw_ev),
        "prompt should truncate full evidence"
    );

    let req_sarif = render_sarif(&req_report);
    let req_sarif_val: serde_json::Value = serde_json::from_str(&req_sarif).expect("valid sarif");
    let req_sarif_msg = req_sarif_val["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|r| {
            let t = r["message"]["text"].as_str()?;
            t.contains("refresh: () => void").then_some(t)
        })
        .expect("sarif message should contain truncated diff window");
    assert!(
        !req_sarif_msg.contains(req_raw_ev),
        "sarif should truncate evidence"
    );

    let req_json = render_json(&req_report);
    let req_json_val: serde_json::Value = serde_json::from_str(&req_json).expect("valid json");
    assert!(
        req_json_val["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["evidence"].as_str() == Some(req_raw_ev)),
        "JSON must preserve full untruncated evidence"
    );
}

#[test]
fn middle_of_signature_edit_uses_both_ellipses_centered_on_change() {
    let prefix = "export function renderDashboard({ accountId, workspaceId, projectId, environmentId, regionCode, currencyCode, localeTag, timezoneName, ";
    let suffix = ", includeArchived, includeDeleted, includePending, includeDrafts, sortByColumn, sortDirection, pageOffset, pageLimit, correlationId }: DashboardProps)";
    let lhs = format!("{prefix}enableStrictAudit: boolean{suffix}");
    let rhs = format!("{prefix}enableStrictAudit?: boolean{suffix}");
    assert!(lhs.chars().count() > 300);

    let ev = format!("{lhs} -> {rhs}");
    let out = truncate_evidence(&ev, MAX_TEXT_EVIDENCE_CHARS);
    assert!(
        out.chars().count() <= MAX_TEXT_EVIDENCE_CHARS,
        "len={} out={out}",
        out.chars().count()
    );
    let (l, r) = out.split_once(" -> ").expect("diff arrow");
    assert!(l.starts_with("...") && l.ends_with("..."), "lhs={l}");
    assert!(r.starts_with("...") && r.ends_with("..."), "rhs={r}");
    assert!(l.contains("enableStrictAudit: boolean"), "lhs={l}");
    assert!(r.contains("enableStrictAudit?: boolean"), "rhs={r}");
}

#[test]
fn rust_and_python_return_arrows_split_on_diff_separator() {
    let rs_lhs = "pub fn compute_ledger_snapshot(account_id: &str, tenant_id: &str, window_start: i64, window_end: i64, currency: Currency, include_pending: bool) -> Result<LedgerSnapshot, SnapshotError>";
    let rs_rhs = "pub fn compute_ledger_snapshot(account_id: &str, tenant_id: &str, window_start: i64, window_end: i64, currency: Currency, include_pending: bool) -> Result<LedgerSummary, SnapshotError>";
    let rs_ev = format!("{rs_lhs} -> {rs_rhs}");
    let rs_out = truncate_evidence(&rs_ev, MAX_TEXT_EVIDENCE_CHARS);
    assert!(rs_out.chars().count() <= MAX_TEXT_EVIDENCE_CHARS);
    assert!(rs_out.contains("LedgerSnapshot"), "rs_out={rs_out}");
    assert!(rs_out.contains("LedgerSummary"), "rs_out={rs_out}");
    assert!(rs_out.contains(" -> "), "rs_out={rs_out}");

    let py_lhs = "def build_dispatch_payload(request_id: str, customer_id: str, region: str, locale: str, dry_run: bool, max_retries: int, timeout_ms: int) -> dict[str, list[DispatchRecord]]";
    let py_rhs = "def build_dispatch_payload(request_id: str, customer_id: str, region: str, locale: str, dry_run: bool, max_retries: int, timeout_ms: int) -> dict[str, tuple[DispatchRecord, ...]]";
    let py_ev = format!("{py_lhs} -> {py_rhs}");
    let py_out = truncate_evidence(&py_ev, MAX_TEXT_EVIDENCE_CHARS);
    assert!(py_out.chars().count() <= MAX_TEXT_EVIDENCE_CHARS);
    assert!(py_out.contains("list[DispatchRecord]"), "py_out={py_out}");
    assert!(
        py_out.contains("tuple[DispatchRecord, ...]"),
        "py_out={py_out}"
    );

    let disj_lhs = "pub fn alpha_handler_with_long_name(first_arg: usize, second_arg: usize, third_arg: usize) -> Result<String, MyCustomError>";
    let disj_rhs = "fn beta_handler_with_other_name(first_arg: usize, second_arg: usize, third_arg: usize) -> Result<Vec<u8>, MyCustomError>";
    let disj_ev = format!("{disj_lhs} -> {disj_rhs}");
    let disj_out = truncate_evidence(&disj_ev, MAX_TEXT_EVIDENCE_CHARS);
    assert!(disj_out.chars().count() <= MAX_TEXT_EVIDENCE_CHARS);
    assert!(disj_out.starts_with("pub fn alpha"), "disj_out={disj_out}");
    assert!(disj_out.contains(" -> fn beta"), "disj_out={disj_out}");
}

#[test]
fn change_near_start_preserves_prefix_and_ends_with_ellipsis() {
    let lhs = format!("type AdminViewId = {}", "\"alpha\" | ".repeat(30));
    let rhs = format!("type AdminViewId = {}", "\"omega\" | ".repeat(30));
    let ev = format!("{lhs} -> {rhs}");
    let out = truncate_evidence(&ev, MAX_TEXT_EVIDENCE_CHARS);
    assert!(out.chars().count() <= MAX_TEXT_EVIDENCE_CHARS);
    let (l, r) = out.split_once(" -> ").expect("diff arrow");
    assert!(
        l.starts_with("type AdminViewId = \"alpha\"") && l.ends_with("..."),
        "lhs={l}"
    );
    assert!(
        r.starts_with("type AdminViewId = \"omega\"") && r.ends_with("..."),
        "rhs={r}"
    );
}

#[test]
fn multibyte_utf8_and_tiny_max_chars_never_panic_or_exceed_limit() {
    let lhs = format!(
        "export function 计算总价_éàü_αβγ({}价格: number)",
        "参数_λ_, ".repeat(25)
    );
    let rhs = format!(
        "export function 计算总价_éàü_αβγ({}价格?: number)",
        "参数_λ_, ".repeat(25)
    );
    let pair = format!("{lhs} -> {rhs}");
    let plain = format!("计算总价_éàü_αβγ_{}", "参数_λ_".repeat(40));

    for max in [0, 1, 4, 8, 15, 20, 40, MAX_TEXT_EVIDENCE_CHARS] {
        let out_pair = truncate_evidence(&pair, max);
        assert!(
            out_pair.chars().count() <= max,
            "pair max={max} got={} ({out_pair})",
            out_pair.chars().count()
        );
        let out_plain = truncate_evidence(&plain, max);
        assert!(
            out_plain.chars().count() <= max,
            "plain max={max} got={} ({out_plain})",
            out_plain.chars().count()
        );
    }

    let focused = truncate_evidence(&pair, MAX_TEXT_EVIDENCE_CHARS);
    assert!(focused.contains("价格: number"), "focused={focused}");
    assert!(focused.contains("价格?: number"), "focused={focused}");
}

#[test]
fn asymmetric_lengths_assign_unused_budget_to_longer_side() {
    let short = "fn f()";
    let long = format!(
        "fn very_long_replacement_name({}tail_arg: usize)",
        "param_name: i32, ".repeat(14)
    );

    let short_lhs_ev = format!("{short} -> {long}");
    let short_lhs = truncate_evidence(&short_lhs_ev, 100);
    assert!(short_lhs.chars().count() <= 100);
    let (l, r) = short_lhs.split_once(" -> ").expect("diff arrow");
    assert_eq!(l, short);
    assert!(
        r.chars().count() > 80,
        "rhs should use leftover budget: len={} r={r}",
        r.chars().count()
    );
    assert!(
        r.starts_with("fn very_long_replacement_name(") && r.ends_with("..."),
        "r={r}"
    );

    let short_rhs_ev = format!("{long} -> {short}");
    let short_rhs = truncate_evidence(&short_rhs_ev, 100);
    assert!(short_rhs.chars().count() <= 100);
    let (l2, r2) = short_rhs.split_once(" -> ").expect("diff arrow");
    assert_eq!(r2, short);
    assert!(
        l2.chars().count() > 80,
        "lhs should use leftover budget: len={} l2={l2}",
        l2.chars().count()
    );
    assert!(
        l2.starts_with("fn very_long_replacement_name(") && l2.ends_with("..."),
        "l2={l2}"
    );
}
