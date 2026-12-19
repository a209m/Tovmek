use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use ratatui::Terminal;
use ratatui::backend::TestBackend;
use tempfile::TempDir;
use tovmek::analyze;
use tovmek::classify::SkipReason;
use tovmek::config::Config;
use tovmek::ingest::{DiffTarget, resolve_repo_root, to_long_path};
use tovmek::rules::{FindingKind, Severity};
use tovmek::tui::state::AppState;
use tovmek::tui::ui;

fn git_raw(dir: &Path, args: &[&str]) -> std::process::Output {
    Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .expect("run git")
}

fn git(dir: &Path, args: &[&str]) {
    let out = git_raw(dir, args);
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
    git(dir.path(), &["config", "user.name", "Tovmek Stress"]);
    git(dir.path(), &["config", "core.autocrlf", "false"]);
    dir
}

#[test]
fn linked_git_worktree_resolves_and_analyzes() {
    let main_repo = init_repo();
    let root = main_repo.path();
    fs::write(root.join("lib.rs"), "pub fn val() -> i32 { 1 }\n").unwrap();
    git(root, &["add", "."]);
    git(root, &["commit", "-q", "-m", "base"]);

    let wt_parent = tempfile::tempdir().expect("wt parent");
    let wt_path = wt_parent.path().join("linked-wt");
    let wt_str = wt_path.to_str().expect("utf8 path");
    git(root, &["worktree", "add", "-b", "feat", wt_str]);

    // Linked worktree has a `.git` FILE containing `gitdir: ...`, not a directory.
    assert!(wt_path.join(".git").is_file());
    let resolved = resolve_repo_root(&wt_path).expect("resolve linked worktree root");
    assert_eq!(resolved, wt_path);

    let sub = wt_path.join("nested");
    fs::create_dir_all(&sub).unwrap();
    assert_eq!(
        resolve_repo_root(&sub).expect("resolve from subdir"),
        wt_path
    );

    fs::write(
        wt_path.join("lib.rs"),
        "pub fn val() -> i32 { todo!(\"stub\") }\n",
    )
    .unwrap();
    let report = analyze(&resolved, &DiffTarget::WorkingTree).expect("analyze worktree");
    assert_eq!(report.files.len(), 1);
    assert!(report.findings.iter().any(|f| {
        f.rule_id == "prod-stub-added"
            && f.severity == Severity::High
            && f.kind == FindingKind::Alert
    }));

    let _ = git_raw(root, &["worktree", "remove", "--force", wt_str]);
}

#[test]
fn real_merge_conflict_detects_markers_without_crash() {
    let repo = init_repo();
    let root = repo.path();
    fs::write(root.join("shared.rs"), "pub fn num() -> i32 { 1 }\n").unwrap();
    git(root, &["add", "."]);
    git(root, &["commit", "-q", "-m", "base"]);

    git(root, &["checkout", "-q", "-b", "side"]);
    fs::write(root.join("shared.rs"), "pub fn num() -> i32 { 2 }\n").unwrap();
    git(root, &["add", "."]);
    git(root, &["commit", "-q", "-m", "side"]);

    git(root, &["checkout", "-q", "main"]);
    fs::write(root.join("shared.rs"), "pub fn num() -> i32 { 3 }\n").unwrap();
    git(root, &["add", "."]);
    git(root, &["commit", "-q", "-m", "main change"]);

    let merge_out = git_raw(root, &["merge", "side"]);
    assert!(
        !merge_out.status.success(),
        "expected merge conflict from diverging edits"
    );

    // Confirm index really has unmerged stages (1/2/3).
    let ls_u = git_raw(root, &["ls-files", "-u"]);
    assert!(
        !ls_u.stdout.is_empty(),
        "expected unmerged entries in index"
    );

    let report = analyze(root, &DiffTarget::WorkingTree).expect("analyze conflicted worktree");
    assert!(
        report.files.iter().any(|f| f.path == "shared.rs"),
        "expected shared.rs in report"
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "merge-conflict-marker" && f.severity == Severity::High),
        "expected merge-conflict-marker alert on unmerged file, got: {:?}",
        report.findings
    );
}

#[test]
fn detached_head_empty_diff_and_tui_empty_state() {
    let repo = init_repo();
    let root = repo.path();
    fs::write(root.join("app.rs"), "pub fn ok() {}\n").unwrap();
    git(root, &["add", "."]);
    git(root, &["commit", "-q", "-m", "base"]);
    git(root, &["checkout", "-q", "--detach", "HEAD"]);

    let exe = PathBuf::from(env!("CARGO_BIN_EXE_tovmek"));
    let out = Command::new(&exe)
        .args(["--repo", root.to_str().unwrap(), "--no-color"])
        .output()
        .expect("run tovmek");
    assert!(
        out.status.success(),
        "expected exit 0 on clean detached HEAD, stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let bundle =
        tovmek::analyze_with_sources(root, &DiffTarget::WorkingTree, &Config::default()).unwrap();
    assert_eq!(bundle.report.files.len(), 0);

    let mut state = AppState::new(bundle, DiffTarget::WorkingTree);
    let backend = TestBackend::new(100, 30);
    let mut terminal = Terminal::new(backend).expect("terminal");
    terminal
        .draw(|frame| ui::render(frame, &mut state))
        .expect("render empty state");
}

#[test]
fn unborn_head_with_staged_and_untracked_files() {
    let repo = init_repo();
    let root = repo.path();
    fs::write(
        root.join("staged.rs"),
        "pub fn init() { todo!(\"wip\"); }\n",
    )
    .unwrap();
    git(root, &["add", "staged.rs"]);
    fs::write(
        root.join("untracked.py"),
        "def run():\n    raise NotImplementedError()\n",
    )
    .unwrap();

    let wt = analyze(root, &DiffTarget::WorkingTree).expect("unborn working tree must succeed");
    assert!(wt.files.iter().any(|f| f.path == "staged.rs"));
    assert!(wt.files.iter().any(|f| f.path == "untracked.py"));
    assert!(wt.findings.iter().any(|f| f.rule_id == "prod-stub-added"));

    let staged = analyze(root, &DiffTarget::Staged).expect("unborn staged must succeed");
    assert!(staged.files.iter().any(|f| f.path == "staged.rs"));
    assert!(!staged.files.iter().any(|f| f.path == "untracked.py"));
}

#[test]
fn oversized_json_minified_js_and_binary_png_skip_fast() {
    let repo = init_repo();
    let root = repo.path();
    fs::write(root.join("seed.txt"), "seed\n").unwrap();
    git(root, &["add", "."]);
    git(root, &["commit", "-q", "-m", "seed"]);

    // 10 MB generated JSON (no @generated marker, tests Oversized path directly).
    let mut big_json = String::with_capacity(10 * 1024 * 1024 + 64);
    big_json.push('[');
    for i in 0..180_000 {
        if i > 0 {
            big_json.push_str(",\n");
        }
        big_json.push_str("{\"id\":123456,\"name\":\"record_item_value_payload_0123456789\"}");
    }
    big_json.push(']');
    assert!(big_json.len() > 10 * 1024 * 1024);
    fs::write(root.join("huge.json"), &big_json).unwrap();

    // 20,000-char single-line minified JS.
    let minified = format!("var x=\"{}\";", "a".repeat(20_000));
    fs::write(root.join("bundle.min.js"), &minified).unwrap();

    // Binary PNG header + NUL bytes.
    let mut png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00];
    png.extend_from_slice(b"IHDR\0\0\0\x01binary");
    fs::write(root.join("image.png"), &png).unwrap();

    let start = Instant::now();
    let report = analyze(root, &DiffTarget::WorkingTree).expect("analyze heavy files");
    let elapsed_ms = start.elapsed().as_millis();

    let find = |p: &str| report.files.iter().find(|f| f.path == p).expect(p);
    assert_eq!(find("huge.json").ast_skipped, Some(SkipReason::Oversized));
    assert_eq!(
        find("bundle.min.js").ast_skipped,
        Some(SkipReason::Minified)
    );
    assert_eq!(find("image.png").ast_skipped, Some(SkipReason::Binary));
    assert!(
        report.timings.parse_ms < 50.0,
        "skipped heavy files should not invoke AST parsing, parse_ms={:.2}",
        report.timings.parse_ms
    );
    let max_ms: u128 = if cfg!(windows) { 2_000 } else { 1_000 };
    assert!(
        elapsed_ms < max_ms,
        "expected <{max_ms}ms even in parallel debug build, took {elapsed_ms}ms"
    );
}

#[test]
fn unicode_spaces_special_chars_and_case_only_rename() {
    let repo = init_repo();
    let root = repo.path();

    let uni_dir = root.join("café");
    fs::create_dir_all(&uni_dir).unwrap();
    fs::write(
        uni_dir.join("日本語.ts"),
        "export function hi(): number { return 1; }\n",
    )
    .unwrap();
    fs::write(
        root.join("my file (v1) [draft].ts"),
        "export function sp(): number { return 1; }\n",
    )
    .unwrap();
    fs::write(
        root.join("Foo.ts"),
        "export function caseFn(x: number): number { return x + 1; }\n",
    )
    .unwrap();
    git(root, &["add", "."]);
    git(root, &["commit", "-q", "-m", "base"]);

    fs::write(
        uni_dir.join("日本語.ts"),
        "export function hi(): number { return 2; }\n",
    )
    .unwrap();
    fs::write(
        root.join("my file (v1) [draft].ts"),
        "export function sp(): number { return 2; }\n",
    )
    .unwrap();
    git(root, &["mv", "-f", "Foo.ts", "foo.ts"]);

    let report = analyze(root, &DiffTarget::WorkingTree).expect("analyze special paths");
    assert!(
        report.files.iter().any(|f| f.path == "café/日本語.ts"),
        "missing unicode path in {:?}",
        report.files.iter().map(|f| &f.path).collect::<Vec<_>>()
    );
    assert!(
        report
            .files
            .iter()
            .any(|f| f.path == "my file (v1) [draft].ts"),
        "missing spaced/special path in {:?}",
        report.files.iter().map(|f| &f.path).collect::<Vec<_>>()
    );
    assert!(
        report.files.iter().any(|f| f.path == "foo.ts"
            && f.change == "R"
            && f.old_path.as_deref() == Some("Foo.ts")),
        "missing case-only rename in {:?}",
        report
            .files
            .iter()
            .map(|f| (&f.path, f.change, &f.old_path))
            .collect::<Vec<_>>()
    );
}

#[test]
fn deep_nested_path_over_260_chars() {
    let repo = init_repo();
    let root = repo.path();
    fs::write(root.join("seed.rs"), "pub fn s() {}\n").unwrap();
    git(root, &["add", "."]);
    git(root, &["commit", "-q", "-m", "seed"]);

    // Construct a relative path that pushes the full path well past Windows MAX_PATH (260).
    let mut rel = String::new();
    for i in 0..8 {
        if i > 0 {
            rel.push('/');
        }
        rel.push_str(&format!("segment_{i}_abcdefghijklmnopqrstuvwx"));
    }
    rel.push_str("/deep.rs");

    let full = root.join(&rel);
    assert!(
        full.to_string_lossy().len() > 260,
        "expected path >260 chars, got {}: {}",
        full.to_string_lossy().len(),
        full.display()
    );

    let long_full = to_long_path(&full);
    if let Some(parent) = long_full.parent() {
        fs::create_dir_all(parent).expect("create deep dir via long path");
    }
    fs::write(&long_full, "pub fn deep() { todo!(\"nested\"); }\n").expect("write deep file");

    let report = analyze(root, &DiffTarget::WorkingTree).expect("analyze deep path");
    let found = report
        .files
        .iter()
        .find(|f| f.path == rel)
        .expect("deep file must be ingested");
    assert!(
        found.new_parsed,
        "deep file bytes must be readable without MAX_PATH failure"
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "prod-stub-added")
    );
}
