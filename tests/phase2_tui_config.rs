use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Instant;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::style::Style;

use tovmek::classify::FileTier;
use tovmek::config::{Config, ConfigFailOn, glob_match};
use tovmek::group::{ReviewBucket, ReviewGroup};
use tovmek::ingest::DiffTarget;
use tovmek::line_diff::LineDiffSummary;
use tovmek::parse::{Lang, parse_bytes};
use tovmek::report::{CoverageSummary, FileReport, ReportSummary, ReviewReport, Timings};
use tovmek::rules::{Finding, FindingKind, Severity};
use tovmek::tui::actions::{
    build_editor_command_from, discard_hunk, format_agent_prompt, stage_hunk,
};
use tovmek::tui::diff_view::{build_file_diff, highlight_byte_range, style_line};
use tovmek::tui::state::{ActionRequest, AppState, FilterMode, ListItem, Modal, Pane};
use tovmek::tui::ui::{display_width, render, truncate_display, truncate_left_display};
use tovmek::{AnalysisBundle, FileSource, analyze_with_config, analyze_with_sources};

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn init_repo(dir: &Path) {
    git(dir, &["init", "-q", "-b", "main"]);
    git(dir, &["config", "user.email", "test@example.com"]);
    git(dir, &["config", "user.name", "Test"]);
    git(dir, &["config", "core.autocrlf", "false"]);
}

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn buffer_text(terminal: &Terminal<TestBackend>) -> String {
    let buf = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..buf.area.height {
        let mut x = 0;
        while x < buf.area.width {
            let sym = buf[(x, y)].symbol();
            out.push_str(sym);
            let step = display_width(sym).max(1) as u16;
            x += step;
        }
        out.push('\n');
    }
    out
}

fn make_multi_group_bundle() -> AnalysisBundle {
    let files = vec![
        FileReport {
            path: "src/billing.rs".to_string(),
            old_path: None,
            change: "M",
            tier: FileTier::Prod,
            lang: Some(Lang::Rust),
            ast_skipped: None,
            line_diff: LineDiffSummary {
                added_lines: 3,
                removed_lines: 1,
                meaningful_lines: 4,
                mechanical_lines: 0,
                hunks: Vec::new(),
            },
            old_parsed: true,
            new_parsed: true,
            old_has_errors: false,
            new_has_errors: false,
            bucket: ReviewBucket::HighRisk,
            reason_tags: vec!["alert:deleted-test-assertions".to_string()],
            symbol_deltas: Vec::new(),
            unmapped_reason: None,
        },
        FileReport {
            path: "src/service.ts".to_string(),
            old_path: None,
            change: "M",
            tier: FileTier::Prod,
            lang: Some(Lang::TypeScript),
            ast_skipped: None,
            line_diff: LineDiffSummary {
                added_lines: 2,
                removed_lines: 1,
                meaningful_lines: 3,
                mechanical_lines: 0,
                hunks: Vec::new(),
            },
            old_parsed: true,
            new_parsed: true,
            old_has_errors: false,
            new_has_errors: false,
            bucket: ReviewBucket::Behavioral,
            reason_tags: vec!["api-change".to_string()],
            symbol_deltas: Vec::new(),
            unmapped_reason: None,
        },
        FileReport {
            path: "Cargo.lock".to_string(),
            old_path: None,
            change: "M",
            tier: FileTier::Lockfile,
            lang: None,
            ast_skipped: None,
            line_diff: LineDiffSummary {
                added_lines: 20,
                removed_lines: 10,
                meaningful_lines: 0,
                mechanical_lines: 30,
                hunks: Vec::new(),
            },
            old_parsed: false,
            new_parsed: false,
            old_has_errors: false,
            new_has_errors: false,
            bucket: ReviewBucket::MechanicalNoise,
            reason_tags: vec!["lockfile".to_string()],
            symbol_deltas: Vec::new(),
            unmapped_reason: None,
        },
    ];

    let findings = vec![
        Finding {
            rule_id: "deleted-test-assertions",
            severity: Severity::High,
            kind: FindingKind::Alert,
            confidence: tovmek::rules::Confidence::High,
            path: "src/billing.rs".to_string(),
            line: Some(3),
            end_line: Some(4),
            symbol: Some("charge".to_string()),
            message: "Test dropped assertions (2 -> 0)".to_string(),
            evidence: Some("2 -> 0 assertions".to_string()),
            suppression_hint: "tovmek-ignore: deleted-test-assertions".to_string(),
            context: None,
        },
        Finding {
            rule_id: "public-api-changed",
            severity: Severity::Medium,
            kind: FindingKind::Signal,
            confidence: tovmek::rules::Confidence::High,
            path: "src/service.ts".to_string(),
            line: Some(2),
            end_line: Some(2),
            symbol: Some("charge".to_string()),
            message: "Public signature changed".to_string(),
            evidence: None,
            suppression_hint: "tovmek-ignore: public-api-changed".to_string(),
            context: None,
        },
    ];

    let groups = vec![
        ReviewGroup {
            id: "high-risk".to_string(),
            title: "High Risk — 1 alert".to_string(),
            bucket: ReviewBucket::HighRisk,
            collapsed_by_default: false,
            reason_tags: vec!["alert:deleted-test-assertions".to_string()],
            file_paths: vec!["src/billing.rs".to_string()],
        },
        ReviewGroup {
            id: "cluster-1".to_string(),
            title: "src/service.ts".to_string(),
            bucket: ReviewBucket::Behavioral,
            collapsed_by_default: false,
            reason_tags: vec!["api-change".to_string()],
            file_paths: vec!["src/service.ts".to_string()],
        },
        ReviewGroup {
            id: "mechanical-noise".to_string(),
            title: "Mechanical Noise (1 collapsed)".to_string(),
            bucket: ReviewBucket::MechanicalNoise,
            collapsed_by_default: true,
            reason_tags: vec!["lockfile".to_string()],
            file_paths: vec!["Cargo.lock".to_string()],
        },
    ];

    let mut sources = HashMap::new();
    sources.insert(
        "src/billing.rs".to_string(),
        FileSource {
            old_bytes: Some(
                "pub fn charge(amount: i64) -> i64 {\n    // old comment\n    assert!(amount > 0);\n    amount\n}\n"
                    .as_bytes()
                    .to_vec(),
            ),
            new_bytes: Some(
                "pub fn charge(amount: i64) -> i64 {\n    // 日本語コメント 🚀 テスト\n    let msg = \"課金処理 ✅\";\n    println!(\"{msg}\");\n    amount + 1\n}\n"
                    .as_bytes()
                    .to_vec(),
            ),
        },
    );
    sources.insert(
        "src/service.ts".to_string(),
        FileSource {
            old_bytes: Some(
                "export function run(a: number): number { return a; }\n"
                    .as_bytes()
                    .to_vec(),
            ),
            new_bytes: Some(
                "export function run(a: number, b: number): number { return a + b; }\n"
                    .as_bytes()
                    .to_vec(),
            ),
        },
    );
    sources.insert(
        "Cargo.lock".to_string(),
        FileSource {
            old_bytes: Some("version = 3\n".as_bytes().to_vec()),
            new_bytes: Some("version = 4\n".as_bytes().to_vec()),
        },
    );

    AnalysisBundle {
        report: ReviewReport {
            schema_version: 1,
            target: "worktree".to_string(),
            summary: ReportSummary {
                files_total: 3,
                files_meaningful: 2,
                files_mechanical: 1,
                lines_added: 25,
                lines_removed: 12,
                meaningful_added: 5,
                meaningful_removed: 2,
                alerts_high: 1,
                signals_medium: 1,
                signals_info: 0,
                ..ReportSummary::default()
            },
            coverage: CoverageSummary::default(),
            groups,
            findings,
            files,
            timings: Timings::default(),
        },
        sources,
    }
}

#[test]
fn glob_matcher_supports_star_doublestar_and_question() {
    assert!(glob_match("vendor/**", "vendor/a.rs"));
    assert!(glob_match("vendor/**", "vendor/sub/deep/b.go"));
    assert!(!glob_match("vendor/**", "vendor"));
    assert!(!glob_match("vendor/**", "src/vendor/a.rs"));

    assert!(glob_match("**/payments/**", "payments/card.rs"));
    assert!(glob_match("**/payments/**", "src/billing/payments/card.rs"));
    assert!(!glob_match("**/payments/**", "src/payment/card.rs"));

    assert!(glob_match("src/*.rs", "src/lib.rs"));
    assert!(!glob_match("src/*.rs", "src/sub/lib.rs"));

    assert!(glob_match("foo?.txt", "foo1.txt"));
    assert!(!glob_match("foo?.txt", "foo12.txt"));
    assert!(glob_match("**/*.gen.ts", "a.gen.ts"));
    assert!(glob_match("**/*.gen.ts", "src/x/a.gen.ts"));
    assert!(glob_match("billing/**", ".\\billing\\invoice.rs"));
}

#[test]
fn config_filters_ignored_paths_disables_rules_and_marks_sensitive() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    init_repo(root);

    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("vendor")).unwrap();
    fs::create_dir_all(root.join("billing")).unwrap();
    fs::create_dir_all(root.join("app/payments")).unwrap();

    fs::write(root.join("src/main.rs"), "pub fn ok() -> i32 { 1 }\n").unwrap();
    fs::write(root.join("vendor/lib.rs"), "pub fn vendored() {}\n").unwrap();
    fs::write(root.join("billing/core.rs"), "pub fn bill() {}\n").unwrap();
    fs::write(root.join("app/payments/pay.rs"), "pub fn pay() {}\n").unwrap();
    fs::write(
        root.join(".tovmek.toml"),
        r#"
[rules]
disable = ["lint-suppression-added"]
fail_on = "medium"

[paths]
ignore = ["vendor/**"]
sensitive = ["billing/**", "**/payments/**"]
"#,
    )
    .unwrap();

    git(root, &["add", "."]);
    git(root, &["commit", "-q", "-m", "base"]);

    fs::write(
        root.join("vendor/lib.rs"),
        "#[allow(dead_code)]\npub fn vendored() {}\n",
    )
    .unwrap();
    fs::write(
        root.join("src/main.rs"),
        "#[allow(dead_code)]\npub fn ok() -> i32 { 2 }\n",
    )
    .unwrap();
    fs::write(root.join("billing/core.rs"), "pub fn bill() -> i32 { 1 }\n").unwrap();
    fs::write(
        root.join("app/payments/pay.rs"),
        "pub fn pay() -> i32 { 1 }\n",
    )
    .unwrap();

    let cfg = Config::load(root, None).unwrap();
    assert_eq!(cfg.rules.fail_on, Some(ConfigFailOn::Medium));
    let report = analyze_with_config(root, &DiffTarget::WorkingTree, &cfg).unwrap();

    // Ignored vendor file is absent from report.
    assert!(report.files.iter().all(|f| !f.path.starts_with("vendor/")));
    // Disabled rule produces no finding.
    assert!(
        report
            .findings
            .iter()
            .all(|f| f.rule_id != "lint-suppression-added")
    );
    // Custom sensitive globs trigger sensitive-surface-touched.
    let sensitive_paths: Vec<&str> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "sensitive-surface-touched")
        .map(|f| f.path.as_str())
        .collect();
    assert!(sensitive_paths.contains(&"billing/core.rs"));
    assert!(sensitive_paths.contains(&"app/payments/pay.rs"));

    // Verify CLI `tovmek check` respects fail_on = "medium" from .tovmek.toml -> exit 1.
    let exe = env!("CARGO_BIN_EXE_tovmek");
    let status = Command::new(exe)
        .args(["check", "--repo"])
        .arg(root)
        .output()
        .unwrap();
    assert_eq!(status.status.code(), Some(1));

    // Missing explicit config fails cleanly.
    assert!(Config::load(root, Some(&root.join("missing.toml"))).is_err());
    // Missing default config returns defaults.
    let empty_dir = tempfile::tempdir().unwrap();
    assert_eq!(
        Config::load(empty_dir.path(), None).unwrap(),
        Config::default()
    );
}

#[test]
fn tui_renders_at_80x24_and_160x50_with_unicode_and_modals() {
    // 80x24 narrow layout (stacked panes).
    let mut state = AppState::new(make_multi_group_bundle(), DiffTarget::WorkingTree);
    let backend = TestBackend::new(80, 24);
    let mut terminal = Terminal::new(backend).unwrap();
    terminal.draw(|f| render(f, &mut state)).unwrap();
    let txt80 = buffer_text(&terminal);
    assert!(txt80.contains("tovmek [worktree]"));
    assert!(txt80.contains("High Risk"));
    assert!(txt80.contains("Mechanical Noise"));
    assert!(txt80.contains("deleted-test-assertions"));

    // 160x50 wide layout (2-pane split) with CJK/emoji visible.
    let backend160 = TestBackend::new(160, 50);
    let mut term160 = Terminal::new(backend160).unwrap();
    term160.draw(|f| render(f, &mut state)).unwrap();
    let txt160 = buffer_text(&term160);
    assert!(txt160.contains("Reviewed 0/3"));
    assert!(txt160.contains("日本語コメント"));
    assert!(txt160.contains("High Risk"));

    // `?` help overlay.
    state.handle_key(key(KeyCode::Char('?')));
    assert_eq!(state.modal, Modal::Help);
    term160.draw(|f| render(f, &mut state)).unwrap();
    let help_txt = buffer_text(&term160);
    assert!(help_txt.contains("Keybindings"));
    assert!(help_txt.contains("Discard hunk"));
    state.handle_key(key(KeyCode::Esc));
    assert_eq!(state.modal, Modal::None);

    // `x` confirm discard modal.
    state.handle_key(key(KeyCode::Char('x')));
    assert!(matches!(state.modal, Modal::ConfirmDiscard { .. }));
    term160.draw(|f| render(f, &mut state)).unwrap();
    let discard_txt = buffer_text(&term160);
    assert!(discard_txt.contains("Discard hunk in src/billing.rs? [y/N]"));
    state.handle_key(key(KeyCode::Char('n')));
    assert_eq!(state.modal, Modal::None);

    // Unicode display truncation never panics or slices mid-char.
    assert!(display_width(&truncate_display("日本語🚀test", 5)) <= 5);
    assert_eq!(truncate_display("a🚀b", 2), "a");
}

#[test]
fn tui_state_machine_navigation_collapse_filter_jump_and_prompt() {
    let mut state = AppState::new(make_multi_group_bundle(), DiffTarget::WorkingTree);

    // MechanicalNoise starts collapsed.
    assert_eq!(state.collapsed_groups.get("mechanical-noise"), Some(&true));
    assert!(
        state
            .items
            .iter()
            .all(|it| !matches!(it, ListItem::File { path, .. } if path == "Cargo.lock"))
    );

    // Navigate to MechanicalNoise group header and expand with Enter.
    state.handle_key(key(KeyCode::Char('G')));
    assert!(matches!(
        state.items.get(state.cursor),
        Some(ListItem::Group { id, collapsed: true, .. }) if id == "mechanical-noise"
    ));
    state.handle_key(key(KeyCode::Enter));
    assert_eq!(state.collapsed_groups.get("mechanical-noise"), Some(&false));
    assert!(
        state
            .items
            .iter()
            .any(|it| matches!(it, ListItem::File { path, .. } if path == "Cargo.lock"))
    );

    // Jump to first file and toggle reviewed with Space -> auto-advances.
    state.handle_key(key(KeyCode::Char('g')));
    state.handle_key(key(KeyCode::Char('j')));
    assert_eq!(state.selected_file_path(), Some("src/billing.rs"));
    state.handle_key(key(KeyCode::Char(' ')));
    assert!(state.reviewed.contains("src/billing.rs"));
    assert_eq!(state.reviewed_count(), 1);
    assert_eq!(state.selected_file_path(), Some("src/service.ts"));

    // Filter cycling: All -> FindingsOnly -> UnreviewedOnly -> All.
    assert_eq!(state.filter, FilterMode::All);
    state.handle_key(key(KeyCode::Char('f')));
    assert_eq!(state.filter, FilterMode::FindingsOnly);
    assert!(
        state
            .items
            .iter()
            .all(|it| !matches!(it, ListItem::File { path, .. } if path == "Cargo.lock"))
    );
    state.handle_key(key(KeyCode::Char('f')));
    assert_eq!(state.filter, FilterMode::UnreviewedOnly);
    assert!(
        state
            .items
            .iter()
            .all(|it| !matches!(it, ListItem::File { path, .. } if path == "src/billing.rs"))
    );
    state.handle_key(key(KeyCode::Char('f')));
    assert_eq!(state.filter, FilterMode::All);

    // n/N jumps across files with findings.
    state.handle_key(key(KeyCode::Char('n')));
    let first = state.active_file_path.clone().unwrap();
    state.handle_key(key(KeyCode::Char('n')));
    let second = state.active_file_path.clone().unwrap();
    assert_ne!(first, second);
    state.handle_key(key(KeyCode::Char('N')));
    assert_eq!(state.active_file_path.as_deref(), Some(first.as_str()));

    // Tab switches pane.
    assert_eq!(state.active_pane, Pane::Left);
    state.handle_key(key(KeyCode::Tab));
    assert_eq!(state.active_pane, Pane::Right);

    // `y` returns CopyPrompt and formatted prompt includes finding + context.
    assert_eq!(
        state.handle_key(key(KeyCode::Char('y'))),
        ActionRequest::CopyPrompt
    );
    let prompt = state.build_prompt_for_active().unwrap();
    assert!(prompt.contains(&first));
    assert!(prompt.contains("```"));

    // Discard disallowed in Staged mode.
    let mut staged = AppState::new(make_multi_group_bundle(), DiffTarget::Staged);
    staged.handle_key(key(KeyCode::Char('x')));
    assert_eq!(staged.modal, Modal::None);
    assert!(
        staged
            .status_toast
            .as_deref()
            .unwrap_or("")
            .contains("working-tree")
    );

    // Format direct agent prompt test.
    let f = &state.report.findings[0];
    let src = b"l1\nl2\nl3\nl4\nl5\nl6\nl7\nl8\nl9\nl10\n";
    let p = format_agent_prompt("src/billing.rs", &[f], Some(src), Some(3));
    assert!(p.contains("deleted-test-assertions"));
    assert!(p.contains(">    3 | l3"));

    // Empty filtered view clears active_file_path so actions cannot target a hidden file.
    let mut clean_state = AppState::new(make_multi_group_bundle(), DiffTarget::WorkingTree);
    clean_state.report.findings.clear();
    clean_state.apply_bundle(AnalysisBundle {
        report: clean_state.report.clone(),
        sources: clean_state.sources.clone(),
    });
    clean_state.handle_key(key(KeyCode::Char('f'))); // FindingsOnly -> 0 items
    assert!(clean_state.items.is_empty());
    assert!(clean_state.active_file_path.is_none());
    assert_eq!(
        clean_state.handle_key(key(KeyCode::Char('s'))),
        ActionRequest::None
    );
}

#[test]
fn real_git_repo_stage_and_discard_hunks() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    init_repo(root);

    let mut base = String::new();
    for i in 1..=25 {
        base.push_str(&format!("line {i}\n"));
    }
    fs::write(root.join("file.txt"), &base).unwrap();
    git(root, &["add", "file.txt"]);
    git(root, &["commit", "-q", "-m", "init"]);

    // Two well-separated edits -> 2 distinct hunks.
    let modified = base
        .replace("line 2\n", "line TWO\n")
        .replace("line 23\n", "line TWENTY_THREE\n");
    fs::write(root.join("file.txt"), &modified).unwrap();

    let bundle = analyze_with_sources(root, &DiffTarget::WorkingTree, &Config::default()).unwrap();
    let src = bundle.sources.get("file.txt").unwrap();
    let diff = build_file_diff(
        src.old_bytes.as_deref(),
        src.new_bytes.as_deref(),
        &[],
        false,
    );
    assert_eq!(diff.hunks.len(), 2);

    // Stage ONLY hunk 0.
    stage_hunk(root, "file.txt", &diff.hunks[0], false, false).unwrap();
    let staged_diff = git(root, &["diff", "--staged"]);
    assert!(staged_diff.contains("+line TWO"));
    assert!(!staged_diff.contains("+line TWENTY_THREE"));

    // Discard ONLY hunk 1 in worktree.
    discard_hunk(
        root,
        &DiffTarget::WorkingTree,
        "file.txt",
        &diff.hunks[1],
        false,
        false,
    )
    .unwrap();
    let after = fs::read_to_string(root.join("file.txt")).unwrap();
    assert!(after.contains("line TWO\n"));
    assert!(after.contains("line 23\n"));
    assert!(!after.contains("line TWENTY_THREE\n"));

    // Discard rejected on Staged / Range.
    assert!(
        discard_hunk(
            root,
            &DiffTarget::Staged,
            "file.txt",
            &diff.hunks[0],
            false,
            false
        )
        .is_err()
    );
    assert!(
        discard_hunk(
            root,
            &DiffTarget::Range("HEAD~1..HEAD".to_string()),
            "file.txt",
            &diff.hunks[0],
            false,
            false
        )
        .is_err()
    );

    // Paths with spaces / `" b/"`, missing trailing newline, pure addition, pure deletion,
    // and deleted-file discard all apply cleanly.
    let tricky_rel = "dir b/my file.txt";
    fs::create_dir_all(root.join("dir b")).unwrap();
    fs::write(root.join(tricky_rel), "one\ntwo").unwrap();
    fs::write(root.join("empty.txt"), "").unwrap();
    fs::write(root.join("full.txt"), "alpha\nbeta\n").unwrap();
    fs::write(root.join("gone.txt"), "bye1\nbye2").unwrap();
    git(root, &["add", "."]);
    git(root, &["commit", "-q", "-m", "edge cases"]);

    fs::write(root.join(tricky_rel), "one\ntwo\n").unwrap();
    fs::write(root.join("empty.txt"), "added\n").unwrap();
    fs::write(root.join("full.txt"), "").unwrap();
    fs::remove_file(root.join("gone.txt")).unwrap();

    let edge_bundle =
        analyze_with_sources(root, &DiffTarget::WorkingTree, &Config::default()).unwrap();
    for (p, expect_new, expect_del) in [
        (tricky_rel, false, false),
        ("empty.txt", false, false),
        ("full.txt", false, false),
        ("gone.txt", false, true),
    ] {
        let s = edge_bundle.sources.get(p).unwrap();
        let dv = build_file_diff(s.old_bytes.as_deref(), s.new_bytes.as_deref(), &[], false);
        assert_eq!(dv.is_new_file, expect_new);
        assert_eq!(dv.is_deleted_file, expect_del);
        assert_eq!(dv.hunks.len(), 1, "expected 1 hunk for {p}");
        stage_hunk(root, p, &dv.hunks[0], dv.is_new_file, dv.is_deleted_file).unwrap();
    }
    let patch_quoted = diff.hunks[0].to_patch("foo\"bar\\baz\tb/x.txt", false, false);
    assert!(
        patch_quoted.contains("\"a/foo\\\"bar/baz\\tb/x.txt\""),
        "patch={patch_quoted}"
    );

    // Reverse-apply deleted file hunk restores file to working tree.
    let gone_src = edge_bundle.sources.get("gone.txt").unwrap();
    let gone_dv = build_file_diff(gone_src.old_bytes.as_deref(), None, &[], false);
    discard_hunk(
        root,
        &DiffTarget::WorkingTree,
        "gone.txt",
        &gone_dv.hunks[0],
        false,
        true,
    )
    .unwrap();
    assert_eq!(
        fs::read_to_string(root.join("gone.txt")).unwrap(),
        "bye1\nbye2"
    );
}

#[test]
fn editor_command_builder_detects_known_editors() {
    let path = Path::new("src/main.rs");
    let code = build_editor_command_from("code --wait", path, 42);
    let code_args: Vec<String> = code
        .get_args()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert_eq!(code_args, vec!["--wait", "--goto", "src/main.rs:42"]);

    let nvim = build_editor_command_from("nvim", path, 10);
    let nvim_args: Vec<String> = nvim
        .get_args()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert_eq!(nvim_args, vec!["+10", "src/main.rs"]);

    let fallback = build_editor_command_from("myed", path, 5);
    let fb_args: Vec<String> = fallback
        .get_args()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert_eq!(fb_args, vec!["src/main.rs"]);

    // Quoted executable path containing spaces preserves Windows backslashes.
    let quoted_code = build_editor_command_from(
        "\"C:\\Program Files\\Microsoft VS Code\\Code.exe\" --wait",
        path,
        7,
    );
    assert_eq!(
        quoted_code.get_program().to_string_lossy(),
        r"C:\Program Files\Microsoft VS Code\Code.exe"
    );
    let q_args: Vec<String> = quoted_code
        .get_args()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert_eq!(q_args, vec!["--wait", "--goto", "src/main.rs:7"]);

    let unix_code = build_editor_command_from("/usr/local/bin/code --wait", path, 7);
    let u_args: Vec<String> = unix_code
        .get_args()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert_eq!(u_args, vec!["--wait", "--goto", "src/main.rs:7"]);
}

#[test]
fn viewport_highlighter_is_fast_and_unicode_safe_across_languages() {
    let samples: Vec<(Lang, String)> = vec![
        (
            Lang::Rust,
            (0..500)
                .map(|i| format!("pub fn f_{i}(x: i64) -> i64 {{ let s = \"日本語🚀{i}\"; x + {i} }}\n"))
                .collect(),
        ),
        (
            Lang::TypeScript,
            (0..500)
                .map(|i| format!("export function f_{i}(x: number): number {{ const s = \"🚀{i}\"; return x + {i}; }}\n"))
                .collect(),
        ),
        (
            Lang::Python,
            (0..500)
                .map(|i| format!("def f_{i}(x: int) -> int: return x + {i} # コメント🚀\n"))
                .collect(),
        ),
        (
            Lang::Go,
            format!(
                "package main\n{}",
                (0..499)
                    .map(|i| format!("func F{i}(x int) int {{ s := \"🚀{i}\"; _ = s; return x + {i} }}\n"))
                    .collect::<String>()
            ),
        ),
    ];

    for (lang, src) in samples {
        let tree = parse_bytes(lang, src.as_bytes()).expect("parse sample");
        let start_byte = src.len() / 2;
        let end_byte = (start_byte + 2000).min(src.len());

        // Warmup + best-of-5 eliminates single-slice OS scheduler preemption on shared CI VMs
        // while still failing on any real viewport-highlighting regression.
        let spans = highlight_byte_range(lang, &tree, start_byte, end_byte);
        let mut best_ms = f64::INFINITY;
        for _ in 0..5 {
            let t0 = Instant::now();
            let _ = highlight_byte_range(lang, &tree, start_byte, end_byte);
            best_ms = best_ms.min(t0.elapsed().as_secs_f64() * 1000.0);
        }

        assert!(!spans.is_empty(), "expected highlight spans for {lang:?}");
        assert!(
            spans
                .iter()
                .all(|s| s.start >= start_byte && s.end <= end_byte),
            "highlight span escaped viewport for {lang:?}"
        );
        let max_ms = if cfg!(debug_assertions) { 25.0 } else { 5.0 };
        assert!(
            best_ms < max_ms,
            "viewport highlight too slow for {lang:?}: best of 5 = {best_ms:.2}ms (limit {max_ms:.1}ms)"
        );

        // Verify style_line handles UTF-8 line with emoji/CJK safely without panic.
        if let Some(first_line) = src.lines().next() {
            let styled = style_line(first_line, (0, first_line.len()), &spans, Style::default());
            let reconstructed: String = styled.iter().map(|s| s.content.as_ref()).collect();
            assert_eq!(reconstructed, first_line);
        }
    }
}

#[test]
fn crlf_hunk_stage_and_discard_preserve_crlf_when_autocrlf_false() {
    // Stage hunk on CRLF file under core.autocrlf=false.
    let td = tempfile::tempdir().unwrap();
    let r = td.path();
    init_repo(r);
    fs::write(
        r.join("crlf.ts"),
        b"export const a = 1;\r\nexport const b = 2;\r\n",
    )
    .unwrap();
    git(r, &["add", "-A"]);
    git(r, &["commit", "-q", "-m", "base"]);
    fs::write(
        r.join("crlf.ts"),
        b"export const a = 99;\r\nexport const b = 2;\r\n",
    )
    .unwrap();

    let bundle = analyze_with_sources(r, &DiffTarget::WorkingTree, &Config::default()).unwrap();
    let src = bundle.sources.get("crlf.ts").unwrap();
    let diff = build_file_diff(
        src.old_bytes.as_deref(),
        src.new_bytes.as_deref(),
        &[],
        false,
    );
    assert_eq!(diff.hunks.len(), 1);
    stage_hunk(r, "crlf.ts", &diff.hunks[0], false, false).expect("stage CRLF hunk");
    assert_eq!(git(r, &["status", "--short"]).trim(), "M  crlf.ts");

    // Discard hunk on CRLF file under core.autocrlf=false preserves CRLF bytes.
    let td2 = tempfile::tempdir().unwrap();
    let r2 = td2.path();
    init_repo(r2);
    fs::write(
        r2.join("crlf.ts"),
        b"export const a = 1;\r\nexport const b = 2;\r\n",
    )
    .unwrap();
    git(r2, &["add", "-A"]);
    git(r2, &["commit", "-q", "-m", "base"]);
    fs::write(
        r2.join("crlf.ts"),
        b"export const a = 99;\r\nexport const b = 2;\r\n",
    )
    .unwrap();

    let bundle2 = analyze_with_sources(r2, &DiffTarget::WorkingTree, &Config::default()).unwrap();
    let src2 = bundle2.sources.get("crlf.ts").unwrap();
    let diff2 = build_file_diff(
        src2.old_bytes.as_deref(),
        src2.new_bytes.as_deref(),
        &[],
        false,
    );
    discard_hunk(
        r2,
        &DiffTarget::WorkingTree,
        "crlf.ts",
        &diff2.hunks[0],
        false,
        false,
    )
    .expect("discard CRLF hunk");
    assert_eq!(git(r2, &["status", "--short"]).trim(), "");
    assert_eq!(
        fs::read(r2.join("crlf.ts")).unwrap(),
        b"export const a = 1;\r\nexport const b = 2;\r\n"
    );
}

#[test]
fn tui_wraps_long_diff_lines_dedups_group_counts_and_keeps_filenames_visible() {
    assert_eq!(truncate_left_display("abc", 3), "abc");
    assert_eq!(truncate_left_display("a/b/c/file.tsx", 10), "…/file.tsx");
    assert_eq!(truncate_left_display("a/b/c/file.tsx", 0), "");
    assert_eq!(truncate_left_display("a/b/c/file.tsx", 1), "…");
    let left_uni = truncate_left_display("日本語🚀test", 6);
    assert!(display_width(&left_uni) <= 6);
    assert!(left_uni.ends_with("test"));

    let p1 = "frontend/app/workspace_admin/components/AlphaModal.tsx";
    let p2 = "frontend/app/workspace_admin/components/BetaTable.tsx";
    let p3 = "frontend/app/workspace_admin/components/very/deeply/nested/GammaDrawer.tsx";
    let long_start = "export const message = \"START_MARKER_";
    let long_end = "END_MARKER_TAIL\";";
    let long_line = format!("{long_start}{}{long_end}\n", "x".repeat(120));
    let long_finding_msg = format!(
        "Public signature expanded with extra optional parameter {}",
        "detail ".repeat(18)
    );

    let make_file = |path: &str| FileReport {
        path: path.to_string(),
        old_path: None,
        change: "M",
        tier: FileTier::Prod,
        lang: Some(Lang::Tsx),
        ast_skipped: None,
        line_diff: LineDiffSummary {
            added_lines: 1,
            removed_lines: 1,
            meaningful_lines: 2,
            mechanical_lines: 0,
            hunks: Vec::new(),
        },
        old_parsed: true,
        new_parsed: true,
        old_has_errors: false,
        new_has_errors: false,
        bucket: ReviewBucket::Behavioral,
        reason_tags: vec!["api-change".to_string()],
        symbol_deltas: Vec::new(),
        unmapped_reason: None,
    };

    let mut sources = HashMap::new();
    sources.insert(
        p1.to_string(),
        FileSource {
            old_bytes: Some(b"export const message = \"old\";\n".to_vec()),
            new_bytes: Some(long_line.as_bytes().to_vec()),
        },
    );
    for p in [p2, p3] {
        sources.insert(
            p.to_string(),
            FileSource {
                old_bytes: Some(b"export const a = 1;\n".to_vec()),
                new_bytes: Some(b"export const a = 2;\n".to_vec()),
            },
        );
    }

    let bundle = AnalysisBundle {
        report: ReviewReport {
            schema_version: 1,
            target: "HEAD~5..HEAD".to_string(),
            summary: ReportSummary {
                files_total: 3,
                files_meaningful: 3,
                files_mechanical: 0,
                lines_added: 3,
                lines_removed: 3,
                meaningful_added: 3,
                meaningful_removed: 3,
                alerts_high: 0,
                signals_medium: 1,
                signals_info: 0,
                ..ReportSummary::default()
            },
            coverage: CoverageSummary::default(),
            groups: vec![ReviewGroup {
                id: "cluster-1".to_string(),
                title: "frontend/app/workspace_admin (3 files)".to_string(),
                bucket: ReviewBucket::Behavioral,
                collapsed_by_default: false,
                reason_tags: vec!["same-dir".to_string()],
                file_paths: vec![p1.to_string(), p2.to_string(), p3.to_string()],
            }],
            findings: vec![Finding {
                rule_id: "public-api-changed",
                severity: Severity::Medium,
                kind: FindingKind::Signal,
                confidence: tovmek::rules::Confidence::High,
                path: p1.to_string(),
                line: Some(1),
                end_line: Some(1),
                symbol: Some("message".to_string()),
                message: long_finding_msg,
                evidence: None,
                suppression_hint: "tovmek-ignore: public-api-changed".to_string(),
                context: None,
            }],
            files: vec![make_file(p1), make_file(p2), make_file(p3)],
            timings: Timings::default(),
        },
        sources,
    };

    let mut state = AppState::new(bundle, DiffTarget::Range("HEAD~5..HEAD".to_string()));
    let mut term110 = Terminal::new(TestBackend::new(110, 30)).unwrap();
    term110.draw(|f| render(f, &mut state)).unwrap();
    let txt110 = buffer_text(&term110);

    assert!(
        txt110.contains("frontend/app/workspace_admin [3]"),
        "{txt110}"
    );
    assert!(!txt110.contains("(3 files) [3]"), "{txt110}");
    assert!(txt110.contains("AlphaModal.tsx"), "{txt110}");
    assert!(txt110.contains("BetaTable.tsx"), "{txt110}");
    assert!(txt110.contains("GammaDrawer.tsx"), "{txt110}");
    assert!(txt110.contains("START_MARKER_"), "{txt110}");
    assert!(txt110.contains("END_MARKER_TAIL"), "{txt110}");
    assert!(txt110.contains("↳"), "{txt110}");

    // Narrow pane must not panic.
    let mut term50 = Terminal::new(TestBackend::new(50, 20)).unwrap();
    term50.draw(|f| render(f, &mut state)).unwrap();
}
