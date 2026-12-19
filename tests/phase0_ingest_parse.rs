use std::fs;
use std::path::Path;
use std::process::Command;

use tempfile::TempDir;
use tovmek::analyze;
use tovmek::classify::{FileTier, SkipReason, classify};
use tovmek::ingest::{ChangeKind, DiffTarget, EntryKind, to_long_path};
use tovmek::parse::{Lang, parse_bytes};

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

fn init_repo(autocrlf: bool) -> TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    git(dir.path(), &["init", "-q", "-b", "main"]);
    git(dir.path(), &["config", "user.email", "test@example.com"]);
    git(dir.path(), &["config", "user.name", "Tovmek Test"]);
    git(
        dir.path(),
        &[
            "config",
            "core.autocrlf",
            if autocrlf { "true" } else { "false" },
        ],
    );
    dir
}

#[test]
fn all_languages_and_js_jsx_parse_without_errors() {
    let samples: &[(&str, Lang, &str)] = &[
        (
            "a.ts",
            Lang::TypeScript,
            "export interface User { id: number; name: string; }\nexport function greet(u: User): string { return `hi ${u.name}`; }\n",
        ),
        (
            "a.mts",
            Lang::TypeScript,
            "export const add = (a: number, b: number): number => a + b;\n",
        ),
        ("a.cts", Lang::TypeScript, "export type Pair<T> = [T, T];\n"),
        (
            "a.tsx",
            Lang::Tsx,
            "import React from 'react';\nexport const Card = ({ title }: { title: string }) => <div className=\"card\">{title}</div>;\n",
        ),
        (
            "a.js",
            Lang::Tsx,
            "export function sum(items) { return items.reduce((a, b) => a + b, 0); }\n",
        ),
        (
            "a.jsx",
            Lang::Tsx,
            "export function Btn({ onClick }) { return <button onClick={onClick}>OK</button>; }\n",
        ),
        ("a.mjs", Lang::Tsx, "export const version = '1.0.0';\n"),
        ("a.cjs", Lang::Tsx, "module.exports = { ok: true };\n"),
        (
            "a.py",
            Lang::Python,
            "from dataclasses import dataclass\n\n@dataclass\nclass Item:\n    name: str\n    price: float\n\ndef total(items: list[Item]) -> float:\n    return sum(i.price for i in items)\n",
        ),
        ("a.pyi", Lang::Python, "def compute(x: int) -> int: ...\n"),
        (
            "a.go",
            Lang::Go,
            "package main\n\nimport \"fmt\"\n\nfunc greet(name string) string {\n\treturn fmt.Sprintf(\"hello %s\", name)\n}\n",
        ),
        (
            "a.rs",
            Lang::Rust,
            "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n",
        ),
    ];

    for (path, expected_lang, src) in samples {
        let lang = Lang::from_path(path).unwrap_or_else(|| panic!("no lang for {path}"));
        assert_eq!(lang, *expected_lang, "lang mismatch for {path}");
        let tree =
            parse_bytes(lang, src.as_bytes()).unwrap_or_else(|| panic!("parse failed for {path}"));
        assert!(
            !tree.root_node().has_error(),
            "unexpected ERROR node in {path}: {}",
            tree.root_node().to_sexp()
        );
    }
}

#[test]
fn non_blob_and_minified_classification_guardrails() {
    let sub = classify(
        "vendor/lib",
        EntryKind::Submodule,
        &ChangeKind::Modified,
        None,
        None,
    );
    assert_eq!(sub.tier, FileTier::Submodule);
    assert_eq!(sub.ast_skipped, Some(SkipReason::NonBlob));

    let sym = classify(
        "link.rs",
        EntryKind::Symlink,
        &ChangeKind::Added,
        None,
        None,
    );
    assert_eq!(sym.tier, FileTier::Symlink);
    assert_eq!(sym.ast_skipped, Some(SkipReason::NonBlob));

    let unm = classify(
        "conflict.rs",
        EntryKind::Unmerged,
        &ChangeKind::Unmerged,
        None,
        None,
    );
    assert_eq!(unm.ast_skipped, Some(SkipReason::DeletedOrUnmerged));

    let minified = format!("const x = '{}';\n", "a".repeat(4500));
    let min_cls = classify(
        "bundle.js",
        EntryKind::Blob,
        &ChangeKind::Added,
        None,
        Some(minified.as_bytes()),
    );
    assert_eq!(min_cls.ast_skipped, Some(SkipReason::Minified));

    let lock_cls = classify(
        "Cargo.lock",
        EntryKind::Blob,
        &ChangeKind::Modified,
        Some(b"a"),
        Some(b"b"),
    );
    assert_eq!(lock_cls.tier, FileTier::Lockfile);
    assert_eq!(lock_cls.ast_skipped, Some(SkipReason::Lockfile));

    let long_probe = Path::new("short.txt");
    assert_eq!(to_long_path(long_probe), long_probe);
}

#[test]
fn git_ingest_crlf_rename_delete_untracked_binary_generated_oversized() {
    let repo = init_repo(true);
    let root = repo.path();

    // Seed initial commit with CRLF files.
    let mut crlf_orig = String::new();
    for i in 1..=20 {
        crlf_orig.push_str(&format!("pub fn f{i}() -> i32 {{ {i} }}\r\n"));
    }
    fs::write(root.join("crlf.rs"), &crlf_orig).unwrap();
    fs::write(
        root.join("old_name.rs"),
        "pub fn renamed() -> i32 { 1 }\r\n",
    )
    .unwrap();
    fs::write(root.join("gone.rs"), "pub fn deleted() {}\r\n").unwrap();
    fs::write(root.join("staged_only.rs"), "pub fn s() -> i32 { 1 }\r\n").unwrap();

    git(root, &["add", "."]);
    git(root, &["commit", "-q", "-m", "initial"]);

    // 1. Modify only line 10 of crlf.rs while keeping CRLF endings on all lines.
    let crlf_mod = crlf_orig.replace("pub fn f10() -> i32 { 10 }", "pub fn f10() -> i32 { 999 }");
    fs::write(root.join("crlf.rs"), &crlf_mod).unwrap();

    // 2. Rename old_name.rs -> new_name.rs (staged so git diff -M HEAD sees R).
    git(root, &["mv", "old_name.rs", "new_name.rs"]);

    // 3. Delete gone.rs.
    fs::remove_file(root.join("gone.rs")).unwrap();

    // 4. Staged-only modification check later.
    fs::write(root.join("staged_only.rs"), "pub fn s() -> i32 { 2 }\r\n").unwrap();
    git(root, &["add", "staged_only.rs"]);

    // 5. Untracked source file.
    fs::write(
        root.join("new_file.py"),
        "def hello() -> str:\n    return 'hi'\n",
    )
    .unwrap();

    // 6. Binary file.
    let mut bin = vec![0u8, 1, 2, 3, 4, 5];
    bin.extend_from_slice(b"binary-payload");
    fs::write(root.join("blob.bin"), &bin).unwrap();

    // 7. Generated file.
    fs::write(
        root.join("gen.go"),
        "// Code generated by protoc-gen-go. DO NOT EDIT.\npackage pb\n\ntype Msg struct{}\n",
    )
    .unwrap();

    // 8. Oversized file (>512 KB).
    let mut big = String::with_capacity(560 * 1024);
    for i in 0..16_000 {
        big.push_str(&format!("pub fn big_{i}() -> i32 {{ {i} }}\n"));
    }
    assert!(big.len() > 512 * 1024);
    fs::write(root.join("huge.rs"), &big).unwrap();

    // Verify WorkingTree analysis.
    let report = analyze(root, &DiffTarget::WorkingTree).expect("analyze working tree");
    let find = |p: &str| {
        report
            .files
            .iter()
            .find(|f| f.path == p)
            .unwrap_or_else(|| {
                panic!(
                    "missing {p} in {:?}",
                    report.files.iter().map(|f| &f.path).collect::<Vec<_>>()
                )
            })
    };

    let crlf = find("crlf.rs");
    assert_eq!(crlf.change, "M");
    assert_eq!(
        crlf.line_diff.added_lines, 1,
        "CRLF must not cause fake whole-file diff"
    );
    assert_eq!(
        crlf.line_diff.removed_lines, 1,
        "CRLF must not cause fake whole-file diff"
    );
    assert!(crlf.old_parsed && crlf.new_parsed);
    assert!(!crlf.old_has_errors && !crlf.new_has_errors);

    let renamed = find("new_name.rs");
    assert_eq!(renamed.change, "R");
    assert_eq!(renamed.old_path.as_deref(), Some("old_name.rs"));

    let deleted = find("gone.rs");
    assert_eq!(deleted.change, "D");
    assert!(deleted.old_parsed && !deleted.new_parsed);

    let untracked = find("new_file.py");
    assert_eq!(untracked.change, "A");
    assert!(!untracked.old_parsed && untracked.new_parsed);
    assert!(!untracked.new_has_errors);

    let bin_rep = find("blob.bin");
    assert_eq!(bin_rep.tier, FileTier::Binary);
    assert_eq!(bin_rep.ast_skipped, Some(SkipReason::Binary));

    let gen_rep = find("gen.go");
    assert_eq!(gen_rep.tier, FileTier::Generated);
    assert_eq!(gen_rep.ast_skipped, Some(SkipReason::Generated));

    let huge_rep = find("huge.rs");
    assert_eq!(huge_rep.ast_skipped, Some(SkipReason::Oversized));

    // Verify Staged target.
    let staged = analyze(root, &DiffTarget::Staged).expect("analyze staged");
    assert!(staged.files.iter().any(|f| f.path == "staged_only.rs"));
    assert!(staged.files.iter().any(|f| f.path == "new_name.rs"));
    assert!(!staged.files.iter().any(|f| f.path == "new_file.py"));

    // Verify Range target.
    git(root, &["add", "."]);
    git(root, &["commit", "-q", "-m", "second"]);
    let ranged =
        analyze(root, &DiffTarget::Range("HEAD~1..HEAD".to_string())).expect("analyze range");
    assert!(ranged.files.iter().any(|f| f.path == "crlf.rs"));
    assert!(ranged.files.iter().any(|f| f.path == "new_file.py"));
}

#[test]
fn batch_cat_file_250_files_no_deadlock() {
    let repo = init_repo(false);
    let root = repo.path();
    let src_dir = root.join("src");
    fs::create_dir_all(&src_dir).unwrap();

    // Long enough relative paths + 250 unique files guarantees >64KB of stdin/stdout across batch.
    for i in 0..250 {
        let name = format!("module_number_{i:04}_{}.rs", "x".repeat(40));
        let body = format!("pub fn fn_{i}(x: i32) -> i32 {{ x + {i} }}\n");
        fs::write(src_dir.join(name), body).unwrap();
    }
    git(root, &["add", "."]);
    git(root, &["commit", "-q", "-m", "initial 250"]);

    for i in 0..250 {
        let name = format!("module_number_{i:04}_{}.rs", "x".repeat(40));
        let body = format!("pub fn fn_{i}(x: i32) -> i32 {{ x + {} }}\n", i + 1000);
        fs::write(src_dir.join(name), body).unwrap();
    }

    let report = analyze(root, &DiffTarget::WorkingTree).expect("analyze 250 files");
    assert_eq!(report.files.len(), 250);
    assert!(report.files.iter().all(|f| f.old_parsed && f.new_parsed));
    assert!(
        report
            .files
            .iter()
            .all(|f| !f.old_has_errors && !f.new_has_errors)
    );
}
