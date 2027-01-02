use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use tempfile::TempDir;

pub fn git_ok(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {args:?} failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

pub fn init_repo(autocrlf: bool) -> TempDir {
    let repo = TempDir::new().expect("tempdir");
    git_ok(repo.path(), &["init", "-q", "-b", "main"]);
    git_ok(repo.path(), &["config", "user.name", "Test"]);
    git_ok(repo.path(), &["config", "user.email", "test@example.com"]);
    git_ok(repo.path(), &["config", "commit.gpgsign", "false"]);
    git_ok(
        repo.path(),
        &[
            "config",
            "core.autocrlf",
            if autocrlf { "true" } else { "false" },
        ],
    );
    repo
}

pub fn write_file(root: &Path, rel: &str, content: &str) {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("mkdir");
    }
    fs::write(path, content).expect("write");
}

pub fn commit_files(root: &Path, files: &[(&str, &str)], msg: &str) {
    for (rel, content) in files {
        write_file(root, rel, content);
        git_ok(root, &["add", rel]);
    }
    git_ok(root, &["commit", "-q", "-m", msg]);
}

pub fn run_tovmek(cwd: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_tovmek"))
        .current_dir(cwd)
        .args(args)
        .output()
        .expect("run tovmek binary")
}
