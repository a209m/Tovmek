use serde::Serialize;

use crate::ingest::{ChangeKind, EntryKind};
use crate::parse::Lang;

pub const MAX_AST_BYTES: usize = 512 * 1024;
pub const MAX_LINE_LEN: usize = 4_000;
const BINARY_SNIFF_BYTES: usize = 8 * 1024;
const GENERATED_SNIFF_BYTES: usize = 1024;

const LOCKFILES: &[&str] = &[
    "Cargo.lock",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "go.sum",
    "poetry.lock",
    "uv.lock",
    "composer.lock",
    "Gemfile.lock",
    "packages.lock.json",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum FileTier {
    Prod,
    Test,
    Config,
    Migration,
    Ci,
    Lockfile,
    Generated,
    Docs,
    Binary,
    Submodule,
    Symlink,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum SkipReason {
    Binary,
    Lockfile,
    Generated,
    Oversized,
    Minified,
    NonBlob,
    UnsupportedLang,
    DeletedOrUnmerged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Classification {
    pub tier: FileTier,
    pub ast_skipped: Option<SkipReason>,
}

pub fn classify(
    path: &str,
    entry_kind: EntryKind,
    change_kind: &ChangeKind,
    old_bytes: Option<&[u8]>,
    new_bytes: Option<&[u8]>,
) -> Classification {
    match entry_kind {
        EntryKind::Submodule => {
            return Classification {
                tier: FileTier::Submodule,
                ast_skipped: Some(SkipReason::NonBlob),
            };
        }
        EntryKind::Symlink => {
            return Classification {
                tier: FileTier::Symlink,
                ast_skipped: Some(SkipReason::NonBlob),
            };
        }
        EntryKind::Unmerged => {
            return Classification {
                tier: classify_path(path),
                ast_skipped: Some(SkipReason::DeletedOrUnmerged),
            };
        }
        EntryKind::Blob => {}
    }

    if is_lockfile(path) {
        return Classification {
            tier: FileTier::Lockfile,
            ast_skipped: Some(SkipReason::Lockfile),
        };
    }

    let primary = new_bytes.or(old_bytes);
    if primary.is_some_and(is_binary) || old_bytes.is_some_and(is_binary) {
        return Classification {
            tier: FileTier::Binary,
            ast_skipped: Some(SkipReason::Binary),
        };
    }

    // Require both old and new to carry a generated header on modified files so adding
    // `// do not edit` to an existing production file cannot hide secrets or regressions.
    let is_gen_header = match (old_bytes, new_bytes) {
        (Some(o), Some(n)) => is_generated_header(o) && is_generated_header(n),
        (None, Some(n)) => is_generated_header(n),
        (Some(o), None) => is_generated_header(o),
        (None, None) => false,
    };
    if is_gen_header {
        return Classification {
            tier: FileTier::Generated,
            ast_skipped: Some(SkipReason::Generated),
        };
    }

    let tier = classify_path(path);

    if matches!(change_kind, ChangeKind::Unmerged) {
        return Classification {
            tier,
            ast_skipped: Some(SkipReason::DeletedOrUnmerged),
        };
    }

    let any_oversized = old_bytes.is_some_and(|b| b.len() > MAX_AST_BYTES)
        || new_bytes.is_some_and(|b| b.len() > MAX_AST_BYTES);
    if any_oversized {
        return Classification {
            tier,
            ast_skipped: Some(SkipReason::Oversized),
        };
    }

    if Lang::from_path(path).is_none() {
        return Classification {
            tier,
            ast_skipped: Some(SkipReason::UnsupportedLang),
        };
    }

    let any_minified = old_bytes.is_some_and(is_minified) || new_bytes.is_some_and(is_minified);
    if any_minified {
        return Classification {
            tier,
            ast_skipped: Some(SkipReason::Minified),
        };
    }

    Classification {
        tier,
        ast_skipped: None,
    }
}

pub fn is_binary(bytes: &[u8]) -> bool {
    let end = bytes.len().min(BINARY_SNIFF_BYTES);
    bytes[..end].contains(&0)
}

pub fn is_lockfile(path: &str) -> bool {
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    LOCKFILES.contains(&name)
}

pub fn is_generated_header(bytes: &[u8]) -> bool {
    let end = bytes.len().min(GENERATED_SNIFF_BYTES);
    let head = String::from_utf8_lossy(&bytes[..end]);
    head.contains("@generated")
        || head.contains("Code generated")
        || head.to_ascii_lowercase().contains("do not edit")
}

pub fn is_minified(bytes: &[u8]) -> bool {
    bytes
        .split(|&b| b == b'\n')
        .any(|line| line.len() > MAX_LINE_LEN)
}

pub(crate) fn classify_path(path: &str) -> FileTier {
    let orig_name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    let norm = path.replace('\\', "/").to_ascii_lowercase();
    let name = norm.rsplit('/').next().unwrap_or(&norm);

    if norm.starts_with(".github/workflows/")
        || norm.starts_with(".gitlab-ci")
        || norm.starts_with(".circleci/")
        || name == "jenkinsfile"
        || name == ".gitlab-ci.yml"
    {
        return FileTier::Ci;
    }

    if norm.contains("/migrations/") || norm.starts_with("migrations/") {
        return FileTier::Migration;
    }

    if norm.contains("/generated/")
        || norm.contains("/__generated__/")
        || name.ends_with(".gen.go")
        || name.ends_with(".pb.go")
        || name.ends_with(".g.rs")
        || name.ends_with(".d.ts")
    {
        return FileTier::Generated;
    }

    if name.starts_with("requirements") && name.ends_with(".txt") {
        return FileTier::Config;
    }

    if name.ends_with(".md")
        || name.ends_with(".mdx")
        || name.ends_with(".rst")
        || name.ends_with(".txt")
        || norm.starts_with("docs/")
    {
        return FileTier::Docs;
    }

    if is_test_path(&norm, name, orig_name) {
        return FileTier::Test;
    }

    if is_config_path(&norm, name) {
        return FileTier::Config;
    }

    FileTier::Prod
}

fn has_pascal_or_delim_test_suffix(orig_name: &str, suffix: &str) -> bool {
    if let Some(stem) = orig_name.strip_suffix(suffix) {
        return stem.is_empty()
            || stem.ends_with(['_', '-', '.'])
            || suffix.starts_with(|c: char| c.is_ascii_uppercase());
    }
    let lower_orig = orig_name.to_ascii_lowercase();
    let lower_suf = suffix.to_ascii_lowercase();
    lower_orig
        .strip_suffix(&lower_suf)
        .is_some_and(|stem| stem.ends_with(['_', '-', '.']))
}

fn is_test_path(norm: &str, name: &str, orig_name: &str) -> bool {
    norm.starts_with("tests/")
        || norm.contains("/tests/")
        || norm.contains("/__tests__/")
        || norm.starts_with("test/")
        || norm.contains("/test/")
        || norm.starts_with("spec/")
        || norm.contains("/spec/")
        || norm.contains(".tests/")
        || name.starts_with("test_")
        || name.ends_with("_test.go")
        || name.ends_with("_test.rs")
        || name.ends_with("_test.py")
        || name.ends_with("_test.rb")
        || name.ends_with("_spec.rb")
        || name.ends_with("_test.c")
        || name.ends_with("_test.cpp")
        || name.ends_with("_test.cc")
        || name.ends_with("_unittest.cc")
        || name.ends_with("_unittest.cpp")
        || has_pascal_or_delim_test_suffix(orig_name, "Test.php")
        || has_pascal_or_delim_test_suffix(orig_name, "Test.java")
        || has_pascal_or_delim_test_suffix(orig_name, "Tests.java")
        || orig_name.ends_with("IT.java")
        || orig_name.ends_with("ITCase.java")
        || has_pascal_or_delim_test_suffix(orig_name, "Test.cs")
        || has_pascal_or_delim_test_suffix(orig_name, "Tests.cs")
        || has_pascal_or_delim_test_suffix(orig_name, "Spec.cs")
        || has_pascal_or_delim_test_suffix(orig_name, "Specs.cs")
        || has_pascal_or_delim_test_suffix(orig_name, "Test.cpp")
        || name.contains(".test.")
        || name.contains(".spec.")
}

fn is_config_path(norm: &str, name: &str) -> bool {
    matches!(
        name,
        "cargo.toml"
            | "package.json"
            | "tsconfig.json"
            | "pyproject.toml"
            | "go.mod"
            | "composer.json"
            | "gemfile"
            | "pom.xml"
            | "build.gradle"
            | "build.gradle.kts"
            | "dockerfile"
            | "makefile"
    ) || name.ends_with(".csproj")
        || name.ends_with(".toml")
        || name.ends_with(".yaml")
        || name.ends_with(".yml")
        || name.ends_with(".json")
        || name.ends_with(".ini")
        || name.ends_with(".cfg")
        || name.ends_with(".env")
        || name.starts_with(".env.")
        || norm.starts_with(".config/")
}
