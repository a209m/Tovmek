use rayon::prelude::*;
use serde::Serialize;
use tree_sitter::{Language, Parser, Tree};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Lang {
    TypeScript,
    Tsx,
    Python,
    Go,
    Rust,
}

impl Lang {
    pub fn from_path(path: &str) -> Option<Self> {
        let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
        let (_, ext) = name.rsplit_once('.')?;
        match ext.to_ascii_lowercase().as_str() {
            "ts" | "mts" | "cts" => Some(Self::TypeScript),
            "tsx" | "js" | "jsx" | "mjs" | "cjs" => Some(Self::Tsx),
            "py" | "pyi" => Some(Self::Python),
            "go" => Some(Self::Go),
            "rs" => Some(Self::Rust),
            _ => None,
        }
    }

    pub fn ts_language(self) -> Language {
        match self {
            Self::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
            Self::Tsx => tree_sitter_typescript::LANGUAGE_TSX.into(),
            Self::Python => tree_sitter_python::LANGUAGE.into(),
            Self::Go => tree_sitter_go::LANGUAGE.into(),
            Self::Rust => tree_sitter_rust::LANGUAGE.into(),
        }
    }
}

pub struct ParseJob<'a> {
    pub index: usize,
    pub lang: Lang,
    pub old_bytes: Option<&'a [u8]>,
    pub new_bytes: Option<&'a [u8]>,
}

#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct ParseOutcome {
    pub index: usize,
    pub old_parsed: bool,
    pub new_parsed: bool,
    pub old_has_errors: bool,
    pub new_has_errors: bool,
}

pub fn parse_bytes_with(parser: &mut Parser, lang: Lang, bytes: &[u8]) -> Option<Tree> {
    parser.set_language(&lang.ts_language()).ok()?;
    parser.parse(bytes, None)
}

pub fn parse_bytes(lang: Lang, bytes: &[u8]) -> Option<Tree> {
    let mut parser = Parser::new();
    parse_bytes_with(&mut parser, lang, bytes)
}

use crate::ir::FileSemantics;
use crate::lang::extract;

pub struct ParseExtractJob<'a> {
    pub index: usize,
    pub lang: Lang,
    pub file_is_test: bool,
    pub old_bytes: Option<&'a [u8]>,
    pub new_bytes: Option<&'a [u8]>,
}

#[derive(Debug, Clone)]
pub struct ParseExtractOutcome {
    pub index: usize,
    pub old_parsed: bool,
    pub new_parsed: bool,
    pub old_has_errors: bool,
    pub new_has_errors: bool,
    pub old_sem: Option<FileSemantics>,
    pub new_sem: Option<FileSemantics>,
}

pub fn parallel_parse_extract(jobs: &[ParseExtractJob<'_>]) -> Vec<ParseExtractOutcome> {
    jobs.par_iter()
        .map_init(Parser::new, |parser, job| {
            let (old_parsed, old_has_errors, old_sem) = match job.old_bytes {
                Some(bytes) => match parse_bytes_with(parser, job.lang, bytes) {
                    Some(tree) => {
                        let has_err = tree.root_node().has_error();
                        let sem = extract(job.lang, bytes, &tree, job.file_is_test);
                        (true, has_err, Some(sem))
                    }
                    None => (false, false, None),
                },
                None => (false, false, None),
            };
            let (new_parsed, new_has_errors, new_sem) = match job.new_bytes {
                Some(bytes) => match parse_bytes_with(parser, job.lang, bytes) {
                    Some(tree) => {
                        let has_err = tree.root_node().has_error();
                        let sem = extract(job.lang, bytes, &tree, job.file_is_test);
                        (true, has_err, Some(sem))
                    }
                    None => (false, false, None),
                },
                None => (false, false, None),
            };
            ParseExtractOutcome {
                index: job.index,
                old_parsed,
                new_parsed,
                old_has_errors,
                new_has_errors,
                old_sem,
                new_sem,
            }
        })
        .collect()
}

pub fn parallel_parse(jobs: &[ParseJob<'_>]) -> Vec<ParseOutcome> {
    jobs.par_iter()
        .map_init(Parser::new, |parser, job| {
            let (old_parsed, old_has_errors) = match job.old_bytes {
                Some(bytes) => match parse_bytes_with(parser, job.lang, bytes) {
                    Some(tree) => (true, tree.root_node().has_error()),
                    None => (false, false),
                },
                None => (false, false),
            };
            let (new_parsed, new_has_errors) = match job.new_bytes {
                Some(bytes) => match parse_bytes_with(parser, job.lang, bytes) {
                    Some(tree) => (true, tree.root_node().has_error()),
                    None => (false, false),
                },
                None => (false, false),
            };
            ParseOutcome {
                index: job.index,
                old_parsed,
                new_parsed,
                old_has_errors,
                new_has_errors,
            }
        })
        .collect()
}
