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
    Php,
    Java,
    CSharp,
    Ruby,
    C,
    Cpp,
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
            "php" => Some(Self::Php),
            "java" => Some(Self::Java),
            "cs" => Some(Self::CSharp),
            "rb" => Some(Self::Ruby),
            "c" | "h" => Some(Self::C),
            "cpp" | "cc" | "cxx" | "hpp" | "hh" => Some(Self::Cpp),
            _ => None,
        }
    }

    /// Resolve language from path, upgrading `.h` headers to C++ when content shows
    /// unambiguous C++ syntax (`class `, `namespace `, `template<`, `std::`, access specifiers).
    pub fn from_path_with_bytes(path: &str, sample: Option<&[u8]>) -> Option<Self> {
        let lang = Self::from_path(path)?;
        if lang == Self::C
            && path.to_ascii_lowercase().ends_with(".h")
            && let Some(bytes) = sample
        {
            let text = String::from_utf8_lossy(&bytes[..bytes.len().min(8192)]);
            if text.contains("namespace ")
                || text.contains("class ")
                || text.contains("template<")
                || text.contains("template <")
                || text.contains("std::")
                || text.contains("public:")
                || text.contains("private:")
                || text.contains("protected:")
            {
                return Some(Self::Cpp);
            }
        }
        Some(lang)
    }

    pub fn ts_language(self) -> Language {
        match self {
            Self::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
            Self::Tsx => tree_sitter_typescript::LANGUAGE_TSX.into(),
            Self::Python => tree_sitter_python::LANGUAGE.into(),
            Self::Go => tree_sitter_go::LANGUAGE.into(),
            Self::Rust => tree_sitter_rust::LANGUAGE.into(),
            Self::Php => tree_sitter_php::LANGUAGE_PHP.into(),
            Self::Java => tree_sitter_java::LANGUAGE.into(),
            Self::CSharp => tree_sitter_c_sharp::LANGUAGE.into(),
            Self::Ruby => tree_sitter_ruby::LANGUAGE.into(),
            Self::C => tree_sitter_c::LANGUAGE.into(),
            Self::Cpp => tree_sitter_cpp::LANGUAGE.into(),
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
    let mut outcomes: Vec<ParseExtractOutcome> = jobs
        .iter()
        .map(|job| ParseExtractOutcome {
            index: job.index,
            old_parsed: false,
            new_parsed: false,
            old_has_errors: false,
            new_has_errors: false,
            old_sem: None,
            new_sem: None,
        })
        .collect();

    let mut tasks: Vec<(usize, bool, Lang, bool, &[u8])> = Vec::with_capacity(jobs.len() * 2);
    for (slot, job) in jobs.iter().enumerate() {
        if let Some(bytes) = job.old_bytes {
            tasks.push((slot, true, job.lang, job.file_is_test, bytes));
        }
        if let Some(bytes) = job.new_bytes {
            tasks.push((slot, false, job.lang, job.file_is_test, bytes));
        }
    }
    tasks.sort_by_key(|t| t.2 as u8);

    let results: Vec<(usize, bool, bool, bool, Option<FileSemantics>)> = tasks
        .into_par_iter()
        .map_init(
            || (Parser::new(), None::<Lang>),
            |(parser, cached_lang), (slot, is_old, lang, file_is_test, bytes)| {
                if *cached_lang != Some(lang) {
                    if parser.set_language(&lang.ts_language()).is_err() {
                        *cached_lang = None;
                        return (slot, is_old, false, false, None);
                    }
                    *cached_lang = Some(lang);
                }
                match parser.parse(bytes, None) {
                    Some(tree) => {
                        let has_err = tree.root_node().has_error();
                        let sem = extract(lang, bytes, &tree, file_is_test);
                        (slot, is_old, true, has_err, Some(sem))
                    }
                    None => {
                        parser.reset();
                        (slot, is_old, false, false, None)
                    }
                }
            },
        )
        .collect();

    for (slot, is_old, parsed, has_err, sem) in results {
        let out = &mut outcomes[slot];
        if is_old {
            out.old_parsed = parsed;
            out.old_has_errors = has_err;
            out.old_sem = sem;
        } else {
            out.new_parsed = parsed;
            out.new_has_errors = has_err;
            out.new_sem = sem;
        }
    }

    outcomes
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

#[cfg(test)]
mod tests {
    use super::*;

    fn padded_header(prefix: &str, ch: char, start_byte: usize) -> String {
        assert!(prefix.len() <= start_byte, "prefix exceeds start_byte");
        let mut s = String::with_capacity(start_byte + ch.len_utf8() + 16);
        s.push_str(prefix);
        s.extend(std::iter::repeat_n(' ', start_byte - s.len()));
        s.push(ch);
        s.push_str(" */\n");
        s
    }

    #[test]
    fn from_path_with_bytes_handles_utf8_straddling_sample_boundary_and_latin1() {
        let cpp_prefix = "namespace demo { class Widget { public: std::string name; }; }\n/* ";
        let offsets = [
            ('é', 8191usize),
            ('—', 8190usize),
            ('—', 8191usize),
            ('🚀', 8189usize),
            ('🚀', 8190usize),
            ('🚀', 8191usize),
        ];
        for (ch, offset) in offsets {
            let src = padded_header(cpp_prefix, ch, offset);
            assert!(src.len() > 8192);
            for path in ["include/widget.h", "INCLUDE/WIDGET.H"] {
                assert_eq!(
                    Lang::from_path_with_bytes(path, Some(src.as_bytes())),
                    Some(Lang::Cpp),
                    "path={path} ch={ch:?} offset={offset}"
                );
            }
        }

        let c_prefix = "int add(int a, int b) { return a + b; }\n/* ";
        let c_src = padded_header(c_prefix, '🚀', 8190);
        assert!(c_src.len() > 8192);
        assert_eq!(
            Lang::from_path_with_bytes("include/math.h", Some(c_src.as_bytes())),
            Some(Lang::C)
        );

        let mut latin1 = b"/* \xA9 2026 */\nclass Widget {};\n".to_vec();
        assert_eq!(
            Lang::from_path_with_bytes("include/latin1.h", Some(&latin1)),
            Some(Lang::Cpp)
        );
        latin1.clear();
        latin1.extend_from_slice(b"/* class in comment */\nint main(void) { return 0; }\n");
        assert_eq!(
            Lang::from_path_with_bytes("src/main.c", Some(&latin1)),
            Some(Lang::C)
        );
    }
}
