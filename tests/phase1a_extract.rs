use tovmek::ir::{
    FileSemantics, PrimitiveKind, Symbol, SymbolKind, Visibility, fnv1a_64, fnv1a_64_str,
};
use tovmek::lang::extract;
use tovmek::parse::{Lang, parse_bytes};

fn extract_src(lang: Lang, src: &str, file_is_test: bool) -> FileSemantics {
    let tree = parse_bytes(lang, src.as_bytes()).expect("parse");
    extract(lang, src.as_bytes(), &tree, file_is_test)
}

fn find_sym<'a>(sem: &'a FileSemantics, qualified: &str) -> &'a Symbol {
    sem.symbols
        .iter()
        .find(|s| s.qualified_name == qualified)
        .unwrap_or_else(|| {
            panic!(
                "missing symbol {qualified}; found: {:?}",
                sem.symbols
                    .iter()
                    .map(|s| (&s.qualified_name, s.kind))
                    .collect::<Vec<_>>()
            )
        })
}

fn count_prim(sem: &FileSemantics, kind: PrimitiveKind) -> usize {
    sem.primitives.iter().filter(|p| p.kind == kind).count()
}

#[test]
fn deterministic_fnv1a_hash() {
    assert_eq!(fnv1a_64(b""), 0xcbf2_9ce4_8422_2325);
    assert_eq!(fnv1a_64(b"tovmek"), fnv1a_64_str("tovmek"));
    assert_ne!(fnv1a_64(b"foo"), fnv1a_64(b"bar"));
}

#[test]
fn ts_symbols_visibility_guards_errors_swallows_and_stubs() {
    let src = r#"
import React, { useState as state } from 'react';
import * as path from 'node:path';

// @ts-ignore legacy shim
export interface User {
  id: number;
}

export type UserId = string;

export enum Role {
  Admin,
  Member,
}

function internalHelper(x: number): number {
  if (x <= 0) {
    return 0;
  }
  return x * 2;
}

export class UserService {
  public async fetch(id: UserId): Promise<User> {
    if (!id) throw new Error('bad id');
    try {
      return await fetchUser(id).catch(() => ({ id: 0 }));
    } catch (e) {
      console.error(e);
      throw e;
    }
  }

  private silent(): void {
    try {
      risky();
    } catch (e) {}
  }

  protected documented(): void {
    try {
      risky();
    } catch (e) {
      // intentional: fallback handled upstream
    }
  }
}

export const arrowAdd = (a: number, b: number): number => {
  return a + b;
};

export function stubFn(): never {
  throw new Error('Not implemented yet');
}
"#;

    let sem = extract_src(Lang::TypeScript, src, false);

    assert_eq!(sem.syntax_errors.len(), 0);
    assert_eq!(sem.imports.len(), 2);
    assert_eq!(sem.imports[0].source, "react");
    assert_eq!(sem.imports[0].names, vec!["React", "state"]);
    assert_eq!(sem.imports[1].source, "node:path");

    let iface = find_sym(&sem, "User");
    assert_eq!(iface.kind, SymbolKind::Interface);
    assert_eq!(iface.visibility, Visibility::Public);

    assert_eq!(find_sym(&sem, "UserId").kind, SymbolKind::TypeAlias);
    assert_eq!(find_sym(&sem, "Role").kind, SymbolKind::Enum);

    let helper = find_sym(&sem, "internalHelper");
    assert_eq!(helper.visibility, Visibility::Private);
    assert_eq!(helper.guard_count, 1);

    let fetch = find_sym(&sem, "UserService::fetch");
    assert_eq!(fetch.kind, SymbolKind::Method);
    assert_eq!(fetch.visibility, Visibility::Public);
    assert_eq!(fetch.guard_count, 1);
    assert_eq!(fetch.error_handler_count, 2); // .catch + non-empty catch

    assert_eq!(
        find_sym(&sem, "UserService::silent").visibility,
        Visibility::Private
    );
    assert_eq!(
        find_sym(&sem, "UserService::documented").visibility,
        Visibility::Internal
    );

    let arrow = find_sym(&sem, "arrowAdd");
    assert_eq!(arrow.kind, SymbolKind::Function);
    assert_eq!(arrow.visibility, Visibility::Public);

    // Exactly 1 EmptyErrorSwallow (silent); documented has a comment so MUST NOT emit.
    assert_eq!(count_prim(&sem, PrimitiveKind::EmptyErrorSwallow), 1);
    assert_eq!(count_prim(&sem, PrimitiveKind::LintSuppression), 1);
    assert_eq!(count_prim(&sem, PrimitiveKind::ProdStub), 1);
    assert!(sem.exports.iter().any(|e| e.name == "UserService"));
    assert!(sem.exports.iter().any(|e| e.name == "arrowAdd"));
}

#[test]
fn tsx_and_js_tests_assertions_and_skips() {
    let src = r#"
describe('math', () => {
  it('adds', () => {
    expect(1 + 1).toBe(2);
    assertEquals(2, 2);
  });

  it.skip('wip test', () => {
    expect(true).toBe(true);
  });

  xit('old test', () => {
    expect(false).toBe(false);
  });
});

test.fixme('flaky', () => {
  expect(1).toBe(1);
});

/* eslint-disable no-console */
export const Badge = ({ label }: { label: string }) => <span>{label}</span>;
"#;

    let sem = extract_src(Lang::Tsx, src, true);
    assert_eq!(sem.syntax_errors.len(), 0);

    let adds = find_sym(&sem, "math::adds");
    assert_eq!(adds.kind, SymbolKind::Test);
    assert!(adds.is_test);
    assert_eq!(adds.assertion_count, 2);

    assert!(
        sem.symbols
            .iter()
            .any(|s| s.qualified_name == "math::wip test" && s.is_test)
    );
    assert_eq!(count_prim(&sem, PrimitiveKind::SkippedTest), 3);
    assert_eq!(count_prim(&sem, PrimitiveKind::LintSuppression), 1);
    assert_eq!(find_sym(&sem, "Badge").visibility, Visibility::Public);
}

#[test]
fn python_symbols_dunder_all_swallows_skips_stubs_and_assertions() {
    let src = r#"
import os
from pathlib import Path, PurePath as PP

__all__ = ["public_fn", "Worker"]

# noqa: E501
def public_fn(x: int) -> int:
    if x < 0:
        raise ValueError("neg")
    return x

def unexported_fn() -> None:
    pass

def _private_fn() -> None:
    try:
        do_work()
    except Exception:
        pass

def commented_swallow() -> None:
    try:
        do_work()
    except Exception:
        # intentional ignore
        pass

def handled_exc() -> None:
    try:
        do_work()
    except ValueError as e:
        log(e)

class Worker:
    def run(self) -> None:
        raise NotImplementedError("later")

@pytest.mark.skip(reason="broken")
def test_skipped() -> None:
    assert 1 == 1

class TestSuite:
    def test_ok(self) -> None:
        assert 2 == 2
        self.assertEqual(3, 3)
        pytest.raises(ValueError)
"#;

    let sem = extract_src(Lang::Python, src, false);
    assert_eq!(sem.syntax_errors.len(), 0);
    assert_eq!(sem.imports.len(), 2);
    assert_eq!(sem.imports[0].source, "os");
    assert_eq!(sem.imports[1].source, "pathlib");
    assert_eq!(sem.imports[1].names, vec!["Path", "PP"]);

    assert_eq!(find_sym(&sem, "public_fn").visibility, Visibility::Public);
    assert_eq!(find_sym(&sem, "public_fn").guard_count, 1);
    assert_eq!(
        find_sym(&sem, "unexported_fn").visibility,
        Visibility::Private
    );
    assert_eq!(
        find_sym(&sem, "_private_fn").visibility,
        Visibility::Private
    );
    assert_eq!(find_sym(&sem, "handled_exc").error_handler_count, 1);

    let run = find_sym(&sem, "Worker::run");
    assert_eq!(run.kind, SymbolKind::Method);
    assert_eq!(run.visibility, Visibility::Public);

    let suite_test = find_sym(&sem, "TestSuite::test_ok");
    assert!(suite_test.is_test);
    assert_eq!(suite_test.kind, SymbolKind::Test);
    assert_eq!(suite_test.assertion_count, 3);

    // Only _private_fn emits EmptyErrorSwallow; commented_swallow has a comment!
    assert_eq!(count_prim(&sem, PrimitiveKind::EmptyErrorSwallow), 1);
    assert_eq!(count_prim(&sem, PrimitiveKind::LintSuppression), 1);
    assert_eq!(count_prim(&sem, PrimitiveKind::SkippedTest), 1);
    assert_eq!(count_prim(&sem, PrimitiveKind::ProdStub), 1);
}

#[test]
fn go_symbols_visibility_guards_errors_swallows_and_tests() {
    let src = r#"package svc

import (
	"fmt"
	t "testing"
)

const MaxRetries = 3

type Server struct {
	addr string
}

type Runner interface {
	Run() error
}

func (s *Server) Start() error {
	if s.addr == "" {
		return fmt.Errorf("missing addr")
	}
	err := listen(s.addr)
	if err != nil {
		return err
	}
	return nil
}

func helper() {
	err := doThing()
	if err != nil {
	}
}

func helperCommented() {
	err := doThing()
	if err != nil {
		// intentional: best effort
	}
}

func helperDiscard() {
	err := doThing()
	_ = err
}

//nolint:errcheck
func stub() {
	panic("not implemented")
}

func TestServer(t *t.T) {
	t.Skip("flaky")
	t.Errorf("boom")
	assert.Equal(t, 1, 1)
}
"#;

    let sem = extract_src(Lang::Go, src, true);
    assert_eq!(sem.syntax_errors.len(), 0);
    assert_eq!(sem.imports.len(), 2);
    assert_eq!(sem.imports[0].source, "fmt");
    assert_eq!(sem.imports[1].names, vec!["t"]);

    assert_eq!(find_sym(&sem, "MaxRetries").kind, SymbolKind::Const);
    assert_eq!(find_sym(&sem, "MaxRetries").visibility, Visibility::Public);
    assert_eq!(find_sym(&sem, "Server").kind, SymbolKind::Struct);
    assert_eq!(find_sym(&sem, "Runner").kind, SymbolKind::Interface);

    let start = find_sym(&sem, "Server::Start");
    assert_eq!(start.kind, SymbolKind::Method);
    assert_eq!(start.visibility, Visibility::Public);
    assert_eq!(start.guard_count, 2);
    assert_eq!(start.error_handler_count, 1);

    assert_eq!(find_sym(&sem, "helper").visibility, Visibility::Internal);

    // helper empty if + helperDiscard `_ = err` = 2; helperCommented MUST NOT emit.
    assert_eq!(count_prim(&sem, PrimitiveKind::EmptyErrorSwallow), 2);
    assert_eq!(count_prim(&sem, PrimitiveKind::LintSuppression), 1);
    assert_eq!(count_prim(&sem, PrimitiveKind::SkippedTest), 1);
    assert_eq!(count_prim(&sem, PrimitiveKind::ProdStub), 1);

    let test_fn = find_sym(&sem, "TestServer");
    assert_eq!(test_fn.kind, SymbolKind::Test);
    assert!(test_fn.is_test);
    assert_eq!(test_fn.assertion_count, 2);
}

#[test]
fn rust_symbols_visibility_cfg_test_scope_guards_and_errors() {
    let src = r#"
#![allow(missing_docs)]
use std::io;

pub struct Config {
    pub port: u16,
}

pub(crate) enum Mode {
    Fast,
    Safe,
}

pub trait Runner {
    fn run(&self);
}

pub type Port = u16;
const DEFAULT_PORT: Port = 8080;

impl Config {
    pub fn load(input: Option<u16>) -> Result<Self, io::Error> {
        let Some(port) = input else {
            return Err(io::Error::other("missing"));
        };
        if port == 0 {
            return Ok(Self { port: DEFAULT_PORT });
        }
        let val = parse_port(port)?;
        let res = fallible(val).map_err(io::Error::other);
        match res {
            Ok(p) => Ok(Self { port: p }),
            Err(e) => Err(e),
        }
    }

    fn swallow_match(res: Result<(), ()>) {
        match res {
            Ok(()) => {}
            Err(_) => {}
        }
    }

    fn swallow_if_let(res: Result<(), ()>) {
        if let Err(_) = res {}
    }

    fn commented_match(res: Result<(), ()>) {
        match res {
            Ok(()) => {}
            Err(_) => {
                // intentional: optional cleanup
            }
        }
    }

    fn stub(&self) {
        todo!("wire later")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_helper() -> i32 {
        unimplemented!()
    }

    #[test]
    fn loads_default() {
        assert_eq!(test_helper(), 0);
        assert!(true);
    }

    #[test]
    #[ignore]
    fn skipped_test() {
        assert_ne!(1, 2);
    }
}
"#;

    let sem = extract_src(Lang::Rust, src, false);
    assert_eq!(sem.syntax_errors.len(), 0);
    assert_eq!(sem.imports.len(), 2); // std::io and super::*

    assert_eq!(find_sym(&sem, "Config").kind, SymbolKind::Struct);
    assert_eq!(find_sym(&sem, "Config").visibility, Visibility::Public);
    assert_eq!(find_sym(&sem, "Mode").visibility, Visibility::Internal);
    assert_eq!(find_sym(&sem, "Runner").kind, SymbolKind::Trait);
    assert_eq!(find_sym(&sem, "Port").kind, SymbolKind::TypeAlias);
    assert_eq!(
        find_sym(&sem, "DEFAULT_PORT").visibility,
        Visibility::Private
    );

    let load = find_sym(&sem, "Config::load");
    assert_eq!(load.kind, SymbolKind::Method);
    assert_eq!(load.visibility, Visibility::Public);
    assert_eq!(load.guard_count, 2); // let-else + if return
    assert!(load.error_handler_count >= 3); // ?, map_err, match Err

    // Everything inside #[cfg(test)] has is_test == true / in_test == true.
    let helper = find_sym(&sem, "test_helper");
    assert!(helper.is_test);
    let loads_default = find_sym(&sem, "loads_default");
    assert!(loads_default.is_test);
    assert_eq!(loads_default.kind, SymbolKind::Test);
    assert_eq!(loads_default.assertion_count, 2);

    // swallow_match + swallow_if_let = 2; commented_match MUST NOT emit.
    assert_eq!(count_prim(&sem, PrimitiveKind::EmptyErrorSwallow), 2);
    assert_eq!(count_prim(&sem, PrimitiveKind::LintSuppression), 1);
    assert_eq!(count_prim(&sem, PrimitiveKind::SkippedTest), 1);

    let stubs: Vec<_> = sem
        .primitives
        .iter()
        .filter(|p| p.kind == PrimitiveKind::ProdStub)
        .collect();
    assert_eq!(stubs.len(), 2);
    assert!(
        stubs
            .iter()
            .any(|p| !p.in_test && p.detail.contains("todo!"))
    );
    assert!(
        stubs
            .iter()
            .any(|p| p.in_test && p.detail.contains("unimplemented!"))
    );
}

#[test]
fn body_hash_deterministic_and_comment_whitespace_invariant() {
    let a = "pub fn add(x: i32, y: i32) -> i32 { x + y }\n";
    let b = "pub fn add(x: i32, y: i32) -> i32 {\n    // comment ignored\n    x   +   y;\n}\n";
    let c = "pub fn add(x: i32, y: i32) -> i32 { x - y }\n";

    let sa = find_sym(&extract_src(Lang::Rust, a, false), "add").clone();
    let sb = find_sym(&extract_src(Lang::Rust, b, false), "add").clone();
    let sc = find_sym(&extract_src(Lang::Rust, c, false), "add").clone();

    assert_eq!(sa.sig_hash, sb.sig_hash);
    assert_eq!(sa.body_hash, sb.body_hash);
    assert_ne!(sa.body_hash, sc.body_hash);
}

#[test]
fn primitive_fingerprint_stable_across_line_shifts() {
    let p1 = extract_src(
        Lang::Python,
        "def f():\n    raise NotImplementedError\n",
        false,
    );
    let p2 = extract_src(
        Lang::Python,
        "\n\n\ndef f():\n    raise NotImplementedError\n",
        false,
    );
    assert_eq!(p1.primitives[0].fingerprint, p2.primitives[0].fingerprint);
    assert_ne!(
        p1.primitives[0].span.start_line,
        p2.primitives[0].span.start_line
    );
}

#[test]
fn localized_syntax_errors_still_extract_valid_siblings() {
    let broken_rs = r#"
pub fn valid_before(x: i32) -> i32 {
    x + 1
}

pub fn broken( {
    let y = ;
}

pub fn valid_after(z: i32) -> i32 {
    z * 2
}
"#;

    let sem = extract_src(Lang::Rust, broken_rs, false);
    assert!(!sem.syntax_errors.is_empty());
    // Errors must be localized, NOT spanning the whole file (lines 1..12).
    assert!(
        sem.syntax_errors
            .iter()
            .all(|e| e.start_line >= 5 && e.end_line <= 9),
        "expected localized error spans, got: {:?}",
        sem.syntax_errors
    );
    assert!(sem.symbols.iter().any(|s| s.name == "valid_before"));
    assert!(sem.symbols.iter().any(|s| s.name == "valid_after"));
}

#[test]
fn tovmek_ignore_directives_parsed_from_comments() {
    let src = r#"
// tovmek-ignore: empty-error-swallow
function a() {
  try { x(); } catch (e) {} // tovmek-ignore: rule_2
}
/* tovmek-ignore: * */
const ignoredString = "tovmek-ignore: fake-not-a-comment";
"#;

    let sem = extract_src(Lang::TypeScript, src, false);
    let rules: Vec<(&str, usize)> = sem
        .ignores
        .iter()
        .map(|i| (i.rule_id.as_str(), i.line))
        .collect();
    assert_eq!(
        rules,
        vec![("empty-error-swallow", 2), ("rule_2", 4), ("*", 6),]
    );
}
