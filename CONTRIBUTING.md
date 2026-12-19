# Contributing

Thanks for contributing to `tovmek`. Keep changes minimal, deterministic, and backed by tests.

## Local Setup

Requirements:
- Rust stable (MSRV `1.90`, edition `2024`)
- A C compiler toolchain for `tree-sitter` grammars (e.g. `cc` on Unix, MSVC or MinGW-w64 on Windows)
- `git`

On Windows with MinGW-w64:

```powershell
$env:PATH = "C:\msys64\mingw64\bin;" + $env:PATH
cargo +stable-x86_64-pc-windows-gnu fmt -- --check
cargo +stable-x86_64-pc-windows-gnu clippy --all-targets -- -D warnings
cargo +stable-x86_64-pc-windows-gnu test
```

On Linux / macOS:

```sh
cargo fmt -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## Snapshot Tests

Report formatting snapshots live in `tests/snapshots/` and use [`insta`](https://insta.rs/).

```sh
cargo test
# Review snapshot diffs if formatting output changed intentionally:
cargo insta review
```

## Performance & Size Budgets

`examples/bench_spike.rs` builds a synthetic 50-file / 5,000-LOC mixed-language diff repo, times the release binary, checks peak RSS, and enforces CI budgets:

```sh
cargo build --release
cargo run --release --example bench_spike -- --check-budgets
```

## Adding a Tier-1 Language Adapter

1. Add the `tree-sitter-<lang>` crate in `Cargo.toml`.
2. Add the enum variant, file extensions, and `ts_language()` arm in `src/parse.rs`.
3. Create `src/lang/<lang>.rs` implementing `extract(bytes, tree, file_is_test, &mut FileSemantics)` using the shared helpers in `src/lang/mod.rs` (`node_span`, `extract_signature`, `make_primitive`, `is_stub_message`).
4. Wire the module and match arm in `src/lang/mod.rs`.
5. Add focused tests covering symbols, assertions, guards, error handlers, skipped tests, lint suppressions, empty error swallows, and prod stubs (see `tests/phase1a_extract.rs` and `tests/phase3_precision_corpus.rs`).
6. Re-run `fmt`, `clippy`, `test`, and `bench_spike --check-budgets`. Keep binary size and analysis timing within CI budgets.
