# Changelog

All notable changes to `tovmek` are documented in this file.

## [0.1.0] - 2026-12-19

First public release of `tovmek` — a fast, zero-LLM, deterministic local CLI and TUI for structural git diff review.

### Added
- **Phase 0 (Ingest, classify, diff, parse, bench spike):** Git diff ingestion (`worktree`, `--staged`, revision ranges), file tier classification (prod, test, config, migration, CI, lockfile, generated, docs, binary, submodule, symlink), line-diff parsing via `imara-diff`, parallel `tree-sitter` parsing via `rayon`, and `examples/bench_spike.rs` benchmark harness.
- **Phase 1A (Semantic IR & CST extractors):** Shared semantic IR (`src/ir.rs`) and Tier-1 extractors for TypeScript/TSX/JavaScript, Python, Go, and Rust.
- **Phase 1B (Delta engine, grouping & v0.1 CLI):** Before/after AST delta engine, risk-bucket grouping with mechanical noise collapsing, 13 rules (7 High Alerts + 6 Review Signals), inline `tovmek-ignore: <rule-id>` suppression, `--format text|json|md|prompt`, `--timings`, `--no-color`, and `check --fail-on high|medium|none`.
- **Phase 2 (Interactive TUI & config):** `ratatui` TUI (`tovmek tui` / `-i`) with Risk Queue + Diff viewer panes, viewport syntax highlighting, hunk stage/discard (`s`/`x`), editor jump (`e`), clipboard prompt copy (`y`), filter cycling (`f`), help modal (`?`), and `.tovmek.toml` configuration (`[rules]` and `[paths]`).
- **Phase 3 (Precision audit & CI perf gates):** Empirical precision corpus across 96 real commits (`ripgrep`, `zod`, `fastapi`, `cobra`) reaching 100% precision (7 TP, 0 FP), edge-case hardening (test lint suppressions downgraded to Medium signal, non-error syntax-span isolation, stress tests), and CI perf/size budget enforcement via `bench_spike --check-budgets`.
- **Phase 4 (Packaging, docs & launch kit):** Crate metadata and `[package.metadata.binstall]`, GitHub Actions release workflow (Linux musl/arm64, macOS arm64/x86_64, Windows MSVC + `SHA256SUMS.txt`), Homebrew and Scoop manifest templates, `.pre-commit-hooks.yaml`, `README.md` with captured output and measured benchmarks, VHS demo tape (`docs/demo.tape` + `docs/demo_setup.sh`), `CONTRIBUTING.md`, and `docs/LAUNCH_CHECKLIST.md`.
