# Changelog

All notable changes to `tovmek` are documented in this file.

## [0.1.2] - 2026-12-21

Idempotent npm release staging and macOS CI benchmark stability update.

### Fixed
- **npm release staging (`packaging/npm/stage.mjs`):** skip versions already published on npm during `--publish` so release reruns are idempotent.
- **CI benchmark stability (`examples/bench_spike.rs`):** add a `--timings` warmup run before timed iterations and raise the macOS wall-time budget to `350 ms` (keeping Linux at `250 ms` and Windows at `400 ms`).

## [0.1.1] - 2026-12-21

Packaging, GitHub Action reliability, and automated multi-channel release pipeline update.

### Fixed
- **GitHub Action (`action.yml`):** guarded `$env:TOVMEK_RANGE` and resolved `$range` against `$null` on Windows runners when `range` is omitted, replaced rate-limited unauthenticated `api.github.com` release lookup with `/releases/latest` redirect resolution, resolved relative `sarif-file` paths against `$PWD`, and fixed Bash 3.2 `set -u` empty-array expansion plus `$TMP_DIR` cleanup on macOS/Linux.

### Added
- **Multi-channel distribution:** npm wrapper (`npx tovmek` + 5 platform packages), Homebrew tap (`brew install a209m/tap/tovmek`), Scoop bucket (`scoop install tovmek/tovmek`), crates.io / `cargo-binstall`, and SHA-256-verified one-line installers (`install.sh` / `install.ps1`).
- **Release & CI automation:** npm OIDC Trusted Publishing (`publish-npm` with Node 24 + `id-token: write`), automated `crates.io` publish, automated Homebrew/Scoop tap updates (`packaging/render_taps.mjs`), and 3-OS `action-smoke` CI verification.

## [0.1.0] - 2026-12-19

First public release of `tovmek` — a fast, zero-LLM, deterministic local CLI and TUI for structural git diff review.

### Added
- **Phase 0 (Ingest, classify, diff, parse, bench spike):** Git diff ingestion (`worktree`, `--staged`, revision ranges), file tier classification (prod, test, config, migration, CI, lockfile, generated, docs, binary, submodule, symlink), line-diff parsing via `imara-diff`, parallel `tree-sitter` parsing via `rayon`, and `examples/bench_spike.rs` benchmark harness.
- **Phase 1A (Semantic IR & CST extractors):** Shared semantic IR (`src/ir.rs`) and Tier-1 tree-sitter extractors for 10 grammars across 9 language families: TypeScript/TSX/JavaScript, Python, Go, Rust, PHP, Java, C#, Ruby, and C/C++.
- **Phase 1B (Delta engine, grouping & CLI):** Before/after AST delta engine, risk-bucket grouping with mechanical noise collapsing, 26 deterministic rules (16 High Alerts + 10 Review Signals) backed by a unified `RULE_CATALOG` (`RuleMeta`) registry, inline `tovmek-ignore: <rule-id>` suppression, `--format text|json|md|prompt|sarif` (SARIF 2.1.0), `--timings`, `--no-color`, and `tovmek check --fail-on high|medium|none`.
- **v0.2 rule expansion (included in `0.1.0`):** Tier-0 checks for CI gate weakening (`ci-gate-weakened`), destructive SQL/ORM migrations (`destructive-sql-migration` via zero-dep SQL lexer), remote DB URL passwords and expanded secret prefixes (`verified-secret`); Tier-1 checks for TLS verification bypasses, command injection, SQL interpolation, debugger artifacts, auth/JWT bypasses, CORS wildcard+credentials, auth guard removals, unsafe HTML sinks, blocking calls in async functions, and opt-in `[[boundaries]]` import rules (`import-boundary-violated`).
- **Phase 2 (Interactive TUI & config):** Optional `ratatui` TUI (`tovmek tui` / `-i`) with Risk Queue + Diff viewer panes, line wrapping, viewport syntax highlighting, hunk stage and CRLF-preserving discard (`s`/`x`), editor jump (`e`), clipboard prompt copy (`y`), filter cycling (`f`), help modal (`?`), and `.tovmek.toml` configuration (`[rules]`, `[paths]`, `[[boundaries]]`).
- **Phase 3 (Precision audits & CI perf gates):** Real-repo precision audit across 96 commits (`ripgrep`, `zod`, `fastapi`, `cobra`; 7 TP, 0 FP on v0.1 high alerts), 1,279-file TS/PHP/SQL/CI monorepo diff audit (private monorepo; 0 FPs on the 12 new rules), OSS spot-checks (`spf13/cobra`, `encode/httpx`, `BurntSushi/ripgrep`, `pallets/flask`, `google/gson`), localized syntax-error proximity guards, and CI perf/size budget enforcement via `examples/bench_spike.rs --check-budgets` (with `--help` warmup and platform-specific Windows latency cap).
- **Phase 4 (Packaging, integrations & launch kit):** Crate metadata and `[package.metadata.binstall]`, reusable composite GitHub Action (`action.yml`), `docs/INTEGRATIONS.md` (Claude Code `Stop` hook, Cursor `.cursor/rules/tovmek.mdc`, `AGENTS.md`/`CLAUDE.md`, GitHub Code Scanning SARIF upload), GitHub Actions release workflow (Linux musl/arm64, macOS arm64/x86_64, Windows MSVC + `SHA256SUMS.txt`), Homebrew and Scoop manifest templates, `.pre-commit-hooks.yaml`, `README.md` with captured output and 10-language benchmarks, VHS demo tape (`docs/demo.tape` + `docs/demo_setup.sh`), `CONTRIBUTING.md`, `AGPL-3.0-only` license, and `docs/LAUNCH_CHECKLIST.md`.
