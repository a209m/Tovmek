<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.svg">
    <img alt="tovmek — structural diff analyzer" src="assets/logo-light.svg" width="320">
  </picture>
</p>

Fast, zero-LLM, deterministic local CLI and TUI that groups large (especially AI-generated) git diffs by risk and catches diff-delta regressions linters miss.

Runs locally against `git`. No API keys, no network calls, no AST indexing daemon.

## Output

Captured from `target/release/tovmek.exe --repo <demo> --timings --no-color` on a 5-file TypeScript diff (Windows 11, warm cache):

```text
tovmek [worktree] 5 files (+18 -13, meaningful 3 / mechanical 2) | 5 alerts, 5 medium, 0 info

High-Risk Alerts
  HIGH [lint-suppression-added] src/auth/session.ts:1 — Lint or type suppression added
       // @ts-ignore
  HIGH [empty-error-swallow] src/auth/session.ts:5 — Empty error swallow introduced in production code
       empty catch clause
  HIGH [prod-stub-added] src/auth/session.ts:10 — Production stub/placeholder added
       throw new Error("not implemented");
  HIGH [deleted-test-assertions] tests/session.test.ts:4 — Test `rejects empty token` dropped all assertions (1 -> 0)
       1 -> 0 assertions
  HIGH [skipped-test-added] tests/session.test.ts:8 — Skipped test added
       test.skip

Review Signals
  MED  [sensitive-surface-touched] src/auth/config.ts — Sensitive surface touched (auth)
  MED  [sensitive-surface-touched] src/auth/session.ts — Sensitive surface touched (auth)
  MED  [error-handling-weakened] src/auth/session.ts:2 — Error handling weakened in `verifySession` (1 -> 0)
       1 -> 0 error handlers
  MED  [guard-clause-removed] src/auth/session.ts:2 — Guard clause removed in `verifySession` (1 -> 0)
       1 -> 0 guard clauses
  MED  [public-api-changed] src/auth/session.ts:2 — Public signature changed for `verifySession`
       async function verifySession(token: string): Promise<boolean> -> async function verifySession(token: string, strict = true): Promise<boolean>

Review Queue
  • High Risk — 5 alerts
      src/auth/session.ts
      tests/session.test.ts
  • src/auth/config.ts
      src/auth/config.ts
  · Mechanical Noise (2 collapsed) [docs, lockfile]
timings: ingest_ms=81.78 diff_ms=0.58 parse_ms=1.00 analyze_ms=0.14 total_ms=83.51
```

`ingest_ms` is the `git` subprocess spawn on Windows; diff + tree-sitter parse + delta analysis finished in **1.72 ms**.

## Verified Benchmarks & Precision

Measured locally on **Microsoft Windows 11 Home / Intel Core Ultra 9 285H** (`target\release\tovmek.exe`, stripped `opt-level = "z"` + fat LTO):

| Metric | Measured Value |
| --- | --- |
| Stripped release binary size | **18.15 MB** (`19,036,672` bytes — 10 tree-sitter grammars across 9 language families + `ratatui` TUI) |
| Cold `--help` startup | **12.78 ms** (median of 5 runs via `bench_spike`) |
| 50-file / 5,000-LOC mixed diff (`bench_spike`) | **183.05 ms** wall (**32.16 ms** parse, **15.14 ms** analysis, **21.28 MB** peak RSS) |
| Real-world precision audit | **100% precision (7 TP, 0 FP)** across 96 real commits (`ripgrep`, `zod`, `fastapi`, `cobra`) |

### Per-Language Benchmark

Methodology: Windows 11 Home, Intel Core Ultra 9 285H, `target\release\tovmek.exe` (`18.15 MB`), 50 files / ~5,000 LOC per language (40 prod + 10 test files with imports, guards, error handlers, and assertions), median of 5 warm runs (1 warmup discarded).

| Language | LOC | `total_ms` | `ingest_ms` | `diff_ms` | `parse_ms` | `analyze_ms` | `peak_rss_mb` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| TypeScript / TSX / JS | 5,009 | 135.20 | 110.32 | 1.24 | 19.03 | 4.59 | 14.07 |
| Python | 5,009 | 143.67 | 119.20 | 1.65 | 18.50 | 3.81 | 13.44 |
| Go | 5,060 | 147.07 | 120.54 | 1.51 | 23.36 | 3.82 | 14.90 |
| Rust | 4,999 | 149.85 | 118.57 | 1.59 | 23.99 | 5.02 | 15.75 |
| PHP | 5,119 | 157.06 | 128.05 | 1.58 | 22.06 | 5.96 | 18.04 |
| Java | 5,109 | 142.77 | 118.63 | 1.49 | 18.55 | 5.46 | 16.10 |
| C# | 5,160 | 140.20 | 111.16 | 1.40 | 22.13 | 5.07 | 17.03 |
| Ruby | 5,069 | 145.85 | 119.38 | 1.60 | 19.89 | 5.43 | 15.55 |
| C | 4,970 | 99.39 | 83.86 | 1.16 | 11.34 | 3.57 | 13.91 |
| C++ | 5,130 | 156.80 | 129.22 | 1.44 | 21.78 | 4.48 | 16.03 |

*Most of `total_ms` on Windows is the `git.exe` subprocess (`ingest_ms`); `diff_ms + parse_ms + analyze_ms` completes in **16–30 ms** across every language.*

Perf and binary-size budgets are enforced in CI via `cargo run --release --example bench_spike -- --check-budgets`.

## Why `tovmek`?

| Tool | Strength | What it misses |
| --- | --- | --- |
| `git diff` / `delta` | Accurate line rendering | No risk grouping, no noise collapsing, treats lockfiles and deleted assertions alike |
| `lazygit` | Fast git staging/rebasing UI | Flat file list; does not parse AST deltas or flag weakened error handling |
| `eslint` / `ruff` / `clippy` | Deep single-snapshot static analysis | Do not compare before/after: miss dropped assertions, removed guard clauses, weakened error handlers |
| Cloud AI PR reviewers | Narrative summaries | Slow, nondeterministic, billed per token, leak diffs off-machine |

## Install

### Quick Install (macOS / Linux / Windows)

```sh
cargo install --git https://github.com/a209m/tovmek --locked
```

Requires Rust 1.90+ and a C compiler (for tree-sitter grammars). Or install from a local clone:

```sh
git clone https://github.com/a209m/tovmek && cd tovmek && cargo install --path . --locked
```

### Pre-built binaries (coming soon)

Once tagged releases are published, pre-built archives (`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-gnu`, `aarch64-apple-darwin`, `x86_64-apple-darwin`, `x86_64-pc-windows-msvc`) + `SHA256SUMS.txt` will be available on [GitHub Releases](https://github.com/a209m/tovmek/releases) and via `cargo binstall tovmek`.

### Homebrew (macOS / Linux — coming soon)

Formula template (tap not yet published): [`packaging/homebrew/tovmek.rb.tmpl`](packaging/homebrew/tovmek.rb.tmpl).

```sh
# Coming soon once a209m/homebrew-tap is published:
brew install a209m/tap/tovmek
```

### Scoop (Windows — coming soon)

Manifest template (bucket not yet published): [`packaging/scoop/tovmek.json.tmpl`](packaging/scoop/tovmek.json.tmpl).

```powershell
# Coming soon once a209m/scoop-tovmek is published:
scoop bucket add tovmek https://github.com/a209m/scoop-tovmek
scoop install tovmek
```

### pre-commit hook

Add to `.pre-commit-config.yaml` (requires `tovmek` on `PATH`):

```yaml
repos:
  - repo: https://github.com/a209m/tovmek
    rev: main
    hooks:
      - id: tovmek-check
```

Hook definition runs `tovmek check --staged --fail-on high`.

## Usage

```sh
tovmek                          # analyze working tree vs HEAD
tovmek --staged                 # analyze staged changes (index vs HEAD)
tovmek main..HEAD               # analyze revision range
tovmek check --fail-on high     # CI/hook gate (exit 1 on high alerts, 2 on errors)
tovmek check --fail-on medium   # stricter gate (high alerts or medium signals)
tovmek --format json            # machine-readable JSON (schema_version: 1)
tovmek --format md              # Markdown summary for PR descriptions
tovmek --format prompt          # compact fix-list ready to paste back into an AI agent
tovmek --timings                # print per-stage timings
tovmek tui                      # launch interactive TUI reviewer (also: tovmek -i)
```

Additional flags: `--repo <PATH>`, `--config <PATH>`, `--no-color`. Respects `NO_COLOR`.

### TUI Keybindings

| Key | Action |
| --- | --- |
| `j` / `k` (or arrows) | Move cursor / scroll diff |
| `PageUp` / `PageDown` | Scroll 15 rows |
| `g` / `G` (or `Home` / `End`) | Jump to top / bottom |
| `Tab` (or `h` / `l`) | Switch Queue / Diff pane |
| `n` / `N` | Next / previous finding across files |
| `]` / `[` | Next / previous hunk in Diff pane (or finding otherwise) |
| `Enter` / `c` | Expand or collapse group (`Enter` opens diff) |
| `Space` | Toggle reviewed and advance |
| `f` | Cycle filter: All / Findings / Unreviewed |
| `s` | Stage hunk (Diff) or file (Queue) |
| `x` | Discard hunk in worktree (confirmation modal) |
| `e` | Open `file:line` in `$VISUAL` / `$EDITOR` |
| `y` | Copy focused file findings + source context to clipboard |
| `r` | Reload diff |
| `?` | Toggle help modal |
| `q` / `Ctrl+C` | Quit |

## Rules Reference

`tovmek` emits 14 rules: **7 High Alerts** (exit 1 with `--fail-on high`) and **7 Review Signals** (5 Medium, 2 Info). AST rules compare old vs new parse trees and only fire on regressions introduced by the diff.

### High Alerts (7)

| Rule ID | Tier | What it catches |
| --- | --- | --- |
| `merge-conflict-marker` | Tier 0 | Added `<<<<<<<`, `>>>>>>>`, or paired `=======` conflict markers |
| `verified-secret` | Tier 0 | High-confidence token/key patterns added outside test files (redacted in output) |
| `deleted-test-assertions` | Tier 1 | Test case lost assertions or was removed with assertions present |
| `skipped-test-added` | Tier 1 | Newly introduced skipped/ignored test directive (e.g. `test.skip`, `@pytest.mark.skip`, `t.Skip`, `#[ignore]`) |
| `empty-error-swallow` | Tier 1 | Empty `catch`/`except`/error handler added in production code |
| `lint-suppression-added` | Tier 1 | New lint/type suppression (`@ts-ignore`, `eslint-disable`, `noqa`, `nolint`, `#[allow(...)]`); downgraded to Medium signal in test code |
| `prod-stub-added` | Tier 1 | Placeholder/stub added in production code (`not implemented`, `todo!`, etc.) |

### Review Signals (7)

| Rule ID | Severity | Tier | What it catches |
| --- | --- | --- | --- |
| `public-api-changed` | Medium | Tier 1 | Exported/public symbol signature changed or removed |
| `error-handling-weakened` | Medium | Tier 1 | Error handler count decreased inside a modified production symbol |
| `guard-clause-removed` | Medium | Tier 1 | Early-return / guard clause count decreased inside a modified production symbol |
| `test-assertion-weakened` | Medium | Tier 1 | Test replaced a value assertion with a weaker or tautological check (e.g. `toBeDefined`, `toBeTruthy`, `not.toBeNull`, `assert True`) |
| `sensitive-surface-touched` | Medium | Tier 0 | Touched migration, CI workflow, dependency manifest, `.env*`, auth/security/permission/rbac/crypto path, or custom `[paths].sensitive` glob |
| `scope-outlier` | Info | Tier 0 | Isolated production file in a separate top-level or monorepo scope directory (`apps/*`, `packages/*`, `services/*`, etc.) from the main change cluster |
| `syntax-error` | Info | Tier 1 | New tree-sitter syntax error span (local structural checks skipped for that span) |

### Inline Suppression

Suppress a finding on the same line or the immediately preceding line (or line 1 for file-level findings):

```ts
// tovmek-ignore: empty-error-swallow
try { cleanup(); } catch {}
```

Use `tovmek-ignore: *` to suppress all rules on that target line.

### Configuration (`.tovmek.toml`)

Loaded from `<repo_root>/.tovmek.toml` by default, or via `--config <PATH>`.

```toml
[rules]
disable = ["scope-outlier", "public-api-changed"]
fail_on = "high" # used by `tovmek check`: "none" | "high" | "medium"

[paths]
ignore = ["vendor/**", "generated/**/*.pb.go"]
sensitive = ["payments/**", "infra/terraform/**"]
```

## Supported Languages

- **Tier 0 (universal — all files):** conflict markers, secret scanning, sensitive path detection, and mechanical noise collapsing (lockfiles, generated files, docs, binaries, submodules, symlinks).
- **Tier 1 (tree-sitter AST delta + risk primitives):**
  - TypeScript / TSX / JavaScript: `.ts`, `.mts`, `.cts`, `.tsx`, `.js`, `.jsx`, `.mjs`, `.cjs`
  - Python: `.py`, `.pyi`
  - Go: `.go`
  - Rust: `.rs`
  - PHP: `.php`
  - Java: `.java`
  - C#: `.cs`
  - Ruby: `.rb`
  - C / C++: `.c`, `.h`, `.cpp`, `.cc`, `.cxx`, `.hpp`, `.hh`

Files that are oversized, minified, binary, generated, lockfiles, or unsupported skip AST parsing and still appear in the diff summary.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
