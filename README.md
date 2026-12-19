<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.svg">
    <img alt="tovmek" src="assets/logo-light.svg" width="320">
  </picture>
</p>

`tovmek` is a local CLI and TUI for reviewing large git diffs, especially the 20-file branches coding agents leave behind. It parses both sides of a diff with tree-sitter, collapses mechanical noise like lockfiles and docs, and flags regressions that single-file linters miss: deleted test assertions, newly skipped tests, empty catch blocks, removed guard clauses, added lint suppressions, and production stubs.

Everything runs offline against your local `git` repo. There is no LLM, no background daemon, and no network call.

## Example output

Run on a 5-file TypeScript diff (`target/release/tovmek.exe --repo <demo> --timings --no-color`, Windows 11, warm cache):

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

Almost all of that time (`81.78 ms`) is spawning `git` on Windows. Diffing, tree-sitter parsing, and delta analysis took `1.72 ms`.

## Install

Install from GitHub with Cargo (requires Rust 1.90+ and a C compiler for the tree-sitter grammars):

```sh
cargo install --git https://github.com/a209m/tovmek --locked
```

Or from a local clone:

```sh
git clone https://github.com/a209m/tovmek && cd tovmek && cargo install --path . --locked
```

Pre-built GitHub Release binaries (`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-gnu`, `aarch64-apple-darwin`, `x86_64-apple-darwin`, `x86_64-pc-windows-msvc` + `SHA256SUMS.txt`), `cargo binstall tovmek`, Homebrew (`packaging/homebrew/tovmek.rb.tmpl`), and Scoop (`packaging/scoop/tovmek.json.tmpl`) are not live yet. They will be enabled once tagged releases and the tap repos (`a209m/homebrew-tap`, `a209m/scoop-tovmek`) are published.

### pre-commit hook

If `tovmek` is on your `PATH`, add this to `.pre-commit-config.yaml` to run `tovmek check --staged --fail-on high` before commits:

```yaml
repos:
  - repo: https://github.com/a209m/tovmek
    rev: main
    hooks:
      - id: tovmek-check
```

## Usage

```sh
tovmek                          # working tree vs HEAD
tovmek --staged                 # staged changes (index vs HEAD)
tovmek main..HEAD               # any git revision range
tovmek check --fail-on high     # CI/hook gate (exit 1 on high alerts, 2 on errors)
tovmek check --fail-on medium   # fail on high alerts or medium signals
tovmek --format json            # JSON output (schema_version: 1)
tovmek --format md              # Markdown summary for PR descriptions
tovmek --format prompt          # compact fix list to paste back into an agent
tovmek --timings                # print per-stage timings
tovmek tui                      # interactive TUI reviewer (shorthand: tovmek -i)
```

Other flags: `--repo <PATH>`, `--config <PATH>`, `--no-color` (also respects `NO_COLOR`), `--fail-on none|high|medium`, `-h`/`--help`, `-V`/`--version`.

### TUI keys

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
| `x` | Discard hunk in worktree (asks for confirmation) |
| `e` | Open `file:line` in `$VISUAL` / `$EDITOR` |
| `y` | Copy focused file findings and ±5 lines of source context to clipboard |
| `r` | Reload diff |
| `?` | Toggle help modal |
| `q` / `Ctrl+C` | Quit |

## Rules

`tovmek` has 14 rules: 7 high-severity alerts (exit 1 under `tovmek check --fail-on high`) and 7 review signals (5 medium, 2 info). AST rules compare the old and new parse trees, so pre-existing bad code that you did not touch does not trigger alerts. Moving a function across files also suppresses false alerts on its existing body.

### High alerts (7)

| Rule ID | Tier | What it checks |
| --- | --- | --- |
| `merge-conflict-marker` | Tier 0 | Added `<<<<<<<`, `>>>>>>>`, or paired `=======` markers |
| `verified-secret` | Tier 0 | Known token/key formats added outside test, generated, or lockfile scopes (redacted in output) |
| `deleted-test-assertions` | Tier 1 | Test case lost assertions or was removed with assertions present |
| `skipped-test-added` | Tier 1 | New skip/ignore directive (`test.skip`, `@pytest.mark.skip`, `t.Skip`, `#[ignore]`, `@Disabled`, `[Fact(Skip=…)]`, `xit`, `DISABLED_`) |
| `empty-error-swallow` | Tier 1 | Uncommented empty `catch`/`except`/`rescue`/error arm added in production code |
| `lint-suppression-added` | Tier 1 | New lint or type suppression anchored at directive start (`@ts-ignore`, `eslint-disable`, `noqa`, `nolint`, `#[allow(...)]`, `@SuppressWarnings`, `#pragma warning disable`, `rubocop:disable`, etc.); downgraded to Medium in test code |
| `prod-stub-added` | Tier 1 | Stub or placeholder added in production code (`todo!`, `NotImplementedError`, `throw new Error("not implemented")`, etc.) |

### Review signals (7)

| Rule ID | Severity | Tier | What it checks |
| --- | --- | --- | --- |
| `public-api-changed` | Medium | Tier 1 | Exported/public symbol signature changed or removed (ignores pure whitespace and trailing-comma formatting) |
| `error-handling-weakened` | Medium | Tier 1 | Error handler count dropped inside a modified production symbol |
| `guard-clause-removed` | Medium | Tier 1 | Early-return or throw guard count dropped inside a modified production symbol (including statically falsy guards like `if (false && …)`) |
| `test-assertion-weakened` | Medium | Tier 1 | Test replaced a value assertion with a weaker or tautological check (`toBeDefined`, `toBeTruthy`, `not.toBeNull`, `not.toBeUndefined`, `assert True`, `assert!(true)`, etc.) |
| `sensitive-surface-touched` | Medium | Tier 0 | Touched migration, CI workflow, dependency manifest, `.env*`, auth/security/permission/rbac/crypto path, or custom `[paths].sensitive` glob |
| `scope-outlier` | Info | Tier 0 | Isolated production file in a separate top-level or monorepo scope directory (`apps/*`, `packages/*`, `services/*`, etc.) from the main cluster |
| `syntax-error` | Info | Tier 1 | New tree-sitter syntax error span (structural delta rules are skipped only near that span) |

### Ignoring a finding

Put `tovmek-ignore: <rule-id>` on the same line or the line directly above (or line 1 for file-level findings):

```ts
// tovmek-ignore: empty-error-swallow
try { cleanup(); } catch {}
```

`tovmek-ignore: *` suppresses every rule on that target line.

### Configuration

`tovmek` reads `<repo_root>/.tovmek.toml` by default (override with `--config <PATH>`):

```toml
[rules]
disable = ["scope-outlier", "public-api-changed"]
fail_on = "high" # used by `tovmek check`: "none" | "high" | "medium"

[paths]
ignore = ["vendor/**", "generated/**/*.pb.go"]
sensitive = ["payments/**", "infra/terraform/**"]
```

## Supported languages

Tier 0 runs on every file in a repo: conflict markers, secret scanning, sensitive-path checks, and collapsing lockfiles, docs, generated files, binaries, submodules, and symlinks.

Tier 1 runs tree-sitter AST extraction on 9 language families (10 grammars):

- TypeScript / TSX / JavaScript (`.ts`, `.mts`, `.cts`, `.tsx`, `.js`, `.jsx`, `.mjs`, `.cjs`)
- Python (`.py`, `.pyi`)
- Go (`.go`)
- Rust (`.rs`)
- PHP (`.php`)
- Java (`.java`)
- C# (`.cs`)
- Ruby (`.rb`)
- C / C++ (`.c`, `.h`, `.cpp`, `.cc`, `.cxx`, `.hpp`, `.hh`; `.h` headers with C++ syntax route to the C++ parser)

Oversized (>512 KB), minified, binary, generated, and lockfile inputs skip AST parsing and still show up in the diff summary.

## Benchmarks & precision

Measured on Windows 11 Home / Intel Core Ultra 9 285H using the stripped release binary (`opt-level = "z"`, fat LTO):

| Metric | Measured |
| --- | --- |
| Stripped release binary | `18.15 MB` (`19,036,672` bytes, 10 grammars + `ratatui` TUI) |
| Cold `--help` startup | `12.78 ms` (median of 5 runs via `bench_spike`) |
| 50-file / 5,000-LOC mixed diff (`bench_spike`) | `183.05 ms` wall (`32.16 ms` parse, `15.14 ms` analysis, `21.28 MB` peak RSS) |
| Audit corpus (96 real commits across `ripgrep`, `zod`, `fastapi`, `cobra`) | `7 TP / 0 FP` on high alerts |
| Real monorepo smoke test (90-file TS/PHP diff) | `0` high alerts |

Per-language timings on 50 files / ~5,000 LOC each (40 prod + 10 test files with imports, guards, error handlers, and assertions; median of 5 warm runs after 1 warmup):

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

On Windows, `ingest_ms` is mostly `git.exe` spawn time. The actual work (`diff_ms + parse_ms + analyze_ms`) runs in `16–30 ms` across all 10 languages. CI checks perf and binary-size budgets with `cargo run --release --example bench_spike -- --check-budgets`.

## Limitations

`tovmek` parses syntax trees without a type checker or whole-repo indexer, which keeps startup fast and zero-config, with a few deliberate tradeoffs:

- A brand-new Go `_ = someCall()` without a prior `if err != nil` is not flagged. Without type info, it is impossible to tell error-returning calls from `fmt.Println` or `io.Copy` without drowning you in false positives.
- Rust `pub struct` field and `pub enum` variant edits show up as behavioral changes rather than `public-api-changed`, to avoid noisy multi-hundred-line struct signatures. Visibility, header, `pub const`, `pub type`, and `pub trait` changes still fire `public-api-changed`.
- Helper assertion resolution works within the same test file. Moving assertions into an imported helper in another file is not tracked across files.
- Guard-clause checks only detect removed guards and statically falsy conditions (`if (false && …)`). Runtime-dependent inversions like `if (flag && !isAdmin)` require symbolic analysis and are intentionally left alone.
- Heavy C/C++ macro usage (like `class API_EXPORT Foo`) can produce localized tree-sitter `syntax-error` spans; structural checks back off locally around those spans instead of guessing.

## License

Licensed under [AGPL-3.0](LICENSE) (Copyright (c) 2026 `a209m`). Commercial licensing inquiries can be sent to `a209m` on GitHub.
