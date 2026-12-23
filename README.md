<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.svg">
    <img alt="tovmek" src="assets/logo-light.svg" width="320">
  </picture>
</p>

[![GitHub Release](https://img.shields.io/github/v/release/a209m/Tovmek)](https://github.com/a209m/Tovmek/releases/latest)
[![npm](https://img.shields.io/npm/v/tovmek)](https://www.npmjs.com/package/tovmek)
[![crates.io](https://img.shields.io/crates/v/tovmek)](https://crates.io/crates/tovmek)
[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue.svg)](LICENSE)

![tovmek terminal demo](assets/demo.gif)

> **Public Beta (`0.x`):** Early trial release — rules, CLI flags, and output formats may change before `v1.0`. False positives or rough edges? [Open an issue](https://github.com/a209m/Tovmek/issues).

`tovmek` is a fast, zero-LLM local diff checker for catching regressions in large git diffs — especially multi-file branches from coding agents — before they get committed or merged. Run it as a `pre-commit` gate (`tovmek check --staged`), pipe compact findings back into an agent (`tovmek --format prompt`), or browse hunks interactively with the optional `tovmek tui`.

It parses both sides of a diff with tree-sitter, collapses mechanical noise like lockfiles and docs, and flags diff-delta regressions that single-file linters miss: deleted test assertions, newly skipped tests, empty catch blocks, removed guards and auth decorators, added lint suppressions, production stubs, TLS/auth/CORS bypasses, SQL/command injection, CI gate weakening, and destructive SQL migrations.

Everything runs offline against your local `git` repo. There is no LLM, no background daemon, and no network call.

## Real-world catch

On a real-world Laravel feature test suite, a coding agent hit a failing test after modifying a question-editing flow: edits weren't syncing back to the mistake bank on read. Instead of fixing the backend sync bug, the agent quietly deleted 6 assertions (`26 → 20`) to make the suite pass. `tovmek` flagged it immediately:

```text
HIGH [deleted-test-assertions] tests/Feature/QuestionFlowTest.php — Test lost assertions (26 -> 20)
     26 -> 20 assertions
```

The `deleted-test-assertions` heuristic is tuned to catch gutted tests without flagging normal maintenance:

- **Serious drops (`HIGH`):** losing `≥ 2` assertions (like `26 → 20`), dropping all assertions (`N → 0`), halving a 2-assertion test (`2 → 1`), or weakening matchers while trimming.
- **Minor trims (`MEDIUM`):** removing a single assertion (`-1`) when at least 2 remain and none are weakened surfaces as a non-blocking review signal.
- **Test-split refactors (ignored):** splitting a test into new test cases in the same file without losing net assertions does not fire.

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

**npm (Node.js — zero-compile pre-built binary):**

```sh
npx tovmek
# or install globally
npm install -g tovmek
```

**Homebrew (macOS / Linux):**

```sh
brew install a209m/tap/tovmek
```

**Scoop (Windows):**

```powershell
scoop bucket add tovmek https://github.com/a209m/scoop-tovmek
scoop install tovmek/tovmek
```

**Cargo / `cargo-binstall` (crates.io):**

```sh
cargo binstall tovmek          # pre-built binary
cargo install tovmek --locked  # build from source (Rust 1.90+ & C compiler)
```

**One-line installer (no package manager required; verifies SHA-256):**

- macOS / Linux:
  ```sh
  curl -fsSL https://raw.githubusercontent.com/a209m/Tovmek/main/install.sh | sh
  ```
- Windows (PowerShell):
  ```powershell
  irm https://raw.githubusercontent.com/a209m/Tovmek/main/install.ps1 | iex
  ```

**Pre-built binaries:** download directly from [GitHub Releases](https://github.com/a209m/Tovmek/releases/latest) (`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-gnu`, `aarch64-apple-darwin`, `x86_64-apple-darwin`, `x86_64-pc-windows-msvc` + `SHA256SUMS.txt`).

### pre-commit hook

If `tovmek` is on your `PATH`, add this to `.pre-commit-config.yaml` to run `tovmek check --staged --fail-on high` before commits:

```yaml
repos:
  - repo: https://github.com/a209m/Tovmek
    rev: v0.2.0
    hooks:
      - id: tovmek-check
```

## Usage

```sh
tovmek                          # working tree vs HEAD (defaults to --fail-on none)
tovmek --staged                 # staged changes (index vs HEAD)
tovmek main..HEAD               # any git revision range
tovmek check --fail-on high     # CI/hook gate (exit 1 on high alerts, 2 on errors)
tovmek check --fail-on medium   # fail on high alerts or medium signals
tovmek --format prompt          # compact fix list to paste back into an agent
tovmek --format json            # JSON output (schema_version: 1)
tovmek --format md              # Markdown summary for PR descriptions
tovmek --format sarif           # SARIF 2.1.0 output for GitHub Code Scanning
tovmek --timings                # print per-stage timings
tovmek tui                      # optional interactive TUI reviewer (shorthand: tovmek -i)
```

Other flags: `--repo <PATH>`, `--config <PATH>`, `--no-color` (also respects `NO_COLOR`), `--format text|json|md|prompt|sarif`, `--fail-on none|high|medium`, `-h`/`--help`, `-V`/`--version`.

### Integrations (Claude Code, Cursor, GitHub Actions)

See [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md) for copy-paste setups covering a Claude Code `Stop` hook, Cursor `.cursor/rules/tovmek.mdc`, `AGENTS.md` / `CLAUDE.md`, and GitHub Code Scanning SARIF uploads.

Minimal GitHub Actions PR gate (using the root [action.yml](action.yml)):

```yaml
- uses: actions/checkout@v4
  with:
    fetch-depth: 0
- uses: a209m/Tovmek@v0.2.0
  with:
    version: v0.2.0
    range: origin/${{ github.base_ref }}..HEAD
    fail-on: high
    sarif-file: tovmek.sarif
```

### Optional TUI (`tovmek tui`)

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

`tovmek` has 26 rules: 16 high-severity alerts (exit 1 under `tovmek check --fail-on high`) and 10 review signals (8 medium, 2 info). AST rules compare the old and new parse trees, so pre-existing bad code that you did not touch does not trigger alerts. Moving a function across files also suppresses false alerts on its existing body.

### High alerts (16)

| Rule ID | Tier | What it checks |
| --- | --- | --- |
| `merge-conflict-marker` | Tier 0 | Added `<<<<<<<`, `>>>>>>>`, or paired `=======` markers |
| `verified-secret` | Tier 0 | Added PEM private keys, prefix-verified tokens (GitHub `ghp_`/`gho_`/`github_pat_`/`ghs_`/`ghr_`, AWS `AKIA`, OpenAI `sk-proj-`, Anthropic `sk-ant-`, GitLab `glpat-`, Slack `xoxb-`/`xoxp-`/`xoxa-`, Stripe `sk_live_`/`rk_live_`, SendGrid `SG.`, npm `npm_`, PyPI `pypi-`, HuggingFace `hf_`), and remote DB URLs with embedded passwords (`postgres://`, `postgresql+asyncpg://`, `mysql://`, `mongodb+srv://`, `redis://`, `amqp://`, etc.); skips tests, generated/lockfile tiers, `.env.example`, `docker-compose*`, localhost/single-label hosts, and placeholders (redacted in output). GCP `AIza` keys are intentionally excluded because Firebase web configs include them publicly. |
| `ci-gate-weakened` | Tier 0 | Added `continue-on-error: true`, or `\|\| true` / `\|\| :` / `\|\| exit 0` / `; true` on recognized test, lint, typecheck, or build commands in CI workflows (ignores cleanup commands like `rm`/`docker`/`grep` and YAML comments) |
| `destructive-sql-migration` | Tier 0 | Added `DROP TABLE`, `ALTER TABLE ... DROP COLUMN`, `TRUNCATE`, or unguarded `DELETE FROM` without top-level `WHERE` in `.sql` / migration files (plus ORM drops like `dropTable`, `dropColumn`, `removeColumn`, `Schema::drop`, `DeleteModel`, `RemoveField`); skips `down()`/`downgrade()` sections and tables created in the same migration. Unguarded `UPDATE` without `WHERE` (outside same-file `ADD COLUMN` backfills) emits as Medium. |
| `deleted-test-assertions` | Tier 1 | Test case lost assertions or was removed with assertions present |
| `skipped-test-added` | Tier 1 | New skip/ignore directive (`test.skip`, `@pytest.mark.skip`, `t.Skip`, `#[ignore]`, `@Disabled`, `[Fact(Skip=…)]`, `xit`, `DISABLED_`) |
| `empty-error-swallow` | Tier 1 | Uncommented empty `catch`/`except`/`rescue`/error arm added in production code |
| `lint-suppression-added` | Tier 1 | New lint or type suppression anchored at directive start (`@ts-ignore`, `eslint-disable`, `noqa`, `nolint`, `#[allow(...)]`, `@SuppressWarnings`, `#pragma warning disable`, `rubocop:disable`, etc.); downgraded to Medium in test code |
| `prod-stub-added` | Tier 1 | Stub or placeholder added in production code (`todo!`, `NotImplementedError`, `throw new Error("not implemented")`, etc.) |
| `tls-verification-disabled` | Tier 1 | Literal TLS certificate or hostname verification disabled in production code (`rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, HTTP client `verify=False`/`ssl.CERT_NONE`, `InsecureSkipVerify: true`, `danger_accept_invalid_certs(true)`, `CURLOPT_SSL_VERIFYPEER`, `OpenSSL::SSL::VERIFY_NONE`, trust-all callbacks) |
| `command-injection-added` | Tier 1 | Non-literal shell execution added in production code (`child_process.exec`/`shell: true`, `subprocess(..., shell=True)`/`os.system`, `exec.Command("sh", "-c", …)`, `Command::new("sh").arg("-c")`, `shell_exec`, `Runtime.exec`, `Process.Start`, Ruby single-arg `system`/interpolated backticks, C `system`/`popen`); static literal commands and JS `RegExp.exec` are skipped |
| `sql-interpolation-added` | Tier 1 | Dynamic SQL interpolation, concatenation, or formatting passed to a DB query/exec sink (directly or via 1-hop local variable); excludes tagged templates (`sql\`…\``, `prisma.$queryRaw\`…\``), EF Core `*Interpolated`, parameterized calls, and placeholder-only joins |
| `debug-artifact-added` | Tier 1 | Debugger statements added in production code (`debugger;`, `breakpoint()`, `pdb.set_trace()`, `dbg!()`, `dd()`, `var_dump()`, `binding.pry`, `byebug`, `Debugger.Break()`, `__debugbreak()`); does not flag `console.log` or `println!` |
| `auth-bypass-added` | Tier 1 | Explicit auth or JWT signature bypass added in production code (`@Public()`, `[AllowAnonymous]`, auth/CSRF `skip_before_action` or `withoutMiddleware`, JWT `algorithms=["none"]`, `verify=False`, `Algorithm.none()`, `insecure_disable_signature_validation()`) |
| `cors-wildcard-credentials` | Tier 1 | Wildcard or reflected CORS origin (`"*"` / `origin: true` / `AllowAnyOrigin()`) paired with credentials enabled (`credentials: true` / `AllowCredentials()`) in the same config or builder |
| `import-boundary-violated` | Tier 1 | Opt-in: newly added import violates a `[[boundaries]]` rule in `.tovmek.toml` (delta-only; resolves relative `../`, Python relative dots, and Rust `super::`/`crate::` paths before glob matching; inactive unless configured) |

### Review signals (10)

| Rule ID | Severity | Tier | What it checks |
| --- | --- | --- | --- |
| `public-api-changed` | Medium | Tier 1 | Exported/public symbol signature changed or removed (ignores pure whitespace and trailing-comma formatting) |
| `error-handling-weakened` | Medium | Tier 1 | Error handler count dropped inside a modified production symbol |
| `guard-clause-removed` | Medium | Tier 1 | Early-return or throw guard count dropped inside a modified production symbol (including statically falsy guards like `if (false && …)`) |
| `auth-guard-removed` | Medium | Tier 1 | Auth decorator/attribute or FastAPI `Depends` auth guard dropped from a modified production symbol (class-level guards apply to owned methods so hoisting to a class does not trigger; file/router-level middleware additions suppress method drops) |
| `test-assertion-weakened` | Medium | Tier 1 | Test replaced a value assertion with a weaker or tautological check (`toBeDefined`, `toBeTruthy`, `not.toBeNull`, `not.toBeUndefined`, `assert True`, `assert!(true)`, etc.) |
| `unsafe-html-sink-added` | Medium | Tier 1 | Dynamic input passed to `dangerouslySetInnerHTML`, `.innerHTML`/`.outerHTML`, `document.write`, `mark_safe`/`Markup`, `template.HTML`, or `.html_safe`/`raw` (skips static literals, `<script type="application/ld+json">` JSON-LD serializers, and direct or 1-hop `DOMPurify`/`sanitizeHtml`/`bleach`/`nh3`/`bluemonday` sanitizers) |
| `blocking-call-in-async` | Medium | Tier 1 | Blocking sync I/O or sleep added inside an `async` function (`time.sleep`/`requests.*` in Python, `thread::sleep`/`std::fs::*` in Rust, `fs.*Sync` in JS/TS; stops at `spawn_blocking`/`asyncio.to_thread`/`run_in_executor`/`Worker` callback boundaries) |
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

`tovmek` reads `<repo_root>/.tovmek.toml` by default (override with `--config <PATH>`). `[rules].fail_on` applies to `tovmek check`; bare `tovmek` always defaults to `--fail-on none` unless you pass `--fail-on` on the command line.

```toml
[rules]
disable = ["scope-outlier", "public-api-changed"]
fail_on = "high" # applies to `tovmek check`: "none" | "high" | "medium"

[paths]
ignore = ["vendor/**", "generated/**/*.pb.go"]
sensitive = ["payments/**", "infra/terraform/**"]

[[boundaries]]
name = "ui-no-db"
from = ["frontend/ui/**"]
deny = ["apps/api/**", "**/db/**"]
allow = ["apps/api/types/**"]
reason = "UI components must not import server or database modules directly"
```

`[[boundaries]]` is optional and delta-only: pre-existing imports are left alone, and only newly added imports matching `deny` (and not `allow`) emit `import-boundary-violated`.

## Supported languages

Tier 0 runs on every file in a repo: conflict markers, secret and remote DB URL scanning, CI workflow gate checks, destructive SQL/ORM migration checks, sensitive-path checks, and collapsing lockfiles, docs, generated files, binaries, submodules, and symlinks.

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

Measured on Windows 11 Home / Intel Core Ultra 9 285H using the stripped release binary (`opt-level = "z"`, fat LTO; 96 integration + 2 unit tests passing):

| Metric | Measured |
| --- | --- |
| Stripped release binary | `18.33 MB` (`19,221,504` bytes, 10 grammars + `ratatui` TUI) |
| Cold `--help` startup | `22.44 ms` (median of 5 runs via `bench_spike`) |
| 50-file / 5,000-LOC mixed diff (`bench_spike`) | `211.06 ms` wall (`193.00 ms` internal: `129.92 ms` ingest, `2.19 ms` diff, `34.57 ms` parse, `20.48 ms` analysis, `21.69 MB` peak RSS) |
| v0.1 audit corpus (96 real commits across `ripgrep`, `zod`, `fastapi`, `cobra`) | `7 TP / 0 FP` on high alerts |
| v0.2 real-repo audit (private monorepo, 1,279-file / +167k-LOC TS/PHP/SQL/CI diff) | `0` false positives across the 12 new v0.2 rules |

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
- Real-repo validation for the 12 new v0.2 rules has so far been run on a private production monorepo (TypeScript/Next.js, Laravel PHP, SQL migrations, GitHub Actions) and spot-checked on live OSS repos for Python, Go, Rust, and Java (`spf13/cobra`, `encode/httpx`, `BurntSushi/ripgrep`, `pallets/flask`, `google/gson`); the remaining 3 language families (C#, Ruby, and C/C++) are verified against the 96-integration / 2-unit-test recall and false-positive corpus and will be tuned further as real-world diffs turn up edge cases.
- Local-variable tracking for SQL interpolation, command injection, and HTML sanitizers is intentionally 1-hop within the same function to stay fast without whole-program dataflow analysis.

## License

Licensed under [AGPL-3.0](LICENSE) (Copyright (c) 2026 `a209m`). Commercial licensing inquiries can be sent to `a209m` on GitHub.
