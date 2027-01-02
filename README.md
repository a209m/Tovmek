<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.svg">
    <img alt="tovmek" src="assets/logo-light.svg" width="320">
  </picture>
</p>

[![CI](https://github.com/a209m/Tovmek/actions/workflows/ci.yml/badge.svg)](https://github.com/a209m/Tovmek/actions/workflows/ci.yml)
[![GitHub Release](https://img.shields.io/github/v/release/a209m/Tovmek)](https://github.com/a209m/Tovmek/releases/latest)
[![npm](https://img.shields.io/npm/v/tovmek)](https://www.npmjs.com/package/tovmek)
[![crates.io](https://img.shields.io/crates/v/tovmek)](https://crates.io/crates/tovmek)
[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue.svg)](LICENSE)

**`tovmek`** is a fast, offline CLI tool that scans your `git` diffs for accidental regressions—like deleted test assertions, flipped `if` conditions, loosened numeric limits, or silenced errors—before you commit or merge. Unlike single-file linters, it compares the before-and-after syntax trees of every changed function across 10 languages so it flags only what your diff broke, with zero LLM calls and zero network access. Built for large branches and AI coding-agent diffs, it collapses lockfile and doc noise, reports extraction coverage with exact before/after snippets, and outputs verify-intent prompts (`--format prompt`) so agents don't blindly revert intentional edits. Run it locally with `npx tovmek`, gate commits with `tovmek check --staged`, emit SARIF in CI, or review hunks interactively with `tovmek tui`.

![tovmek terminal demo](assets/demo.gif)

> **Public Beta (`0.x`):** Early trial release — rules, CLI flags, and output formats may change before `v1.0`. False positives or rough edges? [Open an issue](https://github.com/a209m/Tovmek/issues).

## Why tovmek

- **Diff-only AST analysis** — parses both sides of a `git` diff with `tree-sitter` across 9 language families (10 grammars), so untouched legacy code and cross-file function moves don't trigger noise.
- **Catches logic, guard, and test regressions** — 33 deterministic rules (19 high alerts, 14 review signals) covering deleted/weakened tests, inverted or replaced `if` conditions, numeric threshold shifts, removed guards/auth checks, security sinks, CI gate weakening, and destructive SQL/ORM migrations.
- **Safe for AI coding-agent loops** — `--format prompt` separates high-risk alerts from structural deltas, attaches per-finding confidence (`high|medium|low`) with before/after snippets and verification checks, and instructs agents to verify intent before editing.
- **Transparent extraction coverage** — every run reports files read, behavioral files, files with extracted function changes, and unmapped files (with reasons), so `0 findings` is never confused with unverified safety.
- **Sub-second and 100% offline** — ~16–30 ms of diff, parse, and delta analysis on 5,000 LOC; no LLM, no daemon, no network calls.

## Quick Start

Requires `git` on `PATH` (and Node.js 18+ for `npx`). Works on Linux, macOS, and Windows.

```sh
npx tovmek                  # scan working tree vs HEAD (exit 0)
npx tovmek check --staged   # CI/pre-commit gate (exit 1 on high alerts)
npx tovmek --format prompt  # generate verify-intent prompt for an AI agent
```

Example output (captured from the `phase1b_engine` snapshot fixture in `tests/snapshots/phase1b_engine__report_text.snap`):

```text
tovmek [HEAD] 9 files (+11 -14, meaningful 7 / mechanical 2) | 1 alert, 8 medium, 1 info
coverage: 9 read | 5 behavioral | 6 with fn changes | 3 without fn changes

High-Risk Alerts
  HIGH [empty-error-swallow] src/auth/service.ts:4 — Empty error swallow introduced in production code
       empty catch clause

Review Signals
  MED  [sensitive-surface-touched] Cargo.toml — Sensitive surface touched (dependency-manifest)
  MED  [sensitive-surface-touched] src/auth/audit.ts — Sensitive surface touched (auth)
  MED  [sensitive-surface-touched] src/auth/handler.ts — Sensitive surface touched (auth)
  MED  [sensitive-surface-touched] src/auth/policy.ts — Sensitive surface touched (auth)
  MED  [sensitive-surface-touched] src/auth/service.ts — Sensitive surface touched (auth)
  MED  [error-handling-weakened] src/auth/service.ts:1 — Error handling weakened in `authenticate` (1 -> 0)
       1 -> 0 error handlers
  MED  [guard-clause-removed] src/auth/service.ts:1 — Guard clause removed in `authenticate` (1 -> 0)
       1 -> 0 guards; removed: if (!token) -> return false; (was line 2)
       why: Removed early-exit guard may allow previously rejected inputs to continue down the main execution path.
       check: Add or run a test for `authenticate` with input satisfying `!token` to confirm guard removal is intended.
  MED  [public-api-changed] src/auth/service.ts:1 — Public signature changed for `authenticate`
       function authenticate(token: string): boolean -> function authenticate(token: string, strict: boolean): boolean
  INFO [scope-outlier] scripts/oneoff.ts — Isolated prod file outside main cluster (`scripts` vs `src`)
       scripts (0 edges to src cluster)

Review Queue
  • High Risk — 1 alert
      src/auth/service.ts
  • src/auth (3 files)
      src/auth/audit.ts
      src/auth/handler.ts
      src/auth/policy.ts
  • scripts/oneoff.ts
      scripts/oneoff.ts
  • Cargo.toml
      Cargo.toml
  • tests/auth.test.ts
      tests/auth.test.ts
  · Mechanical Noise (2 collapsed) [docs, lockfile]
```

<details>
<summary>See <code>--format prompt</code> output (verify-intent agent prompt)</summary>

```text
Review these tovmek findings and verify intent against task requirements before modifying code. Do not blindly revert intentional changes; fix only unintended regressions or confirmed defects.
Coverage: 9 read, 5 behavioral, 6 with fn changes, 3 without fn changes (1 info omitted).

High-Risk Alerts (likely defects/regressions — verify and fix unless explicitly intended):
1. [empty-error-swallow | confidence: high] src/auth/service.ts:4 — Empty error swallow introduced in production code (empty catch clause)

Structural Deltas (behavioral/surface changes — verify intent, not confirmed bugs):
2. [sensitive-surface-touched | confidence: low] Cargo.toml — Sensitive surface touched (dependency-manifest)
3. [sensitive-surface-touched | confidence: low] src/auth/audit.ts — Sensitive surface touched (auth)
4. [sensitive-surface-touched | confidence: low] src/auth/handler.ts — Sensitive surface touched (auth)
5. [sensitive-surface-touched | confidence: low] src/auth/policy.ts — Sensitive surface touched (auth)
6. [sensitive-surface-touched | confidence: low] src/auth/service.ts — Sensitive surface touched (auth)
7. [error-handling-weakened | confidence: medium] src/auth/service.ts:1 — Error handling weakened in `authenticate` (1 -> 0) (1 -> 0 error handlers)
8. [guard-clause-removed | confidence: high] src/auth/service.ts:1 — Guard clause removed in `authenticate` (1 -> 0) (1 -> 0 guards; removed: if (!token) -> return false; (was line 2))
   before (L2): if (!token) -> return false;
   path: early-exit guard (`return false;`) in `authenticate`
   why: Removed early-exit guard may allow previously rejected inputs to continue down the main execution path.
   verify: Add or run a test for `authenticate` with input satisfying `!token` to confirm guard removal is intended.
9. [public-api-changed | confidence: high] src/auth/service.ts:1 — Public signature changed for `authenticate` (function authenticate(token: string): boolean -> function authenticate(token: string, strict: boolean): boolean)
```

</details>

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

## Install

**npm (Node.js 18+ — zero-compile pre-built binary):**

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

Verify the install:

```sh
tovmek --version
```

### pre-commit hook

If `tovmek` is on your `PATH`, add this to `.pre-commit-config.yaml` to run `tovmek check --staged --fail-on high` before commits:

```yaml
repos:
  - repo: https://github.com/a209m/Tovmek
    rev: v0.3.2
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
tovmek --format prompt          # verify-intent review prompt (confidence + context) for an AI agent
tovmek --format json            # JSON output (schema_version: 1, additive coverage & context)
tovmek --format md              # Markdown summary for PR descriptions
tovmek --format sarif           # SARIF 2.1.0 output for GitHub Code Scanning
tovmek --timings                # print per-stage timings
tovmek tui                      # optional interactive TUI reviewer (shorthand: tovmek -i)
```

Other flags: `--repo <PATH>`, `--config <PATH>`, `--baseline <PATH>`, `--write-baseline <PATH>`, `--stats`, `--sarif-out <PATH>`, `--no-color` (also respects `NO_COLOR`), `--format text|json|md|prompt|sarif`, `--fail-on none|high|medium`, `-h`/`--help`, `-V`/`--version`. Build with `--features mcp` to enable the optional stdio MCP server (`tovmek mcp`).

### Integrations (Claude Code, Cursor, GitHub Actions)

See [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md) for copy-paste setups covering a Claude Code `Stop` hook, Cursor `.cursor/rules/tovmek.mdc`, `AGENTS.md` / `CLAUDE.md`, and GitHub Code Scanning SARIF uploads.

Minimal GitHub Actions PR gate (using the root [action.yml](action.yml)):

```yaml
- uses: actions/checkout@v4
  with:
    fetch-depth: 0
- uses: a209m/Tovmek@v0.3.2
  with:
    version: v0.3.2
    range: origin/${{ github.base_ref }}..HEAD
    fail-on: high
    sarif-file: tovmek.sarif
```

<details>
<summary>Optional TUI (<code>tovmek tui</code>) keybindings</summary>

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

</details>

## Rules

`tovmek` has **33 rules**: **19 high-severity alerts** (exit `1` under `tovmek check --fail-on high`) and **14 review signals** (12 medium, 2 info). AST rules compare old and new parse trees, so untouched pre-existing code and cross-file function moves do not trigger alerts. Every finding carries a confidence level (`high`, `medium`, or `low`) in JSON (`findings[].confidence`) and SARIF 2.1.0 (`runs[].results[].properties.confidence`), and JSON keeps `schema_version: 1` with additive `context` and `coverage` fields (also surfaced in SARIF `properties` bags).

### High alerts (19)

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
| `condition-inverted` | Tier 1 | Guard condition logically inverted or logical operator flipped (`!`, `<↔>=`, `>↔<=`, `===↔!==`, `==↔!=`, `<↔>`, `<=↔>=`, `&&↔||`, boolean literal flips) in modified production code; suppresses De Morgan rewrites, operand swaps, and true-complement `if/else` arm swaps; non-guard branch inversions promote to High on word-bounded sensitive identifiers or symbol names, otherwise emit as Medium |
| `unsafe-eval-added` | Tier 1 | Dynamic eval/code execution added in production code (`eval`/`Function` in JS/TS, `eval`/`exec` in Python, `eval` in PHP, dynamic `eval`/`instance_eval`/`class_eval`/`module_eval` in Ruby; skips static string literals and block-only Ruby calls) |
| `unsafe-deserialization-added` | Tier 1 | Unsafe deserialization added in production code (Python `pickle`/`marshal`/`dill`/`shelve`/`yaml.load` without safe Loader, PHP `unserialize` without `allowed_classes => false`, Ruby `Marshal.load`/`YAML.load`/`Psych.load`, C# `BinaryFormatter`; skips `safe_load` variants) |

### Review signals (14)

| Rule ID | Severity | Tier | What it checks |
| --- | --- | --- | --- |
| `public-api-changed` | Info / Medium / High | Tier 1 | Exported/public symbol signature changed or removed (ignores pure whitespace, trailing-comma formatting, and canonical TS type/comment/reorder edits); TS optional property/param additions emit as Info, required additions and compatible/narrowing returns as Medium, and required removals or breaking return type changes as High |
| `arithmetic-operator-changed` | Medium | Tier 1 | Binary arithmetic/bitwise/shift operator (`+`, `-`, `*`, `/`, `//`, `%`, `**`, `&`, `|`, `^`, `<<`, `>>`, `>>>`), precedence regrouping (`(a + b) * c` -> `a + b * c`), compound assignment, `++`/`--`, or non-commutative operand swap (`a - b` -> `b - a`) changed in a modified production symbol; word-boundary domain confidence weighting; skips string concatenation, Path `/`, Ruby `<<`, C++ streams, Python type/dict/set `|`, and algebraic sign rewrites |
| `data-selection-changed` | Medium | Tier 1 | Collection data-selection or aggregation strategy changed on the same collection (e.g. `prices[prices.length - 1]` -> `Math.min(...prices)`); normalizes equivalent forms (`at(-1)`, `filter()[0]`/`find()`, `reduce/len`), strips Rust iterator adapters, ignores LHS writes/destructuring and scalar `.min`/`.max` |
| `error-handling-weakened` | Medium | Tier 1 | Error handler count dropped inside a modified production symbol |
| `guard-clause-removed` | Medium | Tier 1 | Early-return or throw guard count dropped inside a modified production symbol (including statically falsy guards like `if (false && …)`); attaches exact removed condition snippet, rationale, and verification check context when extracted |
| `auth-guard-removed` | Medium | Tier 1 | Auth decorator/attribute or FastAPI `Depends` auth guard dropped from a modified production symbol (class-level guards apply to owned methods so hoisting to a class does not trigger; file/router-level middleware additions suppress method drops) |
| `test-assertion-weakened` | Medium | Tier 1 | Test replaced a value assertion with a weaker or tautological check (`toBeDefined`, `toBeTruthy`, `not.toBeNull`, `not.toBeUndefined`, `assert True`, `assert!(true)`, etc.) |
| `unsafe-html-sink-added` | Medium | Tier 1 | Dynamic input passed to `dangerouslySetInnerHTML`, `.innerHTML`/`.outerHTML`, `document.write`, `mark_safe`/`Markup`, `template.HTML`, or `.html_safe`/`raw` (skips static literals, `<script type="application/ld+json">` JSON-LD serializers, and direct or 1-hop `DOMPurify`/`sanitizeHtml`/`bleach`/`nh3`/`bluemonday` sanitizers) |
| `blocking-call-in-async` | Medium | Tier 1 | Blocking sync I/O or sleep added inside an `async` function (`time.sleep`/`requests.*` in Python, `thread::sleep`/`std::fs::*` in Rust, `fs.*Sync` in JS/TS, `Thread.Sleep`/`.Result`/`.Wait()`/`GetAwaiter().GetResult()`/sync `File.*` in C#; stops at `spawn_blocking`/`asyncio.to_thread`/`run_in_executor`/`Worker`/`Task.Run` callback boundaries) |
| `condition-replaced` | Medium | Tier 1 | Guard or branch condition expression replaced with different identifiers/member paths (`!input.ready -> !input.valid`); suppresses consistent 1-to-1 parameter/local renames |
| `threshold-changed` | Medium / Info | Tier 1 | Numeric literal or boundary operator changed in guard/limit/range condition (`count > 8 -> count > 80`, `< -> <=`) with direction and magnitude; suppresses integer `±1` strictness equivalences (`count > 0` ↔ `count >= 1`) and non-limit equality tweaks (`status === 200 -> 201`); small non-guard non-limit branch tweaks emit as Info |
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

## Supported Languages

Tier 0 runs on every file in a repo: conflict markers, secret and remote DB URL scanning, CI workflow gate checks, destructive SQL/ORM migration checks, sensitive-path checks, and collapsing lockfiles, docs, generated files, binaries, submodules, and symlinks.

Tier 1 runs tree-sitter AST extraction on 9 language families (10 grammars):

- TypeScript / TSX / JavaScript (`.ts`, `.mts`, `.cts`, `.tsx`, `.js`, `.jsx`, `.mjs`, `.cjs`) — extracts all 5 function forms (`function`, `const`/`let`/`var` function expressions & arrows incl. TS wrappers, `obj.prop`/`obj["prop"]`, `exports.*`/`module.exports*`, class arrow fields, and `export default` functions/arrows)
- Python (`.py`, `.pyi`)
- Go (`.go`)
- Rust (`.rs`)
- PHP (`.php`)
- Java (`.java`)
- C# (`.cs`)
- Ruby (`.rb`)
- C / C++ (`.c`, `.h`, `.cpp`, `.cc`, `.cxx`, `.hpp`, `.hh`; `.h` headers with C++ syntax route to the C++ parser)

AST condition, threshold, arithmetic, and collection-selection rules (`condition-inverted`, `condition-replaced`, `threshold-changed`, `arithmetic-operator-changed`, `data-selection-changed`) run across all 9 language families (10 grammars). Structured callable API diffing (`ApiSurface::Callable`) covers TypeScript/JavaScript, Python, Rust, and Go. Oversized (>512 KB), minified, binary, generated, and lockfile inputs skip AST parsing and appear in the extraction coverage summary.

## Benchmarks & Precision

Historical baseline numbers below were captured before `v0.2.0` on Windows 11 Home / Intel Core Ultra 9 285H (prior size-optimized release profile; current release builds use `opt-level = 2` + fat LTO since `v0.3.1`). Run `cargo run --release --example bench_spike -- --check-budgets` to measure the current release build:

| Metric | Measured |
| --- | --- |
| Stripped release binary | `18.33 MB` (`19,221,504` bytes, 10 grammars + `ratatui` TUI) |
| Cold `--help` startup | `22.44 ms` (median of 5 runs via `bench_spike`) |
| 50-file / 5,000-LOC mixed diff (`bench_spike`) | `211.06 ms` wall (`193.00 ms` internal: `129.92 ms` ingest, `2.19 ms` diff, `34.57 ms` parse, `20.48 ms` analysis, `21.69 MB` peak RSS) |
| v0.1 audit corpus (96 real commits across `ripgrep`, `zod`, `fastapi`, `cobra`) | `7 TP / 0 FP` on high alerts |
| v0.2 real-repo audit (private monorepo, 1,279-file / +167k-LOC TS/PHP/SQL/CI diff) | `0` false positives across the 12 new v0.2 rules |

<details>
<summary>Per-language benchmark breakdown (50 files / ~5,000 LOC each)</summary>

40 prod + 10 test files with imports, guards, error handlers, and assertions; median of 5 warm runs after 1 warmup:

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

</details>

## Limitations & Non-Goals

`tovmek` parses syntax trees without a type checker or whole-repo indexer, which keeps startup fast and zero-config, with a few deliberate tradeoffs:

- Condition, threshold, arithmetic, and collection-selection AST rules (`condition-inverted`, `condition-replaced`, `threshold-changed`, `arithmetic-operator-changed`, `data-selection-changed`) run across all 9 language families; structured callable API diffing (`ApiSurface::Callable`) covers TypeScript/JavaScript, Python, Rust, and Go, while other Tier-1 languages use signature-level diffs for `public-api-changed`.
- Deliberate non-goals: no LLM integration, no whole-program type checker or cross-file dataflow/symbolic execution, no test impact analysis, and no background daemon.
- A brand-new Go `_ = someCall()` without a prior `if err != nil` is not flagged. Without type info, it is impossible to tell error-returning calls from `fmt.Println` or `io.Copy` without drowning you in false positives.
- Rust `pub struct` field and `pub enum` variant edits show up as behavioral changes rather than `public-api-changed`, to avoid noisy multi-hundred-line struct signatures. Visibility, header, `pub const`, `pub type`, and `pub trait` changes still fire `public-api-changed`.
- Helper assertion resolution works within the same test file. Moving assertions into an imported helper in another file is not tracked across files.
- Heavy C/C++ macro usage (like `class API_EXPORT Foo`) can produce localized tree-sitter `syntax-error` spans; structural checks back off locally around those spans instead of guessing.
- Real-repo validation for the 12 earlier v0.2 security/migration rules has so far been run on a private production monorepo (TypeScript/Next.js, Laravel PHP, SQL migrations, GitHub Actions) and spot-checked on live OSS repos for Python, Go, Rust, and Java (`spf13/cobra`, `encode/httpx`, `BurntSushi/ripgrep`, `pallets/flask`, `google/gson`); the remaining 3 language families (C#, Ruby, and C/C++) are verified against the automated recall and false-positive test suite and will be tuned further as real-world diffs turn up edge cases.
- Local-variable tracking for SQL interpolation, command injection, and HTML sanitizers is intentionally 1-hop within the same function to stay fast without whole-program dataflow analysis.

## Contributing

Contributions are welcome — keep changes minimal, deterministic, and backed by tests.

```sh
cargo fmt -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for Windows MinGW-w64 setup, snapshot testing (`insta`), performance budgets, and adding a Tier-1 language adapter. Release history lives in [CHANGELOG.md](CHANGELOG.md).

## License

Licensed under [AGPL-3.0](LICENSE) (Copyright (c) 2026 `a209m`). Commercial licensing inquiries can be sent to `a209m` on GitHub.
