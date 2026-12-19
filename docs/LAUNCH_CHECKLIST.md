# Launch Checklist

Local-only release preparation checklist. Execute manually when ready to publish (replace `v0.1.0` with `v0.2.0` if bumping before tagging).

## 1. Push final `main` commits

Repo is live at `https://github.com/a209m/Tovmek`. Before tagging, verify tests and budgets pass locally, then push `main`:

```sh
git push origin main
```

## 2. Tag release & verify Release workflow

```sh
git tag -a v0.1.0 -m "tovmek v0.1.0"
git push origin v0.1.0
gh run watch
gh release view v0.1.0
```

Verify the release attaches:
- `tovmek-v0.1.0-x86_64-unknown-linux-musl.tar.gz`
- `tovmek-v0.1.0-aarch64-unknown-linux-gnu.tar.gz`
- `tovmek-v0.1.0-aarch64-apple-darwin.tar.gz`
- `tovmek-v0.1.0-x86_64-apple-darwin.tar.gz`
- `tovmek-v0.1.0-x86_64-pc-windows-msvc.zip`
- `SHA256SUMS.txt`

## 3. Update Homebrew & Scoop taps

1. Download `SHA256SUMS.txt` from the release.
2. Fill placeholders in `packaging/homebrew/tovmek.rb.tmpl` (`VERSION`, `SHA256_*`) and commit to `a209m/homebrew-tap` as `Formula/tovmek.rb`.
3. Fill placeholders in `packaging/scoop/tovmek.json.tmpl` (`VERSION`, `SHA256_WINDOWS_X86_64`) and commit to `a209m/scoop-tovmek` as `bucket/tovmek.json`.
4. (Optional) Record demo GIF with `vhs docs/demo.tape` and link it in `README.md`.
5. (Optional) Publish crate with `cargo publish --dry-run` then `cargo publish`.

---

## Launch Post Drafts

### Show HN

**Title:** `Show HN: Tovmek – fast, zero-LLM local diff checker in Rust`

**Top comment:**

> I built `tovmek` to sanity-check large AI-generated diffs locally before committing — without sending code to an API or digging through lockfiles and docs.
>
> It parses both sides of a git diff with tree-sitter (10 grammars across 9 language families: TS/TSX/JS, Python, Go, Rust, PHP, Java, C#, Ruby, C/C++), collapses mechanical noise, and runs 26 deterministic rules (16 high alerts, 10 review signals). Because AST rules compare before/after parse trees instead of a single snapshot, pre-existing code stays quiet and real regressions stand out: deleted test assertions, skipped tests, empty catch blocks, removed guards/auth decorators, added lint suppressions, production stubs, TLS/auth/CORS bypasses, SQL/command injection, CI gate weakening, destructive SQL migrations, and opt-in `[[boundaries]]` import rules.
>
> Current numbers (Windows 11 stripped release build, `opt-level = "z"` + fat LTO, 93 integration tests):
> - Binary size: 18.33 MB (19,221,504 bytes; includes 10 tree-sitter grammars + optional `ratatui` TUI)
> - 50-file / 5,000-LOC mixed diff: 211 ms wall (193 ms internal: 34.6 ms parse, 20.5 ms analysis)
> - Peak RSS: 21.69 MB
> - Real-repo checks: 7 TP / 0 FP on v0.1 high alerts across 96 commits (`ripgrep`, `zod`, `fastapi`, `cobra`), and 0 false positives across the 12 new rules on a 1,279-file TS/PHP/SQL/CI monorepo diff
>
> Main workflows: `tovmek check --staged --fail-on high` as a `pre-commit` gate, `tovmek --format prompt` to paste a short numbered fix list back into a coding agent, JSON/Markdown output for CI, plus an optional `tovmek tui` for browsing and staging hunks.
>
> Repo: https://github.com/a209m/Tovmek
> AGPL-3.0. Feedback on false positives or missing edge cases is welcome.

### r/rust

**Title:** `tovmek – fast, zero-LLM local diff checker in Rust (tree-sitter, 26 rules, optional ratatui TUI)`

**Body:**

> Sharing `tovmek`, a local Rust CLI that checks git diffs using before/after tree-sitter deltas instead of an LLM — meant for `pre-commit` gates (`tovmek check --staged`) and piping verified fixes back to coding agents (`tovmek --format prompt`), with an optional `tovmek tui`.
>
> Stack: `tree-sitter` (10 grammars across 9 language families: TS/TSX/JS, Python, Go, Rust, PHP, Java, C#, Ruby, C/C++), `imara-diff`, `rayon`, `ratatui`, `crossterm`, `clap`, plus a small zero-dep SQL lexer for migration checks.
>
> Runs 26 rules (16 high alerts, 10 review signals) covering dropped assertions, skipped tests, empty catches, lint suppressions, stubs, TLS/auth/CORS bypasses, SQL/command injection, CI gate weakening, destructive SQL migrations, and opt-in `.tovmek.toml` import boundaries.
>
> Release stats (Windows 11, stripped `opt-level = "z"`, fat LTO, 93 tests): 18.33 MB binary, 211 ms wall on a 50-file / 5,000-LOC mixed diff (34.6 ms parse, 20.5 ms analysis), 21.69 MB peak RSS. Audited on 96 commits (`ripgrep`, `zod`, `fastapi`, `cobra`: 7 TP / 0 FP on v0.1 high alerts) and a 1,279-file TS/PHP/SQL/CI monorepo diff (0 FPs on the 12 new rules). CI gates perf and binary size via `examples/bench_spike.rs --check-budgets`.
>
> Repo: https://github.com/a209m/Tovmek (AGPL-3.0).

### r/programming

**Title:** `tovmek: fast, offline structural diff checker (26 diff-delta rules across 10 tree-sitter grammars)`

**Body:**

> Single-file linters only see a snapshot, so they miss diff-delta regressions like a test losing assertions, a guard or auth decorator disappearing, a new `catch {}` block, or a CI workflow gaining `continue-on-error: true`.
>
> `tovmek` parses before/after versions of changed files with tree-sitter (10 grammars across 9 language families: TS/TSX/JS, Python, Go, Rust, PHP, Java, C#, Ruby, C/C++), collapses lockfiles/docs/generated noise, and runs 26 rules (16 high alerts, 10 review signals) — including SQL/command injection, TLS/auth/CORS bypasses, destructive SQL migrations, and opt-in import boundaries. Zero LLM calls, no daemon, works offline on `git diff` / `--staged` / revision ranges.
>
> Measured on Windows 11: 18.33 MB binary, 211 ms wall on a 50-file / 5k-LOC diff (34.6 ms parse, 20.5 ms analysis), 21.69 MB peak RSS; 7 TP / 0 FP across 96 commits (`ripgrep`, `zod`, `fastapi`, `cobra`) on v0.1 high alerts and 0 FPs across the 12 new rules on a 1,279-file TS/PHP/SQL/CI diff.
>
> Designed around `tovmek check --staged --fail-on high` (`pre-commit`) and `tovmek --format prompt` for pasting compact findings back to coding agents, with an optional `tovmek tui` if you want to inspect and stage hunks interactively.
>
> https://github.com/a209m/Tovmek (AGPL-3.0)

### r/ClaudeAI

**Title:** `Built a free, offline diff checker that catches agent regressions in ~200ms and outputs a paste-back fix prompt`

**Body:**

> When a coding agent edits 20 files, checking for silent shortcuts (`@ts-ignore`, empty `catch {}`, `test.skip`, deleted assertions, `todo!`, `verify=False`, `continue-on-error: true`, `DROP TABLE` in migrations, or `debugger;`) gets old fast.
>
> I wrote `tovmek` — a fast, local Rust diff checker (zero API calls, 18.33 MB binary, 211 ms wall / 21.7 MB RAM on a 50-file / 5k-LOC diff) with 26 deterministic rules across 10 tree-sitter grammars (TS/TSX/JS, Python, Go, Rust, PHP, Java, C#, Ruby, C/C++).
>
> Two main ways to use it:
> - `tovmek --format prompt` — prints a short numbered list of only verified findings to paste straight back into your agent.
> - `tovmek check --staged --fail-on high` — runs as a `pre-commit` gate before bad changes land.
> - Optional `tovmek tui` if you want an interactive hunk reviewer with staging and clipboard copy.
>
> Tested across 96 real commits (`ripgrep`, `zod`, `fastapi`, `cobra`: 7 TP / 0 FP on v0.1 high alerts) and a 1,279-file TS/PHP/SQL/CI monorepo diff (0 FPs across the 12 new rules).
>
> https://github.com/a209m/Tovmek (AGPL-3.0)
