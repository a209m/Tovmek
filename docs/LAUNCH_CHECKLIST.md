# Launch Checklist (`v0.1.0`)

Local-only release preparation checklist. Execute manually when ready to publish.

## 1. Create GitHub repo & push `main`

```sh
gh repo create a209m/tovmek --public --source=. --remote=origin --description "Fast, zero-LLM, deterministic structural diff analyzer"
git push -u origin main
```

## 2. Tag `v0.1.0` & verify Release workflow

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

1. Download `SHA256SUMS.txt` from the `v0.1.0` release.
2. Fill placeholders in `packaging/homebrew/tovmek.rb.tmpl` (`VERSION`, `SHA256_*`) and commit to `a209m/homebrew-tap` as `Formula/tovmek.rb`.
3. Fill placeholders in `packaging/scoop/tovmek.json.tmpl` (`VERSION`, `SHA256_WINDOWS_X86_64`) and commit to `a209m/scoop-tovmek` as `bucket/tovmek.json`.
4. (Optional) Record demo GIF with `vhs docs/demo.tape` and link it in `README.md`.
5. (Optional) Publish crate with `cargo publish --dry-run` then `cargo publish`.

---

## Launch Post Drafts

### Show HN

**Title:** `Show HN: Tovmek – zero-LLM structural diff analyzer and TUI in Rust`

**Top comment:**

> I built `tovmek` to review large AI-generated diffs without sending code to an API or drowning in lockfiles and docs.
>
> It compares before/after tree-sitter parse trees locally (TS/TSX/JS, Python, Go, Rust) and collapses mechanical noise into one line. Because it checks the diff delta instead of a single snapshot, it catches regressions normal linters miss: deleted test assertions, skipped tests, empty catch blocks, added lint suppressions, production stubs, weakened error handlers, and removed guard clauses.
>
> Current numbers (`v0.1.0`, Windows release build, stripped `opt-level = "z"` + fat LTO):
> - Binary size: ~5.7 MB (includes 4 language grammars + `ratatui` TUI)
> - 50-file / 5,000-LOC mixed diff: ~198 ms total (~31 ms parse, ~17 ms analysis)
> - Peak RSS: ~21 MB
> - Precision audit: 100% precision (7 TP, 0 FP) across 96 real commits from `ripgrep`, `zod`, `fastapi`, and `cobra`
>
> Outputs plain text, JSON, Markdown, or `--format prompt` (a compact fix list you can paste back into a coding agent), plus an interactive TUI with hunk staging/discarding and clipboard copy.
>
> Repo: https://github.com/a209m/tovmek
> MIT OR Apache-2.0. Feedback on false positives or missing language rules is welcome.

### r/rust

**Title:** `tovmek v0.1.0 – fast, zero-LLM structural diff analyzer and ratatui TUI`

**Body:**

> Sharing `tovmek`, a small Rust CLI/TUI that groups git diffs by risk using tree-sitter before/after deltas instead of an LLM.
>
> Stack: `tree-sitter` (TS/TSX/JS, Python, Go, Rust), `imara-diff`, `rayon`, `ratatui`, `crossterm`, `clap`.
>
> Release stats (Windows): ~5.7 MB stripped binary (`opt-level = "z"`, fat LTO), ~198 ms on a 50-file / 5,000-LOC mixed diff (~31 ms parse, ~17 ms analysis), ~21 MB peak RSS.
>
> Tested across 96 real commits from `ripgrep`, `zod`, `fastapi`, and `cobra` — 7 TP / 0 FP on high alerts. CI gates perf and binary size via `examples/bench_spike.rs --check-budgets`.
>
> Repo: https://github.com/a209m/tovmek (MIT OR Apache-2.0).

### r/programming

**Title:** `tovmek: deterministic, local-only structural diff analyzer (catches dropped assertions, empty catches, stubs)`

**Body:**

> Linters inspect a single snapshot, so they miss diff-delta regressions like a test losing all assertions, a guard clause disappearing, or a new `catch {}` block.
>
> `tovmek` parses before/after versions of changed files with tree-sitter (TS/TSX/JS, Python, Go, Rust), collapses lockfiles/docs/generated noise, and flags 7 high-severity alerts + 6 review signals. Zero LLM calls, no daemon, works offline on `git diff` / `--staged` / revision ranges.
>
> Measured on Windows: ~5.7 MB binary, ~198 ms on a 50-file / 5k-LOC diff, ~21 MB peak RSS, and 7 TP / 0 FP across 96 commits from `ripgrep`, `zod`, `fastapi`, and `cobra`.
>
> Includes a `ratatui` TUI with hunk staging/discarding and a `--format prompt` mode for piping verified findings back to coding agents.
>
> https://github.com/a209m/tovmek (MIT OR Apache-2.0)

### r/ClaudeAI

**Title:** `Built a free, local CLI that catches AI-diff regressions in <200ms and outputs a paste-back fix prompt`

**Body:**

> When an agent touches 15 files, reviewing for silent shortcuts (`@ts-ignore`, empty `catch {}`, `test.skip`, deleted assertions, `throw new Error("not implemented")`) gets tedious fast.
>
> I wrote `tovmek` — a ~5.7 MB local Rust CLI/TUI that runs `git` + tree-sitter deterministically (zero API calls, ~198 ms on a 50-file / 5k-LOC diff, ~21 MB RAM). Across 96 real commits (`ripgrep`, `zod`, `fastapi`, `cobra`) it scored 7 TP / 0 FP.
>
> Run `tovmek --format prompt` to get a compact numbered list of only verified findings to paste straight back into your agent, or `tovmek check --staged --fail-on high` as a pre-commit hook.
>
> Supports TS/TSX/JS, Python, Go, and Rust, plus universal secret/conflict/sensitive-path checks.
>
> https://github.com/a209m/tovmek (MIT OR Apache-2.0)
