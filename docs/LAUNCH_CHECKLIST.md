# Launch Checklist

Release checklist synced with `.github/workflows/release.yml` (replace `v0.3.2` with the next tag when cutting a release).

## 1. Bump versions & push final `main` commits

Repo is live at `https://github.com/a209m/Tovmek`. Confirm `Cargo.toml` and `packaging/npm/tovmek/package.json` share the same version (enforced by `verify-version` in `.github/workflows/release.yml`), verify tests and budgets pass locally, then push `main`:

```sh
git push origin main
```

## 2. Tag release & verify automated Release workflow

```sh
git tag -a v0.3.2 -m "tovmek v0.3.2"
git push origin v0.3.2
gh run watch
gh release view v0.3.2
```

`.github/workflows/release.yml` runs automatically on `v*` tags:
1. **`verify-version`**: verifies tag matches `Cargo.toml` and `packaging/npm/tovmek/package.json`, then runs `cargo publish --dry-run --locked`.
2. **`build`**: builds and archives all 5 targets:
   - `tovmek-v0.3.2-x86_64-unknown-linux-musl.tar.gz`
   - `tovmek-v0.3.2-aarch64-unknown-linux-gnu.tar.gz`
   - `tovmek-v0.3.2-aarch64-apple-darwin.tar.gz`
   - `tovmek-v0.3.2-x86_64-apple-darwin.tar.gz`
   - `tovmek-v0.3.2-x86_64-pc-windows-msvc.zip`
3. **`release`**: generates `SHA256SUMS.txt` and publishes the GitHub Release via `softprops/action-gh-release@v2`.
4. **`publish-crates`**: publishes to crates.io when `CARGO_REGISTRY_TOKEN` secret is set.
5. **`publish-npm`**: runs `node packaging/npm/stage.mjs --version "${GITHUB_REF_NAME#v}" --dist dist --publish` on Node 24 with npm OIDC Trusted Publishing (`id-token: write`).
6. **`update-taps`**: renders `Formula/tovmek.rb` and `bucket/tovmek.json` via `node repo/packaging/render_taps.mjs` and pushes to `a209m/homebrew-tap` and `a209m/scoop-tovmek` when `TAP_GITHUB_TOKEN` secret is set.

## 3. Manual fallback & optional assets

1. Only if `TAP_GITHUB_TOKEN` is unset: download `SHA256SUMS.txt` and run:
   ```sh
   node packaging/render_taps.mjs \
     --version 0.3.2 \
     --checksums SHA256SUMS.txt \
     --homebrew ../homebrew-tap/Formula/tovmek.rb \
     --scoop ../scoop-tovmek/bucket/tovmek.json
   ```
   Then commit and push `a209m/homebrew-tap` and `a209m/scoop-tovmek`.
2. (Optional) Re-record demo GIF with `vhs docs/demo.tape` (outputs `assets/demo.gif`).
3. Only if `CARGO_REGISTRY_TOKEN` is unset: run `cargo publish --dry-run --locked` then `cargo publish --locked`.

---

## Launch Post Drafts

### Show HN

**Title:** `Show HN: Tovmek – fast, zero-LLM local diff checker in Rust`

**Top comment:**

> I built `tovmek` to sanity-check large AI-generated diffs locally before committing — without sending code to an API or digging through lockfiles and docs.
>
> It parses both sides of a git diff with tree-sitter (10 grammars across 9 language families: TS/TSX/JS, Python, Go, Rust, PHP, Java, C#, Ruby, C/C++), collapses mechanical noise, and runs 31 deterministic rules (17 high alerts, 14 review signals: 12 medium, 2 info). Because AST rules compare before/after parse trees instead of a single snapshot, pre-existing code stays quiet and real regressions stand out: deleted test assertions, skipped tests, empty catch blocks, removed guards/auth decorators, inverted/replaced conditions, shifted thresholds, arithmetic/collection-selection changes, added lint suppressions, production stubs, TLS/auth/CORS bypasses, SQL/command injection, CI gate weakening, destructive SQL migrations, and opt-in `[[boundaries]]` import rules.
>
> Release profile: stripped binary built with `opt-level = 2` + fat LTO (pre-`v0.2.0` baseline measured on Windows 11 before the `opt-level = 2` switch; re-run `cargo run --release --example bench_spike -- --check-budgets` before posting fresh numbers):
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

**Title:** `tovmek – fast, zero-LLM local diff checker in Rust (tree-sitter, 31 rules, optional ratatui TUI)`

**Body:**

> Sharing `tovmek`, a local Rust CLI that checks git diffs using before/after tree-sitter deltas instead of an LLM — meant for `pre-commit` gates (`tovmek check --staged`) and piping verified fixes back to coding agents (`tovmek --format prompt`), with an optional `tovmek tui`.
>
> Stack: `tree-sitter` (10 grammars across 9 language families: TS/TSX/JS, Python, Go, Rust, PHP, Java, C#, Ruby, C/C++), `imara-diff`, `rayon`, `ratatui`, `crossterm`, `clap`, plus a small zero-dep SQL lexer for migration checks.
>
> Runs 31 rules (17 high alerts, 14 review signals: 12 medium, 2 info) covering dropped assertions, skipped tests, empty catches, inverted/replaced conditions, threshold/arithmetic/collection-selection changes, lint suppressions, stubs, TLS/auth/CORS bypasses, SQL/command injection, CI gate weakening, destructive SQL migrations, and opt-in `.tovmek.toml` import boundaries.
>
> Release stats (stripped `opt-level = 2`, fat LTO; prior pre-`v0.2.0` Windows 11 baseline was 18.33 MB binary, 211 ms wall on a 50-file / 5,000-LOC mixed diff with 34.6 ms parse / 20.5 ms analysis, 21.69 MB peak RSS — re-run `examples/bench_spike.rs --check-budgets` for current numbers). Audited on 96 commits (`ripgrep`, `zod`, `fastapi`, `cobra`: 7 TP / 0 FP on v0.1 high alerts) and a 1,279-file TS/PHP/SQL/CI monorepo diff (0 FPs on the 12 new rules). CI gates perf and binary size via `examples/bench_spike.rs --check-budgets`.
>
> Repo: https://github.com/a209m/Tovmek (AGPL-3.0).

### r/programming

**Title:** `tovmek: fast, offline structural diff checker (31 diff-delta rules across 10 tree-sitter grammars)`

**Body:**

> Single-file linters only see a snapshot, so they miss diff-delta regressions like a test losing assertions, a guard or auth decorator disappearing, a new `catch {}` block, or a CI workflow gaining `continue-on-error: true`.
>
> `tovmek` parses before/after versions of changed files with tree-sitter (10 grammars across 9 language families: TS/TSX/JS, Python, Go, Rust, PHP, Java, C#, Ruby, C/C++), collapses lockfiles/docs/generated noise, and runs 31 rules (17 high alerts, 14 review signals: 12 medium, 2 info) — including SQL/command injection, TLS/auth/CORS bypasses, destructive SQL migrations, condition/threshold/arithmetic/selection deltas, and opt-in import boundaries. Zero LLM calls, no daemon, works offline on `git diff` / `--staged` / revision ranges.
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
> I wrote `tovmek` — a fast, local Rust diff checker (zero API calls, stripped `opt-level = 2` release build; pre-`v0.2.0` baseline: 18.33 MB binary, 211 ms wall / 21.7 MB RAM on a 50-file / 5k-LOC diff) with 31 deterministic rules across 10 tree-sitter grammars (TS/TSX/JS, Python, Go, Rust, PHP, Java, C#, Ruby, C/C++).
>
> Two main ways to use it:
> - `tovmek --format prompt` — prints a short numbered list of only verified findings to paste straight back into your agent.
> - `tovmek check --staged --fail-on high` — runs as a `pre-commit` gate before bad changes land.
> - Optional `tovmek tui` if you want an interactive hunk reviewer with staging and clipboard copy.
>
> Tested across 96 real commits (`ripgrep`, `zod`, `fastapi`, `cobra`: 7 TP / 0 FP on v0.1 high alerts) and a 1,279-file TS/PHP/SQL/CI monorepo diff (0 FPs across the 12 new rules).
>
> https://github.com/a209m/Tovmek (AGPL-3.0)
