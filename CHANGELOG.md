# Changelog

All notable changes to `tovmek` are documented in this file.

## [0.4.1] - 2027-01-02

Bug-fix patch release resolving UTF-8 slicing panics and C++ header misclassification, relative `.` repository root baseline bypasses, and `git apply` pipe handling in the TUI.

### Fixed
- **UTF-8 char-boundary panic in secret placeholder check (`src/rules.rs`):** replaced `rfind` byte-offset `+ 1` slicing in `has_placeholder_assignment_key` with `rsplit` so non-ASCII characters in assignment keys no longer panic on PEM headers, SendGrid keys, or non-live secret prefixes.
- **Baseline protections for relative `.` repo roots (`src/baseline.rs`, `src/ingest.rs`, `src/mcp.rs`):** preserved `"."` in `lexical_normalize_path`, absolutized relative `repo_root` against a single `current_dir()` snapshot in `relative_path_in_repo` (with a `<symlink>/..` lexical-fallback guard), and fixed `resolve_repo_root` fast-path handling of relative/empty paths so `[paths].ignore` exemption, tamper detection, and the self-suppression guard hold for `--repo .` and MCP `analyze_diff` with `repo` omitted.
- **TUI `git apply` child reaping and pipe safety (`src/tui/actions.rs`):** piped `stdin` and capped `stderr` concurrently via `thread::scope` with `Stdio::null()` stdout and unconditional `child.wait()`, preventing zombie processes, masked `BrokenPipe` diagnostics, and bidirectional pipe deadlocks on large hunks.
- **C++ `.h` classification across the 8192-byte sample boundary (`src/parse.rs`):** switched `Lang::from_path_with_bytes` to `String::from_utf8_lossy` on the 8192-byte prefix so multi-byte UTF-8 characters straddling byte 8192 (and Latin-1 comments) no longer downgrade C++ headers to `Lang::C`.

## [0.4.0] - 2027-01-02

Core engine hardening, 10-language parity, new eval and deserialization rules, baseline ratcheting, compression stats, optional MCP server, and CI benchmark/perf fixes.

### Added
- **Unsafe eval & deserialization rules (`src/rules.rs`, `src/lang/`):** expanded `RULE_CATALOG` from 31 to 33 rules (19 high alerts, 14 review signals) with `unsafe-eval-added` (dynamic `eval`/`Function`/`exec`/`instance_eval`/`class_eval`/`module_eval` in JS/TS, Python, PHP, and Ruby) and `unsafe-deserialization-added` (Python `pickle`/`marshal`/`dill`/`shelve`/`yaml.load`, PHP `unserialize`, Ruby `Marshal.load`/`YAML.load`/`Psych.load`, and C# `BinaryFormatter`).
- **Baseline ratchet (`--baseline`, `--write-baseline`):** added baseline recording and matching to suppress pre-existing findings in CI while never suppressing `verified-secret` or `merge-conflict-marker` and emitting `sensitive-surface-touched` when a baseline file changes.
- **Compression stats (`--stats`):** added diff-to-prompt byte and estimated-token compression statistics.
- **Feature-gated MCP stdio server (`--features mcp`, `tovmek mcp`):** added a zero-extra-dependency JSON-RPC 2.0 stdio MCP server exposing 3 read-only tools (`analyze_diff`, `explain_finding`, `list_rules`).
- **CLI & Action `--sarif-out` (`src/main.rs`, `action.yml`, `.github/workflows/ci.yml`):** added `--sarif-out <PATH>` so CI runs can emit SARIF 2.1.0 alongside any stdout format.
- **Bitwise/shift & regrouping arithmetic detection (`src/ir.rs`, `src/lang/expr.rs`, `src/rules.rs`):** extended `arithmetic-operator-changed` to cover bitwise/shift operator flips and operator-precedence regrouping.
- **Regression & benchmark suites (`tests/`):** added grammar node-types lint plus adversarial security, zero-false-positive, cross-format parity, and 10-language parity suites.

### Changed
- **10-language extraction & move parity (`src/lang/*.rs`, `src/delta.rs`, `src/lib.rs`):** tightened cross-file move/re-export resolution, `Promise<T>` object return-type diffing, strict-to-loose equality checks, and AST depth guards across supported languages.
- **Windows ARM64 npm packaging (`packaging/npm/stage.mjs`):** added `arm64` to the `tovmek-win32-x64` `cpu` array.

### Fixed
- **Unix per-child RSS measurement (`examples/bench_spike.rs`):** replaced `getrusage(RUSAGE_CHILDREN)` with `wait4` consuming `Child` by value so `rustc`'s high-water mark from `cargo run` is not attributed to `tovmek` and `clippy::zombie_processes` passes.
- **Oversized & empty-side diff performance (`src/lib.rs`, `src/ingest.rs`, `src/line_diff.rs`, `src/rules.rs`):** restored `SkipReason::Oversized` in `skip_diff` and `MAX_AST_BYTES` in `normalize_text_eol*`, added an O(n) single-hunk fast path for empty-old/empty-new diffs, and added a `str::contains("tovmek-ignore:")` pre-check in `extract_raw_ignores`.

## [0.3.2] - 2026-12-28

TypeScript/JS detection and precision release covering array callback and JSX conditions, Promise `.then()` rejection swallowing, boolean witness values, dropped-export move detection, object return-type calibration, and reversed `.sort`/`.toSorted` selection detection.

### Added
- **Array predicate callback & JSX conditional rendering (`src/lang/ts.rs`):** extracts condition changes inside `.filter()`, `.find()`, `.some()`, `.every()`, and related callbacks (concise arrows and explicit `return` blocks) as well as JSX conditional rendering expressions while keeping De Morgan rewrites quiet.
- **Promise `.then()` empty rejection swallowing (`src/lang/ts.rs`):** flags empty second handlers in `.then(onFulfilled, () => {})` as `empty-error-swallow` when receiver evidence indicates a Promise, leaving non-empty handlers (such as `console.warn(error)`) quiet.
- **Boolean/logical witness values (`src/lang/cond.rs`, `src/rules.rs`):** generates concrete distinguishing witness values in `suggested_check` for logical inversions (e.g., `&&` <-> `||`).
- **Dropped-export detection on cross-file JS/TS moves (`src/delta.rs`, `src/group.rs`, `src/rules.rs`):** emits `High` `public-api-changed` instead of `pure-move` when moving an exported symbol without a valid re-export or updated local consumers (still quiet when re-exported or all non-test consumers update).
- **Reversed `.sort` / `.toSorted` selection detection (`src/lang/expr.rs`):** normalizes `.sort`/`.toSorted` comparators chained with first/last selection (`[0]`, `.at(0)`, `.at(-1)`, `[col.length - 1]`) to `SelectionKind::Min`/`Max` (`data-selection-changed`, `Medium`) with parameter-rename and double-flip invariance.

### Changed
- **Structural object-literal return-type diffing (`src/lang/ts.rs`, `src/delta.rs`):** compares object-literal return types (direct and unwrapped inside `Promise`/`PromiseLike`/`Readonly`) by property name, type, and optionality so pure field reordering stays quiet, adding optional properties emits `Info`, and required-field type changes or removals remain `High`.

### Fixed
- **Move export resolution edge cases (`src/ir.rs`, `src/lang/ts.rs`, `src/delta.rs`):** isolated default-export spans so named `export default` declarations cannot satisfy named export lookups, keyed recursive re-export cycle checks by `(file_idx, sym_name)`, and tracked `export * as ns` namespace re-exports as stale barrel references.
- **Debug viewport highlight test (`64306df`):** relaxed debug viewport highlight threshold and added delta/parse regressions.

## [0.3.1] - 2026-12-27

Release performance optimizations (~35% faster release parse/extract) and macOS Intel CI benchmark budget calibration.

### Changed
- **Release optimization & parse throughput (`Cargo.toml`, `src/parse.rs`, `src/lib.rs`):** switched `[profile.release]` from `opt-level = "z"` to `opt-level = 2` (binary remains under 20 MB vs. 25 MB cap), flattened `parallel_parse_extract` old/new parse tasks with per-worker cached `Lang` and `parser.reset()` on aborted `None` parses, and dropped `FileSemantics` buffers in parallel immediately after clustering.
- **Lossless extraction & delta fast paths (`src/lang/{mod,cond,ts,py,go,java,csharp,php,ruby,c_cpp}.rs`, `src/delta.rs`):** replaced `collect_normalized_tokens` stack traversal with in-place `TreeCursor` DFS, added zero-allocation `contains_ascii_ci` and lossless comment/directive/import early-return guards, added O(1) `extract_return_condition_info` pre-checks, and computed `call_targets_from_tokens` lazily only for files with negative guard/error-handler deltas (with exact-index Stage-B backfill).
- **CI benchmark budget (`examples/bench_spike.rs`):** raised `macos` + `x86_64` (`macos-15-intel`) median wall-time budget to `450 ms` while keeping `arm64` macOS at `350 ms`.

## [0.3.0] - 2026-12-27

End-to-end QA audit release resolving `B01`–`B30` across extraction parity, diff-delta accuracy, security/SQL/CI-gate precision, output format parity, ingest safety, and TUI reliability.

### Added
- **5-language condition & arithmetic parity (`src/lang/{java,csharp,c_cpp,php,ruby,cond,expr}.rs`):** wired `conditions` and `arith_ops` extraction into Java, C#, C/C++, PHP, and Ruby with strict nested-closure isolation, `while`/ternary/`return` coverage, C/C++ `condition_clause`, C# `is_pattern_expression` (`null` / `not null`), Ruby `binary`/`hash` coalescing and negated `unless` guards, and expanded JS/TS/Py/Go/Rs loop & ternary conditions.
- **Audit regression suite (`tests/audit_regressions.rs`):** added 17 deterministic regression tests covering `B01`–`B30`, cross-file move regressions, SQL schema/quote edge cases, CI `shell -c` bypasses, `ingest` typechange/unmerged handling, 5-format parity, and TUI reload/staging/tab-highlight behavior.

### Changed
- **Output format parity & safety (`src/report.rs`, `src/tui/actions.rs`, `src/main.rs`):** SARIF 2.1.0 now omits `region` on line-less findings and attaches `symbol`, `oldLine`, `newLine`, and `fullEvidence` (capped at 1,024 chars); `--format prompt` warns on `syntax-error` findings while preserving `(N info omitted)`; Markdown uses safe multi-backtick `md_inline_code` and table cell escaping; TUI agent prompts use neutral verify-intent framing; CLI exits `0` on `BrokenPipe`.
- **Severity & classification calibration (`src/rules.rs`, `src/classify.rs`, `src/group.rs`, `src/line_diff.rs`):** elevated removed public symbols (`DeltaKind::Removed`) to `High`/`Alert`, required dual generated headers on modified files, prioritized `requirements*.txt` ahead of `.txt` docs, anchored test-file suffixes, and made Python/YAML line diffs indent-sensitive.
- **Ingest cap (`src/ingest.rs`):** raised `MAX_READ_BYTES` to 8 MiB with `cat-file` sink draining so 512 KiB–8 MiB files retain Tier-0 scanning and TUI diffs while bounding memory on huge blobs.

### Security & Accuracy
- **SQL & secret precision (`src/sql.rs`, `src/rules.rs`, `src/lang/{mod,ts,py,rs,csharp,php,ruby}.rs`):** preserved multi-part `db.schema.table` names with strict `is_created_table` schema isolation, removed nondeterministic `added_columns` fallback, and added quote-parity `\'` handling (`is_mysql_escaped_quote`); tightened `is_placeholder_expr` and `has_placeholder_assignment_key` (stopping URL/`==` real-secret bypasses); scoped `is_sensitive_path` `auth` boundaries; added CI `bash -c`/`sh -c` ignored-failure detection and quote/backtick/attribute-aware `has_unquoted_comment_before`; fixed TS `cp_ns_aliases`/`cp_exec_aliases`, `jwt.verify` `ignoreExpiration: true`, unscoped `jwt.decode`, `.only`/`fit`/`fdescribe`/`xtest`/`.todo`/`.skip.each`, `sql_vars` for `+=`/`.=`, Rust inline `{id}` format captures, C# verbatim-string `Skip =`, PHP heredocs, Python `sqlalchemy.text`/`sa.text`, inline `#` comments in concatenated SQL, and Ruby `block` nodes.

### Fixed
- **Diff pairing & move detection (`src/delta.rs`, `src/lang/{cond,expr,ts,c_cpp}.rs`, `src/rules.rs`):** added guard `fallthrough_hash` arm-swap detection, symmetric `effective_assertions` (capping raw fallback at `<= 2`), `in_test`-keyed primitive/symbol moves, Tier-1 cross-file move sub-diffs (conditions, arithmetic, selections), helper/all-caller guard-move suppression, TS `abstract class`/object-literal/`DeclAttrs` extraction, C/C++ `#ifdef`/`extern "C"` traversal, and `expr.rs` `.at`/`.get(len - 1)`, chained/constant numeric index shifts (`First`/`Index`), expanded `is_string_producing_call`, and Python list/tuple `*` & path-var `/` skips.
- **Ingest & TUI fixes (`src/ingest.rs`, `src/tui/{state,diff_view,ui,actions}.rs`):** handled `TypeChange` (`100644` <-> `120000`) and unmerged `HEAD:<path>` baselines; ensured `apply_bundle` always rebuilds active diffs, guarded `s` staging to `WorkingTree`, skipped `syntax_cache` when `ast_skipped.is_some()`, aligned lossy UTF-8 highlight offsets, preserved syntax highlights across tab expansion, surfaced `(+N info)` in the TUI top bar, differentiated non-UTF-8 byte-only diffs, and made OSC 52 fallback-only with `drop(stdin)` before `child.wait()`.

## [0.2.1] - 2026-12-27

Arithmetic and collection-selection diff-delta rules, focused diff-window display, TypeScript/API severity calibration, and CI performance/reliability fixes.

### Added
- **Arithmetic operator change rule (`src/lang/expr.rs`, `src/delta.rs`, `src/rules.rs`):** added `arithmetic-operator-changed` (Medium / Signal) detecting binary arithmetic operator flips (`+`, `-`, `*`, `/`, `//`, `%`, `**`), compound assignments, `++`/`--`, and non-commutative operand swaps (`a - b` -> `b - a`) across TS/JS, Python, Rust, and Go with word-boundary domain confidence weighting and string/Path/algebraic-sign false-positive guardrails.
- **Collection selection / aggregation rule (`src/lang/expr.rs`, `src/delta.rs`, `src/rules.rs`):** added `data-selection-changed` (Medium / Signal) surfacing shifts between index access and aggregation/search strategies (`First`/`Last`/`Index`/`Min`/`Max`/`Sum`/`Average`/`Median`/`Reduce`/`Find`/`Filter`/`Some`/`Every`), expanding `RULE_CATALOG` from 29 to 31 rules with compound-pattern deduplication, Rust iterator-adapter normalization, and scalar `.min`/`.max` arity guards.

### Changed
- **Focused diff-window truncation (`src/report.rs`):** updated `truncate_evidence` for `text`, `prompt`, and `sarif` outputs to center a char-safe window around changed tokens (and pick the true diff separator over Rust/Python `->` return arrows) instead of end-truncating long signatures; JSON retains full untruncated signatures.
- **Severity calibration (`src/lang/ts.rs`, `src/delta.rs`, `src/rules.rs`):** calibrated TypeScript `public-api-changed` by breaking impact (optional add / param loosened to optional -> `Info`, required add / optional-to-required / additive or narrowing return -> `Medium`, required removal / incompatible return -> `High`, comment/format/reorder & canonical type no-ops suppressed) and promoted non-guard `condition-inverted` branches to `High` on word-bounded sensitive identifiers or symbol names (never file paths).

### Fixed
- **Performance & CI stability (`src/lang/mod.rs`, `src/lang/expr.rs`, `src/delta.rs`, `src/lib.rs`, `src/ingest.rs`, `.github/workflows/ci.yml`):** added ASCII `normalize_ws` and `comment_free_text` fast paths, identical-signature API diff short-circuit, `rayon` parallel Stage A and per-file rule evaluation, skipped CRLF scanning/copying on oversized blobs (`> MAX_AST_BYTES`), and switched macOS CI jobs to `macos-15-intel` to bypass the arm64 runner outage.

## [0.2.0] - 2026-12-23

JS/TS extraction coverage, condition/threshold diff-delta rules, richer finding context, extraction coverage reporting, and verify-intent prompt framing.

### Added
- **Expanded JS/TS function extraction (`src/lang/ts.rs`):** extracts non-exported `const`/`let`/`var` function expressions and arrow functions (unwrapping parens, `as`, `satisfies`, `<T>`, and `!`), `obj.prop` / `obj["prop"]` assignments, `exports.*` / `module.exports*`, class arrow fields, and `export default` functions/arrows (5/5 function forms).
- **Condition & threshold diff-delta rules (`src/lang/cond.rs`, `src/delta.rs`, `src/rules.rs`):** added `condition-inverted`, `condition-replaced`, and `threshold-changed` backed by a shared AST/NNF condition engine (TS/JS, Python incl. `elif`, Rust, Go), expanding `RULE_CATALOG` from 26 to 29 rules with De Morgan, operand-swap, arm-swap, integer-boundary, and pure-rename false-positive suppressions.
- **Finding confidence & structured context (`src/rules.rs`, `src/report.rs`):** added per-finding `confidence` (`high|medium|low`) and optional `context` (`before_snippet`, `after_snippet`, `old_line`, `new_line`, `guard_context`, `rationale`, `suggested_check`) in JSON (`schema_version = 1` additive) and SARIF 2.1.0 `properties`.
- **Extraction coverage reporting (`src/lib.rs`, `src/report.rs`):** added `coverage` summary (`files_read`, `files_behavioral`, `files_with_function_changes`, `files_without_function_changes`, `unmapped_files`) and per-file `unmapped_reason` across text, markdown, prompt, JSON, and SARIF `runs[].properties.coverage`.

### Changed
- **Prompt output framing (`src/report.rs`):** rewrote `--format prompt` to instruct reviewers/agents to verify intent before modifying, separate `High-Risk Alerts` from `Structural Deltas`, include confidence and rich context per finding, and explicitly warn on zero-finding diffs with unmapped behavioral files.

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
