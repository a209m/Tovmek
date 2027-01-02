# Integrations

Ready-to-copy setups for wiring `tovmek` into AI coding agents and GitHub Actions. All examples assume `tovmek` is on your `PATH` (for local agent setups) and use zero LLM calls.

## Claude Code hook

Add a `Stop` hook in `.claude/settings.json` (project) or `~/.claude/settings.json` (global). When Claude finishes a turn, `tovmek check --format prompt --fail-on high` inspects the working-tree diff. If exit code is `1` (high alerts found), the hook prints the compact fix prompt to `stderr` and exits `2` so Claude Code feeds the findings straight back into the session to fix.

**macOS / Linux (`.claude/settings.json`):**

```json
{
  "hooks": {
    "Stop": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "out=$(tovmek check --format prompt --fail-on high); code=$?; if [ $code -eq 1 ]; then printf '%s\\n' \"$out\" >&2; exit 2; fi; exit 0"
          }
        ]
      }
    ]
  }
}
```

**Windows PowerShell (`.claude/settings.json`):**

```json
{
  "hooks": {
    "Stop": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "powershell -NoProfile -Command \"$out = tovmek check --format prompt --fail-on high; if ($LASTEXITCODE -eq 1) { [Console]::Error.WriteLine(($out -join [Environment]::NewLine)); exit 2 }; exit 0\""
          }
        ]
      }
    ]
  }
}
```

Use `--fail-on medium` if you also want Claude to review medium signals (removed guards, auth guard drops, unsafe HTML sinks, blocking calls in async functions).

## Cursor rule

Create `.cursor/rules/tovmek.mdc` in your repository:

```markdown
---
description: Run tovmek diff checks before finishing code edits
alwaysApply: true
---

Before finishing any multi-file or non-trivial code change:

1. Run `tovmek check --format prompt --fail-on high`.
2. If it exits `1`, fix every reported finding (or justify an inline `tovmek-ignore: <rule-id>` comment if intentionally safe) and re-run until it exits `0`.
3. Do not bypass findings by deleting test assertions, adding skip directives, or adding blanket lint suppressions.
```

## `AGENTS.md` / `CLAUDE.md`

Drop this block into `AGENTS.md` or `CLAUDE.md` for Codex, Claude Code, OpenCode, or other terminal agents:

```markdown
## Pre-commit diff check (`tovmek`)

Before finishing code changes or committing, run:

```sh
tovmek check --format prompt --fail-on high
```

Fix every reported finding and re-run until exit code is `0`. Never silence a finding by removing assertions, skipping tests, or adding blanket lint suppressions; use a scoped `tovmek-ignore: <rule-id>` only for verified false positives.
```

## GitHub Actions

### PR diff gate

Create `.github/workflows/tovmek.yml`:

```yaml
name: tovmek

on:
  pull_request:

jobs:
  diff-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - uses: a209m/Tovmek@v0.4.1
        with:
          version: v0.4.1
          range: origin/${{ github.base_ref }}..HEAD
          fail-on: high
          format: text
```

### PR check + GitHub Code Scanning (SARIF)

Write SARIF 2.1.0 to a file and upload it with `github/codeql-action/upload-sarif` (use `if: always()` on the upload step so alerts still appear in the Security tab when `tovmek` exits `1`):

```yaml
name: tovmek-sarif

on:
  pull_request:

permissions:
  contents: read
  security-events: write

jobs:
  diff-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: Run tovmek
        uses: a209m/Tovmek@v0.4.1
        with:
          version: v0.4.1
          range: origin/${{ github.base_ref }}..HEAD
          fail-on: high
          format: text
          sarif-file: tovmek.sarif

      - name: Upload SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: tovmek.sarif
```

### CLI SARIF output (`--sarif-out <PATH>`)

Write SARIF 2.1.0 to a file in addition to any stdout format (`text`, `json`, `md`, `prompt`, or `sarif`):

```sh
tovmek check --format md --fail-on high --sarif-out tovmek.sarif origin/main..HEAD
```

`--sarif-out` cannot be combined with `tovmek tui` or `--interactive`.

### Baseline ratchet

Adopt `tovmek` incrementally in repositories with pre-existing findings by recording a baseline and failing only on new regressions:

```sh
# 1. Record current findings
tovmek --write-baseline tovmek-baseline.json origin/main..HEAD

# 2. Gate CI/PR diffs against the baseline (only net-new findings fail)
tovmek check --baseline tovmek-baseline.json --fail-on high origin/main..HEAD
```

`verified-secret` and `merge-conflict-marker` are never suppressed by a baseline. Modifying the baseline file itself emits `sensitive-surface-touched` so changes to suppressed findings remain visible during review.

### Action inputs

| Input | Default | Description |
| --- | --- | --- |
| `version` | `latest` | Release tag (`v0.4.1`, etc.) or `latest` |
| `range` | *(auto)* | Git range (e.g. `origin/main..HEAD`); defaults to PR base or `HEAD~1..HEAD` |
| `fail-on` | `high` | Exit `1` threshold: `none`, `high`, or `medium` |
| `format` | `text` | Stdout format: `text`, `json`, `md`, `prompt`, or `sarif` |
| `config` | `""` | Optional path to `.tovmek.toml` |
| `sarif-file` | `""` | Optional path to write SARIF 2.1.0 output (passed to `--sarif-out`) |

### Action outputs

| Output | Description |
| --- | --- |
| `sarif-file` | Path to the generated SARIF 2.1.0 file when `sarif-file` input was set and analysis succeeded (exit `0` or `1`) |
| `version` | Resolved `tovmek` release tag (e.g. `v0.4.1`) |
| `exit-code` | Exit code returned by `tovmek` (`0`, `1`, or `2`) |

## MCP server

Build or install `tovmek` with the optional `mcp` feature flag (zero extra crate dependencies):

```sh
cargo install --path . --features mcp --locked
```

Configure a stdio MCP client (Claude Code, Cursor, or any MCP-compatible host) to invoke `tovmek mcp`:

```json
{
  "mcpServers": {
    "tovmek": {
      "command": "tovmek",
      "args": ["mcp"]
    }
  }
}
```

The server exposes 3 strictly read-only tools:

- `analyze_diff` — analyze working-tree (`staged: false`, no `range`), staged (`staged: true`), or revision-range (`range: "origin/main...HEAD"`) diffs with optional `repo`, `config`, `baseline`, `format` (`prompt`, `json`, `md`, `text`, `sarif`), and `include_stats` (defaults to `true`). For `json` and `sarif`, compression stats are returned in a second content block so the first block remains valid JSON/SARIF.
- `explain_finding` — return default severity, kind, summary, `suppression_hint`, and `allows_wildcard_ignore` for a given `rule_id`.
- `list_rules` — list the rule catalog, optionally filtered by `severity` (`High`, `Medium`, or `Info`).
