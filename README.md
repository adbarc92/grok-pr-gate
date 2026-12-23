# grok-pr-gate

[![CI](https://img.shields.io/github/actions/workflow/status/adbarc92/grok-pr-gate/ci.yml?branch=main&label=CI)](https://github.com/adbarc92/grok-pr-gate/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.12%2B-blue)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Cross-family adversarial pull-request review and a fail-closed merge gate, powered by Grok.

`grok-pr-gate` reads a diff, asks **grok-4.7** for a strict JSON verdict, and exits `0`, `1`, or `2` so a merge gate can block on the result. The model may only use four read-only, path-jailed tools. It never gets a shell.

## Built with Grok

- **Model:** `grok-4.7`
- **Grok API.** `POST https://api.x.ai/v1/responses` with multi-turn function calling and strict `text.format` `json_schema` structured outputs. Authenticate with `XAI_API_KEY`.
- **Grok Build CLI.** Subscription runs with zero extra API spend:

  ```text
  grok --permission-mode plan --output-format json --json-schema ... --prompt-file ...
  ```

- **Docs followed:**
  - https://docs.grok.com/developers/quickstart
  - https://docs.grok.com/developers/models
  - https://docs.grok.com/developers/tools/function-calling
  - https://docs.grok.com/developers/model-capabilities/text/structured-outputs
  - https://docs.grok.com/build/overview

## Why cross-family, read-only review

A reviewer from the same model family that wrote the patch shares that model's blind spots. A second family, given the diff and the surrounding files, catches the defects the authoring model rationalized away. The planted fixture in this repo is that case: a policy loader that fails open, and a storage prefix check that absolute paths, `..`, and prefix-sibling paths walk through.

The API backend gives the model four read-only functions and a path jail. There is no shell in that loop, so a review cannot `curl`, rewrite the tree, or escape the checkout the way a brittle headless shell agent can. The CLI backend is the same idea on a subscription: `grok` runs in plan mode and returns JSON. It does not apply a patch.

Exit codes are the merge contract:

| Code | Meaning |
| --- | --- |
| `0` | `PASS`, and no blocking findings |
| `1` | `FAIL` or `NEEDS_HUMAN` (also a `PASS` that still carries blockers; that case is rewritten to `FAIL`) |
| `2` | Error: config, schema, backend, or intake failure |

`0` passes the gate. `1` blocks it. `2` is a broken run, not a quiet approval.

## Demo

![grok-pr-gate planted-fail-open demo](docs/demo.png)

The screenshot is `render_rich` on the recorded verdict in [`examples/planted-fail-open.json`](examples/planted-fail-open.json), from:

```bash
uv run grok-pr-gate demo --case planted-fail-open
```

| Fixture | Verdict | Exit | What the recorded run shows |
| --- | --- | --- | --- |
| [`planted-fail-open`](examples/planted-fail-open.json) | `FAIL` | `1` | Both planted defects caught: `policy-fail-open` and `storage-prefix-bypass` |
| [`clean-refactor`](examples/clean-refactor.json) | `PASS` | `0` | Equivalent path check extracted to a helper. 0 blocking findings |

```bash
uv run grok-pr-gate demo --case planted-fail-open
uv run grok-pr-gate demo --case clean-refactor
```

`demo` reviews the bundled diffs under `fixtures/` against `fixtures/sample-repo`. It does not read your current git status.

## Quickstart

**Prerequisites.** [uv](https://docs.astral.sh/uv/), Python 3.12+, and one of:

- `grok login` (Grok Build subscription) for `--backend cli`
- `XAI_API_KEY` from https://console.x.ai for `--backend api`

```bash
export XAI_API_KEY=...
```

```powershell
$env:XAI_API_KEY=...
```

`--backend auto` (the default) uses `api` when `XAI_API_KEY` is set, and `cli` otherwise. Override with `--backend api` or `--backend cli`. The default model is `grok-4.7` (`GROK_MODEL` or `--model` overrides it).

```bash
uv sync
uv run grok-pr-gate demo
```

`demo` with no `--case` runs `planted-fail-open`.

Review a real checkout from the repo root:

```bash
uv run grok-pr-gate review --base main
uv run grok-pr-gate review --staged
uv run grok-pr-gate review --commit-range HEAD~3..HEAD
uv run grok-pr-gate review --pr 42
uv run grok-pr-gate review --base main --spec docs/spec.md
uv run grok-pr-gate review --base main --format json
uv run grok-pr-gate review --base main --format markdown
```

`--format rich` is the default terminal panel. `json` is the verdict object on stdout. `markdown` is a pull-request comment body. `--out path` also writes the same rendering to a file. `--pr` needs `gh` authenticated for that repository.

## GitHub Action (Marketplace)

[`action.yml`](action.yml) is a composite action. It installs uv with a SHA-pinned `astral-sh/setup-uv`, runs `grok-pr-gate review` from the action's own locked environment, and exits with the review's code. The job passes on `0` and fails on `1` or `2`.

```yaml
name: grok-pr-gate
on:
  pull_request:

permissions:
  contents: read
  pull-requests: read

jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      - id: gate
        uses: adbarc92/grok-pr-gate@v0.2.0
        with:
          pr: ${{ github.event.pull_request.number }}
          xai-api-key: ${{ secrets.XAI_API_KEY }}
```

The `v0.2.0` tag and the Marketplace listing will follow the owner's release approval (`G-v02-release` in [`docs/ROADMAP.md`](docs/ROADMAP.md)). Until then, pin a full commit SHA from `main`. Pin third-party actions such as `actions/checkout` to full SHAs as well.

| Input | Default | Notes |
| --- | --- | --- |
| `pr` | `''` | PR number, read with `gh pr diff`. Uses `github.token` unless `GH_TOKEN` or `GITHUB_TOKEN` is already set |
| `base` | `''` | Git ref to diff the checkout against, such as `origin/main`. Fetch enough history. Set exactly one of `pr` or `base`; neither (or both) exits `2` |
| `backend` | `auto` | `auto`, `api`, or `cli`. Hosted runners have no `grok` binary, so pass `xai-api-key` |
| `model` | `''` | Empty uses `GROK_MODEL` or `grok-4.7` |
| `max-input-tokens` | `150000` | Input-token ceiling for the API tool loop |
| `format` | `markdown` | `markdown`, `json`, or `rich` |
| `spec` | `''` | Optional spec, ADR, or standards file, relative to the repo root |
| `out` | `grok-pr-gate-verdict.md` | Report path. An existing file there is removed before the run |
| `xai-api-key` | `''` | Exported as `XAI_API_KEY`. Never printed |

Outputs: `verdict` (`PASS`, `FAIL`, `NEEDS_HUMAN`, or `UNKNOWN` when the format is `rich`, the run errored, or no report was written), `exit-code` (`0`, `1`, or `2`), and `report-path` (empty when no report was written).

The action fails closed:

- Inputs reach the shell only through `env:`, never by template expansion inside `run:`.
- Any exit code other than `0`, `1`, or `2` is reported as `2`. An exit `0` without a `PASS` report in `json` or `markdown` format is also reported as `2`.
- On `pull_request`, PRs from forks get no secrets. With no key, `auto` falls back to `cli`, which is not installed on hosted runners, so the gate exits `2` instead of passing. Prefer `pull_request` over `pull_request_target`, which runs with secrets against untrusted PR content.

`tests/test_action_yml.py` checks the action's contract offline. This tree does not claim a recorded run of the action on a live runner.

## How it works

```mermaid
flowchart TD
  intake["Intake: base, staged, commit range, PR number, or diff file"]
  floor["Floor risk tier from changed paths"]
  backend{"Grok backend"}
  api["api: Responses API, four read-only tools, path jail"]
  cli["cli: grok plan mode, JSON schema on stdout"]
  verdict["Strict json_schema review verdict"]
  invariants["Fail-closed invariants: floor tier, PASS with blockers becomes FAIL"]
  exit0["exit 0 PASS"]
  exit1["exit 1 FAIL or NEEDS_HUMAN"]
  exit2["exit 2 error"]
  intake --> floor --> backend
  backend --> api --> verdict
  backend --> cli --> verdict
  verdict --> invariants
  invariants --> exit0
  invariants --> exit1
  invariants --> exit2
```

Intake sets a floor risk tier from the paths in the diff. `gate_or_policy` covers CI, `CODEOWNERS`, lockfiles, Dockerfiles, and policy files. `security_sensitive` covers auth, crypto, token, secret, and permission paths. The model may raise the tier. It cannot lower it. A `PASS` that still lists blocking findings is rewritten to `FAIL` before the exit code is chosen.

### Read-only tools

The API loop exposes exactly these four functions. Each path is rejected unless it is relative and resolves inside the repository root.

| Tool | Returns |
| --- | --- |
| `list_changed_files` | Each changed path with status, additions, deletions, risk tier, and a sensitive flag |
| `get_diff_hunk` | The unified diff for one changed file, truncated past `max_lines` |
| `read_file_slice` | A numbered file slice, at most 200 lines |
| `search_repo` | Regex matches, or a literal scan when the regex is invalid |

The path jail rejects `..`, absolute paths, UNC paths, and Windows drive paths. Containment is a separator-bounded prefix after `resolve()`, so a sibling such as `repo-secret` is not inside `repo`, and a symlink that lands outside the root is rejected. Secret names (`.env`, `.key`, `.pem`, `.git/`, `id_rsa*`) are denied. Binary files (NUL bytes) and files larger than 2 MiB are denied. The jail does not execute a shell, write files, or open the network.

On the verdict turn the request sets `tool_choice` to `none` and requires the strict `review_verdict` JSON schema (`additionalProperties: false`, every property required). Token totals and the tool trace stored on the verdict are the counts this process observed, not the model's own accounting.

### Pricing and the input budget

`grok-4.7` rates from https://docs.grok.com/developers/models (read 2026-12-06), per million tokens:

| Prompt size | Input | Cached input | Output |
| --- | --- | --- | --- |
| under 200k | $2.00 | $0.50 | $6.00 |
| 200k and above | $4.00 | $1.00 | $12.00 |

A prompt of 200,000 input tokens or more is billed entirely at the doubled rate. Cached tokens are billed at the cached rate and are not also billed as uncached input. `--max-input-tokens` defaults to `150000`. The guard counts cumulative input tokens across the tool loop and refuses the next request before that ceiling is crossed, which keeps a default run under the 200k tier.

Subscription CLI runs are still priced with the same table so the verdict can show an estimate. `billing_mode` is `subscription_cli` or `api_payg`. The estimate is not an invoice.

## Fenced Headless Worker (`grok-worker` / `grok-pr-gate work`)

v0.2.0 adds a mechanical, fail-closed worker harness around the Grok Build CLI (`grok`) so multi-agent orchestrators can dispatch Grok as a stateless Red→Green patch generator alongside `grok-pr-gate review`.

```bash
uv run grok-worker run \
  --cwd /path/to/worktree \
  --prompt-file task-packet.md \
  --mode restricted \
  --model grok-4.7 \
  --freeze tests \
  --allow src \
  --check "uv run pytest -q" \
  --report worker-report.json
```

The same options are available via `uv run grok-pr-gate work ...`.

### Worker modes

| Mode | Capabilities | Fence |
| --- | --- | --- |
| `restricted` (default) | File read/edit/write inside `--cwd` only | No shell (`run_terminal_cmd`), no web, no subagents |
| `sandbox-shell` | Local build/test commands allowed | Denies `git push`, `gh`, `curl`, `wget`, `pwsh`/`powershell`; sets `GIT_ALLOW_PROTOCOL=file`, `GIT_TERMINAL_PROMPT=0`; strips credential env vars |
| `audit` | Read-only `--permission-mode plan` | Disallows shell, edits, and web; any workspace mutation exits `2` (`TAMPERED`) |
| `research` | Read-only `--permission-mode plan` with web search/fetch enabled | Disallows shell, edits, and subagents; any workspace mutation exits `2` (`TAMPERED`) |

Every mode also gets `--no-memory --no-subagents`. For structured output, pass `--json-schema PATH` (on `grok-worker run` or `grok-pr-gate work`). The file must parse to a JSON object. It is validated before the snapshot and launch, then passed through to `grok --json-schema`. A bad schema exits `75` and `grok` is never launched without it.

### Fail-closed mechanical grading & exit codes

Before launching `grok`, `grok-worker` snapshots SHA-256 hashes (and symlink/junction targets) of the workspace. `.git/config`, `.git/hooks`, `.github`, `.claude`, `.grok`, and `hooks` are **always frozen**, in addition to any `--freeze` paths. Grading never trusts the model's prose summary:

| Exit | Status | Meaning |
| --- | --- | --- |
| `0` | `PASS` | Fence intact, all edits inside `--allow`, every `--check` passed |
| `1` | `CHECKS_FAILED` | Fence intact, but a `--check` command failed or timed out |
| `2` | `TAMPERED` | Any frozen path (or any file in the read-only `audit` and `research` modes) was modified, created, or deleted; checks are skipped |
| `3` | `SCOPE_VIOLATION` | Edits fell outside `--allow`; checks are skipped |
| `75` | `COULD_NOT_RUN` | Missing binary, bad arguments or invalid `--json-schema`, non-zero `grok` exit, invalid JSON envelope, or Grok error |
| `124` | `TIMEOUT` | Worker exceeded `--timeout` (process tree killed and reaped) |

## Integrating with multi-agent orchestrators & Grok Bot

`grok-pr-gate` is a single process with a stable contract: JSON on stdout, a verdict file if you pass `--out`, and exit `0` / `1` / `2`. Orchestrators do not parse terminal panels.

That contract is how it plugs into Alex's public repos [command-center](https://github.com/adbarc92/command-center) and [appforge](https://github.com/adbarc92/appforge). A worker checks out the PR, runs:

```bash
uv run grok-pr-gate review --pr "$PR_NUMBER" --format json
```

and branches on the exit code. `0` continues the pipeline. `1` stops the merge and surfaces `blocking_findings`. `2` retries or pages a human. The JSON is the whole verdict: risk tier, evidence, minimal fixes, tool trace, and token cost.

[Grok Bot](https://docs.grok.com/grok-bot/overview) can own that as one job. Hand a bot a single repeating task and keep merge, send, and production actions behind approval:

```text
Job: PR gate for this repo.
On each open pull request, run: uv run grok-pr-gate review --pr <number> --format json
Exit 0 is PASS. Exit 1 blocks (FAIL or NEEDS_HUMAN). Exit 2 is an error.
Post the JSON summary to the PR and stop for approval.
Do not merge.
```

## Running offline tests & lint

From the repo root. Neither command calls the Grok API or the `grok` binary.

```bash
uv run ruff check .
uv run pytest
```

`uv run pytest -v` is the same suite with test names. CI runs both on Ubuntu and Windows (see `.github/workflows/ci.yml`).

## Limitations, One-Day Scope & Honest Status

Intentionally out of scope:

- No GitHub App and no webhook server
- No auto-merging and no push back to the pull request
- No shell, and no test execution, inside the reviewer
- No provider backends other than Grok (`api` and `cli`)

**What was actually run.** The verdicts in [`examples/planted-fail-open.json`](examples/planted-fail-open.json) and [`examples/clean-refactor.json`](examples/clean-refactor.json) were executed live against `grok-4.7` with `--backend cli` on a Grok subscription (`billing_mode` is `subscription_cli`). `--backend api` is implemented against the official Responses API (multi-turn function calling, strict `json_schema` structured outputs, the four-tool jail, and the input-token ceiling). That path is covered by offline tests that mock the multi-turn client. It is ready for a live `XAI_API_KEY`. This tree does not claim a recorded live API call.

This is a standalone open-source tool and a demo for reviewers. It is not a hosted production service.

## License

MIT. See [LICENSE](LICENSE).
