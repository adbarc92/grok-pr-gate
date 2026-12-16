# AGENTS.md

`grok-pr-gate` (v0.2.0, Python 3.12+, uv, MIT) has two parts. The first is a fail-closed PR review gate: Grok returns a strict JSON verdict and the process exits `0`/`1`/`2`. The second is a fenced headless `grok` worker graded by workspace hash snapshots. Entry points (`pyproject.toml`): `grok-pr-gate` -> `grok_pr_gate.cli:main`, `grok-worker` -> `grok_pr_gate.worker_cli:main`. Human docs are in `README.md`. Plan and state are in `docs/STATUS.md`, `docs/ROADMAP.md`, and `docs/work-graph.json`.

## Architecture (`src/grok_pr_gate/`)

| Module | Responsibility |
| --- | --- |
| `__init__.py` | `__version__` (keep in sync with `pyproject.toml`) |
| `cli.py` | `grok-pr-gate` argparse: `review`, `demo`, `work`. Picks the backend (`auto` = `api` if `XAI_API_KEY` is set, else `cli`). Any exception exits `2`. `work` passes worker exit codes through untouched |
| `intake.py` | Unified-diff parsing; `git diff` / `gh pr diff` with list argv and `shell=False`; rejects option-like revisions; `classify_risk_tier` sets the floor tier |
| `schema.py` | Pydantic verdict models (`extra="forbid"`), `EXIT_PASS/FAIL/ERROR = 0/1/2`, `enforce_verdict_invariants`, strict `verdict_json_schema()` |
| `render.py` | Verdict output as `rich`, `json`, or `markdown` |
| `backend_api.py` | Responses API tool loop (`tool_choice="none"` + strict `review_verdict` schema on the final turn). Token totals and tool trace are overwritten with observed values. Secret-path hunks are redacted. `xai-` keys are scrubbed from errors |
| `backend_cli.py` | `grok --permission-mode plan --output-format json --json-schema ... --prompt-file ...` with `--no-memory --no-subagents --disable-web-search` and third-party hooks disabled. Parses the JSON envelope |
| `tools.py` | `RepoToolJail`: the four read-only tools and the path jail. No shell, no writes, no network |
| `pricing.py` | grok-4.7 rates, 200k-tier doubling, `TokenBudgetGuard` (refuses before the ceiling is crossed) |
| `worker.py` | `run_worker`: argv per mode, secret-stripped env, process-tree kill (Windows Job Object / POSIX process group), grading, `--check` runs, `scrub_secrets` |
| `worker_cli.py` | `grok-worker run` options (shared with `grok-pr-gate work`); validates `--json-schema` before launch; JSON or rich report |
| `fence.py` | `capture_snapshot` / `grade_workspace`: SHA-256 plus symlink/junction markers, freeze and allow matching |

Tests: `tests/test_*.py` (one file per area). Review fixtures: `fixtures/*.diff` against `fixtures/sample-repo/`. Recorded verdicts: `examples/*.json`. CI: `.github/workflows/ci.yml` (Ubuntu and Windows).

## Verify

```bash
uv sync
uv run ruff check .        # ruff: py312, line-length 100, rules E4 E7 E9 F I UP
uv run pytest -v           # fully offline; no Grok API call, no grok binary
# offline/cached env: uv run --offline ruff check . && uv run --offline pytest -v
```

Both must pass on Ubuntu and Windows (K2). `uv run grok-pr-gate demo --case planted-fail-open` (expect exit `1`) and `--case clean-refactor` (expect exit `0`) are **not** offline. They call the real backend (`grok` login or `XAI_API_KEY`) and send fixture content to xAI. Run them only with the owner's approval.

Test conventions: patch `subprocess.run` on the module under test (`grok_pr_gate.worker`, `.backend_cli`, or `.intake`), inject `client=` into `review_with_api`, and pass `--grok-bin fake-grok`. Symlink tests skip when the host cannot create symlinks, and git-dependent tests skip without `git`. `test_recorded_examples_match_the_verdict_schema` validates every `examples/*.json`.

## Review gate invariants (do not weaken)

- **Exit codes:** `0` = `PASS` with zero blocking findings. `1` = `FAIL` or `NEEDS_HUMAN`, or any verdict with blockers. `2` = any error (config, intake, backend, schema, budget). An error must never map to `0`.
- `enforce_verdict_invariants` rewrites a `PASS` with blockers to `FAIL`. It raises `risk_tier` to the intake floor and never lowers it (`standard` < `security_sensitive` < `gate_or_policy`).
- The reviewer never gets a shell. The API loop exposes exactly four tools: `list_changed_files`, `get_diff_hunk`, `read_file_slice` (max 200 lines), and `search_repo` (max 100 matches; skips `.git`, `.venv`, `node_modules`; never follows symlinked dirs). Unknown tool arguments are rejected.
- **Path jail (`tools.py`):** `_user_relpath` rejects empty, NUL/CR/LF, any `:` (drive/stream), `//` (UNC), leading `/` (absolute), and `.`/`..` segments. `path_is_inside` then compares `resolve()`d, `normcase`d paths with a separator-bounded prefix, so `repo-secret` is not inside `repo` and a symlink that resolves outside the root is rejected. The secret check runs again on the resolved path.
- **Denied content:** `is_secret_relpath` (any `.git` segment, `.env`, `.env.*` except `.env.example`, `*.pem`, `*.key`, `id_rsa*`), non-regular files, files over 2 MiB, NUL bytes (binary), and non-UTF-8 files. Tool errors are scrubbed of host paths.
- The input-token ceiling (`--max-input-tokens`, default 150000) is enforced cumulatively across the loop. Exceeding it is a `BackendError`, which exits `2`.

## Worker fence invariants (do not weaken)

| Exit | Status | Meaning |
| --- | --- | --- |
| `0` | `PASS` | Fence intact, edits inside `--allow`, every `--check` passed |
| `1` | `CHECKS_FAILED` | A `--check` failed or timed out (checks stop at the first failure) |
| `2` | `TAMPERED` | Frozen path changed, or any change in a read-only mode; checks skipped |
| `3` | `SCOPE_VIOLATION` | Change outside a non-empty `--allow`; checks skipped |
| `75` | `COULD_NOT_RUN` | Missing binary, bad args or `--json-schema`, non-zero grok exit, invalid envelope, `is_error` |
| `124` | `TIMEOUT` | grok exceeded `--timeout`; the process tree is killed and reaped with a bounded wait |

- **Precedence:** `TAMPERED` > `SCOPE_VIOLATION` > `CHECKS_FAILED` > `PASS`. Observed tampering also overrides `TIMEOUT` and `COULD_NOT_RUN`. Grading uses only the snapshot diff, never the model's prose.
- **Always frozen** (`fence.ALWAYS_FROZEN_PATHS`): `.git` (only `.git/config` and the `.git/hooks` tree are snapshotted), `.github`, `.claude`, `.grok`, `hooks`, plus any `--freeze` paths. Frozen matching is case-folded. Allow matching is case-folded only on case-insensitive filesystems. All prefix checks are separator-bounded (`src` never matches `src-evil`).
- Fence paths reject traversal, absolute, UNC, drive/stream, NUL, and whitespace-padded input (`FenceError`). Symlinks are recorded, never followed. A new or retargeted link that escapes the root or targets a frozen path counts as `TAMPERED`.
- **Modes (`worker._MODE_FLAGS`):** every mode gets `--no-memory --no-subagents`.
  - `restricted` (default): edits only; no `run_terminal_cmd`, web, `monitor`, or `Agent`.
  - `sandbox-shell`: shell allowed, but `--deny` blocks `git push`, `gh`, `curl`, `wget`, `pwsh`, `powershell`.
  - `audit`: `--permission-mode plan`; shell, edits, and web disallowed.
  - `research`: `--permission-mode plan`; shell, edits, `monitor`, and `Agent` disallowed; web stays on (no `--disable-web-search`).
  - `audit` and `research` are `_READ_ONLY_MODES`, so any create, modify, or delete is `TAMPERED`. The fence is the guarantee, not the tool list.
- **`--json-schema PATH`** must parse to a JSON object (no NaN/Infinity, must not start with `-`). It is validated before the snapshot and launch. A bad schema exits `75`, and grok never runs without it.
- **Argv/env hardening:** `--model`/`--effort` must match `[A-Za-z0-9][A-Za-z0-9._:/-]*` (no option injection). The prompt goes to a temp file outside the workspace. `build_worker_env` strips secret names and suffixes (`*_TOKEN`, `*_API_KEY`, `*_SECRET`, `XAI_API_KEY`, `GH_TOKEN`, `SSH_AUTH_SOCK`, ...) and sets `GIT_ALLOW_PROTOCOL=file`, `GIT_TERMINAL_PROMPT=0`, and `GH_CONFIG_DIR` to the null device. Checks run with the same stripped env. All report text passes through `scrub_secrets`.

## Rules for agents

- **Zero secrets:** never commit `.env`, keys, or tokens (`.gitignore` covers `.env*`, `*.key`, `*.pem`). Only `.env.example` is tracked. `XAI_API_KEY` comes from the environment.
- **No bypasses:** do not skip, xfail, or loosen tests to go green. Do not edit frozen oracle tests to fit an implementation. Do not use `--no-verify`. Do not add `shell=True` for git/gh/grok (only user `--check` commands use a shell). Do not route `work` exits through the review error handler.
- **Tests stay offline:** no network, no real `grok` invocation, and no live API call in `tests/`.
- **K1 (public MIT repo):** no private repo references, personal data, revenue targets, or absolute local paths in code, docs, examples, or commit messages. Example verdicts come only from the public `fixtures/`.
- **K2:** `uv run ruff check . && uv run pytest -v` stays green on Ubuntu and Windows.
