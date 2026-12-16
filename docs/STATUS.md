# Status

Snapshot of `grok-pr-gate` at `01daf9c` (PR #3), 2026-12-15. Package version `0.2.0` (`pyproject.toml`, `src/grok_pr_gate/__init__.py`). Plan: [`ROADMAP.md`](ROADMAP.md). Machine-readable graph: [`work-graph.json`](work-graph.json).

## Shipped

| Area | State | Where (`src/grok_pr_gate/`) |
| --- | --- | --- |
| PR review gate | `review` and `demo`; exit `0` PASS, `1` FAIL or NEEDS_HUMAN, `2` error | `cli.py`, `intake.py`, `schema.py`, `render.py` |
| API backend | Responses API tool loop, four read-only path-jailed tools, strict `json_schema` verdict, input-token ceiling (default 150k) | `backend_api.py`, `tools.py`, `pricing.py` |
| CLI backend | `grok --permission-mode plan --output-format json --json-schema` | `backend_cli.py` |
| Fenced worker (PR #2) | `grok-worker run` / `grok-pr-gate work`; modes `restricted`, `sandbox-shell`, `audit`; hash-snapshot grading; exits `0/1/2/3/75/124` | `worker.py`, `worker_cli.py`, `fence.py` |
| Worker hardening (PR #3) | Windows Job Object process-tree kill, secret env stripping, symlink/junction fence | `worker.py`, `fence.py` |
| Recorded demos | `planted-fail-open` (FAIL, both planted defects), `clean-refactor` (PASS); both `--backend cli` | `examples/`, `fixtures/`, `docs/demo.png` |
| CI | `uv run ruff check .` and `uv run pytest -v` on `ubuntu-latest` and `windows-latest` | `.github/workflows/ci.yml` |

## Tests

9 files under `tests/`, 87 test functions, 92 collected cases (two parametrized tests add 5). These numbers come from reading the source. This snapshot did not re-run the suite.

| File | Functions |
| --- | --- |
| `test_cli_backend.py` | 6 |
| `test_examples_schema.py` | 7 |
| `test_fence.py` | 10 (+2 parametrized cases) |
| `test_pricing_budget.py` | 8 |
| `test_responses_loop.py` | 8 |
| `test_tools_security.py` | 11 |
| `test_verdict_and_exit_codes.py` | 17 |
| `test_worker.py` | 17 (+3 parametrized cases) |
| `test_worker_cli.py` | 3 |

Every test runs offline, with no Grok API call and no `grok` binary. Symlink tests skip when the host cannot create symlinks (common on Windows without Developer Mode). Two tests skip when `git` is missing. `test_recorded_examples_match_the_verdict_schema` validates every `examples/*.json`.

## Constraints

- **K1:** this is a public MIT repo. It must contain no private repo references, personal data, or local paths outside the repo.
- **K2:** `uv run ruff check . && uv run pytest -v` stays green on Ubuntu and Windows.

## Known gaps

| Gap | Evidence | Node |
| --- | --- | --- |
| No coding-agent guide | No `AGENTS.md` or `CLAUDE.md` at the repo root | `P-docs-hygiene` |
| The worker has no read-only mode that can search the web or X, and no structured output | `WORKER_MODES` is `restricted`, `sandbox-shell`, `audit`. `audit` disallows `web_search` and `web_fetch`. `worker_cli.py` has no `--json-schema` | `P-worker-research` |
| `--backend api` has never run live | README "What was actually run" says no live API call is recorded | `P-live-api-smoke` |
| No public release | Version is `0.2.0` in code, but install is a git clone only. Tag state was not checked from this worktree | `G-v02-release` -> `P-v02-release` |

## Next

| Node | Kind | Exec class | Ready now? |
| --- | --- | --- | --- |
| `P-docs-hygiene` | task | autonomous | yes |
| `P-worker-research` | task | autonomous | yes |
| `P-live-api-smoke` | decision | computer-only (`external-send`) | needs owner's `XAI_API_KEY` and approval |
| `G-v02-release` | gate | remote-decision | owner ruling (default B: stay git-install-only) |
| `P-v02-release` | task | computer-only (`prod-deploy`) | blocked on `G-v02-release` = A |

The two autonomous tasks write disjoint paths and can run in parallel.

## Out of scope (from README)

GitHub App or webhook server, auto-merge or pushing to the PR, a shell or test execution inside the reviewer, and non-Grok providers.
