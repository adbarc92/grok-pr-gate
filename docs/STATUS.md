# Status

As of 2026-12-24, `main` is at `feadb9d` (PR #17), with v0.2.0 launch hardening and Atlas v2 adoption on `feat/w3-v020-polish`. See the [roadmap](ROADMAP.md), [security model](SECURITY.md), and [work graph](work-graph.json).

`LICENSE`, `pyproject.toml`, `README.md`, and docs are aligned on the MIT license. The version (`0.2.0`) and runtime dependencies are unchanged.

## Shipped

| Area | State | Where (modules in `src/grok_pr_gate/`) |
| --- | --- | --- |
| PR review gate | `review` and `demo`; exit `0` PASS, `1` FAIL or NEEDS_HUMAN, `2` error | `cli.py`, `intake.py`, `schema.py`, `render.py` |
| API backend | Responses API tool loop, four read-only path-jailed tools, strict `json_schema` verdict, input-token ceiling (default 150k) | `backend_api.py`, `tools.py`, `pricing.py` |
| CLI backend | `grok --permission-mode plan --output-format json --json-schema` | `backend_cli.py` |
| Fenced worker (PR #2) | `grok-worker run` / `grok-pr-gate work`; modes `restricted`, `sandbox-shell`, `audit`; hash-snapshot grading; exits `0/1/2/3/75/124` | `worker.py`, `worker_cli.py`, `fence.py` |
| Worker hardening (PR #3) | Windows Job Object process-tree kill, secret env stripping, symlink/junction fence | `worker.py`, `fence.py` |
| Work graph (PR #4, #6) | `work-graph.json` and generated `work-graph.md`; PR #6 synced it | `docs/` |
| Research mode (PR #5) | `--mode research`: plan mode with web search/fetch, no shell/edit/subagents, any mutation exits `2`; `--json-schema PATH` validated before launch (bad schema exits `75`) | `worker.py`, `worker_cli.py` |
| Agent guide (PR #7, #8, #10) | `AGENTS.md`, with `CLAUDE.md` as `@AGENTS.md`. PR #10 moved version, no-shell, K1, exit-code, and flag rules into `tests/test_ablation_gates.py` | repo root |
| Docs sync (PR #9) | README documents `research` mode; ROADMAP live-demo wording fixed | `README.md`, `docs/ROADMAP.md` |
| Codex Wave 4 (PR #11) | 10 diff-parsing and envelope-verdict bugs fixed; regressions in `tests/test_codex_edge_cases.py` | see PR #11 |
| GitHub Action (PR #12, `d38cedb`) | The composite action pins `setup-uv` by SHA and reads inputs only through `env:`. It exposes `verdict`, `exit-code` and `report-path` and preserves exit codes `0/1/2`. | `action.yml`, `tests/test_action_yml.py` |
| License (PR #15/#16) | Aligned on MIT across `LICENSE`, `pyproject.toml`, `README.md`, and docs. | `LICENSE`, `pyproject.toml` |
| v0.2.0 launch hardening | Rename-aware floor risk tier, GNU diff tab-timestamp & quoted `copy to`, `--spec` path-jail, nonce-delimited prompt-injection framing, ReDoS guard, post-check worker tamper re-grading, `search_repo` / `extract_json_object` perf optimization, `docs/SECURITY.md`, Atlas v2 shadow Forms | `src/grok_pr_gate/`, `docs/SECURITY.md`, `docs/atlas/` |
| Recorded demos | `planted-fail-open` (FAIL, both planted defects), `clean-refactor` (PASS); both `--backend cli` | `examples/`, `fixtures/` |
| CI | `uv run ruff check .` and `uv run pytest -v` on `ubuntu-latest` and `windows-latest` | `.github/workflows/ci.yml` |

## Tests

The 14 test files under `tests/` define 154+ test functions covering 247+ offline cases (plus `tests/atlas_sabotage.py` proving all 3 Atlas shadow gates fail on deliberate invariant violations). Run `uv run --offline ruff check .` and `uv run --offline pytest -q`.

| File | Functions |
| --- | --- |
| `test_ablation_gates.py` | 9 |
| `test_action_yml.py` | 4 |
| `test_cli_backend.py` | 6 |
| `test_codex_edge_cases.py` | 30 |
| `test_examples_schema.py` | 7 |
| `test_fence.py` | 10 |
| `test_pricing_budget.py` | 8 |
| `test_responses_loop.py` | 8 |
| `test_tools_security.py` | 11 |
| `test_verdict_and_exit_codes.py` | 17 |
| `test_worker.py` | 17 |
| `test_worker_cli.py` | 3 |
| `test_worker_research.py` | 14 |

All tests run offline: no Grok API call, no `grok` binary. Symlink tests skip when the host cannot create symlinks. Tests that need `git` skip without it.

## Constraints

- **K1** applies to this public MIT repo. No private repo references, personal data, revenue targets or absolute local paths. `test_ablation_gates.py` and `test_action_yml.py` enforce part of this.
- **K2:** `uv run ruff check . && uv run pytest -v` stays green on Ubuntu and Windows.

## Known gaps

| Gap | Evidence | Node |
| --- | --- | --- |
| `--backend api` has never run live | README "What was actually run" says no live API call is recorded | `P-live-api-smoke` |
| No public release, no Marketplace listing | Code says `0.2.0`, but install is clone-only. `research` mode and `action.yml` landed after `0.2.0` was set, so `v0.3.0` is an option. Tag state not checked here | `G-v02-release` -> `P-v02-release` |
| `action.yml` has not run on a live runner | Only the offline contract test covers it | none |

`P-docs-hygiene`, `P-worker-research`, and `P-action-yml` are done.

## Next

| Node | Kind | Exec class | Ready now? |
| --- | --- | --- | --- |
| `P-live-api-smoke` | decision | computer-only (`external-send`) | needs owner's `XAI_API_KEY` and approval |
| `G-v02-release` | gate | remote-decision | owner ruling (default B: stay git-install-only), incl. `v0.2.0` vs `v0.3.0` |
| `P-v02-release` | task | computer-only (`prod-deploy`) | blocked on `G-v02-release` = A |

No autonomous task is ready. Everything left is an owner (Tier 2) item.

## Out of scope (from README)

GitHub App or webhook server, auto-merge or pushing to the PR, a shell or test execution inside the reviewer, and non-Grok providers.
