# Roadmap

This is the plan for `grok-pr-gate` after `01daf9c` (PR #3). Current state is in [`STATUS.md`](STATUS.md). Each node section below matches a node in [`work-graph.json`](work-graph.json). The section anchor is the node's `source`.

## Constraints

- **K1. Public MITNC-1.0 repo.** Do not add private repo references, personal data, revenue targets, or local filesystem paths outside this repo. This applies to code, docs, examples, and commit messages. Example verdicts must come from the public `fixtures/`.
- **K2. Green on both OSes.** `uv run ruff check . && uv run pytest -v` must pass on `ubuntu-latest` and `windows-latest` (`.github/workflows/ci.yml`). Tests stay offline, with no live API call and no `grok` binary.

## Graph

```text
P-docs-hygiene     autonomous, no deps   (done, PR #7)
P-worker-research  autonomous, no deps   (done, PR #5)

P-live-api-smoke ··soft··> G-v02-release ──hard──> P-v02-release
(external-send)            (owner ruling)          (prod-deploy, undo hard)
```

The two autonomous tasks wrote disjoint paths and have both merged. No open node shares a `writes` path with another unordered open node.

## P-docs-hygiene

**Add `AGENTS.md` and `CLAUDE.md`.** Task, autonomous, size S, undo cheap.

**Why.** The README is written for human reviewers. A coding agent in this repo needs a short map of the code, the exact verification commands, and the invariants it must not weaken.

**Scope.**

- `AGENTS.md`, kept concise (aim for under 150 lines):
  - **Architecture.** One line per module in `src/grok_pr_gate/`: `cli`, `intake`, `schema`, `render`, `backend_api`, `backend_cli`, `tools`, `pricing`, `worker`, `worker_cli`, and `fence`.
  - **Verify.** `uv run ruff check . && uv run pytest -v` are the offline verification commands. The two demos, `uv run grok-pr-gate demo --case planted-fail-open` and `uv run grok-pr-gate demo --case clean-refactor`, are not offline: they call the live backend (`grok` login or `XAI_API_KEY`), send fixture content to xAI, and need owner approval.
  - **Security invariants:**
    - The reviewer never gets a shell. It has exactly four read-only tools.
    - The path jail rejects `..`, absolute, UNC, and drive paths. Containment is a separator-bounded check after `resolve()`. Symlink escapes are rejected, and secret names, binary files, and files over 2 MiB are denied.
    - Review exits are `0` (PASS), `1` (FAIL or NEEDS_HUMAN), and `2` (error). A PASS that still lists blockers is rewritten to FAIL. The model may raise the floor risk tier but never lower it.
    - Worker grading uses only the hash snapshot and never the model's prose. The always-frozen paths are `.git/config`, `.git/hooks`, `.github`, `.claude`, `.grok`, and `hooks`. Exit precedence is `TAMPERED` > `SCOPE_VIOLATION` > `CHECKS_FAILED` > `PASS`.
    - Tests stay offline.
    - K1 and K2.
- `CLAUDE.md`: a single line, `@AGENTS.md`.

**Done when.** Both files exist at the repo root. Every module, command, and path that `AGENTS.md` names exists in the tree. Neither file contains a local path or a private reference (K1).

**Verify.** `uv run ruff check . && uv run pytest -v`

**Undo.** Delete the two files.

## P-worker-research

**Add a read-only `research` worker mode and `--json-schema` passthrough.** Task, autonomous, size M, undo wide.

**Why.** `audit` is the only read-only mode, and it disallows `web_search` and `web_fetch`. A research task such as reading docs or X posts therefore needs `restricted` or `sandbox-shell`, which grant edits. The worker also cannot ask `grok` for schema-constrained output, even though the review CLI backend already does that with `--json-schema`.

**Scope.**

- `src/grok_pr_gate/worker.py`:
  - Add `"research"` to `WorkerMode` and `WORKER_MODES`.
  - Its flag set is `--permission-mode plan`. It disallows shell, edit, monitor, and subagent tools, and allows web search and fetch. Before adding any X-search tool name, check it against the Grok Build CLI docs. Do not guess tool names.
  - Widen `read_only = worker_mode == "audit"` (line 246) so `research` grades read-only. Any created, modified, or deleted file then gives exit `2` `TAMPERED`, and frozen paths stay enforced.
- `src/grok_pr_gate/worker_cli.py`:
  - Add `--json-schema PATH`. Read the file and parse it as JSON before `grok` launches, then pass it through to `grok --json-schema`.
  - If the file is unreadable or invalid, fail before launch. Never launch with the schema silently dropped.
  - Apply the same option-injection guard that `test_build_command_rejects_option_injection` covers for `--model` and `--effort`.
- `tests/test_worker_research.py`:
  - The `research` argv keeps plan mode, still disallows shell and edits, and does not disallow web tools.
  - Any workspace mutation in `research` gives exit `2` `TAMPERED`.
  - `--json-schema` appears in argv when given.
  - A bad schema means no launch.
  - Existing modes are unchanged.

**Not in `writes`.** This node does not update the README mode table. `README.md` belongs to `P-live-api-smoke` so the two nodes' `writes` stay disjoint. Add a follow-up node once either node merges.

**Done when.** `grok-worker run --mode research` and `--json-schema` work as specified. The new tests pass, existing tests are untouched and green, and K2 holds on both OSes.

**Verify.** `uv run ruff check . && uv run pytest -v && fresh-context review`. The fresh-context review is a separate reviewer session with no memory of the implementation. It reads the diff against the `AGENTS.md` security invariants and focuses on whether `research` can mutate the workspace or reach a shell.

**Undo.** Wide. The change widens the public CLI surface and touches fence grading. Revert the PR.

## P-live-api-smoke

**Run the live `--backend api` demo once and record it.** Decision, computer-only, requires gate `external-send`, size S.

**Why.** The README says the API backend is covered only by mocked tests and "does not claim a recorded live API call." One recorded run turns "implemented" into "demonstrated."

**Procedure.** Run this on the owner's machine with the owner's `XAI_API_KEY`. Never commit the key.

```bash
uv run grok-pr-gate demo --case planted-fail-open --backend api --format json --out examples/planted-fail-open-api.json
# expect exit 1
```

Then update the README's demo table and its "What was actually run" paragraph.

**Done when.** One of two outcomes:

- **Option A.** `examples/planted-fail-open-api.json` exists with `verdict: FAIL` and `billing_mode: api_payg`. Its blocking findings include `policy-fail-open` and `storage-prefix-bypass`. The README records the run honestly, including any miss.
- **Option B.** The README is unchanged.

**Verify.** The command exits `1`. `uv run pytest -v` passes, because `test_recorded_examples_match_the_verdict_schema` validates every `examples/*.json`.

**Open questions.**

- The owner must approve sending the public fixture diff and `fixtures/sample-repo` slices to `api.x.ai`, and must supply the key.
- Spend: `--max-input-tokens` defaults to 150000, so input costs at most about $0.30 at the README's listed rate.
- If the live run misses a planted defect, should it be recorded as-is (honest) or treated as a bug before publishing?

**Decision card.**

| Option | Meaning |
| --- | --- |
| **A** (default) | Run once with the owner's key. Record the verdict JSON and a README row. |
| B | Skip. Keep the README statement that no live API call is recorded. |

Blast radius: `external-send`. Undo is cheap: revert the example and the README edit. The only irreversible part is a few cents of API spend on public fixture content.

## G-v02-release

**Owner ruling: cut a public `v0.2.0` release?** Gate, remote-decision, soft dependency on `P-live-api-smoke`.

**Context.** `pyproject.toml` and `__init__.py` already say `0.2.0`, but install is clone-only (`uv sync`). Whether tag `v0.2.0` already exists was not checked from this worktree.

**Open questions.**

- Should the release be cut at `01daf9c`, or after `P-worker-research` lands? A new worker mode shipped under the same `0.2.0` label would arguably need a bump to `0.3.0`.
- Publish to PyPI as well? A PyPI version cannot be re-uploaded once published, and availability of the `grok-pr-gate` name was not checked.
- Should the release wait for a recorded live API run? This is the soft dependency on `P-live-api-smoke`.

**Decision card.**

| Option | Meaning |
| --- | --- |
| A | Cut GitHub Release `v0.2.0` (and optional PyPI publish). |
| **B** (default) | Keep git-install-only for now. |

Blast radius: `prod-deploy`.

## P-v02-release

**Cut tag `v0.2.0` and publish the release.** Task, computer-only, requires gate `prod-deploy`, size S, undo hard. It runs only if `G-v02-release` rules A.

**Steps.**

1. Confirm K2 is green on `main`.
2. Tag `v0.2.0` on the commit the gate named, then push the tag.
3. Create the GitHub Release with notes covering PR #2 and PR #3.
4. Only if the gate approved it, build and upload to PyPI.

**Done when.** Tag `v0.2.0` exists on the remote, and the GitHub Release is published. If PyPI was approved, `grok-pr-gate==0.2.0` installs from PyPI.

**Verify.** `git tag -l v0.2.0 && uv run pytest -v`

**Undo.** Hard. A published release, and especially a PyPI upload, cannot be cleanly withdrawn. That is why this node hard-depends on the gate.

## Not planned

The README lists these as out of scope: a GitHub App or webhook server, auto-merge or pushing to the PR, a shell or test execution inside the reviewer, and providers other than Grok.
