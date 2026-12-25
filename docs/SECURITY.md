# Security & Threat Model — `grok-pr-gate`

Owner: Repository Maintainers · Updated: 2026-12-24

## Trust boundaries
1. **Untrusted PR diff / repository content -> Grok reviewer (`intake.py`, `tools.py`, `backend_api.py`, `backend_cli.py`):** Diffs, filenames, code comments, and specs are attacker-controlled. Diff/spec payloads are nonce-delimited (`<untrusted_diff_*>`, `<untrusted_spec_*>`); the API reviewer exposes only 4 read-only, path-jailed tools with zero shell/write/network capability.
2. **Untrusted headless model -> local workspace (`fence.py`, `worker.py`):** `grok-worker` treats model claims and edits as hostile, snapshots SHA-256 hashes + symlink targets before launch, strips secret env vars, and grades mechanically both before and after `--check`.
3. **GitHub Action runner -> shell (`action.yml`):** Untrusted PR inputs cross into bash strictly via `env:`, never `${{ }}` interpolation, and run Python with `-I` (isolated mode).

## Assets
- Host filesystem outside `repo_root` and secret files (`.env*`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `id_rsa*`, `id_ed25519*`, `.npmrc`, `.pypirc`, `.netrc`, `.git/`).
- Credentials in operator/CI environment (`XAI_API_KEY`, `GH_TOKEN`, `GITHUB_TOKEN`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `AWS_*`).
- Merge-gate integrity (fail-closed exit codes `0/1/2` for review; `0/1/2/3/75/124` for worker).

## In-scope threats
- Path traversal / sibling-prefix / symlink escape in tool jail or `--spec` -> separator-bounded canonical `path_is_inside`, `O_NOFOLLOW`, secret-name denylist -> `tests/test_tools_security.py`, `tests/test_v020_hardening.py` (Atlas `tool-jail-intake.G1`).
- Prompt injection in diff/spec asking model to emit `PASS` or lower risk tier -> nonce-delimited untrusted tags + deterministic `enforce_verdict_invariants` + monotonic rename-aware floor risk tier -> `tests/test_verdict_and_exit_codes.py`, `tests/test_v020_hardening.py` (Atlas `verdict-gate.G1`).
- Worker tampering with frozen tests/CI/git hooks (including during `--check`) -> pre- and post-check SHA-256 snapshots, always-frozen `.git` controls (`config`, `HEAD`, `info/attributes`, `hooks`), `.github`, `.claude`, `.grok`, `hooks` -> `tests/test_fence.py`, `tests/test_worker.py`, `tests/test_v020_hardening.py` (Atlas `worker-fence.G1`).
- Argv/shell option injection (`--base`, `--model`, `--effort`, `--json-schema`) -> `shell=False` list argv + safe-value regexes + strict JSON object schema parsing -> `tests/test_ablation_gates.py`, `tests/test_worker_research.py`.
- ReDoS in LLM-supplied `search_repo` regex -> nested-quantifier fallback to literal match + 1,000-char cap -> `tests/test_v020_hardening.py`.

## Non-goals
- OS-level kernel sandboxing for `sandbox-shell` `--check` commands (checks run locally in the operator's environment after fence verification; untrusted PR checks still belong in ephemeral CI containers).
- Defending against a compromised `grok` CLI binary or compromised xAI API endpoint.

## Accepted risks
- `worker.py:_run_check` uses `shell=True` for operator-supplied `--check` strings (Owner: Repository Maintainers; checks are caller-owned, run only after pre-check fence passes, and frozen paths are re-verified post-check).
- `sandbox-shell` `--deny` rules are best-effort CLI guardrails backed by post-run mechanical fence grading rather than a kernel seccomp sandbox (Owner: Repository Maintainers).

## Security seams & Atlas Forms
- `docs/atlas/forms/worker-fence.md` (`src/grok_pr_gate/fence.py`, `src/grok_pr_gate/worker.py`)
- `docs/atlas/forms/tool-jail-intake.md` (`src/grok_pr_gate/tools.py`, `src/grok_pr_gate/intake.py`)
- `docs/atlas/forms/verdict-gate.md` (`src/grok_pr_gate/schema.py`, `src/grok_pr_gate/backend_api.py`, `src/grok_pr_gate/backend_cli.py`, `action.yml`)
