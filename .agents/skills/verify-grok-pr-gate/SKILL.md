---
name: verify-grok-pr-gate
description: Verify grok-pr-gate offline lint, test suite, Atlas v2 parity, and K1 public-repo hygiene before committing or opening a PR.
---

# Verify `grok-pr-gate`

Run every check offline from the repository root. Never invoke live `grok-pr-gate demo` or `--backend api` without owner approval.

## Steps

1. **Disable Git fsmonitor for subprocess tests (Windows):**
   ```pwsh
   $env:GIT_CONFIG_COUNT='1'; $env:GIT_CONFIG_KEY_0='core.fsmonitor'; $env:GIT_CONFIG_VALUE_0='false'
   ```
2. **Lint & full offline test suite (K2):**
   ```pwsh
   uv run --offline ruff check .
   .venv\Scripts\python.exe -m pytest -q
   ```
   On Linux/macOS (or when `uv run` script trampolines succeed), `uv run --offline pytest -v` is equivalent. Done when both exit `0` with zero skipped security/hardening tests (except OS-gated symlink skips).
3. **Atlas v2 lint, gates & parity:**
   ```pwsh
   node .atlas/atlas.mjs lint
   node .atlas/atlas.mjs gates run --where ci --json > .atlas-outcomes.json
   node .atlas/atlas.mjs parity --outcomes .atlas-outcomes.json
   Remove-Item .atlas-outcomes.json -ErrorAction SilentlyContinue
   ```
   Done when `lint` prints no violations and `parity` exits `0`.
4. **K1 public MIT hygiene & diff check:**
   Confirm `git -c core.fsmonitor=false diff --stat` has zero secrets, zero absolute local paths, zero private repo references, and clean `MIT` license metadata (`tests/test_ablation_gates.py` and `tests/test_v020_hardening.py` enforce this).
5. **Cleanup:**
   Remove any temporary `.atlas-outcomes.json` or scratch files so `git -c core.fsmonitor=false status --short` is clean before handoff.
