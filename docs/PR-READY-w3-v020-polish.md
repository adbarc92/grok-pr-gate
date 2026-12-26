# PR-READY: `grok-pr-gate` v0.2.0 Launch Polish & Hardening (`feat/w3-v020-polish`)

**Status:** `LOCAL-CI GREEN · FRESH-CONTEXT PRE-REVIEWED · NEEDS CODEX STAGE-1 SIGN-OFF + PUSH IN MORNING SWEEP`

## Scope
- **OSS MIT License & K1 Hygiene:** Verified consistent `MIT` license across `LICENSE`, `pyproject.toml`, `README.md`, `AGENTS.md`, and docs; removed stale `MITNC` / internal doc references from `docs/STATUS.md` and added an automated license-consistency test.
- **Security & Fail-Closed Hardening:**
  - Rename-aware monotonic `floor_risk_tier` (`ChangedFile.previous_path` checked alongside `path`) + secret hunk redaction on secret-file renames/copies in both `public_hunk()` and `RepoToolJail.get_diff_hunk()`.
  - GNU diff tab-timestamp stripping (`--- a/uv.lock\t2026-...`), Git-quoted `copy to` parsing, and expanded lockfile/`Dockerfile.*` classification.
  - `--spec` canonical path-jail containment + `MAX_FILE_BYTES` cap + circular symlink `RuntimeError` handling.
  - Per-run nonce-delimited `<untrusted_diff_*>`, `<untrusted_spec_*>`, and `<untrusted_tool_output_*>` framing with closing-tag neutralization and filename newline sanitization.
  - $O(|pattern|)$ regex complexity analyzer (`_is_unsafe_regex`) guarding `search_repo()` against nested quantifiers & repeated alternations (`(a+)+$`, `((a+))+$`, `(a{1,})+$`, `(a|aa)+$`).
  - `backend_cli.py`: `--model` option-injection validation and credential env stripping; `backend_api.py`: graceful `estimated_cost_usd=None` for non-default models.
  - `fence.py` / `worker.py`: snapshot `.git/HEAD` & `.git/info/attributes` + post-check frozen-path tamper re-grading.
- **Neon `perf-audit` (Frozen Benchmark Before → After):**
  - `search_repo` (450 files incl. 200 `.pyc`): **4,684.73 ms → 105.20 ms (44.5× speedup)**
  - `_extract_json_object` (1,500 unmatched `{`): **112.91 ms → 0.383 ms (294.8× speedup)**
  - `get_diff_hunk` (300 lookups): **8.64 ms → 2.75 ms (3.1× speedup)**
- **Docs, Threat Model, Atlas v2 & Verify Skill:**
  - Added `<80`-line `docs/SECURITY.md`.
  - Adopted Atlas v2 (`docs/atlas/atlas.json`, `docs/atlas/gates.json`, 3 shadow Forms + 3 decision records + `tests/atlas_sabotage.py` proving all 3 gates fail on violation + `.github/workflows/atlas.yml`).
  - Added `.agents/skills/verify-grok-pr-gate/SKILL.md`.

## Fresh-Context Adversarial Review
- Reviewed via read-only `research` subagent (`42efe486`): 0 P0, 4 P1 findings identified and ALL 4 resolved (rename secret-hunk redaction, stack-based ReDoS analyzer, tool-output & filename prompt framing, unfiltered `tool-jail-intake.G1` gate) plus key P2s (`\A` prefilter, symlink loop `RuntimeError`, `atlas.yml` `env:` indirection, docs sync).

## Local CI Verification
- `ruff check .`: All checks passed
- `pytest -q`: 247 passed, 0 failed
- `node .atlas/atlas.mjs lint`: `lint: ok`
- `node .atlas/atlas.mjs gates run --where ci --json` + `parity`: `E-level: E0`, exit `0`
- `node .atlas/atlas.mjs check formchange --base origin/main`: `formchange: ok`, exit `0`
- `python tests/atlas_sabotage.py`: 3/3 gates failed under sabotage (`exit 0`)

## Morning Sweep Checklist (Tier-1 / Tier-2)
- [ ] Run Codex Stage-1 cross-family review (+ Stage-2 for security/gate changes)
- [ ] Push `feat/w3-v020-polish` and open PR
- [ ] Tier-2 remains owner-gated: live API smoke (`P-live-api-smoke`), release tags, Marketplace/PyPI publish
