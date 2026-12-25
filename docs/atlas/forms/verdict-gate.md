---
form: verdict-gate
owner: Repository Maintainers
status: active
globs: ["src/grok_pr_gate/schema.py", "src/grok_pr_gate/backend_api.py", "src/grok_pr_gate/backend_cli.py", "action.yml"]
level: E1
last-drill: never
---

## Purpose
Fail-closed PR review verdict contract, prompt-injection delimiter framing, model argv validation, and GitHub Action exit propagation.

## Interface
See map module `verdict-gate`; primary entry points `enforce_verdict_invariants()`, `review_with_api()`, and `review_with_cli()`.

## Invariants
I1: `enforce_verdict_invariants()` exits `0` only on `PASS` with zero `blocking_findings`, rewrites `PASS` with blockers to `FAIL (1)`, never lowers `risk_tier` below `floor_risk_tier`, and maps backend/schema/budget errors to `2`.
I2: `build_review_prompt()` wraps untrusted diff and spec payloads in per-run nonce-delimited XML blocks with closing-tag neutralization and declares untrusted-data hierarchy in `SYSTEM_PROMPT`.
I3: `review_with_cli()` validates `model` against option injection, strips host credential env vars, and `action.yml` passes inputs exclusively through `env:`.

## Hidden decisions
- <!-- UNVERIFIED --> Process-observed token counts and tool traces overwrite model-reported fields in `_finalize()` so the model cannot spoof cost or coverage metrics.
- <!-- UNVERIFIED --> Opening `<untrusted_diff_<nonce>>` wraps the `Diff:` header so the delimiter protects the entire diff while keeping `\nDiff:\n<diff>\n` intact for callers.

## Hazards
- <!-- UNVERIFIED --> Allowing `model` values starting with `-` in `review_with_cli()` permits argv flag injection into headless `grok`.
- <!-- UNVERIFIED --> Treating cumulative multi-turn tokens as a single-request 200k tier crossing over-reports tier crossings and breaks non-default model runs when pricing raises instead of returning `None`.

## Gates
| ID | Guards | Mode |
|----|--------|------|
| verdict-gate.G1 | I1, I2, I3 | shadow |

## Unenforced
None.

## Decisions
- [0003-verdict-gate](../decisions/0003-verdict-gate.md)
