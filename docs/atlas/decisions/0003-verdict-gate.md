# 0003 Verdict Gate Form

## Status
Accepted (shadow mode, 2026-12-24).

## Context
`schema.py`, `backend_api.py`, `backend_cli.py`, and `action.yml` own merge-gate authority (`0/1/2` exit contract, prompt-injection framing, and argv/env safety). Regressions here can convert blocked PRs into quiet approvals.

## Decision
Guard these files with Form `verdict-gate` and shadow gate `verdict-gate.G1`. Sabotage fixture lives in `tests/atlas_sabotage.py` (`sabotage_verdict_gate`), which weakens `PASS`-with-blockers enforcement in a temp copy and asserts `verdict-gate.G1` exits non-zero.

## Alternatives considered
- Relying solely on `test_ablation_gates.py`: does not cover prompt-injection framing, rename floor preservation, or Form parity.

## Consequences
CI verifies Form/gate parity on every PR; shadow gate stays non-blocking until owner promotion.
