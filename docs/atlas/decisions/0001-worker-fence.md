# 0001 Worker Fence Form

## Status
Accepted (shadow mode, 2026-12-24).

## Context
`grok-worker` invokes a headless LLM inside a working tree and grades edits mechanically. Weakening exit precedence, read-only tamper grading, or post-check frozen-path verification silently turns tampered runs into `0 PASS`.

## Decision
Guard `fence.py`, `worker.py`, and `worker_cli.py` with Form `worker-fence` and shadow gate `worker-fence.G1`. Sabotage fixture lives in `tests/atlas_sabotage.py` (`sabotage_worker_fence`), which removes post-check tamper re-grading in a temp copy and asserts `worker-fence.G1` exits non-zero.

## Alternatives considered
- Prose-only rules in `AGENTS.md`: drifts without mechanical injection or gate telemetry.
- Promoting directly to block mode: deferred until shadow-mode ledger runs accumulate per Atlas promotion rules.

## Consequences
Reading any file under `worker-fence` injects invariants into agent context; CI logs shadow outcomes and enforces parity.
