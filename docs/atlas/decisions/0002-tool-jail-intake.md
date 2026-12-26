# 0002 Tool Jail and Intake Form

## Status
Accepted (shadow mode, 2026-12-24).

## Context
`tools.py` and `intake.py` sit directly on the untrusted repository/diff boundary. A prefix-containment slip, unstripped GNU diff timestamp, rename floor downgrade, or ReDoS regex would expose host files or bypass risk-tier escalation.

## Decision
Guard `tools.py` and `intake.py` with Form `tool-jail-intake` and shadow gate `tool-jail-intake.G1`. Sabotage fixture lives in `tests/atlas_sabotage.py` (`sabotage_tool_jail_intake`), which drops `previous_path` from risk-tier classification in a temp copy and asserts `tool-jail-intake.G1` exits non-zero.

## Alternatives considered
- Relying on full-suite pytest only: misses module-scoped Atlas injection and parity enforcement.

## Consequences
Changes to path-jail or intake invariants require a decision record and are checked against `tool-jail-intake.G1` in CI.
