# AGENTS.md

`grok-pr-gate`: a fail-closed Grok PR review gate plus a fenced, hash-graded headless `grok` worker. Usage: `README.md`. Plan/state: `docs/STATUS.md`, `docs/ROADMAP.md`, `docs/work-graph.json`.

## Verify

`uv run --offline ruff check .` and `uv run --offline pytest -q`. Both must stay green on Ubuntu and Windows (K2).

## Rules

- The review exit codes, path jail, denied content, token ceiling, worker fence, modes, and argv/env hardening are pinned by `tests/`. Never weaken them, and never edit a test to fit an implementation.
- Tests stay offline: no network, no real `grok`, no live API call.
- `grok-pr-gate demo` calls the live xAI backend and sends fixture content to xAI. Run it only with the owner's approval.
- Zero secrets: never commit `.env`, keys, or tokens. `XAI_API_KEY` comes only from the environment.
- K1 (public MIT repo): no private repo references, personal data, revenue targets, or absolute local paths in code, docs, examples, or commits. Example verdicts come only from `fixtures/`.
- No bypasses: no `--no-verify`, skip, xfail, loosened assertions, or frozen-oracle edits.

<!-- atlas:begin -->
## Atlas
- Look an area up before working in it: `node .atlas/atlas.mjs query <path|symbol>`.
- When you read a file a Form covers, its invariants are added to your context automatically.
- Changed a public surface a Form or feature doc covers? Update the doc, or run
  `node .atlas/atlas.mjs attest <doc> "<why it is still true>"`.
- Never edit a Form's Invariants, Hidden decisions or Gates without a decision record in `docs/atlas/decisions/`.
<!-- atlas:end -->
