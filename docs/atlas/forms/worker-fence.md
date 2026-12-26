---
form: worker-fence
owner: Repository Maintainers
status: active
globs: ["src/grok_pr_gate/fence.py", "src/grok_pr_gate/worker.py", "src/grok_pr_gate/worker_cli.py"]
level: E1
last-drill: never
---

## Purpose
Mechanical workspace snapshot, freeze/allow scope grading, and fail-closed exit precedence for headless `grok-worker` runs.

## Interface
See map module `worker-fence`; primary entry points `capture_snapshot()`, `grade_workspace()`, and `run_worker()`.

## Invariants
I1: Exit precedence is strictly `TAMPERED (2) > SCOPE_VIOLATION (3) > CHECKS_FAILED (1) > PASS (0)`, and tampering overrides `TIMEOUT (124)` and `COULD_NOT_RUN (75)`.
I2: Read-only modes (`audit`, `research`) grade any workspace mutation as `TAMPERED (2)` and skip `--check` commands whenever a mutation occurs.
I3: Always-frozen paths (`.git/config`, `.git/HEAD`, `.git/info/attributes`, `.git/hooks`, `.github`, `.claude`, `.grok`, `hooks`) and `--freeze` paths are hash-verified both before and after `--check` execution.

## Hidden decisions
- <!-- UNVERIFIED --> Grading never trusts the model's JSON summary or stdout; only before/after SHA-256 and symlink-target snapshots decide `TAMPERED` and `SCOPE_VIOLATION`.
- <!-- UNVERIFIED --> Post-check re-grading inspects `tampered_paths` only so legitimate build/cache writes outside `--allow` (e.g. root coverage files) during `--check` do not trigger false `SCOPE_VIOLATION`s.

## Hazards
- <!-- UNVERIFIED --> Skipping post-check re-grading lets an edit inside `--allow` mutate frozen tests or `.git/hooks` while `--check` executes and still exit `0 PASS`.
- <!-- UNVERIFIED --> Dropping case-folding on frozen prefixes lets `.CLAUDE/` or `.GITHUB/` slip past the freeze check on Windows/macOS.

## Gates
| ID | Guards | Mode |
|----|--------|------|
| worker-fence.G1 | I1, I2, I3 | shadow |

## Unenforced
None.

## Decisions
- [0001-worker-fence](../decisions/0001-worker-fence.md)
