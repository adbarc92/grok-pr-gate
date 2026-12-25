---
form: tool-jail-intake
owner: Repository Maintainers
status: active
globs: ["src/grok_pr_gate/tools.py", "src/grok_pr_gate/intake.py"]
level: E1
last-drill: never
---

## Purpose
Read-only path-jailed repository inspection tools and unified-diff intake with deterministic risk-tier pre-classification.

## Interface
See map module `tool-jail-intake`; primary entry points `RepoToolJail`, `path_is_inside()`, and `parse_unified_diff()`.

## Invariants
I1: Every caller path in `RepoToolJail` and `--spec` resolves inside `repo_root` via separator-bounded canonical containment, denying `..`, absolute/UNC/drive paths, symlinks escaping root, binary files, `>2 MiB` files, and secret filenames.
I2: `parse_unified_diff()` classifies both current and previous paths on renames/copies and strips GNU diff tab timestamps so `floor_risk_tier` never downgrades when a CI or security file is renamed.
I3: `search_repo()` falls back to literal matching on invalid or nested-quantifier regex patterns and never executes a shell.

## Hidden decisions
- <!-- UNVERIFIED --> `ChangedFile.previous_path` uses `compare=False, repr=False` so rename-aware tier classification preserves backward dataclass equality for callers.
- <!-- UNVERIFIED --> `search_repo()` uses `os.scandir` with `O_NOFOLLOW | O_NONBLOCK` on regular files to avoid per-file `resolve()` storms while still canonicalizing symlinks.

## Hazards
- <!-- UNVERIFIED --> Using bare `str.startswith(root)` instead of a separator-bounded prefix allows sibling directories like `repo-secret` to bypass the jail.
- <!-- UNVERIFIED --> Reading `rename to` without checking `rename from` silently downgrades `.github/workflows/ci.yml -> docs/disabled.txt` from `gate_or_policy` to `standard`.

## Gates
| ID | Guards | Mode |
|----|--------|------|
| tool-jail-intake.G1 | I1, I2, I3 | shadow |

## Unenforced
None.

## Decisions
- [0002-tool-jail-intake](../decisions/0002-tool-jail-intake.md)
