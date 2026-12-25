---
form: {{NAME}}
owner: {{OWNER}}
status: active
globs: ["{{GLOB}}"]
level: E1
last-drill: never
---
<!--
Fill every double-brace placeholder and delete this comment. At most 1200 tokens (characters / 4), excluding frontmatter.
Owner is a human. Level is the highest drill passed: E1, E2 or E3.
-->

## Purpose
{{PURPOSE}}

## Interface
{{INTERFACE}}

## Invariants
{{INVARIANTS}}

## Hidden decisions
{{HIDDEN_DECISIONS}}

## Hazards
{{HAZARDS}}

## Gates
| ID | Guards | Mode |
|----|--------|------|
| {{GATE_ID}} | {{GUARDS}} | shadow |

## Unenforced
{{UNENFORCED}}

## Decisions
{{DECISIONS}}
