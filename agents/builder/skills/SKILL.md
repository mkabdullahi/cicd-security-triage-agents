---
name: security_summary_builder
description: Format and validate an actionable PR Security Triage Summary in Markdown.
---

# Security Summary Builder Skill

Required sections:
- `## Gate Decision`
- `## Blocking Findings`
- `## Deferred / Low-Risk Findings`
- `## Recommended Patches`
- `## Verification Steps`

Call `validate_security_summary` before returning.
