---
name: security_triage_research
description: Triage SAST/dependency findings from a PR scan, separating production blockers from test-only false positives.
---

# Security Triage Research Skill

1. Run `triage_pr_findings` on the provided PR scan JSON payload.
2. Distinguish **blocking production vulnerabilities** from **dev/test-only noise**.
3. For each blocker, specify CWE impact, exploitability, and a concrete remediation approach.
4. Address all prior `judge_feedback` items on retry.
