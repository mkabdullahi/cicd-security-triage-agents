"""Deterministic validator for PR Security Triage Summaries."""

from __future__ import annotations

from typing import Any

REQUIRED_SECTIONS = [
    "## Gate Decision",
    "## Blocking Findings",
    "## Deferred / Low-Risk Findings",
    "## Recommended Patches",
    "## Verification Steps",
]


def validate_security_summary(markdown_text: str) -> dict[str, Any]:
    missing = [s for s in REQUIRED_SECTIONS if s not in markdown_text]
    return {
        "success": not missing,
        "missing_sections": missing,
        "message": "Summary valid." if not missing else f"Missing sections: {', '.join(missing)}",
    }
