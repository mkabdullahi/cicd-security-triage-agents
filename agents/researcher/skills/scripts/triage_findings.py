"""Deterministic PR security finding classifier."""

from __future__ import annotations

import json
from typing import Any

BLOCKING_SEVERITIES = {"critical", "high"}


def triage_pr_findings(scan_json: str) -> dict[str, Any]:
    """Separate production-blocking findings from test/dev-only noise."""
    try:
        scan = json.loads(scan_json)
    except json.JSONDecodeError as exc:
        return {"success": False, "message": f"Invalid JSON scan payload: {exc}"}

    blockers: list[dict[str, Any]] = []
    deferred: list[dict[str, Any]] = []

    for finding in scan.get("findings", []):
        sev = str(finding.get("severity", "low")).lower()
        in_test = bool(finding.get("in_test_code", False))
        if sev in BLOCKING_SEVERITIES and not in_test:
            blockers.append(finding)
        else:
            deferred.append(finding)

    release_action = "block_merge" if blockers else ("approve_with_followup" if deferred else "approve")
    return {
        "success": True,
        "pr_number": scan.get("pr_number"),
        "release_action": release_action,
        "blocker_count": len(blockers),
        "deferred_count": len(deferred),
        "blockers": blockers,
        "deferred": deferred,
    }
