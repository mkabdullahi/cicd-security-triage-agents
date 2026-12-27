"""Shared Pydantic contracts for CI/CD security triage."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class JudgeFeedback(BaseModel):
    status: Literal["pass", "fail"] = Field(
        description="Whether the security triage analysis is accurate and complete ('pass') or needs rework ('fail')."
    )
    release_action: Literal["block_merge", "approve_with_followup", "approve"] = Field(
        default="block_merge",
        description="Recommended PR gate action based on verified findings.",
    )
    feedback: str = Field(
        description="Missing exploitability reasoning, false-positive filtering, or remediation details if 'fail'."
    )
