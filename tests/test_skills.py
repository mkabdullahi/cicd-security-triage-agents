import pathlib

from agents.builder.skills.scripts.validate_summary import (
    REQUIRED_SECTIONS,
    validate_security_summary,
)
from agents.researcher.skills.scripts.triage_findings import triage_pr_findings

FIXTURE = pathlib.Path(__file__).parent.parent / "fixtures" / "sample_pr_scan.json"


def test_triage_pr_findings_separates_blockers_from_test_noise():
    result = triage_pr_findings(FIXTURE.read_text(encoding="utf-8"))
    assert result["success"] is True
    assert result["release_action"] == "block_merge"
    assert result["blocker_count"] == 2
    assert result["deferred_count"] == 1
    assert result["deferred"][0]["id"] == "DEP-204"


def test_validate_security_summary():
    complete = "\n\n".join(f"{s}\nDetails." for s in REQUIRED_SECTIONS)
    assert validate_security_summary(complete)["success"] is True
    assert validate_security_summary("## Gate Decision\nBlock")["success"] is False
