import pytest

from shared.schemas import JudgeFeedback


def test_judge_feedback_valid():
    fb = JudgeFeedback(status="pass", release_action="block_merge", feedback="Verified SQLi blocker.")
    assert fb.release_action == "block_merge"


def test_judge_feedback_rejects_invalid_action():
    with pytest.raises(ValueError):
        JudgeFeedback(status="pass", release_action="ignore", feedback="bad")
