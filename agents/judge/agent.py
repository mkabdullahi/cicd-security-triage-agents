from google.adk.agents import Agent

from shared.llm_factory import create_llm
from shared.schemas import JudgeFeedback

judge = Agent(
    name="judge",
    model=create_llm(),
    instruction="""
    You are a strict Security Release Gatekeeper.
    Evaluate 'research_findings' against the PR scan payload.
    Return status='fail' if any production blocker lacks remediation guidance, if test-only noise wasn't separated, or if merge recommendation is missing.
    Return status='pass' only when the triage is accurate and actionable.
    """,
    output_schema=JudgeFeedback,
    disallow_transfer_to_parent=True,
    disallow_transfer_to_peers=True,
)
root_agent = judge
