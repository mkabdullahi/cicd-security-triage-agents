import pathlib

from google.adk.agents import Agent
from google.adk.skills import load_skill_from_dir
from google.adk.tools.skill_toolset import SkillToolset

from shared.llm_factory import create_llm

skill_dir = pathlib.Path(__file__).parent / "skills"
researcher = Agent(
    name="researcher",
    model=create_llm(),
    instruction="""
    You are a Senior AppSec / DevSecOps Engineer.
    Run triage_pr_findings on the PR scan JSON payload.
    Clearly separate production-blocking vulnerabilities from test-only/low-risk findings and explain concrete fixes.
    Address all prior judge feedback on retry.
    """,
    tools=[SkillToolset(skills=[load_skill_from_dir(skill_dir)])],
)
root_agent = researcher
