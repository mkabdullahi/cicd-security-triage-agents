import pathlib

from google.adk.agents import Agent
from google.adk.skills import load_skill_from_dir
from google.adk.tools.skill_toolset import SkillToolset

from shared.llm_factory import create_llm

skill_dir = pathlib.Path(__file__).parent / "skills"
builder = Agent(
    name="builder",
    model=create_llm(),
    instruction="""
    You are a DevSecOps Release Lead.
    Write a crisp PR comment / security triage report containing:
    - ## Gate Decision
    - ## Blocking Findings
    - ## Deferred / Low-Risk Findings
    - ## Recommended Patches
    - ## Verification Steps
    Validate with validate_security_summary before returning.
    """,
    tools=[SkillToolset(skills=[load_skill_from_dir(skill_dir)])],
)
root_agent = builder
