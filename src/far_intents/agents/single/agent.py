from dotenv import load_dotenv

load_dotenv()

from google.adk.agents import LlmAgent  
from google.adk.agents.run_config import RunConfig  
from google.adk.runners import Runner  
from google.adk.sessions import InMemorySessionService  
from google.genai import types  
from far_intents.agents.llm import make_model  
from far_intents.agents.prompts import BASE_INSTRUCTION  
from far_intents.agents.tools import lookup_cves, run_cypher, submit_quote  
from far_intents.core.rules import describe_rules  
from far_intents.workflow.context import RunContext  
from far_intents.workflow.loop import facts_block

APP_NAME = "far_intents"

SINGLE_AGENT_ADDENDUM = """You are a solo agent. You must work alone. Submit each attack path you find with submit_quote as soon as you
have it, then look for a DIFFERENT path. Each submission uses one unit of your budget
(submissions_left tells you how many remain). If a submission is rejected, read "reason" and fix that
step. Stop when you cannot find any new path or your budget is exhausted, then reply with a short summary."""

root_agent = LlmAgent(
    name="single_agent",
    model=make_model(),
    instruction=BASE_INSTRUCTION + "\n\n" + SINGLE_AGENT_ADDENDUM,
    description="Finds attack paths in an IoT network knowledge graph on its own.",
    tools=[run_cypher, lookup_cves, submit_quote],
)


def build_task_message(ctx: RunContext) -> str:
    # Same intent and rule catalog the probers receive (without the board/feedback/specialty).
    sections = [
        "INTENT (the outcome to achieve, not the route):\n" + ctx.intent.model_dump_json(indent=2),
        facts_block(ctx),
        "RULE CATALOG (each step of a path must use one of these, or be declared as a novel technique):\n"
        + describe_rules(),
        f'Use "intent_id": "{ctx.intent.intent_id}" and "agent_id": "single_agent" in every quote.',
    ]
    return "\n\n".join(sections)


async def run_single_agent(ctx: RunContext, max_llm_calls: int) -> str:
    # Run one trial. ctx must already be registered with set_run_context(ctx).
    sessions = InMemorySessionService()
    runner = Runner(agent=root_agent, app_name=APP_NAME, session_service=sessions)
    session = await sessions.create_session(app_name=APP_NAME, user_id="trial")
    message = types.Content(role="user", parts=[types.Part(text=build_task_message(ctx))])

    final = ""
    async for event in runner.run_async(user_id="trial", session_id=session.id, new_message=message, run_config=RunConfig(max_llm_calls=max_llm_calls)):
        if event.is_final_response() and event.content and event.content.parts:
            final = "".join(p.text or "" for p in event.content.parts)

    return final
