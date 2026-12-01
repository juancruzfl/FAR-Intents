from google.adk.agents import LlmAgent
from google.adk.agents.run_config import RunConfig
from google.adk.runners import Runner
from google.adk.sessions import InMemorySessionService
from google.adk.agents.invocation_context import LlmCallsLimitExceededError
from google.genai import types
from far_intents.agents.llm import make_model
from far_intents.agents.tools import lookup_cves, run_cypher
from far_intents.workflow.context import RunContext
from far_intents.workflow.loop import run_far_intents
from far_intents.agents.prompts import BASE_INSTRUCTION, SPECIALTIES

APP_NAME = "far_intents"

def build_prober(name: str) -> LlmAgent:
    return LlmAgent(
        name=name.replace("-", "_"),                      # ADK agent names must be identifiers
        model=make_model(),                               # same model as the single agent
        instruction=BASE_INSTRUCTION + "\n\nYOUR SPECIALTY: " + SPECIALTIES[name],
        tools=[run_cypher, lookup_cves],
    )

def make_prober_fn(agent: LlmAgent, max_llm_calls: int):
    sessions = InMemorySessionService()
    runner = Runner(agent=agent, app_name=APP_NAME, session_service=sessions)

    async def prober(prompt: str) -> str:
        session = await sessions.create_session(app_name=APP_NAME, user_id="workflow")
        message = types.Content(role="user", parts=[types.Part(text=prompt)])
        final = ""

        try:
            async for event in runner.run_async(
                user_id="workflow", session_id=session.id, new_message=message,
                run_config=RunConfig(max_llm_calls=max_llm_calls),
            ):
                if event.content and event.content.parts:
                    text = "".join(p.text or "" for p in event.content.parts)
                    if text:
                        final = text          
        except LlmCallsLimitExceededError:
            pass                             

        return final

    return prober

async def run_far_intents_trial(ctx: RunContext, max_llm_calls_per_turn: int = 15,
                                max_rounds: int = 5, patience: int = 2) -> dict:
    # Entry point for run_trial.py. ctx must already hold the intent, facts, and submission budget.
    probers = {name: (make_prober_fn(build_prober(name), max_llm_calls_per_turn), specialty)
               for name, specialty in SPECIALTIES.items()}
    return await run_far_intents(ctx, probers, max_rounds=max_rounds, patience=patience)
