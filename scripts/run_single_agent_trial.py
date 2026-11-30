import argparse
import asyncio
import time
from dotenv import load_dotenv

load_dotenv()

# Tracing must be set up before the agent modules are imported.
from far_intents.tracing import setup_tracer  

provider = setup_tracer()

from openinference.instrumentation import using_attributes  
from far_intents.agents.single.agent import run_single_agent  
from far_intents.workflow.context import set_run_context  
from trial_helpers import (  
    LLM_CALL_BUDGET,
    SUBMISSION_BUDGET,
    make_context,
    print_summary,
    save_run,
)

APPROACH = "single"

async def run(intent_id: str, repeat: int) -> None:
    ctx = make_context(APPROACH, intent_id, repeat)
    set_run_context(ctx)
    started = time.time()

    with using_attributes(session_id=ctx.run_id, metadata={"approach": APPROACH, "intent": intent_id, "repeat": repeat},):
        output = await run_single_agent(ctx, max_llm_calls=LLM_CALL_BUDGET)

    budgets = {"submissions": SUBMISSION_BUDGET, "llm_calls": LLM_CALL_BUDGET}
    path = save_run(ctx, APPROACH, budgets, output, started)
    print_summary(ctx, path, started)

def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--intent", required=True, help="e.g. int-001")
    parser.add_argument("--repeat", type=int, default=1)
    args = parser.parse_args()

    try:
        asyncio.run(run(args.intent, args.repeat))
    finally:
        provider.force_flush()

if __name__ == "__main__":
    main()
