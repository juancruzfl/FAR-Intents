import argparse
import asyncio
import time
from dotenv import load_dotenv

load_dotenv()

# Tracing must be set up before the agent modules are imported.
from far_intents.tracing import setup_tracer  # noqa: E402

provider = setup_tracer()

from openinference.instrumentation import using_attributes
from far_intents.agents.probers.agent import run_far_intents_trial  
from far_intents.workflow.context import set_run_context  
from trial_helpers import (  
    LLM_CALL_BUDGET,
    SUBMISSION_BUDGET,
    make_context,
    print_summary,
    save_run,
)

APPROACH = "far"

# 4 rounds x 3 probers x 10 calls = 120 = LLM_CALL_BUDGET
FAR_ROUNDS = 4
FAR_CALLS_PER_TURN = 10
FAR_PATIENCE = 2  # stop after this many rounds with no new verified path

async def run(intent_id: str, repeat: int) -> None:
    ctx = make_context(APPROACH, intent_id, repeat)
    set_run_context(ctx)
    started = time.time()

    with using_attributes(
        session_id=ctx.run_id, metadata={"approach": APPROACH, "intent": intent_id, "repeat": repeat},):
        output = await run_far_intents_trial(ctx, max_llm_calls_per_turn=FAR_CALLS_PER_TURN, max_rounds=FAR_ROUNDS, patience=FAR_PATIENCE,)

    budgets = {"submissions": SUBMISSION_BUDGET, "llm_calls": LLM_CALL_BUDGET, "rounds": FAR_ROUNDS, "calls_per_turn": FAR_CALLS_PER_TURN, "patience": FAR_PATIENCE,}

    path = save_run(ctx, APPROACH, budgets, output, started)
    print_summary(ctx, path, started)
    print(f"Stop reason: {output.get('stop_reason')}")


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
