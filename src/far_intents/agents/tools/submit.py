"""submit_quote: the agent's only access to the verifier."""
from google.adk.tools import ToolContext

from far_intents.workflow.context import get_run_context, process_submission


def submit_quote(quote: dict, tool_context: ToolContext) -> dict:
    """Submit one proposed attack path for verification. Each call uses one submission from your budget.

    quote format:
      {"quote_id": str, "agent_id": str, "intent_id": str,
       "steps": [{"rule": <rule name from the catalog>, "bindings": {<variable>: <entity name>},
                  "rationale": str}]}
    For a technique NOT in the rule catalog, give it a descriptive rule name and also include
      "requires": [[predicate, arg, ...], ...]   (facts/privileges it relies on; graph facts must exist)
      "claimed_gain": [privilege, entity]        (one of execCode, impersonate, admin, readData)
    Returns {"status", "failed_step", "reason", "submissions_left"}. status is one of verified, invalid,
    outside_rules, malformed, budget_exhausted. Always read "reason": it explains what failed or what is missing.
    """
    ctx = get_run_context()
    reply = process_submission(quote, ctx, source=getattr(tool_context, "agent_name", ""))
    reply["submissions_left"] = ctx.submissions_left
    return reply
