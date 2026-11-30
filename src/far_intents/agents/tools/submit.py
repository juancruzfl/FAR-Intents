from google.adk.tools import ToolContext
from far_intents.workflow.context import get_run_context, process_submission

def submit_quote(quote: dict, tool_context: ToolContext) -> dict:
    #Submit one proposed attack path for verification. Each call uses one submission from your budget.
    ctx = get_run_context()
    reply = process_submission(quote, ctx, source=getattr(tool_context, "agent_name", ""))
    reply["submissions_left"] = ctx.submissions_left
    return reply
