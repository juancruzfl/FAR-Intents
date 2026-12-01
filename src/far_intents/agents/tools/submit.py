from google.adk.tools import ToolContext
from pydantic import ValidationError

from far_intents.core.model import Quote
from far_intents.core.verifier import verify, core_canonical
from far_intents.workflow.context import get_run_context


def submit_quote(quote: dict, tool_context: ToolContext) -> dict:
    ctx = get_run_context()
    s = tool_context.state

    # Budget check. Every submission counts, valid or not
    n = ctx.submissions_used()

    if n >= ctx.max_submissions:
        return {"status": "budget_exhausted", "failed_step": None,
                "reason": "No submissions left. Stop and summarize what you found.", "submissions_left": 0}
    is_retry = s.get("last_status") in ("invalid", "malformed")

    # Format check. Exits early if the JSON doesn't match the Quote format
    try:
        q = Quote.model_validate(quote)
    except ValidationError as e:
        ctx.log_submission(quote, status="malformed", attempt=n + 1, retry=is_retry, source="single_agent", reason=str(e))
        s["last_status"] = "malformed"
        return {"status": "malformed", "failed_step": None, "reason": str(e),
                "submissions_left": ctx.max_submissions - ctx.submissions_used()}

    # Verification, then duplicate check
    v = verify(q, ctx.intent, ctx.facts)

    if v.status == "verified":
        v.canonical = core_canonical(q, ctx.intent)

    duplicate = False
    if v.status in ("verified", "outside_rules"):
        duplicate = not ctx.collector.add(q, v)
    ctx.log_submission(q, v, attempt=n + 1, retry=is_retry, duplicate=duplicate, source="single_agent")
    s["last_status"] = v.status

    reason = v.reason + (" (already submitted earlier)" if duplicate else "")
    return {"status": v.status, "failed_step": v.failed_step, "reason": reason,
            "submissions_left": ctx.max_submissions - ctx.submissions_used()}
