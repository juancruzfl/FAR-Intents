from __future__ import annotations

import json
import re
from typing import Awaitable, Callable

from pydantic import ValidationError

from far_intents.core.model import Quote
from far_intents.core.rules import describe_rules
from far_intents.core.verifier import fmt, verify, core_canonical
from far_intents.workflow.context import RunContext

# Async prober function that takes a prompt and returns the agents final text
Prober = Callable[[str], Awaitable[str]]
OUTPUT_INSTRUCTIONS = """Explore the knowledge graph with your tools, then reply with ONLY a JSON list of 0-3 quotes:
[{"quote_id": "...", "agent_id": "...", "intent_id": "INTENT_ID",
  "steps": [{"rule": "...", "bindings": {"var": "entity"}, "rationale": "..."}]}]
Return [] if you cannot find a new path."""

def submit(raw: dict, ctx: RunContext, retry: bool, source: str) -> dict:
    if "_unparseable" in raw:
        ctx.log_submission(raw, status="no_quote", source=source, reason="prober ended its turn without a JSON quote")
        return None    # not a submission: doesn't use the budget

    # Budget -> parse -> verify -> dedup -> log. Returns the verdict summary.
    if ctx.submissions_used() >= ctx.max_submissions:
        return {"status": "budget_exhausted", "failed_step": None, "reason": "No submissions left."}

    attempt = ctx.submissions_used() + 1

    try:
        q = Quote.model_validate(raw)
    except ValidationError as e:
        ctx.log_submission(raw, status="malformed", attempt=attempt, retry=retry, source=source, reason=str(e))
        return {"status": "malformed", "failed_step": None, "reason": str(e)}

    v = verify(q, ctx.intent, ctx.facts)

    if v.status == "verified":
        v.canonical = core_canonical(q, ctx.intent)

    duplicate = False

    if v.status in ("verified", "outside_rules"):
        duplicate = not ctx.collector.add(q, v)

    ctx.log_submission(q, v, attempt=attempt, retry=retry, duplicate=duplicate, source=source)
    reason = v.reason + (" (already submitted earlier)" if duplicate else "")
    return {"status": v.status, "failed_step": v.failed_step, "reason": reason, "duplicate": duplicate}

def facts_block(ctx) -> str:
    lines = sorted("  " + " ".join(str(x) for x in f) for f in ctx.facts)
    return ("NETWORK FACTS (the complete snapshot; you already have these, "
            "no need to query for them):\n" + "\n".join(lines))

# Deterministic solver that turns verified paths into the board the probers read
def board_summary(ctx: RunContext) -> str:
    # What has been found so far. Only verified paths are presented as facts to build on.
    if not ctx.collector.verified and not ctx.collector.tagged:
        return "Nothing has been found yet."

    lines = []
    reached = set()

    for i, entry in enumerate(ctx.collector.verified.values(), 1):
        steps = entry["quote"]["steps"]
        lines.append(f"Verified path {i}: " + " -> ".join(s["rule"] for s in steps))

        for r in entry["verdict"]["step_results"]:
            reached.add(fmt(tuple(r["gain"])))

    for i, entry in enumerate(ctx.collector.tagged.values(), 1):
        steps = entry["quote"]["steps"]
        lines.append(f"UNVERIFIED path {i} (uses a technique outside the rules; do NOT build on it): " + " -> ".join(s["rule"] for s in steps))

    if reached:
        lines.append("Privileges already shown reachable (verified): " + ", ".join(sorted(reached)))

    lines.append("Find DIFFERENT paths. Resubmitting a path already listed earns nothing.")
    return "\n".join(lines)


def build_prompt(ctx: RunContext, specialty: str, feedback: list[str]) -> str:
    intent_text = ctx.intent.model_dump_json(indent=2)

    if feedback:
        feedback_text = "\n".join("- " + item for item in feedback[-5:])
    else:
        feedback_text = "None yet."

    output_text = OUTPUT_INSTRUCTIONS.replace("INTENT_ID", ctx.intent.intent_id)

    sections = [
        "INTENT (the outcome to achieve, not the route):\n" + intent_text,
        facts_block(ctx),
        "RULE CATALOG (each step of a path must use one of these, or be declared as a novel technique):\n" + describe_rules(),
        "BOARD (what the team has found so far; a path that only adds extra steps to one of these counts as a duplicate, so look for a different route):\n" + board_summary(ctx),
        "FEEDBACK ON YOUR PREVIOUS ATTEMPTS:\n" + feedback_text,
        "YOUR SPECIALTY: " + specialty,
        output_text,
        "End your turn with only the JSON list of quotes, no reasoning after it.",
    ]
    return "\n\n".join(sections)


def parse_quotes(text: str) -> list[dict]:
    # Extract json list of quotes from the probers final messgae
    match = re.search(r"\[.*\]", text, re.S)
    if not match:
        return []
    try:
        data = json.loads(match.group(0))
    except json.JSONDecodeError:
        return [{"_unparseable": text[:500]}]
    return [q for q in data if isinstance(q, dict)]

# Actual loop
async def run_far_intents(ctx: RunContext, probers: dict[str, tuple[Prober, str]], max_rounds: int = 5, patience: int = 2) -> dict:
    feedback: dict[str, list[str]] = {name: [] for name in probers}
    last_status: dict[str, str | None] = {name: None for name in probers}
    empty_rounds, rounds_run = 0, 0

    for round_no in range(1, max_rounds + 1):
        rounds_run = round_no
        found_before = len(ctx.collector.verified) + len(ctx.collector.tagged)

        for name, (prober, specialty) in probers.items():
            if ctx.submissions_used() >= ctx.max_submissions:
                break

            text = await prober(build_prompt(ctx, specialty, feedback[name]))
            
            quotes = parse_quotes(text)
            if not quotes:
                ctx.log_submission({}, status="nothing_new", source=name, reason="prober reported no new path")
                continue

            for raw in quotes:
                retry = last_status[name] in ("invalid", "malformed")
                result = submit(raw, ctx, retry=retry, source=name)

                if result is None:
                    continue

                if result["status"] == "budget_exhausted":
                    break

                last_status[name] = result["status"]

                if result["status"] in ("invalid", "malformed"):
                    feedback[name].append(f"REJECTED ({result['status']}): {result['reason']}")

                elif result.get("duplicate"):
                    feedback[name].append("DUPLICATE: that path was already found; look elsewhere.")

                else:
                    feedback[name].append(f"ACCEPTED ({result['status']}).")

        found_after = len(ctx.collector.verified) + len(ctx.collector.tagged)
        empty_rounds = empty_rounds + 1 if found_after == found_before else 0

        if empty_rounds >= patience or ctx.submissions_used() >= ctx.max_submissions:
            break

    stop = ("budget" if ctx.submissions_used() >= ctx.max_submissions else "patience" if empty_rounds >= patience else "max_rounds")
    return {"rounds": rounds_run, "stop_reason": stop, "submissions": ctx.submissions_used(), "verified": len(ctx.collector.verified), "tagged": len(ctx.collector.tagged)}
