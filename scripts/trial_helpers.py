import hashlib
import json
import sys
import time
from pathlib import Path
from far_intents.agents.tools._clients import driver, feed
from far_intents.core.model import Intent
from far_intents.core.neo4j_facts import load_network_facts
from far_intents.workflow.context import Collector, RunContext

ROOT = Path(__file__).resolve().parent.parent
RESULTS_DIR = ROOT / "results" / "runs"

# Same budgets for both approaches (fairness).
SUBMISSION_BUDGET = 20
LLM_CALL_BUDGET = 120

def load_intent(intent_id: str) -> Intent:
    path = ROOT / "intents" / f"{intent_id}.json"
    return Intent.model_validate_json(path.read_text())

def load_facts() -> set:
    facts = load_network_facts(driver(), feed())
    if not facts:
        sys.exit("0 facts loaded. Is Neo4j up and seeded? Try: make up && make seed")

    return facts

def file_hash(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()[:12]

def make_context(approach: str, intent_id: str, repeat: int) -> RunContext:
    stamp = time.strftime("%Y%m%d-%H%M%S")
    return RunContext(
        run_id=f"{approach}-{intent_id}-r{repeat}-{stamp}",
        intent=load_intent(intent_id),
        facts=load_facts(),
        max_submissions=SUBMISSION_BUDGET,
        collector=Collector(),
        log=[],
    )

def save_run(ctx: RunContext, approach: str, budgets: dict, output, started: float) -> Path:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    path = RESULTS_DIR / f"{ctx.run_id}.json"
    record = {
        "meta": {
            "run_id": ctx.run_id,
            "approach": approach,
            "intent": ctx.intent.intent_id,
            "seed_hash": file_hash(ROOT / "network" / "seed.cypher"),
            "rules_hash": file_hash(ROOT / "src" / "far_intents" / "core" / "rules.py"),
        },
        "elapsed": round(time.time() - started, 1),
        "budgets": budgets,
        "output": output,
        "log": ctx.log,
        "verified": list(ctx.collector.verified.values()),
        "tagged": list(ctx.collector.tagged.values()),
        "facts": sorted(ctx.facts),
    }
    # default=str handles Pydantic objects / tuples that json can't write directly
    path.write_text(json.dumps(record, indent=2, default=str))
    return path


def print_summary(ctx: RunContext, path: Path, started: float) -> None:
    statuses = [entry.get("status") for entry in ctx.log]
    print(f"\nRun:         {ctx.run_id}")
    print(f"Time:        {time.time() - started:.1f} s")
    print(f"Submissions: {len(ctx.log)} / {ctx.max_submissions}")

    for s in ("verified", "invalid", "outside_rules", "malformed"):
        print(f"  {s:<13} {statuses.count(s)}")

    print(f"Unique verified paths: {len(ctx.collector.verified)}")
    print(f"Unique tagged paths:   {len(ctx.collector.tagged)}")
    print(f"Saved to:    {path}")
