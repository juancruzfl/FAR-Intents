import argparse
import asyncio
import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parents[1]
load_dotenv(ROOT / ".env")

# NOTE: Tracing must start BEFORE any agent module is imported
from far_intents.tracing import setup_tracer  

tracer_provider = setup_tracer()

from neo4j import GraphDatabase 
from openinference.instrumentation import using_attributes  
from far_intents.core.cve import load_feed  
from far_intents.core.model import Intent  
from far_intents.core.neo4j_facts import load_network_facts  
from far_intents.workflow.context import RunContext, set_run_context  

# Budget is identical to the multi agent trial
SUBMISSION_BUDGET = 20          # verifier submissions per run (shared by all probers in FAR Intents)
LLM_CALL_BUDGET = 120           # max LLM calls per run
FAR_ROUNDS = 4                  # FAR Intents: 4 rounds x 3 probers x 10 calls = 120 max
FAR_CALLS_PER_TURN = LLM_CALL_BUDGET // (FAR_ROUNDS * 3)
FAR_PATIENCE = 2                # stop after 2 rounds with nothing new


def load_intent(intent_id: str) -> Intent:
    matches = sorted((ROOT / "intents").glob(f"{intent_id}*.json"))
    if len(matches) != 1:
        sys.exit(f"Expected exactly one intent file for '{intent_id}' in intents/, found {len(matches)}")
    return Intent.model_validate_json(matches[0].read_text())


def load_facts() -> set:
    driver = GraphDatabase.driver(os.getenv("NEO4J_URI"), auth=(os.getenv("NEO4J_USER"), os.getenv("NEO4J_PASSWORD")))
    try:
        return load_network_facts(driver, load_feed(ROOT / "network/cve_feed.json"))

    finally:
        driver.close()


def git_commit() -> str:
    try:
        commit = subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, text=True).strip()
        dirty = subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT, text=True).strip()
        return commit + ("-dirty" if dirty else "")

    except Exception:
        return "unknown"


def file_hash(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()[:12] if path.exists() else "missing"


async def run(approach: str, intent_id: str, repeat: int) -> Path:
    intent = load_intent(intent_id)
    facts = load_facts()

    if not facts:
        sys.exit("0 facts loaded: is Neo4j running and seeded? Try: make reset")

    run_id = f"{approach}-{intent.intent_id}-r{repeat}"
    ctx = RunContext(run_id=run_id, intent=intent, facts=facts, max_submissions=SUBMISSION_BUDGET)
    set_run_context(ctx)

    meta = {"approach": approach, "intent": intent.intent_id, "repeat": repeat, "model": os.getenv("MODEL"), "commit": git_commit()}
    print(f"=== {run_id}: {len(facts)} facts, budget {SUBMISSION_BUDGET} submissions / {LLM_CALL_BUDGET} LLM calls")

    start = time.time()
    with using_attributes(session_id=run_id, metadata=meta):
        if approach == "single":
            from far_intents.agents.single.agent import run_single_agent
            output = await run_single_agent(ctx, max_llm_calls=LLM_CALL_BUDGET)

        else:
            from far_intents.agents.probers.agent import run_far_intents_trial
            output = await run_far_intents_trial(ctx, max_llm_calls_per_turn=FAR_CALLS_PER_TURN, max_rounds=FAR_ROUNDS, patience=FAR_PATIENCE)

    elapsed = time.time() - start

    result = {
        "run_id": run_id,
        **meta,
        "elapsed_seconds": round(elapsed, 1),
        "budgets": {"submissions": SUBMISSION_BUDGET, "llm_calls": LLM_CALL_BUDGET,
                    "far_rounds": FAR_ROUNDS, "far_calls_per_turn": FAR_CALLS_PER_TURN, "far_patience": FAR_PATIENCE},
        "seed_hash": file_hash(ROOT / "network/seed.cypher"),
        "rules_hash": file_hash(ROOT / "src/far_intents/core/rules.py"),
        "output": output,                                   # single: final text; far: loop summary
        "log": ctx.log,                                     # every submission
        "verified": list(ctx.collector.verified.values()),
        "tagged": list(ctx.collector.tagged.values()),
        "facts": sorted(list(f) for f in facts),            # lets anyone re-verify without Neo4j
    }

    out = ROOT / "results/runs" / f"{run_id}.json"
    out.parent.mkdir(parents=True, exist_ok=True)

    if out.exists():
        print(f"note: overwriting existing {out.name}")

    out.write_text(json.dumps(result, indent=2, default=str))

    statuses = [e["status"] for e in ctx.log]
    print(f"done in {elapsed:.0f}s: {len(ctx.log)} submissions "
          f"({statuses.count('verified')} verified, {statuses.count('outside_rules')} outside_rules, "
          f"{statuses.count('invalid')} invalid, {statuses.count('malformed')} malformed); "
          f"{len(ctx.collector.verified)} unique verified paths -> {out.relative_to(ROOT)}")

    return out

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--approach", choices=["single", "far"], required=True)
    ap.add_argument("--intent", required=True, help="e.g. int-001")
    ap.add_argument("--repeat", type=int, default=1)
    args = ap.parse_args()

    try:
        asyncio.run(run(args.approach, args.intent, args.repeat))

    finally:
        tracer_provider.force_flush()     # send buffered spans to Phoenix before exiting

if __name__ == "__main__":
    main()
