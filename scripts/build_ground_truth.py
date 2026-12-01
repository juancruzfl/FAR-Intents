import argparse
import hashlib
import json
import os
import sys
from pathlib import Path
from dotenv import load_dotenv
from far_intents.core.cve import load_feed
from far_intents.core.enumerate_paths import enumerate_attack_graph
from far_intents.core.model import Intent
from far_intents.core.rules import RULES, load_rules_json

ROOT = Path(__file__).resolve().parents[1]

def load_facts(args) -> set:
    if args.facts:
        return {tuple(f) for f in json.loads(Path(args.facts).read_text())}

    from neo4j import GraphDatabase
    from far_intents.core.neo4j_facts import load_network_facts
    driver = GraphDatabase.driver(os.getenv("NEO4J_URI"), auth=(os.getenv("NEO4J_USER"), os.getenv("NEO4J_PASSWORD")))

    try:
        return load_network_facts(driver, load_feed(ROOT / "network/cve_feed.json"))
    finally:
        driver.close()


def main():
    load_dotenv(ROOT / ".env")
    ap = argparse.ArgumentParser()
    ap.add_argument("--facts", help="JSON list of facts instead of querying Neo4j")
    args = ap.parse_args()

    facts = load_facts(args)
    seed_hash = hashlib.sha256((ROOT / "network/seed.cypher").read_bytes()).hexdigest()[:12] \
        if (ROOT / "network/seed.cypher").exists() else "unknown"
    full_rules = {**RULES, **load_rules_json(ROOT / "ground_truth/held_out.json")}

    for path in sorted((ROOT / "intents").glob("*.json")):
        intent = Intent.model_validate_json(path.read_text())

        for label, rules in (("agent-rules", RULES), ("full-rules", full_rules)):
            graph = enumerate_attack_graph(intent, facts, rules)
            out = {"intent_id": intent.intent_id, "rules": label, "rule_names": sorted(rules), "seed_hash": seed_hash, "n_facts": len(facts), **graph}
            (ROOT / "ground_truth" / f"{intent.intent_id}_{label}.json").write_text(json.dumps(out, indent=2))
            print(f"{intent.intent_id} {label:11s}: {len(graph['paths'])} paths, {len(graph['steps'])} steps")

            for p in graph["paths"]:
                print("    " + "  ->  ".join(s["rule"] for s in p["steps"]))

    return 0

if __name__ == "__main__":
    sys.exit(main())
