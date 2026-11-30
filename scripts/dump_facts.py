import argparse
import json
import os
from pathlib import Path
from dotenv import load_dotenv
from neo4j import GraphDatabase
from far_intents.core.cve import load_feed
from far_intents.core.neo4j_facts import load_network_facts

ROOT = Path(__file__).resolve().parents[1]

if __name__ == "__main__":
    load_dotenv(ROOT / ".env")
    ap = argparse.ArgumentParser()
    ap.add_argument("--out")
    args = ap.parse_args()

    driver = GraphDatabase.driver(os.getenv("NEO4J_URI"), auth=(os.getenv("NEO4J_USER"), os.getenv("NEO4J_PASSWORD")))
    facts = sorted(load_network_facts(driver, load_feed(ROOT / "network/cve_feed.json")))
    driver.close()

    for f in facts:
        print(f"{f[0]}({', '.join(f[1:])})")

    print(f"\n{len(facts)} facts")

    if args.out:
        Path(args.out).write_text(json.dumps([list(f) for f in facts], indent=1))
