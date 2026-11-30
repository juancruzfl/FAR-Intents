import os
from functools import lru_cache
from neo4j import GraphDatabase
from far_intents.core.cve import load_feed

@lru_cache(maxsize=1)
def driver():
    return GraphDatabase.driver(
        os.getenv("NEO4J_URI"),
        auth=(os.getenv("NEO4J_USER"), os.getenv("NEO4J_PASSWORD")),
    )

@lru_cache(maxsize=1)
def feed() -> list[dict]:
    return load_feed(os.getenv("CVE_FEED_PATH", "network/cve_feed.json"))
