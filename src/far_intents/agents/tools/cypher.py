"""run_cypher: read-only access to the knowledge graph."""
import re

from neo4j import READ_ACCESS

from ._clients import driver

MAX_ROWS = 200
_WRITE_CLAUSES = re.compile(r"\b(CREATE|MERGE|DELETE|DETACH|SET|REMOVE|DROP|LOAD\s+CSV|CALL\s+apoc)\b", re.I)


def run_cypher(query: str) -> dict:
    """Run a read-only Cypher query against the IoT network knowledge graph. Returns up to 200 rows.

    Args:
        query: a Cypher MATCH ... RETURN query. Write clauses (CREATE, MERGE, SET, DELETE, ...) are rejected.
    """
    if _WRITE_CLAUSES.search(query):
        return {"status": "error", "message": "Only read queries are allowed."}
    try:
        with driver().session(database="neo4j", default_access_mode=READ_ACCESS) as session:
            rows = session.execute_read(lambda tx: [r.data() for r in tx.run(query).fetch(MAX_ROWS)])
        return {"status": "ok", "rows": rows, "truncated": len(rows) == MAX_ROWS}
    except Exception as e:  # return the error so the agent can fix its query
        return {"status": "error", "message": str(e)}
