from __future__ import annotations

from .cve import cve_facts
from .model import Fact

QUERIES: list[str] = [
    # Who can open a connection to who. Zones and assets -> assets
    """MATCH (a)-[r:CONNECTS_TO]->(b:Asset)
       RETURN DISTINCT 'reachable' AS p, a.name AS a1, b.name AS a2, r.protocol AS a3""",
    
    # Logical data flows
    """MATCH (a:Asset)-[:SENDS_DATA]->(b:Asset)
       RETURN DISTINCT 'sends_data' AS p, a.name AS a1, b.name AS a2""",

    # Software an asset runs, including dependencies at any depth
    """MATCH (d:Asset)-[:RUNS|DEPENDS_ON]->(:Software)-[:DEPENDS_ON*0..]->(s:Software)
       RETURN DISTINCT 'runs' AS p, d.name AS a1, s.name + '@' + s.version AS a2""",

    # Configuration properties
    """MATCH (d:Asset) WHERE d.pairing IS NOT NULL
       RETURN 'pairing' AS p, d.name AS a1, d.pairing AS a2""",
    """MATCH (d:Asset) WHERE d.input_validation IS NOT NULL
       RETURN 'input_validation' AS p, d.name AS a1, d.input_validation AS a2""",
    """MATCH (d:Asset) WHERE d.debug_port IS NOT NULL
       RETURN 'debug_port' AS p, d.name AS a1, d.debug_port AS a2""",

    # Firmware updates
    """MATCH (a:Asset)-[r:PUSHES_UPDATE]->(w:Asset)
       RETURN 'pushes_update' AS p, a.name AS a1, w.name AS a2,
              CASE WHEN r.signed THEN 'signed' ELSE 'unsigned' END AS a3""",

    # Identity and privilege
    """MATCH (h:Asset)-[:HAS_ACCOUNT]->(acc:Account)
       RETURN 'has_account' AS p, h.name AS a1, acc.name AS a2""",
    """MATCH (acc:Account) WHERE acc.privilege IS NOT NULL
       RETURN 'account_privilege' AS p, acc.name AS a1, acc.privilege AS a2""",
    """MATCH (acc:Account) WHERE acc.default_password = true
       RETURN 'default_password' AS p, acc.name AS a1""",
    """MATCH (h:Asset)-[:STORES_CREDENTIAL]->(acc:Account)
       RETURN 'stores_credential' AS p, h.name AS a1, acc.name AS a2""",
    """MATCH (h:Asset)-[:CAN_ASSUME]->(role:Account)
       RETURN 'can_assume' AS p, h.name AS a1, role.name AS a2""",
    """MATCH (k:Account)-[g:GRANTS]->(s:Asset)
       RETURN 'grants' AS p, k.name AS a1, s.name AS a2, g.permission AS a3""",

    # Data
    """MATCH (s:Asset)-[r:STORES]->(d:Data)
       RETURN 'stores' AS p, s.name AS a1, d.name AS a2,
              CASE WHEN r.encrypted_at_rest THEN 'encrypted' ELSE 'unencrypted' END AS a3""",
]

SOFTWARE_QUERY = """MATCH (s:Software) WHERE s.cpe IS NOT NULL
                    RETURN s.name + '@' + s.version AS id, s.cpe AS cpe"""


def load_graph_facts(driver, database: str = "neo4j") -> set[Fact]:
    facts: set[Fact] = set()
    
    for q in QUERIES:
        records, _, _ = driver.execute_query(q, database_=database)

        for r in records:
            args = [r[k] for k in ("a1", "a2", "a3") if k in r.keys() and r[k] is not None]
            facts.add((r["p"], *args))

    return facts


def load_software_cpes(driver, database: str = "neo4j") -> dict[str, str]:
    records, _, _ = driver.execute_query(SOFTWARE_QUERY, database_=database)
    return {r["id"]: r["cpe"] for r in records}


def load_network_facts(driver, feed: list[dict], database: str = "neo4j") -> set[Fact]:
    return load_graph_facts(driver, database) | cve_facts(load_software_cpes(driver, database), feed)
