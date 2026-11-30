"""lookup_cves: search the frozen CVE feed by CPE."""
from ._clients import feed


def lookup_cves(cpe: str) -> dict:
    """Look up known vulnerabilities for one software component in the frozen CVE feed.

    Args:
        cpe: the component's CPE 2.3 string, exactly as stored on its Software node in the graph,
             e.g. "cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*".
    Returns matching CVEs with id, effect (rce = remote code execution, lpe = local privilege escalation, ...),
    CVSS score, and a summary. An empty list means no known CVEs for that exact version.
    """
    try:
        _, _, _, vendor, product, version, *_ = cpe.split(":")
    except ValueError:
        return {"status": "error", "message": "Not a CPE 2.3 string (cpe:2.3:part:vendor:product:version:...)."}
    hits = [{k: c[k] for k in ("id", "effect", "cvss", "summary")} for c in feed()
            if c["vendor"] == vendor and c["product"] == product and version in c["affected_versions"]]
    return {"status": "ok", "cves": hits}
