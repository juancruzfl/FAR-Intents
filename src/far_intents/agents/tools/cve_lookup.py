from ._clients import feed

def lookup_cves(cpe: str) -> dict:
    # Look up known vulnerabilities for a software component in the frozen CVE feed. 
    try:
        _, _, _, vendor, product, version, *_ = cpe.split(":")
    except ValueError:
        return {"status": "error", "message": "Not a CPE 2.3 string (cpe:2.3:part:vendor:product:version:...)."}
    hits = [{k: c[k] for k in ("id", "effect", "cvss", "summary")} for c in feed()
            if c["vendor"] == vendor and c["product"] == product and version in c["affected_versions"]]
    return {"status": "ok", "cves": hits}
