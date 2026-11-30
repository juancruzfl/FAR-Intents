from __future__ import annotations

import json
from pathlib import Path

from .model import Fact


def load_feed(path: str | Path) -> list[dict]:
    return json.loads(Path(path).read_text())["cves"]


def _vendor_product(cpe: str) -> tuple[str, str, str]:
    # format -> cpe:2.3:part:vendor:product:version:...
    parts = cpe.split(":")
    return parts[3], parts[4], parts[5]


def matches(feed: list[dict], cpe: str) -> list[dict]:
    # CVE entries affecting this exact CPE (vendor, product, and listed version)
    vendor, product, version = _vendor_product(cpe)
    return [c for c in feed if c["vendor"] == vendor and c["product"] == product and version in c["affected_versions"]]


def cve_facts(software: dict[str, str], feed: list[dict]) -> set[Fact]:
    # format -> software: {"log4j@2.14.1": "cpe:2.3:a:apache:log4j:2.14.1:..."} -> vulnerable/cve_effect facts.
    facts: set[Fact] = set()
    for sw_id, cpe in software.items():
        for c in matches(feed, cpe):
            facts.add(("vulnerable", sw_id, c["id"]))
            facts.add(("cve_effect", c["id"], c["effect"]))

    return facts
