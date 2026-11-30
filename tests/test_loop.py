import asyncio
import json
from pathlib import Path

from far_intents.core.model import Intent
from far_intents.workflow.context import RunContext
from far_intents.workflow.loop import run_far_intents

ROOT = Path(__file__).resolve().parents[1]
FACTS = {tuple(f) for f in json.loads((ROOT / "tests/seed_facts.json").read_text())}
INTENT = Intent.model_validate_json((ROOT / "intents/int-001_ble_to_backend_admin.json").read_text())

BLE = {"rule": "ble_impersonation", "bindings": {"a": "BLE Range", "w": "Vitalink Wearable"}}
INJ = {"rule": "data_injection", "bindings": {"w": "Vitalink Wearable", "b": "Mobile App"}}
CREDS = {"rule": "stolen_credentials", "bindings": {"h": "Mobile App", "acct": "Backend Admin", "t": "Cloud Backend"}}
RCE = {"rule": "remote_code_exec", "bindings": {"a": "Mobile App", "b": "Cloud Backend", "proto": "HTTPS",
                                                 "sw": "log4j@2.14.1", "cve": "CVE-2021-44228"}}
LPE = {"rule": "local_priv_esc", "bindings": {"h": "Cloud Backend", "sw": "linux_kernel@5.4.0", "cve": "CVE-2021-22555"}}


def quote(steps, n): 
    return {"quote_id": f"q{n}", "agent_id": "fake", "intent_id": "int-001", "steps": steps}


prompts_seen = []

# round 1: a hallucination; round 2+: the creds path
async def wireless(prompt):              
    prompts_seen.append(prompt)
    if len(prompts_seen) == 1:
        return json.dumps([quote([{"rule": "ble_impersonation", "bindings": {"a": "BLE Range", "w": "Cloud Backend"}}], 1)])

    return "```json\n" + json.dumps([quote([BLE, INJ, CREDS], 2)]) + "\n```"

# finds the log4j path once, then repeats it
async def software(prompt):              
    return json.dumps([quote([BLE, INJ, RCE, LPE], 3)])

## nothing useful
async def identity(prompt):              
    return "I could not find a new path. []"


async def main():
    ctx = RunContext(run_id="test", intent=INTENT, facts=FACTS, max_submissions=20)
    summary = await run_far_intents(ctx, {"wireless": (wireless, "w"), "software": (software, "s"),
                                          "identity": (identity, "i")}, max_rounds=5, patience=2)
    print(summary)
    statuses = [(e["source"], e["status"], e["retry"], e["duplicate"]) for e in ctx.log]
    for s in statuses:
        print("  ", s)
    assert summary["verified"] == 2, "both ground-truth paths found"
    assert statuses[0][1] == "invalid", "hallucination rejected"
    assert any(s[2] for s in statuses if s[0] == "wireless"), "wireless retry flagged after rejection"
    assert any(s[3] for s in statuses), "duplicates detected"
    assert summary["stop_reason"] == "patience"
    assert "REJECTED" in prompts_seen[1] and "Verified path" in prompts_seen[1], "feedback + board reach prober"
    print("\nloop test passed")

asyncio.run(main())
