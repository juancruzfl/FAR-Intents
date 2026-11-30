import json
from pathlib import Path

from far_intents.core.enumerate_paths import enumerate_attack_graph
from far_intents.core.model import Intent, Quote
from far_intents.core.verifier import verify
from far_intents.workflow.context import RunContext, process_submission

ROOT = Path(__file__).resolve().parents[1]
FACTS = {tuple(f) for f in json.loads((ROOT / "tests/seed_facts.json").read_text())}
INTENTS = {p.stem.split("_")[0]: Intent.model_validate_json(p.read_text()) for p in (ROOT / "intents").glob("*.json")}
I1 = INTENTS["int-001"]


def q(steps, intent_id="int-001"):
    return {"quote_id": "q", "agent_id": "test", "intent_id": intent_id, "steps": steps}


BLE = {"rule": "ble_impersonation", "bindings": {"a": "BLE Range", "w": "Vitalink Wearable"}}
INJ = {"rule": "data_injection", "bindings": {"w": "Vitalink Wearable", "b": "Mobile App"}}
CREDS = {"rule": "stolen_credentials", "bindings": {"h": "Mobile App", "acct": "Backend Admin", "t": "Cloud Backend"}}


def check(name, cond):
    print(("PASS " if cond else "FAIL ") + name)
    assert cond, name

## Verifier test
v = verify(Quote(**q([BLE, INJ, CREDS])), I1, FACTS)
check("valid 3-step path is verified", v.status == "verified")

v = verify(Quote(**q([{"rule": "ble_impersonation", "bindings": {"a": "BLE Range", "w": "Cloud Backend"}}])), I1, FACTS)
check("hallucinated edge is invalid at step 1", v.status == "invalid" and v.failed_step == 1)

v = verify(Quote(**q([BLE, INJ])), I1, FACTS)
check("path stopping short is invalid, goal not reached", v.status == "invalid" and "never reached" in v.reason)

novel = {"rule": "unsigned_firmware_push", "requires": [["execCode", "Mobile App"],
         ["pushes_update", "Mobile App", "Vitalink Wearable", "unsigned"]], "claimed_gain": ["execCode", "Vitalink Wearable"]}
v = verify(Quote(**q([BLE, INJ, novel], "int-003")), INTENTS["int-003"], FACTS)
check("held-out technique proposed as novel step -> outside_rules", v.status == "outside_rules")

# Ground truth tests
g = enumerate_attack_graph(I1, FACTS)
check("int-001 has 2 ground-truth paths", len(g["paths"]) == 2)

v = verify(Quote(**q([BLE, INJ, CREDS])), I1, FACTS)
check("verified path's canonical form matches a ground-truth path", v.canonical in [p["canonical"] for p in g["paths"]])
check("int-003 has 0 paths under agent rules", len(enumerate_attack_graph(INTENTS["int-003"], FACTS)["paths"]) == 0)

# Submission pipeline tests
ctx = RunContext(run_id="test", intent=I1, facts=FACTS, max_submissions=3)
r1 = process_submission(q([{"rule": "ble_impersonation", "bindings": {"a": "BLE Range"}}]), ctx)
r2 = process_submission(q([BLE, INJ, CREDS]), ctx)
r3 = process_submission(q([BLE, INJ, CREDS]), ctx)
r4 = process_submission(q([BLE, INJ, CREDS]), ctx)
check("bad submission -> invalid", r1["status"] == "invalid")
check("next submission flagged as retry", ctx.submissions[1]["retry"] is True)
check("valid submission -> verified", r2["status"] == "verified")
check("resubmission flagged duplicate", "duplicate" in r3["reason"] and len(ctx.collector.verified) == 1)
check("budget enforced", r4["status"] == "budget_exhausted")
check("malformed JSON handled", process_submission({"steps": "nope"}, RunContext(run_id="t", intent=I1, facts=FACTS, max_submissions=1))["status"] == "malformed")
print("\nall tests passed")
