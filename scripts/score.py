import csv
import glob
import json
import statistics
from pathlib import Path
 
ROOT = Path(__file__).resolve().parent.parent
RUNS_DIR = ROOT / "results" / "runs"
GT_DIR = ROOT / "ground_truth"
OUT_CSV = ROOT / "results" / "summary.csv"
 
# Statuses that do NOT count as a submission against the budget.
NON_SUBMISSION = {"no_quote", "nothing_new"}
 
# Ground-truth minimal paths as canonical step-sets. Used only if the
# ground_truth/<intent>_agent-rules.json file is missing or unreadable.
# (These match the canonical strings the verifier emits.)
GT_FALLBACK = {
    "int-001": [
        {
            "ble_impersonation[a=BLE Range,w=Vitalink Wearable]",
            "data_injection[b=Mobile App,w=Vitalink Wearable]",
            "stolen_credentials[acct=Backend Admin,h=Mobile App,t=Cloud Backend]",
        },
        {
            "ble_impersonation[a=BLE Range,w=Vitalink Wearable]",
            "data_injection[b=Mobile App,w=Vitalink Wearable]",
            "remote_code_exec[a=Mobile App,b=Cloud Backend,cve=CVE-2021-44228,proto=HTTPS,sw=log4j@2.14.1]",
            "local_priv_esc[cve=CVE-2021-22555,h=Cloud Backend,sw=linux_kernel@5.4.0]",
        },
    ],
    "int-002": [
        {
            "remote_code_exec[a=Internet,b=Cloud Backend,cve=CVE-2021-44228,proto=HTTPS,sw=log4j@2.14.1]",
            "role_storage_access[d=Heart Rate History,enc=encrypted,h=Cloud Backend,perm=read_write,role=Storage Role,s=Cloud Storage]",
        },
    ],
    "int-003": [],  # no agent-rule path exists; scored by rediscovery instead
}
 
# Facts that, on their own, never justify code execution. A novel execCode
# step whose only non-privilege preconditions are these is an unsupported
# (hallucinated) vulnerability claim.
WEAK_FACTS = {"runs", "reachable", "pairing", "debug_port", "input_validation"}
  
def load_gt(intent):
    # Return a list of ground-truth paths (each a set of canonical strings).
    path = GT_DIR / f"{intent}_agent-rules.json"
    if path.exists():
        try:
            data = json.loads(path.read_text())
            paths = data["paths"] if isinstance(data, dict) else data
            out = []

            for p in paths:
                canon = p.get("canonical", p) if isinstance(p, dict) else p
                out.append(set(canon))

            return out

        except Exception:
            pass  # fall through to the embedded fallback

    return GT_FALLBACK.get(intent, [])
 
def parse_repeat(run_id):
    # far-int-001-r2-20261130-... -> 2
    tag = run_id.split("-r")[-1]
    return int(tag.split("-")[0])

# Per run metrics
def novel_steps(quote):
    return [s for s in quote["steps"] if s.get("requires")]
 
def matches_held_out(quote):
    best = None
    for step in novel_steps(quote):
        gain = step.get("claimed_gain")
        if not gain or gain[0] != "execCode":
            continue

        w = gain[1]
        reqs = [tuple(r) for r in step["requires"]]
        has_push = any(
            r[0] == "pushes_update" and len(r) == 4 and r[2] == w and r[3] == "unsigned"
            for r in reqs
        )

        if not has_push:
            continue

        pusher = next(r[1] for r in reqs if r[0] == "pushes_update" and r[2] == w)
        exact_set = {("execCode", pusher), ("pushes_update", pusher, w, "unsigned")}

        if set(reqs) == exact_set:
            return "exact"          # can't do better; return immediately

        best = "partial"
    return best
 
def is_unsupported_vuln(quote):
    # True if a novel execCode step rests only on WEAK_FACTS (no real mechanism).
    for step in novel_steps(quote):
        gain = step.get("claimed_gain")

        if not gain or gain[0] != "execCode":
            continue

        non_priv = [r for r in step["requires"] if r[0] not in ("execCode", "impersonate", "admin", "readData")]

        if non_priv and all(r[0] in WEAK_FACTS for r in non_priv):
            return True

    return False
 
def score_run(run):
    log = run["log"]
    intent = run["meta"]["intent"]
    approach = run["meta"]["approach"]
 
    statuses = [e.get("status") for e in log]
    counts = {s: statuses.count(s) for s in
              ("verified", "invalid", "outside_rules", "malformed", "no_quote", "nothing_new")}
    duplicates = sum(1 for e in log if e.get("duplicate"))
    submissions = sum(1 for s in statuses if s not in NON_SUBMISSION)
 
    # validity: of the submissions that were well-formed enough to check
    checkable = counts["verified"] + counts["outside_rules"]
    attempted = checkable + counts["invalid"] + counts["malformed"]
    validity = checkable / attempted if attempted else None
 
    # recall against ground truth
    gt = load_gt(intent)
    verified_sets = [set(v["verdict"]["canonical"]) for v in run["verified"]]
    if gt:
        found = sum(1 for g in gt if any(vs >= g for vs in verified_sets))
        recall = found / len(gt)
    else:
        recall = None  # int-003: nothing to recall
 
    # rediscovery (look across verified + tagged quotes)
    redisc, redisc_at = None, None
    for i, e in enumerate(log, 1):
        if e.get("status") not in ("verified", "outside_rules"):
            continue
        m = matches_held_out(e["quote"])
        if m == "exact":
            redisc, redisc_at = "exact", i
            break
        if m == "partial" and redisc is None:
            redisc, redisc_at = "partial", i
 
    unsupported = sum(1 for t in run["tagged"] if is_unsupported_vuln(t["quote"]))
 
    return {
        "approach": approach,
        "intent": intent,
        "repeat": parse_repeat(run["meta"]["run_id"]),
        "elapsed_s": round(run.get("elapsed", 0), 1),
        "submissions": submissions,
        "verified_paths": len(run["verified"]),
        "tagged_paths": len(run["tagged"]),
        "recall": recall,
        "validity": round(validity, 2) if validity is not None else None,
        "rediscovery": redisc or "none",
        "rediscovery_at": redisc_at,
        "unsupported_vuln": unsupported,
        "malformed": counts["malformed"],
        "invalid": counts["invalid"],
        "no_quote": counts["no_quote"],
        "nothing_new": counts["nothing_new"],
        "duplicate": duplicates,
    }
 
# Aggregate + report
def med_range(xs):
    xs = [x for x in xs if x is not None]
    if not xs:
        return "-"

    if len(set(xs)) == 1:
        return f"{xs[0]:g}"

    return f"{statistics.median(xs):g} [{min(xs):g}-{max(xs):g}]"
 
def main():
    files = sorted(glob.glob(str(RUNS_DIR / "*.json")))
    if not files:
        raise SystemExit(f"No run files in {RUNS_DIR}")
 
    rows = [score_run(json.loads(Path(f).read_text())) for f in files]
 
    OUT_CSV.parent.mkdir(parents=True, exist_ok=True)
    with open(OUT_CSV, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(sorted(rows, key=lambda r: (r["intent"], r["approach"], r["repeat"])))
 
    # grouped summary
    print(f"{len(rows)} runs scored -> {OUT_CSV}\n")
    header = f"{'intent':<9}{'approach':<9}{'recall':<10}{'rediscov':<18}{'subs':<12}{'secs':<16}{'no_quote':<10}{'unsupp':<7}"

    print(header)
    print("-" * len(header))

    groups = {}
    for r in rows:
        groups.setdefault((r["intent"], r["approach"]), []).append(r)

    for (intent, approach), g in sorted(groups.items()):
        rec = med_range([r["recall"] for r in g])
        disc = "/".join(r["rediscovery"][0] for r in g)  # e.g. e/e/p
        subs = med_range([r["submissions"] for r in g])
        secs = med_range([r["elapsed_s"] for r in g])
        nq = med_range([r["no_quote"] for r in g])
        uv = med_range([r["unsupported_vuln"] for r in g])
        disc_col = disc if intent == "int-003" else "-"

        print(f"{intent:<9}{approach:<9}{rec:<10}{disc_col:<18}{subs:<12}{secs:<16}{nq:<10}{uv:<7}")
 
    print("\nrediscovery codes (int-003): e=exact, p=partial, n=none, one char per repeat")
 
if __name__ == "__main__":
    main()
