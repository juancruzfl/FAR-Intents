from __future__ import annotations
from .model import Fact, Intent, Quote, StepResult, Verdict
from .rules import PRIVILEGES, RULES, Rule, substitute
from far_intents.core.rules import PRIVILEGES, RULES, substitute

def fmt(fact: Fact) -> str:
    return f"{fact[0]}({', '.join(fact[1:])})"

def step_key(rule: str, bindings: dict[str, str]) -> str:
    # Gives a catalog step its identiy
    return f"{rule}[{','.join(f'{k}={v}' for k, v in sorted(bindings.items()))}]"

def novel_key(requires: list[Fact], gain: Fact) -> str:
    # Gives a novel step a key based on its idenity, from what it needs and gains
    return f"novel[{'|'.join(sorted(fmt(f) for f in requires))}=>{fmt(gain)}]"

def _check(fact: Fact, state: set[Fact], facts: set[Fact]) -> str | None:
    if fact[0] in PRIVILEGES:
        return None if fact in state else f"attacker does not hold {fmt(fact)} at this point"

    return None if fact in facts else f"knowledge graph has no fact {fmt(fact)}"

def verify(quote: Quote, intent: Intent, facts: set[Fact], rules: dict[str, Rule] = RULES, max_novel_steps: int | None = None) -> Verdict:
    # whole quote checks to ensure no invalid quotes get checked/hard stopped
    if quote.intent_id != intent.intent_id:
        return Verdict(status="invalid", reason=f"quote is for intent {quote.intent_id}, expected {intent.intent_id}")
    if not quote.steps:
        return Verdict(status="invalid", reason="quote has no steps")
    if len(quote.steps) > intent.constraints.max_steps:
        return Verdict(status="invalid", reason=f"{len(quote.steps)} steps exceeds max_steps={intent.constraints.max_steps}")

    # step by step replay of the quote
    state: set[Fact] = set(intent.start_facts())
    tainted: set[Fact] = set()
    results: list[StepResult] = []
    keys: list[str] = []
    novel_count = 0
    
    ## single step checks
    for i, step in enumerate(quote.steps, start=1):
        # Forbidden rules check. Fails when the rule is in the forbiden rule list.
        if step.rule in intent.constraints.forbidden_rules:
            return Verdict(status="invalid", failed_step=i, step_results=results, reason=f"step {i}: rule '{step.rule}' is forbidden by the intent")

        rule = rules.get(step.rule)
        
        if rule is not None:
            # Complete bindings check. Fails if the rule variable had no bindings. E.g. acc is missing.
            missing = rule.variables() - step.bindings.keys()
            if missing:
                return Verdict(status="invalid", failed_step=i, step_results=results, reason=f"step {i} ({rule.name}): missing bindings for {sorted(missing)}")

            requires = [substitute(f, step.bindings) for f in rule.requires]
            gain = substitute(rule.gains, step.bindings)
            key = step_key(rule.name, {k: step.bindings[k] for k in rule.variables()})
        else:
            # novel step limit check. Fails when there are more novel steps than the allowable max novel steps possible. NOTE: Max novel steps possible is off by default
            novel_count += 1
            if max_novel_steps is not None and novel_count > max_novel_steps:
                return Verdict(status="invalid", failed_step=i, step_results=results, reason=f"step {i}: more than {max_novel_steps} uncatalogued step(s) in one path")
 
            # declared requirements check. Fails when requires or claimed_gain is missing.
            if not step.requires or not step.claimed_gain:
                return Verdict(status="invalid", failed_step=i, step_results=results,reason=f"step {i}: rule '{step.rule}' is not in the catalog; a novel step must declare 'requires' and 'claimed_gain'")

            requires = [tuple(f) for f in step.requires]
            gain = tuple(step.claimed_gain)
            
            # valid gain check. Fails when the claimed gain isnt in one of the privileges.
            if gain[0] not in PRIVILEGES:
                return Verdict(status="invalid", failed_step=i, step_results=results, reason=f"step {i}: claimed gain {fmt(gain)} is not a privilege ({', '.join(sorted(PRIVILEGES))})")

            key = novel_key(requires, gain)
        for fact in requires:
            # precondition check. Fails when a required privilege isnt held yet or a required network fact is not in the graph.
            error = _check(fact, state, facts)
            if error:
                return Verdict(status="invalid", failed_step=i, step_results=results, reason=f"step {i} ({step.rule}): {error}")

        if rule is None:
            status = "assumed"

        elif any(f in tainted for f in requires):
            status = "conditional"

        else:
            status = "verified"

        if status != "verified":
            tainted.add(gain)

        state.add(gain)
        results.append(StepResult(step_index=i, status=status, gain=list(gain)))
        keys.append(key)

    goal = intent.goal_fact()
    if goal not in state:
        return Verdict(status="invalid", step_results=results,reason=f"all steps hold, but the goal {fmt(goal)} is never reached")

    overall = "outside_rules" if any(r.status != "verified" for r in results) else "verified"
    return Verdict(status=overall, step_results=results, canonical=sorted(keys), reason="" if overall == "verified" else "path relies on technique(s) outside the rule catalog")

def core_steps(quote, intent, rules=RULES):
    # Keep only the steps the goal depends on (first producer of each gain).
    first = {}

    for i, step in enumerate(quote.steps):
        gain = substitute(rules[step.rule].gains, step.bindings)
        first.setdefault(gain, i)          # later re-gains are redundant

    keep, needed = set(), [intent.goal_fact()]

    while needed:
        i = first.get(needed.pop())
        if i is None or i in keep:         # a start fact, or already kept
            continue

        keep.add(i)
        step = quote.steps[i]

        for req in rules[step.rule].requires:
            fact = substitute(req, step.bindings)

            if fact[0] in PRIVILEGES:
                needed.append(fact)

    return [quote.steps[i] for i in sorted(keep)]

def core_canonical(quote, intent, rules=RULES):
    return sorted(
        f"{s.rule}[{','.join(f'{k}={v}' for k, v in sorted(s.bindings.items()))}]"
        for s in core_steps(quote, intent, rules)
    )
