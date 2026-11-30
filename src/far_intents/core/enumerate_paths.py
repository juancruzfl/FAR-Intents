from __future__ import annotations

from .model import Fact, Intent, Quote, Step
from .rules import PRIVILEGES, RULES, Rule, substitute
from .verifier import step_key, verify


def _unify(pattern: Fact, fact: Fact, b: dict[str, str]) -> dict[str, str] | None:
    if len(pattern) != len(fact) or pattern[0] != fact[0]:
        return None

    b = dict(b)
    for p, v in zip(pattern[1:], fact[1:]):
        if p.startswith("?"):
            if b.setdefault(p[1:], v) != v:
                return None

        elif p != v:
            return None

    return b


def _matches(patterns, state, facts, b=None):
    # Every binding satisfying all patterns, joining them one at a time.
    b = b or {}
    if not patterns:
        yield b
        return

    first, rest = patterns[0], patterns[1:]

    for fact in (state if first[0] in PRIVILEGES else facts):
        nb = _unify(first, fact, b)

        if nb is not None:
            yield from _matches(rest, state, facts, nb)


def _verified(steps, intent, facts, rules) -> bool:
    q = Quote(quote_id="_", agent_id="_", intent_id=intent.intent_id, steps=[Step(rule=r, bindings=b) for r, b in steps])
    return verify(q, intent, facts, rules).status == "verified"


def enumerate_attack_graph(intent: Intent, facts: set[Fact], rules: dict[str, Rule] = RULES) -> dict:
    allowed = [r for n, r in rules.items() if n not in intent.constraints.forbidden_rules]
    found: dict[frozenset, list] = {}
    all_steps: set[str] = set()

    def dfs(state: frozenset, steps: list):
        if intent.goal_fact() in state:
            found.setdefault(frozenset(step_key(r, b) for r, b in steps), list(steps))
            return

        if len(steps) >= intent.constraints.max_steps:
            return

        for rule in allowed:
            for b in _matches(rule.requires, state, facts):
                gain = substitute(rule.gains, b)

                if gain not in state:
                    all_steps.add(step_key(rule.name, b))
                    dfs(state | {gain}, steps + [(rule.name, b)])

    dfs(frozenset(intent.start_facts()), [])

    minimal = [s for s in found.values() if all(not _verified(s[:i] + s[i + 1:], intent, facts, rules) for i in range(len(s)))]
    return {
        "paths": [{"steps": [{"rule": r, "bindings": b} for r, b in s], "canonical": sorted(step_key(r, b) for r, b in s)} for s in minimal],
        "steps": sorted(all_steps),
    }
