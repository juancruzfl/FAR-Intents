from __future__ import annotations
 
import json
from dataclasses import dataclass
from pathlib import Path
 
from .model import Fact
 
# Facts the attacker can *gain*. All other predicates are network facts from the knowledge graph.
PRIVILEGES = {"execCode", "impersonate", "admin", "readData"}
 
 
@dataclass(frozen=True)
class Rule:
    name: str
    requires: tuple[Fact, ...]
    gains: Fact
    description: str = ""
 
    def variables(self) -> set[str]:
        terms = [t for f in (*self.requires, self.gains) for t in f[1:]]
        return {t[1:] for t in terms if t.startswith("?")}
 
 
def substitute(fact: Fact, bindings: dict[str, str]) -> Fact:
    # Replaces ?vars in a fact pattern with bound values.
    return tuple(t if not t.startswith("?") else bindings[t[1:]] for t in fact)
  
UNSTRUCT_RULES: dict[str, list] = {
    "remote_code_exec": [
        [("execCode", "?a"), ("reachable", "?a", "?b", "?proto"), ("runs", "?b", "?sw"),
         ("vulnerable", "?sw", "?cve"), ("cve_effect", "?cve", "rce")],
        ("execCode", "?b"),
        "From ?a, reach ?b, which runs software ?sw with a remote-code-execution CVE.",
    ],
    "ble_impersonation": [
        [("execCode", "?a"), ("reachable", "?a", "?w", "BLE"), ("pairing", "?w", "just_works")],
        ("impersonate", "?w"),
        "BLE 'Just Works' pairing has no authentication, so an attacker in range can impersonate ?w.",
    ],
    "data_injection": [
        [("impersonate", "?w"), ("sends_data", "?w", "?b"), ("input_validation", "?b", "none")],
        ("execCode", "?b"),
        "Impersonating ?w lets the attacker send crafted data to ?b, which does not validate input.",
    ],
    "local_priv_esc": [
        [("execCode", "?h"), ("runs", "?h", "?sw"), ("vulnerable", "?sw", "?cve"), ("cve_effect", "?cve", "lpe")],
        ("admin", "?h"),
        "Code running on ?h escalates to admin via a local-privilege-escalation CVE in ?sw.",
    ],
    "stolen_credentials": [
        [("execCode", "?h"), ("stores_credential", "?h", "?acct"), ("has_account", "?t", "?acct"),
         ("account_privilege", "?acct", "admin")],
        ("admin", "?t"),
        "?h stores the credential for admin account ?acct on ?t; compromising ?h yields admin on ?t.",
    ],
    "admin_control": [
        [("admin", "?h")],
        ("execCode", "?h"),
        "An admin on ?h can run arbitrary code on ?h.",
    ],
    "local_data_theft": [
        [("execCode", "?h"), ("stores", "?h", "?d", "unencrypted")],
        ("readData", "?d"),
        "Code running on ?h can read data ?d that ?h stores unencrypted.",
    ],
    "credential_storage_access": [
        [("execCode", "?h"), ("stores_credential", "?h", "?key"), ("grants", "?key", "?s", "?perm"),
         ("stores", "?s", "?d", "?enc")],
        ("readData", "?d"),
        "?h holds credential ?key, which grants access to ?s, where data ?d is stored.",
    ],
    "role_storage_access": [
        [("execCode", "?h"), ("can_assume", "?h", "?role"), ("grants", "?role", "?s", "?perm"),
         ("stores", "?s", "?d", "?enc")],
        ("readData", "?d"),
        "?h can assume cloud role ?role, which grants access to ?s, where data ?d is stored.",
    ],
}
 
 
def build_rules(unstruct: dict[str, list]) -> dict[str, Rule]:
    # Format -> {"name": [requires, gains, description]} into -> {"name": Rule}
    rules: dict[str, Rule] = {}
    for name, entry in unstruct.items():
        if len(entry) not in (2, 3):
            raise ValueError(f"rule '{name}': expected [requires, gains, description], got {len(entry)} items")

        requires, gains = entry[0], entry[1]
        description = entry[2] if len(entry) == 3 else ""
        gains = tuple(gains)

        if gains[0] not in PRIVILEGES:
            raise ValueError(f"rule '{name}': gains '{gains[0]}' is not a privilege ({', '.join(sorted(PRIVILEGES))})")

        rule = Rule(name, tuple(tuple(f) for f in requires), gains, description)
        unbound = {t[1:] for t in gains[1:] if t.startswith("?")} - \
                  {t[1:] for f in rule.requires for t in f[1:] if t.startswith("?")}

        if unbound:
            raise ValueError(f"rule '{name}': gain uses variable(s) {sorted(unbound)} that no precondition binds")
        rules[name] = rule
    return rules
 
 
RULES: dict[str, Rule] = build_rules(UNSTRUCT_RULES)
 
 
def load_rules_json(path: str | Path) -> dict[str, Rule]:
    data = json.loads(Path(path).read_text())
    return build_rules(data["rules"])
 
 
def format_fact(fact: Fact) -> str:
    # Write a fact or pattern as predicate(arg1, arg2, ...), e.g. runs(?b, ?sw)
    return f"{fact[0]}({', '.join(fact[1:])})"


def describe_rules(rules: dict[str, Rule] = RULES) -> str:
    # Rule catalog as text for agent prompts
    lines = []
    for r in rules.values():
        conditions = " AND ".join(format_fact(f) for f in r.requires)
        variables = ", ".join(sorted(r.variables()))
        lines.append(f"- {r.name}: IF {conditions} THEN {format_fact(r.gains)}\n"
                     f"  {r.description}\n"
                     f"  variables: {variables}")
    return "\n".join(lines)
