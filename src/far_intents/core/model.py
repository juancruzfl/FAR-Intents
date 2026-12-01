from __future__ import annotations
from typing import Literal
from pydantic import BaseModel, Field, field_validator
from uuid import uuid4
import re

_FACT = re.compile(r"^\s*(\w+)\s*\((.*)\)\s*$")
def _to_fact(x):
    if isinstance(x, str):
        if "(" not in x:
            parts = x.split()
            if len(parts) >= 2:
                return [parts[0], " ".join(parts[1:])]

        m = _FACT.match(x)
        if not m:
            raise ValueError(f'cannot read fact {x!r}; use ["predicate", "arg1", ...]')

        args = [a.strip() for a in m.group(2).split(",") if a.strip()]
        return [m.group(1), *args]
    return x

Fact = tuple[str, ...]

class Constraints(BaseModel):
    max_steps: int = 6
    forbidden_rules: list[str] = Field(default_factory=list)

class Intent(BaseModel):
    intent_id: str
    description: str = ""
    start_state: list[list[str]]          # e.g. [["execCode", "BLE Range"]]
    goal: list[str]                       # e.g. ["admin", "Cloud Backend"]
    constraints: Constraints = Field(default_factory=Constraints)

    def start_facts(self) -> set[Fact]:
        return {tuple(f) for f in self.start_state}

    def goal_fact(self) -> Fact:
        return tuple(self.goal)

class Step(BaseModel):
    # Standard attack step. This also includes steps with novel techniques (rules not in the catalog). Those must also declare requires and claimed_gain.
    rule: str
    bindings: dict[str, str] = Field(default_factory=dict)
    rationale: str = ""
    requires: list[list[str]] | None = None     # novel steps: facts/privileges the step relies on
    claimed_gain: list[str] | None = None       # novel steps: what the step claims to gain

    @field_validator("requires", mode="before")
    @classmethod
    def _parse_requires(cls, v):
        return None if v is None else [_to_fact(x) for x in v]

    @field_validator("claimed_gain", mode="before")
    @classmethod
    def _parse_gain(cls, v):
        return None if v is None else _to_fact(v)

class Quote(BaseModel):
    quote_id: str = Field(default_factory=lambda: uuid4().hex[:8])
    agent_id: str
    intent_id: str
    steps: list[Step]

class StepResult(BaseModel):
    step_index: int                                         
    status: Literal["verified", "assumed", "conditional"]
    gain: list[str]

class Verdict(BaseModel):
    status: Literal["verified", "invalid", "outside_rules", "malformed"]
    failed_step: int | None = None                          
    reason: str = ""                                        
    step_results: list[StepResult] = Field(default_factory=list)
    canonical: list[str] | None = None                      # sorted step keys; path identity for dedup/scoring
