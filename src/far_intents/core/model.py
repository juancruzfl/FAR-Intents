from __future__ import annotations
from typing import Literal
from pydantic import BaseModel, Field
from uuid import uuid4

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
