from pydantic import BaseModel, 

Fact = tuple[str, ...]

class Constraints(BaseModel):
    max_steps: int = 6
    forbidden_rules = list[str] = []

class Intents(BaseModel):
    intent_id: int
    description: str = ""
    start_state: list[list[str]]
    goal: list[str]
    constraints: Constraints

class Step(BaseModel):
    rule: str
    bindings: dict[str, str]
    rationale: str = ""
    requires: list[list[str]] | None = None
    claimed_gain: list[str] | None = None

class StepResult(BaseModel):
    step_index: int
    status: Literal["verified", "assumed", "conditional"]
    reason: str = ""

class Quote(BaseModel):
    quote_id: int
    agent_id: int
    intent_id: str
    steps: list[Step]

