import time
from dataclasses import dataclass, field
from far_intents.core.model import Fact, Intent, Quote, Verdict

# Stores accepted paths
class Collector:

    def __init__(self):
        self.verified: dict[tuple, dict] = {}
        self.tagged: dict[tuple, dict] = {}     

    def add(self, quote: Quote, verdict: Verdict) -> bool:
        # Returns tue if new and false if a duplicate
        store = self.verified if verdict.status == "verified" else self.tagged
        key = tuple(verdict.canonical or [])

        if key in store:
            return False

        store[key] = {"quote": quote.model_dump(), "verdict": verdict.model_dump()}
        return True

@dataclass
class RunContext:
    run_id: str
    intent: Intent
    facts: set[Fact]
    max_submissions: int
    collector: Collector = field(default_factory=Collector)
    log: list[dict] = field(default_factory=list)

    def submissions_used(self) -> int:
        # Entries that count against the budget (no_quote doesn't).
        return sum(1 for e in self.log if e.get("status") != "no_quote")

    def log_submission(self, quote, verdict: Verdict | None = None, status: str | None = None, attempt: int = 0, retry: bool = False, duplicate: bool = False, source: str = "", reason: str = ""):
        self.log.append({
            "run_id": self.run_id,
            "time": time.time(),
            "source": source,
            "attempt": attempt,
            "retry": retry,
            "status": verdict.status if verdict else status,
            "failed_step": verdict.failed_step if verdict else None,
            "reason": verdict.reason if verdict else "",
            "step_tags": [r.status for r in verdict.step_results] if verdict else [],
            "canonical": verdict.canonical if verdict else None,
            "duplicate": duplicate,
            "quote": quote.model_dump() if isinstance(quote, Quote) else quote,
            "reason": verdict.reason if verdict else reason,
        })

_current: RunContext | None = None

def set_run_context(ctx: RunContext) -> None:
    global _current
    _current = ctx

def get_run_context() -> RunContext:
    if _current is None:
        raise RuntimeError("Run context not set: call set_run_context() before running the agent")

    return _current
