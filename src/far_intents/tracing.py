import os
from phoenix.otel import register

_provider = None

def setup_tracer(project_name: str = "far-intents"):
    return register(
        project_name=project_name,
        endpoint=os.getenv("PHOENIX_COLLECTOR_ENDPOINT"),
        auto_instrument=True,
        batch=True
    )
