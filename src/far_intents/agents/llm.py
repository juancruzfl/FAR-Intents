import os
from google.adk.models.lite_llm import LiteLlm


def make_model() -> LiteLlm:
    return LiteLlm(
        model=os.environ["MODEL"],                       
        api_key=os.getenv("OPENROUTER_API_KEY"),
        api_base=os.getenv("OPENROUTER_API_BASE"),
    )
