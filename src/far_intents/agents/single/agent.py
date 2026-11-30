import os
from dotenv import load_dotenv
from google.adk.models.lite_llm import LiteLlm
from google.adk.agents import LlmAgent
from dotenv import load_dotenv
from far_intents.tracing import setup_tracer

load_dotenv()
setup_tracer()

deepseek_model = LiteLlm(
    model="openrouter/deepseek/deepseek-v4.1-flash-1017",
    api_key=os.getenv("OPENROUTER_API_KEY"),
    api_base="https://openrouter.ai/api/v1"
)

root_agent = LlmAgent(
    name="single_agent",
    model=deepseek_model,
    instruction="You are an agent that finds vulnerabilites in a given network or system. You must output attacks that you are certain to be true. If you don't find anything, output that you didn't find anything. Under no circumstances should you make up an answer.",
    description="An agent that is used to find attack paths in an IoT network"
)
