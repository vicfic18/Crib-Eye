import os

# One unified variable to toggle which model AND provider runs.
# e.g., "lm_studio/qwen3.5-9b-claude-4.6-opus-uncensored-kullback-leibler"
# e.g., "ollama_chat/gpt-oss:120b-cloud"
LLM_MODEL = os.environ.get("LLM_MODEL", "lm_studio/qwen3.5-9b-claude-4.6-opus-uncensored-kullback-leibler")

# Auto-correct older 'openai/' prompts to map cleanly over to lm_studio proxy
if LLM_MODEL.startswith("openai/"):
    LLM_MODEL = LLM_MODEL.replace("openai/", "lm_studio/", 1)

LLM_MAX_RETRIES = int(os.environ.get("LLM_MAX_RETRIES", "3"))

# Setup backend endpoints gracefully based on the selected prefix
if LLM_MODEL.startswith("lm_studio/"):
    LLM_BASE_URL = os.environ.get("LLM_BASE_URL", "http://127.0.0.1:1234/v1")
    os.environ["LM_STUDIO_API_BASE"] = LLM_BASE_URL
    os.environ["LM_STUDIO_API_KEY"]  = "local"
elif LLM_MODEL.startswith("ollama_chat/"):
    LLM_BASE_URL = os.environ.get("LLM_BASE_URL", "http://localhost:11434")
    os.environ["OLLAMA_API_BASE"] = LLM_BASE_URL
