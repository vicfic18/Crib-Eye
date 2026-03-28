import os
import litellm

litellm._turn_on_debug()

os.environ['LM_STUDIO_API_BASE'] = "http://127.0.0.1:1234/v1"
os.environ['LM_STUDIO_API_KEY'] = "local"

try:
    response = litellm.completion(
        model="lm_studio/qwen3.5-9b-claude-4.6-opus-uncensored-kullback-leibler",
        messages=[{"role": "user", "content": "Hello"}],
        temperature=0,
    )
    print("Success:", response.choices[0].message.content)
except Exception as e:
    print(f"Error: {e}")
