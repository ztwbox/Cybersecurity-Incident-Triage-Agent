#!/usr/bin/env python3
"""
OpenAI LLM Client
"""

import requests
from typing import Optional
from llms.base_llm_client import BaseLLMClient


class OpenAIClient(BaseLLMClient):
    """OpenAI API client"""
    
    def __init__(self, api_key: str, base_url: str = "https://api.openai.com/v1/chat/completions", **kwargs):
        super().__init__(api_key=api_key, base_url=base_url, **kwargs)
        self.api_key = api_key
        self.base_url = base_url
        self.headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json"
        }
        print(f"OpenAI client initialized")
    
    def query(self, prompt: str, model: Optional[str] = None,
              max_tokens: int = 4000, temperature: float = 0.1, **kwargs) -> str:
        model = model or self.config.get("model") or "gpt-3.5-turbo"
        # GPT-5 / o-series models take max_completion_tokens instead of max_tokens
        token_key = "max_completion_tokens" if model.startswith(("gpt-5", "o1", "o3", "o4")) else "max_tokens"
        payload = {
            "model": model,
            "messages": [{"role": "user", "content": prompt}],
            token_key: max_tokens,
            "temperature": temperature
        }
        payload.update(kwargs)

        try:
            response = requests.post(self.base_url, headers=self.headers, json=payload, timeout=180)
            # Some newer models only accept the default temperature; retry once without it.
            if response.status_code == 400 and "temperature" in response.text:
                payload.pop("temperature", None)
                response = requests.post(self.base_url, headers=self.headers, json=payload, timeout=180)
            response.raise_for_status()
            
            result = response.json()
            return result['choices'][0]['message']['content']
            
        except requests.exceptions.Timeout:
            return "Error: Request timeout"
        except requests.exceptions.RequestException as e:
            return f"Error: {e}"
        except Exception as e:
            return f"Error: {e}"
    
    def test_connection(self) -> bool:
        response = self.query("Hello, respond with 'Connection successful'", max_tokens=50)
        
        success = "error" not in response.lower() and len(response) > 5
        
        if success:
            print("OpenAI API connection successful")
        else:
            print(f"OpenAI API connection failed: {response}")
        
        return success
