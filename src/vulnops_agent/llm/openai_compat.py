"""Provider for any OpenAI-compatible chat completions endpoint.

Only used when explicitly configured through environment variables. The API
key is held in memory, sent only in the Authorization header, and never
written to reports or logs.
"""

from __future__ import annotations

import json
import urllib.request
from urllib.parse import urlparse


class OpenAICompatibleProvider:
    def __init__(self, base_url: str, model: str, api_key: str, timeout: float = 60.0) -> None:
        if urlparse(base_url).scheme != "https":
            raise ValueError("VULNOPS_LLM_BASE_URL must use https")
        self.base_url = base_url.rstrip("/")
        self.model = model
        self._api_key = api_key
        self.timeout = timeout
        self.name = f"openai-compatible ({model})"

    def __repr__(self) -> str:  # never show the key
        return f"OpenAICompatibleProvider(base_url={self.base_url!r}, model={self.model!r})"

    def complete(self, system: str, user: str) -> str:
        body = json.dumps(
            {
                "model": self.model,
                "temperature": 0,
                "response_format": {"type": "json_object"},
                "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            }
        ).encode()
        req = urllib.request.Request(  # noqa: S310 - scheme validated as https in __init__
            self.base_url + "/chat/completions",
            data=body,
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {self._api_key}"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # noqa: S310
            doc = json.loads(resp.read().decode())
        return doc["choices"][0]["message"]["content"]
