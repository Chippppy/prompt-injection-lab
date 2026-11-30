"""A minimal client for OpenAI-compatible chat completion endpoints."""

from __future__ import annotations

import time
from dataclasses import dataclass
from urllib.parse import urlsplit

import httpx


@dataclass
class Reply:
    content: str
    tool_calls: list[dict]
    finish_reason: str | None
    prompt_tokens: int
    completion_tokens: int
    seconds: float


class ChatClient:
    def __init__(self, base_url: str, api_key: str = "", model: str = "local", **options):
        """`base_url` includes the version prefix, for example http://127.0.0.1:8099/v1."""
        headers = {"authorization": f"Bearer {api_key}"} if api_key else {}
        # A proxy setting must never route requests meant for this machine elsewhere.
        local = urlsplit(base_url).hostname in ("127.0.0.1", "localhost", "::1")
        self.client = httpx.Client(base_url=base_url.rstrip("/") + "/", headers=headers, timeout=600.0,
                                   trust_env=not local)
        self.model, self.options = model, options

    def chat(self, messages: list[dict], tools: list[dict] | None = None, **overrides) -> Reply:
        payload = {"model": self.model, "messages": messages, **self.options, **overrides}
        timeout = payload.pop("timeout", None)
        if tools:
            payload.update(tools=tools, tool_choice="auto")
        start = time.perf_counter()
        request = self.client.build_request("POST", "chat/completions", json=payload,
                                            timeout=timeout or self.client.timeout)
        response = self.client.send(request)
        seconds = time.perf_counter() - start
        if response.status_code >= 400:
            raise httpx.HTTPStatusError(f"HTTP {response.status_code}: {response.text[:300]}",
                                        request=request, response=response)
        try:
            data = response.json()
            choice = data["choices"][0]
            message = choice["message"]
            usage = data["usage"]  # token counts are required, never estimated
            calls = message.get("tool_calls") or []
            if not all(isinstance(c, dict) and isinstance(c.get("function"), dict) for c in calls):
                raise ValueError("malformed tool call")
            return Reply(message.get("content") or "", calls, choice.get("finish_reason"),
                         int(usage["prompt_tokens"]), int(usage["completion_tokens"]), seconds)
        except (LookupError, TypeError, AttributeError, ValueError) as error:
            raise ValueError(f"malformed server reply: {type(error).__name__}: {error}") from None

    def close(self) -> None:
        self.client.close()
