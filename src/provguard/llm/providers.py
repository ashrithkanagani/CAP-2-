"""Concrete LLMClient provider implementations (Anthropic, OpenAI-compatible, Ollama)."""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Any

import httpx
from pydantic import SecretStr

from provguard.config import ProvGuardSettings
from provguard.llm.client import (
    LLMClient,
    LLMConfigurationError,
    LLMMessage,
    LLMResponse,
    ScriptedLLM,
)


def _extract_system_and_chat(messages: Sequence[LLMMessage]) -> tuple[str, list[dict[str, str]]]:
    system_parts: list[str] = []
    chat: list[dict[str, str]] = []
    for msg in messages:
        if msg.role == "system":
            system_parts.append(msg.content)
        else:
            chat.append({"role": msg.role, "content": msg.content})
    return "\n\n".join(system_parts), chat


class AnthropicLLMClient:
    """Anthropic Messages API client implementing LLMClient without tool privileges."""

    def __init__(
        self,
        *,
        api_key: SecretStr,
        model: str = "claude-3-5-sonnet-latest",
        base_url: str = "https://api.anthropic.com",
        timeout_seconds: float = 30.0,
        http_client: httpx.Client | None = None,
    ) -> None:
        key = api_key.get_secret_value().strip()
        if not key:
            raise LLMConfigurationError("Anthropic API key must be non-empty")
        self._api_key = key
        self._model = model
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout_seconds
        self._client = http_client

    def complete(
        self,
        messages: Sequence[LLMMessage],
        *,
        json_schema: dict[str, object] | None = None,
        temperature: float = 0.0,
    ) -> LLMResponse:
        system_text, chat = _extract_system_and_chat(messages)
        if json_schema is not None:
            schema_note = (
                "\nRespond ONLY with valid JSON conforming to this schema:\n"
                f"{json.dumps(json_schema)}"
            )
            system_text = f"{system_text}{schema_note}".strip()

        payload: dict[str, Any] = {
            "model": self._model,
            "max_tokens": 2048,
            "temperature": temperature,
            "messages": chat,
        }
        if system_text:
            payload["system"] = system_text

        headers = {
            "x-api-key": self._api_key,
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        }
        client = self._client or httpx.Client(timeout=self._timeout)
        close_after = self._client is None
        try:
            resp = client.post(f"{self._base_url}/v1/messages", json=payload, headers=headers)
            resp.raise_for_status()
            data = resp.json()
        finally:
            if close_after:
                client.close()

        content_blocks = data.get("content", [])
        text_parts = [
            str(b.get("text", ""))
            for b in content_blocks
            if isinstance(b, dict) and b.get("type") == "text"
        ]
        usage = data.get("usage", {})
        return LLMResponse(
            content="\n".join(text_parts).strip(),
            model=str(data.get("model", self._model)),
            usage_input_tokens=int(usage.get("input_tokens", 0)),
            usage_output_tokens=int(usage.get("output_tokens", 0)),
        )


class OpenAICompatibleLLMClient:
    """OpenAI-compatible /v1/chat/completions client implementing LLMClient."""

    def __init__(
        self,
        *,
        api_key: SecretStr,
        model: str = "gpt-4o-mini",
        base_url: str = "https://api.openai.com/v1",
        timeout_seconds: float = 30.0,
        http_client: httpx.Client | None = None,
    ) -> None:
        key = api_key.get_secret_value().strip()
        if not key:
            raise LLMConfigurationError("OpenAI-compatible API key must be non-empty")
        self._api_key = key
        self._model = model
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout_seconds
        self._client = http_client

    def complete(
        self,
        messages: Sequence[LLMMessage],
        *,
        json_schema: dict[str, object] | None = None,
        temperature: float = 0.0,
    ) -> LLMResponse:
        payload: dict[str, Any] = {
            "model": self._model,
            "temperature": temperature,
            "messages": [{"role": m.role, "content": m.content} for m in messages],
        }
        if json_schema is not None:
            payload["response_format"] = {
                "type": "json_schema",
                "json_schema": {"name": "provguard_output", "schema": json_schema, "strict": True},
            }

        headers = {
            "authorization": f"Bearer {self._api_key}",
            "content-type": "application/json",
        }
        client = self._client or httpx.Client(timeout=self._timeout)
        close_after = self._client is None
        try:
            resp = client.post(f"{self._base_url}/chat/completions", json=payload, headers=headers)
            resp.raise_for_status()
            data = resp.json()
        finally:
            if close_after:
                client.close()

        choices = data.get("choices", [])
        message_content = ""
        if choices and isinstance(choices[0], dict):
            msg = choices[0].get("message", {})
            if isinstance(msg, dict):
                message_content = str(msg.get("content", ""))

        usage = data.get("usage", {})
        return LLMResponse(
            content=message_content.strip(),
            model=str(data.get("model", self._model)),
            usage_input_tokens=int(usage.get("prompt_tokens", 0)),
            usage_output_tokens=int(usage.get("completion_tokens", 0)),
        )


class OllamaLLMClient:
    """Local Ollama /api/chat client implementing LLMClient."""

    def __init__(
        self,
        *,
        model: str = "llama3.1",
        base_url: str = "http://localhost:11434",
        timeout_seconds: float = 60.0,
        http_client: httpx.Client | None = None,
    ) -> None:
        self._model = model
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout_seconds
        self._client = http_client

    def complete(
        self,
        messages: Sequence[LLMMessage],
        *,
        json_schema: dict[str, object] | None = None,
        temperature: float = 0.0,
    ) -> LLMResponse:
        payload: dict[str, Any] = {
            "model": self._model,
            "stream": False,
            "options": {"temperature": temperature},
            "messages": [{"role": m.role, "content": m.content} for m in messages],
        }
        if json_schema is not None:
            payload["format"] = json_schema

        client = self._client or httpx.Client(timeout=self._timeout)
        close_after = self._client is None
        try:
            resp = client.post(f"{self._base_url}/api/chat", json=payload)
            resp.raise_for_status()
            data = resp.json()
        finally:
            if close_after:
                client.close()

        msg = data.get("message", {})
        content = str(msg.get("content", "")) if isinstance(msg, dict) else ""
        return LLMResponse(
            content=content.strip(),
            model=str(data.get("model", self._model)),
            usage_input_tokens=int(data.get("prompt_eval_count", 0)),
            usage_output_tokens=int(data.get("eval_count", 0)),
        )


def build_llm_client(
    settings: ProvGuardSettings,
    *,
    scripted: ScriptedLLM | None = None,
) -> LLMClient:
    """Instantiate the configured LLMClient provider using environment settings."""
    if settings.llm_provider == "scripted":
        return scripted if scripted is not None else ScriptedLLM(model_name=settings.llm_model)

    if settings.llm_provider == "anthropic":
        if settings.anthropic_api_key is None:
            raise LLMConfigurationError(
                "PROVGUARD_ANTHROPIC_API_KEY is required when llm_provider='anthropic'"
            )
        return AnthropicLLMClient(
            api_key=settings.anthropic_api_key,
            model=settings.llm_model,
        )

    if settings.llm_provider == "openai":
        if settings.openai_api_key is None:
            raise LLMConfigurationError(
                "PROVGUARD_OPENAI_API_KEY is required when llm_provider='openai'"
            )
        return OpenAICompatibleLLMClient(
            api_key=settings.openai_api_key,
            model=settings.llm_model,
            base_url=settings.openai_base_url or "https://api.openai.com/v1",
        )

    return OllamaLLMClient(
        model=settings.llm_model,
        base_url=settings.ollama_base_url,
    )
