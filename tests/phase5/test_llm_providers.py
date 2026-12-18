"""Tests for Anthropic, OpenAI-compatible, and Ollama LLMClient providers."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
from pydantic import SecretStr

from provguard.config import ProvGuardSettings
from provguard.llm.client import LLMConfigurationError, LLMMessage, ScriptedLLM
from provguard.llm.providers import (
    AnthropicLLMClient,
    OllamaLLMClient,
    OpenAICompatibleLLMClient,
    build_llm_client,
)


def test_anthropic_client_with_mock_transport() -> None:
    captured: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["api_key"] = request.headers.get("x-api-key")
        captured["body"] = json.loads(request.content.decode("utf-8"))
        return httpx.Response(
            200,
            json={
                "model": "claude-3-5-sonnet-latest",
                "content": [{"type": "text", "text": '{"ok": true}'}],
                "usage": {"input_tokens": 12, "output_tokens": 4},
            },
        )

    http_client = httpx.Client(transport=httpx.MockTransport(handler))
    client = AnthropicLLMClient(
        api_key=SecretStr("sk-ant-test-not-real"),
        http_client=http_client,
    )
    resp = client.complete(
        [
            LLMMessage(role="system", content="System instructions"),
            LLMMessage(role="user", content="Hello"),
        ],
        json_schema={"type": "object"},
    )
    assert resp.content == '{"ok": true}'
    assert resp.usage_input_tokens == 12
    assert captured["api_key"] == "sk-ant-test-not-real"
    http_client.close()


def test_openai_compatible_and_ollama_clients_with_mock_transport() -> None:
    def openai_handler(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("authorization") == "Bearer sk-oai-test-not-real"
        return httpx.Response(
            200,
            json={
                "model": "gpt-4o-mini",
                "choices": [{"message": {"content": '{"vendor": "Acme"}'}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5},
            },
        )

    oai_http = httpx.Client(transport=httpx.MockTransport(openai_handler))
    oai = OpenAICompatibleLLMClient(
        api_key=SecretStr("sk-oai-test-not-real"),
        http_client=oai_http,
    )
    oai_resp = oai.complete([LLMMessage(role="user", content="hi")], json_schema={"type": "object"})
    assert oai_resp.content == '{"vendor": "Acme"}'
    oai_http.close()

    def ollama_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        assert body["stream"] is False
        return httpx.Response(
            200,
            json={
                "model": "llama3.1",
                "message": {"content": '{"summary": "done"}'},
                "prompt_eval_count": 8,
                "eval_count": 3,
            },
        )

    ol_http = httpx.Client(transport=httpx.MockTransport(ollama_handler))
    ollama = OllamaLLMClient(http_client=ol_http)
    ol_resp = ollama.complete([LLMMessage(role="user", content="hi")])
    assert ol_resp.content == '{"summary": "done"}'
    ol_http.close()


def test_build_llm_client_factory_and_missing_key_errors(tmp_path: Path) -> None:
    storage = tmp_path / "s"
    webroot = tmp_path / "w"

    scripted_settings = ProvGuardSettings(
        storage_dir=storage, webroot_dir=webroot, llm_provider="scripted"
    )
    assert isinstance(build_llm_client(scripted_settings), ScriptedLLM)

    ant_missing = ProvGuardSettings(
        storage_dir=storage, webroot_dir=webroot, llm_provider="anthropic"
    )
    with pytest.raises(LLMConfigurationError, match="PROVGUARD_ANTHROPIC_API_KEY"):
        build_llm_client(ant_missing)

    oai_missing = ProvGuardSettings(storage_dir=storage, webroot_dir=webroot, llm_provider="openai")
    with pytest.raises(LLMConfigurationError, match="PROVGUARD_OPENAI_API_KEY"):
        build_llm_client(oai_missing)
