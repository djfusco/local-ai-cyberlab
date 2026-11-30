"""AI provider selection (AI_PROVIDER): no network, no running lab."""

import pytest

import configure_openwebui as cow
from splunklab import OPENROUTER_API, ai_provider


def test_default_is_ollama():
    assert ai_provider({}) == "ollama"
    assert ai_provider({"AI_PROVIDER": " Ollama "}) == "ollama"


def test_openrouter_needs_a_key():
    with pytest.raises(SystemExit, match="OPENROUTER_API_KEY is empty"):
        ai_provider({"AI_PROVIDER": "openrouter", "OPENROUTER_API_KEY": ""})
    assert ai_provider({"AI_PROVIDER": "openrouter", "OPENROUTER_API_KEY": "k"}) == "openrouter"


def test_unknown_provider_is_refused():
    with pytest.raises(SystemExit, match="AI_PROVIDER"):
        ai_provider({"AI_PROVIDER": "openai"})


def fake_api(monkeypatch):
    sent = []

    def call(method, path, token=None, body=None, timeout=60):
        sent.append((method, path, body))
        if method == "GET" and path == "/ollama/config":
            return {"ENABLE_OLLAMA_API": True, "OLLAMA_BASE_URLS": ["http://host.docker.internal:11434"], "OLLAMA_API_CONFIGS": {}}
        return {}

    monkeypatch.setattr(cow, "call", call)
    return sent


def test_openrouter_mode_switches_open_webui(monkeypatch):
    sent = fake_api(monkeypatch)
    env = {"AI_PROVIDER": "openrouter", "OPENROUTER_API_KEY": "test-key", "DEFAULT_MODEL": "anthropic/claude-haiku-5.5"}
    cow.configure_provider(env, "tok")
    ollama = next(b for m, p, b in sent if p == "/ollama/config/update")
    openai = next(b for m, p, b in sent if p == "/openai/config/update")
    assert ollama["ENABLE_OLLAMA_API"] is False
    assert openai["ENABLE_OPENAI_API"] is True
    assert openai["OPENAI_API_BASE_URLS"] == [OPENROUTER_API]
    assert openai["OPENAI_API_KEYS"] == ["test-key"]
    # only the pinned model is exposed (never openrouter/auto)
    assert openai["OPENAI_API_CONFIGS"]["0"]["model_ids"] == ["anthropic/claude-haiku-5.5"]


def test_ollama_mode_turns_cloud_off(monkeypatch):
    sent = fake_api(monkeypatch)
    cow.configure_provider({"DEFAULT_MODEL": "qwen3-coder-next:q4_K_M"}, "tok")
    ollama = next(b for m, p, b in sent if p == "/ollama/config/update")
    openai = next(b for m, p, b in sent if p == "/openai/config/update")
    assert ollama["ENABLE_OLLAMA_API"] is True
    assert openai == {"ENABLE_OPENAI_API": False, "OPENAI_API_BASE_URLS": [], "OPENAI_API_KEYS": [], "OPENAI_API_CONFIGS": {}}


def test_num_ctx_only_for_ollama():
    assert "num_ctx" in cow.model_definition({"DEFAULT_MODEL": "qwen3-coder-next:q4_K_M"})["params"]
    cloud = cow.model_definition({"AI_PROVIDER": "openrouter", "OPENROUTER_API_KEY": "k", "DEFAULT_MODEL": "anthropic/claude-haiku-5.5"})
    assert "num_ctx" not in cloud["params"]


def test_public_ssl_ctx_verifies():
    import ssl
    from splunklab import public_ssl_ctx
    ctx = public_ssl_ctx()
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname
