"""Offline tests for the LLM cost meter: estimation, the pre-flight ceiling
guard (refuse BEFORE billing), the post-call backstop, and env-overridable
PRICES. No network — the chat client is a fake that records whether it was
called so we can prove the pre-flight guard short-circuits the request."""

from __future__ import annotations

import importlib

import pytest
from agentkit import llm as llm_mod
from agentkit.llm import (
    CostLimitExceeded,
    LLMClient,
    Usage,
    estimate_cost,
    estimate_max_cost,
    estimate_prompt_tokens,
)


class _FakeUsage:
    def __init__(self, prompt_tokens: int, completion_tokens: int) -> None:
        self.prompt_tokens = prompt_tokens
        self.completion_tokens = completion_tokens


class _FakeMessage:
    def __init__(self, content: str) -> None:
        self.content = content


class _FakeChoice:
    def __init__(self, content: str) -> None:
        self.message = _FakeMessage(content)


class _FakeResponse:
    def __init__(self, content: str, prompt_tokens: int, completion_tokens: int) -> None:
        self.choices = [_FakeChoice(content)]
        self.usage = _FakeUsage(prompt_tokens, completion_tokens)


class _FakeCompletions:
    def __init__(self, response: _FakeResponse) -> None:
        self._response = response
        self.calls = 0

    async def create(self, **kwargs):
        self.calls += 1
        self.last_kwargs = kwargs
        return self._response


class _FakeChatNamespace:
    def __init__(self, completions: _FakeCompletions) -> None:
        self.completions = completions


class _FakeChatClient:
    """Mimics AsyncOpenAI: exposes ``.chat.completions.create``."""

    def __init__(self, response: _FakeResponse) -> None:
        self.completions = _FakeCompletions(response)
        self.chat = _FakeChatNamespace(self.completions)


def _client(response: _FakeResponse, *, max_cost_usd: float = 0.10, model: str = "minimax-m3"):
    chat = _FakeChatClient(response)
    return chat, LLMClient(
        chat=chat,  # type: ignore[arg-type]
        embed=object(),  # type: ignore[arg-type] - unused here
        model=model,
        embed_model="nomic-embed-text",
        max_cost_usd=max_cost_usd,
    )


# --- estimation ------------------------------------------------------------


def test_estimate_cost_uses_price_table():
    # minimax-m3 = (0.3 in, 1.2 out) USD / Mtok
    cost = estimate_cost("minimax-m3", 1_000_000, 1_000_000)
    assert cost == pytest.approx(0.3 + 1.2)


def test_unknown_model_meters_zero():
    assert estimate_cost("does-not-exist", 5_000_000, 5_000_000) == 0.0


def test_estimate_max_cost_is_worst_case():
    # all prompt tokens billed + a full max_tokens completion
    assert estimate_max_cost("minimax-m3", 2_000_000, 1_000_000) == pytest.approx(
        estimate_cost("minimax-m3", 2_000_000, 1_000_000)
    )


def test_estimate_prompt_tokens_len_heuristic():
    msgs = [{"role": "user", "content": "x" * 400}]
    # ~4 chars/token -> ~100, plus per-message overhead
    assert estimate_prompt_tokens(msgs) >= 100


# --- post-call backstop ----------------------------------------------------


@pytest.mark.asyncio
async def test_post_call_backstop_raises_on_actual_spend():
    # Cheap prompt (passes pre-flight) but the gateway reports a huge spend.
    resp = _FakeResponse("ok", prompt_tokens=10_000_000, completion_tokens=10_000_000)
    chat, client = _client(resp, max_cost_usd=0.10)
    with pytest.raises(CostLimitExceeded):
        await client.complete([{"role": "user", "content": "hi"}])
    # the call DID happen (this is the backstop, not the pre-flight)
    assert chat.completions.calls == 1


@pytest.mark.asyncio
async def test_under_ceiling_returns_text_and_accumulates_usage():
    resp = _FakeResponse("hello", prompt_tokens=100, completion_tokens=50)
    _chat, client = _client(resp, max_cost_usd=1.0)
    text, usage = await client.complete([{"role": "user", "content": "hi"}])
    assert text == "hello"
    assert isinstance(usage, Usage)
    assert client.usage.prompt_tokens == 100
    assert client.usage.completion_tokens == 50


# --- pre-flight guard ------------------------------------------------------


@pytest.mark.asyncio
async def test_preflight_refuses_before_calling():
    # Huge prompt -> projected cost exceeds ceiling; must NOT hit the gateway.
    huge = "z" * 4_000_000  # ~1M input tokens
    resp = _FakeResponse("never", prompt_tokens=0, completion_tokens=0)
    chat, client = _client(resp, max_cost_usd=0.01)
    with pytest.raises(CostLimitExceeded, match="pre-flight"):
        await client.complete([{"role": "user", "content": huge}])
    assert chat.completions.calls == 0  # short-circuited before billing


@pytest.mark.asyncio
async def test_preflight_skipped_for_unknown_model_then_backstop_meters_zero():
    huge = "z" * 4_000_000
    resp = _FakeResponse("ok", prompt_tokens=1_000_000, completion_tokens=0)
    chat, client = _client(resp, max_cost_usd=0.0001, model="unpriced-model")
    # unknown model meters $0 everywhere, so the call proceeds and does NOT raise
    text, _ = await client.complete([{"role": "user", "content": huge}])
    assert text == "ok"
    assert chat.completions.calls == 1


# --- env-overridable PRICES ------------------------------------------------


def test_prices_env_override(monkeypatch):
    monkeypatch.setenv("AGENTKIT_PRICES", '{"my-model": [2.0, 8.0]}')
    reloaded = importlib.reload(llm_mod)
    try:
        assert reloaded.PRICES["my-model"] == (2.0, 8.0)
        # seeded defaults still present (merge, not replace)
        assert reloaded.PRICES["minimax-m3"] == (0.3, 1.2)
        assert reloaded.estimate_cost("my-model", 1_000_000, 1_000_000) == pytest.approx(10.0)
    finally:
        monkeypatch.delenv("AGENTKIT_PRICES", raising=False)
        importlib.reload(llm_mod)


def test_bad_prices_override_is_ignored(monkeypatch):
    monkeypatch.setenv("AGENTKIT_PRICES", "{not json")
    reloaded = importlib.reload(llm_mod)
    try:
        # defaults survive a malformed override
        assert reloaded.PRICES["minimax-m3"] == (0.3, 1.2)
    finally:
        monkeypatch.delenv("AGENTKIT_PRICES", raising=False)
        importlib.reload(llm_mod)
