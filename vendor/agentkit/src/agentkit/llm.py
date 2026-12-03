"""LLM access for all agents through one OpenAI-compatible seam.

Chat goes to the external gateway (``llm_base_url``); embeddings go to the local
Ollama (``embed_base_url``, free). Every call is metered (tokens + USD estimate)
and a per-request USD ceiling is enforced so a runaway prompt cannot burn budget.

Why OpenAI-compatible and not a vendor SDK: web-ext-pipeline already speaks
OpenAI-compatible (gateway/Ollama/vast.ai) and the client can be pointed at
the same gateway. One seam, swappable backend, no lock-in. Agents that genuinely
need the Anthropic SDK can install the ``anthropic`` extra and use it directly.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, cast

from openai import AsyncOpenAI

from agentkit.observability import get_logger

if TYPE_CHECKING:
    from openai.types.chat import ChatCompletionMessageParam

    from agentkit.config import BaseAgentSettings

log = get_logger("agentkit.llm")


def _openai_async_class(settings: BaseAgentSettings) -> type[AsyncOpenAI]:
    """Return the AsyncOpenAI class to instantiate the chat client with.

    When ``settings.langfuse_enabled`` is true, prefer langfuse 2.x's drop-in
    OpenAI integration (``langfuse.openai.AsyncOpenAI``) which traces every
    chat/embedding call — no langchain required, so it works on langchain-core
    1.x. If the integration is missing or incompatible, degrade silently to the
    plain ``openai`` SDK so a bad/optional dep never breaks a run. When tracing
    is disabled (the default) the plain SDK is always used — zero change.
    """
    if not getattr(settings, "langfuse_enabled", False):
        return AsyncOpenAI
    try:
        from langfuse.openai import AsyncOpenAI as LangfuseAsyncOpenAI
    except Exception:
        log.warning("llm.langfuse_openai_unavailable")
        return AsyncOpenAI
    log.info("llm.langfuse_openai_enabled", agent=getattr(settings, "agent_name", "agent"))
    return cast("type[AsyncOpenAI]", LangfuseAsyncOpenAI)


def _langfuse_call_kwargs(settings: BaseAgentSettings) -> dict[str, Any]:
    """Per-call kwargs the langfuse.openai wrapper reads to tag/route a trace.

    The wrapper accepts ``name``/``metadata``/``tags`` kwargs on each create()
    call and strips them before forwarding to the OpenAI API; the plain SDK
    would reject them, so these are only attached when tracing is enabled.
    """
    if not getattr(settings, "langfuse_enabled", False):
        return {}
    agent = getattr(settings, "agent_name", "agent")
    return {"metadata": {"agent": agent}, "tags": [agent]}


# USD per 1M tokens (input, output). Operator-maintained estimates only — the
# gateway is the billing source of truth. Extend as models are added; unknown
# models fall back to ZERO_PRICE and are metered as $0 with a warning (so cost
# caps never silently block, but you still see the gap in logs).
#
# These are seeded from the gateway.example.com (LiteLLM) model registry and are
# deliberately overridable WITHOUT a code edit: set the ``AGENTKIT_PRICES`` env
# var to a JSON object ``{"model": [in_per_mtok, out_per_mtok], ...}`` and a
# deployment can pin its real gateway prices. Overrides are merged over the
# defaults (so unset models keep the seeded estimate).
_DEFAULT_PRICES: dict[str, tuple[float, float]] = {
    "claude-sonnet": (3.0, 15.0),
    "gpt-5": (1.25, 10.0),
    "gemini-pro": (1.25, 5.0),
    "deepseek-chat": (0.3, 1.1),
    "deepseek-reasoner": (0.55, 2.2),
    "qwen3.5-flash": (0.1, 0.4),
    "qwen3.5-plus": (0.4, 1.2),
    "glm-5.1": (0.6, 2.2),
    "kimi-k2.6": (0.6, 2.5),
    "minimax-m3": (0.3, 1.2),
    "grok-4.3": (3.0, 15.0),
}
ZERO_PRICE = (0.0, 0.0)


def _load_prices() -> dict[str, tuple[float, float]]:
    """Default price table merged with any ``AGENTKIT_PRICES`` JSON override.

    A malformed override is logged and ignored so a bad env var never breaks a
    run (the seeded estimates still apply).
    """
    prices = dict(_DEFAULT_PRICES)
    raw = os.getenv("AGENTKIT_PRICES")
    if not raw:
        return prices
    try:
        override = json.loads(raw)
        for model, pair in override.items():
            in_price, out_price = pair
            prices[str(model)] = (float(in_price), float(out_price))
    except Exception as exc:
        log.warning("llm.bad_prices_override", error=str(exc))
    return prices


# Process-wide price table (env override applied once at import).
PRICES: dict[str, tuple[float, float]] = _load_prices()


@dataclass
class Usage:
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cost_usd: float = 0.0
    # Spend attributed per model id, so the dashboard can stack daily cost by
    # model. The accumulating client usage merges these; a single call's usage
    # carries exactly one entry ``{model: cost_usd}``.
    by_model: dict[str, float] = field(default_factory=dict)

    def add(self, other: Usage) -> None:
        self.prompt_tokens += other.prompt_tokens
        self.completion_tokens += other.completion_tokens
        self.cost_usd += other.cost_usd
        for model, usd in other.by_model.items():
            self.by_model[model] = self.by_model.get(model, 0.0) + usd


def estimate_cost(model: str, prompt_tokens: int, completion_tokens: int) -> float:
    in_price, out_price = PRICES.get(model, ZERO_PRICE)
    if model not in PRICES:
        log.warning("llm.unknown_model_price", model=model)
    return (prompt_tokens * in_price + completion_tokens * out_price) / 1_000_000


def estimate_prompt_tokens(messages: list[dict[str, str]]) -> int:
    """Cheap len-based heuristic for the input token count (no tokenizer dep).

    ~4 chars/token is the rough OpenAI rule of thumb; we round up and add a
    small per-message overhead for role/formatting framing. Best-effort: the
    post-call meter uses the gateway's real token counts as the backstop.
    """
    chars = sum(len(m.get("role", "")) + len(m.get("content", "")) for m in messages)
    return chars // 4 + 4 * len(messages)


def estimate_max_cost(model: str, prompt_tokens: int, max_tokens: int) -> float:
    """Worst-case pre-flight cost: all prompt tokens billed + a full max_tokens
    completion, at the model's configured price."""
    return estimate_cost(model, prompt_tokens, max_tokens)


class CostLimitExceeded(RuntimeError):
    """Raised when a single LLM call's estimated cost exceeds the configured ceiling."""


@dataclass
class ToolCall:
    """One function/tool call the model emitted (US-020).

    ``arguments`` is the raw JSON string exactly as the model produced it; the
    caller parses/validates it against the tool's schema (CR-2).
    """

    id: str
    name: str
    arguments: str


@dataclass
class ToolTurn:
    """The result of one tool-calling turn — what ``complete()`` throws away.

    ``content`` is the assistant text (often ``None`` when the model chose to
    call tools); ``tool_calls`` is the (possibly empty) list of requested calls;
    ``finish_reason`` is the gateway's stop reason (``"tool_calls"``/``"stop"``).
    """

    content: str | None
    tool_calls: list[ToolCall]
    finish_reason: str


def _estimate_tokens_loose(messages: list[dict[str, Any]]) -> int:
    """Len-based prompt-token estimate tolerant of tool messages.

    Like :func:`estimate_prompt_tokens` but coerces a ``None`` content (normal on
    an assistant tool-call turn) to ``""`` so the pre-flight guard never crashes
    on the tool-calling message shape. Best-effort; the post-call meter is the
    real backstop. Tool *schema* tokens are not counted here.
    """
    chars = sum(len(str(m.get("role", ""))) + len(str(m.get("content") or "")) for m in messages)
    return chars // 4 + 4 * len(messages)


@dataclass
class LLMClient:
    """Thin async wrapper around two OpenAI-compatible endpoints + cost meter.

    Construct via :meth:`from_settings`. Accumulates usage across calls in
    ``self.usage`` so an agent can attach total spend to its result/trace.
    """

    chat: AsyncOpenAI
    embed: AsyncOpenAI
    model: str
    embed_model: str
    max_tokens: int = 2048
    max_cost_usd: float = 0.10
    usage: Usage = field(default_factory=Usage)
    # Langfuse per-call kwargs (name/metadata/tags) the langfuse.openai wrapper
    # consumes; empty when tracing is disabled so the plain SDK sees no extras.
    trace_kwargs: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_settings(cls, settings: BaseAgentSettings) -> LLMClient:
        async_openai = _openai_async_class(settings)
        return cls(
            chat=async_openai(
                base_url=settings.llm_base_url, api_key=settings.llm_api_key or "noauth"
            ),
            embed=async_openai(
                base_url=settings.embed_base_url, api_key=settings.embed_api_key or "ollama"
            ),
            model=settings.llm_model,
            embed_model=settings.embed_model,
            max_tokens=settings.llm_max_tokens,
            max_cost_usd=settings.llm_max_cost_usd,
            trace_kwargs=_langfuse_call_kwargs(settings),
        )

    async def complete(
        self,
        messages: list[dict[str, str]],
        *,
        model: str | None = None,
        max_tokens: int | None = None,
        temperature: float = 0.2,
        **kwargs: Any,
    ) -> tuple[str, Usage]:
        """One chat completion. Returns (text, usage). Enforces the cost ceiling.

        A pre-flight guard estimates worst-case cost from a len-based input
        token count plus the output cap and refuses BEFORE sending if it exceeds
        ``max_cost_usd`` — so a runaway prompt cannot burn budget. The post-call
        check below stays as the actual-spend backstop (gateway token counts).
        """
        mdl = model or self.model
        out_cap = max_tokens or self.max_tokens

        # Pre-flight (best-effort): only meaningful for priced models. Unknown
        # models meter $0 here too, so the post-call backstop still applies.
        if mdl in PRICES:
            projected = estimate_max_cost(mdl, estimate_prompt_tokens(messages), out_cap)
            if projected > self.max_cost_usd:
                log.error(
                    "llm.cost_preflight_exceeded",
                    model=mdl,
                    projected_usd=round(projected, 4),
                    ceiling=self.max_cost_usd,
                )
                raise CostLimitExceeded(
                    f"pre-flight {projected:.4f} USD > ceiling {self.max_cost_usd}"
                )

        resp = await self.chat.chat.completions.create(
            model=mdl,
            messages=cast("list[ChatCompletionMessageParam]", messages),
            max_tokens=out_cap,
            temperature=temperature,
            **self.trace_kwargs,
            **kwargs,
        )
        u = resp.usage
        usage = Usage(
            prompt_tokens=getattr(u, "prompt_tokens", 0),
            completion_tokens=getattr(u, "completion_tokens", 0),
            cost_usd=estimate_cost(
                mdl,
                getattr(u, "prompt_tokens", 0),
                getattr(u, "completion_tokens", 0),
            ),
        )
        if usage.cost_usd > self.max_cost_usd:
            log.error(
                "llm.cost_exceeded",
                model=mdl,
                cost_usd=round(usage.cost_usd, 4),
                ceiling=self.max_cost_usd,
            )
            raise CostLimitExceeded(f"{usage.cost_usd:.4f} USD > ceiling {self.max_cost_usd}")
        usage.by_model = {mdl: usage.cost_usd}
        self.usage.add(usage)
        text = resp.choices[0].message.content or ""
        log.info(
            "llm.complete",
            model=mdl,
            prompt_tokens=usage.prompt_tokens,
            completion_tokens=usage.completion_tokens,
            cost_usd=round(usage.cost_usd, 5),
        )
        return text, usage

    async def complete_with_tools(
        self,
        messages: list[dict[str, Any]],
        *,
        tools: list[dict[str, Any]],
        tool_choice: str | dict[str, Any] = "auto",
        model: str | None = None,
        max_tokens: int | None = None,
        temperature: float = 0.2,
        **kwargs: Any,
    ) -> tuple[ToolTurn, Usage]:
        """One tool-calling chat turn. Returns (ToolTurn, usage).

        Identical cost discipline to :meth:`complete` — the same pre-flight
        worst-case guard and post-call backstop against ``max_cost_usd`` (BR-006,
        SAFE-3) — but it surfaces ``message.tool_calls`` and ``finish_reason``
        that :meth:`complete` discards, so a ReAct loop can act on them (US-020).
        ``complete`` is left untouched; this method is purely additive (CR-3).
        """
        mdl = model or self.model
        out_cap = max_tokens or self.max_tokens

        if mdl in PRICES:
            projected = estimate_max_cost(mdl, _estimate_tokens_loose(messages), out_cap)
            if projected > self.max_cost_usd:
                log.error(
                    "llm.cost_preflight_exceeded",
                    model=mdl,
                    projected_usd=round(projected, 4),
                    ceiling=self.max_cost_usd,
                )
                raise CostLimitExceeded(
                    f"pre-flight {projected:.4f} USD > ceiling {self.max_cost_usd}"
                )

        resp = await self.chat.chat.completions.create(
            model=mdl,
            messages=cast("list[ChatCompletionMessageParam]", messages),
            max_tokens=out_cap,
            temperature=temperature,
            tools=cast("Any", tools),
            tool_choice=cast("Any", tool_choice),
            **self.trace_kwargs,
            **kwargs,
        )
        u = resp.usage
        usage = Usage(
            prompt_tokens=getattr(u, "prompt_tokens", 0),
            completion_tokens=getattr(u, "completion_tokens", 0),
            cost_usd=estimate_cost(
                mdl,
                getattr(u, "prompt_tokens", 0),
                getattr(u, "completion_tokens", 0),
            ),
        )
        if usage.cost_usd > self.max_cost_usd:
            log.error(
                "llm.cost_exceeded",
                model=mdl,
                cost_usd=round(usage.cost_usd, 4),
                ceiling=self.max_cost_usd,
            )
            raise CostLimitExceeded(f"{usage.cost_usd:.4f} USD > ceiling {self.max_cost_usd}")
        usage.by_model = {mdl: usage.cost_usd}
        self.usage.add(usage)

        choice = resp.choices[0]
        message = choice.message
        raw_calls = getattr(message, "tool_calls", None) or []
        tool_calls = [
            ToolCall(
                id=tc.id,
                name=tc.function.name,
                arguments=tc.function.arguments or "",
            )
            for tc in raw_calls
        ]
        turn = ToolTurn(
            content=message.content,
            tool_calls=tool_calls,
            finish_reason=choice.finish_reason or "",
        )
        log.info(
            "llm.complete_with_tools",
            model=mdl,
            prompt_tokens=usage.prompt_tokens,
            completion_tokens=usage.completion_tokens,
            cost_usd=round(usage.cost_usd, 5),
            tool_calls=len(tool_calls),
            finish_reason=turn.finish_reason,
        )
        return turn, usage

    async def embed_texts(self, texts: list[str]) -> list[list[float]]:
        """Embed via local Ollama (free). Used for RAG / uniqueness / similarity."""
        resp = await self.embed.embeddings.create(
            model=self.embed_model, input=texts, **self.trace_kwargs
        )
        return [d.embedding for d in resp.data]
