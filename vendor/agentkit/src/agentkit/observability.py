"""Lightweight observability: structlog JSON by default, Langfuse/OTel optional.

The corporate host is small (2 vCPU / 8 GB) and already runs Postgres, Redis,
RabbitMQ, Ollama and a couple of agents. A full Langfuse v3 stack (ClickHouse +
its own Postgres + Redis) would not fit comfortably, so tracing is OFF by
default and structured JSON logs are the baseline. Turn Langfuse on per-agent
only where the trace value justifies the RAM, pointing at a shared instance.
"""

from __future__ import annotations

import logging
import sys
from functools import lru_cache
from typing import TYPE_CHECKING, Any, cast

import structlog

if TYPE_CHECKING:
    from agentkit.config import BaseAgentSettings


def setup_observability(settings: BaseAgentSettings) -> None:
    """Configure structlog once at process start. Idempotent."""
    level = getattr(logging, settings.log_level.upper(), logging.INFO)
    logging.basicConfig(format="%(message)s", stream=sys.stdout, level=level)

    processors: list[Any] = [
        structlog.contextvars.merge_contextvars,
        structlog.processors.add_log_level,
        structlog.processors.TimeStamper(fmt="iso"),
        structlog.processors.StackInfoRenderer(),
        structlog.processors.format_exc_info,
    ]
    processors.append(
        structlog.processors.JSONRenderer()
        if settings.log_json
        else structlog.dev.ConsoleRenderer()
    )
    structlog.configure(
        processors=processors,
        wrapper_class=structlog.make_filtering_bound_logger(level),
        logger_factory=structlog.PrintLoggerFactory(),
        cache_logger_on_first_use=True,
    )
    structlog.contextvars.bind_contextvars(agent=settings.agent_name, env=settings.env)

    if settings.effective_langfuse_enabled:
        _init_langfuse(settings)
    elif settings.langfuse_enabled and settings.private_mode:
        # Don't silently drop the operator's request — tell them why.
        get_logger().warning(
            "observability.langfuse_disabled_by_private_mode",
            agent=settings.agent_name,
            detail="PRIVATE_MODE=true overrides LANGFUSE_ENABLED",
        )
    if settings.effective_otel_enabled:
        _init_otel(settings)
    elif settings.otel_exporter_otlp_endpoint and settings.private_mode:
        get_logger().warning(
            "observability.otel_disabled_by_private_mode",
            agent=settings.agent_name,
            detail="PRIVATE_MODE=true overrides OTEL_EXPORTER_OTLP_ENDPOINT",
        )


@lru_cache
def get_logger(name: str = "agentkit") -> structlog.stdlib.BoundLogger:
    return cast("structlog.stdlib.BoundLogger", structlog.get_logger(name))


def langfuse_callbacks(settings: BaseAgentSettings) -> list[Any]:
    """DEMOTED thin fallback: LangChain/LangGraph Langfuse callback handlers.

    PRIMARY tracing is now the langfuse.openai wrapper in :mod:`agentkit.llm`
    (works on langchain-core 1.x). The langfuse v2 ``langfuse.callback``
    CallbackHandler needs the legacy ``langchain<0.4`` layout and silently
    no-ops on the modern stack, so this helper exists only as a guarded
    fallback for deployments still pinned to that legacy layout.

    Returns ``[]`` when Langfuse is disabled (the default) OR when the legacy
    callback import is unavailable/incompatible — so a missing/broken dep never
    breaks a run. Agents pass the result into
    ``graph.invoke(..., config={"callbacks": ...})``; an empty list is a no-op.
    """
    if not settings.langfuse_enabled:
        return []
    try:
        from langfuse.callback import CallbackHandler
    except Exception:
        get_logger().warning("observability.langfuse_callback_unavailable")
        return []
    try:
        return [
            CallbackHandler(
                host=settings.langfuse_host,
                public_key=settings.langfuse_public_key,
                secret_key=settings.langfuse_secret_key,
            )
        ]
    except Exception:
        get_logger().warning("observability.langfuse_callback_init_failed")
        return []


def _init_langfuse(settings: BaseAgentSettings) -> None:
    get_logger().info("observability.langfuse_enabled", host=settings.langfuse_host)


def _init_otel(settings: BaseAgentSettings) -> None:
    try:
        from opentelemetry import trace
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import BatchSpanProcessor
    except ImportError:  # pragma: no cover
        get_logger().warning("observability.otel_missing_dep")
        return
    provider = TracerProvider(resource=Resource.create({"service.name": settings.agent_name}))
    provider.add_span_processor(
        BatchSpanProcessor(OTLPSpanExporter(endpoint=settings.otel_exporter_otlp_endpoint))
    )
    trace.set_tracer_provider(provider)
    # NOTE: this only registers the provider/exporter. Actual spans come from the
    # auto-instrumentation wired in agentkit.server.create_app (FastAPIInstrumentor
    # + HTTPXClientInstrumentor), gated on the same OTLP endpoint — so enabling the
    # endpoint produces real traces rather than an empty collector (F9).
    get_logger().info("observability.otel_enabled", endpoint=settings.otel_exporter_otlp_endpoint)
