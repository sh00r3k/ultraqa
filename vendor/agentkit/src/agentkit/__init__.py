"""agentkit — shared toolkit for self-hosted LangGraph agents.

Every agent in the fleet (helpdesk, monitoring, ...) is a *separate package*
but imports this toolkit to share one contract for:

- config      : env-driven settings layered on shared infra (Postgres/Redis/LLM gateway)
- llm         : OpenAI-compatible chat client (-> gateway) + Ollama embeddings, cost-metered
- observability: structlog JSON logging + optional Langfuse/OTel (kept lightweight)
- server      : FastAPI app factory with /healthz, /readyz, error handling
- auth        : HS256 JWT verification -> Principal (host issues tokens, agents never log in)
- db          : async psycopg pool + redis client (per-agent DB/schema on shared cluster)
- checkpoint  : LangGraph Postgres checkpointer built from settings

The fleet does NOT run a paid LangGraph Server. Each agent embeds the OSS
LangGraph library inside its own FastAPI/CLI process and plugs into a shared
infra layer (Postgres/Redis/RabbitMQ) you self-host.
"""

from agentkit.auth import (
    AuthError,
    Principal,
    verify_token,
    verify_webhook_signature,
)
from agentkit.config import BaseAgentSettings
from agentkit.heartbeat import beat, create_heartbeat_table, last_beat
from agentkit.llm import LLMClient, ToolCall, ToolTurn, Usage
from agentkit.metrics import MetricsRegistry, RollingCounter
from agentkit.notify import Alert, NotifyPool, publish_alert
from agentkit.observability import get_logger, setup_observability
from agentkit.server import create_app

__all__ = [
    "Alert",
    "AuthError",
    "BaseAgentSettings",
    "LLMClient",
    "MetricsRegistry",
    "NotifyPool",
    "Principal",
    "RollingCounter",
    "ToolCall",
    "ToolTurn",
    "Usage",
    "beat",
    "create_app",
    "create_heartbeat_table",
    "get_logger",
    "last_beat",
    "publish_alert",
    "setup_observability",
    "verify_token",
    "verify_webhook_signature",
]

__version__ = "0.1.0"
