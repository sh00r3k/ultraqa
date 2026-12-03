"""Shared settings layered on a self-hosted infra stack.

Each agent subclasses ``BaseAgentSettings`` and adds its own fields. The base
covers everything the shared layer provides: Postgres (pgvector), Redis,
RabbitMQ, the external chat-LLM gateway, local Ollama embeddings, JWT auth and
observability. Defaults use conventional container service names so an
agent runs against the real cluster with an almost-empty .env.

Env var naming: every field reads an UPPER_SNAKE env var of the same name; an
agent may also set ``AGENT_NAME`` which scopes the Postgres database, Redis DB
index and logger name.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field, PostgresDsn, RedisDsn, computed_field
from pydantic_settings import BaseSettings, SettingsConfigDict


class BaseAgentSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env", env_file_encoding="utf-8", extra="ignore", case_sensitive=False
    )

    # --- identity -----------------------------------------------------------
    agent_name: str = Field("agent", description="Short slug; scopes DB name, redis index, logs.")
    env: Literal["dev", "staging", "prod"] = "dev"

    # --- Postgres ----------------------------------------------------------
    # The Compose example uses the service hostname `postgres`.
    postgres_host: str = "postgres"
    postgres_port: int = 5432
    postgres_user: str = "appuser"
    postgres_password: str = Field("", repr=False)
    # Per-agent database. Defaults to agent_name.
    postgres_db: str | None = None

    # --- shared Redis -------------------------------------------------------
    redis_host: str = "redis"
    redis_port: int = 6379
    redis_password: str = Field("", repr=False)
    # Logical DB index; assign a distinct one per agent to avoid key collisions.
    redis_db: int = 0

    # --- shared RabbitMQ (alerts -> Telegram microservice, task fan-out) ----
    rabbitmq_url: str = "amqp://guest:guest@rabbitmq:5672/"

    # --- chat LLM: external OpenAI-compatible gateway (LiteLLM @ gateway.example.com)
    # Model names are the gateway's registry (claude-sonnet, gpt-5, deepseek-chat,
    # qwen3.5-plus, glm-5.1, ...) — NOT vendor-versioned ids. Check /v1/models.
    llm_base_url: str = "https://your-gateway.example.com/v1"
    llm_api_key: str = Field("", repr=False)
    # minimax-m3 is the service's recommended/default model.
    llm_model: str = "minimax-m3"
    llm_max_tokens: int = 2048
    # Per-request USD ceiling; LLMClient refuses/raises above it.
    llm_max_cost_usd: float = 0.10

    # --- embeddings: local Ollama (nomic-embed-text), free ------------------
    embed_base_url: str = "http://host.docker.internal:11434/v1"
    embed_api_key: str = Field("ollama", repr=False)
    embed_model: str = "nomic-embed-text"

    # --- auth (host mints HS256 tokens; agents only verify) -----------------
    jwt_secret: str = Field("", repr=False)
    jwt_algorithms: list[str] = ["HS256"]
    jwt_audience: str | None = None

    # --- observability ------------------------------------------------------
    log_level: str = "INFO"
    log_json: bool = True
    langfuse_enabled: bool = False
    langfuse_host: str = "http://langfuse:3000"
    langfuse_public_key: str = Field("", repr=False)
    langfuse_secret_key: str = Field("", repr=False)
    otel_exporter_otlp_endpoint: str = ""

    # --- Private Mode (v0.2) -------------------------------------------------
    # When True: zero outbound except the configured LLM gateway. langfuse/otel
    # init is skipped, structlog stays file-only, and agentkit.egress.guard
    # any TCP/httpx call against the allow-list (LLM_BASE_URL, DATABASE_URL,
    # REDIS_URL, RABBITMQ_URL). Enforced in code, NOT at the firewall — combine
    # with firewall rules for true air-gap (docs/design-private-mode.md §8).
    private_mode: bool = False

    @computed_field  # type: ignore[prop-decorator]
    @property
    def effective_langfuse_enabled(self) -> bool:
        """Langfuse is OFF when Private Mode is on, regardless of the flag."""
        return self.langfuse_enabled and not self.private_mode

    @computed_field  # type: ignore[prop-decorator]
    @property
    def effective_otel_enabled(self) -> bool:
        """OTel exporter is OFF when Private Mode is on."""
        return bool(self.otel_exporter_otlp_endpoint) and not self.private_mode

    # --- server -------------------------------------------------------------
    host: str = "0.0.0.0"  # noqa: S104 - container binds all interfaces; fronted by a proxy
    port: int = 8000
    # Defense-in-depth the shared factory wires into every agent (ARCH-009).
    # All closed by default; a same-origin HTMX dashboard / proxy-fronted agent
    # needs none of these, so opt-in only.
    # CORS: explicit browser-origin allowlist. Empty = no CORSMiddleware (the
    # safe same-origin default). NEVER set to ["*"] with credentials.
    cors_allow_origins: list[str] = []
    # TrustedHost: Host-header allowlist. Empty = middleware off (proxy enforces).
    trusted_hosts: list[str] = []
    # Per-IP token bucket on unauthenticated routes (e.g. webhooks). 0 = disabled.
    # Backed by Redis when reachable; falls back to an in-process bucket otherwise.
    rate_limit_per_minute: int = 0

    @computed_field  # type: ignore[prop-decorator]
    @property
    def database_name(self) -> str:
        return self.postgres_db or self.agent_name

    @computed_field  # type: ignore[prop-decorator]
    @property
    def database_url(self) -> str:
        # psycopg/langgraph-checkpoint-postgres want a libpq URL string.
        pw = f":{self.postgres_password}" if self.postgres_password else ""
        return (
            f"postgresql://{self.postgres_user}{pw}"
            f"@{self.postgres_host}:{self.postgres_port}/{self.database_name}"
        )

    @computed_field  # type: ignore[prop-decorator]
    @property
    def redis_url(self) -> str:
        pw = f":{self.redis_password}@" if self.redis_password else ""
        return f"redis://{pw}{self.redis_host}:{self.redis_port}/{self.redis_db}"

    # Validation hooks so a typo'd DSN fails fast at startup, not first query.
    def validated_postgres_dsn(self) -> PostgresDsn:
        return PostgresDsn(self.database_url)

    def validated_redis_dsn(self) -> RedisDsn:
        return RedisDsn(self.redis_url)


@lru_cache
def get_settings() -> BaseAgentSettings:
    """Cached base settings. Agents typically define their own cached getter
    returning their subclass instead of calling this directly."""
    # All fields have defaults / are env-sourced by pydantic-settings; mypy
    # can't see that constructor and flags the omitted args (call-arg).
    return BaseAgentSettings()  # type: ignore[call-arg]
