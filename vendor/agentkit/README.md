# agentkit

The vendored runtime toolkit for ultraQA. It provides config,
LLM access, observability, the FastAPI app factory, JWT auth, and the
Postgres/Redis/RabbitMQ + LangGraph checkpointer plumbing.

## What it gives you

| Module          | Purpose |
|-----------------|---------|
| `config`        | `BaseAgentSettings` — env-driven settings layered on the shared infra (Postgres/Redis/RabbitMQ, an OpenAI-compatible LLM gateway, Ollama embeddings). Subclass per agent. |
| `llm`           | `LLMClient` — OpenAI-compatible chat (any gateway: LiteLLM/vLLM/Ollama/OpenAI) + embeddings, with per-request cost metering and a USD ceiling. When `LANGFUSE_ENABLED=true` the client is built from `langfuse.openai` (drop-in OpenAI wrapper) so every call is traced — no langchain needed; degrades to the plain SDK if unavailable. |
| `observability` | structlog JSON logging + optional Langfuse / OpenTelemetry tracing (off by default). Langfuse tracing is via the `langfuse.openai` wrapper in `llm` (works on langchain-core 1.x); the `langfuse.callback` handler (`langfuse_callbacks`) is a demoted guarded fallback that no-ops on the modern stack. |
| `server`        | `create_app()` FastAPI factory with `/healthz`, `/readyz`, structured error handling. |
| `auth`          | HS256 JWT verification → `Principal`. The host mints tokens; agents only verify. |
| `db`            | async psycopg pool + redis client. |
| `checkpoint`    | LangGraph Postgres checkpointer built from settings. |
| `heartbeat`     | liveness rows so a meta-monitor can see whether an agent is alive. |
| `metrics` / `notify` | rolling counters + alert publishing over RabbitMQ. |

## Design

The toolkit embeds the LangGraph library in the agent process. It provides
a shared settings base, LLM client, and server factory.

```python
from agentkit import BaseAgentSettings, LLMClient, create_app

class Settings(BaseAgentSettings):
    agent_name: str = "my-agent"

app = create_app(title="my-agent")
```

Installed by `uv sync --locked` from the path configured in the root project.
