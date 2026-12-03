"""Pydantic models matching the Agent Protocol spec.

Scaffolding only — bodies populate in v0.2 follow-up commits.

References:
- https://github.com/langchain-ai/agent-protocol/blob/main/schema/agent-protocol-schema.json
- https://github.com/langchain-ai/agent-protocol/blob/main/docs/assistants.md
- https://github.com/langchain-ai/agent-protocol/blob/main/docs/threads.md
- https://github.com/langchain-ai/agent-protocol/blob/main/docs/runs.md

Deviation from spec (documented in docs/agent-protocol-extension.md once
written): every response carries an explicit ``tenant_id`` and ``user_id``
so UIs can render "you are looking at acme/alice's thread" without parsing
the JWT claims.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class AgentProtocolBase(BaseModel):
    """Common config: forbid extra fields to catch spec drift early."""

    model_config = ConfigDict(extra="forbid")


class AssistantCreate(AgentProtocolBase):
    """Request body for POST /protocol/v1/assistants.

    Spec: https://github.com/langchain-ai/agent-protocol/blob/main/docs/assistants.md#create
    """

    graph_id: str = Field(min_length=1, description="Identifier of the LangGraph graph to expose")
    config: dict[str, Any] = Field(
        default_factory=dict, description="LangGraph config (configurable)"
    )
    metadata: dict[str, Any] = Field(default_factory=dict, description="Arbitrary user metadata")
    name: str | None = Field(default=None, description="Optional human-readable label")


class Assistant(AssistantCreate):
    """Response body for GET /protocol/v1/assistants/{id} and POST /assistants."""

    assistant_id: str
    created_at: str  # ISO-8601
    updated_at: str  # ISO-8601
    tenant_id: str  # extension (BR-002 scoping)
    user_id: str  # extension


class ThreadCreate(AgentProtocolBase):
    """Request body for POST /protocol/v1/threads."""

    metadata: dict[str, Any] = Field(default_factory=dict)
    initial_messages: list[dict[str, Any]] = Field(default_factory=list)


class Thread(ThreadCreate):
    """Response body for GET /protocol/v1/threads/{id} and POST /threads."""

    thread_id: str
    created_at: str
    tenant_id: str
    user_id: str


class RunCreate(AgentProtocolBase):
    """Request body for POST /protocol/v1/threads/{thread_id}/runs."""

    input: dict[str, Any] | None = None
    stream_mode: list[str] | None = (
        None  # subset of ["values", "updates", "events", "messages", "tasks"]
    )


class Run(AgentProtocolBase):
    """Response body for GET /runs/{run_id}."""

    run_id: str
    thread_id: str
    status: str  # "queued" | "running" | "completed" | "failed" | "cancelled"
    created_at: str
    updated_at: str
    tenant_id: str
    user_id: str
