"""FastAPI router for Agent Protocol endpoints.

Mounted at ``/protocol/v1`` by :func:`agentkit.server.create_app` when
``mount_agent_protocol=True``. Pinned spec version: see
:data:`agentkit.agent_protocol.__spec_version__`.

Each route requires a valid Bearer token via
:func:`agentkit.agent_protocol.tenant_scope.extract_principal`. The
typed ``Principal`` is injected into the handler kwargs; handlers MUST
scope every DB query by ``principal.tenant`` (BR-002).

References:
- https://github.com/langchain-ai/agent-protocol
- design-agent-protocol.md §"Schema"
"""

from __future__ import annotations

from typing import Annotated, Any, cast

from fastapi import APIRouter, Depends, Path, Request
from fastapi.responses import StreamingResponse

from agentkit.agent_protocol import assistants, runs, schemas, threads
from agentkit.agent_protocol.tenant_scope import (
    Principal,
    extract_principal,
    ops_readonly_guard,
)

router = APIRouter(tags=["agent-protocol"])

_Principal = Annotated[Principal, Depends(extract_principal)]


# ---------- /assistants ----------


@router.post("/assistants", response_model=schemas.Assistant)
async def create_assistant_route(
    payload: schemas.AssistantCreate,
    principal: _Principal,
    request: Request,
) -> schemas.Assistant:
    """POST /protocol/v1/assistants — create an assistant scoped to ``principal.tenant``."""
    ops_readonly_guard(principal, write=True)
    return await assistants.create_assistant(payload, principal=principal, request=request)


@router.get("/assistants/{assistant_id}", response_model=schemas.Assistant)
async def get_assistant_route(
    assistant_id: Annotated[str, Path()],
    principal: _Principal,
    request: Request,
) -> schemas.Assistant:
    """GET /protocol/v1/assistants/{id} — fetch one assistant (404 if cross-tenant)."""
    return await assistants.get_assistant(assistant_id, principal=principal, request=request)


@router.get("/assistants", response_model=list[schemas.Assistant])
async def list_assistants_route(
    principal: _Principal,
    request: Request,
) -> list[schemas.Assistant]:
    """GET /protocol/v1/assistants — list assistants in the principal's scope."""
    return cast(
        "list[schemas.Assistant]",
        await assistants.list_assistants(principal=principal, request=request),
    )


# ---------- /threads ----------


@router.post("/threads", response_model=schemas.Thread)
async def create_thread_route(
    payload: schemas.ThreadCreate,
    principal: _Principal,
    request: Request,
) -> schemas.Thread:
    """POST /protocol/v1/threads — create a thread."""
    ops_readonly_guard(principal, write=True)
    return await threads.create_thread(payload, principal=principal, request=request)


@router.get("/threads/{thread_id}", response_model=schemas.Thread)
async def get_thread_route(
    thread_id: Annotated[str, Path()],
    principal: _Principal,
    request: Request,
) -> schemas.Thread:
    """GET /protocol/v1/threads/{id} — fetch thread metadata (404 if cross-tenant)."""
    return await threads.get_thread(thread_id, principal=principal, request=request)


@router.get("/threads/{thread_id}/state")
async def get_thread_state_route(
    thread_id: Annotated[str, Path()],
    principal: _Principal,
    request: Request,
) -> dict[str, Any]:
    """GET /protocol/v1/threads/{id}/state — full LangGraph state.

    Reads from ``agentkit.checkpoint`` (per-tenant scoped). The full
    state response shape is documented in the Agent Protocol spec; we
    return the raw checkpoint payload keyed by ``values``/``next``/``tasks``.
    """
    return cast(
        "dict[str, Any]",
        await threads.get_thread_state(thread_id, principal=principal, request=request),
    )


# ---------- /runs ----------


@router.post("/threads/{thread_id}/runs", response_model=schemas.Run)
async def create_run_route(
    thread_id: Annotated[str, Path()],
    payload: schemas.RunCreate,
    principal: _Principal,
    request: Request,
) -> schemas.Run:
    """POST /protocol/v1/threads/{id}/runs — start a run (background by default).

    SSE streaming is supported via the spec's ``stream_mode`` parameter but
    the streaming handler (``stream_run``) is left as a stub in v0.2 —
    SSE has too many edge cases to ship unverified. See
    ``design-agent-protocol.md`` §"Implementation plan" item 5.
    """
    ops_readonly_guard(principal, write=True)
    return await runs.create_run(thread_id, payload, principal=principal, request=request)


@router.get("/runs/{run_id}/stream")
async def stream_run_route(
    run_id: Annotated[str, Path()],
    principal: _Principal,
    request: Request,
) -> StreamingResponse:
    """GET /protocol/v1/runs/{id}/stream — SSE stream.

    Returns a ``StreamingResponse`` with ``media_type="text/event-stream"``
    emitting one ``metadata`` event (run status) and one ``values`` event
    (current state, empty for now) then ``data: [DONE]``. Real LangGraph
    event streaming lands when ``agentkit.checkpoint`` exposes a
    ``subscribe(run_id)`` channel (v0.3 follow-up).
    """
    return cast(
        "StreamingResponse",
        runs.stream_run_response(run_id, principal=principal, request=request),
    )


@router.get("/runs/{run_id}", response_model=schemas.Run)
async def get_run_route(
    run_id: Annotated[str, Path()],
    principal: _Principal,
    request: Request,
) -> schemas.Run:
    """GET /protocol/v1/runs/{id} — current run status (404 if cross-tenant)."""
    return await runs.get_run(run_id, principal=principal, request=request)
