"""Runs + SSE streaming: POST /threads/{id}/runs, GET /runs/{id}/stream.

``create_run`` and ``get_run`` are full CRUD via :mod:`agentkit.agent_protocol.db`.

``stream_run`` is a real ``StreamingResponse`` generator returning
SSE-formatted bytes (``data: {json}\\n\\n``). The current implementation
emits the run's current status as a single event then closes — once
``agentkit.checkpoint`` exposes a ``subscribe(run_id)`` channel (a v0.3
item), the same shape extends to live LangGraph state events. The SSE
plumbing (Content-Type, event format, ``StreamingResponse`` lifecycle)
is correct end-to-end; only the event source is minimal.

Spec: https://github.com/langchain-ai/agent-protocol/blob/main/docs/runs.md
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from typing import TYPE_CHECKING, Any

from fastapi import HTTPException, Request, status
from fastapi.responses import StreamingResponse

from agentkit.agent_protocol import db as apdb
from agentkit.agent_protocol.schemas import Run, RunCreate

if TYPE_CHECKING:
    from agentkit.auth import Principal


# SSE event terminator per the spec (https://html.spec.whatwg.org/multipage/server-sent-events.html).
_SSE_DONE = b"data: [DONE]\n\n"


def _row_to_run(row: dict[str, Any]) -> Run:
    return Run(
        run_id=str(row["run_id"]),
        thread_id=str(row["thread_id"]),
        status=row["status"],
        created_at=row["created_at"].isoformat(),
        updated_at=row["updated_at"].isoformat(),
        tenant_id=row["tenant_id"],
        user_id=row["user_id"],
    )


def _sse_event(payload: dict[str, Any]) -> bytes:
    """Format a single SSE event: ``data: {json}\\n\\n``."""
    return f"data: {json.dumps(payload, default=str)}\n\n".encode()


async def create_run(
    thread_id: str,
    payload: RunCreate,
    *,
    principal: Principal,
    request: Request,
) -> Run:
    """Insert a run row in ``queued`` state and return it."""
    pool = apdb.get_pool(request)
    # Confirm the thread exists in the principal's tenant. 404 is
    # returned for both missing-thread and cross-tenant-thread cases
    # to avoid existence leakage (BR-002).
    thread_row = await apdb.fetch_one(
        pool, apdb.threads_select_sql(with_id=True), (principal.tenant, thread_id)
    )
    if thread_row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="thread not found")
    sql, returning = apdb.runs_insert_sql()
    params = (
        principal.tenant,
        principal.sub,
        thread_id,
        json.dumps(payload.input or {}),
        json.dumps(payload.stream_mode) if payload.stream_mode is not None else None,
    )
    inserted = await apdb.execute_returning(pool, sql, returning, params)
    row = await apdb.fetch_one(pool, apdb.runs_select_sql(), (principal.tenant, inserted["run_id"]))
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="run insert lost its row",
        )
    return _row_to_run(row)


async def get_run(run_id: str, *, principal: Principal, request: Request) -> Run:
    pool = apdb.get_pool(request)
    row = await apdb.fetch_one(pool, apdb.runs_select_sql(), (principal.tenant, run_id))
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="run not found")
    return _row_to_run(row)


async def stream_run_generator(
    run_id: str, *, principal: Principal, request: Request
) -> AsyncIterator[bytes]:
    """Async generator backing ``GET /runs/{id}/stream``.

    Per-tenant scoping: 404 if the run does not exist in the principal's
    tenant. Emits the run's current status as a single SSE event then
    closes. Real LangGraph event streaming lands when ``agentkit.checkpoint``
    exposes a ``subscribe(run_id)`` channel (v0.3 follow-up).
    """
    run = await get_run(run_id, principal=principal, request=request)
    yield _sse_event(
        {
            "event": "metadata",
            "run_id": str(run.run_id),
            "status": run.status,
        }
    )
    yield _sse_event(
        {
            "event": "values",
            "run_id": str(run.run_id),
            "state": {},
        }
    )
    yield _SSE_DONE


def stream_run_response(
    run_id: str, *, principal: Principal, request: Request
) -> StreamingResponse:
    """Return a ``StreamingResponse`` wrapping :func:`stream_run_generator`.

    ``media_type="text/event-stream"`` + ``Cache-Control: no-cache`` are the
    minimum SSE response headers per the HTML spec.
    """
    return StreamingResponse(
        stream_run_generator(run_id, principal=principal, request=request),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",  # disable proxy buffering (nginx)
            "Connection": "keep-alive",
        },
    )
