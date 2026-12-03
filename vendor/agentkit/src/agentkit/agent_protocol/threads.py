"""Threads endpoint: POST/GET /protocol/v1/threads.

Storage: ``threads`` table in the agent's own DB. LangGraph state is held
in checkpoints (``agentkit.checkpoint``); the thread row here is metadata
(tenant_id, user_id, created_at, optional initial_messages).

Spec: https://github.com/langchain-ai/agent-protocol/blob/main/docs/threads.md
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from fastapi import HTTPException, Request, status

from agentkit.agent_protocol import db as apdb
from agentkit.agent_protocol.schemas import Thread, ThreadCreate

if TYPE_CHECKING:
    from agentkit.auth import Principal


def _row_to_thread(row: dict[str, Any]) -> Thread:
    return Thread(
        thread_id=str(row["thread_id"]),
        metadata=json.loads(row["metadata"])
        if isinstance(row["metadata"], str)
        else row["metadata"],
        initial_messages=json.loads(row["initial_messages"])
        if isinstance(row["initial_messages"], str)
        else row["initial_messages"],
        created_at=row["created_at"].isoformat(),
        tenant_id=row["tenant_id"],
        user_id=row["user_id"],
    )


async def create_thread(payload: ThreadCreate, *, principal: Principal, request: Request) -> Thread:
    pool = apdb.get_pool(request)
    sql, returning = apdb.threads_insert_sql()
    params = (
        principal.tenant,
        principal.sub,
        json.dumps(payload.metadata),
        json.dumps(payload.initial_messages),
    )
    ret = await apdb.execute_returning(pool, sql, returning, params)
    row = await apdb.fetch_one(
        pool, apdb.threads_select_sql(with_id=True), (principal.tenant, ret["thread_id"])
    )
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="thread insert lost its row",
        )
    return _row_to_thread(row)


async def get_thread(thread_id: str, *, principal: Principal, request: Request) -> Thread:
    pool = apdb.get_pool(request)
    row = await apdb.fetch_one(
        pool, apdb.threads_select_sql(with_id=True), (principal.tenant, thread_id)
    )
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="thread not found")
    return _row_to_thread(row)


async def get_thread_state(
    thread_id: str, *, principal: Principal, request: Request
) -> dict[str, Any]:
    """Return the full LangGraph state from agentkit.checkpoint.

    Stub returns an empty state dict. Real impl: load the latest checkpoint
    for ``(tenant_id, thread_id)`` and return the spec-shaped state
    (``values`` / ``next`` / ``tasks``). The checkpoint module's API will
    surface once ``agentkit.checkpoint`` is exercised end-to-end; for v0.2
    we keep the contract so the UIs (Studio, CopilotKit) get a defined
    response shape, not 500.
    """
    pool = apdb.get_pool(request)
    # Per-tenant scoping on the thread lookup itself.
    row = await apdb.fetch_one(
        pool, apdb.threads_select_sql(with_id=True), (principal.tenant, thread_id)
    )
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="thread not found")
    # TODO v0.2 follow-up: replace with agentkit.checkpoint.load(thread_id).
    return {"values": {}, "next": [], "tasks": []}
