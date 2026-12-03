"""Assistants endpoint: POST/GET /protocol/v1/assistants.

Storage: ``assistants`` table in the agent's own DB. One row per
``(tenant_id, user_id, graph_id, name)``.
Per-tenant scoping is enforced by :mod:`agentkit.agent_protocol.db` which
prepends ``WHERE tenant_id = %s`` to every query.

Spec: https://github.com/langchain-ai/agent-protocol/blob/main/docs/assistants.md
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from fastapi import HTTPException, Request, status

from agentkit.agent_protocol import db as apdb
from agentkit.agent_protocol.schemas import Assistant, AssistantCreate

if TYPE_CHECKING:
    from agentkit.auth import Principal


def _row_to_assistant(row: dict[str, Any]) -> Assistant:
    """Materialize a DB row into the Agent Protocol Assistant response shape."""
    return Assistant(
        assistant_id=str(row["assistant_id"]),
        graph_id=row["graph_id"],
        name=row.get("name"),
        config=json.loads(row["config"]) if isinstance(row["config"], str) else row["config"],
        metadata=json.loads(row["metadata"])
        if isinstance(row["metadata"], str)
        else row["metadata"],
        created_at=row["created_at"].isoformat(),
        updated_at=row["updated_at"].isoformat(),
        tenant_id=row["tenant_id"],
        user_id=row["user_id"],
    )


async def create_assistant(
    payload: AssistantCreate, *, principal: Principal, request: Request
) -> Assistant:
    pool = apdb.get_pool(request)
    sql, returning = apdb.assistants_insert_sql()
    params = (
        principal.tenant,
        principal.sub,
        payload.graph_id,
        payload.name,
        json.dumps(payload.config),
        json.dumps(payload.metadata),
    )
    returning_row = await apdb.execute_returning(pool, sql, returning, params)
    row = await apdb.fetch_one(
        pool,
        apdb.assistants_select_sql(with_id=True),
        (principal.tenant, returning_row["assistant_id"]),
    )
    if row is None:
        # Race: insert succeeded but the row vanished (extremely rare).
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="assistant insert lost its row",
        )
    return _row_to_assistant(row)


async def get_assistant(assistant_id: str, *, principal: Principal, request: Request) -> Assistant:
    pool = apdb.get_pool(request)
    row = await apdb.fetch_one(
        pool, apdb.assistants_select_sql(with_id=True), (principal.tenant, assistant_id)
    )
    if row is None:
        # 404 if not found OR if it exists but in a different tenant —
        # we deliberately conflate the two to avoid leaking existence
        # across tenant boundaries (BR-002).
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="assistant not found")
    return _row_to_assistant(row)


async def list_assistants(*, principal: Principal, request: Request) -> list[Assistant]:
    pool = apdb.get_pool(request)
    rows = await apdb.fetch_all(
        pool, apdb.assistants_select_sql(with_id=False), (principal.tenant,)
    )
    return [_row_to_assistant(r) for r in rows]
