"""Database helpers for Agent Protocol handlers.

Pool access is pulled from :data:`app.state.pool` (set by the FastAPI
lifespan in :func:`agentkit.server.create_app` when the caller passes
``lifespan=...`` — see ``docs/design-agent-protocol.md`` §"Layer placement").
If the pool is absent the handler returns 503 — a route misconfiguration,
not a runtime fault.

Every SQL builder in this module prepends ``WHERE tenant_id = %s`` so a
forgotten ``tenant_id`` in a handler is impossible to ship to prod. The
``build_*`` helpers are the single place tenant scoping lives for the
Agent Protocol tables.

References:
- docs/design-agent-protocol.md §"Layer placement"
- BR-002 (per-tenant isolation)
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import TYPE_CHECKING, Any

from fastapi import HTTPException, Request, status

if TYPE_CHECKING:
    from psycopg_pool import AsyncConnectionPool


def get_pool(request: Request) -> AsyncConnectionPool:
    """Pull the Agent Protocol pool from ``app.state``.

    The pool is created by the agent's lifespan (the same lifespan that
    creates the regular agent pool — see ``agentkit.db.pg_pool``).
    """
    pool = getattr(request.app.state, "pool", None)
    if pool is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="agent_protocol pool not initialized; check create_app lifespan",
        )
    return pool  # type: ignore[no-any-return]


def assistants_insert_sql() -> tuple[str, list[str]]:
    """Return (sql, returning_cols) for INSERT into assistants.

    The handler is responsible for binding tenant_id, user_id, graph_id,
    config, metadata, name and reading back assistant_id, created_at,
    updated_at.
    """
    return (
        """
        INSERT INTO assistants (tenant_id, user_id, graph_id, name, config, metadata)
        VALUES (%s, %s, %s, %s, %s::jsonb, %s::jsonb)
        RETURNING assistant_id, created_at, updated_at
        """.strip(),
        ["assistant_id", "created_at", "updated_at"],
    )


def assistants_select_sql(*, with_id: bool) -> str:
    """Build a tenant-scoped SELECT. Always WHERE tenant_id = %s."""
    if with_id:
        return (
            "SELECT assistant_id, graph_id, name, config, metadata, created_at, updated_at, "
            "tenant_id, user_id FROM assistants WHERE tenant_id = %s AND assistant_id = %s"
        )
    return (
        "SELECT assistant_id, graph_id, name, config, metadata, created_at, updated_at, "
        "tenant_id, user_id FROM assistants WHERE tenant_id = %s "
        "ORDER BY created_at DESC LIMIT 200"
    )


def threads_insert_sql() -> tuple[str, list[str]]:
    return (
        """
        INSERT INTO threads (tenant_id, user_id, metadata, initial_messages)
        VALUES (%s, %s, %s::jsonb, %s::jsonb)
        RETURNING thread_id, created_at
        """.strip(),
        ["thread_id", "created_at"],
    )


def threads_select_sql(*, with_id: bool) -> str:
    if with_id:
        return (
            "SELECT thread_id, metadata, initial_messages, created_at, "
            "tenant_id, user_id FROM threads WHERE tenant_id = %s AND thread_id = %s"
        )
    return (
        "SELECT thread_id, metadata, initial_messages, created_at, "
        "tenant_id, user_id FROM threads WHERE tenant_id = %s "
        "ORDER BY created_at DESC LIMIT 200"
    )


def runs_insert_sql() -> tuple[str, list[str]]:
    return (
        """
        INSERT INTO runs (tenant_id, user_id, thread_id, input, stream_mode, status)
        VALUES (%s, %s, %s, %s::jsonb, %s::jsonb, 'queued')
        RETURNING run_id, status, created_at, updated_at
        """.strip(),
        ["run_id", "status", "created_at", "updated_at"],
    )


def runs_select_sql() -> str:
    return (
        "SELECT run_id, thread_id, status, input, stream_mode, created_at, updated_at, "
        "tenant_id, user_id FROM runs WHERE tenant_id = %s AND run_id = %s"
    )


async def fetch_one(
    pool: AsyncConnectionPool, sql: str, params: Sequence[Any]
) -> dict[str, Any] | None:
    async with pool.connection() as conn, conn.cursor() as cur:
        await cur.execute(sql, params)
        row = await cur.fetchone()
        if row is None:
            return None
        cols = [d.name for d in cur.description]  # type: ignore[union-attr]
        return dict(zip(cols, row, strict=True))


async def fetch_all(
    pool: AsyncConnectionPool, sql: str, params: Sequence[Any]
) -> list[dict[str, Any]]:
    async with pool.connection() as conn, conn.cursor() as cur:
        await cur.execute(sql, params)
        rows = await cur.fetchall()
        if not rows:
            return []
        cols = [d.name for d in cur.description]  # type: ignore[union-attr]
        return [dict(zip(cols, row, strict=True)) for row in rows]


async def execute_returning(
    pool: AsyncConnectionPool,
    sql: str,
    returning_cols: list[str],
    params: Sequence[Any],
) -> dict[str, Any]:
    async with pool.connection() as conn, conn.cursor() as cur:
        await cur.execute(sql, params)
        row = await cur.fetchone()
        if row is None:
            raise RuntimeError("INSERT RETURNING produced no row")
        return dict(zip(returning_cols, row, strict=True))
