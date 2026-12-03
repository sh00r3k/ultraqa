"""LangGraph Postgres checkpointer built from settings.

Durable execution / resume for agents that need it (long batch jobs, HITL
pauses). Uses the shared Postgres; each agent's checkpoints live in its own
database under a dedicated schema so they never collide with app tables.

Stateless request/response agents (e.g. helpdesk per-message invocation) don't
need this — only reach for it when a run must survive a crash or human pause.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import TYPE_CHECKING

from agentkit.observability import get_logger

if TYPE_CHECKING:
    from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver

    from agentkit.config import BaseAgentSettings

log = get_logger("agentkit.checkpoint")


@asynccontextmanager
async def postgres_checkpointer(
    settings: BaseAgentSettings, *, setup: bool = True
) -> AsyncIterator[AsyncPostgresSaver]:
    """Yield an AsyncPostgresSaver bound to the agent's database.

    Usage::

        async with postgres_checkpointer(settings) as cp:
            graph = builder.compile(checkpointer=cp)
            await graph.ainvoke(state, config={"configurable": {"thread_id": tid}})
    """
    from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver

    async with AsyncPostgresSaver.from_conn_string(settings.database_url) as cp:
        if setup:
            # Creates the checkpointer tables if missing; safe to call repeatedly.
            await cp.setup()
        log.info("checkpoint.ready", db=settings.database_name)
        yield cp
