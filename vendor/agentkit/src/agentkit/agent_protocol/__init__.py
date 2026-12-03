"""Agent Protocol compatibility router for agentkit.

Implements a subset of the LangGraph Agent Protocol spec
(https://github.com/langchain-ai/agent-protocol) so adopters can connect
LangGraph Studio, CopilotKit, and Agent Chat UI out of the box.

Scaffolding only at v0.2 — every handler raises NotImplementedError.
Behavior lands in subsequent commits on this branch.

Spec version: see __spec_version__ in :mod:`agentkit.agent_protocol.router`.

Per-tenant scoping is enforced via :mod:`agentkit.agent_protocol.tenant_scope`,
which uses :func:`agentkit.auth.verify_token` to extract ``Principal.tenant_id``
and applies it to every query (BR-002). The ``ops`` principal is read-only
across tenants; writes from ``ops`` return 403 (BR-002; ``ops`` audit lands
in v0.3).
"""

from agentkit.agent_protocol import (
    assistants,
    router,
    runs,
    schemas,
    tenant_scope,
    threads,
)

__all__ = [
    "assistants",
    "router",
    "runs",
    "schemas",
    "tenant_scope",
    "threads",
]

__spec_version__ = (
    "0.4"  # bump explicitly per https://github.com/langchain-ai/agent-protocol/releases
)
