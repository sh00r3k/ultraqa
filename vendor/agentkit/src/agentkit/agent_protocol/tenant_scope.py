"""Per-tenant scoping for the Agent Protocol router.

Every Agent Protocol handler MUST scope its database query by
``principal.tenant`` (BR-002). This module provides:

- :func:`extract_principal` — FastAPI dependency: pulls + verifies the JWT.
- :func:`scope_query` — helper that injects ``tenant`` into kwargs.
- :func:`ops_readonly_guard` — 403 on ``ops`` writes (cross-tenant read
  is allowed but MUST be audit-logged; that audit lands in v0.3).

The ``Principal`` shape comes from :mod:`agentkit.auth`:
``Principal(sub, tenant, role, name)``. Per-tenant scoping uses
``principal.tenant`` (NOT ``principal.tenant_id`` — that was an early
design-doc error caught during the ultracode synthesis).

References:
- BR-002 (per-tenant isolation)
- design-agent-protocol.md §"Per-tenant mapping"
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from fastapi import Header

from agentkit.auth import AuthError, Principal, verify_token

if TYPE_CHECKING:
    from agentkit.config import BaseAgentSettings


TENANT_SCOPING_VERSION = "0.4"


class TenantScopeError(Exception):
    """Raised when a query or write attempts to bypass tenant scoping."""


async def extract_principal(
    authorization: str = Header(default=""),
    settings: BaseAgentSettings | None = None,
) -> Principal:
    """FastAPI dependency: extract + verify the Principal from the Authorization header.

    Usage in a route::

        @router.post("/assistants",
                     dependencies=[Depends(extract_principal)])
        async def create_assistant_route(
             payload: AssistantCreate,
             principal: Principal = Depends(extract_principal),
         ): ...

    The dependency is declared twice on purpose: ``dependencies=`` runs the
    side effect (verify, 401 on failure) and the parameter injection gives
    the handler the typed ``Principal``. Both call into the same function.
    """
    if settings is None:
        # Fallback for unit tests that don't wire settings; in production
        # server.py's create_app always has settings on app.state.
        from agentkit.config import get_settings as _get

        settings = _get()
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise AuthError("missing bearer token")
    return verify_token(
        token,
        secret=settings.jwt_secret,
        algorithms=settings.jwt_algorithms,
        audience=settings.jwt_audience,
    )


def ops_readonly_guard(principal: Principal, *, write: bool) -> None:
    """Block ``ops`` writes until v0.3 audit-trail lands.

    The Agent Protocol spec does not distinguish cross-tenant super-user
    roles. Per design-agent-protocol.md §"Per-tenant mapping" we treat
    ``role='ops'`` as **read-only across all tenants** for v0.2. Writes
    return 403 via :class:`TenantScopeError`. The audit-trail commit in
    v0.3 unblocks scoped ``ops`` writes (still audited).
    """
    if principal.role == "ops" and write:
        raise TenantScopeError(
            "ops role is read-only cross-tenant in v0.2; writes return 403. "
            "Audit-trail lands in v0.3. See design-agent-protocol.md §73."
        )


def scope_kwargs(principal: Principal, kwargs: dict[str, Any]) -> dict[str, Any]:
    """Inject ``tenant_id`` into handler kwargs for downstream SQL scoping.

    Handlers MUST use the returned kwargs (or pass ``tenant_id`` explicitly
    to their SQL builder). This is the single chokepoint where
    ``principal.tenant`` becomes ``tenant_id`` in DB queries.
    """
    return {**kwargs, "tenant_id": principal.tenant, "user_id": principal.sub}
