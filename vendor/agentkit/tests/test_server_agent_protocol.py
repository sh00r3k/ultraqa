"""Tests for create_app's Agent Protocol mount (v0.2).

Verifies that ``mount_agent_protocol=True`` mounts the protocol routes
under ``/protocol/v1``. The actual mount is checked via FastAPI's
TestClient (the route set returned by ``app.routes`` contains
``_IncludedRouter`` wrappers after ``include_router`` — walking them
to enumerate paths is brittle, so we hit the URL instead).

References:
- design-agent-protocol.md §"Composition root"
"""

from __future__ import annotations

from agentkit import create_app
from agentkit.config import BaseAgentSettings
from fastapi.testclient import TestClient


def _settings(**overrides: object) -> BaseAgentSettings:
    """Minimal dev-mode settings — JWT secret set so create_app doesn't refuse."""
    defaults: dict[str, object] = {
        "env": "dev",
        "agent_name": "test-agent",
        "jwt_secret": "x" * 32,
        "private_mode": False,
    }
    defaults.update(overrides)
    return BaseAgentSettings(**defaults)  # type: ignore[call-arg]


def _client(app) -> TestClient:  # type: ignore[no-untyped-def]
    return TestClient(app)


def test_create_app_protocol_signature_accepts_flag() -> None:
    """create_app must accept ``mount_agent_protocol`` kwarg."""
    import inspect

    sig = inspect.signature(create_app)
    assert "mount_agent_protocol" in sig.parameters
    assert sig.parameters["mount_agent_protocol"].default is False


def test_create_app_without_protocol_404s_protocol_route() -> None:
    """Without the flag, /protocol/v1/* is not mounted (any method → 404)."""
    app = create_app(_settings(), mount_agent_protocol=False)
    client = _client(app)
    # FastAPI returns 404 (no matching route) or 405 (method not allowed)
    # for un-mounted paths; both prove the protocol isn't there.
    resp = client.get("/protocol/v1/assistants")
    assert resp.status_code in (404, 405), resp.text


def test_create_app_with_protocol_mounts_protocol_routes() -> None:
    """With the flag, /protocol/v1/assistants is mounted. Auth fails (401/403) but
    the route EXISTS — that's what we're proving here."""
    app = create_app(_settings(), mount_agent_protocol=True)
    client = _client(app)
    # POST /protocol/v1/assistants with no body — should reach the handler
    # which then 401s on missing Bearer token. Anything other than 404/405
    # means the route is mounted.
    resp = client.post("/protocol/v1/assistants", json={})
    assert resp.status_code not in (404, 405), (
        f"protocol route not mounted; got {resp.status_code}: {resp.text}"
    )
    # 401 (no bearer) or 422 (validation error before auth) are both acceptable
    # proof-of-mount. Our handler verifies the JWT before parsing the body.
    assert resp.status_code in (401, 422, 400), resp.text


def test_create_app_with_protocol_preserves_ops_routes() -> None:
    """Mounting the protocol must NOT remove /healthz, /readyz, /metrics.json.

    We assert the routes are MOUNTED (not 404), not their happy-path status
    codes — /readyz returns 503 when DB/Redis are unreachable (test env),
    which still proves the route is there.
    """
    app = create_app(_settings(), mount_agent_protocol=True)
    client = _client(app)
    # /healthz is a no-I/O liveness check; should be 200 always.
    resp = client.get("/healthz")
    assert resp.status_code == 200, f"/healthz: {resp.status_code} {resp.text}"
    # /readyz does a DB/Redis ping; 200 if reachable, 503 if not. Either is
    # proof-of-mount; 404/405 would mean the route was removed by
    # include_router.
    resp = client.get("/readyz")
    assert resp.status_code in (200, 503), f"/readyz: {resp.status_code} {resp.text}"
