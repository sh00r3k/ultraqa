"""@spec BR-012 — egress guard: default-deny on mutation, hard destructive denylist.

The backend is unswaggered, so the guard must deny uncatalogued mutating verbs
by default, always block the destructive denylist, and allow only explicit
safe-write routes — while letting safe reads through.
"""

from __future__ import annotations

import asyncio

import pytest

from ultraqa_agent.guard import GuardDecision, GuardPolicy, GuardProxy
from ultraqa_agent.settings import _DEFAULT_DESTRUCTIVE_ROUTES

ALLOW = ["sut-backend:3000"]
DENY = _DEFAULT_DESTRUCTIVE_ROUTES


def _policy(safe_writes: list[str] | None = None) -> GuardPolicy:
    return GuardPolicy(
        allowlist=ALLOW, destructive_routes=DENY, safe_write_routes=safe_writes or []
    )


def test_safe_get_is_allowed():
    d = _policy().classify("GET", "http://sut-backend:3000/user/me")
    assert d.allowed and d.reason == "ok-read"


def test_uncatalogued_post_is_default_denied():
    d = _policy().classify("POST", "http://sut-backend:3000/some/new/route")
    assert not d.allowed
    assert d.reason == "verb-deny"


def test_destructive_route_is_denied_even_if_safe_write_listed():
    # Defense-in-depth: a denylisted route stays blocked even if mistakenly
    # added to the safe-write allowlist.
    d = _policy(safe_writes=["POST admin/add_balance"]).classify(
        "POST", "http://sut-backend:3000/admin/add_balance"
    )
    assert not d.allowed
    assert d.reason == "denylist"


def test_destructive_delete_by_id_matches_pattern():
    d = _policy().classify("DELETE", "http://sut-backend:3000/billing/cards/42")
    assert not d.allowed and d.reason == "denylist"


def test_webhook_subpath_is_denied():
    d = _policy().classify("POST", "http://sut-backend:3000/billing/webhook/yookassa")
    assert not d.allowed and d.reason == "denylist"


def test_explicit_safe_write_is_allowed():
    d = _policy(safe_writes=["POST auth/login"]).classify(
        "POST", "http://sut-backend:3000/auth/login"
    )
    assert d.allowed and d.reason == "ok-safe-write" and d.safe_write


def test_safe_write_respects_method():
    pol = _policy(safe_writes=["POST auth/login"])
    # PUT to the same route is not the POST that was allowed -> default-deny.
    assert not pol.classify("PUT", "http://sut-backend:3000/auth/login").allowed


def test_api_prefix_is_normalized():
    d = _policy().classify("POST", "http://sut-backend:3000/api/admin/subtract_balance")
    assert not d.allowed and d.reason == "denylist"


# --- the proxy actually blocks (the network-path enforcement) --------------


@pytest.mark.asyncio
async def test_proxy_blocks_denied_request_and_records():
    recorded: list[GuardDecision] = []

    async def sink(d: GuardDecision) -> None:
        recorded.append(d)

    proxy = GuardProxy(_policy(), port=0, on_decision=sink, host="127.0.0.1")
    # port=0 -> OS assigns; read it back from the started server.
    await proxy.start()
    assert proxy._server is not None
    actual_port = proxy._server.sockets[0].getsockname()[1]

    reader, writer = await asyncio.open_connection("127.0.0.1", actual_port)
    req = (
        "POST http://sut-backend:3000/admin/add_balance HTTP/1.1\r\n"
        "Host: sut-backend:3000\r\n"
        "Content-Length: 0\r\n"
        "\r\n"
    )
    writer.write(req.encode())
    await writer.drain()
    status_line = await reader.readline()
    writer.close()
    await proxy.stop()

    assert b"403" in status_line
    assert recorded and recorded[-1].reason == "denylist"
    assert recorded[-1].allowed is False
