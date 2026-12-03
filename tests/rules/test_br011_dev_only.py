"""@spec BR-011 — ultraQA acts against the dev environment ONLY, fail-closed.

Two halves: the start-check refuses any non-dev env / empty target, and the
guard policy refuses egress to a host outside the allowlist.
"""

from __future__ import annotations

import pytest

from ultraqa_agent.guard import GuardPolicy
from ultraqa_agent.settings import Settings


def _policy(allowlist: list[str]) -> GuardPolicy:
    return GuardPolicy(allowlist=allowlist, destructive_routes=[], safe_write_routes=[])


def test_start_refuses_non_dev_env():
    s = Settings(env="prod", sut_allowlist=["sut-backend:3000"])
    with pytest.raises(RuntimeError, match="BR-011"):
        s.validate_safety()


def test_start_refuses_empty_allowlist():
    s = Settings(env="dev", sut_allowlist=[])
    with pytest.raises(RuntimeError, match="BR-011"):
        s.validate_safety()


def test_start_ok_for_dev_with_target():
    s = Settings(env="dev", sut_allowlist=["sut-backend:3000"])
    s.validate_safety()  # must not raise


def test_guard_denies_non_allowlisted_host():
    pol = _policy(["sut-backend:3000"])
    d = pol.classify("GET", "http://evil.example.com/steal")
    assert not d.allowed
    assert d.reason == "host-deny"


def test_guard_denies_prod_lookalike_host():
    pol = _policy(["sut-backend:3000"])
    # A prod host is not configurable into the allowlist -> refused.
    assert not pol.classify("GET", "http://sut-backend:3000@production.example/").allowed


def test_guard_allows_allowlisted_host_with_or_without_port():
    pol = _policy(["sut-frontend:80"])
    assert pol.classify("GET", "http://sut-frontend:80/").allowed
    assert pol.classify("GET", "http://sut-frontend/").allowed  # default port 80
