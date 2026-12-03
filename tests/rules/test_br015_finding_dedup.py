"""@spec BR-015 — findings dedup by a stable fingerprint."""

from __future__ import annotations

from tests.conftest import FakeUltraQAStore
from ultraqa_agent.store import make_finding_key


def test_fingerprint_is_stable_and_truncated():
    a = make_finding_key("http-5xx", "billing/transactions", "500 on empty range")
    b = make_finding_key("http-5xx", "billing/transactions", "500 on empty range")
    assert a == b and len(a) == 32


def test_fingerprint_varies_by_component():
    base = make_finding_key("http-5xx", "billing/transactions", "sig")
    assert make_finding_key("console-error", "billing/transactions", "sig") != base
    assert make_finding_key("http-5xx", "user/me", "sig") != base
    assert make_finding_key("http-5xx", "billing/transactions", "other") != base


async def test_repeat_observation_bumps_not_forks():
    store = FakeUltraQAStore()
    kw = dict(
        severity="warning",
        check_name="http-5xx",
        target="billing/transactions",
        title="500 on empty range",
        signature="500-empty-range",
    )
    first = await store.upsert_finding(**kw)
    assert first.is_new and first.count == 1
    second = await store.upsert_finding(**kw)
    assert not second.is_new
    assert second.count == 2
    assert second.dedup_key == first.dedup_key
    # exactly one row exists
    assert len(await store.recent_findings()) == 1
