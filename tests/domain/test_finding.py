"""@spec domain — Finding / CoverageNode invariants."""

from __future__ import annotations

from tests.conftest import FakeUltraQAStore
from ultraqa_agent.store import CoverageStats


def test_coverage_pct_counts_only_safe_explored():
    assert CoverageStats(explored=3, unexplored=1, blocked=5).coverage_pct == 75.0
    assert CoverageStats(explored=0, unexplored=0, blocked=2).coverage_pct == 0.0


async def test_coverage_stats_ignores_destructive_nodes():
    store = FakeUltraQAStore()
    await store.upsert_coverage(kind="route", path="user/me", risk_tier="safe", status="explored")
    await store.upsert_coverage(
        kind="route", path="auth/login", risk_tier="safe", status="unexplored"
    )
    # destructive node is blocked and must not count toward coverage
    await store.upsert_coverage(
        kind="route", path="admin/add_balance", risk_tier="destructive", status="blocked"
    )
    stats = await store.coverage_stats()
    assert stats.explored == 1
    assert stats.unexplored == 1
    assert stats.coverage_pct == 50.0
