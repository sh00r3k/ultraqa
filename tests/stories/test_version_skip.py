"""@spec version-aware skipping — don't re-test an unchanged SUT build.

Each sweep resolves the SUT build version; an episode already run against that
exact version is SKIPPED (no LLM spend) while its coverage is still kept
truthful. A NEW version (or an unknown one) reruns everything. This is the
token-saving behavior: re-running the identical container only re-finds the
same bugs.

Offline: probe/auth/episode/verification are monkeypatched; a fake store reports
``domain:user`` as already done at version ``v1`` and records what runs.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

from ultraqa_agent import scheduler
from ultraqa_agent.graph import EpisodeResult
from ultraqa_agent.settings import Settings
from ultraqa_agent.store import CoverageStats


class _FakeStore:
    def __init__(self, done: set[str]) -> None:
        self._done = done
        self.marked: list[str] = []
        self.coverage_explored: list[str] = []

    async def start_run(self, *, sut_env: str, trigger: str, sut_version: str | None = None) -> int:
        self.started_version = sut_version
        return 1

    async def done_episodes(self, sut_version: str) -> set[str]:
        return set(self._done)

    async def upsert_coverage(self, *, kind: str, path: str, risk_tier: str, status: str) -> None:
        if status == "explored":
            self.coverage_explored.append(path)

    async def mark_episode(
        self, *, episode: str, sut_version: str, run_id: int, findings: int
    ) -> None:
        self.marked.append(episode)

    async def coverage_stats(self) -> CoverageStats:
        return CoverageStats(explored=len(set(self.coverage_explored)), unexplored=0, blocked=0)

    async def finish_run(self, run_id: int, **kw: object) -> None:
        self.finished = True


@pytest.fixture(autouse=True)
def _fresh_lock(monkeypatch):
    monkeypatch.setattr(scheduler, "_sweep_lock", asyncio.Lock())


@pytest.fixture
def _patches(monkeypatch):
    monkeypatch.setattr(scheduler, "catalog", scheduler.catalog)
    # Shrink the domain map to two simple (non-RBAC) domains.
    monkeypatch.setattr(scheduler.catalog, "DOMAINS", {"user": ["/user/me"], "vpn": ["/vpn/price"]})

    async def _ver(_settings):
        return "v1"

    async def _session(_settings, **kw):
        return "tok"

    calls: list[str] = []

    async def _episode(llm, ctx, *, task, **kw):
        calls.append(task[:24])
        return EpisodeResult(status="done", steps=2, findings=0, llm_cost_usd=0.0, summary="")

    async def _verify(llm, store, settings):
        return {"counts": {}, "alerts": []}

    monkeypatch.setattr(scheduler, "probe_sut_version", _ver)
    monkeypatch.setattr(scheduler, "obtain_session", _session)
    monkeypatch.setattr(scheduler, "run_episode", _episode)
    monkeypatch.setattr(scheduler, "run_verification", _verify)
    return calls


def _settings() -> Settings:
    # wizard_enabled off: this test isolates DOMAIN skip behavior, and the wizard
    # episode would otherwise add an extra (USER) run_episode call.
    return Settings(env="dev", sut_allowlist=["sut-backend:3000"], wizard_enabled=False)


def _llm() -> object:
    return SimpleNamespace(usage=SimpleNamespace(cost_usd=0.0))


async def test_already_tested_domain_is_skipped(_patches):
    calls = _patches
    store = _FakeStore(done={"domain:user"})

    result = await scheduler.run_sweep(_settings(), store, _llm(), trigger="scheduled")  # type: ignore[arg-type]

    # Only the un-tested domain ran an LLM episode; the done one was skipped.
    assert len(calls) == 1
    assert result["sut_version"] == "v1"
    assert "domain:user" in result["skipped"]
    assert store.marked == ["domain:vpn"]  # only the freshly-run episode recorded
    # Coverage stays truthful for BOTH domains (skipped one marked without LLM).
    assert set(store.coverage_explored) == {"/user/me", "/vpn/price"}


async def test_unknown_version_skips_nothing(_patches, monkeypatch):
    calls = _patches

    async def _no_version(_settings):
        return None

    monkeypatch.setattr(scheduler, "probe_sut_version", _no_version)
    store = _FakeStore(done={"domain:user"})  # would skip IF version were known

    result = await scheduler.run_sweep(_settings(), store, _llm(), trigger="scheduled")  # type: ignore[arg-type]

    # Version unknown → fail-open: every domain runs, nothing skipped/recorded.
    assert len(calls) == 2
    assert result["skipped"] == []
    assert store.marked == []  # no version → mark_episode never called
