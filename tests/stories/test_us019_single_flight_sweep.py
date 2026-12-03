"""@spec US-019 — a sweep is single-flight across the scheduled job AND /scan.

POST /scan calls run_sweep directly, bypassing APScheduler's max_instances=1,
so a manual scan could otherwise run concurrently with a scheduled sweep
(observed: two qa_runs 'running' at once). A module-level asyncio.Lock makes
run_sweep single-flight: a second overlapping call returns status='skipped'
without starting a run.

Offline: a fake store counts start_run calls; the sweep body is gated behind a
release-on-demand event so two run_sweep coroutines provably overlap.
"""

from __future__ import annotations

import asyncio

import pytest

from ultraqa_agent import scheduler
from ultraqa_agent.settings import Settings


class _CountingStore:
    """Records start_run calls; its sweep would block forever until released."""

    def __init__(self, release: asyncio.Event) -> None:
        self.start_run_calls = 0
        self._release = release
        self.entered = asyncio.Event()

    async def start_run(self, *, sut_env: str, trigger: str, sut_version: str | None = None) -> int:
        self.start_run_calls += 1
        self.entered.set()  # signal the body is running (lock is held)
        # Hold the sweep open so the second call provably overlaps the first.
        await self._release.wait()
        return self.start_run_calls


@pytest.fixture(autouse=True)
def _fresh_lock(monkeypatch):
    # Bind the module lock to the running test loop and ensure it starts free.
    monkeypatch.setattr(scheduler, "_sweep_lock", asyncio.Lock())


async def test_overlapping_run_sweep_second_is_skipped():
    settings = Settings(env="dev", sut_allowlist=["sut-backend:3000"])
    release = asyncio.Event()
    store = _CountingStore(release)

    first = asyncio.create_task(
        scheduler.run_sweep(settings, store, llm=object(), trigger="scheduled")  # type: ignore[arg-type]
    )
    # Wait until `first` acquires the lock and parks inside start_run.
    await store.entered.wait()
    assert scheduler._sweep_lock.locked()

    # Second call sees the held lock -> no-op skip, never touches the store.
    second = await scheduler.run_sweep(
        settings,
        store,
        llm=object(),
        trigger="manual",  # type: ignore[arg-type]
    )
    assert second == {"status": "skipped", "reason": "sweep_in_progress", "run_id": None}
    assert store.start_run_calls == 1  # only the first call entered the body

    # Let the first sweep proceed; it then blows up past start_run (no real
    # session/LLM) — we only care it ran the body, so swallow its failure.
    release.set()
    with pytest.raises(Exception):
        await first
    assert store.start_run_calls == 1


async def test_lock_released_so_a_later_sweep_can_run():
    settings = Settings(env="dev", sut_allowlist=["sut-backend:3000"])
    release = asyncio.Event()
    release.set()  # body never parks
    store = _CountingStore(release)

    # First sweep fails past start_run (no session) but MUST release the lock.
    with pytest.raises(Exception):
        await scheduler.run_sweep(settings, store, llm=object(), trigger="scheduled")  # type: ignore[arg-type]
    assert not scheduler._sweep_lock.locked()

    # A subsequent sweep is not skipped — it enters the body again.
    with pytest.raises(Exception):
        await scheduler.run_sweep(settings, store, llm=object(), trigger="manual")  # type: ignore[arg-type]
    assert store.start_run_calls == 2
