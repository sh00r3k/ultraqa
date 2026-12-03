"""@spec partner + wizard episodes.

The partner cabinet is a separate account_type='partner' namespace behind
PartnerJwtGuard (a USER token is rejected 403), so its episodes must run with a
PARTNER JWT, not the USER session. The wizard episode (branded-apps/config
health) runs with the USER session. This pins:
  - wizard episode runs with the USER token;
  - partner + partner_idor episodes run with the PARTNER token;
  - no partner creds => partner episodes are skipped entirely.

Offline: probe/auth/episode/verification are monkeypatched; run_episode records
(task-prefix, session_token) so identity per episode is asserted.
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
    async def start_run(self, *, sut_env, trigger, sut_version=None):
        return 1

    async def done_episodes(self, sut_version):
        return set()

    async def upsert_coverage(self, **kw):
        pass

    async def mark_episode(self, **kw):
        pass

    async def coverage_stats(self):
        return CoverageStats(explored=0, unexplored=0, blocked=0)

    async def finish_run(self, run_id, **kw):
        pass


@pytest.fixture(autouse=True)
def _fresh_lock(monkeypatch):
    monkeypatch.setattr(scheduler, "_sweep_lock", asyncio.Lock())


@pytest.fixture
def _calls(monkeypatch):
    monkeypatch.setattr(scheduler.catalog, "DOMAINS", {})  # only trailing episodes

    async def _none(_s):
        return None

    async def _user(_s, **kw):
        return "USERTOK"

    async def _partner(_s):
        return "PARTTOK"

    calls: list[tuple[str, str | None]] = []

    async def _episode(llm, ctx, *, task, **kw):
        calls.append((task.split(".")[0][:40], ctx.session_token))
        return EpisodeResult(status="done", steps=1, findings=0, llm_cost_usd=0.0, summary="")

    async def _verify(llm, store, settings):
        return {"counts": {}, "alerts": []}

    monkeypatch.setattr(scheduler, "probe_sut_version", _none)
    monkeypatch.setattr(scheduler, "obtain_session", _user)
    monkeypatch.setattr(scheduler, "obtain_partner_session", _partner)
    monkeypatch.setattr(scheduler, "run_episode", _episode)
    monkeypatch.setattr(scheduler, "run_verification", _verify)
    return calls


def _llm():
    return SimpleNamespace(usage=SimpleNamespace(cost_usd=0.0))


async def test_partner_episodes_use_partner_token_wizard_uses_user(_calls):
    settings = Settings(
        env="dev",
        sut_allowlist=["sut-backend:3000"],
        wizard_enabled=True,
        sut_partner_email="qa@p.test",
        sut_partner_password="pw",
        partner_idor_probe_ids=["a363af1d"],
    )
    await scheduler.run_sweep(settings, _FakeStore(), _llm(), trigger="manual")  # type: ignore[arg-type]

    tokens = {tok for _, tok in _calls}
    assert "USERTOK" in tokens and "PARTTOK" in tokens
    # The two partner episodes ran with the PARTNER token, the wizard with USER.
    partner_runs = [t for t in _calls if t[1] == "PARTTOK"]
    user_runs = [t for t in _calls if t[1] == "USERTOK"]
    assert len(partner_runs) == 2  # partner cabinet + partner_idor
    assert len(user_runs) == 1  # wizard


async def test_no_partner_creds_skips_partner_episodes(_calls):
    settings = Settings(
        env="dev",
        sut_allowlist=["sut-backend:3000"],
        wizard_enabled=True,  # wizard still runs (USER)
        partner_idor_probe_ids=["a363af1d"],  # set, but no creds => no partner episode
    )
    await scheduler.run_sweep(settings, _FakeStore(), _llm(), trigger="manual")  # type: ignore[arg-type]

    assert all(tok == "USERTOK" for _, tok in _calls)
    assert len(_calls) == 1  # only the wizard episode
