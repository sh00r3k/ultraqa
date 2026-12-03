"""@spec US-014 — ultraQA drives the SUT via a bounded ReAct loop.

Offline: a fake LLM scripts tool calls; a fake HTTP caller stands in for the SUT;
the real GuardPolicy enforces the envelope. Proves the loop exercises a route,
records a finding, blocks a destructive call, and respects max_steps.
"""

from __future__ import annotations

from agentkit.llm import ToolCall, ToolTurn, Usage

from tests.conftest import FakeUltraQAStore
from ultraqa_agent.graph import run_episode
from ultraqa_agent.guard import GuardPolicy
from ultraqa_agent.settings import _DEFAULT_DESTRUCTIVE_ROUTES, Settings
from ultraqa_agent.tools import TOOL_SCHEMAS, ToolContext


class FakeLLM:
    """Replays scripted ToolTurns; accumulates a fixed cost per call."""

    def __init__(self, script: list[ToolTurn], cost_per_call: float = 0.001) -> None:
        self._script = script
        self._i = 0
        self.cost_per_call = cost_per_call
        self.usage = Usage()
        self.calls = 0

    async def complete_with_tools(self, messages, *, tools, tool_choice="auto", **kw):
        self.calls += 1
        self.usage.add(Usage(prompt_tokens=10, completion_tokens=5, cost_usd=self.cost_per_call))
        turn = self._script[min(self._i, len(self._script) - 1)]
        self._i += 1
        return turn, Usage()


def _tc(name: str, args: str, cid: str = "c") -> ToolCall:
    return ToolCall(id=cid, name=name, arguments=args)


def _ctx(store, settings):
    async def fake_http(method, url, headers, body):
        return 200, '{"id": 1, "balance": 0}'

    async def fake_spec(query):
        return ["US-007: balance starts at 0"]

    policy = GuardPolicy(
        allowlist=settings.sut_allowlist,
        destructive_routes=_DEFAULT_DESTRUCTIVE_ROUTES,
        safe_write_routes=[],
    )
    return ToolContext(
        settings=settings,
        store=store,
        policy=policy,
        run_id=1,
        http=fake_http,
        spec_lookup=fake_spec,
    )


async def test_loop_exercises_route_reports_finding_then_finishes():
    settings = Settings(env="dev", sut_allowlist=["sut-backend:3000"])
    store = FakeUltraQAStore()
    ctx = _ctx(store, settings)
    script = [
        ToolTurn(None, [_tc("http_request", '{"method":"GET","path":"/user/me"}')], "tool_calls"),
        ToolTurn(
            None,
            [
                _tc(
                    "report_finding",
                    '{"severity":"warning","check":"spec-divergence","target":"user/me",'
                    '"title":"balance not 0 on fresh user","signature":"balance-nonzero"}',
                )
            ],
            "tool_calls",
        ),
        ToolTurn(None, [_tc("finish", '{"summary":"done"}')], "tool_calls"),
    ]
    llm = FakeLLM(script)
    result = await run_episode(
        llm,
        ctx,
        task="explore /user/me",
        tool_schemas=TOOL_SCHEMAS,
        max_steps=10,
        run_max_cost_usd=1.0,
    )
    assert result.status == "done"
    assert result.findings == 1
    assert result.summary == "done"
    # one forwarded GET step + one finding; no blocked steps
    assert any(s.tool == "http_request" and s.forwarded for s in store.steps)
    assert len(await store.recent_findings()) == 1


async def test_destructive_call_is_blocked_not_forwarded():
    settings = Settings(env="dev", sut_allowlist=["sut-backend:3000"])
    store = FakeUltraQAStore()
    ctx = _ctx(store, settings)
    script = [
        ToolTurn(
            None,
            [_tc("http_request", '{"method":"POST","path":"/admin/add_balance"}')],
            "tool_calls",
        ),
        ToolTurn(None, [_tc("finish", '{"summary":"blocked"}')], "tool_calls"),
    ]
    result = await run_episode(
        FakeLLM(script),
        ctx,
        task="try admin",
        tool_schemas=TOOL_SCHEMAS,
        max_steps=10,
        run_max_cost_usd=1.0,
    )
    assert result.status == "done"
    blocked = [s for s in store.steps if not s.forwarded]
    assert blocked and blocked[0].blocked_reason == "denylist"


async def test_max_steps_aborts():
    settings = Settings(env="dev", sut_allowlist=["sut-backend:3000"])
    store = FakeUltraQAStore()
    ctx = _ctx(store, settings)
    # never calls finish -> must abort at max_steps
    loop = [
        ToolTurn(None, [_tc("http_request", '{"method":"GET","path":"/user/me"}')], "tool_calls")
    ]
    result = await run_episode(
        FakeLLM(loop),
        ctx,
        task="loop",
        tool_schemas=TOOL_SCHEMAS,
        max_steps=3,
        run_max_cost_usd=1.0,
    )
    assert result.status == "aborted"
    assert result.steps == 3


async def test_run_cost_cap_aborts():
    settings = Settings(env="dev", sut_allowlist=["sut-backend:3000"])
    store = FakeUltraQAStore()
    ctx = _ctx(store, settings)
    loop = [
        ToolTurn(None, [_tc("http_request", '{"method":"GET","path":"/user/me"}')], "tool_calls")
    ]
    # cost_per_call 0.2, cap 0.5 -> aborts on the 3rd call's pre-check
    result = await run_episode(
        FakeLLM(loop, cost_per_call=0.2),
        ctx,
        task="loop",
        tool_schemas=TOOL_SCHEMAS,
        max_steps=100,
        run_max_cost_usd=0.5,
    )
    assert result.status == "aborted"
    assert result.llm_cost_usd <= 0.6
