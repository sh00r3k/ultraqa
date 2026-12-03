"""The ReAct episode loop — ultraQA's reasoning core (US-014/015, BR-014).

A bounded tool-calling loop using the shared client
(``LLMClient.complete_with_tools``): the model picks a tool, the executor runs it
through the guard, the observation is fed back, repeat — until the model calls
``finish``, stops emitting tool calls, or a hard bound (``max_steps`` /
``run_max_cost_usd``) ends the episode. Kept deterministic and dependency-injected
so it is testable with a fake LLM + fake tools (no browser, no gateway).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol

from agentkit import get_logger
from agentkit.llm import CostLimitExceeded, ToolTurn, Usage

from .tools import ToolContext, execute_tool

log = get_logger("ultraqa.graph")


class SupportsToolCompletion(Protocol):
    """The slice of LLMClient the loop needs (so a fake can stand in)."""

    usage: Usage

    async def complete_with_tools(
        self,
        messages: list[dict[str, Any]],
        *,
        tools: list[dict[str, Any]],
        tool_choice: str | dict[str, Any] = "auto",
        **kwargs: Any,
    ) -> tuple[ToolTurn, Usage]: ...


_SYSTEM = (
    "You are ultraQA, an autonomous QA engineer testing a system-under-test (SUT). "
    "Your job: exercise the assigned target like a real user, then VERIFY behavior "
    "against the spec oracle (use spec_lookup), and report every defect — crashes, "
    "error responses (4xx/5xx), broken states, or divergences from the spec — via "
    "report_finding. SAFETY: you may only READ. Mutating/destructive actions are "
    "blocked by a guard and must not be attempted; if you see one is needed, report "
    "it as an observation instead. Prefer GET requests. Call finish when the target "
    "is covered. Be concise; act, do not narrate."
)


@dataclass
class EpisodeResult:
    status: str  # "done" | "aborted"
    steps: int
    findings: int
    llm_cost_usd: float
    summary: str


async def run_episode(
    llm: SupportsToolCompletion,
    ctx: ToolContext,
    *,
    task: str,
    tool_schemas: list[dict[str, Any]],
    max_steps: int,
    run_max_cost_usd: float,
    model: str | None = None,
) -> EpisodeResult:
    """Drive one bounded ReAct episode against the SUT."""
    messages: list[dict[str, Any]] = [
        {"role": "system", "content": _SYSTEM},
        {"role": "user", "content": task},
    ]
    cost_at_start = llm.usage.cost_usd
    status = "done"

    for step in range(max_steps):
        run_cost = llm.usage.cost_usd - cost_at_start
        if run_cost >= run_max_cost_usd:
            log.warning("graph.run_cost_cap", run_cost=round(run_cost, 4), cap=run_max_cost_usd)
            status = "aborted"
            break

        try:
            turn, _usage = await llm.complete_with_tools(messages, tools=tool_schemas, model=model)
        except CostLimitExceeded:
            # The per-call ceiling (BR-006) fired — end cleanly, don't overspend.
            log.warning("graph.per_call_cap")
            status = "aborted"
            break

        ctx.steps = step + 1

        if not turn.tool_calls:
            if turn.content:
                messages.append({"role": "assistant", "content": turn.content})
            break

        messages.append(
            {
                "role": "assistant",
                "content": turn.content,
                "tool_calls": [
                    {
                        "id": tc.id,
                        "type": "function",
                        "function": {"name": tc.name, "arguments": tc.arguments},
                    }
                    for tc in turn.tool_calls
                ],
            }
        )
        for tc in turn.tool_calls:
            observation = await execute_tool(tc.name, tc.arguments, ctx)
            messages.append({"role": "tool", "tool_call_id": tc.id, "content": observation})
        if ctx.finished:
            break
    else:
        # Loop exhausted max_steps without finishing.
        status = "aborted"

    return EpisodeResult(
        status=status,
        steps=ctx.steps,
        findings=ctx.findings,
        llm_cost_usd=round(llm.usage.cost_usd - cost_at_start, 6),
        summary=ctx.summary,
    )
