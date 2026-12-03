"""ultraQA tool layer — the ReAct loop's action space, all guard-routed.

Every tool that can reach the SUT goes through the same :class:`GuardPolicy` as
the browser proxy, so the model's API tools obey the identical envelope
(BR-011/012). The browser tools are loaded from MCP servers via
``langchain-mcp-adapters`` **if configured**; when they are not, those tools are
simply absent and the agent runs API-only rather than crashing (graceful
degradation).

The tool *schemas* are plain OpenAI-style function definitions fed to
``LLMClient.complete_with_tools``; :func:`execute_tool` dispatches a requested
call, records a ``qa_step`` for any SUT egress, and returns a short observation
string the loop appends as a ``tool`` message.
"""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any, cast

from agentkit import get_logger

from .guard import GuardDecision, GuardPolicy
from .store import UltraQAStore

log = get_logger("ultraqa.tools")

# An async HTTP call the executor uses for the SUT API; injected so tests pass a
# fake. Returns (status_code, body_text).
HttpCaller = Callable[[str, str, dict[str, str], bytes], Awaitable[tuple[int, str]]]

# A spec-oracle retrieval callable: query -> list of relevant chunk texts.
SpecLookup = Callable[[str], Awaitable[list[str]]]


TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "http_request",
            "description": (
                "Call a SUT backend route. Reads (GET) are allowed; mutating "
                "verbs are blocked unless explicitly safe — prefer GET."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "method": {"type": "string", "enum": ["GET", "POST", "PUT", "PATCH", "DELETE"]},
                    "path": {"type": "string", "description": "e.g. /user/me"},
                    "body": {"type": "string", "description": "JSON request body (optional)"},
                },
                "required": ["method", "path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "spec_lookup",
            "description": "Retrieve SUT spec/oracle passages for a query, to assert behavior.",
            "parameters": {
                "type": "object",
                "properties": {"query": {"type": "string"}},
                "required": ["query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "report_finding",
            "description": "Record a defect: crash, error, broken state, or spec divergence.",
            "parameters": {
                "type": "object",
                "properties": {
                    "severity": {"type": "string", "enum": ["info", "warning", "critical"]},
                    "check": {
                        "type": "string",
                        "description": "what was verified, e.g. http-5xx or spec-divergence",
                    },
                    "target": {
                        "type": "string",
                        "description": "route/page/flow where it occurred",
                    },
                    "title": {"type": "string"},
                    "signature": {
                        "type": "string",
                        "description": "normalized symptom used for dedup",
                    },
                    "spec_ref": {
                        "type": "string",
                        "description": "the spec US/BR it violates, if any",
                    },
                    "remediation": {"type": "string"},
                },
                "required": ["severity", "check", "target", "title", "signature"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "finish",
            "description": "End the episode when the assigned target has been exercised.",
            "parameters": {
                "type": "object",
                "properties": {"summary": {"type": "string"}},
                "required": ["summary"],
            },
        },
    },
]


@dataclass
class ToolContext:
    """Everything the executor needs for one episode."""

    settings: Any
    store: UltraQAStore
    policy: GuardPolicy
    run_id: int
    http: HttpCaller
    spec_lookup: SpecLookup
    # Mutable episode state.
    finished: bool = False
    summary: str = ""
    findings: int = 0
    steps: int = 0
    # Authenticated SUT session bearer (a non-admin USER JWT), set at sweep start
    # by the auth bootstrap; preferred over the static settings token.
    session_token: str | None = None
    # New (first-seen) critical findings this episode — alerted once (BR-009).
    new_criticals: list[dict[str, str]] = field(default_factory=list)
    # MCP browser tool names that were loaded (empty => API-only mode).
    browser_tools: list[str] = field(default_factory=list)
    # SUT build version this sweep runs against (tags every finding); None=unknown.
    sut_version: str | None = None


async def execute_tool(name: str, arguments: str, ctx: ToolContext) -> str:
    """Dispatch one tool call; return a short observation for the loop."""
    try:
        args = json.loads(arguments) if arguments else {}
    except json.JSONDecodeError:
        return "ERROR: arguments were not valid JSON"
    if not isinstance(args, dict):
        return "ERROR: arguments must be a JSON object"

    if name == "http_request":
        return await _http_request(args, ctx)
    if name == "spec_lookup":
        chunks = await ctx.spec_lookup(str(args.get("query", "")))
        return "\n---\n".join(chunks) if chunks else "no relevant spec passage found"
    if name == "report_finding":
        return await _report_finding(args, ctx)
    if name == "finish":
        ctx.finished = True
        ctx.summary = str(args.get("summary", ""))
        return "episode finished"
    return f"ERROR: unknown tool {name!r}"


async def _http_request(args: dict[str, Any], ctx: ToolContext) -> str:
    method = str(args.get("method", "GET")).upper()
    path = str(args.get("path", "/"))
    base = ctx.settings.sut_base_url.rstrip("/")
    url = f"{base}/{path.lstrip('/')}"
    decision = ctx.policy.classify(method, url)
    if not decision.allowed:
        await _record(ctx, "http_request", decision, forwarded=False)
        return f"BLOCKED by guard ({decision.reason}): {method} {decision.route}"

    body = str(args.get("body", "") or "").encode("utf-8")
    headers = {"content-type": "application/json"} if body else {}
    token = ctx.session_token or ctx.settings.sut_user_token
    if token:
        headers["authorization"] = f"Bearer {token}"
    try:
        status, text = await ctx.http(method, url, headers, body)
    except Exception as exc:
        await _record(ctx, "http_request", decision, forwarded=True)
        return f"ERROR calling {decision.route}: {exc}"
    await _record(ctx, "http_request", decision, forwarded=True)
    return f"{status} {method} {decision.route}\n{text[:1500]}"


# Input-validation defect classes where every bad-parameter permutation is the
# SAME root cause — dedup them to ONE finding per (check, route), ignoring the
# specific param value the model varied (which otherwise spawns dozens of rows).
_PER_ROUTE_CHECKS = frozenset(
    {
        "http-5xx",
        "http-4xx",
        "malformed-response",
        "wrong-value",
        "rbac-bypass",
        # A race/double-spend or IDOR on one endpoint is ONE defect regardless of
        # the volatile per-attempt detail (timestamps, txn ids, which foreign id)
        # the model puts in the signature — collapse so re-runs don't spawn dupes.
        "double-spend",
        "idor",
    }
)


def _dedup_fields(check: str, target: str, signature: str) -> tuple[str, str]:
    """Normalize (target, signature) so one defect = one finding (BR-015)."""
    route = target.split("?", 1)[0].rstrip("/") or target  # drop query string
    if check in _PER_ROUTE_CHECKS:
        # collapse all input permutations of the same endpoint+class
        return route, f"{check}@{route.lstrip('/').lower()}"
    return route, signature


async def _report_finding(args: dict[str, Any], ctx: ToolContext) -> str:
    severity = str(args.get("severity", "warning"))
    if severity not in {"info", "warning", "critical"}:
        return f"ERROR: invalid severity {severity!r} (use info|warning|critical)"
    check = str(args.get("check", "manual"))
    target, signature = _dedup_fields(
        check, str(args.get("target", "")), str(args.get("signature", args.get("title", "")))
    )
    f = await ctx.store.upsert_finding(
        severity=severity,
        check_name=check,
        target=target,
        title=str(args.get("title", "")),
        signature=signature,
        spec_ref=args.get("spec_ref"),
        remediation=args.get("remediation"),
        sut_version=ctx.sut_version,
    )
    ctx.findings += 1
    if f.is_new and f.severity == "critical":
        ctx.new_criticals.append({"title": f.title, "target": f.target, "dedup_key": f.dedup_key})
    state = "new" if f.is_new else f"seen x{f.count}"
    return f"finding recorded ({state}): [{f.severity}] {f.title}"


async def _record(ctx: ToolContext, tool: str, decision: GuardDecision, *, forwarded: bool) -> None:
    await ctx.store.record_step(
        run_id=ctx.run_id,
        tool=tool,
        verb=decision.method,
        target=decision.route,
        safe_write=decision.safe_write,
        forwarded=forwarded,
        blocked_reason=None if decision.allowed else decision.reason,
    )


async def load_browser_tools(settings: Any) -> tuple[list[dict[str, Any]], list[str]]:
    """Load Playwright + Chrome DevTools MCP tools as LangChain tools, if set.

    Returns (extra OpenAI tool schemas, loaded tool names). On any failure or
    when no MCP endpoint is configured, returns ([], []) so the caller runs
    API-only — the MCP sidecars are optional infra, not a hard dependency (D8).
    """
    endpoints: dict[str, dict[str, str]] = {}
    if settings.mcp_playwright_url:
        endpoints["playwright"] = {"url": settings.mcp_playwright_url, "transport": "sse"}
    if settings.mcp_chrome_devtools_url:
        endpoints["chrome-devtools"] = {
            "url": settings.mcp_chrome_devtools_url,
            "transport": "sse",
        }
    if not endpoints:
        log.info("tools.mcp_disabled", reason="no endpoint configured; API-only mode")
        return [], []
    try:
        from langchain_mcp_adapters.client import MultiServerMCPClient

        client = MultiServerMCPClient(cast("Any", endpoints))
        lc_tools = await client.get_tools()
        schemas = [_lc_tool_to_schema(t) for t in lc_tools]
        names = [t.name for t in lc_tools]
        log.info("tools.mcp_loaded", count=len(names), tools=names)
        return schemas, names
    except Exception as exc:
        log.warning("tools.mcp_unavailable", error=str(exc))
        return [], []


def _lc_tool_to_schema(tool: Any) -> dict[str, Any]:
    """Project a LangChain MCP tool onto an OpenAI function schema."""
    schema = getattr(tool, "args_schema", None)
    params: dict[str, Any] = {"type": "object", "properties": {}}
    if isinstance(schema, dict):
        params = schema
    return {
        "type": "function",
        "function": {
            "name": tool.name,
            "description": getattr(tool, "description", "") or tool.name,
            "parameters": params,
        },
    }
