"""ultraQA findings — a standard stdio MCP server.

Exposes ultraQA's findings to any MCP client (Claude Code, opencode, …) as tools,
so a coding agent can review findings and trigger a follow-up sweep.
It is a thin wrapper over ultraQA's HTTP API
(`GET /findings`, `GET /coverage`, `POST /scan`) — the API + bearer token is the
transport; MCP is the agent-facing interface.

Config (env, never hardcode — SR-1):
  ULTRAQA_BASE_URL   e.g. http://127.0.0.1:8007
  ULTRAQA_TOKEN      an admin JWT ultraQA accepts (same JWT_SECRET)

Run (the command an MCP client launches):
  uv run --locked python mcp/server.py
"""

from __future__ import annotations

import os
from typing import Any

import httpx
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("ultraqa")

_BASE = os.environ.get("ULTRAQA_BASE_URL", "http://127.0.0.1:8007").rstrip("/")
_TOKEN = os.environ.get("ULTRAQA_TOKEN", "")
_HEADERS = {"Authorization": f"Bearer {_TOKEN}"} if _TOKEN else {}
_TIMEOUT = 20.0


async def _get(path: str, params: dict[str, Any] | None = None) -> Any:
    async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
        resp = await client.get(f"{_BASE}{path}", params=params, headers=_HEADERS)
        resp.raise_for_status()
        return resp.json()


@mcp.tool()
async def list_findings(
    severity: str | None = None, status: str | None = None, limit: int = 100
) -> list[dict[str, Any]]:
    """List the defects ultraQA found in the system-under-test.

    Args:
        severity: filter by one of info|warning|critical (optional).
        status: filter by open|confirmed|fixed|dismissed (optional, client-side).
        limit: max rows (default 100).

    Returns the findings (severity, check, target, title, status, remediation,
    spec_ref, count, last_seen). Use this to get the bug list to fix.
    """
    params: dict[str, Any] = {"limit": limit}
    if severity:
        params["severity"] = severity
    data = await _get("/findings", params)
    findings = data.get("findings", []) if isinstance(data, dict) else []
    if status:
        findings = [f for f in findings if f.get("status") == status]
    return findings


@mcp.tool()
async def get_coverage() -> dict[str, Any]:
    """Return ultraQA's coverage rollup (explored / unexplored / blocked, coverage_pct)."""
    result = await _get("/coverage")
    return result if isinstance(result, dict) else {}


@mcp.tool()
async def resolve_finding(dedup_key: str, status: str, note: str | None = None) -> dict[str, Any]:
    """Give feedback on an ultraQA finding — close the loop after reviewing/fixing.

    Args:
        dedup_key: the finding's id (from list_findings).
        status: fixed | dismissed | confirmed | needs_human | wontfix
                (use 'dismissed' for not-a-bug, 'fixed' after you patch it).
        note: short reason / what you changed.

    The status is sticky: ultraQA won't re-surface it unless it reappears as a
    regression. Use this so the QA agent learns from your review."""
    async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
        resp = await client.post(
            f"{_BASE}/findings/resolve",
            headers=_HEADERS,
            json={"dedup_key": dedup_key, "status": status, "note": note, "by": "claude-agent"},
        )
        resp.raise_for_status()
        result = resp.json()
    return result if isinstance(result, dict) else {}


@mcp.tool()
async def trigger_scan() -> dict[str, Any]:
    """Trigger an on-demand ultraQA sweep (e.g. after fixing a finding) and
    return the run summary. Mutating — only call when re-validation is wanted."""
    async with httpx.AsyncClient(timeout=300.0) as client:
        resp = await client.post(f"{_BASE}/scan", headers=_HEADERS)
        resp.raise_for_status()
        result = resp.json()
    return result if isinstance(result, dict) else {}


if __name__ == "__main__":
    mcp.run()
