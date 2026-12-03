"""HTTP surface for ultraQA built on the shared FastAPI factory.

Inherited from agentkit: /healthz, /readyz, /metrics.json. Added here:
- GET  /findings  — deduped findings for the dashboard (features:["findings"]).
- GET  /coverage  — the explored/blocked/unexplored map.
- POST /scan      — trigger an on-demand sweep (admin-only).

The guard egress proxy, the Postgres pool, the (optional) MCP browser tools, and
the APScheduler explore-sweep are wired in the lifespan. ``validate_safety`` runs
first (BR-011): the app refuses to come up against anything but a dev environment.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from agentkit import LLMClient, create_app, get_logger
from agentkit.auth import Principal, make_principal_dependency, require_admin
from agentkit.db import pg_pool
from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel

from .guard import GuardDecision, GuardPolicy, GuardProxy
from .scheduler import build_scheduler, run_sweep
from .settings import get_settings
from .store import (
    FEEDBACK_STATUSES,
    VALID_UI_KIND,
    VALID_UI_STATUS,
    UltraQAStore,
)
from .tools import load_browser_tools
from .version import sut_version as probe_sut_version

log = get_logger("ultraqa.api")

settings = get_settings()
_principal = make_principal_dependency(settings)


def admin_principal(principal: Principal = Depends(_principal)) -> Principal:
    return require_admin(principal)


async def cached_sut_version() -> str:
    """Resolve the SUT build once per process and cache it on ``app.state``.

    The crawler fetches this via ``GET /version`` once at start and stamps every
    UI-coverage node and finding with it, so a whole crawl is tied to one build.
    Probing can shell out to ``docker inspect`` / hit an HTTP endpoint, so we do
    it lazily and only once; a None probe (undeterminable build) is cached as the
    literal ``"unknown"`` so coverage rows always have a non-null version key."""
    cached: str | None = getattr(app.state, "sut_version", None)
    if cached:
        return cached
    resolved = await probe_sut_version(settings) or "unknown"
    app.state.sut_version = resolved
    return resolved


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    # Fail-closed BEFORE opening any resource: dev environment only (BR-011).
    settings.validate_safety()

    async with pg_pool(settings) as pool:
        store = await UltraQAStore.create(pool)
        llm = LLMClient.from_settings(settings)
        browser_schemas, browser_names = await load_browser_tools(settings)

        policy = GuardPolicy(
            allowlist=settings.sut_allowlist,
            destructive_routes=settings.destructive_routes,
            safe_write_routes=settings.safe_write_routes,
            critical_path_routes=settings.critical_path_routes,
        )

        async def _on_decision(d: GuardDecision) -> None:
            if not d.allowed:
                log.info("guard.proxy_blocked", reason=d.reason, host=d.host, route=d.route)

        guard = GuardProxy(policy, port=settings.guard_proxy_port, on_decision=_on_decision)
        await guard.start()

        # Custom metrics surfaced under /metrics.json custom.* (US-018).
        async def _coverage_pct() -> float:
            return (await store.coverage_stats()).coverage_pct

        app.state.metrics.register("coverage_pct", _coverage_pct)
        app.state.metrics.set_llm_usage(llm.usage)

        app.state.pool = pool
        app.state.store = store
        app.state.llm = llm
        # Process-cached SUT build token (§1c): filled lazily on first
        # /version | /coverage/ui call so we probe docker/HTTP at most once.
        app.state.sut_version = None
        app.state.policy = policy
        app.state.guard = guard
        app.state.browser_schemas = browser_schemas

        scheduler = build_scheduler(settings, store, llm, browser_schemas=browser_schemas)
        scheduler.start()
        app.state.scheduler = scheduler
        log.info(
            "api.started",
            env=settings.env,
            sut=settings.sut_base_url,
            allowlist=settings.sut_allowlist,
            browser_tools=browser_names or "none (API-only)",
            sweep_enabled=settings.sweep_enabled,
        )
        try:
            yield
        finally:
            scheduler.shutdown(wait=False)
            await guard.stop()


# create_app is an untyped agentkit factory (returns Any); pin to FastAPI so the
# route decorators below type-check under mypy --strict.
app: FastAPI = create_app(settings, title="ultraqa", lifespan=lifespan)


@app.get("/findings")
async def list_findings(
    severity: str | None = None,
    limit: int = 100,
    view: str = "signal",
    _: Principal = Depends(admin_principal),
) -> dict[str, Any]:
    """Deduped findings. Default ``view=signal`` returns only adjudicated SIGNAL —
    confirmed + needs_human (the verifier auto-closed the noise) — newest first,
    plus a ``counts`` rollup (incl. how many were auto-closed). ``view=all``
    returns everything (back-compat)."""
    limit = max(1, min(limit, 500))
    store = app.state.store
    statuses = None if view == "all" else ("confirmed", "needs_human")
    findings = await store.recent_findings(severity=severity, statuses=statuses, limit=limit)
    # Signal is actionable only: drop info-level (a confirmed info is not a bug to
    # act on) so the QA view stays warning+critical. view=all keeps everything.
    if view != "all":
        findings = [f for f in findings if f.severity in ("warning", "critical")]
    # status rollup for the "N auto-closed" collapse
    allrows = await store.recent_findings(limit=500)
    counts: dict[str, int] = {}
    for r in allrows:
        counts[r.status] = counts.get(r.status, 0) + 1
    return {
        "count": len(findings),
        "counts": counts,
        "findings": [
            {
                "id": f.id,
                "severity": f.severity,
                "check": f.check_name,
                "target": f.target,
                "title": f.title,
                "status": f.status,
                "verdict": f.verdict,
                "confidence": f.confidence,
                "rationale": f.rationale,
                "note": f.note,
                "resolved_by": f.resolved_by,
                "remediation": f.remediation,
                "spec_ref": f.spec_ref,
                "count": f.count,
                "dedup_key": f.dedup_key,
                "first_seen": f.first_seen.isoformat(),
                "last_seen": f.last_seen.isoformat(),
            }
            for f in findings
        ],
    }


class IngestBody(BaseModel):
    severity: str
    check: str
    target: str
    title: str
    signature: str | None = None
    spec_ref: str | None = None
    remediation: str | None = None
    sut_version: str | None = None


@app.post("/findings/ingest")
async def ingest_finding(
    body: IngestBody, _: Principal = Depends(admin_principal)
) -> dict[str, Any]:
    """Ingest a finding from an external runner (e.g. the local browser/UI crawler).

    Stored as a candidate (status=open); the evidence-grounded verifier triages it
    on the next sweep exactly like an API finding (dedup + auto-close noise)."""
    if body.severity not in ("info", "warning", "critical"):
        raise HTTPException(400, "severity must be info|warning|critical")
    f = await app.state.store.upsert_finding(
        severity=body.severity,
        check_name=body.check,
        target=body.target,
        title=body.title,
        signature=body.signature or f"{body.check}@{body.target}",
        spec_ref=body.spec_ref,
        remediation=body.remediation,
        sut_version=body.sut_version,
    )
    return {"ok": True, "dedup_key": f.dedup_key, "is_new": f.is_new, "count": f.count}


class ResolveBody(BaseModel):
    dedup_key: str
    status: str  # one of FEEDBACK_STATUSES
    note: str | None = None
    by: str = "agent"


@app.post("/findings/resolve")
async def resolve_finding(
    body: ResolveBody, _: Principal = Depends(admin_principal)
) -> dict[str, Any]:
    """Feedback channel: a coding-agent (or human) sets a finding's status + note.

    Lets a caller close the loop — mark a finding fixed / dismissed
    (not-a-bug) / confirmed / wontfix with a note. The status is sticky (the
    verifier won't re-surface it unless it re-appears as a regression)."""
    if body.status not in FEEDBACK_STATUSES:
        raise HTTPException(400, f"invalid status; allowed: {sorted(FEEDBACK_STATUSES)}")
    ok = await app.state.store.resolve_finding(
        body.dedup_key, status=body.status, note=body.note, by=body.by
    )
    if not ok:
        raise HTTPException(404, "finding not found")
    return {"ok": True, "dedup_key": body.dedup_key, "status": body.status}


@app.get("/coverage")
async def coverage(_: Principal = Depends(admin_principal)) -> dict[str, Any]:
    """The SUT coverage rollup: API routes (safe nodes) + the UI click ledger.

    The ``ui`` block is the version-tied UI coverage for the cached SUT build, so
    one call surfaces both the API-route and the user-scenario/route coverage."""
    stats = await app.state.store.coverage_stats()
    version = await cached_sut_version()
    ui = await app.state.store.ui_coverage_stats(version)
    return {
        "explored": stats.explored,
        "unexplored": stats.unexplored,
        "blocked": stats.blocked,
        "coverage_pct": stats.coverage_pct,
        "ui": {
            "sut_version": ui.sut_version,
            "total_expected": ui.total_expected,
            "seen": ui.seen,
            "exercised": ui.exercised,
            "passed": ui.passed,
            "failed": ui.failed,
            "blocked": ui.blocked,
            "error": ui.error,
            "coverage_pct": ui.coverage_pct,
            "by_origin": ui.by_origin,
        },
    }


class UiNode(BaseModel):
    kind: str
    path: str
    label: str | None = None
    status: str = "seen"
    clicks: int = 0
    findings: int = 0
    origin: str = "user"
    scenario: str | None = None


class UiCoverageBody(BaseModel):
    nodes: list[UiNode]
    sut_version: str | None = None


@app.post("/coverage/ui")
async def post_ui_coverage(
    body: UiCoverageBody, _: Principal = Depends(admin_principal)
) -> dict[str, Any]:
    """Batch-upsert UI ledger nodes from the browser crawler (admin-guarded).

    Every node is stamped with ``sut_version`` (resolved server-side via the
    process-cached probe when the crawler omits it) so the ledger is tied to the
    exact build. Status/kind are validated against the lifecycle enums up front —
    one bad node 400s the whole batch rather than silently dropping it. Upserts
    are monotonic (never downgrade a status); see ``upsert_ui_node``."""
    version = body.sut_version or await cached_sut_version()
    for node in body.nodes:
        if node.status not in VALID_UI_STATUS:
            raise HTTPException(
                400, f"invalid status {node.status!r}; allowed: {sorted(VALID_UI_STATUS)}"
            )
        if node.kind not in VALID_UI_KIND:
            raise HTTPException(
                400, f"invalid kind {node.kind!r}; allowed: {sorted(VALID_UI_KIND)}"
            )
    for node in body.nodes:
        await app.state.store.upsert_ui_node(
            origin=node.origin,
            kind=node.kind,
            path=node.path,
            label=node.label,
            sut_version=version,
            status=node.status,
            clicks=node.clicks,
            findings=node.findings,
        )
    return {"ok": True, "upserted": len(body.nodes), "sut_version": version}


@app.get("/coverage/ui")
async def get_ui_coverage(
    sut_version: str | None = None, _: Principal = Depends(admin_principal)
) -> dict[str, Any]:
    """UI coverage rollup for a build + the unvisited (never-reached) list.

    Defaults ``sut_version`` to the cached probe so the dashboard shows the
    current build. ``unvisited`` is the seeded surface still at ``expected`` —
    the direct answer to "what did the crawler skip on this build"."""
    version = sut_version or await cached_sut_version()
    stats = await app.state.store.ui_coverage_stats(version)
    unvisited = await app.state.store.ui_unvisited(version)
    return {
        "sut_version": stats.sut_version,
        "total_expected": stats.total_expected,
        "seen": stats.seen,
        "exercised": stats.exercised,
        "passed": stats.passed,
        "failed": stats.failed,
        "blocked": stats.blocked,
        "error": stats.error,
        "coverage_pct": stats.coverage_pct,
        "by_origin": stats.by_origin,
        "unvisited": [
            {"origin": n.origin, "kind": n.kind, "path": n.path, "label": n.label}
            for n in unvisited
        ],
    }


@app.get("/version")
async def version(_: Principal = Depends(admin_principal)) -> dict[str, Any]:
    """The cached SUT build token, so the crawler stamps one build per crawl."""
    return {"sut_version": await cached_sut_version()}


@app.post("/scan")
async def scan(_: Principal = Depends(admin_principal)) -> dict[str, Any]:
    """Run a QA sweep on demand. Admin-only. Identical to the scheduled sweep."""
    return await run_sweep(
        settings,
        app.state.store,
        app.state.llm,
        trigger="manual",
        browser_schemas=app.state.browser_schemas,
    )
