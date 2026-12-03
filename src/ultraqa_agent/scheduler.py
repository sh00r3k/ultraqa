"""APScheduler wiring + the sweep coroutine (US-019).

``run_sweep`` is the unit both the scheduled job and the manual ``POST /scan``
call, so on-demand and scheduled behavior are identical. One sweep = one bounded
ReAct episode against the SUT, then: persist the run, refresh coverage, and
publish one alert per NEW critical finding (BR-009 dedup — first sighting only).
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import httpx
from agentkit import Alert, LLMClient, get_logger, publish_alert
from apscheduler.schedulers.asyncio import AsyncIOScheduler

from . import catalog
from .auth import AuthError, obtain_partner_session, obtain_session
from .graph import run_episode
from .guard import GuardPolicy
from .settings import Settings, get_settings
from .store import UltraQAStore
from .tools import TOOL_SCHEMAS, HttpCaller, SpecLookup, ToolContext
from .verifier import run_verification
from .version import sut_version as probe_sut_version

log = get_logger("ultraqa.scheduler")

# Single-flight guard: at most ONE sweep runs at a time across both the
# scheduled APScheduler job (max_instances=1 covers only itself) and a manual
# POST /scan (which calls run_sweep directly, bypassing the scheduler). Safe in
# the single-event-loop app: Lock.acquire() does not yield when free, so the
# `if locked: return; async with lock:` check-then-acquire cannot interleave.
_sweep_lock: asyncio.Lock = asyncio.Lock()

_DEFAULT_TASK = (
    "Exercise the SUT's safe read surface as a logged-in user and verify it "
    "against the spec. Start from GET /user/me, /user/profile, /billing/transactions, "
    "/referral/info, /inventory, /promo/tariff-discounts. For each, check the response "
    "is well-formed and matches the spec (spec_lookup); report any 4xx/5xx, malformed "
    "payload, or spec divergence with report_finding. Do not attempt mutations. "
    "Call finish when these are covered."
)


def make_spec_lookup(store: UltraQAStore, llm: LLMClient, *, k: int = 4) -> SpecLookup:
    """Retrieve oracle passages by Postgres lexical search (WS4); [] on failure.

    No embeddings: the dev LLM gateway has no embeddings model, so the old
    pgvector path always degraded to []. This uses full-text (websearch) or
    trigram ranking over oracle_chunks instead, selected by
    settings.oracle_lexical_mode. ``llm`` is kept for signature compatibility
    but is unused (embed_texts is never called)."""

    async def _lookup(query: str) -> list[str]:
        return await store.lexical_spec_search(query, k=k, mode=get_settings().oracle_lexical_mode)

    return _lookup


_SPEC_SUFFIXES = (".md", ".txt")


async def ingest_spec_files(store: UltraQAStore, settings: Settings) -> int:
    """Ingest every .md/.txt under settings.oracle_spec_path into oracle_chunks.

    Idempotent (ingest_spec_text replaces per doc) and safe to call on every
    startup/sweep. ``doc`` is the path relative to oracle_spec_path. Returns the
    total rows inserted; 0 (and no-op) when oracle_spec_path is unset or absent.
    Never raises — a bad file just warns and is skipped."""
    spec_path = settings.oracle_spec_path
    if not spec_path:
        return 0
    docs = await asyncio.to_thread(_scan_spec_files, spec_path)
    if docs is None:
        log.warning("spec_ingest.path_missing", path=spec_path)
        return 0
    total = 0
    for doc, text in docs:
        try:
            total += await store.ingest_spec_text(doc=doc, text=text)
        except Exception as exc:
            log.warning("spec_ingest.file_failed", file=doc, error=str(exc))
    log.info("spec_ingest.done", path=spec_path, files=len(docs), rows=total)
    return total


def _scan_spec_files(spec_path: str) -> list[tuple[str, str]] | None:
    """Synchronously discover + read spec files (run via asyncio.to_thread).

    Returns a list of (doc, text) pairs, or None when the path does not exist.
    ``doc`` is the path relative to the root (or the bare name for a single
    file). Unreadable files are skipped silently here and surfaced as 0 rows."""
    root = Path(spec_path)
    if not root.exists():
        return None
    if root.is_file():
        files = [root]
    else:
        files = sorted(
            p for p in root.rglob("*") if p.is_file() and p.suffix.lower() in _SPEC_SUFFIXES
        )
    docs: list[tuple[str, str]] = []
    for path in files:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            log.warning("spec_ingest.read_failed", file=str(path), error=str(exc))
            continue
        doc = path.name if root.is_file() else str(path.relative_to(root))
        docs.append((doc, text))
    return docs


def _make_http(timeout: float) -> HttpCaller:
    async def _call(method: str, url: str, headers: dict[str, str], body: bytes) -> tuple[int, str]:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
            resp = await client.request(method, url, headers=headers, content=body or None)
            return resp.status_code, resp.text

    return _call


async def run_sweep(
    settings: Settings,
    store: UltraQAStore,
    llm: LLMClient,
    *,
    trigger: str = "scheduled",
    browser_schemas: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Run one QA sweep: authenticate, then exercise each domain read-only.

    Mints a non-admin USER session (Telegram Mini App auth), seeds the coverage
    map from the safe-read catalog, and runs one bounded ReAct episode per domain
    sharing that session. Findings/coverage persist; new criticals alert once.

    Single-flight: if a sweep is already in progress (scheduled or manual), this
    returns a no-op ``status="skipped"`` WITHOUT starting a run, so a manual
    /scan can never run concurrently with a scheduled sweep.
    """
    if _sweep_lock.locked():
        log.info("sweep.skipped", reason="sweep_in_progress", trigger=trigger)
        return {"status": "skipped", "reason": "sweep_in_progress", "run_id": None}
    async with _sweep_lock:
        return await _run_sweep_locked(
            settings, store, llm, trigger=trigger, browser_schemas=browser_schemas
        )


async def _run_sweep_locked(
    settings: Settings,
    store: UltraQAStore,
    llm: LLMClient,
    *,
    trigger: str = "scheduled",
    browser_schemas: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """The actual sweep body, run while holding ``_sweep_lock`` (see run_sweep)."""
    policy = GuardPolicy(
        allowlist=settings.sut_allowlist,
        destructive_routes=settings.destructive_routes,
        safe_write_routes=settings.safe_write_routes,
        critical_path_routes=settings.critical_path_routes,
    )
    # Resolve the SUT build version first (read-only, best-effort) so the run and
    # every finding are tagged with it, and already-tested episodes can be skipped.
    version = await probe_sut_version(settings)
    run_id = await store.start_run(sut_env=settings.env, trigger=trigger, sut_version=version)

    # Authenticated session bootstrap (fail-closed on a non-USER role, BR-013).
    try:
        session = await obtain_session(settings)
    except AuthError as exc:
        log.error("sweep.auth_refused", error=str(exc))
        await store.finish_run(
            run_id, status="aborted", steps_count=0, llm_cost_usd=0.0, coverage_pct=None
        )
        return {"run_id": run_id, "status": "aborted", "reason": "auth_refused"}

    # Seed the coverage map (all safe-read routes start unexplored).
    for kind, path, tier in catalog.coverage_seeds():
        await store.upsert_coverage(kind=kind, path=path, risk_tier=tier, status="unexplored")

    # Refresh the lexical oracle KB from disk (WS4, idempotent per doc; no-op
    # when ORACLE_SPEC_PATH is unset). Best-effort — never aborts the sweep.
    try:
        await ingest_spec_files(store, settings)
    except Exception as exc:
        log.warning("sweep.spec_ingest_failed", error=str(exc))

    tool_schemas = TOOL_SCHEMAS + (browser_schemas or [])
    http = _make_http(settings.probe_timeout_seconds)
    spec_lookup = make_spec_lookup(store, llm)
    browser_names = [t["function"]["name"] for t in (browser_schemas or [])]

    cost_start = llm.usage.cost_usd
    total_steps = 0
    total_findings = 0
    new_criticals: list[dict[str, str]] = []
    skipped: list[str] = []
    status = "done"

    # Episodes already tested against THIS exact build are skipped (token saving):
    # re-running the identical container only re-finds the same bugs. Disabled
    # (empty set) when the version is unknown — never skip on uncertainty.
    skip_on = bool(version) and getattr(settings, "skip_tested_episodes", True)
    done_eps: set[str] = await store.done_episodes(version) if skip_on and version else set()

    def _skip(episode: str) -> bool:
        return skip_on and episode in done_eps

    def _make_ctx(session_token: str | None = None) -> ToolContext:
        return ToolContext(
            settings=settings,
            store=store,
            policy=policy,
            run_id=run_id,
            http=http,
            spec_lookup=spec_lookup,
            session_token=session_token if session_token is not None else session,
            browser_tools=browser_names,
            sut_version=version,
        )

    async def _run_episode_gated(
        episode: str, *, task: str, max_steps: int, session_token: str | None = None
    ) -> None:
        """Run one trailing episode unless skipped/cost-capped; record + tag it.

        ``session_token`` overrides the default USER session for episodes that need
        a different identity (e.g. the partner cabinet uses a partner JWT)."""
        nonlocal total_steps, total_findings
        if _skip(episode):
            skipped.append(episode)
            return
        if (llm.usage.cost_usd - cost_start) >= settings.run_max_cost_usd:
            return
        ctx = _make_ctx(session_token)
        result = await run_episode(
            llm,
            ctx,
            task=task,
            tool_schemas=tool_schemas,
            max_steps=max_steps,
            run_max_cost_usd=settings.run_max_cost_usd - (llm.usage.cost_usd - cost_start),
        )
        total_steps += result.steps
        total_findings += result.findings
        new_criticals.extend(ctx.new_criticals)
        if version:
            await store.mark_episode(
                episode=episode, sut_version=version, run_id=run_id, findings=result.findings
            )

    for domain in catalog.DOMAINS:
        ep = f"domain:{domain}"
        if _skip(ep):
            # Already covered at this version — keep coverage truthful (cheap SQL),
            # spend zero LLM budget.
            for path in catalog.DOMAINS[domain]:
                await store.upsert_coverage(
                    kind="route", path=path, risk_tier="safe", status="explored"
                )
            skipped.append(ep)
            continue
        remaining = settings.run_max_cost_usd - (llm.usage.cost_usd - cost_start)
        if remaining <= 0.01:
            status = "aborted"  # sweep cost cap reached (BR-014)
            log.warning("sweep.cost_cap", domain=domain)
            break
        ctx = _make_ctx()
        # Per-domain step budget: enough for its routes + assertions, capped.
        steps_cap = min(settings.max_steps, len(catalog.DOMAINS[domain]) * 2 + 6)
        result = await run_episode(
            llm,
            ctx,
            task=catalog.domain_task(domain),
            tool_schemas=tool_schemas,
            max_steps=steps_cap,
            run_max_cost_usd=remaining,
        )
        total_steps += result.steps
        total_findings += result.findings
        new_criticals.extend(ctx.new_criticals)
        # Mark this domain's routes explored (coverage-driven, US-018).
        for path in catalog.DOMAINS[domain]:
            await store.upsert_coverage(
                kind="route", path=path, risk_tier="safe", status="explored"
            )
        if version:
            await store.mark_episode(
                episode=ep, sut_version=version, run_id=run_id, findings=result.findings
            )

    # Optional vetted safe-write flow — only when explicitly enabled via
    # SAFE_WRITE_ROUTES (the guard still gates the actual request).
    if settings.safe_write_routes:
        await _run_episode_gated(
            "safe_write", task=catalog.SAFE_WRITE_TASK, max_steps=min(settings.max_steps, 8)
        )

    # Critical money/subscription paths — only on a mock-enabled environment (the
    # guard allows these writes solely because CRITICAL_PATH_ROUTES is set).
    if settings.critical_path_routes:
        await _run_episode_gated(
            "critical_path", task=catalog.CRITICAL_PATH_TASK, max_steps=settings.max_steps
        )

    # IDOR / authz episode (WS2a) — read-only GETs of foreign-owned resource ids
    # as the seeded non-admin USER. Runs ONLY when probe ids are configured so it
    # never fabricates ids; a 200-with-foreign-data => critical finding.
    if settings.idor_probe_ids:
        await _run_episode_gated(
            "idor",
            task=catalog.build_idor_task(settings.idor_probe_ids),
            max_steps=min(settings.max_steps, len(settings.idor_probe_ids) * 2 + 6),
        )

    # Concurrency / double-spend episode (WS2b) — fires N concurrent identical
    # mutations and asserts the credit/expiry applied EXACTLY once. Gated like
    # CRITICAL_PATH_TASK: requires concurrency_enabled AND critical_path_routes
    # (mock-backed environment) so it can never trigger real charges.
    if settings.concurrency_enabled and settings.critical_path_routes:
        await _run_episode_gated(
            "concurrency",
            task=catalog.build_concurrency_task(settings.concurrency_fanout),
            max_steps=settings.max_steps,
        )

    # Wizard / branded-apps health (USER token) — asserts GET /apps/downloads +
    # GET /vpn/setup/:id are healthy (the data the in-app SetupWizard needs to
    # connect a user via the branded clients). Read-only; uses the USER session.
    if getattr(settings, "wizard_enabled", False):
        await _run_episode_gated(
            "wizard", task=catalog.WIZARD_TASK, max_steps=min(settings.max_steps, 14)
        )

    # Partner cabinet (PARTNER JWT) — the new partner program lives behind
    # PartnerJwtGuard (a USER token is rejected 403), so it is exercised with a
    # dedicated partner session minted from seeded approved-partner creds. Two
    # episodes share that token: cabinet reads + a BOLA/IDOR probe with foreign
    # ids. Both gated on creds (+ probe ids for the IDOR one) so they no-op when
    # unconfigured. Version-skippable like every other episode.
    if (
        settings.sut_partner_email
        and settings.sut_partner_password
        and not (_skip("partner") and _skip("partner_idor"))
    ):
        partner_token: str | None = None
        try:
            partner_token = await obtain_partner_session(settings)
        except AuthError as exc:
            log.error("sweep.partner_auth_refused", error=str(exc))
        if partner_token:
            await _run_episode_gated(
                "partner",
                task=catalog.build_partner_read_task(settings.partner_read_routes),
                max_steps=min(settings.max_steps, len(settings.partner_read_routes) * 2 + 6),
                session_token=partner_token,
            )
            if settings.partner_idor_probe_ids:
                await _run_episode_gated(
                    "partner_idor",
                    task=catalog.build_partner_idor_task(settings.partner_idor_probe_ids),
                    max_steps=min(settings.max_steps, len(settings.partner_idor_probe_ids) * 3 + 6),
                    session_token=partner_token,
                )

    # Evidence-grounded verification/triage: adjudicate this sweep's candidate
    # findings, auto-close non-bugs, surface only confirmed/needs_human. This is
    # what kills the noise — the finder never self-certifies what reaches a human.
    verif: dict[str, Any] = {"counts": {}, "alerts": []}
    if settings.verify_enabled:
        verif = await run_verification(llm, store, settings)

    run_cost = round(llm.usage.cost_usd - cost_start, 6)
    coverage = await store.coverage_stats()
    await store.finish_run(
        run_id,
        status=status,
        steps_count=total_steps,
        llm_cost_usd=run_cost,
        coverage_pct=coverage.coverage_pct,
    )

    # Alert once per CONFIRMED, human-relevant finding (not raw candidates).
    alerted = 0
    for a in verif["alerts"]:
        try:
            await publish_alert(
                settings.rabbitmq_url,
                Alert(
                    agent=settings.agent_name,
                    severity=a["severity"],
                    title=f"ultraQA: {a['title']}",
                    body=f"target: {a['target']}",
                    dedup_key=a["dedup_key"],
                    meta={"run_id": run_id, "target": a["target"]},
                ),
            )
            alerted += 1
        except Exception as exc:
            log.error("sweep.alert_failed", error=str(exc))

    log.info(
        "sweep.done",
        run_id=run_id,
        status=status,
        authed=session is not None,
        sut_version=version,
        domains=len(catalog.DOMAINS),
        steps=total_steps,
        findings=total_findings,
        skipped=len(skipped),
        verdicts=verif["counts"],
        cost_usd=run_cost,
        alerted=alerted,
        coverage_pct=coverage.coverage_pct,
    )
    return {
        "run_id": run_id,
        "status": status,
        "authed": session is not None,
        "sut_version": version,
        "steps": total_steps,
        "findings": total_findings,
        "skipped": skipped,
        "verdicts": verif["counts"],
        "alerted": alerted,
        "coverage_pct": coverage.coverage_pct,
        "llm_cost_usd": run_cost,
    }


def build_scheduler(
    settings: Settings,
    store: UltraQAStore,
    llm: LLMClient,
    *,
    browser_schemas: list[dict[str, Any]] | None = None,
) -> AsyncIOScheduler:
    """Create (but do not start) the APScheduler with the explore-sweep job."""
    scheduler = AsyncIOScheduler()
    if settings.sweep_enabled:
        scheduler.add_job(
            run_sweep,
            trigger="interval",
            seconds=settings.poll_interval_seconds,
            args=[settings, store, llm],
            kwargs={"trigger": "scheduled", "browser_schemas": browser_schemas},
            id="explore_sweep",
            max_instances=1,
            coalesce=True,
            replace_existing=True,
        )
    return scheduler
