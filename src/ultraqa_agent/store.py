"""ultraQA persistence — runs, steps, findings, coverage, oracle KB (AR-3).

Runs, findings, coverage, and the specification index live in ultraQA's own Postgres DB:

- ``qa_runs``       — one row per sweep (BR-011 invariant: ``sut_env='dev'``).
- ``qa_steps``      — one row per tool action + its guard verdict (proves BR-012).
- ``findings``      — deduplicated defects (BR-015), severity enum (BR-016).
- ``coverage_nodes``— the explored/blocked/unexplored map (US-018).
- ``oracle_chunks`` — SUT spec passages for retrieval (US-021); lexical FTS/
  trigram search (WS4), embedding column kept but NULLABLE/unused.

Uses psycopg3 with ``%s`` placeholders (CR-1). The vector extension is optional.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from agentkit import get_logger
from psycopg.rows import dict_row
from psycopg_pool import AsyncConnectionPool

log = get_logger("ultraqa.store")


def _json(value: dict[str, Any] | None) -> str | None:
    return None if value is None else json.dumps(value, ensure_ascii=False)


def _chunk_text(text: str, chunk_chars: int) -> list[str]:
    """Split text into ~chunk_chars chunks on paragraph/sentence boundaries.

    Greedily packs paragraphs (blank-line separated); a single paragraph longer
    than chunk_chars is further split on sentence boundaries, then on hard char
    bounds as a last resort. Empty/whitespace text yields no chunks."""
    if chunk_chars <= 0:
        chunk_chars = 1200
    paras = [p.strip() for p in re.split(r"\n\s*\n", text) if p.strip()]
    units: list[str] = []
    for para in paras:
        if len(para) <= chunk_chars:
            units.append(para)
            continue
        # Oversized paragraph: split on sentence boundaries, then hard-split.
        sentences = re.split(r"(?<=[.!?])\s+", para)
        for sent in sentences:
            sent = sent.strip()
            if not sent:
                continue
            if len(sent) <= chunk_chars:
                units.append(sent)
            else:
                for i in range(0, len(sent), chunk_chars):
                    units.append(sent[i : i + chunk_chars])
    # Greedily pack adjacent units up to chunk_chars.
    chunks: list[str] = []
    buf = ""
    for unit in units:
        if not buf:
            buf = unit
        elif len(buf) + 2 + len(unit) <= chunk_chars:
            buf = f"{buf}\n\n{unit}"
        else:
            chunks.append(buf)
            buf = unit
    if buf:
        chunks.append(buf)
    return chunks


VALID_SEVERITY = frozenset({"info", "warning", "critical"})

_PK = "BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY"

SCHEMA = """
CREATE TABLE IF NOT EXISTS qa_runs (
    id           __PK__,
    sut_env      TEXT        NOT NULL,
    trigger      TEXT        NOT NULL DEFAULT 'scheduled',
    status       TEXT        NOT NULL DEFAULT 'running',
    steps_count  INTEGER     NOT NULL DEFAULT 0,
    llm_cost_usd NUMERIC     NOT NULL DEFAULT 0,
    coverage_pct NUMERIC,
    started_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at  TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS qa_steps (
    id             __PK__,
    run_id         BIGINT      NOT NULL REFERENCES qa_runs(id) ON DELETE CASCADE,
    tool           TEXT        NOT NULL,
    verb           TEXT,
    target         TEXT,
    safe_write     BOOLEAN     NOT NULL DEFAULT false,
    forwarded      BOOLEAN     NOT NULL DEFAULT false,
    blocked_reason TEXT,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS qa_steps_run_idx ON qa_steps (run_id);

CREATE TABLE IF NOT EXISTS findings (
    id          __PK__,
    dedup_key   TEXT        NOT NULL UNIQUE,
    severity    TEXT        NOT NULL CHECK (severity IN ('info','warning','critical')),
    check_name  TEXT        NOT NULL,
    target      TEXT        NOT NULL,
    title       TEXT        NOT NULL,
    signature   TEXT        NOT NULL,
    spec_ref    TEXT,
    repro_steps JSONB,
    remediation TEXT,
    status      TEXT        NOT NULL DEFAULT 'open',
    verdict     TEXT,
    confidence  NUMERIC,
    rationale   TEXT,
    evidence    JSONB,
    count       INTEGER     NOT NULL DEFAULT 1,
    first_seen  TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS findings_severity_idx ON findings (severity);
CREATE INDEX IF NOT EXISTS findings_last_seen_idx ON findings (last_seen DESC);

CREATE TABLE IF NOT EXISTS coverage_nodes (
    id            __PK__,
    kind          TEXT        NOT NULL,
    path          TEXT        NOT NULL,
    risk_tier     TEXT        NOT NULL DEFAULT 'safe',
    status        TEXT        NOT NULL DEFAULT 'unexplored',
    last_explored TIMESTAMPTZ,
    UNIQUE (kind, path)
);

CREATE TABLE IF NOT EXISTS episode_runs (
    id          __PK__,
    episode     TEXT        NOT NULL,
    sut_version TEXT        NOT NULL,
    run_id      BIGINT      REFERENCES qa_runs(id) ON DELETE SET NULL,
    findings    INTEGER     NOT NULL DEFAULT 0,
    last_run    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (episode, sut_version)
);

CREATE TABLE IF NOT EXISTS ui_nodes (
    id          __PK__,
    origin      TEXT        NOT NULL DEFAULT 'user',
    kind        TEXT        NOT NULL,
    path        TEXT        NOT NULL,
    label       TEXT,
    sut_version TEXT        NOT NULL DEFAULT 'unknown',
    status      TEXT        NOT NULL DEFAULT 'expected',
    clicks      INTEGER     NOT NULL DEFAULT 0,
    findings    INTEGER     NOT NULL DEFAULT 0,
    first_seen  TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (origin, kind, path, sut_version)
);
CREATE INDEX IF NOT EXISTS ui_nodes_version_idx ON ui_nodes (sut_version);
CREATE INDEX IF NOT EXISTS ui_nodes_status_idx ON ui_nodes (status);
""".replace("__PK__", _PK)

# The oracle KB is LEXICAL (WS4): full-text/trigram over `chunk`, NO embeddings
# (the LLM gateway serves no embedding model). The table therefore needs NO
# `vector` extension — it is created on any stock Postgres. (A pgvector
# `embedding` column is added best-effort below only if the extension exists, so
# a future embeddings backend can use it; it is unused by current retrieval.)
ORACLE_SCHEMA = """
CREATE TABLE IF NOT EXISTS oracle_chunks (
    id         __PK__,
    doc        TEXT        NOT NULL,
    chunk      TEXT        NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
""".replace("__PK__", _PK)

# Optional pgvector column — best-effort, never blocks the lexical table.
_ORACLE_VECTOR_MIGRATIONS = (
    "CREATE EXTENSION IF NOT EXISTS vector",
    "ALTER TABLE oracle_chunks ADD COLUMN IF NOT EXISTS embedding vector(768)",
)

# WS4 lexical retrieval indexes for the plain-text oracle. Each statement is run
# best-effort/independently in init_schema so a Postgres lacking `pg_trgm` still
# gets the full-text index (websearch_to_tsquery needs no extension). The
# trigram index needs pg_trgm; if the extension can't be created, only that
# index is skipped.
_ORACLE_LEXICAL_MIGRATIONS = (
    "CREATE EXTENSION IF NOT EXISTS pg_trgm",
    "CREATE INDEX IF NOT EXISTS oracle_chunks_trgm_idx "
    "ON oracle_chunks USING gin (chunk gin_trgm_ops)",
    "CREATE INDEX IF NOT EXISTS oracle_chunks_fts_idx "
    "ON oracle_chunks USING gin (to_tsvector('english', chunk))",
)

# Idempotent migrations for DBs created before the verifier columns existed
# (CREATE TABLE IF NOT EXISTS won't add columns to an existing table).
_MIGRATIONS = (
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS verdict TEXT",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS confidence NUMERIC",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS rationale TEXT",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS evidence JSONB",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS note TEXT",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS resolved_by TEXT",
    # Version provenance: which SUT build each defect was first/last seen in.
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS first_seen_version TEXT",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS last_seen_version TEXT",
    "ALTER TABLE qa_runs ADD COLUMN IF NOT EXISTS sut_version TEXT",
    # ui_nodes is created in SCHEMA (CREATE TABLE IF NOT EXISTS); these run every
    # init so a DB created before the version-tied UI ledger existed still gets
    # the table + its lookup indexes (idempotent).
    "CREATE TABLE IF NOT EXISTS ui_nodes ("
    " id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,"
    " origin TEXT NOT NULL DEFAULT 'user',"
    " kind TEXT NOT NULL,"
    " path TEXT NOT NULL,"
    " label TEXT,"
    " sut_version TEXT NOT NULL DEFAULT 'unknown',"
    " status TEXT NOT NULL DEFAULT 'expected',"
    " clicks INTEGER NOT NULL DEFAULT 0,"
    " findings INTEGER NOT NULL DEFAULT 0,"
    " first_seen TIMESTAMPTZ NOT NULL DEFAULT now(),"
    " last_seen TIMESTAMPTZ NOT NULL DEFAULT now(),"
    " UNIQUE (origin, kind, path, sut_version))",
    "CREATE INDEX IF NOT EXISTS ui_nodes_version_idx ON ui_nodes (sut_version)",
    "CREATE INDEX IF NOT EXISTS ui_nodes_status_idx ON ui_nodes (status)",
)

# Statuses a human / coding-agent may set via the feedback endpoint.
FEEDBACK_STATUSES = frozenset({"fixed", "dismissed", "confirmed", "needs_human", "wontfix"})


def make_finding_key(check: str, target: str, signature: str) -> str:
    """Stable dedup fingerprint: sha256(check\\x00target\\x00signature)[:32] (BR-015)."""
    digest = hashlib.sha256(f"{check}\x00{target}\x00{signature}".encode()).hexdigest()
    return digest[:32]


@dataclass
class Finding:
    id: int
    dedup_key: str
    severity: str
    check_name: str
    target: str
    title: str
    signature: str
    spec_ref: str | None
    remediation: str | None
    status: str
    count: int
    first_seen: datetime
    last_seen: datetime
    verdict: str | None = None
    confidence: float | None = None
    rationale: str | None = None
    note: str | None = None
    resolved_by: str | None = None
    first_seen_version: str | None = None
    last_seen_version: str | None = None
    is_new: bool = False


@dataclass
class CoverageStats:
    explored: int
    unexplored: int
    blocked: int

    @property
    def coverage_pct(self) -> float:
        denom = self.explored + self.unexplored
        return round(100.0 * self.explored / denom, 1) if denom else 0.0


# UI ledger status lifecycle (BR §1a). `expected < seen < exercised`; the
# terminal scenario/diagnostic states (`pass`/`fail`/`blocked`/`error`) sit ABOVE
# `exercised` so a fail/error never gets clobbered by a later exploratory `seen`/
# `exercised` post. Ranks drive the monotonic "keep the more-advanced status"
# upsert — a higher (or equal) incoming rank wins, a lower one is ignored.
UI_STATUS_RANK: dict[str, int] = {
    "expected": 0,
    "seen": 1,
    "exercised": 2,
    "blocked": 3,
    "error": 4,
    "pass": 5,
    "fail": 6,
}
VALID_UI_STATUS = frozenset(UI_STATUS_RANK)
VALID_UI_KIND = frozenset({"route", "tab", "modal", "wizard-step", "scenario", "button"})
# Statuses that count as "reached" for coverage_pct (anything past `expected`
# that represents an actually-visited screen or a run scenario).
_UI_REACHED = frozenset({"seen", "exercised", "pass", "fail"})


@dataclass
class UiNode:
    origin: str
    kind: str
    path: str
    label: str | None
    sut_version: str
    status: str
    clicks: int
    findings: int


@dataclass
class UiCoverageStats:
    sut_version: str
    total_expected: int
    seen: int
    exercised: int
    passed: int
    failed: int
    blocked: int
    error: int
    by_origin: dict[str, int]

    @property
    def coverage_pct(self) -> float:
        """Fraction of the expected frontier actually reached, as a percentage.

        Denominator is the FULL seeded surface for this version (every row,
        since every node is first POSTed as ``expected``); numerator is the rows
        that moved past ``expected`` into a reached state."""
        reached = self.seen + self.exercised + self.passed + self.failed
        return round(100.0 * reached / self.total_expected, 1) if self.total_expected else 0.0


class UltraQAStore:
    """Async repository over ultraQA's tables."""

    def __init__(self, pool: AsyncConnectionPool) -> None:
        self.pool = pool

    @classmethod
    async def create(cls, pool: AsyncConnectionPool) -> UltraQAStore:
        store = cls(pool)
        await store.init_schema()
        return store

    async def init_schema(self) -> None:
        async with self.pool.connection() as conn:
            await conn.execute(SCHEMA)
            for stmt in _MIGRATIONS:
                await conn.execute(stmt)
        log.info("store.schema_ready")
        # Lexical oracle table — needs no extension, so it always succeeds.
        async with self.pool.connection() as conn:
            await conn.execute(ORACLE_SCHEMA)
        log.info("store.oracle_schema_ready")
        # Optional pgvector column + lexical (FTS/trigram) indexes: each runs in
        # its OWN connection, best-effort, so a Postgres lacking `vector`/`pg_trgm`
        # still gets every index it CAN create (the FTS index needs no extension).
        for stmt in (*_ORACLE_VECTOR_MIGRATIONS, *_ORACLE_LEXICAL_MIGRATIONS):
            try:
                async with self.pool.connection() as conn:
                    await conn.execute(stmt)
            except Exception as exc:
                log.warning("store.oracle_index_skipped", stmt=stmt, error=str(exc))

    # --- runs --------------------------------------------------------------

    async def start_run(self, *, sut_env: str, trigger: str, sut_version: str | None = None) -> int:
        async with self.pool.connection() as conn, conn.cursor(row_factory=dict_row) as cur:
            await cur.execute(
                "INSERT INTO qa_runs (sut_env, trigger, sut_version) "
                "VALUES (%s, %s, %s) RETURNING id",
                (sut_env, trigger, sut_version),
            )
            row = await cur.fetchone()
        assert row is not None  # noqa: S101 - RETURNING always yields a row
        return int(row["id"])

    async def finish_run(
        self,
        run_id: int,
        *,
        status: str,
        steps_count: int,
        llm_cost_usd: float,
        coverage_pct: float | None,
    ) -> None:
        async with self.pool.connection() as conn:
            await conn.execute(
                """UPDATE qa_runs SET status=%s, steps_count=%s, llm_cost_usd=%s,
                       coverage_pct=%s, finished_at=now() WHERE id=%s""",
                (status, steps_count, llm_cost_usd, coverage_pct, run_id),
            )

    async def record_step(
        self,
        *,
        run_id: int,
        tool: str,
        verb: str | None,
        target: str | None,
        safe_write: bool,
        forwarded: bool,
        blocked_reason: str | None,
    ) -> None:
        async with self.pool.connection() as conn:
            await conn.execute(
                """INSERT INTO qa_steps
                       (run_id, tool, verb, target, safe_write, forwarded, blocked_reason)
                   VALUES (%s, %s, %s, %s, %s, %s, %s)""",
                (run_id, tool, verb, target, safe_write, forwarded, blocked_reason),
            )

    # --- findings ----------------------------------------------------------

    async def upsert_finding(
        self,
        *,
        severity: str,
        check_name: str,
        target: str,
        title: str,
        signature: str,
        spec_ref: str | None = None,
        remediation: str | None = None,
        sut_version: str | None = None,
    ) -> Finding:
        """Insert a new finding or bump an existing one with the same fingerprint.

        Enforces the severity enum at the Python boundary too (BR-016), so a bad
        value is rejected before it reaches the DB CHECK. ``sut_version`` tags the
        SUT build the defect was seen in: kept as first_seen_version on insert and
        refreshed into last_seen_version on every re-sighting.
        """
        if severity not in VALID_SEVERITY:
            raise ValueError(f"invalid severity {severity!r} (BR-016: {sorted(VALID_SEVERITY)})")
        dedup_key = make_finding_key(check_name, target, signature)
        async with self.pool.connection() as conn, conn.cursor(row_factory=dict_row) as cur:
            await cur.execute("SELECT id FROM findings WHERE dedup_key=%s", (dedup_key,))
            prev = await cur.fetchone()
            await cur.execute(
                """
                INSERT INTO findings
                    (dedup_key, severity, check_name, target, title, signature,
                     spec_ref, remediation, first_seen_version, last_seen_version)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (dedup_key) DO UPDATE SET
                    count = findings.count + 1,
                    last_seen = now(),
                    severity = EXCLUDED.severity,
                    title = EXCLUDED.title,
                    remediation = COALESCE(EXCLUDED.remediation, findings.remediation),
                    last_seen_version = COALESCE(EXCLUDED.last_seen_version,
                                                 findings.last_seen_version),
                    status = CASE WHEN findings.status = 'fixed'
                                  THEN 'open' ELSE findings.status END,
                    -- a re-found regression (was fixed) is re-verified from scratch
                    verdict = CASE WHEN findings.status = 'fixed'
                                   THEN NULL ELSE findings.verdict END
                RETURNING *
                """,
                (
                    dedup_key,
                    severity,
                    check_name,
                    target,
                    title,
                    signature,
                    spec_ref,
                    remediation,
                    sut_version,
                    sut_version,
                ),
            )
            row = await cur.fetchone()
        assert row is not None  # noqa: S101
        return _finding_from_row(row, is_new=prev is None)

    async def unverified(self, *, limit: int = 200) -> list[Finding]:
        """Open findings not yet adjudicated (verdict IS NULL) — the verifier's queue."""
        async with self.pool.connection() as conn, conn.cursor(row_factory=dict_row) as cur:
            await cur.execute(
                "SELECT * FROM findings WHERE status='open' AND verdict IS NULL "
                "ORDER BY last_seen DESC LIMIT %s",
                (limit,),
            )
            rows = await cur.fetchall()
        return [_finding_from_row(r, is_new=False) for r in rows]

    async def update_verdict(
        self,
        dedup_key: str,
        *,
        verdict: str,
        confidence: float,
        rationale: str,
        evidence: dict[str, Any] | None,
        status: str,
    ) -> None:
        """Persist the verifier's adjudication + the auto-decided status."""
        async with self.pool.connection() as conn:
            await conn.execute(
                """UPDATE findings SET verdict=%s, confidence=%s, rationale=%s,
                       evidence=%s::jsonb, status=%s WHERE dedup_key=%s""",
                (verdict, confidence, rationale, _json(evidence), status, dedup_key),
            )

    async def resolve_finding(
        self, dedup_key: str, *, status: str, note: str | None, by: str
    ) -> bool:
        """Feedback channel: a human / coding-agent sets a finding's status + note.

        Returns False if the dedup_key isn't found. A status set here is sticky —
        the verifier only re-adjudicates status='open' rows, so a resolved
        finding is not re-surfaced unless it is re-found as a regression."""
        async with self.pool.connection() as conn, conn.cursor(row_factory=dict_row) as cur:
            await cur.execute(
                """UPDATE findings SET status=%s, note=%s, resolved_by=%s
                       WHERE dedup_key=%s RETURNING id""",
                (status, note, by, dedup_key),
            )
            return (await cur.fetchone()) is not None

    async def recent_findings(
        self,
        *,
        severity: str | None = None,
        statuses: tuple[str, ...] | None = None,
        limit: int = 100,
    ) -> list[Finding]:
        where: list[str] = []
        params: list[object] = []
        if severity:
            where.append("severity = %s")
            params.append(severity)
        if statuses:
            where.append("status = ANY(%s)")
            params.append(list(statuses))
        clause = ("WHERE " + " AND ".join(where)) if where else ""
        params.append(limit)
        async with self.pool.connection() as conn, conn.cursor(row_factory=dict_row) as cur:
            await cur.execute(
                f"SELECT * FROM findings {clause} ORDER BY last_seen DESC LIMIT %s",  # noqa: S608 - clauses are fixed literals, values bound
                tuple(params),
            )
            rows = await cur.fetchall()
        return [_finding_from_row(r, is_new=False) for r in rows]

    # --- coverage ----------------------------------------------------------

    async def upsert_coverage(self, *, kind: str, path: str, risk_tier: str, status: str) -> None:
        explored_ts = "now()" if status == "explored" else "NULL"
        async with self.pool.connection() as conn:
            await conn.execute(
                f"""
                INSERT INTO coverage_nodes (kind, path, risk_tier, status, last_explored)
                VALUES (%s, %s, %s, %s, {explored_ts})
                ON CONFLICT (kind, path) DO UPDATE SET
                    status = EXCLUDED.status,
                    risk_tier = EXCLUDED.risk_tier,
                    last_explored = CASE WHEN EXCLUDED.status='explored'
                                         THEN now() ELSE coverage_nodes.last_explored END
                """,  # noqa: S608 - explored_ts is a fixed literal, not user input
                (kind, path, risk_tier, status),
            )

    async def coverage_stats(self) -> CoverageStats:
        async with self.pool.connection() as conn, conn.cursor(row_factory=dict_row) as cur:
            await cur.execute(
                """SELECT
                     count(*) FILTER (WHERE status='explored')   AS explored,
                     count(*) FILTER (WHERE status='unexplored') AS unexplored,
                     count(*) FILTER (WHERE status='blocked')    AS blocked
                   FROM coverage_nodes WHERE risk_tier='safe'"""
            )
            row = await cur.fetchone()
        if row is None:
            return CoverageStats(0, 0, 0)
        return CoverageStats(int(row["explored"]), int(row["unexplored"]), int(row["blocked"]))

    # --- UI coverage ledger (version-tied click map, §1a) ------------------

    async def upsert_ui_node(
        self,
        *,
        origin: str = "user",
        kind: str,
        path: str,
        label: str | None,
        sut_version: str,
        status: str,
        clicks: int = 0,
        findings: int = 0,
    ) -> None:
        """Insert or monotonically advance a version-tied UI ledger node.

        On conflict (same origin/kind/path/sut_version): keep the MORE-advanced
        status (per UI_STATUS_RANK — never downgrade; a scenario ``fail``/an
        ``error`` therefore wins over a later ``exercised``), accumulate
        ``clicks``/``findings`` by the posted delta, refresh ``last_seen`` and
        keep the earliest ``first_seen``. ``label`` is filled in if it was NULL.

        Status/kind are validated at the Python boundary so a bad enum never
        reaches the DB (the API layer maps the ValueError to a 400)."""
        if status not in VALID_UI_STATUS:
            raise ValueError(f"invalid ui status {status!r} (allowed: {sorted(VALID_UI_STATUS)})")
        if kind not in VALID_UI_KIND:
            raise ValueError(f"invalid ui kind {kind!r} (allowed: {sorted(VALID_UI_KIND)})")
        rank = UI_STATUS_RANK[status]
        # Map the STORED status to its rank inline (no rank column on the table):
        # the incoming status wins only when its rank >= the stored row's rank,
        # giving the monotonic "keep the more-advanced status" guarantee.
        rank_case = (
            "CASE ui_nodes.status "
            + " ".join(f"WHEN '{s}' THEN {r}" for s, r in UI_STATUS_RANK.items())
            + " ELSE 0 END"
        )
        async with self.pool.connection() as conn:
            await conn.execute(
                f"""
                INSERT INTO ui_nodes
                    (origin, kind, path, label, sut_version, status, clicks, findings)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (origin, kind, path, sut_version) DO UPDATE SET
                    status = CASE WHEN %s >= ({rank_case}) THEN EXCLUDED.status
                                  ELSE ui_nodes.status END,
                    clicks = ui_nodes.clicks + EXCLUDED.clicks,
                    findings = ui_nodes.findings + EXCLUDED.findings,
                    label = COALESCE(ui_nodes.label, EXCLUDED.label),
                    last_seen = now()
                """,  # noqa: S608 - rank_case built from fixed enum literals, values bound
                (origin, kind, path, label, sut_version, status, clicks, findings, rank),
            )

    async def ui_coverage_stats(self, sut_version: str) -> UiCoverageStats:
        """Per-version rollup: counts by status + reached-fraction coverage_pct."""
        async with self.pool.connection() as conn, conn.cursor(row_factory=dict_row) as cur:
            await cur.execute(
                """SELECT
                     count(*)                                      AS total_expected,
                     count(*) FILTER (WHERE status='seen')         AS seen,
                     count(*) FILTER (WHERE status='exercised')    AS exercised,
                     count(*) FILTER (WHERE status='pass')         AS passed,
                     count(*) FILTER (WHERE status='fail')         AS failed,
                     count(*) FILTER (WHERE status='blocked')      AS blocked,
                     count(*) FILTER (WHERE status='error')        AS error
                   FROM ui_nodes WHERE sut_version=%s""",
                (sut_version,),
            )
            row = await cur.fetchone()
            await cur.execute(
                "SELECT origin, count(*) AS n FROM ui_nodes WHERE sut_version=%s GROUP BY origin",
                (sut_version,),
            )
            origin_rows = await cur.fetchall()
        by_origin = {str(r["origin"]): int(r["n"]) for r in origin_rows}
        if row is None:
            return UiCoverageStats(sut_version, 0, 0, 0, 0, 0, 0, 0, by_origin)
        return UiCoverageStats(
            sut_version=sut_version,
            total_expected=int(row["total_expected"]),
            seen=int(row["seen"]),
            exercised=int(row["exercised"]),
            passed=int(row["passed"]),
            failed=int(row["failed"]),
            blocked=int(row["blocked"]),
            error=int(row["error"]),
            by_origin=by_origin,
        )

    async def ui_unvisited(self, sut_version: str) -> list[UiNode]:
        """The "never reached" set: rows still at status ``expected`` for a version.

        This is the direct answer to "what did the crawler NOT click on this
        build" — every seeded node that no visit/scenario ever upgraded."""
        async with self.pool.connection() as conn, conn.cursor(row_factory=dict_row) as cur:
            await cur.execute(
                "SELECT origin, kind, path, label, sut_version, status, clicks, findings "
                "FROM ui_nodes WHERE sut_version=%s AND status='expected' "
                "ORDER BY origin, kind, path",
                (sut_version,),
            )
            rows = await cur.fetchall()
        return [_ui_node_from_row(r) for r in rows]

    # --- episode/version bookkeeping (skip already-tested builds) ----------

    async def done_episodes(self, sut_version: str) -> set[str]:
        """Episodes already run against this EXACT SUT version (the skip set).

        Re-running the identical container only re-finds the same bugs, so the
        scheduler skips any episode in this set — saving LLM budget and avoiding
        duplicate findings. Empty for an unseen version (→ everything runs)."""
        async with self.pool.connection() as conn, conn.cursor() as cur:
            await cur.execute(
                "SELECT episode FROM episode_runs WHERE sut_version=%s", (sut_version,)
            )
            rows = await cur.fetchall()
        return {str(r[0]) for r in rows}

    async def mark_episode(
        self, *, episode: str, sut_version: str, run_id: int, findings: int
    ) -> None:
        """Record that ``episode`` has now run against ``sut_version`` (idempotent)."""
        async with self.pool.connection() as conn:
            await conn.execute(
                """INSERT INTO episode_runs (episode, sut_version, run_id, findings)
                   VALUES (%s, %s, %s, %s)
                   ON CONFLICT (episode, sut_version) DO UPDATE SET
                       run_id = EXCLUDED.run_id,
                       findings = EXCLUDED.findings,
                       last_run = now()""",
                (episode, sut_version, run_id, findings),
            )

    # --- oracle (lexical spec KB, WS4) -------------------------------------

    async def ingest_spec_text(self, *, doc: str, text: str, chunk_chars: int = 1200) -> int:
        """Ingest a plain-text/markdown spec into oracle_chunks (NO embedding).

        Splits ``text`` into ~``chunk_chars`` chunks on paragraph/sentence
        boundaries, then atomically replaces this ``doc``'s existing rows.
        Idempotent per doc: re-ingesting the same doc replaces, never
        duplicates. Returns the number of rows inserted (0 if text is empty)."""
        chunks = _chunk_text(text, chunk_chars)
        async with self.pool.connection() as conn:
            await conn.execute("DELETE FROM oracle_chunks WHERE doc=%s", (doc,))
            for chunk in chunks:
                await conn.execute(
                    "INSERT INTO oracle_chunks (doc, chunk) VALUES (%s, %s)",
                    (doc, chunk),
                )
        return len(chunks)

    async def lexical_spec_search(
        self, query: str, *, k: int = 4, mode: str = "websearch"
    ) -> list[str]:
        """Retrieve spec passages by lexical relevance — no embeddings.

        ``mode='websearch'`` uses Postgres full-text ranking
        (websearch_to_tsquery); ``mode='trigram'`` uses pg_trgm similarity().
        Returns [] on any error (table absent, extension missing, empty query)
        so it never raises into the ReAct loop."""
        if not query.strip():
            return []
        try:
            async with self.pool.connection() as conn, conn.cursor() as cur:
                if mode == "trigram":
                    await cur.execute(
                        "SELECT chunk FROM oracle_chunks "
                        "WHERE similarity(chunk, %s) > 0.1 "
                        "ORDER BY similarity(chunk, %s) DESC LIMIT %s",
                        (query, query, k),
                    )
                else:
                    await cur.execute(
                        "SELECT chunk FROM oracle_chunks "
                        "WHERE to_tsvector('english', chunk) "
                        "@@ websearch_to_tsquery('english', %s) "
                        "ORDER BY ts_rank(to_tsvector('english', chunk), "
                        "websearch_to_tsquery('english', %s)) DESC LIMIT %s",
                        (query, query, k),
                    )
                rows = await cur.fetchall()
            return [str(r[0]) for r in rows]
        except Exception as exc:
            log.warning("store.lexical_spec_search_failed", mode=mode, error=str(exc))
            return []


def _ui_node_from_row(row: dict[str, Any]) -> UiNode:
    return UiNode(
        origin=str(row["origin"]),
        kind=str(row["kind"]),
        path=str(row["path"]),
        label=row["label"],
        sut_version=str(row["sut_version"]),
        status=str(row["status"]),
        clicks=int(row["clicks"]),
        findings=int(row["findings"]),
    )


def _finding_from_row(row: dict[str, Any], *, is_new: bool) -> Finding:
    return Finding(
        id=int(row["id"]),
        dedup_key=str(row["dedup_key"]),
        severity=str(row["severity"]),
        check_name=str(row["check_name"]),
        target=str(row["target"]),
        title=str(row["title"]),
        signature=str(row["signature"]),
        spec_ref=row["spec_ref"],
        remediation=row["remediation"],
        status=str(row["status"]),
        count=int(row["count"]),
        first_seen=row["first_seen"],
        last_seen=row["last_seen"],
        verdict=row.get("verdict"),
        confidence=float(row["confidence"]) if row.get("confidence") is not None else None,
        rationale=row.get("rationale"),
        note=row.get("note"),
        resolved_by=row.get("resolved_by"),
        first_seen_version=row.get("first_seen_version"),
        last_seen_version=row.get("last_seen_version"),
        is_new=is_new,
    )
