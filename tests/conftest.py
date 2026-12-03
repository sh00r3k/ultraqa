"""Shared test fakes: an in-memory UltraQAStore with the same dedup + severity
semantics as the real Postgres store, so findings/coverage logic is testable
without a live DB."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime

from ultraqa_agent.store import VALID_SEVERITY, CoverageStats, Finding, make_finding_key


@dataclass
class _Step:
    tool: str
    verb: str | None
    target: str | None
    safe_write: bool
    forwarded: bool
    blocked_reason: str | None


class FakeUltraQAStore:
    """In-memory stand-in for UltraQAStore mirroring the ON CONFLICT upsert."""

    def __init__(self) -> None:
        self._findings: dict[str, Finding] = {}
        self._coverage: dict[tuple[str, str], tuple[str, str]] = {}  # (kind,path)->(risk,status)
        self.steps: list[_Step] = []
        self._next_id = 1
        self.now = datetime.now(UTC)
        self.runs: dict[int, dict[str, object]] = {}

    async def init_schema(self) -> None:  # pragma: no cover - no-op
        pass

    async def start_run(self, *, sut_env: str, trigger: str, sut_version: str | None = None) -> int:
        rid = self._next_id
        self._next_id += 1
        self.runs[rid] = {
            "sut_env": sut_env,
            "trigger": trigger,
            "status": "running",
            "sut_version": sut_version,
        }
        return rid

    async def finish_run(self, run_id: int, **kwargs: object) -> None:
        self.runs[run_id].update(kwargs)

    async def record_step(self, *, run_id: int, **kw: object) -> None:
        self.steps.append(_Step(**kw))  # type: ignore[arg-type]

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
        if severity not in VALID_SEVERITY:
            raise ValueError(f"invalid severity {severity!r} (BR-016)")
        key = make_finding_key(check_name, target, signature)
        existing = self._findings.get(key)
        if existing is None:
            f = Finding(
                id=self._next_id,
                dedup_key=key,
                severity=severity,
                check_name=check_name,
                target=target,
                title=title,
                signature=signature,
                spec_ref=spec_ref,
                remediation=remediation,
                status="open",
                count=1,
                first_seen=self.now,
                last_seen=self.now,
                is_new=True,
            )
            self._next_id += 1
            self._findings[key] = f
            return f
        existing.count += 1
        existing.last_seen = self.now
        existing.severity = severity
        existing.is_new = False
        return existing

    async def recent_findings(
        self, *, severity: str | None = None, limit: int = 100
    ) -> list[Finding]:
        rows = list(self._findings.values())
        if severity:
            rows = [f for f in rows if f.severity == severity]
        return rows[:limit]

    async def upsert_coverage(self, *, kind: str, path: str, risk_tier: str, status: str) -> None:
        self._coverage[(kind, path)] = (risk_tier, status)

    async def coverage_stats(self) -> CoverageStats:
        safe = [v for v in self._coverage.values() if v[0] == "safe"]
        return CoverageStats(
            explored=sum(1 for _, s in safe if s == "explored"),
            unexplored=sum(1 for _, s in safe if s == "unexplored"),
            blocked=sum(1 for _, s in safe if s == "blocked"),
        )
