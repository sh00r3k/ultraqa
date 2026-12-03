"""@spec §1a/§1b — the persisted, version-tied UI coverage ledger.

No live Postgres in the unit suite, so (exactly like ``tests/conftest`` mirrors
the findings ON CONFLICT) a ``FakeUiStore`` reproduces the real
``upsert_ui_node`` monotonic-rank semantics and the ``ui_coverage_stats`` /
``ui_unvisited`` rollups. The endpoint tests then drive the REAL FastAPI
handlers (imported from ``ultraqa_agent.api``) with that fake bound to
``app.state``, so the request/response contract is exercised end to end while
the DB layer is faked — the same split the rest of the suite uses.

The ``UI_STATUS_RANK`` table, ``UiCoverageStats`` dataclass and the validation
enums under test are the production ones imported from ``ultraqa_agent.store``.
"""

from __future__ import annotations

import pytest
from fastapi import HTTPException

from ultraqa_agent import api
from ultraqa_agent.store import (
    UI_STATUS_RANK,
    VALID_UI_KIND,
    VALID_UI_STATUS,
    UiCoverageStats,
    UiNode,
)


class FakeUiStore:
    """In-memory stand-in mirroring UltraQAStore's UI-ledger SQL.

    Keyed by (origin, kind, path, sut_version); the upsert keeps the
    higher-ranked status (monotonic), accumulates clicks/findings, and back-fills
    a NULL label — exactly the ON CONFLICT in ``upsert_ui_node``."""

    def __init__(self) -> None:
        self._rows: dict[tuple[str, str, str, str], UiNode] = {}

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
        if status not in VALID_UI_STATUS:
            raise ValueError(f"invalid ui status {status!r}")
        if kind not in VALID_UI_KIND:
            raise ValueError(f"invalid ui kind {kind!r}")
        key = (origin, kind, path, sut_version)
        cur = self._rows.get(key)
        if cur is None:
            self._rows[key] = UiNode(
                origin, kind, path, label, sut_version, status, clicks, findings
            )
            return
        # monotonic: keep the more-advanced status (incoming wins on >= rank)
        if UI_STATUS_RANK[status] >= UI_STATUS_RANK[cur.status]:
            cur.status = status
        cur.clicks += clicks
        cur.findings += findings
        if cur.label is None:
            cur.label = label

    async def ui_coverage_stats(self, sut_version: str) -> UiCoverageStats:
        rows = [r for r in self._rows.values() if r.sut_version == sut_version]
        by_origin: dict[str, int] = {}
        for r in rows:
            by_origin[r.origin] = by_origin.get(r.origin, 0) + 1
        return UiCoverageStats(
            sut_version=sut_version,
            total_expected=len(rows),
            seen=sum(1 for r in rows if r.status == "seen"),
            exercised=sum(1 for r in rows if r.status == "exercised"),
            passed=sum(1 for r in rows if r.status == "pass"),
            failed=sum(1 for r in rows if r.status == "fail"),
            blocked=sum(1 for r in rows if r.status == "blocked"),
            error=sum(1 for r in rows if r.status == "error"),
            by_origin=by_origin,
        )

    async def ui_unvisited(self, sut_version: str) -> list[UiNode]:
        return sorted(
            (
                r
                for r in self._rows.values()
                if r.sut_version == sut_version and r.status == "expected"
            ),
            key=lambda r: (r.origin, r.kind, r.path),
        )


# --- store-level semantics ------------------------------------------------


async def test_status_advances_monotonically_no_downgrade():
    store = FakeUiStore()
    kw = dict(origin="user", kind="route", path="/tariffs", sut_version="v1")
    await store.upsert_ui_node(**kw, label="Plans", status="expected")
    await store.upsert_ui_node(**kw, label=None, status="seen", clicks=1)
    await store.upsert_ui_node(**kw, label=None, status="exercised", clicks=2)
    # a late exploratory "seen" must NOT downgrade an "exercised" node
    await store.upsert_ui_node(**kw, label=None, status="seen", clicks=1)
    row = store._rows[("user", "route", "/tariffs", "v1")]
    assert row.status == "exercised"
    assert row.clicks == 4  # 1 + 2 + 1 accumulated across posts
    assert row.label == "Plans"  # earliest non-null label retained


async def test_fail_beats_exercised():
    store = FakeUiStore()
    kw = dict(origin="user", kind="scenario", path="buy-new", sut_version="v1", label=None)
    await store.upsert_ui_node(**kw, status="exercised")
    await store.upsert_ui_node(**kw, status="fail", findings=1)
    # and an exploratory re-post can't clobber the fail signal
    await store.upsert_ui_node(**kw, status="exercised")
    row = store._rows[("user", "scenario", "buy-new", "v1")]
    assert row.status == "fail"
    assert row.findings == 1


async def test_error_beats_exercised_but_loses_to_fail():
    store = FakeUiStore()
    kw = dict(origin="user", kind="scenario", path="open-case", sut_version="v1", label=None)
    await store.upsert_ui_node(**kw, status="exercised")
    await store.upsert_ui_node(**kw, status="error")
    assert store._rows[("user", "scenario", "open-case", "v1")].status == "error"
    await store.upsert_ui_node(**kw, status="fail")
    assert store._rows[("user", "scenario", "open-case", "v1")].status == "fail"


async def test_ui_unvisited_only_still_expected_for_version():
    store = FakeUiStore()
    base = dict(kind="route", origin="user", label=None)
    # v1 frontier: three expected, one upgraded to seen
    await store.upsert_ui_node(**base, path="/tariffs", sut_version="v1", status="expected")
    await store.upsert_ui_node(**base, path="/cases", sut_version="v1", status="expected")
    await store.upsert_ui_node(**base, path="/help", sut_version="v1", status="expected")
    await store.upsert_ui_node(**base, path="/tariffs", sut_version="v1", status="seen")
    # a DIFFERENT version's expected row must not leak into v1's unvisited set
    await store.upsert_ui_node(**base, path="/account", sut_version="v2", status="expected")

    unvisited = await store.ui_unvisited("v1")
    paths = [n.path for n in unvisited]
    assert paths == ["/cases", "/help"]  # /tariffs reached, /account is v2
    assert all(n.status == "expected" and n.sut_version == "v1" for n in unvisited)


async def test_coverage_pct_is_reached_over_total_expected():
    store = FakeUiStore()
    base = dict(kind="route", origin="user", label=None, sut_version="v1")
    for p in ("/a", "/b", "/c", "/d"):
        await store.upsert_ui_node(**base, path=p, status="expected")
    await store.upsert_ui_node(**base, path="/a", status="seen")
    await store.upsert_ui_node(**base, path="/b", status="exercised")
    stats = await store.ui_coverage_stats("v1")
    assert stats.total_expected == 4
    assert stats.coverage_pct == 50.0  # 2 reached of 4
    # blocked/error do NOT count as reached
    await store.upsert_ui_node(**base, path="/c", status="blocked")
    assert (await store.ui_coverage_stats("v1")).coverage_pct == 50.0


def test_validation_enums_are_the_documented_lifecycle():
    assert set(VALID_UI_STATUS) == {
        "expected",
        "seen",
        "exercised",
        "blocked",
        "error",
        "pass",
        "fail",
    }
    assert set(VALID_UI_KIND) == {"route", "tab", "modal", "wizard-step", "scenario", "button"}


# --- endpoint round-trip (real handlers, faked store) ---------------------


@pytest.fixture
def fake_app(monkeypatch: pytest.MonkeyPatch) -> FakeUiStore:
    """Bind a FakeUiStore + a stub version probe onto the real api.app.state."""
    store = FakeUiStore()
    api.app.state.store = store
    api.app.state.sut_version = None

    # avoid shelling out to docker/HTTP in the cached probe
    async def _probe(_settings: object) -> str:
        return "buildA"

    monkeypatch.setattr(api, "probe_sut_version", _probe)
    return store


async def test_post_then_get_ui_coverage_round_trip(fake_app: FakeUiStore):
    body = api.UiCoverageBody(
        sut_version="buildA",
        nodes=[
            api.UiNode(kind="route", path="/tariffs", label="Plans", status="expected"),
            api.UiNode(kind="route", path="/cases", status="expected"),
            api.UiNode(kind="scenario", path="buy-new", status="exercised"),
        ],
    )
    posted = await api.post_ui_coverage(body, _=None)  # type: ignore[arg-type]
    assert posted == {"ok": True, "upserted": 3, "sut_version": "buildA"}

    # upgrade one node, then read the rollup back
    await api.post_ui_coverage(
        api.UiCoverageBody(
            sut_version="buildA",
            nodes=[api.UiNode(kind="route", path="/tariffs", status="seen", clicks=1)],
        ),
        _=None,  # type: ignore[arg-type]
    )
    roll = await api.get_ui_coverage(sut_version="buildA", _=None)  # type: ignore[arg-type]
    assert roll["sut_version"] == "buildA"
    assert roll["total_expected"] == 3
    assert roll["seen"] == 1
    assert roll["exercised"] == 1
    # /cases never reached -> the one unvisited entry
    assert roll["unvisited"] == [
        {"origin": "user", "kind": "route", "path": "/cases", "label": None}
    ]
    assert roll["by_origin"] == {"user": 3}


async def test_get_ui_coverage_defaults_version_to_cached_probe(fake_app: FakeUiStore):
    # no sut_version on the request -> server resolves via the cached probe
    await api.post_ui_coverage(
        api.UiCoverageBody(nodes=[api.UiNode(kind="route", path="/x", status="seen")]),
        _=None,  # type: ignore[arg-type]
    )
    assert api.app.state.sut_version == "buildA"  # cached after first resolve
    roll = await api.get_ui_coverage(_=None)  # type: ignore[arg-type]
    assert roll["sut_version"] == "buildA"
    assert roll["seen"] == 1


async def test_version_endpoint_returns_cached_probe(fake_app: FakeUiStore):
    assert (await api.version(_=None))["sut_version"] == "buildA"  # type: ignore[arg-type]


async def test_post_ui_coverage_rejects_bad_enums(fake_app: FakeUiStore):
    with pytest.raises(HTTPException) as ei:
        await api.post_ui_coverage(
            api.UiCoverageBody(nodes=[api.UiNode(kind="route", path="/x", status="bogus")]),
            _=None,  # type: ignore[arg-type]
        )
    assert ei.value.status_code == 400

    with pytest.raises(HTTPException) as ej:
        await api.post_ui_coverage(
            api.UiCoverageBody(nodes=[api.UiNode(kind="bogus", path="/x", status="seen")]),
            _=None,  # type: ignore[arg-type]
        )
    assert ej.value.status_code == 400
