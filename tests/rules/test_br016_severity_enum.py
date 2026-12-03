"""@spec BR-016 — one severity enum {info, warning, critical}."""

from __future__ import annotations

import pytest

from tests.conftest import FakeUltraQAStore
from ultraqa_agent.store import VALID_SEVERITY


def test_enum_is_the_fleet_alert_set():
    assert {"info", "warning", "critical"} == VALID_SEVERITY


async def test_valid_severity_accepted():
    store = FakeUltraQAStore()
    for sev in ("info", "warning", "critical"):
        f = await store.upsert_finding(
            severity=sev, check_name="c", target=f"t/{sev}", title="x", signature=sev
        )
        assert f.severity == sev


@pytest.mark.parametrize("bad", ["low", "medium", "high", "warn", "CRITICAL", ""])
async def test_invalid_severity_rejected(bad: str):
    store = FakeUltraQAStore()
    with pytest.raises(ValueError, match="BR-016"):
        await store.upsert_finding(
            severity=bad, check_name="c", target="t", title="x", signature="s"
        )
