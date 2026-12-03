"""@spec verifier — has_self_contradiction must also scan Finding.spec_ref.

Regression: a real money bug (quote 107 vs charge 150) sat at needs_human
because its numbers lived in ``spec_ref``, not the title. The verifier scanned
only title/signature/rationale and missed it. Scanning spec_ref must
auto-confirm the contradiction while still NOT confirming a benign single
number that happens to live in spec_ref.
"""

from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace

from ultraqa_agent.store import Finding, make_finding_key
from ultraqa_agent.verifier import decide_status, has_self_contradiction

_NOW = datetime.now(UTC)


def _finding(
    *,
    title: str,
    signature: str = "",
    spec_ref: str | None = None,
    severity: str = "warning",
    check_name: str = "money-consistency",
    target: str = "POST /vpn/purchase",
) -> Finding:
    return Finding(
        id=1,
        dedup_key=make_finding_key(check_name, target, signature),
        severity=severity,
        check_name=check_name,
        target=target,
        title=title,
        signature=signature,
        spec_ref=spec_ref,
        remediation=None,
        status="open",
        count=1,
        first_seen=_NOW,
        last_seen=_NOW,
    )


def _settings() -> SimpleNamespace:
    return SimpleNamespace(verify_confidence=0.85)


def test_quote_vs_charge_in_spec_ref_is_self_contradiction():
    """The 107 (quote) vs 150 (charged/debited) lives ONLY in spec_ref."""
    f = _finding(
        title="EXTENSION purchase with periodMonths=1 got 4-month expiry instead of 1 month",
        signature="POST /vpn/purchase planId=EXTENSION",
        spec_ref=(
            "/vpn/price?tariff=extension&periodMonths=1 returns finalPrice:107, "
            "but POST /vpn/purchase with planId=EXTENSION&periodMonths=1 returns "
            "finalPrice:150 and debits 150 from balance"
        ),
    )
    assert has_self_contradiction(f) is True
    assert (
        decide_status(f, {"verdict": "needs_human", "confidence": 0.0}, _settings()) == "confirmed"
    )


def test_quote_vs_charge_was_missed_when_only_title_signature_scanned():
    """Same numbers in the title/signature still confirm (existing behavior)."""
    f = _finding(
        title="quote 107 but charged 150",
        signature="",
        spec_ref=None,
    )
    assert has_self_contradiction(f) is True


def test_spec_id_number_is_not_paired_as_a_price():
    """A numbered spec-citation (BR-107, US-029) must NOT supply a 'quoted' number
    — only ONE value (150) is actually observed, so a finding citing a numbered
    rule near a price word is NOT a self-contradiction."""
    f = _finding(
        title="User charged 150; differs from the quoted price",
        signature="",
        spec_ref="BR-107, US-029",  # spec ids, not prices
    )
    assert has_self_contradiction(f) is False


def test_single_benign_number_in_spec_ref_is_not_confirmed():
    """A lone, unrelated number in spec_ref must NOT flag a contradiction."""
    f = _finding(
        title="GET /vpn/price returns finalPrice:107",
        signature="happy-path price quote",
        spec_ref="/vpn/price?tariff=extension&periodMonths=1 returns finalPrice:107",
    )
    assert has_self_contradiction(f) is False
    assert (
        decide_status(
            f,
            {"verdict": "expected", "confidence": 0.95, "have_evidence": True},
            _settings(),
        )
        == "dismissed"
    )
