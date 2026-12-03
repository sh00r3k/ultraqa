"""@spec dedup + version provenance.

Two regressions this guards:

1. The double-spend race was reported THREE times (ids 141/142/143) because the
   model's signature carried volatile per-attempt detail (timestamps, txn ids),
   so each sweep minted a fresh dedup_key. A race/IDOR on one endpoint is ONE
   defect — _dedup_fields must collapse all permutations to a single key.

2. The version probe must extract a build id from a JSON health/version body and
   normalize a docker image ref, so every finding can be tagged with the SUT
   build it was seen in (and unchanged builds skipped).
"""

from __future__ import annotations

from ultraqa_agent.store import make_finding_key
from ultraqa_agent.tools import _dedup_fields
from ultraqa_agent.version import _extract_from_body, _short


def _key(check: str, target: str, signature: str) -> str:
    t, s = _dedup_fields(check, target, signature)
    return make_finding_key(check, t, s)


def test_double_spend_permutations_collapse_to_one_finding():
    """Same endpoint+class, different volatile signature → identical dedup_key."""
    a = _key("double-spend", "POST /billing/topup", "5x at 1:21:59 PM, txn 9981")
    b = _key("double-spend", "POST /billing/topup", "5x at 1:40:07 PM, txn 10027")
    c = _key("double-spend", "POST /billing/topup?foo=1", "balance +2500 not +500")
    assert a == b == c


def test_idor_volatile_signature_on_same_resource_collapses():
    """Same IDOR resource, different volatile detail in the signature → one key."""
    a = _key("idor", "GET /support/tickets/1", "leaked owner field, run 9981")
    b = _key("idor", "GET /support/tickets/1", "leaked email field, run 10027")
    assert a == b


def test_idor_on_different_routes_stays_distinct():
    """An IDOR on a different endpoint is a different defect — must NOT collapse."""
    a = _key("idor", "GET /support/tickets/1", "x")
    b = _key("idor", "GET /user/transactions/1", "x")
    assert a != b


def test_non_per_route_check_keeps_its_signature():
    """A spec-divergence keeps its distinct signature (not over-collapsed)."""
    a = _key("spec-divergence", "/user/me", "balance is a string")
    b = _key("spec-divergence", "/user/me", "balance is a number")
    assert a != b


def test_short_normalizes_docker_image_ref():
    assert _short("sha256:abcdef0123456789aaaa") == "abcdef012345"
    assert _short("  demo-backend:dev-latest  ") == "demo-backend"


def test_extract_version_from_body_top_and_nested():
    assert _extract_from_body('{"version":"1.4.2"}') == "1.4.2"
    assert _extract_from_body('{"status":"ok","build":{"gitSha":"deadbee"}}') == "deadbee"
    assert _extract_from_body('{"ok":true}') is None
    assert _extract_from_body("not json") is None
