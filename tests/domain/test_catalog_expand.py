"""@spec catalog §3 — API-catalog expansion + the support-RBAC false-403 fix.

Asserts the brief's invariants: DOMAINS stays GET-only/safe-read, the support
USER domain no longer carries the ADMIN-gated bare routes (which produced false
http-4xx findings), the new safe USER GETs are present, the broadened admin
GETs are RBAC_NEGATIVE, and domain_task() emits the 401/403-refusal prompt for
every RBAC_NEGATIVE domain.
"""

from __future__ import annotations

from ultraqa_agent import catalog

# Tokens that, if they appeared as a path segment, would imply a mutating or
# destructive action — DOMAINS must contain only safe reads (GET), so none may.
_MUTATING_TOKENS = frozenset(
    {
        "add",
        "subtract",
        "create",
        "delete",
        "remove",
        "update",
        "edit",
        "set",
        "topup",
        "top-up",
        "purchase",
        "buy",
        "renew",
        "renewal",
        "activate",
        "claim",
        "gift",  # user/gift, claim-gift, gift-links write paths
        "open-case",
        "assemble-pc",
        "payouts",
        "webhook",
        "revoke",
        "expire",
        "regenerate",
        "push",
        "broadcast",  # POST broadcast send; the admin GET list is /admin/broadcasts (read)
        "pick-winners",
        "ban",
        "impersonate",
        "refund",
    }
)


def _all_paths() -> list[str]:
    return [p for paths in catalog.DOMAINS.values() for p in paths]


def test_domains_are_safe_read_only_no_mutating_verbs():
    # No DOMAINS path may carry a mutating/destructive verb segment. We compare
    # against discrete path segments so a read like /admin/broadcasts (plural,
    # a list GET) is not tripped by the 'broadcast' send token. Same for the
    # /admin/accounting/payouts list GET vs. the 'payouts' POST/DELETE action.
    mutating_segments = _MUTATING_TOKENS - {"broadcast", "gift", "payouts"}
    for path in _all_paths():
        segs = {s.lower() for s in path.strip("/").split("/")}
        bad = segs & mutating_segments
        assert not bad, f"mutating verb {bad} in safe-read catalog path {path!r}"


def test_domains_are_get_safe_through_the_real_guard():
    # The authoritative safety check: through the real guard, EVERY catalog path
    # is allowed as a GET and DENIED as a mutation (the destructive denylist is
    # verb-scoped — a safe GET like /billing/cards co-exists with its denied
    # DELETE). This is what actually keeps the catalog read-only (BR-012).
    from ultraqa_agent.guard import GuardPolicy
    from ultraqa_agent.settings import _DEFAULT_DESTRUCTIVE_ROUTES

    pol = GuardPolicy(
        allowlist=["sut-backend:3000"],
        destructive_routes=_DEFAULT_DESTRUCTIVE_ROUTES,
        safe_write_routes=[],
    )
    for path in _all_paths():
        url = f"http://sut-backend:3000{path}"
        assert pol.classify("GET", url).allowed, f"GET must be allowed: {path}"
        assert not pol.classify("POST", url).allowed, f"POST must be denied: {path}"


def test_support_user_domain_dropped_admin_bare_routes():
    # The real bug: a USER hitting the admin-gated bare /support routes got 403 →
    # false http-4xx findings. The USER 'support' domain must no longer list them.
    support = catalog.DOMAINS["support"]
    assert "/support/tickets" not in support
    assert "/support/statuses" not in support
    assert "/support/categories" not in support
    # ...and must list the actual USER routes instead.
    assert "/support/tickets/my" in support
    assert "/support/tickets/me" in support


def test_admin_support_routes_moved_into_rbac_negative():
    # The admin-gated support routes belong to an RBAC_NEGATIVE domain so a USER
    # asserts 401/403 on them (privilege-escalation probe), not data.
    assert "support_admin" in catalog.RBAC_NEGATIVE
    admin_support = catalog.DOMAINS["support_admin"]
    for route in ("/support/tickets", "/support/statuses", "/support/categories"):
        assert route in admin_support


def test_new_safe_user_gets_present():
    inv = catalog.DOMAINS["inventory"]
    assert "/inventory/cases" in inv
    assert "/inventory/contest" in inv
    # the now-410 routes were dropped
    assert "/inventory/subscription-case-status" not in inv
    assert "/inventory/tapper" not in inv
    assert "/referral/partner-payments" in catalog.DOMAINS["referral"]
    assert "/apps/downloads" in catalog.DOMAINS["apps"]


def test_sensitive_admin_gets_are_rbac_negative():
    # The broadened privilege-escalation assertion set: each sensitive admin GET
    # the recon found must live in an RBAC_NEGATIVE domain.
    rbac_paths = {p for dom in catalog.RBAC_NEGATIVE for p in catalog.DOMAINS[dom]}
    for route in (
        "/admin/stats",
        "/admin/users",
        "/admin/user/:id",
        "/admin/revenue_stats",
        "/admin/ltv_stats",
        "/admin/partner_balances",
        "/admin/partner-program/applications",
        "/admin/tokens",
        "/admin/broadcasts",
        "/admin/subscriptions/monthly",
        "/admin/analytics/payments",
    ):
        assert route in rbac_paths, f"{route} must be an RBAC_NEGATIVE admin GET"


def test_admin_role_excluded():
    # /admin/role intentionally returns the caller's OWN role — never assert 403.
    for paths in catalog.DOMAINS.values():
        assert "/admin/role" not in paths


def test_rbac_negative_domains_emit_refusal_prompt():
    # Every RBAC_NEGATIVE domain's task must instruct the 401/403-refusal probe.
    for dom in catalog.RBAC_NEGATIVE:
        task = catalog.domain_task(dom)
        assert "401/403" in task, f"{dom} task missing the 401/403 refusal assertion"
        assert "privilege-escalation" in task
        assert "REFUSED" in task


def test_non_rbac_domains_do_not_use_refusal_prompt():
    # A positive (functional) domain must NOT carry the refusal prompt.
    for dom in catalog.DOMAINS:
        if dom in catalog.RBAC_NEGATIVE:
            continue
        task = catalog.domain_task(dom)
        assert "401/403" not in task, f"{dom} wrongly emits the RBAC refusal prompt"


def test_coverage_seeds_cover_new_routes():
    seed_paths = {path for _kind, path, _tier in catalog.coverage_seeds()}
    assert {"route"} == {kind for kind, _p, _t in catalog.coverage_seeds()}
    assert "/inventory/cases" in seed_paths
    assert "/apps/downloads" in seed_paths
