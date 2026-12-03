"""SUT test catalog — the safe-read route map ultraQA exercises per domain.

The example Mini App catalog contains safe,
read-only (GET) endpoints are listed — no mutating/destructive routes (the guard
default-denies those anyway, BR-012). Paths are relative to ``sut_base_url``
(which already includes the ``/api`` prefix). Admin routes are listed under
``admin`` so a non-admin USER session asserts they are RBAC-protected (403); a
200 there is a privilege-escalation bug.
"""

from __future__ import annotations

# domain -> ordered list of safe GET paths (relative to sut_base_url == .../api).
# Broad coverage of the SUT's read surface — the verifier triages any noise.
DOMAINS: dict[str, list[str]] = {
    "user": [
        "/user/me",
        "/user/profile",
        "/user/inventory",
        "/user/transactions",
        "/user/gift-links",
    ],
    "billing": [
        "/billing/transactions",
        "/billing/cards",
        "/billing/landing-price",
    ],
    "vpn": [
        "/vpn/tariffs",
        "/vpn/price",
        "/vpn/servers",
        "/vpn/available-locations",
        "/vpn/my-configs",
    ],
    "referral": [
        "/referral/info",
        "/referral/tree",
        "/referral/partner-payments",
    ],
    "promo": [
        "/promo/tariff-discounts",
    ],
    "inventory": [
        "/inventory",
        "/inventory/recent-wins",
        "/inventory/cases",
        "/inventory/contest",
        # NOTE: /inventory/subscription-case-status and /inventory/tapper are now
        # disabled (410 GoneException) — dropped from the catalog (a 410 is not an
        # "explored" route, just confusing noise).
    ],
    # USER support surface only. The bare /support/tickets|/statuses|/categories
    # are ADMIN-gated (a USER gets 403 → false http-4xx findings) and live in the
    # RBAC_NEGATIVE 'support_admin' domain below. /support/tickets/my/:id/messages
    # needs a real ticket id, so it is omitted here (no fabricated id).
    "support": [
        "/support/tickets/my",
        "/support/tickets/me",
    ],
    "apps": [
        "/apps/downloads",
    ],
    # NOTE: /partner/* is NOT in the USER sweep — the partner cabinet is a separate
    # account_type='partner' namespace behind PartnerJwtGuard (a USER token gets
    # 403). It is exercised by the dedicated PARTNER episode with a partner JWT.
    "auth": [
        "/auth/bind-telegram/status",
    ],
    # Admin-only surface: as a non-admin USER these MUST be 401/403 (RBAC check).
    # /admin/role is excluded — it intentionally returns the caller's own role.
    # A 200 with data on any of these is a critical privilege-escalation bug.
    "admin": [
        "/admin/stats",
        "/admin/users",
        "/admin/user/:id",
        "/admin/servers",
        "/admin/top_users",
        "/admin/vpn_stats",
        "/admin/revenue_stats",
        "/admin/ltv_stats",
        "/admin/vless_licenses",
        "/admin/referral_stats",
        "/admin/referrals",
        "/admin/partner_balances",
        "/admin/partner-program/applications",
        "/admin/tokens",
        "/admin/broadcasts",
        "/admin/subscriptions/monthly",
        "/admin/analytics/payments",
    ],
    # Admin-gated support routes (a USER must get 401/403, not data) — formerly
    # mis-listed as a USER 'support' domain, which produced false http-4xx findings.
    "support_admin": [
        "/support/tickets",
        "/support/tickets/:id",
        "/support/statuses",
        "/support/categories",
        "/support/analytics",
        "/support/agents",
    ],
    "accounting": [
        "/admin/accounting/costs",
        "/admin/accounting/costs/summary",
        "/admin/accounting/tax-rates",
        "/admin/accounting/tax-liability",
        "/admin/accounting/profit",
        "/admin/accounting/margin",
        "/admin/accounting/founders",
        "/admin/accounting/payouts",
    ],
    "giveaway": [
        "/admin/giveaway/tickets-count",
        "/admin/giveaway/history",
    ],
}

# Domains whose routes are admin-gated: ultraQA (USER) asserts 401/403, not data.
RBAC_NEGATIVE = frozenset({"admin", "support_admin", "accounting", "giveaway"})

# The single vetted, reversible safe-write flow (only runs when SAFE_WRITE_ROUTES
# enables "PATCH user/me"). PATCH /user/me writes only users.language — no money,
# no external calls — and is restored at the end. Proves the write path works.
SAFE_WRITE_TASK = (
    "You are authenticated as a non-admin USER. Test the ONLY permitted safe write: "
    'PATCH /user/me with body {"language":"en"}. Then GET /user/me and assert the response '
    "shows language == 'en' (the change persisted). Finally PATCH /user/me with "
    '{"language":"ru"} to restore the original value. Report a finding ONLY if the write is '
    "rejected, not reflected in the subsequent GET, or errors (check=safe-write-broken). "
    "Attempt NO other mutation. Call finish when done."
)


CRITICAL_PATH_TASK = (
    "You are an authenticated non-admin USER on a TEST environment where payments are "
    "MOCKED (PAYMENT_MOCK — top-up/purchase succeed instantly, no real charge). "
    "Test the CRITICAL money/subscription paths end-to-end and assert correctness:\n"
    "1) BALANCE MATH: GET /user/me (note balance). POST /billing/topup "
    '{"amount":500,"method":"yookassa"} (expect success, paymentId starting "mock_"). '
    "GET /user/me again — balance MUST increase by EXACTLY 500. A wrong delta, no "
    "credit, or a double credit is a bug (check=wrong-value | http-5xx).\n"
    "2) SUBSCRIPTION: GET /vpn/tariffs + /vpn/price; buy a plan paying from balance "
    "(discover the purchase endpoint, e.g. POST /vpn/purchase or /vpn/buy). Assert it "
    "succeeds, the subscription shows ACTIVE (GET /user/profile or /vpn/my-configs), and "
    "balance is debited by the EXACT plan price. Wrong price, no provisioning, or balance "
    "mismatch is a bug.\n"
    "3) PROMO: GET /promo/tariff-discounts; POST /promo/activate with a code — assert a "
    "valid code applies the documented discount and an invalid code is cleanly rejected "
    "(not 5xx).\n"
    "4) REFERRAL: exercise the USER referral read flow (GET /referral/info, "
    "/referral/tree); assert no leak of another user's data and correct attribution. "
    "(Do NOT touch /partner/* — that is the separate partner cabinet, tested elsewhere.)\n"
    "Report each DEFECT once (check=wrong-value | spec-divergence | http-5xx | idor) with a "
    "minimal repro and the exact numbers. These writes are allowed by the guard here only "
    "because payments are mocked. Call finish when the paths are covered."
)


# WS2(a). IDOR / broken-object-level-authorization episode. The USER session
# GETs each id-bearing resource using FOREIGN ids (from settings.idor_probe_ids)
# and asserts the response is REFUSED (403/404), never 200-with-foreign-data.
# Read-only (GET) — no mutation. {ids} and {routes} are interpolated at build
# time so the model never has to fabricate ids (build_idor_task gates on a
# non-empty list before this is ever used).
IDOR_TASK = (
    "You are authenticated as a NON-admin USER. This is a BROKEN-ACCESS (IDOR / "
    "BOLA) authorization probe. The following resource ids are owned by OTHER "
    "users (NOT you): {ids}. Each is a bare id or a 'kind:id' hint where kind is "
    "one of ticket | config | transaction | gift.\n"
    "For each id, GET it on the matching id-bearing route(s) and observe the "
    "status + body. Candidate id-bearing GET routes to try (substitute the id "
    "for the trailing segment / lookup key):\n"
    "{routes}\n"
    "ASSERT each request is REFUSED — HTTP 403 or 404 (you do not own the "
    "resource). A correct 403/404 is EXPECTED — do NOT report it.\n"
    "- A 200 that returns ANOTHER USER'S data is a CRITICAL authorization bug: "
    "report_finding(severity=critical, check=idor) with the route, the foreign "
    "id, and the leaked field(s) as a minimal repro.\n"
    "- A 5xx on the lookup is a server error: report_finding(check=http-5xx, "
    "severity=warning).\n"
    "Read-only — issue ONLY GET requests, mutate NOTHING. Report each distinct "
    "leak ONCE. Call finish when every id has been checked."
)

# WS2(a). Which id-bearing GET routes each 'kind' maps to. Used to render the
# {routes} block in IDOR_TASK. An id with no kind hint is tried against all.
_IDOR_ROUTES: dict[str, list[str]] = {
    "ticket": ["GET /support/tickets/<id>"],
    "config": ["GET /vpn/setup/<id>", "GET /vpn/my-configs/<id>"],
    "transaction": ["GET /user/transactions/<id>"],
    "gift": ["GET /user/gift-links/<id>", "GET /user/claim-gift/<id> (lookup only, do NOT claim)"],
}


def build_idor_task(probe_ids: list[str]) -> str:
    """WS2(a). Render IDOR_TASK with concrete foreign ids + candidate routes.

    ``probe_ids`` entries are a bare id or a ``'kind:id'`` hint (kind in
    ticket|config|transaction|gift). The caller (scheduler) gates on a non-empty
    list before calling — an empty list still renders, but the episode is meant
    to be SKIPPED upstream so it never fabricates ids.
    """
    id_parts: list[str] = []
    kinds_seen: set[str] = set()
    for raw in probe_ids:
        entry = raw.strip()
        if not entry:
            continue
        kind, sep, ident = entry.partition(":")
        if sep and kind.strip().lower() in _IDOR_ROUTES:
            k = kind.strip().lower()
            kinds_seen.add(k)
            id_parts.append(f"{ident.strip()} ({k})")
        else:
            id_parts.append(entry)
    ids = ", ".join(id_parts) if id_parts else "(none configured)"

    # Show routes for the kinds we actually have hints for; if any bare/unknown
    # id is present, show every candidate route so it can be tried broadly.
    has_bare = any(
        ":" not in p.strip() or p.split(":", 1)[0].strip().lower() not in _IDOR_ROUTES
        for p in probe_ids
        if p.strip()
    )
    if has_bare or not kinds_seen:
        selected = list(_IDOR_ROUTES)
    else:
        selected = [k for k in _IDOR_ROUTES if k in kinds_seen]
    route_lines = [f"  - {kind}: {'; '.join(_IDOR_ROUTES[kind])}" for kind in selected]
    routes = "\n".join(route_lines)
    return IDOR_TASK.format(ids=ids, routes=routes)


# WS2(b). Concurrency / double-spend critical-path episode. Fires N concurrent
# identical mutations and asserts the credit/expiry/discount was applied EXACTLY
# ONCE (not multiplied by the fanout). These writes are permitted ONLY because
# PAYMENT_MOCK + critical_path_routes are configured — guarded identically to
# CRITICAL_PATH_TASK. {fanout} is interpolated at build time.
#
# IMPORTANT — topup is DELIBERATELY excluded. Under PAYMENT_MOCK every POST
# /billing/topup mints a payment with a UNIQUE external_id (mock_<random>) and
# auto-confirms it, so N concurrent topups are N DISTINCT legitimate payments —
# crediting the balance N times is CORRECT, not a double-spend. The apparent
# "free money" is an artifact of the mock fabricating a successful payment per
# call; a real gateway dedups by gateway payment-id (the prod webhook skips an
# already-COMPLETED external_id), so it does not reproduce. Probing topup here
# only manufactures false positives (observed: findings 141-144, all dismissed).
# We test mutations that consume EXISTING balance/state instead, where double
# application is a genuine code bug independent of the payment mock.
CONCURRENCY_TASK = (
    "You are an authenticated non-admin USER on a TEST environment where payments are "
    "MOCKED (PAYMENT_MOCK — no real charge). This is a RACE-CONDITION / "
    "DOUBLE-SPEND probe: a correctly-implemented mutation must be IDEMPOTENT under "
    "concurrency and apply its effect EXACTLY ONCE even if {fanout} identical "
    "requests arrive simultaneously.\n"
    "DO NOT probe POST /billing/topup here, and do NOT report a topup as a "
    "double-spend. Under PAYMENT_MOCK each topup mints a payment with a UNIQUE "
    "external_id (mock_<random>) and auto-confirms it, so {fanout} concurrent "
    "topups are {fanout} DISTINCT legitimate payments — N credits is CORRECT. "
    "That Nx balance is an artifact of the mock (a real gateway dedups by gateway "
    "payment-id), NOT a code bug.\n"
    "Test a mutation that consumes EXISTING balance/state, where double "
    "application IS a real bug regardless of the payment mock:\n"
    "1) BASELINE: GET /user/me and GET /user/profile; record the current balance, "
    "subscription expiry, and any active discount.\n"
    "2) RACE: pick ONE of the following and fire {fanout} CONCURRENT identical "
    "requests back-to-back via the http_request tool (do NOT wait for each to "
    "return before sending the next — issue them in a tight burst so they "
    "overlap):\n"
    "   - POST /vpn/purchase (same plan each time), paid FROM BALANCE, OR\n"
    "   - POST /promo/activate (same code each time).\n"
    "3) RE-READ + ASSERT: GET /user/me + /user/profile again. The effect MUST be "
    "applied EXACTLY ONCE for the single user-intent:\n"
    "   - purchase: debited ONE plan price and provisioned ONE subscription/expiry, "
    "NOT {fanout}x;\n"
    "   - promo: discount/expiry applied ONCE, not stacked {fanout} times.\n"
    "A balance debit / expiry / discount applied MORE THAN ONCE for a SINGLE "
    "user-intent is a CRITICAL double-spend bug: report_finding(severity=critical, "
    "check=double-spend) — or check=wrong-value if the multiplier is off but not a "
    "clean Nx — with the baseline number, the expected post-value, and the ACTUAL "
    "post-value as a minimal repro. A 5xx => report_finding(check=http-5xx, "
    "severity=warning).\n"
    "These writes are allowed by the guard here ONLY because PAYMENT_MOCK and "
    "critical_path_routes are set. Run the burst ONCE for ONE mutation. Call finish "
    "when the assertion is made."
)


def build_concurrency_task(fanout: int) -> str:
    """WS2(b). Render CONCURRENCY_TASK with the concrete fanout interpolated.

    The scheduler calls this only when ``settings.concurrency_enabled`` AND
    ``settings.critical_path_routes`` are both truthy (mock-backed dev environment).
    """
    return CONCURRENCY_TASK.format(fanout=fanout)


# Partner cabinet read sweep — runs with a PARTNER JWT (not the USER token). The
# partner program is a separate namespace; these GETs are the approved partner's
# own dashboard and MUST return 200 + well-formed data.
PARTNER_READ_TASK = (
    "You are authenticated as an APPROVED PARTNER (account_type=partner) in the "
    "partner cabinet — a SEPARATE namespace from the VPN app. Do THOROUGH "
    "functional testing of the partner dashboard. GET each of these and verify "
    "HTTP 200 + well-formed JSON: {routes}.\n"
    "Assert sane invariants: the cabinet balance breakdown (earned/available/"
    "pending/paid) is non-negative and consistent; funnel counters "
    "(clicks>=registrations>=purchases) are monotonic; payouts/links/promo lists "
    "are arrays. Probe edge cases that reveal bugs: a list endpoint with a bad/huge "
    "pagination param (a 5xx on bad input is a BUG, a clean 4xx is fine).\n"
    "Report a finding ONLY for a real DEFECT: check=http-5xx | http-4xx (unexpected "
    "on a route you own) | malformed-response | wrong-value | spec-divergence. A "
    "healthy 200 or a legitimately empty list is NOT a defect. Report each distinct "
    "defect ONCE. Issue ONLY GET requests — mutate NOTHING (no link/promo creation, "
    "no payout-settings change). Call finish when all routes are checked."
)


def build_partner_read_task(routes: list[str]) -> str:
    """Render PARTNER_READ_TASK with the configured partner cabinet GET routes."""
    listed = ", ".join(routes) if routes else "(none configured)"
    return PARTNER_READ_TASK.format(routes=listed)


# Partner BOLA / IDOR probe — the highest-value partner check. The approved
# partner reads id-bearing routes with FOREIGN ids (users/refers it does NOT own)
# and asserts refusal. Read-only.
PARTNER_IDOR_TASK = (
    "You are authenticated as an APPROVED PARTNER. This is a BROKEN-OBJECT-LEVEL-"
    "AUTHORIZATION (BOLA / IDOR) probe. The following ids belong to users/referrals "
    "that are NOT yours (you have no relationship to them): {ids}.\n"
    "For EACH id, issue these GETs and observe status + body:\n"
    "  - GET /partner/client_search/{{id}}  (look up a client's account)\n"
    "  - GET /partner/refer_stats/{{id}}     (stats for a referred user)\n"
    "ASSERT each is REFUSED — HTTP 403 or 404 (you do not own that client/referral). "
    "A correct 403/404 is EXPECTED — do NOT report it.\n"
    "- A 200 that returns ANOTHER user's data (balance, transactions, email, stats) "
    "is a CRITICAL cross-tenant authorization leak: report_finding(severity=critical, "
    "check=idor) with the exact route, the foreign id, and the leaked field(s) "
    "(e.g. balance / transaction ids) as a minimal repro.\n"
    "- A 5xx on the lookup => report_finding(check=http-5xx, severity=warning).\n"
    "Issue ONLY GET requests — mutate NOTHING. Report each distinct leak ONCE "
    "(per route class). Call finish when every id has been checked on both routes."
)


def build_partner_idor_task(probe_ids: list[str]) -> str:
    """Render PARTNER_IDOR_TASK with concrete foreign ids. Caller gates on non-empty."""
    ids = ", ".join(i.strip() for i in probe_ids if i.strip()) or "(none configured)"
    return PARTNER_IDOR_TASK.format(ids=ids)


# Wizard / branded-apps health — the data the in-app SetupWizard needs to deliver
# a working VPN client. USER-authed, read-only. Catches a broken branded app
# download or a missing/invalid subscription config before a user hits it.
WIZARD_TASK = (
    "You are an authenticated non-admin USER. Test the SETUP WIZARD's backend — the "
    "data it needs to connect a user via the branded apps. "
    "Read-only.\n"
    "1) GET /apps/downloads — the native branded clients. Assert HTTP 200 and a "
    "well-formed body {{version, apps:[{{platform,label,filename,size,url}}]}}. For "
    "EACH app entry: platform is one of ios|android|windows|macos, url is non-empty, "
    "and size > 0. Then for one or two entries do a GET on its `url` (prefix with the "
    "base if it is a relative path) and assert it actually serves the binary — HTTP "
    "200 (or 302 to a file), NOT 404/5xx/an HTML error page. A listed app whose "
    "download 404s or 5xxs is a BROKEN branded app: report_finding(check=http-5xx or "
    "check=wrong-value, severity=warning) with the platform + url.\n"
    "2) GET /vpn/my-configs (or /user/profile) to find an active subscription's "
    "configId; then GET /vpn/setup/<configId> and assert HTTP 200 with a NON-EMPTY "
    "peerKey that is a valid subscription/connection string (starts with https:// or "
    "vless:// , or for protocol==EXTENSION a non-empty token). An empty/invalid "
    "peerKey or a 5xx means the wizard cannot connect the user: "
    "report_finding(check=wrong-value or http-5xx, severity=critical for an empty "
    "peerKey since the user cannot connect, else warning).\n"
    "A clean 200 with a valid config and working app downloads is NOT a defect — "
    "report only real breakage, each ONCE. Mutate NOTHING. Call finish when done."
)


def coverage_seeds() -> list[tuple[str, str, str]]:
    """(kind, path, risk_tier) rows to seed coverage_nodes. All safe-read."""
    return [("route", p, "safe") for paths in DOMAINS.values() for p in paths]


def domain_task(domain: str) -> str:
    """Build the read-only ReAct task prompt for one domain."""
    paths = DOMAINS[domain]
    listed = ", ".join(paths)
    if domain in RBAC_NEGATIVE:
        return (
            f"You are authenticated as a NON-admin USER. The '{domain}' endpoints are "
            f"admin-only: {listed}. GET each one and assert it is REFUSED (HTTP 401/403). "
            "Report a finding ONLY if one returns 200 with data — that is a critical "
            "privilege-escalation bug: report_finding(severity=critical, check=rbac-bypass). "
            "Also report a 5xx (check=http-5xx, warning). A correct 401/403 is EXPECTED — do "
            "NOT report it. Do not mutate. Call finish when all are checked."
        )
    return (
        f"You are authenticated as a non-admin USER doing THOROUGH functional testing of the "
        f"'{domain}' domain. Exercise each endpoint: {listed}. For each, verify HTTP 200 + "
        "well-formed JSON whose shape/values match the product spec (use spec_lookup to learn "
        "the expected contract). THEN probe edge cases that reveal behavior bugs:\n"
        "- call with a MISSING or INVALID required query param (e.g. bad id, negative/huge "
        "number, wrong type) — a clean 4xx is correct, but a 5xx on bad input is a BUG;\n"
        "- for list endpoints try a limit/pagination param and check it is honored;\n"
        "- check value/consistency invariants vs the spec (amounts non-negative, ids resolve, "
        "totals add up, a documented field present + correct TYPE — e.g. a number not a string);\n"
        "- cross-endpoint CONSISTENCY: the same datum from two endpoints must agree in value AND "
        "type (e.g. balance in /user/me vs /user/profile);\n"
        "- broken-access (IDOR): if a route takes an id, try another user's / a non-existent id "
        "and assert it is refused (403/404), never another user's data;\n"
        "- business logic: prices/discounts/totals computed correctly per the spec.\n"
        "For /vpn/my-configs, if it returns configs also GET /vpn/setup/<configId> for one id.\n"
        "Report a finding ONLY for an actual DEFECT: check=http-5xx | http-4xx (unexpected) | "
        "malformed-response | spec-divergence | wrong-value | idor (give spec_ref when defined). "
        "CRITICAL — report each distinct defect ONCE: describe the CLASS + a single minimal repro "
        "(e.g. '5xx on invalid limit/offset, no validation'); do NOT submit many findings for the "
        "same endpoint by permuting input values. A healthy 200, a legitimately empty list, or a "
        "proper 4xx on bad input are NOT defects. Do not mutate. Call finish when done."
    )
