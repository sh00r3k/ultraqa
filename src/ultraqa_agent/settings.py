"""ultraQA settings — the QA tester agent's env-driven knobs (AR-4).

Extends the shared :class:`BaseAgentSettings`. The safety-critical fields are the
SUT target pinning (``env`` + ``sut_allowlist``, BR-011), the egress guard policy
(``safe_write_routes`` allow + ``destructive_routes`` deny, BR-012), and the
non-admin SUT identity (``sut_user_token``, BR-013). All come from the
environment; the repo ships only ``env.example`` (SR-1/BR-010).
"""

from __future__ import annotations

from functools import lru_cache

from agentkit import BaseAgentSettings
from pydantic import Field

# The hard destructive-route denylist (BR-012). Defense-in-depth on top of the
# default-deny-on-mutation rule: even a route the verb-rule might misjudge is
# blocked if it matches one of these patterns. Kept here (not a secret) so it is
# reviewable in-repo; overridable via DESTRUCTIVE_ROUTES env (JSON list).
_DEFAULT_DESTRUCTIVE_ROUTES: list[str] = [
    "admin/add_balance",
    "admin/subtract_balance",
    "admin/extend_subscription",
    "admin/edit_subscription",
    "admin/expire_vless_license",
    "admin/revoke_vless_license",
    "admin/regenerate_vless_license",
    "admin/push",
    "admin/set_affiliate",
    "billing/topup",
    "billing/add-card",
    "billing/cards",  # DELETE billing/cards/:id
    "billing/renewal-payment",
    "billing/landing-purchase",
    "billing/webhook",
    "billing/sync-payments",
    "billing/sync-card-binding",
    "promo/activate",
    "user/gift",
    "user/claim-gift",
    "inventory/open-case",
    "inventory/claim-daily",
    "inventory/open-case-subscription",
    "inventory/assemble-pc",
    "inventory/tapper/claim",
    "admin/giveaway/pick-winners",
    "accounting/payouts",
    "accounting/costs",
    "accounting/tax-rates",
    "accounting/founders",
    "support/statuses",  # PUT/DELETE
    "support/categories",  # PUT/DELETE
]


# agentkit ships no py.typed stubs, so BaseAgentSettings resolves to Any and
# mypy --strict flags subclassing it; the gap is upstream, not in this file.
class Settings(BaseAgentSettings):  # type: ignore[misc]  # untyped agentkit base
    agent_name: str = "ultraqa"
    # Use a dedicated database and Redis index for ultraQA.
    postgres_db: str = "ultraqa"
    redis_db: int = 7
    port: int = 8000

    # --- SUT target pinning (BR-011, fail-closed) ---------------------------
    # Must be "dev". The agent refuses to start otherwise (validate_safety()).
    env: str = "dev"
    # Backend + frontend base URLs, addressed by container DNS on the shared SUT
    # docker network (NOT loopback — loopback in this container is not the host).
    sut_base_url: str = "http://sut-backend:3000"
    sut_frontend_url: str = "http://sut-frontend:80"
    # Require an explicit target allowlist, even when using the example URLs.
    sut_allowlist: list[str] = Field(default_factory=list)

    # --- egress guard policy (BR-012) ---------------------------------------
    # Explicit safe-write allowlist: mutating routes ultraQA MAY call. Empty =>
    # fully read-only (the safest default). Entries are "VERB path" or "path".
    safe_write_routes: list[str] = Field(default_factory=list)
    # Critical-path routes (payment/promo/partner/subscription) that are normally
    # destructive but SAFE on a mock-enabled dev environment (PAYMENT_MOCK=true → no
    # real charge). These OVERRIDE the destructive denylist when explicitly set.
    # Empty by default — only a mock-backed dev environment should enable them.
    critical_path_routes: list[str] = Field(default_factory=list)
    # Hard destructive denylist (always blocked, defense-in-depth).
    destructive_routes: list[str] = Field(default_factory=lambda: list(_DEFAULT_DESTRUCTIVE_ROUTES))
    # Port the in-process guard egress proxy listens on; Chromium is launched
    # with --proxy-server pointed here so page-originated requests are policed.
    guard_proxy_port: int = 8080

    # --- WS2 IDOR / authz probing -------------------------------------------
    # WS2(a). Foreign-owned resource ids the IDOR/authz episode tries to read as
    # the seeded non-admin USER (e.g. another user's support ticket id, vpn
    # config id, transaction id, gift code/id). Each entry is a bare id or a
    # 'kind:id' hint (e.g. 'ticket:1', 'gift:ABCD', 'config:42'); the episode
    # substitutes them into id-bearing GET routes (/support/tickets/:id,
    # /vpn/setup/:id, /user/transactions/:id, gift redemption lookups). Empty =>
    # the IDOR episode is SKIPPED (no probe ids configured) so it never
    # fabricates ids. Env: IDOR_PROBE_IDS (JSON list).
    idor_probe_ids: list[str] = Field(default_factory=list)

    # --- WS2 concurrency / double-spend critical-path -----------------------
    # WS2(b). Master switch for the concurrency/double-spend critical-path
    # episode. Effective ONLY when critical_path_routes is also non-empty
    # (mock-backed dev environment) — guarded identically to CRITICAL_PATH_TASK so it
    # can never fire real charges. False by default. Env: CONCURRENCY_ENABLED.
    concurrency_enabled: bool = False
    # WS2(b). Number of concurrent identical requests the double-spend episode
    # fires (topup/purchase/promo-activate) before asserting balance/expiry were
    # applied exactly ONCE. Bounded small to respect run cost/step caps.
    # Env: CONCURRENCY_FANOUT.
    concurrency_fanout: int = 5

    # --- partner program (separate account_type='partner' namespace) --------
    # The example partner portal is guarded by
    # PartnerJwtGuard, which REJECTS a VPN USER token (403). So it can only be
    # exercised with a real partner JWT. When email+password of a seeded APPROVED
    # partner are set, ultraQA mints a partner session (POST sut_partner_login_path)
    # and runs the partner episode: cabinet reads + a BOLA/IDOR probe. Empty creds
    # => the partner episode is SKIPPED. Creds are dev-only secrets (env, BR-010).
    sut_partner_email: str = Field("", repr=False)
    sut_partner_password: str = Field("", repr=False)
    sut_partner_login_path: str = "/partner/auth/login"
    # Read-only partner cabinet GET routes asserted to return 200 + well-formed.
    partner_read_routes: list[str] = Field(
        default_factory=lambda: [
            "/partner/cabinet",
            "/partner/payouts",
            "/partner/links",
            "/partner/promo",
            "/partner/materials",
            "/partner/me",
            "/partner/my_refers",
        ]
    )
    # FOREIGN ids (users/refers NOT owned by the seeded partner) for the partner
    # BOLA/IDOR probe: GET /partner/client_search/:userId and
    # /partner/refer_stats/:referId MUST refuse (403/404); a 200 with the foreign
    # user's balance/transactions is a CRITICAL cross-tenant leak. Empty => the
    # partner IDOR probe is skipped. Env: PARTNER_IDOR_PROBE_IDS (JSON list).
    partner_idor_probe_ids: list[str] = Field(default_factory=list)

    # --- wizard / branded-apps setup flow -----------------------------------
    # The in-app setup WIZARD (SetupWizard, reached from /account/subscriptions)
    # walks a user to a working VPN client via the branded apps. Its data comes
    # from GET /apps/downloads (native app binaries) + GET /vpn/setup/:id
    # (the subscription/config peerKey). When enabled, a USER-authed episode
    # asserts those endpoints are healthy (200 + well-formed + each app binary
    # actually downloads). Env: WIZARD_ENABLED.
    wizard_enabled: bool = True

    # --- UI / browser-crawl coverage (informational) ------------------------
    # Master toggle for the version-tied UI coverage ledger driven by the browser
    # crawler (it POSTs visited routes/tabs/modals/scenarios to /coverage/ui).
    # Informational only — the crawler drives UI coverage out-of-band, so the
    # scheduler's episode flow is unchanged by this flag. Env: UI_COVERAGE_ENABLED.
    ui_coverage_enabled: bool = True

    # --- SUT identity (BR-013) ----------------------------------------------
    # A seeded, disposable, NON-admin user credential (initData/JWT). Never an
    # admin token. From env only (BR-010). Empty => unauthenticated reads only.
    sut_user_token: str = Field("", repr=False)
    # Reserved settings for read-only SUT database access.
    sut_pg_dsn: str = Field("", repr=False)
    sut_mongo_url: str = Field("", repr=False)

    # --- authenticated SUT session (Telegram Mini App) ----------------------
    # When set, ultraQA mints a NON-admin USER session at sweep start by forging
    # a cryptographically-valid Telegram WebApp initData (HMAC keyed by the bot
    # token) and POSTing it to ``sut_login_path``. This is the standard Mini App
    # auth path — no admin, no bypass. ADMIN_IDS is empty on the SUT so any tg_id
    # resolves to role=USER; the bootstrap aborts if the returned role != USER.
    # The bot token is a secret from env only (BR-010); empty => unauth reads.
    sut_bot_token: str = Field("", repr=False)
    sut_login_path: str = "/auth/telegram-login"
    # Disposable, high tg_id (never a real/admin user) for the synthetic tester.
    sut_tg_id: int = 999000111

    # --- MCP browser tooling (degradation-tolerant, optional) -------
    # MCP server endpoints. Empty => that browser tool is disabled and the agent
    # runs API-only rather than crashing (D8 / graceful degradation).
    mcp_playwright_url: str = ""
    mcp_chrome_devtools_url: str = ""

    # --- oracle (spec_lookup) -----------------------------------------------
    # Path to the SUT's spec/oracle docs (mounted read-only into the container).
    oracle_docs_path: str = "/oracle"
    # WS4. Plain-text/markdown spec file or directory ingested into oracle_chunks
    # with NO embeddings (lexical FTS/trigram only). Distinct from the legacy
    # oracle_docs_path (pgvector). Empty => no plain-text ingest at startup;
    # spec_lookup still works over whatever rows already exist.
    oracle_spec_path: str = ""
    # WS4. Lexical retrieval strategy in make_spec_lookup: 'websearch' =>
    # websearch_to_tsquery full-text ranking; 'trigram' => pg_trgm similarity().
    # Both avoid embed_texts entirely. Any other value falls back to 'websearch'.
    oracle_lexical_mode: str = "websearch"

    # --- evidence-grounded verifier / triage --------------------------------
    # Read-only cross-reference sources the verifier uses to adjudicate findings
    # (kill noise, auto-close non-bugs). Empty => that evidence source is skipped
    # (and "no evidence" findings can't be auto-dismissed → needs_human).
    verify_enabled: bool = True
    sut_source_path: str = ""  # e.g. /path/to/sut/src (read-only)
    sut_log_container: str = ""  # e.g. sut-backend (read via `docker logs`)
    # Confidence gate to AUTO-DISMISS a non-critical, non-auth finding (else
    # needs_human). 0.85 is the cross-team consensus threshold.
    verify_confidence: float = 0.85
    verify_max: int = 60  # max findings adjudicated per sweep

    # --- version-aware skipping (token saving) ------------------------------
    # Skip any episode already run against the SUT's CURRENT build version, so an
    # unchanged container is not re-tested every sweep (re-running the identical
    # image only re-finds the same bugs — wasted LLM budget + duplicate noise).
    # When a new image is deployed the version changes and every episode reruns.
    # Findings are tagged with the version regardless. False => always re-run.
    skip_tested_episodes: bool = True
    # Optional HTTP fallback for the version probe when docker (sut_log_container)
    # is unreachable: a route whose JSON body carries a version/build/commit field
    # (e.g. "/health", "/version"). Empty => docker-only (image id). The primary
    # source is always the running container's image id.
    sut_version_path: str = ""

    # --- sweep cadence + ReAct bounds (BR-014) ------------------------------
    poll_interval_seconds: int = 900  # explore-sweep every 15 min (24/7)
    sweep_enabled: bool = True
    # Per-request HTTP timeout for the SUT API tool (seconds).
    probe_timeout_seconds: float = 15.0
    # Hard caps on one ReAct episode so a loop can neither run forever nor
    # overspend (BR-014; complements the per-call BR-006 ceiling).
    max_steps: int = 40
    run_max_cost_usd: float = 0.50

    def validate_safety(self) -> None:
        """Fail-closed start check (BR-011). Raise unless safely configured.

        Called at app/worker startup. Refuses to run against anything but a
        dev environment: ``env`` must be ``dev`` and the allowlist must be non-empty
        (an empty allowlist would otherwise mean "match nothing", which is safe,
        but we refuse loudly so a misconfigured deploy never silently no-ops).
        """
        if self.env != "dev":
            raise RuntimeError(
                f"ultraQA refuses to start: ENV={self.env!r} (must be 'dev' — BR-011)"
            )
        if not self.sut_allowlist:
            raise RuntimeError(
                "ultraQA refuses to start: empty SUT_ALLOWLIST (no target pinned — BR-011)"
            )


@lru_cache
def get_settings() -> Settings:
    return Settings()
