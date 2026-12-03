"""@spec BR-013 / catalog — auth initData forge validity + safe-read catalog."""

from __future__ import annotations

import hashlib
import hmac
from urllib.parse import parse_qs

from ultraqa_agent import catalog
from ultraqa_agent.auth import forge_init_data


def test_forged_init_data_hash_validates_like_the_server():
    bot = "123456:TESTBOTTOKEN"
    init = forge_init_data(bot, 999000111, now=1700000000)
    params = {k: v[0] for k, v in parse_qs(init, keep_blank_values=True).items()}
    got = params.pop("hash")
    # Recompute exactly as auth.service.ts validateTelegramInitData does.
    dcs = "\n".join(f"{k}={params[k]}" for k in sorted(params))
    secret = hmac.new(b"WebAppData", bot.encode(), hashlib.sha256).digest()
    expected = hmac.new(secret, dcs.encode(), hashlib.sha256).hexdigest()
    assert got == expected


def test_catalog_is_safe_read_only():
    # Through the real guard: every catalog route is allowed as a GET (ok-read)
    # and DENIED as a mutation (no safe-write listed) — so even if the model
    # tried to POST a catalog path it is blocked (BR-012).
    from ultraqa_agent.guard import GuardPolicy
    from ultraqa_agent.settings import _DEFAULT_DESTRUCTIVE_ROUTES

    seeds = catalog.coverage_seeds()
    assert seeds, "catalog must seed routes"
    assert all(tier == "safe" for _kind, _path, tier in seeds)
    pol = GuardPolicy(
        allowlist=["sut-backend:3000"],
        destructive_routes=_DEFAULT_DESTRUCTIVE_ROUTES,
        safe_write_routes=[],
    )
    for _kind, path, _tier in seeds:
        url = f"http://sut-backend:3000{path}"
        assert pol.classify("GET", url).allowed, f"GET should be allowed: {path}"
        assert not pol.classify("POST", url).allowed, f"POST must be denied: {path}"


def test_every_domain_builds_a_task():
    for domain in catalog.DOMAINS:
        task = catalog.domain_task(domain)
        assert "mutate" in task.lower() or "do not" in task.lower()
        assert task.strip()


def test_admin_domain_expects_rbac_refusal():
    task = catalog.domain_task("admin")
    assert "403" in task and "admin" in task.lower()
