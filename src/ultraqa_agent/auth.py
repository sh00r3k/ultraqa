"""Authenticated SUT session bootstrap — Telegram Mini App (non-admin USER).

ultraQA forges a cryptographically-valid Telegram WebApp ``initData`` (HMAC keyed
by the bot token it holds — the same secret the server verifies with) and POSTs
it to the public ``/auth/telegram-login`` to mint a USER JWT. This is the
standard Mini App auth path, proven against the dev SUT — no admin, no bypass.
``ADMIN_IDS`` is empty on the SUT so any tg_id resolves to role=USER; we still
assert ``role == USER`` and abort otherwise (BR-013).

The bot token is a secret loaded from settings/env only (BR-010).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from typing import Any
from urllib.parse import urlencode

import httpx
from agentkit import get_logger

log = get_logger("ultraqa.auth")


def forge_init_data(bot_token: str, tg_id: int, *, now: int | None = None) -> str:
    """Build a valid Telegram WebApp initData string for a disposable user.

    secret = HMAC_SHA256(key="WebAppData", msg=bot_token); then
    hash = HMAC_SHA256(key=secret, msg=data_check_string) where data_check_string
    is the sorted ``k=v`` lines (excluding ``hash``) joined by newlines.
    """
    user = json.dumps(
        {
            "id": tg_id,
            "first_name": "ultraQA",
            "last_name": "Bot",
            "username": "ultraqa_disposable",
            "language_code": "en",
        },
        separators=(",", ":"),
    )
    params: dict[str, str] = {
        "auth_date": str(now if now is not None else int(time.time())),
        "query_id": "AAEcDEF",
        "user": user,
    }
    dcs = "\n".join(f"{k}={params[k]}" for k in sorted(params))
    secret = hmac.new(b"WebAppData", bot_token.encode(), hashlib.sha256).digest()
    params["hash"] = hmac.new(secret, dcs.encode(), hashlib.sha256).hexdigest()
    return urlencode(params)


class AuthError(RuntimeError):
    """Raised when the SUT session could not be obtained as a non-admin USER."""


async def obtain_session(settings: Any, *, now: int | None = None) -> str | None:
    """Mint a non-admin USER session token, or return None if not configured.

    Returns the bearer ``access_token`` on success. Raises :class:`AuthError` if
    the SUT responds with a non-USER role (fail-closed — never proceed as admin).
    """
    bot_token = getattr(settings, "sut_bot_token", "")
    if not bot_token:
        log.info("auth.disabled", reason="no SUT_BOT_TOKEN; unauthenticated reads only")
        return None

    init_data = forge_init_data(bot_token, settings.sut_tg_id, now=now)
    base = settings.sut_base_url.rstrip("/")
    url = f"{base}{settings.sut_login_path}"
    try:
        async with httpx.AsyncClient(timeout=settings.probe_timeout_seconds) as client:
            resp = await client.post(url, json={"initData": init_data})
            resp.raise_for_status()
            data = resp.json()
    except Exception as exc:
        log.warning("auth.login_failed", error=str(exc))
        return None

    role = str((data.get("user") or {}).get("role", "")).upper()
    if role != "USER":
        # Never operate with an unexpected/elevated identity.
        raise AuthError(f"refusing session: role={role!r} (expected USER) — BR-013")
    token = data.get("access_token")
    if not isinstance(token, str) or not token:
        log.warning("auth.no_token")
        return None
    log.info("auth.session_ok", role=role, tg_id=settings.sut_tg_id)
    return token


async def obtain_partner_session(settings: Any) -> str | None:
    """Mint a PARTNER cabinet session (email+password login), or None if unset.

    Distinct identity from the VPN USER session: the partner program is a separate
    ``account_type='partner'`` namespace guarded by PartnerJwtGuard (which rejects
    a VPN USER token with 403), so the partner cabinet can only be exercised with a
    real partner JWT. Returns the bearer ``access_token``. Fail-closed: aborts via
    :class:`AuthError` if the SUT hands back a non-partner identity (never operate
    the partner episode as anything but a partner). Empty creds => None (skip).
    """
    email = getattr(settings, "sut_partner_email", "") or ""
    password = getattr(settings, "sut_partner_password", "") or ""
    if not email or not password:
        log.info("auth.partner_disabled", reason="no SUT_PARTNER_EMAIL/PASSWORD")
        return None

    base = settings.sut_base_url.rstrip("/")
    url = f"{base}{settings.sut_partner_login_path}"
    try:
        async with httpx.AsyncClient(timeout=settings.probe_timeout_seconds) as client:
            resp = await client.post(url, json={"email": email, "password": password})
            resp.raise_for_status()
            data = resp.json()
    except Exception as exc:
        log.warning("auth.partner_login_failed", error=str(exc))
        return None

    acct = str((data.get("user") or {}).get("account_type", "")).lower()
    if acct and acct != "partner":
        raise AuthError(f"refusing partner session: account_type={acct!r} (expected partner)")
    token = data.get("access_token")
    if not isinstance(token, str) or not token:
        log.warning("auth.partner_no_token")
        return None
    log.info("auth.partner_session_ok", status=data.get("status"))
    return token
