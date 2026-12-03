"""HS256 JWT verification — agents never run login, the host mints tokens.

Agents share one Principal contract.
The host (acme backend / partner panel / internal tooling) signs a short-lived
token asserting {tenant, sub, role}; the agent verifies the signature with the
shared secret and derives a Principal. No DB lookup, no session.

This module is the **framework-free** auth contract: ``Principal``,
``verify_token`` and ``verify_webhook_signature`` are pure (stdlib + PyJWT only)
and carry no FastAPI dependency. The FastAPI adapters
(``make_principal_dependency`` / ``require_admin``) live in :mod:`agentkit.web`;
they are re-exported from here at import time for backward compatibility so
existing ``from agentkit.auth import make_principal_dependency`` callers keep
working.
"""

from __future__ import annotations

import hmac
from dataclasses import dataclass
from hashlib import sha256

import jwt
from starlette.exceptions import HTTPException
from starlette.status import HTTP_401_UNAUTHORIZED


@dataclass(frozen=True)
class Principal:
    sub: str
    tenant: str
    role: str
    name: str | None = None

    @property
    def is_admin(self) -> bool:
        return self.role in ("admin", "manager")


class AuthError(HTTPException):
    """401 on any auth failure.

    Subclasses Starlette's ``HTTPException`` (the ASGI substrate, not the
    application web framework) so FastAPI's built-in handler still renders a
    clean ``401`` with this detail, while keeping the auth contract free of a
    direct ``fastapi`` import.
    """

    def __init__(self, detail: str) -> None:
        super().__init__(status_code=HTTP_401_UNAUTHORIZED, detail=detail)


def verify_token(
    token: str, *, secret: str, algorithms: list[str], audience: str | None
) -> Principal:
    """Decode + validate a host token. Raises AuthError (401) on any problem."""
    if not secret:
        raise AuthError("auth not configured")
    try:
        claims = jwt.decode(
            token,
            secret,
            algorithms=algorithms,
            audience=audience,
            options={"require": ["exp", "sub"]},
        )
    except jwt.ExpiredSignatureError as exc:
        raise AuthError("token expired") from exc
    except jwt.PyJWTError as exc:
        raise AuthError("invalid token") from exc

    # Require an explicit `tenant` claim — do NOT fall back to `iss` (AF-06):
    # an `iss` is an issuer identity, not a tenant authorization scope, and
    # silently treating it as the tenant is an implicit trust expansion once
    # any agent begins enforcing tenant scoping.
    tenant = claims.get("tenant")
    role = claims.get("role")
    if not tenant or not role:
        raise AuthError("token missing tenant/role")
    return Principal(
        sub=str(claims["sub"]), tenant=str(tenant), role=str(role), name=claims.get("name")
    )


def verify_webhook_signature(raw: bytes, header: str | None, secret: str) -> bool:
    """Constant-time HMAC-SHA256 check for inbound webhook bodies (pure, stdlib).

    Computes ``HMAC-SHA256(secret, raw)`` and compares it against the hex digest
    carried in ``header`` using :func:`hmac.compare_digest`, so all agents share
    one signing scheme. An optional ``sha256=`` prefix (GitHub / Sentry style) is
    tolerated. Returns ``False`` — never raises — when the secret is unset, the
    header is missing/blank, or the digests differ; the route layer turns that
    into a 401.
    """
    if not secret or not header:
        return False
    candidate = header.strip()
    if candidate.lower().startswith("sha256="):
        candidate = candidate[len("sha256=") :]
    expected = hmac.new(secret.encode(), raw, sha256).hexdigest()
    return hmac.compare_digest(expected, candidate)


# Backward-compatible re-exports of the FastAPI adapters. These now live in
# `agentkit.web` (which imports the pure symbols above); importing them here at
# module bottom keeps `from agentkit.auth import make_principal_dependency,
# require_admin` working for existing consumers without dragging fastapi into
# the pure path until the adapters are actually used.
from agentkit.web import make_principal_dependency, require_admin  # noqa: E402

__all__ = [
    "AuthError",
    "Principal",
    "make_principal_dependency",
    "require_admin",
    "verify_token",
    "verify_webhook_signature",
]
