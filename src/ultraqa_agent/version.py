"""SUT version probe — identifies the deployed container build (read-only).

Why this exists: re-running the IDENTICAL container can only re-find the same
bugs, so it wastes LLM budget and spams duplicate findings. Each sweep first
resolves the SUT's current version; findings are tagged with it, and any episode
already run against that exact version is SKIPPED on later sweeps. When a new
image is deployed the version changes and every episode runs again from scratch.

Primary source is the running container's image id (``docker inspect``) — the
same read-only docker access the verifier already uses for logs/source, so it
needs no SUT cooperation and changes precisely when a new image is deployed. An
optional HTTP version endpoint (``SUT_VERSION_PATH``) is a fallback for deploys
without docker reach. Best-effort throughout: any failure yields ``None``, which
DISABLES skipping (fail-open to full coverage) — work is never skipped on an
unknown version.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any

from agentkit import get_logger

log = get_logger("ultraqa.version")

# Body keys (case-insensitive) a JSON health/version endpoint commonly exposes.
_VERSION_KEYS = frozenset(
    {
        "version",
        "appversion",
        "app_version",
        "build",
        "buildversion",
        "build_version",
        "gitsha",
        "git_sha",
        "commit",
        "revision",
        "sha",
        "release",
    }
)


def _short(image_ref: str) -> str:
    """Normalize ``sha256:<hex>`` (or a bare tag) to a stable short token."""
    s = image_ref.strip()
    if s.startswith("sha256:"):
        s = s[len("sha256:") :]
    return s[:12]


async def _docker_image_id(container: str) -> str | None:
    """Return the running container's image id via ``docker inspect`` (read-only).

    Returns the 12-char short image digest, or None on any failure / missing
    container / absent docker binary — never raises.
    """
    try:
        proc = await asyncio.create_subprocess_exec(
            "docker",
            "inspect",
            "--format",
            "{{.Image}}",
            container,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=10)
    except (OSError, TimeoutError) as exc:
        log.warning("version.docker_inspect_failed", container=container, error=str(exc))
        return None
    if proc.returncode != 0:
        return None
    short = _short(out.decode("utf-8", errors="replace"))
    return short or None


def _extract_from_body(text: str) -> str | None:
    """Pull a version-ish value from a JSON body (top level + one nested level)."""
    try:
        obj = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return None
    if not isinstance(obj, dict):
        return None
    candidates: list[dict[str, Any]] = [obj]
    for v in obj.values():
        if isinstance(v, dict):
            candidates.append(v)
    for d in candidates:
        for k, val in d.items():
            if not (isinstance(k, str) and k.lower() in _VERSION_KEYS):
                continue
            if isinstance(val, (str, int, float)):
                s = str(val).strip()
                if s:
                    return s[:64]
    return None


async def _http_version(settings: Any) -> str | None:
    """Fallback: GET ``SUT_VERSION_PATH`` and parse a version from the JSON body."""
    path = getattr(settings, "sut_version_path", "") or ""
    if not path:
        return None
    import httpx

    base = str(settings.sut_base_url).rstrip("/")
    url = f"{base}/{path.lstrip('/')}"
    token = getattr(settings, "sut_user_token", "") or ""
    headers = {"authorization": f"Bearer {token}"} if token else {}
    try:
        async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
            resp = await client.get(url, headers=headers)
    except Exception as exc:
        log.warning("version.http_failed", url=url, error=str(exc))
        return None
    if resp.status_code >= 400:
        return None
    return _extract_from_body(resp.text)


async def sut_version(settings: Any) -> str | None:
    """Resolve the SUT's current build version, or None if undeterminable.

    Prefers the running container's image id (docker, read-only); falls back to
    an HTTP version endpoint. None means "unknown" → the caller must NOT skip any
    episode (fail-open to full coverage).
    """
    container = getattr(settings, "sut_log_container", "") or ""
    if container:
        v = await _docker_image_id(container)
        if v:
            return v
    return await _http_version(settings)
