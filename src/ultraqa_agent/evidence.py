"""Evidence gathering for the verifier — READ-ONLY cross-referencing.

The verifier grounds every verdict in the SUT's own artifacts so it never
adjudicates from priors ("no evidence, no verdict"): the backend SOURCE (is the
observed behavior intentional in code?), the runtime LOGS (is there a stack
trace proving a real 5xx?), and the spec/oracle. All read-only; nothing here
mutates the SUT or breaches the guard envelope. Source + logs are read on the
dev host where ultraQA runs (source files + `docker logs`), never via the
docker socket.
"""

from __future__ import annotations

import asyncio
import re
from pathlib import Path
from typing import Any

from agentkit import get_logger

log = get_logger("ultraqa.evidence")

_ANSI = re.compile(r"\x1b\[[0-9;]*m")
_MAX_SRC_CHARS = 2500
_MAX_LOG_CHARS = 2500
_NEST_DECO = r"@(?:Get|Post|Put|Patch|Delete)"


def _norm_route(target: str) -> str:
    r = target.split("?", 1)[0].lstrip("/")
    if r.startswith("api/"):
        r = r[4:]
    return r


def _route_segments(route: str) -> list[str]:
    """Concrete path segments (placeholders like ``:id``/``1`` stripped)."""
    out: list[str] = []
    for s in route.split("/"):
        s = s.split(":", 1)[0]
        if s and not s.isdigit():
            out.append(s)
    return out


def _deco_regexes(last: str, segs: list[str]) -> list[re.Pattern[str]]:
    """Regexes matching a Nest @Get/@Post/... decorator for this route.

    Tolerates ``:id`` placeholders inside the decorator's string argument, so a
    route's last segment (``message``) matches ``@Post('tickets/:id/message')``
    and the full sub-path matches even with placeholders interleaved. Matches the
    last segment as a path component (start-of-arg or after a ``/``).
    """
    pats: list[re.Pattern[str]] = []
    subsegs = [s for s in segs[1:] if s] if len(segs) > 1 else []
    needles = [n for n in (last, "/".join(subsegs)) if n]
    for n in needles:
        esc = re.escape(n)
        # decorator arg opens with a quote; the needle is a path component either
        # right at the arg start, or after a '/' (possibly past :id placeholders).
        pats.append(re.compile(rf"{_NEST_DECO}\(\s*['\"]{esc}\b"))
        pats.append(re.compile(rf"{_NEST_DECO}\(\s*['\"][^'\"]*?/{esc}\b"))
    return pats


def _find_handler_file(root: Path, domain: str, last: str, segs: list[str]) -> Path | None:
    """Locate the controller handling the route by walking the WHOLE src tree.

    Preference order (RULE V5):
      1. a file under a directory named for the ``domain`` whose Nest decorator
         (@Get/@Post/...) argument matches the route's last segment or sub-path;
      2. ANY file whose decorator matches the last segment / sub-path;
      3. any *.controller.* under a directory named for the domain (path-segment
         match, e.g. ``*/support/*``);
      4. ``<root>/<domain>/<domain>.controller.{ts,js}`` if present.
    """
    deco_pats = _deco_regexes(last, segs)
    in_domain_match: Path | None = None
    any_match: Path | None = None
    domain_ctrl: Path | None = None
    try:
        candidates = sorted(root.rglob("*.controller.*"))
    except OSError:
        candidates = []
    for p in candidates:
        if p.suffix not in (".ts", ".js"):
            continue
        rel_lower = str(p).lower()
        under_domain = f"/{domain}/" in rel_lower or p.parent.name == domain
        if under_domain and domain_ctrl is None and p.stem == f"{domain}.controller":
            domain_ctrl = p
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        hit = any(rx.search(text) for rx in deco_pats)
        if hit:
            if under_domain and in_domain_match is None:
                in_domain_match = p
            if any_match is None:
                any_match = p
        if under_domain and domain_ctrl is None and p.parent.name == domain:
            domain_ctrl = p
    return in_domain_match or any_match or domain_ctrl


def _extract_handler_block(ctrl: Path, last: str, segs: list[str]) -> tuple[str, str]:
    """Return (rendered controller block, inferred handler method name)."""
    try:
        lines = ctrl.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        log.warning("evidence.read_source_failed", target=ctrl.name, error=str(exc))
        return "", ""
    deco_pats = _deco_regexes(last, segs)
    idx = 0
    handler = ""
    for i, ln in enumerate(lines):
        if any(rx.search(ln) for rx in deco_pats):
            idx = i
            for j in range(i, min(i + 6, len(lines))):
                m = re.search(r"\b(\w+)\s*\(", lines[j])
                if m and lines[j].strip() and not lines[j].lstrip().startswith("@"):
                    handler = m.group(1)
                    break
            break
    block = f"// {ctrl.name}\n" + "\n".join(lines[max(0, idx - 6) : idx + 18])
    return block, handler


def _read_service_block(ctrl: Path, handler: str, last: str) -> str:
    """Pull the service/repository method body matching the handler/route name."""
    needle = handler or last
    if not needle:
        return ""
    parent = ctrl.parent
    for name in (
        ctrl.name.replace(".controller.", ".service."),
        ctrl.name.replace(".controller.", ".repository."),
    ):
        svc = parent / name
        if not svc.is_file():
            continue
        try:
            slines = svc.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for i, ln in enumerate(slines):
            if needle in ln:
                return f"// {svc.name}\n" + "\n".join(slines[i : i + 22])
    return ""


async def read_source(settings: Any, target: str) -> str:
    """Return the SUT controller (+ service) source around the route in ``target``.

    Walks the WHOLE ``sut_source_path`` tree, matching Nest decorators
    (@Get/@Post/...) by the route's last segment or full sub-path, or by a file
    under a directory named for the domain (RULE V5). When the on-disk snapshot
    yields nothing — common because the snapshot is the stale "fix" branch and is
    missing handlers the running dev-latest image has (e.g. POST /support/tickets)
    — falls back to grepping the RUNNING container (read-only) so dev-latest-only
    endpoints are still found. All reads are read-only. Returns "" only when BOTH
    the tree walk and the container grep find nothing (→ verifier cannot
    auto-dismiss, but V1/V2 can still confirm without it).
    """
    src = getattr(settings, "sut_source_path", "")
    route = _norm_route(target)
    segs = _route_segments(route)
    domain = segs[0] if segs else ""
    last = segs[-1] if len(segs) > 1 else ""
    parts: list[str] = []
    if src and domain:
        ctrl = _find_handler_file(Path(src), domain, last, segs)
        if ctrl is not None:
            block, handler = _extract_handler_block(ctrl, last, segs)
            if block:
                parts.append(block)
            svc_block = _read_service_block(ctrl, handler, last)
            if svc_block:
                parts.append(svc_block)
    if parts:
        return "\n\n".join(parts)[:_MAX_SRC_CHARS]
    # Fallback: the on-disk snapshot found nothing — grep the running container.
    return await _grep_container_source(settings, route, last)


async def _grep_container_source(settings: Any, route: str, last: str) -> str:
    """Read-only grep of the RUNNING container for a route/decorator (RULE V6).

    Gated on ``sut_log_container``; bounded subprocess with a 15s timeout. Greps
    /app for the normalized route AND for the Nest decorator on the last segment.
    Truncated to ``_MAX_SRC_CHARS``. Returns "" on any OSError/TimeoutError or a
    missing container/docker binary — never raises.
    """
    container = getattr(settings, "sut_log_container", "")
    if not container:
        return ""
    # Build an ERE alternation: the literal route OR the Nest decorator on the
    # last segment. Single-quoted in the shell, so embedded single quotes are
    # avoided by using a double-quote char class for the decorator's quote.
    alts = [re.escape(route)]
    if last:
        alts.append(rf"@(Post|Get|Put|Patch|Delete)\([\"]?{re.escape(last)}")
    pattern = "|".join(alts)
    cmd = f"grep -rnE '{pattern}' /app 2>/dev/null | head -n 40"
    try:
        proc = await asyncio.create_subprocess_exec(
            "docker",
            "exec",
            container,
            "sh",
            "-c",
            cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=15)
    except (OSError, TimeoutError) as exc:
        log.warning("evidence.read_source_container_failed", route=route, error=str(exc))
        return ""
    text = _ANSI.sub("", out.decode("utf-8", errors="replace")).strip()
    if not text:
        return ""
    return ("// container grep /app\n" + text)[:_MAX_SRC_CHARS]


async def search_logs(settings: Any, query: str, *, since: str = "180s") -> str:
    """Tail recent SUT backend logs (optionally grepped) — for stack-trace proof.

    Runs ``docker logs --since <since> <container>`` (read-only) on the dev host
    and filters for the query / error markers. A 5xx with a matching stack trace
    is strong evidence the finding is REAL (never auto-dismissed as flaky).
    """
    container = getattr(settings, "sut_log_container", "")
    if not container:
        return ""
    try:
        proc = await asyncio.create_subprocess_exec(
            "docker",
            "logs",
            "--since",
            since,
            container,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=15)
    except (OSError, TimeoutError) as exc:
        log.warning("evidence.logs_failed", error=str(exc))
        return ""
    text = _ANSI.sub("", out.decode("utf-8", errors="replace"))
    terms = [t for t in (query or "").lower().split() if len(t) > 2]
    markers = ("error", "exception", "stack", " 500", "fail", "trace")
    hits = [
        ln
        for ln in text.splitlines()
        if any(m in ln.lower() for m in markers) or any(t in ln.lower() for t in terms)
    ]
    body = "\n".join(hits[-40:]) if hits else "(no error/stack-trace lines in recent logs)"
    return body[:_MAX_LOG_CHARS]
