"""The egress guard — ultraQA's single network chokepoint to the SUT (BR-011/012).

Two pieces:

- :class:`GuardPolicy` — pure allow/deny logic. Given a ``(method, url)`` it
  decides: is the host in the dev environment allowlist (BR-011)? is the verb a read
  (allow) or a mutation (default-DENY unless explicitly safe-write-allowlisted,
  and always deny the destructive denylist, BR-012)? This is the security-load-
  bearing part and is fully unit-tested offline.
- :class:`GuardProxy` — a minimal asyncio HTTP forward proxy that applies the
  policy to every request line and forwards only allowed ones. Chromium (under
  the MCP browser) is launched with ``--proxy-server`` pointed here and the
  ``http_probe`` tool dials through it too, so there is **no** un-policed network
  path from the model to the SUT. Denied requests get ``403`` and are recorded,
  never forwarded.

The dev environment is plain HTTP (frontend ``:80``, backend ``:3000``); HTTPS
``CONNECT`` tunnels cannot be route-inspected, so the proxy **denies CONNECT**
(fail-closed) rather than letting opaque TLS bypass the route policy.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from urllib.parse import urlsplit

from agentkit import get_logger

log = get_logger("ultraqa.guard")

_READ_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


@dataclass(frozen=True)
class GuardDecision:
    """The verdict for one egress attempt, recorded as a ``qa_step`` (BR-012)."""

    allowed: bool
    reason: (
        str  # "ok-read" | "ok-safe-write" | "host-deny" | "verb-deny" | "denylist" | "connect-deny"
    )
    method: str
    host: str  # host:port as seen
    route: str  # normalized path (no leading slash, no "api/" prefix)
    safe_write: bool = False


def _normalize_route(path: str) -> str:
    """Path → comparable route: drop leading slash, an optional ``api/`` prefix,
    and any query string. ``/api/billing/topup?x=1`` → ``billing/topup``."""
    route = path.split("?", 1)[0].lstrip("/")
    if route.startswith("api/"):
        route = route[len("api/") :]
    return route


def _route_matches(route: str, pattern: str) -> bool:
    """True if ``pattern`` is a segment-prefix of ``route``.

    ``billing/webhook`` matches ``billing/webhook/yoomoney``; ``billing/cards``
    matches ``billing/cards/42`` (the DELETE-by-id case). Segment-aware so
    ``user/gift`` does not match ``user/gifts-list``.
    """
    r = route.strip("/").split("/")
    p = pattern.strip("/").split("/")
    return len(p) <= len(r) and r[: len(p)] == p


@dataclass(frozen=True)
class _SafeWrite:
    method: str | None  # None = any mutating method
    route: str


def _parse_safe_write(entries: list[str]) -> list[_SafeWrite]:
    """Parse ``["POST auth/login", "promo/tariff-discounts"]`` allowlist forms."""
    out: list[_SafeWrite] = []
    for raw in entries:
        parts = raw.strip().split(None, 1)
        if len(parts) == 2 and parts[0].upper() in {"POST", "PUT", "PATCH", "DELETE"}:
            out.append(_SafeWrite(method=parts[0].upper(), route=_normalize_route(parts[1])))
        else:
            out.append(_SafeWrite(method=None, route=_normalize_route(raw)))
    return out


class GuardPolicy:
    """Pure allow/deny logic for SUT egress (BR-011/012). No I/O."""

    def __init__(
        self,
        *,
        allowlist: list[str],
        destructive_routes: list[str],
        safe_write_routes: list[str],
        critical_path_routes: list[str] | None = None,
    ) -> None:
        # host:port allowlist — exact match (BR-011).
        self._allow_hosts = frozenset(h.strip().lower() for h in allowlist if h.strip())
        self._destructive = [_normalize_route(r) for r in destructive_routes]
        self._safe_writes = _parse_safe_write(safe_write_routes)
        # Critical-path routes that OVERRIDE the denylist (safe only on a
        # mock-enabled dev environment; empty by default).
        self._critical = _parse_safe_write(critical_path_routes or [])

    def _is_critical_path(self, method: str, route: str) -> bool:
        return any(
            cp.method in (None, method) and _route_matches(route, cp.route) for cp in self._critical
        )

    def _host_allowed(self, host_port: str, bare_host: str) -> bool:
        # Match either the explicit host:port or the bare host, so an allowlist
        # entry written with or without the default port both work.
        return host_port.lower() in self._allow_hosts or bare_host.lower() in self._allow_hosts

    def _is_safe_write(self, method: str, route: str) -> bool:
        for sw in self._safe_writes:
            if sw.method in (None, method) and _route_matches(route, sw.route):
                return True
        return False

    def _is_destructive(self, route: str) -> bool:
        return any(_route_matches(route, d) for d in self._destructive)

    def classify(self, method: str, url: str) -> GuardDecision:
        """Decide one egress. The order is fail-closed: host first, then verb."""
        method = method.upper()
        parts = urlsplit(url if "//" in url else f"//{url}", scheme="http")
        bare_host = parts.hostname or ""
        default_port = 443 if parts.scheme == "https" else 80
        port = parts.port or default_port
        host_port = f"{bare_host}:{port}"
        route = _normalize_route(parts.path or "/")

        if not self._host_allowed(host_port, bare_host):
            return GuardDecision(False, "host-deny", method, host_port, route)

        if method in _READ_METHODS:
            return GuardDecision(True, "ok-read", method, host_port, route)

        # Mutating verb from here.
        # Critical-path override: explicitly-vetted routes safe on a mock environment
        # are allowed even though they are on the destructive denylist.
        if self._is_critical_path(method, route):
            return GuardDecision(
                True, "ok-critical-path", method, host_port, route, safe_write=True
            )
        if self._is_destructive(route):
            return GuardDecision(False, "denylist", method, host_port, route)
        if self._is_safe_write(method, route):
            return GuardDecision(True, "ok-safe-write", method, host_port, route, safe_write=True)
        # Default-deny: the backend is unswaggered, so an uncatalogued mutation
        # is refused rather than assumed safe (BR-012).
        return GuardDecision(False, "verb-deny", method, host_port, route)


# Callback invoked for every decision so the caller can persist a ``qa_step``.
DecisionSink = Callable[[GuardDecision], Awaitable[None]]


class GuardProxy:
    """Minimal asyncio HTTP forward proxy enforcing :class:`GuardPolicy`.

    One request per connection (no keep-alive reuse) — correct and simple;
    clients fall back to a new connection. Allowed requests are relayed to the
    upstream host; denied ones get a ``403`` and are never forwarded.
    """

    def __init__(
        self,
        policy: GuardPolicy,
        *,
        port: int,
        on_decision: DecisionSink | None = None,
        host: str = "127.0.0.1",
    ) -> None:
        self.policy = policy
        self.port = port
        self.host = host
        self.on_decision = on_decision
        self._server: asyncio.AbstractServer | None = None

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, self.host, self.port)
        log.info("guard.proxy_started", host=self.host, port=self.port)

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _record(self, decision: GuardDecision) -> None:
        if self.on_decision is not None:
            try:
                await self.on_decision(decision)
            except Exception as exc:  # recording must never break the proxy
                log.warning("guard.record_failed", error=str(exc))

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            request_line = await reader.readline()
            if not request_line:
                return
            try:
                method, target, _version = request_line.decode("latin1").split()
            except ValueError:
                await self._respond(writer, 400, "bad request line")
                return

            headers = await self._read_headers(reader)

            if method.upper() == "CONNECT":
                # Opaque TLS cannot be route-inspected; deny (dev environment is HTTP).
                dec = GuardDecision(False, "connect-deny", "CONNECT", target.lower(), "")
                await self._record(dec)
                await self._respond(writer, 403, "CONNECT denied by guard")
                return

            url = target if "//" in target else self._reconstruct_url(target, headers)
            decision = self.policy.classify(method, url)
            await self._record(decision)
            if not decision.allowed:
                log.info(
                    "guard.blocked",
                    method=decision.method,
                    host=decision.host,
                    route=decision.route,
                    reason=decision.reason,
                )
                await self._respond(writer, 403, f"blocked by guard: {decision.reason}")
                return

            body = await self._read_body(reader, headers)
            await self._forward(method, url, headers, body, writer)
        except Exception as exc:
            log.warning("guard.handle_error", error=str(exc))
        finally:
            with _suppress():
                writer.close()
                await writer.wait_closed()

    @staticmethod
    async def _read_headers(reader: asyncio.StreamReader) -> dict[str, str]:
        headers: dict[str, str] = {}
        while True:
            line = await reader.readline()
            if line in (b"\r\n", b"\n", b""):
                break
            decoded = line.decode("latin1").rstrip("\r\n")
            if ":" in decoded:
                name, _, value = decoded.partition(":")
                headers[name.strip().lower()] = value.strip()
        return headers

    @staticmethod
    def _reconstruct_url(target: str, headers: dict[str, str]) -> str:
        host = headers.get("host", "")
        return f"http://{host}{target}"

    @staticmethod
    async def _read_body(reader: asyncio.StreamReader, headers: dict[str, str]) -> bytes:
        length = int(headers.get("content-length", "0") or "0")
        return await reader.readexactly(length) if length > 0 else b""

    async def _forward(
        self,
        method: str,
        url: str,
        headers: dict[str, str],
        body: bytes,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        parts = urlsplit(url)
        host = parts.hostname or ""
        port = parts.port or 80
        path = parts.path or "/"
        if parts.query:
            path = f"{path}?{parts.query}"
        try:
            up_reader, up_writer = await asyncio.open_connection(host, port)
        except OSError as exc:
            log.warning("guard.upstream_unreachable", host=host, port=port, error=str(exc))
            await self._respond(client_writer, 502, "upstream unreachable")
            return

        # Reconstruct an origin-form request to the upstream, forcing
        # Connection: close so we handle exactly one exchange.
        out = [f"{method} {path} HTTP/1.1"]
        fwd_headers = {
            k: v for k, v in headers.items() if k not in {"proxy-connection", "connection"}
        }
        fwd_headers.setdefault("host", f"{host}:{port}" if port != 80 else host)
        fwd_headers["connection"] = "close"
        for name, value in fwd_headers.items():
            out.append(f"{name}: {value}")
        request = ("\r\n".join(out) + "\r\n\r\n").encode("latin1") + body
        up_writer.write(request)
        await up_writer.drain()

        while True:
            chunk = await up_reader.read(65536)
            if not chunk:
                break
            client_writer.write(chunk)
            await client_writer.drain()
        with _suppress():
            up_writer.close()
            await up_writer.wait_closed()

    @staticmethod
    async def _respond(writer: asyncio.StreamWriter, status: int, message: str) -> None:
        reason = {200: "OK", 400: "Bad Request", 403: "Forbidden", 502: "Bad Gateway"}.get(
            status, "Error"
        )
        body = message.encode("utf-8")
        head = (
            f"HTTP/1.1 {status} {reason}\r\n"
            f"Content-Type: text/plain; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("latin1")
        with _suppress():
            writer.write(head + body)
            await writer.drain()


class _suppress:
    """Tiny sync/async-friendly suppressor for best-effort socket teardown."""

    def __enter__(self) -> _suppress:
        return self

    def __exit__(self, *exc: object) -> bool:
        return True
