#!/usr/bin/env python3
"""Thread-safe pinned keep-alive transport for verified direct connections.

Only targets already validated by ``security.URLSecurityPolicy`` and pinned to
an egress-verified IP are eligible. Proxy, synthetic-DNS and unverified paths
never enter the pool and keep using urllib in ``expert``.
"""

from __future__ import annotations

import http.client
import threading
import time
from collections import defaultdict, deque
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin, urlsplit

import security
from security import URLSecurityError

REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
DEFAULT_IDLE_TIMEOUT_S = 30.0
DEFAULT_MAX_IDLE_PER_KEY = 8
_STALE_ERRORS = (
    http.client.RemoteDisconnected,
    http.client.BadStatusLine,
    BrokenPipeError,
    ConnectionResetError,
    ConnectionAbortedError,
)


def is_direct_pinned(target: Any) -> bool:
    return bool(
        getattr(target, "scheme", "") in ("http", "https")
        and target.egress_verified
        and target.pinned_ip
        and not target.via_proxy
        and not target.synthetic_dns
    )


def make_pool_key(target: Any) -> tuple[str, str, int, str, str, bool, bool]:
    direct = is_direct_pinned(target)
    return (
        target.scheme,
        target.host,
        int(target.port),
        str(target.pinned_ip or ""),
        str(target.proxy_policy),
        bool(target.allow_private),
        direct,
    )


class FallbackToUnpooled(Exception):
    """A validated redirect left the direct-pinned path; redo via urllib."""


class DirectSecurityError(URLSecurityError):
    def __init__(self, message: str, hops: list[dict[str, Any]]):
        super().__init__(message)
        self.hops = [dict(hop) for hop in hops]


@dataclass
class _IdleConnection:
    conn: http.client.HTTPConnection
    ssl_context: Any
    idle_since: float
    connection_id: int


@dataclass
class _Lease:
    conn: http.client.HTTPConnection
    reused: bool
    connection_id: int
    ssl_context: Any = None


@dataclass
class _Exchange:
    status: int
    headers: dict[str, str]
    raw_body: bytes
    too_big: bool
    reusable: bool
    connection_reused: bool
    connection_id: int


@dataclass
class DirectResponse:
    status: int
    headers: dict[str, str] = field(default_factory=dict)
    raw_body: bytes = b""
    too_big: bool = False
    final_url: str = ""
    redirects: list[dict[str, Any]] = field(default_factory=list)
    connection_reused: bool = False
    connection_id: int | None = None


class _StaleLink(Exception):
    def __init__(self, original: BaseException):
        super().__init__(str(original))
        self.original = original


def _socket_of(resp: Any, conn: http.client.HTTPConnection):
    sock = getattr(conn, "sock", None)
    if sock is not None:
        return sock
    try:
        return resp.fp.raw._sock
    except AttributeError:
        return None


def _read_response_bounded(
    conn: http.client.HTTPConnection,
    resp: http.client.HTTPResponse,
    max_bytes: int,
    deadline: float | None,
) -> tuple[bytes, bool]:
    chunks: list[bytes] = []
    total = 0
    while total <= max_bytes:
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("读取超过总超时")
            sock = _socket_of(resp, conn)
            if sock is not None:
                try:
                    sock.settimeout(max(0.001, remaining))
                except OSError:
                    pass
        want = min(65_536, max_bytes + 1 - total)
        if want <= 0:
            break
        chunk = resp.read(want)
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    raw = b"".join(chunks)
    return raw[: max_bytes + 1], total > max_bytes


class PinnedConnectionPool:
    """Bounded idle pool. A leased connection belongs to exactly one thread."""

    def __init__(
        self,
        *,
        idle_timeout_s: float = DEFAULT_IDLE_TIMEOUT_S,
        max_idle_per_key: int = DEFAULT_MAX_IDLE_PER_KEY,
        clock: Callable[[], float] = time.monotonic,
    ):
        if not (isinstance(idle_timeout_s, (int, float)) and idle_timeout_s > 0):
            raise ValueError("idle_timeout_s 必须大于 0")
        if int(max_idle_per_key) < 1:
            raise ValueError("max_idle_per_key 必须为正整数")
        self.idle_timeout_s = float(idle_timeout_s)
        self.max_idle_per_key = int(max_idle_per_key)
        self._clock = clock
        self._lock = threading.RLock()
        self._idle: dict[tuple[Any, ...], deque[_IdleConnection]] = defaultdict(deque)
        self._next_id = 0
        self._in_use = 0
        self._stats = {
            "requests": 0,
            "connections_created": 0,
            "connections_reused": 0,
            "connections_closed": 0,
            "idle_timeouts": 0,
            "stale_retries": 0,
        }

    def _new_connection(self, target: Any, timeout: float, ssl_context: Any) -> tuple[http.client.HTTPConnection, int]:
        base = http.client.HTTPSConnection if target.scheme == "https" else http.client.HTTPConnection
        addresses = tuple(getattr(target, "pinned_ips", ()) or ()) or (target.pinned_ip,)
        cls = security._connection_class(base, (target.pinned_ip, target.host), addresses)
        if target.scheme == "https":
            conn = cls(target.host, int(target.port), timeout=timeout, context=ssl_context)
        else:
            conn = cls(target.host, int(target.port), timeout=timeout)
        self._next_id += 1
        conn._omni_connection_id = self._next_id  # type: ignore[attr-defined]
        return conn, self._next_id

    def _close_quietly(self, conn: http.client.HTTPConnection) -> None:
        try:
            conn.close()
        except OSError:
            return

    def _checkout(
        self,
        key: tuple[Any, ...],
        target: Any,
        timeout: float,
        ssl_context: Any,
        *,
        count_request: bool = True,
    ) -> _Lease:
        closed: list[http.client.HTTPConnection] = []
        lease: _Lease | None = None
        with self._lock:
            if count_request:
                self._stats["requests"] += 1
            queue = self._idle.get(key)
            now = self._clock()
            while queue:
                entry = queue.pop()
                fresh = (now - entry.idle_since) <= self.idle_timeout_s
                same_context = entry.ssl_context is ssl_context
                sock = getattr(entry.conn, "sock", None)
                if fresh and same_context and sock is not None and not getattr(sock, "_closed", False):
                    self._stats["connections_reused"] += 1
                    self._in_use += 1
                    lease = _Lease(entry.conn, True, entry.connection_id, entry.ssl_context)
                    break
                if not fresh:
                    self._stats["idle_timeouts"] += 1
                closed.append(entry.conn)
                self._stats["connections_closed"] += 1
            if queue is not None and not queue:
                self._idle.pop(key, None)
            if lease is None:
                self._stats["connections_created"] += 1
                conn, connection_id = self._new_connection(target, timeout, ssl_context)
                self._in_use += 1
                lease = _Lease(conn, False, connection_id, ssl_context)
        for conn in closed:
            self._close_quietly(conn)
        return lease

    def _checkin(self, lease: _Lease, key: tuple[Any, ...]) -> None:
        close = False
        with self._lock:
            self._in_use = max(0, self._in_use - 1)
            sock = getattr(lease.conn, "sock", None)
            if sock is None or getattr(sock, "_closed", False):
                close = True
                self._stats["connections_closed"] += 1
            else:
                queue = self._idle[key]
                while len(queue) >= self.max_idle_per_key:
                    oldest = queue.popleft()
                    self._close_quietly(oldest.conn)
                    self._stats["connections_closed"] += 1
                queue.append(_IdleConnection(lease.conn, lease.ssl_context, self._clock(), lease.connection_id))
        if close:
            self._close_quietly(lease.conn)

    def _discard(self, lease: _Lease) -> None:
        with self._lock:
            self._in_use = max(0, self._in_use - 1)
            self._stats["connections_closed"] += 1
        self._close_quietly(lease.conn)

    def _perform(
        self,
        lease: _Lease,
        target: Any,
        path: str,
        request_headers: dict[str, str],
        timeout: float,
        max_bytes: int,
        deadline: float | None,
    ) -> _Exchange:
        conn = lease.conn
        if conn.sock is not None:
            conn.sock.settimeout(timeout)
        try:
            conn.request("GET", path, headers=request_headers)
            resp = conn.getresponse()
        except _STALE_ERRORS as exc:
            raise _StaleLink(exc) from exc
        status = int(resp.status)
        resp_headers = {str(key).lower(): str(value) for key, value in resp.getheaders()}
        limit = min(max_bytes, 65_536) if status >= 400 else max_bytes
        raw, too_big = _read_response_bounded(conn, resp, limit, deadline)
        sock = getattr(conn, "sock", None)
        reusable = bool(
            not too_big
            and not resp.will_close
            and sock is not None
            and not getattr(sock, "_closed", False)
            and resp.isclosed()
        )
        if not reusable:
            try:
                resp.close()
            except (OSError, ValueError):
                reusable = False
        return _Exchange(
            status=status,
            headers=resp_headers,
            raw_body=raw,
            too_big=too_big,
            reusable=reusable,
            connection_reused=lease.reused,
            connection_id=lease.connection_id,
        )

    def request_on_target(
        self,
        target: Any,
        url: str,
        *,
        request_headers: dict[str, str],
        timeout: float,
        max_bytes: int,
        deadline: float | None,
        ssl_context: Any = None,
    ) -> _Exchange:
        if not is_direct_pinned(target):
            raise ValueError("只有直连且已校验钉住 IP 的目标可以进入连接池")
        key = make_pool_key(target)
        parts = urlsplit(url)
        path = parts.path or "/"
        if parts.query:
            path = f"{path}?{parts.query}"
        lease = self._checkout(key, target, timeout, ssl_context)
        retried = False
        while True:
            try:
                exchange = self._perform(lease, target, path, request_headers, timeout, max_bytes, deadline)
                break
            except _StaleLink as stale:
                self._discard(lease)
                if lease.reused and not retried:
                    retried = True
                    with self._lock:
                        self._stats["stale_retries"] += 1
                    lease = self._checkout(key, target, timeout, ssl_context, count_request=False)
                    continue
                raise stale.original from None
            except BaseException:
                self._discard(lease)
                raise
        if exchange.reusable:
            self._checkin(lease, key)
        else:
            self._discard(lease)
        return exchange

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            stats = dict(self._stats)
            idle_count = sum(len(queue) for queue in self._idle.values())
            idle_keys = sum(1 for queue in self._idle.values() if queue)
            total = stats["connections_created"] + stats["connections_reused"]
            stats.update({
                "enabled": True,
                "idle_timeout_s": self.idle_timeout_s,
                "max_idle_per_key": self.max_idle_per_key,
                "idle_connections": idle_count,
                "idle_keys": idle_keys,
                "in_use": self._in_use,
                "hits": stats["connections_reused"],
                "tcp_reuse_rate": round(stats["connections_reused"] / total, 4) if total else 0.0,
            })
            return stats

    def close_all(self) -> int:
        closed: list[http.client.HTTPConnection] = []
        with self._lock:
            for queue in self._idle.values():
                while queue:
                    closed.append(queue.popleft().conn)
            self._idle.clear()
            self._stats["connections_closed"] += len(closed)
        for conn in closed:
            self._close_quietly(conn)
        return len(closed)


_DEFAULT_POOL_LOCK = threading.Lock()
_DEFAULT_POOL: PinnedConnectionPool | None = None


def default_pool() -> PinnedConnectionPool:
    global _DEFAULT_POOL
    if _DEFAULT_POOL is None:
        with _DEFAULT_POOL_LOCK:
            if _DEFAULT_POOL is None:
                _DEFAULT_POOL = PinnedConnectionPool()
    return _DEFAULT_POOL


def reset_default_pool() -> dict[str, Any]:
    global _DEFAULT_POOL
    with _DEFAULT_POOL_LOCK:
        stats = _DEFAULT_POOL.snapshot() if _DEFAULT_POOL is not None else {}
        if _DEFAULT_POOL is not None:
            _DEFAULT_POOL.close_all()
        _DEFAULT_POOL = None
    return stats


def pool_stats() -> dict[str, Any]:
    pool = _DEFAULT_POOL
    if pool is None:
        return {"enabled": True, "requests": 0, "connections_created": 0, "connections_reused": 0, "idle_connections": 0}
    return pool.snapshot()


def direct_get(
    url: str,
    target: Any,
    *,
    policy: security.URLSecurityPolicy,
    pool: PinnedConnectionPool,
    request_headers: dict[str, str],
    timeout: float,
    max_bytes: int,
    deadline: float | None,
) -> DirectResponse:
    """GET a direct-pinned target, validating each redirect hop again."""
    current_url = url
    current_target = target
    merged_headers = dict(request_headers)
    hops: list[dict[str, Any]] = []
    while True:
        if not is_direct_pinned(current_target):
            raise FallbackToUnpooled("重定向目标不再属于直连钉住路径")
        ssl_context = None
        if current_target.scheme == "https":
            bypass_proxy = bool(policy.allow_private) and not current_target.via_proxy
            ssl_context = security._https_context_for(policy, bypass_proxy=bypass_proxy)
        exchange = pool.request_on_target(
            current_target,
            current_url,
            request_headers=merged_headers,
            timeout=timeout,
            max_bytes=max_bytes,
            deadline=deadline,
            ssl_context=ssl_context,
        )
        location = exchange.headers.get("location")
        if exchange.status in REDIRECT_STATUSES and location:
            old = urlsplit(current_url)
            target_url = urljoin(current_url, location)
            try:
                new = urlsplit(target_url)
            except ValueError as exc:
                raise DirectSecurityError(f"重定向 URL 无法解析: {exc}", hops) from exc
            if new.scheme.lower() not in ("http", "https"):
                raise DirectSecurityError(
                    f"安全策略拒绝重定向到非 http(s) 协议: {new.scheme or '(空)'}", hops
                )
            if old.scheme.lower() == "https" and new.scheme.lower() == "http":
                raise DirectSecurityError("安全策略拒绝 HTTPS 降级到 HTTP 的重定向", hops)
            try:
                resolved = policy.check_url(target_url, resolve=True)
            except URLSecurityError as exc:
                raise DirectSecurityError(f"重定向目标被拒绝: {exc}", hops) from exc
            old_origin = (
                old.scheme.lower(),
                (old.hostname or "").lower(),
                old.port or (443 if old.scheme.lower() == "https" else 80),
            )
            new_origin = (resolved.scheme, resolved.host, resolved.port)
            cross = old_origin != new_origin
            downgrade = old.scheme.lower() == "https" and resolved.scheme == "http"
            merged_headers.pop("Host", None)
            merged_headers.pop("host", None)
            merged_headers = security.strip_sensitive_headers(
                merged_headers, cross_origin=cross, downgrade=downgrade
            )
            if len(hops) >= policy.max_redirects:
                raise DirectSecurityError(f"重定向次数超过上限 {policy.max_redirects}", hops)
            hops.append({
                "status": exchange.status,
                "from": security.redact_url(current_url),
                "to": security.redact_url(target_url),
                "via_proxy": resolved.via_proxy,
                "pinned_ip": resolved.pinned_ip,
                "synthetic_dns": resolved.synthetic_dns,
                "local_dns_checked": resolved.local_dns_checked,
                "egress_verified": resolved.egress_verified,
                "proxy_policy": resolved.proxy_policy,
            })
            current_url = target_url
            current_target = resolved
            continue
        return DirectResponse(
            status=exchange.status,
            headers=exchange.headers,
            raw_body=exchange.raw_body,
            too_big=exchange.too_big,
            final_url=current_url,
            redirects=[dict(hop) for hop in hops],
            connection_reused=exchange.connection_reused,
            connection_id=exchange.connection_id,
        )
