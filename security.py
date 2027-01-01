#!/usr/bin/env python3
"""Unified URL / network security policy for OmniCrawl (stdlib only).

Default posture: only http(s), no embedded credentials, no private / loopback /
link-local / CGNAT / reserved targets, DNS resolution checked before connect,
redirects re-validated hop by hop and pinned to the verified IP when connecting
directly. ``allow_private=True`` is an explicit opt-in for intentional local
access (local test fixtures, LAN devices); it is recorded in reports.
"""

from __future__ import annotations

import hashlib
import http.client
import ipaddress
import math
import os
import re
import socket
import ssl
import stat
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit
from urllib.request import (
    DataHandler,
    FileHandler,
    FTPHandler,
    HTTPDefaultErrorHandler,
    HTTPErrorProcessor,
    HTTPHandler,
    HTTPRedirectHandler,
    HTTPSHandler,
    ProxyHandler,
    Request,
    build_opener,
    getproxies,
    proxy_bypass,
)

USERINFO_REDACTED = "***@"
REDACTED = "***"
MAX_RESPONSE_HEADERS = 256
MAX_URL_LENGTH = 8_192
_FAKE_IP_NET = ipaddress.ip_network("198.18.0.0/15")
_BLOCKED_SUFFIXES = (".localhost", ".local", ".internal", ".lan", ".home.arpa")
_BLOCKED_HOSTS = {"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"}
_ALWAYS_BLOCKED_METADATA_HOSTS = {
    "metadata", "metadata.google.internal", "metadata.goog", "instance-data",
    "instance-data.ec2.internal", "metadata.azure.internal",
}
_ALWAYS_BLOCKED_METADATA_NETS = (
    ipaddress.ip_network("169.254.169.254/32"),
    ipaddress.ip_network("fd00:ec2::254/128"),
    ipaddress.ip_network("100.100.100.200/32"),
)
_SENSITIVE_QUERY_KEYS = {
    "access_token", "auth", "authorization", "code", "cookie", "credential", "credentials",
    "jwt", "key", "api_key", "apikey", "api-key", "password", "passwd", "pwd", "refresh_token",
    "secret", "session", "sessionid", "session_id", "sig", "signature", "token", "x-amz-signature",
    "x-amz-credential", "x-amz-security-token", "x-goog-signature", "x-goog-credential",
}
_SENSITIVE_KEY_TOKENS = {
    "token", "secret", "password", "passwd", "pwd", "passcode", "cookie", "credential",
    "credentials", "jwt", "signature", "sig", "sessionid", "session", "apikey", "authorization",
    "authcode", "sid", "auth",
}
PROXY_POLICIES = ("trusted", "strict")


def is_sensitive_key(key: str) -> bool:
    """True for query/form/header names that carry credentials or session grants.

    Matches whole normalized keys/tokens (so ``author=`` and ``zipcode=`` are not
    redacted, while ``code``, ``auth``, ``session``, ``auth_code``, ``x-amz-signature`` are).
    """
    normalized = re.sub(r"[^a-z0-9]+", "_", str(key or "").strip().lower()).strip("_")
    if not normalized:
        return False
    if normalized in _SENSITIVE_QUERY_KEYS or normalized in {"sid", "passcode", "authcode"}:
        return True
    tokens = set(normalized.split("_"))
    if tokens & _SENSITIVE_KEY_TOKENS:
        return True
    return normalized.endswith(("_token", "_secret", "_key", "_session", "_signature"))
_SENSITIVE_HEADERS = {
    "authorization", "cookie", "proxy-authorization", "x-api-key", "x-auth-token",
    "x-access-token", "x-csrf-token", "x-xsrf-token",
}
_NUMERIC_HOST_RE = re.compile(r"^[0-9a-fx.]+$", re.IGNORECASE)


class URLSecurityError(ValueError):
    """Raised when a URL or network target violates the security policy."""


@dataclass(frozen=True)
class ResolvedTarget:
    url: str
    scheme: str
    host: str
    port: int
    ips: tuple[str, ...] = ()
    pinned_ip: str | None = None
    pinned_ips: tuple[str, ...] = ()
    via_proxy: bool = False
    synthetic_dns: bool = False
    allow_private: bool = False
    local_dns_checked: bool = False
    egress_verified: bool = False
    proxy_policy: str = "trusted"

    def boundary(self) -> dict[str, Any]:
        """Explicit statement of what was locally verified and what was not."""
        if self.egress_verified and not self.via_proxy and not self.synthetic_dns and self.pinned_ip:
            boundary = "direct_pinned"
        elif self.via_proxy:
            boundary = "env_proxy_trusted"
        elif self.synthetic_dns:
            boundary = "synthetic_dns_unpinned"
        else:
            boundary = "unpinned"
        return {
            "boundary": boundary,
            "via_proxy": self.via_proxy,
            "pinned_ip": self.pinned_ip,
            "synthetic_dns": self.synthetic_dns,
            "local_dns_checked": self.local_dns_checked,
            "egress_verified": self.egress_verified,
            "proxy_policy": self.proxy_policy,
        }


def _is_fake_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address):
        return any(_is_fake_ip(embedded) for embedded in _embedded_ipv4(ip))
    return ip in _FAKE_IP_NET


def _embedded_ipv4(ip: ipaddress.IPv6Address) -> list[ipaddress.IPv4Address]:
    found: list[ipaddress.IPv4Address] = []
    for attr in ("ipv4_mapped", "sixtofour", "teredo"):
        value = getattr(ip, attr, None)
        if isinstance(value, tuple):
            found.extend(v for v in value if v is not None)
        elif value is not None:
            found.append(value)
    # NAT64 well-known prefix 64:ff9b::/96
    if ip in ipaddress.ip_network("64:ff9b::/96"):
        found.append(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
    return found


def _hard_blocked(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> tuple[bool, str]:
    """Targets never allowed, even under allow_private (metadata/multicast/unspecified)."""
    if isinstance(ip, ipaddress.IPv6Address):
        for embedded in _embedded_ipv4(ip):
            blocked, why = _hard_blocked(embedded)
            if blocked:
                return True, why
    if any(ip in net for net in _ALWAYS_BLOCKED_METADATA_NETS):
        return True, "云元数据地址"
    if ip.is_link_local:
        return True, "链路本地/云元数据地址"
    if ip.is_multicast:
        return True, "组播地址"
    if ip.is_unspecified:
        return True, "未指定地址"
    return False, ""


def ip_is_blocked(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> tuple[bool, str]:
    """Classify an IP; fake-IP benchmark range is handled by the caller."""
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.scope_id:
            return True, "IPv6 区域标识"
        for embedded in _embedded_ipv4(ip):
            blocked, why = ip_is_blocked(embedded)
            if blocked:
                return True, f"内嵌 IPv4 {embedded}（{why}）"
    if ip.is_loopback:
        return True, "回环地址"
    if ip.is_link_local:
        return True, "链路本地/云元数据地址"
    if ip.is_multicast:
        return True, "组播地址"
    if ip.is_unspecified:
        return True, "未指定地址"
    if isinstance(ip, ipaddress.IPv4Address) and ip in ipaddress.ip_network("100.64.0.0/10"):
        return True, "运营商级 NAT (CGNAT) 地址"
    if ip.is_private or ip.is_reserved or not ip.is_global:
        return True, "私有/保留/非公网地址"
    return False, ""


def _parse_ip_literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    value = (host or "").strip()
    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1]
    if "%" in value:
        raise URLSecurityError("目标包含不支持的 IPv6 区域标识")
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        pass
    # Legacy IPv4 forms accepted by browsers/libc: 2130706433, 0x7f.0.0.1, 0177.0.0.1.
    if _NUMERIC_HOST_RE.fullmatch(value) and value.split(".")[-1] != "" and re.search(r"\d", value):
        try:
            packed = socket.inet_aton(value)
        except OSError:
            return None
        return ipaddress.IPv4Address(packed)
    return None


def _idna_host(host: str) -> str:
    try:
        return host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise URLSecurityError(f"主机名无法编码: {exc}") from exc


def _env_proxy_map() -> dict[str, str]:
    """Single source of truth for environment/system proxies (lower-cased keys).

    urllib's ProxyHandler only registers ``<scheme>_open`` for keys present in
    getproxies(); it ignores ``all``. We mirror that exactly so the policy's
    ``via_proxy`` decision can never disagree with what the opener actually does.
    """
    try:
        proxies = getproxies()
    except Exception:  # noqa: BLE001 - optional proxy discovery must never break policy checks
        return {}
    result: dict[str, str] = {}
    for key, value in dict(proxies or {}).items():
        if value:
            result[str(key).lower()] = str(value)
    return result


def _proxy_for(scheme: str, host: str, proxies: dict[str, str] | None = None) -> str | None:
    """Return the proxy URL the secure opener will actually use for this request."""
    table = _env_proxy_map() if proxies is None else proxies
    proxy = table.get(scheme.lower())
    if not proxy:
        return None
    try:
        if proxy_bypass(host):
            return None
    except Exception:  # noqa: BLE001, S110 - optional bypass probe falls through to the proxy
        pass
    return str(proxy)


def redact_url(url: str) -> str:
    """Mask URL userinfo and values of credential-looking query parameters."""
    if not isinstance(url, str) or not url:
        return ""
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return _redact_patterns(url)
    netloc = parts.netloc
    if "@" in netloc:
        netloc = USERINFO_REDACTED + netloc.rsplit("@", 1)[1]
    query = parts.query
    if query:
        pieces: list[str] = []
        for key, value in parse_qsl(query, keep_blank_values=True):
            if is_sensitive_key(key):
                pieces.append((key, REDACTED if value else ""))
            else:
                pieces.append((key, value))
        # Preserve non form-encoded separators as closely as safe; urlencode is fine for logs.
        query = urlencode(pieces, doseq=True).replace("%2A%2A%2A", REDACTED)
    result = urlunsplit((parts.scheme, netloc, parts.path, query, parts.fragment))
    return _redact_patterns(result)


def _redact_patterns(text: str) -> str:
    if not text:
        return ""
    # user:pass@host
    text = re.sub(r"(://)([^/\s:@]+):([^/\s@]+)@", r"\1" + REDACTED + ":" + REDACTED + "@", text)
    text = re.sub(r"(://)([^/\s:@]+)@", r"\1" + REDACTED + "@", text)
    # query parameter values in arbitrary text
    def _mask(match: re.Match[str]) -> str:
        key = match.group(2)
        if is_sensitive_key(key):
            return f"{match.group(1)}{key}={REDACTED}"
        return match.group(0)

    text = re.sub(r"([?&])([A-Za-z0-9_.\-]+)=([^&#\s\"']+)", _mask, text)
    # key=value outside URLs (exception messages, headers copied into logs, form fragments)
    text = re.sub(
        r"(?i)\b([A-Za-z0-9_.\-]*(?:access_token|refresh_token|api[_-]?key|authorization|password|passwd|pwd|secret|sessionid|session_id|signature|token|cookie|credential|jwt))\s*=\s*([^\s&;,\"']+)",
        lambda m: f"{m.group(1)}={REDACTED}",
        text,
    )
    text = re.sub(
        r"(?i)\b(session|session_id|sessionid|auth|auth_code|authcode|sid|code|passcode|authorization)\s*=\s*([^\s&;,\"']+)",
        lambda m: f"{m.group(1)}={REDACTED}",
        text,
    )
    text = re.sub(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=\-]{6,}", r"\1 " + REDACTED, text)
    text = re.sub(r"(?i)\b(Proxy-Authorization|Authorization|Cookie|Set-Cookie|X-Api-Key)\s*:\s*[^\r\n]+", r"\1: " + REDACTED, text)
    return text


def redact_text(text: Any) -> str:
    return _redact_patterns(str(text or ""))


def strip_sensitive_headers(headers: dict[str, str], *, cross_origin: bool, downgrade: bool = False) -> dict[str, str]:
    if not cross_origin and not downgrade:
        return dict(headers)
    blocked = set(_SENSITIVE_HEADERS)
    if downgrade:
        blocked |= {"origin", "referer"}
    return {key: value for key, value in headers.items() if key.lower() not in blocked}


class URLSecurityPolicy:
    """Single source of truth for where OmniCrawl may fetch from."""

    def __init__(
        self,
        *,
        allow_private: bool = False,
        use_env_proxy: bool = True,
        max_redirects: int = 10,
        resolver: Callable[..., Any] | None = None,
        proxy_policy: str = "trusted",
    ):
        self.allow_private = bool(allow_private)
        self.use_env_proxy = bool(use_env_proxy)
        policy_name = str(proxy_policy or "trusted").strip().lower()
        if policy_name not in PROXY_POLICIES:
            raise ValueError(f"未知 proxy_policy: {proxy_policy!r}（可选 trusted / strict）")
        self.proxy_policy = policy_name
        self.max_redirects = max(1, int(max_redirects))
        self._resolver = resolver or socket.getaddrinfo

    # ---- syntax ---------------------------------------------------------
    def validate_url(self, url: str) -> str | None:
        if not isinstance(url, str) or not url.strip():
            return "URL 不能为空"
        value = url.strip()
        if len(value) > MAX_URL_LENGTH:
            return f"URL 超过长度上限 {MAX_URL_LENGTH}"
        if any(ch.isspace() for ch in value) or any(ord(ch) < 32 or ord(ch) == 0x7F for ch in value):
            return "URL 不能包含空白或控制字符"
        if "\\" in value:
            return "URL 不能包含反斜杠"
        try:
            parts = urlsplit(value)
        except ValueError as exc:
            return f"URL 解析失败: {exc}"
        if parts.scheme.lower() not in ("http", "https"):
            return "只支持 http/https URL"
        if not parts.netloc or not parts.hostname:
            return "URL 缺少主机名"
        if parts.username is not None or parts.password is not None or "@" in parts.netloc:
            return "安全策略拒绝: URL 不允许包含用户名或密码"
        try:
            port = parts.port
        except ValueError:
            return "URL 端口无效"
        if port is not None and not (1 <= port <= 65535):
            return "URL 端口超出范围"
        host = parts.hostname
        if any(ord(ch) < 33 or ch in "/\\?#@" for ch in host):
            return "URL 主机名包含非法字符"
        if "%" in host:
            return "URL 主机名不允许百分号编码"
        try:
            literal = _parse_ip_literal(host)
        except URLSecurityError as exc:
            return str(exc)
        if literal is not None:
            blocked, why = _hard_blocked(literal)
            if blocked:
                return f"安全策略拒绝: {literal} 属于{why}"
            # Fake-IP/benchmark literals are never legitimate targets, even with allow_private.
            if _is_fake_ip(literal):
                return f"安全策略拒绝: {literal} 属于 Fake-IP/保留地址段"
            if not self.allow_private:
                blocked, why = self._literal_block_reason(literal)
                if blocked:
                    return f"安全策略拒绝: {literal} 属于{why}"
            return None
        ascii_host = _idna_host(host)
        if len(ascii_host) > 253 or any(len(label) > 63 or not label for label in ascii_host.rstrip(".").split(".")):
            return "URL 主机名长度或标签无效"
        low = ascii_host.rstrip(".").lower()
        if low in _ALWAYS_BLOCKED_METADATA_HOSTS:
            return f"安全策略拒绝: 不允许访问云元数据主机名 {ascii_host}"
        if not self.allow_private and (low in _BLOCKED_HOSTS or any(low.endswith(suffix) for suffix in _BLOCKED_SUFFIXES)):
            return f"安全策略拒绝: 不允许访问本机/内网主机名 {ascii_host}"
        return None

    @staticmethod
    def _literal_block_reason(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> tuple[bool, str]:
        if _is_fake_ip(ip):
            # Literal addresses in the benchmark/fake-IP range are never legitimate public targets.
            return True, "保留地址段"
        return ip_is_blocked(ip)

    # ---- resolution / policy -------------------------------------------
    def check_url(self, url: str, *, resolve: bool = True, timeout: float | None = None) -> ResolvedTarget:
        err = self.validate_url(url)
        if err:
            raise URLSecurityError(err)
        parts = urlsplit(url.strip())
        scheme = parts.scheme.lower()
        try:
            hostname = parts.hostname or ""
            port = parts.port
        except ValueError as exc:
            raise URLSecurityError("URL 端口无效") from exc
        ascii_host = _idna_host(hostname)
        port_num = int(port or (443 if scheme == "https" else 80))
        literal = _parse_ip_literal(hostname)
        proxy_url = _proxy_for(scheme, ascii_host) if self.use_env_proxy else None
        via_proxy = bool(proxy_url) and not self.allow_private_local(ascii_host, literal)
        if via_proxy and self.proxy_policy == "strict":
            raise URLSecurityError(
                f"安全策略拒绝（strict 代理模式）: {ascii_host} 将经由环境代理 {redact_url(proxy_url or '')} 访问；"
                "本地 DNS 校验无法约束代理端的解析与连接，严格模式只允许可钉住已验证 IP 的直连路径"
            )
        if literal is not None:
            # Defense in depth: validate_url already rejects Fake-IP literals unconditionally.
            if _is_fake_ip(literal):
                raise URLSecurityError(f"安全策略拒绝: {literal} 属于 Fake-IP/保留地址段")
            # Syntax already blocked private literals unless allow_private.
            pinned = None if via_proxy else str(literal)
            return ResolvedTarget(url=url, scheme=scheme, host=ascii_host, port=port_num,
                                  ips=(str(literal),), pinned_ip=pinned, pinned_ips=(pinned,) if pinned else (),
                                  via_proxy=via_proxy, synthetic_dns=False, allow_private=self.allow_private,
                                  local_dns_checked=False, egress_verified=bool(pinned and not via_proxy),
                                  proxy_policy=self.proxy_policy)
        if not resolve:
            return ResolvedTarget(url=url, scheme=scheme, host=ascii_host, port=port_num, via_proxy=via_proxy,
                                  allow_private=self.allow_private, local_dns_checked=False,
                                  egress_verified=False, proxy_policy=self.proxy_policy)
        infos = self._resolve(ascii_host, port_num)
        if not infos:
            raise URLSecurityError(f"DNS 解析失败: {ascii_host} 没有可用地址")
        ips: list[str] = []
        synthetic = False
        for info in infos:
            raw_ip = info[4][0]
            try:
                ip = ipaddress.ip_address(raw_ip.split("%", 1)[0])
            except ValueError:
                continue
            if str(ip) not in ips:
                ips.append(str(ip))
        if not ips:
            raise URLSecurityError(f"DNS 解析失败: {ascii_host} 返回了无效地址")
        candidates: list[str] = []
        if all(_is_fake_ip(ipaddress.ip_address(ip)) for ip in ips):
            # Clash/TUN fake-IP: the synthetic address only encodes the domain; the real
            # target is resolved by the local proxy's remote resolver. Never pin it, and
            # never claim the local check constrains where the connection lands.
            synthetic = True
            if self.proxy_policy == "strict":
                raise URLSecurityError(
                    f"安全策略拒绝（strict 代理模式）: {ascii_host} 解析到 fake-IP/合成 DNS 地址段；"
                    "真实出口由本机 TUN/透明代理远端解析，本地校验无法约束目标"
                )
        else:
            for ip_str in ips:
                ip = ipaddress.ip_address(ip_str)
                if _is_fake_ip(ip):
                    continue
                candidates.append(ip_str)
                hard, hard_why = _hard_blocked(ip)
                if hard:
                    raise URLSecurityError(f"安全策略拒绝: {ascii_host} 解析到 {ip_str}（{hard_why}）")
                if not self.allow_private:
                    blocked, why = ip_is_blocked(ip)
                    if blocked:
                        raise URLSecurityError(f"安全策略拒绝: {ascii_host} 解析到 {ip_str}（{why}）")
        if synthetic or via_proxy or not candidates:
            pinned = None
        else:
            # Pin a validated non-fake address, never ips[0] blindly (it may be a fake-IP entry).
            pinned = candidates[0]
        return ResolvedTarget(url=url, scheme=scheme, host=ascii_host, port=port_num, ips=tuple(ips),
                              pinned_ip=pinned, pinned_ips=tuple(candidates) if pinned else (),
                              via_proxy=via_proxy, synthetic_dns=synthetic,
                              allow_private=self.allow_private, local_dns_checked=True,
                              egress_verified=bool(pinned and not via_proxy and not synthetic),
                              proxy_policy=self.proxy_policy)

    def _resolve(self, host: str, port: int) -> list[Any]:
        try:
            infos = self._resolver(host, port, 0, socket.SOCK_STREAM)
            return list(infos or [])
        except (socket.gaierror, OSError, UnicodeError) as exc:
            raise URLSecurityError(f"DNS 解析失败: {host}（{type(exc).__name__}）") from exc

    def validate_dns(self, url: str) -> str | None:
        try:
            self.check_url(url, resolve=True)
            return None
        except URLSecurityError as exc:
            return str(exc)

    def allow_private_local(self, host: str, literal: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None) -> bool:
        if self.allow_private and (literal is not None or host.lower() in _BLOCKED_HOSTS or host.lower().endswith(_BLOCKED_SUFFIXES)):
            return True
        return literal is not None and literal.is_loopback


# ---------------------------------------------------------------------------
# Process-wide, policy-keyed HTTPS context cache
# ---------------------------------------------------------------------------

_SSL_CONTEXT_CACHE_MAX = 16
_SSL_CONTEXT_CACHE: OrderedDict[bytes, ssl.SSLContext] = OrderedDict()
_SSL_CONTEXT_CACHE_LOCK = threading.Lock()
_SSL_CONTEXT_CACHE_STATS = {"hits": 0, "misses": 0, "creations": 0, "evictions": 0}
_TLS_ENV_EXTRA = frozenset({"SSLKEYLOGFILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "NODE_EXTRA_CA_CERTS"})


def _stat_signature(path: str | os.PathLike[str] | None) -> tuple[int, int, int, int, int] | None:
    if not path:
        return None
    try:
        st = os.stat(path)
    except OSError:
        return None
    return (int(st.st_dev), int(st.st_ino), int(st.st_size), int(st.st_mtime_ns), stat.S_IMODE(st.st_mode))


def _ssl_context_cache_key(policy: URLSecurityPolicy, *, bypass_proxy: bool) -> bytes:
    """Digest every input that can change trust, TLS environment, proxy or policy.

    Only a SHA-256 digest is retained, so proxy credentials or other environment
    values never sit in the cache key. Stat signatures notice CA/config file swaps
    at the same path without loading the bundle on every request.
    """
    env_items: list[tuple[str, str]] = []
    for name, value in os.environ.items():
        upper = name.upper()
        if upper.startswith(("SSL_", "OPENSSL_")) or upper in _TLS_ENV_EXTRA:
            env_items.append((name, value))
    env_items.sort()
    try:
        proxies: tuple[tuple[str, str], ...] = tuple(sorted(_env_proxy_map().items()))
    except Exception:  # noqa: BLE001 - cache key remains conservative if proxy introspection fails
        proxies = ()
    trust_paths: dict[str, tuple[int, int, int, int, int] | None] = {}
    for name in ("SSL_CERT_FILE", "SSL_CERT_DIR", "OPENSSL_CONF"):
        value = os.environ.get(name)
        if value:
            trust_paths[f"env:{name}:{value}"] = _stat_signature(value)
    try:
        defaults = ssl.get_default_verify_paths()
    except Exception:  # noqa: BLE001 - optional TLS environment fingerprint input
        defaults = None
    if defaults is not None:
        for attr in ("cafile", "capath", "openssl_cafile", "openssl_capath"):
            value = getattr(defaults, attr, None)
            if value:
                trust_paths[f"default:{attr}:{value}"] = _stat_signature(value)
    material = repr((
        "omnicrawl-https-context-v1",
        bool(policy.use_env_proxy),
        str(policy.proxy_policy),
        bool(policy.allow_private),
        bool(bypass_proxy),
        tuple(env_items),
        proxies,
        tuple(sorted(trust_paths.items())),
        int(getattr(http.client.HTTPSConnection, "_http_vsn", 11)),
    )).encode("utf-8", "surrogateescape")
    return hashlib.sha256(material).digest()


def _new_https_context() -> ssl.SSLContext:
    """Create a verified HTTPS client context equivalent to stdlib's HTTPSHandler."""
    context = ssl.create_default_context()
    if int(getattr(http.client.HTTPSConnection, "_http_vsn", 11)) == 11:
        context.set_alpn_protocols(["http/1.1"])
    if getattr(context, "post_handshake_auth", None) is not None:
        context.post_handshake_auth = True
    if context.verify_mode != ssl.CERT_REQUIRED or not context.check_hostname:
        raise URLSecurityError("安全策略拒绝：HTTPS SSLContext 必须开启证书验证和主机名校验")
    return context


def _https_context_for(policy: URLSecurityPolicy, *, bypass_proxy: bool = False) -> ssl.SSLContext:
    """Return a shared verified SSLContext for one exact security configuration.

    Creation is serialized under the cache lock, so concurrent first requests
    build one context. Contexts are never mutated after insertion; evicting an
    entry only drops the cache reference, while live connections keep their own.
    """
    key = _ssl_context_cache_key(policy, bypass_proxy=bypass_proxy)
    with _SSL_CONTEXT_CACHE_LOCK:
        context = _SSL_CONTEXT_CACHE.get(key)
        if context is not None:
            _SSL_CONTEXT_CACHE.move_to_end(key)
            _SSL_CONTEXT_CACHE_STATS["hits"] += 1
            return context
        _SSL_CONTEXT_CACHE_STATS["misses"] += 1
        context = _new_https_context()
        _SSL_CONTEXT_CACHE_STATS["creations"] += 1
        _SSL_CONTEXT_CACHE[key] = context
        while len(_SSL_CONTEXT_CACHE) > _SSL_CONTEXT_CACHE_MAX:
            _SSL_CONTEXT_CACHE.popitem(last=False)
            _SSL_CONTEXT_CACHE_STATS["evictions"] += 1
        return context


def clear_ssl_context_cache() -> None:
    with _SSL_CONTEXT_CACHE_LOCK:
        _SSL_CONTEXT_CACHE.clear()
        for name in _SSL_CONTEXT_CACHE_STATS:
            _SSL_CONTEXT_CACHE_STATS[name] = 0


def ssl_context_cache_info() -> dict[str, Any]:
    with _SSL_CONTEXT_CACHE_LOCK:
        return {"size": len(_SSL_CONTEXT_CACHE), "max_entries": _SSL_CONTEXT_CACHE_MAX, **_SSL_CONTEXT_CACHE_STATS}


# ---------------------------------------------------------------------------
# Pinned connection + redirect handling for urllib
# ---------------------------------------------------------------------------

class _PinnedHTTPConnection(http.client.HTTPConnection):
    _pin_ip: str = ""
    _pin_ips: tuple[str, ...] = ()
    _pin_host: str = ""

    def connect(self) -> None:
        self.sock = _connect_verified_ips(self._pin_ips or (self._pin_ip,), self.port, self.timeout, self.source_address)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    _pin_ip: str = ""
    _pin_ips: tuple[str, ...] = ()
    _pin_host: str = ""

    def connect(self) -> None:
        sock = _connect_verified_ips(self._pin_ips or (self._pin_ip,), self.port, self.timeout, self.source_address)
        self.sock = sock
        if self._tunnel_host:
            self._tunnel()
        server_hostname = self._tunnel_host or self._pin_host or self.host
        self.sock = self._context.wrap_socket(self.sock, server_hostname=server_hostname)


def _connect_verified_ips(
    addresses: tuple[str, ...], port: int, timeout: Any, source_address: Any = None,
) -> socket.socket:
    """Try only IPs from the already policy-checked DNS answer; never resolve again.

    All fallback addresses share a single overall timeout budget so N candidates
    cannot multiply the caller's timeout by N.
    """
    deadline: float | None = None
    if isinstance(timeout, (int, float)) and not isinstance(timeout, bool) and math.isfinite(timeout) and timeout > 0:
        deadline = time.monotonic() + float(timeout)
    last_error: OSError | None = None
    for index, ip in enumerate(addresses):
        attempt_timeout = timeout
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(
                    f"连接 {len(addresses)} 个已校验地址用尽了 {float(timeout):g}s 总超时预算"
                ) from last_error
            attempt_timeout = remaining
        try:
            return socket.create_connection((ip, port), attempt_timeout, source_address)
        except OSError as exc:
            last_error = exc
            if index + 1 >= len(addresses):
                raise
    raise last_error or OSError("没有可用的已校验地址")


def _connection_class(base: type, pin: tuple[str, str] | None, addresses: tuple[str, ...] = ()):
    if not pin:
        return base
    ip, host = pin
    attrs = {"_pin_ip": ip, "_pin_host": host, "_pin_ips": tuple(addresses) or (ip,)}
    if issubclass(base, http.client.HTTPSConnection):
        return type("PinnedHTTPSConnection", (_PinnedHTTPSConnection,), attrs)
    return type("PinnedHTTPConnection", (_PinnedHTTPConnection,), attrs)


class _PinStore:
    def __init__(self) -> None:
        self.pins: dict[tuple[str, str, int], tuple[str, str]] = {}
        self._addresses: dict[tuple[str, str, int], tuple[str, ...]] = {}

    def set(self, target: ResolvedTarget) -> None:
        if target.pinned_ip and not target.via_proxy:
            key = (target.scheme, target.host, target.port)
            self.pins[key] = (target.pinned_ip, target.host)
            self._addresses[key] = tuple(target.pinned_ips) or (target.pinned_ip,)

    @staticmethod
    def _key(req: Request) -> tuple[str, str, int] | None:
        try:
            parts = urlsplit(req.full_url)
            scheme = parts.scheme.lower()
            host = _idna_host(parts.hostname or "")
            port = int(parts.port or (443 if scheme == "https" else 80))
        except Exception:  # noqa: BLE001 - malformed request URL has no pin entry
            return None
        return scheme, host, port

    def get_for_request(self, req: Request) -> tuple[str, str] | None:
        key = self._key(req)
        return self.pins.get(key) if key else None

    def addresses_for_request(self, req: Request) -> tuple[str, ...]:
        key = self._key(req)
        return self._addresses.get(key, ()) if key else ()


class _SecureHTTPHandler(HTTPHandler):
    def __init__(self, pins: _PinStore):
        super().__init__()
        self._pins = pins

    def http_open(self, req: Request):
        pin = self._pins.get_for_request(req)
        return self.do_open(_connection_class(http.client.HTTPConnection, pin, self._pins.addresses_for_request(req)), req)


class _SecureHTTPSHandler(HTTPSHandler):
    def __init__(self, pins: _PinStore, policy: URLSecurityPolicy | None = None, *, bypass_proxy: bool = False):
        active_policy = policy or URLSecurityPolicy()
        context = _https_context_for(active_policy, bypass_proxy=bypass_proxy)
        super().__init__(context=context)
        self._pins = pins

    def https_open(self, req: Request):
        pin = self._pins.get_for_request(req)
        return self.do_open(
            _connection_class(http.client.HTTPSConnection, pin, self._pins.addresses_for_request(req)), req,
            context=self._context,
        )


class _SecureRedirectHandler(HTTPRedirectHandler):
    max_redirections = 10
    max_repeats = 4

    def __init__(self, policy: URLSecurityPolicy, pins: _PinStore):
        super().__init__()
        self.policy = policy
        self.max_redirections = policy.max_redirects
        self._pins = pins
        self.hops: list[dict[str, Any]] = []

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target_url = urljoin(req.full_url, newurl)
        old = urlsplit(req.full_url)
        try:
            new = urlsplit(target_url)
        except ValueError as exc:
            raise URLSecurityError(f"重定向 URL 无法解析: {exc}") from exc
        if new.scheme.lower() not in ("http", "https"):
            raise URLSecurityError(f"安全策略拒绝重定向到非 http(s) 协议: {new.scheme or '(空)'}")
        if old.scheme.lower() == "https" and new.scheme.lower() == "http":
            raise URLSecurityError("安全策略拒绝 HTTPS 降级到 HTTP 的重定向")
        try:
            resolved = self.policy.check_url(target_url, resolve=True)
        except URLSecurityError as exc:
            raise URLSecurityError(f"重定向目标被拒绝: {exc}") from exc
        self._pins.set(resolved)
        old_origin = (old.scheme.lower(), (old.hostname or "").lower(), old.port or (443 if old.scheme == "https" else 80))
        new_origin = (resolved.scheme, resolved.host, resolved.port)
        cross = old_origin != new_origin
        downgrade = old.scheme.lower() == "https" and resolved.scheme == "http"
        merged_headers: dict[str, str] = {}
        for key, value in list(req.headers.items()) + list(req.unredirected_hdrs.items()):
            merged_headers[key] = value
        merged_headers.pop("Host", None)
        merged_headers.pop("host", None)
        merged_headers = strip_sensitive_headers(merged_headers, cross_origin=cross, downgrade=downgrade)
        if len(self.hops) >= self.max_redirections:
            raise URLSecurityError(f"重定向次数超过上限 {self.max_redirections}")
        self.hops.append({
            "status": code, "from": redact_url(req.full_url), "to": redact_url(target_url),
            "via_proxy": resolved.via_proxy, "pinned_ip": resolved.pinned_ip,
            "synthetic_dns": resolved.synthetic_dns, "local_dns_checked": resolved.local_dns_checked,
            "egress_verified": resolved.egress_verified, "proxy_policy": resolved.proxy_policy,
        })
        new_req = Request(
            target_url,
            headers=merged_headers,
            origin_req_host=req.origin_req_host,
            unverifiable=True,
        )
        new_req.redirect_dict = dict(getattr(req, "redirect_dict", {}) or {})
        return new_req


class _BlockedSchemeHandler(FTPHandler):
    def ftp_open(self, req):
        raise URLSecurityError("安全策略拒绝 ftp:// 协议")


class _BlockedFileHandler(FileHandler):
    def file_open(self, req):
        raise URLSecurityError("安全策略拒绝 file:// 协议")


class _BlockedDataHandler(DataHandler):
    def data_open(self, req):
        raise URLSecurityError("安全策略拒绝 data: 协议")


class _PolicyProxyHandler(ProxyHandler):
    """ProxyHandler that asks ``_proxy_for`` (same as the policy) for every request.

    This keeps NO_PROXY/proxy_bypass decisions identical between the validation
    result (``via_proxy``) and the actual opener behaviour.
    """

    def __init__(self, policy: URLSecurityPolicy, *, bypass_proxy: bool = False):
        self._enabled = bool(policy.use_env_proxy) and not bypass_proxy
        super().__init__({} if not self._enabled else None)

    def proxy_open(self, req, proxy, type):
        if not self._enabled:
            return None
        try:
            host = urlsplit(req.full_url).hostname or ""
        except Exception:  # noqa: BLE001 - malformed proxy requests get no host override
            host = ""
        effective = _proxy_for(type, host)
        if not effective:
            return None
        return super().proxy_open(req, effective, type)


def _build_secure_opener(policy: URLSecurityPolicy, *, bypass_proxy: bool = False):
    pins = _PinStore()
    redirect = _SecureRedirectHandler(policy, pins)
    handler = _PolicyProxyHandler(policy, bypass_proxy=bypass_proxy)
    opener = build_opener(
        handler,
        redirect,
        _SecureHTTPHandler(pins),
        _SecureHTTPSHandler(pins, policy, bypass_proxy=bypass_proxy),
        _BlockedSchemeHandler(),
        _BlockedFileHandler(),
        _BlockedDataHandler(),
        HTTPDefaultErrorHandler(),
        HTTPErrorProcessor(),
    )
    return opener, pins, redirect


def open_url(
    url: str,
    *,
    policy: URLSecurityPolicy | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 15.0,
    bypass_proxy: bool = False,
):
    """Validate, pin and open a URL with a fresh secure opener. Returns (resp, redirect_hops)."""
    policy = policy or URLSecurityPolicy()
    target = policy.check_url(url, resolve=True)
    opener, pins, redirect = _build_secure_opener(policy, bypass_proxy=bypass_proxy)
    pins.set(target)
    req = Request(url, headers=headers or {}, method="GET")
    resp = opener.open(req, timeout=timeout)
    return resp, redirect.hops
