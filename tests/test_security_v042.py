"""Second-round security tests (proxy boundary, browser guard, cache paths, XML limits).

Requests are verified against real local sockets/hit counters (and a real headless
Chromium for the browser guard), not just return values.
"""

import asyncio
import base64
import contextlib
import hashlib
import http.client
import ipaddress
import os
import socket
import stat
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import browser_guard
import cache
import expert
import security
import xmlsafe

PUBLIC = "93.184.216.34"
PUBLIC6 = "2606:2800:220:1:248:1893:25c8:1946"
OTHER = "1.1.1.1"
FAKE_IP = "198.18.0.7"


def make_resolver(mapping):
    def resolve(host, port, *args, **kwargs):
        value = mapping.get(str(host).lower().rstrip("."))
        if value is None:
            raise socket.gaierror(socket.EAI_NONAME, "unknown host")
        if isinstance(value, str):
            value = [value]
        out = []
        for ip in value:
            addr = ipaddress.ip_address(ip)
            if addr.version == 6:
                out.append((socket.AF_INET6, socket.SOCK_STREAM, 6, "", (ip, port, 0, 0)))
            else:
                out.append((socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port)))
        return out
    return resolve


@contextlib.contextmanager
def local_server(handler_cls):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server, server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def quiet_handler(routes, hits=None, counter_lock=None):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            path = urlsplit(self.path).path
            if hits is not None:
                with counter_lock or threading.Lock():
                    hits.append(path)
            route = routes.get(path)
            if route is None:
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            status, headers, body = route
            if isinstance(body, str):
                body = body.encode("utf-8")
            self.send_response(status)
            for key, value in headers.items():
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

        def log_message(self, *args):
            pass

    return Handler


@contextlib.contextmanager
def proxy_env(**values):
    """Run with only the given proxy env vars; do not fall back to macOS system proxy settings."""
    import urllib.request

    saved = {k: os.environ[k] for k in list(os.environ) if "proxy" in k.lower()}
    for key in list(saved):
        os.environ.pop(key, None)
    for key, value in values.items():
        if value is not None:
            os.environ[key] = str(value)
    try:
        with patch.object(security, "getproxies", urllib.request.getproxies_environment):
            yield
    finally:
        for key in [k for k in list(os.environ) if "proxy" in k.lower()]:
            os.environ.pop(key, None)
        os.environ.update(saved)


# ---------------------------------------------------------------------------
# 1. Proxy boundary: local DNS validation != proxy egress safety
# ---------------------------------------------------------------------------

class _ProxyState:
    def __init__(self, routes=None, forward_to=None):
        self.routes = routes or {}
        self.forward_to = forward_to
        self.hits = []
        self.lock = threading.Lock()


def make_proxy_handler(state: _ProxyState):
    class ProxyHandler(BaseHTTPRequestHandler):
        def _send(self, status, headers, body):
            self.send_response(status)
            for key, value in headers.items():
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

        def do_GET(self):
            raw = self.path
            parts = urlsplit(raw if "://" in raw else "http://" + raw)
            host = (parts.hostname or "").lower()
            record = {
                "raw": raw, "host": host, "port": parts.port, "path": parts.path,
                "query": parts.query, "headers": {k.lower(): v for k, v in self.headers.items()},
            }
            with state.lock:
                state.hits.append(record)
            route = state.routes.get((host, parts.path))
            if route is not None:
                status, headers, body = route
                if isinstance(body, str):
                    body = body.encode("utf-8")
                self._send(status, headers, body)
                return
            if state.forward_to is not None:
                try:
                    conn = http.client.HTTPConnection("127.0.0.1", state.forward_to, timeout=5)
                    target = parts.path + (("?" + parts.query) if parts.query else "")
                    conn.request("GET", target, headers={"Host": host, "User-Agent": self.headers.get("User-Agent", "")})
                    resp = conn.getresponse()
                    body = resp.read()
                    headers = {k: v for k, v in resp.getheaders() if k.lower() not in ("content-length", "connection", "transfer-encoding")}
                    conn.close()
                    self._send(resp.status, headers, body)
                except (OSError, http.client.HTTPException) as exc:  # pragma: no cover - diagnostic path
                    self._send(502, {"Content-Type": "text/plain"}, f"proxy forward failed: {exc}".encode())
                return
            self._send(502, {"Content-Type": "text/plain"}, b"proxy: no route")

        def do_CONNECT(self):
            with state.lock:
                state.hits.append({"raw": self.path, "host": (self.path.split(":")[0]).lower(), "path": "CONNECT"})
            self._send(502, {}, b"")

        def log_message(self, *args):
            pass

    return ProxyHandler


class ProxyBoundaryTests(unittest.TestCase):
    def _policy(self, mapping, **kwargs):
        kwargs.setdefault("use_env_proxy", True)
        return security.URLSecurityPolicy(resolver=make_resolver(mapping), **kwargs)

    def test_trusted_proxy_marks_local_dns_only_and_request_reaches_proxy(self):
        state = _ProxyState({("public.test", "/doc"): (200, {"Content-Type": "text/plain"}, "from-proxy-ok")})
        with local_server(make_proxy_handler(state)) as (_srv, pport), \
                proxy_env(HTTP_PROXY=f"http://127.0.0.1:{pport}"):
            p = self._policy({"public.test": PUBLIC}, allow_private=False)
            target = p.check_url("http://public.test:18080/doc", resolve=True)
            self.assertTrue(target.via_proxy)
            self.assertIsNone(target.pinned_ip)
            self.assertTrue(target.local_dns_checked)
            self.assertFalse(target.egress_verified)
            self.assertFalse(target.synthetic_dns)
            self.assertEqual(target.boundary()["boundary"], "env_proxy_trusted")
            self.assertEqual(target.ips, (PUBLIC,))

            res = expert.http_get("http://public.test:18080/doc", timeout=5.0, retries=0, policy=p)
            self.assertEqual(res.status, 200, res.error)
            self.assertEqual(res.body, b"from-proxy-ok")
            self.assertTrue(res.via_proxy)
            self.assertFalse(res.egress_verified)
            self.assertTrue(res.local_dns_checked)
            self.assertEqual(res.proxy_policy, "trusted")
            self.assertEqual(res.security_boundary["boundary"], "env_proxy_trusted")
            # Hit proof: the real TCP request was received by the proxy.
            self.assertEqual(len(state.hits), 1)
            self.assertEqual(state.hits[0]["host"], "public.test")
            self.assertEqual(state.hits[0]["path"], "/doc")

    def test_strict_proxy_policy_refuses_before_connecting(self):
        state = _ProxyState({("public.test", "/doc"): (200, {"Content-Type": "text/plain"}, "must-not-arrive")})
        with local_server(make_proxy_handler(state)) as (_srv, pport), \
                proxy_env(HTTP_PROXY=f"http://127.0.0.1:{pport}"):
            p = self._policy({"public.test": PUBLIC}, allow_private=False, proxy_policy="strict")
            with self.assertRaises(security.URLSecurityError) as raised:
                p.check_url("http://public.test:18080/doc", resolve=True)
            self.assertIn("strict", str(raised.exception))
            res = expert.http_get("http://public.test:18080/doc", timeout=5.0, retries=0, policy=p)
            self.assertIsNone(res.status)
            self.assertIn("strict", res.error or "")
            self.assertEqual(state.hits, [], "strict policy must not send any request to the proxy")

    def test_local_dns_pass_does_not_mean_proxy_target_is_safe(self):
        """A hostname that locally resolves to a public IP can still be routed by the proxy to loopback."""
        origin_hits = []
        origin_handler = quiet_handler({"/secret": (200, {"Content-Type": "text/plain"}, "INTERNAL-ORIGIN-DATA")}, origin_hits)
        with local_server(origin_handler) as (_osrv, oport):
            proxy_state = _ProxyState(forward_to=oport)
            with local_server(make_proxy_handler(proxy_state)) as (_psrv, pport), \
                    proxy_env(HTTP_PROXY=f"http://127.0.0.1:{pport}"):
                p = self._policy({"rebind.test": PUBLIC}, allow_private=False)
                local = p.check_url("http://rebind.test:18080/secret", resolve=True)
                self.assertEqual(local.ips, (PUBLIC,))  # local DNS check sees only a public IP
                self.assertTrue(local.local_dns_checked)
                self.assertTrue(local.via_proxy)
                self.assertFalse(local.egress_verified)
                res = expert.http_get("http://rebind.test:18080/secret", timeout=5.0, retries=0, policy=p)
                self.assertEqual(res.status, 200, res.error)
                self.assertIn(b"INTERNAL-ORIGIN-DATA", res.body)
                self.assertTrue(res.via_proxy)
                self.assertFalse(res.egress_verified)
                self.assertEqual(res.security_boundary["boundary"], "env_proxy_trusted")
                self.assertEqual(origin_hits, ["/secret"])
                self.assertEqual(len(proxy_state.hits), 1)
                # The trusted path documents this as residual risk instead of claiming egress safety.
                self.assertTrue(any("代理" in item for item in browser_guard.RESIDUAL_RISKS))

                # Strict mode refuses before touching the proxy, so the private origin receives nothing.
                strict = self._policy({"rebind.test": PUBLIC}, allow_private=False, proxy_policy="strict")
                origin_before = len(origin_hits)
                proxy_before = len(proxy_state.hits)
                denied = expert.http_get("http://rebind.test:18080/secret", timeout=5.0, retries=0, policy=strict)
                self.assertIsNone(denied.status)
                self.assertIn("strict", denied.error or "")
                self.assertEqual(len(origin_hits), origin_before)
                self.assertEqual(len(proxy_state.hits), proxy_before)

    def test_proxy_environment_ssrf_targets_blocked_with_zero_hits(self):
        state = _ProxyState({}, forward_to=None)
        with local_server(make_proxy_handler(state)) as (_srv, pport), \
                local_server(quiet_handler({"/admin": (200, {}, "local-admin")})) as (_osrv, oport), \
                proxy_env(HTTP_PROXY=f"http://127.0.0.1:{pport}"):
            mapping = {"private.test": "127.0.0.1", "meta.test": "169.254.169.254", "localhost": "127.0.0.1"}
            p = self._policy(mapping, allow_private=False)
            for url in (
                f"http://127.0.0.1:{oport}/admin",
                f"http://localhost:{oport}/admin",
                f"http://private.test:{oport}/admin",
                f"http://meta.test:{oport}/latest/meta-data/",
                "http://169.254.169.254/latest/meta-data/",
            ):
                with self.subTest(url=url):
                    res = expert.http_get(url, timeout=5.0, retries=0, policy=p)
                    self.assertIsNone(res.status)
                    self.assertIn("安全策略拒绝", res.error or "")
                    self.assertFalse(res.via_proxy)
            self.assertEqual(state.hits, [], "blocked SSRF targets must never reach the env proxy")
        self.assertGreaterEqual(pport, 1)

    def test_proxy_dns_rebinding_re_resolution_and_single_local_lookup_on_trusted_path(self):
        calls = []

        def rebinding_resolver(host, port, *args, **kwargs):
            calls.append(host)
            ip = PUBLIC if len(calls) == 1 else "127.0.0.1"
            return make_resolver({host: ip})(host, port, *args, **kwargs)

        origin_hits = []
        origin_handler = quiet_handler({"/secret": (200, {"Content-Type": "text/plain"}, "rebound-origin")}, origin_hits)
        with local_server(origin_handler) as (_osrv, oport):
            state = _ProxyState(forward_to=oport)
            with local_server(make_proxy_handler(state)) as (_psrv, pport), \
                    proxy_env(HTTP_PROXY=f"http://127.0.0.1:{pport}"):
                # Trusted proxy: only the local validation lookup happens once; the proxy resolves on its own.
                trusted = security.URLSecurityPolicy(resolver=rebinding_resolver, allow_private=False)
                res = expert.http_get("http://rebind.test:18080/secret", timeout=5.0, retries=0, policy=trusted)
                self.assertEqual(res.status, 200, res.error)
                self.assertEqual(calls, ["rebind.test"])
                self.assertEqual(len(state.hits), 1)
                self.assertEqual(origin_hits, ["/secret"])
                self.assertFalse(res.egress_verified)
                self.assertTrue(res.local_dns_checked)

                # Strict mode never resolves or connects locally/proxy for a proxied request.
                calls.clear()
                strict = security.URLSecurityPolicy(resolver=rebinding_resolver, allow_private=False, proxy_policy="strict")
                denied = expert.http_get("http://rebind.test:18080/secret", timeout=5.0, retries=0, policy=strict)
                self.assertIsNone(denied.status)
                self.assertEqual(calls, [])
                self.assertEqual(len(state.hits), 1)

    def test_direct_path_still_pins_and_blocks_dns_rebinding(self):
        calls = []

        def rebinding_resolver(host, port, *args, **kwargs):
            calls.append(host)
            ip = PUBLIC if len(calls) == 1 else "127.0.0.1"
            return make_resolver({host: ip})(host, port, *args, **kwargs)

        with proxy_env():
            p = security.URLSecurityPolicy(use_env_proxy=True, resolver=rebinding_resolver, allow_private=False)
            first = p.check_url("http://rebind-direct.test/a", resolve=True)
            self.assertFalse(first.via_proxy)
            self.assertEqual(first.pinned_ip, PUBLIC)
            self.assertTrue(first.egress_verified)
            self.assertEqual(first.boundary()["boundary"], "direct_pinned")
            with self.assertRaises(security.URLSecurityError):
                p.check_url("http://rebind-direct.test/a", resolve=True)
        self.assertEqual(calls, ["rebind-direct.test", "rebind-direct.test"])

    def test_all_proxy_ignored_no_proxy_bypass_and_scheme_specific_proxy(self):
        with proxy_env(ALL_PROXY="http://127.0.0.1:9", all_proxy="http://127.0.0.1:9"):
            self.assertIsNone(security._proxy_for("http", "public.test"))
            self.assertIsNone(security._proxy_for("https", "public.test"))
            p = self._policy({"public.test": PUBLIC})
            target = p.check_url("http://public.test/a", resolve=True)
            self.assertFalse(target.via_proxy)
            self.assertEqual(target.pinned_ip, PUBLIC)
            self.assertTrue(target.egress_verified)
        with proxy_env(HTTP_PROXY="http://127.0.0.1:9", NO_PROXY="public.test", no_proxy="public.test"):
            p = self._policy({"public.test": PUBLIC, "https.test": PUBLIC})
            self.assertIsNone(security._proxy_for("http", "public.test"))
            bypassed = p.check_url("http://public.test/a", resolve=True)
            self.assertFalse(bypassed.via_proxy)
            self.assertEqual(bypassed.pinned_ip, PUBLIC)
            self.assertTrue(bypassed.egress_verified)
            # HTTP_PROXY only applies to http://, not https://.
            self.assertIsNone(security._proxy_for("https", "https.test"))
            direct_https = p.check_url("https://https.test/a", resolve=True)
            self.assertFalse(direct_https.via_proxy)
            self.assertEqual(direct_https.pinned_ip, PUBLIC)

    def test_fake_ip_synthetic_dns_trusted_and_strict(self):
        with proxy_env():
            trusted = self._policy({"synthetic.test": FAKE_IP}, allow_private=False)
            target = trusted.check_url("http://synthetic.test/x", resolve=True)
            self.assertTrue(target.synthetic_dns)
            self.assertFalse(target.via_proxy)
            self.assertIsNone(target.pinned_ip)
            self.assertTrue(target.local_dns_checked)
            self.assertFalse(target.egress_verified)
            self.assertEqual(target.boundary()["boundary"], "synthetic_dns_unpinned")
            strict = self._policy({"synthetic.test": FAKE_IP}, allow_private=False, proxy_policy="strict")
            with self.assertRaises(security.URLSecurityError) as raised:
                strict.check_url("http://synthetic.test/x", resolve=True)
            self.assertIn("fake-IP", str(raised.exception))
            # Fake-IP plus an env HTTP proxy is still unverified egress.
            with proxy_env(HTTP_PROXY="http://127.0.0.1:9"):
                proxied = trusted.check_url("http://synthetic.test/x", resolve=True)
                self.assertTrue(proxied.via_proxy)
                self.assertFalse(proxied.egress_verified)
                self.assertEqual(proxied.boundary()["boundary"], "env_proxy_trusted")

    def test_proxy_credentials_are_redacted_in_errors_and_usable_for_auth(self):
        state = _ProxyState({("public.test", "/doc"): (200, {"Content-Type": "text/plain"}, "auth-proxy-ok")})
        secret = "Sup3rSecretProxyPass"
        with local_server(make_proxy_handler(state)) as (_srv, pport), \
                proxy_env(HTTP_PROXY=f"http://alice:{secret}@127.0.0.1:{pport}"):
            strict = self._policy({"public.test": PUBLIC}, allow_private=False, proxy_policy="strict")
            with self.assertRaises(security.URLSecurityError) as raised:
                strict.check_url("http://public.test:18080/doc", resolve=True)
            self.assertNotIn(secret, str(raised.exception))
            trusted = self._policy({"public.test": PUBLIC}, allow_private=False)
            res = expert.http_get("http://public.test:18080/doc", timeout=5.0, retries=0, policy=trusted)
            self.assertEqual(res.status, 200, res.error)
            self.assertEqual(len(state.hits), 1)
            auth = state.hits[0]["headers"].get("proxy-authorization", "")
            self.assertTrue(auth.lower().startswith("basic "))
            self.assertEqual(base64.b64decode(auth.split(" ", 1)[1]).decode(), f"alice:{secret}")

    def test_robots_cross_origin_redirect_not_adopted_and_crawl_delay_clamped(self):
        other_hits = []
        other_handler = quiet_handler({"/robots.txt": (200, {"Content-Type": "text/plain"}, "User-agent: *\nAllow: /\n")}, other_hits)
        with local_server(other_handler) as (_osrv, oport):
            main_hits = []
            class RedirectRobots(BaseHTTPRequestHandler):
                def do_GET(self):
                    main_hits.append(self.path)
                    if self.path == "/robots.txt":
                        self.send_response(302)
                        self.send_header("Location", f"http://127.0.0.1:{oport}/robots.txt")
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                    else:
                        self.send_response(404)
                        self.send_header("Content-Length", "0")
                        self.end_headers()

                def log_message(self, *args):
                    pass

            with local_server(RedirectRobots) as (_srv, mport):
                p = security.URLSecurityPolicy(allow_private=True, use_env_proxy=False)
                policy_obj = expert.robots_for(f"http://127.0.0.1:{mport}/", policy=p, allow_private=True)
                self.assertEqual(policy_obj.mode, "deny_all")
                self.assertIn("跨源重定向", policy_obj.error or "")
                self.assertEqual(main_hits, ["/robots.txt"])
                self.assertEqual(other_hits, ["/robots.txt"])

        self.assertIsNone(expert.parse_robots("User-agent: *\nCrawl-delay: inf\nDisallow: /x\n").crawl_delay)
        self.assertIsNone(expert.parse_robots("User-agent: *\nCrawl-delay: nan\n").crawl_delay)
        self.assertIsNone(expert.parse_robots("User-agent: *\nCrawl-delay: -5\n").crawl_delay)
        self.assertEqual(expert.parse_robots("User-agent: *\nCrawl-delay: 1e300\n").crawl_delay, expert.MAX_CRAWL_DELAY_S)
        self.assertEqual(expert.parse_robots("User-agent: *\nCrawl-delay: 0.25\n").crawl_delay, 0.25)


class PinnedConnectBudgetTests(unittest.TestCase):
    def test_multi_address_fallback_shares_single_total_timeout_budget(self):
        clock = {"now": 100.0}
        calls = []
        sentinel = object()

        class FakeTime:
            @staticmethod
            def monotonic():
                return clock["now"]

        def fake_connect(address, timeout=None, source_address=None, **_kwargs):
            calls.append((tuple(address), timeout))
            if address[0] == PUBLIC:
                clock["now"] += float(timeout) / 2.0
                raise ConnectionRefusedError("first address refused")
            return sentinel

        with patch.object(security, "time", FakeTime), patch.object(socket, "create_connection", side_effect=fake_connect):
            result = security._connect_verified_ips((PUBLIC, OTHER, PUBLIC6), 443, 0.1)

        self.assertIs(result, sentinel)
        self.assertEqual([item[0][0] for item in calls], [PUBLIC, OTHER])
        self.assertAlmostEqual(calls[0][1], 0.1)
        self.assertGreater(calls[1][1], 0.0)
        self.assertLess(calls[1][1], calls[0][1])
        self.assertLessEqual(clock["now"] - 100.0, 0.1 + 1e-9)

    def test_multi_address_fallback_fails_promptly_when_budget_exhausted(self):
        clock = {"now": 200.0}
        calls = []

        class FakeTime:
            @staticmethod
            def monotonic():
                return clock["now"]

        def fake_connect(address, timeout=None, source_address=None, **_kwargs):
            calls.append((tuple(address), timeout))
            clock["now"] += float(timeout) + 1e-9
            raise TimeoutError("address timed out")

        with patch.object(security, "time", FakeTime), patch.object(socket, "create_connection", side_effect=fake_connect), self.assertRaises(TimeoutError) as raised:
            security._connect_verified_ips((PUBLIC, OTHER, PUBLIC6), 443, 0.1)

        self.assertEqual([item[0][0] for item in calls], [PUBLIC])
        self.assertLessEqual(clock["now"] - 200.0, 0.1 + 1e-6)
        self.assertIn("总超时预算", str(raised.exception))


# ---------------------------------------------------------------------------
# 2. Cache path hardening
# ---------------------------------------------------------------------------

class CachePathHardeningTests(unittest.TestCase):
    URL = "https://example.test/cache-case"

    def _entry(self, url=None):
        return {"version": cache.ENTRY_VERSION, "url": url or self.URL, "text": "hello", "last_seen": 100.0}

    def test_parent_directory_symlink_ancestor_rejected(self):
        with tempfile.TemporaryDirectory(prefix="omni-cache-parentlink-") as tmp:
            root = Path(tmp)
            real = root / "real-parent"
            real.mkdir()
            link = root / "linked-parent"
            link.symlink_to(real, target_is_directory=True)
            c = cache.HttpCache(link / "cache")
            with self.assertRaises(OSError) as raised:
                c.save(self.URL, self._entry())
            self.assertIn("符号链接祖先", str(raised.exception))
            self.assertFalse((real / "cache").exists(), "must not create cache dir through a symlinked parent")
            self.assertIsNone(c.load(self.URL))

            inner = real / "cache-existing"
            inner.mkdir()
            inner.chmod(0o700)
            c2 = cache.HttpCache(link / "cache-existing")
            self.assertIsNone(c2.load(self.URL))
            stats = c2.stats()
            self.assertIn("符号链接祖先", stats.get("error", ""))
            with self.assertRaises(OSError) as raised2:
                c2.save(self.URL, self._entry())
            self.assertIn("符号链接祖先", str(raised2.exception))
            self.assertEqual(list(inner.iterdir()), [])
            with self.assertRaises(OSError):
                cache._atomic_write_json(link / "new.json", {"x": 1})
            self.assertFalse((real / "new.json").exists())

    def test_ancestor_permissions_and_non_directory(self):
        with tempfile.TemporaryDirectory(prefix="omni-cache-anc-") as tmp:
            root = Path(tmp)
            wide = root / "wide"
            wide.mkdir()
            wide.chmod(0o777)
            try:
                c = cache.HttpCache(wide / "cache")
                with self.assertRaises(OSError) as raised:
                    c.save(self.URL, self._entry())
                self.assertIn("祖先权限过宽", str(raised.exception))
                self.assertFalse((wide / "cache").exists())
            finally:
                wide.chmod(0o700)
            afile = root / "not-a-dir"
            afile.write_text("x", encoding="utf-8")
            c2 = cache.HttpCache(afile / "cache")
            with self.assertRaises(OSError) as raised2:
                c2.save(self.URL, self._entry())
            self.assertIn("祖先不是目录", str(raised2.exception))
            self.assertIsNone(c2.load(self.URL))

    def test_cache_root_permissions_owner_and_repair(self):
        with tempfile.TemporaryDirectory(prefix="omni-cache-perm-") as tmp:
            root = Path(tmp) / "cache"
            root.mkdir()
            root.chmod(0o755)
            c = cache.HttpCache(root)
            with self.assertRaises(OSError) as raised:
                c.save(self.URL, self._entry())
            self.assertIn("权限过宽", str(raised.exception))
            self.assertIsNone(c.load(self.URL))
            stats = c.stats()
            self.assertEqual(stats["entries"], 0)
            self.assertIn("权限过宽", stats.get("error", ""))
            for mode in (0o750, 0o701):
                root.chmod(mode)
                with self.assertRaises(OSError):
                    c.save(self.URL, self._entry())
            root.chmod(0o700)
            c.save(self.URL, self._entry())
            self.assertEqual(stat.S_IMODE(root.stat().st_mode), 0o700)
            entry_file = c._path(self.URL)
            self.assertEqual(stat.S_IMODE(entry_file.stat().st_mode), 0o600)
            self.assertIsNotNone(c.load(self.URL))
            # Wrong owner on the root / entry is refused.
            st = root.stat()
            with patch.object(cache, "_euid", return_value=st.st_uid + 1):
                with self.assertRaises(OSError) as raised_owner:
                    cache._check_root_stat(st, root)
                self.assertIn("所有者不是当前用户", str(raised_owner.exception))
                with self.assertRaises(OSError) as raised_entry:
                    cache._check_entry_stat(entry_file.stat(), for_write=False)
                self.assertIn("所有者不是当前用户", str(raised_entry.exception))
                self.assertIsNone(c.load(self.URL))
                self.assertIn("所有者", c.stats().get("error", ""))
                with self.assertRaises(OSError):
                    c.save(self.URL, self._entry())

    def test_hardlinked_and_symlinked_entries_and_lock_refused_without_touching_victim(self):
        with tempfile.TemporaryDirectory(prefix="omni-cache-link-") as tmp:
            root = Path(tmp)
            victim = root / "victim.json"
            victim.write_text('{"victim": true}', encoding="utf-8")
            cache_root = root / "cache"
            c = cache.HttpCache(cache_root)
            c.save(self.URL, self._entry())
            entry_file = c._path(self.URL)
            victim.unlink()
            # Replace the legitimate entry with a hard link to an external victim.
            victim.write_text('{"victim": "hardlink"}', encoding="utf-8")
            entry_file.unlink()
            os.link(victim, entry_file)
            self.assertIsNone(c.load(self.URL), "hard-linked cache entry must not be loaded")
            with self.assertRaises(OSError) as raised:
                c.save(self.URL, self._entry())
            self.assertIn("硬链接", str(raised.exception))
            self.assertEqual(victim.read_text(encoding="utf-8"), '{"victim": "hardlink"}')
            self.assertEqual(c.stats()["entries"], 0)

            # Hard-linked .lock must also be refused before any write.
            root2 = root / "cache2"
            root2.mkdir()
            root2.chmod(0o700)
            lock_victim = root / "lock-victim.txt"
            lock_victim.write_text("LOCK-VICTIM", encoding="utf-8")
            os.link(lock_victim, root2 / ".lock")
            c2 = cache.HttpCache(root2)
            with self.assertRaises(OSError) as raised_lock:
                c2.save(self.URL, self._entry())
            self.assertIn("硬链接", str(raised_lock.exception))
            self.assertEqual(lock_victim.read_text(encoding="utf-8"), "LOCK-VICTIM")

            # Symlinked entry target stays untouched.
            root3 = root / "cache3"
            root3.mkdir()
            root3.chmod(0o700)
            c3 = cache.HttpCache(root3)
            entry3 = c3._path(self.URL)
            entry3.symlink_to(lock_victim)
            self.assertIsNone(c3.load(self.URL))
            with self.assertRaises(OSError):
                c3.save(self.URL, self._entry())
            self.assertEqual(lock_victim.read_text(encoding="utf-8"), "LOCK-VICTIM")

    def test_cache_root_path_replacement_during_run_is_refused(self):
        with tempfile.TemporaryDirectory(prefix="omni-cache-swap-") as tmp:
            base = Path(tmp)
            root = base / "cache"
            c = cache.HttpCache(root)
            c.save(self.URL, self._entry())
            moved = base / "cache-moved-original"
            root.rename(moved)
            replaced = base / "cache"
            replaced.mkdir()
            replaced.chmod(0o700)
            # load returns None, save raises, and the replacement directory receives nothing.
            self.assertIsNone(c.load(self.URL))
            with self.assertRaises(OSError) as raised:
                c.save(self.URL, self._entry())
            self.assertIn("替换", str(raised.exception))
            self.assertEqual(list(replaced.iterdir()), [])
            self.assertTrue(any(p.suffix == ".json" for p in moved.iterdir()))
            self.assertIn("替换", c.stats().get("error", ""))

            # Also refuse when the path is replaced by a symlink to an attacker-writable directory.
            base2 = base / "swap2"
            base2.mkdir()
            os.chmod(base2, 0o700)
            root2 = base2 / "cache"
            c2 = cache.HttpCache(root2)
            c2.save(self.URL, self._entry())
            attacker = base2 / "attacker"
            attacker.mkdir()
            attacker.chmod(0o700)
            root2.rename(base2 / "moved2")
            root2.symlink_to(attacker, target_is_directory=True)
            with self.assertRaises(OSError):
                c2.save("https://example.test/second", self._entry("https://example.test/second"))
            self.assertEqual(list(attacker.iterdir()), [])

    def test_response_cache_policy_private_no_cache_and_snapshot_wall_protection(self):
        for headers, expected in (
            ({"Cache-Control": "private"}, False),
            ({"Cache-Control": "private, max-age=60"}, False),
            ({"Cache-Control": "public, max-age=60"}, True),
            ({"Cache-Control": "no-cache"}, False),
            ({"Cache-Control": "max-age=0, must-revalidate"}, True),
            ({"Pragma": "no-cache"}, False),
            ({"Pragma": "no-cache", "Cache-Control": "max-age=60"}, False),
            ({"Cache-Control": "no-store, private"}, False),
        ):
            with self.subTest(headers=headers):
                allowed, reason = cache.response_cache_policy(headers)
                self.assertEqual(allowed, expected)
                if not expected:
                    self.assertTrue(reason)
        prev = {"meaningful_chars": 500}
        self.assertFalse(cache.should_replace_snapshot(prev, {"meaningful_chars": 10})[0])
        self.assertFalse(cache.should_replace_snapshot(prev, {"meaningful_chars": 100})[0])
        self.assertFalse(cache.should_replace_snapshot(prev, {"meaningful_chars": 250, "link_density": 0.9})[0])
        self.assertTrue(cache.should_replace_snapshot(prev, {"meaningful_chars": 400, "link_density": 0.1})[0])


# ---------------------------------------------------------------------------
# 3. XML resource limits
# ---------------------------------------------------------------------------

class XmlResourceLimitTests(unittest.TestCase):
    def test_extremely_long_text_nodes_rejected_by_default_and_custom_limits(self):
        limit = xmlsafe.DEFAULT_MAX_TEXT_NODE
        payload = b"<rss><title>" + b"a" * (limit + 1) + b"</title></rss>"
        started = time.perf_counter()
        with self.assertRaises(xmlsafe.XMLSafetyError) as raised:
            xmlsafe.parse_xml_safe(payload)
        self.assertIn("单个文本节点超过上限", str(raised.exception))
        self.assertLess(time.perf_counter() - started, 3.0)
        # Long character data after a child is a tail node and is bounded the same way.
        tail_payload = b"<rss><a/>" + b"b" * (limit + 1) + b"</rss>"
        with self.assertRaises(xmlsafe.XMLSafetyError) as raised_tail:
            xmlsafe.parse_xml_safe(tail_payload)
        self.assertIn("单个文本节点超过上限", str(raised_tail.exception))
        with self.assertRaises(xmlsafe.XMLSafetyError):
            xmlsafe.parse_xml_safe(b"<r>abcdefghij</r>", max_text_node=5)
        # Per-node limit, not per-document: two large-but-within-limit nodes are allowed.
        two_nodes = b"<r><a>" + b"x" * 600_000 + b"</a><b>" + b"y" * 600_000 + b"</b></r>"
        root = xmlsafe.parse_xml_safe(two_nodes)
        self.assertEqual(len(root[0].text), 600_000)
        self.assertEqual(len(root[1].text), 600_000)
        # Total character budget still caps many nodes that individually fit.
        with self.assertRaises(xmlsafe.XMLSafetyError) as raised_total:
            xmlsafe.parse_xml_safe(b"<r><a>123456</a><b>123456</b></r>", max_text_node=10, max_total_chars=10)
        self.assertIn("字符数据总量", str(raised_total.exception))

    def test_extreme_attribute_content_and_counts(self):
        limit = xmlsafe.DEFAULT_MAX_ATTR_VALUE
        payload = b'<r a="' + b"v" * (limit + 1) + b'"/>'
        with self.assertRaises(xmlsafe.XMLSafetyError) as raised:
            xmlsafe.parse_xml_safe(payload)
        self.assertIn("单个属性值超过上限", str(raised.exception))
        with self.assertRaises(xmlsafe.XMLSafetyError):
            xmlsafe.parse_xml_safe(b'<r a="12345"/>', max_attr_value=4)
        # Total attribute character budget across many elements.
        with self.assertRaises(xmlsafe.XMLSafetyError) as raised_total:
            xmlsafe.parse_xml_safe(b'<r><a x="1234567890"/><b x="1234567890"/></r>', max_total_attr_chars=15)
        self.assertIn("属性/命名空间内容总量", str(raised_total.exception))
        # Attribute count per element (default 64).
        attrs = " ".join(f'a{i}="1"' for i in range(xmlsafe.DEFAULT_MAX_ATTRS + 1))
        with self.assertRaises(xmlsafe.XMLSafetyError) as raised_count:
            xmlsafe.parse_xml_safe(f"<r {attrs}/>".encode())
        self.assertIn("属性/命名空间声明超过上限", str(raised_count.exception))
        root = xmlsafe.parse_xml_safe(b'<r a="1" b="2"/>')
        self.assertEqual(root.attrib, {"a": "1", "b": "2"})

    def test_abnormal_namespaces_and_namespace_limits(self):
        # Excessive namespace URI / prefix / total declarations.
        long_uri = b'<r xmlns:x="http://example.test/' + b"a" * xmlsafe.DEFAULT_MAX_NS_URI + b'"/>'
        with self.assertRaises(xmlsafe.XMLSafetyError) as raised_uri:
            xmlsafe.parse_xml_safe(long_uri)
        self.assertIn("命名空间声明内容超过长度上限", str(raised_uri.exception))
        long_prefix = b'<r xmlns:' + b"p" * 1025 + b'="http://example.test/ns"/>'
        with self.assertRaises(xmlsafe.XMLSafetyError) as raised_prefix:
            xmlsafe.parse_xml_safe(long_prefix)
        self.assertIn("命名空间声明内容超过长度上限", str(raised_prefix.exception))
        with self.assertRaises(xmlsafe.XMLSafetyError) as raised_count:
            xmlsafe.parse_xml_safe(b'<r xmlns:a="u1" xmlns:b="u2" xmlns:c="u3"/>', max_ns_decls=2)
        self.assertIn("命名空间声明总数", str(raised_count.exception))
        with self.assertRaises(xmlsafe.XMLSafetyError):
            xmlsafe.parse_xml_safe(b'<r xmlns:a="u1"/>', max_attrs=0)
        # Namespace declarations count toward the total attribute/namespace character budget.
        with self.assertRaises(xmlsafe.XMLSafetyError) as raised_total:
            xmlsafe.parse_xml_safe(b'<r xmlns:a="http://example.test/very-long"/>', max_total_attr_chars=10)
        self.assertIn("属性/命名空间内容总量", str(raised_total.exception))
        # Many declarations across siblings hit the default total cap.
        many = b"<root>" + b"".join(f'<n{i} xmlns:p="{i}"/>'.encode() for i in range(xmlsafe.DEFAULT_MAX_NS_DECLS + 1)) + b"</root>"
        started = time.perf_counter()
        with self.assertRaises(xmlsafe.XMLSafetyError) as raised_many:
            xmlsafe.parse_xml_safe(many)
        self.assertIn("命名空间声明总数", str(raised_many.exception))
        self.assertLess(time.perf_counter() - started, 3.0)
        # Malformed namespace usage is normalized to XMLSafetyError, never raw parser exceptions.
        for payload in (
            b"<p:r/>",  # unbound prefix
            b'<r xmlns:xml="urn:wrong"/>',  # xml prefix bound to a non-standard URI
            b'<r xmlns:a="u" xmlns:a="u2"/>',  # duplicate declaration
            b'<r xmlns:a="u"><b:c/></r>',  # unbound prefix on child element
            b'<r xmlns:a=""/>',  # prefix-bound namespace may not be undeclared to empty in XML 1.0
        ):
            with self.subTest(payload=payload), self.assertRaises(xmlsafe.XMLSafetyError):
                xmlsafe.parse_xml_safe(payload)
        # Benign namespaces still parse with local-name normalization identical to before.
        doc = xmlsafe.parse_xml_safe(b'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://e.test/a</loc></url></urlset>')
        self.assertTrue(doc.tag.endswith("urlset"))
        self.assertTrue(doc[0].tag.endswith("url"))

    def test_parse_time_deadline_and_bounded_cost(self):
        # Deadline is enforced inside parser callbacks via monotonic clock.
        ticks = iter([100.0] + [100.02] * 200)

        def fake_monotonic():
            return next(ticks)

        with patch.object(xmlsafe.time, "monotonic", side_effect=fake_monotonic):
            with self.assertRaises(xmlsafe.XMLSafetyError) as raised:
                xmlsafe.parse_xml_safe(b"<r><a/></r>", max_seconds=0.01)
            self.assertIn("解析超过时间上限", str(raised.exception))
        # A large but within-limits document parses successfully in bounded time.
        items = "".join(
            f"<item><title>文章 {i}</title><link>https://example.test/{i}</link></item>" for i in range(4000)
        )
        big = f'<?xml version="1.0" encoding="utf-8"?><rss><channel>{items}</channel></rss>'.encode()
        started = time.perf_counter()
        root = xmlsafe.parse_xml_safe(big)
        elapsed = time.perf_counter() - started
        self.assertEqual(root.tag, "rss")
        self.assertEqual(len(root[0]), 4000)
        self.assertLess(elapsed, 5.0)
        # Hostile inputs are cut off early rather than parsed to completion.
        hostile = b"<r>" + b"x" * 5_000_000 + b"</r>"
        started = time.perf_counter()
        with self.assertRaises(xmlsafe.XMLSafetyError):
            xmlsafe.parse_xml_safe(hostile)
        self.assertLess(time.perf_counter() - started, 3.0)


# ---------------------------------------------------------------------------
# 4. Browser guard: policy evaluation, fail-closed install, real Chromium hit proof
# ---------------------------------------------------------------------------

class BrowserGuardUnitTests(unittest.TestCase):
    def _guard(self, mapping=None, **kwargs):
        p = security.URLSecurityPolicy(
            allow_private=kwargs.pop("allow_private", False),
            use_env_proxy=False,
            resolver=make_resolver(mapping or {"allowed.test": PUBLIC, "blocked.test": "127.0.0.1"}),
            proxy_policy=kwargs.pop("proxy_policy", "trusted"),
        )
        return browser_guard.BrowserGuard(p, engine="unit")

    def test_scheme_and_target_evaluation(self):
        g = self._guard()
        self.assertTrue(g.evaluate("https://allowed.test/a.js", "script")[0])
        # Generic route checks reject ws://; only the dedicated WebSocket handler accepts them.
        self.assertFalse(g.evaluate("ws://allowed.test/socket", "websocket")[0])
        self.assertTrue(g.evaluate_websocket("ws://allowed.test:80/socket")[0])
        self.assertTrue(g.evaluate_websocket("wss://allowed.test/socket")[0])
        blocked = [
            ("http://blocked.test/x", "document", True),
            ("http://127.0.0.1/x", "xhr", False),
            ("http://169.254.169.254/latest/meta-data/", "fetch", False),
            ("file:///etc/passwd", "document", True),
            ("ftp://allowed.test/a", "other", False),
            ("javascript:alert(1)", "script", False),
            ("data:text/html,<h1>x</h1>", "document", True),
            ("blob:https://allowed.test/uuid", "document", True),
            ("about:blank", "document", True),
            ("http://user:pass@allowed.test/", "document", False),
            ("ws://blocked.test/ws", "websocket", False),
            ("wss://127.0.0.1/ws", "websocket", False),
        ]
        for url, rtype, is_nav in blocked:
            with self.subTest(url=url):
                if rtype == "websocket":
                    allowed, reason = g.evaluate_websocket(url)
                else:
                    allowed, reason = g.evaluate(url, rtype, is_navigation=is_nav)
                self.assertFalse(allowed)
                self.assertTrue(reason)
        self.assertTrue(g.evaluate("data:image/png;base64,AAAA", "image")[0])
        self.assertTrue(g.evaluate("about:blank", "other")[0])
        self.assertTrue(g.evaluate("blob:https://allowed.test/x", "image")[0])
        report = g.report()
        self.assertFalse(report["protected"])  # nothing installed yet
        self.assertEqual(report["checked"], report["allowed"] + report["blocked"])
        self.assertGreater(report["websockets_blocked"], 0)
        self.assertTrue(report["residual_risks"])
        self.assertIn("DNS 重绑定", "".join(report["residual_risks"]))
        self.assertFalse(report["capabilities"]["dns_pinning"])
        self.assertFalse(report["capabilities"]["redirect_hops_via_route"])
        self.assertTrue(report["capabilities"]["redirect_hops_via_cdp_response"])
        self.assertTrue(report["capabilities"]["websocket_route"])
        allowed, reason = g.check_final_url("http://blocked.test/final")
        self.assertFalse(allowed)
        self.assertFalse(g.report()["final_url_ok"])
        self.assertTrue(g.check_final_url("https://allowed.test/final")[0])
        self.assertTrue(g.report()["final_url_ok"])

    def test_install_failure_fails_closed_sync_and_async(self):
        class BrokenContext:
            def route(self, *args, **kwargs):
                raise RuntimeError("route unavailable")

        g = self._guard()
        with self.assertRaises(browser_guard.BrowserGuardError):
            g.install_sync(BrokenContext())
        report = g.report()
        self.assertFalse(report["guard_applied"])
        self.assertFalse(report["protected"])
        self.assertTrue(report["install_errors"])
        self.assertEqual(report["contexts_installed"], 0)

        class BrokenAsyncContext:
            async def route(self, *args, **kwargs):
                raise RuntimeError("async route unavailable")

        g2 = self._guard()
        with self.assertRaises(browser_guard.BrowserGuardError):
            asyncio.run(g2.install_async(BrokenAsyncContext()))
        self.assertFalse(g2.report()["protected"])

        class GoodAsyncContext:
            def __init__(self):
                self.calls = []

            async def route(self, pattern, handler):
                self.calls.append(("route", pattern))

            async def route_web_socket(self, pattern, handler):
                self.calls.append(("ws", pattern))

            async def add_init_script(self, script):
                self.calls.append(("init", bool(script)))

        ctx = GoodAsyncContext()
        g3 = self._guard()
        asyncio.run(g3.install_async(ctx))
        asyncio.run(g3.install_async(ctx))  # dedupe same context
        self.assertTrue(g3.report()["protected"])
        self.assertEqual(g3.report()["contexts_installed"], 1)
        self.assertEqual([c[0] for c in ctx.calls], ["route", "ws", "init"])

    def test_runner_precheck_rejects_private_target_before_launch(self):
        import browser_runner

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out.md"
            report = Path(tmp) / "guard.json"
            rc = browser_runner.main([
                "scrapling", "http://127.0.0.1:1/", str(out), "--guard-report", str(report),
            ])
            self.assertEqual(rc, 2)
            self.assertFalse(out.exists())
            self.assertFalse(report.exists())


class BrowserGuardRealBrowserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            from playwright.sync_api import sync_playwright
        except ImportError as exc:  # pragma: no cover - optional dependency
            raise unittest.SkipTest(f"playwright unavailable: {exc}")
        cls._pw_module = staticmethod(sync_playwright)

    def _routes(self, port):
        png = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAusB9Wl2n0kAAAAASUVORK5CYII=")
        page_html = f"""<!doctype html><html><head><meta charset="utf-8"><title>GuardHitProof</title>
<link rel="stylesheet" href="http://allowed.test:{port}/style.css">
<link rel="stylesheet" href="http://blocked.test:{port}/style-block.css">
</head><body>
<h1>allowed page</h1>
<img src="http://allowed.test:{port}/img.png">
<img src="http://blocked.test:{port}/img-block.png">
<script src="http://allowed.test:{port}/script.js"></script>
<script src="http://blocked.test:{port}/script-block.js"></script>
<iframe src="http://allowed.test:{port}/frame"></iframe>
<iframe src="http://blocked.test:{port}/frame-block"></iframe>
<script>
  fetch("http://allowed.test:{port}/fetch-ok").then(r => r.text()).then(t => window.__fetchOk = t).catch(() => {{}});
  fetch("http://blocked.test:{port}/fetch-block").catch(() => {{}});
  function xhr(u, cb) {{ try {{ var x = new XMLHttpRequest(); x.open("GET", u); x.onload = function() {{ if (cb) window[cb] = x.responseText; }}; x.send(); }} catch (e) {{}} }}
  xhr("http://allowed.test:{port}/xhr-ok", "__xhrOk");
  xhr("http://blocked.test:{port}/xhr-block");
  try {{ new WebSocket("ws://allowed.test:{port}/ws-ok"); }} catch (e) {{}}
  try {{ new WebSocket("ws://blocked.test:{port}/ws-block"); }} catch (e) {{}}
</script>
</body></html>"""
        frame_html = f"""<!doctype html><html><body><p>frame-ok</p>
<img src="http://allowed.test:{port}/frame-img-ok.png">
<img src="http://blocked.test:{port}/frame-img-block.png"></body></html>"""
        css_ok = f"""@import url("http://blocked.test:{port}/css-block.css");
body {{ min-height: 120px; background-image: url("http://allowed.test:{port}/css-img-ok.png"); }}"""
        return {
            "/page": (200, {"Content-Type": "text/html; charset=utf-8"}, page_html),
            "/style.css": (200, {"Content-Type": "text/css"}, css_ok),
            "/img.png": (200, {"Content-Type": "image/png"}, png),
            "/script.js": (200, {"Content-Type": "application/javascript"}, "window.__ok = 1;"),
            "/frame": (200, {"Content-Type": "text/html; charset=utf-8"}, frame_html),
            "/frame-img-ok.png": (200, {"Content-Type": "image/png"}, png),
            "/css-img-ok.png": (200, {"Content-Type": "image/png"}, png),
            "/xhr-ok": (200, {"Content-Type": "text/plain"}, "xhr-ok-body"),
            "/fetch-ok": (200, {"Content-Type": "text/plain"}, "fetch-ok-body"),
            "/landing": (200, {"Content-Type": "text/html; charset=utf-8"}, "<!doctype html><html><body><p>landing-ok</p></body></html>"),
            "/redirect-ok": (302, {"Location": f"http://allowed.test:{port}/landing"}, ""),
            "/redirect-blocked": (302, {"Location": f"http://blocked.test:{port}/redirect-target"}, ""),
            "/redirect-target": (200, {"Content-Type": "text/plain"}, "must-not-reach"),
            "/blocked-main": (200, {"Content-Type": "text/html"}, "<h1>blocked main</h1>"),
        }

    def test_real_chromium_blocks_main_document_redirect_subresources_and_websockets(self):
        hits = []
        lock = threading.Lock()
        state = {"routes": {}}

        class SiteHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                host = (self.headers.get("Host") or "").split(":")[0].lower()
                parts = urlsplit(self.path)
                path = parts.path
                with lock:
                    hits.append((host, path))
                if path in ("/ws-ok", "/ws-block"):
                    key = self.headers.get("Sec-WebSocket-Key", "")
                    if self.headers.get("Upgrade", "").lower() == "websocket" and key:
                        accept = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
                        self.send_response(101)
                        self.send_header("Upgrade", "websocket")
                        self.send_header("Connection", "Upgrade")
                        self.send_header("Sec-WebSocket-Accept", accept)
                        self.end_headers()
                        try:
                            self.wfile.flush()
                        except OSError:
                            pass
                        self.close_connection = True
                    else:
                        self.send_response(400)
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                    return
                route = state["routes"].get(path)
                if route is None:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                status, headers, body = route
                if isinstance(body, str):
                    body = body.encode("utf-8")
                self.send_response(status)
                for key, value in headers.items():
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                try:
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError, OSError):
                    pass

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), SiteHandler)
        port = server.server_address[1]
        state["routes"] = self._routes(port)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            policy = security.URLSecurityPolicy(
                allow_private=False,
                use_env_proxy=False,
                resolver=make_resolver({"allowed.test": PUBLIC, "blocked.test": "127.0.0.1", "localhost": "127.0.0.1"}),
            )
            guard = browser_guard.BrowserGuard(policy, engine="playwright-hit-proof")
            with self._pw_module() as pw:
                try:
                    browser = pw.chromium.launch(
                        headless=True,
                        args=[
                            "--proxy-server=direct://",
                            "--proxy-bypass-list=*",
                            "--host-resolver-rules=MAP allowed.test 127.0.0.1, MAP blocked.test 127.0.0.1",
                            f"--unsafely-treat-insecure-origin-as-secure=http://allowed.test:{port}",
                            "--disable-background-networking",
                        ],
                    )
                except Exception as exc:  # noqa: BLE001  # pragma: no cover - browser binary missing
                    self.skipTest(f"chromium cannot launch in this environment: {type(exc).__name__}: {exc}")
                try:
                    context = browser.new_context()
                    guard.install_sync(context)
                    page = context.new_page()

                    def snapshot():
                        with lock:
                            return list(hits)

                    page.goto(f"http://allowed.test:{port}/page", wait_until="load", timeout=20000)
                    page.wait_for_timeout(1500)
                    self.assertEqual(
                        page.evaluate("window.__ok"), 1,
                        f"hits={snapshot()} report={guard.report()} body={page.content()[:500]!r}",
                    )
                    self.assertEqual(page.evaluate("window.__fetchOk"), "fetch-ok-body")
                    self.assertEqual(page.evaluate("window.__xhrOk"), "xhr-ok-body")
                    self.assertEqual(page.evaluate("typeof navigator.serviceWorker"), "undefined")

                    current = snapshot()
                    allowed_hits = {path for host, path in current if host == "allowed.test"}
                    blocked_hits = [(host, path) for host, path in current if host != "allowed.test"]
                    self.assertEqual(blocked_hits, [], f"blocked.test must receive zero bytes of traffic, saw {blocked_hits}")
                    for expected in (
                        "/page", "/style.css", "/img.png", "/script.js", "/frame", "/frame-img-ok.png",
                        "/xhr-ok", "/fetch-ok", "/css-img-ok.png", "/ws-ok",
                    ):
                        self.assertIn(expected, allowed_hits, f"allowed subresource {expected} should have reached the server")

                    report = guard.report()
                    self.assertTrue(report["guard_applied"])
                    self.assertTrue(report["protected"])
                    self.assertEqual(report["contexts_installed"], 1)
                    self.assertEqual(report["install_errors"], [])
                    self.assertGreater(report["allowed"], 0)
                    self.assertGreater(report["blocked"], 0)
                    for required_type in ("document", "stylesheet", "image", "script"):
                        self.assertGreater(report["blocked_by_type"].get(required_type, 0), 0, f"no blocked requests recorded for {required_type}")
                    self.assertTrue(
                        report["blocked_by_type"].get("xhr", 0) > 0 or report["blocked_by_type"].get("fetch", 0) > 0,
                        f"expected blocked xhr/fetch request, got {report['blocked_by_type']}",
                    )
                    self.assertGreaterEqual(report["websockets_allowed"], 1)
                    self.assertGreaterEqual(report["websockets_blocked"], 1)
                    self.assertTrue(report["residual_risks"])
                    self.assertFalse(report["capabilities"]["dns_pinning"])
                    self.assertFalse(report["capabilities"]["dns_rebinding_proof"])
                    self.assertEqual(report["policy"], {"allow_private": False, "proxy_policy": "trusted"})

                    # Blocked top-level navigation is aborted before any hit on blocked.test.
                    count_before = len(snapshot())
                    with self.assertRaises(Exception):  # noqa: B017 - Playwright raises its own Error subclass
                        page.goto(f"http://blocked.test:{port}/blocked-main", wait_until="load", timeout=5000)
                    current = snapshot()
                    self.assertEqual([(h, p) for h, p in current if h != "allowed.test"], [])
                    self.assertEqual(len(current), count_before, "blocked main document must not reach any server")

                    # Redirect hop to blocked.test is intercepted and never reaches the target.
                    with self.assertRaises(Exception):  # noqa: B017 - Playwright raises its own Error subclass
                        page.goto(f"http://allowed.test:{port}/redirect-blocked", wait_until="load", timeout=5000)
                    current = snapshot()
                    self.assertIn(("allowed.test", "/redirect-blocked"), current)
                    self.assertEqual([(h, p) for h, p in current if h != "allowed.test"], [])
                    self.assertNotIn(("allowed.test", "/redirect-target"), current)
                    page.wait_for_timeout(400)

                    # Same-origin/scope redirect still works and final URL is verified.
                    page.goto(f"http://allowed.test:{port}/redirect-ok", wait_until="load", timeout=10000)
                    self.assertEqual(page.url, f"http://allowed.test:{port}/landing")
                    self.assertIn(("allowed.test", "/landing"), snapshot())
                    self.assertTrue(guard.check_final_url(page.url)[0])
                    self.assertFalse(guard.check_final_url("http://blocked.test/whatever")[0])
                    final_report = guard.report()
                    self.assertFalse(final_report["final_url_ok"])
                    self.assertEqual(final_report["engine"], "playwright-hit-proof")
                    self.assertEqual([(h, p) for h, p in snapshot() if h != "allowed.test"], [])
                finally:
                    browser.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)


if __name__ == "__main__":
    unittest.main()
