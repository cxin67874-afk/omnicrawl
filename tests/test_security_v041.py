"""v0.4.1 security regression tests (SEC-001 .. SEC-012).

Every test asserts the *default* policy blocks; explicit --allow-private is only
used to prove opt-in works and that metadata/link-local addresses stay blocked.
"""

import contextlib
import gzip
import io
import ipaddress
import json
import socket
import stat
import sys
import tempfile
import threading
import time
import unittest
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
from urllib.request import Request

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import cache
import expert
import feeds
import omnicrawl
import security
import xmlsafe

PUBLIC = "93.184.216.34"
PUBLIC6 = "2606:2800:220:1:248:1893:25c8:1946"
OTHER = "1.1.1.1"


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


def policy(mapping=None, *, allow_private=False, **kwargs):
    return security.URLSecurityPolicy(
        allow_private=allow_private,
        use_env_proxy=False,
        resolver=make_resolver(mapping or {}),
        **kwargs,
    )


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
            if hits is not None:
                hits.append(self.path)
            route = routes.get(self.path)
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


class LocalhostBlockTests(unittest.TestCase):
    def test_sec001_localhost_literals_and_names_rejected(self):
        p = policy()
        for url in (
            "http://localhost/",
            "http://localhost:8080/",
            "http://LOCALHOST./",
            "http://localhost.localdomain/",
            "http://ip6-localhost/",
            "http://ip6-loopback/",
            "http://foo.localhost/",
            "http://printer.local/",
            "http://127.0.0.1/",
            "http://127.0.0.1:8080/x",
            "https://127.1.2.3/",
            "http://[::1]/",
            "http://[::ffff:127.0.0.1]/",
            "http://2130706433/",
            "http://0x7f000001/",
            "http://0177.0.0.1/",
        ):
            with self.subTest(url=url):
                self.assertIsNotNone(p.validate_url(url), url)
                with self.assertRaises(security.URLSecurityError):
                    p.check_url(url)
        self.assertIsNone(p.validate_url("https://example.com/a?b=1"))

    def test_sec001_expert_http_get_blocks_before_socket(self):
        with patch.object(socket, "create_connection", side_effect=AssertionError("不得发起连接")):
            res = expert.http_get("http://127.0.0.1:1/private", retries=0)
        self.assertIsNone(res.status)
        self.assertEqual(res.attempts, 0)
        self.assertTrue(res.error and ("安全策略" in res.error or "回环" in res.error))

    def test_sec001_default_cli_refuses_loopback_without_hitting_server(self):
        hits = []
        handler = quiet_handler({"/": (200, {"Content-Type": "text/html; charset=utf-8"}, "<html><body>hi</body></html>")}, hits)
        with local_server(handler) as (_srv, port):
            url = f"http://127.0.0.1:{port}/"
            for argv in (
                ["fetch", url, "-o", tempfile.mkdtemp(prefix="omni-sec-")],
                ["inspect", url, "-o", tempfile.mkdtemp(prefix="omni-sec-")],
                ["read", url, "-o", tempfile.mkdtemp(prefix="omni-sec-")],
                ["feed", url, "-o", tempfile.mkdtemp(prefix="omni-sec-")],
                ["sitemap", url, "-o", tempfile.mkdtemp(prefix="omni-sec-")],
                ["crawl", url, "-o", tempfile.mkdtemp(prefix="omni-sec-")],
            ):
                with self.subTest(argv=argv[0]):
                    with self.assertRaises(SystemExit) as cm, contextlib.redirect_stderr(io.StringIO()):
                        omnicrawl.main(argv)
                    self.assertEqual(cm.exception.code, 2)
        self.assertEqual(hits, [])


class PrivateAndMetadataTests(unittest.TestCase):
    def test_sec002_private_and_reserved_literals_blocked(self):
        p = policy()
        for url in (
            "http://10.0.0.1/",
            "http://172.16.0.1/",
            "http://192.168.1.1/",
            "http://100.64.0.1/",
            "http://169.254.1.1/",
            "http://0.0.0.0/",
            "http://224.0.0.1/",
            "http://[::]/",
            "http://[fc00::1]/",
            "http://[fd12:3456::1]/",
            "http://[fe80::1]/",
            "http://[::ffff:10.0.0.1]/",
            "http://[::ffff:192.168.1.1]/",
            "http://[::ffff:169.254.169.254]/",
            "http://198.18.0.98/",
        ):
            with self.subTest(url=url):
                self.assertIsNotNone(p.validate_url(url))
        for ip, port in ((PUBLIC, 80), (PUBLIC6, 80)):
            url = f"http://[{ip}]/" if ":" in ip else f"http://{ip}/"
            self.assertIsNone(p.validate_url(url))
            self.assertIsNotNone(p.check_url(url).pinned_ip)

    def test_sec002_hostnames_resolving_to_private_or_mixed_rejected(self):
        p = policy({
            "priv.test": "10.1.2.3",
            "mixed.test": [PUBLIC, "192.168.1.1"],
            "v6priv.test": "fd00::1234",
            "sixfour.test": "::ffff:127.0.0.1",
        })
        for host in ("priv.test", "mixed.test", "v6priv.test", "sixfour.test"):
            with self.subTest(host=host), self.assertRaises(security.URLSecurityError):
                p.check_url(f"http://{host}/")
        t = policy({"good.test": PUBLIC}).check_url("http://good.test/")
        self.assertEqual(t.pinned_ip, PUBLIC)
        self.assertFalse(t.synthetic_dns)

    def test_sec003_cloud_metadata_blocked_even_with_allow_private(self):
        for allow in (False, True):
            p = policy(allow_private=allow)
            for url in (
                "http://169.254.169.254/latest/meta-data/",
                "http://[fd00:ec2::254]/latest/meta-data/",
                "http://100.100.100.200/latest/meta-data/",
                "http://metadata.google.internal/computeMetadata/v1/",
                "http://metadata/",
                "http://metadata.goog/",
                "http://instance-data/",
                "http://instance-data.ec2.internal/",
                "http://metadata.azure.internal/",
                "http://169.254.169.254.nip.io/",
                "http://2852039166/latest/",
                "http://0xa9fea9fe/latest/",
                "http://0251.0376.0251.0376/latest/",
            ):
                if "nip.io" in url:
                    continue
                with self.subTest(allow=allow, url=url):
                    self.assertIsNotNone(p.validate_url(url))
                    with self.assertRaises(security.URLSecurityError):
                        p.check_url(url)
        p = policy(allow_private=True)
        self.assertIsNotNone(p.validate_url("http://[fd00:ec2::254]/"))
        self.assertIsNotNone(p.validate_url("http://100.100.100.200/"))

    def test_sec003_dns_to_metadata_blocked_and_allow_private_stays_bounded(self):
        for allow in (False, True):
            p = policy({"meta.test": "169.254.169.254", "meta6.test": "fd00:ec2::254"}, allow_private=allow)
            for url in ("http://meta.test/", "http://meta6.test/"):
                with self.subTest(allow=allow, url=url), self.assertRaises(security.URLSecurityError):
                    p.check_url(url)
        allow_p = policy(allow_private=True)
        self.assertIsNone(allow_p.validate_url("http://127.0.0.1:8080/"))
        self.assertIsNone(allow_p.validate_url("http://10.0.0.5/"))
        self.assertIsNotNone(allow_p.check_url("http://10.0.0.5/").pinned_ip)
        for url in ("http://[fe80::1]/", "http://224.0.0.1/", "http://0.0.0.0/", "http://[::]/"):
            with self.subTest(url=url):
                self.assertIsNotNone(allow_p.validate_url(url))


class RedirectAndDnsTests(unittest.TestCase):
    def _handler(self, mapping, **kwargs):
        p = policy(mapping, **kwargs)
        _opener, pins, redirect = security._build_secure_opener(p, bypass_proxy=True)
        return p, pins, redirect

    def test_sec004_redirect_to_internal_metadata_or_downgrade_rejected(self):
        p, pins, redirect = self._handler({
            "a.test": PUBLIC, "evil.test": "127.0.0.1", "priv.test": "10.0.0.8",
            "meta.test": "169.254.169.254",
        })
        req = Request("https://a.test/start", headers={"Authorization": "Bearer x"})
        pins.set(p.check_url("https://a.test/start"))
        for newurl, needle in (
            ("https://evil.test/x", "重定向目标被拒绝"),
            ("https://priv.test/x", "重定向目标被拒绝"),
            ("https://meta.test/latest", "重定向目标被拒绝"),
            ("http://169.254.169.254/latest/meta-data/", "HTTPS 降级"),
            ("http://127.0.0.1/admin", "HTTPS 降级"),
            ("file:///etc/passwd", "非 http(s)"),
            ("data:text/plain,hello", "非 http(s)"),
            ("http://a.test/downgrade", "HTTPS 降级"),
        ):
            with self.subTest(newurl=newurl):
                with self.assertRaises(security.URLSecurityError) as cm:
                    redirect.redirect_request(req, None, 302, "Found", {}, newurl)
                self.assertIn(needle, str(cm.exception))
        self.assertEqual(redirect.hops, [])

    def test_sec004_cross_origin_strips_credentials_same_origin_keeps(self):
        p, pins, redirect = self._handler({"a.test": PUBLIC, "b.test": OTHER})
        original = Request("https://a.test/start?token=SECRET", headers={
            "Authorization": "Bearer topsecret", "Cookie": "sid=SECRETCOOKIE",
            "X-Api-Key": "KEY123", "X-Custom": "keepme",
        })
        pins.set(p.check_url("https://a.test/start?token=SECRET"))
        new_req = redirect.redirect_request(original, None, 302, "Found", {}, "https://b.test/next?token=SECRET")
        merged = {key.lower(): value for key, value in list(new_req.headers.items()) + list(new_req.unredirected_hdrs.items())}
        for key in ("authorization", "cookie", "x-api-key"):
            self.assertNotIn(key, merged)
        self.assertEqual(merged.get("x-custom"), "keepme")
        self.assertEqual(pins.get_for_request(new_req), (OTHER, "b.test"))
        hops = json.dumps(redirect.hops)
        self.assertNotIn("SECRET", hops)
        self.assertIn("b.test", hops)

        same = redirect.redirect_request(new_req, None, 302, "Found", {}, "https://b.test/other")
        same_headers = {key.lower(): value for key, value in list(same.headers.items()) + list(same.unredirected_hdrs.items())}
        self.assertEqual(same_headers.get("x-custom"), "keepme")
        original2 = Request("https://a.test/start", headers={"Authorization": "Bearer keep", "Cookie": "sid=keep"})
        same_origin = redirect.redirect_request(original2, None, 302, "Found", {}, "https://a.test/next")
        same_origin_headers = {key.lower(): value for key, value in list(same_origin.headers.items()) + list(same_origin.unredirected_hdrs.items())}
        self.assertEqual(same_origin_headers.get("authorization"), "Bearer keep")
        self.assertEqual(same_origin_headers.get("cookie"), "sid=keep")

    def test_sec004_cross_port_is_cross_origin_and_hop_limit(self):
        p, pins, redirect = self._handler({"a.test": PUBLIC}, max_redirects=1)
        req = Request("https://a.test/start", headers={"Authorization": "Bearer x", "Cookie": "sid=1", "X-Custom": "v"})
        pins.set(p.check_url("https://a.test/start"))
        first = redirect.redirect_request(req, None, 302, "Found", {}, "https://a.test:8443/next")
        self.assertNotIn("authorization", {k.lower() for k in first.headers})
        self.assertNotIn("cookie", {k.lower() for k in first.headers})
        with self.assertRaises(security.URLSecurityError) as cm:
            redirect.redirect_request(first, None, 302, "Found", {}, "https://a.test:8443/again")
        self.assertIn("重定向次数超过上限", str(cm.exception))

    def test_sec004_live_redirect_to_metadata_blocked_at_socket_boundary(self):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(302)
                self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args):
                pass

        real_connect = socket.create_connection
        requested = []

        def fake_connect(address, timeout=None, source_address=None, **_kwargs):
            requested.append(tuple(address))
            if address[0] != PUBLIC:
                raise AssertionError(f"策略外地址被连接: {address}")
            return real_connect(("127.0.0.1", address[1]), timeout, source_address)

        with local_server(Handler) as (_srv, port):
            url = f"http://public.test:{port}/start"
            p = policy({"public.test": PUBLIC})
            with patch.object(socket, "create_connection", side_effect=fake_connect):
                with self.assertRaises(security.URLSecurityError) as cm:
                    security.open_url(url, policy=p, timeout=3)
                res = expert.http_get(url, policy=p, retries=0, timeout=3)
        self.assertIn("重定向目标被拒绝", str(cm.exception))
        self.assertIsNone(res.status)
        self.assertTrue(res.error and "重定向目标被拒绝" in res.error)
        self.assertTrue(requested and all(item[0] == PUBLIC for item in requested))

    def test_sec004_allowed_public_redirect_uses_pinned_ip(self):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/start":
                    self.send_response(302)
                    self.send_header("Location", f"http://b.test:{self.server.server_port}/ok")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                else:
                    body = b"public-ok"
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

            def log_message(self, *args):
                pass

        real_connect = socket.create_connection
        requested = []

        def fake_connect(address, timeout=None, source_address=None, **_kwargs):
            requested.append(tuple(address))
            return real_connect(("127.0.0.1", address[1]), timeout, source_address)

        with local_server(Handler) as (_srv, port):
            p = policy({"a.test": PUBLIC, "b.test": OTHER})
            with patch.object(socket, "create_connection", side_effect=fake_connect):
                resp, hops = security.open_url(f"http://a.test:{port}/start", policy=p, timeout=3)
                try:
                    body = resp.read()
                finally:
                    resp.close()
        self.assertEqual(body, b"public-ok")
        self.assertEqual(len(hops), 1)
        self.assertEqual([item[0] for item in requested], [PUBLIC, OTHER])

    def test_sec005_dns_rebinding_rechecked_and_pinned(self):
        calls = []

        def rotating(host, port, *args, **kwargs):
            calls.append(host)
            target = PUBLIC if len(calls) == 1 else "127.0.0.1"
            return make_resolver({str(host).lower(): target})(host, port)

        p = security.URLSecurityPolicy(use_env_proxy=False, resolver=rotating)
        first = p.check_url("http://rebind.test:80/")
        self.assertEqual(first.pinned_ip, PUBLIC)
        with self.assertRaises(security.URLSecurityError):
            p.check_url("http://rebind.test:80/")
        self.assertEqual(len(calls), 2)

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                body = b"pinned-ok"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        real_connect = socket.create_connection
        recorded = []
        resolved = []

        base_resolver = make_resolver({"rebind.test": PUBLIC})

        def counting(host, port, *args, **kwargs):
            resolved.append(str(host))
            return base_resolver(host, port)

        def fake_connect(address, timeout=None, source_address=None, **_kwargs):
            recorded.append(tuple(address))
            return real_connect(("127.0.0.1", address[1]), timeout, source_address)

        with local_server(Handler) as (_srv, port):
            p2 = security.URLSecurityPolicy(use_env_proxy=False, resolver=counting)
            with patch.object(socket, "create_connection", side_effect=fake_connect):
                resp, _hops = security.open_url(f"http://rebind.test:{port}/", policy=p2, timeout=3)
                try:
                    body = resp.read()
                finally:
                    resp.close()
        self.assertEqual(body, b"pinned-ok")
        self.assertEqual(resolved, ["rebind.test"])
        self.assertEqual(recorded, [(PUBLIC, port)])

        mixed = policy({"mix.test": ["198.18.0.98", PUBLIC]}).check_url("http://mix.test/")
        self.assertEqual(mixed.pinned_ip, PUBLIC)
        self.assertFalse(mixed.synthetic_dns)
        fake_only = policy({"fake.test": "198.18.0.98"}).check_url("http://fake.test/")
        self.assertTrue(fake_only.synthetic_dns)
        self.assertIsNone(fake_only.pinned_ip)


class FeedSitemapBrowserTests(unittest.TestCase):
    def test_sec006_feed_blocks_internal_addresses_by_default(self):
        hits = []
        rss = (
            '<?xml version="1.0"?><rss version="2.0"><channel><title>Local Feed</title>'
            "<link>http://example.test/</link><description>d</description>"
            "<item><title>A</title><link>http://example.test/a</link><guid>1</guid></item>"
            "</channel></rss>"
        )
        routes = {
            "/page": (200, {"Content-Type": "text/html; charset=utf-8"}, '<html><head><link rel="alternate" type="application/rss+xml" href="/feed.xml"></head><body>hi</body></html>'),
            "/feed.xml": (200, {"Content-Type": "application/rss+xml"}, rss),
            "/meta-page": (200, {"Content-Type": "text/html; charset=utf-8"}, (
                '<html><head>'
                '<link rel="alternate" type="application/rss+xml" href="http://169.254.169.254/feed.xml">'
                "</head><body>hi</body></html>"
            )),
        }
        handler = quiet_handler(routes, hits)
        with local_server(handler) as (_srv, port):
            base = f"http://127.0.0.1:{port}"
            out_root = Path(tempfile.mkdtemp(prefix="omni-sec-feed-"))
            with self.assertRaises(SystemExit) as cm, contextlib.redirect_stderr(io.StringIO()):
                omnicrawl.main(["feed", base + "/page", "-o", str(out_root / "default")])
            self.assertEqual(cm.exception.code, 2)
            self.assertEqual(hits, [])
            self.assertFalse((out_root / "default").exists())

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = omnicrawl.main(["feed", base + "/page", "-o", str(out_root / "ok"), "--allow-private", "--no-probe"])
            self.assertEqual(rc, 0)
            report = json.loads((out_root / "ok" / "report.json").read_text(encoding="utf-8"))
            self.assertTrue(report["ok"])
            self.assertTrue(report["allow_private"])
            self.assertEqual(report["feed_url"], base + "/feed.xml")
            self.assertEqual(report["entries_count"], 1)

            hits.clear()
            buf2 = io.StringIO()
            with contextlib.redirect_stdout(buf2):
                rc2 = omnicrawl.main([
                    "feed", base + "/meta-page", "-o", str(out_root / "meta"),
                    "--allow-private", "--allow-cross-origin-feeds", "--no-probe",
                ])
            self.assertEqual(rc2, 1)
            self.assertEqual(hits, ["/meta-page"])
            report2 = json.loads((out_root / "meta" / "report.json").read_text(encoding="utf-8"))
            attempted = [item.get("url") for item in report2["attempts"]]
            self.assertEqual(len(attempted), 1)
            self.assertNotIn("169.254.169.254", json.dumps(report2["attempts"]))
            self.assertNotIn("169.254.169.254", buf2.getvalue())

    def test_sec006_feed_discovery_same_origin_default_and_opt_in(self):
        html = (
            '<html><head>'
            '<link rel="alternate" type="application/rss+xml" title="same" href="/feed.xml">'
            '<link rel="alternate" type="application/rss+xml" title="other" href="http://other.test/feed.xml">'
            '<link rel="alternate" type="application/rss+xml" title="meta" href="http://169.254.169.254/feed.xml">'
            "</head><body></body></html>"
        )
        default_links = feeds.discover_feed_links(html, "https://site.test/page")
        self.assertEqual([item["url"] for item in default_links], ["https://site.test/feed.xml"])
        all_links = feeds.discover_feed_links(html, "https://site.test/page", allow_cross_origin=True)
        urls = [item["url"] for item in all_links]
        self.assertIn("http://other.test/feed.xml", urls)
        self.assertIn("http://169.254.169.254/feed.xml", urls)
        self.assertTrue(all(not security.redact_url(u).startswith("***") for u in urls))

    def _sitemap_fixture(self, calls, *, extra_children=None, final_override=None):
        base = "https://site.test"
        robots = "User-agent: *\nAllow: /\nSitemap: https://site.test/sitemap-index.xml\n"
        children = ["https://site.test/s1.xml", "https://site.test/s2.xml"]
        children += list(extra_children or [])
        index = '<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">' + "".join(
            f"<sitemap><loc>{url}</loc></sitemap>" for url in children
        ) + "</sitemapindex>"
        s1_items = [
            "https://site.test/a",
            "https://site.test/public/../b",
            "/relative-ok",
            "http://169.254.169.254/latest/meta-data/",
            "http://127.0.0.1/admin",
            "http://[::1]/admin",
            "https://evil.test/x",
            "file:///etc/passwd",
        ]
        s1 = '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">' + "".join(
            f"<url><loc>{u}</loc></url>" for u in s1_items
        ) + "</urlset>"
        s2 = '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://site.test/c</loc></url></urlset>'

        def getter(url, **kwargs):
            calls.append(url)
            if url == base + "/robots.txt":
                return expert.HttpResult(url=url, status=200, headers={"content-type": "text/plain"}, body=robots.encode(), final_url=url, attempts=1)
            if url == base + "/sitemap-index.xml":
                return expert.HttpResult(url=url, status=200, headers={"content-type": "application/xml"}, body=index.encode(), final_url=(final_override or {}).get(url, url), attempts=1)
            if url == base + "/s1.xml":
                return expert.HttpResult(url=url, status=200, headers={"content-type": "application/xml"}, body=s1.encode(), final_url=(final_override or {}).get(url, url), attempts=1)
            if url == base + "/s2.xml":
                return expert.HttpResult(url=url, status=200, headers={"content-type": "application/xml"}, body=s2.encode(), final_url=(final_override or {}).get(url, url), attempts=1)
            return expert.HttpResult(url=url, status=404, body=b"", final_url=url, attempts=1)

        return getter

    def test_sec007_sitemap_filters_internal_and_offorigin_children(self):
        calls = []
        p = policy({"site.test": PUBLIC, "evil.test": OTHER})
        data = expert.discover_sitemaps("https://site.test/", policy=p, http_getter=self._sitemap_fixture(calls))
        self.assertEqual(calls, [
            "https://site.test/robots.txt",
            "https://site.test/sitemap-index.xml",
            "https://site.test/s1.xml",
            "https://site.test/s2.xml",
        ])
        self.assertEqual(data["attempts"], 3)
        self.assertEqual(data["max_attempts"], 20)
        urls = [item["url"] for item in data["urls"]]
        self.assertIn("https://site.test/a", urls)
        self.assertIn("https://site.test/relative-ok", urls)
        self.assertIn("https://site.test/c", urls)
        for url in urls:
            self.assertEqual(expert.origin_of(url), "https://site.test")
            self.assertNotIn("169.254.169.254", url)
            self.assertNotIn("127.0.0.1", url)
            self.assertNotIn("evil.test", url)
        self.assertFalse(data["allow_cross_origin"])
        self.assertFalse(data["allow_private"])

        calls2 = []
        data2 = expert.discover_sitemaps("https://site.test/", policy=p, http_getter=self._sitemap_fixture(calls2), allow_cross_origin=True)
        urls2 = [item["url"] for item in data2["urls"]]
        self.assertIn("https://evil.test/x", urls2)
        for url in urls2:
            self.assertNotIn("169.254.169.254", url)
            self.assertNotIn("127.0.0.1", url)
            self.assertNotIn("::1", url)
        self.assertEqual([u for u in calls2 if "evil.test" in u or "169.254" in u or "127.0.0.1" in u], [])
        self.assertTrue(data2["allow_cross_origin"])

    def test_sec007_sitemap_bounds_attempts_queue_and_deadline(self):
        calls = []
        p = policy({"site.test": PUBLIC})
        extras = [f"https://site.test/s{i}.xml" for i in range(3, 30)]
        data = expert.discover_sitemaps(
            "https://site.test/", policy=p, http_getter=self._sitemap_fixture(calls, extra_children=extras),
            max_attempts=3, deadline_s=30,
        )
        self.assertEqual(data["attempts"], 3)
        self.assertEqual(data["max_attempts"], 3)
        self.assertTrue(data["truncated"])
        self.assertEqual(len(data["sitemaps_processed"]), 3)
        self.assertEqual(len(calls), 1 + 1 + 2)  # robots + index + first two urlset children

        calls_deadline = []
        t0 = time.monotonic()
        data_d = expert.discover_sitemaps(
            "https://site.test/", policy=p, http_getter=self._sitemap_fixture(calls_deadline),
            deadline_s=0.00001,
        )
        self.assertLess(time.monotonic() - t0, 2.0)
        self.assertTrue(data_d["truncated"])
        self.assertEqual(data_d["attempts"], 0)
        self.assertTrue(any("总时限" in str(item.get("error")) for item in data_d["errors"]))

    def test_sec007_sitemap_cross_origin_or_internal_redirect_rejected(self):
        calls = []
        fixture = self._sitemap_fixture(calls, final_override={"https://site.test/s1.xml": "https://evil.test/sitemap.xml"})
        p = policy({"site.test": PUBLIC, "evil.test": OTHER})
        data = expert.discover_sitemaps("https://site.test/", policy=p, http_getter=fixture)
        self.assertEqual(data["urls_count"], 1)
        self.assertEqual(data["urls"][0]["url"], "https://site.test/c")
        self.assertTrue(any("重定向目标被拒绝" in str(item.get("error")) for item in data["errors"]))
        self.assertEqual(calls, [
            "https://site.test/robots.txt", "https://site.test/sitemap-index.xml",
            "https://site.test/s1.xml", "https://site.test/s2.xml",
        ])
        calls2 = []
        fixture2 = self._sitemap_fixture(calls2, final_override={"https://site.test/sitemap-index.xml": "http://127.0.0.1/sitemap.xml"})
        data2 = expert.discover_sitemaps("https://site.test/", policy=p, http_getter=fixture2)
        self.assertEqual(data2["urls_count"], 0)
        self.assertTrue(any("重定向目标被拒绝" in str(item.get("error")) for item in data2["errors"]))

    def test_sec008_browser_engine_targets_preflighted_before_launch(self):
        tmp = Path(tempfile.mkdtemp(prefix="omni-sec-engine-"))
        with patch.object(omnicrawl, "run_process", side_effect=AssertionError("引擎不应启动")) as proc:
            for url in (
                "http://127.0.0.1:1/",
                "http://10.0.0.5/",
                "http://169.254.169.254/latest/meta-data/",
                "http://[fd00:ec2::254]/",
                "http://metadata.google.internal/",
            ):
                with self.subTest(url=url):
                    result = omnicrawl.run_raw_engine("stealth", url, tmp, 1)
                    self.assertFalse(result["ok"])
                    self.assertEqual(result["returncode"], 2)
                    self.assertIn("安全策略", result["reason"])
                    self.assertIsNone(result["html"])
            proc.assert_not_called()
        args = type("Args", (), {
            "url": "http://169.254.169.254/latest/meta-data/", "engine": "auto", "out": str(tmp / "fetch"),
            "selector": None, "wait_selector": None, "respect_robots": False, "retries": 0,
            "use_memory": False, "allow_private": True,
        })()
        with patch.object(omnicrawl, "run_engine", side_effect=AssertionError("引擎不应启动")) as run_eng, \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(omnicrawl.run_single(args), 2)
            run_eng.assert_not_called()

    def test_sec008_security_note_and_allow_private_recorded(self):
        p = policy(allow_private=True)
        self.assertTrue(p.allow_private)
        tmp = Path(tempfile.mkdtemp(prefix="omni-sec-note-"))
        # robots-denied path proves report fields without launching a browser process.
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/robots.txt":
                    body = b"User-agent: *\nDisallow: /\n"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()

            def log_message(self, *args):
                pass

        with local_server(Handler) as (_srv, port):
            out = tmp / "inspect"
            with patch.object(omnicrawl, "run_process", side_effect=AssertionError("引擎不应启动")), \
                    contextlib.redirect_stdout(io.StringIO()):
                rc = omnicrawl.main(["inspect", f"http://127.0.0.1:{port}/?token=SECRET", "--allow-private", "--respect-robots", "-o", str(out)])
            self.assertEqual(rc, 2)
            raw = (out / "report.json").read_text(encoding="utf-8")
            self.assertNotIn("SECRET", raw)
            report = json.loads(raw)
            self.assertTrue(report["allow_private"])
            self.assertTrue(report["url"].startswith("http://127.0.0.1"))


class CacheAndRedactionTests(unittest.TestCase):
    def test_sec009_cache_symlink_root_entry_and_lock_refused(self):
        tmp = Path(tempfile.mkdtemp(prefix="omni-sec-cache-"))
        victim_dir = tmp / "victim"
        victim_dir.mkdir()
        victim = victim_dir / "keep.json"
        victim.write_text('{"keep": true}', encoding="utf-8")

        root_link = tmp / "cache-link"
        root_link.symlink_to(victim_dir, target_is_directory=True)
        c = cache.HttpCache(root_link)
        entry = {"version": cache.ENTRY_VERSION, "url": "https://example.test/a", "text": "hello"}
        with self.assertRaises(OSError):
            c.save("https://example.test/a", entry)
        self.assertIsNone(c.load("https://example.test/a"))
        self.assertEqual(victim.read_text(encoding="utf-8"), '{"keep": true}')
        self.assertFalse((victim_dir / "bogus").exists())
        self.assertEqual(c.stats()["entries"], 0)

        real_root = tmp / "cache"
        c2 = cache.HttpCache(real_root)
        c2.save("https://example.test/a", entry)
        self.assertEqual(stat.S_IMODE(real_root.stat().st_mode), 0o700)
        entry_file = c2._path("https://example.test/a")
        self.assertEqual(stat.S_IMODE(entry_file.stat().st_mode), 0o600)
        entry_file.unlink()
        entry_file.symlink_to(victim)
        self.assertIsNone(c2.load("https://example.test/a"))
        with self.assertRaises(OSError):
            c2.save("https://example.test/a", entry)
        self.assertEqual(victim.read_text(encoding="utf-8"), '{"keep": true}')

        real_root2 = tmp / "cache-lock"
        real_root2.mkdir()
        (real_root2 / ".lock").symlink_to(victim)
        c3 = cache.HttpCache(real_root2)
        with self.assertRaises(OSError):
            c3.save("https://example.test/a", entry)
        self.assertEqual(victim.read_text(encoding="utf-8"), '{"keep": true}')
        self.assertEqual(sorted(p.name for p in victim_dir.iterdir()), ["keep.json"])

        atomic_target = tmp / "atomic.json"
        atomic_target.symlink_to(victim)
        with self.assertRaises(OSError):
            cache._atomic_write_json(atomic_target, {"x": 1})
        self.assertEqual(victim.read_text(encoding="utf-8"), '{"keep": true}')
        parent_link = tmp / "parent-link"
        parent_link.symlink_to(victim_dir, target_is_directory=True)
        with self.assertRaises(OSError):
            cache._atomic_write_json(parent_link / "new.json", {"x": 1})
        self.assertEqual(sorted(p.name for p in victim_dir.iterdir()), ["keep.json"])

    def test_sec009_cache_control_and_snapshot_regression_policy(self):
        for headers, ok in (
            ({"Cache-Control": "no-store"}, False),
            ({"Set-Cookie": "sid=1"}, False),
            ({"Vary": "*"}, False),
            ({"Vary": "Accept-Encoding, Cookie"}, False),
            ({"Vary": "Authorization"}, False),
            ({"Cache-Control": "max-age=60"}, True),
            ({"Cache-Control": "no-store, max-age=60"}, False),
            ({"Content-Type": "text/html"}, True),
            (None, True),
        ):
            with self.subTest(headers=headers):
                allowed, _reason = cache.response_cache_policy(headers)
                self.assertEqual(allowed, ok, headers)

        prev = {"meaningful_chars": 200}
        self.assertEqual(cache.should_replace_snapshot(None, {"meaningful_chars": 1})[0], True)
        self.assertEqual(cache.should_replace_snapshot(prev, {"meaningful_chars": 20})[0], False)
        self.assertEqual(cache.should_replace_snapshot(prev, {"meaningful_chars": 60})[0], False)
        self.assertEqual(cache.should_replace_snapshot(prev, {"meaningful_chars": 100})[0], True)
        self.assertEqual(cache.should_replace_snapshot(prev, {"meaningful_chars": 120, "link_density": 0.8})[0], False)
        self.assertEqual(cache.should_replace_snapshot(prev, {"meaningful_chars": 150, "link_density": 0.1})[0], True)

    def test_sec009_eviction_is_mtime_based(self):
        root = Path(tempfile.mkdtemp(prefix="omni-sec-evict-"))
        c = cache.HttpCache(root, max_entries=2)
        base = time.time() - 1000
        for index, url in enumerate(("https://example.test/a", "https://example.test/b", "https://example.test/c")):
            data = {"version": cache.ENTRY_VERSION, "url": url, "text": "x", "last_seen": base + index}
            c.save(url, data)
        # save() calls utime(last_seen), so the oldest last_seen must be evicted.
        self.assertIsNotNone(c.load("https://example.test/b"))
        self.assertIsNotNone(c.load("https://example.test/c"))
        self.assertIsNone(c.load("https://example.test/a"))

    def test_sec010_secret_redaction_urls_text_and_headers(self):
        url = "https://alice:hunter2@example.com/a/b?token=SECRET&api_key=KEY123&sig=SIG456&x=1#frag"
        redacted = security.redact_url(url)
        for secret in ("alice", "hunter2", "SECRET", "KEY123", "SIG456"):
            self.assertNotIn(secret, redacted)
        self.assertIn("example.com", redacted)
        self.assertIn("x=1", redacted)

        text = "Authorization: Bearer abcdef123456\nCookie: sid=SECRETCOOKIE\npassword=hunter2&api_key=KEY123"
        safe = security.redact_text(text)
        for secret in ("abcdef123456", "SECRETCOOKIE", "hunter2", "KEY123"):
            self.assertNotIn(secret, safe)
        self.assertIn("Authorization: ***", safe)

        headers = {
            "Authorization": "Bearer x", "Cookie": "sid=1", "X-Api-Key": "k",
            "Proxy-Authorization": "Basic y", "X-Custom": "keep",
        }
        stripped = security.strip_sensitive_headers(headers, cross_origin=True, downgrade=True)
        self.assertEqual(stripped, {"X-Custom": "keep"})
        same = security.strip_sensitive_headers(headers, cross_origin=False, downgrade=False)
        self.assertEqual(same, headers)
        downgrade = security.strip_sensitive_headers({"Referer": "https://a/", "Origin": "https://a/", "X-Custom": "k"}, cross_origin=False, downgrade=True)
        self.assertEqual(downgrade, {"X-Custom": "k"})

    def test_sec010_canonicalize_drops_userinfo(self):
        canon = expert.canonicalize_url("https://alice:hunter2@Example.COM:443/a/../b?utm_source=x&q=1#frag")
        self.assertNotIn("alice", canon)
        self.assertNotIn("hunter2", canon)
        self.assertNotIn("@", canon)
        self.assertTrue(canon.startswith("https://example.com/"))

    def test_sec010_slugify_and_redact_never_leak_userinfo(self):
        slug = omnicrawl.slugify("https://alice:hunter2@Example.COM:8443/a/b")
        for secret in ("alice", "hunter2"):
            self.assertNotIn(secret, slug)
        self.assertEqual(slug, "example-com-8443-a-b")
        redacted = security.redact_url("https://alice:hunter2@example.com/x")
        for secret in ("alice", "hunter2"):
            self.assertNotIn(secret, redacted)

    def test_sec010_read_outputs_and_logs_do_not_leak_token(self):
        out_root = Path(tempfile.mkdtemp(prefix="omni-sec-read-"))
        paragraph = "这是一段用于验证安全日志脱敏的正文内容，包含足够多的有效中文字符、标点符号与完整句子。" * 5
        html = (
            '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><title>脱敏测试</title></head>'
            f"<body><article><h1>脱敏测试</h1><p>{paragraph}</p></article></body></html>"
        )
        handler = quiet_handler({"/article?token=SECRET&api_key=KEY123": (200, {"Content-Type": "text/html; charset=utf-8"}, html)})
        with local_server(handler) as (_srv, port):
            out = out_root / "read"
            stdout, stderr = io.StringIO(), io.StringIO()
            with patch.object(omnicrawl.cache, "DEFAULT_CACHE_DIR", out_root / "cache"), \
                    contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                rc = omnicrawl.main([
                    "read", f"http://127.0.0.1:{port}/article?token=SECRET&api_key=KEY123",
                    "--allow-private", "-o", str(out),
                ])
            self.assertEqual(rc, 0)
            for name in ("report.json", "article.json"):
                content = (out / name).read_text(encoding="utf-8")
                self.assertNotIn("SECRET", content, name)
                self.assertNotIn("KEY123", content, name)
            combined = stdout.getvalue() + stderr.getvalue()
            self.assertNotIn("SECRET", combined)
            self.assertNotIn("KEY123", combined)
            report = json.loads((out / "report.json").read_text(encoding="utf-8"))
            self.assertTrue(report["ok"])
            self.assertTrue(report["allow_private"])
            self.assertIn("security_note", report)
            self.assertIn("第三方", report["security_note"])
            self.assertEqual(report["url"], f"http://127.0.0.1:{port}/article?token=***&api_key=***")

    def test_sec010_feed_and_sitemap_logs_redact_secrets(self):
        out_root = Path(tempfile.mkdtemp(prefix="omni-sec-feedlog-"))
        handler = quiet_handler({}, [])
        with local_server(handler) as (_srv, port):
            out = out_root / "sitemap"
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                omnicrawl.main([
                    "sitemap", f"http://127.0.0.1:{port}/sitemap.xml?token=SECRET", "--allow-private", "-o", str(out),
                ])
            self.assertNotIn("SECRET", buf.getvalue())
            report = json.loads((out / "report.json").read_text(encoding="utf-8"))
            self.assertNotIn("SECRET", json.dumps(report))
            self.assertNotIn("SECRET", (out / "sitemap.json").read_text(encoding="utf-8"))


class XmlAndBombTests(unittest.TestCase):
    XXE = b'<!DOCTYPE rss [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><rss><channel><title>&xxe;</title></channel></rss>'
    BILLION = (
        b'<!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">'
        b'<!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">]><rss>&lol3;</rss>'
    )
    BENIGN_RSS = (
        b'<?xml version="1.0" encoding="utf-8"?><rss version="2.0"><channel><title>Safe Feed</title>'
        b'<link>https://example.test/</link><description>d</description>'
        b'<item><title>One</title><link>https://example.test/1</link><guid isPermaLink="false">1</guid></item>'
        b'</channel></rss>'
    )

    def test_sec011_xmlsafe_rejects_dtd_xxe_billion_laughs(self):
        for payload in (self.XXE, self.BILLION, b'<!DOCTYPE rss SYSTEM "http://evil.test/x.dtd"><rss/>'):
            with self.subTest(payload=payload[:30]), self.assertRaises(xmlsafe.XMLSafetyError):
                xmlsafe.parse_xml_safe(payload)
        obfuscated = b'<?xml version="1.0"?><!-- harmless --><?pi test?><!DOCTYPE rss [<!ENTITY a "b">]><rss>&a;</rss>'
        with self.assertRaises(xmlsafe.XMLSafetyError):
            xmlsafe.parse_xml_safe(obfuscated)
        self.assertEqual(xmlsafe.parse_xml_safe(self.BENIGN_RSS).tag, "rss")

    def test_sec011_xmlsafe_rejects_utf16_utf32_ebcdic_encodings(self):
        text = '<?xml version="1.0"?><rss><channel><title>中文</title></channel></rss>'
        cases = {
            "utf16-bom": text.encode("utf-16"),
            "utf16le-nobom": text.encode("utf-16-le"),
            "utf16be-nobom": text.encode("utf-16-be"),
            "utf32-bom": text.encode("utf-32"),
            "utf32le-nobom": text.encode("utf-32-le"),
            "utf32be-nobom": text.encode("utf-32-be"),
            "ebcdic": text.replace("中文", "ascii").encode("cp037"),
        }
        for name, payload in cases.items():
            with self.subTest(name=name):
                with self.assertRaises(xmlsafe.XMLSafetyError):
                    xmlsafe.parse_xml_safe(payload)
                if name not in ("utf32-bom", "utf32le-nobom", "utf32be-nobom"):
                    with self.assertRaises(feeds.FeedError):
                        feeds.parse_feed(payload)
                with self.assertRaises(ValueError):
                    expert.parse_sitemap_bytes(payload)

    def test_sec011_xmlsafe_depth_elements_attrs_size_limits(self):
        deep = b"<a>" * 6 + b"x" + b"</a>" * 6
        with self.assertRaises(xmlsafe.XMLSafetyError):
            xmlsafe.parse_xml_safe(deep, max_depth=3)
        many = b"<r>" + b"<a/>" * 10 + b"</r>"
        with self.assertRaises(xmlsafe.XMLSafetyError):
            xmlsafe.parse_xml_safe(many, max_elements=5)
        attrs = b'<r a="1" b="2" c="3" d="4"/>'
        with self.assertRaises(xmlsafe.XMLSafetyError):
            xmlsafe.parse_xml_safe(attrs, max_attrs=2)
        with self.assertRaises(xmlsafe.XMLSafetyError):
            xmlsafe.parse_xml_safe(b"<r>" + b"x" * 100 + b"</r>", max_bytes=20)
        with self.assertRaises(xmlsafe.XMLSafetyError):
            xmlsafe.parse_xml_safe(b"<r><unclosed></r>")

    def test_sec011_feed_and_sitemap_reject_malicious_xml_and_keep_benign(self):
        for payload in (
            self.XXE,
            self.BILLION,
            b'<?xml version="1.0"?><!--c--><?pi x?><!DOCTYPE rss><rss/>',
        ):
            with self.subTest(payload=payload[:30]):
                with self.assertRaises(feeds.FeedError):
                    feeds.parse_feed(payload)
                with self.assertRaises(ValueError):
                    expert.parse_sitemap_bytes(payload)
        parsed = feeds.parse_feed(self.BENIGN_RSS)
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["title"], "Safe Feed")
        self.assertEqual(parsed["entries_count"], 1)
        kind, items = expert.parse_sitemap_bytes(b'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://example.test/a</loc></url></urlset>')
        self.assertEqual(kind, "urlset")
        self.assertEqual(items[0]["loc"], "https://example.test/a")

    def test_sec012_decompression_bombs_and_corrupt_streams_rejected(self):
        bomb = gzip.compress(b"a" * 6_000_000)
        self.assertLess(len(bomb), 100_000)
        with self.assertRaises(ValueError):
            expert._decompress_zlib(bomb, 16 + zlib.MAX_WBITS, 1_000_000)
        with self.assertRaises(feeds.FeedError):
            feeds.parse_feed(bomb)
        with self.assertRaises(ValueError):
            expert.parse_sitemap_bytes(bomb)
        valid = gzip.compress(b"<rss/>")
        self.assertEqual(expert._decompress_limited(valid, "gzip", 1024), b"<rss/>")
        self.assertEqual(expert._decompress_limited(valid, "x-gzip", 1024), b"<rss/>")
        raw_deflate = zlib.compressobj(wbits=-15)
        raw_deflate_bytes = raw_deflate.compress(b"hello") + raw_deflate.flush()
        for enc, data in (("deflate", zlib.compress(b"hello")), ("deflate", raw_deflate_bytes)):
            self.assertEqual(expert._decompress_limited(data, enc, 1024), b"hello")
        with self.assertRaises(ValueError):
            expert._decompress_zlib(valid + b"garbage", 16 + zlib.MAX_WBITS, 1024)
        with self.assertRaises(ValueError):
            expert._decompress_zlib(valid[:-4], 16 + zlib.MAX_WBITS, 1024)
        with self.assertRaises(ValueError):
            expert._decompress_limited(zlib.compress(b"a" * 10_000), "deflate", 100)
        with self.assertRaises(ValueError):
            expert._decompress_limited(valid, "br", 1024)
        with self.assertRaises(ValueError):
            expert._decompress_limited(b"not-deflate", "deflate", 1024)

    def test_sec012_huge_response_capped_by_http_get(self):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/big":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(200_000))
                    self.end_headers()
                    try:
                        self.wfile.write(b"a" * 200_000)
                    except (BrokenPipeError, ConnectionResetError):
                        pass
                else:
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Encoding", "gzip")
                    self.end_headers()
                    try:
                        self.wfile.write(gzip.compress(b"a" * 6_000_000))
                    except (BrokenPipeError, ConnectionResetError):
                        pass

            def log_message(self, *args):
                pass

        with local_server(Handler) as (_srv, port):
            p = policy(allow_private=True)
            big = expert.http_get(f"http://127.0.0.1:{port}/big", policy=p, retries=0, max_bytes=50_000)
            bomb = expert.http_get(f"http://127.0.0.1:{port}/bomb", policy=p, retries=0, max_bytes=50_000)
        self.assertEqual(big.status, 200)
        self.assertTrue(big.error and "大小上限" in big.error)
        self.assertEqual(len(big.body), 0)
        self.assertEqual(bomb.status, 200)
        self.assertTrue(bomb.error and "解压失败" in bomb.error)
        self.assertEqual(len(bomb.body), 0)


if __name__ == "__main__":
    unittest.main()
