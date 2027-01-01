import asyncio
import contextlib
import gzip
import io
import json
import os
import random
import stat
import sys
import tempfile
import threading
import time
import types
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import expert
import omnicrawl

REAL_PAGE = "# Quotes\n\n" + "\n".join(
    f"“The world is shaped by {word} and {word} again.”" for word in ("courage", "kindness", "patience") * 6
)

HTML_FIXTURE = """<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>  示例 页面  </title>
<meta name="description" content="一段描述">
<meta name="robots" content="noindex, follow">
<meta property="og:title" content="OG 标题">
<meta property="og:image" content="/og.png">
<meta name="twitter:card" content="summary_large_image">
<meta http-equiv="refresh" content="5; url=/next">
<link rel="canonical" href="/canonical">
<link rel="alternate" hreflang="zh-CN" href="/zh">
<link rel="alternate" type="application/rss+xml" title="RSS" href="/feed.xml">
<link rel="icon" href="/favicon.ico">
<script type="application/ld+json">{"@context":"https://schema.org","@graph":[{"@type":"Person","name":"Ada"},{"@type":"Organization","name":"Lab"}]}</script>
<script type="application/ld+json">{bad json</script>
<script>var secretStyleText = "do not include in visible text";</script>
<style>.hidden { color: red; }</style>
</head>
<body>
<h1>主标题</h1>
<h2>副标题</h2>
<p>这是可见正文，包含 <a href="/about" rel="next">关于我们</a> 与
<a href="https://other.test/x">外部链接</a>，忽略 <a href="javascript:void(0)">脚本链接</a>
和 <a href="#top">锚点</a>。</p>
<img src="/a.png" alt="图片 A" width="640" height="480">
<img data-src="/lazy.jpg" alt="懒加载" loading="lazy">
<img srcset="/s1.jpg 1x, /s2.jpg 2x" alt="srcset">
<table>
<caption>库存表</caption>
<thead><tr><th>名称</th><th>数量</th></tr></thead>
<tbody><tr><td>A</td><td>3</td></tr><tr><td>B</td><td>7</td></tr></tbody>
</table>
<form><input type="password" name="pw"><div class="g-recaptcha"></div></form>
<iframe src="https://embed.test/"></iframe>
</body>
</html>
"""


class UrlTests(unittest.TestCase):
    def test_validate_url(self):
        self.assertIsNone(expert.validate_url("https://example.com/a?b=1"))
        self.assertIsNotNone(expert.validate_url("ftp://example.com/"))
        self.assertIsNotNone(expert.validate_url("https://example.com/a b"))
        self.assertIsNotNone(expert.validate_url(""))
        self.assertIsNotNone(expert.validate_url(None))

    def test_canonicalize(self):
        url = "HTTPS://Example.COM:443/search?utm_source=x&q=hello%20world&fbclid=z#frag"
        self.assertEqual(expert.canonicalize_url(url), "https://example.com/search?utm_source=x&q=hello%20world&fbclid=z")
        self.assertEqual(
            expert.canonicalize_url(url, strip_tracking=True),
            "https://example.com/search?q=hello+world",
        )
        self.assertEqual(expert.canonicalize_url("http://example.com"), "http://example.com/")

    def test_origin(self):
        self.assertEqual(expert.origin_of("https://example.com:8443/a/b?x=1"), "https://example.com:8443")
        self.assertEqual(expert.origin_of("http://example.com:80/a"), "http://example.com")


class HtmlMetadataTests(unittest.TestCase):
    def test_extract_html_metadata(self):
        meta = expert.extract_html_metadata(HTML_FIXTURE, "https://site.test/")
        self.assertEqual(meta["title"], "示例 页面")
        self.assertEqual(meta["lang"], "zh-CN")
        self.assertEqual(meta["charset"], "utf-8")
        self.assertEqual(meta["description"], "一段描述")
        self.assertEqual(meta["canonical"], "https://site.test/canonical")
        self.assertEqual(meta["meta_refresh"], "https://site.test/next")
        self.assertEqual(meta["open_graph"]["title"], "OG 标题")
        self.assertEqual(meta["open_graph"]["image"], "https://site.test/og.png")
        self.assertEqual(meta["twitter"]["card"], "summary_large_image")
        self.assertEqual(meta["alternates"], [{"hreflang": "zh-CN", "href": "https://site.test/zh"}])
        self.assertEqual(meta["feeds"][0]["href"], "https://site.test/feed.xml")
        self.assertEqual(meta["icons"][0]["href"], "https://site.test/favicon.ico")
        self.assertEqual([h["text"] for h in meta["headings"]], ["主标题", "副标题"])
        self.assertEqual(meta["links_count"], 2)
        self.assertEqual(meta["internal_links_count"], 1)
        self.assertEqual(meta["external_links_count"], 1)
        self.assertEqual({l["url"] for l in meta["links"]}, {"https://site.test/about", "https://other.test/x"})
        self.assertEqual(meta["images_count"], 3)
        self.assertEqual(meta["images"][0]["url"], "https://site.test/a.png")
        lazy = next(img for img in meta["images"] if img["url"] == "https://site.test/lazy.jpg")
        self.assertTrue(lazy["lazy"])
        self.assertEqual(meta["images"][2]["url"], "https://site.test/s1.jpg")
        self.assertEqual(meta["tables_count"], 1)
        table = meta["tables"][0]
        self.assertEqual(table["caption"], "库存表")
        self.assertEqual(table["headers"], ["名称", "数量"])
        self.assertEqual(table["rows"], [["A", "3"], ["B", "7"]])
        self.assertEqual(table["row_count"], 3)
        self.assertFalse(table["truncated"])
        self.assertEqual(len(meta["json_ld"]), 1)
        self.assertEqual(set(meta["schema_types"]), {"Person", "Organization"})
        signals = meta["signals"]
        self.assertEqual(signals["password_fields"], 1)
        self.assertTrue(signals["meta_refresh"])
        self.assertTrue(signals["noindex"])
        self.assertEqual(signals["json_ld_errors"], 1)
        self.assertEqual(signals["script_count"], 3)
        self.assertEqual(signals["iframe_count"], 1)
        self.assertTrue(signals["captcha_markers"])
        self.assertNotIn("secretStyleText", meta["visible_text_preview"])
        self.assertNotIn("do not include in visible text", meta["visible_text_preview"])
        self.assertIn("这是可见正文", meta["visible_text_preview"])
        self.assertEqual(meta["source"], "html")

    def test_base_href_and_lazy_attrs(self):
        # 同源 <base> 生效；跨源 <base> 被忽略，避免劫持站内相对链接
        html = '<html><head><base href="https://site.test/blog/"></head><body><a href="post/1">P</a><img data-original="pic.jpg" alt="x"></body></html>'
        meta = expert.extract_html_metadata(html, "https://site.test/")
        self.assertEqual(meta["links"][0]["url"], "https://site.test/blog/post/1")
        self.assertEqual(meta["images"][0]["url"], "https://site.test/blog/pic.jpg")
        self.assertTrue(meta["images"][0]["lazy"])
        hijack = '<html><head><base href="https://cdn.site.test/blog/"></head><body><a href="post/1">P</a><img data-original="pic.jpg" alt="x"></body></html>'
        meta2 = expert.extract_html_metadata(hijack, "https://site.test/")
        self.assertEqual(meta2["links"][0]["url"], "https://site.test/post/1")
        self.assertEqual(meta2["images"][0]["url"], "https://site.test/pic.jpg")

    def test_markdown_metadata(self):
        md = "# 标题\n\n正文 [内链](https://site.test/a) ![图](/x.png) [外链](https://other.test/b)\n## 小节"
        meta = expert.extract_markdown_metadata(md, "https://site.test/")
        self.assertEqual(meta["title"], "标题")
        self.assertEqual(meta["source"], "markdown")
        self.assertEqual(len(meta["links"]), 2)
        self.assertEqual([l["internal"] for l in meta["links"]], [True, False])
        self.assertEqual(meta["images"][0]["url"], "https://site.test/x.png")


class LocalHandler(BaseHTTPRequestHandler):
    counter: dict[str, int] = {}  # noqa: RUF012 - shared test handler counter
    ua_seen = None

    def log_message(self, fmt, *args):
        pass

    def _send(self, status, body=b"", headers=None):
        self.send_response(status)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/robots.txt":
            host = self.headers.get("Host")
            body = f"User-agent: *\nAllow: /\nSitemap: http://{host}/smi.xml\n".encode()
            return self._send(200, body, {"Content-Type": "text/plain"})
        if path == "/smi.xml":
            host = self.headers.get("Host")
            body = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                f'<sitemap><loc>http://{host}/child.xml</loc></sitemap>'
                f'<sitemap><loc>http://{host}/child.xml.gz</loc></sitemap>'
                f'<sitemap><loc>http://{host}/missing.xml</loc></sitemap>'
                '</sitemapindex>'
            ).encode()
            return self._send(200, body, {"Content-Type": "application/xml"})
        if path == "/child.xml":
            host = self.headers.get("Host")
            body = (
                '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                f'<url><loc>http://{host}/a</loc></url>'
                f'<url><loc>http://{host}/b</loc><lastmod>2026-01-02</lastmod></url>'
                '</urlset>'
            ).encode()
            return self._send(200, body, {"Content-Type": "application/xml"})
        if path == "/child.xml.gz":
            host = self.headers.get("Host")
            xml = (
                '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                f'<url><loc>http://{host}/b</loc></url>'
                f'<url><loc>http://{host}/c</loc></url>'
                '</urlset>'
            ).encode()
            return self._send(200, gzip.compress(xml), {"Content-Type": "application/gzip"})
        if path == "/ok":
            return self._send(200, b"hello")
        if path == "/gzip":
            return self._send(200, gzip.compress(b"compressed hello"), {"Content-Encoding": "gzip"})
        if path == "/gzipbomb":
            return self._send(200, gzip.compress(b"A" * 100000), {"Content-Encoding": "gzip"})
        if path == "/big":
            return self._send(200, b"x" * 5000)
        if path == "/retry503":
            count = LocalHandler.counter.get(path, 0) + 1
            LocalHandler.counter[path] = count
            if count <= 2:
                return self._send(503, b"busy")
            return self._send(200, b"recovered")
        if path == "/retryafter":
            count = LocalHandler.counter.get(path, 0) + 1
            LocalHandler.counter[path] = count
            if count == 1:
                return self._send(503, b"slow", {"Retry-After": "1.5"})
            return self._send(200, b"after")
        if path == "/longafter":
            return self._send(503, b"slow", {"Retry-After": "120"})
        if path == "/echo-ua":
            return self._send(200, (self.headers.get("User-Agent") or "").encode())
        if path == "/forbidden":
            return self._send(404, b"nope")
        return self._send(404, b"missing")


class HttpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), LocalHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)

    def url(self, path):
        return f"http://127.0.0.1:{self.port}{path}"

    def get(self, path, **kwargs):
        # 本地测试服务器必须显式开启 allow_private；默认策略已由安全测试覆盖
        kwargs.setdefault("allow_private", True)
        return expert.http_get(self.url(path), **kwargs)

    def test_plain_gzip_and_ua(self):
        plain = self.get("/ok")
        self.assertEqual(plain.status, 200)
        self.assertIsNone(plain.error)
        self.assertEqual(plain.body, b"hello")
        self.assertEqual(plain.attempts, 1)
        gz = self.get("/gzip")
        self.assertEqual(gz.text(), "compressed hello")
        ua = self.get("/echo-ua", ua="TestAgent/1")
        self.assertEqual(ua.text(), "TestAgent/1")

    def test_retries_on_503_then_success(self):
        LocalHandler.counter["/retry503"] = 0
        sleeps = []
        res = self.get("/retry503", retries=3, retry_base=0.01, sleep=sleeps.append)
        self.assertEqual(res.status, 200)
        self.assertEqual(res.body, b"recovered")
        self.assertEqual(res.attempts, 3)
        self.assertEqual(len(sleeps), 2)
        self.assertEqual(len(res.history), 3)
        self.assertEqual(res.history[0]["status"], 503)

    def test_retry_after_honored(self):
        LocalHandler.counter["/retryafter"] = 0
        sleeps = []
        res = self.get("/retryafter", retries=2, sleep=sleeps.append)
        self.assertEqual(res.status, 200)
        self.assertEqual(res.text(), "after")
        self.assertEqual(res.attempts, 2)
        self.assertEqual(sleeps, [1.5])

    def test_retry_after_over_cap_not_slept(self):
        sleeps = []
        res = self.get("/longafter", retries=3, retry_cap=2.0, sleep=sleeps.append)
        self.assertEqual(res.status, 503)
        self.assertIn("Retry-After", res.error)
        self.assertEqual(res.attempts, 1)
        self.assertEqual(sleeps, [])

    def test_404_not_retried(self):
        sleeps = []
        res = self.get("/forbidden", retries=3, sleep=sleeps.append)
        self.assertEqual(res.status, 404)
        self.assertEqual(res.error, "HTTP 404")
        self.assertEqual(res.attempts, 1)
        self.assertEqual(sleeps, [])

    def test_max_bytes_and_decompression_limit(self):
        res = self.get("/big", max_bytes=1000)
        self.assertEqual(res.status, 200)
        self.assertIn("上限", res.error)
        bomb = self.get("/gzipbomb", max_bytes=1000)
        self.assertEqual(bomb.status, 200)
        self.assertIn("解压失败", bomb.error)
        self.assertLessEqual(len(bomb.body), 1000)

    def test_invalid_url_not_requested(self):
        res = expert.http_get("ftp://example.test/x")
        self.assertIsNone(res.status)
        self.assertIn("http", res.error)
        self.assertEqual(res.attempts, 0)


class BackoffTests(unittest.TestCase):
    def test_backoff_bounds_and_determinism(self):
        for attempt in range(5):
            delay = expert.backoff_delay(attempt, base=1.0, cap=100.0, rng=random.Random(42 + attempt))
            self.assertGreaterEqual(delay, 0.5 * (2 ** attempt))
            self.assertLessEqual(delay, 2 ** attempt)
        a = expert.backoff_delay(3, base=1.5, cap=50, rng=random.Random(7))
        b = expert.backoff_delay(3, base=1.5, cap=50, rng=random.Random(7))
        self.assertEqual(a, b)
        self.assertLessEqual(expert.backoff_delay(10, base=1.0, cap=5.0, rng=random.Random(1)), 5.0)

    def test_transient_classification(self):
        self.assertTrue(expert.is_transient_failure(124, False, ""))
        self.assertTrue(expert.is_transient_failure(1, True, ""))
        self.assertTrue(expert.is_transient_failure(1, False, "Connection reset by peer"))
        self.assertTrue(expert.is_transient_failure(1, False, "HTTP 429 Too Many Requests"))
        self.assertFalse(expert.is_transient_failure(1, False, "Just a moment... cloudflare"))
        self.assertFalse(expert.is_transient_failure(1, False, "invalid selector syntax"))
        self.assertFalse(expert.is_transient_failure(0, False, "ok"))


class RobotsTests(unittest.TestCase):
    TEXT = """
User-agent: *
Disallow: /private

User-agent: OmniCrawl
Disallow: /search
Allow: /search/public
Disallow: /temp$
Crawl-delay: 2.5
Sitemap: https://site.test/sm.xml
Sitemap: /relative-sm.xml

User-agent: OtherBot
Disallow: /
"""

    def test_specific_group_wins_and_precedence(self):
        policy = expert.parse_robots(self.TEXT, origin="https://site.test")
        self.assertEqual(policy.mode, "parsed")
        self.assertEqual(policy.crawl_delay, 2.5)
        self.assertEqual(policy.sitemaps, ["https://site.test/sm.xml", "https://site.test/relative-sm.xml"])
        self.assertTrue(policy.allows("https://site.test/search/public/page"))
        self.assertFalse(policy.allows("https://site.test/search/other"))
        self.assertFalse(policy.allows("https://site.test/temp"))
        self.assertTrue(policy.allows("https://site.test/temp/more"))
        self.assertTrue(policy.allows("https://site.test/private"))  # * group not chosen
        summary = policy.summary("https://site.test/search/x")
        self.assertFalse(summary["allowed"])
        self.assertEqual(summary["rules"], 3)

    def test_versioned_ua_and_wildcards(self):
        text = "User-agent: OmniCrawl/0.3\nDisallow: /*.pdf$\nDisallow: /tmp/*/secret\n\nUser-agent: *\nDisallow: /\n"
        policy = expert.parse_robots(text, user_agent="OmniCrawl/0.3")
        self.assertFalse(policy.allows("https://x.test/a.pdf"))
        self.assertTrue(policy.allows("https://x.test/a.pdf?download=1"))
        self.assertFalse(policy.allows("https://x.test/tmp/a/secret"))
        self.assertTrue(policy.allows("https://x.test/normal"))

    def test_allow_tie_and_empty_disallow(self):
        policy = expert.parse_robots("User-agent: *\nDisallow: /x\nAllow: /x\n")
        self.assertTrue(policy.allows("https://x.test/x"))
        policy = expert.parse_robots("User-agent: *\nDisallow:\n")
        self.assertTrue(policy.allows("https://x.test/anything"))
        delayed = expert.parse_robots("User-agent: *\nCrawl-delay: 1\n\nUser-agent: OmniCrawl\nCrawl-delay: 4\nDisallow: /a\n")
        self.assertEqual(delayed.crawl_delay, 4)

    def test_robots_for_status_modes(self):
        calls = []

        def getter(url, **kwargs):
            calls.append(url)
            return expert.HttpResult(url=url, status=200, body=b"User-agent: *\nDisallow: /no\n")

        policy = expert.robots_for("https://x.test/page", http_getter=getter)
        self.assertEqual(calls, ["https://x.test/robots.txt"])
        self.assertFalse(policy.allows("https://x.test/no/1"))
        self.assertTrue(policy.allows("https://x.test/yes"))
        for code in (401, 403, 429, 500, 503):
            p = expert.robots_for("https://x.test/", http_getter=lambda url, c=code, **k: expert.HttpResult(url=url, status=c))
            self.assertEqual(p.mode, "deny_all", code)
            self.assertFalse(p.allows("https://x.test/"))
        p = expert.robots_for("https://x.test/", http_getter=lambda url, **k: expert.HttpResult(url=url, status=404))
        self.assertEqual(p.mode, "allow_all")
        self.assertTrue(p.allows("https://x.test/anything"))
        p = expert.robots_for("https://x.test/", http_getter=lambda url, **k: expert.HttpResult(url=url, error="boom"))
        self.assertEqual(p.mode, "deny_all")


class SitemapTests(unittest.TestCase):
    URLSET = (
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        b"<url><loc>https://x.test/a</loc><lastmod>2026-01-01</lastmod></url>"
        b"<url><loc>https://x.test/b</loc><changefreq>daily</changefreq><priority>0.8</priority></url>"
        b"</urlset>"
    )

    def test_parse_urlset_and_gzip(self):
        kind, items = expert.parse_sitemap_bytes(self.URLSET)
        self.assertEqual(kind, "urlset")
        self.assertEqual([i["loc"] for i in items], ["https://x.test/a", "https://x.test/b"])
        self.assertEqual(items[0]["lastmod"], "2026-01-01")
        self.assertEqual(items[1]["changefreq"], "daily")
        kind, items = expert.parse_sitemap_bytes(gzip.compress(self.URLSET))
        self.assertEqual(kind, "urlset")
        self.assertEqual(len(items), 2)

    def test_parse_index_and_truncate(self):
        xml = (
            b'<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
            b"<sitemap><loc>https://x.test/s1.xml</loc></sitemap>"
            b"<sitemap><loc>https://x.test/s2.xml</loc></sitemap></sitemapindex>"
        )
        kind, items = expert.parse_sitemap_bytes(xml)
        self.assertEqual(kind, "sitemapindex")
        self.assertEqual([i["loc"] for i in items], ["https://x.test/s1.xml", "https://x.test/s2.xml"])
        kind, items = expert.parse_sitemap_bytes(self.URLSET, max_entries=1)
        self.assertEqual(len(items), 1)

    def test_rejects_dtd_entity_and_utf16(self):
        dtd = b'<?xml version="1.0"?><!DOCTYPE urlset [<!ENTITY x "y">]><urlset><url><loc>&x;</loc></url></urlset>'
        with self.assertRaises(ValueError):
            expert.parse_sitemap_bytes(dtd)
        with self.assertRaises(ValueError):
            expert.parse_sitemap_bytes(gzip.compress(dtd))
        utf16 = '<?xml version="1.0"?><urlset><url><loc>https://x.test/</loc></url></urlset>'.encode("utf-16")
        with self.assertRaises(ValueError):
            expert.parse_sitemap_bytes(utf16)
        with self.assertRaises(ValueError):
            expert.parse_sitemap_bytes(b"<rss><channel></channel></rss>")

    def test_discover_follows_index_and_dedupes(self):
        smi = (
            b'<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
            b"<sitemap><loc>https://site.test/smi.xml</loc></sitemap>"  # self reference
            b"<sitemap><loc>https://site.test/a.xml</loc></sitemap>"
            b"<sitemap><loc>https://site.test/b.xml.gz</loc></sitemap>"
            b"<sitemap><loc>https://site.test/bad.xml</loc></sitemap>"
            b"<sitemap><loc>javascript:alert(1)</loc></sitemap>"
            b"</sitemapindex>"
        )
        a_xml = (
            b"<urlset><url><loc>https://site.test/p1</loc></url>"
            b"<url><loc>https://site.test/p2</loc><lastmod>2026-02-02</lastmod></url></urlset>"
        )
        b_xml = (
            b"<urlset><url><loc>https://site.test/p2</loc></url>"
            b"<url><loc>https://site.test/p3</loc></url>"
            b"<url><loc>https://site.test/</loc></url>"
            b"<url><loc>not a url</loc></url></urlset>"
        )
        routes = {
            "https://site.test/robots.txt": (200, b"User-agent: *\nAllow: /\nSitemap: https://site.test/smi.xml\n"),
            "https://site.test/smi.xml": (200, smi),
            "https://site.test/a.xml": (200, a_xml),
            "https://site.test/b.xml.gz": (200, gzip.compress(b_xml)),
            "https://site.test/bad.xml": (404, b""),
        }

        def getter(url, **kwargs):
            status, body = routes.get(url, (404, b""))
            return expert.HttpResult(url=url, status=status, body=body, error=None if status == 200 else f"HTTP {status}")

        data = expert.discover_sitemaps("https://site.test/start", max_sitemaps=10, max_urls=100, http_getter=getter)
        self.assertEqual([u["url"] for u in data["urls"]], [
            "https://site.test/p1", "https://site.test/p2", "https://site.test/p3", "https://site.test/",
        ])
        self.assertEqual(data["urls_count"], 4)
        kinds = [p["kind"] for p in data["sitemaps_processed"]]
        self.assertEqual(kinds, ["sitemapindex", "urlset", "urlset"])
        self.assertTrue(any(e["url"].endswith("/bad.xml") for e in data["errors"]))
        self.assertFalse(data["truncated"])
        self.assertEqual(data["urls"][1]["lastmod"], "2026-02-02")

    def test_discover_fallback_when_no_robots_sitemap(self):
        routes = {
            "https://site.test/robots.txt": (404, b""),
            "https://site.test/sitemap.xml": (200, self.URLSET),
        }

        def getter(url, **kwargs):
            status, body = routes.get(url, (404, b""))
            return expert.HttpResult(url=url, status=status, body=body, error=None if status == 200 else "HTTP 404")

        data = expert.discover_sitemaps("https://site.test/", http_getter=getter, allow_cross_origin=True)
        self.assertEqual(data["robots"]["mode"], "allow_all")
        self.assertEqual(data["urls_count"], 2)
        self.assertEqual(data["sitemaps_processed"][0]["url"], "https://site.test/sitemap.xml")


class RoutingMemoryTests(unittest.TestCase):
    def test_memory_preference_lifecycle(self):
        with tempfile.TemporaryDirectory() as tmp:
            mem = Path(tmp) / "state" / "routing.json"
            url = "https://Example.test/page"
            plan, info = expert.routing_plan("auto", url=url, use_memory=True, memory_path=mem)
            self.assertEqual(plan, ["fast", "stealth", "markdown"])
            self.assertFalse(info["applied"])
            self.assertFalse(mem.exists())

            def attempt(engine, ok, useful):
                return {"engine": omnicrawl.ENGINE_LABELS[engine], "ok": ok, "useful": useful}

            entry = expert.record_routing(url, plan=plan, attempts=[attempt("fast", True, True)], chosen=attempt("fast", True, True), memory_path=mem)
            self.assertIsNone(entry["preferred_engine"])
            self.assertEqual(stat.S_IMODE(mem.stat().st_mode), 0o600)
            plan2, info2 = expert.routing_plan("auto", url=url, use_memory=True, memory_path=mem)
            self.assertEqual(plan2, ["fast", "stealth", "markdown"])
            self.assertFalse(info2["applied"])

            attempts = [attempt("fast", True, False), attempt("stealth", True, True)]
            entry = expert.record_routing(url, plan=plan, attempts=attempts, chosen=attempts[1], memory_path=mem)
            self.assertEqual(entry["preferred_engine"], "stealth")
            self.assertEqual(entry["last_engine"], "stealth")
            self.assertEqual(entry["fallbacks"], 1)
            self.assertEqual(entry["runs"], 2)
            stored = json.loads(mem.read_text(encoding="utf-8"))
            self.assertIn("example.test", stored["hosts"])

            plan3, info3 = expert.routing_plan("auto", url="https://example.test/other", use_memory=True, memory_path=mem)
            self.assertEqual(plan3, ["stealth", "fast", "markdown"])
            self.assertTrue(info3["applied"])
            self.assertEqual(info3["preferred_engine"], "stealth")

            wait_plan, wait_info = expert.routing_plan("auto", wait_selector=".quote", url=url, use_memory=True, memory_path=mem)
            self.assertEqual(wait_plan, ["stealth", "markdown"])
            self.assertTrue(wait_info["applied"])
            explicit, explicit_info = expert.routing_plan("markdown", url=url, use_memory=True, memory_path=mem)
            self.assertEqual(explicit, ["markdown"])
            self.assertFalse(explicit_info["applied"])

            future = time.time() + 8 * 86400
            self.assertEqual(expert.load_routing(mem, now=future)["hosts"], {})
            expired_plan, expired_info = expert.routing_plan("auto", url=url, use_memory=True, memory_path=mem, now=future)
            self.assertEqual(expired_plan, ["fast", "stealth", "markdown"])
            self.assertFalse(expired_info["applied"])

    def test_auto_persists_fallback_preference_through_run_single(self):
        with tempfile.TemporaryDirectory() as tmp:
            outdir = Path(tmp) / "run"
            mem = Path(tmp) / "routing.json"

            def fake_engine(engine, url, outdir, index, selector=None, wait_selector=None, **kwargs):
                base = {"blocked": False, "elapsed_s": 0.1, "timed_out": False, "log": str(outdir / "attempts" / "x.log"),
                        "markdown": str(outdir / "attempts" / f"{index}.md")}
                if engine == "fast":
                    return {**base, "engine": "scrapling-fast", "ok": True, "useful": False, "chars": 5, "bytes": 5, "returncode": 0, "reason": "too short"}
                md = outdir / "attempts" / "stealth.md"
                return {**base, "markdown": str(md), "engine": "scrapling-stealth", "ok": True, "useful": True, "chars": 500, "bytes": 500, "returncode": 0, "reason": "ok"}

            def fake_engine_wrapper(engine, url, outdir, index, selector=None, wait_selector=None, **kwargs):
                res = fake_engine(engine, url, outdir, index, selector, wait_selector, **kwargs)
                if res["useful"]:
                    (outdir / "attempts").mkdir(parents=True, exist_ok=True)
                    Path(res["markdown"]).write_text(REAL_PAGE, encoding="utf-8")
                return res

            args = types.SimpleNamespace(engine="auto", url="https://localhost/a", out=str(outdir), selector=None,
                                         wait_selector=None, retries=0, use_memory=True, respect_robots=False,
                                         allow_private=True)
            with patch.object(omnicrawl, "run_engine", side_effect=fake_engine_wrapper), \
                 patch.object(expert, "ROUTING_FILE", mem), contextlib.redirect_stdout(io.StringIO()):
                rc = omnicrawl.run_single(args)
            self.assertEqual(rc, 0)
            report = json.loads((outdir / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(report["routing"]["record"]["preferred_engine"], "stealth")
            self.assertTrue(mem.exists())


class RetryEngineTests(unittest.TestCase):
    def test_run_engine_retries_transient_then_succeeds(self):
        with tempfile.TemporaryDirectory() as tmp:
            outdir = Path(tmp)
            calls = []

            def fake_process(label, cmd, outdir, timeout):
                calls.append(label)
                (outdir / "attempts").mkdir(parents=True, exist_ok=True)
                log_path = outdir / "attempts" / f"{label}.log"
                md_path = Path(cmd[4])
                if len(calls) == 1:
                    log_path.write_text("Error: net::ERR_CONNECTION_RESET", encoding="utf-8")
                    return {"returncode": 1, "elapsed": 0.01, "timed_out": False, "log": log_path}
                md_path.write_text(REAL_PAGE, encoding="utf-8")
                log_path.write_text("ok", encoding="utf-8")
                return {"returncode": 0, "elapsed": 0.01, "timed_out": False, "log": log_path}

            sleeps = []
            with patch.object(omnicrawl, "run_process", side_effect=fake_process), \
                 patch.object(omnicrawl.time, "sleep", side_effect=sleeps.append), \
                 patch.object(expert, "backoff_delay", return_value=0.25), contextlib.redirect_stdout(io.StringIO()):
                result = omnicrawl.run_engine("fast", "https://x.test/", outdir, 1, retries=2)
            self.assertTrue(result["useful"])
            self.assertTrue(result["ok"])
            self.assertEqual(result["retries_used"], 1)
            self.assertEqual(result["retry_history"], [{"attempt": 1, "reason": "引擎退出码 1（见日志）", "backoff_s": 0.25}])
            self.assertEqual(sleeps, [0.25])
            self.assertEqual(len(calls), 2)
            self.assertEqual(calls, ["01-scrapling-fast", "01-scrapling-fast-r2"])
            self.assertTrue((outdir / "attempts" / "01-scrapling-fast-r2.md").exists())

    def test_run_engine_does_not_retry_challenge(self):
        with tempfile.TemporaryDirectory() as tmp:
            outdir = Path(tmp)
            calls = []

            def fake_process(label, cmd, outdir, timeout):
                calls.append(label)
                (outdir / "attempts").mkdir(parents=True, exist_ok=True)
                log_path = outdir / "attempts" / f"{label}.log"
                log_path.write_text("Just a moment... cloudflare challenge", encoding="utf-8")
                return {"returncode": 1, "elapsed": 0.01, "timed_out": False, "log": log_path}

            sleeps = []
            with patch.object(omnicrawl, "run_process", side_effect=fake_process), \
                 patch.object(omnicrawl.time, "sleep", side_effect=sleeps.append), contextlib.redirect_stdout(io.StringIO()):
                result = omnicrawl.run_engine("stealth", "https://x.test/", outdir, 1, retries=3)
            self.assertFalse(result["useful"])
            self.assertEqual(result["retries_used"], 0)
            self.assertEqual(sleeps, [])
            self.assertEqual(len(calls), 1)


class InspectAndEnrichTests(unittest.TestCase):
    def test_inspect_auto_falls_back_and_writes_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "src.html"
            src.write_text(HTML_FIXTURE, encoding="utf-8")
            outdir = Path(tmp) / "out"
            calls = []

            def fake_raw(engine, url, outdir, index, wait_selector=None, **kwargs):
                calls.append(engine)
                if engine == "fast":
                    return {"engine": "scrapling-fast", "ok": False, "useful": False, "blocked": False, "chars": 0, "bytes": 0,
                            "elapsed_s": 0.1, "returncode": 1, "timed_out": False, "reason": "失败", "html": None, "log": "x"}
                return {"engine": "scrapling-stealth", "ok": True, "useful": True, "blocked": False, "chars": 300, "bytes": 2048,
                        "elapsed_s": 0.2, "returncode": 0, "timed_out": False, "reason": "ok", "html": str(src), "log": "y"}

            with patch.object(omnicrawl, "run_raw_engine", side_effect=fake_raw), \
                 patch.object(omnicrawl.expert.URLSecurityPolicy, "check_url", return_value=None), \
                 contextlib.redirect_stdout(io.StringIO()):
                rc = omnicrawl.main(["inspect", "https://site.test/", "-o", str(outdir)])
            self.assertEqual(rc, 0)
            self.assertEqual(calls, ["fast", "stealth"])
            report = json.loads((outdir / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(report["mode"], "inspect")
            self.assertEqual(report["engine"], "scrapling-stealth")
            self.assertTrue(report["ok"])
            self.assertEqual(report["title"], "示例 页面")
            self.assertEqual(report["links_count"], 2)
            self.assertEqual((outdir / "page.html").read_text(encoding="utf-8"), HTML_FIXTURE)
            meta = json.loads((outdir / "meta.json").read_text(encoding="utf-8"))
            self.assertEqual(meta["canonical"], "https://site.test/canonical")
            self.assertIn("Person", meta["schema_types"])

    def test_enrich_batch_pages(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            (out / "01-a.html").write_text(HTML_FIXTURE, encoding="utf-8")
            md = out / "01-a.md"
            md.write_text("# A", encoding="utf-8")
            pages = [
                {"url": "https://site.test/", "status": 200, "markdown": str(md)},
                {"url": "https://site.test/missing", "status": 200, "markdown": str(out / "missing.md")},
                {"url": "https://site.test/err", "error": "boom"},
            ]
            summary = out / "summary.json"
            summary.write_text("[]", encoding="utf-8")
            result = omnicrawl.enrich_batch_pages(pages, summary)
            self.assertEqual(result, {"enriched": 1, "errors": []})
            self.assertEqual(pages[0]["title"], "示例 页面")
            self.assertEqual(pages[0]["description"], "一段描述")
            self.assertEqual(pages[0]["links_count"], 2)
            self.assertIn("Person", pages[0]["schema_types"])
            self.assertTrue((out / "01-a.meta.json").exists())
            saved = json.loads(summary.read_text(encoding="utf-8"))
            self.assertEqual(saved[0]["title"], "示例 页面")


class DiagnoseTests(unittest.TestCase):
    def test_successful_single_fetch(self):
        diag = expert.diagnose_report({"ok": True, "useful": True, "engine": "scrapling-fast", "chars": 500, "attempts": [{"engine": "scrapling-fast", "ok": True, "useful": True}]})
        self.assertTrue(diag["ok"])
        self.assertEqual(diag["findings"], [])

    def test_dns_failure_and_format(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "a.log"
            log.write_text("net::ERR_NAME_NOT_RESOLVED for example.invalid", encoding="utf-8")
            report = {"ok": False, "useful": False, "attempts": [{"engine": "scrapling-fast", "ok": False, "useful": False, "reason": "引擎退出码 1（见日志）", "log": str(log)}]}
            diag = expert.diagnose_report(report)
            codes = [f["code"] for f in diag["findings"]]
            self.assertIn("dns", codes)
            text = expert.format_diagnosis(diag)
            self.assertIn("DNS", text)
            self.assertIn("✗ 错误", text)

    def test_blocked_page(self):
        report = {"ok": False, "useful": False, "attempts": [{"engine": "scrapling-fast", "ok": True, "useful": False, "blocked": True, "reason": "疑似拦截/挑战页", "log": "/nonexistent/log"}]}
        diag = expert.diagnose_report(report)
        codes = [f["code"] for f in diag["findings"]]
        self.assertIn("anti_bot", codes)

    def test_fallback_info(self):
        attempts = [{"engine": "scrapling-fast", "ok": True, "useful": False, "reason": "too short"},
                    {"engine": "crawl4ai-markdown", "ok": True, "useful": True, "reason": "ok"}]
        diag = expert.diagnose_report({"ok": True, "useful": True, "engine": "crawl4ai-markdown", "chars": 900, "attempts": attempts})
        self.assertEqual(diag["findings"][0]["code"], "fallback_used")
        self.assertEqual(diag["findings"][0]["severity"], "info")

    def test_batch_dns_error(self):
        diag = expert.diagnose_report({"mode": "batch", "ok": False, "pages": [{"url": "https://x.test", "error": "net::ERR_NAME_NOT_RESOLVED"}]})
        self.assertIn("dns", [f["code"] for f in diag["findings"]])


    def test_sitemap_diagnosis(self):
        failed = expert.diagnose_report({"mode": "sitemap", "ok": False, "urls_count": 0,
                                         "errors": [{"url": "https://x.test/sitemap.xml", "status": 404, "error": "HTTP 404"}]})
        self.assertEqual(failed["findings"][0]["code"], "sitemap_empty")
        partial = expert.diagnose_report({"mode": "sitemap", "ok": True, "urls_count": 12, "truncated": True,
                                          "sitemaps_processed": [{"url": "a", "kind": "urlset", "entries": 12}],
                                          "errors": [{"url": "https://x.test/bad.xml", "status": 500, "error": "HTTP 500"}]})
        self.assertEqual([f["code"] for f in partial["findings"]], ["sitemap_partial", "sitemap_truncated"])
        clean = expert.diagnose_report({"mode": "sitemap", "ok": True, "urls_count": 3, "truncated": False,
                                        "sitemaps_processed": [{"url": "a"}], "errors": []})
        self.assertEqual(clean["findings"], [])



class GuideAndCliTests(unittest.TestCase):

    def test_cli_validation(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                omnicrawl.main(["fetch", "ftp://example.test/"])
            self.assertEqual(ctx.exception.code, 2)
            with self.assertRaises(SystemExit) as ctx:
                omnicrawl.main(["fetch", "https://example.test/", "--retries", "9"])
            self.assertEqual(ctx.exception.code, 2)
            with self.assertRaises(SystemExit) as ctx:
                omnicrawl.main(["batch", "https://example.test/", "--delay", "-1"])
            self.assertEqual(ctx.exception.code, 2)
            with self.assertRaises(SystemExit) as ctx:
                omnicrawl.main(["sitemap", "https://example.test/", "--max-urls", "0"])
            self.assertEqual(ctx.exception.code, 2)
        # ensure inspect/sitemap/doctor/diagnose/guide all expose --help
        for command in ("inspect", "sitemap", "doctor", "diagnose", "guide"):
            with contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(SystemExit) as ctx:
                    omnicrawl.main([command, "--help"])
                self.assertEqual(ctx.exception.code, 0)

    def test_url_validation_covers_batch_entries(self):
        with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit):
            omnicrawl.main(["batch", "https://ok.test/", "javascript:alert(1)"])




class SitemapCliTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), LocalHandler)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)

    def test_sitemap_cli_end_to_end_local(self):
        with tempfile.TemporaryDirectory() as tmp:
            outdir = Path(tmp) / "sm"
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = omnicrawl.main(["sitemap", self.base + "/", "-o", str(outdir), "--max-urls", "100", "--timeout", "5", "--allow-private"])
            self.assertEqual(rc, 0, buf.getvalue())
            urls = (outdir / "urls.txt").read_text(encoding="utf-8").splitlines()
            self.assertEqual(urls, [self.base + "/a", self.base + "/b", self.base + "/c"])
            data = json.loads((outdir / "sitemap.json").read_text(encoding="utf-8"))
            self.assertEqual(data["urls_count"], 3)
            self.assertEqual([p["kind"] for p in data["sitemaps_processed"]], ["sitemapindex", "urlset", "urlset"])
            self.assertEqual(len(data["errors"]), 1)
            report = json.loads((outdir / "report.json").read_text(encoding="utf-8"))
            self.assertTrue(report["ok"])
            self.assertEqual(report["mode"], "sitemap")
            self.assertTrue((outdir / "report.md").exists())
            self.assertIn("Sitemap 发现结果", (outdir / "report.md").read_text(encoding="utf-8"))


class BatchPacerTests(unittest.TestCase):
    def test_pacer_spaces_concurrent_waiters(self):
        import importlib.util
        candidates = [
            Path(os.environ["OMNICRAWL_BATCH_EXTENSION"]) if os.environ.get("OMNICRAWL_BATCH_EXTENSION") else None,
            Path(omnicrawl.__file__).resolve().parent / "extensions/batch_stealth.py",
        ]
        path = next((p for p in candidates if p is not None and p.exists()), None)
        if path is None:
            self.skipTest("batch extension not installed next to omnicrawl checkout")
        spec = importlib.util.spec_from_file_location("batch_stealth_for_test", path)
        module = importlib.util.module_from_spec(spec)
        try:
            spec.loader.exec_module(module)
        except Exception as exc:  # noqa: BLE001 - optional third-party dependency
            self.skipTest(f"cannot import batch extension: {exc}")
        pacer = module.Pacer(0.05)
        stamps = []

        async def worker():
            await pacer.wait()
            stamps.append(time.monotonic())

        async def run():
            await asyncio.gather(*(worker() for _ in range(3)))

        asyncio.run(run())
        stamps.sort()
        self.assertEqual(len(stamps), 3)
        self.assertGreaterEqual(stamps[1] - stamps[0], 0.035)
        self.assertGreaterEqual(stamps[2] - stamps[1], 0.035)


if __name__ == "__main__":
    unittest.main()
