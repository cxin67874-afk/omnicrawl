"""v0.4.1 correctness regression tests (stdlib only)."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import cache
import expert
import fingerprint
import omnicrawl
import readable
import spider

PUBLIC = "93.184.216.34"


def make_resolver(mapping):
    def resolver(host, port, *args, **kwargs):
        host = str(host).lower()
        if host not in mapping:
            raise OSError(f"unknown test host {host}")
        return [(2, 1, 6, "", (mapping[host], port or 80))]
    return resolver


class RobotsAndUrlCorrectnessTests(unittest.TestCase):
    def test_robots_normalizes_dot_segments_and_percent_encoding(self):
        p = expert.parse_robots(
            "User-agent: *\nDisallow: /private\nAllow: /private/public\n",
            origin="https://site.test",
        )
        self.assertTrue(p.allows("https://site.test/"))
        self.assertFalse(p.allows("https://site.test/private"))
        self.assertFalse(p.allows("https://site.test/public/../private"))
        self.assertFalse(p.allows("https://site.test/aside/./../private?x=1"))
        self.assertFalse(p.allows("https://site.test/%70rivate"))
        self.assertFalse(p.allows("https://site.test/%70%72ivate"))
        self.assertTrue(p.allows("https://site.test/private/public/x"))
        self.assertTrue(p.allows("https://site.test/public"))

    def test_robots_allow_tie_and_longest_match(self):
        p = expert.parse_robots(
            "User-agent: *\nDisallow: /private\nAllow: /private\nDisallow: /private/deep\n",
            origin="https://site.test",
        )
        self.assertTrue(p.allows("https://site.test/private/page"))
        self.assertFalse(p.allows("https://site.test/private/deep/page"))
        specific = expert.parse_robots(
            "User-agent: *\nDisallow: /\n\nUser-agent: OmniCrawl\nAllow: /\nDisallow: /secret\n",
            origin="https://site.test",
        )
        self.assertTrue(specific.allows("https://site.test/blog"))
        self.assertFalse(specific.allows("https://site.test/secret"))
        # "OmniCrawl" token match must use the more specific group, not "*".
        self.assertEqual(len(specific.rules), 2)

    def test_glob_matcher_semantics_and_no_redos(self):
        g = lambda pat, anchored: expert._GlobMatcher(pat, anchored)
        self.assertFalse(g("/private/*", False).match("/private"))
        self.assertTrue(g("/private/*", False).match("/private/"))
        self.assertTrue(g("/private/*", False).match("/private/a/b"))
        self.assertTrue(g("/fish*.php", False).match("/fish.php"))
        self.assertTrue(g("/fish*.php", False).match("/fishheads/catfish.php"))
        self.assertFalse(g("/fish*.php", False).match("/fishheads/cat"))
        self.assertTrue(g("/", True).match("/"))
        self.assertFalse(g("/", True).match("/x"))
        self.assertTrue(g("/*.php", True).match("/a.php"))
        self.assertFalse(g("/*.php", True).match("/a.php?x=1"))
        self.assertTrue(g("/a**b", False).match("/aXXb"))
        start = time.monotonic()
        self.assertFalse(g("/" + "*a" * 250 + "b", False).match("/" + "a" * 5000))
        self.assertLess(time.monotonic() - start, 1.0)

    def test_robots_cache_ttl(self):
        calls = []
        body = "User-agent: *\nDisallow: /private\n"

        def fake_getter(url, **_kwargs):
            calls.append(url)
            return expert.HttpResult(url=url, status=200, headers={"content-type": "text/plain"}, body=body.encode())

        store = {}
        first = expert.robots_for("https://site.test/a", http_getter=fake_getter, cache=store, ttl=100.0, now=1000.0)
        second = expert.robots_for("https://site.test/b", http_getter=fake_getter, cache=store, ttl=100.0, now=1050.0)
        self.assertIs(first, second)
        self.assertEqual(len(calls), 1)
        self.assertFalse(first.allows("https://site.test/private"))
        third = expert.robots_for("https://site.test/c", http_getter=fake_getter, cache=store, ttl=100.0, now=1101.0)
        self.assertIsNot(first, third)
        self.assertEqual(len(calls), 2)

    def test_transient_failure_classification(self):
        self.assertFalse(expert.is_transient_failure(137, False, ""))
        self.assertFalse(expert.is_transient_failure(137, False, "Killed"))
        self.assertTrue(expert.is_transient_failure(124, False, ""))
        self.assertTrue(expert.is_transient_failure(1, True, ""))
        self.assertFalse(expert.is_transient_failure(0, False, ""))
        self.assertFalse(expert.is_transient_failure(1, False, "Just a moment... checking your browser"))
        self.assertTrue(expert.is_transient_failure(1, False, "Connection reset by peer"))
        self.assertFalse(expert.is_transient_failure(2, False, "No such file or directory"))

    def test_canonicalize_drops_userinfo_and_normalizes_ipv6_default_port(self):
        out = expert.canonicalize_url("HTTPS://alice:secret@[2001:db8::1]:443/a/../b?x=1#frag")
        self.assertEqual(out, "https://[2001:db8::1]/a/../b?x=1")
        self.assertNotIn("alice", out)
        self.assertNotIn("secret", out)
        self.assertEqual(
            expert.canonicalize_url("http://example.test:8080/p?utm_source=x&a=1", strip_tracking=True),
            "http://example.test:8080/p?a=1",
        )


class SpiderCorrectnessTests(unittest.TestCase):
    def test_retry_after_cap_defers_next_same_host_request(self):
        clock = [100.0]
        slept = []

        def fake_sleep(seconds):
            slept.append(seconds)
            clock[0] += seconds

        throttle = spider.AdaptiveThrottle(
            base_delay=0.1, adaptive=True, clock=lambda: clock[0], sleep=fake_sleep
        )
        calls = []

        def fake_getter(url, **kwargs):
            calls.append((url, kwargs))
            return expert.HttpResult(
                url=url, status=429, headers={"retry-after": "100"},
                body=b"", error="HTTP 429", final_url=url,
            )

        res, attempts = spider.fetch_with_retries(
            "https://site.test/a", http_getter=fake_getter, retries=3,
            throttle=throttle, host="site.test", base_delay=0.1, sleep=fake_sleep,
        )
        self.assertEqual(res.status, 429)
        self.assertEqual(len(calls), 1)
        self.assertEqual(len(attempts), 1)
        self.assertTrue(attempts[0].get("capped_by_retry_after"))
        waited = throttle.wait("site.test")
        self.assertGreaterEqual(waited, 99.0)
        self.assertGreaterEqual(throttle.snapshot()["stats"]["retry_after_waits"], 1)
        self.assertEqual(throttle.wait("other.test"), 0.0)
        self.assertEqual(len(calls), 1)

    def test_304_updates_validators_and_filters_cached_links(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            seed = "https://site.test/start"
            cache_obj = cache.HttpCache(tmp / "cache")
            entry = {
                "version": cache.ENTRY_VERSION,
                "url": seed,
                "etag": '"v1"',
                "last_modified": "Mon, 01 Jan 2024 00:00:00 GMT",
                "status": 200,
                "title": "Cached",
                "excerpt": "cached excerpt",
                "meaningful_chars": 300,
                "word_count": 100,
                "reading_minutes": 0.5,
                "text_chars": 320,
                "link_density": 0.05,
                "content_sha256": fingerprint.content_sha256("cached text " * 30),
                "simhash": str(fingerprint.simhash64("cached text " * 30)),
                "text": "cached text " * 30,
                "markdown": "# Cached\n\ncached body",
                "last_seen": time.time() - 10,
                "links": [
                    {"url": "https://site.test/new", "text": "new"},
                    {"url": "https://evil.test/out", "text": "external"},
                    {"url": "http://127.0.0.1/admin", "text": "internal"},
                ],
            }
            cache_obj.save(seed, entry)
            requested = []

            def fake_getter(url, **kwargs):
                requested.append((url, dict(kwargs.get("headers") or {})))
                if url == seed:
                    return expert.HttpResult(
                        url=url, status=304, final_url=url,
                        headers={"etag": '"v2"', "last-modified": "Tue, 02 Jan 2024 00:00:00 GMT"},
                    )
                body = (
                    "<html><head><title>New Page</title></head><body><article><p>"
                    + ("fresh article content " * 20)
                    + "</p></article></body></html>"
                ).encode()
                return expert.HttpResult(
                    url=url, status=200, final_url=url, body=body,
                    headers={"content-type": "text/html; charset=utf-8"},
                )

            report = spider.crawl(
                [seed], outdir=tmp / "out", max_pages=2, max_depth=1,
                respect_robots=False, cache=cache_obj, http_getter=fake_getter,
                delay=0.0, adaptive=False, retries=0, logger=lambda _m: None,
            )
            pages = report["pages"]
            self.assertEqual(len(pages), 2)
            self.assertTrue(pages[0]["not_modified"])
            self.assertEqual(pages[0]["links_enqueued"], 1)
            self.assertEqual(pages[1]["url"], "https://site.test/new")
            self.assertEqual([u for u, _ in requested], [seed, "https://site.test/new"])
            self.assertEqual(requested[0][1].get("If-None-Match"), '"v1"')
            self.assertEqual(requested[0][1].get("If-Modified-Since"), "Mon, 01 Jan 2024 00:00:00 GMT")
            saved = cache_obj.load(seed)
            self.assertEqual(saved["etag"], '"v2"')
            self.assertEqual(saved["last_modified"], "Tue, 02 Jan 2024 00:00:00 GMT")
            self.assertEqual(saved["last_status"], 304)

    def test_304_without_cache_is_error_not_success(self):
        def fake_getter(url, **kwargs):
            return expert.HttpResult(url=url, status=304, final_url=url, headers={})

        with tempfile.TemporaryDirectory() as td:
            cache_obj = cache.HttpCache(Path(td) / "cache")
            report = spider.crawl(
                ["https://site.test/a"], outdir=Path(td) / "out", max_pages=1,
                respect_robots=False, cache=cache_obj, http_getter=fake_getter,
                delay=0.0, adaptive=False, retries=0, logger=lambda _m: None,
            )
        page = report["pages"][0]
        self.assertFalse(page["ok"])
        self.assertFalse(page["not_modified"])
        self.assertIn("没有可用缓存快照", page["error"])

    def test_crawl_queue_and_deadline_limits(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            links = "".join(f'<a href="/p{i}">p{i}</a>' for i in range(10))

            def fake_getter(url, **kwargs):
                body = f"<html><body><article><p>{'word ' * 50}</p>{links}</article></body></html>".encode()
                return expert.HttpResult(
                    url=url, status=200, final_url=url, body=body,
                    headers={"content-type": "text/html"},
                )

            report = spider.crawl(
                ["https://site.test/root"], outdir=tmp / "q", max_pages=20, max_depth=3,
                respect_robots=False, cache=cache.HttpCache(enabled=False), http_getter=fake_getter,
                delay=0.0, adaptive=False, retries=0, logger=lambda _m: None,
                max_queue=3, max_seen=4,
            )
            self.assertLessEqual(len(report["pages"]), 4)
            self.assertEqual(report["skipped"]["limits"] > 0, True)
            self.assertEqual(report["config"]["max_queue"], 3)
            self.assertEqual(report["config"]["max_seen"], 4)
            self.assertGreater(report["stats"]["frontier_limits_hit"], 0)

            started = time.monotonic()
            report2 = spider.crawl(
                ["https://site.test/root"], max_pages=5, max_depth=2, respect_robots=False,
                cache=cache.HttpCache(enabled=False), http_getter=fake_getter, delay=0.0,
                adaptive=False, retries=0, logger=lambda _m: None, max_duration_s=0.000001,
            )
            self.assertLess(time.monotonic() - started, 2.0)
            self.assertEqual(report2["pages"], [])
            self.assertEqual(report2["skipped"]["limits"] > 0, True)


class FingerprintAndReadableCorrectnessTests(unittest.TestCase):
    def test_simhash_dedupe_eligibility(self):
        self.assertFalse(fingerprint.dedupe_eligible("short text"))
        long_text = "这是足够长的正文内容，用来测试近重复判断的准入门槛。" * 10
        self.assertTrue(fingerprint.dedupe_eligible(long_text))
        self.assertFalse(fingerprint.dedupe_eligible(long_text, link_density=0.75))
        self.assertTrue(fingerprint.dedupe_eligible(long_text, link_density=0.2))
        self.assertFalse(fingerprint.dedupe_eligible("字" * 200, meaningful_chars=50))
        self.assertTrue(fingerprint.dedupe_eligible("字" * 200, meaningful_chars=200, link_density=0.5))
        a = fingerprint.simhash64("OmniCrawl 本地爬虫测试，正文内容用于 SimHash 指纹。\n" * 8)
        b = fingerprint.simhash64("OmniCrawl 本地爬虫测试，正文内容用于 SimHash 指纹。\n" * 8)
        self.assertEqual(a, b)
        self.assertNotEqual(a, 0)

    def test_code_span_backticks_are_escaped_with_longer_fence(self):
        info = readable.extract_readable(
            "<html><body><article><h1>标题</h1><p>前文 <code>a ` b</code> 和后文说明文字。</p>"
            "<p><code>``x``</code></p></article></body></html>",
            "https://site.test/p",
        )
        markdown = info["markdown"]
        self.assertIn("``a ` b``", markdown)
        self.assertIn("``` ``x`` ```", markdown)

    def test_variable_length_fences_survive_cleaning_and_plain_text(self):
        md = "开始\n````\n```\n保留这段代码\n```\n````\n\n\n\n结束\n"
        cleaned = readable._clean_markdown(md, max_chars=10000)
        self.assertIn("保留这段代码", cleaned)
        plain = readable._plain_from_markdown(md)
        self.assertIn("保留这段代码", plain)
        self.assertNotIn("````", plain)
        self.assertIn("开始", plain)
        self.assertIn("结束", plain)

    def test_looks_like_js_shell_markers(self):
        self.assertTrue(readable.looks_like_js_shell('<html><body><div id="app"></div><script src="/a.js"></script></body></html>', 0))
        self.assertTrue(readable.looks_like_js_shell('<html><body><div id="__next"></div></body></html>', 5))
        self.assertTrue(readable.looks_like_js_shell('<html><body><script type="module" src="/m.js"></script></body></html>', 3))
        self.assertTrue(readable.looks_like_js_shell('<html><body><noscript>Please enable JavaScript to continue.</noscript></body></html>', 0))
        self.assertFalse(readable.looks_like_js_shell('<html><body><div id="app">' + "正文" * 200 + "</div></body></html>", 400))
        self.assertFalse(readable.looks_like_js_shell("<html><body><p>" + "内容" * 100 + "</p></body></html>", 200))

    def test_node_metrics_are_memoized_and_repeated_subtrees_are_fast(self):
        builder = readable._TreeBuilder()
        block = '<div class="c"><div><a href="/x">link text</a><span> ' + "正文内容 " * 15 + "</span></div></div>"
        html = "<html><body><article>" + block * 600 + "</article></body></html>"
        builder.feed(html)
        builder.close()
        first = readable._node_metrics(builder.root)
        second = readable._node_metrics(builder.root)
        self.assertIs(first, second)
        self.assertGreater(first["ws"], 1000)
        self.assertTrue(any(child.metrics is not None for child in builder.root.children))
        start = time.monotonic()
        info = readable.extract_readable(html, "https://site.test/")
        self.assertLess(time.monotonic() - start, 3.0)
        self.assertGreater(info["meaningful_chars"], 1000)
        self.assertTrue(info["markdown"])


class SubprocessHardeningTests(unittest.TestCase):
    def test_engine_env_is_allowlisted(self):
        with patch.dict(os.environ, {
            "OMNICRAWL_TEST_SECRET": "dummy-secret-value",
            "DEEPSEEK_API_KEY": "dummy-key-value",
            "PYTHONPATH": "/tmp/attacker-path",
            "HTTPS_PROXY": "http://127.0.0.1:7897",
        }):
            env = omnicrawl._engine_env()
        for key in ("OMNICRAWL_TEST_SECRET", "DEEPSEEK_API_KEY", "PYTHONPATH"):
            self.assertNotIn(key, env)
        self.assertIn("PATH", env)
        self.assertEqual(env.get("HTTPS_PROXY"), "http://127.0.0.1:7897")
        self.assertNotIn("dummy-secret-value", json.dumps(env))
        self.assertNotIn("dummy-key-value", json.dumps(env))

    def test_run_process_stdin_devnull_and_env_isolated(self):
        with tempfile.TemporaryDirectory() as td, patch.dict(os.environ, {"OMNICRAWL_TEST_SECRET": "dummy-secret-value"}):
            out = Path(td)
            started = time.monotonic()
            cat = omnicrawl.run_process("cat", ["/bin/cat"], out, 5)
            self.assertEqual(cat["returncode"], 0)
            self.assertFalse(cat["timed_out"])
            self.assertLess(time.monotonic() - started, 3.0)

            env_proc = omnicrawl.run_process("env", ["/usr/bin/env"], out, 5)
            self.assertEqual(env_proc["returncode"], 0)
            text = Path(env_proc["log"]).read_text(encoding="utf-8", errors="replace")
            self.assertIn("PATH=", text)
            self.assertNotIn("OMNICRAWL_TEST_SECRET", text)
            self.assertNotIn("dummy-secret-value", text)

    def test_run_process_log_is_bounded(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td)
            proc = omnicrawl.run_process(
                "noisy", ["/bin/sh", "-c", "head -c 2600000 /dev/zero | tr '\\0' a"], out, 20
            )
            self.assertEqual(proc["returncode"], 0)
            self.assertTrue(proc["log_truncated"])
            log = Path(proc["log"])
            self.assertLessEqual(log.stat().st_size, omnicrawl.MAX_ENGINE_LOG_BYTES + 256)
            tail = log.read_bytes()[-200:]
            self.assertIn(b"truncated", tail)








if __name__ == "__main__":
    unittest.main()
