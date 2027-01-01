"""v0.4.2 tests: Fake-IP rejection, BrowserGuard async attach, per-page robots,
resource profiles, download keep-alive/chunking, bounded concurrency and metrics."""

import asyncio
import ipaddress
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import browser_guard
import browser_runner
import omnicrawl
import security


def _resolver(mapping):
    import socket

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




class FakeIpLiteralTests(unittest.TestCase):
    def test_fake_ip_literals_rejected_even_with_allow_private(self):
        urls = [
            "http://198.18.0.1/x",
            "http://198.19.255.254/x",
            "https://198.18.0.7:8443/x?a=1",
            "http://[::ffff:198.18.0.1]/x",
            "http://[::ffff:c612:0001]/x",
            "http://[2002:c612:0001::1]/x",
        ]
        for allow_private in (False, True):
            for proxy_policy in ("trusted", "strict"):
                policy = security.URLSecurityPolicy(
                    allow_private=allow_private, proxy_policy=proxy_policy,
                    use_env_proxy=False, resolver=_resolver({}),
                )
                for url in urls:
                    with self.subTest(url=url, allow_private=allow_private, proxy_policy=proxy_policy):
                        err = policy.validate_url(url)
                        self.assertTrue(err and "Fake-IP" in err, err)
                        with self.assertRaises(security.URLSecurityError):
                            policy.check_url(url, resolve=True)

    def test_non_fake_private_literals_still_governed_by_allow_private(self):
        policy = security.URLSecurityPolicy(allow_private=True, use_env_proxy=False, resolver=_resolver({}))
        self.assertIsNone(policy.validate_url("http://127.0.0.1:8080/x"))
        self.assertIsNone(policy.validate_url("http://10.1.2.3/x"))
        strict = security.URLSecurityPolicy(allow_private=False, use_env_proxy=False, resolver=_resolver({}))
        self.assertIn("回环", strict.validate_url("http://127.0.0.1/x") or "")

    def test_fake_ip_resolution_still_synthetic_but_not_literal(self):
        # Hostname resolving to a Fake-IP is treated as synthetic DNS upstream; the
        # literal guarantee is specifically that numeric Fake-IP targets never pass.
        policy = security.URLSecurityPolicy(
            allow_private=True, use_env_proxy=False,
            resolver=_resolver({"fake.test": "198.18.0.7"}),
        )
        target = policy.check_url("http://fake.test/x", resolve=True)
        self.assertTrue(target.synthetic_dns)


class _AllowPolicy:
    allow_private = True
    proxy_policy = "trusted"

    def check_url(self, url, resolve=True):
        return types.SimpleNamespace(url=url)


class ResourceProfileTests(unittest.TestCase):
    def test_normal_profile_skips_images_fonts_media_and_ads_after_policy(self):
        g = browser_guard.BrowserGuard(_AllowPolicy(), resource_profile="normal")
        self.assertFalse(g.evaluate("https://site.test/a.png", "image")[0])
        self.assertFalse(g.evaluate("https://site.test/a.woff2", "font")[0])
        self.assertFalse(g.evaluate("https://site.test/v.mp4", "media")[0])
        self.assertFalse(g.evaluate("https://site.test/c.vtt", "texttrack")[0])
        skipped, reason = g.evaluate("https://ad.doubleclick.net/ads.js", "script")
        self.assertFalse(skipped)
        self.assertIn("资源优化跳过", reason)
        self.assertIn("ad-host:doubleclick.net", reason)
        self.assertFalse(g.evaluate("https://doubleclick.net/xhr", "xhr")[0])
        # Documents/scripts/stylesheets/XHR on ordinary hosts stay enabled.
        self.assertTrue(g.evaluate("https://site.test/", "document", is_navigation=True)[0])
        self.assertTrue(g.evaluate("https://site.test/app.js", "script")[0])
        self.assertTrue(g.evaluate("https://site.test/app.css", "stylesheet")[0])
        self.assertTrue(g.evaluate("https://site.test/api", "xhr")[0])
        report = g.report()
        self.assertEqual(report["resource_profile"], "normal")
        self.assertEqual(report["optimized_skipped"], 6)
        self.assertEqual(report["checked"], report["allowed"] + report["blocked"])
        self.assertEqual(report["blocked"], 0)

    def test_full_profile_keeps_all_resources(self):
        g = browser_guard.BrowserGuard(_AllowPolicy(), resource_profile="full")
        for url, rtype in [
            ("https://site.test/a.png", "image"),
            ("https://site.test/a.woff2", "font"),
            ("https://ad.doubleclick.net/ads.js", "script"),
        ]:
            self.assertTrue(g.evaluate(url, rtype)[0], (url, rtype))
        self.assertEqual(g.report()["optimized_skipped"], 0)

    def test_policy_is_checked_before_optimization_skip(self):
        policy = security.URLSecurityPolicy(allow_private=False, use_env_proxy=False, resolver=_resolver({}))
        g = browser_guard.BrowserGuard(policy, resource_profile="normal")
        allowed, reason = g.evaluate("http://127.0.0.1/secret.png", "image")
        self.assertFalse(allowed)
        self.assertNotIn("资源优化跳过", reason)
        report = g.report()
        self.assertEqual(report["blocked"], 1)
        self.assertEqual(report["optimized_skipped"], 0)

        allow_private = security.URLSecurityPolicy(allow_private=True, use_env_proxy=False, resolver=_resolver({}))
        g2 = browser_guard.BrowserGuard(allow_private, resource_profile="normal")
        allowed, reason = g2.evaluate("http://198.18.0.5/a.png", "image")
        self.assertFalse(allowed)
        self.assertNotIn("资源优化跳过", reason)
        self.assertTrue(g2.report()["install_errors"] == [])
        self.assertEqual(g2.report()["blocked"], 1)
        self.assertEqual(g2.report()["optimized_skipped"], 0)

    def test_invalid_profile_rejected(self):
        with self.assertRaises(ValueError):
            browser_guard.BrowserGuard(_AllowPolicy(), resource_profile="turbo")


class _AsyncSession:
    def __init__(self):
        self.events = []
        self.sent = []

    def on(self, event, handler):
        self.events.append((event, handler))

    async def send(self, method, params):
        self.sent.append((method, params))

    async def detach(self):
        self.events.append(("detach", None))


class _FakeAsyncCtx:
    def __init__(self, cdp_factory):
        self.cdp_factory = cdp_factory
        self.handlers = {}
        self.routes = []

    async def route(self, pattern, handler):
        self.routes.append(("route", pattern, handler))

    async def route_web_socket(self, pattern, handler):
        self.routes.append(("ws", pattern, handler))

    async def add_init_script(self, script):
        self.routes.append(("init", bool(script)))

    def on(self, event, handler):
        self.handlers[event] = handler

    async def new_cdp_session(self, page):
        return await self.cdp_factory(page)


class BrowserGuardAsyncAttachTests(unittest.TestCase):
    def _policy(self):
        return security.URLSecurityPolicy(
            allow_private=True, use_env_proxy=False,
            resolver=_resolver({"site.test": "93.184.216.34"}),
        )

    def test_new_page_pending_blocks_protected_until_attached(self):
        async def run():
            gate = asyncio.Event()
            sessions = []

            async def cdp_factory(page):
                await gate.wait()
                session = _AsyncSession()
                sessions.append(session)
                return session

            guard = browser_guard.BrowserGuard(self._policy(), resource_profile="normal")
            ctx = _FakeAsyncCtx(cdp_factory)
            await guard.install_async(ctx)
            self.assertTrue(guard.report()["protected"])
            self.assertIsNotNone(ctx.handlers.get("page"))
            # Simulate a popup/new tab arriving asynchronously.
            ctx.handlers["page"](object())
            self.assertFalse(guard.report()["protected"])
            self.assertEqual(guard.report()["pending_tasks"], 1)
            self.assertEqual(guard.report()["pending_page_attaches"], 1)
            ok = await guard.wait_pending_async(timeout=0.02)
            self.assertFalse(ok)
            self.assertFalse(guard.report()["protected"])
            self.assertTrue(guard.report()["install_errors"])
            self.assertEqual(guard.report()["pending_tasks"], 0)

        asyncio.run(run())

    def test_new_page_attach_success_restores_protected(self):
        async def run():
            gate = asyncio.Event()
            sessions = []

            async def cdp_factory(page):
                await gate.wait()
                session = _AsyncSession()
                sessions.append(session)
                return session

            guard = browser_guard.BrowserGuard(self._policy(), resource_profile="normal")
            ctx = _FakeAsyncCtx(cdp_factory)
            await guard.install_async(ctx)
            ctx.handlers["page"](object())
            task = asyncio.create_task(guard.wait_pending_async(timeout=2.0))
            await asyncio.sleep(0)
            gate.set()
            self.assertTrue(await task)
            report = guard.report()
            self.assertTrue(report["protected"], report)
            self.assertEqual(report["pending_tasks"], 0)
            self.assertEqual(report["pending_page_attaches"], 0)
            self.assertEqual(report["install_errors"], [])
            self.assertEqual(len(sessions), 1)
            self.assertEqual(sessions[0].sent[0][0], "Fetch.enable")

        asyncio.run(run())

    def test_new_page_attach_failure_fails_closed(self):
        async def run():
            async def cdp_factory(page):
                raise RuntimeError("CDP denied")

            guard = browser_guard.BrowserGuard(self._policy(), resource_profile="normal")
            ctx = _FakeAsyncCtx(cdp_factory)
            await guard.install_async(ctx)
            ctx.handlers["page"](object())
            await guard.wait_pending_async(timeout=1.0)
            report = guard.report()
            self.assertFalse(report["protected"])
            self.assertEqual(report["contexts_installed"], 1)
            self.assertTrue(any("新页面" in e and "CDP denied" in e for e in report["install_errors"]))

        asyncio.run(run())


class _FakeRoute:
    def __init__(self):
        self.continued = 0
        self.aborted = 0

    async def continue_(self):
        self.continued += 1

    async def abort(self, reason=None):
        self.aborted += 1

    def continue_sync(self):
        self.continued += 1

    def abort_sync(self, reason=None):
        self.aborted += 1


class _FakeRequest:
    def __init__(self, url, rtype="document", nav=True):
        self.url = url
        self.resource_type = rtype
        self._nav = nav

    def is_navigation_request(self):
        return self._nav


class NavigationGateTests(unittest.TestCase):
    def test_async_gate_blocks_disallowed_navigation_and_accepts_allowed(self):
        async def run():
            calls = []

            async def gate(url):
                calls.append(url)
                return ("/private" not in url), ("robots denies" if "/private" in url else "")

            guard = browser_guard.BrowserGuard(_AllowPolicy(), navigation_gate=gate)
            r1 = _FakeRoute()
            await guard.handle_async(r1, _FakeRequest("https://site.test/ok"))
            self.assertEqual(r1.continued, 1)
            self.assertEqual(r1.aborted, 0)
            r2 = _FakeRoute()
            await guard.handle_async(r2, _FakeRequest("https://site.test/private/1"))
            self.assertEqual(r2.aborted, 1)
            self.assertEqual(r2.continued, 0)
            report = guard.report()
            self.assertEqual(report["navigation_blocked"], 1)
            self.assertTrue(report["navigation_gate"])
            self.assertEqual(calls, ["https://site.test/ok", "https://site.test/private/1"])

        asyncio.run(run())

    def test_gate_exception_fails_closed(self):
        async def run():
            def gate(url):
                raise RuntimeError("robots daemon down")

            guard = browser_guard.BrowserGuard(_AllowPolicy(), navigation_gate=gate)
            route = _FakeRoute()
            await guard.handle_async(route, _FakeRequest("https://site.test/x"))
            self.assertEqual(route.aborted, 1)
            self.assertEqual(route.continued, 0)
            self.assertEqual(guard.report()["navigation_blocked"], 1)

        asyncio.run(run())

    def test_sync_gate_applies_to_cdp_document_redirect_and_fails_closed(self):
        calls = []

        def gate(url):
            calls.append(url)
            return ("/private" not in url), "robots.txt 禁止"

        class _SyncSession:
            def __init__(self):
                self.sent = []

            def send(self, method, params):
                self.sent.append((method, params))

        guard = browser_guard.BrowserGuard(_AllowPolicy(), navigation_gate=gate)
        session = _SyncSession()
        guard._cdp_sessions.append(session)

        def event(target):
            return {
                "requestId": "r1",
                "responseStatusCode": 302,
                "resourceType": "document",
                "request": {"url": "https://site.test/start"},
                "responseHeaders": [{"name": "Location", "value": target}],
            }

        guard._handle_cdp_response_sync(session, event("https://site.test/private/x"))
        self.assertEqual(session.sent[-1][0], "Fetch.failRequest")
        self.assertEqual(guard.report()["redirects_blocked"], 1)
        self.assertEqual(guard.report()["navigation_blocked"], 1)
        guard._handle_cdp_response_sync(session, event("https://site.test/public/x"))
        self.assertEqual(session.sent[-1][0], "Fetch.continueRequest")
        self.assertEqual(calls, ["https://site.test/private/x", "https://site.test/public/x"])


class _FakeRobotsPolicy:
    mode = "unit"
    status = 200

    def allows(self, url):
        return "/private" not in url

    def summary(self, url):
        return {"allowed": self.allows(url), "mode": self.mode, "status": self.status, "url": url}


class RobotsGateTests(unittest.TestCase):
    def setUp(self):
        self.policy = security.URLSecurityPolicy(allow_private=True, use_env_proxy=False, resolver=_resolver({}))

    def test_per_page_robots_checks_blocked_pages_and_caches_per_origin(self):
        calls = []

        def fake_robots(url, **kwargs):
            calls.append((url, kwargs.get("cache") is not None))
            return _FakeRobotsPolicy()

        with patch.object(browser_runner.expert, "robots_for", side_effect=fake_robots):
            gate = browser_runner.RobotsGate(self.policy, enabled=True)
            self.assertEqual(gate.check_sync("https://site.test/"), (True, ""))
            ok, reason = gate.check_sync("https://site.test/private/x")
            self.assertFalse(ok)
            self.assertIn("robots.txt 禁止抓取", reason)
            self.assertTrue(gate.check_sync("https://site.test/another")[0])
            self.assertEqual(len(calls), 3, "gate must consult robots_for for every URL so per-page rules apply")
            self.assertTrue(all(has_cache for _, has_cache in calls))
            report = gate.report()
            self.assertEqual(report["checked"], 3)
            self.assertEqual(report["allowed"], 2)
            self.assertEqual(report["blocked"], 1)
            self.assertIn("https://site.test/private/x", report["blocked_urls"])
            self.assertEqual(report["mode"], "per-page-guarded-robots")
            self.assertIn("https://site.test", report["origins"])
            self.assertEqual(gate.allowed_for_final("https://site.test/private/x")[0], False)
            self.assertTrue(gate.allowed_for_final("https://site.test/another")[0])

    def test_robots_exception_fails_closed_and_async_check_works(self):
        with patch.object(browser_runner.expert, "robots_for", side_effect=RuntimeError("network down")):
            gate = browser_runner.RobotsGate(self.policy, enabled=True)
            ok, reason = gate.check_sync("https://site.test/page")
            self.assertFalse(ok)
            self.assertIn("robots.txt 禁止抓取", reason)
            report = gate.report()
            self.assertEqual(report["blocked"], 1)
            self.assertIn("deny_all", report["origins"]["https://site.test"]["mode"])
            ok_async, _ = asyncio.run(gate.check("https://site.test/page2"))
            self.assertFalse(ok_async)

    def test_disabled_gate_allows_without_fetching(self):
        with patch.object(browser_runner.expert, "robots_for", side_effect=AssertionError("must not fetch")):
            gate = browser_runner.RobotsGate(self.policy, enabled=False)
            self.assertTrue(gate.check_sync("https://site.test/private/x")[0])
            self.assertTrue(gate.allowed_for_final("https://site.test/private/x")[0])
















class EngineOptionWiringTests(unittest.TestCase):
    def test_robots_and_resource_profile_flags_are_forwarded(self):
        raw = omnicrawl.build_raw_engine_cmd(
            "stealth", "https://example.test/", Path("/tmp/out.html"), None,
            resource_profile="full", respect_robots=True,
        )
        self.assertIn("--resource-profile", raw)
        self.assertEqual(raw[raw.index("--resource-profile") + 1], "full")
        self.assertIn("--respect-robots", raw)
        fast = omnicrawl.build_raw_engine_cmd(
            "fast", "https://example.test/", Path("/tmp/out.html"), None, respect_robots=True,
        )
        self.assertNotIn("--respect-robots", fast)
        md = omnicrawl.build_engine_cmd(
            "stealth", "https://example.test/", Path("/tmp/out.md"), None, None, respect_robots=True,
        )
        self.assertIn("--respect-robots", md)

    def test_run_raw_engine_fast_accepts_respect_robots_and_records_performance(self):
        with tempfile.TemporaryDirectory() as td:
            outdir = Path(td)

            def fake_run_process(stem, cmd, out, timeout):
                html = Path(cmd[-1])
                html.parent.mkdir(parents=True, exist_ok=True)
                html.write_text(
                    "<!doctype html><html><head><title>Local</title></head><body><h1>标题</h1>"
                    + "".join(f"<p>这是第{i}段有意义的正文内容，用于验证抓取与性能指标。</p>" for i in range(12))
                    + "</body></html>",
                    encoding="utf-8",
                )
                return {"returncode": 0, "timed_out": False, "log": str(out / "fake.log"),
                        "performance": {"elapsed_s": 0.01, "pages": 1, "successes": 1}}

            with patch.object(omnicrawl, "run_process", side_effect=fake_run_process):
                result = omnicrawl.run_raw_engine(
                    "fast", "http://127.0.0.1:9/", outdir, 1,
                    allow_private=True, resource_profile="normal", respect_robots=True,
                )
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["performance"]["pages"], 1)


if __name__ == "__main__":
    unittest.main()
