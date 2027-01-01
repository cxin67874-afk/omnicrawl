"""Phase 3 tests: pinned keep-alive transport, adaptive scheduler, pruning and CLI integration.

All network traffic stays on loopback mock servers started by this test file.
"""

from __future__ import annotations

import contextlib
import io
import json
import threading
import time
import types
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest

import brain
import cache
import expert
import omnicrawl
import security
import spider
import transport


def _policy(allow_private: bool = True, max_redirects: int = 10) -> security.URLSecurityPolicy:
    return security.URLSecurityPolicy(
        allow_private=allow_private, use_env_proxy=False, proxy_policy="strict", max_redirects=max_redirects,
    )


class _MockServer(ThreadingHTTPServer):
    daemon_threads = True
    block_on_close = False
    # The concurrency tests open a dozen loopback connections at once; the socketserver default backlog of 5 resets the excess.
    request_queue_size = 128

    def __init__(self, route):
        super().__init__(("127.0.0.1", 0), _MockHandler)
        self.route = route
        self.lock = threading.Lock()
        self.requests: list[dict] = []
        self.connection_count = 0
        self.active = 0
        self.max_active = 0
        self.tail_after = 0
        self.tail_max_active = 0


class _MockHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self):
        super().setup()
        with self.server.lock:
            self.server.connection_count += 1
            self.conn_id = self.server.connection_count

    def log_message(self, fmt, *args):
        return

    def do_GET(self):
        srv = self.server
        with srv.lock:
            srv.active += 1
            srv.max_active = max(srv.max_active, srv.active)
            srv.requests.append({
                "path": self.path,
                "conn_id": self.conn_id,
                "start": time.monotonic(),
                "end": None,
                "headers": {key.lower(): value for key, value in self.headers.items()},
            })
            record = srv.requests[-1]
            request_no = len(srv.requests)
            if request_no > srv.tail_after:
                srv.tail_max_active = max(srv.tail_max_active, srv.active)
        try:
            status, headers, body = srv.route(self, self.path)
            if isinstance(body, str):
                body = body.encode("utf-8")
            if isinstance(body, (dict, list)):
                body = json.dumps(body, ensure_ascii=False).encode("utf-8")
                headers = {"Content-Type": "application/json; charset=utf-8", **headers}
            self.send_response(status)
            for key, value in headers.items():
                if key.lower() != "content-length":
                    self.send_header(key, str(value))
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if body:
                self.wfile.write(body)
            self.wfile.flush()
        except OSError:
            pass
        finally:
            record["end"] = time.monotonic()
            with srv.lock:
                srv.active -= 1


@contextlib.contextmanager
def _serve(route):
    server = _MockServer(route)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    try:
        yield server, f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _article_html(title: str, marker: str, repeats: int = 18, links: list[str] | None = None) -> str:
    paragraph = (
        f"{marker} 本页记录庭院里不同季节的植物与光线变化，观察枝叶、土壤湿度、通风和日照，"
        "并整理逐日笔记，方便读者比较长期趋势与日常养护经验。"
    )
    body = "".join(f"<p>{paragraph} 第 {index} 段。</p>" for index in range(1, repeats + 1))
    if links:
        body += "<nav>" + "".join(f'<a href="{href}">{href}</a>' for href in links) + "</nav>"
    return f"<html><head><title>{title}</title></head><body><article><h1>{title}</h1>{body}</article></body></html>"


def _low_html(title: str) -> str:
    return f"<html><head><title>{title}</title></head><body><p>tiny</p></body></html>"


def _static_route(status=200, body=None, headers=None, delay=0.0):
    if body is None:
        body = _article_html("Sample", "正文样本文档")
    decision_headers = {"Content-Type": "text/html; charset=utf-8", **(headers or {})}

    def route(handler, path):
        if delay:
            time.sleep(delay)
        return status, decision_headers, body

    return route


@pytest.fixture(autouse=True)
def _clean_default_pool():
    transport.reset_default_pool()
    yield
    transport.reset_default_pool()


def _crawl(urls, tmp_path: Path, brain_obj, **overrides):
    params = {
        "outdir": tmp_path / "crawl-out",
        "max_pages": len(urls),
        "max_depth": 0,
        "delay": 0.0,
        "timeout": 3.0,
        "retries": 0,
        "respect_robots": False,
        "adaptive": True,
        "cache": cache.HttpCache(enabled=False),
        "render_mode": "off",
        "renderer": None,
        "logger": lambda _message: None,
        "allow_private": True,
        "policy": _policy(),
        "max_duration_s": 5.0,
        "brain": brain_obj,
        "workers": 4,
        "max_per_host": 1,
        "keepalive": True,
    }
    params.update(overrides)
    return spider.crawl(urls, **params)


class TestKeepAliveTransport:
    def test_keepalive_reuses_direct_pinned_connection(self, tmp_path):
        with _serve(_static_route()) as (_server, base):
            pool = transport.PinnedConnectionPool()
            policy = _policy()
            results = [
                expert.http_get(f"{base}/page-{index}", policy=policy, pool=pool, retries=0)
                for index in range(3)
            ]
            try:
                assert [result.status for result in results] == [200, 200, 200]
                assert all(result.error is None for result in results)
                assert [result.connection_reused for result in results] == [False, True, True]
                assert len({result.connection_id for result in results}) == 1
                stats = pool.snapshot()
                assert stats["requests"] == 3
                assert stats["connections_created"] == 1
                assert stats["connections_reused"] == 2
                assert stats["tcp_reuse_rate"] == pytest.approx(0.6667, abs=0.0002)
                assert stats["idle_connections"] == 1
            finally:
                pool.close_all()
            assert pool.snapshot()["idle_connections"] == 0

    def test_pool_key_isolated_by_origin_and_pinned_target(self):
        with _serve(_static_route()) as (_server, base):
            policy = _policy()
            first = policy.check_url(f"{base}/a", resolve=True)
            second = policy.check_url(f"{base}/b", resolve=True)
            assert transport.is_direct_pinned(first)
            assert transport.make_pool_key(first) == transport.make_pool_key(second)
            assert transport.make_pool_key(first) != transport.make_pool_key(replace(first, pinned_ip="127.0.0.2"))
            assert transport.make_pool_key(first) != transport.make_pool_key(replace(first, port=first.port + 1))
            assert transport.make_pool_key(first) != transport.make_pool_key(replace(first, proxy_policy="trusted"))
            assert transport.make_pool_key(first) != transport.make_pool_key(replace(first, allow_private=False))
            unverified = replace(first, egress_verified=False)
            assert not transport.is_direct_pinned(unverified)
            assert transport.make_pool_key(first) != transport.make_pool_key(unverified)
            pool = transport.PinnedConnectionPool()
            with pytest.raises(ValueError):
                pool.request_on_target(
                    unverified, f"{base}/a", request_headers={}, timeout=1.0, max_bytes=1024, deadline=None,
                )
            assert pool.snapshot()["requests"] == 0

    def test_origin_and_pool_separation(self, tmp_path):
        with _serve(_static_route()) as (_server_a, base_a), _serve(_static_route()) as (_server_b, base_b):
            policy = _policy()
            pool_one = transport.PinnedConnectionPool()
            pool_two = transport.PinnedConnectionPool()
            try:
                for url in (f"{base_a}/a", f"{base_b}/b", f"{base_a}/c", f"{base_b}/d"):
                    assert expert.http_get(url, policy=policy, pool=pool_one, retries=0).status == 200
                stats = pool_one.snapshot()
                assert stats["requests"] == 4
                assert stats["connections_created"] == 2
                assert stats["connections_reused"] == 2
                assert stats["idle_connections"] == 2
                assert stats["idle_keys"] == 2
                assert expert.http_get(f"{base_a}/other-pool", policy=policy, pool=pool_two, retries=0).connection_reused is False
                assert pool_two.snapshot()["connections_created"] == 1
            finally:
                pool_one.close_all()
                pool_two.close_all()

    def test_idle_timeout_replaces_connection(self):
        now = [100.0]
        with _serve(_static_route()) as (_server, base):
            pool = transport.PinnedConnectionPool(idle_timeout_s=30.0, clock=lambda: now[0])
            policy = _policy()
            try:
                first = expert.http_get(f"{base}/a", policy=policy, pool=pool, retries=0)
                now[0] += 30.5
                second = expert.http_get(f"{base}/b", policy=policy, pool=pool, retries=0)
                assert first.connection_id != second.connection_id
                assert second.connection_reused is False
                stats = pool.snapshot()
                assert stats["idle_timeouts"] == 1
                assert stats["connections_created"] == 2
                assert stats["connections_reused"] == 0
            finally:
                pool.close_all()

    def test_stale_reused_connection_is_discarded_and_retried_once(self):
        def route(handler, path):
            if path == "/stale":
                handler.close_connection = True
                return 200, {"Content-Type": "text/html; charset=utf-8"}, "<html><body>first</body></html>"
            return 200, {"Content-Type": "text/html; charset=utf-8"}, "<html><body>fresh connection</body></html>"

        with _serve(route) as (server, base):
            pool = transport.PinnedConnectionPool()
            policy = _policy()
            try:
                first = expert.http_get(f"{base}/stale", policy=policy, pool=pool, retries=0)
                assert first.status == 200
                time.sleep(0.05)
                second = expert.http_get(f"{base}/ok", policy=policy, pool=pool, retries=0)
                assert first.status == 200
                assert second.status == 200
                assert second.error is None
                assert second.connection_reused is False
                assert second.connection_id != first.connection_id
                assert pool.snapshot()["stale_retries"] == 1
                assert pool.snapshot()["connections_created"] == 2
                assert server.connection_count == 2
                assert [item["path"] for item in server.requests] == ["/stale", "/ok"]
            finally:
                pool.close_all()

    def test_threaded_concurrent_reuse_is_safe(self):
        with _serve(_static_route(delay=0.02)) as (server, base):
            pool = transport.PinnedConnectionPool(max_idle_per_key=8)
            policy = _policy()
            barrier = threading.Barrier(12)

            def fetch(index):
                barrier.wait(timeout=3)
                return expert.http_get(f"{base}/thread-{index}", policy=policy, pool=pool, retries=0)

            try:
                with ThreadPoolExecutor(max_workers=12) as executor:
                    results = list(executor.map(fetch, range(12)))
                assert [result.status for result in results] == [200] * 12
                assert all(result.error is None for result in results)
                stats = pool.snapshot()
                assert stats["requests"] == 12
                assert stats["connections_created"] + stats["connections_reused"] == 12
                assert stats["connections_created"] >= 1
                assert stats["in_use"] == 0
                assert stats["idle_connections"] <= 8
                assert server.max_active >= 2
                assert len(server.requests) == 12
            finally:
                pool.close_all()
            assert pool.snapshot()["idle_connections"] == 0

    def test_redirect_same_origin_preserves_auth_and_cross_origin_strips_it(self):
        def route_b(handler, path):
            record = handler.server.requests[-1]
            return 200, {"Content-Type": "text/html; charset=utf-8"}, _article_html("Landing", str(record["headers"]))

        with _serve(route_b) as (_server_b, base_b):
            b_url = f"{base_b}/landing"

            def route_a(handler, path):
                if path == "/same-redirect":
                    return 302, {"Location": "/echo"}, ""
                if path == "/cross-redirect":
                    return 302, {"Location": b_url}, ""
                if path == "/echo":
                    return 200, {"Content-Type": "text/html; charset=utf-8"}, "<html><body>same origin ok</body></html>"
                return 404, {}, "missing"

            with _serve(route_a) as (server_a, base_a):
                pool = transport.PinnedConnectionPool()
                policy = _policy()
                try:
                    headers = {
                        "Authorization": "Bearer local-test-secret", "Cookie": "session=local-test",
                        "X-Custom": "keep", "Accept": "text/html",
                    }
                    same = transport.direct_get(
                        f"{base_a}/same-redirect", policy.check_url(f"{base_a}/same-redirect", resolve=True),
                        policy=policy, pool=pool, request_headers=headers, timeout=2.0, max_bytes=65536, deadline=None,
                    )
                    assert same.status == 200
                    assert same.final_url == f"{base_a}/echo"
                    assert len(same.redirects) == 1
                    assert same.connection_reused is True
                    echo = next(item for item in server_a.requests if item["path"] == "/echo")
                    assert echo["headers"].get("authorization") == "Bearer local-test-secret"
                    assert echo["headers"].get("cookie") == "session=local-test"

                    cross = transport.direct_get(
                        f"{base_a}/cross-redirect", policy.check_url(f"{base_a}/cross-redirect", resolve=True),
                        policy=policy, pool=pool, request_headers=headers, timeout=2.0, max_bytes=65536, deadline=None,
                    )
                    assert cross.status == 200
                    assert cross.final_url == b_url
                    assert len(cross.redirects) == 1
                    assert cross.connection_id != same.connection_id
                    landing = next(item for item in _server_b.requests if item["path"] == "/landing")
                    assert "authorization" not in landing["headers"]
                    assert "cookie" not in landing["headers"]
                    assert landing["headers"].get("x-custom") == "keep"
                finally:
                    pool.close_all()

    def test_redirect_rejects_https_downgrade_and_private_metadata(self):
        class FakePool:
            def __init__(self, location):
                self.location = location
                self.calls = []

            def request_on_target(self, target, url, **kwargs):
                self.calls.append((target.scheme, url))
                return SimpleNamespace(
                    status=302, headers={"location": self.location}, raw_body=b"", too_big=False,
                    connection_reused=False, connection_id=1,
                )

        public_https = SimpleNamespace(
            scheme="https", host="example.com", port=443, pinned_ip="93.184.216.34", pinned_ips=("93.184.216.34",),
            egress_verified=True, via_proxy=False, synthetic_dns=False, proxy_policy="strict", allow_private=False,
        )
        downgrade_pool = FakePool("http://example.com/plain")
        with pytest.raises(transport.DirectSecurityError, match="HTTPS 降级"):
            transport.direct_get(
                "https://example.com/start", public_https, policy=_policy(allow_private=False),
                pool=downgrade_pool, request_headers={}, timeout=1.0, max_bytes=4096, deadline=None,
            )
        assert len(downgrade_pool.calls) == 1

        metadata_pool = FakePool("https://127.0.0.1/latest/meta-data")
        with pytest.raises(transport.DirectSecurityError, match="重定向目标被拒绝"):
            transport.direct_get(
                "https://example.com/start", public_https, policy=_policy(allow_private=False),
                pool=metadata_pool, request_headers={}, timeout=1.0, max_bytes=4096, deadline=None,
            )
        assert len(metadata_pool.calls) == 1

        file_pool = FakePool("file:///etc/passwd")
        with pytest.raises(transport.DirectSecurityError, match="非 http\\(s\\)"):
            transport.direct_get(
                "https://example.com/start", public_https, policy=_policy(allow_private=False),
                pool=file_pool, request_headers={}, timeout=1.0, max_bytes=4096, deadline=None,
            )
        assert len(file_pool.calls) == 1


class TestAdaptiveScheduler:
    def test_global_concurrency_four_and_single_request_per_host(self, tmp_path):
        servers = []
        with contextlib.ExitStack() as stack:
            for index in range(4):
                server, base = stack.enter_context(_serve(_static_route(delay=0.16, body=_article_html(f"Site {index}", f"独立站点{index}内容"))))
                servers.append((server, base))
            with brain.SiteBrain(db_path=tmp_path / "brain.sqlite3") as active_brain:
                report = _crawl([base + "/" for _server, base in servers], tmp_path, active_brain, workers=4, max_per_host=1)
            conc = report["concurrency"]
            assert conc["global_max_observed"] == 4
            assert conc["workers"] == 4 and conc["max_per_host"] == 1
            assert report["stats"]["pages_fetched"] == 4
            assert all(server.max_active == 1 for server, _base in servers)
            assert all(value == 1 for value in conc["per_host_max_observed"].values())
            assert report["elapsed_s"] < 0.6
            transport_snapshot = report["transport"]
            assert transport_snapshot["requests"] == 4
            assert transport_snapshot["connections_created"] == 4

    def test_host_b_cooldown_does_not_block_other_hosts(self, tmp_path):
        delay = 0.02
        with _serve(_static_route(delay=delay)) as (_server_b, base_b), _serve(_static_route(delay=delay)) as (_server_c, base_c), _serve(_static_route()) as (server_a, base_a):
            with brain.SiteBrain(db_path=tmp_path / "brain.sqlite3") as active_brain:
                host_a = brain.host_key_from_url(base_a + "/")
                opened = active_brain.observe(
                    host_a, brain.HostObservation(status=429, elapsed_s=0.1, retry_after_s=5.0),
                )
                assert opened.state == brain.OPEN
                started = time.monotonic()
                report = _crawl(
                    [base_a + "/blocked", base_b + "/good", base_c + "/good"], tmp_path, active_brain,
                    max_duration_s=0.25, workers=4, max_per_host=1,
                )
                elapsed = time.monotonic() - started
                profile = active_brain.host_profile(host_a)
            assert server_a.requests == []
            assert sorted(urlsplit(page["url"]).netloc for page in report["pages"]) == sorted(
                [urlsplit(base_b).netloc, urlsplit(base_c).netloc]
            )
            assert report["stats"]["useful_pages"] == 2
            assert report["stats"]["queue_remaining"] == 1
            assert report["stats"]["frontier_limits_hit"] == 1
            assert elapsed < 1.2
            assert profile is not None and profile.state == brain.OPEN

    def test_stopped_host_drops_remaining_queue(self, tmp_path):
        clock = [1000.0]
        with _serve(lambda _h, _p: (200, {}, _low_html("Blocked"))) as (server_a, base_a), _serve(_static_route()) as (_server_b, base_b):
            db_path = tmp_path / "brain.sqlite3"
            with brain.SiteBrain(db_path=db_path, clock=lambda: clock[0], max_consecutive_opens=1) as pre:
                host_a = brain.host_key_from_url(base_a + "/")
                pre.observe(host_a, brain.HostObservation(status=429, elapsed_s=0.1, retry_after_s=0.2))
                clock[0] += 10.0
                probe = pre.before_request(host_a)
                assert probe.allowed and probe.is_probe
                result = pre.observe(host_a, brain.HostObservation(status=429, elapsed_s=0.1))
                assert result.state == brain.STOPPED_FOR_SAFETY
            with brain.SiteBrain(db_path=db_path, clock=lambda: clock[0], max_consecutive_opens=1) as active_brain:
                report = _crawl(
                    [base_a + "/one", base_a + "/two", base_a + "/three", base_b + "/ok"],
                    tmp_path, active_brain, max_pages=4, max_depth=0,
                )
                status_snapshot = active_brain.status()
            assert server_a.requests == []
            assert report["stats"]["stopped_skipped"] == 3
            assert report["stats"]["pages_fetched"] == 1
            assert [urlsplit(page["url"]).path for page in report["pages"]] == ["/ok"]
            assert report["stats"]["queue_remaining"] == 0
            stopped_rows = [row for row in status_snapshot["hosts"] if row["host"] == host_a]
            assert len(stopped_rows) == 1 and stopped_rows[0]["state"] == brain.STOPPED_FOR_SAFETY

    def test_memory_pressure_periodically_shrinks_running_concurrency(self, tmp_path):
        samples = [0]

        def sampler():
            samples[0] += 1
            return 100 if samples[0] == 1 else 5000

        def route(handler, path):
            time.sleep(0.14)
            return 200, {"Content-Type": "text/html; charset=utf-8"}, _article_html(f"Page {path}", f"分页{path}数据")

        with _serve(route) as (server, base):
            server.tail_after = 4
            with brain.SiteBrain(
                db_path=tmp_path / "brain.sqlite3", max_concurrency=4, min_concurrency=1,
                soft_memory_bytes=1000, memory_sampler=sampler, memory_sample_interval_s=0.0,
                memory_recovery_samples=3,
            ) as active_brain:
                urls = [f"{base}/p{index}" for index in range(8)]
                report = _crawl(
                    urls, tmp_path, active_brain, max_pages=8, max_depth=0,
                    workers=4, max_per_host=4,
                )
                conc_snapshot = active_brain.concurrency_snapshot()
                decisions = active_brain.decisions()
            assert report["stats"]["pages_fetched"] == 8
            assert conc_snapshot["max_concurrency"] == 4
            assert conc_snapshot["current_concurrency"] == 1
            assert conc_snapshot["memory_pressure"] is True
            assert conc_snapshot["last_rss_bytes"] == 5000
            assert any(entry["kind"] == "memory_pressure" and "全局并发" in entry["reason"] for entry in decisions)
            assert report["concurrency"]["global_max_observed"] >= 2
            assert server.max_active >= 2
            # After the first four requests, the shrunk limit allows only one request at a time.
            assert server.tail_max_active == 1

    def test_cooldown_survives_brain_restart(self, tmp_path):
        db_path = tmp_path / "brain.sqlite3"
        host = "example.test:8443"
        with brain.SiteBrain(db_path=db_path, clock=lambda: 2000.0, rng=__import__("random").Random(3)) as first:
            opened = first.observe(host, brain.HostObservation(status=429, elapsed_s=0.2, retry_after_s=6.0))
            assert opened.state == brain.OPEN
            cooldown_until = opened.cooldown_until_ts
        with brain.SiteBrain(db_path=db_path, clock=lambda: 2001.0, rng=__import__("random").Random(4)) as second:
            profile = second.host_profile(host)
            assert profile is not None and profile.state == brain.OPEN
            assert profile.cooldown_until_ts == cooldown_until
            blocked = second.before_request(host)
            assert not blocked.allowed
            assert blocked.state == brain.OPEN
            assert blocked.wait_s > 0.0


    def test_brain_reads_hold_store_lock_through_cursor_fetch(self, tmp_path, monkeypatch):
        """Regression: SiteBrainStore reads must hold the store lock across execute + fetch + Row conversion.

        Calls go straight to ``store.get_host`` to bypass ``SiteBrain._lock``; if the
        store read lock is removed, the two concurrent readers overlap and the
        maximum active counters below rise above one.
        """
        with brain.SiteBrain(db_path=tmp_path / "brain.sqlite3") as active_brain:
            host = "example.test:8443"
            active_brain.before_request(host)
            original_execute = active_brain.store._execute
            original_host_from_row = brain._host_from_row
            entered = threading.Event()
            counter_lock = threading.Lock()
            active_fetches = 0
            max_active_fetches = 0
            active_rows = 0
            max_active_rows = 0

            class SlowCursor:
                def __init__(self, cursor):
                    self._cursor = cursor

                def fetchone(self):
                    nonlocal active_fetches, max_active_fetches
                    with counter_lock:
                        active_fetches += 1
                        max_active_fetches = max(max_active_fetches, active_fetches)
                    entered.set()
                    try:
                        time.sleep(0.08)
                        return self._cursor.fetchone()
                    finally:
                        with counter_lock:
                            active_fetches -= 1

                def __getattr__(self, name):
                    return getattr(self._cursor, name)

            def slow_execute(sql, params=()):
                cursor = original_execute(sql, params)
                if sql.lstrip().startswith("SELECT") and "host_profiles" in sql:
                    return SlowCursor(cursor)
                return cursor

            def slow_host_from_row(row):
                nonlocal active_rows, max_active_rows
                with counter_lock:
                    active_rows += 1
                    max_active_rows = max(max_active_rows, active_rows)
                try:
                    time.sleep(0.05)
                    return original_host_from_row(row)
                finally:
                    with counter_lock:
                        active_rows -= 1

            monkeypatch.setattr(active_brain.store, "_execute", slow_execute)
            monkeypatch.setattr(brain, "_host_from_row", slow_host_from_row)
            with ThreadPoolExecutor(max_workers=2) as pool:
                first = pool.submit(active_brain.store.get_host, host)
                assert entered.wait(1.0)
                second = pool.submit(active_brain.store.get_host, host)
                first_profile = first.result(timeout=2)
                second_profile = second.result(timeout=2)
            assert max_active_fetches == 1
            assert max_active_rows == 1
            for profile in (first_profile, second_profile):
                assert profile is not None
                assert profile.host == host
                assert profile.floor_delay_s == 0.0
                assert profile.next_allowed_ts >= 0.0


class TestFrontierAndPruning:
    def test_two_tier_frontier_prioritizes_new_template_before_repeated_low_tier(self):
        frontier = spider.TwoTierFrontier()
        first = spider.signals.url_skeleton("https://example.com/blog/1/first-post")
        other = spider.signals.url_skeleton("https://example.com/products/42")
        frontier.push("https://example.com/blog/1/first-post", 0, "example.com", first)
        frontier.push("https://example.com/blog/2/second-post", 0, "example.com", first)
        frontier.push("https://example.com/products/42", 0, "example.com", other)
        assert frontier.head_priority("example.com") == (0, 1)
        popped_first = frontier.pop_host("example.com")
        assert popped_first["url"].endswith("/blog/1/first-post")
        assert frontier.head_priority("example.com") == (0, 3)
        popped_new = frontier.pop_host("example.com")
        assert popped_new["url"].endswith("/products/42")
        assert frontier.head_priority("example.com") == (1, 2)
        popped_repeat = frontier.pop_host("example.com")
        assert popped_repeat["url"].endswith("/blog/2/second-post")
        assert frontier.drop_host("example.com") == 0
        frontier.push("https://example.com/x", 0, "example.com", "/x")
        frontier.push("https://example.com/y", 0, "example.com", "/y")
        assert frontier.drop_host("example.com") == 2
        assert len(frontier) == 0

    def test_low_content_template_pruned_after_five_and_queued_tasks_skipped(self, tmp_path):
        items = [f"/item/{index}" for index in range(1, 9)]

        def route(handler, path):
            if path == "/":
                return 200, {"Content-Type": "text/html; charset=utf-8"}, _article_html(
                    "索引", "根页面包含完整说明与导航链接，综述庭院观察方法。", links=items,
                )
            return 200, {"Content-Type": "text/html; charset=utf-8"}, _low_html(f"Empty {path}")

        with _serve(route) as (server, base):
            with brain.SiteBrain(db_path=tmp_path / "brain.sqlite3") as active_brain:
                report = _crawl(
                    [base + "/"], tmp_path, active_brain, max_pages=10, max_depth=1,
                    workers=4, max_per_host=1, delay=0.05,
                )
                decisions = active_brain.decisions()
                profile = next(
                    (row for row in active_brain.status()["paths"] if row["skeleton"].endswith(":/item/{num}")),
                    None,
                )
                pruned_six = active_brain.is_pruned(brain.host_key_from_url(base + "/"), base + "/item/6")
            requested = [item["path"] for item in server.requests]
            assert requested == ["/"] + items[:5]
            assert report["stats"]["pages_fetched"] == 6
            assert report["stats"]["pruned_skipped"] == 3
            assert report["stats"]["queue_remaining"] == 0
            prune_events = [entry for entry in decisions if entry["kind"] == "prune"]
            assert len(prune_events) == 1
            assert prune_events[0]["details"]["low_value_streak"] == 5
            assert "LOW_CONTENT" in prune_events[0]["reason"]
            assert profile is not None
            assert profile["prune_flag"] is True
            assert profile["low_value_streak"] == 5
            assert pruned_six is True

    def test_simhash_near_duplicate_template_pruned_after_five(self, tmp_path):
        copies = [f"/copy/{index}" for index in range(1, 9)]
        duplicate_article = _article_html(
            "同一篇文章", "完全相同的高质量文章正文，用于检验 SimHash 近重复模板剪枝。", repeats=24,
        )

        def route(handler, path):
            if path == "/":
                return 200, {"Content-Type": "text/html; charset=utf-8"}, _article_html(
                    "索引", "根页面提供独立的长篇说明，刻意使用完全不同的词汇和内容结构。", links=copies,
                )
            return 200, {"Content-Type": "text/html; charset=utf-8"}, duplicate_article

        with _serve(route) as (server, base):
            with brain.SiteBrain(db_path=tmp_path / "brain.sqlite3") as active_brain:
                report = _crawl(
                    [base + "/"], tmp_path, active_brain, max_pages=10, max_depth=1,
                    workers=4, max_per_host=1, delay=0.05,
                )
                decisions = active_brain.decisions()
            requested = [item["path"] for item in server.requests]
            assert requested[0] == "/"
            copy_requests = requested[1:]
            assert 5 <= len(copy_requests) <= 6
            assert copy_requests == copies[:len(copy_requests)]
            assert report["stats"]["pruned_skipped"] == 8 - len(copy_requests)
            assert report["stats"]["queue_remaining"] == 0
            assert any(page.get("near_duplicate_of") for page in report["pages"] if page["url"].endswith(tuple(copies)))
            prune_events = [entry for entry in decisions if entry["kind"] == "prune"]
            assert len(prune_events) == 1
            assert prune_events[0]["details"]["low_value_streak"] == 5
            assert prune_events[0]["details"]["near_dupes"] >= 5
            assert "SimHash" in prune_events[0]["reason"]


class TestCliAndBrainIntegration:
    def test_crawl_report_json_markdown_and_brain_cli_status_reset(self, tmp_path, capsys):
        with _serve(_static_route(body=_article_html("审计页", "站点大脑审计报告验证内容"))) as (_server, base):
            db_path = tmp_path / "cli-brain.sqlite3"
            outdir = tmp_path / "cli-crawl"
            rc = omnicrawl.main([
                "crawl", base + "/", "-o", str(outdir), "--ignore-robots", "--render", "off",
                "--max-pages", "1", "--max-depth", "0", "--delay", "0", "--timeout", "3",
                "--retries", "0", "--allow-private", "--workers", "4", "--max-per-host", "1",
                "--brain-db", str(db_path),
            ])
            assert rc == 0
            report = json.loads((outdir / "report.json").read_text(encoding="utf-8"))
            markdown = (outdir / "report.md").read_text(encoding="utf-8")
            assert report["brain"]["enabled"] is True
            assert report["brain"]["status"]["db_path"] == str(db_path)
            assert report["audit"]["decision_count"] == len(report["audit"]["decision_log"])
            assert report["site_state"] in (brain.HEALTHY, brain.CAUTIOUS)
            assert report["config"]["workers"] == 4
            assert report["stats"]["pruned_skipped"] == 0
            assert report["transport"]["enabled"] is True
            assert report["transport"]["requests"] == 1
            assert "站点大脑与调度审计" in markdown
            capsys.readouterr()

            assert omnicrawl.main(["brain", "status", "--db", str(db_path), "--json"]) == 0
            status_payload = json.loads(capsys.readouterr().out)
            assert status_payload["schema_version"] == 1
            assert len(status_payload["hosts"]) == 1
            host = status_payload["hosts"][0]["host"]
            assert status_payload["hosts"][0]["etag_supported"] is False

            assert omnicrawl.main(["brain", "status", "--db", str(db_path)]) == 0
            human = capsys.readouterr().out
            assert "OmniCrawl 站点大脑" in human and host in human

            assert omnicrawl.main(["brain", "reset", host, "--db", str(db_path)]) == 0
            assert "已重置主机" in capsys.readouterr().out
            assert omnicrawl.main(["brain", "status", "--db", str(db_path), "--json"]) == 0
            assert json.loads(capsys.readouterr().out)["hosts"] == []

            assert omnicrawl.main(["brain", "reset", "--db", str(db_path), "--json"]) == 0
            reset_payload = json.loads(capsys.readouterr().out)
            assert reset_payload["ok"] is True and reset_payload["removed"] == 0

    def test_read_uses_brain_and_reuses_keepalive_connection(self, tmp_path, capsys):
        html = _article_html("读取集成", "读取接口接入站点大脑，并复用已验证直连连接。")
        with _serve(_static_route(body=html)) as (server, base):
            db_path = tmp_path / "read-brain.sqlite3"
            reports = []
            for index in range(2):
                outdir = tmp_path / f"read-{index}"
                rc = omnicrawl.main([
                    "read", base + "/article", "-o", str(outdir), "--render", "off", "--no-cache",
                    "--allow-private", "--timeout", "3", "--retries", "0", "--brain-db", str(db_path),
                ])
                assert rc == 0
                report = json.loads((outdir / "report.json").read_text(encoding="utf-8"))
                reports.append(report)
                capsys.readouterr()
            assert all(report["ok"] and report["useful"] for report in reports)
            assert reports[0]["http_attempts"][0]["connection_reused"] is False
            assert reports[1]["http_attempts"][0]["connection_reused"] is True
            assert len(server.requests) == 2
            assert len({item["conn_id"] for item in server.requests}) == 1
            assert reports[1]["brain"]["enabled"] is True
            assert reports[1]["site_state"] in (brain.HEALTHY, brain.CAUTIOUS)
            host_rows = reports[1]["brain"]["status"]["hosts"]
            assert len(host_rows) == 1 and host_rows[0]["host"] == brain.host_key_from_url(base + "/article")
            paths = reports[1]["brain"]["status"]["paths"]
            assert len(paths) == 1
            assert paths[0]["requests"] == 2
            assert paths[0]["useful_pages"] == 2
            assert "audit" in reports[1]

        with brain.SiteBrain(db_path=db_path) as persisted:
            host = brain.host_key_from_url(base + "/article")
            profile = persisted.host_profile(host)
            assert profile is not None and profile.rtt_count == 2
            saved_paths = persisted.status(host=host)["paths"]
            assert len(saved_paths) == 1 and saved_paths[0]["requests"] == 2

    def test_fetch_records_brain_and_preopen_blocks_engine_start(self, tmp_path, monkeypatch, capsys):
        calls = []

        def fake_engine(engine, url, outdir, index, selector=None, wait_selector=None, **kwargs):
            calls.append(engine)
            attempts_dir = Path(outdir) / "attempts"
            attempts_dir.mkdir(parents=True, exist_ok=True)
            md_path = attempts_dir / f"{index}-{engine}.md"
            text = "抓取引擎返回的正文内容。" * 30
            md_path.write_text(text, encoding="utf-8")
            return {
                "engine": "scrapling-fast", "ok": True, "useful": True, "blocked": False,
                "chars": omnicrawl.meaningful_chars(text), "bytes": len(text.encode("utf-8")),
                "elapsed_s": 0.05, "returncode": 0, "timed_out": False, "reason": "ok",
                "markdown": str(md_path), "log": str(md_path.with_suffix(".log")),
                "retries_used": 0, "retry_history": [],
            }

        monkeypatch.setattr(omnicrawl, "run_engine", fake_engine)
        db_path = tmp_path / "fetch-brain.sqlite3"
        url = "https://localhost/fetch-integration"
        args = types.SimpleNamespace(
            engine="fast", url=url, out=str(tmp_path / "fetch-out"), selector=None, wait_selector=None,
            retries=0, use_memory=False, respect_robots=False, allow_private=True,
            brain_db=str(db_path), resource_profile="normal",
        )
        with contextlib.redirect_stdout(io.StringIO()):
            rc = omnicrawl.run_single(args)
        assert rc == 0
        report = json.loads((Path(args.out) / "report.json").read_text(encoding="utf-8"))
        assert report["ok"] and report["useful"]
        assert report["brain"]["enabled"] is True
        assert report["site_state"] in (brain.HEALTHY, brain.CAUTIOUS)
        paths = report["brain"]["status"]["paths"]
        assert len(paths) == 1 and paths[0]["requests"] == 1 and paths[0]["useful_pages"] == 1
        assert calls == ["fast"]

        # Simulate a host that entered cooldown after a 429, then ensure fetch does not launch an engine.
        with brain.SiteBrain(db_path=db_path) as pre:
            host = brain.host_key_from_url(url)
            result = pre.observe(host, brain.HostObservation(status=429, elapsed_s=0.2, retry_after_s=30.0))
            assert result.state == brain.OPEN
        calls.clear()
        args.out = str(tmp_path / "fetch-blocked-out")
        with contextlib.redirect_stdout(io.StringIO()):
            rc = omnicrawl.run_single(args)
        assert rc == 2
        assert calls == []
        blocked_report = json.loads((Path(args.out) / "report.json").read_text(encoding="utf-8"))
        assert blocked_report["ok"] is False
        assert blocked_report["site_state"] == brain.OPEN
        assert blocked_report["attempts"][0]["blocked_by_brain"] is True
        assert any(entry["kind"] == "state_change" and entry["to_state"] == brain.OPEN for entry in blocked_report["audit"]["decision_log"])
        capsys.readouterr()
