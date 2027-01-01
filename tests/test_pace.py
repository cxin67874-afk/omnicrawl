"""Tests for pace presets, frequency controls and protection flags."""

from __future__ import annotations

import contextlib
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import pytest

import brain
import omnicrawl
import spider
import transport


def _page(title: str, links: tuple[str, ...] = ()) -> str:
    paragraph = "这是用于验证速度档位、频率旋钮与安全红线的正文内容，包含足够有效中文文字与标点。" * 20
    anchors = "".join(f'<a href="{link}">{link}</a>' for link in links)
    return (
        "<!doctype html><html lang='zh-CN'><head><meta charset='utf-8'>"
        f"<title>{title}</title></head><body><main><article><h1>{title}</h1>"
        f"<p>{paragraph}</p><p>{anchors}</p></article></main></body></html>"
    )


class _PaceServer(ThreadingHTTPServer):
    daemon_threads = True
    block_on_close = False

    def __init__(self, routes):
        super().__init__(("127.0.0.1", 0), _PaceHandler)
        self.routes = routes
        self.requests: list[tuple[str, float]] = []
        self.lock = threading.Lock()


class _PaceHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        return

    def do_GET(self):
        path = urlsplit(self.path).path
        with self.server.lock:
            self.server.requests.append((path, time.monotonic()))
        route = self.server.routes.get(path)
        if route is None:
            status, headers, body = 404, {"Content-Type": "text/plain; charset=utf-8"}, b"not found"
        else:
            status, headers, body = route
        if isinstance(body, str):
            body = body.encode("utf-8")
        try:
            self.send_response(status)
            for key, value in headers.items():
                self.send_header(key, str(value))
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            self.wfile.flush()
        except OSError:
            pass


@contextlib.contextmanager
def _serve(routes):
    server = _PaceServer(routes)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    try:
        yield server, f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


class _FixedRng:
    def __init__(self, value: float):
        self.value = value
        self.calls = 0
        self.last_range: tuple[float, float] | None = None

    def uniform(self, low: float, high: float) -> float:
        self.calls += 1
        self.last_range = (low, high)
        return self.value


@pytest.fixture(autouse=True)
def _clean_default_pool():
    transport.reset_default_pool()
    yield
    transport.reset_default_pool()


def _brain(tmp_path, name: str = "brain.sqlite3", **kwargs):
    clock = [1000.0]

    def now() -> float:
        return clock[0]

    return brain.SiteBrain(db_path=tmp_path / name, clock=now, **kwargs), clock


def _crawl_cli(url: str, outdir, db_path, *extra: str) -> list[str]:
    return [
        "crawl", url, "-o", str(outdir), "--render", "off", "--timeout", "3",
        "--retries", "0", "--allow-private", "--brain-db", str(db_path), *extra,
    ]


def test_resolve_pace_presets():
    polite = spider.resolve_pace()
    assert polite["pace"] == "polite"
    assert polite["workers"] == 4
    assert polite["max_per_host"] == 1
    assert polite["delay_s"] == pytest.approx(0.25)
    assert polite["rps"] == pytest.approx(4.0)
    assert polite["jitter"] is True
    assert polite["adaptive"] is True
    assert polite["circuit_breaker"] is True
    assert polite["risk_notice"] == ""

    balanced = spider.resolve_pace("balanced")
    assert balanced["pace"] == "balanced"
    assert balanced["workers"] == 6
    assert balanced["max_per_host"] == 2
    assert balanced["delay_s"] == pytest.approx(0.10)
    assert balanced["rps"] == pytest.approx(10.0)
    assert balanced["jitter"] is True
    assert balanced["adaptive"] is True
    assert balanced["circuit_breaker"] is True
    assert balanced["risk_notice"] == ""

    fast = spider.resolve_pace("fast")
    assert fast["pace"] == "fast"
    assert fast["workers"] == 12
    assert fast["max_per_host"] == 4
    assert fast["delay_s"] == 0.0
    assert fast["rps"] is None
    assert fast["jitter"] is False
    assert fast["adaptive"] is True
    assert fast["circuit_breaker"] is True
    assert "风险由用户自行承担" in fast["risk_notice"]
    assert "SSRF" in fast["risk_notice"]


def test_resolve_pace_explicit_overrides_win():
    resolved = spider.resolve_pace(
        "fast", workers=2, max_per_host=3, delay=0.5, rps=None,
        jitter=True, adaptive=False, circuit_breaker=False,
    )
    assert resolved["pace"] == "fast"
    assert resolved["workers"] == 2
    assert resolved["max_per_host"] == 3
    assert resolved["delay_s"] == pytest.approx(0.5)
    assert resolved["rps"] == pytest.approx(2.0)
    assert resolved["jitter"] is True
    assert resolved["adaptive"] is False
    assert resolved["circuit_breaker"] is False
    assert "--no-adaptive" in resolved["risk_notice"]
    assert "--no-circuit-breaker" in resolved["risk_notice"]
    assert "风险由用户自行承担" in resolved["risk_notice"]


def test_resolve_pace_rps_conversion_and_mutual_exclusion():
    resolved = spider.resolve_pace("polite", rps=5)
    assert resolved["rps"] == pytest.approx(5.0)
    assert resolved["delay_s"] == pytest.approx(0.2)
    assert resolved["workers"] == 4
    assert resolved["risk_notice"] == ""

    no_jitter = spider.resolve_pace("polite", jitter=False)
    assert no_jitter["jitter"] is False
    assert no_jitter["risk_notice"] == ""

    with pytest.raises(ValueError, match=r"--rps.*--delay"):
        spider.resolve_pace(delay=0.1, rps=5)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"rps": 0},
        {"rps": -1},
        {"rps": float("nan")},
        {"rps": float("inf")},
        {"rps": 1e-9},
        {"rps": True},
        {"delay": -0.1},
        {"delay": float("nan")},
        {"delay": float("inf")},
        {"delay": 3601.0},
        {"delay": True},
        {"workers": 0},
        {"workers": 1.5},
        {"workers": True},
        {"max_per_host": 0},
        {"max_per_host": 2.5},
        {"max_per_host": True},
    ],
)
def test_resolve_pace_rejects_invalid_values(kwargs):
    with pytest.raises(ValueError):
        spider.resolve_pace(**kwargs)


def test_resolve_pace_rejects_unknown_preset():
    with pytest.raises(ValueError, match="pace"):
        spider.resolve_pace("turbo")


def test_cli_crawl_parser_uses_optional_none_defaults():
    parser = omnicrawl.build_parser()
    args = parser.parse_args(["crawl", "https://example.com/"])
    assert args.pace == "polite"
    assert args.workers is None
    assert args.max_per_host is None
    assert args.delay is None
    assert args.rps is None
    assert args.no_jitter is False
    assert args.no_circuit_breaker is False


def test_cli_rejects_rps_with_delay(capsys):
    with pytest.raises(SystemExit) as exc:
        omnicrawl.main(["crawl", "https://example.com/", "--rps", "5", "--delay", "0.1"])
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert "--rps" in err and "--delay" in err and "二选一" in err


@pytest.mark.parametrize(
    "extra",
    [
        ["--pace", "turbo"],
        ["--rps", "0"],
        ["--rps", "-2"],
        ["--rps", "nan"],
        ["--rps", "inf"],
        ["--rps", "0.0001"],
        ["--delay", "-0.1"],
        ["--delay", "nan"],
        ["--delay", "inf"],
        ["--delay", "3601"],
        ["--workers", "0"],
        ["--workers", "65"],
        ["--max-per-host", "0"],
        ["--max-per-host", "65"],
    ],
)
def test_cli_rejects_invalid_pace_values(extra, capsys):
    with pytest.raises(SystemExit) as exc:
        omnicrawl.main(["crawl", "https://example.com/", "--render", "off", *extra])
    assert exc.value.code == 2
    capsys.readouterr()


def test_cli_fast_pace_still_enforces_ssrf_blocking(capsys):
    url = "http://127.0.0.1:9/secret"
    with pytest.raises(SystemExit) as exc:
        omnicrawl.main(["crawl", url, "--pace", "fast", "--render", "off"])
    assert exc.value.code == 2
    assert "URL 无效" in capsys.readouterr().err
    with pytest.raises(ValueError, match="URL 无效"):
        spider.crawl([url], pace="fast", render_mode="off", logger=None)


def test_sitebrain_jitter_flag_controls_randomization(tmp_path):
    rng_off = _FixedRng(1.35)
    off, _ = _brain(tmp_path, "jitter-off.sqlite3", jitter=False, rng=rng_off)
    with off:
        result = off.observe("site.test", brain.HostObservation(status=503, elapsed_s=0.1, base_delay_s=0.25))
        assert result.safe_delay_s == pytest.approx(0.5)
        assert result.scheduled_interval_s == pytest.approx(0.5)
        decision = off.before_request("site.test", base_delay_s=0.25)
        assert decision.delay_s == pytest.approx(0.5)
        assert rng_off.calls == 0
        assert off.status()["jitter"] is False

    rng_on = _FixedRng(1.35)
    on, _ = _brain(tmp_path, "jitter-on.sqlite3", jitter=True, rng=rng_on)
    with on:
        result = on.observe("site.test", brain.HostObservation(status=503, elapsed_s=0.1, base_delay_s=0.25))
        assert result.safe_delay_s == pytest.approx(0.5)
        assert result.scheduled_interval_s == pytest.approx(0.675)
        decision = on.before_request("site.test", base_delay_s=0.25)
        assert decision.delay_s == pytest.approx(0.675)
        assert rng_on.calls >= 1
        assert rng_on.last_range == (0.75, 1.35)
        assert on.status()["jitter"] is True


def test_no_adaptive_disables_slowdown_but_keeps_breaker(tmp_path):
    instance, clock = _brain(tmp_path, jitter=False, adaptive=False, circuit_breaker=True)
    with instance:
        soft = instance.observe(
            "site.test", brain.HostObservation(status=503, elapsed_s=0.1, base_delay_s=0.25),
        )
        assert soft.action == "healthy"
        assert soft.state == brain.HEALTHY
        assert soft.safe_delay_s == pytest.approx(0.25)
        clock[0] = 1001.0
        hard = instance.observe(
            "site.test",
            brain.HostObservation(status=429, elapsed_s=0.1, base_delay_s=0.25, retry_after_s=2.0),
        )
        assert hard.state == brain.OPEN
        assert instance.next_ready_in("site.test", now=1001.0) > 1.0
        assert instance.status()["adaptive"] is False
        assert instance.status()["circuit_breaker"] is True


def test_no_circuit_breaker_softens_hard_429_and_ignores_persisted_open(tmp_path):
    db_path = tmp_path / "breaker.sqlite3"
    first_clock = [1000.0]
    with brain.SiteBrain(db_path=db_path, clock=lambda: first_clock[0], jitter=False) as first:
        opened = first.observe(
            "site.test",
            brain.HostObservation(status=429, elapsed_s=0.1, base_delay_s=0.25, retry_after_s=60.0),
        )
        assert opened.state == brain.OPEN

    second_clock = [1001.0]
    with brain.SiteBrain(
        db_path=db_path, clock=lambda: second_clock[0], jitter=False, circuit_breaker=False,
    ) as second:
        assert second.status()["circuit_breaker"] is False
        assert second.next_ready_in("site.test", now=1001.0) == 0.0
        decision = second.before_request("site.test", base_delay_s=0.25, now=1001.0)
        assert decision.allowed is True
        assert decision.state == brain.HEALTHY
        assert decision.wait_s == 0.0
        assert second.status()["hosts"][0]["state"] == brain.HEALTHY
        second_clock[0] = 1002.0
        observed = second.observe(
            "site.test",
            brain.HostObservation(status=429, elapsed_s=0.1, base_delay_s=0.25, retry_after_s=60.0),
        )
        assert observed.state == brain.CAUTIOUS
        assert observed.action == "cautious"
        assert observed.safe_delay_s > 0.25
        assert "熔断器已禁用" in observed.reason


def test_adaptive_and_breaker_both_disabled_keeps_base_rhythm(tmp_path):
    instance, _ = _brain(tmp_path, jitter=False, adaptive=False, circuit_breaker=False)
    with instance:
        result = instance.observe(
            "site.test",
            brain.HostObservation(status=429, elapsed_s=0.1, base_delay_s=0.25, retry_after_s=60.0),
        )
        assert result.action == "healthy"
        assert result.state == brain.HEALTHY
        assert result.safe_delay_s == pytest.approx(0.25)
        decision = instance.before_request("site.test", base_delay_s=0.25, now=1000.0)
        assert decision.allowed is True
        assert decision.state == brain.HEALTHY
        assert decision.safe_delay_s == pytest.approx(0.25)
        payload = instance.status()
        assert payload["adaptive"] is False
        assert payload["circuit_breaker"] is False


def test_cli_fast_pace_keeps_robots_and_crawl_delay_and_audits_risk(tmp_path, capsys):
    robots = "User-agent: *\nCrawl-delay: 0.35\nDisallow: /private\n"
    routes = {
        "/robots.txt": (200, {"Content-Type": "text/plain; charset=utf-8"}, robots),
        "/": (
            200,
            {"Content-Type": "text/html; charset=utf-8"},
            _page("高速档首页", ("/ok", "/private/secret")),
        ),
        "/ok": (200, {"Content-Type": "text/html; charset=utf-8"}, _page("正常页面")),
        "/private/secret": (200, {"Content-Type": "text/html; charset=utf-8"}, _page("不应抓取")),
    }
    with _serve(routes) as (server, base):
        outdir = tmp_path / "fast-out"
        rc = omnicrawl.main(_crawl_cli(
            base + "/", outdir, tmp_path / "fast.sqlite3",
            "--pace", "fast", "--no-cache", "--max-pages", "4", "--max-depth", "1",
        ))
        assert rc == 0
        report = json.loads((outdir / "report.json").read_text(encoding="utf-8"))
        markdown = (outdir / "report.md").read_text(encoding="utf-8")
        stdout = capsys.readouterr().out

        expected = {
            "pace": "fast", "workers": 12, "max_per_host": 4, "delay_s": 0.0, "rps": None,
            "jitter": False, "adaptive": True, "circuit_breaker": True,
        }
        for key, value in expected.items():
            assert report["config"][key] == value
            assert report["pace"][key] == value
        notice = report["risk_notice"]
        assert notice
        assert notice == report["config"]["risk_notice"] == report["pace"]["risk_notice"]
        assert "风险由用户自行承担" in notice
        assert "SSRF" in notice and "robots.txt" in notice and "fast" in notice
        assert report["brain"]["enabled"] is True
        assert report["brain"]["status"]["jitter"] is False
        assert report["brain"]["status"]["adaptive"] is True
        assert report["brain"]["status"]["circuit_breaker"] is True

        assert "档位 fast" in stdout
        assert notice in stdout
        assert "## 速度档位与频率" in markdown
        for key in ("pace", "workers", "max_per_host", "delay_s", "rps", "jitter", "adaptive", "circuit_breaker"):
            assert f"- {key}:" in markdown
        assert f"- risk_notice: {notice}" in markdown

        paths = [path for path, _ts in server.requests]
        assert "/" in paths and "/ok" in paths
        assert "/private/secret" not in paths
        assert report["skipped"]["robots"] >= 1
        page_times = [ts for path, ts in server.requests if path in ("/", "/ok")]
        assert len(page_times) == 2
        assert page_times[1] - page_times[0] >= 0.28


def test_cli_explicit_overrides_and_rps_are_recorded(tmp_path, capsys):
    routes = {"/": (200, {"Content-Type": "text/html; charset=utf-8"}, _page("单页"))}
    with _serve(routes) as (_server, base):
        outdir = tmp_path / "override-out"
        rc = omnicrawl.main(_crawl_cli(
            base + "/", outdir, tmp_path / "override.sqlite3",
            "--pace", "fast", "--ignore-robots", "--no-cache", "--max-pages", "1", "--max-depth", "0",
            "--workers", "2", "--max-per-host", "3", "--delay", "0.2",
            "--no-jitter", "--no-adaptive", "--no-circuit-breaker",
        ))
        assert rc == 0
        report = json.loads((outdir / "report.json").read_text(encoding="utf-8"))
        markdown = (outdir / "report.md").read_text(encoding="utf-8")
        stdout = capsys.readouterr().out
        expected = {
            "pace": "fast", "workers": 2, "max_per_host": 3,
            "delay_s": 0.2, "rps": 5.0, "jitter": False, "adaptive": False, "circuit_breaker": False,
        }
        for key, value in expected.items():
            assert report["config"][key] == pytest.approx(value) if isinstance(value, float) else report["config"][key] == value
            assert report["pace"][key] == pytest.approx(value) if isinstance(value, float) else report["pace"][key] == value
        notice = report["risk_notice"]
        assert "--no-adaptive" in notice and "--no-circuit-breaker" in notice
        assert "风险由用户自行承担" in notice
        assert notice in stdout
        assert f"- risk_notice: {notice}" in markdown
        assert report["brain"]["status"]["jitter"] is False
        assert report["brain"]["status"]["adaptive"] is False
        assert report["brain"]["status"]["circuit_breaker"] is False

        rps_out = tmp_path / "rps-out"
        rc = omnicrawl.main(_crawl_cli(
            base + "/", rps_out, tmp_path / "rps.sqlite3",
            "--pace", "balanced", "--rps", "5", "--ignore-robots", "--no-cache",
            "--max-pages", "1", "--max-depth", "0", "--workers", "3", "--max-per-host", "2",
        ))
        assert rc == 0
        rps_report = json.loads((rps_out / "report.json").read_text(encoding="utf-8"))
        rps_md = (rps_out / "report.md").read_text(encoding="utf-8")
        capsys.readouterr()
        assert rps_report["config"]["pace"] == "balanced"
        assert rps_report["config"]["workers"] == 3
        assert rps_report["config"]["max_per_host"] == 2
        assert rps_report["config"]["delay_s"] == pytest.approx(0.2)
        assert rps_report["config"]["rps"] == pytest.approx(5.0)
        assert rps_report["config"]["jitter"] is True
        assert rps_report["config"]["adaptive"] is True
        assert rps_report["config"]["circuit_breaker"] is True
        assert rps_report["risk_notice"] == ""
        assert "- risk_notice: 无" in rps_md


def test_cli_circuit_breaker_off_differs_from_default(tmp_path, capsys):
    routes = {
        "/": (200, {"Content-Type": "text/html; charset=utf-8"}, _page("入口", ("/fail",))),
        "/fail": (429, {"Content-Type": "text/plain; charset=utf-8", "Retry-After": "0.2"}, "slow down"),
    }
    with _serve(routes) as (server, base):
        on_out = tmp_path / "breaker-on-out"
        on_rc = omnicrawl.main(_crawl_cli(
            base + "/", on_out, tmp_path / "breaker-on.sqlite3",
            "--pace", "fast", "--ignore-robots", "--no-cache", "--max-pages", "2", "--max-depth", "1",
            "--workers", "1", "--max-per-host", "1", "--delay", "0", "--no-jitter",
        ))
        on_report = json.loads((on_out / "report.json").read_text(encoding="utf-8"))
        on_stdout = capsys.readouterr().out
        assert on_rc == 0
        assert on_report["config"]["circuit_breaker"] is True
        assert on_report["config"]["adaptive"] is True
        assert "OPEN" in on_report["site_states"].values()
        assert any("进入熔断冷却" in str(item.get("reason")) for item in on_report["brain"]["decisions"])
        assert "风险由用户自行承担" in on_stdout

        off_out = tmp_path / "breaker-off-out"
        off_rc = omnicrawl.main(_crawl_cli(
            base + "/", off_out, tmp_path / "breaker-off.sqlite3",
            "--pace", "fast", "--ignore-robots", "--no-cache", "--max-pages", "2", "--max-depth", "1",
            "--workers", "1", "--max-per-host", "1", "--delay", "0", "--no-jitter", "--no-circuit-breaker",
        ))
        off_report = json.loads((off_out / "report.json").read_text(encoding="utf-8"))
        off_stdout = capsys.readouterr().out
        assert off_rc == 0
        assert off_report["config"]["circuit_breaker"] is False
        assert off_report["config"]["adaptive"] is True
        assert "CAUTIOUS" in off_report["site_states"].values()
        assert "OPEN" not in off_report["site_states"].values()
        assert any("熔断器已禁用" in str(item.get("reason")) for item in off_report["brain"]["decisions"])
        assert "--no-circuit-breaker" in off_report["risk_notice"]
        assert "--no-circuit-breaker" in off_stdout
        on_paths = [path for path, _ts in server.requests]
        assert on_paths.count("/fail") == 2 and on_paths.count("/") == 2
