#!/usr/bin/env python3
"""Loopback-only benchmark for OmniCrawl's legacy sequential mode vs adaptive mode.

No public network is used: mock HTTP servers bind to 127.0.0.1 ephemeral ports.
Run from the repository root: .venv/bin/python benchmarks/bench_local.py
"""

from __future__ import annotations

import argparse
import json
import platform
import statistics
import sys
import tempfile
import threading
import time
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import brain
import cache
import security
import spider
import transport


class MockServer(ThreadingHTTPServer):
    daemon_threads = True
    block_on_close = False

    def __init__(self, host: str, latency_s: float, fail_429: bool = False):
        super().__init__(("127.0.0.1", 0), MockHandler)
        self.host_name = host
        self.latency_s = latency_s
        self.fail_429 = fail_429
        self.lock = threading.Lock()
        self.requests: list[str] = []
        self.connections = 0
        self.active = 0
        self.max_active = 0


class MockHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self) -> None:
        super().setup()
        with self.server.lock:
            self.server.connections += 1

    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def do_GET(self) -> None:
        srv: MockServer = self.server
        with srv.lock:
            srv.active += 1
            srv.max_active = max(srv.max_active, srv.active)
            srv.requests.append(self.path)
        try:
            time.sleep(srv.latency_s)
            if srv.fail_429:
                body = b"rate limited"
                headers = {"Content-Type": "text/plain; charset=utf-8", "Retry-After": "30"}
                status = 429
            else:
                slug = self.path.strip("/").replace("/", "-") or "root"
                marker = f"{srv.host_name}-{slug} 的本地模拟样本"
                paragraph = (
                    f"{marker}：本页记录庭院里不同季节的植物与光线变化，观察枝叶、土壤湿度、通风和日照，"
                    "并整理逐日笔记，方便读者比较长期趋势与日常养护经验。"
                )
                body = (
                    f"<html><head><title>{marker}</title></head><body><article><h1>{marker}</h1>"
                    + "".join(f"<p>{paragraph} 第 {index} 段。</p>" for index in range(1, 19))
                    + "</article></body></html>"
                ).encode("utf-8")
                headers = {"Content-Type": "text/html; charset=utf-8"}
                status = 200
            self.send_response(status)
            for key, value in headers.items():
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            self.wfile.flush()
        except OSError:
            pass
        finally:
            with srv.lock:
                srv.active -= 1


def _policy() -> security.URLSecurityPolicy:
    return security.URLSecurityPolicy(
        allow_private=True, use_env_proxy=False, proxy_policy="strict",
    )


def _start_servers(count: int, latency_s: float, fail_host: str | None = None):
    servers: dict[str, MockServer] = {}
    threads: list[threading.Thread] = []
    for index in range(count):
        name = chr(ord("a") + index)
        server = MockServer(name, latency_s, fail_429=(name == fail_host))
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        thread.start()
        servers[name] = server
        threads.append(thread)
    return servers, threads


def _stop_servers(servers: dict[str, MockServer], threads: list[threading.Thread]) -> None:
    for server in servers.values():
        server.shutdown()
        server.server_close()
    for thread in threads:
        thread.join(timeout=2)


def _base(server: MockServer) -> str:
    # Distinct loopback hostnames keep per-host throttling isolated between
    # mock sites; *.localhost resolves to loopback without external DNS.
    return f"http://{server.host_name}.localhost:{server.server_address[1]}"


def _run_crawl(
    seeds: list[str], *, before: bool, outdir: Path, brain_db: Path | None = None, workers: int,
    max_per_host: int, max_pages: int,
) -> dict[str, Any]:
    transport.reset_default_pool()
    try:
        return spider.crawl(
            seeds,
            outdir=outdir,
            max_pages=max_pages,
            max_depth=0,
            delay=0.0,
            timeout=3.0,
            retries=0,
            respect_robots=False,
            adaptive=not before,
            brain_db=brain_db,
            cache=cache.HttpCache(enabled=False),
            render_mode="off",
            renderer=None,
            logger=lambda _message: None,
            allow_private=True,
            policy=_policy(),
            max_duration_s=20.0,
            workers=1 if before else workers,
            max_per_host=1 if before else max_per_host,
            keepalive=not before,
        )
    finally:
        transport.reset_default_pool()


def _host_metrics(servers: dict[str, MockServer]) -> dict[str, dict[str, int | float]]:
    return {
        name: {
            "requests": len(server.requests),
            "tcp_connections_accepted": server.connections,
            "requests_per_tcp_connection": round(len(server.requests) / server.connections, 3) if server.connections else 0.0,
            "server_max_concurrent_requests": server.max_active,
        }
        for name, server in servers.items()
    }


def _summary(report: dict[str, Any], servers: dict[str, MockServer]) -> dict[str, Any]:
    per_host = _host_metrics(servers)
    total_requests = sum(int(item["requests"]) for item in per_host.values())
    total_tcp = sum(int(item["tcp_connections_accepted"]) for item in per_host.values())
    pool = report.get("transport") or {}
    return {
        "elapsed_s": report["elapsed_s"],
        "pages_fetched": report["stats"]["pages_fetched"],
        "useful_pages": report["stats"]["useful_pages"],
        "failed_pages": report["stats"]["failed_pages"],
        "queue_remaining": report["stats"]["queue_remaining"],
        "workers": report["config"]["workers"],
        "max_per_host": report["config"]["max_per_host"],
        "keepalive": report["config"]["keepalive"],
        "brain_enabled": report["config"]["brain_enabled"],
        "max_concurrency_global": report["concurrency"]["global_max_observed"],
        "max_concurrency_per_host": report["concurrency"]["per_host_max_observed"],
        "server_total_requests": total_requests,
        "server_tcp_connections_accepted": total_tcp,
        "server_tcp_reuse_rate": round(1.0 - total_tcp / total_requests, 4) if total_requests else 0.0,
        "pool_connections_created": pool.get("connections_created", 0),
        "pool_connections_reused": pool.get("connections_reused", 0),
        "pool_tcp_reuse_rate": pool.get("tcp_reuse_rate", 0.0),
        "per_host": per_host,
        "failed_page_details": [
            {
                "url": page.get("url"),
                "status": page.get("status"),
                "error": page.get("error"),
            }
            for page in report.get("pages", [])
            if not page.get("ok")
        ],
    }


def run_benchmark(hosts: int, pages_per_host: int, latency_ms: float, workers: int, max_per_host: int) -> dict[str, Any]:
    latency_s = latency_ms / 1000.0
    total_pages = hosts * pages_per_host
    with tempfile.TemporaryDirectory(prefix="omnicrawl-bench-") as tmp:
        tmp_path = Path(tmp)
        throughput_servers, threads = _start_servers(hosts, latency_s)
        try:
            seeds = [f"{_base(server)}/{server.host_name}/p/{index}"
                     for server in throughput_servers.values() for index in range(1, pages_per_host + 1)]
            before_report = _run_crawl(
                seeds, before=True, outdir=tmp_path / "throughput-before", workers=workers,
                max_per_host=max_per_host, max_pages=total_pages,
            )
            before = _summary(before_report, throughput_servers)
        finally:
            _stop_servers(throughput_servers, threads)
        throughput_servers, threads = _start_servers(hosts, latency_s)
        try:
            seeds = [f"{_base(server)}/{server.host_name}/p/{index}"
                     for server in throughput_servers.values() for index in range(1, pages_per_host + 1)]
            after_report = _run_crawl(
                seeds, before=False, outdir=tmp_path / "throughput-after", workers=workers,
                max_per_host=max_per_host, max_pages=total_pages,
            )
            after = _summary(after_report, throughput_servers)
        finally:
            _stop_servers(throughput_servers, threads)

        anomaly_servers, threads = _start_servers(hosts, latency_s, fail_host="a")
        try:
            anomaly_seeds = [f"{_base(server)}/{server.host_name}/p/{index}"
                             for server in anomaly_servers.values() for index in range(1, pages_per_host + 1)]
            anomaly_before_report = _run_crawl(
                anomaly_seeds, before=True, outdir=tmp_path / "anomaly-before", workers=workers,
                max_per_host=max_per_host, max_pages=total_pages,
            )
            anomaly_before = _summary(anomaly_before_report, anomaly_servers)
        finally:
            _stop_servers(anomaly_servers, threads)

        # Same new-path settings as the warm phase, but a fresh DB and no warmup:
        # the first 429 on host a must trip the breaker and isolate that host.
        anomaly_servers, threads = _start_servers(hosts, latency_s, fail_host="a")
        try:
            anomaly_seeds = [f"{_base(server)}/{server.host_name}/p/{index}"
                             for server in anomaly_servers.values() for index in range(1, pages_per_host + 1)]
            base_a = _base(anomaly_servers["a"])
            a_key = brain.host_key_from_url(base_a + "/")
            cold_db = tmp_path / "anomaly-cold-brain.sqlite3"
            healthy_capacity = (hosts - 1) * pages_per_host
            # One page slot funds the triggering 429 on host a; healthy hosts then
            # fill the remaining slots without waiting out the cooldown.
            cold_max_pages = healthy_capacity + 1
            cold_started = time.perf_counter()
            cold_report = _run_crawl(
                anomaly_seeds, before=False, outdir=tmp_path / "anomaly-cold",
                brain_db=cold_db, workers=workers, max_per_host=max_per_host, max_pages=cold_max_pages,
            )
            cold_measured = round(time.perf_counter() - cold_started, 4)
            anomaly_cold = _summary(cold_report, anomaly_servers)
            with brain.SiteBrain(db_path=cold_db) as inspected:
                cold_profile = inspected.host_profile(a_key)
                cold_state = cold_profile.state if cold_profile else None
                cold_cooldown = cold_profile.cooldown_until_ts if cold_profile else None
            cold_decisions = cold_report.get("audit", {}).get("decision_log", [])
            a_failed_pages = sum(
                1 for page in cold_report.get("pages", [])
                if not page.get("ok") and str(page.get("url", "")).startswith(base_a)
            )
            anomaly_cold.update({
                "description": "新路径冷启动直接撞 429（无预热）：首次 429 触发熔断并隔离故障站",
                "warmup": None,
                "measured_elapsed_s": cold_measured,
                "max_pages": cold_max_pages,
                "healthy_capacity": healthy_capacity,
                "a_requests": anomaly_cold["per_host"]["a"]["requests"],
                "a_failed_pages": a_failed_pages,
                "state_after_cold": cold_state,
                "cooldown_until_ts": cold_cooldown,
                "site_states": cold_report.get("site_states"),
                "anomaly_decisions": [
                    entry for entry in cold_decisions if entry.get("host") == a_key
                ],
            })
        finally:
            _stop_servers(anomaly_servers, threads)

        anomaly_servers, threads = _start_servers(hosts, latency_s, fail_host="a")
        try:
            anomaly_seeds = [f"{_base(server)}/{server.host_name}/p/{index}"
                             for server in anomaly_servers.values() for index in range(1, pages_per_host + 1)]
            base_a = _base(anomaly_servers["a"])
            a_key = brain.host_key_from_url(base_a + "/")
            db_path = tmp_path / "anomaly-brain.sqlite3"
            warmup_report = _run_crawl(
                [f"{base_a}/a/p/1"], before=False, outdir=tmp_path / "anomaly-warmup",
                brain_db=db_path, workers=workers, max_per_host=max_per_host, max_pages=1,
            )
            with brain.SiteBrain(db_path=db_path) as opened:
                profile = opened.host_profile(a_key)
                warmup_state = profile.state if profile else None
                warmup_cooldown = profile.cooldown_until_ts if profile else None
                warmup_reasons = opened.status(host=a_key)["decisions"]
            started = time.perf_counter()
            # Healthy hosts alone can fill this round's page budget; host a stays cooling.
            anomaly_after_report = _run_crawl(
                anomaly_seeds, before=False, outdir=tmp_path / "anomaly-after",
                brain_db=db_path, workers=workers, max_per_host=max_per_host, max_pages=healthy_capacity,
            )
            main_elapsed = round(time.perf_counter() - started, 4)
            anomaly_after = _summary(anomaly_after_report, anomaly_servers)
            # Warmup used one request on A; the main crawl should add zero more.
            a_requests_total = anomaly_after["per_host"]["a"]["requests"]
            a_requests_during_main = a_requests_total - 1
            decisions = anomaly_after_report.get("audit", {}).get("decision_log", [])
            anomaly_after.update({
                "description": "新路径热态（预热已熔断）：正式阶段对故障站零请求，已熔断状态无额外打扰",
                "warmup": {
                    "elapsed_s": warmup_report["elapsed_s"],
                    "a_requests": 1,
                    "a_failed_pages": warmup_report["stats"]["failed_pages"],
                    "state_after_warmup": warmup_state,
                    "cooldown_until_ts": warmup_cooldown,
                    "decisions": warmup_reasons,
                },
                "main_elapsed_measured_s": main_elapsed,
                "main_max_pages": healthy_capacity,
                "a_requests_during_main": a_requests_during_main,
                "a_requests_total_including_warmup": a_requests_total,
                "site_states": anomaly_after_report.get("site_states"),
                "anomaly_decisions": [
                    entry for entry in decisions if entry.get("host") == a_key
                ],
            })
        finally:
            _stop_servers(anomaly_servers, threads)

    return {
        "benchmark": "omnicrawl-local-loopback-only",
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "python": platform.python_version(),
        "network_scope": "127.0.0.1 mock HTTP servers only; no public internet requests",
        "workload": {
            "hosts": hosts,
            "pages_per_host": pages_per_host,
            "total_pages": total_pages,
            "server_latency_ms": latency_ms,
            "before_mode": "workers=1, max_per_host=1, keepalive=False, adaptive=False",
            "after_mode": f"workers={workers}, max_per_host={max_per_host}, keepalive=True, adaptive=True, SQLite SiteBrain",
        },
        "throughput": {
            "before": before,
            "after": after,
            "elapsed_speedup": round(before["elapsed_s"] / after["elapsed_s"], 2) if after["elapsed_s"] else None,
        },
        "anomaly_breaker": {
            "scenario": "host a always returns HTTP 429 with Retry-After: 30; hosts b/c return useful pages",
            "before": anomaly_before,
            "cold_start": anomaly_cold,
            "after": anomaly_after,
        },
    }


def extract_metrics(result: dict[str, Any]) -> dict[str, Any]:
    tp = result["throughput"]
    anomaly = result["anomaly_breaker"]
    before = anomaly["before"]
    cold = anomaly.get("cold_start", {})
    after = anomaly["after"]
    return {
        "throughput_before_elapsed_s": tp["before"]["elapsed_s"],
        "throughput_after_elapsed_s": tp["after"]["elapsed_s"],
        "throughput_elapsed_speedup": tp["elapsed_speedup"],
        "throughput_before_useful_pages": tp["before"]["useful_pages"],
        "throughput_after_useful_pages": tp["after"]["useful_pages"],
        "throughput_after_tcp_reuse_rate": tp["after"]["server_tcp_reuse_rate"],
        "throughput_after_max_concurrency_global": tp["after"]["max_concurrency_global"],
        "anomaly_before_elapsed_s": before["elapsed_s"],
        "anomaly_before_a_requests": before["per_host"]["a"]["requests"],
        "anomaly_before_useful_pages": before["useful_pages"],
        "anomaly_cold_start_elapsed_s": cold.get("elapsed_s"),
        "anomaly_cold_start_a_requests": cold.get("a_requests"),
        "anomaly_cold_start_useful_pages": cold.get("useful_pages"),
        "anomaly_cold_start_failed_pages": cold.get("failed_pages"),
        "anomaly_after_elapsed_s": after["elapsed_s"],
        "anomaly_after_useful_pages": after["useful_pages"],
        "anomaly_after_a_requests_during_main": after.get("a_requests_during_main"),
    }


def aggregate_runs(results: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    extracted = [extract_metrics(result) for result in results]
    aggregated: dict[str, dict[str, Any]] = {}
    for key in extracted[0]:
        values = [item[key] for item in extracted if item.get(key) is not None]
        if not values:
            continue
        ordered = sorted(values)
        median = statistics.median(ordered)
        aggregated[key] = {
            "median": round(float(median), 6) if isinstance(median, float) else median,
            "min": ordered[0],
            "max": ordered[-1],
            "values": values,
        }
    return aggregated


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hosts", type=int, default=3)
    parser.add_argument("--pages-per-host", type=int, default=4)
    parser.add_argument("--latency-ms", type=float, default=120.0)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--max-per-host", type=int, default=1)
    parser.add_argument(
        "--runs", type=int, default=1,
        help="repeat the whole benchmark N times (default 1); N>1 prints median and min/max range",
    )
    parser.add_argument("--compact", action="store_true", help="print a short human-readable summary")
    args = parser.parse_args()
    if args.hosts < 2 or args.pages_per_host < 1:
        parser.error("--hosts 必须 >= 2，--pages-per-host 必须 >= 1")
    if args.runs < 1:
        parser.error("--runs 必须是 >= 1 的整数")
    results: list[dict[str, Any]] = []
    for run_index in range(args.runs):
        if args.runs > 1:
            print(f"[bench] run {run_index + 1}/{args.runs} ...", file=sys.stderr, flush=True)
        results.append(run_benchmark(args.hosts, args.pages_per_host, args.latency_ms, args.workers, args.max_per_host))
    if args.runs == 1:
        result = results[0]
        if args.compact:
            tp = result["throughput"]
            for phase in ("before", "after"):
                row = tp[phase]
                print(
                    f"throughput {phase}: elapsed={row['elapsed_s']}s useful={row['useful_pages']}/{row['pages_fetched']} "
                    f"tcp_reuse_rate={row['server_tcp_reuse_rate']} max_global={row['max_concurrency_global']} "
                    f"per_host={row['max_concurrency_per_host']}"
                )
            print(f"throughput speedup: {tp['elapsed_speedup']}x")
            anomaly = result["anomaly_breaker"]
            for phase in ("before", "cold_start", "after"):
                row = anomaly[phase]
                print(
                    f"anomaly {phase}: elapsed={row['elapsed_s']}s a_requests={row['per_host']['a']['requests']} "
                    f"useful={row['useful_pages']} failed={row['failed_pages']}"
                )
            cold = anomaly["cold_start"]
            print(
                f"anomaly cold_start details: warmup=None a_requests={cold['a_requests']} "
                f"a_failed_pages={cold['a_failed_pages']} state_after={cold['state_after_cold']} "
                f"states={cold['site_states']}"
            )
            after = anomaly["after"]
            print(
                f"anomaly after details: warmup_state={after['warmup']['state_after_warmup']} "
                f"a_requests_during_main={after['a_requests_during_main']} states={after['site_states']}"
            )
        else:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    aggregates = aggregate_runs(results)
    if args.compact:
        print(f"runs: {args.runs} (each metric: median [min, max])")
        for key, stats in aggregates.items():
            print(f"{key}: {stats['median']} [{stats['min']}, {stats['max']}]")
    else:
        print(json.dumps({
            "benchmark": "omnicrawl-local-loopback-only",
            "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
            "network_scope": results[0]["network_scope"],
            "workload": results[0]["workload"],
            "runs": args.runs,
            "aggregates": aggregates,
            "samples": results,
        }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
