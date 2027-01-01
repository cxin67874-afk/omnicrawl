#!/usr/bin/env python3
"""Guarded browser runners for OmniCrawl.

Invoked with the Scrapling venv python (`scrapling` mode) or the Crawl4AI venv
python (`crawl4ai` / `crawl4ai-site` modes). Every network request made by the
browser goes through BrowserGuard, which applies URLSecurityPolicy before
forwarding. Residual risks are written to --guard-report and surfaced by
omnicrawl; the guard fails closed if interception could not be installed.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import threading
import time
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import browser_guard
import expert
import perf
import security


class RobotsGate:
    """Per-origin robots.txt gate used by deep crawling (cached and fail-closed)."""

    def __init__(self, policy: security.URLSecurityPolicy, *, enabled: bool = True, timeout: float = 8.0, ttl: float = 3600.0):
        self.policy = policy
        self.enabled = bool(enabled)
        self.timeout = float(timeout)
        self.ttl = float(ttl)
        self._lock = threading.Lock()
        self._cache: dict[str, tuple[float, Any]] = {}
        self._decisions: dict[str, tuple[bool, str]] = {}
        self._summaries: dict[str, dict] = {}
        self.checked = 0
        self.allowed = 0
        self.blocked = 0
        self.blocked_urls: list[str] = []

    def check_sync(self, url: str) -> tuple[bool, str]:
        if not self.enabled:
            return True, ""
        try:
            origin = expert.origin_of(url)
        except Exception as exc:  # noqa: BLE001 - fail-closed URL parsing in robots gate
            return False, f"robots.txt 检查失败（URL 无法解析）: {security.redact_text(str(exc))}"
        with self._lock:
            try:
                policy = expert.robots_for(
                    url,
                    timeout=min(self.timeout, 10.0),
                    policy=self.policy,
                    allow_private=self.policy.allow_private,
                    cache=self._cache,
                    ttl=self.ttl,
                )
                allowed = bool(policy.allows(url))
                self._summaries[origin] = policy.summary(origin + "/")
            except Exception as exc:  # noqa: BLE001 - fail-closed robots check
                allowed = False
                self._summaries[origin] = {
                    "origin": origin, "allowed": False, "mode": "deny_all",
                    "error": security.redact_text(f"{type(exc).__name__}: {exc}"),
                }
            self.checked += 1
            if allowed:
                self.allowed += 1
                reason = ""
            else:
                self.blocked += 1
                reason = f"robots.txt 禁止抓取: {security.redact_url(url)}"
                self.blocked_urls.append(security.redact_url(url))
                if len(self.blocked_urls) > 200:
                    self.blocked_urls = self.blocked_urls[-200:]
            self._decisions[url] = (allowed, reason)
            return allowed, reason

    def allowed_for_final(self, url: str) -> tuple[bool, str]:
        if not self.enabled:
            return True, ""
        with self._lock:
            decision = self._decisions.get(url)
        if decision is not None:
            return decision
        return self.check_sync(url)

    async def check(self, url: str) -> tuple[bool, str]:
        return await asyncio.to_thread(self.check_sync, url)

    def report(self) -> dict:
        with self._lock:
            return {
                "enabled": self.enabled,
                "mode": "per-page-guarded-robots",
                "checked": self.checked,
                "allowed": self.allowed,
                "blocked": self.blocked,
                "blocked_urls": list(self.blocked_urls),
                "origins": dict(self._summaries),
            }


def _write_guard_report(path: str | None, guard: browser_guard.BrowserGuard, extra: dict | None = None) -> None:
    if not path:
        return
    report = guard.report()
    if extra:
        report.update(extra)
    try:
        out = Path(path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    except OSError as exc:
        print(f"[omnicrawl-guard] 无法写入 guard 报告: {exc}", file=sys.stderr)


def _policy(args) -> security.URLSecurityPolicy:
    return security.URLSecurityPolicy(allow_private=bool(args.allow_private), proxy_policy=args.proxy_policy)


def _resource_profile(args) -> str:
    return str(getattr(args, "resource_profile", "normal") or "normal")


def _run_scrapling(args, policy) -> int:
    from scrapling.core.shell import Convertor
    from scrapling.fetchers import StealthyFetcher

    profile = _resource_profile(args)
    guard = browser_guard.BrowserGuard(
        policy, engine="scrapling-stealth", resource_profile=profile,
    )
    setup_failed: list[str] = []
    robots_gate = RobotsGate(policy, enabled=bool(getattr(args, "respect_robots", False)))
    before = perf.usage_snapshot()
    started = time.perf_counter()

    def page_setup(page):
        try:
            guard.install_sync(page)
        except Exception as exc:
            setup_failed.append(str(exc))
            raise

    kwargs = {
        "headless": True,
        # Resource optimization is performed inside BrowserGuard after policy checks.
        "disable_resources": False,
        "timeout": int(args.timeout),
        "network_idle": False,
        "pierce_shadow": False,
        "real_chrome": False,
        "page_setup": page_setup,
    }
    if args.wait_selector:
        kwargs["wait_selector"] = args.wait_selector
    code = 0
    try:
        response = StealthyFetcher.fetch(args.url, **kwargs)
        final_url = getattr(response, "url", None) or args.url
        allowed, reason = guard.check_final_url(str(final_url))
        robots_ok, robots_reason = robots_gate.allowed_for_final(str(final_url))
        if not allowed:
            print(f"[omnicrawl-guard] 最终文档地址被安全策略拒绝: {reason}", file=sys.stderr)
            code = 3
        elif not robots_ok:
            print(f"[omnicrawl-guard] {robots_reason}", file=sys.stderr)
            code = 3
        elif setup_failed or guard.install_errors or not guard.report()["protected"]:
            print("[omnicrawl-guard] 浏览器拦截未能安装，拒绝输出内容", file=sys.stderr)
            code = 4
        else:
            Convertor.write_content_to_file(response, str(args.output), args.css_selector or None)
    except Exception as exc:  # noqa: BLE001 - guarded subprocess returns structured exit code
        print(f"[omnicrawl-guard] scrapling 抓取失败: {type(exc).__name__}: {exc}", file=sys.stderr)
        code = 5
    finally:
        wall = time.perf_counter() - started
        perf_info = perf.build_performance(
            wall, before, perf.usage_snapshot(),
            pages=1, successes=1 if code == 0 else 0,
        )
        extra = {"mode": "scrapling-stealth", "error": bool(code), "performance": perf_info}
        if robots_gate.enabled:
            extra["robots_gate"] = robots_gate.report()
        _write_guard_report(args.guard_report, guard, extra)
    return code


def _markdown_fit(result) -> str:
    md = getattr(result, "markdown", None)
    if md is None:
        return ""
    if isinstance(md, str):
        return md
    return getattr(md, "fit_markdown", None) or getattr(md, "raw_markdown", None) or ""


async def _run_crawl4ai_async(args, policy, guard: browser_guard.BrowserGuard, gate: RobotsGate | None) -> tuple[int, dict]:
    from crawl4ai import AsyncWebCrawler, BrowserConfig, CacheMode, CrawlerRunConfig, DefaultMarkdownGenerator, PruningContentFilterLXML

    hook_error: list[str] = []

    async def on_page_context_created(page, context=None, config=None, **kwargs):
        try:
            # Prefer the page so its CDP session is attached before the first navigation.
            await guard.install_async(page or context)
        except Exception as exc:
            hook_error.append(str(exc))
            raise

    site_mode = args.command == "crawl4ai-site"
    browser_cfg = BrowserConfig(
        headless=True,
        verbose=False,
        # One browser process and an isolated anonymous context are reused for the whole crawl.
        # Callers with different logged-in accounts must pass distinct --profile-dir values.
        use_persistent_context=bool(getattr(args, "profile_dir", None)),
        user_data_dir=getattr(args, "profile_dir", None),
        create_isolated_context=bool(getattr(args, "isolated_context", False)),
    )
    run_kwargs = {
        "cache_mode": CacheMode.BYPASS,
        "markdown_generator": DefaultMarkdownGenerator(content_filter=PruningContentFilterLXML(user_query="", threshold=0.48)),
        # Crawl4AI's own robots.txt fetch uses an in-process aiohttp client that
        # bypasses browser routes; RobotsGate checks every navigation through BrowserGuard.
        "check_robots_txt": False,
    }
    if site_mode:
        from crawl4ai.deep_crawling import BestFirstCrawlingStrategy, BFSDeepCrawlStrategy, DFSDeepCrawlStrategy

        strategy_cls = {"bfs": BFSDeepCrawlStrategy, "dfs": DFSDeepCrawlStrategy, "best-first": BestFirstCrawlingStrategy}[args.strategy]
        run_kwargs["deep_crawl_strategy"] = strategy_cls(max_depth=3, max_pages=int(args.max_pages))
    run_cfg = CrawlerRunConfig(**run_kwargs)

    async with AsyncWebCrawler(config=browser_cfg) as crawler:
        crawler.crawler_strategy.set_hook("on_page_context_created", on_page_context_created)
        result = await crawler.arun(url=args.url, config=run_cfg)

    # Late popups/tabs must finish CDP attach before protected is believed.
    await guard.wait_pending_async(timeout=10.0)
    if hook_error or guard.install_errors or not guard.report()["protected"]:
        print("[omnicrawl-guard] 浏览器拦截未能安装或新页面挂载未完成，拒绝输出内容", file=sys.stderr)
        return 4, {"pages": 0, "successes": 0}

    if site_mode:
        results = list(result) if isinstance(result, (list, tuple)) else [result]
        chunks = []
        blocked_final = 0
        robots_blocked = 0
        success_pages = 0
        for item in results:
            final_url = str(getattr(item, "redirected_url", None) or getattr(item, "url", None) or args.url)
            allowed, _reason = guard.check_final_url(final_url)
            if not allowed:
                blocked_final += 1
                continue
            if gate is not None:
                robots_ok, _robots_reason = gate.allowed_for_final(final_url)
                if not robots_ok:
                    robots_blocked += 1
                    continue
            if getattr(item, "success", False):
                success_pages += 1
            body = _markdown_fit(item)
            if body:
                chunks.append("\n\n" + "=" * 60 + f"\n# {final_url}\n" + "=" * 60 + "\n\n" + body)
        if blocked_final:
            print(f"[omnicrawl-guard] {blocked_final} 个页面的最终地址被安全策略拒绝，已剔除其内容", file=sys.stderr)
        if robots_blocked:
            print(f"[omnicrawl-guard] {robots_blocked} 个页面被 robots.txt 拒绝，已剔除其内容", file=sys.stderr)
        Path(args.output).write_text("".join(chunks), encoding="utf-8")
        stats = {"pages": len(results), "successes": success_pages}
        if not chunks:
            return 3, stats
        return 0, stats

    final_url = str(getattr(result, "redirected_url", None) or getattr(result, "url", None) or args.url)
    allowed, reason = guard.check_final_url(final_url)
    if not allowed:
        print(f"[omnicrawl-guard] 最终文档地址被安全策略拒绝: {reason}", file=sys.stderr)
        return 3, {"pages": 1, "successes": 0}
    if gate is not None:
        robots_ok, robots_reason = gate.allowed_for_final(final_url)
        if not robots_ok:
            print(f"[omnicrawl-guard] {robots_reason}", file=sys.stderr)
            return 3, {"pages": 1, "successes": 0}
    if not getattr(result, "success", False):
        print(f"[omnicrawl-guard] crawl4ai 抓取失败: {getattr(result, 'error_message', '') or getattr(result, 'status_code', '')}", file=sys.stderr)
        return 5, {"pages": 1, "successes": 0}
    if getattr(args, "html", False):
        Path(args.output).write_text(str(getattr(result, "html", "") or ""), encoding="utf-8")
    else:
        Path(args.output).write_text(_markdown_fit(result), encoding="utf-8")
    return 0, {"pages": 1, "successes": 1}


def _run_crawl4ai(args, policy) -> int:
    site_mode = args.command == "crawl4ai-site"
    gate = (
        RobotsGate(policy, enabled=not bool(getattr(args, "ignore_robots", False)))
        if site_mode else None
    )
    guard = browser_guard.BrowserGuard(
        policy,
        engine="crawl4ai-deep" if site_mode else "crawl4ai-markdown",
        resource_profile=_resource_profile(args),
        navigation_gate=(gate.check if gate is not None else None),
    )
    before = perf.usage_snapshot()
    started = time.perf_counter()
    code = 5
    stats = {"pages": 0, "successes": 0}
    try:
        code, stats = asyncio.run(_run_crawl4ai_async(args, policy, guard, gate))
    except Exception as exc:  # noqa: BLE001 - guarded subprocess returns structured exit code
        print(f"[omnicrawl-guard] crawl4ai 抓取失败: {type(exc).__name__}: {exc}", file=sys.stderr)
        code = 5
    finally:
        wall = time.perf_counter() - started
        perf_info = perf.build_performance(
            wall, before, perf.usage_snapshot(),
            pages=stats["pages"], successes=stats["successes"],
        )
        extra = {"mode": args.command, "error": bool(code), "performance": perf_info}
        if gate is not None:
            extra["robots_gate"] = gate.report()
        _write_guard_report(args.guard_report, guard, extra)
    return code


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="OmniCrawl guarded browser runner")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("scrapling", "crawl4ai", "crawl4ai-site"):
        p = sub.add_parser(name)
        p.add_argument("url")
        p.add_argument("output")
        p.add_argument("--allow-private", action="store_true")
        p.add_argument("--proxy-policy", choices=("trusted", "strict"), default="trusted")
        p.add_argument("--guard-report", default=None)
        p.add_argument("--wait-selector", default=None)
        p.add_argument("--resource-profile", choices=browser_guard.RESOURCE_PROFILES, default="normal")
        if name == "scrapling":
            p.add_argument("--css-selector", default=None)
            p.add_argument("--timeout", type=int, default=45000)
            p.add_argument("--respect-robots", action="store_true", help="复核浏览器最终文档地址的 robots.txt")
        elif name == "crawl4ai":
            p.add_argument("--timeout", type=int, default=45000)
            p.add_argument("--html", action="store_true")
        else:
            p.add_argument("--max-pages", type=int, default=10)
            p.add_argument("--strategy", choices=("bfs", "dfs", "best-first"), default="bfs")
            p.add_argument("--timeout", type=int, default=45000)
            p.add_argument("--ignore-robots", action="store_true")
            p.add_argument("--profile-dir", default=None)
            p.add_argument("--isolated-context", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    policy = _policy(args)
    try:
        policy.check_url(args.url, resolve=True)
    except Exception as exc:  # noqa: BLE001 - CLI boundary rejects invalid target fail-closed
        print(f"安全策略拒绝: {security.redact_text(str(exc))}", file=sys.stderr)
        return 2
    os.environ["OMNICRAWL_GUARDED_RUNNER"] = "1"
    if args.command == "scrapling":
        return _run_scrapling(args, policy)
    return _run_crawl4ai(args, policy)


if __name__ == "__main__":
    raise SystemExit(main())
