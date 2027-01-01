#!/usr/bin/env python3
"""Polite recursive crawler with adaptive throttling, conditional cache, change diffs and dedupe."""

from __future__ import annotations

import difflib
import json
import math
import re
import threading
import time
from collections import deque
from collections.abc import Callable
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import brain as brain_mod
import cache as cache_store
import checkpoint as checkpoint_mod
import config_export
import expert
import fingerprint
import perf
import readable
import security
import signals
import transport
from security import URLSecurityPolicy

TRANSIENT_STATUSES = {408, 425, 429, 500, 502, 503, 504}
MAX_RETRY_WAIT = 30.0
MIN_USEFUL_CHARS = 80
NEAR_DUP_THRESHOLD = 4
DEFAULT_MAX_QUEUE = 50_000
DEFAULT_MAX_SEEN = 200_000
DEFAULT_MAX_DURATION_S = 1800.0
MAX_ROBOTS_DEFER_S = 3600.0
DEFAULT_PACE = "polite"
PACE_PRESETS: dict[str, dict[str, Any]] = {
    "polite": {
        "workers": 4, "max_per_host": 1, "delay": 0.25,
        "jitter": True, "adaptive": True, "circuit_breaker": True,
    },
    "balanced": {
        "workers": 6, "max_per_host": 2, "delay": 0.10,
        "jitter": True, "adaptive": True, "circuit_breaker": True,
    },
    "fast": {
        "workers": 12, "max_per_host": 4, "delay": 0.0,
        "jitter": False, "adaptive": True, "circuit_breaker": True,
    },
}
BINARY_EXT_RE = re.compile(
    r"\.(?:jpe?g|png|gif|webp|svg|ico|bmp|tiff?|css|js|mjs|json|xml|rss|atom|pdf|zip|gz|tgz|bz2|xz|rar|"
    r"7z|mp3|mp4|m4a|aac|ogg|mov|avi|mkv|webm|wav|flac|woff2?|ttf|otf|eot|docx?|xlsx?|pptx?|apk|exe|"
    r"msi|dmg|pkg|iso|bin|tar|webmanifest|map)(?:$)",
    re.IGNORECASE,
)


def _now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _host(url: str) -> str:
    return (urlsplit(url).hostname or "").lower()


def _scope_key(url: str) -> str:
    host = _host(url)
    return host.removeprefix("www.")


def _page_slug(url: str) -> str:
    parts = urlsplit(url)
    raw = f"{parts.netloc}/{parts.path.strip('/')}".strip("/")
    safe = re.sub(r"[^a-zA-Z0-9]+", "-", raw).strip("-")
    return safe[:48] or "page"


@dataclass
class HostState:
    delay: float
    next_allowed: float = 0.0
    successes: int = 0
    throttles: int = 0


class AdaptiveThrottle:
    """Per-host pacing with AIMD-style slowdown on 429/503 and recovery after successes."""

    def __init__(
        self,
        base_delay: float = 0.0,
        *,
        adaptive: bool = True,
        max_delay: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ):
        self.base_delay = _safe_delay(base_delay)
        self.adaptive = bool(adaptive)
        self.max_delay = max(1.0, float(max_delay))
        self.clock = clock
        self.sleep = sleep
        self._lock = threading.RLock()
        self.states: dict[str, HostState] = {}
        self.stats: dict[str, Any] = {
            "waits": 0, "slept_s": 0.0, "throttles": 0, "retry_after_waits": 0,
        }

    def _state(self, host: str, base_delay: float | None = None) -> HostState:
        floor = max(self.base_delay, _safe_delay(base_delay))
        state = self.states.get(host)
        if state is None:
            state = HostState(delay=floor)
            self.states[host] = state
        elif state.delay < floor:
            state.delay = floor
        return state

    def wait(self, host: str, *, base_delay: float | None = None) -> float:
        with self._lock:
            state = self._state(host, base_delay)
            now = self.clock()
            wait_s = max(0.0, state.next_allowed - now)
            if wait_s > 0:
                self.stats["waits"] += 1
                self.stats["slept_s"] += wait_s
        if wait_s > 0:
            self.sleep(wait_s)
            with self._lock:
                state.next_allowed = self.clock()
        else:
            with self._lock:
                state.next_allowed = now
        return wait_s

    def on_result(self, host: str, status: int | None, *, base_delay: float | None = None) -> None:
        with self._lock:
            state = self._state(host, base_delay)
            now = self.clock()
            if status in (429, 503) or (status is not None and 500 <= status < 600):
                state.throttles += 1
                self.stats["throttles"] += 1
                state.successes = 0
                if self.adaptive:
                    floor = max(0.5, self.base_delay, _safe_delay(base_delay))
                    if state.throttles == 1:
                        state.delay = max(state.delay, floor)
                    else:
                        state.delay = min(self.max_delay, max(floor, state.delay * 2.0))
                state.next_allowed = max(state.next_allowed, now + state.delay)
                return
            if status is not None and 200 <= status < 400:
                state.successes += 1
                if self.adaptive and state.successes >= 3:
                    state.successes = 0
                    floor = max(self.base_delay, _safe_delay(base_delay))
                    state.delay = floor if state.delay * 0.8 <= floor + 0.005 else state.delay * 0.8
            state.next_allowed = max(state.next_allowed, now + state.delay)

    def defer(self, host: str, seconds: float, *, from_retry_after: bool = False) -> None:
        with self._lock:
            state = self._state(host)
            state.next_allowed = max(state.next_allowed, self.clock() + max(0.0, float(seconds)))
            if from_retry_after:
                self.stats["retry_after_waits"] += 1

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "base_delay_s": self.base_delay,
                "adaptive": self.adaptive,
                "stats": dict(self.stats),
                "hosts": {
                    host: {
                        "delay_s": round(state.delay, 3),
                        "throttles": state.throttles,
                        "successes": state.successes,
                    }
                    for host, state in sorted(self.states.items())
                },
            }


def _is_security_error(message: str | None) -> bool:
    text = message or ""
    return any(marker in text for marker in ("安全策略", "DNS 解析失败", "重定向目标被拒绝", "重定向次数超过上限"))


def _safe_delay(value: Any) -> float:
    try:
        delay = float(value or 0.0)
    except (TypeError, ValueError):
        return 0.0
    if not math.isfinite(delay) or delay < 0:
        return 0.0
    return min(delay, expert.MAX_CRAWL_DELAY_S)


def _positive_int(value: Any, name: str) -> int:
    if isinstance(value, bool):
        as_float = 0.0
    else:
        try:
            as_float = float(value)
        except (TypeError, ValueError, OverflowError) as exc:
            raise ValueError(f"{name} 必须是正整数") from exc
    try:
        number = int(as_float)
    except (ValueError, OverflowError) as exc:
        raise ValueError(f"{name} 必须是正整数") from exc
    if not math.isfinite(as_float) or as_float != number or number < 1:
        raise ValueError(f"{name} 必须是正整数")
    return number


def _pace_risk_notice(effective: dict[str, Any]) -> str:
    if effective.get("pace") != "fast" and effective.get("adaptive") and effective.get("circuit_breaker"):
        return ""
    reasons: list[str] = []
    if effective.get("pace") == "fast":
        reasons.append("启用 fast 高速档位")
    if not effective.get("adaptive"):
        reasons.append("自适应降速已关闭（--no-adaptive）")
    if not effective.get("circuit_breaker"):
        reasons.append("熔断停发已关闭（--no-circuit-breaker）")
    rps = effective.get("rps")
    rate = "无固定上限" if rps is None else f"{float(rps):g} 次/秒"
    return (
        f"注意: {'；'.join(reasons)}；当前生效 pace={effective['pace']}、workers={effective['workers']}、"
        f"max_per_host={effective['max_per_host']}、delay_s={float(effective['delay_s']):g}、rps={rate}、"
        f"jitter={'开' if effective['jitter'] else '关'}、adaptive={'开' if effective['adaptive'] else '关'}、"
        f"circuit_breaker={'开' if effective['circuit_breaker'] else '关'}；"
        "高速或关闭保护带来的频率与站点风险由用户自行承担（风险自担），"
        "SSRF 拦截、IP 钉扎、重定向逐跳校验、robots.txt 与缓存权限保护仍按既有规则生效。"
    )


def resolve_pace(
    pace: str = DEFAULT_PACE,
    *,
    workers: int | None = None,
    max_per_host: int | None = None,
    delay: float | None = None,
    rps: float | None = None,
    jitter: bool | None = None,
    adaptive: bool | None = None,
    circuit_breaker: bool | None = None,
) -> dict[str, Any]:
    """Resolve a pace preset plus explicit overrides into effective crawl controls."""
    if not isinstance(pace, str) or pace.strip().lower() not in PACE_PRESETS:
        raise ValueError("pace 必须是 polite、balanced 或 fast 之一")
    pace_name = pace.strip().lower()
    preset = PACE_PRESETS[pace_name]
    if delay is not None and rps is not None:
        raise ValueError("--rps 与 --delay 只能二选一，请只指定其中一个")
    if rps is not None:
        if isinstance(rps, bool):
            raise ValueError("rps 必须是大于 0 的有限数值")
        try:
            rps_value = float(rps)
        except (TypeError, ValueError) as exc:
            raise ValueError("rps 必须是大于 0 的有限数值") from exc
        if not math.isfinite(rps_value) or rps_value <= 0:
            raise ValueError("rps 必须是大于 0 的有限数值")
        delay_s = 1.0 / rps_value
        if delay_s > 3600.0:
            raise ValueError("rps 过小：对应请求间隔超过 3600 秒上限")
        rps_effective: float | None = rps_value
    elif delay is not None:
        if isinstance(delay, bool):
            raise ValueError("delay 必须是非负有限数值")
        try:
            delay_s = float(delay)
        except (TypeError, ValueError) as exc:
            raise ValueError("delay 必须是非负有限数值") from exc
        if not math.isfinite(delay_s) or delay_s < 0.0 or delay_s > 3600.0:
            raise ValueError("delay 必须在 0 到 3600 秒之间的有限数值")
        rps_effective = round(1.0 / delay_s, 6) if delay_s > 0.0 else None
    else:
        delay_s = float(preset["delay"])
        rps_effective = round(1.0 / delay_s, 6) if delay_s > 0.0 else None
    effective = {
        "pace": pace_name,
        "workers": preset["workers"] if workers is None else _positive_int(workers, "workers"),
        "max_per_host": preset["max_per_host"] if max_per_host is None else _positive_int(max_per_host, "max_per_host"),
        "delay_s": delay_s,
        "rps": rps_effective,
        "jitter": bool(preset["jitter"] if jitter is None else jitter),
        "adaptive": bool(preset["adaptive"] if adaptive is None else adaptive),
        "circuit_breaker": bool(preset["circuit_breaker"] if circuit_breaker is None else circuit_breaker),
    }
    effective["risk_notice"] = _pace_risk_notice(effective)
    return effective


def fetch_with_retries(
    url: str,
    *,
    http_getter: Callable[..., Any] | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 15.0,
    max_bytes: int = 3_000_000,
    retries: int = 1,
    retry_base: float = 0.8,
    throttle: AdaptiveThrottle | None = None,
    host: str = "",
    base_delay: float = 0.0,
    sleep: Callable[[float], None] = time.sleep,
    rng: Any = None,
    policy: URLSecurityPolicy | None = None,
    allow_private: bool = False,
    brain: brain_mod.SiteBrain | None = None,
    brain_host: str = "",
    robots_delay_s: float = 0.0,
    keepalive: bool = True,
    pool: transport.PinnedConnectionPool | None = None,
    page_assessor: Callable[[Any], Any] | None = None,
) -> tuple[Any, list[dict[str, Any]]]:
    """GET with pacing, site-brain gating, transient retries and bounded waiting."""
    active_policy = expert.policy_for(allow_private, policy=policy)
    default_getter = http_getter is None
    getter = http_getter or expert.http_get
    host = host or _host(url)
    base_delay = _safe_delay(base_delay)
    robots_delay = _safe_delay(robots_delay_s)
    active_brain = brain
    brain_key = ""
    if active_brain is not None:
        try:
            brain_key = brain_mod.normalize_host(brain_host or ("://" in url and url) or host)
        except ValueError:
            active_brain = None
    attempts: list[dict[str, Any]] = []
    total = max(0, int(retries)) + 1
    res: Any = None
    for attempt in range(1, total + 1):
        if throttle is not None:
            throttle.wait(host, base_delay=base_delay)
        decision = None
        if active_brain is not None:
            decision = active_brain.before_request(
                brain_key, base_delay_s=base_delay, robots_delay_s=robots_delay,
            )
            if not decision.allowed:
                if res is None:
                    reason = decision.reason or "站点大脑暂缓该主机请求"
                    res = expert.HttpResult(url=url, final_url=url, error=reason)
                    res._omni_brain_blocked = True  # type: ignore[attr-defined]
                    attempts.append({
                        "attempt": attempt, "status": None, "error": reason, "elapsed_s": 0.0,
                        "retry_after_s": None, "blocked_by_brain": True, "via_proxy": False,
                        "egress_verified": False, "local_dns_checked": False, "synthetic_dns": False,
                        "proxy_policy": getattr(active_policy, "proxy_policy", "trusted"),
                    })
                break
            if decision.wait_s and decision.wait_s > 0:
                sleep(decision.wait_s)
        started = time.perf_counter()
        try:
            if default_getter:
                res = getter(
                    url, timeout=timeout, max_bytes=max_bytes, headers=headers, ua=expert.UA, retries=0,
                    policy=active_policy, allow_private=active_policy.allow_private,
                    keepalive=keepalive, pool=pool,
                )
            else:
                res = getter(url, timeout=timeout, max_bytes=max_bytes, headers=headers, ua=expert.UA, retries=0)
        except Exception as exc:
            if active_brain is not None:
                elapsed_exc = max(0.0, time.perf_counter() - started)
                try:
                    active_brain.observe(brain_key, brain_mod.HostObservation(
                        network_error=f"{type(exc).__name__}: {exc}", elapsed_s=elapsed_exc,
                        base_delay_s=base_delay, robots_delay_s=robots_delay,
                    ))
                except (TypeError, ValueError):
                    pass
            raise
        elapsed_raw = max(0.0, time.perf_counter() - started)
        elapsed = round(elapsed_raw, 3)
        raw_retry_after = expert.parse_retry_after((res.headers or {}).get("retry-after"))
        retry_after = None
        if res.status in (429, 503) or (res.status is not None and 500 <= res.status < 600):
            retry_after = raw_retry_after
        if throttle is not None:
            throttle.on_result(host, res.status, base_delay=base_delay)
        brain_result = None
        if active_brain is not None:
            assessment = None
            if page_assessor is not None and res.status is not None:
                try:
                    assessment = page_assessor(res)
                except Exception:  # noqa: BLE001 - assessment is best-effort and must not break fetch
                    assessment = None
            if assessment is not None:
                res._omni_assessment = assessment  # type: ignore[attr-defined]
            headers_lower = {str(k).lower(): v for k, v in (res.headers or {}).items()}
            etag_supported = None
            if res.status in (200, 203, 204, 304):
                etag_supported = bool(headers_lower.get("etag"))
            network_error = None
            if res.status is None and res.error and not _is_security_error(str(res.error)):
                network_error = str(res.error)
            brain_result = active_brain.observe(brain_key, brain_mod.HostObservation(
                status=res.status, elapsed_s=elapsed_raw, assessment=assessment,
                retry_after_s=raw_retry_after, network_error=network_error,
                etag_supported=etag_supported, base_delay_s=base_delay, robots_delay_s=robots_delay,
            ))
            res._omni_brain_result = brain_result  # type: ignore[attr-defined]
        record = {
            "attempt": attempt,
            "status": res.status,
            "error": res.error,
            "elapsed_s": elapsed,
            "retry_after_s": retry_after,
            "via_proxy": bool(getattr(res, "via_proxy", False)),
            "egress_verified": bool(getattr(res, "egress_verified", False)),
            "local_dns_checked": bool(getattr(res, "local_dns_checked", False)),
            "synthetic_dns": bool(getattr(res, "synthetic_dns", False)),
            "proxy_policy": getattr(res, "proxy_policy", getattr(active_policy, "proxy_policy", "trusted")),
            "connection_reused": bool(getattr(res, "connection_reused", False)),
            "connection_id": getattr(res, "connection_id", None),
        }
        attempts.append(record)
        transient = res.status in TRANSIENT_STATUSES or (
            res.status is None and bool(res.error) and not _is_security_error(res.error)
        )
        if not transient:
            if retry_after is not None and throttle is not None:
                throttle.defer(host, min(retry_after, MAX_ROBOTS_DEFER_S), from_retry_after=True)
            break
        if brain_result is not None and brain_result.state in (
            brain_mod.OPEN, brain_mod.STOPPED_FOR_SAFETY,
        ):
            if retry_after is not None and throttle is not None:
                throttle.defer(host, min(retry_after, MAX_ROBOTS_DEFER_S), from_retry_after=True)
            break
        if attempt >= total:
            if retry_after is not None and throttle is not None:
                throttle.defer(host, min(retry_after, MAX_ROBOTS_DEFER_S), from_retry_after=True)
            break
        if retry_after is not None:
            if retry_after > MAX_RETRY_WAIT:
                record["error"] = f"{res.error or f'HTTP {res.status}'}；Retry-After={retry_after:.1f}s 超过等待上限 {MAX_RETRY_WAIT:g}s"
                record["capped_by_retry_after"] = True
                if throttle is not None:
                    throttle.defer(host, min(retry_after, MAX_ROBOTS_DEFER_S), from_retry_after=True)
                break
            delay = retry_after
        else:
            delay = expert.backoff_delay(attempt - 1, retry_base, 8.0, rng=rng)
        record["backoff_s"] = round(delay, 3)
        if throttle is not None:
            throttle.defer(host, delay, from_retry_after=retry_after is not None)
        else:
            sleep(delay)
    return res, attempts


def is_html_response(res: Any) -> bool:
    ctype = ((res.headers or {}).get("content-type") or "").split(";", 1)[0].strip().lower()
    if ctype:
        return "html" in ctype or "xhtml" in ctype
    head = (res.body or b"")[:1024].lstrip().lower()
    return head.startswith((b"<!doctype html", b"<html")) or any(
        marker in head for marker in (b"<head", b"<body", b"<article", b"<main")
    )


def unified_diff(old: str, new: str, *, max_chars: int = 120_000, context: int = 3) -> str:
    if not old or old == new:
        return ""
    old_lines = old.splitlines()[:4_000]
    new_lines = new.splitlines()[:4_000]
    lines = list(difflib.unified_diff(
        old_lines, new_lines, fromfile="before", tofile="after", lineterm="", n=context,
    ))
    text = "\n".join(lines)
    if len(text) > max_chars:
        text = text[:max_chars] + "\n…（diff 过长，已截断）"
    return text


def _normalize_render(rendered: Any) -> tuple[str | None, str]:
    if rendered is None:
        return None, "none"
    if isinstance(rendered, str):
        return (rendered, "render") if rendered.strip() else (None, "none")
    if isinstance(rendered, dict):
        html = rendered.get("html")
        return (html, str(rendered.get("engine") or "render")) if isinstance(html, str) and html.strip() else (None, "none")
    if isinstance(rendered, (tuple, list)) and len(rendered) >= 2:
        html, engine = rendered[0], rendered[1]
        return (html, str(engine)) if isinstance(html, str) and html.strip() else (None, "none")
    return None, "none"


def _compile_patterns(patterns: list[str] | tuple[str, ...] | None) -> list[re.Pattern[str]]:
    compiled: list[re.Pattern[str]] = []
    for pattern in patterns or []:
        try:
            compiled.append(re.compile(pattern))
        except re.error as exc:
            raise ValueError(f"无效的正则表达式 {pattern!r}: {exc}") from exc
    return compiled


class TwoTierFrontier:
    """Deterministic two-tier, host-bucketed frontier.

    New URL templates form the high tier; repeated templates form the low tier
    and only run after high-tier work. Each host keeps FIFO buckets so a slow
    or cooling host never blocks other hosts.
    """

    def __init__(self) -> None:
        self._buckets: dict[str, list[deque[dict[str, Any]]]] = {}
        self._known_templates: set[tuple[str, str]] = set()
        self._seq = 0

    def __len__(self) -> int:
        return sum(len(high) + len(low) for high, low in self._buckets.values())

    def hosts(self) -> list[str]:
        return list(self._buckets)

    def push(
        self, url: str, depth: int, host: str, skeleton: str, *, tier: int | None = None,
    ) -> dict[str, Any]:
        if tier is None:
            tier = 1 if (host, skeleton) in self._known_templates else 0
        self._known_templates.add((host, skeleton))
        self._seq += 1
        task = {
            "url": url, "depth": depth, "host": host, "skeleton": skeleton,
            "tier": int(tier), "seq": self._seq,
        }
        bucket = self._buckets.get(host)
        if bucket is None:
            bucket = [deque(), deque()]
            self._buckets[host] = bucket
        bucket[0 if task["tier"] == 0 else 1].append(task)
        return task

    def head_priority(self, host: str) -> tuple[int, int]:
        bucket = self._buckets[host]
        for tier, items in enumerate(bucket):
            if items:
                return tier, int(items[0]["seq"])
        return 9, 2**63 - 1

    def pop_host(self, host: str) -> dict[str, Any] | None:
        bucket = self._buckets.get(host)
        if bucket is None:
            return None
        task = None
        for items in bucket:
            if items:
                task = items.popleft()
                break
        if not bucket[0] and not bucket[1]:
            del self._buckets[host]
        return task

    def drop_host(self, host: str) -> int:
        bucket = self._buckets.pop(host, None)
        if bucket is None:
            return 0
        return len(bucket[0]) + len(bucket[1])

    def export_state(self) -> tuple[list[dict[str, Any]], list[tuple[str, str]], int]:
        """Export queued tasks, known templates and sequence counter for checkpoints."""
        tasks: list[dict[str, Any]] = []
        for high, low in self._buckets.values():
            tasks.extend(dict(item) for item in high)
            tasks.extend(dict(item) for item in low)
        tasks.sort(key=lambda item: int(item.get("seq", 0)))
        return tasks, sorted(self._known_templates), int(self._seq)

    def restore_state(
        self,
        tasks: list[dict[str, Any]],
        known_templates: list[tuple[str, str]],
        seq: int = 0,
    ) -> None:
        """Restore queued tasks, known templates and sequence counter from a checkpoint."""
        self._buckets.clear()
        self._known_templates = {(str(h), str(s)) for h, s in known_templates}
        max_seq = int(seq or 0)
        for raw in sorted(tasks, key=lambda item: int(item.get("seq", 0))):
            task_seq = int(raw.get("seq", 0))
            max_seq = max(max_seq, task_seq)
            host = str(raw["host"])
            tier = int(raw.get("tier", 0))
            task = {
                "url": str(raw["url"]),
                "depth": int(raw.get("depth", 0)),
                "host": host,
                "skeleton": str(raw.get("skeleton", "")),
                "tier": tier,
                "seq": task_seq,
            }
            bucket = self._buckets.get(host)
            if bucket is None:
                bucket = [deque(), deque()]
                self._buckets[host] = bucket
            bucket[0 if tier == 0 else 1].append(task)
        self._seq = max_seq


def brain_audit(brain_obj: brain_mod.SiteBrain | None, *, decision_limit: int = 500) -> dict[str, Any]:
    """Return a JSON-serializable brain snapshot plus chronological audit trail."""
    if brain_obj is None:
        return {"enabled": False, "status": None, "decisions": []}
    return {
        "enabled": True,
        "status": brain_obj.status(include_paths=True),
        "decisions": brain_obj.decisions(limit=decision_limit),
    }


def _assess_html(
    html: str, *, title: str | None, meaningful_chars: int, previous_chars: int | None = None,
) -> signals.PageAssessment:
    return signals.assess_page(
        html, title=title, meaningful_chars=meaningful_chars, previous_chars=previous_chars,
    )


def crawl(
    seeds: list[str] | tuple[str, ...],
    *,
    outdir: Path | str | None = None,
    max_pages: int = 20,
    max_depth: int = 2,
    allow_external: bool = False,
    include: list[str] | None = None,
    exclude: list[str] | None = None,
    delay: float | None = None,
    timeout: float = 15.0,
    retries: int = 1,
    retry_base: float = 0.8,
    max_bytes: int = 3_000_000,
    respect_robots: bool = True,
    adaptive: bool = True,
    cache: cache_store.HttpCache | None = None,
    renderer: Callable[[str], Any] | None = None,
    render_mode: str = "auto",
    from_sitemap: bool = False,
    http_getter: Callable[..., Any] | None = None,
    throttle: AdaptiveThrottle | None = None,
    logger: Callable[[str], None] | None = print,
    allow_private: bool = False,
    policy: URLSecurityPolicy | None = None,
    max_queue: int = DEFAULT_MAX_QUEUE,
    max_seen: int = DEFAULT_MAX_SEEN,
    max_duration_s: float = DEFAULT_MAX_DURATION_S,
    robots_cache_ttl: float = 3600.0,
    brain: brain_mod.SiteBrain | None = None,
    brain_db: Path | str | None = None,
    workers: int | None = None,
    max_per_host: int | None = None,
    keepalive: bool = True,
    pool: transport.PinnedConnectionPool | None = None,
    pace: str = DEFAULT_PACE,
    rps: float | None = None,
    jitter: bool | None = None,
    circuit_breaker: bool | None = None,
    checkpoint_path: Path | str | None = None,
    resume: bool = False,
    stop_event: threading.Event | None = None,
    extra_headers: dict[str, str] | None = None,
    field_rules: dict[str, str] | None = None,
    export_csv: bool | str | Path = False,
) -> dict[str, Any]:
    """Host-bucketed concurrent polite crawl with site brain, pruning and change reports."""
    log = logger or (lambda _msg: None)
    if not seeds:
        raise ValueError("至少需要一个种子 URL")
    legacy_adaptive_off = (
        adaptive is False and circuit_breaker is None
        and pace == DEFAULT_PACE and rps is None and jitter is None
    )
    settings = resolve_pace(
        pace,
        workers=workers,
        max_per_host=max_per_host,
        delay=delay,
        rps=rps,
        jitter=jitter,
        adaptive=adaptive,
        circuit_breaker=False if legacy_adaptive_off else circuit_breaker,
    )
    active_brain = brain
    if active_brain is not None:
        settings["jitter"] = bool(active_brain.jitter)
        settings["adaptive"] = bool(active_brain.adaptive)
        settings["circuit_breaker"] = bool(active_brain.circuit_breaker)
        settings["risk_notice"] = _pace_risk_notice(settings)
    delay = settings["delay_s"]
    workers = settings["workers"]
    max_per_host = settings["max_per_host"]
    adaptive = settings["adaptive"]
    keepalive = bool(keepalive)
    active_policy = expert.policy_for(allow_private, policy=policy)
    cleaned_seeds: list[str] = []
    for seed in seeds:
        err = active_policy.validate_url(seed)
        if err:
            raise ValueError(f"URL 无效（{security.redact_url(str(seed))!r}）: {err}")
        canon = expert.canonicalize_url(seed, strip_tracking=True)
        if canon not in cleaned_seeds:
            cleaned_seeds.append(canon)
    includes = _compile_patterns(include)
    excludes = _compile_patterns(exclude)
    out = Path(outdir) if outdir else None
    pages_dir = out / "pages" if out else None
    changes_dir = out / "changes" if out else None
    if pages_dir:
        pages_dir.mkdir(parents=True, exist_ok=True)
    if changes_dir:
        changes_dir.mkdir(parents=True, exist_ok=True)

    started_at = _now_iso()
    t0 = time.perf_counter()
    usage_before = perf.usage_snapshot()
    monotonic0 = time.monotonic()
    cache_obj = cache if cache is not None else cache_store.HttpCache()
    legacy_throttle_supplied = throttle is not None
    throttle = throttle or AdaptiveThrottle(base_delay=delay, adaptive=adaptive)
    own_brain = False
    if active_brain is None and not legacy_throttle_supplied and not legacy_adaptive_off:
        active_brain = brain_mod.SiteBrain(
            db_path=brain_db,
            max_concurrency=max(workers, 1),
            jitter=settings["jitter"],
            adaptive=adaptive,
            circuit_breaker=settings["circuit_breaker"],
        )
        own_brain = True
    default_getter = http_getter is None
    getter = http_getter or expert.http_get
    scope_hosts = {_scope_key(seed) for seed in cleaned_seeds}
    seed_origins = {expert.origin_of(seed) for seed in cleaned_seeds}
    safe_extra_headers = dict(extra_headers) if extra_headers else {}
    active_field_rules = dict(field_rules) if field_rules else {}
    field_names = list(active_field_rules.keys())
    state_lock = threading.RLock()
    robots_guard = threading.Lock()
    origin_locks: dict[str, threading.Lock] = {}

    skipped = {
        "robots": 0, "filters": 0, "external": 0, "extensions": 0, "depth": 0,
        "duplicates": 0, "limits": 0, "pruned": 0, "stopped": 0,
    }
    frontier = TwoTierFrontier()
    seen: set[str] = set()
    dup_index = fingerprint.NearDuplicateIndex(threshold=NEAR_DUP_THRESHOLD)
    pages: list[dict[str, Any]] = []
    links_discovered = 0
    links_enqueued = 0
    next_index = 0
    pending_unassigned = 0
    resumed_from_checkpoint = False
    checkpoint_store: checkpoint_mod.CrawlCheckpoint | None = None
    checkpoint_file: str | None = None
    if checkpoint_path is not None:
        checkpoint_store = checkpoint_mod.CrawlCheckpoint(checkpoint_path)
        checkpoint_file = str(checkpoint_store.path)
    if resume and checkpoint_store is not None and checkpoint_store.has_snapshot():
        saved = checkpoint_store.load()
        if saved is not None:
            meta_saved = saved.get("meta") or {}
            frontier.restore_state(
                saved.get("frontier") or [],
                saved.get("known_templates") or [],
                int(meta_saved.get("seq") or 0),
            )
            seen = set(saved.get("seen") or set())
            pages = list(saved.get("pages") or [])
            saved_skipped = meta_saved.get("skipped") or {}
            for key_name in skipped:
                if key_name in saved_skipped:
                    skipped[key_name] = int(saved_skipped[key_name] or 0)
            links_discovered = int(meta_saved.get("links_discovered") or 0)
            links_enqueued = int(meta_saved.get("links_enqueued") or 0)
            next_index = max(
                int(meta_saved.get("next_index") or 0),
                max((int(page.get("index") or 0) for page in pages), default=0),
            )
            for page in pages:
                sim = int(page.get("simhash") or 0)
                if sim and page.get("useful") and not page.get("near_duplicate_of"):
                    dup_index.add(str(page.get("url") or ""), sim, content_sha256=page.get("content_sha256"))
            resumed_from_checkpoint = True
            log(f"→ 从检查点恢复：已完成 {len(pages)} 页，待抓 {len(frontier)} 页，已见 {len(seen)} 条 URL")
    if not resumed_from_checkpoint:
        seen = set(cleaned_seeds)
        for seed in cleaned_seeds:
            host_key = brain_mod.host_key_from_url(seed)
            frontier.push(seed, 0, host_key, signals.url_skeleton(seed), tier=0)
    else:
        for seed in cleaned_seeds:
            if seed not in seen:
                seen.add(seed)
                host_key = brain_mod.host_key_from_url(seed)
                frontier.push(seed, 0, host_key, signals.url_skeleton(seed), tier=0)

    def persist_checkpoint(status: str) -> None:
        if checkpoint_store is None:
            return
        with state_lock:
            tasks_snap, templates_snap, seq_snap = frontier.export_state()
            seen_snap = set(seen)
            pages_snap = list(pages)
            meta_snap = {
                "status": status,
                "seeds": cleaned_seeds,
                "skipped": dict(skipped),
                "links_discovered": links_discovered,
                "links_enqueued": links_enqueued,
                "next_index": next_index,
                "seq": seq_snap,
            }
        checkpoint_store.save_snapshot(meta_snap, tasks_snap, templates_snap, seen_snap, pages_snap)
    policies: dict[str, expert.RobotsPolicy] = {}
    robots_summaries: dict[str, dict[str, Any]] = {}
    robots_cache: dict[str, tuple[float, expert.RobotsPolicy]] = {}

    def deadline_reached() -> bool:
        return bool(max_duration_s and max_duration_s > 0 and time.monotonic() - monotonic0 >= float(max_duration_s))

    def policy_for(target: str) -> expert.RobotsPolicy:
        origin = expert.origin_of(target)
        with robots_guard:
            origin_lock = origin_locks.setdefault(origin, threading.Lock())
        with origin_lock:
            with robots_guard:
                if origin in policies:
                    return policies[origin]
            if default_getter:
                policy = expert.robots_for(
                    target, timeout=min(timeout, 10.0), ua=expert.UA, retries=0,
                    policy=active_policy, allow_private=active_policy.allow_private,
                    cache=robots_cache, ttl=robots_cache_ttl,
                )
            else:
                policy = expert.robots_for(
                    target, timeout=min(timeout, 10.0), ua=expert.UA, http_getter=getter, retries=0,
                )
            with robots_guard:
                policies[origin] = policy
                robots_summaries[origin] = policy.summary()
            return policy

    def register_candidate(
        canon: str, depth: int, *, tier: int | None = None, check_prune: bool = True,
    ) -> bool:
        try:
            host_key = brain_mod.host_key_from_url(canon)
        except ValueError:
            return False
        skeleton = signals.url_skeleton(canon)
        if check_prune and active_brain is not None and active_brain.is_pruned(host_key, skeleton, is_skeleton=True):
            skipped["pruned"] += 1
            return False
        frontier.push(canon, depth, host_key, skeleton, tier=tier)
        return True

    sitemap_info: dict[str, Any] | None = None
    if from_sitemap and not resumed_from_checkpoint:
        sitemap_errors: list[dict[str, Any]] = []
        found = 0
        added = 0
        for seed in cleaned_seeds:
            if default_getter:
                data = expert.discover_sitemaps(
                    seed, max_sitemaps=20, max_urls=max(1, min(5000, max_pages * 20)), timeout=timeout,
                    ua=expert.UA, policy=active_policy, allow_private=active_policy.allow_private,
                )
            else:
                data = expert.discover_sitemaps(
                    seed, max_sitemaps=20, max_urls=max(1, min(5000, max_pages * 20)), timeout=timeout,
                    ua=expert.UA, http_getter=getter,
                )
            found += int(data.get("urls_count") or 0)
            sitemap_errors.extend(data.get("errors") or [])
            for item in data.get("urls") or []:
                if added >= max_pages * 2:
                    break
                link = str(item.get("url") or "")
                if not link or active_policy.validate_url(link):
                    continue
                canon = expert.canonicalize_url(link, strip_tracking=True)
                if canon in seen:
                    continue
                if not allow_external and _scope_key(canon) not in scope_hosts:
                    skipped["external"] += 1
                    continue
                if BINARY_EXT_RE.search(urlsplit(canon).path or ""):
                    skipped["extensions"] += 1
                    continue
                if not _passes_filters(canon, includes, excludes):
                    skipped["filters"] += 1
                    continue
                with state_lock:
                    if len(seen) >= max(1, int(max_seen)) or len(frontier) >= max(1, int(max_queue)):
                        skipped["limits"] += 1
                        break
                    seen.add(canon)
                    if register_candidate(canon, 0, tier=0):
                        added += 1
        sitemap_info = {
            "requested": True, "urls_found": found, "added": added, "errors": sitemap_errors[:20],
        }

    def passes_filters(url: str) -> bool:
        return _passes_filters(url, includes, excludes)

    def in_scope(canon: str) -> bool:
        return allow_external or _scope_key(canon) in scope_hosts

    def enqueue_links(links: list[dict[str, Any]], depth: int, base_url: str) -> int:
        nonlocal links_enqueued
        added = 0
        if depth + 1 > max_depth:
            return 0
        with state_lock:
            for link in links[:5_000]:
                if len(frontier) >= max(1, int(max_queue)) or len(seen) >= max(1, int(max_seen)):
                    skipped["limits"] += 1
                    break
                if not isinstance(link, dict):
                    continue
                raw = str(link.get("url") or "")
                if not raw:
                    continue
                try:
                    if active_policy.validate_url(raw):
                        continue
                    canon = expert.canonicalize_url(raw, strip_tracking=True)
                except Exception:  # noqa: BLE001, S112 - malformed links are ignored
                    continue
                if canon in seen:
                    continue
                if not in_scope(canon):
                    skipped["external"] += 1
                    continue
                if BINARY_EXT_RE.search(urlsplit(canon).path or ""):
                    skipped["extensions"] += 1
                    continue
                if not passes_filters(canon):
                    skipped["filters"] += 1
                    continue
                seen.add(canon)
                if register_candidate(canon, depth + 1):
                    added += 1
            links_enqueued += added
        return added

    max_pages = max(1, int(max_pages))

    def reserve_index() -> int:
        nonlocal next_index, pending_unassigned
        with state_lock:
            next_index += 1
            pending_unassigned = max(0, pending_unassigned - 1)
            return next_index

    def worker_entry(task: dict[str, Any]) -> dict[str, Any]:
        nonlocal pending_unassigned
        assigned = False
        try:
            url = task["url"]
            if respect_robots:
                try:
                    policy = policy_for(url)
                except Exception as exc:  # noqa: BLE001 - robots fail-closed
                    with state_lock:
                        skipped["robots"] += 1
                        pending_unassigned = max(0, pending_unassigned - 1)
                    log(f"  robots 检查失败，按禁止处理: {security.redact_url(url)}（{type(exc).__name__}）")
                    return {"kind": "robots"}
                if not policy.allows(url):
                    with state_lock:
                        skipped["robots"] += 1
                        pending_unassigned = max(0, pending_unassigned - 1)
                    log(f"  robots 跳过: {security.redact_url(url)}（{policy.mode}，HTTP {policy.status}）")
                    return {"kind": "robots"}
            index = reserve_index()
            assigned = True
            return process_task(task, index)
        except Exception as exc:  # noqa: BLE001 - worker isolation keeps scheduler alive
            if not assigned:
                with state_lock:
                    pending_unassigned = max(0, pending_unassigned - 1)
            log(f"  页面任务异常 {security.redact_url(str(task.get('url') or ''))}: {type(exc).__name__}: {security.redact_text(str(exc))}")
            return {"kind": "error", "error": f"{type(exc).__name__}: {safe_redact(exc)}"}

    def safe_redact(exc: Exception) -> str:
        return security.redact_text(str(exc))

    def process_task(task: dict[str, Any], index: int) -> dict[str, Any]:
        nonlocal links_discovered
        url = task["url"]
        depth = int(task.get("depth", 0))
        host = _host(url)
        brain_host = task["host"]
        robots_delay = 0.0
        if respect_robots:
            with robots_guard:
                policy = policies.get(expert.origin_of(url))
            if policy is not None and policy.crawl_delay:
                robots_delay = _safe_delay(policy.crawl_delay)
        base_delay = max(_safe_delay(delay), robots_delay)
        record: dict[str, Any] = {
            "index": index, "url": security.redact_url(url), "final_url": security.redact_url(url), "depth": depth,
            "status": None, "ok": False, "useful": False, "kind": "html",
            "title": None, "byline": None, "excerpt": None,
            "word_count": 0, "reading_minutes": 0.0, "meaningful_chars": 0,
            "text_chars": 0, "link_density": 0.0,
            "links_found": 0, "links_enqueued": 0,
            "content_sha256": None, "simhash": None,
            "change": None, "not_modified": False, "near_duplicate_of": None,
            "diff": None, "markdown": None, "render": "http",
            "http_attempts": [], "elapsed_s": 0.0, "error": None, "note": "",
        }
        page_start = time.perf_counter()
        try:
            previous = cache_obj.load(url) if cache_obj.enabled else None
        except Exception as exc:  # noqa: BLE001 - cache read is optional
            previous = None
            log(f"  [{index}] 读取缓存失败，按无缓存继续: {type(exc).__name__}: {security.redact_text(str(exc))}")
        req_headers = cache_store.conditional_headers(previous)
        if safe_extra_headers:
            try:
                if expert.origin_of(url) in seed_origins:
                    for hname, hval in safe_extra_headers.items():
                        req_headers.setdefault(hname, hval)
            except Exception:  # noqa: BLE001, S110 - skip auth headers on malformed origin
                pass
        previous_chars = int(previous.get("meaningful_chars") or 0) if previous else None

        def assessor(res_obj: Any) -> signals.PageAssessment | None:
            if res_obj.status is not None and 200 <= int(res_obj.status) < 300 and is_html_response(res_obj):
                html_a = res_obj.text()
                final_a = res_obj.final_url or url
                meta_a = expert.extract_html_metadata(html_a, final_a)
                info_a = readable.extract_readable(html_a, final_a)
                res_obj._omni_initial_meta = meta_a  # type: ignore[attr-defined]
                res_obj._omni_initial_info = info_a  # type: ignore[attr-defined]
                return _assess_html(
                    html_a, title=meta_a.get("title"),
                    meaningful_chars=int(info_a.get("meaningful_chars") or 0), previous_chars=previous_chars,
                )
            return None

        try:
            res, attempts = fetch_with_retries(
                url, http_getter=(None if default_getter else getter), headers=req_headers, timeout=timeout,
                max_bytes=max_bytes, retries=retries, retry_base=retry_base, throttle=throttle, host=host,
                base_delay=base_delay, robots_delay_s=robots_delay, sleep=throttle.sleep, policy=active_policy,
                allow_private=active_policy.allow_private, brain=active_brain, brain_host=brain_host,
                keepalive=keepalive, pool=pool, page_assessor=(assessor if active_brain is not None else None),
            )
        except Exception as exc:  # noqa: BLE001 - failed page is recorded and crawl continues
            record["error"] = security.redact_text(f"{type(exc).__name__}: {exc}")
            record["elapsed_s"] = round(time.perf_counter() - page_start, 2)
            with state_lock:
                pages.append(record)
            log(f"[{index}/{max_pages}] 失败 {record['url']} | {record['error']}")
            return {"kind": "page", "record": record}
        for att in attempts:
            if isinstance(att, dict) and att.get("error"):
                att["error"] = security.redact_text(str(att["error"]))
        record["http_attempts"] = attempts
        record["status"] = res.status
        final_raw_url = res.final_url or url
        record["final_url"] = security.redact_url(final_raw_url)
        record["bytes"] = len(res.body or b"")
        content_type = ((res.headers or {}).get("content-type") or "").split(";", 1)[0].strip().lower()
        record["content_type"] = content_type or None
        redirects = []
        for hop in (getattr(res, "redirects", None) or []):
            if isinstance(hop, dict):
                redirects.append({
                    "status": hop.get("status"),
                    "from": security.redact_url(str(hop.get("from") or "")),
                    "to": security.redact_url(str(hop.get("to") or "")),
                })
        if redirects:
            record["redirects"] = redirects
            if final_raw_url != url:
                record["final_url_redirected"] = True

        def finish(record_obj: dict[str, Any], message: str) -> dict[str, Any]:
            record_obj["elapsed_s"] = round(time.perf_counter() - page_start, 2)
            with state_lock:
                pages.append(record_obj)
            log(message)
            return {"kind": "page", "record": record_obj}

        # 重定向后的最终地址重新做安全策略、站点范围与 robots 复核（自定义 getter 也要复核）。
        if res.status is not None and final_raw_url != url:
            sec_err = active_policy.validate_url(final_raw_url)
            if sec_err:
                record["error"] = f"重定向后的地址被安全策略拒绝: {sec_err}"
                return finish(record, f"[{index}/{max_pages}] 拒绝重定向结果 {record['url']} -> {record['final_url']}")
            try:
                final_canon = expert.canonicalize_url(final_raw_url, strip_tracking=True)
            except Exception as exc:  # noqa: BLE001 - invalid redirect target
                record["error"] = f"重定向后的地址无效: {exc}"
                return finish(record, f"[{index}/{max_pages}] 无效重定向结果 {record['url']}")
            if not in_scope(final_canon):
                with state_lock:
                    skipped["external"] += 1
                record["error"] = "重定向目标超出允许站点范围（可开启 allow_external 放行）"
                return finish(record, f"[{index}/{max_pages}] 重定向越界拒绝 {record['url']} -> {record['final_url']}")
            if not passes_filters(final_canon):
                with state_lock:
                    skipped["filters"] += 1
                record["error"] = "重定向目标被 include/exclude 过滤规则排除"
                return finish(record, f"[{index}/{max_pages}] 重定向被过滤 {record['url']}")
            if respect_robots and not policy_for(final_raw_url).allows(final_raw_url):
                with state_lock:
                    skipped["robots"] += 1
                record["error"] = "重定向目标被 robots.txt 禁止"
                return finish(record, f"[{index}/{max_pages}] 重定向目标 robots 拒绝 {record['url']} -> {record['final_url']}")
            if default_getter:
                try:
                    active_policy.check_url(final_raw_url, resolve=True)
                except Exception as exc:  # noqa: BLE001 - redirect revalidation fail-closed
                    record["error"] = f"重定向后的地址被安全策略拒绝: {exc}"
                    return finish(record, f"[{index}/{max_pages}] 重定向安全复核拒绝 {record['url']}")

        if res.status == 304:
            if not previous:
                record["error"] = "收到 304 Not Modified，但本地没有可用缓存快照"
                return finish(record, f"[{index}/{max_pages}] 304 无缓存 {record['url']}")
            entry = cache_store.touch_entry(previous, status=304, now=time.time())
            new_etag = (res.headers or {}).get("etag")
            new_lm = (res.headers or {}).get("last-modified")
            if new_etag:
                entry["etag"] = str(new_etag).strip()
            if new_lm:
                entry["last_modified"] = str(new_lm).strip()
            if cache_obj.enabled:
                try:
                    cache_obj.save(url, entry)
                except Exception as exc:  # noqa: BLE001 - cache write optional
                    log(f"  [{index}] 缓存写回失败: {type(exc).__name__}: {security.redact_text(str(exc))}")
            cached_text = str(previous.get("text") or "")
            meaningful = int(previous.get("meaningful_chars") or 0)
            if not meaningful and cached_text:
                meaningful = len(re.findall(r"[^\W_]", cached_text))
            simhash = int(previous.get("simhash") or 0) or fingerprint.simhash64(cached_text)
            record.update({
                "ok": True, "useful": meaningful >= MIN_USEFUL_CHARS,
                "not_modified": True, "change": "unchanged",
                "title": previous.get("title"), "byline": previous.get("byline"),
                "excerpt": previous.get("excerpt"), "word_count": int(previous.get("word_count") or 0),
                "reading_minutes": previous.get("reading_minutes") or 0.0,
                "meaningful_chars": meaningful, "text_chars": int(previous.get("text_chars") or len(cached_text)),
                "link_density": previous.get("link_density") or 0.0,
                "content_sha256": previous.get("content_sha256"), "simhash": simhash,
                "render": previous.get("render") or "http",
                "note": "304 Not Modified：复用本地缓存快照",
            })
            if simhash and record["useful"] and fingerprint.dedupe_eligible(
                cached_text, meaningful_chars=meaningful, link_density=float(previous.get("link_density") or 0.0)
            ):
                with state_lock:
                    existing = dup_index.find(simhash)
                    if existing is not None:
                        record["near_duplicate_of"] = existing["url"]
                    else:
                        dup_index.add(security.redact_url(url), simhash)
            if active_brain is not None:
                active_brain.record_page(
                    brain_host, url=url, meaningful_chars=meaningful,
                    near_duplicate=bool(record["near_duplicate_of"]), useful=bool(record["useful"]),
                )
            cached_links = previous.get("links") if isinstance(previous.get("links"), list) else []
            safe_cached_links: list[dict[str, Any]] = []
            for link in cached_links:
                if not isinstance(link, dict):
                    continue
                raw_link = str(link.get("url") or "")
                if not raw_link or active_policy.validate_url(raw_link):
                    continue
                try:
                    canon_link = expert.canonicalize_url(raw_link, strip_tracking=True)
                except Exception:  # noqa: BLE001, S112 - malformed cached link
                    continue
                if not in_scope(canon_link) or not passes_filters(canon_link):
                    continue
                if respect_robots:
                    try:
                        if not policy_for(raw_link).allows(raw_link):
                            continue
                    except Exception:  # noqa: BLE001, S112 - skip unsafe robots target
                        continue
                safe_cached_links.append({"url": raw_link, "text": link.get("text")})
            record["links_found"] = len(cached_links)
            record["links_enqueued"] = enqueue_links(safe_cached_links, depth, final_raw_url)
            if pages_dir and record["useful"] and not record["near_duplicate_of"]:
                md_path = pages_dir / f"{index:03d}-{_page_slug(url)}.md"
                cached_md = str(previous.get("markdown") or "")
                md_path.write_text(
                    f"<!-- omnicrawl crawl\nurl: {security.redact_url(final_raw_url)}\nfetched_at: {_now_iso()}\nchange: unchanged (304)\n-->\n\n{cached_md}\n",
                    encoding="utf-8",
                )
                record["markdown"] = str(md_path)
            return finish(record, f"[{index}/{max_pages}] 304 未变 {record['url']} | {record['title'] or '-'} | {meaningful}字（缓存）")

        if res.error is not None or res.status is None or not (200 <= int(res.status) < 300):
            record["error"] = security.redact_text(str(res.error or f"HTTP {res.status}"))
            return finish(record, f"[{index}/{max_pages}] 失败 HTTP {res.status} {record['url']} | {record['error']}")

        if not is_html_response(res):
            record.update({
                "ok": True, "useful": False, "kind": "non-html",
                "note": f"非 HTML 内容（{content_type or '未知类型'}），未提取正文",
            })
            return finish(record, f"[{index}/{max_pages}] 跳过非 HTML {record['url']} | {content_type or '未知类型'} | {record['bytes']} 字节")

        html = res.text()
        final_url = final_raw_url
        meta = getattr(res, "_omni_initial_meta", None) or expert.extract_html_metadata(html, final_url)
        info = getattr(res, "_omni_initial_info", None) or readable.extract_readable(html, final_url)
        render_label = "http"
        render_attempted = False

        forced_render = render_mode in ("fast", "stealth")
        needs_render = forced_render or (
            not info.get("ssr_fallback")
            and readable.looks_like_js_shell(html, info.get("meaningful_chars", 0))
        )
        if render_mode != "off" and renderer is not None and needs_render:
            log(f"  [{index}] {'按要求渲染' if forced_render else '检测到 JS 空壳，尝试浏览器渲染回退'}: {record['url']}")
            render_attempted = True
            try:
                rendered_html, engine_label = _normalize_render(renderer(final_url))
            except Exception as exc:  # noqa: BLE001 - optional renderer failure is recorded
                rendered_html, engine_label = None, "error"
                record["render_error"] = security.redact_text(f"{type(exc).__name__}: {exc}")
            if rendered_html:
                rendered_info = readable.extract_readable(rendered_html, final_url)
                if forced_render or rendered_info.get("meaningful_chars", 0) >= info.get("meaningful_chars", 0):
                    html = rendered_html
                    meta = expert.extract_html_metadata(html, final_url)
                    info = readable.extract_readable(html, final_url)
                    render_label = engine_label
                    record["render"] = render_label
                    log(f"  [{index}] 渲染成功（{render_label}）: {info.get('meaningful_chars', 0)} 有效字")

        text_value = str(info.get("text") or "")
        raw_meaningful = int(info.get("meaningful_chars") or 0)
        meaningful = raw_meaningful
        useful = meaningful >= MIN_USEFUL_CHARS
        simhash = fingerprint.simhash64(text_value) if text_value else 0
        final_assessment = _assess_html(
            html, title=meta.get("title"), meaningful_chars=raw_meaningful, previous_chars=previous_chars,
        )
        etag = (res.headers or {}).get("etag", "")
        last_modified = (res.headers or {}).get("last-modified", "")
        links = [item for item in (meta.get("links") or []) if isinstance(item, dict) and item.get("url")]
        link_entries = [{"url": item["url"], "text": str(item.get("text") or "")[:200]} for item in links[:500]]
        entry = cache_store.build_entry(
            url, info, status=res.status, etag=etag, last_modified=last_modified,
            previous=previous, now=time.time(), extra={"links": link_entries, "render": render_label},
        )
        if not cache_obj.enabled:
            entry["runs"] = 1
            entry["changes"] = 0
        cacheable, cache_reason = cache_store.response_cache_policy(res.headers or {})
        degraded_note = ""
        old_text = str(previous.get("text") or "") if previous else ""
        if cache_obj.enabled and previous is not None:
            replace_ok, replace_note = cache_store.should_replace_snapshot(
                previous, {"meaningful_chars": meaningful, "text_chars": len(text_value),
                           "link_density": info.get("link_density") or 0.0}
            )
            if not replace_ok:
                degraded_note = replace_note or "新页面质量下降，保留旧快照"
                # 疑似登录墙/验证页/骤降页面：不覆盖旧快照，报告沿用旧快照的正文与链接。
                text_value = old_text
                meaningful = int(previous.get("meaningful_chars") or len(re.findall(r"[^\W_]", text_value)))
                useful = meaningful >= MIN_USEFUL_CHARS
                simhash = int(previous.get("simhash") or 0) or (fingerprint.simhash64(text_value) if text_value else 0)
                etag = str(previous.get("etag") or "")
                last_modified = str(previous.get("last_modified") or "")
                links = []
                link_entries = []
                entry["content_sha256"] = previous.get("content_sha256")
                entry["title"] = previous.get("title")
                entry["byline"] = previous.get("byline")
                entry["excerpt"] = previous.get("excerpt")
                entry["word_count"] = previous.get("word_count")
                entry["reading_minutes"] = previous.get("reading_minutes")
                entry["link_density"] = previous.get("link_density")
                entry["text_chars"] = previous.get("text_chars")
        if cache_obj.enabled and cacheable and not degraded_note:
            try:
                cache_obj.save(url, entry)
            except Exception as exc:  # noqa: BLE001 - cache write optional
                log(f"  [{index}] 缓存写入失败（不覆盖旧快照）: {type(exc).__name__}: {security.redact_text(str(exc))}")
        elif cache_obj.enabled and not cacheable:
            record["cache_skipped"] = cache_reason or "响应不允许缓存"

        if previous is None:
            change = "new"
        elif degraded_note or previous.get("content_sha256") == entry["content_sha256"]:
            change = "unchanged"
        else:
            change = "changed"
        if change == "changed" and old_text and text_value:
            diff_text = unified_diff(old_text, text_value)
            if diff_text and changes_dir:
                diff_path = changes_dir / f"{index:03d}-{_page_slug(url)}.diff"
                diff_path.write_text(diff_text + "\n", encoding="utf-8")
                record["diff"] = str(diff_path)
            elif diff_text:
                record["diff_preview"] = diff_text[:2_000]

        near_duplicate_of = None
        if simhash and useful and fingerprint.dedupe_eligible(
            text_value, meaningful_chars=meaningful, link_density=float(info.get("link_density") or 0.0)
        ):
            with state_lock:
                existing = dup_index.find(simhash)
                if existing is not None:
                    near_duplicate_of = existing["url"]
                else:
                    dup_index.add(security.redact_url(url), simhash, content_sha256=entry["content_sha256"])

        if active_brain is not None:
            rendered_flag: bool | None = None
            if render_attempted:
                rendered_flag = render_label != "http"
            path_profile = active_brain.record_page(
                brain_host, url=url, assessment=final_assessment, meaningful_chars=raw_meaningful,
                near_duplicate=bool(near_duplicate_of), useful=bool(useful), rendered=rendered_flag,
            )
            if path_profile.pruned_now:
                log(f"  [{index}] 路径模板已自动剪枝: {path_profile.skeleton}（连续低价值页面达到阈值）")

        markdown_value = str(previous.get("markdown") or "") if degraded_note else readable.compose_markdown(info)
        md_path = None
        if pages_dir and useful and markdown_value and not near_duplicate_of:
            path = pages_dir / f"{index:03d}-{_page_slug(url)}.md"
            path.write_text(
                f"<!-- omnicrawl crawl\nurl: {security.redact_url(final_url)}\nfetched_at: {_now_iso()}\nchange: {change}\ncontent_sha256: {entry['content_sha256']}\n-->\n\n{markdown_value}\n",
                encoding="utf-8",
            )
            md_path = str(path)

        note = "" if useful else "正文过短或未识别到主要内容"
        if degraded_note:
            note = (note + "；" if note else "") + degraded_note
        if record.get("cache_skipped"):
            note = (note + "；" if note else "") + f"未写入缓存（{record['cache_skipped']}）"
        display_info = info if not degraded_note else entry
        record.update({
            "ok": True, "useful": useful, "kind": "html",
            "title": display_info.get("title") or (None if degraded_note else meta.get("title")),
            "byline": display_info.get("byline"), "excerpt": display_info.get("excerpt"),
            "word_count": int(display_info.get("word_count") or 0),
            "reading_minutes": display_info.get("reading_minutes") or 0.0,
            "meaningful_chars": meaningful, "text_chars": len(text_value) if not degraded_note else int(entry.get("text_chars") or 0),
            "link_density": display_info.get("link_density") or 0.0,
            "links_found": len(links),
            "content_sha256": entry["content_sha256"], "simhash": simhash,
            "change": change, "near_duplicate_of": near_duplicate_of,
            "markdown": md_path, "render": render_label,
            "etag": etag or None, "last_modified": last_modified or None,
            "note": note,
        })
        if active_field_rules:
            ssr_payload = None
            if any(rule.startswith("ssr:") for rule in active_field_rules.values()):
                extracted_ssr = readable.extract_ssr_data(html)
                if extracted_ssr is not None:
                    ssr_payload = extracted_ssr["data"]
            record["fields"] = config_export.extract_fields(
                html, active_field_rules, meta=meta, ssr_data=ssr_payload,
            )
        record["links_enqueued"] = enqueue_links(links, depth, final_url)
        with state_lock:
            links_discovered += len(links)
        dup_note = f" | 近重复于 {near_duplicate_of}" if near_duplicate_of else ""
        render_note = f" | 渲染 {render_label}" if render_label != "http" else ""
        return finish(record, f"[{index}/{max_pages}] {res.status} d{depth} {change} | {record['title'] or '(无标题)'} | {meaningful}字{render_note}{dup_note} | {record['url']}")

    inflight: dict[Future[dict[str, Any]], dict[str, Any]] = {}
    busy_by_host: dict[str, int] = {}
    observed_global_max = 0
    observed_per_host: dict[str, int] = {}
    deadline_done = False
    interrupted = False
    max_workers = max(1, workers)
    executor = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="omni-crawl")
    try:
        while True:
            if stop_event is not None and stop_event.is_set() and not interrupted:
                interrupted = True
                log("  收到停止信号，正在等待在途请求完成并保存检查点...")
            if active_brain is not None:
                active_brain.poll_memory()
            done = [future for future in list(inflight) if future.done()]
            if done:
                for future in done:
                    task_done = inflight.pop(future)
                    host_done = task_done["host"]
                    remaining_busy = busy_by_host.get(host_done, 0) - 1
                    if remaining_busy > 0:
                        busy_by_host[host_done] = remaining_busy
                    else:
                        busy_by_host.pop(host_done, None)
                    try:
                        future.result()
                    except Exception as exc:  # noqa: BLE001 - worker isolation
                        log(f"  页面任务异常 {security.redact_url(str(task_done.get('url') or ''))}: {type(exc).__name__}: {security.redact_text(str(exc))}")
                if checkpoint_store is not None:
                    persist_checkpoint("interrupted" if interrupted else "running")
                continue
            if active_brain is not None and active_brain.circuit_breaker:
                for host_candidate in frontier.hosts():
                    profile_candidate = active_brain.host_profile(host_candidate)
                    if profile_candidate is not None and profile_candidate.state == brain_mod.STOPPED_FOR_SAFETY:
                        dropped_count = frontier.drop_host(host_candidate)
                        if dropped_count:
                            with state_lock:
                                skipped["stopped"] += dropped_count
                            log(f"  站点 {host_candidate} 已进入 STOPPED_FOR_SAFETY，丢弃剩余 {dropped_count} 个队列任务")
            if not deadline_done and not interrupted and deadline_reached():
                deadline_done = True
                with state_lock:
                    skipped["limits"] += 1
                log(f"  已到总时长上限 {max_duration_s:g}s，停止继续抓取")
            effective_limit = max_workers
            if active_brain is not None:
                effective_limit = max(1, min(max_workers, active_brain.effective_concurrency))
            if not deadline_done and not interrupted:
                while len(inflight) < effective_limit and len(frontier) > 0:
                    with state_lock:
                        if next_index + pending_unassigned >= max_pages:
                            break
                        pending_snapshot = next_index + pending_unassigned
                    if pending_snapshot >= max_pages:
                        break
                    ready_hosts: list[str] = []
                    for host_candidate in frontier.hosts():
                        if busy_by_host.get(host_candidate, 0) >= max_per_host:
                            continue
                        if active_brain is not None:
                            profile_candidate = active_brain.host_profile(host_candidate)
                            if active_brain.circuit_breaker and profile_candidate is not None and (
                                profile_candidate.state == brain_mod.STOPPED_FOR_SAFETY
                            ):
                                continue
                            ready_in = active_brain.next_ready_in(host_candidate)
                            if ready_in is None or ready_in > 0.0:
                                continue
                            if active_brain.circuit_breaker and profile_candidate is not None and profile_candidate.state in (
                                brain_mod.OPEN, brain_mod.HALF_OPEN,
                            ) and busy_by_host.get(host_candidate, 0) > 0:
                                continue
                        ready_hosts.append(host_candidate)
                    if not ready_hosts:
                        break
                    chosen_host = min(ready_hosts, key=lambda item: (frontier.head_priority(item), item))
                    task = frontier.pop_host(chosen_host)
                    if task is None:
                        break
                    if active_brain is not None and active_brain.is_pruned(
                        chosen_host, str(task.get("skeleton") or ""), is_skeleton=True,
                    ):
                        with state_lock:
                            skipped["pruned"] += 1
                        log(f"  跳过已剪枝模板 {chosen_host}{task.get('skeleton') or ''}")
                        continue
                    with state_lock:
                        pending_unassigned += 1
                    busy_by_host[chosen_host] = busy_by_host.get(chosen_host, 0) + 1
                    observed_per_host[chosen_host] = max(observed_per_host.get(chosen_host, 0), busy_by_host[chosen_host])
                    future = executor.submit(worker_entry, task)
                    inflight[future] = task
                    observed_global_max = max(observed_global_max, len(inflight))
            if not inflight:
                if deadline_done or interrupted or not frontier:
                    break
                with state_lock:
                    if next_index + pending_unassigned >= max_pages:
                        break
                waits: list[float] = []
                if active_brain is not None:
                    for host_candidate in frontier.hosts():
                        ready_in = active_brain.next_ready_in(host_candidate)
                        if ready_in is not None and ready_in > 0.0:
                            waits.append(ready_in)
                if not waits:
                    break
                sleep_for = min(waits)
                if max_duration_s and max_duration_s > 0:
                    remaining = float(max_duration_s) - (time.monotonic() - monotonic0)
                    sleep_for = min(sleep_for, max(0.0, remaining))
                if sleep_for > 0.0:
                    time.sleep(min(sleep_for, 0.05))
                continue
            wait_timeout = 0.05
            completed, _ = wait(list(inflight), timeout=wait_timeout, return_when=FIRST_COMPLETED)
            if completed:
                for future in completed:
                    task_done = inflight.pop(future)
                    host_done = task_done["host"]
                    remaining_busy = busy_by_host.get(host_done, 0) - 1
                    if remaining_busy > 0:
                        busy_by_host[host_done] = remaining_busy
                    else:
                        busy_by_host.pop(host_done, None)
                    try:
                        future.result()
                    except Exception as exc:  # noqa: BLE001 - worker isolation
                        log(f"  页面任务异常 {security.redact_url(str(task_done.get('url') or ''))}: {type(exc).__name__}: {security.redact_text(str(exc))}")
                if checkpoint_store is not None:
                    persist_checkpoint("interrupted" if interrupted else "running")
    finally:
        executor.shutdown(wait=True, cancel_futures=False)
        if checkpoint_store is not None:
            try:
                persist_checkpoint("interrupted" if interrupted else "completed")
            finally:
                checkpoint_store.close()

    pages.sort(key=lambda page: int(page.get("index") or 0))
    elapsed = round(time.perf_counter() - t0, 2)
    useful_pages = sum(1 for page in pages if page.get("useful"))
    failed_pages = sum(1 for page in pages if not page.get("ok"))
    change_counts = {
        "new": sum(1 for page in pages if page.get("change") == "new"),
        "changed": sum(1 for page in pages if page.get("change") == "changed"),
        "unchanged": sum(1 for page in pages if page.get("change") == "unchanged"),
    }
    not_modified = sum(1 for page in pages if page.get("not_modified"))
    near_duplicates = sum(1 for page in pages if page.get("near_duplicate_of"))
    ok = useful_pages > 0
    if interrupted:
        reason = f"收到停止信号，已优雅停机并保存进度（已完成 {len(pages)} 页，剩余队列 {len(frontier)} 页）"
    elif not pages:
        reason = "没有抓取任何页面（可能被 robots.txt、过滤规则或空 sitemap 阻断）"
    elif useful_pages == 0:
        reason = "没有提取到可用正文（页面过短、非 HTML、失败或未通过质量阈值）"
    elif failed_pages:
        reason = f"部分成功：{useful_pages} 页可用，{failed_pages} 页失败"
    else:
        reason = ""
    files: dict[str, str] = {}
    if out:
        jsonl_path = out / "pages.jsonl"
        jsonl_path.write_text(
            "".join(json.dumps(page, ensure_ascii=False) + "\n" for page in pages), encoding="utf-8",
        )
        files = {
            "pages_jsonl": str(jsonl_path),
            "pages_dir": str(pages_dir) if pages_dir else "",
            "changes_dir": str(changes_dir) if changes_dir else "",
            "report_json": str(out / "report.json"),
            "report_md": str(out / "report.md"),
        }
    if export_csv:
        csv_target = (out / "pages.csv") if export_csv is True else Path(export_csv)
        if out or export_csv is not True:
            config_export.write_pages_csv(pages, csv_target, field_names=field_names)
            files["pages_csv"] = str(csv_target)
    brain_payload = brain_audit(active_brain)
    if pool is not None:
        pool_snapshot = pool.snapshot()
    elif keepalive:
        pool_snapshot = transport.pool_stats()
    else:
        pool_snapshot = {"enabled": False, "requests": 0, "connections_created": 0, "connections_reused": 0}
    site_states = {
        str(row.get("host")): str(row.get("state"))
        for row in ((brain_payload.get("status") or {}).get("hosts") or [])
        if row.get("host")
    }
    concurrency_payload = {
        "workers": max_workers,
        "max_per_host": max_per_host,
        "effective_limit": active_brain.effective_concurrency if active_brain is not None else max_workers,
        "global_max_observed": observed_global_max,
        "per_host_max_observed": dict(sorted(observed_per_host.items())),
    }
    report = {
        "mode": "crawl",
        "ok": ok,
        "partial": failed_pages > 0 or interrupted,
        "interrupted": interrupted,
        "resumed": resumed_from_checkpoint,
        "checkpoint": checkpoint_file,
        "reason": reason,
        "seeds": cleaned_seeds,
        "started_at": started_at,
        "elapsed_s": elapsed,
        "pace": dict(settings),
        "risk_notice": settings["risk_notice"],
        "config": {
            "max_pages": max_pages, "max_depth": max_depth, "same_host": not allow_external,
            "include": list(include or []), "exclude": list(exclude or []),
            "pace": settings["pace"], "delay_s": delay, "rps": settings["rps"],
            "jitter": settings["jitter"], "circuit_breaker": settings["circuit_breaker"],
            "risk_notice": settings["risk_notice"],
            "timeout_s": timeout, "retries": retries, "max_bytes": max_bytes,
            "respect_robots": respect_robots, "adaptive": adaptive,
            "cache_enabled": bool(cache_obj.enabled), "render": render_mode,
            "from_sitemap": from_sitemap, "near_dup_threshold": NEAR_DUP_THRESHOLD,
            "allow_private": bool(active_policy.allow_private),
            "max_queue": int(max_queue), "max_seen": int(max_seen),
            "max_duration_s": float(max_duration_s), "robots_cache_ttl_s": robots_cache_ttl,
            "workers": max_workers, "max_per_host": max_per_host,
            "keepalive": keepalive, "brain_enabled": active_brain is not None,
            "extra_header_names": sorted(safe_extra_headers),
            "fields": field_names,
            "export_csv": bool(export_csv),
        },
        "stats": {
            "pages_fetched": len(pages), "useful_pages": useful_pages, "failed_pages": failed_pages,
            "new": change_counts["new"], "changed": change_counts["changed"], "unchanged": change_counts["unchanged"],
            "not_modified_304": not_modified, "near_duplicates": near_duplicates,
            "links_discovered": links_discovered, "links_enqueued": links_enqueued,
            "robots_skipped": skipped["robots"], "frontier_limits_hit": skipped["limits"],
            "queue_remaining": len(frontier), "pruned_skipped": skipped["pruned"],
            "stopped_skipped": skipped["stopped"], "max_concurrency_observed": observed_global_max,
        },
        "skipped": skipped,
        "pages": pages,
        "robots": robots_summaries,
        "sitemap": sitemap_info,
        "throttle": throttle.snapshot(),
        "cache": cache_obj.stats(),
        "brain": brain_payload,
        "site_states": site_states,
        "site_state": site_states.get(cleaned_seeds[0].split("/")[2]) if len(site_states) == 1 else None,
        "audit": {
            "decision_log": brain_payload.get("decisions") or [],
            "decision_count": len(brain_payload.get("decisions") or []),
        },
        "concurrency": concurrency_payload,
        "transport": pool_snapshot,
        "performance": perf.build_performance(
            time.perf_counter() - t0, usage_before, perf.usage_snapshot(),
            pages=len(pages), successes=sum(1 for page in pages if page.get("ok")),
            cache_stats=cache_obj.stats(),
        ),
        "files": files,
    }
    if own_brain and active_brain is not None:
        active_brain.close()
    return report

def _passes_filters(url: str, includes: list[re.Pattern[str]], excludes: list[re.Pattern[str]]) -> bool:
    if excludes and any(pattern.search(url) for pattern in excludes):
        return False
    return not (includes and not any(pattern.search(url) for pattern in includes))


def render_crawl_markdown(report: dict[str, Any]) -> str:
    stats = report.get("stats") or {}
    config = report.get("config") or {}
    lines = [
        "# 站点递归采集报告",
        "",
        f"- 结果: {'成功' if report.get('ok') else '失败'}"
        + (f"（{report.get('reason')}）" if report.get("reason") else ""),
        f"- 种子: {', '.join(report.get('seeds') or [])}",
        (
            f"- 抓取页面: {stats.get('pages_fetched', 0)} / 上限 {config.get('max_pages')}，"
            f"可用正文 {stats.get('useful_pages', 0)}，失败 {stats.get('failed_pages', 0)}"
        ),
        (
            f"- 变更: 新增 {stats.get('new', 0)} / 变化 {stats.get('changed', 0)} / 未变 {stats.get('unchanged', 0)}"
            f"（其中 304 未修改 {stats.get('not_modified_304', 0)}）"
        ),
        f"- 近重复页面: {stats.get('near_duplicates', 0)}；robots 跳过: {stats.get('robots_skipped', 0)}",
        f"- 发现链接: {stats.get('links_discovered', 0)}，入队 {stats.get('links_enqueued', 0)}",
        f"- 耗时: {report.get('elapsed_s', 0)}s",
        *(
            [f"- 状态: 已中断并保存检查点（`{report.get('checkpoint')}`）"]
            if report.get("interrupted")
            else ([f"- 检查点: `{report.get('checkpoint')}`"] if report.get("checkpoint") else [])
        ),
        *(
            ["- 续跑: 是（从检查点恢复）"]
            if report.get("resumed")
            else []
        ),
        "",
        "## 页面",
        "",
        "| # | 状态 | 深度 | 变更 | 字符 | 标题 | URL |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for page in report.get("pages") or []:
        title = str(page.get("title") or "").replace("|", "\\|")[:80] or "(无标题)"
        url = str(page.get("url") or "").replace("|", "%7C")
        state = page.get("status") if page.get("ok") else f"{page.get('status')} 失败"
        change = page.get("change") or "-"
        if page.get("near_duplicate_of"):
            change += " / 近重复"
        if page.get("render") and page.get("render") != "http":
            change += f" / {page.get('render')}"
        lines.append(
            f"| {page.get('index')} | {state} | {page.get('depth')} | {change} | "
            f"{page.get('meaningful_chars', 0)} | {title} | {url} |"
        )
    if not report.get("pages"):
        lines.append("| - | - | - | - | - | - | - |")

    changed = [page for page in report.get("pages") or [] if page.get("change") == "changed"]
    new_pages = [page for page in report.get("pages") or [] if page.get("change") == "new"]
    if changed:
        lines += ["", "## 内容变化", ""]
        for page in changed:
            lines.append(f"- {page.get('title') or '(无标题)'} — {page.get('url')}")
            if page.get("diff"):
                lines.append(f"  - diff: {page.get('diff')}")
    if new_pages:
        lines += ["", "## 新增页面", ""]
        for page in new_pages:
            lines.append(f"- {page.get('title') or '(无标题)'} — {page.get('url')}")
    errors = [page for page in report.get("pages") or [] if page.get("error") or (not page.get("ok") and page.get("note"))]
    if errors:
        lines += ["", "## 失败与提示", ""]
        for page in errors:
            lines.append(f"- {page.get('url')}: {page.get('error') or page.get('note')}")
    if report.get("sitemap"):
        sitemap = report["sitemap"]
        lines += ["", "## Sitemap 播种", "", f"- 发现 {sitemap.get('urls_found', 0)} 条，入队 {sitemap.get('added', 0)} 条"]
    lines += [
        "", "## 配置", "",
        (
            f"- 深度上限 {config.get('max_depth')}；同站 {config.get('same_host')}；"
            f"robots {config.get('respect_robots')}；缓存 {config.get('cache_enabled')}；"
            f"间隔 {config.get('delay_s')}s；自适应 {'开' if config.get('adaptive') else '关'}"
        ),
        "", "## 速度档位与频率", "",
        f"- pace: {config.get('pace', DEFAULT_PACE)}",
        f"- workers: {config.get('workers')}",
        f"- max_per_host: {config.get('max_per_host')}",
        f"- delay_s: {config.get('delay_s')}",
        f"- rps: {config.get('rps') if config.get('rps') is not None else '无固定上限'}",
        f"- jitter: {'开' if config.get('jitter') else '关'}",
        f"- adaptive: {'开' if config.get('adaptive') else '关'}",
        f"- circuit_breaker: {'开' if config.get('circuit_breaker') else '关'}",
        f"- risk_notice: {config.get('risk_notice') or '无'}",
    ]
    throttle = report.get("throttle") or {}
    tstats = throttle.get("stats") or {}
    if tstats:
        lines.append(
            f"- 限速统计: 等待 {tstats.get('waits', 0)} 次 / 共 {tstats.get('slept_s', 0):.2f}s；"
            f"429/503 减速 {tstats.get('throttles', 0)} 次；Retry-After 等待 {tstats.get('retry_after_waits', 0)} 次"
        )
    brain_payload = report.get("brain") or {}
    if brain_payload.get("enabled"):
        brain_status = brain_payload.get("status") or {}
        concurrency = report.get("concurrency") or {}
        lines += ["", "## 站点大脑与调度审计", ""]
        lines.append(
            f"- 全局并发峰值 {concurrency.get('global_max_observed', 0)} / 上限 {concurrency.get('workers', 0)}；"
            f"每站上限 {concurrency.get('max_per_host', 1)}；模板剪枝跳过 {stats.get('pruned_skipped', 0)}；"
            f"停抓丢弃 {stats.get('stopped_skipped', 0)}"
        )
        lines.append(f"- 决策记录: {len(brain_payload.get('decisions') or [])} 条")
        for entry in (brain_payload.get("decisions") or [])[-24:]:
            lines.append(
                f"  - [{entry.get('kind')}] {entry.get('host') or '*'}: {entry.get('reason')}"
            )
        for row in (brain_status.get("hosts") or [])[:16]:
            latency = row.get("latency") or {}
            lines.append(
                f"- 站点 {row.get('host')}: 状态 {row.get('state')}，安全间隔 {row.get('safe_delay_s')}s，"
                f"延迟梯度 {latency.get('gradient')}，连续 open {row.get('consecutive_opens')}"
            )
    return "\n".join(lines) + "\n"
