#!/usr/bin/env python3
"""Unified, explainable page-health and latency signals for OmniCrawl.

This module is pure standard library and has no network or filesystem side effects.
It is the single sensing layer shared by the crawler, the site brain and reports.
"""

from __future__ import annotations

import math
import re
import statistics
from collections.abc import Sequence
from dataclasses import asdict, dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urlsplit

import readable

GOOD = "GOOD"
JS_SHELL = "JS_SHELL"
LOW_CONTENT = "LOW_CONTENT"
CONTENT_DROP = "CONTENT_DROP"
LOGIN_WALL = "LOGIN_WALL"
SOFT_BLOCK = "SOFT_BLOCK"
HEALTH_STATES = (GOOD, JS_SHELL, LOW_CONTENT, CONTENT_DROP, LOGIN_WALL, SOFT_BLOCK)
MIN_CONTENT_CHARS = 80
LATENCY_CAUTION_GRADIENT = 0.7

_MEANINGFUL_RE = re.compile(r"[^\W_]", re.UNICODE)


def _compile_patterns(patterns: Sequence[tuple[str, float]]) -> tuple[tuple[re.Pattern[str], float], ...]:
    return tuple((re.compile(pattern, re.IGNORECASE), weight) for pattern, weight in patterns)


# High-specificity phrases are strong evidence only when visible text is short.
_SOFT_HIGH = _compile_patterns((
    (r"just a moment(?:\s*\.\.\.)?", 0.90),
    (r"checking your browser", 0.90),
    (r"verify(?:ing)? (?:that )?you are (?:a )?human", 0.90),
    (r"are you a robot", 0.85),
    (r"attention required!?", 0.85),
    (r"cf-chl|cf-error-details|cloudflare ray id", 0.90),
    (r"ddos protection by", 0.80),
    (r"access denied", 0.75),
    (r"request (?:blocked|unsuccessful)", 0.75),
    (r"enable javascript and cookies to continue", 0.90),
    (r"人机验证|人机身份验证|安全验证|访问验证|行为验证|滑块验证|请输入验证码", 0.85),
    (r"请完成(?:安全)?验证|完成验证后(?:继续|访问)", 0.85),
    (r"访问过于频繁|请求过于频繁|检测到异常流量|异常访问行为|当前访问受限", 0.80),
    (r"访问被拒绝|访问已被拒绝|拒绝访问", 0.75),
))
_SOFT_NORMAL = _compile_patterns((
    (r"captcha|recaptcha|hcaptcha|turnstile", 0.30),
    (r"验证码|身份验证", 0.25),
    (r"cloudflare|cloudflare inc", 0.20),
    (r"unusual traffic|too many requests|rate limit exceeded", 0.30),
    (r"bot detection|自动化程序|机器人验证", 0.30),
    (r"verify your identity", 0.35),
))
_LOGIN_HIGH = _compile_patterns((
    (r"请先登录|请登录后|登录后(?:查看|可见|继续|阅读|下载|即可)", 0.85),
    (r"登录以继续|请登录|用户登录|账号登录|会员登录", 0.75),
    (r"sign in to continue|log ?in to continue", 0.85),
    (r"please (?:log|sign) in to (?:continue|view|access)", 0.85),
    (r"login required|authentication required", 0.85),
    (r"members? only|subscribers? only", 0.80),
    (r"subscribe to (?:continue|read|view)", 0.80),
    (r"already a subscriber|create an account to (?:continue|read|view)", 0.80),
))
_LOGIN_NORMAL = _compile_patterns((
    (r"登录(?!墙)", 0.25),
    (r"注册|log ?in|sign in|登入|会员专享", 0.20),
))
_SPA_MARKERS = (
    "id=\"root\"", "id='root'", "id=\"app\"", "id='app'", "id=\"__next\"", "id='__next'",
    "__next_data__", "window.__initial_state__", "window.__nuxt__", "window.__apollo_state__",
    "ng-app", "ng-version", "data-reactroot", "type=\"module\"", "type='module'",
    "<app-root", "enable javascript",
)
_PASSWORD_INPUT_RE = re.compile(r"<input\b[^>]*\btype\s*=\s*[\"']?password\b", re.IGNORECASE)
_META_REFRESH_RE = re.compile(r"<meta\b[^>]*\bhttp-equiv\s*=\s*[\"']?refresh\b", re.IGNORECASE)
_SCRIPT_TAG_RE = re.compile(r"<script\b", re.IGNORECASE)


@dataclass
class PageAssessment:
    """Explainable page-health verdict and its fused risk."""

    health: str
    risk_score: float
    confidence: float
    reasons: list[str] = field(default_factory=list)
    signals: dict[str, float] = field(default_factory=dict)
    facts: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _clamp(value: float, low: float = 0.0, high: float = 1.0) -> float:
    return min(high, max(low, float(value)))


def _meaningful_count(text: str) -> int:
    return len(_MEANINGFUL_RE.findall(text or ""))


def _attenuation(chars: int) -> float:
    """Long extracted prose strongly suppresses keyword-only accusations."""
    if chars <= 100:
        return 1.0
    if chars >= 1500:
        return 0.06
    if chars <= 500:
        return 1.0 - 0.65 * (chars - 100) / 400.0
    return max(0.06, 0.35 - 0.29 * (chars - 500) / 1000.0)


def _scan(text: str, patterns: Sequence[tuple[re.Pattern[str], float]]) -> tuple[float, list[str]]:
    best = 0.0
    hits: list[str] = []
    for regex, weight in patterns:
        match = regex.search(text or "")
        if match:
            best = max(best, weight)
            hits.append(match.group(0)[:48])
    return best, hits


def _unique(items: Sequence[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item and item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _as_positive(value: Any) -> float | None:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(number) or number <= 0:
        return None
    return number


def assess_page(
    html: str | bytes = "",
    *,
    text: str | None = None,
    title: str | None = None,
    meaningful_chars: int | None = None,
    previous_chars: float | None = None,
    site_median_chars: float | None = None,
    history_chars: Sequence[float] | None = None,
    min_content_chars: int = MIN_CONTENT_CHARS,
) -> PageAssessment:
    """Fuse length, text/HTML ratio, historical drop, keywords and DOM structure.

    ``previous_chars`` is the last good snapshot for this URL. ``site_median_chars``
    and ``history_chars`` supply same-site baselines; when both are given the
    median of the history is used as the site median. Only extracted visible text
    affects keyword scores, so scripts and markup cannot trigger a false block.
    """
    raw_html = html.decode("utf-8", "replace") if isinstance(html, bytes) else str(html or "")
    info: dict[str, Any] = readable.extract_readable(raw_html) if raw_html.strip() else {}
    extracted = info.get("text") if text is None else text
    visible = str(extracted or "")
    detected_title = str(title if title is not None else (info.get("title") or ""))
    chars = int(info.get("meaningful_chars") or 0) if text is None and raw_html.strip() else _meaningful_count(visible)
    if meaningful_chars is not None:
        chars = max(0, int(meaningful_chars))
    threshold = max(1, int(min_content_chars))
    att = _attenuation(chars)
    title_att = 0.25 + 0.75 * att

    soft_title_high, title_high_hits = _scan(detected_title, _SOFT_HIGH)
    soft_title_normal, title_normal_hits = _scan(detected_title, _SOFT_NORMAL)
    _, soft_high_hits = _scan(visible, _SOFT_HIGH)
    _, soft_normal_hits = _scan(visible, _SOFT_NORMAL)
    soft_high_count = len(_unique(soft_high_hits))
    soft_normal_count = len(_unique(soft_normal_hits))
    soft_title = (soft_title_high * 0.95 + soft_title_normal * 0.35) * title_att
    soft_body = min(1.0, soft_high_count * 0.75) * att + min(1.0, soft_normal_count * 0.25) * att
    soft_score = _clamp(soft_title + soft_body)

    login_title_high, login_title_high_hits = _scan(detected_title, _LOGIN_HIGH)
    login_title_normal, login_title_normal_hits = _scan(detected_title, _LOGIN_NORMAL)
    _, login_high_hits = _scan(visible, _LOGIN_HIGH)
    _, login_normal_hits = _scan(visible, _LOGIN_NORMAL)
    login_title_hits = _unique(login_title_high_hits + login_title_normal_hits)
    login_body_hits = _unique(login_high_hits + login_normal_hits)
    login_title = (login_title_high * 0.95 + login_title_normal * 0.35) * title_att
    login_body = min(1.0, len(_unique(login_high_hits)) * 0.75) * att + min(1.0, len(_unique(login_normal_hits)) * 0.20) * att

    lowered = raw_html.lower()
    spa_marker = any(marker in lowered for marker in _SPA_MARKERS)
    script_count = len(_SCRIPT_TAG_RE.findall(raw_html))
    password_input = bool(_PASSWORD_INPUT_RE.search(raw_html))
    meta_refresh = bool(_META_REFRESH_RE.search(raw_html))
    password_score = 0.55 * att if password_input else 0.0
    login_score = _clamp(login_title + login_body + password_score)

    js_score = 0.0
    if chars < 200:
        if spa_marker:
            js_score = 0.92 if chars < 80 else 0.74
        elif chars < threshold and script_count >= 2:
            js_score = 0.62
    elif chars < threshold and script_count >= 4:
        js_score = 0.62

    if raw_html.strip():
        html_bytes = len(raw_html.encode("utf-8"))
        text_ratio = chars / max(1, html_bytes)
    else:
        html_bytes = 0
        text_ratio = 0.0
    ratio_score = 0.0 if html_bytes == 0 or chars == 0 else _clamp((0.025 - text_ratio) / 0.025)
    link_density = float(info.get("link_density") or 0.0)
    links_score = _clamp((link_density - 0.35) / 0.50) if link_density > 0.35 and chars < 800 else 0.0

    length_score = 0.0 if chars >= threshold else 0.55 + 0.45 * (threshold - chars) / threshold

    baselines: list[tuple[str, float]] = []
    previous_value = _as_positive(previous_chars)
    if previous_value is not None:
        baselines.append(("上一快照", previous_value))
    site_value = _as_positive(site_median_chars)
    history_numbers = [num for num in (_as_positive(v) for v in (history_chars or ())) if num is not None]
    history_median = statistics.median(history_numbers) if history_numbers else None
    if history_median is not None:
        site_value = history_median
    if site_value is not None:
        baselines.append(("同站历史中位数", site_value))
    drop_details: list[tuple[str, float, float]] = []
    max_drop = 0.0
    for label, baseline in baselines:
        if baseline < max(160.0, threshold * 2.0):
            continue
        drop = 1.0 - chars / baseline
        if drop >= 0.35:
            max_drop = max(max_drop, drop)
            drop_details.append((label, baseline, drop))
    drop_score = _clamp((max_drop - 0.25) / 0.65) if max_drop > 0 else 0.0

    refresh_factor = 0.70 if meta_refresh else 0.0
    soft_fused = _clamp(soft_score + refresh_factor * 0.15)
    signals = {
        "soft_keywords": round(soft_score, 4),
        "login_wall": round(login_score, 4),
        "js_shell": round(js_score, 4),
        "content_drop": round(drop_score, 4),
        "low_content": round(length_score, 4),
        "low_text_ratio": round(ratio_score, 4),
        "high_link_density": round(links_score, 4),
        "meta_refresh": round(refresh_factor, 4),
    }
    weights = {
        "soft_keywords": 1.0,
        "login_wall": 1.0,
        "js_shell": 1.0,
        "content_drop": 1.0,
        "low_content": 0.95,
        "low_text_ratio": 0.30,
        "high_link_density": 0.35,
        "meta_refresh": 0.25,
    }
    healthy_probability = 1.0
    for name, score in signals.items():
        healthy_probability *= 1.0 - _clamp(score * weights[name])
    risk = round(_clamp(1.0 - healthy_probability), 4)
    confidence = round(_clamp(max(risk, 1.0 - risk)), 4)

    reasons: list[str] = []
    keyword_hits = _unique(title_high_hits + soft_high_hits + title_normal_hits + soft_normal_hits)
    explicit_login_hits = _unique(login_title_hits + login_body_hits)
    if not raw_html.strip() and not visible and detected_title:
        reasons.append("没有可提取的正文文本")

    if soft_fused >= 0.55:
        health = SOFT_BLOCK
        reasons.append(f"疑似软风控/人机验证：短文本命中高置信关键词「{'、'.join(keyword_hits[:5])}」")
    elif login_score >= 0.50:
        health = LOGIN_WALL
        evidence = []
        if explicit_login_hits:
            evidence.append(f"命中登录提示「{'、'.join(explicit_login_hits[:4])}」")
        if password_input and chars < 800:
            evidence.append("检测到 password 密码输入框")
        reasons.append("疑似登录墙：" + "，".join(evidence or ["正文仅剩登录表单"]))
    elif js_score >= 0.60:
        health = JS_SHELL
        reasons.append(f"疑似 JS 空壳：可见正文仅 {chars} 字符，检测到 SPA 挂载标记或依赖脚本渲染")
    elif max_drop >= 0.65 and drop_score >= 0.60:
        health = CONTENT_DROP
        for label, baseline, drop in drop_details:
            reasons.append(f"正文骤降：当前 {chars} 字符，较{label} {baseline:g} 字符下降 {drop * 100:.0f}%")
    elif chars < threshold:
        health = LOW_CONTENT
        reasons.append(f"有效正文仅 {chars} 字符，低于阈值 {threshold}")
    else:
        health = GOOD
        reasons.append(f"有效正文 {chars} 字符，未达到软拦截/登录墙/空壳/骤降判定阈值")

    if meta_refresh and health == GOOD:
        reasons.append("检测到 meta refresh 跳转（弱信号，未单独判定异常）")
    elif meta_refresh and health == SOFT_BLOCK:
        reasons.append("同时检测到 meta refresh 跳转")
    if password_input and health == GOOD:
        reasons.append("检测到 password 输入框，但长正文使登录墙信号衰减（疑似弹窗/隐藏表单）")
    if link_density > 0.35 and health in (GOOD, LOW_CONTENT):
        reasons.append(f"链接密度偏高（{link_density:.2f}），正文可能以导航列表为主")
    if ratio_score >= 0.35 and health in (GOOD, LOW_CONTENT):
        reasons.append(f"正文/HTML 体积比偏低（{text_ratio:.3f}，{chars} 字 / {html_bytes} 字节）")
    if soft_title or soft_body:
        if health == GOOD and keyword_hits:
            reasons.append(f"提及「{'、'.join(keyword_hits[:4])}」，但正文较长，关键词信号已衰减，不判为拦截")
        elif health != SOFT_BLOCK and soft_fused >= 0.25:
            reasons.append(f"存在弱风控关键词「{'、'.join(keyword_hits[:4])}」，风险分已计入")

    facts = {
        "meaningful_chars": chars,
        "html_bytes": html_bytes,
        "text_ratio": round(text_ratio, 5),
        "link_density": round(link_density, 4),
        "baselines": [{"label": label, "chars": baseline, "drop": round(drop, 4)} for label, baseline, drop in drop_details],
        "password_input": password_input,
        "meta_refresh": meta_refresh,
        "spa_marker": spa_marker,
        "script_count": script_count,
        "keyword_attenuation": round(att, 4),
    }
    return PageAssessment(health, risk, confidence, reasons, signals, facts)


class LatencyTracker:
    """O(1) dual-scale EWMA plus Welford online mean/variance for RTT samples."""

    def __init__(
        self,
        *,
        fast_alpha: float = 0.35,
        slow_alpha: float = 0.08,
        elevation_ratio: float = 2.2,
        elevation_sigma: float = 2.5,
    ) -> None:
        if not 0.0 < fast_alpha <= 1.0 or not 0.0 < slow_alpha <= 1.0:
            raise ValueError("EWMA alpha 必须在 (0, 1] 范围内")
        if slow_alpha > fast_alpha:
            raise ValueError("slow_alpha 不应大于 fast_alpha")
        if not math.isfinite(elevation_ratio) or elevation_ratio <= 0.0 or not math.isfinite(elevation_sigma) or elevation_sigma < 0.0:
            raise ValueError("延迟升高阈值必须为有限数值：ratio > 0 且 sigma >= 0")
        self.fast_alpha = float(fast_alpha)
        self.slow_alpha = float(slow_alpha)
        self.elevation_ratio = float(elevation_ratio)
        self.elevation_sigma = float(elevation_sigma)
        self.count = 0
        self.fast_ewma = 0.0
        self.slow_ewma = 0.0
        self.mean = 0.0
        self.m2 = 0.0
        self.last: float | None = None

    def observe(self, elapsed_s: float) -> None:
        sample = float(elapsed_s)
        if not math.isfinite(sample) or sample < 0.0:
            raise ValueError("延迟样本必须是非负有限数值")
        self.last = sample
        if self.count == 0:
            self.fast_ewma = self.slow_ewma = self.mean = sample
            self.m2 = 0.0
            self.count = 1
            return
        self.fast_ewma += self.fast_alpha * (sample - self.fast_ewma)
        self.slow_ewma += self.slow_alpha * (sample - self.slow_ewma)
        self.count += 1
        delta = sample - self.mean
        self.mean += delta / self.count
        self.m2 += delta * (sample - self.mean)

    update = observe
    add = observe

    @property
    def variance(self) -> float:
        """Population variance of all observed samples."""
        return self.m2 / self.count if self.count else 0.0

    @property
    def sample_variance(self) -> float:
        return self.m2 / (self.count - 1) if self.count > 1 else 0.0

    @property
    def std(self) -> float:
        return math.sqrt(max(0.0, self.variance))

    @property
    def gradient(self) -> float:
        """slow_ewma / fast_ewma; below 0.7 means recent latency accelerated."""
        if self.fast_ewma <= 0.0:
            return 1.0 if self.slow_ewma <= 0.0 else 0.0
        return self.slow_ewma / self.fast_ewma

    @property
    def elevated(self) -> bool:
        """True when fast EWMA jumps above both ratio and sigma envelopes."""
        if self.count < 2 or self.fast_ewma <= 0.0:
            return False
        return bool(
            self.fast_ewma > self.slow_ewma * self.elevation_ratio
            and self.fast_ewma > self.slow_ewma + self.elevation_sigma * self.std
        )

    def snapshot(self) -> dict[str, Any]:
        return {
            "count": self.count,
            "fast_ewma": round(self.fast_ewma, 6),
            "slow_ewma": round(self.slow_ewma, 6),
            "mean": round(self.mean, 6),
            "m2": round(self.m2, 6),
            "variance": round(self.variance, 8),
            "std": round(self.std, 6),
            "gradient": round(self.gradient, 6),
            "elevated": self.elevated,
            "last": self.last,
        }


_DATE_SEGMENT_RE = re.compile(r"^(?:19|20)\d{2}[-/.]\d{1,2}[-/.]\d{1,2}$")
_COMPACT_DATE_RE = re.compile(r"^(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])$")
_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)
_HEX_ID_RE = re.compile(r"^[0-9a-f]{12,}$", re.IGNORECASE)
_MIXED_NUM_RE = re.compile(r"\d{3,}")


def _skeleton_segment(segment: str) -> str:
    if _DATE_SEGMENT_RE.fullmatch(segment) or _COMPACT_DATE_RE.fullmatch(segment):
        return "{date}"
    if _UUID_RE.fullmatch(segment) or (_HEX_ID_RE.fullmatch(segment) and any(c.isdigit() for c in segment) and any(c.isalpha() for c in segment)):
        return "{id}"
    if segment.isdigit():
        return "{num}"
    has_dash_words = segment.count("-") >= 3 or segment.count("_") >= 4
    if len(segment) >= 32 or (has_dash_words and len(segment) >= 24):
        return "{slug}"
    if len(segment) >= 12 and segment.isalnum() and any(c.isdigit() for c in segment) and any(c.isalpha() for c in segment):
        return "{id}"
    return _MIXED_NUM_RE.sub("{num}", segment)


def url_skeleton(url: str) -> str:
    """Normalize volatile URL parts into a stable template for black-hole pruning.

    Numbers, dates, opaque/long slugs and all query values become placeholders.
    Host casing and default ports are normalized, fragments and credentials are
    discarded, and query parameter names are sorted. Invalid/relative URLs yield "".
    """
    if not isinstance(url, str) or not url.strip():
        return ""
    try:
        parts = urlsplit(url.strip())
        host = (parts.hostname or "").lower().rstrip(".")
        port = parts.port
    except ValueError:
        return ""
    scheme = parts.scheme.lower()
    if not host or scheme not in {"http", "https"}:
        return ""
    if ":" in host:
        host = f"[{host}]"
    default_port = 443 if scheme == "https" else 80
    authority = f"{host}:{port}" if port is not None and port != default_port else host
    raw_segments = [segment for segment in parts.path.split("/") if segment]
    normalized: list[str] = []
    index = 0
    while index < len(raw_segments):
        if (
            index + 2 < len(raw_segments)
            and re.fullmatch(r"(?:19|20)\d{2}", raw_segments[index])
            and re.fullmatch(r"0?[1-9]|1[0-2]", raw_segments[index + 1])
            and re.fullmatch(r"0?[1-9]|[12]\d|3[01]", raw_segments[index + 2])
        ):
            normalized.append("{date}")
            index += 3
            continue
        normalized.append(_skeleton_segment(raw_segments[index]))
        index += 1
    path = "/" + "/".join(normalized) if normalized else "/"
    pairs = sorted(f"{key}=*" for key, _value in parse_qsl(parts.query, keep_blank_values=True))
    query = "&".join(pairs)
    return f"{authority}:{path}" + (f"?{query}" if query else "")
