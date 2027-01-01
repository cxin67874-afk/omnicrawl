#!/usr/bin/env python3
"""OmniCrawl expert layer: structured extraction, robots, sitemaps, HTTP and diagnostics."""

from __future__ import annotations

import http.client
import json
import math

try:
    import fcntl
except ImportError:  # Windows: routing lock degrades to no-op
    fcntl = None  # type: ignore[assignment]
import os
import random
import re
import socket
import ssl
import tempfile
import time
import xml.etree.ElementTree as ET
import zlib
from collections import deque
from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit
from urllib.request import Request

import security
import transport
import xmlsafe
from security import URLSecurityError, URLSecurityPolicy

APP_DIR = Path(__file__).resolve().parent
ROUTING_FILE = Path(os.environ.get("OMNICRAWL_STATE_DIR") or (Path.home() / ".local" / "state" / "omnicrawl")) / "routing.json"
GUIDE_PATH = APP_DIR / "GUIDE.md"
UA = "OmniCrawl/0.5"
ENGINE_KEYS = {
    "scrapling-fast": "fast",
    "scrapling-stealth": "stealth",
    "crawl4ai-markdown": "markdown",
}
ROUTING_TTL_DAYS = 7
MAX_SITEMAP_BYTES = 25_000_000
MAX_CRAWL_DELAY_S = 120.0
DEFAULT_POLICY = URLSecurityPolicy()


def validate_url(url: str, *, policy: URLSecurityPolicy | None = None) -> str | None:
    return (policy or DEFAULT_POLICY).validate_url(url)


def policy_for(
    allow_private: bool = False,
    *,
    policy: URLSecurityPolicy | None = None,
    proxy_policy: str | None = None,
) -> URLSecurityPolicy:
    if policy is not None:
        return policy
    if proxy_policy is None:
        proxy_policy = os.environ.get("OMNICRAWL_PROXY_POLICY", "trusted") or "trusted"
    return URLSecurityPolicy(allow_private=allow_private, proxy_policy=proxy_policy)


def redact_url_safe(text: str | None) -> str | None:
    return security.redact_text(text) if text else text


def canonicalize_url(url: str, *, strip_fragment: bool = True, strip_tracking: bool = False) -> str:
    parts = urlsplit(url.strip())
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        pass
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError(f"URL 端口无效: {url}") from exc
    if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        host = f"{host}:{port}"
    # Embedded credentials are never kept in canonical URLs, cache keys or reports.
    netloc = host
    path = parts.path or "/"
    query = parts.query
    if strip_tracking and query:
        kept = []
        for key, value in parse_qsl(query, keep_blank_values=True):
            if key.lower().startswith("utm_") or key.lower() in {"fbclid", "gclid", "mc_cid", "mc_eid"}:
                continue
            kept.append((key, value))
        query = urlencode(kept)
    fragment = "" if strip_fragment else parts.fragment
    return urlunsplit((scheme, netloc, path, query, fragment))


def origin_of(url: str) -> str:
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    host = parts.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    port = parts.port
    if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        host = f"{host}:{port}"
    return f"{scheme}://{host}"


def _normalize_ws(value: str) -> str:
    return " ".join(value.split())


def _resolve_http(base: str, href: str) -> str | None:
    if not href:
        return None
    raw = href.strip()
    if not raw or raw.startswith("#"):
        return None
    lowered = raw.lower()
    if lowered.startswith(("javascript:", "data:", "mailto:", "tel:", "blob:", "about:")):
        return None
    try:
        resolved = urljoin(base, raw)
        parts = urlsplit(resolved)
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https") or not parts.netloc:
        return None
    return resolved


def _parse_refresh(content: str) -> str | None:
    text = (content or "").strip()
    if not text:
        return None
    delay_form = re.match(r"^[\d.]+\s*[;,]\s*(.*)$", text)
    if delay_form:
        rest = delay_form.group(1).strip()
    elif "url=" in text.lower() and ";" in text:
        rest = text.split(";", 1)[1].strip()
    elif "url=" in text.lower():
        rest = text
    else:
        return None
    rest = re.sub(r"^url\s*=\s*", "", rest, flags=re.IGNORECASE).strip().strip("'\"")
    if not rest:
        return None
    match = re.match(r"(['\"]?)([^'\"\s]+)\1", rest)
    if not match:
        return None
    return match.group(2) or None


class _PageParser(HTMLParser):
    def __init__(self, base_url: str):
        super().__init__(convert_charrefs=True)
        self.base_url = base_url or ""
        self.page_base = self.base_url or ""
        self._base_set = False
        self.title_parts: list[str] = []
        self._in_title = False
        self.lang: str | None = None
        self.charset: str | None = None
        self.meta: dict[str, str] = {}
        self.og: dict[str, str] = {}
        self.twitter: dict[str, str] = {}
        self.meta_refresh_raw: str | None = None
        self.canonical: str | None = None
        self.alternates: list[dict[str, str]] = []
        self.feeds: list[dict[str, str]] = []
        self.icons: list[dict[str, str]] = []
        self.headings: list[dict[str, str]] = []
        self.heading_total = 0
        self._heading: list[Any] | None = None
        self.links: list[dict[str, Any]] = []
        self._link_seen: set[tuple[str, str]] = set()
        self.link_total = 0
        self.internal_links = 0
        self.external_links = 0
        self._anchor: dict[str, Any] | None = None
        self.images: list[dict[str, Any]] = []
        self._image_seen: set[str] = set()
        self.image_total = 0
        self.tables: list[dict[str, Any]] = []
        self.table_total = 0
        self._table_depth = 0
        self._table_stack: list[dict[str, Any]] = []
        self._row: list[tuple[bool, str]] | None = None
        self._cell: list[Any] | None = None
        self.json_ld_raw: list[str] = []
        self._ld_parts: list[str] | None = None
        self._ld_chars = 0
        self._skip_stack: list[str] = []
        self._text: list[str] = []
        self._text_len = 0
        self.script_count = 0
        self.external_scripts = 0
        self.script_domains: set[str] = set()
        self.password_fields = 0
        self.iframe_count = 0

    def handle_decl(self, decl: str) -> None:
        pass

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        attr = {key.lower(): (value if value is not None else "") for key, value in attrs}
        if tag == "html":
            if attr.get("lang") and not self.lang:
                self.lang = attr["lang"].strip()
            return
        if tag == "head":
            return
        if tag == "base":
            href = attr.get("href")
            if href and not self._base_set and self.base_url:
                resolved = _resolve_http(self.base_url, href)
                if resolved and origin_of(resolved) == origin_of(self.base_url):
                    self.page_base = resolved
                    self._base_set = True
            return
        if tag == "title":
            self._in_title = True
            return
        if tag == "meta":
            self._handle_meta(attr)
            return
        if tag == "link":
            self._handle_link(attr)
            return
        if tag == "script":
            self.script_count += 1
            src = attr.get("src", "").strip()
            if src:
                resolved = _resolve_http(self.page_base, src)
                if resolved:
                    self.external_scripts += 1
                    host = urlsplit(resolved).hostname
                    if host:
                        self.script_domains.add(host.lower())
            script_type = attr.get("type", "").lower()
            if "ld+json" in script_type:
                self._ld_parts = []
            self._skip_stack.append("script")
            return
        if tag in ("style", "noscript", "template", "svg"):
            self._skip_stack.append(tag)
            return
        if tag == "iframe":
            self.iframe_count += 1
        if tag == "input" and attr.get("type", "").lower() == "password":
            self.password_fields += 1
        if tag in ("h1", "h2", "h3") and self._heading is None:
            self._heading = [tag, []]
            return
        if tag == "a":
            if self._anchor is not None:
                self._finish_anchor()
            href = attr.get("href", "")
            rel = [item.lower() for item in attr.get("rel", "").split() if item]
            self._anchor = {"href": href, "rel": rel, "parts": []}
            return
        if tag == "img":
            self._handle_image(attr)
            return
        if tag == "table":
            self._table_depth += 1
            if self._table_depth == 1:
                self._table_stack.append({"caption_parts": [], "in_caption": False, "headers": [], "rows": [], "row_count": 0, "truncated": False})
            return
        if self._table_depth == 1 and self._table_stack:
            table = self._table_stack[-1]
            if tag == "caption":
                table["in_caption"] = True
            elif tag == "tr":
                self._row = []
            elif tag in ("th", "td") and self._row is not None:
                self._cell = [tag == "th", []]
        if tag == "br":
            self.handle_data(" ")

    def _handle_meta(self, attr: dict[str, str]) -> None:
        charset = attr.get("charset")
        if charset and not self.charset:
            self.charset = charset.strip().lower()
        key = (attr.get("name") or attr.get("property") or attr.get("itemprop") or "").strip().lower()
        content = attr.get("content", "").strip()
        http_equiv = attr.get("http-equiv", "").strip().lower()
        if http_equiv == "refresh" and content and not self.meta_refresh_raw:
            self.meta_refresh_raw = content[:1000]
        if http_equiv in ("content-language", "content-type") and content:
            if not self.lang and http_equiv == "content-language":
                self.lang = content.split(",")[0].strip()
            if http_equiv == "content-type" and not self.charset:
                match = re.search(r"charset=([\w\-]+)", content, re.IGNORECASE)
                if match:
                    self.charset = match.group(1).lower()
        if not key or not content:
            return
        if key.startswith("og:"):
            self.og.setdefault(key[3:], content[:2000])
        elif key.startswith("twitter:"):
            self.twitter.setdefault(key[8:], content[:2000])
        else:
            self.meta.setdefault(key, content[:2000])

    def _handle_link(self, attr: dict[str, str]) -> None:
        rel = [item.lower() for item in attr.get("rel", "").split() if item]
        href = attr.get("href", "")
        if not rel or not href:
            return
        resolved = _resolve_http(self.page_base, href)
        if not resolved:
            return
        if "canonical" in rel and not self.canonical:
            self.canonical = resolved
        if "alternate" in rel:
            hreflang = attr.get("hreflang", "").strip()
            ltype = attr.get("type", "").strip().lower()
            title = attr.get("title", "").strip()
            if hreflang:
                self.alternates.append({"hreflang": hreflang, "href": resolved})
            if "rss" in ltype or "atom" in ltype or "feed" in ltype or "feed" in rel:
                self.feeds.append({"href": resolved, "type": ltype, "title": title, "hreflang": hreflang})
        if any("icon" in item for item in rel):
            self.icons.append({"href": resolved, "rel": " ".join(rel), "sizes": attr.get("sizes", "")})
        if "manifest" in rel:
            self.feeds.append({"href": resolved, "type": attr.get("type", "application/manifest+json"), "title": "web manifest", "hreflang": ""})

    def _handle_image(self, attr: dict[str, str]) -> None:
        raw = attr.get("src") or attr.get("data-src") or attr.get("data-original") or ""
        if not raw and attr.get("srcset"):
            first = attr["srcset"].split(",")[0].strip().split()
            raw = first[0] if first else ""
        resolved = _resolve_http(self.page_base, raw)
        if not resolved:
            return
        self.image_total += 1
        if resolved in self._image_seen or len(self.images) >= 300:
            return
        self._image_seen.add(resolved)
        self.images.append({
            "url": resolved,
            "alt": attr.get("alt", "").strip()[:300],
            "width": attr.get("width", ""),
            "height": attr.get("height", ""),
            "lazy": bool(attr.get("data-src") or attr.get("data-original") or attr.get("loading") == "lazy"),
        })

    def handle_data(self, data: str) -> None:
        if not data:
            return
        if self._ld_parts is not None:
            if self._ld_chars < 1_500_000:
                self._ld_parts.append(data)
                self._ld_chars += len(data)
            return
        if self._skip_stack:
            return
        if self._in_title and sum(len(part) for part in self.title_parts) < 2000:
            self.title_parts.append(data)
        if self._heading is not None and sum(len(part) for part in self._heading[1]) < 2000:
            self._heading[1].append(data)
        if self._anchor is not None and sum(len(part) for part in self._anchor["parts"]) < 1000:
            self._anchor["parts"].append(data)
        if self._cell is not None:
            cell_parts = self._cell[1]
            if sum(len(part) for part in cell_parts) < 1000:
                cell_parts.append(data)
        elif self._table_stack and self._table_stack[-1]["in_caption"]:
            table = self._table_stack[-1]
            if sum(len(part) for part in table["caption_parts"]) < 500:
                table["caption_parts"].append(data)
        if self._text_len < 2_000_000:
            self._text.append(data)
            self._text_len += len(data)

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag == "title":
            self._in_title = False
        elif tag == "script":
            if self._ld_parts is not None:
                self.json_ld_raw.append("".join(self._ld_parts))
                self._ld_parts = None
            if self._skip_stack and self._skip_stack[-1] == "script":
                self._skip_stack.pop()
            elif "script" in self._skip_stack:
                self._skip_stack.remove("script")
        elif tag in ("style", "noscript", "template", "svg"):
            if self._skip_stack and self._skip_stack[-1] == tag:
                self._skip_stack.pop()
            elif tag in self._skip_stack:
                self._skip_stack.remove(tag)
        elif tag in ("h1", "h2", "h3") and self._heading is not None:
            if self._heading[0] == tag:
                heading_tag, parts = self._heading
                self._heading = None
                self.heading_total += 1
                text = _normalize_ws("".join(parts))[:500]
                if text and len(self.headings) < 100:
                    self.headings.append({"level": heading_tag, "text": text})
        elif tag == "a":
            self._finish_anchor()
        elif tag == "table":
            if self._table_depth == 1:
                self._finish_table()
            self._table_depth = max(0, self._table_depth - 1)
        elif self._table_depth == 1 and self._table_stack:
            table = self._table_stack[-1]
            if tag == "caption":
                table["in_caption"] = False
            elif tag in ("th", "td"):
                if self._cell is not None and self._row is not None:
                    is_header, parts = self._cell
                    text = _normalize_ws("".join(parts))[:300]
                    if len(self._row) < 50:
                        self._row.append((is_header, text))
                self._cell = None
            elif tag == "tr":
                self._finish_row()

    def _finish_anchor(self) -> None:
        anchor = self._anchor
        self._anchor = None
        if not anchor:
            return
        resolved = _resolve_http(self.page_base, anchor["href"])
        if not resolved:
            return
        self.link_total += 1
        try:
            internal = urlsplit(resolved).hostname == urlsplit(self.base_url).hostname
        except ValueError:
            internal = False
        if internal:
            self.internal_links += 1
        else:
            self.external_links += 1
        rel_key = " ".join(anchor["rel"])
        key = (resolved, rel_key)
        if key in self._link_seen or len(self.links) >= 800:
            return
        self._link_seen.add(key)
        self.links.append({
            "url": resolved,
            "text": _normalize_ws("".join(anchor["parts"]))[:200],
            "rel": anchor["rel"],
            "internal": internal,
        })

    def _finish_row(self) -> None:
        row = self._row
        self._row = None
        self._cell = None
        if row is None or not self._table_stack:
            return
        table = self._table_stack[-1]
        table["row_count"] += 1
        if len(table["rows"]) >= 200:
            table["truncated"] = True
            return
        if row and all(is_header for is_header, _ in row) and not table["headers"] and not table["rows"]:
            table["headers"] = [text for _, text in row]
        else:
            table["rows"].append([text for _, text in row])

    def _finish_table(self) -> None:
        if not self._table_stack:
            return
        self._finish_row()
        table = self._table_stack.pop()
        self.table_total += 1
        if len(self.tables) >= 10:
            return
        if table["headers"] or table["rows"] or table["truncated"]:
            self.tables.append({
                "caption": _normalize_ws("".join(table["caption_parts"]))[:300],
                "headers": table["headers"],
                "rows": table["rows"],
                "row_count": table["row_count"],
                "truncated": table["truncated"],
            })

    def visible_text(self) -> str:
        return _normalize_ws("".join(self._text))

    def result(self, html: str = "") -> dict[str, Any]:
        self._finish_anchor()
        while self._table_stack:
            self._finish_table()
        visible = self.visible_text()
        json_ld: list[Any] = []
        schema_types: list[str] = []
        ld_errors = 0
        for raw in self.json_ld_raw:
            cleaned = raw.strip()
            if not cleaned:
                continue
            cleaned = cleaned.removeprefix("<!--")
            cleaned = cleaned.removesuffix("-->")
            cleaned = cleaned.strip()
            try:
                data = json.loads(cleaned)
            except (json.JSONDecodeError, ValueError):
                ld_errors += 1
                continue
            if len(json_ld) < 100:
                json_ld.append(data)
            _collect_types(data, schema_types)
        lower = html.lower()
        og = dict(self.og)
        for key in ("url", "image", "image:url", "image:secure_url", "video", "video:url", "audio", "audio:url"):
            if key in og:
                resolved = _resolve_http(self.page_base, og[key])
                if resolved:
                    og[key] = resolved
        twitter = dict(self.twitter)
        for key in ("url", "image", "image:src", "player"):
            if key in twitter:
                resolved = _resolve_http(self.page_base, twitter[key])
                if resolved:
                    twitter[key] = resolved
        signals = {
            "password_fields": self.password_fields,
            "captcha_markers": bool(re.search(r"recaptcha|hcaptcha|cf-turnstile|turnstile|captcha|geetest|slider", lower)),
            "cloudflare_markers": bool(re.search(r"cloudflare|cf-chl|just a moment|attention required", lower)),
            "meta_refresh": bool(self.meta_refresh_raw),
            "noindex": "noindex" in self.meta.get("robots", "").lower(),
            "json_ld_errors": ld_errors,
            "script_count": self.script_count,
            "iframe_count": self.iframe_count,
        }
        refresh_url = None
        if self.meta_refresh_raw:
            raw_url = _parse_refresh(self.meta_refresh_raw)
            if raw_url:
                refresh_url = _resolve_http(self.page_base, raw_url) or raw_url
        description = self.meta.get("description") or self.og.get("description") or self.twitter.get("description")
        title = _normalize_ws("".join(self.title_parts))[:500] or self.og.get("title") or None
        text_preview = visible[:400]
        return {
            "url": self.base_url,
            "base_url": self.page_base,
            "title": title,
            "description": description,
            "lang": self.lang,
            "charset": self.charset,
            "canonical": self.canonical or self.og.get("url"),
            "meta_refresh": refresh_url,
            "meta": self.meta,
            "open_graph": og,
            "twitter": twitter,
            "alternates": self.alternates[:100],
            "feeds": self.feeds[:50],
            "icons": self.icons[:20],
            "headings": self.headings,
            "headings_total": self.heading_total,
            "links": self.links,
            "links_count": self.link_total,
            "internal_links_count": self.internal_links,
            "external_links_count": self.external_links,
            "images": self.images,
            "images_count": self.image_total,
            "tables": self.tables,
            "tables_count": self.table_total,
            "json_ld": json_ld,
            "schema_types": schema_types,
            "visible_text_chars": len(visible),
            "visible_text_preview": text_preview,
            "signals": signals,
            "source": "html",
        }


def _collect_types(value: Any, out: list[str], depth: int = 0) -> None:
    if depth > 10 or len(out) >= 80:
        return
    if isinstance(value, dict):
        item_type = value.get("@type")
        if isinstance(item_type, str):
            if item_type not in out:
                out.append(item_type)
        elif isinstance(item_type, list):
            for item in item_type:
                if isinstance(item, str) and item not in out:
                    out.append(item)
        for child in value.values():
            _collect_types(child, out, depth + 1)
    elif isinstance(value, list):
        for child in value:
            _collect_types(child, out, depth + 1)


def parse_html(html: str, base_url: str = "") -> tuple[dict[str, Any], str]:
    parser = _PageParser(base_url)
    parser.feed(html)
    parser.close()
    return parser.result(html), parser.visible_text()


def extract_html_metadata(html: str, base_url: str = "") -> dict[str, Any]:
    return parse_html(html, base_url)[0]


def extract_markdown_metadata(markdown: str, base_url: str = "") -> dict[str, Any]:
    headings = []
    title = None
    for line in markdown.splitlines():
        match = re.match(r"^(#{1,3})\s+(.+?)\s*$", line)
        if match and len(headings) < 100:
            level = f"h{len(match.group(1))}"
            text = match.group(2).strip()[:500]
            headings.append({"level": level, "text": text})
            if level == "h1" and not title:
                title = text
    links = []
    seen = set()
    for match in re.finditer(r"(?<!!)\[([^\]]*)\]\(([^)\s]+)", markdown):
        resolved = _resolve_http(base_url, match.group(2))
        if not resolved or resolved in seen or len(links) >= 800:
            continue
        seen.add(resolved)
        links.append({"url": resolved, "text": match.group(1)[:200], "rel": [], "internal": urlsplit(resolved).hostname == urlsplit(base_url).hostname})
    images = []
    seen_images = set()
    for match in re.finditer(r"!\[([^\]]*)\]\(([^)\s]+)", markdown):
        resolved = _resolve_http(base_url, match.group(2))
        if not resolved or resolved in seen_images or len(images) >= 300:
            continue
        seen_images.add(resolved)
        images.append({"url": resolved, "alt": match.group(1)[:300], "width": "", "height": "", "lazy": False})
    lines = [line.strip() for line in markdown.splitlines() if line.strip() and not line.startswith("#")]
    description = " ".join(lines)[:400] if lines else None
    return {
        "url": base_url,
        "title": title,
        "description": description,
        "headings": headings,
        "links": links,
        "links_count": len(links),
        "images": images,
        "images_count": len(images),
        "tables": [],
        "tables_count": 0,
        "json_ld": [],
        "schema_types": [],
        "source": "markdown",
    }


def backoff_delay(attempt: int, base: float = 1.5, cap: float = 20.0, rng: random.Random | None = None) -> float:
    raw = min(cap, max(0.0, base) * (2 ** max(0, attempt)))
    rng = rng or random
    return max(0.0, raw * (0.5 + rng.random() * 0.5))


TRANSIENT_RE = re.compile(
    r"timed?\s*out|timeout|connection (?:reset|refused|aborted|closed)|temporarily unavailable|"
    r"too many requests|\b429\b|\b50[0234]\b|network error|socket|remote end closed|EOF occurred|"
    r"ERR_CONNECTION_[A-Z_]+|ERR_TIMED_OUT|ERR_EMPTY_RESPONSE|ECONNRESET|ECONNREFUSED|ETIMEDOUT|EPIPE",
    re.IGNORECASE,
)


def is_transient_failure(returncode: int, timed_out: bool, text: str) -> bool:
    # 137 = SIGKILL/OOM 不可归为瞬时故障；只有明确的超时（124/超时标志）才直接重试
    if timed_out or returncode == 124:
        return True
    if re.search(r"just a moment|checking your browser|attention required|cloudflare|cf-chl|verify you are human", text or "", re.IGNORECASE):
        return False
    return bool(TRANSIENT_RE.search(text or ""))


def _decompress_zlib(data: bytes, wbits: int, max_bytes: int) -> bytes:
    """Streaming bounded inflate: never buffers more than max_bytes+1 of output."""
    if max_bytes < 0:
        raise ValueError("解压上限无效")
    obj = zlib.decompressobj(wbits)
    out = bytearray()
    chunk_size = 64 * 1024
    try:
        for offset in range(0, len(data), chunk_size):
            pending = data[offset:offset + chunk_size]
            while pending:
                room = max_bytes + 1 - len(out)
                if room <= 0:
                    raise ValueError("解压后超过大小上限")
                piece = obj.decompress(pending, room)
                out += piece
                if len(out) > max_bytes:
                    raise ValueError("解压后超过大小上限")
                if obj.unconsumed_tail:
                    if not piece:
                        raise ValueError("解压后超过大小上限")
                    pending = obj.unconsumed_tail
                else:
                    pending = b""
        while True:
            room = max_bytes + 1 - len(out)
            if room <= 0:
                raise ValueError("解压后超过大小上限")
            piece = obj.flush(room)
            if not piece:
                break
            out += piece
            if len(out) > max_bytes:
                raise ValueError("解压后超过大小上限")
    except zlib.error as exc:
        raise ValueError(f"压缩数据损坏: {exc}") from exc
    if not obj.eof:
        raise ValueError("压缩数据不完整")
    if obj.unused_data.strip(b"\x00"):
        raise ValueError("压缩数据含多余尾随内容")
    return bytes(out)


def _decompress_limited(data: bytes, encoding: str, max_bytes: int) -> bytes:
    enc = (encoding or "").lower().strip()
    if not enc or enc == "identity":
        return data
    if enc in ("gzip", "x-gzip"):
        return _decompress_zlib(data, 16 + zlib.MAX_WBITS, max_bytes)
    if enc == "deflate":
        last_error: Exception | None = None
        for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
            try:
                return _decompress_zlib(data, wbits, max_bytes)
            except ValueError as exc:
                last_error = exc
        raise ValueError(f"deflate 解压失败: {last_error}")
    raise ValueError(f"不支持的 Content-Encoding: {enc}")


@dataclass
class HttpResult:
    url: str
    status: int | None = None
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    error: str | None = None
    elapsed_s: float = 0.0
    attempts: int = 0
    history: list[dict[str, Any]] = field(default_factory=list)
    final_url: str | None = None
    redirects: list[dict[str, Any]] = field(default_factory=list)
    capped_by_retry_after: bool = False
    via_proxy: bool = False
    egress_verified: bool = False
    local_dns_checked: bool = False
    synthetic_dns: bool = False
    proxy_policy: str = "trusted"
    security_boundary: dict[str, Any] = field(default_factory=dict)
    connection_reused: bool = False
    connection_id: int | None = None

    def text(self, encoding: str | None = None) -> str:
        content_type = self.headers.get("content-type", "")
        match = re.search(r"charset=[\"']?([\w\-]+)", content_type, re.IGNORECASE)
        chosen = encoding or (match.group(1) if match else None)
        if not chosen:
            head = self.body[:4096].decode("latin-1", "ignore")
            match = re.search(r"charset=[\"']?([\w\-]+)", head, re.IGNORECASE)
            chosen = match.group(1) if match else None
        if self.body.startswith(b"\xef\xbb\xbf"):
            chosen = "utf-8-sig"
        chosen = chosen or "utf-8"
        if chosen.lower().replace("_", "-") in ("gb2312", "gbk", "x-gbk", "gb-2312"):
            chosen = "gb18030"
        try:
            return self.body.decode(chosen, errors="replace")
        except LookupError:
            return self.body.decode("utf-8", errors="replace")


def parse_retry_after(value: str | None) -> float | None:
    if not value:
        return None
    raw = value.strip()
    if re.fullmatch(r"\d+(?:\.\d+)?", raw):
        return max(0.0, float(raw))
    try:
        when = parsedate_to_datetime(raw)
        if when.tzinfo is None:
            when = when.replace(tzinfo=UTC)
        return max(0.0, (when - datetime.now(UTC)).total_seconds())
    except (TypeError, ValueError, OverflowError):
        return None


def _transient_exception(exc: BaseException) -> bool:
    """Only retry connection-level hiccups; never retry policy blocks, DNS, or TLS failures."""
    if isinstance(exc, (URLSecurityError, ssl.SSLError, socket.gaierror)):
        return False
    if isinstance(exc, URLError):
        reason = exc.reason
        if isinstance(reason, BaseException):
            return _transient_exception(reason)
        return False
    return isinstance(exc, (
        TimeoutError, socket.timeout, ConnectionResetError, ConnectionRefusedError,
        ConnectionAbortedError, BrokenPipeError, http.client.RemoteDisconnected, http.client.IncompleteRead,
    ))


def _set_read_timeout(resp: Any, seconds: float) -> None:
    try:
        sock = resp.fp.raw._sock
        if sock is not None:
            sock.settimeout(max(0.05, seconds))
    except Exception:  # noqa: BLE001, S110 - best-effort tuning of urllib's private socket
        pass


def _read_body_bounded(resp: Any, max_bytes: int, deadline: float | None) -> tuple[bytes, bool]:
    chunks: list[bytes] = []
    total = 0
    while total <= max_bytes:
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("读取超过总超时")
            _set_read_timeout(resp, remaining)
        want = min(65_536, max_bytes + 1 - total)
        if want <= 0:
            break
        chunk = resp.read(want)
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    raw = b"".join(chunks)
    return raw[:max_bytes + 1], len(raw) > max_bytes


def http_get(
    url: str,
    *,
    timeout: float = 15.0,
    max_bytes: int = 5_000_000,
    headers: dict[str, str] | None = None,
    ua: str = UA,
    retries: int = 1,
    retry_base: float = 0.8,
    retry_cap: float = 8.0,
    sleep: Callable[[float], None] | None = None,
    rng: random.Random | None = None,
    policy: URLSecurityPolicy | None = None,
    allow_private: bool = False,
    total_timeout: float | None = None,
    keepalive: bool = True,
    pool: transport.PinnedConnectionPool | None = None,
) -> HttpResult:
    sleep = sleep or time.sleep
    active_policy = policy_for(allow_private, policy=policy)
    try:
        target = active_policy.check_url(url, resolve=True)
    except URLSecurityError as exc:
        return HttpResult(url=security.redact_url(url), error=str(exc))
    except Exception as exc:  # noqa: BLE001 - report unexpected validation failures without leaking raw URLs
        return HttpResult(url=security.redact_url(url), error=f"{type(exc).__name__}: {exc}")
    start = time.perf_counter()
    overall_end = time.monotonic() + total_timeout if total_timeout and total_timeout > 0 else None
    bypass_proxy = active_policy.allow_private and not target.via_proxy
    opener, pins, redirect_handler = security._build_secure_opener(active_policy, bypass_proxy=bypass_proxy)
    active_pool = pool if pool is not None else (transport.default_pool() if keepalive else None)
    pooled_direct = bool(active_pool is not None and transport.is_direct_pinned(target))
    request_headers = {"User-Agent": ua, "Accept": "*/*", "Accept-Encoding": "gzip, deflate"}
    if headers:
        request_headers.update(headers)
    history: list[dict[str, Any]] = []
    boundary = target.boundary()
    final = HttpResult(
        url=url, final_url=url, via_proxy=target.via_proxy, egress_verified=target.egress_verified,
        local_dns_checked=target.local_dns_checked, synthetic_dns=target.synthetic_dns,
        proxy_policy=target.proxy_policy, security_boundary=boundary,
    )
    total_attempts = max(0, int(retries)) + 1
    for attempt in range(1, total_attempts + 1):
        started = time.perf_counter()
        status: int | None = None
        resp_headers: dict[str, str] = {}
        body = b""
        error: str | None = None
        transient = False
        retry_after: float | None = None
        final_url = url
        redirects: list[dict[str, Any]] = []
        redirect_handler.hops = []
        pins.set(target)
        conn_reused = False
        conn_id: int | None = None
        attempt_timeout = timeout
        deadline: float | None = None
        if overall_end is not None:
            remaining = overall_end - time.monotonic()
            if remaining <= 0:
                final.error = "超过总超时"
                final.elapsed_s = round(time.perf_counter() - start, 3)
                final.attempts = attempt - 1
                return final
            attempt_timeout = min(timeout, remaining)
            deadline = time.monotonic() + attempt_timeout
        else:
            deadline = time.monotonic() + timeout if timeout and timeout > 0 else None
        direct_error: URLSecurityError | None = None
        try:
            used_direct = False
            if pooled_direct and active_pool is not None:
                try:
                    direct = transport.direct_get(
                        url, target, policy=active_policy, pool=active_pool,
                        request_headers=request_headers, timeout=attempt_timeout,
                        max_bytes=max_bytes, deadline=deadline,
                    )
                except transport.FallbackToUnpooled:
                    pooled_direct = False
                    direct = None
                if direct is not None:
                    used_direct = True
                    status = direct.status
                    resp_headers = dict(direct.headers)
                    final_url = direct.final_url
                    redirects = [dict(hop) for hop in direct.redirects]
                    conn_reused = direct.connection_reused
                    conn_id = direct.connection_id
                    if status >= 400:
                        body = direct.raw_body[: min(max_bytes, 65_536)]
                        error = f"HTTP {status}"
                        transient = status in (408, 425, 429, 500, 502, 503, 504)
                        retry_after = parse_retry_after(resp_headers.get("retry-after"))
                    elif direct.too_big:
                        error = f"响应超过大小上限 {max_bytes} 字节"
                    else:
                        try:
                            body = _decompress_limited(direct.raw_body, resp_headers.get("content-encoding", ""), max_bytes)
                        except ValueError as exc:
                            error = f"解压失败: {exc}"
            if not used_direct:
                req = Request(url, headers=request_headers, method="GET")
                with opener.open(req, timeout=attempt_timeout) as resp:
                    status = getattr(resp, "status", None) or resp.getcode()
                    resp_headers = {key.lower(): value for key, value in resp.headers.items()}
                    final_url = resp.geturl()
                    raw, too_big = _read_body_bounded(resp, max_bytes, deadline)
                    if too_big:
                        error = f"响应超过大小上限 {max_bytes} 字节"
                    else:
                        try:
                            body = _decompress_limited(raw, resp_headers.get("content-encoding", ""), max_bytes)
                        except Exception as exc:  # noqa: BLE001 - decoder may raise zlib or custom errors; report as failure
                            error = f"解压失败: {exc}"
        except HTTPError as exc:
            status = exc.code
            resp_headers = {key.lower(): value for key, value in exc.headers.items()} if exc.headers else {}
            final_url = exc.geturl() or url
            try:
                body = exc.read(min(max_bytes, 65_536))
            except Exception:  # noqa: BLE001 - error body is optional; keep the HTTP status
                body = b""
            finally:
                try:
                    exc.close()
                except Exception:  # noqa: BLE001, S110 - closing an error response is best-effort
                    pass
            error = f"HTTP {status}"
            transient = status in (408, 425, 429, 500, 502, 503, 504)
            retry_after = parse_retry_after(resp_headers.get("retry-after"))
        except URLSecurityError as exc:
            direct_error = exc
            error = str(exc)
            transient = False
        except Exception as exc:  # noqa: BLE001 - urllib adapters may surface arbitrary transport errors; classify below
            reason = getattr(exc, "reason", exc)
            error = f"{type(exc).__name__}: {reason}"
            transient = _transient_exception(exc)
        if direct_error is not None and hasattr(direct_error, "hops"):
            redirects = [dict(hop) for hop in direct_error.hops]  # type: ignore[attr-defined]
        else:
            redirects = [dict(hop) for hop in redirect_handler.hops]
        error = security.redact_text(error) if error else None
        elapsed = time.perf_counter() - started
        history.append({
            "attempt": attempt, "status": status, "error": error,
            "elapsed_s": round(elapsed, 3), "final_url": security.redact_url(final_url),
            "redirects": [dict(hop) for hop in redirects],
            "connection_reused": conn_reused, "connection_id": conn_id,
        })
        final = HttpResult(
            url=url,
            status=status,
            headers=resp_headers,
            body=body,
            error=error,
            elapsed_s=round(time.perf_counter() - start, 3),
            attempts=attempt,
            history=history,
            final_url=final_url,
            redirects=redirects,
            via_proxy=target.via_proxy,
            egress_verified=target.egress_verified and all(bool(hop.get("egress_verified")) for hop in redirects),
            local_dns_checked=target.local_dns_checked,
            synthetic_dns=target.synthetic_dns,
            proxy_policy=target.proxy_policy,
            security_boundary=boundary,
            connection_reused=conn_reused,
            connection_id=conn_id,
        )
        if error is None or not transient or attempt >= total_attempts:
            return final
        if retry_after is not None:
            if retry_after > retry_cap:
                final.error = f"{error}；Retry-After={retry_after:.1f}s 超过等待上限 {retry_cap:.1f}s"
                final.capped_by_retry_after = True
                return final
            delay = retry_after
        else:
            delay = backoff_delay(attempt - 1, retry_base, retry_cap, rng=rng)
        if overall_end is not None:
            remaining = overall_end - time.monotonic()
            if remaining <= 0 or delay >= remaining:
                final.error = f"{error}；总超时预算不足"
                return final
        sleep(delay)
    return final

_UNRESERVED = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")


def _normalize_percent(text: str) -> str:
    def repl(match: re.Match[str]) -> str:
        hex_value = match.group(1).upper()
        byte = int(hex_value, 16)
        char = chr(byte)
        if char in _UNRESERVED:
            return char
        return "%" + hex_value

    return re.sub(r"%([0-9A-Fa-f]{2})", repl, text)


def _remove_dot_segments(path: str) -> str:
    input_buf = path
    output: list[str] = []
    while input_buf:
        if input_buf.startswith("../"):
            input_buf = input_buf[3:]
        elif input_buf.startswith("./"):
            input_buf = input_buf[2:]
        elif input_buf.startswith("/./"):
            input_buf = "/" + input_buf[3:]
        elif input_buf == "/.":
            input_buf = "/"
        elif input_buf.startswith("/../"):
            input_buf = "/" + input_buf[4:]
            if output:
                output.pop()
        elif input_buf == "/..":
            input_buf = "/"
            if output:
                output.pop()
        elif input_buf in (".", ".."):
            input_buf = ""
        else:
            if input_buf.startswith("/"):
                next_slash = input_buf.find("/", 1)
            else:
                next_slash = input_buf.find("/")
            if next_slash == -1:
                output.append(input_buf)
                input_buf = ""
            else:
                output.append(input_buf[:next_slash])
                input_buf = input_buf[next_slash:]
    return "".join(output) or "/"


def normalize_robots_path(raw: str) -> str:
    """RFC 3986 normalization used before robots matching: percent-encoding + dot segments."""
    value = raw or "/"
    if "#" in value:
        value = value.split("#", 1)[0]
    if not value.startswith("/"):
        value = "/" + value
    if "?" in value:
        path, query = value.split("?", 1)
        query = _normalize_percent(query)
    else:
        path, query = value, ""
    path = _remove_dot_segments(_normalize_percent(path))
    if not path.startswith("/"):
        path = "/" + path
    return f"{path}?{query}" if query else path


class RobotsPolicy:
    def __init__(
        self,
        *,
        rules: list[tuple[bool, str, re.Pattern[str]]] | None = None,
        crawl_delay: float | None = None,
        sitemaps: list[str] | None = None,
        status: int | None = None,
        mode: str = "parsed",
        origin: str = "",
        error: str | None = None,
        fetched_at: float | None = None,
        ttl_s: float = 3600.0,
    ):
        self.rules = rules or []
        self.crawl_delay = crawl_delay
        self.sitemaps = sitemaps or []
        self.status = status
        self.mode = mode
        self.origin = origin
        self.error = error
        self.fetched_at = fetched_at if fetched_at is not None else time.time()
        self.ttl_s = ttl_s

    def allows(self, target: str) -> bool:
        if self.mode == "allow_all":
            return True
        if self.mode == "deny_all":
            return False
        parts = urlsplit(target)
        raw = parts.path or "/"
        if parts.query:
            raw = f"{raw}?{parts.query}"
        path = normalize_robots_path(raw)
        best_len = -1
        best_allow = True
        for allow, pattern, matcher in self.rules:
            if matcher.match(path) and (
                len(pattern) > best_len or (len(pattern) == best_len and allow and not best_allow)
            ):
                best_len = len(pattern)
                best_allow = allow
        return True if best_len < 0 else best_allow

    def summary(self, target: str | None = None) -> dict[str, Any]:
        data: dict[str, Any] = {
            "mode": self.mode,
            "status": self.status,
            "rules": len(self.rules),
            "crawl_delay_s": self.crawl_delay,
            "sitemaps": list(self.sitemaps),
            "origin": self.origin,
            "error": self.error,
            "ttl_s": self.ttl_s,
        }
        if target is not None:
            data["allowed"] = self.allows(target)
        return data


class _GlobMatcher:
    """Linear-time robots.txt wildcard matcher; avoids regex backtracking (ReDoS)."""

    def __init__(self, pattern: str, anchored: bool) -> None:
        self.pattern = pattern
        self.anchored = anchored

    def match(self, text: str) -> bool:
        pat = self.pattern
        text = text or ""
        pi = ti = 0
        star = -1
        mark = 0
        plen, tlen = len(pat), len(text)
        while ti < tlen:
            if pi == plen:
                return not self.anchored
            if pat[pi] == "*":
                star = pi
                mark = ti
                pi += 1
            elif pi < plen and pat[pi] == text[ti]:
                pi += 1
                ti += 1
            elif star != -1:
                pi = star + 1
                mark += 1
                ti = mark
            else:
                return False
        while pi < plen and pat[pi] == "*":
            pi += 1
        return pi == plen


def _compile_rule(pattern: str) -> Any:
    if not pattern:
        return None
    value = pattern.strip()
    if not value:
        return None
    if not value.startswith(("/", "*")):
        value = "/" + value
    anchored = value.endswith("$")
    body = value[:-1] if anchored else value
    if not body.startswith("/"):
        body = "/" + body
    body = _normalize_percent(body)
    if "*" not in body:
        body = _remove_dot_segments(body)
    else:
        segments = body.split("/")
        cleaned: list[str] = []
        for segment in segments:
            if segment == "..":
                if len(cleaned) > 1:
                    cleaned.pop()
            elif segment and segment != ".":
                cleaned.append(segment)
            elif segment == "":
                cleaned.append("")
        body = "/".join(cleaned)
        if not body.startswith("/"):
            body = "/" + body
    return _GlobMatcher(body, anchored)


def parse_robots(text: str, *, user_agent: str = "omnicrawl", origin: str = "", status: int | None = 200) -> RobotsPolicy:
    groups: list[dict[str, Any]] = []
    sitemaps: list[str] = []
    current: dict[str, Any] | None = None
    for raw_line in (text or "").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            current = None
            continue
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower()
        value = value.strip()
        if key == "user-agent":
            if current is None or current["rules"] or current["crawl_delay"] is not None:
                current = {"agents": [], "rules": [], "crawl_delay": None}
                groups.append(current)
            if value:
                current["agents"].append(value.lower())
        elif key in ("allow", "disallow"):
            if current is None:
                current = {"agents": ["*"], "rules": [], "crawl_delay": None}
                groups.append(current)
            current["rules"].append((key == "allow", value))
        elif key == "crawl-delay":
            if current is None:
                current = {"agents": ["*"], "rules": [], "crawl_delay": None}
                groups.append(current)
            try:
                delay = float(value)
                if math.isfinite(delay) and delay >= 0:
                    current["crawl_delay"] = min(delay, MAX_CRAWL_DELAY_S)
            except ValueError:
                pass
        elif key == "sitemap" and value:
            sitemaps.append(value)
    token = (user_agent or "omnicrawl").split("/", 1)[0].strip().lower()
    scored: list[tuple[int, dict[str, Any]]] = []
    for group in groups:
        best = -1
        for agent in group["agents"]:
            agent_token = agent.split("/", 1)[0].strip().lower()
            if not agent_token:
                continue
            if agent_token == "*":
                best = max(best, 0)
            elif token == agent_token or token.startswith(agent_token + "-"):
                best = max(best, len(agent_token))
        if best >= 0:
            scored.append((best, group))
    selected_rules: list[tuple[bool, str, re.Pattern[str]]] = []
    selected_delay: float | None = None
    if scored:
        best_score = max(score for score, _ in scored)
        for score, group in scored:
            if score != best_score:
                continue
            if group["crawl_delay"] is not None:
                selected_delay = group["crawl_delay"] if selected_delay is None else max(selected_delay, group["crawl_delay"])
            for allow, pattern in group["rules"]:
                regex = _compile_rule(pattern)
                if regex is not None:
                    selected_rules.append((allow, pattern.strip(), regex))
    resolved_sitemaps = []
    for item in sitemaps:
        resolved = _resolve_http(origin or "http://localhost/", item) if origin else item
        if resolved:
            resolved_sitemaps.append(resolved)
    return RobotsPolicy(rules=selected_rules, crawl_delay=selected_delay, sitemaps=resolved_sitemaps, status=status, mode="parsed", origin=origin)


def robots_for(
    url: str,
    *,
    timeout: float = 8.0,
    ua: str = UA,
    rules_agent: str = "omnicrawl",
    http_getter: Callable[..., HttpResult] | None = None,
    retries: int = 0,
    policy: URLSecurityPolicy | None = None,
    allow_private: bool = False,
    cache: dict[str, tuple[float, RobotsPolicy]] | None = None,
    ttl: float = 3600.0,
    now: float | None = None,
) -> RobotsPolicy:
    origin = origin_of(url)
    robots_url = origin + "/robots.txt"
    active_policy = policy_for(allow_private, policy=policy)
    current = time.time() if now is None else now
    if cache is not None:
        cached = cache.get(origin)
        if cached is not None:
            stamp, cached_policy = cached
            if current - stamp < getattr(cached_policy, "ttl_s", ttl):
                return cached_policy
    getter = http_getter or http_get

    def _store(result: RobotsPolicy) -> RobotsPolicy:
        result.fetched_at = current
        result.ttl_s = ttl
        if cache is not None:
            cache[origin] = (current, result)
        return result

    try:
        if http_getter is None:
            res = getter(robots_url, timeout=timeout, max_bytes=512_000, ua=ua, retries=retries,
                         policy=active_policy, allow_private=active_policy.allow_private)
        else:
            res = getter(robots_url, timeout=timeout, max_bytes=512_000, ua=ua, retries=retries)
    except Exception as exc:  # noqa: BLE001 - any robots fetch failure must fail closed to deny_all
        return _store(RobotsPolicy(mode="deny_all", origin=origin, error=security.redact_text(f"{type(exc).__name__}: {exc}")))
    if res.status is None:
        return _store(RobotsPolicy(mode="deny_all", origin=origin, error=res.error or "robots.txt 无法获取"))
    final_robots = getattr(res, "final_url", None)
    if final_robots:
        try:
            same_origin = origin_of(final_robots) == origin
        except Exception:  # noqa: BLE001 - malformed redirect origin is treated as cross-origin
            same_origin = False
        if not same_origin:
            return _store(RobotsPolicy(
                mode="deny_all", status=res.status, origin=origin,
                error="robots.txt 发生跨源重定向，已拒绝采用（无法确认规则属于本站）",
            ))
    if res.status in (401, 403):
        return _store(RobotsPolicy(mode="deny_all", status=res.status, origin=origin, error=f"robots.txt HTTP {res.status}"))
    if res.status == 429 or res.status >= 500:
        return _store(RobotsPolicy(mode="deny_all", status=res.status, origin=origin, error=f"robots.txt HTTP {res.status}"))
    if 200 <= res.status < 300 and res.error is None:
        policy_obj = parse_robots(res.text(), user_agent=rules_agent, origin=origin, status=res.status)
        return _store(policy_obj)
    return _store(RobotsPolicy(mode="allow_all", status=res.status, origin=origin, error=res.error if res.status and res.status < 400 else None))


def _localname(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].lower()


def _child_text(elem: ET.Element, name: str) -> str | None:
    for child in elem:
        if _localname(child.tag) == name:
            text = (child.text or "").strip()
            return text or None
    return None


def parse_sitemap_bytes(data: bytes, *, max_entries: int = 50_000) -> tuple[str, list[dict[str, str | None]]]:
    if data[:2] == b"\x1f\x8b":
        data = _decompress_zlib(data, 16 + zlib.MAX_WBITS, MAX_SITEMAP_BYTES)
    if len(data) > MAX_SITEMAP_BYTES:
        raise ValueError("sitemap 超过大小上限")
    try:
        root = xmlsafe.parse_xml_safe(data)
    except xmlsafe.XMLSafetyError as exc:
        message = str(exc)
        if "UTF-16" in message or "UTF-32" in message:
            raise ValueError("sitemap 使用了不支持的 UTF-16 编码") from exc
        if "DTD" in message or "ENTITY" in message or "Entity" in message or "Notation" in message or "Attlist" in message or "ElementDecl" in message:
            raise ValueError("sitemap 含 DTD/ENTITY，拒绝解析") from exc
        raise ValueError(f"XML 解析失败: {message}") from exc
    kind = _localname(root.tag)
    if kind not in ("urlset", "sitemapindex"):
        raise ValueError(f"不支持的 sitemap 根节点: {root.tag}")
    items: list[dict[str, str | None]] = []
    child_kind = "url" if kind == "urlset" else "sitemap"
    for child in root:
        if len(items) >= max_entries:
            break
        if _localname(child.tag) != child_kind:
            continue
        loc = _child_text(child, "loc")
        if not loc:
            continue
        items.append({
            "loc": loc,
            "lastmod": _child_text(child, "lastmod"),
            "changefreq": _child_text(child, "changefreq"),
            "priority": _child_text(child, "priority"),
        })
    return kind, items


def discover_sitemaps(
    start_url: str,
    *,
    max_sitemaps: int = 20,
    max_urls: int = 5000,
    timeout: float = 15.0,
    ua: str = UA,
    http_getter: Callable[..., HttpResult] | None = None,
    policy: URLSecurityPolicy | None = None,
    allow_private: bool = False,
    allow_cross_origin: bool = False,
    max_attempts: int | None = None,
    deadline_s: float | None = None,
) -> dict[str, Any]:
    origin = origin_of(start_url)
    active_policy = policy_for(allow_private, policy=policy)
    getter = http_getter or http_get
    max_fetch = max(1, int(max_attempts if max_attempts is not None else max_sitemaps))
    queue_limit = max(32, max_fetch * 8)
    deadline = time.monotonic() + deadline_s if deadline_s and deadline_s > 0 else None

    def safe_canonical(url: str, *, same_origin: bool = True) -> str | None:
        if active_policy.validate_url(url):
            return None
        if same_origin and not allow_cross_origin and origin_of(url) != origin:
            return None
        try:
            return canonicalize_url(url)
        except ValueError:
            return None

    robots_policy = robots_for(
        start_url, timeout=min(timeout, 10.0), ua=ua,
        http_getter=http_getter, retries=0, policy=active_policy,
    )
    if robots_policy.mode == "parsed" and robots_policy.sitemaps:
        candidates = list(robots_policy.sitemaps)
    else:
        candidates = [origin + "/sitemap.xml"]
    queue: deque[str] = deque()
    queued: set[str] = set()
    for candidate in candidates:
        item = safe_canonical(candidate, same_origin=True)
        if item and item not in queued:
            queued.add(item)
            queue.append(item)
    visited: set[str] = set()
    processed: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    found: dict[str, dict[str, Any]] = {}
    truncated = False
    attempts = 0
    while queue:
        if attempts >= max_fetch:
            truncated = True
            break
        if deadline is not None and time.monotonic() > deadline:
            truncated = True
            errors.append({"url": None, "status": None, "error": "sitemap 发现超过总时限"})
            break
        current = queue.popleft()
        if current in visited:
            continue
        visited.add(current)
        attempts += 1
        try:
            if http_getter is None:
                res = getter(current, timeout=timeout, max_bytes=MAX_SITEMAP_BYTES, ua=ua, retries=1,
                             policy=active_policy, allow_private=active_policy.allow_private)
            else:
                res = getter(current, timeout=timeout, max_bytes=MAX_SITEMAP_BYTES, ua=ua, retries=1)
        except Exception as exc:  # noqa: BLE001 - record one failed sitemap and continue discovery
            errors.append({"url": current, "status": None, "error": security.redact_text(f"{type(exc).__name__}: {exc}")})
            continue
        if res.status is None or not (200 <= res.status < 300) or res.error is not None:
            errors.append({"url": current, "status": res.status, "error": redact_url_safe(res.error)})
            continue
        final_url = getattr(res, "final_url", None) or current
        if final_url != current:
            final_ok = safe_canonical(final_url, same_origin=True)
            if not final_ok:
                errors.append({"url": current, "status": res.status, "error": f"sitemap 重定向目标被拒绝: {redact_url_safe(final_url)}"})
                continue
            final_url = final_ok
        remaining_entries = max(50_000, max_urls * 2)
        try:
            kind, items = parse_sitemap_bytes(res.body, max_entries=remaining_entries)
        except ValueError as exc:
            errors.append({"url": current, "status": res.status, "error": str(exc)})
            continue
        processed.append({"url": current, "final_url": final_url, "kind": kind, "entries": len(items), "status": res.status})
        if kind == "sitemapindex":
            for item in items:
                loc = item.get("loc")
                if not loc:
                    continue
                child = safe_canonical(urljoin(final_url, loc), same_origin=True)
                if child and child not in visited and child not in queued:
                    if len(queue) >= queue_limit:
                        truncated = True
                        break
                    queued.add(child)
                    queue.append(child)
        else:
            for item in items:
                loc = item.get("loc")
                if not loc:
                    continue
                resolved = safe_canonical(urljoin(final_url, loc), same_origin=not allow_cross_origin)
                if not resolved or resolved in found:
                    continue
                if len(found) >= max_urls:
                    truncated = True
                    break
                found[resolved] = {
                    "url": resolved,
                    "lastmod": item.get("lastmod"),
                    "changefreq": item.get("changefreq"),
                    "priority": item.get("priority"),
                    "source": final_url,
                }
            if truncated:
                break
    if queue:
        truncated = True
    return {
        "input": start_url,
        "origin": origin,
        "robots": robots_policy.summary(),
        "sitemaps_processed": processed,
        "urls": list(found.values()),
        "urls_count": len(found),
        "errors": errors,
        "truncated": truncated,
        "attempts": attempts,
        "max_attempts": max_fetch,
        "allow_cross_origin": bool(allow_cross_origin),
        "allow_private": bool(active_policy.allow_private),
    }


def load_routing(path: Path | str | None = None, *, now: float | None = None) -> dict[str, Any]:
    target = Path(path) if path else ROUTING_FILE
    now_ts = time.time() if now is None else now
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, ValueError):
        return {"version": 1, "hosts": {}}
    hosts = raw.get("hosts") if isinstance(raw, dict) else None
    if not isinstance(hosts, dict):
        return {"version": 1, "hosts": {}}
    fresh = {}
    for host, entry in hosts.items():
        if not isinstance(entry, dict):
            continue
        try:
            expires = float(entry.get("expires_ts", 0))
            _updated = float(entry.get("updated_ts", 0))
        except (TypeError, ValueError):
            continue
        if expires > now_ts:
            fresh[str(host).lower()] = entry
    if len(fresh) > 500:
        ordered = sorted(fresh.items(), key=lambda item: float(item[1].get("updated_ts", 0)), reverse=True)[:500]
        fresh = dict(ordered)
    return {"version": 1, "hosts": fresh}


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, ensure_ascii=False, indent=2)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, path)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    except Exception:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise


@contextmanager
def _routing_lock(path: Path):
    lock_path = Path(str(path) + ".lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with open(lock_path, "a+", encoding="utf-8") as handle:
        try:
            os.chmod(lock_path, 0o600)
        except OSError:
            pass
        if fcntl is not None:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            if fcntl is not None:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def routing_plan(
    engine_arg: str,
    *,
    wait_selector: str | None = None,
    url: str = "",
    use_memory: bool = False,
    memory_path: Path | str | None = None,
    now: float | None = None,
) -> tuple[list[str], dict[str, Any]]:
    if engine_arg == "auto":
        base = ["stealth", "markdown"] if wait_selector else ["fast", "stealth", "markdown"]
    else:
        base = [engine_arg]
    info: dict[str, Any] = {"applied": False}
    if engine_arg != "auto" or not use_memory or not url:
        return base, info
    now_ts = time.time() if now is None else now
    host = (urlsplit(url).hostname or "").lower()
    if not host:
        return base, info
    entry = load_routing(memory_path, now=now_ts)["hosts"].get(host)
    if not entry:
        return base, info
    preferred = entry.get("preferred_engine")
    if preferred in base:
        if preferred != base[0]:
            base = [preferred] + [item for item in base if item != preferred]
        info = {
            "applied": True,
            "host": host,
            "preferred_engine": preferred,
            "expires_at": entry.get("expires_at"),
        }
    return base, info


def record_routing(
    url: str,
    *,
    plan: list[str],
    attempts: list[dict[str, Any]],
    chosen: dict[str, Any] | None,
    memory_path: Path | str | None = None,
    now: float | None = None,
) -> dict[str, Any] | None:
    host = (urlsplit(url).hostname or "").lower()
    if not host:
        return None
    now_ts = time.time() if now is None else now
    target = Path(memory_path) if memory_path else ROUTING_FILE
    try:
        with _routing_lock(target):
            data = load_routing(target, now=now_ts)
            hosts = data["hosts"]
            previous = hosts.get(host) if isinstance(hosts.get(host), dict) else {}
            prev_pref = previous.get("preferred_engine")
            applied = bool(prev_pref and plan and plan[0] == prev_pref)
            useful = bool(chosen and chosen.get("useful"))
            ok = bool(chosen and chosen.get("ok"))
            key = ENGINE_KEYS.get(chosen["engine"]) if chosen and chosen.get("engine") else None
            if useful:
                if len(attempts) == 1 and applied:
                    preferred = prev_pref
                elif len(attempts) == 1:
                    preferred = None
                else:
                    preferred = key
            else:
                preferred = prev_pref
            runs = int(previous.get("runs", 0) or 0) + 1
            fallbacks = int(previous.get("fallbacks", 0) or 0) + (1 if useful and len(attempts) > 1 else 0)
            # TTL 是写入/成功确认时间，不因一次次失败被无限续期
            if useful or not previous.get("expires_ts"):
                expires_ts = now_ts + ROUTING_TTL_DAYS * 86400
            else:
                expires_ts = float(previous["expires_ts"])
            entry = {
                "preferred_engine": preferred,
                "last_engine": key,
                "last_outcome": "useful" if useful else ("ok_short" if ok else "failed"),
                "runs": runs,
                "fallbacks": fallbacks,
                "updated_ts": now_ts,
                "updated_at": datetime.fromtimestamp(now_ts, UTC).isoformat(timespec="seconds"),
                "expires_ts": expires_ts,
                "expires_at": datetime.fromtimestamp(expires_ts, UTC).isoformat(timespec="seconds"),
            }
            hosts[host] = entry
            if len(hosts) > 500:
                ordered = sorted(hosts.items(), key=lambda item: float(item[1].get("updated_ts", 0)), reverse=True)[:500]
                hosts = dict(ordered)
                data["hosts"] = hosts
            _atomic_write_json(target, data)
            return entry
    except OSError as exc:
        return {"error": str(exc)}


def guide_sections(text: str | None = None) -> list[dict[str, str]]:
    if text is None:
        try:
            text = GUIDE_PATH.read_text(encoding="utf-8")
        except OSError:
            return []
    sections: list[dict[str, str]] = []
    current: dict[str, str] | None = None
    for line in text.splitlines():
        if line.startswith("## "):
            if current is not None:
                current["body"] = current["body"].strip()
                sections.append(current)
            current = {"title": line[3:].strip(), "body": ""}
        elif current is not None:
            current["body"] += line + "\n"
    if current is not None:
        current["body"] = current["body"].strip()
        sections.append(current)
    return sections


def _read_tail(path: str | Path | None, max_bytes: int = 200_000) -> str:
    if not path:
        return ""
    try:
        target = Path(path)
        size = target.stat().st_size
        with open(target, "rb") as handle:
            if size > max_bytes:
                handle.seek(size - max_bytes)
            return handle.read().decode("utf-8", errors="replace")
    except OSError:
        return ""


def _log_codes(text: str) -> list[str]:
    if not text:
        return []
    codes: list[str] = []
    patterns = [
        ("dns", r"ENOTFOUND|EAI_AGAIN|ERR_NAME_NOT_RESOLVED|ERR_NAME_RESOLUTION_FAILED|ERR_DNS_FAILED|getaddrinfo|Name or service not known|nodename nor servname|DNS"),
        ("tls", r"certificate verify failed|SSL:|SSLError|TLS handshake|ERR_CERT|self.signed certificate"),
        ("proxy_auth", r"\b407\b|Proxy Authentication Required"),
        ("connection_refused", r"Connection refused|ERR_CONNECTION_REFUSED|ECONNREFUSED"),
        ("rate_limited", r"\b429\b|Too Many Requests|rate limit|请求过于频繁"),
        ("server_error", r"\b50[0234]\b|Bad Gateway|Service Unavailable|Gateway Timeout"),
        ("http_forbidden", r"\b40[13]\b|Forbidden|Unauthorized"),
        ("timeout", r"timed?\s*out|Timeout|ETIMEDOUT"),
        ("tls", r"TLS|SSL"),
    ]
    for code, pattern in patterns:
        if re.search(pattern, text, re.IGNORECASE) and code not in codes:
            codes.append(code)
    return codes


def diagnose_report(report: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    seen: set[str] = set()

    def add(severity: str, code: str, message: str, steps: list[str]) -> None:
        if code in seen:
            return
        seen.add(code)
        findings.append({"severity": severity, "code": code, "message": message, "next_steps": steps})

    mode = str(report.get("mode") or "")
    if mode == "sitemap":
        count = int(report.get("urls_count") or 0)
        errors = [item for item in (report.get("errors") or []) if isinstance(item, dict)]
        processed = len(report.get("sitemaps_processed") or [])
        if count > 0:
            if errors:
                add("warning", "sitemap_partial", f"发现 {count} 条 URL，但有 {len(errors)} 个 sitemap 读取失败", [
                    "查看 report.md 的「错误」一节，确认失败的子 sitemap 是否需要手动补抓",
                    "已发现的 URL 不受影响，可直接使用 urls.txt",
                ])
            if report.get("truncated"):
                add("info", "sitemap_truncated", "结果达到 --max-urls 或 --max-sitemaps 上限而截断", [
                    "调大上限重跑，或缩小站点后分批发现",
                ])
            if not findings:
                return {"ok": True, "summary": f"sitemap 发现正常：{count} 条 URL，处理 {processed} 个 sitemap", "findings": findings}
        else:
            detail = ""
            if errors:
                first = errors[0]
                detail = f"（首个错误：{first.get('url')} → {first.get('error') or first.get('status')}）"
            add("error", "sitemap_empty", f"未发现任何 sitemap URL{detail}", [
                "查看 report.json 的 errors 与 robots 字段，确认站点是否声明并提供了 Sitemap",
                "有些站点不提供 sitemap；可改用 `omni site URL` 从入口页深爬，或手动整理链接后喂给 `omni batch`",
            ])
    elif mode == "read":
        if not report.get("ok"):
            status = report.get("status")
            error = str(report.get("error") or report.get("note") or "抓取失败")
            if status in (401, 403):
                add("warning", "http_forbidden", f"正文提取被拒绝（HTTP {status}）", [
                    "确认页面是否需要登录或权限；不要绕过认证或验证码",
                    "确认 robots 与站点条款，降低请求频率",
                ])
            elif status == 429:
                add("warning", "rate_limited", "请求被限流（HTTP 429）", [
                    "等待一段时间再试，不要高频重试或换 IP 硬刷",
                ])
            else:
                codes = _log_codes(error)
                mapped = False
                if "dns" in codes:
                    add("error", "dns", "正文抓取失败：DNS 解析异常", ["检查域名拼写、网络与代理；运行 `omni doctor`"])
                    mapped = True
                if "tls" in codes:
                    add("error", "tls", "正文抓取失败：TLS/证书错误", ["检查系统时间、代理与目标证书；运行 `omni doctor`"])
                    mapped = True
                if "timeout" in codes or "connection_refused" in codes:
                    add("warning", "timeout", "正文抓取超时或连接失败", ["检查网络后重试，必要时加 `--retries 2`"])
                    mapped = True
                if not mapped:
                    add("error", "read_failed", f"正文抓取失败：{error}", [
                        "查看 report.json 的 http_attempts 与 robots 字段",
                        "运行 `omni doctor` 检查网络与代理；确认 URL 指向 HTML 页面",
                    ])
        elif not report.get("useful"):
            if report.get("js_shell"):
                add("warning", "js_shell", "页面疑似 JavaScript 空壳，HTTP 直取没有拿到正文", [
                    "加 `--render stealth` 或 `--render fast` 用浏览器渲染后再提取",
                    "若站点内容在接口里，优先寻找公开 API 或 RSS/Feed（`omni feed URL`）",
                ])
            else:
                add("warning", "low_content", f"正文过短或未识别到主要内容（{report.get('meaningful_chars', 0)} 有效字符）", [
                    "用 `omni inspect URL` 查看页面结构与信号，确认不是登录墙/挑战页",
                    "若正文在 iframe、图片或非 HTML 资源中，readable 无法直接提取",
                ])
        else:
            if report.get("change") == "changed":
                add("info", "content_changed", "与本地缓存快照相比正文发生变化", [
                    f"查看差异文件：{report.get('diff') or 'report.json 的 diff 字段'}",
                ])
            if report.get("change") == "unchanged" or report.get("not_modified"):
                add("info", "not_modified", "内容与本地缓存一致（304 或正文指纹未变）", ["无需重复处理，可定期复跑检测变化"])
            return {"ok": True, "summary": f"正文提取正常：{report.get('title') or '(无标题)'}，{report.get('meaningful_chars', 0)} 有效字符", "findings": findings}
    elif mode == "feed":
        if not report.get("ok"):
            errors = [item for item in (report.get("errors") or []) if isinstance(item, dict)]
            detail = ""
            if errors:
                first = errors[0]
                detail = f"（{first.get('url')} → {first.get('error') or first.get('status')}）"
            add("error", "feed_failed", f"未能解析 Feed{detail}", [
                "确认 URL 指向 RSS/Atom/JSON Feed，或指向包含 `<link rel=alternate>` 声明 Feed 的 HTML 页面",
                "查看 report.json 的 discovered / attempts / errors 字段",
                "确认 XML 安全限制：包含 DOCTYPE/ENTITY 的 Feed 会被拒绝解析",
            ])
        else:
            if int(report.get("entries_count") or 0) == 0:
                add("warning", "feed_empty", "Feed 有效但没有任何条目", [
                    "确认 Feed 地址是否正确、站点是否刚迁移或暂时无内容",
                ])
            if report.get("truncated"):
                add("info", "feed_truncated", "条目数超过 --limit，输出已截断", ["调大 --limit 重新运行（最大 2000）"])
            if not any(item["severity"] != "info" for item in findings):
                return {
                    "ok": True,
                    "summary": f"Feed 解析正常：{report.get('feed_type') or 'feed'}，《{report.get('title') or '(无标题)'}》，{report.get('entries_count', 0)} 条",
                    "findings": findings,
                }
    elif mode == "crawl":
        stats = report.get("stats") or {}
        pages = [item for item in (report.get("pages") or []) if isinstance(item, dict)]
        failed = [page for page in pages if page.get("error")]
        if not report.get("ok"):
            if stats.get("robots_skipped") or report.get("robots"):
                add("error", "crawl_blocked", str(report.get("reason") or "没有抓到可用页面"), [
                    "查看 report.json 的 robots / skipped 字段，确认是否被 robots.txt、过滤规则或空 sitemap 挡住",
                    "若确有授权抓取，可调整 `--include/--exclude` 或显式 `--ignore-robots`（仅限已获授权）",
                    "JS 空壳页面增加 `--render auto` 或 `--render stealth` 重试",
                ])
            if failed:
                joined = "\n".join(str(page.get("error")) for page in failed)
                codes = _log_codes(joined)
                if "dns" in codes:
                    add("error", "dns", "递归采集中出现 DNS 解析失败", ["检查域名后重试，运行 `omni doctor`"])
                if "tls" in codes:
                    add("error", "tls", "递归采集中出现 TLS/证书错误", ["检查系统时间、代理或目标证书；运行 `omni doctor`"])
                if "timeout" in codes or "connection_refused" in codes:
                    add("warning", "timeout", "递归采集中部分页面超时或连接失败", ["增加 `--delay`、降低 `--max-pages`，稍后重试失败 URL"])
            if not findings:
                add("error", "crawl_failed", str(report.get("reason") or "递归采集未得到可用正文"), [
                    "查看 report.json 的 pages / skipped / robots 字段",
                    "用 `omni read URL` 先验证单页正文提取，再扩大递归范围",
                ])
        else:
            if failed or report.get("partial"):
                add("warning", "crawl_partial", f"{len(failed)} 个页面失败或返回非 2xx，其余页面已正常处理", [
                    "查看 report.md 的「失败与提示」列表；必要时对失败 URL 单独 `omni read` 诊断",
                    "确认过滤规则 `--include/--exclude` 与站点是否存在失效链接",
                ])
            if report.get("sitemap") and report.get("sitemap", {}).get("errors"):
                add("warning", "sitemap_partial", "Sitemap 播种阶段有部分 sitemap 读取失败", ["查看 report.json 的 sitemap.errors"])
            if stats.get("changed"):
                add("info", "content_changed", f"{stats.get('changed')} 个页面相比本地缓存发生变化", [
                    f"查看各自 diff 文件（目录：{report.get('files', {}).get('changes_dir') or 'changes/'}）",
                ])
            if stats.get("not_modified_304"):
                add("info", "not_modified", f"{stats.get('not_modified_304')} 个页面返回 304 未修改并复用本地缓存", [
                    "无需处理；如需强制重新拉取，可加 `--no-cache` 或删除 state/cache 中对应条目",
                ])
            if stats.get("near_duplicates"):
                add("info", "near_duplicates", f"跳过 {stats.get('near_duplicates')} 个近重复页面（SimHash）", [
                    "近重复页面不单独写 Markdown，但已记录 near_duplicate_of 字段",
                ])
            if report.get("throttle", {}).get("stats", {}).get("throttles"):
                add("info", "adaptive_throttle", f"目标站返回 {report['throttle']['stats']['throttles']} 次 429/503，已自动放慢并遵守 Retry-After", [
                    "保持自适应限速；避免并发硬刷",
                ])
            if not any(item["severity"] != "info" for item in findings):
                return {
                    "ok": True,
                    "summary": f"递归采集正常：抓取 {stats.get('pages_fetched', 0)} 页，可用 {stats.get('useful_pages', 0)} 页；新增 {stats.get('new', 0)} / 变化 {stats.get('changed', 0)} / 未变 {stats.get('unchanged', 0)}",
                    "findings": findings,
                }
    else:
        attempts = [item for item in (report.get("attempts") or []) if isinstance(item, dict)]
        if mode == "batch":
            pages = [item for item in (report.get("pages") or []) if isinstance(item, dict)]
            errors = [page for page in pages if page.get("error")]
            if errors:
                joined = "\n".join(str(page.get("error")) for page in errors)
                codes = _log_codes(joined)
                if "dns" in codes:
                    add("error", "dns", "批量抓取中出现 DNS 解析失败", ["检查域名和网络，运行 `omni doctor`"])
                if "tls" in codes:
                    add("error", "tls", "批量抓取中出现 TLS/证书错误", ["检查系统时间、代理或目标证书；运行 `omni doctor`"])
                if "timeout" in codes or "connection_refused" in codes:
                    add("warning", "timeout", "批量抓取中部分页面超时或连接失败", ["降低并发 `-c`、增加 `--delay`，稍后重试失败 URL"])
                if not codes:
                    add("error", "batch_errors", f"{len(errors)}/{len(pages)} 个页面抓取失败", [
                        "查看 summary.json 中每页 error 字段与各页日志",
                        "降低并发与速率，确认目标站点可达",
                    ])
            elif report.get("ok") is False:
                add("error", "batch_incomplete", "批量任务未完整完成", ["查看 summary.json 和 attempts/scrapling-batch.log"])
            if not findings and report.get("ok"):
                return {"ok": True, "summary": f"批量抓取正常：{report.get('ok_count', 0)}/{report.get('total', 0)} 页", "findings": []}
        else:
            for attempt in attempts:
                text = f"{attempt.get('reason', '')}\n{_read_tail(attempt.get('log'))}"
                engine = attempt.get("engine") or "引擎"
                if attempt.get("blocked") or re.search(r"just a moment|cloudflare|verify you are human|cf-chl|captcha", text, re.IGNORECASE):
                    add("warning", "anti_bot", f"{engine} 命中拦截/挑战页：{attempt.get('reason') or ''}".strip(), [
                        "等待一段时间并降低请求频率，不要高频重试",
                        "自动模式会回退到隐身/Markdown 引擎；必要时加 `--wait-selector`",
                        "需要登录或验证码的页面请走正规账号/API，不绕过验证",
                    ])
                    continue
                if attempt.get("timed_out"):
                    add("warning", "timeout", f"{engine} 抓取超时：{attempt.get('reason') or ''}", [
                        "检查网络/代理与站点响应速度，可加 `--retries 2`",
                        "很慢或很重的页面可用 `--engine markdown`（Crawl4AI 超时更长）",
                    ])
                    continue
                codes = _log_codes(text)
                if not attempt.get("ok"):
                    mapped = False
                    if "dns" in codes:
                        add("error", "dns", f"{engine} 失败：DNS 解析异常", ["检查域名拼写、DNS 与代理连接；运行 `omni doctor`"])
                        mapped = True
                    if "tls" in codes:
                        add("error", "tls", f"{engine} 失败：TLS/证书错误", ["检查系统时间、代理与目标证书；运行 `omni doctor`"])
                        mapped = True
                    if "proxy_auth" in codes:
                        add("error", "proxy_auth", f"{engine} 失败：代理认证失败（407）", ["检查 HTTP(S)_PROXY 配置（不要把凭据写入报告）", "运行 `omni doctor` 查看环境探测"])
                        mapped = True
                    if "connection_refused" in codes:
                        add("error", "connection_refused", f"{engine} 失败：连接被拒绝", ["确认目标端口可达、本地代理/TUN 正常；运行 `omni doctor`"])
                        mapped = True
                    if "rate_limited" in codes:
                        add("warning", "rate_limited", f"{engine} 被限流（429）", ["遵守 Retry-After，降低并发并增加 `batch --delay`", "暂停后重试，避免换 IP 硬刷"])
                        mapped = True
                    if "server_error" in codes:
                        add("warning", "server_error", f"{engine} 遇到目标站 5xx", ["稍后重试并降低并发，可能是临时故障或防护"])
                        mapped = True
                    if "http_forbidden" in codes:
                        add("warning", "http_forbidden", f"{engine} 遇到 401/403", ["确认是否需要登录/权限，不要绕过认证", "降低频率并确认 robots 与站点条款"])
                        mapped = True
                    if not mapped:
                        add("error", "engine_failed", f"{engine} 未成功：{attempt.get('reason') or '未知错误'}", [
                            f"查看日志：{attempt.get('log') or '（未记录日志路径）'}",
                            "运行 `omni doctor` 检查引擎与网络；可尝试 `--engine stealth` 或 `--engine markdown`",
                        ])
                elif not attempt.get("useful") and not report.get("ok"):
                    add("warning", "low_content", f"{engine} 返回内容不可用：{attempt.get('reason') or '内容过短或为空'}", [
                        "页面可能依赖 JavaScript：加 `--wait-selector` 并走隐身/Markdown",
                        "用 `omni inspect URL` 查看 title、JSON-LD、meta refresh 与页面信号",
                        "确认页面不是登录墙或空壳；需要登录时走正规会话",
                    ])
            if not findings and report.get("ok") and report.get("useful"):
                engine = report.get("engine") or "引擎"
                if len(attempts) > 1:
                    add("info", "fallback_used", f"自动回退成功：最终由 {engine} 返回可用内容", [
                        "已记住该站点的引擎偏好（若开启路由记忆）；下次会自动优先尝试",
                    ])
                return {"ok": True, "summary": f"抓取正常：{engine}，{report.get('chars', 0)} 有效字符", "findings": findings}
            if not findings:
                if report.get("note"):
                    add("warning", "note", str(report.get("note")), ["检查目标页面与抓取参数"])
                else:
                    add("error", "unknown", "抓取未得到可用内容", ["查看 report.json 的 attempts 与各引擎日志", "运行 `omni doctor`"])
    if not findings:
        add("info", "ok", "没有发现需要处理的问题", [])
    summary = "未发现需要处理的问题" if all(item["severity"] == "info" for item in findings) else f"发现 {len(findings)} 项提示/问题"
    return {"ok": bool(report.get("ok")), "summary": summary, "findings": findings}


def format_diagnosis(diagnosis: dict[str, Any]) -> str:
    lines = [f"诊断摘要: {diagnosis.get('summary')}"]
    marks = {"error": "✗ 错误", "warning": "! 警告", "info": "i 提示"}
    for finding in diagnosis.get("findings", []):
        lines.append(f"\n[{marks.get(finding['severity'], finding['severity'])}] {finding['message']}")
        for step in finding.get("next_steps", []):
            lines.append(f"  - {step}")
    return "\n".join(lines)
