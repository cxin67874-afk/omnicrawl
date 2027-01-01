#!/usr/bin/env python3
"""RSS / Atom / JSON Feed parsing and feed discovery (stdlib only)."""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
import zlib
from typing import Any
from urllib.parse import urljoin, urlsplit

import expert
import readable
import xmlsafe

MAX_FEED_BYTES = 5_000_000
MAX_SCAN_ENTRIES = 10_000
PROBE_PATHS = ("/feed", "/feed.xml", "/rss.xml", "/atom.xml", "/index.xml", "/rss", "/atom")
FEED_TYPE_HINTS = ("rss", "atom", "feed+json", "feed", "xml")


class FeedError(ValueError):
    """Raised when input is not a supported or safe feed document."""


def _resolve(base: str, href: str) -> str | None:
    raw = (href or "").strip()
    if not raw:
        return None
    try:
        resolved = urljoin(base, raw) if base else raw
        parts = urlsplit(resolved)
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https") or not parts.netloc:
        return None
    return resolved


def _decode_bytes(data: bytes | str) -> bytes:
    if isinstance(data, bytes):
        raw = data
    else:
        raw = data.encode("utf-8")
    if raw[:2] == b"\x1f\x8b":
        try:
            raw = expert._decompress_zlib(raw, 16 + zlib.MAX_WBITS, MAX_FEED_BYTES)
        except Exception as exc:
            raise FeedError(f"gzip 解压失败: {exc}") from exc
    if len(raw) > MAX_FEED_BYTES:
        raise FeedError(f"feed 超过大小上限 {MAX_FEED_BYTES} 字节")
    return raw


def _parse_xml(raw: bytes) -> ET.Element:
    try:
        return xmlsafe.parse_xml_safe(raw)
    except xmlsafe.XMLSafetyError as exc:
        message = str(exc)
        if "UTF-16" in message or "UTF-32" in message:
            raise FeedError("不支持 UTF-16 编码的 XML feed") from exc
        if any(key in message for key in ("DTD", "ENTITY", "Entity", "Notation", "Attlist", "ElementDecl")):
            raise FeedError("出于安全原因拒绝包含 DOCTYPE/ENTITY 的 XML") from exc
        raise FeedError(f"XML 解析失败: {message}") from exc


def _check_xml_safe(raw: bytes) -> None:
    _parse_xml(raw)


def _xml_bytes(data: bytes | str) -> bytes:
    if isinstance(data, bytes):
        return data
    text = data.lstrip("\ufeff \t\r\n")
    text = re.sub(r"(<\?xml[^>]*?)\bencoding\s*=\s*[\"'][^\"']+[\"']", r"\1encoding=\"utf-8\"", text, count=1, flags=re.IGNORECASE)
    return text.encode("utf-8")


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].lower()


def _children(elem: ET.Element, name: str) -> list[ET.Element]:
    return [child for child in elem if _local(child.tag) == name]


def _child(elem: ET.Element, name: str) -> ET.Element | None:
    for child in elem:
        if _local(child.tag) == name:
            return child
    return None


def _elem_text(elem: ET.Element | None, *, max_chars: int = 4_000) -> str:
    if elem is None:
        return ""
    parts: list[str] = []
    total = 0
    for piece in elem.itertext():
        if total > max_chars:
            break
        keep = piece[: max_chars - total]
        parts.append(keep)
        total += len(keep)
    return "".join(parts).strip()


def _plain(value: str, max_chars: int) -> str:
    text = readable.html_to_text(value or "", max_chars=max_chars)
    return text.strip()[:max_chars]


def _first_nonempty(elem: ET.Element, names: tuple[str, ...], *, max_chars: int = 4_000) -> str:
    for name in names:
        value = _elem_text(_child(elem, name), max_chars=max_chars)
        if value:
            return value
    return ""


def _authors_from_atom(elem: ET.Element) -> list[str]:
    authors: list[str] = []
    for child in elem:
        if _local(child.tag) != "author":
            continue
        name = _elem_text(_child(child, "name"), max_chars=200) or _elem_text(child, max_chars=200)
        if name and name not in authors and "@" not in name:
            authors.append(name)
    return authors[:10]


def _categories(elem: ET.Element) -> list[str]:
    result: list[str] = []
    for child in elem:
        if _local(child.tag) not in ("category", "subject"):
            continue
        value = (child.attrib.get("term") or _elem_text(child, max_chars=100)).strip()
        if value and value not in result:
            result.append(value[:100])
        if len(result) >= 20:
            break
    return result


def _enclosures(elem: ET.Element, base_url: str) -> tuple[list[dict[str, str]], str | None]:
    items: list[dict[str, str]] = []
    image = None
    for child in elem:
        tag = _local(child.tag)
        if tag == "enclosure":
            url = _resolve(base_url, child.attrib.get("url", ""))
            if not url:
                continue
            item = {
                "url": url,
                "type": (child.attrib.get("type") or "").strip()[:100],
                "length": (child.attrib.get("length") or "").strip()[:30],
            }
            items.append(item)
            if not image and item["type"].lower().startswith("image/"):
                image = url
        elif tag == "link":
            rel = (child.attrib.get("rel") or "").lower()
            ltype = (child.attrib.get("type") or "").lower()
            if rel == "enclosure":
                url = _resolve(base_url, child.attrib.get("href", ""))
                if url:
                    items.append({"url": url, "type": ltype[:100], "length": (child.attrib.get("length") or "")[:30]})
                    if not image and ltype.startswith("image/"):
                        image = url
        elif tag == "thumbnail":
            url = _resolve(base_url, child.attrib.get("url", ""))
            if url and not image:
                image = url
        if len(items) >= 10:
            break
    return items, image


def _entry_base(base_url: str, title: str, url: str | None, entry_id: str | None,
                summary: str, content: str, published: str | None, updated: str | None,
                authors: list[str], categories: list[str], image: str | None,
                enclosures: list[dict[str, str]]) -> dict[str, Any]:
    return {
        "id": entry_id or None,
        "title": _plain(title, 500) or "(无标题)",
        "url": url,
        "summary": _plain(summary, 2_000) or None,
        "content": _plain(content, 20_000) or None,
        "published": published or None,
        "updated": updated or None,
        "authors": authors,
        "categories": categories,
        "image": image,
        "enclosures": enclosures,
    }


def _atom_link(entry: ET.Element, base_url: str, *, feed_level: bool = False) -> str | None:
    fallback = None
    best = None
    for child in entry:
        if _local(child.tag) != "link":
            continue
        href = child.attrib.get("href", "")
        if not href:
            continue
        resolved = _resolve(base_url, href)
        if not resolved:
            continue
        rel = (child.attrib.get("rel") or "alternate").lower()
        ltype = (child.attrib.get("type") or "").lower()
        if rel == "alternate" and (not ltype or "html" in ltype or "xhtml" in ltype):
            best = resolved
            break
        if rel == "alternate" and fallback is None:
            fallback = resolved
    return best or fallback


def _parse_xml_feed(root: ET.Element, base_url: str, *, limit: int) -> dict[str, Any]:
    name = _local(root.tag)
    entries: list[dict[str, Any]] = []
    total = 0
    if name == "feed":
        feed_type = "atom"
        title = _elem_text(_child(root, "title"), max_chars=500)
        site_url = _atom_link(root, base_url, feed_level=True)
        subtitle = _child(root, "subtitle")
        if subtitle is None:
            subtitle = _child(root, "tagline")
        description = _elem_text(subtitle, max_chars=2_000)
        language = (root.attrib.get("{http://www.w3.org/XML/1998/namespace}lang") or root.attrib.get("lang") or "").strip() or None
        updated = _first_nonempty(root, ("updated",), max_chars=80) or None
        icon = None
        for child in root:
            if _local(child.tag) in ("icon", "logo"):
                resolved = _resolve(base_url, _elem_text(child, max_chars=2_000))
                if resolved:
                    icon = resolved
                    break
        items = _children(root, "entry")
        for item in items[:MAX_SCAN_ENTRIES]:
            total += 1
            if len(entries) >= limit:
                continue
            entry_url = _atom_link(item, base_url)
            entry_id = _elem_text(_child(item, "id"), max_chars=500) or None
            entry_title = _elem_text(_child(item, "title"), max_chars=1_000)
            summary = _elem_text(_child(item, "summary"), max_chars=20_000)
            content_elem = _child(item, "content")
            content = _elem_text(content_elem, max_chars=20_000)
            published = _elem_text(_child(item, "published"), max_chars=80)
            if not published:
                published = _elem_text(_child(item, "issued"), max_chars=80)
            entry_updated = _elem_text(_child(item, "updated"), max_chars=80)
            authors = _authors_from_atom(item)
            categories = _categories(item)
            enclosures, entry_image = _enclosures(item, base_url)
            entries.append(_entry_base(
                base_url, entry_title, entry_url, entry_id, summary or content, content or summary,
                published, entry_updated, authors, categories, entry_image, enclosures,
            ))
    elif name in ("rss", "rdf"):
        channel = _child(root, "channel")
        if channel is None:
            raise FeedError("RSS 缺少 channel 元素")
        feed_type = "rss" if name == "rss" else "rss1"
        title = _elem_text(_child(channel, "title"), max_chars=500)
        site_url = _resolve(base_url, _first_nonempty(channel, ("link",), max_chars=2_000))
        description = _first_nonempty(channel, ("description", "subtitle"), max_chars=2_000)
        language = _first_nonempty(channel, ("language",), max_chars=30) or None
        updated = _first_nonempty(channel, ("lastbuilddate", "pubdate", "updated", "date"), max_chars=80) or None
        image = None
        image_elem = _child(channel, "image")
        if image_elem is not None:
            image = _resolve(base_url, _elem_text(_child(image_elem, "url"), max_chars=2_000))
        items = _children(channel, "item") or _children(root, "item")
        for item in items[:MAX_SCAN_ENTRIES]:
            total += 1
            if len(entries) >= limit:
                continue
            raw_link = _elem_text(_child(item, "link"), max_chars=2_000)
            guid_elem = _child(item, "guid")
            guid = _elem_text(guid_elem, max_chars=500)
            if not raw_link and guid_elem is not None and (guid_elem.attrib.get("isPermaLink", "true").lower() != "false"):
                raw_link = guid
            entry_url = _resolve(base_url, raw_link)
            entry_title = _elem_text(_child(item, "title"), max_chars=1_000)
            item_description = _elem_text(_child(item, "description"), max_chars=20_000)
            encoded = _elem_text(_child(item, "encoded"), max_chars=20_000)
            summary = item_description or encoded
            content = encoded or item_description
            published = _first_nonempty(item, ("pubdate", "date", "published"), max_chars=80)
            entry_updated = _first_nonempty(item, ("updated", "modified"), max_chars=80)
            authors: list[str] = []
            for author_name in ("author", "creator"):
                value = _elem_text(_child(item, author_name), max_chars=200)
                if value and "@" not in value and value not in authors:
                    authors.append(value)
            categories = _categories(item)
            enclosures, found_image = _enclosures(item, base_url)
            entries.append(_entry_base(
                base_url, entry_title, entry_url, guid or None, summary, content,
                published, entry_updated, authors, categories, found_image, enclosures,
            ))
        if feed_type == "rss1":
            feed_type = "rss"
    else:
        raise FeedError(f"不支持的 XML feed 根元素: <{name}>")
    return {
        "feed_type": feed_type,
        "title": _plain(title, 500) or None,
        "site_url": site_url,
        "description": _plain(description, 2_000) or None,
        "language": language,
        "image": icon if name == "feed" else image,
        "updated": updated,
        "entries": entries,
        "entries_count": len(entries),
        "total_entries": total,
        "truncated": total > len(entries),
    }


def _parse_json_feed(data: dict[str, Any], base_url: str, *, limit: int) -> dict[str, Any]:
    raw_items = data.get("items")
    if not isinstance(raw_items, list):
        raise FeedError("JSON Feed 缺少 items 数组")
    entries: list[dict[str, Any]] = []
    item_total = sum(1 for item in raw_items[:MAX_SCAN_ENTRIES] if isinstance(item, dict))
    for item in raw_items[:MAX_SCAN_ENTRIES]:
        if not isinstance(item, dict):
            continue
        if len(entries) >= limit:
            break
        raw_url = item.get("url") or item.get("external_url") or ""
        entry_url = _resolve(base_url, str(raw_url)) if raw_url else None
        entry_id = str(item.get("id"))[:500] if item.get("id") is not None else None
        title = str(item.get("title") or "")
        content_text = str(item.get("content_text") or "")
        content_html = str(item.get("content_html") or "")
        content = content_text or _plain(content_html, 20_000)
        summary = str(item.get("summary") or content_text or content_html)
        authors: list[str] = []
        raw_authors = list(item.get("authors")) if isinstance(item.get("authors"), list) else []
        if isinstance(item.get("author"), dict):
            raw_authors.append(item["author"])
        for author in raw_authors[:10]:
            if isinstance(author, dict) and author.get("name"):
                name = str(author["name"])[:200]
                if name not in authors:
                    authors.append(name)
        tags = [str(tag)[:100] for tag in (item.get("tags") or [])[:20] if isinstance(tag, (str, int, float))]
        enclosures: list[dict[str, str]] = []
        image = _resolve(base_url, str(item.get("image") or "")) if item.get("image") else None
        for attachment in (item.get("attachments") or [])[:10]:
            if not isinstance(attachment, dict):
                continue
            attachment_url = _resolve(base_url, str(attachment.get("url") or ""))
            if attachment_url:
                enclosures.append({
                    "url": attachment_url,
                    "type": str(attachment.get("mime_type") or "")[:100],
                    "length": str(attachment.get("size_in_bytes") or "")[:30],
                })
        entries.append(_entry_base(
            base_url, title, entry_url, entry_id, summary, content,
            str(item.get("date_published") or "") or None,
            str(item.get("date_modified") or "") or None,
            authors, tags,
            image, enclosures,
        ))
    return {
        "feed_type": "json",
        "title": _plain(str(data.get("title") or ""), 500) or None,
        "site_url": _resolve(base_url, str(data.get("home_page_url") or "")) if data.get("home_page_url") else None,
        "description": _plain(str(data.get("description") or ""), 2_000) or None,
        "language": str(data.get("language") or "")[:30] or None,
        "image": _resolve(base_url, str(data.get("icon") or data.get("favicon") or "")) if (data.get("icon") or data.get("favicon")) else None,
        "updated": None,
        "entries": entries,
        "entries_count": len(entries),
        "total_entries": item_total,
        "truncated": item_total > len(entries),
    }


def parse_feed(data: bytes | str, base_url: str = "", *, limit: int = 50) -> dict[str, Any]:
    """Parse RSS 2.0, RSS 1.0/RDF, Atom or JSON Feed into a normalized dict."""
    limit = max(1, min(int(limit), 2_000))
    raw = _decode_bytes(data)
    if not raw.strip():
        raise FeedError("feed 内容为空")
    stripped = raw.lstrip(b"\xef\xbb\xbf \t\r\n")
    if stripped[:1] == b"{":
        try:
            data_obj = json.loads(stripped.decode("utf-8-sig", errors="replace"))
        except (json.JSONDecodeError, UnicodeError) as exc:
            raise FeedError(f"JSON feed 解析失败: {exc}") from exc
        if not isinstance(data_obj, dict) or not (
            "jsonfeed" in str(data_obj.get("version") or "").lower()
            or ("items" in data_obj and ("title" in data_obj or "home_page_url" in data_obj or "feed_url" in data_obj))
        ):
            raise FeedError("JSON 文档不是 JSON Feed")
        result = _parse_json_feed(data_obj, base_url, limit=limit)
    else:
        root = _parse_xml(raw)
        result = _parse_xml_feed(root, base_url, limit=limit)
    result["feed_url"] = base_url or None
    result["ok"] = True
    return result


def looks_like_feed(data: bytes | str, content_type: str = "") -> bool:
    ctype = (content_type or "").lower()
    if any(hint in ctype for hint in ("rss", "atom", "feed+json")):
        return True
    if isinstance(data, bytes):
        head = data[:4096].lstrip(b"\xef\xbb\xbf \t\r\n").lower()
        if head.startswith(b"<?xml"):
            end = head.find(b"?>", 5)
            if end != -1:
                head = head[end + 2:].lstrip()
        return head.startswith((b"<rss", b"<feed", b"<rdf:rdf", b"<rdf")) or (head.startswith(b"{") and b"jsonfeed" in head)
    head = data[:4096].lstrip("\ufeff \t\r\n").lower()
    if head.startswith("<?xml"):
        end = head.find("?>", 5)
        if end != -1:
            head = head[end + 2:].lstrip()
    return head.startswith(("<rss", "<feed", "<rdf:rdf", "<rdf")) or (head.startswith("{") and "jsonfeed" in head)


def discover_feed_links(html: str, base_url: str = "", *, allow_cross_origin: bool = False) -> list[dict[str, str]]:
    """Return feed links declared in HTML (RSS/Atom/JSON Feed; excludes web manifests)."""
    if not html:
        return []
    try:
        meta = expert.extract_html_metadata(html, base_url)
    except Exception:  # noqa: BLE001 - malformed HTML yields no discovered feeds
        return []
    base_origin = expert.origin_of(base_url) if base_url and urlsplit(base_url).netloc else ""
    found: list[dict[str, str]] = []
    seen: set[str] = set()
    for item in meta.get("feeds") or []:
        if not isinstance(item, dict):
            continue
        href = str(item.get("href") or "").strip()
        ltype = str(item.get("type") or "").strip().lower()
        title = str(item.get("title") or "").strip()
        if not href or href in seen:
            continue
        if "manifest" in ltype or title.lower() == "web manifest":
            continue
        if ltype and not any(hint in ltype for hint in FEED_TYPE_HINTS):
            continue
        if not ltype and not re.search(r"(feed|rss|atom|\.xml)(?:$|[?#])", href, re.IGNORECASE):
            continue
        if base_origin and not allow_cross_origin and expert.origin_of(href) != base_origin:
            continue
        seen.add(href)
        found.append({"url": href, "type": ltype, "title": title})
        if len(found) >= 20:
            break
    return found


def probe_feed_urls(base_url: str) -> list[str]:
    """Common feed paths on the page's origin, in probe order."""
    parts = urlsplit(base_url)
    if not parts.scheme or not parts.netloc:
        return []
    origin = f"{parts.scheme}://{parts.netloc}"
    return [origin + path for path in PROBE_PATHS]
