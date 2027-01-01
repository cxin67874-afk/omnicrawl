#!/usr/bin/env python3
"""Readability-style main-content extraction and Markdown rendering (stdlib only).

The extractor builds a small DOM from HTMLParser, scores block containers with a
Readability-inspired heuristic (text length, punctuation density, link density,
semantic tags and class/id hints), then renders the winning subtree as Markdown.
It is deliberately self-contained and defensive: hostile or broken markup never
raises out of ``extract_readable`` and output size is bounded.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urljoin, urlsplit

VOID_TAGS = {
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta",
    "param", "source", "track", "wbr",
}
SKIP_TAGS = {
    "script", "style", "noscript", "template", "svg", "canvas", "iframe", "object",
    "embed", "audio", "video", "map", "button", "select", "textarea", "option",
    "input", "link", "meta", "head",
}
INLINE_TAGS = {
    "a", "abbr", "b", "bdi", "bdo", "big", "br", "cite", "code", "data", "del",
    "dfn", "em", "font", "i", "img", "ins", "kbd", "mark", "q", "s", "samp",
    "small", "span", "strike", "strong", "sub", "sup", "time", "tt", "u", "var", "wbr",
}
HEADING_TAGS = {"h1", "h2", "h3", "h4", "h5", "h6"}
# "widget" is a layout word, not a content verdict: many sites wrap real prose in it.
WIDGET_CLASS_RE = re.compile(r"(?:^|[\s_-])widgets?(?:$|[\s_-])", re.IGNORECASE)
NEGATIVE_SKIP_TAGS = {"nav", "footer", "aside", "form", "dialog", "menu"}
P_TAGS = {"p", "pre", "td", "th", "blockquote", "li", "dd", "figcaption", "h2", "h3", "h4"}
MAX_DEPTH = 400
MAX_NODES = 200_000

POSITIVE_RE = re.compile(
    r"(?:\b|-)(article|content|main|post|entry|story|text|markdown|rich[_-]?media|detail|"
    r"blog|prose|readability|read|body)(?:\b|-|$)",
    re.IGNORECASE,
)
NEGATIVE_RE = re.compile(
    r"(?:\b|-)(comment|comments|footer|sidebar|side-bar|aside|nav|navbar|navigation|menu|"
    r"advert|advertisement|ads?|banner|promo|related|recommend|recommended|share|social|"
    r"breadcrumb|cookie|popup|modal|subscribe|newsletter|pagination|pager|widget|toolbar|"
    r"sponsor|login|signup|login-form|hidden|print-only|screen-reader|sr-only)(?:\b|-|$)",
    re.IGNORECASE,
)
HIDDEN_STYLE_RE = re.compile(r"display\s*:\s*none|visibility\s*:\s*hidden", re.IGNORECASE)
LAZY_ATTRS = ("data-src", "data-original", "data-lazy-src", "data-url", "data-actualsrc", "src")
CJK_RE = re.compile(r"[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\u3040-\u30ff\uac00-\ud7af]")
LATIN_WORD_RE = re.compile(r"[A-Za-z0-9]+(?:['\u2019-][A-Za-z0-9]+)*")
BADGE_RE = re.compile(r"^(首页|home|menu|导航|登录|注册|login|sign in|sign up)$", re.IGNORECASE)


@dataclass
class Node:
    tag: str
    attrs: dict[str, str] = field(default_factory=dict)
    parent: Node | None = None
    children: list[Node | str] = field(default_factory=list)
    metrics: dict[str, Any] | None = field(default=None, repr=False)

    def add(self, child: Node | str) -> None:
        if isinstance(child, Node):
            child.parent = self
        self.children.append(child)


class _TreeBuilder(HTMLParser):
    """Forgiving DOM builder with optional-tag auto-closing and depth/node caps."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.root = Node("root")
        self.stack: list[Node] = [self.root]
        self.node_count = 0
        self.closed_depth = 0

    def _current(self) -> Node:
        return self.stack[-1]

    def _auto_close(self, tag: str) -> None:
        current_tag = self._current().tag
        if (
            tag in {"address", "article", "aside", "blockquote", "details", "div", "dl", "fieldset",
                    "figcaption", "figure", "footer", "form", "h1", "h2", "h3", "h4", "h5", "h6",
                    "header", "hr", "main", "menu", "nav", "ol", "p", "pre", "section", "table", "ul"}
            and current_tag == "p"
        ):
            self.stack.pop()
        if tag == "li" and current_tag == "li" or tag in ("dt", "dd") and current_tag in ("dt", "dd") or tag == "tr" and current_tag == "tr" or tag in ("td", "th") and current_tag in ("td", "th") or tag == "option" and current_tag == "option":
            self.stack.pop()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        self._auto_close(tag)
        if len(self.stack) >= MAX_DEPTH or self.node_count >= MAX_NODES:
            return
        node = Node(tag, {key.lower(): (value or "") for key, value in attrs})
        self._current().add(node)
        self.node_count += 1
        if tag not in VOID_TAGS:
            self.stack.append(node)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        self._auto_close(tag)
        if len(self.stack) >= MAX_DEPTH or self.node_count >= MAX_NODES:
            return
        node = Node(tag, {key.lower(): (value or "") for key, value in attrs})
        self._current().add(node)
        self.node_count += 1

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag in VOID_TAGS:
            return
        for index in range(len(self.stack) - 1, 0, -1):
            if self.stack[index].tag == tag:
                del self.stack[index:]
                return

    def handle_data(self, data: str) -> None:
        if not data:
            return
        current = self._current()
        if current.children and isinstance(current.children[-1], str):
            current.children[-1] += data
        else:
            current.children.append(data)


def _attr_text(node: Node) -> str:
    return f"{node.attrs.get('class', '')} {node.attrs.get('id', '')}".strip()


def _class_tokens(node: Node) -> set[str]:
    value = _attr_text(node).lower()
    return {token for token in re.split(r"[^a-z0-9_-]+", value) if token}


def _is_hidden(node: Node) -> bool:
    attrs = node.attrs
    if "hidden" in attrs:
        return True
    if attrs.get("aria-hidden", "").lower() == "true":
        return True
    return bool(HIDDEN_STYLE_RE.search(attrs.get("style", "")))


def _iter_nodes(root: Node):
    stack: list[Node] = [root]
    while stack:
        node = stack.pop()
        yield node
        for child in reversed(node.children):
            if isinstance(child, Node):
                stack.append(child)


_NONWS_RE = re.compile(r"\s+")
_TEXT_METRIC_TAGS = P_TAGS | {"article", "main", "body", "root", "section", "div", "blockquote"}


def _raw_text(node: Node, *, skip: set[str] | frozenset[str] = frozenset()) -> str:
    if isinstance(node, str):
        return node
    if node.tag in SKIP_TAGS or node.tag in skip:
        return ""
    parts: list[str] = []
    for child in node.children:
        if isinstance(child, str):
            parts.append(child)
        elif child.tag == "br":
            parts.append(" ")
        else:
            parts.append(_raw_text(child, skip=skip))
    return "".join(parts)


def _node_metrics(node: Node) -> dict[str, Any]:
    """Memoized post-order subtree stats: non-space chars, link chars, density."""
    cached = node.metrics
    if cached is not None:
        return cached
    if node.tag in SKIP_TAGS:
        node.metrics = {"ws": 0, "link_ws": 0, "density": 0.0, "text": ""}
        return node.metrics
    ws = 0
    link_ws = 0
    collect = True
    parts: list[str] = []
    for child in node.children:
        if isinstance(child, str):
            piece = child
            ws += len(_NONWS_RE.sub("", piece))
            if collect:
                parts.append(piece)
        elif child.tag == "br":
            if collect:
                parts.append(" ")
        else:
            cm = _node_metrics(child)
            ws += cm["ws"]
            link_ws += cm["link_ws"]
            if collect and cm["text"]:
                parts.append(cm["text"])
    if node.tag == "a":
        link_ws = ws
    text = _norm_ws("".join(parts)) if collect and parts else ""
    metrics = {"ws": ws, "link_ws": link_ws, "density": min(1.0, link_ws / ws) if ws else 0.0, "text": text}
    node.metrics = metrics
    return metrics


def _norm_ws(text: str) -> str:
    return re.sub(r"\s+", " ", text or "").strip()


def _link_density(node: Node) -> float:
    return float(_node_metrics(node)["density"])


def _resolve(base: str, href: str) -> str | None:
    raw = (href or "").strip()
    if not raw:
        return None
    lowered = raw.lower()
    if lowered.startswith(("javascript:", "mailto:", "tel:", "data:", "blob:", "about:", "#")):
        return None
    try:
        resolved = urljoin(base, raw) if base else raw
        parts = urlsplit(resolved)
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https") or not parts.netloc:
        return None
    return resolved


def html_to_text(html: str, *, max_chars: int = 20_000) -> str:
    """Strip tags/scripts/styles from an HTML fragment and return normalized text."""
    if not html:
        return ""
    if "<" not in html and "&" not in html:
        return _norm_ws(html)[:max_chars]

    class _TextParser(HTMLParser):
        def __init__(self) -> None:
            super().__init__(convert_charrefs=True)
            self.parts: list[str] = []
            self.skip_depth = 0

        def handle_starttag(self, tag: str, attrs) -> None:
            tag = tag.lower()
            if tag in ("script", "style", "noscript", "template", "svg", "iframe"):
                self.skip_depth += 1
            elif tag in ("br", "p", "div", "li", "tr", "h1", "h2", "h3", "h4", "blockquote"):
                self.parts.append(" ")

        def handle_startendtag(self, tag: str, attrs) -> None:
            if tag.lower() in ("br", "hr", "img"):
                self.parts.append(" ")

        def handle_endtag(self, tag: str) -> None:
            tag = tag.lower()
            if tag in ("script", "style", "noscript", "template", "svg", "iframe") and self.skip_depth:
                self.skip_depth -= 1
            elif tag in ("p", "div", "li", "tr", "h1", "h2", "h3", "h4", "blockquote"):
                self.parts.append(" ")

        def handle_data(self, data: str) -> None:
            if not self.skip_depth:
                self.parts.append(data)

    parser = _TextParser()
    try:
        parser.feed(html)
        parser.close()
    except Exception:  # noqa: BLE001, S110 - forgiving HTML-to-text extraction
        pass
    return _norm_ws("".join(parser.parts))[:max_chars]


def _pick_candidate(root: Node) -> tuple[Node, float, dict[int, float]]:
    scores: dict[int, float] = {}
    by_id: dict[int, Node] = {}
    lookup_bonus: dict[int, float] = {}
    content_scores: dict[int, float] = {}
    grand_scores: dict[int, float] = {}
    all_nodes = list(_iter_nodes(root))
    for node in all_nodes:
        attr = _attr_text(node)
        bonus = 0.0
        if POSITIVE_RE.search(attr):
            bonus += 10.0
        if NEGATIVE_RE.search(attr):
            bonus -= 15.0
        if node.tag in ("article", "main"):
            bonus += 15.0
        elif node.tag in ("section", "div", "td", "blockquote"):
            bonus += 2.0
        lookup_bonus[id(node)] = bonus

    for node in all_nodes:
        if node.tag not in P_TAGS:
            continue
        metrics = _node_metrics(node)
        text = metrics["text"]
        length = len(text)
        if length < 12:
            continue
        commas = min(20, len(re.findall(r"[,，。；;！？!?、]", text)))
        punct_bonus = min(float(commas), 10.0) + min(3.0, 10.0 * commas / max(1, length))
        content_score = 1.0 + punct_bonus + min(length / 100.0, 3.0)
        parent = node.parent
        if parent is not None and parent.tag != "root":
            by_id[id(parent)] = parent
            content_scores[id(parent)] = content_scores.get(id(parent), 0.0) + content_score
            grand = parent.parent
            if grand is not None and grand.tag != "root":
                by_id[id(grand)] = grand
                grand_scores[id(grand)] = grand_scores.get(id(grand), 0.0) + content_score * 0.5

    for node_id, value in content_scores.items():
        scores[node_id] = scores.get(node_id, 0.0) + value + lookup_bonus.get(node_id, 0.0)
    for node_id, value in grand_scores.items():
        scores[node_id] = scores.get(node_id, 0.0) + value + lookup_bonus.get(node_id, 0.0)

    for node in all_nodes:
        if node.tag in ("article", "main"):
            length = int(_node_metrics(node)["ws"])
            if length >= 80:
                by_id[id(node)] = node
                scores[id(node)] = scores.get(id(node), 0.0) + 10.0 + min(length / 200.0, 10.0) + lookup_bonus.get(id(node), 0.0)

    candidates: list[tuple[float, int, Node]] = []
    for node_id, score in scores.items():
        node = by_id.get(node_id)
        if node is None:
            continue
        metrics = _node_metrics(node)
        length = int(metrics["ws"]) if metrics["ws"] >= 80 else len(metrics["text"])
        if length < 80:
            continue
        density = float(metrics["density"])
        if density > 0.5 and length < 500:
            continue
        attr = _attr_text(node)
        if NEGATIVE_RE.search(attr):
            score *= 0.3
        score = score * (1.0 - min(0.9, density)) + min(length / 1000.0, 10.0)
        candidates.append((score, length, node))
    if not candidates:
        for tag in ("article", "main", "body", "root"):
            for node in all_nodes:
                if node.tag == tag and (_node_metrics(node)["ws"] >= 20 or len(_node_metrics(node)["text"]) >= 20):
                    return node, 1.0, scores
        return root, 1.0, scores
    candidates.sort(key=lambda item: (item[0], item[1]), reverse=True)
    best_score, _, best = candidates[0]
    # Prefer an explicit <article>/<main> when it is nearly as strong as a wrapper div.
    if best.tag not in ("article", "main"):
        semantic = [item for item in candidates if item[2].tag in ("article", "main") and item[0] >= best_score * 0.65]
        if semantic:
            best_score, _, best = semantic[0]
    return best, best_score, scores


def _select_content(root: Node) -> Node:
    top, top_score, scores = _pick_candidate(root)
    top_len = int(_node_metrics(top)["ws"])
    parent = top.parent
    if parent is None or parent.tag == "root":
        return top
    top_classes = _class_tokens(top)
    selected: list[Node] = []
    for sibling in parent.children:
        if not isinstance(sibling, Node) or sibling is top:
            continue
        if sibling.tag in SKIP_TAGS or sibling.tag in NEGATIVE_SKIP_TAGS:
            continue
        attr = _attr_text(sibling)
        if NEGATIVE_RE.search(attr) or _is_hidden(sibling):
            continue
        if sibling.tag not in ("p", "div", "section", "article", "blockquote", "pre", "ul", "ol", "table", "figure"):
            continue
        sib_metrics = _node_metrics(sibling)
        sib_len = int(sib_metrics["ws"])
        if sib_len < max(60, int(top_len * 0.2)):
            continue
        if float(sib_metrics["density"]) > 0.2:
            continue
        sib_classes = _class_tokens(sibling)
        same_class = bool(top_classes and sib_classes and (top_classes & sib_classes))
        scored = scores.get(id(sibling), 0.0) >= max(5.0, top_score * 0.2)
        simple_p = sibling.tag == "p" and sib_len >= 80
        if same_class or scored or simple_p:
            selected.append(sibling)
    if not selected:
        return top
    wrapper = Node("div")
    order = {id(node): index for index, node in enumerate(_iter_nodes(parent))}
    for node in sorted(selected + [top], key=lambda n: order.get(id(n), 0)):
        wrapper.add(node)
    return wrapper


def _is_boilerplate(node: Node, *, is_root: bool = False) -> bool:
    if node.tag in SKIP_TAGS:
        return True
    if not is_root and node.tag in NEGATIVE_SKIP_TAGS:
        return True
    if not is_root and _is_hidden(node):
        return True
    attr = _attr_text(node)
    metrics = _node_metrics(node)
    length = int(metrics["ws"]) if metrics["ws"] else len(metrics["text"])
    density = float(metrics["density"])
    substantive_widget = (
        not is_root
        and bool(WIDGET_CLASS_RE.search(attr))
        and length >= 120
        and density <= 0.55
    )
    widget_heading = node.tag in HEADING_TAGS and not NEGATIVE_RE.search(WIDGET_CLASS_RE.sub(" ", attr))
    if not is_root and NEGATIVE_RE.search(attr) and not substantive_widget and not widget_heading:
        return True
    return bool(
        not is_root
        and node.tag in ("div", "section", "ul", "ol", "header")
        and length < 500
        and density > 0.55
    )

def _children_after_clean(node: Node) -> list[Node | str]:
    result: list[Node | str] = []
    for child in node.children:
        if isinstance(child, str) or not _is_boilerplate(child):
            result.append(child)
    return result


def _escape_link(text: str) -> str:
    return text.replace("[", "\\[").replace("]", "\\]")


def _md_url(url: str) -> str:
    return url.strip().replace(" ", "%20").replace("(", "%28").replace(")", "%29")


def _image_markdown(node: Node, base_url: str) -> str:
    attrs = node.attrs
    src = ""
    for key in LAZY_ATTRS:
        value = attrs.get(key, "").strip()
        if value:
            src = value
            break
    if not src or src.lower().startswith("data:"):
        return ""
    if attrs.get("width") in ("1", "0") and attrs.get("height") in ("1", "0"):
        return ""
    resolved = _resolve(base_url, src)
    if not resolved:
        return ""
    alt = _norm_ws(attrs.get("alt") or attrs.get("title") or "").replace("[", "(").replace("]", ")")
    return f"![{alt}]({_md_url(resolved)})"


def _render_inline(node: Node | str, base_url: str) -> str:
    if isinstance(node, str):
        return re.sub(r"\s+", " ", node)
    tag = node.tag
    if tag in SKIP_TAGS or _is_hidden(node):
        return ""
    if tag == "br":
        return "\n"
    if tag == "img":
        return _image_markdown(node, base_url)
    inner = "".join(_render_inline(child, base_url) for child in node.children)
    if tag == "a":
        href = _resolve(base_url, node.attrs.get("href", ""))
        text = inner.strip()
        if href and text:
            return f"[{_escape_link(text)}]({_md_url(href)})"
        return inner
    if tag in ("strong", "b"):
        stripped = inner.strip()
        return f"**{stripped}**" if stripped else inner
    if tag in ("em", "i"):
        stripped = inner.strip()
        return f"*{stripped}*" if stripped else inner
    if tag in ("del", "s", "strike"):
        stripped = inner.strip()
        return f"~~{stripped}~~" if stripped else inner
    if tag == "code":
        raw = _norm_ws(inner)
        if not raw:
            return ""
        longest = max((len(run) for run in re.findall(r"`+", raw)), default=0)
        fence = "`" * (longest + 1) if longest else "`"
        pad = " " if raw.startswith("`") or raw.endswith("`") else ""
        return f"{fence}{pad}{raw}{pad}{fence}"
    if tag in ("sub", "sup", "small", "span", "font", "u", "mark", "abbr", "cite", "q", "time"):
        return inner
    return inner


def _pre_text(node: Node) -> str:
    parts: list[str] = []
    for child in node.children:
        if isinstance(child, str):
            parts.append(child)
        elif child.tag == "br":
            parts.append("\n")
        elif child.tag in SKIP_TAGS:
            continue
        else:
            parts.append(_pre_text(child))
    return "".join(parts)


def _render_pre(node: Node) -> str:
    raw = _pre_text(node).replace("\r\n", "\n").replace("\r", "\n")
    raw = "\n".join(line.rstrip() for line in raw.splitlines()).strip("\n")
    if not raw.strip():
        return ""
    lang = ""
    classes = " ".join(child.attrs.get("class", "") for child in _iter_nodes(node) if child is not node)
    classes += " " + node.attrs.get("class", "")
    match = re.search(r"(?:language|lang|highlight)-([A-Za-z0-9_+-]+)", classes)
    if match:
        lang = match.group(1)
    longest = max((len(run) for run in re.findall(r"`+", raw)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}{lang}\n{raw}\n{fence}"


def _render_list(node: Node, base_url: str, *, ordered: bool, indent: int) -> str:
    lines: list[str] = []
    number = 0
    for child in _children_after_clean(node):
        if not isinstance(child, Node) or child.tag != "li":
            continue
        number += 1
        marker = f"{number}." if ordered else "-"
        content = _render_container(child, base_url, list_indent=indent + len(marker) + 1)
        content_lines = [line for line in content.splitlines() if line.strip()]
        if not content_lines:
            continue
        pad = " " * indent
        lines.append(f"{pad}{marker} {content_lines[0].strip()}")
        for line in content_lines[1:]:
            lines.append(" " * (indent + len(marker) + 1) + line.strip())
    return "\n".join(lines)


def _collect_rows(node: Node) -> list[Node]:
    rows: list[Node] = []
    for child in node.children:
        if not isinstance(child, Node):
            continue
        if child.tag == "tr":
            rows.append(child)
        elif child.tag in ("thead", "tbody", "tfoot"):
            rows.extend(_collect_rows(child))
    return rows


def _render_table(node: Node, base_url: str) -> str:
    rows = _collect_rows(node)
    if not rows:
        return _render_container(node, base_url)
    rendered: list[list[str]] = []
    for row in rows[:300]:
        cells: list[str] = []
        for cell in row.children:
            if not isinstance(cell, Node) or cell.tag not in ("td", "th"):
                continue
            text = _render_inline_children(cell, base_url).replace("|", "\\|")
            cells.append(_norm_ws(text))
        if cells:
            rendered.append(cells[:60])
    if not rendered:
        return _render_container(node, base_url)
    width = max(len(row) for row in rendered)
    rendered = [row + [""] * (width - len(row)) for row in rendered]
    lines = ["| " + " | ".join(rendered[0]) + " |", "| " + " | ".join(["---"] * width) + " |"]
    for row in rendered[1:]:
        lines.append("| " + " | ".join(row) + " |")
    return "\n".join(lines)


def _render_inline_children(node: Node, base_url: str) -> str:
    parts: list[str] = []
    for child in _children_after_clean(node):
        parts.append(_render_inline(child, base_url))
    return "".join(parts)


def _render_container(node: Node, base_url: str, *, list_indent: int = 0) -> str:
    blocks: list[str] = []
    buffer: list[Node | str] = []

    def flush() -> None:
        if not buffer:
            return
        parts = []
        for item in buffer:
            parts.append(_render_inline(item, base_url))
        text = "".join(parts)
        text = "\n".join(_norm_ws_line(line) for line in text.splitlines())
        text = text.strip()
        if text and not BADGE_RE.match(text):
            blocks.append(text)
        buffer.clear()

    for child in _children_after_clean(node):
        if isinstance(child, str) or child.tag in INLINE_TAGS:
            buffer.append(child)
        else:
            flush()
            rendered = _render_block(child, base_url, list_indent=list_indent)
            if rendered.strip():
                blocks.append(rendered.strip())
    flush()
    return "\n\n".join(blocks)


def _norm_ws_line(line: str) -> str:
    return re.sub(r"[ \t\u00a0]+", " ", line).strip()


def _render_block(node: Node, base_url: str, *, list_indent: int = 0, is_root: bool = False) -> str:
    if _is_boilerplate(node, is_root=is_root):
        return ""
    tag = node.tag
    if tag in HEADING_TAGS:
        text = _norm_ws(_render_inline_children(node, base_url))
        if not text:
            return ""
        level = int(tag[1])
        return f"{'#' * level} {text}"
    if tag == "p":
        return _render_container(node, base_url, list_indent=list_indent)
    if tag == "hr":
        return "---"
    if tag == "pre":
        return _render_pre(node)
    if tag in ("ul", "ol"):
        return _render_list(node, base_url, ordered=(tag == "ol"), indent=list_indent)
    if tag == "blockquote":
        inner = _render_container(node, base_url, list_indent=list_indent)
        if not inner.strip():
            return ""
        return "\n".join(">" if not line.strip() else f"> {line}" for line in inner.splitlines())
    if tag == "table":
        return _render_table(node, base_url)
    if tag == "img":
        return _image_markdown(node, base_url)
    if tag in ("dt", "summary"):
        text = _norm_ws(_render_inline_children(node, base_url))
        return f"**{text}**" if text else ""
    if tag in ("dd", "figcaption"):
        return _render_container(node, base_url, list_indent=list_indent)
    return _render_container(node, base_url, list_indent=list_indent)


def _clean_markdown(markdown: str, *, max_chars: int) -> str:
    text = markdown.replace("\r\n", "\n").replace("\r", "\n")
    lines: list[str] = []
    blank = 0
    fence_char = ""
    fence_len = 0
    for raw_line in text.splitlines():
        line = raw_line.rstrip()
        stripped = line.strip()
        fence_match = re.match(r"^(`{3,}|~{3,})", stripped)
        if not fence_char and fence_match:
            fence_char = fence_match.group(1)[0]
            fence_len = len(fence_match.group(1))
            lines.append(line)
            blank = 0
            continue
        if fence_char:
            if stripped and stripped[0] == fence_char and set(stripped) == {fence_char} and len(stripped) >= fence_len:
                fence_char = ""
                fence_len = 0
            lines.append(line)
            blank = 0
            continue
        if stripped and re.match(r"^\s*(?:[-*+]|\d+\.)\s|^ {2,}", line):
            line = line.rstrip()
        else:
            line = _norm_ws_line(line)
        if not stripped:
            blank += 1
            if blank > 1:
                continue
            lines.append("")
        else:
            blank = 0
            lines.append(line)
    result = "\n".join(lines).strip()
    if len(result) > max_chars:
        result = result[:max_chars].rstrip() + "\n\n…（内容过长，已截断）"
    return result


def _extract_title(root: Node) -> str | None:
    for node in _iter_nodes(root):
        if node.tag == "h1":
            text = _norm_ws(_raw_text(node))
            if text:
                return text[:500]
    for node in _iter_nodes(root):
        if (
            node.tag == "meta"
            and node.attrs.get("property", "").lower() == "og:title"
            and node.attrs.get("content")
        ):
            return _norm_ws(node.attrs["content"])[:500]
    for node in _iter_nodes(root):
        if node.tag == "title":
            text = _norm_ws(_raw_text(node))
            if text:
                return text[:500]
    return None


def _extract_byline(root: Node) -> str | None:
    for node in _iter_nodes(root):
        if node.tag != "meta":
            continue
        key = (node.attrs.get("name") or node.attrs.get("property") or "").lower()
        if key in ("author", "article:author", "parsely-author", "byl") and node.attrs.get("content"):
            value = _norm_ws(node.attrs["content"])
            if value and not value.lower().startswith("http"):
                return value[:200]
    for node in _iter_nodes(root):
        if node.tag in ("a", "span", "div", "p") and node.attrs.get("rel") == "author":
            text = _norm_ws(_raw_text(node))
            if 0 < len(text) <= 100:
                return text
    return None


def _meta_description(root: Node) -> str | None:
    for node in _iter_nodes(root):
        if node.tag == "meta":
            key = (node.attrs.get("name") or node.attrs.get("property") or "").lower()
            if key in ("description", "og:description") and node.attrs.get("content"):
                return _norm_ws(node.attrs["content"])[:500]
    return None


def _plain_from_markdown(markdown: str) -> str:
    def _strip_fence(match: re.Match[str]) -> str:
        return match.group(2)

    text = re.sub(r"(?ms)^(`{3,}|~{3,})[^\n]*\n(.*?)^\1[ \t]*$", _strip_fence, markdown)
    text = re.sub(r"!\[([^\]]*)\]\([^)]+\)", r"\1", text)
    text = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", text)
    text = re.sub(r"^[ \t]*(?:#{1,6}|>|[-*+]|\d+\.)\s*", "", text, flags=re.MULTILINE)
    text = text.replace("**", "").replace("__", "").replace("~~", "")
    text = re.sub(r"(?<!\*)\*([^*\n]+)\*(?!\*)", r"\1", text)
    text = re.sub(r"\|", " ", text)
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


def _reading_stats(text: str) -> dict[str, Any]:
    cjk = len(CJK_RE.findall(text))
    latin_words = len(LATIN_WORD_RE.findall(CJK_RE.sub(" ", text)))
    word_count = cjk + latin_words
    minutes = cjk / 300.0 + latin_words / 220.0
    return {
        "word_count": word_count,
        "cjk_chars": cjk,
        "latin_words": latin_words,
        "reading_minutes": round(max(0.1, minutes), 1) if word_count else 0.0,
        "meaningful_chars": len(re.findall(r"[^\W_]", text)),
    }


def looks_like_js_shell(html: str, meaningful_chars: int) -> bool:
    """Heuristic: very little visible text plus SPA mounting markers."""
    if meaningful_chars >= 200:
        return False
    lowered = (html or "").lower()
    markers = (
        "id=\"root\"", "id='root'", "id=\"app\"", "id='app'", "id=\"__next\"", "id='__next'",
        "__next_data__", "window.__initial_state__", "window.__nuxt__", "window.__apollo_state__",
        "ng-app", "ng-version", "data-reactroot", "enable javascript",
        "type=\"module\"", "type='module'",
    )
    return any(marker in lowered for marker in markers)


def compose_markdown(info: dict[str, Any]) -> str:
    """Return article Markdown with a title/byline header when the body lacks one."""
    markdown = str(info.get("markdown") or "").strip()
    if not markdown:
        return ""
    title = str(info.get("title") or "").strip()
    if title and not re.match(r"^#\s+", markdown):
        header = [f"# {title}"]
        byline = str(info.get("byline") or "").strip()
        if byline:
            header += ["", f"> 作者：{byline}"]
        return "\n".join(header) + "\n\n" + markdown
    return markdown


_SSR_MAX_BYTES = 2_000_000
_SSR_ID_MAP = {
    "__next_data__": "next_data",
    "__nuxt_data__": "nuxt_data",
}
_SSR_GENERIC_ID_RE = re.compile(r"(?:^|[_-])(?:state|data|hydration|apollo|initial)(?:$|[_-])", re.IGNORECASE)
_SSR_TITLE_KEYS = ("title", "headline", "name")
_SSR_BODY_KEYS = ("articleBody", "content", "body", "markdown", "text", "description", "excerpt")


class _SSRScriptParser(HTMLParser):
    """Collect public JSON hydration script payloads without executing JavaScript."""

    def __init__(self, max_bytes: int) -> None:
        super().__init__(convert_charrefs=True)
        self.max_bytes = max_bytes
        self.active_kind: str | None = None
        self.chunks: list[str] = []
        self.size = 0
        self.oversized = False
        self.candidates: list[tuple[str, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "script":
            return
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        script_id = attr_map.get("id", "").strip()
        script_type = attr_map.get("type", "").strip().lower()
        lower_id = script_id.lower()
        kind = _SSR_ID_MAP.get(lower_id)
        if kind is None and script_type == "application/json" and _SSR_GENERIC_ID_RE.search(script_id):
            kind = "hydration_json"
        if kind is not None and (not script_type or "json" in script_type):
            self.active_kind = kind
            self.chunks = []
            self.size = 0
            self.oversized = False

    def handle_data(self, data: str) -> None:
        if self.active_kind is None or self.oversized or not data:
            return
        self.size += len(data.encode("utf-8", errors="ignore"))
        if self.size > self.max_bytes:
            self.oversized = True
            self.chunks.clear()
            return
        self.chunks.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() != "script" or self.active_kind is None:
            return
        if not self.oversized and self.chunks:
            raw = "".join(self.chunks).strip()
            if raw:
                self.candidates.append((self.active_kind, raw))
        self.active_kind = None
        self.chunks = []
        self.size = 0
        self.oversized = False


def extract_ssr_data(html: str, *, max_bytes: int = _SSR_MAX_BYTES) -> dict[str, Any] | None:
    """Safely extract public SSR JSON (Next.js/Nuxt/hydration) via stdlib JSON only."""
    if not html or "<script" not in html.lower():
        return None
    parser = _SSRScriptParser(max_bytes=max(1, int(max_bytes)))
    try:
        parser.feed(html)
        parser.close()
    except Exception:  # noqa: BLE001 - hostile markup must not break extraction
        return None
    for kind, raw in parser.candidates:
        if len(raw.encode("utf-8", errors="ignore")) > max_bytes:
            continue
        try:
            payload = json.loads(raw)
        except (json.JSONDecodeError, ValueError):
            continue
        if isinstance(payload, (dict, list)):
            return {"kind": kind, "data": payload}
    return None


def _synthesize_ssr_article(ssr_payload: Any, *, max_depth: int = 8) -> dict[str, Any] | None:
    """Walk public SSR JSON to find the best article-like dict with body text."""
    best_score = 0
    best_title: str | None = None
    best_body: str = ""
    best_byline: str | None = None
    best_desc: str | None = None

    def _clean_text(val: Any) -> str:
        if not isinstance(val, str):
            return ""
        stripped = val.strip()
        if not stripped:
            return ""
        if "<" in stripped and ">" in stripped:
            return html_to_text(stripped, max_chars=200_000)
        return _norm_ws(stripped)

    def _walk(node: Any, depth: int) -> None:
        nonlocal best_score, best_title, best_body, best_byline, best_desc
        if depth > max_depth:
            return
        if isinstance(node, list):
            for item in node[:50]:
                _walk(item, depth + 1)
            return
        if not isinstance(node, dict):
            return
        title_cand: str | None = None
        for key in _SSR_TITLE_KEYS:
            val = node.get(key)
            if isinstance(val, str) and val.strip():
                title_cand = _norm_ws(val)[:500]
                break
        body_parts: list[str] = []
        for key in _SSR_BODY_KEYS:
            text_val = _clean_text(node.get(key))
            if text_val:
                if key in ("description", "excerpt") and best_desc is None and len(text_val) <= 500:
                    best_desc = text_val
                if text_val not in body_parts:
                    body_parts.append(text_val)
        if body_parts:
            combined = "\n\n".join(body_parts)
            meaningful = len(re.findall(r"[^\W_]", combined))
            score = meaningful + (120 if title_cand else 0)
            if meaningful >= 80 and score > best_score:
                best_score = score
                best_body = combined
                best_title = title_cand
                raw_author = node.get("author")
                if isinstance(raw_author, str) and raw_author.strip():
                    best_byline = _norm_ws(raw_author)[:200]
                elif isinstance(raw_author, dict) and isinstance(raw_author.get("name"), str):
                    best_byline = _norm_ws(raw_author["name"])[:200]
        for child in node.values():
            if isinstance(child, (dict, list)):
                _walk(child, depth + 1)

    _walk(ssr_payload, 0)
    if not best_body:
        return None
    return {
        "title": best_title,
        "byline": best_byline,
        "description": best_desc,
        "text": best_body,
        "markdown": best_body,
    }


def extract_readable(html: str, base_url: str = "", *, max_chars: int = 1_500_000) -> dict[str, Any]:
    """Extract the main article as clean Markdown plus reading statistics."""
    empty = {
        "title": None, "byline": None, "excerpt": None, "description": None,
        "markdown": "", "text": "", "word_count": 0, "cjk_chars": 0, "latin_words": 0,
        "reading_minutes": 0.0, "meaningful_chars": 0, "text_chars": 0,
        "link_density": 0.0, "content_tag": None, "truncated": False,
    }
    if not html or not html.strip():
        return empty
    builder = _TreeBuilder()
    try:
        builder.feed(html)
        builder.close()
    except Exception:  # noqa: BLE001 - hostile markup falls back to plain text
        fallback = html_to_text(html, max_chars=200_000)
        stats = _reading_stats(fallback)
        return {**empty, "text": fallback, "markdown": fallback, "excerpt": fallback[:240] or None,
                "text_chars": len(fallback), **stats}
    root = builder.root
    title = _extract_title(root)
    byline = _extract_byline(root)
    description = _meta_description(root)
    try:
        content = _select_content(root)
        markdown = _clean_markdown(_render_block(content, base_url, is_root=True), max_chars=max_chars)
        truncated = len(markdown) >= max_chars
        text = _plain_from_markdown(markdown)
        content_tag = content.tag
        density = round(_link_density(content), 3)
    except Exception:  # noqa: BLE001 - content scoring failure falls back cleanly
        markdown = ""
        text = ""
        content_tag = None
        density = 0.0
        truncated = False
    if not _reading_stats(text)["word_count"]:
        # Last-resort fallback: body/root plain text, preserving some structure.
        for node in _iter_nodes(root):
            if node.tag == "body":
                fallback_md = _clean_markdown(_render_block(node, base_url), max_chars=max_chars)
                if fallback_md:
                    markdown = fallback_md
                    text = _plain_from_markdown(markdown)
                    content_tag = "body"
                    density = round(_link_density(node), 3)
                break
    stats = _reading_stats(text)
    ssr_kind: str | None = None
    ssr_fallback = False
    if stats["meaningful_chars"] < 80:
        ssr_found = extract_ssr_data(html)
        if ssr_found is not None:
            ssr_article = _synthesize_ssr_article(ssr_found["data"])
            if ssr_article is not None:
                ssr_text = ssr_article["text"][:max_chars]
                ssr_stats = _reading_stats(ssr_text)
                if ssr_stats["meaningful_chars"] >= 80:
                    text = ssr_text
                    markdown = ssr_article["markdown"][:max_chars]
                    title = ssr_article["title"] or title
                    byline = ssr_article["byline"] or byline
                    description = ssr_article["description"] or description
                    content_tag = "ssr_json"
                    density = 0.0
                    truncated = len(ssr_article["text"]) > max_chars
                    stats = ssr_stats
                    ssr_kind = str(ssr_found["kind"])
                    ssr_fallback = True
    excerpt = _norm_ws(text)[:240] or None
    result = {
        "title": title,
        "byline": byline,
        "excerpt": excerpt,
        "description": description,
        "markdown": markdown,
        "text": text,
        "text_chars": len(text),
        "link_density": density,
        "content_tag": content_tag,
        "truncated": truncated,
        **stats,
    }
    if ssr_fallback:
        result["ssr_kind"] = ssr_kind
        result["ssr_fallback"] = True
    return result
