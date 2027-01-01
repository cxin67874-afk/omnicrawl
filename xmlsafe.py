#!/usr/bin/env python3
"""Hardened XML parsing for untrusted feeds/sitemaps (stdlib expat only).

Any DTD, entity declaration, notation, attribute-list or element declaration is
rejected at the parser-callback level, independent of document encoding or
comment/processing-instruction obfuscation. Depth, element count and input size
are bounded so hostile documents cannot exhaust memory/CPU.
"""

from __future__ import annotations

import time
import xml.etree.ElementTree as ET
from xml.parsers import expat

DEFAULT_MAX_DEPTH = 100
DEFAULT_MAX_ELEMENTS = 300_000
DEFAULT_MAX_ATTRS = 64
MAX_XML_BYTES = 20_000_000
DEFAULT_MAX_TEXT_NODE = 1_000_000
DEFAULT_MAX_TOTAL_CHARS = 8_000_000
DEFAULT_MAX_ATTR_VALUE = 65_536
DEFAULT_MAX_TOTAL_ATTR_CHARS = 1_000_000
DEFAULT_MAX_NS_DECLS = 50_000
DEFAULT_MAX_NS_URI = 4_096
DEFAULT_MAX_SECONDS = 10.0


class XMLSafetyError(ValueError):
    """Raised for unsafe or malformed XML."""


def _forbidden(kind: str):
    def _handler(*_args, **_kwargs):
        raise XMLSafetyError(f"XML 安全策略拒绝: 不允许包含 {kind}")
    return _handler


def _reject_encoding(raw: bytes) -> None:
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        raise XMLSafetyError("不支持 UTF-16 编码的 XML")
    if raw.startswith((b"\x00\x00\xfe\xff", b"\xff\xfe\x00\x00")):
        raise XMLSafetyError("不支持 UTF-32 编码的 XML")
    head = raw[:256].lstrip(b"\xef\xbb\xbf \t\r\n")
    if head.startswith((b"\x00\x00\x00<", b"<\x00\x00\x00")):
        raise XMLSafetyError("不支持无 BOM 的 UTF-32 XML")
    if head.startswith((b"<\x00", b"\x00<")):
        raise XMLSafetyError("不支持无 BOM 的 UTF-16 XML")
    if head.startswith(b"\x4c\x6f\xa7\x94"):
        raise XMLSafetyError("不支持 EBCDIC 编码的 XML")


def _local_name_with_braces(name: str) -> str:
    if "}" in name:
        uri, local = name.rsplit("}", 1)
        return "{" + uri + "}" + local
    return name


def parse_xml_safe(
    raw: bytes,
    *,
    max_depth: int = DEFAULT_MAX_DEPTH,
    max_elements: int = DEFAULT_MAX_ELEMENTS,
    max_attrs: int = DEFAULT_MAX_ATTRS,
    max_bytes: int = MAX_XML_BYTES,
    max_text_node: int = DEFAULT_MAX_TEXT_NODE,
    max_total_chars: int = DEFAULT_MAX_TOTAL_CHARS,
    max_attr_value: int = DEFAULT_MAX_ATTR_VALUE,
    max_total_attr_chars: int = DEFAULT_MAX_TOTAL_ATTR_CHARS,
    max_ns_decls: int = DEFAULT_MAX_NS_DECLS,
    max_ns_uri: int = DEFAULT_MAX_NS_URI,
    max_seconds: float | None = DEFAULT_MAX_SECONDS,
) -> ET.Element:
    if not isinstance(raw, (bytes, bytearray, memoryview)):
        raise XMLSafetyError("XML 输入必须是字节")
    data = bytes(raw)
    if not data.strip():
        raise XMLSafetyError("XML 内容为空")
    if len(data) > max_bytes:
        raise XMLSafetyError(f"XML 超过大小上限 {max_bytes} 字节")
    _reject_encoding(data)

    started = time.monotonic()

    def check_deadline() -> None:
        if max_seconds is not None and max_seconds > 0 and time.monotonic() - started > max_seconds:
            raise XMLSafetyError(f"XML 解析超过时间上限 {max_seconds:g}s")

    parser = expat.ParserCreate(namespace_separator="}")
    try:
        parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
        parser.UseForeignDTD(False)
    except Exception:  # noqa: BLE001, S110 - older expat builds may lack optional method
        pass

    for name in (
        "StartDoctypeDeclHandler", "EndDoctypeDeclHandler", "EntityDeclHandler",
        "UnparsedEntityDeclHandler", "ExternalEntityRefHandler", "NotationDeclHandler",
        "AttlistDeclHandler", "ElementDeclHandler",
    ):
        try:
            setattr(parser, name, _forbidden(name.replace("Handler", "")))
        except AttributeError:
            pass

    stack: list[dict[str, object]] = []
    root: ET.Element | None = None
    state: dict[str, int] = {"elements": 0, "chars": 0, "attr_chars": 0, "ns_decls": 0}
    pending_ns: list[tuple[str, str]] = []

    def start_ns(prefix: str | None, uri: str | None) -> None:
        check_deadline()
        prefix_text = prefix or ""
        uri_text = uri or ""
        if len(prefix_text) > 1024 or len(uri_text) > max_ns_uri:
            raise XMLSafetyError("XML 命名空间声明内容超过长度上限")
        state["ns_decls"] += 1
        if state["ns_decls"] > max_ns_decls:
            raise XMLSafetyError(f"XML 命名空间声明总数超过上限 {max_ns_decls}")
        state["attr_chars"] += len(prefix_text) + len(uri_text)
        if state["attr_chars"] > max_total_attr_chars:
            raise XMLSafetyError(f"XML 属性/命名空间内容总量超过上限 {max_total_attr_chars} 字符")
        pending_ns.append((prefix_text, uri_text))

    def start(name: str, attrs: dict[str, str]) -> None:
        nonlocal root
        check_deadline()
        ns_here = len(pending_ns)
        pending_ns.clear()
        if len(attrs) + ns_here > max_attrs:
            raise XMLSafetyError(f"XML 元素属性/命名空间声明超过上限 {max_attrs}")
        state["elements"] += 1
        if state["elements"] > max_elements:
            raise XMLSafetyError(f"XML 元素数量超过上限 {max_elements}")
        if len(stack) >= max_depth:
            raise XMLSafetyError(f"XML 嵌套深度超过上限 {max_depth}")
        clean_attrs: dict[str, str] = {}
        for key, value in attrs.items():
            if isinstance(value, str) and len(value) > max_attr_value:
                raise XMLSafetyError(f"XML 单个属性值超过上限 {max_attr_value} 字符")
            state["attr_chars"] += len(value or "")
            if state["attr_chars"] > max_total_attr_chars:
                raise XMLSafetyError(f"XML 属性/命名空间内容总量超过上限 {max_total_attr_chars} 字符")
            clean_attrs[_local_name_with_braces(key)] = value
        tag = _local_name_with_braces(name)
        element = ET.Element(tag, clean_attrs)
        if stack:
            parent = stack[-1]
            parent["tail_len"] = 0
            parent["el"].append(element)  # type: ignore[union-attr]
        else:
            if root is not None:
                raise XMLSafetyError("XML 存在多个根元素")
            root = element
        stack.append({"el": element, "text_len": 0, "tail_len": 0})

    def end(_name: str) -> None:
        check_deadline()
        if not stack:
            raise XMLSafetyError("XML 结构失衡")
        stack.pop()

    def chars(text: str) -> None:
        check_deadline()
        state["chars"] += len(text)
        if state["chars"] > max_total_chars:
            raise XMLSafetyError(f"XML 字符数据总量超过上限 {max_total_chars} 字符")
        if not stack:
            return
        top = stack[-1]
        current = top["el"]
        assert isinstance(current, ET.Element)
        if len(current):
            key = "tail_len"
            if int(top.get(key, 0)) + len(text) > max_text_node:
                raise XMLSafetyError(f"XML 单个文本节点超过上限 {max_text_node} 字符")
            top[key] = int(top.get(key, 0)) + len(text)
            last = current[-1]
            last.tail = (last.tail or "") + text
        else:
            key = "text_len"
            if int(top.get(key, 0)) + len(text) > max_text_node:
                raise XMLSafetyError(f"XML 单个文本节点超过上限 {max_text_node} 字符")
            top[key] = int(top.get(key, 0)) + len(text)
            current.text = (current.text or "") + text

    try:
        parser.StartNamespaceDeclHandler = start_ns
    except AttributeError:
        pass
    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.CharacterDataHandler = chars
    parser.buffer_text = True
    try:
        parser.Parse(data, True)
    except XMLSafetyError:
        raise
    except expat.ExpatError as exc:
        raise XMLSafetyError(f"XML 解析失败: {exc}") from exc
    except (ValueError, TypeError) as exc:
        raise XMLSafetyError(f"XML 解析失败: {exc}") from exc
    check_deadline()
    if root is None:
        raise XMLSafetyError("XML 缺少根元素")
    return root
