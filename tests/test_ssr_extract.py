"""Tests for pure-stdlib public SSR JSON fallback extraction."""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import config_export
import readable


def test_next_data_empty_dom_shell_extracts_article():
    body = " ".join(
        "这是一段存在于公开 Next.js __NEXT_DATA__ 数据块里的完整正文，用于验证纯 HTTP 免浏览器结构化抽取。"
        for _ in range(5)
    )
    payload = {
        "props": {
            "pageProps": {
                "article": {
                    "title": "Next.js SSR 测试文章",
                    "author": {"name": "Lin"},
                    "description": "SSR 简介",
                    "content": body,
                }
            }
        }
    }
    html = (
        '<!doctype html><html><head><title>App</title></head><body>'
        '<div id="__next"></div>'
        f'<script id="__NEXT_DATA__" type="application/json">{json.dumps(payload, ensure_ascii=False)}</script>'
        "</body></html>"
    )
    info = readable.extract_readable(html, "https://example.test/post/1")
    assert info["content_tag"] == "ssr_json"
    assert info["ssr_kind"] == "next_data"
    assert info["ssr_fallback"] is True
    assert info["title"] == "Next.js SSR 测试文章"
    assert info["byline"] == "Lin"
    assert info["meaningful_chars"] >= 80
    assert "完整正文" in info["text"]

    ssr = readable.extract_ssr_data(html)
    assert ssr is not None
    fields = config_export.extract_fields(
        html,
        {"author": "ssr:props.pageProps.article.author.name"},
        ssr_data=ssr["data"],
    )
    assert fields == {"author": "Lin"}


def test_rich_dom_is_not_overwritten_by_ssr_json():
    dom_text = " ".join(
        "这是网页本身 DOM 已经包含的丰富正文内容，正常情况下应该优先使用 DOM Readability 提取结果。"
        for _ in range(6)
    )
    payload = {"props": {"pageProps": {"article": {"title": "SSR Title", "content": "X" * 200}}}}
    html = (
        f'<!doctype html><html><head><title>DOM Title</title></head><body>'
        f"<article><h1>DOM Title</h1><p>{dom_text}</p></article>"
        f'<script id="__NEXT_DATA__" type="application/json">{json.dumps(payload)}</script>'
        "</body></html>"
    )
    info = readable.extract_readable(html, "https://example.test/dom")
    assert info["content_tag"] != "ssr_json"
    assert not info.get("ssr_fallback")
    assert info["title"] == "DOM Title"
    assert "丰富正文" in info["text"]


def test_malformed_or_oversized_ssr_json_is_safely_ignored():
    broken = (
        '<html><body><div id="__next"></div>'
        '<script id="__NEXT_DATA__" type="application/json">{not valid json</script>'
        "</body></html>"
    )
    assert readable.extract_ssr_data(broken) is None
    info = readable.extract_readable(broken, "https://example.test/broken")
    assert info["meaningful_chars"] == 0

    huge = (
        '<html><body><div id="__next"></div>'
        f'<script id="__NEXT_DATA__" type="application/json">{json.dumps({"body": "a" * 5000})}</script>'
        "</body></html>"
    )
    assert readable.extract_ssr_data(huge, max_bytes=100) is None
