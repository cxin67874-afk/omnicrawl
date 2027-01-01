"""Tests for TOML configs, env-only auth headers, field extraction and CSV export."""

from __future__ import annotations

import csv
import json
import sys
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import config_export
import omnicrawl


def _article(title: str, *, author: str = "Alice", extra_html: str = "", links: tuple[str, ...] = ()) -> str:
    body = " ".join(
        f"这是一篇验证配置文件与安全请求头导出功能的测试文章，主题 {title}，包含充足正文以通过可用阈值。"
        for _ in range(5)
    )
    ld = json.dumps({"@context": "https://schema.org", "@type": "Article", "author": {"name": author}})
    nav = "".join(f'<a href="{href}">link</a>' for href in links)
    return (
        f'<!doctype html><html><head><title>{title}</title>'
        f'<meta name="description" content="desc-{title}">'
        f'<meta property="og:site_name" content="OmniTest">'
        f'<script type="application/ld+json">{ld}</script>'
        f'</head><body><article><h1>{title}</h1><p class="summary">sum-{title}</p>'
        f'<div id="badge">v1</div><p>{body}</p>{extra_html}</article><div>{nav}</div></body></html>'
    )


@contextmanager
def _serve(routes: dict[str, str]):
    lock = threading.Lock()
    seen_headers: list[tuple[str, dict[str, str]]] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            with lock:
                seen_headers.append((self.path, {k.lower(): v for k, v in self.headers.items()}))
            html = routes.get(self.path)
            if html is None:
                self.send_response(404)
                self.end_headers()
                return
            payload = html.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, format, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.seen_headers = seen_headers  # type: ignore[attr-defined]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host, port = server.server_address
        yield server, f"http://{host}:{port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_toml_config_rejects_plaintext_secrets_and_unknown_keys(tmp_path):
    secret_cfg = tmp_path / "secret.toml"
    secret_cfg.write_text('[crawl]\nurls = ["https://example.com/"]\ntoken = "abc"\n', encoding="utf-8")
    with pytest.raises(ValueError, match="明文凭据"):
        config_export.load_job_config(secret_cfg)

    headers_cfg = tmp_path / "headers.toml"
    headers_cfg.write_text('[crawl]\nurls = ["https://example.com/"]\nheaders = { Authorization = "x" }\n', encoding="utf-8")
    with pytest.raises(ValueError, match="明文凭据"):
        config_export.load_job_config(headers_cfg)

    unknown_cfg = tmp_path / "unknown.toml"
    unknown_cfg.write_text('[crawl]\nurls = ["https://example.com/"]\nbogus = 1\n', encoding="utf-8")
    with pytest.raises(ValueError, match="未知键"):
        config_export.load_job_config(unknown_cfg)


def test_env_headers_validation_and_crlf_blocking():
    with pytest.raises(ValueError, match="未设置"):
        config_export.resolve_env_headers(["X-Test=MISSING_VAR"], environ={})
    with pytest.raises(ValueError, match="控制字符"):
        config_export.resolve_env_headers(["X-Test=BAD_VAR"], environ={"BAD_VAR": "ok\r\nEvil: 1"})
    with pytest.raises(ValueError, match="非法"):
        config_export.resolve_env_headers(["Bad Header=OK"], environ={"OK": "1"})
    resolved = config_export.resolve_env_headers(
        ["X-Custom=MY_HDR"],
        bearer_env="MY_TOKEN",
        environ={"MY_HDR": "hello", "MY_TOKEN": "s3cr3t-tok"},
    )
    assert resolved == {"X-Custom": "hello", "Authorization": "Bearer s3cr3t-tok"}


def test_extract_fields_supports_all_prefixes():
    html = _article("测试页", author="Bob")
    meta = {
        "meta": {"description": "desc-测试页"},
        "open_graph": {"site_name": "OmniTest"},
        "json_ld": [{"@type": "Article", "author": {"name": "Bob"}}],
    }
    ssr = {"props": {"pageProps": {"article": {"category": "tech"}}}}
    rules = config_export.parse_field_specs([
        "desc=meta:description",
        "site=meta:og:site_name",
        "h1=tag:h1",
        "badge=id:badge",
        "summary=class:summary",
        "author=jsonld:author.name",
        "category=ssr:props.pageProps.article.category",
    ])
    fields = config_export.extract_fields(html, rules, meta=meta, ssr_data=ssr)
    assert fields == {
        "desc": "desc-测试页",
        "site": "OmniTest",
        "h1": "测试页",
        "badge": "v1",
        "summary": "sum-测试页",
        "author": "Bob",
        "category": "tech",
    }


def test_cli_toml_config_bearer_env_same_origin_only_and_csv_redaction(tmp_path, monkeypatch, capsys):
    secret = "SUPER_SECRET_TOKEN_987654"
    monkeypatch.setenv("OMNI_TEST_BEARER", secret)
    monkeypatch.setenv("OMNI_TEST_HDR", "hdr-value-secret")

    with _serve({"/ext": _article("站外页")}) as (ext_server, ext_base):
        routes = {
            "/": _article("首页", author="Zoe", links=("/p1", f"{ext_base}/ext")),
            "/p1": _article("内页", author="Zoe"),
        }
        with _serve(routes) as (seed_server, seed_base):
            out_dir = tmp_path / "cfg-out"
            brain_db = tmp_path / "brain" / "brain.sqlite3"
            cfg = tmp_path / "job.toml"
            cfg.write_text(
                "\n".join([
                    "[crawl]",
                    f'urls = ["{seed_base}/"]',
                    f'out = "{out_dir}"',
                    f'brain_db = "{brain_db}"',
                    "allow_private = true",
                    "allow_external = true",
                    "ignore_robots = true",
                    "no_cache = true",
                    "max_pages = 5",
                    "max_depth = 1",
                    'pace = "polite"',
                    "delay = 0.0",
                    "no_jitter = true",
                    "export_csv = true",
                    'bearer_env = "OMNI_TEST_BEARER"',
                    'header_env = ["X-Auth-Custom=OMNI_TEST_HDR"]',
                    "",
                    "[crawl.fields]",
                    'author = "jsonld:author.name"',
                    'badge = "id:badge"',
                ]),
                encoding="utf-8",
            )
            rc = omnicrawl.main(["crawl", "--config", str(cfg), "--pace", "balanced"])
            assert rc == 0
            stdout = capsys.readouterr().out

            # Seed origin received auth headers; external origin did NOT.
            assert seed_server.seen_headers
            for _path, hdrs in seed_server.seen_headers:
                assert hdrs.get("authorization") == f"Bearer {secret}"
                assert hdrs.get("x-auth-custom") == "hdr-value-secret"
            assert ext_server.seen_headers
            for _path, hdrs in ext_server.seen_headers:
                assert "authorization" not in hdrs
                assert "x-auth-custom" not in hdrs

            report = json.loads((out_dir / "report.json").read_text(encoding="utf-8"))
            assert report["config"]["pace"] == "balanced"
            assert report["config"]["extra_header_names"] == ["Authorization", "X-Auth-Custom"]
            csv_path = out_dir / "pages.csv"
            assert csv_path.exists()
            with csv_path.open("r", encoding="utf-8", newline="") as handle:
                rows = list(csv.DictReader(handle))
            assert len(rows) == 3
            assert any(row["field:author"] == "Zoe" and row["field:badge"] == "v1" for row in rows)

            # Secret values must never appear in stdout or any written output artifact.
            for text in (
                stdout,
                (out_dir / "report.json").read_text(encoding="utf-8"),
                (out_dir / "report.md").read_text(encoding="utf-8"),
                (out_dir / "pages.jsonl").read_text(encoding="utf-8"),
                csv_path.read_text(encoding="utf-8"),
            ):
                assert secret not in text
                assert "hdr-value-secret" not in text
