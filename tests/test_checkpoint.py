"""Tests for resumable SQLite WAL checkpoints and graceful shutdown."""

from __future__ import annotations

import json
import os
import stat
import sys
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import cache
import checkpoint
import omnicrawl
import spider


def _article(title: str, links: tuple[str, ...] = ()) -> str:
    body = " ".join(
        f"这是一篇关于可靠爬虫检查点恢复与优雅停机的测试文章，段落主题为 {title}，包含足够的中文正文内容用于通过提取阈值。"
        for _ in range(5)
    )
    nav = "".join(f'<a href="{href}">link {href}</a>' for href in links)
    return f"<!doctype html><html><head><title>{title}</title></head><body><article><h1>{title}</h1><p>{body}</p></article><div>{nav}</div></body></html>"


@contextmanager
def _serve(routes: dict[str, str], *, delay_s: float = 0.0):
    lock = threading.Lock()
    hits: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            with lock:
                hits.append(self.path)
            if delay_s > 0:
                time.sleep(delay_s)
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
    server.hits = hits  # type: ignore[attr-defined]
    server.lock = lock  # type: ignore[attr-defined]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host, port = server.server_address
        yield server, f"http://{host}:{port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_checkpoint_permissions_and_symlink_rejection(tmp_path):
    state_dir = tmp_path / "cp-dir"
    db_path = state_dir / "crawl.sqlite3"
    with checkpoint.CrawlCheckpoint(db_path) as store:
        store.save_snapshot(
            {"status": "running", "seeds": ["https://example.test/"]},
            [{"seq": 1, "url": "https://example.test/a", "depth": 1, "host": "example.test", "skeleton": "example.test:/a", "tier": 0}],
            [("example.test", "example.test:/")],
            {"https://example.test/", "https://example.test/a"},
            [{"index": 1, "url": "https://example.test/", "ok": True, "useful": True}],
        )
        loaded = store.load()
    assert loaded is not None
    assert loaded["meta"]["status"] == "running"
    assert len(loaded["frontier"]) == 1
    assert len(loaded["pages"]) == 1
    assert stat.S_IMODE(state_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE(db_path.stat().st_mode) == 0o600

    real_file = state_dir / "real.sqlite3"
    real_file.write_bytes(b"")
    os.chmod(real_file, 0o600)
    symlink_path = state_dir / "link.sqlite3"
    symlink_path.symlink_to(real_file)
    with pytest.raises(OSError, match="符号链接"):
        checkpoint.CrawlCheckpoint(symlink_path)


def test_stop_event_gracefully_interrupts_and_resume_completes_without_duplicate_hits(tmp_path):
    routes = {
        "/": _article("首页", ("/p1", "/p2", "/p3", "/p4")),
        "/p1": _article("第一页"),
        "/p2": _article("第二页"),
        "/p3": _article("第三页"),
        "/p4": _article("第四页"),
    }
    cp_path = tmp_path / "cp" / "job.sqlite3"
    brain_db = tmp_path / "brain" / "brain.sqlite3"
    out_dir = tmp_path / "out"
    disabled_cache = cache.HttpCache(tmp_path / "cache", enabled=False)
    stop_event = threading.Event()

    with _serve(routes, delay_s=0.05) as (server, base):
        def trigger_stop():
            for _ in range(100):
                with server.lock:
                    if len(server.hits) >= 1:
                        stop_event.set()
                        return
                time.sleep(0.01)

        stopper = threading.Thread(target=trigger_stop, daemon=True)
        stopper.start()

        first = spider.crawl(
            [base + "/"],
            outdir=out_dir,
            max_pages=10,
            max_depth=1,
            delay=0.0,
            respect_robots=False,
            allow_private=True,
            cache=disabled_cache,
            brain_db=brain_db,
            workers=1,
            max_per_host=1,
            jitter=False,
            checkpoint_path=cp_path,
            resume=False,
            stop_event=stop_event,
            logger=None,
        )
        stopper.join(timeout=2)
        assert first["interrupted"] is True
        assert first["checkpoint"] == str(cp_path)
        assert 1 <= first["stats"]["pages_fetched"] < 5
        assert first["stats"]["queue_remaining"] >= 1
        assert (out_dir / "pages.jsonl").exists()

        second = spider.crawl(
            [base + "/"],
            outdir=out_dir,
            max_pages=10,
            max_depth=1,
            delay=0.0,
            respect_robots=False,
            allow_private=True,
            cache=disabled_cache,
            brain_db=brain_db,
            workers=1,
            max_per_host=1,
            jitter=False,
            checkpoint_path=cp_path,
            resume=True,
            logger=None,
        )
        assert second["interrupted"] is False
        assert second["resumed"] is True
        assert second["stats"]["pages_fetched"] == 5
        assert second["stats"]["useful_pages"] == 5
        assert sorted(server.hits) == sorted(routes.keys())
        assert len(server.hits) == len(set(server.hits))


def test_cli_resume_requires_checkpoint_or_out(tmp_path, capsys):
    rc = omnicrawl.main(["crawl", "https://example.com/", "--resume"])
    assert rc == 2
    err = capsys.readouterr().err
    assert "--resume" in err


def test_cli_checkpoint_writes_valid_report_and_resumes(tmp_path):
    routes = {
        "/": _article("入口页", ("/a", "/b")),
        "/a": _article("子页A"),
        "/b": _article("子页B"),
    }
    out_dir = tmp_path / "cli-out"
    cp_path = out_dir / ".omnicrawl" / "checkpoint.sqlite3"
    brain_db = tmp_path / "brain" / "brain.sqlite3"
    with _serve(routes) as (server, base):
        rc = omnicrawl.main([
            "crawl", base + "/",
            "-o", str(out_dir),
            "--checkpoint", str(cp_path),
            "--brain-db", str(brain_db),
            "--allow-private",
            "--ignore-robots",
            "--no-cache",
            "--max-pages", "5",
            "--max-depth", "1",
            "--delay", "0",
            "--no-jitter",
        ])
        assert rc == 0
        report = json.loads((out_dir / "report.json").read_text(encoding="utf-8"))
        assert report["checkpoint"] == str(cp_path)
        assert report["stats"]["pages_fetched"] == 3
        hits_after_first = len(server.hits)

        rc2 = omnicrawl.main([
            "crawl", base + "/",
            "-o", str(out_dir),
            "--resume",
            "--brain-db", str(brain_db),
            "--allow-private",
            "--ignore-robots",
            "--no-cache",
            "--max-pages", "5",
            "--max-depth", "1",
            "--delay", "0",
            "--no-jitter",
        ])
        assert rc2 == 0
        assert len(server.hits) == hits_after_first
