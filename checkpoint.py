#!/usr/bin/env python3
"""Durable SQLite WAL crawl checkpoint for resumable crawls (stdlib only).

Stores frontier queue, seen URLs, template memory and completed page records in
one atomic SQLite snapshot so an interrupted crawl can resume without re-fetching
already completed pages.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Self

import brain as brain_mod

CHECKPOINT_VERSION = 1


class CrawlCheckpoint:
    """Hardened single-file SQLite WAL checkpoint store (`0o700` dir / `0o600` file)."""

    def __init__(self, path: str | os.PathLike[str], *, timeout_s: float = 10.0) -> None:
        raw = os.fspath(path)
        self.path = Path(os.path.abspath(os.path.expanduser(raw)))
        self._lock = threading.RLock()
        self._closed = False
        brain_mod._ensure_private_directory(self.path.parent, harden_existing=False)
        brain_mod._protect_state_file(self.path)
        self._connection = sqlite3.connect(
            os.fspath(self.path),
            timeout=timeout_s,
            check_same_thread=False,
            isolation_level=None,
        )
        self._connection.row_factory = sqlite3.Row
        try:
            self._initialize()
            brain_mod._protect_sidecars(self.path)
        except BaseException:
            self._connection.close()
            self._closed = True
            raise

    @property
    def closed(self) -> bool:
        return self._closed

    def _initialize(self) -> None:
        with self._lock:
            conn = self._connection
            conn.execute("PRAGMA busy_timeout=10000")
            conn.execute("PRAGMA trusted_schema=OFF")
            mode = conn.execute("PRAGMA journal_mode=WAL").fetchone()[0]
            if str(mode).lower() != "wal":
                raise RuntimeError(f"无法启用检查点 SQLite WAL 模式: {mode}")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS meta (
                    key TEXT PRIMARY KEY,
                    value_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS frontier (
                    seq INTEGER NOT NULL,
                    url TEXT PRIMARY KEY,
                    depth INTEGER NOT NULL,
                    host TEXT NOT NULL,
                    skeleton TEXT NOT NULL,
                    tier INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS seen (
                    url TEXT PRIMARY KEY
                );
                CREATE TABLE IF NOT EXISTS known_templates (
                    host TEXT NOT NULL,
                    skeleton TEXT NOT NULL,
                    PRIMARY KEY (host, skeleton)
                );
                CREATE TABLE IF NOT EXISTS pages (
                    page_index INTEGER PRIMARY KEY,
                    record_json TEXT NOT NULL
                );
                """
            )

    def has_snapshot(self) -> bool:
        with self._lock:
            row = self._connection.execute(
                "SELECT 1 FROM meta WHERE key = 'version' LIMIT 1"
            ).fetchone()
            return row is not None

    def save_snapshot(
        self,
        meta: dict[str, Any],
        frontier_tasks: list[dict[str, Any]],
        known_templates: list[tuple[str, str]],
        seen_urls: set[str] | list[str],
        pages: list[dict[str, Any]],
    ) -> None:
        """Atomically persist the full crawl checkpoint in a single transaction."""
        payload_meta = {
            **meta,
            "version": CHECKPOINT_VERSION,
            "updated_ts": time.time(),
        }
        with self._lock:
            if self._closed:
                raise RuntimeError("CrawlCheckpoint 已关闭")
            conn = self._connection
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute("DELETE FROM meta")
                conn.execute("DELETE FROM frontier")
                conn.execute("DELETE FROM seen")
                conn.execute("DELETE FROM known_templates")
                conn.execute("DELETE FROM pages")

                conn.executemany(
                    "INSERT INTO meta (key, value_json) VALUES (?, ?)",
                    [(str(k), json.dumps(v, ensure_ascii=False)) for k, v in payload_meta.items()],
                )
                if frontier_tasks:
                    conn.executemany(
                        "INSERT OR REPLACE INTO frontier (seq, url, depth, host, skeleton, tier) VALUES (?, ?, ?, ?, ?, ?)",
                        [
                            (
                                int(task.get("seq", 0)),
                                str(task["url"]),
                                int(task.get("depth", 0)),
                                str(task["host"]),
                                str(task.get("skeleton", "")),
                                int(task.get("tier", 0)),
                            )
                            for task in frontier_tasks
                        ],
                    )
                if seen_urls:
                    conn.executemany(
                        "INSERT OR IGNORE INTO seen (url) VALUES (?)",
                        [(str(u),) for u in seen_urls],
                    )
                if known_templates:
                    conn.executemany(
                        "INSERT OR IGNORE INTO known_templates (host, skeleton) VALUES (?, ?)",
                        [(str(h), str(s)) for h, s in known_templates],
                    )
                if pages:
                    conn.executemany(
                        "INSERT OR REPLACE INTO pages (page_index, record_json) VALUES (?, ?)",
                        [
                            (int(page.get("index") or 0), json.dumps(page, ensure_ascii=False))
                            for page in pages
                        ],
                    )
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            brain_mod._protect_sidecars(self.path)

    def load(self) -> dict[str, Any] | None:
        """Load saved crawl checkpoint, or return None if empty."""
        with self._lock:
            if self._closed:
                raise RuntimeError("CrawlCheckpoint 已关闭")
            conn = self._connection
            meta_rows = conn.execute("SELECT key, value_json FROM meta").fetchall()
            if not meta_rows:
                return None
            meta = {str(row["key"]): json.loads(row["value_json"]) for row in meta_rows}
            frontier_rows = conn.execute(
                "SELECT seq, url, depth, host, skeleton, tier FROM frontier ORDER BY seq ASC"
            ).fetchall()
            frontier_tasks = [
                {
                    "seq": int(row["seq"]),
                    "url": str(row["url"]),
                    "depth": int(row["depth"]),
                    "host": str(row["host"]),
                    "skeleton": str(row["skeleton"]),
                    "tier": int(row["tier"]),
                }
                for row in frontier_rows
            ]
            seen_urls = {str(row["url"]) for row in conn.execute("SELECT url FROM seen").fetchall()}
            known_templates = [
                (str(row["host"]), str(row["skeleton"]))
                for row in conn.execute("SELECT host, skeleton FROM known_templates").fetchall()
            ]
            page_rows = conn.execute(
                "SELECT record_json FROM pages ORDER BY page_index ASC"
            ).fetchall()
            pages = [json.loads(row["record_json"]) for row in page_rows]
            return {
                "meta": meta,
                "frontier": frontier_tasks,
                "seen": seen_urls,
                "known_templates": known_templates,
                "pages": pages,
            }

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                try:
                    self._connection.close()
                finally:
                    self._closed = True

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
