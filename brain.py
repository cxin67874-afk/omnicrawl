#!/usr/bin/env python3
"""Site-aware adaptive pacing, safety circuit breaker and persistent memory.

The brain is deliberately pure standard library. Every site has a SQLite WAL
profile; an in-process state machine decides pacing and circuit-breaking from
HTTP outcomes, page-health assessments, latency gradients and memory pressure.
"""

from __future__ import annotations

import contextlib
import json
import math
import os
import random
import sqlite3
import stat
import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import asdict, dataclass, fields
from datetime import UTC
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any, Self
from urllib.parse import urlsplit

import perf
from signals import (
    CONTENT_DROP,
    GOOD,
    HEALTH_STATES,
    LATENCY_CAUTION_GRADIENT,
    LOGIN_WALL,
    SOFT_BLOCK,
    LatencyTracker,
    PageAssessment,
    url_skeleton,
)

HEALTHY = "HEALTHY"
CAUTIOUS = "CAUTIOUS"
OPEN = "OPEN"
HALF_OPEN = "HALF_OPEN"
STOPPED_FOR_SAFETY = "STOPPED_FOR_SAFETY"
BRAIN_STATES = (HEALTHY, CAUTIOUS, OPEN, HALF_OPEN, STOPPED_FOR_SAFETY)
_ANOMALY_HEALTH = frozenset({SOFT_BLOCK, LOGIN_WALL})
_DEGRADED_HEALTH = frozenset({SOFT_BLOCK, LOGIN_WALL, CONTENT_DROP})
DEFAULT_STATE_DIR = Path("~/.local/state/omnicrawl")
DEFAULT_DB_NAME = "brain.sqlite3"
DEFAULT_SOFT_MEMORY_BYTES = 512 * 1024 * 1024
SCHEMA_VERSION = 1


def default_db_path() -> Path:
    override = os.environ.get("OMNICRAWL_STATE_DIR")
    base = Path(override).expanduser() if override else DEFAULT_STATE_DIR.expanduser()
    return (base / DEFAULT_DB_NAME).expanduser()


def normalize_host(host: str) -> str:
    """Normalize a host key; URLs are reduced to hostname[:nondefault-port]."""
    raw = str(host or "").strip().lower()
    if not raw:
        raise ValueError("host 不能为空")
    if "://" in raw:
        return host_key_from_url(raw)
    raw = raw.rstrip(".")
    if not raw:
        raise ValueError("host 不能为空")
    return raw


def host_key_from_url(url: str) -> str:
    """Return the SiteBrain host key for an HTTP(S) URL."""
    parts = urlsplit(str(url))
    hostname = (parts.hostname or "").lower().rstrip(".")
    if not hostname:
        raise ValueError("URL 缺少主机名")
    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError("URL 端口无效") from exc
    default_port = 443 if parts.scheme.lower() == "https" else 80
    if ":" in hostname:
        hostname = f"[{hostname}]"
    if port is not None and port != default_port:
        return f"{hostname}:{port}"
    return hostname


def _r6(value: float) -> float:
    return round(float(value), 6)


@dataclass
class HostProfile:
    host: str
    safe_delay_s: float = 0.0
    slow_rtt_s: float = 0.0
    rtt_m2: float = 0.0
    rtt_count: int = 0
    state: str = HEALTHY
    cooldown_until_ts: float = 0.0
    consecutive_opens: int = 0
    etag_supported: bool = False
    soft_blocks: int = 0
    http_429s: int = 0
    http_403s: int = 0
    updated_ts: float = 0.0
    fast_rtt_s: float = 0.0
    rtt_mean_s: float = 0.0
    floor_delay_s: float = 0.0
    next_allowed_ts: float = 0.0
    healthy_streak: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class PathProfile:
    host: str
    skeleton: str
    requests: int = 0
    useful_pages: int = 0
    near_dupes: int = 0
    avg_chars: float = 0.0
    js_render_attempts: int = 0
    js_render_hits: int = 0
    js_render_hit_rate: float = 0.0
    prune_flag: bool = False
    low_value_streak: int = 0
    updated_ts: float = 0.0
    pruned_now: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class HostObservation:
    status: int | None = None
    elapsed_s: float | None = None
    assessment: PageAssessment | dict[str, Any] | str | None = None
    retry_after_s: float | str | None = None
    network_error: str | None = None
    etag_supported: bool | None = None
    rss_bytes: int | None = None
    base_delay_s: float | None = None
    robots_delay_s: float | None = None


@dataclass(frozen=True)
class ObservationResult:
    host: str
    action: str
    previous_state: str
    state: str
    reason: str
    safe_delay_s: float
    cooldown_until_ts: float
    next_allowed_ts: float
    scheduled_interval_s: float
    ignored: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class PacingDecision:
    host: str
    state: str
    allowed: bool
    wait_s: float | None
    delay_s: float
    safe_delay_s: float
    cooldown_remaining_s: float
    is_probe: bool
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


_HOST_COLUMNS = (
    "host, safe_delay_s, slow_rtt_s, rtt_m2, rtt_count, state, cooldown_until_ts, "
    "consecutive_opens, etag_supported, soft_blocks, http_429s, http_403s, updated_ts, "
    "fast_rtt_s, rtt_mean_s, floor_delay_s, next_allowed_ts, healthy_streak"
)
_PATH_COLUMNS = (
    "host, skeleton, requests, useful_pages, near_dupes, avg_chars, js_render_attempts, "
    "js_render_hits, js_render_hit_rate, prune_flag, low_value_streak, updated_ts"
)


def _host_from_row(row: sqlite3.Row) -> HostProfile:
    values = {item.name: row[item.name] for item in fields(HostProfile)}
    values["etag_supported"] = bool(values["etag_supported"])
    return HostProfile(**values)


def _path_from_row(row: sqlite3.Row) -> PathProfile:
    names = [item.name for item in fields(PathProfile) if item.name != "pruned_now"]
    values = {name: row[name] for name in names}
    values["prune_flag"] = bool(values["prune_flag"])
    return PathProfile(**values)


def _ensure_private_directory(directory: Path, *, harden_existing: bool) -> None:
    absolute = Path(os.path.abspath(os.fspath(directory)))
    if absolute == Path(absolute.anchor):
        raise OSError("状态目录不能是文件系统根目录")
    missing: list[Path] = []
    cursor = absolute
    while not cursor.exists() and not cursor.is_symlink():
        missing.append(cursor)
        parent = cursor.parent
        if parent == cursor:
            break
        cursor = parent
    created = bool(missing)
    for item in reversed(missing):
        try:
            item.mkdir(mode=0o700)
            os.chmod(item, 0o700)
        except FileExistsError:
            created = False
    info = os.lstat(absolute)
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise OSError(f"状态目录必须是真实目录（拒绝符号链接）: {absolute}")
    if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
        raise OSError(f"状态目录所有者不是当前用户: {absolute}")
    mode = stat.S_IMODE(info.st_mode)
    if mode != 0o700:
        if harden_existing or created:
            os.chmod(absolute, 0o700)
        else:
            raise OSError(f"状态目录权限必须为 700（当前 {oct(mode)}），请先执行 chmod 700: {absolute}")


def _protect_state_file(path: Path) -> None:
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags, 0o600)
    except OSError as exc:
        raise OSError(f"无法安全打开状态库（拒绝符号链接或异常文件）: {path}") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise OSError(f"状态库不是普通文件: {path}")
        if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
            raise OSError(f"状态库所有者不是当前用户: {path}")
        os.fchmod(fd, 0o600)
    finally:
        os.close(fd)


def _protect_sidecars(path: Path) -> None:
    for suffix in ("", "-wal", "-shm", "-journal"):
        candidate = Path(f"{os.fspath(path)}{suffix}")
        try:
            info = os.lstat(candidate)
        except FileNotFoundError:
            continue
        if stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode) and info.st_uid == os.geteuid():
            os.chmod(candidate, 0o600)


class SiteBrainStore:
    """Hardened SQLite WAL store; defaults to ~/.local/state/omnicrawl."""

    def __init__(self, path: str | os.PathLike[str] | None = None, *, timeout_s: float = 10.0) -> None:
        self._lock = threading.RLock()
        self._closed = False
        if path is None:
            db_path = default_db_path()
        else:
            raw = os.fspath(path)
            if raw == ":memory:":
                db_path = Path(raw)
            else:
                candidate = Path(os.path.abspath(os.path.expanduser(raw)))
                if candidate.is_dir():
                    candidate = candidate / DEFAULT_DB_NAME
                db_path = candidate
        self.path = db_path
        self._memory = os.fspath(db_path) == ":memory:"
        if not self._memory:
            _ensure_private_directory(db_path.parent, harden_existing=path is None)
            _protect_state_file(db_path)
        self._connection = sqlite3.connect(os.fspath(db_path), timeout=timeout_s, check_same_thread=False, isolation_level=None)
        self._connection.row_factory = sqlite3.Row
        try:
            self._initialize()
        except BaseException:
            self._connection.close()
            self._closed = True
            raise

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def connection(self) -> sqlite3.Connection:
        if self._closed:
            raise RuntimeError("SiteBrainStore 已关闭")
        return self._connection

    def _execute(self, sql: str, params: tuple[Any, ...] = ()) -> sqlite3.Cursor:
        with self._lock:
            return self.connection.execute(sql, params)

    def _initialize(self) -> None:
        with self._lock:
            conn = self.connection
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute("PRAGMA busy_timeout=10000")
            conn.execute("PRAGMA trusted_schema=OFF")
            if not self._memory:
                mode = conn.execute("PRAGMA journal_mode=WAL").fetchone()[0]
                if str(mode).lower() != "wal":
                    raise RuntimeError(f"无法启用 SQLite WAL 模式: {mode}")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS host_profiles (
                    host TEXT PRIMARY KEY,
                    safe_delay_s REAL NOT NULL DEFAULT 0,
                    slow_rtt_s REAL NOT NULL DEFAULT 0,
                    rtt_m2 REAL NOT NULL DEFAULT 0,
                    rtt_count INTEGER NOT NULL DEFAULT 0,
                    state TEXT NOT NULL DEFAULT 'HEALTHY',
                    cooldown_until_ts REAL NOT NULL DEFAULT 0,
                    consecutive_opens INTEGER NOT NULL DEFAULT 0,
                    etag_supported INTEGER NOT NULL DEFAULT 0,
                    soft_blocks INTEGER NOT NULL DEFAULT 0,
                    http_429s INTEGER NOT NULL DEFAULT 0,
                    http_403s INTEGER NOT NULL DEFAULT 0,
                    updated_ts REAL NOT NULL DEFAULT 0,
                    fast_rtt_s REAL NOT NULL DEFAULT 0,
                    rtt_mean_s REAL NOT NULL DEFAULT 0,
                    floor_delay_s REAL NOT NULL DEFAULT 0,
                    next_allowed_ts REAL NOT NULL DEFAULT 0,
                    healthy_streak INTEGER NOT NULL DEFAULT 0
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS path_profiles (
                    host TEXT NOT NULL,
                    skeleton TEXT NOT NULL,
                    requests INTEGER NOT NULL DEFAULT 0,
                    useful_pages INTEGER NOT NULL DEFAULT 0,
                    near_dupes INTEGER NOT NULL DEFAULT 0,
                    avg_chars REAL NOT NULL DEFAULT 0,
                    js_render_attempts INTEGER NOT NULL DEFAULT 0,
                    js_render_hits INTEGER NOT NULL DEFAULT 0,
                    js_render_hit_rate REAL NOT NULL DEFAULT 0,
                    prune_flag INTEGER NOT NULL DEFAULT 0,
                    low_value_streak INTEGER NOT NULL DEFAULT 0,
                    updated_ts REAL NOT NULL DEFAULT 0,
                    PRIMARY KEY (host, skeleton),
                    FOREIGN KEY (host) REFERENCES host_profiles(host) ON DELETE CASCADE
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS decision_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    host TEXT NOT NULL DEFAULT '',
                    kind TEXT NOT NULL,
                    from_state TEXT,
                    to_state TEXT,
                    reason TEXT NOT NULL,
                    details_json TEXT NOT NULL DEFAULT '{}'
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_decision_host_id ON decision_log(host, id)")
            conn.execute("CREATE TABLE IF NOT EXISTS schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            conn.execute(
                "INSERT INTO schema_meta(key, value) VALUES('schema_version', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (str(SCHEMA_VERSION),),
            )
            conn.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
            if not self._memory:
                _protect_sidecars(self.path)

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            try:
                if not self._memory:
                    with contextlib.suppress(sqlite3.Error):
                        self._connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            finally:
                self._connection.close()
                self._closed = True
                if not self._memory:
                    _protect_sidecars(self.path)

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def schema_version(self) -> int:
        with self._lock:
            row = self._execute("SELECT value FROM schema_meta WHERE key='schema_version'").fetchone()
            return int(row["value"]) if row else 0

    def pragma(self, name: str) -> Any:
        allowed = {"journal_mode", "synchronous", "foreign_keys", "busy_timeout", "user_version"}
        if name not in allowed:
            raise ValueError(f"不支持的 PRAGMA 查询: {name}")
        with self._lock:
            row = self._execute(f"PRAGMA {name}").fetchone()
            return row[0] if row is not None else None

    def get_host(self, host: str) -> HostProfile | None:
        with self._lock:
            row = self._execute(f"SELECT {_HOST_COLUMNS} FROM host_profiles WHERE host=?", (normalize_host(host),)).fetchone()
            return _host_from_row(row) if row else None

    def list_hosts(self) -> list[HostProfile]:
        with self._lock:
            rows = self._execute(f"SELECT {_HOST_COLUMNS} FROM host_profiles ORDER BY host").fetchall()
            return [_host_from_row(row) for row in rows]

    def ensure_host(self, host: str, now: float) -> None:
        self._execute(
            "INSERT OR IGNORE INTO host_profiles(host, updated_ts) VALUES(?, ?)",
            (normalize_host(host), float(now)),
        )

    def save_host(self, profile: HostProfile) -> None:
        if profile.state not in BRAIN_STATES:
            raise ValueError(f"未知主机状态: {profile.state}")
        names = [item.name for item in fields(HostProfile)]
        placeholders = ", ".join("?" for _ in names)
        updates = ", ".join(f"{name}=excluded.{name}" for name in names if name != "host")
        values = [getattr(profile, name) for name in names]
        self._execute(
            f"INSERT INTO host_profiles({', '.join(names)}) VALUES({placeholders}) ON CONFLICT(host) DO UPDATE SET {updates}",
            tuple(values),
        )

    def get_path(self, host: str, skeleton: str) -> PathProfile | None:
        with self._lock:
            row = self._execute(
                f"SELECT {_PATH_COLUMNS} FROM path_profiles WHERE host=? AND skeleton=?",
                (normalize_host(host), skeleton),
            ).fetchone()
            return _path_from_row(row) if row else None

    def list_paths(self, host: str | None = None, *, pruned_only: bool = False) -> list[PathProfile]:
        conditions: list[str] = []
        params: list[Any] = []
        if host is not None:
            conditions.append("host=?")
            params.append(normalize_host(host))
        if pruned_only:
            conditions.append("prune_flag=1")
        where = f" WHERE {' AND '.join(conditions)}" if conditions else ""
        with self._lock:
            rows = self._execute(f"SELECT {_PATH_COLUMNS} FROM path_profiles{where} ORDER BY host, skeleton", tuple(params)).fetchall()
            return [_path_from_row(row) for row in rows]

    def save_path(self, profile: PathProfile) -> None:
        names = [item.name for item in fields(PathProfile) if item.name != "pruned_now"]
        placeholders = ", ".join("?" for _ in names)
        updates = ", ".join(f"{name}=excluded.{name}" for name in names if name not in {"host", "skeleton"})
        values = [getattr(profile, name) for name in names]
        values = [int(value) if isinstance(value, bool) else value for value in values]
        self._execute(
            f"INSERT INTO path_profiles({', '.join(names)}) VALUES({placeholders}) "
            f"ON CONFLICT(host, skeleton) DO UPDATE SET {updates}",
            tuple(values),
        )

    def append_decision(
        self,
        *,
        ts: float,
        host: str,
        kind: str,
        reason: str,
        from_state: str | None = None,
        to_state: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> int:
        payload = json.dumps(details or {}, ensure_ascii=False, sort_keys=True, default=str)
        cursor = self._execute(
            "INSERT INTO decision_log(ts, host, kind, from_state, to_state, reason, details_json) VALUES(?, ?, ?, ?, ?, ?, ?)",
            (float(ts), host, kind, from_state, to_state, reason, payload),
        )
        return int(cursor.lastrowid or 0)

    def recent_decisions(self, *, host: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        if limit <= 0:
            return []
        params: list[Any] = []
        where = ""
        if host is not None:
            where = " WHERE host=?"
            params.append(normalize_host(host))
        params.append(int(limit))
        with self._lock:
            rows = self._execute(
                f"SELECT id, ts, host, kind, from_state, to_state, reason, details_json FROM decision_log{where} ORDER BY id DESC LIMIT ?",
                tuple(params),
            ).fetchall()
            output: list[dict[str, Any]] = []
            for row in reversed(rows):
                try:
                    details = json.loads(row["details_json"] or "{}")
                except json.JSONDecodeError:
                    details = {}
                output.append(
                    {
                        "id": row["id"],
                        "ts": row["ts"],
                        "host": row["host"],
                        "kind": row["kind"],
                        "from_state": row["from_state"],
                        "to_state": row["to_state"],
                        "reason": row["reason"],
                        "details": details,
                    }
                )
            return output

    def clear_host(self, host: str) -> bool:
        key = normalize_host(host)
        with self._lock:
            conn = self.connection
            conn.execute("BEGIN IMMEDIATE")
            try:
                existed = conn.execute("SELECT 1 FROM host_profiles WHERE host=?", (key,)).fetchone() is not None
                conn.execute("DELETE FROM host_profiles WHERE host=?", (key,))
                conn.execute("DELETE FROM decision_log WHERE host=?", (key,))
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
        return existed

    def clear_all(self) -> None:
        with self._lock:
            conn = self.connection
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute("DELETE FROM path_profiles")
                conn.execute("DELETE FROM host_profiles")
                conn.execute("DELETE FROM decision_log")
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise


def _coerce_observation(observation: HostObservation | dict[str, Any] | None) -> HostObservation:
    if observation is None:
        return HostObservation()
    if isinstance(observation, HostObservation):
        return observation
    if isinstance(observation, dict):
        allowed = {item.name for item in fields(HostObservation)}
        unknown = set(observation) - allowed - {"retry_after", "error", "status_code"}
        if unknown:
            raise TypeError(f"未知的观察字段: {', '.join(sorted(unknown))}")
        data = dict(observation)
        if "retry_after" in data and "retry_after_s" not in data:
            data["retry_after_s"] = data.pop("retry_after")
        else:
            data.pop("retry_after", None)
        if "error" in data and "network_error" not in data:
            data["network_error"] = data.pop("error")
        else:
            data.pop("error", None)
        if "status_code" in data and "status" not in data:
            data["status"] = data.pop("status_code")
        else:
            data.pop("status_code", None)
        return HostObservation(**data)
    raise TypeError("observation 必须是 HostObservation 或 dict")


def _assessment_health(value: PageAssessment | dict[str, Any] | str | None) -> str | None:
    if value is None:
        return None
    if isinstance(value, PageAssessment):
        health = value.health
    elif isinstance(value, dict):
        health = value.get("health")
    else:
        health = value
    if health is None:
        return None
    health = str(health).upper()
    if health not in HEALTH_STATES:
        raise ValueError(f"未知页面健康状态: {health}")
    return health


def _assessment_chars(value: PageAssessment | dict[str, Any] | str | None, explicit: float | None) -> float | None:
    if explicit is not None:
        number = float(explicit)
        return max(0.0, number) if math.isfinite(number) else None
    if isinstance(value, PageAssessment):
        raw = value.facts.get("meaningful_chars")
        return float(raw) if raw is not None else None
    if isinstance(value, dict):
        raw = value.get("meaningful_chars", value.get("chars"))
        if raw is None and isinstance(value.get("facts"), dict):
            raw = value["facts"].get("meaningful_chars")
        if raw is not None:
            number = float(raw)
            return max(0.0, number) if math.isfinite(number) else None
    return None


class SiteBrain:
    """Per-host adaptive pacing and circuit breaker with durable audit trail.

    Single-instance store contract: when an external ``store`` is shared, the
    supported default is one ``SiteBrain`` instance per store. Running multiple
    ``SiteBrain`` instances that concurrently write the same ``store`` (or the
    same SQLite database file) is not supported, even though SQLite provides
    file-level locking.
    """

    def __init__(
        self,
        *,
        store: SiteBrainStore | None = None,
        db_path: str | os.PathLike[str] | None = None,
        clock: Callable[[], float] = time.time,
        rng: random.Random | None = None,
        jitter: bool = True,
        adaptive: bool = True,
        circuit_breaker: bool = True,
        initial_delay_s: float = 0.25,
        max_delay_s: float = 30.0,
        cautious_factor: float = 2.0,
        repeat_cautious_factor: float = 1.5,
        healthy_speedup_factor: float = 0.85,
        cautious_recovery_successes: int = 3,
        cooldown_base_s: float = 2.0,
        cooldown_max_s: float = 120.0,
        retry_after_max_s: float = 3600.0,
        max_consecutive_opens: int = 3,
        window_size: int = 6,
        prune_after: int = 5,
        max_concurrency: int = 4,
        min_concurrency: int = 1,
        soft_memory_bytes: int | None = DEFAULT_SOFT_MEMORY_BYTES,
        memory_sampler: Callable[[], int | float | None] = perf.current_rss_bytes,
        memory_sample_interval_s: float = 0.5,
        memory_recovery_samples: int = 3,
    ) -> None:
        if store is not None and db_path is not None:
            raise ValueError("store 与 db_path 只能提供一个")
        self._owns_store = store is None
        self.store = store or SiteBrainStore(db_path)
        self._lock = threading.RLock()
        self._clock = clock
        self._rng = rng or random.Random()
        self.jitter = bool(jitter)
        self.adaptive = bool(adaptive)
        self.circuit_breaker = bool(circuit_breaker)
        self.initial_delay_s = self._nonnegative(initial_delay_s, "initial_delay_s")
        self.max_delay_s = self._nonnegative(max_delay_s, "max_delay_s")
        if self.max_delay_s <= 0:
            raise ValueError("max_delay_s 必须大于 0")
        self.cautious_factor = max(1.0, float(cautious_factor))
        self.repeat_cautious_factor = max(1.0, float(repeat_cautious_factor))
        self.healthy_speedup_factor = min(1.0, max(0.0, float(healthy_speedup_factor)))
        if cautious_recovery_successes < 1:
            raise ValueError("cautious_recovery_successes 必须 >= 1")
        self.cautious_recovery_successes = int(cautious_recovery_successes)
        self.cooldown_base_s = max(0.001, float(cooldown_base_s))
        self.cooldown_max_s = max(self.cooldown_base_s, float(cooldown_max_s))
        self.retry_after_max_s = max(0.0, float(retry_after_max_s))
        if max_consecutive_opens < 1:
            raise ValueError("max_consecutive_opens 必须 >= 1")
        self.max_consecutive_opens = int(max_consecutive_opens)
        if window_size < 1:
            raise ValueError("window_size 必须 >= 1")
        self.window_size = int(window_size)
        if prune_after < 1:
            raise ValueError("prune_after 必须 >= 1")
        self.prune_after = int(prune_after)
        if max_concurrency < 1 or min_concurrency < 1 or min_concurrency > max_concurrency:
            raise ValueError("并发上限参数无效：要求 1 <= min_concurrency <= max_concurrency")
        self.max_concurrency = int(max_concurrency)
        self.min_concurrency = int(min_concurrency)
        self.soft_memory_bytes = int(soft_memory_bytes) if soft_memory_bytes is not None else None
        if self.soft_memory_bytes is not None and self.soft_memory_bytes <= 0:
            raise ValueError("soft_memory_bytes 必须大于 0")
        self._memory_sampler = memory_sampler
        self.memory_sample_interval_s = max(0.0, float(memory_sample_interval_s))
        self.memory_recovery_samples = max(1, int(memory_recovery_samples))
        self._concurrency_limit = self.max_concurrency
        self._last_rss_bytes: int | None = None
        self._last_memory_sample_ts: float | None = None
        self._low_memory_samples = 0
        self._memory_pressure_active = False
        self._trackers: dict[str, LatencyTracker] = {}
        self._next_allowed: dict[str, float] = {}
        self._last_interval: dict[str, float] = {}
        self._last_pacing_reason: dict[str, str] = {}
        self._outcomes: dict[str, deque[str]] = {}
        self._probe_in_flight: set[str] = set()

    @staticmethod
    def _nonnegative(value: float, name: str) -> float:
        number = float(value)
        if not math.isfinite(number) or number < 0:
            raise ValueError(f"{name} 必须是非负有限数值")
        return number

    def _now(self) -> float:
        value = float(self._clock())
        if not math.isfinite(value):
            raise ValueError("clock 返回了非有限时间")
        return value

    def close(self) -> None:
        with self._lock:
            if self._owns_store:
                self.store.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    @property
    def concurrency_limit(self) -> int:
        with self._lock:
            return self._concurrency_limit

    @property
    def effective_concurrency(self) -> int:
        return self.concurrency_limit

    def _log(
        self,
        *,
        now: float,
        host: str,
        kind: str,
        reason: str,
        from_state: str | None = None,
        to_state: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        self.store.append_decision(
            ts=_r6(now), host=host, kind=kind, reason=reason, from_state=from_state, to_state=to_state, details=details
        )

    def _tracker(self, profile: HostProfile) -> LatencyTracker:
        tracker = self._trackers.get(profile.host)
        if tracker is None:
            tracker = LatencyTracker()
            if profile.rtt_count > 0:
                tracker.count = profile.rtt_count
                tracker.slow_ewma = profile.slow_rtt_s
                tracker.fast_ewma = profile.fast_rtt_s if profile.fast_rtt_s > 0 else profile.slow_rtt_s
                tracker.mean = profile.rtt_mean_s if profile.rtt_mean_s > 0 else profile.slow_rtt_s
                tracker.m2 = profile.rtt_m2
            self._trackers[profile.host] = tracker
        return tracker

    def _sync_tracker(self, profile: HostProfile, tracker: LatencyTracker) -> None:
        profile.slow_rtt_s = _r6(tracker.slow_ewma)
        profile.fast_rtt_s = _r6(tracker.fast_ewma)
        profile.rtt_mean_s = _r6(tracker.mean)
        profile.rtt_m2 = float(tracker.m2)
        profile.rtt_count = int(tracker.count)

    def _effective_max_delay(self, floor: float) -> float:
        return max(self.max_delay_s, floor)

    def _interval_for(self, host: str, base_interval: float, floor: float) -> float:
        if self.jitter:
            multiplier = float(self._rng.uniform(0.75, 1.35))
            multiplier = min(1.35, max(0.75, multiplier))
        else:
            multiplier = 1.0
        upper = self._effective_max_delay(floor)
        interval = min(upper, max(floor, base_interval * multiplier))
        self._last_interval[host] = _r6(interval)
        return _r6(interval)

    def _release_disabled_protections(self, profile: HostProfile, floor: float, now: float) -> bool:
        changed = False
        if not self.circuit_breaker and profile.state in (OPEN, HALF_OPEN, STOPPED_FOR_SAFETY):
            self._probe_in_flight.discard(profile.host)
            profile.cooldown_until_ts = 0.0
            profile.consecutive_opens = 0
            profile.healthy_streak = 0
            profile.next_allowed_ts = 0.0
            self._next_allowed[profile.host] = 0.0
            self._transition(
                profile, HEALTHY, "熔断器已禁用，忽略历史熔断/停止状态并恢复基础节奏", now,
            )
            changed = True
        if not self.adaptive and (profile.state == CAUTIOUS or profile.safe_delay_s > floor + 1e-12):
            profile.safe_delay_s = _r6(floor)
            profile.floor_delay_s = _r6(floor)
            profile.healthy_streak = 0
            profile.next_allowed_ts = 0.0
            self._next_allowed[profile.host] = 0.0
            self._transition(
                profile, HEALTHY, "自适应降速已禁用，忽略谨慎/减速状态并恢复基础节奏", now,
            )
            changed = True
        if changed:
            profile.updated_ts = _r6(now)
        return changed

    def _transition(self, profile: HostProfile, new_state: str, reason: str, now: float, *, details: dict[str, Any] | None = None) -> None:
        old_state = profile.state
        if old_state == new_state:
            return
        profile.state = new_state
        payload = {"reason": reason}
        if details:
            payload.update(details)
        self._log(now=now, host=profile.host, kind="state_change", reason=reason, from_state=old_state, to_state=new_state, details=payload)

    def _enter_cooldown(
        self,
        profile: HostProfile,
        reason: str,
        now: float,
        *,
        retry_after_s: float | None = None,
    ) -> str:
        profile.consecutive_opens += 1
        opens = profile.consecutive_opens
        if opens > self.max_consecutive_opens:
            profile.cooldown_until_ts = 0.0
            self._probe_in_flight.discard(profile.host)
            self._transition(
                profile,
                STOPPED_FOR_SAFETY,
                f"连续第 {opens} 次进入熔断，超过阈值 {self.max_consecutive_opens}，停止该主机采集（{reason}）",
                now,
                details={"consecutive_opens": opens, "trigger": reason},
            )
            self._last_pacing_reason[profile.host] = "已停止采集以保护站点与自身"
            profile.healthy_streak = 0
            return STOPPED_FOR_SAFETY
        if retry_after_s is not None and retry_after_s > 0:
            cooldown = retry_after_s if self.retry_after_max_s <= 0 else min(retry_after_s, self.retry_after_max_s)
            source = "Retry-After"
        else:
            exponent = max(0, opens - 1)
            cooldown = min(self.cooldown_max_s, self.cooldown_base_s * (2**exponent))
            source = "指数退避"
        cooldown = _r6(cooldown)
        profile.cooldown_until_ts = _r6(now + cooldown)
        profile.next_allowed_ts = 0.0
        profile.healthy_streak = 0
        self._next_allowed[profile.host] = 0.0
        self._probe_in_flight.discard(profile.host)
        full_reason = f"{reason}；进入熔断冷却 {cooldown:g}s（来源：{source}，第 {opens} 次连续熔断）"
        self._transition(
            profile,
            OPEN,
            full_reason,
            now,
            details={"cooldown_s": cooldown, "cooldown_until_ts": profile.cooldown_until_ts, "consecutive_opens": opens, "cooldown_source": source},
        )
        self._last_pacing_reason[profile.host] = f"熔断冷却中，剩余 {cooldown:g}s"
        return OPEN

    def _slow_down(self, profile: HostProfile, floor: float, now: float, *, repeat: bool = False) -> float:
        floor = max(0.0, floor)
        current = profile.safe_delay_s
        if current <= 0.0 and not repeat:
            base = max(floor, self.initial_delay_s)
            updated = base * self.cautious_factor
        elif current <= 0.0:
            base = max(floor, self.initial_delay_s)
            updated = base * self.repeat_cautious_factor
        else:
            factor = self.repeat_cautious_factor if repeat else self.cautious_factor
            updated = max(floor, current) * factor
        updated = max(floor, updated)
        profile.safe_delay_s = _r6(min(self._effective_max_delay(floor), updated))
        profile.floor_delay_s = _r6(floor)
        interval = self._interval_for(profile.host, profile.safe_delay_s, floor)
        profile.next_allowed_ts = _r6(now + interval)
        self._next_allowed[profile.host] = profile.next_allowed_ts
        return interval

    def _speed_up(self, profile: HostProfile, floor: float, now: float) -> float:
        floor = max(0.0, floor)
        previous = profile.safe_delay_s
        if previous <= floor:
            updated = floor
        else:
            updated = max(floor, previous * self.healthy_speedup_factor)
        profile.safe_delay_s = _r6(updated)
        profile.floor_delay_s = _r6(floor)
        interval = self._interval_for(profile.host, max(floor, profile.safe_delay_s), floor)
        profile.next_allowed_ts = _r6(now + interval)
        self._next_allowed[profile.host] = profile.next_allowed_ts
        return interval

    def _retry_after_seconds(self, value: float | str | None, now: float) -> float | None:
        if value is None or value == "":
            return None
        if isinstance(value, (int, float)):
            number = float(value)
            return number if math.isfinite(number) and number > 0 else None
        text = str(value).strip()
        try:
            number = float(text)
        except ValueError:
            try:
                moment = parsedate_to_datetime(text)
            except (TypeError, ValueError, IndexError):
                return None
            if moment is None:
                return None
            if moment.tzinfo is None:
                moment = moment.replace(tzinfo=UTC)
            delta = moment.timestamp() - now
            return delta if math.isfinite(delta) and delta > 0 else None
        return number if math.isfinite(number) and number > 0 else None

    def _append_outcome(self, host: str, health: str) -> deque[str]:
        window = self._outcomes.get(host)
        if window is None or window.maxlen != self.window_size:
            retained = list(window or ())[-self.window_size :]
            window = deque(retained, maxlen=self.window_size)
            self._outcomes[host] = window
        window.append(health)
        return window

    @staticmethod
    def _suffix_streak(window: deque[str], allowed: frozenset[str]) -> int:
        count = 0
        for item in reversed(window):
            if item not in allowed:
                break
            count += 1
        return count

    def observe(self, host: str, observation: HostObservation | dict[str, Any] | None = None) -> ObservationResult:
        """Consume one HTTP/page outcome and update host state, pacing and audit log."""
        key = normalize_host(host)
        obs = _coerce_observation(observation)
        with self._lock:
            now = self._now()
            profile = self.store.get_host(key)
            if profile is None:
                profile = HostProfile(host=key, updated_ts=_r6(now))
                self.store.save_host(profile)
            previous_state = profile.state
            floor = profile.floor_delay_s
            if obs.base_delay_s is not None or obs.robots_delay_s is not None:
                base = self._nonnegative(profile.floor_delay_s if obs.base_delay_s is None else obs.base_delay_s, "base_delay_s")
                robots = self._nonnegative(0.0 if obs.robots_delay_s is None else obs.robots_delay_s, "robots_delay_s")
                floor = max(base, robots)
                profile.floor_delay_s = _r6(floor)

            if obs.assessment is not None and isinstance(obs.assessment, dict) and "health" in obs.assessment:
                # Validate malformed health values even if this observation is later ignored.
                _assessment_health(obs.assessment)
            elif isinstance(obs.assessment, str) and obs.assessment and obs.assessment.upper() not in HEALTH_STATES:
                raise ValueError(f"未知页面健康状态: {obs.assessment}")

            if obs.status is not None:
                status = int(obs.status)
                if status < 100 or status > 599:
                    raise ValueError(f"HTTP 状态码超出范围: {status}")
            else:
                status = None
            if obs.elapsed_s is not None:
                elapsed = float(obs.elapsed_s)
                if not math.isfinite(elapsed) or elapsed < 0.0:
                    raise ValueError("elapsed_s 必须是非负有限数值")

            if self._release_disabled_protections(profile, floor, now):
                self.store.save_host(profile)

            if profile.state == STOPPED_FOR_SAFETY:
                self._last_pacing_reason[key] = "STOPPED_FOR_SAFETY：已停止采集"
                return ObservationResult(
                    key, "ignored", previous_state, profile.state, self._last_pacing_reason[key], profile.safe_delay_s,
                    profile.cooldown_until_ts, profile.next_allowed_ts, 0.0, ignored=True,
                )
            if profile.state == OPEN:
                if now < profile.cooldown_until_ts:
                    reason = f"熔断冷却中，忽略观察（剩余 {profile.cooldown_until_ts - now:.3f}s）"
                    result = ObservationResult(
                        key, "ignored_open", previous_state, profile.state, reason, profile.safe_delay_s,
                        profile.cooldown_until_ts, profile.next_allowed_ts, 0.0, ignored=True,
                    )
                    self._apply_memory_pressure(obs, now)
                    return result
                self._transition(profile, HALF_OPEN, "熔断冷却已到期，进入半开观察", now)

            was_half_open = profile.state == HALF_OPEN
            if was_half_open:
                self._probe_in_flight.discard(key)
            if obs.etag_supported is not None:
                profile.etag_supported = bool(obs.etag_supported)
            elif status == 304:
                profile.etag_supported = True

            health = _assessment_health(obs.assessment)
            if health == SOFT_BLOCK:
                profile.soft_blocks += 1
            if status == 429:
                profile.http_429s += 1
            elif status == 403:
                profile.http_403s += 1

            tracker = self._tracker(profile)
            latency_anomaly = False
            gradient = tracker.gradient
            elevated = tracker.elevated
            if obs.elapsed_s is not None:
                tracker.observe(elapsed)
                self._sync_tracker(profile, tracker)
                gradient = tracker.gradient
                elevated = tracker.elevated
                latency_anomaly = gradient < LATENCY_CAUTION_GRADIENT or elevated

            retry_after = self._retry_after_seconds(obs.retry_after_s, now)
            network_error = bool(obs.network_error)
            hard_status = status in (429, 403)
            anomaly_reason = ""
            if health in _DEGRADED_HEALTH:
                window = self._append_outcome(key, health)
                soft_streak = self._suffix_streak(window, _ANOMALY_HEALTH)
                drop_streak = self._suffix_streak(window, frozenset({CONTENT_DROP}))
                if soft_streak >= 2:
                    anomaly_reason = f"滑动窗口内连续 {soft_streak} 次软拦截/登录墙"
                elif drop_streak >= 3:
                    anomaly_reason = f"滑动窗口内连续 {drop_streak} 次正文骤降"
            elif health is not None:
                self._append_outcome(key, health)

            trigger = ""
            if status == 429:
                trigger = "HTTP 429 请求过多"
            elif status == 403:
                trigger = "HTTP 403 访问被拒绝"
            elif network_error:
                trigger = f"网络异常：{obs.network_error}"
            elif status is not None and 500 <= status <= 599:
                trigger = f"HTTP {status} 服务端错误"
            elif anomaly_reason:
                trigger = anomaly_reason
            elif latency_anomaly:
                if gradient < LATENCY_CAUTION_GRADIENT:
                    trigger = f"延迟梯度 {gradient:.2f} 低于 {LATENCY_CAUTION_GRADIENT:.2f}"
                else:
                    trigger = "延迟双 EWMA 超过慢速基线 2.5 个标准差"
            elif health in _DEGRADED_HEALTH:
                trigger = f"单次页面异常：{health}"

            breaker_relevant = bool(hard_status or anomaly_reason)
            effective_trigger = trigger if (self.adaptive or breaker_relevant or was_half_open) else ""
            scheduled = 0.0
            if was_half_open:
                if effective_trigger:
                    final_state = self._enter_cooldown(profile, f"半开探测失败：{effective_trigger}", now, retry_after_s=retry_after)
                    if final_state == STOPPED_FOR_SAFETY:
                        action = "stopped_for_safety"
                        reason = (
                            f"半开探测失败：{effective_trigger}；连续第 {profile.consecutive_opens} 次进入熔断，"
                            f"超过阈值 {self.max_consecutive_opens}，停止采集"
                        )
                    else:
                        action = "probe_failed"
                        reason = f"半开探测失败：{effective_trigger}"
                else:
                    profile.healthy_streak = 0
                    profile.consecutive_opens = 0
                    self._transition(profile, HEALTHY, "半开探测成功，恢复正常节奏", now, details={"gradient": round(gradient, 4)})
                    scheduled = self._speed_up(profile, floor, now)
                    action = "probe_recovered"
                    reason = "半开探测成功，恢复正常节奏并逐步提速"
                    self._last_pacing_reason[key] = reason
                    self._log(now=now, host=key, kind="pacing", reason=reason, details={"safe_delay_s": profile.safe_delay_s, "interval_s": scheduled, "gradient": round(gradient, 4)})
                profile.updated_ts = _r6(now)
                self.store.save_host(profile)
                self._apply_memory_pressure(obs, now)
                return ObservationResult(key, action, previous_state, profile.state, reason, profile.safe_delay_s, profile.cooldown_until_ts, profile.next_allowed_ts, scheduled)

            if breaker_relevant and self.circuit_breaker:
                trigger_text = trigger or "异常"
                final_state = self._enter_cooldown(profile, trigger_text, now, retry_after_s=retry_after)
                action = "opened" if final_state == OPEN else "stopped_for_safety"
                if final_state == OPEN:
                    reason = f"{trigger_text}；进入熔断冷却"
                else:
                    reason = (
                        f"{trigger_text}；连续第 {profile.consecutive_opens} 次进入熔断，"
                        f"超过阈值 {self.max_consecutive_opens}，停止采集"
                    )
            elif self.adaptive and effective_trigger:
                trigger_text = trigger or "异常"
                already_cautious = profile.state == CAUTIOUS
                if not already_cautious:
                    self._transition(profile, CAUTIOUS, trigger_text, now, details={"gradient": round(gradient, 4)})
                profile.healthy_streak = 0
                scheduled = self._slow_down(profile, floor, now, repeat=already_cautious)
                action = "cautious"
                if breaker_relevant and not self.circuit_breaker:
                    reason = f"{trigger_text}；熔断器已禁用，仅转入谨慎节流，安全间隔 {profile.safe_delay_s:g}s"
                    self._last_pacing_reason[key] = f"熔断器已禁用，谨慎节流（{trigger_text}），间隔约 {profile.safe_delay_s:g}s"
                else:
                    reason = f"{trigger_text}；转入谨慎节流，安全间隔 {profile.safe_delay_s:g}s"
                    self._last_pacing_reason[key] = f"谨慎节流（{trigger_text}），间隔约 {profile.safe_delay_s:g}s"
                self._log(
                    now=now,
                    host=key,
                    kind="pacing",
                    reason=reason,
                    details={"safe_delay_s": profile.safe_delay_s, "interval_s": scheduled, "gradient": round(gradient, 4), "trigger": trigger_text},
                )
            elif self.adaptive and profile.state == CAUTIOUS:
                profile.healthy_streak += 1
                if profile.healthy_streak >= self.cautious_recovery_successes:
                    profile.healthy_streak = 0
                    self._transition(profile, HEALTHY, f"连续 {self.cautious_recovery_successes} 次正常观察，解除谨慎", now)
                    scheduled = self._speed_up(profile, floor, now)
                    action = "recovered"
                    reason = "连续正常观察，解除谨慎并逐步提速"
                    self._last_pacing_reason[key] = reason
                    self._log(now=now, host=key, kind="pacing", reason=reason, details={"safe_delay_s": profile.safe_delay_s, "interval_s": scheduled, "gradient": round(gradient, 4)})
                else:
                    scheduled = self._schedule_existing(profile, floor, now)
                    action = "holding_cautious"
                    reason = f"谨慎观察中（{profile.healthy_streak}/{self.cautious_recovery_successes}），保持安全间隔"
                    self._last_pacing_reason[key] = reason
                    self._log(now=now, host=key, kind="pacing", reason=reason, details={"safe_delay_s": profile.safe_delay_s, "interval_s": scheduled, "gradient": round(gradient, 4)})
            else:
                speed_before = profile.safe_delay_s
                scheduled = self._speed_up(profile, floor, now)
                action = "healthy"
                if speed_before > profile.safe_delay_s + 1e-12:
                    reason = f"健康且梯度正常，安全间隔由 {speed_before:.3f}s 渐进降至 {profile.safe_delay_s:.3f}s（不低于下限 {floor:.3f}s）"
                    self._log(now=now, host=key, kind="pacing", reason=reason, details={"safe_delay_s": profile.safe_delay_s, "interval_s": scheduled, "gradient": round(gradient, 4)})
                else:
                    reason = f"健康且梯度正常，保持基础节奏（下限 {floor:.3f}s）"
                    self._log(now=now, host=key, kind="pacing", reason=reason, details={"safe_delay_s": profile.safe_delay_s, "interval_s": scheduled, "gradient": round(gradient, 4)})
                self._last_pacing_reason[key] = reason
            profile.updated_ts = _r6(now)
            self.store.save_host(profile)
            self._apply_memory_pressure(obs, now)
            return ObservationResult(key, action, previous_state, profile.state, reason, profile.safe_delay_s, profile.cooldown_until_ts, profile.next_allowed_ts, scheduled)

    def _schedule_existing(self, profile: HostProfile, floor: float, now: float) -> float:
        interval = self._interval_for(profile.host, max(floor, profile.safe_delay_s), floor)
        profile.next_allowed_ts = _r6(now + interval)
        self._next_allowed[profile.host] = profile.next_allowed_ts
        return interval

    def before_request(self, host: str, *, base_delay_s: float = 0.0, robots_delay_s: float = 0.0, now: float | None = None) -> PacingDecision:
        """Reserve a request slot without blocking; HALF_OPEN grants exactly one probe."""
        key = normalize_host(host)
        base = self._nonnegative(base_delay_s, "base_delay_s")
        robots = self._nonnegative(robots_delay_s, "robots_delay_s")
        floor = max(base, robots)
        with self._lock:
            moment = self._now() if now is None else float(now)
            if not math.isfinite(moment):
                raise ValueError("now 必须为有限时间")
            profile = self.store.get_host(key)
            if profile is None:
                profile = HostProfile(host=key, updated_ts=_r6(moment), floor_delay_s=_r6(floor))
                self.store.ensure_host(key, moment)
                self.store.save_host(profile)
            if floor > profile.floor_delay_s:
                profile.floor_delay_s = _r6(floor)
            if self._release_disabled_protections(profile, floor, moment):
                self.store.save_host(profile)
            if profile.state == STOPPED_FOR_SAFETY:
                reason = "STOPPED_FOR_SAFETY：连续熔断超过阈值，已停止该主机采集"
                return PacingDecision(key, profile.state, False, None, 0.0, profile.safe_delay_s, 0.0, False, reason)
            if profile.state == OPEN:
                remaining = max(0.0, profile.cooldown_until_ts - moment)
                if remaining > 0.0:
                    reason = f"熔断冷却中，剩余 {remaining:.3f}s，禁止发起请求"
                    return PacingDecision(key, profile.state, False, _r6(remaining), 0.0, profile.safe_delay_s, _r6(remaining), False, reason)
                self._transition(profile, HALF_OPEN, "熔断冷却结束，放行唯一试探请求", moment)
                self._probe_in_flight.add(key)
                profile.updated_ts = _r6(moment)
                self.store.save_host(profile)
                reason = "熔断冷却结束，本次请求是唯一半开探测"
                return PacingDecision(key, profile.state, True, 0.0, 0.0, profile.safe_delay_s, 0.0, True, reason)
            if profile.state == HALF_OPEN:
                if key in self._probe_in_flight:
                    reason = "半开状态已有唯一试探请求在途，其余请求继续等待"
                    return PacingDecision(key, profile.state, False, None, 0.0, profile.safe_delay_s, 0.0, False, reason)
                self._probe_in_flight.add(key)
                reason = "半开状态尚无在途探测，本次请求作为唯一试探放行"
                return PacingDecision(key, profile.state, True, 0.0, 0.0, profile.safe_delay_s, 0.0, True, reason)

            next_allowed = max(profile.next_allowed_ts, self._next_allowed.get(key, 0.0))
            self._next_allowed[key] = next_allowed
            wait = max(0.0, next_allowed - moment)
            effective = max(floor, profile.safe_delay_s)
            planned = self._last_interval.get(key, effective if profile.rtt_count or profile.safe_delay_s > 0 else 0.0)
            if profile.state == CAUTIOUS:
                reason = self._last_pacing_reason.get(key, f"谨慎节流中，安全间隔 {effective:g}s")
            elif wait > 0.0:
                reason = f"正常节奏，距下一允许请求还有 {wait:.3f}s（下限 {floor:.3f}s）"
            else:
                reason = f"正常节奏，可立即请求（下限 {floor:.3f}s）"
            profile.updated_ts = _r6(moment)
            self.store.save_host(profile)
            return PacingDecision(
                key, profile.state, True, _r6(wait), _r6(planned), profile.safe_delay_s, 0.0, False, reason
            )

    def next_ready_in(self, host: str, *, now: float | None = None) -> float | None:
        """Seconds until host can be attempted; None means in-flight probe or STOPPED."""
        key = normalize_host(host)
        with self._lock:
            moment = self._now() if now is None else float(now)
            profile = self.store.get_host(key)
            if profile is None:
                return 0.0
            if not self.circuit_breaker and profile.state in (OPEN, HALF_OPEN, STOPPED_FOR_SAFETY):
                return 0.0
            if not self.adaptive and profile.state == CAUTIOUS:
                return 0.0
            if profile.state == STOPPED_FOR_SAFETY:
                return None
            if profile.state == OPEN:
                return _r6(max(0.0, profile.cooldown_until_ts - moment))
            if profile.state == HALF_OPEN and key in self._probe_in_flight:
                return None
            next_allowed = max(profile.next_allowed_ts, self._next_allowed.get(key, 0.0))
            return _r6(max(0.0, next_allowed - moment))

    def note_memory(self, rss_bytes: float | None) -> int:
        """Shrink global concurrency when RSS exceeds the soft cap; gradual recovery below 75%."""
        with self._lock:
            if rss_bytes is None:
                return self._concurrency_limit
            try:
                rss = int(rss_bytes)
            except (TypeError, ValueError, OverflowError):
                return self._concurrency_limit
            if rss <= 0:
                return self._concurrency_limit
            self._last_rss_bytes = rss
            if self.soft_memory_bytes is None:
                return self._concurrency_limit
            now = self._now()
            soft = self.soft_memory_bytes
            if rss > soft:
                self._low_memory_samples = 0
                if self._concurrency_limit > self.min_concurrency:
                    old = self._concurrency_limit
                    ratio = rss / float(soft)
                    target = math.floor(self._concurrency_limit / max(ratio, 1.000001))
                    new_limit = max(self.min_concurrency, min(old - 1, target))
                    self._concurrency_limit = new_limit
                    reason = f"内存 {rss / 1048576:.1f} MiB 超过软上限 {soft / 1048576:.1f} MiB，全局并发由 {old} 降至 {new_limit}"
                    self._log(now=now, host="", kind="memory_pressure", reason=reason, details={"rss_bytes": rss, "soft_memory_bytes": soft, "old_limit": old, "new_limit": new_limit})
                    self._memory_pressure_active = True
                elif not self._memory_pressure_active:
                    reason = f"内存 {rss / 1048576:.1f} MiB 超过软上限 {soft / 1048576:.1f} MiB，全局并发已处于下限 {self.min_concurrency}"
                    self._log(now=now, host="", kind="memory_pressure", reason=reason, details={"rss_bytes": rss, "soft_memory_bytes": soft, "limit": self._concurrency_limit})
                    self._memory_pressure_active = True
                return self._concurrency_limit
            self._memory_pressure_active = False
            if self._concurrency_limit < self.max_concurrency and rss < soft * 0.75:
                self._low_memory_samples += 1
                if self._low_memory_samples >= self.memory_recovery_samples:
                    old = self._concurrency_limit
                    self._concurrency_limit = min(self.max_concurrency, old + 1)
                    self._low_memory_samples = 0
                    reason = f"内存回落至 {rss / 1048576:.1f} MiB（低于软上限 75%），全局并发由 {old} 恢复至 {self._concurrency_limit}"
                    self._log(now=now, host="", kind="memory_recovery", reason=reason, details={"rss_bytes": rss, "old_limit": old, "new_limit": self._concurrency_limit})
            else:
                self._low_memory_samples = 0
            return self._concurrency_limit

    def poll_memory(self, *, force: bool = False) -> int:
        """Periodically sample process RSS through the injected sampler."""
        with self._lock:
            if self.soft_memory_bytes is None:
                return self._concurrency_limit
            now = self._now()
            if not force and self._last_memory_sample_ts is not None and now - self._last_memory_sample_ts < self.memory_sample_interval_s:
                return self._concurrency_limit
            self._last_memory_sample_ts = now
            try:
                rss = self._memory_sampler()
            except Exception:  # noqa: BLE001 - optional telemetry must never stop pacing
                return self._concurrency_limit
            return self.note_memory(rss)

    def _apply_memory_pressure(self, observation: HostObservation, now: float) -> None:
        if self.soft_memory_bytes is None:
            return
        if observation.rss_bytes is not None:
            self.note_memory(observation.rss_bytes)
        elif self._last_memory_sample_ts is None or now - self._last_memory_sample_ts >= self.memory_sample_interval_s:
            self._last_memory_sample_ts = now
            sampled: int | float | None = None
            try:
                sampled = self._memory_sampler()
            except Exception:  # noqa: BLE001 - memory telemetry is best-effort
                sampled = None
            if sampled is not None:
                self.note_memory(sampled)

    def record_page(
        self,
        host: str,
        url: str | None = None,
        *,
        skeleton: str | None = None,
        assessment: PageAssessment | dict[str, Any] | str | None = None,
        meaningful_chars: float | None = None,
        near_duplicate: bool = False,
        useful: bool | None = None,
        rendered: bool | None = None,
    ) -> PathProfile:
        """Update a (host, URL-template) profile; prune after consecutive low-value pages."""
        key = normalize_host(host)
        template = skeleton if skeleton is not None else url_skeleton(url or "")
        if not template:
            raise ValueError("record_page 需要有效的 url 或 skeleton")
        health = _assessment_health(assessment)
        chars = _assessment_chars(assessment, meaningful_chars)
        with self._lock:
            now = self._now()
            self.store.ensure_host(key, now)
            profile = self.store.get_path(key, template)
            if profile is None:
                profile = PathProfile(host=key, skeleton=template)
            was_pruned = profile.prune_flag
            profile.requests += 1
            if chars is not None:
                count = profile.requests
                profile.avg_chars = _r6(profile.avg_chars + (chars - profile.avg_chars) / count)
            is_useful = useful if useful is not None else (health == GOOD and not near_duplicate)
            if is_useful:
                profile.useful_pages += 1
            if near_duplicate:
                profile.near_dupes += 1
            if rendered is not None:
                profile.js_render_attempts += 1
                if rendered:
                    profile.js_render_hits += 1
                profile.js_render_hit_rate = _r6(profile.js_render_hits / profile.js_render_attempts)
            low_value = near_duplicate or health == "LOW_CONTENT"
            if low_value:
                profile.low_value_streak += 1
            else:
                profile.low_value_streak = 0
            profile.pruned_now = False
            if not was_pruned and profile.low_value_streak >= self.prune_after:
                profile.prune_flag = True
                profile.pruned_now = True
                reason = (
                    f"路径模板 {template} 连续 {profile.low_value_streak} 次低价值"
                    f"（LOW_CONTENT 或 SimHash 近重复，阈值 {self.prune_after}），自动剪枝并跳过后续同类 URL"
                )
                self._log(
                    now=now,
                    host=key,
                    kind="prune",
                    reason=reason,
                    details={
                        "skeleton": template,
                        "requests": profile.requests,
                        "useful_pages": profile.useful_pages,
                        "near_dupes": profile.near_dupes,
                        "avg_chars": profile.avg_chars,
                        "js_render_hit_rate": profile.js_render_hit_rate,
                        "low_value_streak": profile.low_value_streak,
                    },
                )
            profile.updated_ts = _r6(now)
            self.store.save_path(profile)
            return profile

    def is_pruned(self, host: str, url_or_skeleton: str, *, is_skeleton: bool = False) -> bool:
        key = normalize_host(host)
        template = url_or_skeleton if is_skeleton else url_skeleton(url_or_skeleton)
        if not template:
            return False
        profile = self.store.get_path(key, template)
        return bool(profile and profile.prune_flag)

    def host_profile(self, host: str) -> HostProfile | None:
        with self._lock:
            return self.store.get_host(host)

    def path_profile(self, host: str, url_or_skeleton: str, *, is_skeleton: bool = False) -> PathProfile | None:
        key = normalize_host(host)
        template = url_or_skeleton if is_skeleton else url_skeleton(url_or_skeleton)
        with self._lock:
            return self.store.get_path(key, template)

    def decisions(self, *, host: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            return self.store.recent_decisions(host=host, limit=limit)

    def concurrency_snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "max_concurrency": self.max_concurrency,
                "current_concurrency": self._concurrency_limit,
                "min_concurrency": self.min_concurrency,
                "soft_memory_bytes": self.soft_memory_bytes,
                "last_rss_bytes": self._last_rss_bytes,
                "memory_pressure": self._memory_pressure_active,
            }

    def status(self, *, host: str | None = None, decision_limit: int = 50, include_paths: bool = True) -> dict[str, Any]:
        with self._lock:
            key = normalize_host(host) if host else None
            hosts = [self.store.get_host(key)] if key else self.store.list_hosts()
            host_rows: list[dict[str, Any]] = []
            for profile in hosts:
                if profile is None:
                    continue
                row = profile.to_dict()
                row["latency"] = self._tracker(profile).snapshot()
                if profile.host in self._outcomes:
                    row["recent_outcomes"] = list(self._outcomes[profile.host])
                host_rows.append(row)
            payload: dict[str, Any] = {
                "schema_version": self.store.schema_version(),
                "db_path": os.fspath(self.store.path),
                "concurrency": self.concurrency_snapshot(),
                "prune_after": self.prune_after,
                "max_consecutive_opens": self.max_consecutive_opens,
                "window_size": self.window_size,
                "jitter": self.jitter,
                "adaptive": self.adaptive,
                "circuit_breaker": self.circuit_breaker,
                "hosts": host_rows,
                "decisions": self.store.recent_decisions(host=key, limit=decision_limit),
            }
            if include_paths:
                payload["paths"] = [item.to_dict() for item in self.store.list_paths(key)]
            return payload

    def reset(self, host: str | None = None) -> int:
        """Clear one host or all memory. Returns number of host profiles removed."""
        with self._lock:
            now = self._now()
            if host is None:
                removed = len(self.store.list_hosts())
                self.store.clear_all()
                self._trackers.clear()
                self._next_allowed.clear()
                self._last_interval.clear()
                self._last_pacing_reason.clear()
                self._outcomes.clear()
                self._probe_in_flight.clear()
                self._log(now=now, host="", kind="reset", reason=f"已重置全部站点记忆（移除 {removed} 个主机档案）", details={"removed_hosts": removed})
                return removed
            key = normalize_host(host)
            existed = self.store.clear_host(key)
            self._trackers.pop(key, None)
            self._next_allowed.pop(key, None)
            self._last_interval.pop(key, None)
            self._last_pacing_reason.pop(key, None)
            self._outcomes.pop(key, None)
            self._probe_in_flight.discard(key)
            removed = 1 if existed else 0
            self._log(now=now, host=key, kind="reset", reason=f"已重置主机 {key} 的站点记忆", details={"removed_profile": existed})
            return removed
