#!/usr/bin/env python3
"""Per-URL conditional HTTP cache with change snapshots (private, atomic, stdlib only)."""

from __future__ import annotations

import errno
import hashlib
import json
import os
import posixpath
import secrets
import stat
import sys
import threading
import time
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

try:
    import fcntl
except ImportError:  # Windows: locking degrades to no-op
    fcntl = None  # type: ignore[assignment]

import expert
import fingerprint

APP_DIR = Path(__file__).resolve().parent
DEFAULT_CACHE_DIR = Path(os.environ.get("OMNICRAWL_CACHE_DIR") or (Path.home() / ".cache" / "omnicrawl"))
MAX_CACHE_ENTRIES = 500
MAX_CACHE_TEXT = 100_000
MAX_CACHE_MARKDOWN = 250_000
ENTRY_VERSION = 2


def _iso(ts: float | None = None) -> str:
    return datetime.fromtimestamp(time.time() if ts is None else ts, UTC).isoformat(timespec="seconds")


def _url_key(url: str) -> str:
    canonical = expert.canonicalize_url(url, strip_tracking=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _euid() -> int | None:
    fn = getattr(os, "geteuid", None)
    if fn is None:
        return None
    try:
        return int(fn())
    except Exception:  # noqa: BLE001 - platform fallback when geteuid fails
        return None


# Only fixed, root-owned OS compatibility aliases may appear in an ancestor path.
# Arbitrary symlinks are rejected even when the current runner is root (and would
# therefore own any test-created link). Targets are absolute canonical paths.
_TRUSTED_SYMLINK_ALIASES: dict[str, dict[str, str]] = {
    "darwin": {"/tmp": "/private/tmp", "/var": "/private/var", "/etc": "/private/etc"},
    "linux": {"/bin": "/usr/bin", "/sbin": "/usr/sbin", "/lib": "/usr/lib", "/lib64": "/usr/lib64",
              "/var/run": "/run", "/var/lock": "/run/lock"},
}
_DIR_OPEN_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)


def _trusted_alias_target(current: Path, parent_fd: int, part: str, st: os.stat_result) -> str | None:
    platform_key = "darwin" if sys.platform == "darwin" else ("linux" if sys.platform.startswith("linux") else "")
    expected = _TRUSTED_SYMLINK_ALIASES.get(platform_key, {}).get(posixpath.normpath(os.fspath(current)))
    if not expected or st.st_uid != 0:
        return None
    try:
        raw = os.readlink(part, dir_fd=parent_fd)
    except (OSError, NotImplementedError):
        return None
    if posixpath.isabs(raw):
        resolved = posixpath.normpath(raw)
    else:
        resolved = posixpath.normpath(posixpath.join(posixpath.dirname(posixpath.normpath(os.fspath(current))), raw))
    return expected if resolved == expected else None


def _check_ancestor_stat(st: os.stat_result, current: Path) -> None:
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise OSError(f"缓存路径祖先不是目录: {current}")
    euid = _euid()
    mode = stat.S_IMODE(st.st_mode)
    if euid is not None and st.st_uid not in (euid, 0):
        raise OSError(f"缓存路径祖先所有者异常: {current}")
    if mode & 0o022:
        sticky = bool(st.st_mode & stat.S_ISVTX)
        if not (sticky and st.st_uid == 0):
            raise OSError(f"缓存路径祖先权限过宽（可被其他用户替换）: {current} ({oct(mode)})")


def _open_child_dir(
    parent_fd: int,
    part: str,
    current: Path,
    *,
    create: bool,
    allow_aliases: bool,
) -> int:
    """Open one directory entry relative to a verified parent fd without following links."""
    for _ in range(4):
        try:
            st = os.stat(part, dir_fd=parent_fd, follow_symlinks=False)
        except FileNotFoundError:
            if not create:
                raise FileNotFoundError(errno.ENOENT, "缓存路径祖先不存在", os.fspath(current))
            try:
                os.mkdir(part, 0o700, dir_fd=parent_fd)
            except FileExistsError:
                pass
            try:
                st = os.stat(part, dir_fd=parent_fd, follow_symlinks=False)
            except FileNotFoundError:
                continue
        except OSError as exc:
            raise OSError(f"无法检查缓存路径祖先 {current}: {exc}") from exc
        if stat.S_ISLNK(st.st_mode):
            target = _trusted_alias_target(current, parent_fd, part, st) if allow_aliases else None
            if target is not None:
                target_path = Path(target)
                alias_fd = _walk_dir(target_path, create=False, allow_aliases=False)
                try:
                    alias_st = os.fstat(alias_fd)
                    _check_ancestor_stat(alias_st, target_path)
                    try:
                        followed = os.stat(part, dir_fd=parent_fd)
                    except OSError as exc:
                        raise OSError(f"缓存路径符号链接别名在检查后被移除或替换: {current}") from exc
                    if (followed.st_dev, followed.st_ino) != (alias_st.st_dev, alias_st.st_ino):
                        raise OSError(f"缓存路径符号链接别名在检查后被替换（目标不一致）: {current}")
                    return alias_fd
                except BaseException:
                    os.close(alias_fd)
                    raise
            raise OSError(f"缓存路径包含符号链接祖先: {current}")
        if not stat.S_ISDIR(st.st_mode):
            raise OSError(f"缓存路径祖先不是目录: {current}")
        _check_ancestor_stat(st, current)
        try:
            next_fd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=parent_fd)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP)):
                raise OSError(f"缓存路径包含符号链接祖先: {current}") from exc
            raise OSError(f"缓存路径祖先在检查后被替换: {current}（{exc}）") from exc
        try:
            opened = os.fstat(next_fd)
            if not stat.S_ISDIR(opened.st_mode):
                raise OSError(f"缓存路径祖先不是目录: {current}")
            if (opened.st_dev, opened.st_ino) != (st.st_dev, st.st_ino):
                raise OSError(f"缓存路径祖先在检查后被替换（目录已变化）: {current}")
            _check_ancestor_stat(opened, current)
            return next_fd
        except BaseException:
            os.close(next_fd)
            raise
    raise OSError(f"无法安全打开缓存路径祖先: {current}")


def _walk_dir(path: Path, *, create: bool, allow_aliases: bool = True) -> int:
    """Return a directory fd reached from / one nofollow component at a time."""
    abs_path = Path(os.path.abspath(os.fspath(path)))
    parts = abs_path.parts
    if not parts or parts[0] != os.sep:
        raise OSError(f"缓存路径必须是绝对路径: {abs_path}")
    fd = os.open(os.sep, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0))
    current = Path(os.sep)
    try:
        for part in parts[1:]:
            current = current / part
            next_fd = _open_child_dir(fd, part, current, create=create, allow_aliases=allow_aliases)
            os.close(fd)
            fd = next_fd
        return fd
    except BaseException:
        os.close(fd)
        raise


def _check_ancestors(path: Path) -> None:
    """Validate every existing ancestor component via nofollow directory handles.

    Missing components stop the check (callers that need creation use _walk_dir
    with create=True). No arbitrary symlink is accepted, regardless of ownership.
    """
    abs_path = Path(os.path.abspath(os.fspath(path)))
    parts = abs_path.parts
    if not parts or parts[0] != os.sep:
        raise OSError(f"缓存路径必须是绝对路径: {abs_path}")
    fd = os.open(os.sep, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0))
    current = Path(os.sep)
    try:
        for part in parts[1:]:
            current = current / part
            try:
                next_fd = _open_child_dir(fd, part, current, create=False, allow_aliases=True)
            except FileNotFoundError:
                return
            os.close(fd)
            fd = next_fd
    finally:
        os.close(fd)


def _check_root_stat(st: os.stat_result, root: Path) -> None:
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise OSError("缓存目录必须是真实目录（不能是符号链接）")
    euid = _euid()
    if euid is not None and st.st_uid != euid:
        raise OSError(f"缓存目录所有者不是当前用户: {root}（uid={st.st_uid}）")
    mode = stat.S_IMODE(st.st_mode)
    if mode & 0o077:
        raise OSError(f"缓存目录权限过宽（{oct(mode)}），请先执行 chmod 700: {root}")


def _open_dir_nofollow(path: Path) -> int:
    return os.open(os.fspath(path), _DIR_OPEN_FLAGS)


def _check_entry_stat(st: os.stat_result, *, for_write: bool) -> None:
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise OSError("缓存条目必须是普通文件（不能是符号链接）")
    if st.st_nlink != 1:
        raise OSError("拒绝使用硬链接的缓存条目")
    euid = _euid()
    if euid is not None and st.st_uid != euid:
        raise OSError("缓存条目所有者不是当前用户")
    if stat.S_IMODE(st.st_mode) & 0o077:
        raise OSError("缓存条目权限过宽")


def _write_json_at(dir_fd: int, name: str, data: dict[str, Any], *, mode: int = 0o600) -> None:
    if not name or "/" in name or "\\" in name or name in (".", ".."):
        raise OSError("缓存条目名非法")
    try:
        existing = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        existing = None
    if existing is not None:
        _check_entry_stat(existing, for_write=True)
    temp_name = f".{name}.{os.getpid()}.{secrets.token_hex(8)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(temp_name, flags, mode, dir_fd=dir_fd)
    try:
        os.fchmod(fd, mode)
        handle = os.fdopen(fd, "w", encoding="utf-8")
        fd = -1
        with handle:
            json.dump(data, handle, ensure_ascii=False, indent=2)
            handle.flush()
            stamp = data.get("last_seen")
            if isinstance(stamp, (int, float)) and stamp > 0:
                try:
                    os.utime(handle.fileno(), (float(stamp), float(stamp)))
                except (OSError, NotImplementedError):
                    pass
            os.fsync(handle.fileno())
        # renameat is relative to the same verified root fd and never follows a
        # destination symlink. All metadata work above used the temp fd, so no
        # path lookup happens after the entry becomes visible.
        os.replace(temp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    except Exception:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(temp_name, dir_fd=dir_fd)
        except OSError:
            pass
        raise


def _atomic_write_json(path: Path, data: dict[str, Any], *, mode: int = 0o600) -> None:
    """Atomic write relative to a verified parent directory descriptor."""
    path = Path(os.path.abspath(os.fspath(path)))
    name = path.name
    if not name or name in (os.curdir, os.pardir) or "/" in name or "\\" in name:
        raise OSError("缓存条目名非法")
    dir_fd = _walk_dir(path.parent, create=True, allow_aliases=True)
    try:
        pst = os.fstat(dir_fd)
        if not stat.S_ISDIR(pst.st_mode):
            raise OSError("父路径不是目录")
        _write_json_at(dir_fd, name, data, mode=mode)
    finally:
        os.close(dir_fd)


def response_cache_policy(headers: dict[str, Any] | None) -> tuple[bool, str | None]:
    """Decide whether a 200 response may be stored as a snapshot."""
    normalized = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    cc_raw = normalized.get("cache-control", "")
    directives = [part.strip().lower() for part in cc_raw.split(",") if part.strip()]
    if "no-store" in directives:
        return False, "Cache-Control: no-store"
    if "private" in directives:
        return False, "Cache-Control: private（响应面向单一用户，不写入共享快照）"
    if "no-cache" in directives:
        return False, "Cache-Control: no-cache（不允许直接复用缓存快照）"
    pragma = normalized.get("pragma", "").lower()
    if "no-cache" in pragma:
        return False, "Pragma: no-cache"
    vary = [item.strip().lower() for item in normalized.get("vary", "").split(",") if item.strip()]
    if "*" in vary or any(item in ("cookie", "authorization", "user-agent") for item in vary):
        return False, "Vary 依赖会话/通配请求头"
    if normalized.get("set-cookie"):
        return False, "响应设置 Cookie，不作为公共快照保存"
    return True, None


def should_replace_snapshot(
    previous: dict[str, Any] | None,
    readable: dict[str, Any],
    *,
    min_useful: int = 80,
) -> tuple[bool, str | None]:
    """Keep a good prior snapshot when the new response looks like a wall/error shell."""
    if not previous:
        return True, None
    old_chars = int(previous.get("meaningful_chars") or 0)
    if old_chars < min_useful:
        return True, None
    new_chars = int(readable.get("meaningful_chars") or 0)
    if new_chars < min_useful:
        return False, "新页面缺少有效正文（疑似登录墙/验证页），保留旧快照"
    if new_chars < old_chars * 0.35:
        return False, f"新页面正文从 {old_chars} 骤降到 {new_chars} 字符，保留旧快照"
    link_density = float(readable.get("link_density") or 0.0)
    if link_density > 0.5 and new_chars < old_chars * 0.7:
        return False, "新页面链接占比异常升高，保留旧快照"
    return True, None


def conditional_headers(entry: dict[str, Any] | None) -> dict[str, str]:
    """Build If-None-Match / If-Modified-Since from a cached snapshot."""
    if not entry:
        return {}
    headers: dict[str, str] = {}
    if entry.get("etag"):
        headers["If-None-Match"] = str(entry["etag"])
    if entry.get("last_modified"):
        headers["If-Modified-Since"] = str(entry["last_modified"])
    return headers


def build_entry(
    url: str,
    readable: dict[str, Any],
    *,
    status: int | None,
    etag: str = "",
    last_modified: str = "",
    previous: dict[str, Any] | None = None,
    now: float | None = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Create a bounded cache snapshot from readable extraction output."""
    now_ts = time.time() if now is None else now
    text = str(readable.get("text") or "")
    markdown = str(readable.get("markdown") or "")
    entry: dict[str, Any] = {
        "version": ENTRY_VERSION,
        "url": url,
        "etag": (etag or "").strip(),
        "last_modified": (last_modified or "").strip(),
        "status": status,
        "content_sha256": fingerprint.content_sha256(text),
        "simhash": str(fingerprint.simhash64(text)),
        "title": readable.get("title"),
        "byline": readable.get("byline"),
        "excerpt": readable.get("excerpt"),
        "description": readable.get("description"),
        "text_chars": len(text),
        "meaningful_chars": int(readable.get("meaningful_chars") or 0),
        "word_count": int(readable.get("word_count") or 0),
        "cjk_chars": int(readable.get("cjk_chars") or 0),
        "latin_words": int(readable.get("latin_words") or 0),
        "reading_minutes": readable.get("reading_minutes") or 0.0,
        "link_density": readable.get("link_density") or 0.0,
        "text": text[:MAX_CACHE_TEXT],
        "text_truncated": len(text) > MAX_CACHE_TEXT,
        "markdown": markdown[:MAX_CACHE_MARKDOWN],
        "markdown_truncated": len(markdown) > MAX_CACHE_MARKDOWN,
        "fetched_at": _iso(now_ts),
        "last_seen": now_ts,
        "last_seen_at": _iso(now_ts),
        "last_status": status,
        "runs": int((previous or {}).get("runs") or 0) + 1,
        "changes": int((previous or {}).get("changes") or 0)
        + (1 if previous and previous.get("content_sha256") != fingerprint.content_sha256(text) else 0),
        "first_seen": str((previous or {}).get("first_seen") or _iso(now_ts)),
    }
    if extra:
        for key, value in extra.items():
            if key not in entry:
                entry[key] = value
    return entry


def touch_entry(entry: dict[str, Any], *, status: int | None = None, now: float | None = None) -> dict[str, Any]:
    """Refresh a cached snapshot after a 304 Not Modified response."""
    now_ts = time.time() if now is None else now
    updated = dict(entry)
    updated["last_seen"] = now_ts
    updated["last_seen_at"] = _iso(now_ts)
    updated["runs"] = int(entry.get("runs") or 0) + 1
    updated["last_status"] = 304 if status is None else status
    return updated


class HttpCache:
    """Small private JSON cache rooted at ``state/cache`` (mode 700, files 600).

    Path hardening: every operation opens the root with O_DIRECTORY|O_NOFOLLOW,
    verifies owner and exact permissions, then works relative to that directory
    descriptor (dir_fd) so a parent-path swap cannot redirect reads/writes. The
    root inode is pinned for the lifetime of this instance; replacement is refused.
    """

    def __init__(
        self,
        root: Path | str | None = None,
        *,
        enabled: bool = True,
        max_entries: int = MAX_CACHE_ENTRIES,
    ):
        self.root = Path(root) if root else Path(DEFAULT_CACHE_DIR)
        self.enabled = bool(enabled)
        self.max_entries = max(1, int(max_entries))
        self._root_identity: tuple[int, int] | None = None
        self._perf_lock = threading.Lock()
        self.hits = 0
        self.misses = 0
        self.writes = 0
        self.evictions = 0

    def _bump(self, name: str, amount: int = 1) -> None:
        with self._perf_lock:
            setattr(self, name, getattr(self, name) + amount)

    def perf_counters(self) -> dict[str, Any]:
        with self._perf_lock:
            hits, misses = self.hits, self.misses
        total = hits + misses
        return {
            "hits": hits,
            "misses": misses,
            "writes": self.writes,
            "evictions": self.evictions,
            "hit_rate": round(hits / total, 4) if total else None,
        }

    def _abs_root(self) -> Path:
        return Path(os.path.abspath(os.fspath(self.root)))

    def _path(self, url: str) -> Path:
        return self.root / f"{_url_key(url)}.json"

    def _ensure_root(self) -> None:
        fd = self._open_root(create=True)
        os.close(fd)

    def _open_root(self, *, create: bool) -> int:
        abs_root = self._abs_root()
        if not abs_root.name or abs_root.name in (os.curdir, os.pardir):
            raise OSError(f"缓存目录不能是文件系统根目录: {abs_root}")
        parent_fd = _walk_dir(abs_root.parent, create=create, allow_aliases=True)
        root_fd = -1
        try:
            try:
                st = os.stat(abs_root.name, dir_fd=parent_fd, follow_symlinks=False)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(abs_root.name, 0o700, dir_fd=parent_fd)
                except FileExistsError:
                    pass
                st = os.stat(abs_root.name, dir_fd=parent_fd, follow_symlinks=False)
            _check_root_stat(st, abs_root)
            try:
                root_fd = os.open(abs_root.name, _DIR_OPEN_FLAGS, dir_fd=parent_fd)
            except OSError as exc:
                raise OSError(f"缓存目录在检查后被替换（无法安全打开）: {abs_root}（{exc}）") from exc
            opened = os.fstat(root_fd)
            _check_root_stat(opened, abs_root)
            if (opened.st_dev, opened.st_ino) != (st.st_dev, st.st_ino):
                raise OSError("缓存目录在检查后被替换（inode 变化），已拒绝访问")
            identity = (opened.st_dev, opened.st_ino)
            with self._perf_lock:
                if self._root_identity is None:
                    self._root_identity = identity
                elif self._root_identity != identity:
                    raise OSError("缓存目录在运行期间被替换（inode 变化），已拒绝访问")
            try:
                at_path = os.lstat(abs_root)
            except OSError as exc:
                raise OSError("缓存目录在打开后被移除或替换") from exc
            if (at_path.st_dev, at_path.st_ino) != identity:
                raise OSError("缓存目录在检查后被替换（路径与已打开目录不一致）")
        except BaseException:
            if root_fd >= 0:
                os.close(root_fd)
            raise
        finally:
            os.close(parent_fd)
        return root_fd

    @contextmanager
    def _lock(self):
        dir_fd = self._open_root(create=True)
        handle = None
        try:
            flags = os.O_RDWR | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
            lock_fd = os.open(".lock", flags, 0o600, dir_fd=dir_fd)
            try:
                st = os.fstat(lock_fd)
                _check_entry_stat(st, for_write=True)
                os.fchmod(lock_fd, 0o600)
                handle = os.fdopen(lock_fd, "a+", encoding="utf-8")
            except Exception:
                os.close(lock_fd)
                raise
            if fcntl is not None:
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            try:
                yield dir_fd
            finally:
                if fcntl is not None:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
                handle.close()
        finally:
            os.close(dir_fd)

    def load(self, url: str) -> dict[str, Any] | None:
        if not self.enabled:
            return None
        result = self._load_raw(url)
        self._bump("hits" if result is not None else "misses")
        return result

    def _load_raw(self, url: str) -> dict[str, Any] | None:
        try:
            dir_fd = self._open_root(create=False)
        except OSError:
            return None
        fd = -1
        try:
            name = self._path(url).name
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
            try:
                fd = os.open(name, flags, dir_fd=dir_fd)
            except OSError:
                return None
            try:
                st = os.fstat(fd)
                _check_entry_stat(st, for_write=False)
                if st.st_size > 2_000_000:
                    return None
                with os.fdopen(fd, "r", encoding="utf-8") as handle:
                    fd = -1
                    raw = json.loads(handle.read(2_000_001))
            except (OSError, json.JSONDecodeError, ValueError, UnicodeDecodeError):
                return None
        finally:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
            os.close(dir_fd)
        if not isinstance(raw, dict) or raw.get("version") != ENTRY_VERSION:
            return None
        expected = expert.canonicalize_url(url, strip_tracking=True)
        try:
            stored = expert.canonicalize_url(str(raw.get("url") or ""), strip_tracking=True)
        except Exception:  # noqa: BLE001 - malformed cached URL treated as cache miss
            return None
        if stored != expected:
            return None
        return raw

    def save(self, url: str, entry: dict[str, Any]) -> None:
        if not self.enabled:
            return
        payload = dict(entry)
        payload.setdefault("version", ENTRY_VERSION)
        payload["url"] = expert.canonicalize_url(url, strip_tracking=True)
        name = self._path(url).name
        with self._lock() as dir_fd:
            _write_json_at(dir_fd, name, payload)
            self._bump("writes")
            self._evict(dir_fd)

    def _evict(self, dir_fd: int | None = None) -> None:
        close_after = False
        if dir_fd is None:
            try:
                dir_fd = self._open_root(create=False)
            except OSError:
                return
            close_after = True
        try:
            try:
                names = [n for n in os.listdir(dir_fd) if n.endswith(".json")]
            except OSError:
                return
            stamped: list[tuple[float, str]] = []
            euid = _euid()
            for name in names:
                try:
                    st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
                except OSError:
                    continue
                if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                    continue
                if euid is not None and st.st_uid != euid:
                    continue
                if stat.S_IMODE(st.st_mode) & 0o077:
                    continue
                stamped.append((st.st_mtime, name))
            if len(stamped) <= self.max_entries:
                return
            stamped.sort(key=lambda item: item[0], reverse=True)
            for _, name in stamped[self.max_entries:]:
                try:
                    os.unlink(name, dir_fd=dir_fd)
                    self._bump("evictions")
                except OSError:
                    pass
        finally:
            if close_after:
                os.close(dir_fd)

    def stats(self) -> dict[str, Any]:
        try:
            dir_fd = self._open_root(create=False)
        except FileNotFoundError:
            return {"root": str(self.root), "entries": 0, "bytes": 0, "enabled": self.enabled, **self.perf_counters()}
        except OSError as exc:
            return {"root": str(self.root), "entries": 0, "bytes": 0, "enabled": self.enabled, "error": str(exc), **self.perf_counters()}
        entries = 0
        size = 0
        euid = _euid()
        try:
            for name in os.listdir(dir_fd):
                if not name.endswith(".json"):
                    continue
                try:
                    st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
                except OSError:
                    continue
                if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                    continue
                if euid is not None and st.st_uid != euid:
                    continue
                if stat.S_IMODE(st.st_mode) & 0o077:
                    continue
                entries += 1
                size += st.st_size
        except OSError as exc:
            return {"root": str(self.root), "entries": entries, "bytes": size, "enabled": self.enabled, "error": str(exc), **self.perf_counters()}
        finally:
            os.close(dir_fd)
        return {"root": str(self.root), "entries": entries, "bytes": size, "enabled": self.enabled, **self.perf_counters()}
