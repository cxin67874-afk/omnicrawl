#!/usr/bin/env python3
"""Real local performance measurements shared by OmniCrawl entry points."""

from __future__ import annotations

import ctypes
import os
import sys
import threading
import time
from typing import Any

try:
    import resource
except ImportError:  # pragma: no cover - Windows fallback
    resource = None  # type: ignore[assignment]

try:
    import psutil
except Exception:  # noqa: BLE001  # pragma: no cover - optional dependency may fail on import in any way
    psutil = None  # type: ignore[assignment]


def _ru_maxrss_bytes(value: int) -> int:
    # macOS reports bytes, Linux/BSD report KiB.
    return int(value) if sys.platform == "darwin" else int(value) * 1024


def usage_snapshot() -> dict[str, Any]:
    """Snapshot CPU time and peak RSS counters (stdlib only)."""
    out: dict[str, Any] = {
        "self_cpu_s": 0.0,
        "children_cpu_s": 0.0,
        "self_max_rss_bytes": 0,
        "children_max_rss_bytes": 0,
    }
    if resource is not None:
        try:
            own = resource.getrusage(resource.RUSAGE_SELF)
            out["self_cpu_s"] = float(own.ru_utime + own.ru_stime)
            out["self_max_rss_bytes"] = _ru_maxrss_bytes(int(own.ru_maxrss))
        except Exception:  # noqa: BLE001, S110 - rusage snapshots are best-effort metrics
            pass
        try:
            children = resource.getrusage(resource.RUSAGE_CHILDREN)
            out["children_cpu_s"] = float(children.ru_utime + children.ru_stime)
            out["children_max_rss_bytes"] = _ru_maxrss_bytes(int(children.ru_maxrss))
        except Exception:  # noqa: BLE001, S110 - rusage snapshots are best-effort metrics
            pass
    return out


class _DarwinProcTaskInfo(ctypes.Structure):
    _fields_ = [
        ("pti_virtual_size", ctypes.c_uint64),
        ("pti_resident_size", ctypes.c_uint64),
        ("pti_total_user", ctypes.c_uint64),
        ("pti_total_system", ctypes.c_uint64),
        ("pti_threads_user", ctypes.c_uint64),
        ("pti_threads_system", ctypes.c_uint64),
        ("pti_policy", ctypes.c_int32),
        ("pti_faults", ctypes.c_int32),
        ("pti_pageins", ctypes.c_int32),
        ("pti_cow_faults", ctypes.c_int32),
        ("pti_messages_sent", ctypes.c_int32),
        ("pti_messages_received", ctypes.c_int32),
        ("pti_syscalls_mach", ctypes.c_int32),
        ("pti_syscalls_unix", ctypes.c_int32),
        ("pti_csw", ctypes.c_int32),
        ("pti_threadnum", ctypes.c_int32),
        ("pti_numrunning", ctypes.c_int32),
        ("pti_priority", ctypes.c_int32),
    ]


_DARWIN_PROCTASKINFO = 4
_DARWIN_PIDTASKINFO_BYTES = 96
_darwin_libproc: Any = None
_darwin_libproc_checked = False


def _darwin_current_rss_bytes() -> int | None:
    """Resident size on macOS via libproc (stdlib ctypes, no subprocess)."""
    global _darwin_libproc, _darwin_libproc_checked
    try:
        if not _darwin_libproc_checked:
            _darwin_libproc_checked = True
            lib = ctypes.CDLL("/usr/lib/libproc.dylib")
            lib.proc_pidinfo.argtypes = [
                ctypes.c_int, ctypes.c_int, ctypes.c_uint64,
                ctypes.c_void_p, ctypes.c_int,
            ]
            lib.proc_pidinfo.restype = ctypes.c_int
            _darwin_libproc = lib
        if _darwin_libproc is None or ctypes.sizeof(_DarwinProcTaskInfo) != _DARWIN_PIDTASKINFO_BYTES:
            return None
        info = _DarwinProcTaskInfo()
        got = _darwin_libproc.proc_pidinfo(
            os.getpid(), _DARWIN_PROCTASKINFO, 0, ctypes.byref(info), ctypes.sizeof(info),
        )
        if got != ctypes.sizeof(info):
            return None
        value = int(info.pti_resident_size)
        return value if value > 0 else None
    except (AttributeError, OSError, TypeError, ValueError, ctypes.ArgumentError):
        return None


def current_rss_bytes() -> int | None:
    if psutil is not None:
        try:
            return int(psutil.Process(os.getpid()).memory_info().rss)
        except Exception:  # noqa: BLE001, S110 - fall back to libproc or /proc below
            pass
    if sys.platform == "darwin":
        measured = _darwin_current_rss_bytes()
        if measured is not None:
            return measured
    try:
        with open("/proc/self/statm", "r", encoding="ascii") as handle:
            pages = int(handle.read().split()[1])
        return pages * os.sysconf("SC_PAGE_SIZE")
    except Exception:  # noqa: BLE001 - RSS is optional where /proc or sysconf is unavailable
        return None


def process_metrics(started: float | None = None) -> dict[str, Any]:
    """Current process CPU time and RSS peak/current values."""
    snap = usage_snapshot()
    wall = round(time.perf_counter() - started, 4) if started is not None else None
    cpu = round(snap["self_cpu_s"], 4)
    rss = current_rss_bytes()
    return {
        "wall_s": wall,
        "cpu_time_s": cpu,
        "cpu_utilization_pct": round(cpu / wall * 100.0, 2) if wall and wall > 0 else None,
        "rss_bytes": rss,
        "peak_rss_bytes": int(snap["self_max_rss_bytes"] or 0),
        "peak_rss_mb": round((snap["self_max_rss_bytes"] or 0) / 1048576, 2),
    }


def build_performance(
    wall_s: float,
    before: dict[str, Any],
    after: dict[str, Any],
    *,
    pages: int | None = None,
    successes: int | None = None,
    cache_stats: dict[str, Any] | None = None,
    download_bytes: int | None = None,
    download_s: float | None = None,
    children_peak_rss_bytes: int | None = None,
    note: str | None = None,
) -> dict[str, Any]:
    wall = max(0.0, float(wall_s))
    cpu_delta = max(
        0.0,
        (float(after.get("self_cpu_s", 0.0)) - float(before.get("self_cpu_s", 0.0)))
        + (float(after.get("children_cpu_s", 0.0)) - float(before.get("children_cpu_s", 0.0))),
    )
    peak_candidates = [
        int(after.get("self_max_rss_bytes") or 0),
        int(after.get("children_max_rss_bytes") or 0),
        int(children_peak_rss_bytes or 0),
    ]
    peak = max(peak_candidates)
    perf: dict[str, Any] = {
        "elapsed_s": round(wall, 4),
        "cpu_time_s": round(cpu_delta, 4),
        "cpu_utilization_pct": round(cpu_delta / wall * 100.0, 2) if wall > 0 else None,
        "peak_rss_bytes": peak,
        "peak_rss_mb": round(peak / 1048576, 2),
        "measurement": "local wall clock + process rusage/psutil; CPU may exceed 100% on multi-core",
    }
    if pages is not None:
        perf["pages"] = int(pages)
        if successes is not None:
            perf["successes"] = int(successes)
            perf["success_rate"] = round(int(successes) / pages, 4) if pages > 0 else None
        perf["page_throughput_per_s"] = round(pages / wall, 4) if wall > 0 else None
    if cache_stats:
        hits = int(cache_stats.get("hits") or 0)
        misses = int(cache_stats.get("misses") or 0)
        perf["cache"] = {
            "hits": hits,
            "misses": misses,
            "hit_rate": round(hits / (hits + misses), 4) if (hits + misses) else None,
        }
        perf["cache_hit_rate"] = perf["cache"]["hit_rate"]
    if download_bytes is not None:
        perf["download_bytes"] = int(download_bytes)
        if download_s is not None and download_s > 0:
            perf["download_speed_bytes_per_s"] = round(int(download_bytes) / float(download_s), 2)
            perf["download_speed_mbps"] = round(int(download_bytes) * 8 / float(download_s) / 1_000_000, 3)
    if note:
        perf["note"] = note
    return perf


class ChildProcessMonitor:
    """Sample a child process tree's RSS while it runs (best effort, psutil)."""

    def __init__(self, pid: int, interval: float = 0.05) -> None:
        self.pid = int(pid)
        self.interval = interval
        self.peak_rss_bytes = 0
        self.samples = 0
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="omni-rss-monitor", daemon=True)

    def start(self) -> ChildProcessMonitor:
        if psutil is not None:
            self._thread.start()
        return self

    def _sample(self) -> None:
        if psutil is None:
            return
        try:
            root = psutil.Process(self.pid)
            total = root.memory_info().rss
            for child in root.children(recursive=True):
                try:
                    total += child.memory_info().rss
                except Exception:  # noqa: BLE001, S110 - a child may exit between listing and sampling
                    pass
            self.peak_rss_bytes = max(self.peak_rss_bytes, int(total))
            self.samples += 1
        except Exception:  # noqa: BLE001, S110 - RSS monitoring is best-effort and must not break the crawl
            pass

    def _run(self) -> None:
        while not self._stop.is_set():
            self._sample()
            self._stop.wait(self.interval)

    def stop(self) -> int:
        self._stop.set()
        if self._thread.is_alive():
            self._thread.join(timeout=1.0)
        return self.peak_rss_bytes
