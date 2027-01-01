"""Regression tests for the v0.4.2 QA cache symlink-ancestor findings.

Covers root-runner ownership (where test-created symlinks are root-owned),
nested/user-created symlink ancestors, deterministic TOCTOU swaps around
directory open and post-rename metadata, temp-file cleanup and normal reads.
"""

from __future__ import annotations

import os
import shutil
import stat
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import cache

URL = "https://example.test/v0421-cache"


class _RootStat:
    """Pretend a stat result belongs to uid 0 (root runner simulation)."""

    def __init__(self, real: os.stat_result):
        self._real = real
        self.st_uid = 0

    def __getattr__(self, name):
        return getattr(self._real, name)


def _root_wrapper(fn):
    def wrapper(*args, **kwargs):
        return _RootStat(fn(*args, **kwargs))

    return wrapper


class CacheQaRegressionTests(unittest.TestCase):
    def _entry(self, url: str = URL, text: str = "hello", last_seen: float = 100.0):
        return {"version": cache.ENTRY_VERSION, "url": url, "text": text, "last_seen": last_seen}

    def test_root_owned_arbitrary_parent_symlink_is_rejected(self):
        """When running as root every test-created symlink has st_uid=0.

        The old code allowed *any* root-owned symlink ancestor; the fixed code
        only allows the fixed OS aliases (e.g. macOS /var -> private/var).
        """
        real_stat, real_lstat, real_fstat = os.stat, os.lstat, os.fstat
        with tempfile.TemporaryDirectory(prefix="omni-qa-rootlink-") as tmp:
            base = Path(tmp)
            real = base / "real-parent"
            real.mkdir()
            real.chmod(0o700)
            link = base / "linked-parent"
            link.symlink_to(real, target_is_directory=True)
            c = cache.HttpCache(link / "cache")
            with patch.object(cache, "_euid", return_value=0), \
                    patch.object(os, "stat", side_effect=_root_wrapper(real_stat)), \
                    patch.object(os, "lstat", side_effect=_root_wrapper(real_lstat)), \
                    patch.object(os, "fstat", side_effect=_root_wrapper(real_fstat)):
                with self.assertRaises(OSError) as raised:
                    c.save(URL, self._entry(text="ESCAPED"))
                self.assertIn("符号链接祖先", str(raised.exception))
                self.assertIn("linked-parent", str(raised.exception))
                self.assertFalse((real / "cache").exists(), "must not create cache in symlink target")
                self.assertIsNone(c.load(URL))
                self.assertIn("符号链接祖先", c.stats().get("error", ""))
                with self.assertRaises(OSError):
                    cache._atomic_write_json(link / "atomic.json", {"x": 1})
            self.assertEqual(list(real.iterdir()), [], "target directory must stay untouched")

    def test_nested_user_symlink_ancestors_are_rejected(self):
        with tempfile.TemporaryDirectory(prefix="omni-qa-nested-") as tmp:
            base = Path(tmp)
            victim = base / "victim"
            victim.mkdir()
            victim.chmod(0o700)
            real = base / "real"
            (real / "sub").mkdir(parents=True)
            real.chmod(0o700)
            (real / "sub").chmod(0o700)
            # Chain 1: intermediate link inside an otherwise real ancestor chain.
            link = real / "sub" / "linked"
            link.symlink_to(victim, target_is_directory=True)
            c = cache.HttpCache(link / "cache")
            with self.assertRaises(OSError) as raised:
                c.save(URL, self._entry(text="ESCAPED"))
            self.assertIn("符号链接祖先", str(raised.exception))
            self.assertIsNone(c.load(URL))
            self.assertIn("符号链接祖先", c.stats().get("error", ""))
            with self.assertRaises(OSError):
                cache._atomic_write_json(link / "atomic.json", {"x": 1})
            self.assertEqual(list(victim.iterdir()), [])

            # Chain 2: multiple nested symlinks; must be rejected at the first one.
            mid = base / "mid"
            mid.symlink_to(real, target_is_directory=True)
            outer = base / "outer"
            outer.symlink_to(mid, target_is_directory=True)
            c2 = cache.HttpCache(outer / "sub" / "cache")
            with self.assertRaises(OSError) as raised2:
                c2.save(URL, self._entry(text="ESCAPED"))
            self.assertIn("符号链接祖先", str(raised2.exception))
            with patch.object(cache, "_euid", return_value=0), self.assertRaises(OSError):
                # Even a fake-root owner cannot turn an arbitrary nested link into an allowed alias.
                cache._atomic_write_json(outer / "sub" / "atomic.json", {"x": 1})
            self.assertEqual(list(victim.iterdir()), [])

    def test_trusted_macos_linux_alias_still_allows_normal_cache_io(self):
        if not os.path.isdir("/tmp"):
            self.skipTest("/tmp unavailable")
        logical_root = Path("/tmp") / f"omni-qa-alias-{os.getpid()}-{time.monotonic_ns()}"
        logical_root.mkdir(mode=0o700)
        try:
            c = cache.HttpCache(logical_root / "cache")
            c.save(URL, self._entry())
            self.assertTrue((logical_root / "cache").is_dir())
            self.assertEqual(c.load(URL)["text"], "hello")
            stats = c.stats()
            self.assertEqual(stats["entries"], 1)
            self.assertNotIn("error", stats)
        finally:
            shutil.rmtree(logical_root, ignore_errors=True)

    def test_ancestor_swapped_to_symlink_before_open_is_refused(self):
        with tempfile.TemporaryDirectory(prefix="omni-qa-race-symlink-") as tmp:
            base = Path(tmp)
            base.chmod(0o700)
            parent = base / "race-parent"
            (parent / "sub").mkdir(parents=True)
            parent.chmod(0o700)
            (parent / "sub").chmod(0o700)
            moved = base / "original-moved"
            attacker = base / "attacker"
            (attacker / "sub").mkdir(parents=True)
            attacker.chmod(0o700)
            (attacker / "sub").chmod(0o700)
            real_open = cache.os.open
            fired = {"done": False}

            def racing_open(path, flags, *args, **kwargs):
                if not fired["done"] and path == "race-parent" and kwargs.get("dir_fd") is not None:
                    fired["done"] = True
                    parent.rename(moved)
                    parent.symlink_to(attacker, target_is_directory=True)
                return real_open(path, flags, *args, **kwargs)

            with patch.object(cache.os, "open", side_effect=racing_open), self.assertRaises(OSError) as raised:
                cache._atomic_write_json(parent / "sub" / "new.json", {"x": 1})
            self.assertTrue(fired["done"], "race injection point must be reached")
            self.assertEqual(list((attacker / "sub").iterdir()), [], "attacker target must receive nothing")
            self.assertFalse((moved / "sub" / "new.json").exists())
            self.assertTrue(any(token in str(raised.exception) for token in ("符号链接", "替换")))

    def test_http_cache_save_parent_swapped_to_symlink_before_open_is_refused(self):
        """HttpCache.save must not escape through an ancestor swapped during open."""
        with tempfile.TemporaryDirectory(prefix="omni-qa-race-save-") as tmp:
            base = Path(tmp)
            base.chmod(0o700)
            parent = base / "race-parent"
            parent.mkdir(mode=0o700)
            moved = base / "original-moved"
            attacker = base / "attacker"
            attacker.mkdir(mode=0o700)
            c = cache.HttpCache(parent / "cache")
            real_open = cache.os.open
            fired = {"done": False}

            def racing_open(path, flags, *args, **kwargs):
                if not fired["done"] and path == "race-parent" and kwargs.get("dir_fd") is not None:
                    fired["done"] = True
                    parent.rename(moved)
                    parent.symlink_to(attacker, target_is_directory=True)
                return real_open(path, flags, *args, **kwargs)

            with patch.object(cache.os, "open", side_effect=racing_open), self.assertRaises(OSError) as raised:
                c.save(URL, self._entry(text="ESCAPED"))
            self.assertTrue(fired["done"], "race injection point must be reached")
            self.assertTrue(any(token in str(raised.exception) for token in ("符号链接", "替换")))
            self.assertEqual(list(attacker.iterdir()), [], "attacker directory must stay untouched")
            self.assertFalse((moved / "cache").exists())

    def test_ancestor_replaced_by_real_directory_before_open_detected(self):
        with tempfile.TemporaryDirectory(prefix="omni-qa-race-dir-") as tmp:
            base = Path(tmp)
            base.chmod(0o700)
            parent = base / "race-parent"
            (parent / "sub").mkdir(parents=True)
            parent.chmod(0o700)
            (parent / "sub").chmod(0o700)
            moved = base / "original-moved"
            replacement = base / "replacement"
            (replacement / "sub").mkdir(parents=True)
            replacement.chmod(0o700)
            (replacement / "sub").chmod(0o700)
            real_open = cache.os.open
            fired = {"done": False}

            def racing_open(path, flags, *args, **kwargs):
                if not fired["done"] and path == "race-parent" and kwargs.get("dir_fd") is not None:
                    fired["done"] = True
                    parent.rename(moved)
                    replacement.rename(parent)
                return real_open(path, flags, *args, **kwargs)

            with patch.object(cache.os, "open", side_effect=racing_open), self.assertRaises(OSError) as raised:
                cache._atomic_write_json(parent / "sub" / "new.json", {"x": 1})
            self.assertTrue(fired["done"])
            self.assertIn("替换", str(raised.exception))
            self.assertEqual(list((parent / "sub").iterdir()), [], "replacement directory must stay empty")
            self.assertFalse((moved / "sub" / "new.json").exists())

    def test_post_rename_symlink_swap_cannot_touch_victim_metadata(self):
        with tempfile.TemporaryDirectory(prefix="omni-qa-race-meta-") as tmp:
            base = Path(tmp)
            root = base / "cache"
            victim = base / "victim.json"
            victim.write_text('{"victim": true}', encoding="utf-8")
            victim.chmod(0o644)
            old_time = 1_000_000_000
            os.utime(victim, (old_time, old_time))
            before = victim.stat()
            c = cache.HttpCache(root)
            real_replace = cache.os.replace
            fired = {"done": False, "temp_mode": None, "temp_uid": None, "temp_nlink": None}

            def racing_replace(src, dst, *, src_dir_fd=None, dst_dir_fd=None):
                if not fired["done"] and str(dst).endswith(".json"):
                    fired["done"] = True
                    temp_st = os.stat(src, dir_fd=src_dir_fd, follow_symlinks=False)
                    fired["temp_mode"] = stat.S_IMODE(temp_st.st_mode)
                    fired["temp_uid"] = temp_st.st_uid
                    fired["temp_nlink"] = temp_st.st_nlink
                    self.assertTrue(src.startswith(".") and src.endswith(".tmp"))
                    result = real_replace(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)
                    # Attacker swaps the just-published entry for a symlink to the victim.
                    os.unlink(dst, dir_fd=dst_dir_fd)
                    os.symlink(str(victim), dst, dir_fd=dst_dir_fd)
                    return result
                return real_replace(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

            stamp = time.time() - 10
            with patch.object(cache.os, "replace", side_effect=racing_replace):
                c.save(URL, self._entry(text="NEW", last_seen=stamp))
            self.assertTrue(fired["done"])
            self.assertEqual(fired["temp_mode"], 0o600)
            self.assertEqual(fired["temp_uid"], os.geteuid())
            self.assertEqual(fired["temp_nlink"], 1)
            after = victim.stat()
            self.assertEqual(victim.read_text(encoding="utf-8"), '{"victim": true}')
            self.assertEqual(stat.S_IMODE(after.st_mode), 0o644, "victim permissions must not be chmod'ed via swap")
            self.assertEqual(after.st_mtime_ns, before.st_mtime_ns, "victim mtime must not be touched via swap")
            entry = root / c._path(URL).name
            self.assertTrue(entry.is_symlink())
            self.assertIsNone(c.load(URL))
            self.assertFalse(any(p.name.endswith(".tmp") for p in root.iterdir()), "no temp files may remain")

    def test_failed_replace_cleans_temp_and_preserves_previous_entry(self):
        with tempfile.TemporaryDirectory(prefix="omni-qa-cleanup-") as tmp:
            root = Path(tmp) / "cache"
            c = cache.HttpCache(root)
            c.save(URL, self._entry(text="old", last_seen=123456789.5))
            entry = root / c._path(URL).name
            self.assertEqual(c.load(URL)["text"], "old")
            self.assertAlmostEqual(entry.stat().st_mtime, 123456789.5, places=2)
            with patch.object(cache.os, "replace", side_effect=OSError("injected replace failure")), self.assertRaises(OSError):
                c.save(URL, self._entry(text="new", last_seen=time.time()))
            self.assertEqual(c.load(URL)["text"], "old")
            leftovers = [p.name for p in root.iterdir() if p.name.endswith(".tmp")]
            self.assertEqual(leftovers, [])

            # Normal overwrite after recovery still works and stays private.
            c.save(URL, self._entry(text="newer", last_seen=time.time() + 20))
            self.assertEqual(c.load(URL)["text"], "newer")
            self.assertEqual(stat.S_IMODE(entry.stat().st_mode), 0o600)
            self.assertEqual(c.stats()["entries"], 1)


if __name__ == "__main__":
    unittest.main()
