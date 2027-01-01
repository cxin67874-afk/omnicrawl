"""Phase 2 tests: durable SiteBrain pacing, circuit breaker, memory pressure, paths."""

import itertools
import json
import os
import random
import sqlite3
import stat
import sys
import tempfile
import unittest
from dataclasses import asdict
from email.utils import formatdate
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import brain
import signals

GOOD_TEXT = (
    "分布式爬虫需要在采集效率与站点礼貌之间保持平衡，合理控制请求节奏，"
    "尊重站长设置的抓取规则，避免给普通访问者造成额外压力。"
) * 20
LOW = signals.assess_page(text="太短了")
GOOD = signals.assess_page(text=GOOD_TEXT)
SOFT = signals.assess_page("Just a moment... Checking your browser before accessing. Verify you are human.")
SOFT_CN = signals.assess_page("<html><head><title>安全验证</title></head><body>请完成安全验证</body></html>")
LOGIN = signals.assess_page("Sign in to continue. Please log in to view this members only article.")
DROP = signals.assess_page(text="正" * 300, meaningful_chars=300, previous_chars=2000)


class FakeClock:
    def __init__(self, now=1_800_000_000.0):
        self.now = float(now)

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += float(seconds)
        return self.now


class FixedRng:
    def __init__(self, value):
        self.value = value
        self.calls = 0

    def uniform(self, low, high):
        self.calls += 1
        self.last_range = (low, high)
        return self.value


class BrainTestCase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="omni-brain-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.db = self.root / "brain.sqlite3"
        self.clock = FakeClock()

    def make(self, **kwargs):
        kwargs.setdefault("db_path", self.db)
        kwargs.setdefault("clock", self.clock)
        kwargs.setdefault("soft_memory_bytes", None)
        kwargs.setdefault("memory_sampler", lambda: None)
        instance = brain.SiteBrain(**kwargs)
        self.addCleanup(instance.close)
        return instance

    def observe_ok(self, instance, host="site.test", elapsed=0.1, **extra):
        return instance.observe(host, brain.HostObservation(status=200, elapsed_s=elapsed, **extra))


class StoreTests(BrainTestCase):
    def test_schema_permissions_wal_and_required_columns(self):
        with brain.SiteBrain(db_path=self.db, clock=self.clock, soft_memory_bytes=None) as instance:
            self.assertEqual(instance.store.pragma("journal_mode"), "wal")
            self.assertEqual(instance.store.pragma("foreign_keys"), 1)
            self.assertEqual(instance.store.pragma("synchronous"), 1)
            self.assertEqual(instance.store.schema_version(), brain.SCHEMA_VERSION)
            self.assertEqual(stat.S_IMODE(self.root.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(self.db.stat().st_mode), 0o600)
            for suffix in ("-wal", "-shm", "-journal"):
                sidecar = Path(f"{self.db}{suffix}")
                if sidecar.exists():
                    self.assertEqual(stat.S_IMODE(sidecar.stat().st_mode), 0o600)
            self.assertEqual(instance.status()["db_path"], str(self.db))
        with sqlite3.connect(self.db) as conn:
            host_columns = {row[1] for row in conn.execute("PRAGMA table_info(host_profiles)")}
            path_columns = {row[1] for row in conn.execute("PRAGMA table_info(path_profiles)")}
            tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertTrue({
            "host", "safe_delay_s", "slow_rtt_s", "rtt_m2", "rtt_count", "state", "cooldown_until_ts",
            "consecutive_opens", "etag_supported", "soft_blocks", "http_429s", "http_403s", "updated_ts",
        } <= host_columns)
        self.assertTrue({
            "host", "skeleton", "requests", "useful_pages", "near_dupes", "avg_chars", "js_render_hit_rate", "prune_flag",
        } <= path_columns)
        self.assertTrue({"host_profiles", "path_profiles", "decision_log", "schema_meta"} <= tables)

    def test_wal_sidecar_file_permissions_while_open_after_write(self):
        instance = self.make()
        instance.observe("site.test", brain.HostObservation(status=200, elapsed_s=0.1))
        wal = Path(f"{self.db}-wal")
        self.assertTrue(wal.exists())
        self.assertEqual(stat.S_IMODE(wal.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.db.stat().st_mode), 0o600)
        instance.close()
        self.assertTrue(instance.store.closed)
        with self.assertRaises(RuntimeError):
            _ = instance.store.connection

    def test_default_path_honours_state_dir_override_and_creates_private_dir(self):
        with patch.dict(os.environ, {"OMNICRAWL_STATE_DIR": str(self.root)}):
            self.assertEqual(brain.default_db_path(), self.root / "brain.sqlite3")
            with brain.SiteBrain(clock=self.clock, soft_memory_bytes=None) as instance:
                self.assertEqual(instance.store.path, self.root / "brain.sqlite3")
                self.assertEqual(stat.S_IMODE(self.root.stat().st_mode), 0o700)
                self.assertEqual(stat.S_IMODE((self.root / "brain.sqlite3").stat().st_mode), 0o600)
                self.assertTrue(instance.store.pragma("journal_mode") == "wal")
        self.assertFalse((Path.cwd() / "brain.sqlite3").exists())

    def test_default_path_is_under_local_state_without_override(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("OMNICRAWL_STATE_DIR", None)
            self.assertEqual(brain.default_db_path(), Path.home() / ".local/state/omnicrawl/brain.sqlite3")

    def test_nested_explicit_path_creates_private_directories(self):
        nested = self.root / "a" / "b" / "state"
        with brain.SiteBrainStore(nested / "brain.sqlite3") as store:
            self.assertEqual(store.path, nested / "brain.sqlite3")
            self.assertEqual(stat.S_IMODE(nested.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE((nested / "brain.sqlite3").stat().st_mode), 0o600)

    def test_symlink_state_dir_or_database_is_rejected(self):
        real_dir = self.root / "real"
        real_dir.mkdir(mode=0o700)
        link_dir = self.root / "link"
        link_dir.symlink_to(real_dir, target_is_directory=True)
        with self.assertRaises(OSError):
            brain.SiteBrainStore(link_dir / "brain.sqlite3")
        target = self.root / "target.sqlite3"
        target.write_bytes(b"")
        os.chmod(target, 0o600)
        linked_db = self.root / "linked.sqlite3"
        linked_db.symlink_to(target)
        with self.assertRaises(OSError):
            brain.SiteBrainStore(linked_db)

    def test_permissive_existing_explicit_directory_is_rejected_not_chmodded(self):
        broad = self.root / "broad"
        broad.mkdir()
        os.chmod(broad, 0o755)
        with self.assertRaises(OSError):
            brain.SiteBrainStore(broad / "brain.sqlite3")
        self.assertEqual(stat.S_IMODE(broad.stat().st_mode), 0o755)

    def test_unknown_pragma_rejected(self):
        store = brain.SiteBrainStore(self.db)
        self.addCleanup(store.close)
        with self.assertRaises(ValueError):
            store.pragma("database_list; DROP TABLE host_profiles")


class HostKeyTests(unittest.TestCase):
    def test_normalize_and_url_keys_keep_nondefault_ports(self):
        self.assertEqual(brain.normalize_host("Example.COM."), "example.com")
        self.assertEqual(brain.host_key_from_url("https://example.com/a"), "example.com")
        self.assertEqual(brain.host_key_from_url("https://example.com:443/a"), "example.com")
        self.assertEqual(brain.host_key_from_url("http://example.com:80/a"), "example.com")
        self.assertEqual(brain.host_key_from_url("http://127.0.0.1:8123/a"), "127.0.0.1:8123")
        self.assertEqual(brain.host_key_from_url("https://[::1]:9443/a"), "[::1]:9443")
        self.assertEqual(brain.normalize_host("HTTP://Example.com:8080/x"), "example.com:8080")
        for bad in ("", "   ", ".", "http:///missing-host", "http://example.com:notaport/"):
            with self.assertRaises(ValueError):
                brain.host_key_from_url(bad) if bad.startswith("http") else brain.normalize_host(bad)


class BreakerTests(BrainTestCase):
    def test_single_429_opens_with_retry_after_and_blocks_requests(self):
        instance = self.make()
        result = instance.observe("site.test", {"status": 429, "elapsed_s": 0.1, "retry_after_s": "12"})
        self.assertEqual(result.action, "opened")
        self.assertEqual(result.previous_state, brain.HEALTHY)
        self.assertEqual(result.state, brain.OPEN)
        self.assertEqual(result.cooldown_until_ts, self.clock.now + 12)
        profile = instance.host_profile("site.test")
        self.assertEqual(profile.http_429s, 1)
        self.assertEqual(profile.consecutive_opens, 1)
        self.assertEqual(profile.state, brain.OPEN)
        denied = instance.before_request("site.test")
        self.assertFalse(denied.allowed)
        self.assertFalse(denied.is_probe)
        self.assertAlmostEqual(denied.wait_s, 12.0, places=4)
        self.assertIn("熔断", denied.reason)
        self.assertEqual(instance.observe("site.test", brain.HostObservation(status=200)).action, "ignored_open")
        self.assertEqual(instance.host_profile("site.test").state, brain.OPEN)

    def test_403_also_opens_and_counts(self):
        instance = self.make()
        result = instance.observe("site.test", brain.HostObservation(status=403, elapsed_s=0.1))
        self.assertEqual(result.state, brain.OPEN)
        profile = instance.host_profile("site.test")
        self.assertEqual(profile.http_403s, 1)
        self.assertEqual(profile.http_429s, 0)
        self.assertAlmostEqual(result.cooldown_until_ts - self.clock.now, 2.0)

    def test_retry_after_http_date_is_preferred(self):
        instance = self.make()
        header = formatdate(self.clock.now + 17, usegmt=True)
        result = instance.observe("site.test", {"status": 429, "retry_after_s": header})
        self.assertAlmostEqual(result.cooldown_until_ts - self.clock.now, 17.0, places=3)
        self.assertIn("Retry-After", instance.decisions(host="site.test")[-1]["reason"])

    def test_retry_after_is_bounded_by_safety_cap(self):
        instance = self.make(retry_after_max_s=30, cooldown_base_s=2, cooldown_max_s=8)
        result = instance.observe("site.test", {"status": 429, "retry_after_s": 9999})
        self.assertEqual(result.cooldown_until_ts, self.clock.now + 30)
        decision = instance.decisions(host="site.test")[-1]
        self.assertIn("Retry-After", decision["reason"])
        self.assertEqual(decision["details"]["cooldown_s"], 30.0)

    def test_exponential_backoff_without_retry_after_is_capped(self):
        instance = self.make(cooldown_base_s=2, cooldown_max_s=5, max_consecutive_opens=5)
        results = []
        for _ in range(3):
            result = instance.observe("site.test", brain.HostObservation(status=429))
            results.append(result.cooldown_until_ts - self.clock.now)
            self.clock.advance(result.cooldown_until_ts - self.clock.now)
            decision = instance.before_request("site.test")
            self.assertTrue(decision.is_probe)
            self.assertEqual(decision.wait_s, 0.0)
        self.assertEqual(results, [2.0, 4.0, 5.0])
        self.assertEqual(instance.host_profile("site.test").consecutive_opens, 3)

    def test_single_200_soft_block_only_cautious_second_consecutive_opens(self):
        instance = self.make()
        first = instance.observe("site.test", brain.HostObservation(status=200, elapsed_s=0.1, assessment=SOFT))
        self.assertEqual(first.state, brain.CAUTIOUS)
        self.assertEqual(first.action, "cautious")
        self.assertGreater(first.safe_delay_s, 0.0)
        self.assertEqual(instance.host_profile("site.test").soft_blocks, 1)
        second = instance.observe("site.test", brain.HostObservation(status=200, elapsed_s=0.1, assessment=SOFT_CN))
        self.assertEqual(second.state, brain.OPEN)
        self.assertEqual(second.action, "opened")
        profile = instance.host_profile("site.test")
        self.assertEqual(profile.soft_blocks, 2)
        self.assertEqual(profile.http_429s, 0)
        self.assertEqual(profile.http_403s, 0)
        self.assertEqual(profile.consecutive_opens, 1)
        state_changes = [item for item in instance.decisions(host="site.test") if item["kind"] == "state_change"]
        self.assertEqual([(item["from_state"], item["to_state"]) for item in state_changes], [
            (brain.HEALTHY, brain.CAUTIOUS), (brain.CAUTIOUS, brain.OPEN),
        ])
        self.assertIn("连续 2 次软拦截/登录墙", state_changes[-1]["reason"])

    def test_soft_block_then_login_wall_counts_as_consecutive_anomaly(self):
        instance = self.make()
        instance.observe("site.test", brain.HostObservation(status=200, assessment=SOFT))
        result = instance.observe("site.test", brain.HostObservation(status=200, assessment=LOGIN))
        self.assertEqual(result.state, brain.OPEN)
        self.assertEqual(instance.host_profile("site.test").soft_blocks, 1)

    def test_good_page_breaks_consecutive_soft_anomaly_streak(self):
        instance = self.make()
        instance.observe("site.test", brain.HostObservation(status=200, elapsed_s=0.1, assessment=SOFT))
        after_good = instance.observe("site.test", brain.HostObservation(status=200, elapsed_s=0.1, assessment=GOOD))
        self.assertEqual(after_good.state, brain.CAUTIOUS)
        after_soft = instance.observe("site.test", brain.HostObservation(status=200, elapsed_s=0.1, assessment=SOFT))
        self.assertEqual(after_soft.state, brain.CAUTIOUS)
        self.assertEqual(instance.host_profile("site.test").consecutive_opens, 0)
        self.assertEqual(instance.host_profile("site.test").soft_blocks, 2)

    def test_three_consecutive_content_drops_open_breaker(self):
        instance = self.make()
        first = instance.observe("site.test", brain.HostObservation(status=200, elapsed_s=0.1, assessment=DROP))
        second = instance.observe("site.test", brain.HostObservation(status=200, elapsed_s=0.1, assessment=DROP))
        self.assertEqual(first.state, brain.CAUTIOUS)
        self.assertEqual(second.state, brain.CAUTIOUS)
        third = instance.observe("site.test", brain.HostObservation(status=200, elapsed_s=0.1, assessment=DROP))
        self.assertEqual(third.state, brain.OPEN)
        self.assertEqual(instance.host_profile("site.test").consecutive_opens, 1)
        self.assertIn("正文骤降", third.reason)

    def test_content_drop_streak_resets_after_good_or_other_health(self):
        instance = self.make()
        instance.observe("site.test", brain.HostObservation(status=200, elapsed_s=0.1, assessment=DROP))
        instance.observe("site.test", brain.HostObservation(status=200, elapsed_s=0.1, assessment=DROP))
        instance.observe("site.test", brain.HostObservation(status=200, elapsed_s=0.1, assessment=GOOD))
        third = instance.observe("site.test", brain.HostObservation(status=200, elapsed_s=0.1, assessment=DROP))
        self.assertEqual(third.state, brain.CAUTIOUS)
        self.assertEqual(instance.host_profile("site.test").state, brain.CAUTIOUS)

    def test_single_5xx_and_single_timeout_slow_to_cautious_not_open(self):
        instance = self.make()
        five = instance.observe("server.test", brain.HostObservation(status=503, elapsed_s=0.1, base_delay_s=0.25))
        self.assertEqual(five.state, brain.CAUTIOUS)
        self.assertEqual(five.action, "cautious")
        self.assertAlmostEqual(five.safe_delay_s, 0.5)
        self.assertEqual(instance.host_profile("server.test").consecutive_opens, 0)
        timeout = instance.observe("timeout.test", brain.HostObservation(network_error="timed out", base_delay_s=0.25))
        self.assertEqual(timeout.state, brain.CAUTIOUS)
        self.assertEqual(timeout.action, "cautious")
        self.assertAlmostEqual(timeout.safe_delay_s, 0.5)
        self.assertIn("timed out", timeout.reason)

    def test_cautious_repeated_errors_grow_delay_with_cap_and_never_open(self):
        instance = self.make(max_delay_s=2.0)
        expected = [0.5, 0.75, 1.125, 1.6875, 2.0, 2.0]
        got = []
        for _ in range(len(expected)):
            result = instance.observe("site.test", brain.HostObservation(status=500, base_delay_s=0.25, elapsed_s=0.1))
            got.append(result.safe_delay_s)
            self.assertEqual(result.state, brain.CAUTIOUS)
        self.assertEqual(got, expected)

    def test_latency_deterioration_slows_before_any_429(self):
        instance = self.make(memory_sampler=lambda: None)
        for _ in range(8):
            self.observe_ok(instance, elapsed=0.1, base_delay_s=0.25)
        self.assertEqual(instance.host_profile("site.test").state, brain.HEALTHY)
        self.assertAlmostEqual(instance.host_profile("site.test").safe_delay_s, 0.25)
        degraded = self.observe_ok(instance, elapsed=0.5, base_delay_s=0.25)
        self.assertEqual(degraded.action, "cautious")
        self.assertEqual(degraded.state, brain.CAUTIOUS)
        self.assertGreaterEqual(degraded.safe_delay_s, 0.5)
        profile = instance.host_profile("site.test")
        self.assertEqual(profile.http_429s, 0)
        self.assertEqual(profile.http_403s, 0)
        self.assertEqual(profile.consecutive_opens, 0)
        self.assertIn("延迟梯度", degraded.reason)
        decision = instance.before_request("site.test", base_delay_s=0.25)
        self.assertTrue(decision.allowed)
        self.assertGreater(decision.wait_s, 0.0)
        self.assertIn("谨慎", decision.reason)

    def test_observation_dict_aliases_and_validation(self):
        instance = self.make()
        result = instance.observe("site.test", {"status_code": 500, "error": None, "assessment": {"health": "GOOD", "meaningful_chars": 500}})
        self.assertEqual(result.state, brain.CAUTIOUS)
        with self.assertRaises(TypeError):
            instance.observe("site.test", {"nonexistent": 1})
        with self.assertRaises(ValueError):
            instance.observe("site.test", {"status": 999})
        with self.assertRaises(ValueError):
            instance.observe("site.test", {"elapsed_s": -1})
        with self.assertRaises(ValueError):
            instance.observe("site.test", {"assessment": "NOT_A_STATE"})
        with self.assertRaises(TypeError):
            instance.observe("site.test", "raw string")

    def test_etag_support_persists_and_304_sets_it(self):
        instance = self.make()
        self.assertFalse(brain.HostProfile("x").etag_supported)
        self.observe_ok(instance, etag_supported=True)
        self.assertTrue(instance.host_profile("site.test").etag_supported)
        instance.observe("site.test", brain.HostObservation(status=304))
        self.assertTrue(instance.host_profile("site.test").etag_supported)
        self.observe_ok(instance, etag_supported=False)
        self.assertFalse(instance.host_profile("site.test").etag_supported)

    def test_rtt_statistics_persist_in_profile(self):
        instance = self.make()
        for elapsed in (0.1, 0.2, 0.15, 0.12):
            self.observe_ok(instance, elapsed=elapsed)
        profile = instance.host_profile("site.test")
        self.assertEqual(profile.rtt_count, 4)
        self.assertGreater(profile.slow_rtt_s, 0.1)
        self.assertLess(profile.slow_rtt_s, 0.2)
        self.assertGreater(profile.rtt_m2, 0.0)
        self.assertGreater(profile.fast_rtt_s, 0.0)
        self.assertGreater(profile.rtt_mean_s, 0.0)


class HalfOpenTests(BrainTestCase):
    def open_host(self, instance, retry_after=10):
        result = instance.observe("site.test", brain.HostObservation(status=429, elapsed_s=0.1, retry_after_s=retry_after))
        self.assertEqual(result.state, brain.OPEN)
        return result

    def test_open_to_half_open_exactly_one_probe_then_recovery(self):
        instance = self.make()
        self.open_host(instance, retry_after=10)
        denied = instance.before_request("site.test")
        self.assertFalse(denied.allowed)
        self.assertAlmostEqual(denied.cooldown_remaining_s, 10.0)
        self.clock.advance(9.5)
        denied_later = instance.before_request("site.test")
        self.assertFalse(denied_later.allowed)
        self.assertAlmostEqual(denied_later.wait_s, 0.5)
        self.clock.advance(0.5)
        probe = instance.before_request("site.test")
        self.assertTrue(probe.allowed)
        self.assertTrue(probe.is_probe)
        self.assertEqual(probe.wait_s, 0.0)
        self.assertEqual(probe.state, brain.HALF_OPEN)
        self.assertEqual(instance.host_profile("site.test").state, brain.HALF_OPEN)
        second = instance.before_request("site.test")
        self.assertFalse(second.allowed)
        self.assertFalse(second.is_probe)
        self.assertIsNone(second.wait_s)
        self.assertIn("已有唯一试探请求在途", second.reason)
        self.assertIsNone(instance.next_ready_in("site.test"))
        recovered = instance.observe("site.test", brain.HostObservation(status=200, elapsed_s=0.1, base_delay_s=0.25))
        self.assertEqual(recovered.action, "probe_recovered")
        self.assertEqual(recovered.state, brain.HEALTHY)
        profile = instance.host_profile("site.test")
        self.assertEqual(profile.consecutive_opens, 0)
        self.assertEqual(profile.state, brain.HEALTHY)
        allowed = instance.before_request("site.test", base_delay_s=0.25)
        self.assertTrue(allowed.allowed)
        self.assertFalse(allowed.is_probe)
        transitions = [(d["from_state"], d["to_state"]) for d in instance.decisions(host="site.test") if d["kind"] == "state_change"]
        self.assertEqual(transitions, [
            (brain.HEALTHY, brain.OPEN), (brain.OPEN, brain.HALF_OPEN), (brain.HALF_OPEN, brain.HEALTHY),
        ])

    def test_recovery_can_also_be_driven_by_observe_after_cooldown(self):
        instance = self.make()
        self.open_host(instance, retry_after=5)
        self.clock.advance(5)
        recovered = instance.observe("site.test", brain.HostObservation(status=200, elapsed_s=0.1))
        self.assertEqual(recovered.state, brain.HEALTHY)
        self.assertEqual(recovered.action, "probe_recovered")

    def test_failed_probe_reopens_with_longer_cooldown_and_increments_opens(self):
        instance = self.make(cooldown_base_s=2, cooldown_max_s=120)
        self.open_host(instance, retry_after=5)
        self.clock.advance(5)
        probe = instance.before_request("site.test")
        self.assertTrue(probe.is_probe)
        failed = instance.observe("site.test", brain.HostObservation(status=503, elapsed_s=0.1))
        self.assertEqual(failed.action, "probe_failed")
        self.assertEqual(failed.state, brain.OPEN)
        self.assertEqual(instance.host_profile("site.test").consecutive_opens, 2)
        self.assertEqual(failed.cooldown_until_ts, self.clock.now + 4.0)
        self.assertIn("半开探测失败", failed.reason)
        self.assertFalse(instance.before_request("site.test").allowed)

    def test_probe_soft_block_or_timeout_or_latency_anomaly_reopens(self):
        cases = [
            brain.HostObservation(status=200, elapsed_s=0.1, assessment=SOFT),
            brain.HostObservation(network_error="connection reset"),
            brain.HostObservation(status=200, elapsed_s=8.0),
        ]
        for case in cases:
            with self.subTest(case=case):
                self.clock = FakeClock()
                db = self.root / f"probe-{cases.index(case)}.sqlite3"
                instance = self.make(db_path=db)
                self.open_host(instance, retry_after=1)
                self.clock.advance(1)
                self.assertTrue(instance.before_request("site.test").is_probe)
                failed = instance.observe("site.test", case)
                self.assertEqual(failed.action, "probe_failed")
                self.assertEqual(failed.state, brain.OPEN)
                self.assertEqual(instance.host_profile("site.test").consecutive_opens, 2)

    def test_second_open_after_successful_recovery_gets_fresh_count(self):
        instance = self.make()
        self.open_host(instance, retry_after=2)
        self.clock.advance(2)
        self.assertTrue(instance.before_request("site.test").is_probe)
        self.assertEqual(self.observe_ok(instance).state, brain.HEALTHY)
        again = instance.observe("site.test", brain.HostObservation(status=429, elapsed_s=0.1, retry_after_s=3))
        self.assertEqual(again.state, brain.OPEN)
        self.assertEqual(instance.host_profile("site.test").consecutive_opens, 1)
        self.assertEqual(instance.host_profile("site.test").http_429s, 2)
        self.assertEqual(again.cooldown_until_ts, self.clock.now + 3)

    def test_repeated_failed_probes_stop_host_after_threshold(self):
        instance = self.make(max_consecutive_opens=3, cooldown_base_s=1, cooldown_max_s=10)
        first = instance.observe("site.test", brain.HostObservation(status=429, elapsed_s=0.1))
        self.assertEqual(first.state, brain.OPEN)
        cooldowns = []
        for attempt in range(2, 5):
            cooldowns.append(instance.host_profile("site.test").cooldown_until_ts - self.clock.now)
            self.clock.advance(instance.host_profile("site.test").cooldown_until_ts - self.clock.now)
            probe = instance.before_request("site.test")
            self.assertTrue(probe.is_probe)
            result = instance.observe("site.test", brain.HostObservation(status=503, elapsed_s=0.1))
            if attempt <= 3:
                self.assertEqual(result.state, brain.OPEN)
                self.assertEqual(instance.host_profile("site.test").consecutive_opens, attempt)
            else:
                self.assertEqual(result.action, "stopped_for_safety")
                self.assertEqual(result.state, brain.STOPPED_FOR_SAFETY)
        self.assertEqual(cooldowns, [1.0, 2.0, 4.0])
        profile = instance.host_profile("site.test")
        self.assertEqual(profile.state, brain.STOPPED_FOR_SAFETY)
        self.assertEqual(profile.consecutive_opens, 4)
        self.assertEqual(profile.cooldown_until_ts, 0.0)
        self.assertIn("超过阈值 3", result.reason)
        blocked = instance.before_request("site.test")
        self.assertFalse(blocked.allowed)
        self.assertIsNone(blocked.wait_s)
        self.assertIn("STOPPED_FOR_SAFETY", blocked.reason)
        self.assertIsNone(instance.next_ready_in("site.test"))
        ignored = self.observe_ok(instance)
        self.assertTrue(ignored.ignored)
        self.assertEqual(ignored.state, brain.STOPPED_FOR_SAFETY)
        self.clock.advance(99999)
        self.assertFalse(instance.before_request("site.test").allowed)
        self.assertEqual(instance.host_profile("site.test").state, brain.STOPPED_FOR_SAFETY)

    def test_stopped_host_does_not_affect_other_hosts(self):
        instance = self.make(max_consecutive_opens=1)
        first = instance.observe("bad.test", brain.HostObservation(status=429))
        self.assertEqual(first.state, brain.OPEN)
        self.clock.advance(2)
        self.assertTrue(instance.before_request("bad.test").is_probe)
        stopped = instance.observe("bad.test", brain.HostObservation(status=503))
        self.assertEqual(stopped.state, brain.STOPPED_FOR_SAFETY)
        good = instance.before_request("good.test", base_delay_s=0.1)
        self.assertTrue(good.allowed)
        result = instance.observe("good.test", brain.HostObservation(status=200, elapsed_s=0.1, base_delay_s=0.1))
        self.assertEqual(result.state, brain.HEALTHY)

    def test_reset_revives_stopped_host(self):
        instance = self.make(max_consecutive_opens=1)
        instance.observe("bad.test", brain.HostObservation(status=403))
        self.clock.advance(2)
        instance.before_request("bad.test")
        instance.observe("bad.test", brain.HostObservation(status=500))
        self.assertEqual(instance.host_profile("bad.test").state, brain.STOPPED_FOR_SAFETY)
        removed = instance.reset("bad.test")
        self.assertEqual(removed, 1)
        self.assertIsNone(instance.host_profile("bad.test"))
        fresh = self.observe_ok(instance, host="bad.test")
        self.assertEqual(fresh.state, brain.HEALTHY)
        self.assertEqual(fresh.previous_state, brain.HEALTHY)


class PersistenceTests(BrainTestCase):
    def test_restart_preserves_unexpired_cooldown(self):
        first = self.make()
        result = first.observe("site.test", brain.HostObservation(status=429, elapsed_s=0.1, retry_after_s=20))
        self.assertEqual(result.state, brain.OPEN)
        first.close()
        self.clock.advance(5)
        second = self.make()
        profile = second.host_profile("site.test")
        self.assertEqual(profile.state, brain.OPEN)
        self.assertEqual(profile.cooldown_until_ts, result.cooldown_until_ts)
        self.assertEqual(profile.http_429s, 1)
        denied = second.before_request("site.test")
        self.assertFalse(denied.allowed)
        self.assertAlmostEqual(denied.wait_s, 15.0, places=4)
        self.assertEqual(second.observe("site.test", brain.HostObservation(status=200)).action, "ignored_open")
        self.clock.advance(15)
        probe = second.before_request("site.test")
        self.assertTrue(probe.is_probe)
        self.assertEqual(probe.state, brain.HALF_OPEN)
        second.close()
        third = self.make()
        self.assertEqual(third.host_profile("site.test").state, brain.HALF_OPEN)
        self.assertTrue(third.before_request("site.test").is_probe)
        recovered = third.observe("site.test", brain.HostObservation(status=200, elapsed_s=0.1))
        self.assertEqual(recovered.state, brain.HEALTHY)

    def test_restart_preserves_safe_interval_and_pacing_reason(self):
        first = self.make()
        first.observe("site.test", brain.HostObservation(status=503, elapsed_s=0.1, base_delay_s=0.25))
        before = first.host_profile("site.test")
        self.assertEqual(before.state, brain.CAUTIOUS)
        self.assertAlmostEqual(before.safe_delay_s, 0.5)
        self.assertGreater(before.next_allowed_ts, self.clock.now)
        first.close()
        self.clock.advance(0.1)
        second = self.make()
        after = second.host_profile("site.test")
        self.assertEqual(after.state, brain.CAUTIOUS)
        self.assertEqual(after.safe_delay_s, before.safe_delay_s)
        self.assertEqual(after.next_allowed_ts, before.next_allowed_ts)
        self.assertAlmostEqual(after.floor_delay_s, 0.25)
        decision = second.before_request("site.test", base_delay_s=0.25)
        self.assertTrue(decision.allowed)
        self.assertAlmostEqual(decision.wait_s, before.next_allowed_ts - self.clock.now, places=5)
        self.assertGreater(decision.wait_s, 0.0)
        self.assertIn("谨慎", decision.reason)

    def test_restart_preserves_latency_statistics(self):
        first = self.make()
        for elapsed in (0.1, 0.2, 0.15, 0.09):
            self.observe_ok(first, elapsed=elapsed)
        before = first.host_profile("site.test")
        tracker_before = first.store.recent_decisions(host="site.test", limit=10)
        first.close()
        second = self.make()
        after = second.host_profile("site.test")
        self.assertEqual(after.rtt_count, before.rtt_count)
        self.assertEqual(after.slow_rtt_s, before.slow_rtt_s)
        self.assertEqual(after.fast_rtt_s, before.fast_rtt_s)
        self.assertEqual(after.rtt_m2, before.rtt_m2)
        status = second.status(host="site.test", decision_limit=5)
        self.assertEqual(status["hosts"][0]["latency"]["count"], 4)
        self.assertEqual(len(tracker_before), 4)
        self.assertEqual(status["hosts"][0]["latency"]["count"], after.rtt_count)
        second.observe("site.test", brain.HostObservation(status=200, elapsed_s=0.11))
        self.assertEqual(second.host_profile("site.test").rtt_count, 5)

    def test_restart_preserves_path_profiles_and_prune_flags(self):
        first = self.make()
        for page in range(5):
            first.record_page("site.test", f"https://site.test/tag/{page}?page={page + 1}", assessment=LOW)
        self.assertTrue(first.is_pruned("site.test", "https://site.test/tag/999?page=7"))
        first.close()
        second = self.make()
        profile = second.path_profile("site.test", "https://site.test/tag/1?page=2")
        self.assertTrue(profile.prune_flag)
        self.assertEqual(profile.requests, 5)
        self.assertTrue(second.is_pruned("site.test", "https://site.test/tag/123?page=8"))

    def test_audit_log_persists_and_is_ordered(self):
        first = self.make()
        self.observe_ok(first)
        first.observe("site.test", brain.HostObservation(status=429, retry_after_s=2))
        first.close()
        second = self.make()
        decisions = second.decisions(host="site.test")
        self.assertEqual([item["kind"] for item in decisions], ["pacing", "state_change"])
        self.assertEqual([item["id"] for item in decisions], sorted(item["id"] for item in decisions))
        self.assertEqual(decisions[-1]["to_state"], brain.OPEN)
        self.assertIn("HTTP 429", decisions[-1]["reason"])
        self.assertIsInstance(decisions[-1]["details"], dict)


class PacingTests(BrainTestCase):
    def test_healthy_pacing_never_below_base_or_robots_floor(self):
        instance = self.make()
        first = instance.observe("site.test", brain.HostObservation(status=200, elapsed_s=0.1, base_delay_s=0.4, robots_delay_s=0.6))
        self.assertEqual(first.state, brain.HEALTHY)
        self.assertAlmostEqual(first.safe_delay_s, 0.6)
        self.assertGreaterEqual(first.scheduled_interval_s, 0.6)
        self.assertLessEqual(first.scheduled_interval_s, 0.6 * 1.35 + 1e-6)
        decision = instance.before_request("site.test", base_delay_s=0.4, robots_delay_s=0.6)
        self.assertTrue(decision.allowed)
        self.assertGreaterEqual(decision.wait_s, 0.6)
        self.assertLessEqual(decision.wait_s, 0.6 * 1.35 + 1e-6)
        self.assertGreaterEqual(decision.delay_s, 0.6)
        for _ in range(40):
            self.clock.advance(100)
            result = instance.observe("site.test", brain.HostObservation(status=200, elapsed_s=0.1, base_delay_s=0.4, robots_delay_s=0.6))
            self.assertGreaterEqual(result.safe_delay_s, 0.6)
            self.assertGreaterEqual(result.scheduled_interval_s, 0.6)
            self.assertLessEqual(result.scheduled_interval_s, 1.35 * 0.6 + 1e-6)

    def test_healthy_speedup_is_gradual_after_cautious_episode(self):
        instance = self.make(healthy_speedup_factor=0.85, cautious_recovery_successes=3)
        first = instance.observe("site.test", brain.HostObservation(status=200, elapsed_s=0.1, base_delay_s=0.25))
        self.assertEqual(first.safe_delay_s, 0.25)
        self.assertGreaterEqual(first.scheduled_interval_s, 0.25)
        self.assertLessEqual(first.scheduled_interval_s, 0.3375 + 1e-6)
        slow = instance.observe("site.test", brain.HostObservation(status=500, elapsed_s=0.1, base_delay_s=0.25))
        self.assertEqual(slow.safe_delay_s, 0.5)
        self.clock.advance(100)
        holding = instance.observe("site.test", brain.HostObservation(status=200, elapsed_s=0.1, base_delay_s=0.25))
        self.assertEqual(holding.action, "holding_cautious")
        self.assertEqual(holding.safe_delay_s, 0.5)
        self.clock.advance(100)
        holding = instance.observe("site.test", brain.HostObservation(status=200, elapsed_s=0.1, base_delay_s=0.25))
        self.assertEqual(holding.action, "holding_cautious")
        self.clock.advance(100)
        recovered = instance.observe("site.test", brain.HostObservation(status=200, elapsed_s=0.1, base_delay_s=0.25))
        self.assertEqual(recovered.action, "recovered")
        self.assertEqual(recovered.state, brain.HEALTHY)
        self.assertAlmostEqual(recovered.safe_delay_s, 0.425)
        speeds = [recovered.safe_delay_s]
        for _ in range(20):
            self.clock.advance(100)
            result = self.observe_ok(instance, elapsed=0.1, base_delay_s=0.25)
            self.assertEqual(result.state, brain.HEALTHY)
            speeds.append(result.safe_delay_s)
            self.assertGreaterEqual(result.safe_delay_s, 0.25)
        self.assertTrue(all(b <= a for a, b in itertools.pairwise(speeds)))
        self.assertGreater(speeds[1], speeds[2])
        self.assertGreater(speeds[2], 0.25)
        self.assertEqual(speeds[-1], 0.25)
        pacing_logs = [d for d in instance.decisions(host="site.test", limit=100) if d["kind"] == "pacing"]
        self.assertTrue(any("渐进降至" in d["reason"] for d in pacing_logs))

    def test_scheduled_interval_with_zero_floor_is_jittered_around_safe_delay(self):
        instance = self.make(initial_delay_s=0.5)
        first = self.observe_ok(instance, elapsed=0.1)
        self.assertEqual(first.safe_delay_s, 0.0)
        self.assertEqual(first.scheduled_interval_s, 0.0)
        slowed = instance.observe("site.test", brain.HostObservation(status=500, elapsed_s=0.1))
        self.assertAlmostEqual(slowed.safe_delay_s, 1.0)
        self.assertGreaterEqual(slowed.scheduled_interval_s, 0.75)
        self.assertLessEqual(slowed.scheduled_interval_s, 1.35)
        decision = instance.before_request("site.test")
        self.assertAlmostEqual(decision.wait_s, slowed.scheduled_interval_s, places=5)
        self.assertAlmostEqual(decision.delay_s, slowed.scheduled_interval_s, places=5)
        self.assertAlmostEqual(decision.safe_delay_s, 1.0)

    def test_fixed_rng_maps_to_bounded_human_jitter(self):
        for value, expected in ((0.75, 0.375), (1.0, 0.5), (1.35, 0.675), (99.0, 0.675), (-5.0, 0.375)):
            with self.subTest(value=value):
                self.clock = FakeClock()
                rng = FixedRng(value)
                instance = self.make(db_path=self.root / f"rng-{value}.sqlite3", rng=rng)
                instance.observe("site.test", brain.HostObservation(status=503, elapsed_s=0.1, base_delay_s=0.25))
                decision = instance.before_request("site.test", base_delay_s=0.25)
                self.assertAlmostEqual(decision.safe_delay_s, 0.5)
                self.assertAlmostEqual(decision.delay_s, expected, places=6)
                self.assertGreaterEqual(decision.delay_s, 0.75 * 0.5 - 1e-9)
                self.assertLessEqual(decision.delay_s, 1.35 * 0.5 + 1e-9)
                self.assertEqual(rng.last_range, (0.75, 1.35))
                self.assertGreaterEqual(rng.calls, 1)

    def test_same_seed_produces_deterministic_pacing_decisions(self):
        def run(db_name, seed):
            clock = FakeClock()
            instance = self.make(db_path=self.root / db_name, rng=random.Random(seed), clock=clock, initial_delay_s=0.2)
            observations = [
                brain.HostObservation(status=200, elapsed_s=0.1, base_delay_s=0.1),
                brain.HostObservation(status=503, elapsed_s=0.1, base_delay_s=0.1),
                brain.HostObservation(status=200, elapsed_s=0.1, base_delay_s=0.1),
                brain.HostObservation(status=500, elapsed_s=0.1, base_delay_s=0.1),
                brain.HostObservation(status=200, elapsed_s=0.1, base_delay_s=0.1),
                brain.HostObservation(status=200, elapsed_s=0.1, base_delay_s=0.1),
                brain.HostObservation(status=200, elapsed_s=0.1, base_delay_s=0.1),
                brain.HostObservation(status=200, elapsed_s=0.1, base_delay_s=0.1),
                brain.HostObservation(status=200, elapsed_s=0.1, base_delay_s=0.1),
            ]
            trace = []
            for observation in observations:
                result = instance.observe("site.test", observation)
                trace.append((result.action, result.safe_delay_s, result.next_allowed_ts, result.state))
                clock.advance(result.scheduled_interval_s / 2)
                decision = instance.before_request("site.test", base_delay_s=0.1)
                trace.append((decision.wait_s, decision.delay_s))
            return trace

        first = run("seed-a.sqlite3", 20270101)
        second = run("seed-b.sqlite3", 20270101)
        other = run("seed-c.sqlite3", 42)
        self.assertEqual(first, second)
        self.assertNotEqual(first, other)
        delays = [entry[1] for entry in first if len(entry) == 2]
        self.assertTrue(delays)
        self.assertTrue(all(value >= 0.1 - 1e-9 for value in delays))

    def test_default_rng_produces_bounded_delays(self):
        instance = self.make(initial_delay_s=0.2)
        for _ in range(15):
            self.clock.advance(10)
            result = instance.observe("site.test", brain.HostObservation(status=503, elapsed_s=0.1, base_delay_s=0.1))
            upper = max(0.1, result.safe_delay_s)
            self.assertGreaterEqual(result.scheduled_interval_s, 0.75 * upper - 1e-6)
            self.assertLessEqual(result.scheduled_interval_s, 1.35 * upper + 1e-6)

    def test_cautious_recovery_requires_consecutive_normal_observations(self):
        instance = self.make(cautious_recovery_successes=3)
        instance.observe("site.test", brain.HostObservation(status=500, elapsed_s=0.1, base_delay_s=0.25))
        for index in range(2):
            result = self.observe_ok(instance, elapsed=0.1, base_delay_s=0.25)
            self.assertEqual(result.state, brain.CAUTIOUS)
            self.assertEqual(instance.host_profile("site.test").healthy_streak, index + 1)
        interrupted = instance.observe("site.test", brain.HostObservation(status=500, elapsed_s=0.1, base_delay_s=0.25))
        self.assertEqual(interrupted.state, brain.CAUTIOUS)
        self.assertEqual(instance.host_profile("site.test").healthy_streak, 0)
        for _ in range(3):
            result = self.observe_ok(instance, elapsed=0.1, base_delay_s=0.25)
        self.assertEqual(result.state, brain.HEALTHY)
        self.assertEqual(result.action, "recovered")

    def test_next_ready_in_and_before_request_do_not_sleep(self):
        instance = self.make()
        instance.observe("site.test", brain.HostObservation(status=200, elapsed_s=0.1, base_delay_s=0.25))
        self.assertEqual(instance.next_ready_in("unknown.test"), 0.0)
        delay = instance.next_ready_in("site.test")
        self.assertGreaterEqual(delay, 0.25)
        self.assertLessEqual(delay, 0.3375)
        before = self.clock.now
        instance.before_request("site.test")
        self.assertEqual(self.clock.now, before)
        self.clock.advance(delay)
        self.assertEqual(instance.next_ready_in("site.test"), 0.0)
        self.assertEqual(instance.before_request("site.test").wait_s, 0.0)

    def test_invalid_pacing_arguments_rejected(self):
        instance = self.make()
        with self.assertRaises(ValueError):
            instance.before_request("site.test", base_delay_s=-1)
        with self.assertRaises(ValueError):
            instance.before_request("site.test", robots_delay_s=float("nan"))
        with self.assertRaises(ValueError):
            instance.before_request("site.test", now=float("inf"))
        with self.assertRaises(ValueError):
            instance.before_request(" ")
        for kwargs in (
            {"initial_delay_s": -1},
            {"max_delay_s": 0},
            {"cautious_recovery_successes": 0},
            {"max_consecutive_opens": 0},
            {"window_size": 0},
            {"prune_after": 0},
            {"max_concurrency": 0},
            {"min_concurrency": 3, "max_concurrency": 2},
            {"soft_memory_bytes": 0},
            {"store": instance.store, "db_path": self.db},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                brain.SiteBrain(**kwargs)


class MemoryPressureTests(BrainTestCase):
    def test_memory_pressure_reduces_global_concurrency_proportionally(self):
        instance = self.make(max_concurrency=4, min_concurrency=1, soft_memory_bytes=1000)
        self.assertEqual(instance.concurrency_limit, 4)
        self.assertEqual(instance.effective_concurrency, 4)
        self.assertEqual(instance.note_memory(1100), 3)
        self.assertEqual(instance.note_memory(2000), 1)
        self.assertEqual(instance.note_memory(100000), 1)
        logs = [d for d in instance.decisions() if d["kind"] == "memory_pressure"]
        self.assertEqual(len(logs), 2)
        self.assertIn("超过软上限", logs[0]["reason"])
        self.assertIn("由 4 降至 3", logs[0]["reason"])
        self.assertEqual(logs[-1]["details"]["new_limit"], 1)
        self.assertEqual(instance.concurrency_limit, 1)

    def test_observe_consumes_rss_pressure_and_logs_audit(self):
        instance = self.make(max_concurrency=4, soft_memory_bytes=1000)
        result = instance.observe("site.test", brain.HostObservation(status=200, elapsed_s=0.1, rss_bytes=2000))
        self.assertEqual(result.state, brain.HEALTHY)
        self.assertEqual(instance.concurrency_limit, 2)
        snapshot = instance.concurrency_snapshot()
        self.assertEqual(snapshot["max_concurrency"], 4)
        self.assertEqual(snapshot["current_concurrency"], 2)
        self.assertEqual(snapshot["last_rss_bytes"], 2000)
        self.assertTrue(snapshot["memory_pressure"])
        pressure = [d for d in instance.decisions() if d["kind"] == "memory_pressure"]
        self.assertEqual(len(pressure), 1)
        self.assertEqual(pressure[0]["details"]["new_limit"], 2)

    def test_poll_memory_is_periodic_and_recovers_gradually(self):
        readings = [2000, 2000, 2000, 500, 500, 500, 500, 500, 500]
        index = [0]

        def sampler():
            value = readings[min(index[0], len(readings) - 1)]
            index[0] += 1
            return value

        instance = self.make(
            max_concurrency=4, min_concurrency=1, soft_memory_bytes=1000,
            memory_sampler=sampler, memory_sample_interval_s=5.0, memory_recovery_samples=3,
        )
        self.assertEqual(instance.poll_memory(), 2)
        self.assertEqual(index[0], 1)
        self.clock.advance(1)
        self.assertEqual(instance.poll_memory(), 2)
        self.assertEqual(index[0], 1)
        self.clock.advance(4)
        self.assertEqual(instance.poll_memory(), 1)
        self.assertEqual(index[0], 2)
        self.clock.advance(5)
        self.assertEqual(instance.poll_memory(), 1)
        self.assertEqual(index[0], 3)
        self.clock.advance(5)
        self.assertEqual(instance.poll_memory(), 1)
        self.assertEqual(index[0], 4)
        self.clock.advance(5)
        self.assertEqual(instance.poll_memory(), 1)
        self.assertEqual(index[0], 5)
        self.clock.advance(5)
        self.assertEqual(instance.poll_memory(), 2)
        self.assertEqual(index[0], 6)
        for _ in range(2):
            self.clock.advance(5)
            self.assertEqual(instance.poll_memory(), 2)
        self.clock.advance(5)
        self.assertEqual(instance.poll_memory(), 3)
        for _ in range(2):
            self.clock.advance(5)
            self.assertEqual(instance.poll_memory(), 3)
        self.clock.advance(5)
        self.assertEqual(instance.poll_memory(), 4)
        self.clock.advance(5)
        self.assertEqual(instance.poll_memory(), 4)
        kinds = [d["kind"] for d in instance.decisions()]
        self.assertEqual(kinds.count("memory_pressure"), 2)
        self.assertEqual(kinds.count("memory_recovery"), 3)

    def test_memory_pressure_active_between_75_and_100_percent_does_not_recover(self):
        instance = self.make(max_concurrency=4, soft_memory_bytes=1000, memory_recovery_samples=1)
        self.assertEqual(instance.note_memory(2000), 2)
        for _ in range(5):
            self.assertEqual(instance.note_memory(800), 2)
        self.assertEqual(instance.note_memory(700), 3)
        self.assertFalse(instance.concurrency_snapshot()["memory_pressure"])

    def test_observe_uses_injected_sampler_when_rss_not_given(self):
        instance = self.make(max_concurrency=4, soft_memory_bytes=1000, memory_sampler=lambda: 4000, memory_sample_interval_s=10)
        instance.observe("site.test", brain.HostObservation(status=200, elapsed_s=0.1))
        self.assertEqual(instance.concurrency_limit, 1)
        self.clock.advance(1)
        instance.observe("site.test", brain.HostObservation(status=200, elapsed_s=0.1))
        self.assertEqual(len([d for d in instance.decisions() if d["kind"] == "memory_pressure"]), 1)

    def test_sampler_failure_and_invalid_values_are_ignored(self):
        def broken():
            raise RuntimeError("no rss telemetry")

        instance = self.make(max_concurrency=4, soft_memory_bytes=1000, memory_sampler=broken)
        self.assertEqual(instance.poll_memory(), 4)
        self.assertEqual(instance.note_memory(None), 4)
        self.assertEqual(instance.note_memory(0), 4)
        self.assertEqual(instance.note_memory(-100), 4)
        self.assertEqual(instance.note_memory("bad"), 4)
        instance.observe("site.test", brain.HostObservation(status=200, elapsed_s=0.1))
        self.assertEqual(instance.concurrency_limit, 4)

    def test_memory_governor_can_be_disabled(self):
        instance = self.make(max_concurrency=4, soft_memory_bytes=None, memory_sampler=lambda: 10**12)
        self.assertEqual(instance.note_memory(10**12), 4)
        self.assertEqual(instance.poll_memory(force=True), 4)
        instance.observe("site.test", brain.HostObservation(status=200, elapsed_s=0.1, rss_bytes=10**12))
        self.assertEqual(instance.concurrency_limit, 4)
        self.assertIsNone(instance.concurrency_snapshot()["soft_memory_bytes"])


class PathMemoryTests(BrainTestCase):
    def test_five_consecutive_low_content_pages_prune_template(self):
        instance = self.make(prune_after=5)
        results = []
        for page in range(1, 6):
            result = instance.record_page("site.test", f"https://site.test/tag/{page}?page={page + 10}&sort=hot", assessment=LOW, rendered=False)
            results.append(result)
        self.assertEqual([item.low_value_streak for item in results], [1, 2, 3, 4, 5])
        self.assertEqual([item.prune_flag for item in results], [False, False, False, False, True])
        self.assertEqual([item.pruned_now for item in results], [False, False, False, False, True])
        profile = results[-1]
        self.assertEqual(profile.requests, 5)
        self.assertEqual(profile.useful_pages, 0)
        self.assertEqual(profile.avg_chars, float(LOW.facts["meaningful_chars"]))
        self.assertEqual(profile.js_render_attempts, 5)
        self.assertEqual(profile.js_render_hits, 0)
        self.assertEqual(profile.js_render_hit_rate, 0.0)
        self.assertEqual(profile.skeleton, "site.test:/tag/{num}?page=*&sort=*")
        self.assertTrue(instance.is_pruned("site.test", "https://site.test/tag/9999?sort=cold&page=1"))
        self.assertFalse(instance.is_pruned("site.test", "https://site.test/article/9999"))
        self.assertFalse(instance.is_pruned("other.test", "https://other.test/tag/9999?page=1"))
        prune_logs = [d for d in instance.decisions() if d["kind"] == "prune"]
        self.assertEqual(len(prune_logs), 1)
        self.assertIn("自动剪枝", prune_logs[0]["reason"])
        self.assertEqual(prune_logs[0]["details"]["skeleton"], profile.skeleton)
        sixth = instance.record_page("site.test", "https://site.test/tag/6?page=1&sort=hot", assessment=LOW)
        self.assertFalse(sixth.pruned_now)
        self.assertTrue(sixth.prune_flag)
        self.assertEqual(len([d for d in instance.decisions() if d["kind"] == "prune"]), 1)

    def test_five_near_duplicates_prune_even_with_good_health_and_record_useful_and_render_rate(self):
        instance = self.make()
        long_chars = float(GOOD.facts["meaningful_chars"])
        records = []
        for page in range(1, 6):
            records.append(instance.record_page("site.test", f"https://site.test/thread/{page}", assessment=GOOD, near_duplicate=True, rendered=(page % 2 == 0)))
        self.assertEqual([r.low_value_streak for r in records], [1, 2, 3, 4, 5])
        final = records[-1]
        self.assertTrue(final.prune_flag)
        self.assertEqual(final.near_dupes, 5)
        self.assertEqual(final.useful_pages, 0)
        self.assertEqual(final.avg_chars, long_chars)
        self.assertEqual(final.js_render_attempts, 5)
        self.assertEqual(final.js_render_hits, 2)
        self.assertEqual(final.js_render_hit_rate, 0.4)
        self.assertTrue(instance.is_pruned("site.test", "https://site.test/thread/98765"))

    def test_good_page_resets_low_value_streak_and_aggregates_averages(self):
        instance = self.make()
        low = instance.record_page("site.test", "https://site.test/feed/1", assessment=LOW, meaningful_chars=10)
        low_again = instance.record_page("site.test", "https://site.test/feed/2", assessment=LOW, meaningful_chars=20)
        good = instance.record_page("site.test", "https://site.test/feed/3", assessment=GOOD, meaningful_chars=300, rendered=True)
        self.assertEqual((low.low_value_streak, low_again.low_value_streak, good.low_value_streak), (1, 2, 0))
        self.assertFalse(good.prune_flag)
        self.assertEqual(good.requests, 3)
        self.assertEqual(good.useful_pages, 1)
        self.assertAlmostEqual(good.avg_chars, 110.0)
        self.assertEqual(good.js_render_hit_rate, 1.0)
        low_third = instance.record_page("site.test", "https://site.test/feed/4", assessment=LOW, meaningful_chars=30)
        self.assertEqual(low_third.low_value_streak, 1)
        self.assertFalse(low_third.prune_flag)
        self.assertGreaterEqual(low_third.avg_chars, 90.0)

    def test_low_content_and_near_duplicate_mix_build_one_streak(self):
        instance = self.make(prune_after=5)
        results = [
            instance.record_page("site.test", "https://site.test/mix/1", assessment=LOW, near_duplicate=False),
            instance.record_page("site.test", "https://site.test/mix/2", assessment=LOW, near_duplicate=False),
            instance.record_page("site.test", "https://site.test/mix/3", assessment=GOOD, near_duplicate=True),
            instance.record_page("site.test", "https://site.test/mix/4", assessment=LOW, near_duplicate=True),
            instance.record_page("site.test", "https://site.test/mix/5", assessment=GOOD, near_duplicate=True),
        ]
        self.assertTrue(results[-1].prune_flag)
        self.assertTrue(results[-1].pruned_now)
        self.assertEqual(results[-1].low_value_streak, 5)
        self.assertEqual(results[-1].near_dupes, 3)
        self.assertEqual(results[-1].useful_pages, 0)

    def test_other_degraded_health_does_not_count_as_low_content_blackhole(self):
        instance = self.make(prune_after=2)
        for page in range(1, 4):
            result = instance.record_page("site.test", f"https://site.test/item/{page}", assessment=DROP)
        self.assertEqual(result.low_value_streak, 0)
        self.assertFalse(result.prune_flag)

    def test_explicit_skeleton_and_invalid_arguments(self):
        instance = self.make(prune_after=1)
        profile = instance.record_page("site.test", skeleton="site.test:/custom/{id}", assessment=LOW)
        self.assertTrue(profile.prune_flag)
        self.assertTrue(instance.is_pruned("site.test", "site.test:/custom/{id}", is_skeleton=True))
        self.assertTrue(instance.is_pruned("site.test", "https://site.test/custom/deadbeef1234"))
        with self.assertRaises(ValueError):
            instance.record_page("site.test", assessment=LOW)
        with self.assertRaises(ValueError):
            instance.record_page("site.test", "relative/path", assessment=LOW)
        with self.assertRaises(ValueError):
            instance.record_page("site.test", "https://site.test/a", assessment="BAD")
        self.assertFalse(instance.is_pruned("site.test", "relative/path"))


class ResetAndStatusTests(BrainTestCase):
    def test_reset_single_host_removes_only_that_host(self):
        instance = self.make()
        instance.observe("a.test", brain.HostObservation(status=429, retry_after_s=10))
        instance.observe("b.test", brain.HostObservation(status=503, elapsed_s=0.1, base_delay_s=0.25))
        instance.record_page("a.test", "https://a.test/tag/1", assessment=LOW)
        self.assertEqual(instance.reset("a.test"), 1)
        self.assertEqual(instance.reset("a.test"), 0)
        self.assertIsNone(instance.host_profile("a.test"))
        self.assertEqual(instance.store.list_paths("a.test"), [])
        self.assertIsNotNone(instance.host_profile("b.test"))
        self.assertTrue(instance.before_request("a.test").allowed)
        decisions_a = instance.decisions(host="a.test")
        self.assertEqual(len(decisions_a), 1)
        self.assertEqual(decisions_a[0]["kind"], "reset")

    def test_reset_all_clears_profiles_paths_runtime_and_logs(self):
        instance = self.make()
        instance.observe("a.test", brain.HostObservation(status=429, retry_after_s=10))
        instance.observe("b.test", brain.HostObservation(status=503, elapsed_s=0.1, base_delay_s=0.25))
        instance.record_page("b.test", "https://b.test/tag/1", assessment=LOW)
        self.assertEqual(instance.reset(), 2)
        self.assertEqual(instance.store.list_hosts(), [])
        self.assertEqual(instance.store.list_paths(), [])
        decisions = instance.decisions()
        self.assertEqual(len(decisions), 1)
        self.assertEqual(decisions[0]["kind"], "reset")
        self.assertEqual(decisions[0]["details"]["removed_hosts"], 2)
        fresh = instance.observe("b.test", brain.HostObservation(status=200, elapsed_s=0.1, base_delay_s=0.25))
        self.assertEqual(fresh.previous_state, brain.HEALTHY)
        self.assertEqual(fresh.state, brain.HEALTHY)
        self.assertAlmostEqual(fresh.safe_delay_s, 0.25)

    def test_status_is_json_serializable_and_filterable(self):
        instance = self.make(max_concurrency=4, soft_memory_bytes=10_000_000)
        instance.observe("a.test", brain.HostObservation(status=429, elapsed_s=0.1, retry_after_s=10))
        instance.observe("b.test", brain.HostObservation(status=200, elapsed_s=0.1, base_delay_s=0.25, rss_bytes=2_000_000))
        instance.record_page("b.test", "https://b.test/tag/1", assessment=GOOD)
        all_status = instance.status()
        json.dumps(all_status, ensure_ascii=False)
        self.assertEqual([h["host"] for h in all_status["hosts"]], ["a.test", "b.test"])
        self.assertEqual(len(all_status["paths"]), 1)
        self.assertEqual(all_status["concurrency"]["current_concurrency"], 4)
        self.assertEqual(all_status["prune_after"], 5)
        filtered = instance.status(host="a.test", decision_limit=2)
        self.assertEqual([h["host"] for h in filtered["hosts"]], ["a.test"])
        self.assertIn("latency", filtered["hosts"][0])
        self.assertEqual(filtered["paths"], [])
        self.assertTrue(all(d["host"] == "a.test" for d in filtered["decisions"]))
        self.assertLessEqual(len(filtered["decisions"]), 2)
        missing = instance.status(host="missing.test")
        self.assertEqual(missing["hosts"], [])
        compact = instance.status(include_paths=False)
        self.assertNotIn("paths", compact)

    def test_decisions_limit_filters_and_empty(self):
        instance = self.make()
        self.assertEqual(instance.decisions(), [])
        self.assertEqual(instance.decisions(limit=0), [])
        for _ in range(5):
            self.observe_ok(instance)
        self.assertEqual(len(instance.decisions(limit=3)), 3)
        ids = [d["id"] for d in instance.decisions(limit=3)]
        self.assertEqual(ids, sorted(ids))
        self.assertTrue(all(d["kind"] == "pacing" for d in instance.decisions()))
        self.assertEqual(instance.decisions(host="other.test"), [])

    def test_profile_dataclasses_are_serializable(self):
        instance = self.make()
        result = self.observe_ok(instance)
        json.dumps(asdict(instance.host_profile("site.test")), ensure_ascii=False)
        json.dumps(result.to_dict(), ensure_ascii=False)
        decision = instance.before_request("site.test")
        json.dumps(decision.to_dict(), ensure_ascii=False)
        self.assertEqual(asdict(instance.host_profile("site.test"))["state"], brain.HEALTHY)

    def test_shared_store_can_be_injected_and_is_not_closed_by_brain(self):
        store = brain.SiteBrainStore(self.db)
        self.addCleanup(store.close)
        instance = brain.SiteBrain(store=store, clock=self.clock, soft_memory_bytes=None)
        self.observe_ok(instance)
        instance.close()
        self.assertFalse(store.closed)
        self.assertIsNotNone(store.get_host("site.test"))


if __name__ == "__main__":
    unittest.main()
