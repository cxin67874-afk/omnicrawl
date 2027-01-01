"""Phase 1 tests: explainable page health, online latency statistics, URL skeletons."""

import json
import math
import statistics
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import signals

CN_ARTICLE = (
    "分布式爬虫需要在采集效率与站点礼貌之间保持平衡，合理控制请求节奏，"
    "尊重站长设置的抓取规则，避免给普通访问者造成额外压力。"
)
EN_ARTICLE = (
    "A resilient crawler balances throughput with courtesy, paces requests carefully, "
    "respects site rules, and avoids placing unnecessary load on origin servers."
)


class PageAssessmentTests(unittest.TestCase):
    def assert_contract(self, assessment):
        self.assertIn(assessment.health, signals.HEALTH_STATES)
        self.assertGreaterEqual(assessment.risk_score, 0.0)
        self.assertLessEqual(assessment.risk_score, 1.0)
        self.assertGreaterEqual(assessment.confidence, 0.5)
        self.assertLessEqual(assessment.confidence, 1.0)
        self.assertEqual(assessment.confidence, round(max(assessment.risk_score, 1.0 - assessment.risk_score), 4))
        self.assertTrue(assessment.reasons)
        for reason in assessment.reasons:
            self.assertRegex(reason, r"[\u4e00-\u9fff]")
        for value in assessment.signals.values():
            self.assertGreaterEqual(value, 0.0)
            self.assertLessEqual(value, 1.0)

    def test_good_plain_text_chinese_and_english(self):
        cn = signals.assess_page(text=CN_ARTICLE * 20)
        en = signals.assess_page(text=EN_ARTICLE * 30)
        for page in (cn, en):
            self.assert_contract(page)
            self.assertEqual(page.health, signals.GOOD)
            self.assertLess(page.risk_score, 0.05)
            self.assertIn("未达到", page.reasons[0])
            self.assertEqual(page.signals["soft_keywords"], 0.0)
            self.assertEqual(page.signals["login_wall"], 0.0)

    def test_good_html_article(self):
        html = f"<html><head><title>礼貌采集实践</title></head><body><article><p>{CN_ARTICLE * 20}</p></article></body></html>"
        page = signals.assess_page(html)
        self.assert_contract(page)
        self.assertEqual(page.health, signals.GOOD)
        self.assertEqual(page.facts["meaningful_chars"], sum(char.isalnum() for char in CN_ARTICLE * 20))
        self.assertEqual(page.signals["js_shell"], 0.0)

    def test_soft_block_chinese_title_and_body(self):
        html = "<html><head><title>安全验证</title></head><body>请完成安全验证后继续访问</body></html>"
        page = signals.assess_page(html)
        self.assert_contract(page)
        self.assertEqual(page.health, signals.SOFT_BLOCK)
        self.assertGreaterEqual(page.signals["soft_keywords"], 0.55)
        self.assertGreater(page.risk_score, 0.8)
        self.assertIn("软风控", page.reasons[0])
        self.assertIn("安全验证", page.reasons[0])

    def test_soft_block_english_cloudflare(self):
        page = signals.assess_page("Just a moment... Checking your browser before accessing. Verify you are human.")
        self.assert_contract(page)
        self.assertEqual(page.health, signals.SOFT_BLOCK)
        self.assertGreaterEqual(page.signals["soft_keywords"], 0.9)
        self.assertIn("Checking your browser", " ".join(page.reasons))
        self.assertIn("Just a moment", " ".join(page.reasons))

    def test_soft_block_normal_keyword_on_short_page(self):
        page = signals.assess_page(html="<html><head><title>Attention Required</title></head><body>Please complete the captcha.</body></html>")
        self.assert_contract(page)
        self.assertEqual(page.health, signals.SOFT_BLOCK)
        self.assertIn("captcha", " ".join(page.reasons).lower())

    def test_long_prose_mentioning_verification_and_cloudflare_is_not_blocked(self):
        prose = (
            "很多站长会配置 Cloudflare 的验证码与人机验证，并讨论 captcha、登录墙和访问频率限制。"
            "这些术语在技术文章里只是正常讨论，正常的长篇正文不能因此被误杀。"
        )
        body = (CN_ARTICLE + prose) * 12
        html = f"<html><head><title>如何解决 Cloudflare 验证码与登录墙</title></head><body><article><p>{body}</p></article></body></html>"
        page = signals.assess_page(html)
        self.assert_contract(page)
        self.assertEqual(page.health, signals.GOOD)
        self.assertLess(page.signals["soft_keywords"], 0.3)
        self.assertLess(page.signals["login_wall"], 0.2)
        self.assertLess(page.risk_score, 0.4)
        self.assertLessEqual(page.facts["keyword_attenuation"], 0.1)
        self.assertIn("已衰减", " ".join(page.reasons))

    def test_script_markup_text_does_not_trigger_keywords(self):
        html = (
            "<html><head><title>正常页面</title><script>const msg = 'Just a moment... Verify you are human. 请输入验证码';</script>"
            f"</head><body><article>{EN_ARTICLE * 30}</article></body></html>"
        )
        page = signals.assess_page(html)
        self.assert_contract(page)
        self.assertEqual(page.health, signals.GOOD)
        self.assertEqual(page.signals["soft_keywords"], 0.0)

    def test_login_wall_chinese_title_and_short_body(self):
        html = "<html><head><title>用户登录</title></head><body><p>请登录后查看全文</p></body></html>"
        page = signals.assess_page(html)
        self.assert_contract(page)
        self.assertEqual(page.health, signals.LOGIN_WALL)
        self.assertGreaterEqual(page.signals["login_wall"], 0.5)
        self.assertIn("登录", page.reasons[0])

    def test_login_wall_english_members_only(self):
        page = signals.assess_page(text="Sign in to continue. This article is for members only. Please log in to view.")
        self.assert_contract(page)
        self.assertEqual(page.health, signals.LOGIN_WALL)
        self.assertGreaterEqual(page.signals["login_wall"], 0.5)
        self.assertIn("Sign in to continue", page.reasons[0])

    def test_password_input_alone_is_login_wall(self):
        html = '<html><body><form><input type="password" name="pw"></form></body></html>'
        page = signals.assess_page(html)
        self.assert_contract(page)
        self.assertEqual(page.health, signals.LOGIN_WALL)
        self.assertTrue(page.facts["password_input"])
        self.assertGreater(page.signals["login_wall"], 0.5)
        self.assertIn("password", page.reasons[0])

    def test_password_input_in_long_article_is_attenuated(self):
        html = (
            "<html><head><title>会员系统设计复盘</title></head><body><article><p>"
            + CN_ARTICLE * 20
            + '</p></article><input type="password" name="hidden-modal"></body></html>'
        )
        page = signals.assess_page(html)
        self.assert_contract(page)
        self.assertEqual(page.health, signals.GOOD)
        self.assertTrue(page.facts["password_input"])
        self.assertLess(page.signals["login_wall"], 0.1)
        self.assertIn("衰减", " ".join(page.reasons))

    def test_spa_marker_and_scripts_is_js_shell(self):
        html = '<html><head><title>App</title></head><body><div id="root"></div><script src="/app.js"></script></body></html>'
        page = signals.assess_page(html)
        self.assert_contract(page)
        self.assertEqual(page.health, signals.JS_SHELL)
        self.assertTrue(page.facts["spa_marker"])
        self.assertGreaterEqual(page.signals["js_shell"], 0.6)
        self.assertIn("JS 空壳", page.reasons[0])
        self.assertGreater(page.risk_score, 0.9)

    def test_sparse_root_without_marker_is_still_js_shell(self):
        html = '<html><body><div id="app"></div><script type="module" src="/a.js"></script><script src="/b.js"></script></body></html>'
        page = signals.assess_page(html)
        self.assertEqual(page.health, signals.JS_SHELL)
        self.assertGreaterEqual(page.signals["js_shell"], 0.6)
        self.assertGreater(page.risk_score, 0.9)

    def test_low_content_short_plain_text(self):
        page = signals.assess_page(text="只有一点点内容。", meaningful_chars=8)
        self.assert_contract(page)
        self.assertEqual(page.health, signals.LOW_CONTENT)
        self.assertGreater(page.signals["low_content"], 0.9)
        self.assertIn("低于阈值", page.reasons[0])
        self.assertEqual(page.facts["meaningful_chars"], 8)

    def test_empty_input_is_low_content_with_nonzero_risk(self):
        page = signals.assess_page("")
        self.assert_contract(page)
        self.assertEqual(page.health, signals.LOW_CONTENT)
        self.assertGreater(page.risk_score, 0.4)

    def test_content_drop_against_previous_snapshot(self):
        page = signals.assess_page(text="正文", meaningful_chars=300, previous_chars=2000)
        self.assert_contract(page)
        self.assertEqual(page.health, signals.CONTENT_DROP)
        self.assertGreaterEqual(page.signals["content_drop"], 0.6)
        self.assertIn("上一快照", page.reasons[0])
        self.assertIn("85%", page.reasons[0])
        self.assertEqual(page.facts["baselines"][0]["label"], "上一快照")

    def test_content_drop_against_same_site_history_median(self):
        page = signals.assess_page(text="正文", meaningful_chars=300, history_chars=[1000, 1200, 1400])
        self.assert_contract(page)
        self.assertEqual(page.health, signals.CONTENT_DROP)
        self.assertIn("同站历史中位数 1200", page.reasons[0])
        self.assertIn("75%", page.reasons[0])

    def test_history_median_takes_priority_over_site_median_argument(self):
        page = signals.assess_page(text="正文", meaningful_chars=1000, history_chars=[1000, 1200, 1400], site_median_chars=5000)
        self.assert_contract(page)
        self.assertEqual(page.health, signals.GOOD)
        self.assertEqual(page.signals["content_drop"], 0.0)
        self.assertEqual(page.facts["baselines"], [])

    def test_small_absolute_drop_is_not_content_drop(self):
        page = signals.assess_page(text="正文", meaningful_chars=60, previous_chars=100)
        self.assertEqual(page.health, signals.LOW_CONTENT)
        self.assertEqual(page.signals["content_drop"], 0.0)

    def test_moderate_drop_is_a_weak_signal_only(self):
        page = signals.assess_page(text="正常文章正文", meaningful_chars=600, previous_chars=1000)
        self.assert_contract(page)
        self.assertEqual(page.health, signals.GOOD)
        self.assertGreater(page.signals["content_drop"], 0.1)
        self.assertLess(page.signals["content_drop"], 0.4)
        self.assertNotIn("正文骤降", " ".join(page.reasons))

    def test_invalid_history_values_are_ignored(self):
        page = signals.assess_page(text="正常文章正文", meaningful_chars=200, history_chars=[0, -5, float("nan"), float("inf"), 1000])
        self.assert_contract(page)
        self.assertEqual(page.health, signals.CONTENT_DROP)
        self.assertEqual(page.facts["baselines"][0]["chars"], 1000)

    def test_meta_refresh_is_weak_structure_signal(self):
        html = (
            '<html><head><meta http-equiv="refresh" content="0;url=/next"></head><body><p>'
            + CN_ARTICLE * 5
            + "</p></body></html>"
        )
        page = signals.assess_page(html)
        self.assert_contract(page)
        self.assertEqual(page.health, signals.GOOD)
        self.assertTrue(page.facts["meta_refresh"])
        self.assertEqual(page.signals["meta_refresh"], 0.7)
        self.assertEqual(page.signals["soft_keywords"], 0.0)
        self.assertGreater(page.risk_score, 0.0)
        self.assertLessEqual(page.risk_score, 0.2)
        self.assertIn("弱信号", " ".join(page.reasons))

    def test_high_link_density_raises_risk_and_is_explained(self):
        links = '<a href="/nav">链接文字</a>' * 30
        linked = signals.assess_page(f"<html><body>{links}</body></html>")
        plain = signals.assess_page(f"<html><body><p>{'链接文字' * 30}</p></body></html>")
        self.assert_contract(linked)
        self.assertGreater(linked.signals["high_link_density"], 0.8)
        self.assertGreater(linked.risk_score, plain.risk_score)
        self.assertIn("链接密度偏高", " ".join(linked.reasons))
        self.assertEqual(plain.signals["high_link_density"], 0.0)

    def test_low_visible_text_ratio_is_explained(self):
        text = CN_ARTICLE * 2
        bloated = signals.assess_page(f"<html><body>{'<!-- padding -->' * 500}<p>{text}</p></body></html>")
        concise = signals.assess_page(f"<html><body><p>{text}</p></body></html>")
        self.assert_contract(bloated)
        self.assertGreater(bloated.signals["low_text_ratio"], 0.3)
        self.assertGreater(bloated.risk_score, concise.risk_score)
        self.assertIn("体积比偏低", " ".join(bloated.reasons))

    def test_bytes_input_decodes_utf8(self):
        page = signals.assess_page("<html><head><title>安全验证</title></head><body>请完成安全验证</body></html>".encode())
        self.assertEqual(page.health, signals.SOFT_BLOCK)
        self.assertIn("安全验证", page.reasons[0])

    def test_explicit_text_overrides_html_extraction(self):
        page = signals.assess_page("<html><body>Just a moment...</body></html>", text=EN_ARTICLE * 30)
        self.assertEqual(page.health, signals.GOOD)
        self.assertEqual(page.signals["soft_keywords"], 0.0)

    def test_to_dict_is_json_serializable(self):
        payload = signals.assess_page("<html><body>短</body></html>").to_dict()
        encoded = json.dumps(payload, ensure_ascii=False)
        decoded = json.loads(encoded)
        self.assertEqual(decoded["health"], signals.LOW_CONTENT)
        self.assertEqual(set(decoded["signals"]), {
            "soft_keywords", "login_wall", "js_shell", "content_drop", "low_content",
            "low_text_ratio", "high_link_density", "meta_refresh",
        })
        self.assertIn("reasons", decoded)


class LatencyTrackerTests(unittest.TestCase):
    def test_first_sample_initializes_all_statistics(self):
        tracker = signals.LatencyTracker()
        tracker.observe(0.25)
        self.assertEqual(tracker.count, 1)
        self.assertEqual(tracker.fast_ewma, 0.25)
        self.assertEqual(tracker.slow_ewma, 0.25)
        self.assertEqual(tracker.mean, 0.25)
        self.assertEqual(tracker.m2, 0.0)
        self.assertEqual(tracker.variance, 0.0)
        self.assertEqual(tracker.gradient, 1.0)
        self.assertFalse(tracker.elevated)
        self.assertEqual(tracker.last, 0.25)

    def test_dual_ewma_matches_reference_recurrence(self):
        samples = [0.12, 0.48, 0.21, 0.93, 0.31, 0.66, 0.18]
        fast = slow = samples[0]
        tracker = signals.LatencyTracker()
        for sample in samples:
            tracker.observe(sample)
        for sample in samples[1:]:
            fast += 0.35 * (sample - fast)
            slow += 0.08 * (sample - slow)
        self.assertAlmostEqual(tracker.fast_ewma, fast, places=12)
        self.assertAlmostEqual(tracker.slow_ewma, slow, places=12)
        self.assertAlmostEqual(tracker.gradient, slow / fast, places=12)

    def test_aliases_observe_same_sample(self):
        samples = [0.2, 0.5, 0.4, 0.9]
        primary = signals.LatencyTracker()
        aliases = signals.LatencyTracker()
        for sample in samples:
            primary.observe(sample)
        aliases.add(samples[0])
        aliases.update(samples[1])
        aliases.observe(samples[2])
        aliases.observe(samples[3])
        self.assertEqual(aliases.snapshot(), primary.snapshot())

    def test_welford_matches_batch_statistics(self):
        samples = [0.18 + (index % 7) * 0.043 for index in range(53)]
        tracker = signals.LatencyTracker(fast_alpha=0.5, slow_alpha=0.1)
        for sample in samples:
            tracker.observe(sample)
        self.assertEqual(tracker.count, len(samples))
        self.assertAlmostEqual(tracker.mean, statistics.fmean(samples), places=12)
        self.assertAlmostEqual(tracker.variance, statistics.pvariance(samples), places=12)
        self.assertAlmostEqual(tracker.sample_variance, statistics.variance(samples), places=12)
        self.assertAlmostEqual(tracker.std, statistics.pstdev(samples), places=12)
        self.assertAlmostEqual(tracker.m2, sum((x - tracker.mean) ** 2 for x in samples), places=10)

    def test_welford_handles_large_offset_without_cancellation(self):
        base = 1_000_000.0
        samples = [base + delta for delta in (0.0, 0.01, -0.01, 0.02, -0.02, 0.0)]
        tracker = signals.LatencyTracker()
        for sample in samples:
            tracker.observe(sample)
        self.assertAlmostEqual(tracker.mean, statistics.fmean(samples), places=8)
        self.assertAlmostEqual(tracker.variance, statistics.pvariance(samples), places=8)

    def test_stable_stream_is_not_elevated(self):
        tracker = signals.LatencyTracker()
        for _ in range(100):
            tracker.observe(0.2)
        self.assertEqual(tracker.std, 0.0)
        self.assertAlmostEqual(tracker.gradient, 1.0)
        self.assertFalse(tracker.elevated)

    def test_sudden_spike_after_mature_baseline_is_elevated(self):
        tracker = signals.LatencyTracker()
        for _ in range(120):
            tracker.observe(0.2)
        self.assertFalse(tracker.elevated)
        tracker.observe(1.6)
        self.assertLess(tracker.gradient, 0.7)
        self.assertGreater(tracker.fast_ewma, tracker.slow_ewma * 2.2)
        self.assertGreater(tracker.fast_ewma, tracker.slow_ewma + 2.5 * tracker.std)
        self.assertTrue(tracker.elevated)

    def test_early_spike_moves_gradient_before_sigma_envelope(self):
        tracker = signals.LatencyTracker()
        for _ in range(10):
            tracker.observe(0.2)
        tracker.observe(0.8)
        self.assertLess(tracker.gradient, 0.7)
        self.assertFalse(tracker.elevated)
        self.assertGreater(tracker.fast_ewma, tracker.slow_ewma)

    def test_zero_latency_stream_is_safe(self):
        tracker = signals.LatencyTracker()
        for _ in range(8):
            tracker.observe(0.0)
        self.assertEqual(tracker.gradient, 1.0)
        self.assertEqual(tracker.std, 0.0)
        self.assertFalse(tracker.elevated)
        tracker.observe(0.2)
        self.assertGreater(tracker.fast_ewma, 0.0)
        self.assertLess(tracker.gradient, 1.0)

    def test_invalid_samples_are_rejected_without_mutating_state(self):
        tracker = signals.LatencyTracker()
        tracker.observe(0.3)
        before = tracker.snapshot()
        for bad in (-0.1, float("nan"), float("inf"), "not-a-number"):
            with self.assertRaises(ValueError):
                tracker.observe(bad)
        self.assertEqual(tracker.snapshot(), before)

    def test_invalid_configuration_is_rejected(self):
        for kwargs in (
            {"fast_alpha": 0.0},
            {"fast_alpha": 1.2},
            {"slow_alpha": 0.0},
            {"fast_alpha": 0.1, "slow_alpha": 0.2},
            {"elevation_ratio": 0.0},
            {"elevation_sigma": -1.0},
            {"elevation_ratio": float("nan")},
        ):
            with self.assertRaises(ValueError):
                signals.LatencyTracker(**kwargs)

    def test_snapshot_is_json_serializable_with_raw_last(self):
        tracker = signals.LatencyTracker()
        for sample in (0.2, 0.25, 0.3):
            tracker.observe(sample)
        snap = tracker.snapshot()
        self.assertEqual(snap["count"], 3)
        self.assertEqual(snap["last"], 0.3)
        self.assertFalse(snap["elevated"])
        json.dumps(snap)
        self.assertTrue(math.isclose(snap["gradient"], round(tracker.gradient, 6)))


class UrlSkeletonTests(unittest.TestCase):
    def test_required_blog_template(self):
        url = "https://example.com/blog/123/a-very-long-article-slug-with-many-words?page=2&sort=new"
        self.assertEqual(signals.url_skeleton(url), "example.com:/blog/{num}/{slug}?page=*&sort=*")

    def test_numbers_slugs_query_order_and_fragments_collapse(self):
        first = "https://example.com/blog/12345/first-long-slug-that-exceeds-thirty-two-chars?page=2&sort=new#comments"
        second = "https://Example.COM:443/blog/987654/second-completely-different-long-slug-name?sort=hot&page=99#top"
        self.assertEqual(signals.url_skeleton(first), "example.com:/blog/{num}/{slug}?page=*&sort=*")
        self.assertEqual(signals.url_skeleton(second), signals.url_skeleton(first))

    def test_distinct_structural_paths_do_not_collapse(self):
        blog = signals.url_skeleton("https://example.com/blog/123/title")
        docs = signals.url_skeleton("https://example.com/docs/123/title")
        other_host = signals.url_skeleton("https://other.example/blog/123/title")
        self.assertNotEqual(blog, docs)
        self.assertNotEqual(blog, other_host)
        self.assertEqual(blog, "example.com:/blog/{num}/title")

    def test_date_formats_normalize_equally(self):
        a = signals.url_skeleton("https://example.com/blog/2026/01/15/post-12345")
        b = signals.url_skeleton("https://example.com/blog/2025/12/31/post-98765")
        c = signals.url_skeleton("https://example.com/blog/20260115/story.html")
        self.assertEqual(a, "example.com:/blog/{date}/post-{num}")
        self.assertEqual(b, a)
        self.assertEqual(c, "example.com:/blog/{date}/story.html")

    def test_inline_and_compact_dates_in_single_segment(self):
        self.assertEqual(signals.url_skeleton("https://example.com/archive/2026-01-15/12"), "example.com:/archive/{date}/{num}")
        self.assertEqual(signals.url_skeleton("https://example.com/archive/20260115"), "example.com:/archive/{date}")

    def test_uuid_and_hex_identifiers(self):
        uuid_a = signals.url_skeleton("https://example.com/item/550e8400-e29b-41d4-a716-446655440000")
        uuid_b = signals.url_skeleton("https://example.com/item/123e4567-e89b-12d3-a456-426614174000")
        self.assertEqual(uuid_a, "example.com:/item/{id}")
        self.assertEqual(uuid_b, uuid_a)
        self.assertEqual(signals.url_skeleton("https://example.com/build/deadbeef1234"), "example.com:/build/{id}")
        self.assertEqual(signals.url_skeleton("https://example.com/build/a1b2c3d4e5f6a7b8"), "example.com:/build/{id}")

    def test_numbers_embedded_in_segment(self):
        self.assertEqual(signals.url_skeleton("https://example.com/article/123456.html?ref=abc"), "example.com:/article/{num}.html?ref=*")
        self.assertEqual(signals.url_skeleton("https://example.com/file-2026-12345.pdf"), "example.com:/file-{num}-{num}.pdf")
        self.assertEqual(signals.url_skeleton("https://example.com/thread/42"), "example.com:/thread/{num}")

    def test_query_values_are_never_retained(self):
        skeleton = signals.url_skeleton("https://example.com/search?q=secret%20token&page=&lang=zh-CN")
        self.assertEqual(skeleton, "example.com:/search?lang=*&page=*&q=*")
        for secret in ("secret", "token", "zh-CN"):
            self.assertNotIn(secret, skeleton)

    def test_default_ports_and_host_case_fragments_credentials(self):
        self.assertEqual(signals.url_skeleton("http://EXAMPLE.com:80/a/123"), "example.com:/a/{num}")
        self.assertEqual(signals.url_skeleton("https://example.com:443/a/456#x"), "example.com:/a/{num}")
        self.assertEqual(signals.url_skeleton("https://example.com:8443/a/456"), "example.com:8443:/a/{num}")
        redacted = signals.url_skeleton("https://user:password@Example.COM./shop/123?token=abc#frag")
        self.assertEqual(redacted, "example.com:/shop/{num}?token=*")
        self.assertNotIn("password", redacted)
        self.assertNotIn("abc", redacted)

    def test_root_path_and_ipv6(self):
        self.assertEqual(signals.url_skeleton("https://example.com"), "example.com:/")
        self.assertEqual(signals.url_skeleton("https://example.com/?b=2&a=1"), "example.com:/?a=*&b=*")
        self.assertEqual(signals.url_skeleton("https://[::1]:8443/a/12"), "[::1]:8443:/a/{num}")

    def test_invalid_or_non_http_urls_return_empty(self):
        for url in ("", "   ", "relative/path", "/absolute/path", "//example.com/a", "http://", "http://example.com:bad/port", "ftp://example.com/a", "mailto:a@example.com", None):
            self.assertEqual(signals.url_skeleton(url), "")

    def test_skeleton_is_nonempty_and_stable_for_many_shapes(self):
        urls = [
            "https://example.com/",
            "https://example.com/products/1001/red-running-shoes",
            "https://example.com/products/2002/blue-summer-jacket",
            "https://example.com/user/profile",
            "https://sub.example.com:9000/api/v2/items/77?include=all",
        ]
        for url in urls:
            skeleton = signals.url_skeleton(url)
            self.assertTrue(skeleton)
            self.assertEqual(skeleton, signals.url_skeleton(url))


if __name__ == "__main__":
    unittest.main()
