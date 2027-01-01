import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import omnicrawl

JS_SHELL = (
    "Quotes to Scrape\n\n[Quotes to Scrape](/)\n=====================\n\n"
    "[Login](/login)\n\n* [Next \u2192](/js/page/2/)\n\n"
    "Quotes by: [GoodReads.com](https://www.goodreads.com/quotes)\n\n"
    "Made with \u2764 by [Zyte](https://www.zyte.com)"
)
REAL_PAGE = "# Quotes\n\n" + "\n".join(
    f"\u201cThe world is shaped by {word} and {word} again.\u201d" for word in ("courage", "kindness", "patience") * 6
)


class QualityTests(unittest.TestCase):
    def test_js_shell_rejected_as_short(self):
        result = omnicrawl.assess_text(JS_SHELL)
        self.assertFalse(result["useful"])
        self.assertFalse(result["blocked"])
        self.assertLess(result["chars"], omnicrawl.MIN_USEFUL_CHARS)

    def test_real_content_useful(self):
        result = omnicrawl.assess_text(REAL_PAGE)
        self.assertTrue(result["useful"])
        self.assertGreaterEqual(result["chars"], omnicrawl.MIN_USEFUL_CHARS)
        self.assertEqual(result["reason"], "ok")

    def test_challenge_page_flagged(self):
        result = omnicrawl.assess_text("# Just a moment...\n\n" + REAL_PAGE)
        self.assertFalse(result["useful"])
        self.assertTrue(result["blocked"])
        self.assertIn("\u62e6\u622a", result["reason"])


class SelectionTests(unittest.TestCase):
    def test_prefers_useful_candidate(self):
        attempts = [
            {"engine": "scrapling-fast", "ok": True, "useful": False, "blocked": False, "chars": 154},
            {"engine": "scrapling-stealth", "ok": True, "useful": True, "blocked": False, "chars": 1585},
        ]
        chosen, ok, note = omnicrawl.choose_final(attempts)
        self.assertTrue(ok)
        self.assertEqual(chosen["engine"], "scrapling-stealth")
        self.assertEqual(note, "")

    def test_short_page_accepted_after_fallbacks(self):
        attempts = [
            {"engine": "scrapling-fast", "ok": True, "useful": False, "blocked": False, "chars": 120},
            {"engine": "scrapling-stealth", "ok": True, "useful": False, "blocked": False, "chars": 140},
        ]
        chosen, ok, note = omnicrawl.choose_final(attempts)
        self.assertTrue(ok)
        self.assertEqual(chosen["engine"], "scrapling-stealth")
        self.assertIn("\u504f\u77ed", note)

    def test_all_blocked_is_failure(self):
        attempts = [
            {"engine": "scrapling-fast", "ok": True, "useful": False, "blocked": True, "chars": 300},
            {"engine": "scrapling-stealth", "ok": True, "useful": False, "blocked": True, "chars": 280},
        ]
        chosen, ok, note = omnicrawl.choose_final(attempts)
        self.assertFalse(ok)
        self.assertEqual(chosen["engine"], "scrapling-fast")
        self.assertIn("\u62e6\u622a", note)

    def test_no_successful_candidate(self):
        attempts = [{"engine": "scrapling-fast", "ok": False, "useful": False, "blocked": False, "chars": 0}]
        chosen, ok, _ = omnicrawl.choose_final(attempts)
        self.assertFalse(ok)
        self.assertIsNone(chosen)


class RoutingTests(unittest.TestCase):
    def test_auto_falls_back_to_crawl4ai_when_stealth_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            outdir = Path(tmp) / "run"

            def fake_engine(engine, url, outdir, index, selector=None, wait_selector=None, **kwargs):
                md_path = outdir / "attempts" / f"{index:02d}-{engine}.md"
                md_path.parent.mkdir(parents=True, exist_ok=True)
                base = {
                    "blocked": False,
                    "elapsed_s": 0.1,
                    "timed_out": False,
                    "log": str(md_path.with_suffix(".log")),
                    "markdown": str(md_path),
                }
                if engine == "fast":
                    md_path.write_text("tiny", encoding="utf-8")
                    return {**base, "engine": "scrapling-fast", "ok": True, "useful": False,
                            "chars": 4, "bytes": 4, "returncode": 0, "reason": "too short"}
                if engine == "stealth":
                    md_path.write_text("", encoding="utf-8")
                    return {**base, "engine": "scrapling-stealth", "ok": False, "useful": False,
                            "chars": 0, "bytes": 0, "returncode": 124, "timed_out": True, "reason": "timeout"}
                md_path.write_text(REAL_PAGE, encoding="utf-8")
                return {**base, "engine": "crawl4ai-markdown", "ok": True, "useful": True,
                        "chars": omnicrawl.meaningful_chars(REAL_PAGE),
                        "bytes": len(REAL_PAGE.encode("utf-8")), "returncode": 0, "reason": "ok"}

            args = SimpleNamespace(engine="auto", url="https://localhost/", out=str(outdir),
                                   selector=None, wait_selector=None, allow_private=True)
            with patch.object(omnicrawl, "run_engine", side_effect=fake_engine) as mocked:
                rc = omnicrawl.run_single(args)
            self.assertEqual(rc, 0)
            self.assertEqual([call.args[0] for call in mocked.call_args_list], ["fast", "stealth", "markdown"])
            report = json.loads((outdir / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(report["engine"], "crawl4ai-markdown")
            self.assertTrue(report["ok"])
            self.assertEqual((outdir / "page.md").read_text(encoding="utf-8"), REAL_PAGE)


class NamingTests(unittest.TestCase):
    def test_slugify(self):
        self.assertEqual(
            omnicrawl.slugify("https://quotes.toscrape.com/js/page/2/"),
            "quotes-toscrape-com-js-page-2",
        )
        self.assertEqual(omnicrawl.slugify("https://example.com/"), "example-com")


if __name__ == "__main__":
    unittest.main()
