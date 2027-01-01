import contextlib
import gzip
import io
import json
import stat
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import cache
import expert
import feeds
import fingerprint
import omnicrawl
import readable
import security
import spider

TOPIC_A = "分布式爬虫调度与礼貌抓取策略"
TOPIC_B = "浏览器渲染管线与前端性能优化"
TOPIC_C = "数据库索引设计与查询优化原理"
TOPIC_D = "内容可读性算法与信息抽取方法"


def article_page(title, topic, links=(), extra="", byline=None, head_extra=""):
    paragraph = (topic + "，这是用于验证正文提取、缓存与增量更新流程的详细说明，包含足够的有效中文内容与完整标点。") * 4 + extra
    anchors = " ".join(f'<a href="{href}">{href}</a>' for href in links)
    meta = f'<meta name="author" content="{byline}">' if byline else ""
    return (
        f'<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><title>{title}</title>{meta}{head_extra}</head>'
        f'<body><header>页眉导航</header><nav>首页 归档 关于</nav><main><article><h1>{title}</h1>'
        f'<p>{paragraph}</p><p>{anchors}</p></article></main><aside>侧栏推荐</aside>'
        f'<footer>版权页脚</footer></body></html>'
    )


class FakeClock:
    def __init__(self, start=0.0):
        self.now = float(start)
        self.sleeps = []

    def time(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append(round(float(seconds), 4))
        self.now += float(seconds)


class ReadableTests(unittest.TestCase):
    def test_extracts_article_markdown_and_drops_boilerplate(self):
        long_para = "这是文章的第一段正文，用来讨论网页内容提取的细节，包含逗号、句号与足够多的有效中文文字。" * 5
        html = f"""<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
        <title>爬虫的自我修养 - 测试站点</title><meta name="author" content="张三">
        <meta property="og:title" content="OG 标题"><meta name="description" content="文章简介"></head>
        <body><header>顶部导航</header><nav>首页 分类 标签</nav>
        <main><article class="post-content"><h1>爬虫的自我修养</h1>
        <p>{long_para}</p>
        <p>第二段有<strong>加粗文字</strong>、<em>斜体文字</em>和<a href="/relative/path">相对链接</a>。</p>
        <h2>清单</h2><ul><li>第一项<ul><li>嵌套项</li></ul></li><li>第二项</li></ul>
        <blockquote>引用内容</blockquote>
        <pre><code class="language-python">def crawl(url):\n    return url\n</code></pre>
        <img data-src="/lazy/image.jpg" alt="懒加载图" src="data:image/gif;base64,R0lGOD">
        <img src="/tracker.gif" alt="像素" width="1" height="1">
        <table><thead><tr><th>名称</th><th>值</th></tr></thead><tbody><tr><td>A</td><td>1</td></tr></tbody></table>
        <div class="share-buttons">分享到微博</div><div class="related-articles">相关推荐</div>
        </article></main>
        <aside class="sidebar">侧栏广告</aside><section class="comments">评论区内容</section>
        <footer>页脚版权信息</footer><script>var hidden = "不应出现";</script></body></html>"""
        info = readable.extract_readable(html, "https://example.com/posts/1")
        self.assertEqual(info["title"], "爬虫的自我修养")
        self.assertEqual(info["byline"], "张三")
        self.assertEqual(info["content_tag"], "article")
        self.assertGreater(info["meaningful_chars"], 100)
        self.assertGreater(info["cjk_chars"], 50)
        self.assertGreater(info["word_count"], 0)
        self.assertGreater(info["reading_minutes"], 0)
        self.assertEqual(info["description"], "文章简介")
        md = info["markdown"]
        self.assertIn("**加粗文字**", md)
        self.assertIn("*斜体文字*", md)
        self.assertIn("[相对链接](https://example.com/relative/path)", md)
        self.assertIn("  - 嵌套项", md)
        self.assertIn("> 引用内容", md)
        self.assertIn("```python", md)
        self.assertIn("![懒加载图](https://example.com/lazy/image.jpg)", md)
        self.assertIn("| 名称 | 值 |", md)
        self.assertIn("| A | 1 |", md)
        self.assertNotIn("tracker.gif", md)
        for noise in ("顶部导航", "首页 分类", "分享到微博", "相关推荐", "侧栏广告", "评论区内容", "页脚版权", "不应出现"):
            self.assertNotIn(noise, md)
            self.assertNotIn(noise, info["text"])

    def test_substantive_widget_prose_kept_while_link_widgets_dropped(self):
        prose_one = "Python 可以很容易地上手，不论你是第一次编程还是已经熟悉其他语言，都可以从官方入门指南开始学习。" * 3
        prose_two = "社区每年举办多场会议与线下聚会，文档和邮件列表也会帮助开发者持续进步，这些都是生态的重要组成部分。" * 3
        html = f"""<html><head><title>关于 Python</title></head><body>
        <section class="main-content"><div class="row">
        <div class="medium-widget success-story-category"><h2 class="widget-title">Getting Started</h2><p>{prose_one}</p><ul><li><a href="/beginners">Beginner's Guide</a></li><li><a href="/downloads">Download</a></li></ul></div>
        <div class="medium-widget success-story-category last"><h2 class="widget-title">Friendly and Easy to Learn</h2><p>{prose_two}</p><p><a href="/community">Community</a></p></div>
        </div><div class="list-widgets row">
        <div class="medium-widget blog-widget"><div class="shrubbery"><ul class="menu"><li><a href="/b1">博客条目一</a></li><li><a href="/b2">博客条目二</a></li><li><a href="/b3">博客条目三</a></li><li><a href="/b4">博客条目四</a></li></ul></div></div>
        <div class="medium-widget event-widget last"><div class="shrubbery"><ul class="menu"><li><a href="/e1">活动一</a></li><li><a href="/e2">活动二</a></li><li><a href="/e3">活动三</a></li></ul></div></div>
        </div></section></body></html>"""
        info = readable.extract_readable(html, "https://www.python.org/about/")
        self.assertGreater(info["meaningful_chars"], 200)
        self.assertIn("## Getting Started", info["markdown"])
        self.assertIn("## Friendly and Easy to Learn", info["markdown"])
        self.assertIn("第一次编程", info["text"])
        self.assertIn("线下聚会", info["text"])
        self.assertNotIn("博客条目一", info["text"])
        self.assertNotIn("活动一", info["text"])

    def test_fallback_plain_page_and_compose_markdown(self):
        body = "没有 article 标签但仍有足够正文的页面。" * 12
        info = readable.extract_readable(f"<html><head><title>普通页</title></head><body><div>{body}</div></body></html>")
        self.assertGreaterEqual(info["meaningful_chars"], 80)
        self.assertIn("没有 article 标签", info["markdown"])
        composed = readable.compose_markdown(info)
        self.assertTrue(composed.startswith("# 普通页"))
        already = readable.compose_markdown({"title": "已有标题", "byline": None, "markdown": "# 已有标题\n\n正文"})
        self.assertEqual(already.count("# 已有标题"), 1)

    def test_entities_code_language_and_table_pipes(self):
        html = """<article><h1>T &amp; T</h1><p>a &lt; b &amp;&amp; c &gt; d，正文内容。</p>
        <pre><code class="lang-js">const x = "`";</code></pre>
        <table><tr><th>a|b</th><th>c</th></tr><tr><td>1|2</td><td>3</td></tr></table></article>"""
        info = readable.extract_readable(html)
        self.assertIn("T & T", info["text"])
        self.assertIn('```js', info["markdown"])
        self.assertIn("a\\|b", info["markdown"])
        self.assertIn("1\\|2", info["markdown"])

    def test_js_shell_detection(self):
        shell = '<html><head><title>App</title></head><body><div id="root"></div><script src="/app.js"></script></body></html>'
        info = readable.extract_readable(shell)
        self.assertTrue(readable.looks_like_js_shell(shell, info["meaningful_chars"]))
        full = article_page("完整页面", TOPIC_A)
        full_info = readable.extract_readable(full)
        self.assertFalse(readable.looks_like_js_shell(full, full_info["meaningful_chars"]))
        self.assertFalse(readable.looks_like_js_shell("<html><body>" + ("字" * 250) + "</body></html>", 250))


RSS_FIXTURE = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:content="http://purl.org/rss/1.0/modules/content/" xmlns:dc="http://purl.org/dc/elements/1.1/">
<channel><title>技术周刊</title><link>https://example.com/</link><description>频道描述</description><language>zh-cn</language>
<image><url>https://example.com/logo.png</url><title>logo</title></image>
<item><title>第一篇 &amp; 指南</title><link>/posts/1</link>
<description><![CDATA[<p>摘要 <b>加粗</b></p>]]></description>
<content:encoded><![CDATA[<p>完整正文内容</p>]]></content:encoded>
<pubDate>Mon, 28 Dec 2026 08:00:00 +0800</pubDate><dc:creator>张三</dc:creator><category>爬虫</category>
<enclosure url="/img/1.jpg" type="image/jpeg" length="123"/></item>
<item><title>第二篇</title><link>https://example.com/posts/2</link><description>摘要二</description>
<author>mail@example.com (邮件作者)</author></item>
</channel></rss>"""

ATOM_FIXTURE = """<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom" xml:lang="zh"><title>Atom 测试</title><subtitle>副标题</subtitle>
<link rel="alternate" href="https://atom.example/"/><icon>/icon.png</icon><updated>2026-12-28T00:00:00Z</updated>
<entry><title>条目一</title><link rel="alternate" href="/a/1"/><id>tag:example,2026:1</id>
<updated>2026-12-28T00:00:00Z</updated><published>2026-12-27T00:00:00Z</published><summary>摘要一</summary>
<content type="xhtml"><div xmlns="http://www.w3.org/1999/xhtml"><p>XHTML 正文 <b>重点</b></p></div></content>
<author><name>李四</name></author><category term="技术"/></entry></feed>"""


class FeedsTests(unittest.TestCase):
    def test_rss_full_parse_limit_and_channel_metadata(self):
        data = feeds.parse_feed(RSS_FIXTURE, base_url="https://example.com/feed.xml", limit=1)
        self.assertTrue(data["ok"])
        self.assertEqual(data["feed_type"], "rss")
        self.assertEqual(data["title"], "技术周刊")
        self.assertEqual(data["description"], "频道描述")
        self.assertEqual(data["site_url"], "https://example.com/")
        self.assertEqual(data["language"], "zh-cn")
        self.assertEqual(data["image"], "https://example.com/logo.png")
        self.assertEqual(data["entries_count"], 1)
        self.assertEqual(data["total_entries"], 2)
        self.assertTrue(data["truncated"])
        entry = data["entries"][0]
        self.assertEqual(entry["title"], "第一篇 & 指南")
        self.assertEqual(entry["url"], "https://example.com/posts/1")
        self.assertEqual(entry["summary"], "摘要 加粗")
        self.assertEqual(entry["content"], "完整正文内容")
        self.assertEqual(entry["authors"], ["张三"])
        self.assertEqual(entry["categories"], ["爬虫"])
        self.assertEqual(entry["image"], "https://example.com/img/1.jpg")
        self.assertEqual(len(entry["enclosures"]), 1)
        self.assertIn("28 Dec 2026", entry["published"])
        full = feeds.parse_feed(RSS_FIXTURE, base_url="https://example.com/feed.xml", limit=10)
        self.assertEqual(full["entries_count"], 2)
        self.assertFalse(full["truncated"])
        self.assertEqual(full["entries"][1]["authors"], [])

    def test_atom_parse(self):
        data = feeds.parse_feed(ATOM_FIXTURE, base_url="https://atom.example/feed.xml")
        self.assertEqual(data["feed_type"], "atom")
        self.assertEqual(data["title"], "Atom 测试")
        self.assertEqual(data["description"], "副标题")
        self.assertEqual(data["site_url"], "https://atom.example/")
        self.assertEqual(data["language"], "zh")
        self.assertEqual(data["image"], "https://atom.example/icon.png")
        self.assertEqual(data["updated"], "2026-12-28T00:00:00Z")
        entry = data["entries"][0]
        self.assertEqual(entry["url"], "https://atom.example/a/1")
        self.assertEqual(entry["id"], "tag:example,2026:1")
        self.assertEqual(entry["summary"], "摘要一")
        self.assertIn("XHTML 正文", entry["content"])
        self.assertIn("重点", entry["content"])
        self.assertEqual(entry["authors"], ["李四"])
        self.assertEqual(entry["categories"], ["技术"])
        self.assertEqual(entry["published"], "2026-12-27T00:00:00Z")

    def test_json_feed_parse(self):
        payload = {
            "version": "https://jsonfeed.org/version/1.1",
            "title": "JSON 周刊",
            "home_page_url": "https://json.example/",
            "description": "JSON 描述",
            "language": "zh-CN",
            "icon": "/icon.png",
            "authors": [{"name": "王五"}],
            "items": [
                {
                    "id": "1", "url": "/p/1", "title": "条目一", "content_text": "纯文本正文",
                    "summary": "摘要一", "date_published": "2026-12-28T01:00:00Z", "tags": ["爬虫", "开源"],
                    "authors": [{"name": "赵六"}], "author": {"name": "旧字段作者"}, "image": "/img.jpg",
                    "attachments": [{"url": "/a.mp3", "mime_type": "audio/mpeg", "size_in_bytes": 99}],
                },
                {"id": "2", "content_html": "<p>HTML <b>正文</b></p>", "title": "条目二"},
            ],
        }
        data = feeds.parse_feed(json.dumps(payload), base_url="https://json.example/feed.json", limit=1)
        self.assertEqual(data["feed_type"], "json")
        self.assertEqual(data["title"], "JSON 周刊")
        self.assertEqual(data["site_url"], "https://json.example/")
        self.assertEqual(data["image"], "https://json.example/icon.png")
        self.assertEqual(data["entries_count"], 1)
        self.assertEqual(data["total_entries"], 2)
        self.assertTrue(data["truncated"])
        entry = data["entries"][0]
        self.assertEqual(entry["url"], "https://json.example/p/1")
        self.assertEqual(entry["content"], "纯文本正文")
        self.assertEqual(entry["summary"], "摘要一")
        self.assertEqual(entry["authors"], ["赵六", "旧字段作者"])
        self.assertEqual(entry["categories"], ["爬虫", "开源"])
        self.assertEqual(entry["image"], "https://json.example/img.jpg")
        self.assertEqual(entry["enclosures"][0]["url"], "https://json.example/a.mp3")
        full = feeds.parse_feed(json.dumps(payload), base_url="https://json.example/feed.json")
        self.assertEqual(full["entries_count"], 2)
        self.assertIn("HTML", full["entries"][1]["content"])

    def test_feed_security_and_errors(self):
        evil = '<?xml version="1.0"?><!DOCTYPE rss [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><rss version="2.0"><channel><title>&xxe;</title></channel></rss>'
        with self.assertRaises(feeds.FeedError):
            feeds.parse_feed(evil)
        with self.assertRaises(feeds.FeedError):
            feeds.parse_feed(gzip.compress(evil.encode("utf-8")))
        with self.assertRaises(feeds.FeedError):
            feeds.parse_feed(b"\xff\xfe" + ATOM_FIXTURE.encode("utf-16-le"))
        with self.assertRaises(feeds.FeedError):
            feeds.parse_feed("<rss><channel><title>未闭合")
        with self.assertRaises(feeds.FeedError):
            feeds.parse_feed("<html><body>not feed</body></html>")
        with self.assertRaises(feeds.FeedError):
            feeds.parse_feed('{"hello": 1}')
        with self.assertRaises(feeds.FeedError):
            feeds.parse_feed("")
        gz_ok = gzip.compress(RSS_FIXTURE.encode("utf-8"))
        self.assertEqual(feeds.parse_feed(gz_ok, base_url="https://example.com/feed.xml")["title"], "技术周刊")

    def test_looks_like_feed_discovery_and_probe(self):
        self.assertTrue(feeds.looks_like_feed(b"<rss version='2.0'>", "application/xml"))
        self.assertTrue(feeds.looks_like_feed(b"<?xml version='1.0'?><feed xmlns='x'>", ""))
        self.assertTrue(feeds.looks_like_feed(b'{"version":"https://jsonfeed.org/version/1.1"}', ""))
        self.assertTrue(feeds.looks_like_feed("", "application/rss+xml"))
        self.assertFalse(feeds.looks_like_feed(b"<html><body>hi</body></html>", "text/html"))
        html = """<html><head>
        <link rel="alternate" type="application/rss+xml" title="RSS" href="/feed.xml">
        <link rel="alternate" type="application/rss+xml" title="重复" href="/feed.xml">
        <link rel="alternate" type="application/atom+xml" title="Atom" href="/atom.xml">
        <link rel="alternate" type="application/feed+json" title="JSON" href="/feed.json">
        <link rel="manifest" href="/manifest.webmanifest">
        <link rel="alternate" type="text/html" hreflang="en" href="/en">
        </head></html>"""
        found = feeds.discover_feed_links(html, "https://example.com/blog/")
        urls = [item["url"] for item in found]
        self.assertEqual(urls, ["https://example.com/feed.xml", "https://example.com/atom.xml", "https://example.com/feed.json"])
        self.assertEqual(found[0]["title"], "RSS")
        probes = feeds.probe_feed_urls("https://example.com/blog/post?x=1")
        self.assertEqual(probes[0], "https://example.com/feed")
        self.assertIn("https://example.com/rss.xml", probes)
        self.assertEqual(len(probes), len(feeds.PROBE_PATHS))
        self.assertEqual(feeds.discover_feed_links("<html><head></head></html>", "https://example.com/"), [])


class FingerprintTests(unittest.TestCase):
    def test_sha_and_simhash(self):
        text = "爬虫  要  礼貌\n\n抓取  " + "而且要尊重 robots 协议。" * 5
        self.assertEqual(fingerprint.content_sha256(text), fingerprint.content_sha256(fingerprint.normalize_text(text)))
        self.assertNotEqual(fingerprint.content_sha256("aaa"), fingerprint.content_sha256("aab"))
        self.assertEqual(fingerprint.simhash64(""), 0)
        base = "分布式爬虫需要遵守 robots 协议，控制并发与请求频率，并使用缓存与去重来减少重复抓取。"
        similar = base + "   "
        unrelated = "今天中午吃了番茄炒蛋和米饭，下午准备去公园散步，顺便看看湖里的鸭子。"
        h_base = fingerprint.simhash64(base)
        self.assertEqual(h_base, fingerprint.simhash64(base))
        self.assertLessEqual(fingerprint.hamming_distance(h_base, fingerprint.simhash64(similar)), 2)
        self.assertGreater(fingerprint.hamming_distance(h_base, fingerprint.simhash64(unrelated)), 12)
        self.assertLessEqual(fingerprint.hamming_distance(h_base, fingerprint.simhash64(base + " ")), 1)

    def test_cjk_bigrams_and_banded_index(self):
        tokens = fingerprint.tokenize("爬虫虫爬 abc123")
        self.assertIn("abc123", tokens)
        self.assertIn("爬虫", tokens)
        self.assertIn("虫虫", tokens)
        self.assertIn("虫爬", tokens)
        self.assertEqual(fingerprint.tokenize("猫"), ["猫"])
        index = fingerprint.NearDuplicateIndex(threshold=4)
        self.assertIsNone(index.find(fingerprint.simhash64("任何")))
        self.assertTrue(index.add("https://x/zero", 0))  # accepted as a no-op, never indexed
        self.assertEqual(len(index), 0)
        text = "站点地图可以发现隐藏的页面，但也要遵守站点规则与抓取预算，避免对服务器造成压力。" * 2
        h1 = fingerprint.simhash64(text)
        self.assertTrue(index.add("https://x/1", h1, source="test"))
        self.assertEqual(len(index), 1)
        self.assertFalse(index.add("https://x/dup", h1))
        near = fingerprint.simhash64(text.replace("站点地图", "网站地图"))  # one-word edit: distance 4
        self.assertLessEqual(fingerprint.hamming_distance(h1, near), 4)
        found = index.find(near)
        self.assertIsNotNone(found)
        self.assertEqual(found["url"], "https://x/1")
        self.assertEqual(found["source"], "test")
        unrelated = fingerprint.simhash64("周末去爬山，山顶风很大，云层很低，回来的时候买了一杯热豆浆。")
        self.assertIsNone(index.find(unrelated))
        self.assertTrue(index.add("https://x/2", unrelated))
        self.assertEqual(len(index), 2)


class CacheTests(unittest.TestCase):
    def sample_info(self, text, title="标题"):
        return {
            "title": title, "byline": "作者", "excerpt": text[:20], "description": "描述",
            "text": text, "markdown": "# " + title + "\n\n" + text,
            "word_count": len(text), "cjk_chars": len(text), "latin_words": 0,
            "reading_minutes": 1.0, "meaningful_chars": len(text), "link_density": 0.1,
        }

    def test_build_entry_runs_changes_truncation_and_headers(self):
        url = "https://example.com/post?utm_source=x"
        info = self.sample_info("第一版正文内容")
        e1 = cache.build_entry(url, info, status=200, etag='W/"abc"', last_modified="Mon, 28 Dec 2026 00:00:00 GMT", now=1000, extra={"links": [{"url": "https://example.com/a"}], "render": "http", "version": 99})
        self.assertEqual(e1["status"], 200)
        self.assertEqual(e1["etag"], 'W/"abc"')
        self.assertEqual(e1["runs"], 1)
        self.assertEqual(e1["changes"], 0)
        self.assertEqual(e1["links"], [{"url": "https://example.com/a"}])
        self.assertEqual(e1["version"], cache.ENTRY_VERSION)
        self.assertEqual(e1["cjk_chars"], len("第一版正文内容"))
        cond = cache.conditional_headers(e1)
        self.assertEqual(cond, {"If-None-Match": 'W/"abc"', "If-Modified-Since": "Mon, 28 Dec 2026 00:00:00 GMT"})
        self.assertEqual(cache.conditional_headers(None), {})
        self.assertEqual(cache.conditional_headers({"etag": "", "last_modified": ""}), {})
        e2 = cache.build_entry(url, self.sample_info("第二版正文内容"), status=200, previous=e1, now=2000)
        self.assertEqual(e2["runs"], 2)
        self.assertEqual(e2["changes"], 1)
        self.assertEqual(e2["first_seen"], e1["first_seen"])
        e3 = cache.build_entry(url, self.sample_info("第二版正文内容"), status=200, previous=e2, now=3000)
        self.assertEqual(e3["runs"], 3)
        self.assertEqual(e3["changes"], 1)
        big = cache.build_entry(url, self.sample_info("字" * (cache.MAX_CACHE_TEXT + 500)), status=200)
        self.assertTrue(big["text_truncated"])
        self.assertEqual(len(big["text"]), cache.MAX_CACHE_TEXT)
        touched = cache.touch_entry(e3, now=4000)
        self.assertEqual(touched["last_status"], 304)
        self.assertEqual(touched["runs"], 4)
        self.assertEqual(touched["last_seen"], 4000)
        self.assertEqual(e3["runs"], 3)
        self.assertEqual(engine_placeholder := e3["last_status"], 200)
        del engine_placeholder

    def test_save_load_permissions_eviction_and_disabled(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = cache.HttpCache(tmp, enabled=True, max_entries=2)
            url = "https://example.com/a"
            e1 = cache.build_entry(url, self.sample_info("aaa"), status=200, now=100)
            self.assertIsNone(store.load(url))
            store.save(url, e1)
            loaded = store.load(url + "?utm_campaign=z")
            self.assertIsNotNone(loaded)
            self.assertEqual(loaded["url"], "https://example.com/a")
            self.assertEqual(stat.S_IMODE(Path(tmp).stat().st_mode), 0o700)
            files = list(Path(tmp).glob("*.json"))
            self.assertEqual(len(files), 1)
            self.assertEqual(stat.S_IMODE(files[0].stat().st_mode), 0o600)
            lock = Path(tmp) / ".lock"
            self.assertTrue(lock.exists())
            self.assertEqual(stat.S_IMODE(lock.stat().st_mode), 0o600)
            # version mismatch / tampered url are ignored
            raw = json.loads(files[0].read_text(encoding="utf-8"))
            bad = dict(raw, version=999)
            files[0].write_text(json.dumps(bad), encoding="utf-8")
            self.assertIsNone(store.load(url))
            bad = dict(raw, url="https://evil.example/a")
            files[0].write_text(json.dumps(bad), encoding="utf-8")
            self.assertIsNone(store.load(url))
            store.save(url, e1)
            store.save("https://example.com/b", cache.build_entry("https://example.com/b", self.sample_info("bbb"), status=200, now=200))
            store.save("https://example.com/c", cache.build_entry("https://example.com/c", self.sample_info("ccc"), status=200, now=300))
            self.assertIsNone(store.load("https://example.com/a"))
            self.assertIsNotNone(store.load("https://example.com/b"))
            self.assertIsNotNone(store.load("https://example.com/c"))
            stats = store.stats()
            self.assertEqual(stats["entries"], 2)
            self.assertGreater(stats["bytes"], 0)
            disabled = cache.HttpCache(tmp, enabled=False)
            self.assertIsNone(disabled.load("https://example.com/b"))
            disabled.save("https://example.com/d", e1)
            self.assertIsNone(store.load("https://example.com/d"))


class SpiderUnitTests(unittest.TestCase):
    def test_adaptive_throttle_grow_cap_decay_and_retry_after(self):
        clock = FakeClock()
        throttle = spider.AdaptiveThrottle(base_delay=0.0, adaptive=True, max_delay=2.0, clock=clock.time, sleep=clock.sleep)
        throttle.on_result("h", 200)
        self.assertEqual(throttle.states["h"].delay, 0.0)
        throttle.on_result("h", 429)
        self.assertEqual(throttle.states["h"].delay, 0.5)
        self.assertEqual(throttle.states["h"].throttles, 1)
        throttle.on_result("h", 503)
        self.assertEqual(throttle.states["h"].delay, 1.0)
        throttle.on_result("h", 429)
        self.assertEqual(throttle.states["h"].delay, 2.0)
        throttle.on_result("h", 429)
        self.assertEqual(throttle.states["h"].delay, 2.0)  # capped
        waited = throttle.wait("h")
        self.assertEqual(waited, 2.0)
        self.assertEqual(clock.sleeps[-1], 2.0)
        for _ in range(3):
            throttle.on_result("h", 200)
        self.assertAlmostEqual(throttle.states["h"].delay, 1.6)
        for _ in range(30):
            throttle.on_result("h", 200)
        self.assertAlmostEqual(throttle.states["h"].delay, 1.6 * 0.8 ** 10)
        for _ in range(300):
            throttle.on_result("h", 200)
        self.assertEqual(throttle.states["h"].delay, 0.0)
        throttle.defer("h", 3.0, from_retry_after=True)
        self.assertEqual(throttle.wait("h"), 3.0)
        snap = throttle.snapshot()
        self.assertEqual(snap["stats"]["throttles"], 4)
        self.assertEqual(snap["stats"]["retry_after_waits"], 1)
        self.assertEqual(snap["hosts"]["h"]["delay_s"], 0.0)

    def test_non_adaptive_and_base_delay_floor(self):
        clock = FakeClock()
        throttle = spider.AdaptiveThrottle(base_delay=0.25, adaptive=False, clock=clock.time, sleep=clock.sleep)
        throttle.on_result("h", 429)
        self.assertEqual(throttle.states["h"].delay, 0.25)
        self.assertEqual(throttle.wait("h"), 0.25)
        throttle.on_result("h", 200)
        self.assertEqual(throttle.wait("h"), 0.25)
        self.assertEqual(clock.sleeps, [0.25, 0.25])

    def _res(self, status=200, headers=None, body=b"ok", error=None):
        return expert.HttpResult(url="https://x.test/", status=status, headers=headers or {}, body=body, error=error)

    def test_fetch_with_retries_retry_after_transient_and_cap(self):
        clock = FakeClock()
        throttle = spider.AdaptiveThrottle(base_delay=0.0, adaptive=True, clock=clock.time, sleep=clock.sleep)
        calls = []

        def getter(url, **kwargs):
            calls.append(kwargs.get("headers"))
            if len(calls) == 1:
                return self._res(429, {"retry-after": "0.2", "content-type": "text/plain"}, b"slow", "HTTP 429")
            return self._res(200, {"content-type": "text/plain"}, b"done")

        res, attempts = spider.fetch_with_retries(
            "https://x.test/page", http_getter=getter, retries=1, throttle=throttle, base_delay=0.0,
        )
        self.assertEqual(res.status, 200)
        self.assertEqual(len(attempts), 2)
        self.assertEqual(attempts[0]["retry_after_s"], 0.2)
        self.assertEqual(attempts[1]["status"], 200)
        self.assertEqual(throttle.stats["throttles"], 1)
        self.assertEqual(throttle.stats["retry_after_waits"], 1)
        self.assertGreaterEqual(sum(clock.sleeps), 0.5)

        # too-long Retry-After must stop early rather than block
        calls2 = []

        def slow_getter(url, **kwargs):
            calls2.append(1)
            return self._res(429, {"retry-after": "999"}, b"", "HTTP 429")

        clock2 = FakeClock()
        throttle2 = spider.AdaptiveThrottle(clock=clock2.time, sleep=clock2.sleep)
        res2, attempts2 = spider.fetch_with_retries("https://x.test/x", http_getter=slow_getter, retries=3, throttle=throttle2)
        self.assertEqual(len(calls2), 1)
        self.assertEqual(res2.status, 429)
        self.assertIn("超过等待上限", attempts2[0]["error"])

        # 404 is not transient
        calls3 = []

        def not_found(url, **kwargs):
            calls3.append(1)
            return self._res(404, {}, b"", "HTTP 404")

        _, attempts3 = spider.fetch_with_retries("https://x.test/404", http_getter=not_found, retries=2, sleep=lambda _s: None)
        self.assertEqual(len(calls3), 1)
        self.assertEqual(len(attempts3), 1)

        # network error is transient (status None + error)
        calls4 = []

        def flaky(url, **kwargs):
            calls4.append(1)
            if len(calls4) == 1:
                return self._res(None, {}, b"", "timeout")
            return self._res(200, {"content-type": "text/html"}, b"<html></html>")

        _, attempts4 = spider.fetch_with_retries("https://x.test/net", http_getter=flaky, retries=1, retry_base=0.0, sleep=lambda _s: None)
        self.assertEqual(len(attempts4), 2)
        self.assertEqual(attempts4[-1]["status"], 200)

    def test_unified_diff_html_detection_and_render_normalize(self):
        diff = spider.unified_diff("第一行\n第二行\n", "第一行\n改过的第二行\n新增行\n")
        self.assertIn("-第二行", diff)
        self.assertIn("+改过的第二行", diff)
        self.assertIn("+新增行", diff)
        self.assertEqual(spider.unified_diff("same", "same"), "")
        self.assertEqual(spider.unified_diff("", "new"), "")
        cut = spider.unified_diff("a\n" * 50, "b\n" * 50, max_chars=40)
        self.assertIn("已截断", cut)
        self.assertTrue(spider.is_html_response(self._res(200, {"content-type": "text/html; charset=utf-8"})))
        self.assertTrue(spider.is_html_response(self._res(200, {"content-type": "application/xhtml+xml"})))
        self.assertFalse(spider.is_html_response(self._res(200, {"content-type": "application/json"})))
        self.assertTrue(spider.is_html_response(self._res(200, {}, b"<!DOCTYPE html><html>...")))
        self.assertFalse(spider.is_html_response(self._res(200, {}, b"plain bytes")))
        self.assertEqual(spider._normalize_render("abc"), ("abc", "render"))
        self.assertEqual(spider._normalize_render({"html": "x", "engine": "e"}), ("x", "e"))
        self.assertEqual(spider._normalize_render(("y", "stealth")), ("y", "stealth"))
        self.assertEqual(spider._normalize_render("  "), (None, "none"))
        self.assertEqual(spider._normalize_render(None), (None, "none"))


class SiteState:
    def __init__(self, pages=None, robots=None, flaky=None):
        self.pages = pages or {}
        self.robots = robots
        self.flaky = flaky or {}
        self.hits = []
        self.lock = threading.Lock()


class _SiteHandler(BaseHTTPRequestHandler):
    state: SiteState = None

    def log_message(self, *_args):
        return

    def _send(self, status, body, headers):
        self.send_response(status)
        for key, value in headers.items():
            self.send_header(key, value)
        self.end_headers()
        if status != 304 and body:
            self.wfile.write(body if isinstance(body, bytes) else str(body).encode("utf-8"))

    def do_GET(self):
        path = urlsplit(self.path).path
        with self.state.lock:
            self.state.hits.append({"path": path, "raw": self.path, "headers": {k.lower(): v for k, v in self.headers.items()}})
        if path == "/robots.txt":
            body = self.state.robots if self.state.robots is not None else "User-agent: *\nAllow: /\n"
            self._send(200, body, {"Content-Type": "text/plain; charset=utf-8"})
            return
        with self.state.lock:
            queue = self.state.flaky.get(path)
            special = queue.pop(0) if queue else None
        if special is not None:
            status, headers, body = special
            self._send(status, body, headers)
            return
        page = self.state.pages.get(path)
        if page is None:
            self._send(404, b"<h1>404</h1>", {"Content-Type": "text/html; charset=utf-8"})
            return
        etag = page.get("etag")
        if etag and self.headers.get("If-None-Match") == etag:
            self._send(304, b"", {"ETag": etag})
            return
        headers = dict(page.get("headers") or {})
        headers.setdefault("Content-Type", page.get("content_type", "text/html; charset=utf-8"))
        if etag:
            headers["ETag"] = etag
        self._send(int(page.get("status", 200)), page["body"], headers)


@contextlib.contextmanager
def local_site(pages=None, robots=None, flaky=None):
    state = SiteState(pages=pages, robots=robots, flaky=flaky)
    handler = type("BoundSiteHandler", (_SiteHandler,), {"state": state})
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}", state
    finally:
        server.shutdown()
        server.server_close()


def crawl_local(*args, **kwargs):
    """Crawl a loopback fixture; private-network access must be granted explicitly by each caller."""
    if "allow_private" not in kwargs:
        raise AssertionError("local fixture crawl must pass allow_private explicitly")
    return spider.crawl(*args, **kwargs)


class CrawlIntegrationTests(unittest.TestCase):
    def test_scope_depth_robots_filters_extensions_and_dedupe(self):
        pages = {
            "/": {"body": article_page("首页", TOPIC_C, links=("/a", "/a?utm_source=x", "/private/x", "/img.png", "/dir/b", "/skip/me", "http://example.invalid/out", "/file.pdf"))},
            "/a": {"body": article_page("页面 A", TOPIC_A, links=("/a2",))},
            "/dir/b": {"body": article_page("页面 B", TOPIC_B)},
            "/a2": {"body": article_page("页面 A2", TOPIC_D, links=("/a3",))},
            "/a3": {"body": article_page("页面 A3", TOPIC_C)},
            "/private/x": {"body": article_page("私密页", TOPIC_A)},
            "/skip/me": {"body": article_page("跳过页", TOPIC_A)},
        }
        with tempfile.TemporaryDirectory() as tmp, local_site(pages=pages, robots="User-agent: *\nAllow: /\nDisallow: /private\n") as (base, state):
            out = Path(tmp) / "crawl"
            report = crawl_local(
                [base + "/"], allow_private=True, outdir=out, max_pages=10, max_depth=2, delay=0.0,
                exclude=[r"/skip/"], cache=cache.HttpCache(Path(tmp) / "cache", enabled=False),
                logger=None,
            )
            self.assertTrue(report["ok"])
            urls = [urlsplit(page["url"]).path for page in report["pages"]]
            self.assertEqual(urls, ["/", "/a", "/dir/b", "/a2"])
            self.assertEqual([page["depth"] for page in report["pages"]], [0, 1, 1, 2])
            self.assertTrue(all(page["useful"] for page in report["pages"]))
            self.assertEqual(report["skipped"]["robots"], 1)
            self.assertEqual(report["skipped"]["extensions"], 2)
            self.assertEqual(report["skipped"]["filters"], 1)
            self.assertGreaterEqual(report["skipped"]["external"], 1)
            self.assertEqual(report["stats"]["robots_skipped"], 1)
            hit_paths = {hit["path"] for hit in state.hits}
            self.assertNotIn("/private/x", hit_paths)
            self.assertNotIn("/skip/me", hit_paths)
            self.assertNotIn("/a3", hit_paths)
            self.assertNotIn("/img.png", hit_paths)
            self.assertEqual(sum(1 for hit in state.hits if hit["path"] == "/a"), 1)
            self.assertEqual(len(report["robots"]), 1)
            jsonl = (out / "pages.jsonl").read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(jsonl), 4)
            md_files = sorted((out / "pages").glob("*.md"))
            self.assertEqual(len(md_files), 4)
            md_text = md_files[0].read_text(encoding="utf-8")
            self.assertIn("页眉导航", article_page("x", "y"))  # fixture sanity
            self.assertNotIn("侧栏推荐", md_text)
            summary = spider.render_crawl_markdown(report)
            self.assertIn("站点递归采集报告", summary)
            self.assertIn("| 1 | 200 | 0 | new |", summary)

    def test_include_filter_and_allow_external(self):
        pages = {
            "/": {"body": article_page("首页", TOPIC_C, links=("/blog/post", "/other", "/blog/another"))},
            "/blog/post": {"body": article_page("博客文章", TOPIC_A)},
            "/blog/another": {"body": article_page("另一篇", TOPIC_D)},
            "/other": {"body": article_page("其他", TOPIC_B)},
        }
        with tempfile.TemporaryDirectory() as tmp, local_site(pages=pages) as (base, state):
            disabled = cache.HttpCache(Path(tmp) / "c", enabled=False)
            report = crawl_local([base + "/"], allow_private=True, max_pages=10, max_depth=3, delay=0.0, include=[r"/blog/"], cache=disabled, logger=None)
            self.assertEqual([urlsplit(p["url"]).path for p in report["pages"]], ["/", "/blog/post", "/blog/another"])
            self.assertEqual(report["skipped"]["filters"], 1)
            # external link: same server via localhost is a different host scope
            pages["/"] = {"body": article_page("外链首页", TOPIC_C, links=(f"http://localhost:{urlsplit(base).port}/ext",))}
            pages["/ext"] = {"body": article_page("站外页", TOPIC_A)}
            report_blocked = crawl_local([base + "/"], allow_private=True, max_pages=5, delay=0.0, cache=disabled, logger=None)
            self.assertEqual([urlsplit(p["url"]).path for p in report_blocked["pages"]], ["/"])
            self.assertGreaterEqual(report_blocked["skipped"]["external"], 1)

            # Scope and private-network permission are independent.
            # allow_external=True only widens the same-site scope; it must never loosen the default SSRF policy.
            before = sum(1 for hit in state.hits if hit["path"] == "/ext")
            hits_before = len(state.hits)
            with self.assertRaises(ValueError) as raised:
                crawl_local(
                    [base + "/"], allow_private=False, max_pages=5, delay=0.0, allow_external=True, cache=disabled, logger=None
                )
            self.assertIn("安全策略拒绝", str(raised.exception))
            self.assertEqual(len(state.hits), hits_before, "allow_external without allow_private must not issue any request to the loopback seed")
            # Default policy (allow_private=False) must block the localhost external target before any TCP connection is made.
            ext_url = f"http://localhost:{urlsplit(base).port}/ext"
            blocked_res = expert.http_get(ext_url, timeout=3.0, retries=0, policy=security.URLSecurityPolicy(allow_private=False))
            self.assertIsNotNone(blocked_res.error)
            self.assertIn("安全策略拒绝", blocked_res.error)
            self.assertEqual(sum(1 for hit in state.hits if hit["path"] == "/ext"), before, "blocked localhost external target must receive zero hits")
            self.assertEqual(len(state.hits), hits_before, "blocked localhost external target must not reach the local server at all")

            # Only when BOTH the external scope and private-network access are explicitly granted may loopback /ext be fetched.
            report_allowed = crawl_local(
                [base + "/"], allow_private=True, max_pages=5, delay=0.0, allow_external=True, cache=disabled, logger=None
            )
            self.assertTrue(report_allowed["config"]["allow_private"])
            self.assertFalse(report_allowed["config"]["same_host"])
            self.assertEqual(len(report_allowed["pages"]), 2)
            self.assertEqual(urlsplit(report_allowed["pages"][1]["url"]).hostname, "localhost")
            self.assertEqual(sum(1 for hit in state.hits if hit["path"] == "/ext"), before + 1)

    def test_cache_304_change_diff_and_near_duplicate(self):
        with tempfile.TemporaryDirectory() as tmp:
            pages = {
                "/": {"body": article_page("首页", TOPIC_C, links=("/etag", "/dup"))},
                "/etag": {"body": article_page("限速策略", TOPIC_A, links=("/etag-child",)), "etag": '"v1"'},
                "/dup": {"body": article_page("限速策略副本", TOPIC_A)},
                "/etag-child": {"body": article_page("子页面", TOPIC_D)},
            }
            cstore = cache.HttpCache(Path(tmp) / "cache", enabled=True)
            with local_site(pages=pages) as (base, state):
                seed = base + "/"
                r1 = crawl_local([seed], allow_private=True, outdir=Path(tmp) / "r1", max_pages=5, max_depth=2, delay=0.0, cache=cstore, logger=None)
                self.assertTrue(r1["ok"])
                self.assertEqual([urlsplit(p["url"]).path for p in r1["pages"]], ["/", "/etag", "/dup", "/etag-child"])
                self.assertEqual(r1["stats"]["new"], 4)
                self.assertEqual(r1["stats"]["near_duplicates"], 1)
                dup = r1["pages"][2]
                self.assertEqual(dup["near_duplicate_of"], base + "/etag")
                self.assertIsNone(dup["markdown"])
                self.assertIsNotNone(r1["pages"][1]["markdown"])
                self.assertEqual(r1["stats"]["not_modified_304"], 0)

                r2 = crawl_local([seed], allow_private=True, outdir=Path(tmp) / "r2", max_pages=5, max_depth=2, delay=0.0, cache=cstore, logger=None)
                by_path = {urlsplit(p["url"]).path: p for p in r2["pages"]}
                self.assertEqual(set(by_path), {"/", "/etag", "/dup", "/etag-child"})
                self.assertEqual(by_path["/etag"]["status"], 304)
                self.assertTrue(by_path["/etag"]["not_modified"])
                self.assertEqual(by_path["/etag"]["change"], "unchanged")
                self.assertEqual(by_path["/etag"]["title"], "限速策略")
                self.assertIn("/etag-child", by_path)  # cached links re-enqueued on 304
                self.assertEqual(by_path["/"]["status"], 200)
                self.assertEqual(by_path["/"]["change"], "unchanged")
                self.assertEqual(r2["stats"]["not_modified_304"], 1)
                self.assertEqual(r2["stats"]["changed"], 0)
                self.assertEqual(r2["stats"]["new"], 0)
                self.assertEqual(by_path["/etag"]["simhash"], int(cstore.load(base + "/etag")["simhash"]))
                etag_hits = [hit for hit in state.hits if hit["path"] == "/etag" and hit["headers"].get("if-none-match") == '"v1"']
                self.assertGreaterEqual(len(etag_hits), 1)

                pages["/etag"] = {
                    "body": article_page("限速策略", TOPIC_A, links=("/etag-child",), extra="本次更新新增了一段说明文字。"),
                    "etag": '"v2"',
                }
                r3 = crawl_local([seed], allow_private=True, outdir=Path(tmp) / "r3", max_pages=5, max_depth=2, delay=0.0, cache=cstore, logger=None)
                by3 = {urlsplit(p["url"]).path: p for p in r3["pages"]}
                self.assertEqual(by3["/etag"]["change"], "changed")
                self.assertEqual(by3["/etag"]["status"], 200)
                self.assertIsNotNone(by3["/etag"]["diff"])
                diff_text = Path(by3["/etag"]["diff"]).read_text(encoding="utf-8")
                self.assertIn("本次更新新增", diff_text)
                self.assertTrue(diff_text.startswith("--- before"))
                self.assertEqual(r3["stats"]["changed"], 1)
                self.assertEqual(by3["/"]["change"], "unchanged")
                self.assertIn("内容变化", spider.render_crawl_markdown(r3))
                snap = cstore.load(base + "/etag")
                self.assertEqual(snap["runs"], 3)
                self.assertEqual(snap["changes"], 1)
                self.assertEqual(snap["etag"], '"v2"')

    def test_sitemap_seeding_robots_deny_and_render_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            disabled = cache.HttpCache(Path(tmp) / "c", enabled=False)
            with local_site(pages={"/": {"body": article_page("入口", TOPIC_C)}}) as (base, state):
                state.robots = f"User-agent: *\nAllow: /\nSitemap: {base}/sitemap.xml\n"
                state.pages["/sitemap.xml"] = {
                    "content_type": "application/xml; charset=utf-8",
                    "body": f'<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                            f"<url><loc>{base}/from-sitemap</loc></url><url><loc>{base}/sitemap-skip</loc></url></urlset>",
                }
                state.pages["/from-sitemap"] = {"body": article_page("站点地图页", TOPIC_A)}
                state.pages["/sitemap-skip"] = {"body": article_page("跳过", TOPIC_B)}
                report = crawl_local(
                    [base + "/"], allow_private=True, max_pages=3, max_depth=0, delay=0.0, cache=disabled,
                    from_sitemap=True, exclude=[r"/sitemap-skip$"], logger=None,
                )
                self.assertTrue(report["sitemap"]["requested"])
                self.assertEqual(report["sitemap"]["urls_found"], 2)
                self.assertEqual(report["sitemap"]["added"], 1)
                paths = [urlsplit(p["url"]).path for p in report["pages"]]
                self.assertEqual(paths, ["/", "/from-sitemap"])
                self.assertIn("Sitemap 播种", spider.render_crawl_markdown(report))

            with local_site(pages={"/": {"body": article_page("入口", TOPIC_C)}}, robots="User-agent: *\nDisallow: /\n") as (base, state):
                denied = crawl_local([base + "/"], allow_private=True, max_pages=3, delay=0.0, cache=disabled, logger=None)
                self.assertFalse(denied["ok"])
                self.assertEqual(denied["pages"], [])
                self.assertEqual(denied["skipped"]["robots"], 1)
                self.assertIn("robots", denied["reason"])

            rendered_html = article_page("渲染后的标题", TOPIC_B)
            shell = '<html><head><title>App</title></head><body><div id="root"></div><script src="/app.js"></script></body></html>'
            pages = {"/spa": {"body": shell}, "/plain": {"body": article_page("普通页面", TOPIC_C)}}
            with local_site(pages=pages) as (base, state):
                calls = []

                def renderer(url):
                    calls.append(url)
                    return {"html": rendered_html, "engine": "test-renderer"}

                rep = crawl_local([base + "/spa"], allow_private=True, outdir=Path(tmp) / "spa_auto", max_pages=1, delay=0.0, cache=disabled, renderer=renderer, render_mode="auto", logger=None)
                self.assertEqual(calls, [base + "/spa"])
                self.assertTrue(rep["ok"])
                page = rep["pages"][0]
                self.assertEqual(page["render"], "test-renderer")
                self.assertEqual(page["title"], "渲染后的标题")
                self.assertTrue(page["useful"])
                self.assertIn("渲染后的标题", Path(page["markdown"]).read_text(encoding="utf-8"))

                calls_off = []
                rep_off = crawl_local([base + "/spa"], allow_private=True, max_pages=1, delay=0.0, cache=disabled, renderer=lambda u: calls_off.append(u), render_mode="off", logger=None)
                self.assertEqual(calls_off, [])
                self.assertFalse(rep_off["ok"])
                self.assertFalse(rep_off["pages"][0]["useful"])
                self.assertEqual(rep_off["pages"][0]["render"], "http")

                calls_plain = []

                def renderer2(url):
                    calls_plain.append(url)
                    return rendered_html, "forced-engine"

                rep_forced = crawl_local(
                    [base + "/plain"], allow_private=True, max_pages=1, delay=0.0, cache=disabled, renderer=lambda u: (calls_plain.append(u), (rendered_html, "forced-engine"))[1],
                    render_mode="fast", logger=None,
                )
                self.assertEqual(calls_plain, [base + "/plain"])
                self.assertEqual(rep_forced["pages"][0]["render"], "forced-engine")

                def broken_renderer(url):
                    raise RuntimeError("render boom")

                rep_broken = crawl_local([base + "/spa"], allow_private=True, max_pages=1, delay=0.0, cache=disabled, renderer=broken_renderer, render_mode="auto", logger=None)
                self.assertFalse(rep_broken["ok"])
                self.assertIn("render boom", rep_broken["pages"][0].get("render_error", ""))

            with local_site(pages={"/data.json": {"body": '{"a": 1}', "content_type": "application/json"}}) as (base, state):
                rep_json = crawl_local([base + "/data.json"], allow_private=True, max_pages=1, delay=0.0, cache=disabled, logger=None)
                self.assertFalse(rep_json["ok"])
                self.assertEqual(rep_json["pages"][0]["kind"], "non-html")
                self.assertTrue(rep_json["pages"][0]["ok"])
                self.assertFalse(rep_json["pages"][0]["useful"])

    def test_retry_after_429_and_too_long_retry_after(self):
        with tempfile.TemporaryDirectory() as tmp:
            disabled = cache.HttpCache(Path(tmp) / "c", enabled=False)
            pages = {"/flaky": {"body": article_page("限流页", TOPIC_A)}}
            flaky = {"/flaky": [(429, {"Retry-After": "0.2", "Content-Type": "text/plain"}, "slow down")]}
            with local_site(pages=pages, flaky=flaky) as (base, _state):
                clock = FakeClock()
                throttle = spider.AdaptiveThrottle(base_delay=0.0, adaptive=True, clock=clock.time, sleep=clock.sleep)
                report = crawl_local(
                    [base + "/flaky"], allow_private=True, max_pages=1, delay=0.0, retries=1, respect_robots=False,
                    cache=disabled, throttle=throttle, logger=None,
                )
                self.assertTrue(report["ok"])
                page = report["pages"][0]
                self.assertEqual(page["status"], 200)
                self.assertEqual(len(page["http_attempts"]), 2)
                self.assertEqual(page["http_attempts"][0]["status"], 429)
                self.assertEqual(report["throttle"]["stats"]["throttles"], 1)
                self.assertEqual(report["throttle"]["stats"]["retry_after_waits"], 1)
                self.assertGreaterEqual(sum(clock.sleeps), 0.5)

            flaky_long = {"/flaky": [(429, {"Retry-After": "999"}, "")]}
            with local_site(pages=pages, flaky=flaky_long) as (base, _state):
                clock = FakeClock()
                throttle = spider.AdaptiveThrottle(base_delay=0.0, adaptive=True, clock=clock.time, sleep=clock.sleep)
                report = crawl_local(
                    [base + "/flaky"], allow_private=True, max_pages=1, delay=0.0, retries=3, respect_robots=False,
                    cache=disabled, throttle=throttle, logger=None,
                )
                self.assertFalse(report["ok"])
                page = report["pages"][0]
                self.assertEqual(len(page["http_attempts"]), 1)
                self.assertIn("超过等待上限", page["http_attempts"][0]["error"])
                self.assertLess(sum(clock.sleeps), 1.0)


class CliDeepTests(unittest.TestCase):
    def test_read_cli_cache_304_change_and_render_fallback(self):
        with tempfile.TemporaryDirectory() as tmp, local_site() as (base, state):
            state.pages["/article"] = {"body": article_page("深度文章", TOPIC_A, byline="李四"), "etag": '"e1"'}
            with patch.object(cache, "DEFAULT_CACHE_DIR", str(Path(tmp) / "cache")):
                out1 = Path(tmp) / "read1"
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = omnicrawl.main(["read", base + "/article", "-o", str(out1), "--allow-private"])
                self.assertEqual(rc, 0)
                report1 = json.loads((out1 / "report.json").read_text(encoding="utf-8"))
                self.assertEqual(report1["mode"], "read")
                self.assertTrue(report1["ok"] and report1["useful"])
                self.assertEqual(report1["title"], "深度文章")
                self.assertEqual(report1["byline"], "李四")
                self.assertEqual(report1["change"], "new")
                self.assertFalse(report1["not_modified"])
                self.assertEqual(report1["render"], "http")
                md = (out1 / "article.md").read_text(encoding="utf-8")
                self.assertIn("分布式爬虫调度", md)
                self.assertNotIn("页眉导航", md)
                self.assertNotIn("侧栏推荐", md)
                article = json.loads((out1 / "article.json").read_text(encoding="utf-8"))
                self.assertEqual(article["url"], base + "/article")
                self.assertEqual(article["title"], "深度文章")
                self.assertIn("分布式爬虫调度", article["text"])
                cdir = Path(tmp) / "cache"
                self.assertEqual(stat.S_IMODE(cdir.stat().st_mode), 0o700)
                cache_files = list(cdir.glob("*.json"))
                self.assertEqual(len(cache_files), 1)
                self.assertEqual(stat.S_IMODE(cache_files[0].stat().st_mode), 0o600)
                snap1 = cache.HttpCache(cdir).load(base + "/article")
                self.assertEqual(snap1["etag"], '"e1"')
                self.assertEqual(snap1["runs"], 1)

                out2 = Path(tmp) / "read2"
                buf2 = io.StringIO()
                with contextlib.redirect_stdout(buf2):
                    rc2 = omnicrawl.main(["read", base + "/article", "-o", str(out2), "--allow-private"])
                self.assertEqual(rc2, 0)
                report2 = json.loads((out2 / "report.json").read_text(encoding="utf-8"))
                self.assertEqual(report2["status"], 304)
                self.assertEqual(report2["change"], "unchanged")
                self.assertTrue(report2["not_modified"])
                self.assertTrue(report2["useful"])
                self.assertGreater(report2["cjk_chars"], 50)
                self.assertIn("中文", buf2.getvalue())
                md2 = (out2 / "article.md").read_text(encoding="utf-8")
                self.assertIn("分布式爬虫调度", md2)
                self.assertEqual(cache.HttpCache(cdir).load(base + "/article")["runs"], 2)

                state.pages["/article"] = {
                    "body": article_page("深度文章", TOPIC_A, byline="李四", extra="这一次新增了重要更新内容。"),
                    "etag": '"e2"',
                }
                out3 = Path(tmp) / "read3"
                with contextlib.redirect_stdout(io.StringIO()):
                    rc3 = omnicrawl.main(["read", base + "/article", "-o", str(out3), "--allow-private"])
                self.assertEqual(rc3, 0)
                report3 = json.loads((out3 / "report.json").read_text(encoding="utf-8"))
                self.assertEqual(report3["change"], "changed")
                self.assertFalse(report3["not_modified"])
                self.assertIsNotNone(report3["diff"])
                diff_text = Path(report3["diff"]).read_text(encoding="utf-8")
                self.assertIn("这一次新增了重要更新内容", diff_text)
                snap3 = cache.HttpCache(cdir).load(base + "/article")
                self.assertEqual(snap3["runs"], 3)
                self.assertEqual(snap3["changes"], 1)

                # --no-cache does not read or write snapshots
                out4 = Path(tmp) / "read4"
                with contextlib.redirect_stdout(io.StringIO()):
                    rc4 = omnicrawl.main(["read", base + "/article", "-o", str(out4), "--no-cache", "--allow-private"])
                self.assertEqual(rc4, 0)
                report4 = json.loads((out4 / "report.json").read_text(encoding="utf-8"))
                self.assertEqual(report4["change"], "new")
                self.assertEqual(cache.HttpCache(cdir).load(base + "/article")["runs"], 3)

            # JS shell: auto renderer patched; off keeps shell and warns
            shell = '<html><head><title>App</title></head><body><div id="root"></div><script src="/app.js"></script></body></html>'
            state.pages["/spa"] = {"body": shell}
            rendered = article_page("渲染成功页", TOPIC_B, byline="渲染作者")
            with (
                patch.object(cache, "DEFAULT_CACHE_DIR", str(Path(tmp) / "cache2")),
                patch.object(omnicrawl, "_make_renderer", return_value=lambda url: {"html": rendered, "engine": "test-renderer"}),
            ):
                out_spa = Path(tmp) / "spa_render"
                with contextlib.redirect_stdout(io.StringIO()):
                    rc5 = omnicrawl.main(["read", base + "/spa", "-o", str(out_spa), "--allow-private"])
                self.assertEqual(rc5, 0)
                r5 = json.loads((out_spa / "report.json").read_text(encoding="utf-8"))
                self.assertEqual(r5["render"], "test-renderer")
                self.assertEqual(r5["title"], "渲染成功页")
                self.assertTrue(r5["useful"])
                self.assertFalse(r5["js_shell"])
                self.assertIn("渲染成功页", (out_spa / "article.md").read_text(encoding="utf-8"))

                out_off = Path(tmp) / "spa_off"
                with contextlib.redirect_stdout(io.StringIO()):
                    rc6 = omnicrawl.main(["read", base + "/spa", "-o", str(out_off), "--render", "off", "--allow-private"])
                self.assertEqual(rc6, 0)
                r6 = json.loads((out_off / "report.json").read_text(encoding="utf-8"))
                self.assertTrue(r6["ok"])
                self.assertFalse(r6["useful"])
                self.assertTrue(r6["js_shell"])
                self.assertIn("JavaScript", r6["note"])
                diag = expert.diagnose_report(r6)
                self.assertIn("js_shell", [f["code"] for f in diag["findings"]])

    def test_feed_cli_direct_discovery_probe_and_errors(self):
        with tempfile.TemporaryDirectory() as tmp, local_site() as (base, state):
            page = (
                '<html><head><title>站点</title><link rel="alternate" type="application/rss+xml" title="主 RSS" href="/feed.xml"></head>'
                "<body><main><article><h1>站点首页</h1><p>正文内容。</p></article></main></body></html>"
            )
            state.pages["/"] = {"body": page}
            state.pages["/feed.xml"] = {
                "content_type": "application/rss+xml; charset=utf-8",
                "body": f'<?xml version="1.0"?><rss version="2.0"><channel><title>测试站 RSS</title><link>{base}/</link><description>最新文章</description>'
                        f'<item><title>深度文章</title><link>{base}/article</link><description>文章摘要</description></item></channel></rss>',
            }
            state.pages["/feed.json"] = {
                "content_type": "application/feed+json",
                "body": json.dumps({"version": "https://jsonfeed.org/version/1.1", "title": "JSON Feed", "items": [
                    {"id": "1", "url": base + "/article", "title": "JSON 条目", "content_text": "正文"}]}),
            }
            state.pages["/no-links"] = {"body": "<html><head><title>无声明</title></head><body><p>没有 feed 链接</p></body></html>"}
            state.pages["/rss.xml"] = {"content_type": "application/rss+xml", "body": state.pages["/feed.xml"]["body"]}
            state.pages["/broken.xml"] = {"content_type": "application/xml", "body": "<rss><channel><title>坏"}

            out1 = Path(tmp) / "feed1"
            with contextlib.redirect_stdout(io.StringIO()):
                rc = omnicrawl.main(["feed", base + "/", "-o", str(out1), "--allow-private"])
            self.assertEqual(rc, 0)
            rep = json.loads((out1 / "report.json").read_text(encoding="utf-8"))
            self.assertTrue(rep["ok"])
            self.assertEqual(rep["detected_by"], "discovered")
            self.assertEqual(rep["feed_url"], base + "/feed.xml")
            self.assertEqual(rep["feed_type"], "rss")
            self.assertEqual(rep["title"], "测试站 RSS")
            self.assertEqual(rep["entries_count"], 1)
            data = json.loads((out1 / "feed.json").read_text(encoding="utf-8"))
            self.assertEqual(data["description"], "最新文章")
            self.assertEqual(data["entries"][0]["title"], "深度文章")
            md = (out1 / "feed.md").read_text(encoding="utf-8")
            self.assertIn("最新文章", md)
            self.assertIn("深度文章", md)

            out2 = Path(tmp) / "feed2"
            with contextlib.redirect_stdout(io.StringIO()):
                rc2 = omnicrawl.main(["feed", base + "/feed.json", "-o", str(out2), "--limit", "5", "--allow-private"])
            self.assertEqual(rc2, 0)
            rep2 = json.loads((out2 / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(rep2["feed_type"], "json")
            self.assertEqual(rep2["detected_by"], "direct")
            self.assertEqual(rep2["entries_count"], 1)

            out3 = Path(tmp) / "feed3"
            with contextlib.redirect_stdout(io.StringIO()):
                rc3 = omnicrawl.main(["feed", base + "/no-links", "-o", str(out3), "--allow-private"])
            self.assertEqual(rc3, 0)
            rep3 = json.loads((out3 / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(rep3["detected_by"], "probe")
            self.assertEqual(rep3["feed_url"], base + "/feed.xml")
            self.assertTrue(any(a.get("status") == 404 for a in rep3["attempts"]))

            out4 = Path(tmp) / "feed4"
            with contextlib.redirect_stdout(io.StringIO()):
                rc4 = omnicrawl.main(["feed", base + "/no-links", "-o", str(out4), "--no-probe", "--allow-private"])
            self.assertEqual(rc4, 1)
            rep4 = json.loads((out4 / "report.json").read_text(encoding="utf-8"))
            self.assertFalse(rep4["ok"])
            self.assertTrue(rep4["errors"])

            out5 = Path(tmp) / "feed5"
            with contextlib.redirect_stdout(io.StringIO()):
                rc5 = omnicrawl.main(["feed", base + "/broken.xml", "-o", str(out5), "--allow-private"])
            self.assertEqual(rc5, 1)
            rep5 = json.loads((out5 / "report.json").read_text(encoding="utf-8"))
            self.assertFalse(rep5["ok"])
            self.assertIn("XML 解析失败", json.dumps(rep5["errors"], ensure_ascii=False))

    def test_crawl_cli_and_diagnose_commands(self):
        with tempfile.TemporaryDirectory() as tmp:
            with local_site() as (base, state):
                state.pages["/"] = {"body": article_page("入口页", TOPIC_C, links=("/article", "/dup"))}
                state.pages["/article"] = {"body": article_page("文章页", TOPIC_A), "etag": '"a1"'}
                state.pages["/dup"] = {"body": article_page("文章页副本", TOPIC_A)}
                with patch.object(cache, "DEFAULT_CACHE_DIR", str(Path(tmp) / "cache")):
                    out1 = Path(tmp) / "crawl1"
                    with contextlib.redirect_stdout(io.StringIO()):
                        rc = omnicrawl.main(["crawl", base + "/", "--max-pages", "5", "--max-depth", "2", "--delay", "0", "-o", str(out1), "--allow-private"])
                    self.assertEqual(rc, 0)
                    rep = json.loads((out1 / "report.json").read_text(encoding="utf-8"))
                    self.assertEqual(rep["mode"], "crawl")
                    self.assertEqual(rep["tool"], "omnicrawl")
                    self.assertEqual(rep["version"], omnicrawl.VERSION)
                    self.assertEqual(rep["stats"]["pages_fetched"], 3)
                    self.assertEqual(rep["stats"]["near_duplicates"], 1)
                    self.assertEqual(rep["stats"]["new"], 3)
                    self.assertTrue((out1 / "pages.jsonl").exists())
                    self.assertTrue((out1 / "report.md").exists())
                    self.assertEqual(len(list((out1 / "pages").glob("*.md"))), 2)
                    self.assertEqual(len(json.loads(json.dumps(rep))["pages"]), 3)
                    diag = expert.diagnose_report(rep)
                    self.assertTrue(diag["ok"])
                    self.assertIn("递归采集正常", diag["summary"])

                    out2 = Path(tmp) / "crawl2"
                    with contextlib.redirect_stdout(io.StringIO()):
                        rc2 = omnicrawl.main(["crawl", base + "/", "--max-pages", "5", "--max-depth", "2", "--delay", "0", "-o", str(out2), "--allow-private"])
                    self.assertEqual(rc2, 0)
                    rep2 = json.loads((out2 / "report.json").read_text(encoding="utf-8"))
                    self.assertEqual(rep2["stats"]["not_modified_304"], 1)
                    self.assertEqual(rep2["stats"]["unchanged"], 3)
                    diag2 = expert.diagnose_report(rep2)
                    self.assertTrue(diag2["ok"])
                    self.assertIn("not_modified", [f["code"] for f in diag2["findings"]])

                    # diagnose CLI reads a report directory
                    buf = io.StringIO()
                    with contextlib.redirect_stdout(buf):
                        rc_diag = omnicrawl.main(["diagnose", str(out2)])
                    self.assertEqual(rc_diag, 0)
                    self.assertIn("诊断摘要", buf.getvalue())

            # parser validation
            with contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    omnicrawl.main(["crawl", base + "/", "--max-pages", "0", "--allow-private"])
                with self.assertRaises(SystemExit):
                    omnicrawl.main(["crawl", base + "/", "--include", "[", "--allow-private"])
                with self.assertRaises(SystemExit):
                    omnicrawl.main(["feed", base + "/", "--limit", "0", "--allow-private"])
                with self.assertRaises(SystemExit):
                    omnicrawl.main(["read", "ftp://bad.example/x"])
                with self.assertRaises(SystemExit):
                    omnicrawl.main(["crawl", base + "/", "--max-depth", "21", "--allow-private"])



class DiagnoseDeepTests(unittest.TestCase):
    def codes(self, report):
        return [finding["code"] for finding in expert.diagnose_report(report)["findings"]]

    def test_read_feed_crawl_diagnose_branches(self):
        ok_read = expert.diagnose_report({"mode": "read", "ok": True, "useful": True, "title": "标题", "meaningful_chars": 120, "change": "new"})
        self.assertTrue(ok_read["ok"])
        self.assertIn("正文提取正常", ok_read["summary"])
        changed = expert.diagnose_report({"mode": "read", "ok": True, "useful": True, "title": "标题", "meaningful_chars": 120, "change": "changed", "diff": "/tmp/x.diff"})
        self.assertIn("content_changed", [f["code"] for f in changed["findings"]])
        self.assertIn("js_shell", self.codes({"mode": "read", "ok": True, "useful": False, "js_shell": True, "meaningful_chars": 3}))
        self.assertIn("low_content", self.codes({"mode": "read", "ok": True, "useful": False, "js_shell": False, "meaningful_chars": 3}))
        self.assertIn("http_forbidden", self.codes({"mode": "read", "ok": False, "status": 403, "error": "HTTP 403"}))
        self.assertIn("rate_limited", self.codes({"mode": "read", "ok": False, "status": 429, "error": "HTTP 429"}))
        self.assertIn("dns", self.codes({"mode": "read", "ok": False, "status": None, "error": "DNS 解析失败"}))
        self.assertIn("timeout", self.codes({"mode": "read", "ok": False, "status": None, "error": "operation timed out"}))
        self.assertIn("read_failed", self.codes({"mode": "read", "ok": False, "status": 500, "error": "boom"}))

        self.assertTrue(expert.diagnose_report({"mode": "feed", "ok": True, "feed_type": "rss", "title": "T", "entries_count": 2})["ok"])
        self.assertIn("feed_empty", self.codes({"mode": "feed", "ok": True, "feed_type": "rss", "title": "T", "entries_count": 0}))
        self.assertIn("feed_failed", self.codes({"mode": "feed", "ok": False, "errors": [{"url": "u", "error": "bad xml"}]}))

        healthy = expert.diagnose_report({"mode": "crawl", "ok": True, "stats": {"pages_fetched": 2, "useful_pages": 2, "failed_pages": 0, "new": 2, "changed": 0, "unchanged": 0, "near_duplicates": 0}})
        self.assertTrue(healthy["ok"])
        self.assertIn("递归采集正常", healthy["summary"])
        partial = expert.diagnose_report({
            "mode": "crawl", "ok": True, "partial": True,
            "stats": {"pages_fetched": 5, "useful_pages": 4, "failed_pages": 1, "changed": 1, "near_duplicates": 1, "new": 3, "unchanged": 1},
            "pages": [{"url": "u", "error": "HTTP 500"}], "files": {"changes_dir": "/tmp/changes"},
            "throttle": {"stats": {"throttles": 2}},
        })
        codes = [f["code"] for f in partial["findings"]]
        for code in ("crawl_partial", "content_changed", "near_duplicates", "adaptive_throttle"):
            self.assertIn(code, codes)
        blocked = expert.diagnose_report({"mode": "crawl", "ok": False, "reason": "没有抓取任何页面", "stats": {"robots_skipped": 2, "pages_fetched": 0, "useful_pages": 0}, "robots": {"https://x": {}}, "pages": []})
        self.assertIn("crawl_blocked", [f["code"] for f in blocked["findings"]])
        failed_net = expert.diagnose_report({"mode": "crawl", "ok": False, "reason": "没有提取到可用正文", "stats": {}, "pages": [{"url": "u", "error": "DNS 解析失败"}]})
        self.assertIn("dns", [f["code"] for f in failed_net["findings"]])


if __name__ == "__main__":
    unittest.main()
