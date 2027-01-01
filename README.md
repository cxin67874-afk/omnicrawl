# OmniCrawl · 小蜗

**默认安全、会看脸色、零运行时依赖的克制型 Python 爬虫核心。**

> 小名 **小蜗**：不抢、不撞、不乱爬；先守规矩，再慢慢把正文带回家。

> A security-first, self-aware polite web crawler core built purely on the Python 3.11+ standard library.

> **使用前请阅读 [免责声明 DISCLAIMER.md](DISCLAIMER.md)**：本项目按“现状”提供，不附带任何明示或默示担保；使用者须自行确保合法合规，并自行承担使用责任。免责声明不构成法律意见，也不能替代专业律师意见。

OmniCrawl 不追求暴力扫货或绕过反爬，而是把分布式系统里的**安全边界、拥塞控制、熔断保护与可解释观测**放进一个轻量、透明、可审计的开源内核里：

- **安全（默认零退让）**：SSRF 全封堵、直连 IP Pinning（多地址回退共享总超时预算）、逐跳重定向复核、HTTPS 防降级、fail-closed `robots.txt`、`dir_fd` + `O_NOFOLLOW` 硬化缓存、仅从环境变量读取鉴权头（且仅发往种子同源、绝不落盘到报告/日志）、安全 XML 解析（防 XXE / 实体炸弹）。
- **聪明（实时自我感知）**：`signals.py` 融合多维页面健康判定（中英文软拦截/登录墙/正文骤降/JS 空壳，长文自动衰减防误杀）+ 双时间尺度 EWMA / Welford 延迟异常感知；`brain.py` 实现 SQLite WAL 持久化站点画像、四态熔断机（`HEALTHY → CAUTIOUS → OPEN → HALF_OPEN → STOPPED_FOR_SAFETY`）、自然随机抖动节奏、模板黑洞剪枝与内存压力自适应。
- **准（高质量提取）**：纯标准库 DOM Readability 正文抽取与 Markdown 渲染、中英文阅读统计、精确 SHA-256 变更 diff、分带 SimHash 近重复去重、公开 SSR JSON（`__NEXT_DATA__` / `__NUXT_DATA__` / hydration JSON）免浏览器兜底提取、自定义字段抽取与 UTF-8 CSV 导出。
- **快（安全边界内的务实效率）**：直连已验证 IP 的 Keep-Alive 连接池 + Mercator 双层优先级队列与按域名分桶并发调度（默认单站并发 1、全局并发 4），并提供显式 `--pace` / `--rps` 速度档位给自有/授权站点使用。

## 明确非目标

OmniCrawl **不包含**反爬对抗、验证码/WAF 绕过、第三方平台签名逆向、账号轮换或代码混淆。涉及此类需求请遵循目标站点条款并在项目外部独立处理。

## 快速上手

需要 Python `>= 3.11`（核心运行 **零第三方依赖**）。

> **平台支持范围**：当前在 **Linux（Ubuntu）和 macOS** 上测试与支持，覆盖 Python **3.11 / 3.12 / 3.13**（见 CI 矩阵）。**Windows 尚未测试，不在当前支持范围内**：文件锁、目录描述符与 `O_NOFOLLOW` 等本地安全硬化依赖 POSIX 能力，Windows 上只能降级运行。

```bash
git clone https://github.com/cxin67874-afk/omnicrawl.git
cd omnicrawl
pip install -e .

# 环境自检（纯标准库核心无需外部浏览器引擎）
omni doctor --no-network

# 读取单页正文 + Markdown + 可选字段提取
omni read https://example.com/article --field desc=meta:description

# 礼貌递归采集 + 检查点续跑 + CSV 导出
omni crawl https://example.com/ -o ./out --max-pages 50 --export-csv --checkpoint ./state/job.sqlite3

# Ctrl+C 优雅停机后原地续跑
omni crawl https://example.com/ -o ./out --resume --checkpoint ./state/job.sqlite3

# 使用 TOML 任务配置（显式命令行参数优先）
omni crawl --config examples/omnicrawl.example.toml

# 查看或重置站点大脑记忆
omni brain status
omni brain reset example.com
```

## 速度档位与频率控制（`--pace` / `--rps`）

| 档位 | 全局并发 | 单站并发 | 基础间隔 | 自然抖动 | 自适应降速 | 熔断停发 | 适用场景 |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| `polite`（默认） | 4 | 1 | `0.25s` | 开 | 开 | 开 | 公开站点、长期稳定采集 |
| `balanced` | 6 | 2 | `0.10s` | 开 | 开 | 开 | 常规站点、效率与稳健平衡 |
| `fast`（风险自担） | 12 | 4 | `0.0s` | 关 | 开 | **默认开保底** | 自有站点、内网、明确授权目标 |

也支持细粒度显式覆盖：`--rps 2`（与 `--delay` 互斥）、`--workers`、`--max-per-host`、`--no-jitter`、`--no-adaptive`、`--no-circuit-breaker`。高速档位或关闭保护均会打印明确提示并写入 `report.json` / `report.md`，**且绝不会放宽 SSRF、IP Pinning、重定向复核或 `robots.txt` 检查**。

## 安全鉴权与字段导出

面向自有/已授权站点时，可通过环境变量安全注入请求头（禁止在 TOML 里写明文凭据）：

```bash
export MY_SITE_TOKEN="replace-with-your-token"
omni crawl https://docs.internal.example/ \
  --bearer-env MY_SITE_TOKEN \
  --header-env X-Team=MY_TEAM_ENV \
  --field author=jsonld:author.name \
  --field category=ssr:props.pageProps.article.category \
  --export-csv
```

- 鉴权头**仅发往与种子同源**的请求，跨源重定向自动剥离敏感头；
- 报告、日志、检查点、CSV 中仅记录请求头名称，绝不落盘任何凭据值。

## 核心模块结构

| 模块 | 职责 |
| --- | --- |
| `omnicrawl.py` | 统一 CLI 入口（`crawl` / `read` / `feed` / `sitemap` / `fetch` / `inspect` / `brain` / `doctor` / `diagnose`） |
| `spider.py` | Mercator 双层前沿队列、按域名分桶并发调度、速度档位解析、断点续跑与优雅停机 |
| `brain.py` | SQLite WAL 持久化站点画像、四态熔断机、自然抖动控频、内存压力自适应与决策审计 |
| `signals.py` | 页面健康多维判别器、双尺度 EWMA + Welford 延迟异常感知、URL 骨架指纹 |
| `security.py` | SSRF 拦截、IPv4/IPv6/元数据/Fake-IP 策略、直连 IP Pinning（共享超时预算）、脱敏 |
| `transport.py` | 绑定已验证直连 IP 的线程安全 Keep-Alive 连接池 |
| `checkpoint.py` | 原子 SQLite WAL 检查点存储（`0o700`/`0o600` 权限硬化、拒绝符号链接） |
| `config_export.py` | TOML 任务配置（拒绝明文凭据）、环境变量鉴权头解析、字段提取与 UTF-8 CSV 导出 |
| `readable.py` | 纯标准库正文抽取、Markdown 渲染、公开 SSR JSON（`__NEXT_DATA__` 等）兜底 |
| `cache.py` | 条件 HTTP 缓存（ETag / Last-Modified / 304）与 POSIX 描述符级路径硬化 |
| `fingerprint.py` | 规范化 SHA-256 变更指纹与分带 SimHash 近重复索引 |
| `feeds.py` / `xmlsafe.py` | RSS / Atom / JSON Feed 解析与硬化 expat XML 解析 |
| `expert.py` | `robots.txt`（fail-closed）、Sitemap 递归发现、HTML 元数据、路由记忆与故障诊断 |
| `browser_guard.py` / `browser_runner.py` | 可选外部浏览器引擎（Scrapling / Crawl4AI）逐请求路由与 CDP 重定向守卫 |
| `perf.py` | 进程 CPU 与 RSS 内存实时采集 |

## 本地基准参考（仅 `127.0.0.1` 回环 mock）

以下数据来自 `python benchmarks/bench_local.py` 在本机回环 mock（3 主机 × 4 页，每响应人工延迟 120ms）的实测记录（见 `benchmarks/results-local-2027-01-01.json`）：

- **健康吞吐**：`1.59s → 0.59s`（约 `2.69x`），12/12 成功，TCP 复用率 `0% → 75%`，全局并发峰值 `1 → 3`，单站并发峰值严格为 `1`。
- **异常熔断（A 站持续 HTTP 429 + `Retry-After: 30`）**：旧路径卡等 `30.26s`（0 有用页）；新路径冷启动仅请求 A 站 1 次即熔断隔离，`0.58s` 完成 B/C 站全部 `8/8` 健康页。

> 说明：该基准仅用于验证本地调度与连接复用结构行为，不代表公网吞吐或真实站点分类准确率。

## 路径与环境变量

- `OMNICRAWL_OUT_DIR`：默认输出目录（默认 `./omnicrawl-output`）
- `OMNICRAWL_CACHE_DIR`：默认条件缓存目录（默认 `~/.cache/omnicrawl`）
- `OMNICRAWL_STATE_DIR`：默认状态目录（默认 `~/.local/state/omnicrawl`，存放 `brain.sqlite3` 与 `routing.json`）
- 可选外部浏览器引擎：`OMNICRAWL_SCRAPLING_PYTHON`、`OMNICRAWL_CRAWL4AI_PYTHON`、`OMNICRAWL_SCRAPLING_BIN`、`OMNICRAWL_CRAWL4AI_BIN`

## 安全与合规边界

详见 [SECURITY.md](SECURITY.md) 与 [免责声明 DISCLAIMER.md](DISCLAIMER.md)。技术防护、`robots.txt` 检查与限速不构成法律意见，也不保证任何特定采集用途合法或合规。

## 开发与测试

```bash
pip install -e ".[dev]"
ruff check .
PYTHONDONTWRITEBYTECODE=1 pytest -q
```

## License

[MIT](LICENSE)
