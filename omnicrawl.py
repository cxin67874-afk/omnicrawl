#!/usr/bin/env python3
"""OmniCrawl generic-core reference: engine orchestration, extraction, incremental crawling, and policy guards.

Reference snapshot only: the private platform collector and its CLI wiring were removed.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import replace
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse

import brain as brain_mod
import browser_guard
import cache
import config_export
import expert
import feeds
import fingerprint
import perf
import readable
import security
import signals
import spider

VERSION = "0.5.0"
MAX_ENGINE_LOG_BYTES = 2_000_000
ENGINE_ENV_ALLOWLIST = (
    "PATH", "HOME", "USER", "LOGNAME", "SHELL", "LANG", "LC_ALL", "LC_CTYPE", "TMPDIR", "TMP", "TEMP",
    "SYSTEMROOT", "WINDIR", "COMSPEC", "DISPLAY", "WAYLAND_DISPLAY",
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
    "http_proxy", "https_proxy", "all_proxy", "no_proxy",
    "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "NODE_EXTRA_CA_CERTS",
    "PLAYWRIGHT_BROWSERS_PATH", "CAMOUFOX_EXECUTABLE_PATH", "XDG_CACHE_HOME", "XDG_CONFIG_HOME",
)
APP_DIR = Path(__file__).resolve().parent
BROWSER_RUNNER = APP_DIR / "browser_runner.py"
DEFAULT_OUT_ROOT = Path(os.environ.get("OMNICRAWL_OUT_DIR") or (Path.cwd() / "omnicrawl-output"))


def _resolve_optional_bin(env_name: str, cmd_name: str) -> Path:
    configured = os.environ.get(env_name)
    if configured:
        return Path(configured).expanduser()
    found = shutil.which(cmd_name)
    return Path(found) if found else Path(cmd_name)


def _resolve_optional_python(env_name: str) -> Path:
    configured = os.environ.get(env_name)
    if configured:
        return Path(configured).expanduser()
    return Path(sys.executable)


SCRAPLING = _resolve_optional_bin("OMNICRAWL_SCRAPLING_BIN", "scrapling")
SCRAPLING_BATCH = _resolve_optional_bin("OMNICRAWL_SCRAPLING_BATCH_BIN", "scrapling-batch")
CRAWL4AI = _resolve_optional_bin("OMNICRAWL_CRAWL4AI_BIN", "crawl4ai")
BATCH_EXTENSION = Path(os.environ["OMNICRAWL_BATCH_EXTENSION"]).expanduser() if os.environ.get("OMNICRAWL_BATCH_EXTENSION") else (APP_DIR / "extensions" / "batch_stealth.py")
VENV_PYTHON = {
    "scrapling": _resolve_optional_python("OMNICRAWL_SCRAPLING_PYTHON"),
    "crawl4ai": _resolve_optional_python("OMNICRAWL_CRAWL4AI_PYTHON"),
}

MIN_USEFUL_CHARS = 250
TIMEOUTS = {"fast": 45, "stealth": 120, "markdown": 180}
ENGINE_LABELS = {
    "fast": "scrapling-fast",
    "stealth": "scrapling-stealth",
    "markdown": "crawl4ai-markdown",
}
BLOCK_RE = re.compile(
    r"just a moment|checking your browser|enable javascript and cookies to continue|"
    r"attention required!?\s*\|\s*cloudflare|verify you are human|cf-chl|cf-error-details|"
    r"access denied.{0,60}cloudflare",
    re.IGNORECASE,
)


def meaningful_chars(text: str) -> int:
    plain = re.sub(r"\(https?://[^)]+\)", "", text)
    return len(re.findall(r"[^\W_]", plain))


def assess_text(text: str) -> dict:
    chars = meaningful_chars(text)
    byte_count = len(text.encode("utf-8"))
    match = BLOCK_RE.search(text)
    if match:
        return {
            "useful": False,
            "chars": chars,
            "bytes": byte_count,
            "blocked": True,
            "reason": f"疑似拦截/挑战页: {match.group(0)[:48]!r}",
        }
    if chars < MIN_USEFUL_CHARS:
        return {
            "useful": False,
            "chars": chars,
            "bytes": byte_count,
            "blocked": False,
            "reason": f"有效字符过少 ({chars} < {MIN_USEFUL_CHARS})",
        }
    return {"useful": True, "chars": chars, "bytes": byte_count, "blocked": False, "reason": "ok"}


def assess_file(path: Path) -> dict:
    if not path.exists():
        return {"useful": False, "chars": 0, "bytes": 0, "blocked": False, "reason": "未生成输出文件"}
    text = path.read_text(encoding="utf-8", errors="replace")
    result = assess_text(text)
    if result["bytes"] == 0:
        result["reason"] = "输出为空"
    return result


def slugify(url: str) -> str:
    parsed = urlparse(url)
    host = parsed.hostname or ""
    try:
        port = parsed.port
    except ValueError:
        port = None
    if port:
        host = f"{host}-{port}"
    raw = (host + "/" + parsed.path.strip("/")).strip("/")
    safe = re.sub(r"[^a-zA-Z0-9]+", "-", raw).strip("-")
    return safe[:50] or "page"


def prepare_outdir(out_arg: str | None, prefix: str) -> Path:
    if out_arg:
        out = Path(out_arg).expanduser().resolve()
        out.mkdir(parents=True, exist_ok=True)
        return out
    DEFAULT_OUT_ROOT.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    candidate = DEFAULT_OUT_ROOT / f"{stamp}-{prefix}"
    suffix = 2
    while candidate.exists():
        candidate = DEFAULT_OUT_ROOT / f"{stamp}-{prefix}-{suffix}"
        suffix += 1
    candidate.mkdir(parents=True)
    return candidate


def _terminate_group(proc: subprocess.Popen) -> None:
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            pass


GUARDED_ENGINES = ("stealth", "markdown")


def _load_json_file(path: Path | None) -> dict | None:
    if path is None:
        return None
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
        return loaded if isinstance(loaded, dict) else None
    except (OSError, json.JSONDecodeError):
        return None


def _residual_risks(engines: list[str], *, site_robots: bool = False, proxy_policy: str = "trusted") -> list[str]:
    risks: list[str] = []
    if any(e in ("stealth", "markdown", "batch") for e in engines):
        risks.extend(browser_guard.RESIDUAL_RISKS[:3])
    if any(e == "fast" for e in engines):
        risks.append(browser_guard.RESIDUAL_RISKS[3])
    risks.append(browser_guard.RESIDUAL_RISKS[4])
    if proxy_policy == "trusted":
        risks.append(browser_guard.RESIDUAL_RISKS[5])
    if not site_robots:
        pass
    return risks


def _guard_summary(attempts: list[dict]) -> dict:
    guards = [a.get("browser_guard") for a in attempts if isinstance(a, dict) and isinstance(a.get("browser_guard"), dict)]
    return {
        "attempts": guards,
        "protected_engines": [g.get("engine") for g in guards if g.get("protected")],
        "unguarded_engines": [a.get("engine") for a in attempts if isinstance(a, dict) and a.get("engine") == "scrapling-fast"],
    }


def _http_boundary(res) -> dict:
    return {
        "via_proxy": bool(getattr(res, "via_proxy", False)),
        "pinned_ip": getattr(res, "pinned_ip", None),
        "egress_verified": bool(getattr(res, "egress_verified", False)),
        "local_dns_checked": bool(getattr(res, "local_dns_checked", False)),
        "synthetic_dns": bool(getattr(res, "synthetic_dns", False)),
        "proxy_policy": getattr(res, "proxy_policy", "trusted"),
    }


def _engine_env() -> dict[str, str]:
    env = {key: os.environ[key] for key in ENGINE_ENV_ALLOWLIST if key in os.environ}
    if "PATH" not in env:
        env["PATH"] = os.defpath
    return env


def run_process(label: str, cmd: list[str], outdir: Path, timeout: int) -> dict:
    attempts_dir = outdir / "attempts"
    attempts_dir.mkdir(parents=True, exist_ok=True)
    log_path = attempts_dir / f"{label}.log"
    start = time.perf_counter()
    usage_before = perf.usage_snapshot()
    child_monitor: perf.ChildProcessMonitor | None = None
    timed_out = False
    truncated = False
    with open(log_path, "wb") as log:
        log_lock = threading.Lock()

        def write_log(data: bytes) -> None:
            with log_lock:
                log.write(data)

        try:
            proc = subprocess.Popen(
                cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                start_new_session=True, env=_engine_env(), close_fds=True,
            )
        except OSError as exc:
            write_log(f"[omnicrawl] failed to launch: {type(exc).__name__}\n".encode())
            wall = time.perf_counter() - start
            return {
                "returncode": 127,
                "elapsed": wall,
                "timed_out": False,
                "log": log_path,
                "log_truncated": False,
                "child_peak_rss_bytes": 0,
                "performance": perf.build_performance(wall, usage_before, perf.usage_snapshot()),
            }
        child_monitor = perf.ChildProcessMonitor(proc.pid).start()

        written = [0]

        def pump() -> None:
            nonlocal truncated
            stream = proc.stdout
            if stream is None:
                return
            try:
                while True:
                    chunk = stream.read(8192)
                    if not chunk:
                        break
                    remaining = MAX_ENGINE_LOG_BYTES - written[0]
                    if remaining > 0:
                        piece = chunk[:remaining]
                        write_log(piece)
                        written[0] += len(piece)
                    if len(chunk) > max(0, remaining):
                        truncated = True
            except (OSError, ValueError):
                pass
            finally:
                try:
                    stream.close()
                except OSError:
                    pass

        reader = threading.Thread(target=pump, daemon=True)
        reader.start()
        try:
            returncode = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            _terminate_group(proc)
            write_log(f"\n[omnicrawl] timed out after {timeout}s\n".encode())
            returncode = 124
            timed_out = True
        except KeyboardInterrupt:
            _terminate_group(proc)
            write_log(b"\n[omnicrawl] cancelled by user\n")
            raise
        finally:
            pass
        if proc.poll() is None:
            _terminate_group(proc)
        reader.join(timeout=3)
        if child_monitor is not None:
            child_peak = child_monitor.stop()
        else:
            child_peak = 0
        if truncated:
            write_log(f"\n[omnicrawl] engine log truncated at {MAX_ENGINE_LOG_BYTES} bytes\n".encode())
    wall = time.perf_counter() - start
    perf_info = perf.build_performance(
        wall, usage_before, perf.usage_snapshot(), children_peak_rss_bytes=child_peak,
    )
    return {
        "returncode": returncode,
        "elapsed": wall,
        "timed_out": timed_out,
        "log": log_path,
        "log_truncated": truncated,
        "child_peak_rss_bytes": child_peak,
        "performance": perf_info,
    }


def build_engine_cmd(
    engine: str,
    url: str,
    md_path: Path,
    selector: str | None,
    wait_selector: str | None,
    *,
    guard_report: Path | None = None,
    allow_private: bool = False,
    proxy_policy: str = "trusted",
    resource_profile: str = "normal",
    respect_robots: bool = False,
) -> list[str]:
    if engine == "fast":
        cmd = [str(SCRAPLING), "extract", "get", url, str(md_path)]
        if selector:
            cmd += ["--css-selector", selector]
        return cmd
    if engine == "stealth":
        cmd = [
            str(VENV_PYTHON["scrapling"]), str(BROWSER_RUNNER), "scrapling", url, str(md_path),
            "--timeout", "45000", "--proxy-policy", proxy_policy,
            "--resource-profile", resource_profile,
        ]
        if guard_report is not None:
            cmd += ["--guard-report", str(guard_report)]
        if allow_private:
            cmd += ["--allow-private"]
        if selector:
            cmd += ["--css-selector", selector]
        if wait_selector:
            cmd += ["--wait-selector", wait_selector]
        if respect_robots:
            cmd += ["--respect-robots"]
        return cmd
    cmd = [
        str(VENV_PYTHON["crawl4ai"]), str(BROWSER_RUNNER), "crawl4ai", url, str(md_path),
        "--proxy-policy", proxy_policy, "--resource-profile", resource_profile,
    ]
    if guard_report is not None:
        cmd += ["--guard-report", str(guard_report)]
    if allow_private:
        cmd += ["--allow-private"]
    return cmd


def run_engine(
    engine: str,
    url: str,
    outdir: Path,
    index: int,
    selector: str | None = None,
    wait_selector: str | None = None,
    retries: int = 0,
    retry_base: float = 1.5,
    *,
    allow_private: bool = False,
    proxy_policy: str = "trusted",
    resource_profile: str = "normal",
    respect_robots: bool = False,
) -> dict:
    label = ENGINE_LABELS[engine]
    timeout = TIMEOUTS[engine]
    started = time.perf_counter()
    retry_history: list[dict] = []
    result: dict = {}
    for attempt_no in range(max(0, int(retries)) + 1):
        stem = f"{index:02d}-{label}" if attempt_no == 0 else f"{index:02d}-{label}-r{attempt_no + 1}"
        md_path = outdir / "attempts" / f"{stem}.md"
        guard_path = outdir / "attempts" / f"{stem}.guard.json" if engine in GUARDED_ENGINES else None
        cmd = build_engine_cmd(
            engine, url, md_path, selector, wait_selector,
            guard_report=guard_path, allow_private=allow_private, proxy_policy=proxy_policy,
            resource_profile=resource_profile, respect_robots=respect_robots,
        )
        print(f"→ [{index}] {label} 抓取中..." + (f"（重试 {attempt_no}/{retries}）" if attempt_no else ""), flush=True)
        proc = run_process(stem, cmd, outdir, timeout)
        assessment = assess_file(md_path)
        guard_report = _load_json_file(guard_path) if guard_path is not None else None
        guard_ok = True
        if engine in GUARDED_ENGINES:
            guard_ok = bool(guard_report and guard_report.get("protected"))
            if guard_report is None:
                guard_report = {"engine": label, "guard_applied": False, "protected": False, "error": "缺少浏览器拦截报告"}
        process_ok = proc["returncode"] == 0 and md_path.exists() and assessment["bytes"] > 0 and guard_ok
        if proc["timed_out"]:
            reason = f"超时 {timeout}s"
        elif not guard_ok:
            reason = "浏览器网络拦截未生效或最终地址被拒绝，结果不可信"
        elif proc["returncode"] != 0:
            reason = f"引擎退出码 {proc['returncode']}（见日志）"
        elif not md_path.exists():
            reason = "未生成输出文件"
        elif assessment["bytes"] == 0:
            reason = "输出为空"
        else:
            reason = assessment["reason"]
        useful = process_ok and assessment["useful"]
        log_text = ""
        try:
            log_text = Path(proc["log"]).read_text(encoding="utf-8", errors="replace")[-16_000:]
        except OSError:
            pass
        result = {
            "engine": label,
            "ok": process_ok,
            "useful": useful,
            "blocked": bool(assessment["blocked"]),
            "chars": assessment["chars"],
            "bytes": assessment["bytes"],
            "elapsed_s": round(time.perf_counter() - started, 2),
            "returncode": proc["returncode"],
            "timed_out": proc["timed_out"],
            "reason": reason,
            "markdown": str(md_path),
            "log": str(proc["log"]),
            "retries_used": attempt_no,
            "retry_history": retry_history,
            "allow_private": bool(allow_private),
            "proxy_policy": proxy_policy,
            "browser_guard": guard_report,
            "performance": proc.get("performance"),
        }
        mark = "OK" if useful else "未通过"
        print(f"  {label}: {result['elapsed_s']:.2f}s, {result['chars']} 有效字符, {mark} ({reason})", flush=True)
        if useful or attempt_no >= retries:
            break
        if assessment["blocked"] or not expert.is_transient_failure(proc["returncode"], proc["timed_out"], f"{reason}\n{log_text}"):
            break
        delay = expert.backoff_delay(attempt_no, base=retry_base)
        retry_history.append({"attempt": attempt_no + 1, "reason": reason, "backoff_s": round(delay, 2)})
        result["retry_history"] = retry_history
        print(f"  {label}: 检测到瞬时失败，{delay:.1f}s 后重试（{attempt_no + 1}/{retries}）...", flush=True)
        time.sleep(delay)
    return result


def choose_final(attempts: list[dict]) -> tuple[dict | None, bool, str]:
    for attempt in attempts:
        if attempt["ok"] and attempt["useful"]:
            return attempt, True, ""
    successful = [attempt for attempt in attempts if attempt["ok"]]
    unblocked = [attempt for attempt in successful if not attempt["blocked"]]
    if unblocked:
        chosen = max(unblocked, key=lambda attempt: attempt["chars"])
        return chosen, True, f"内容偏短但未发现拦截标记，返回最长候选 ({chosen['engine']})"
    if successful:
        chosen = max(successful, key=lambda attempt: attempt["chars"])
        return chosen, False, "成功返回的页面都疑似拦截/挑战页"
    return None, False, "所有引擎均未成功返回内容"


def write_report(outdir: Path, report: dict) -> Path:
    path = outdir / "report.json"
    path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


def print_fetch_summary(report: dict) -> None:
    print()
    print(f"最终引擎: {report['engine'] or '无'}")
    print(f"结果: {'成功' if report['ok'] else '失败'} / {'内容可用' if report['useful'] else '内容偏少或疑似拦截'}")
    print(f"有效字符: {report['chars']}  总耗时: {report['elapsed_s']:.2f}s")
    if report.get("note"):
        print(f"提示: {report['note']}")
    if report.get("markdown"):
        print(f"Markdown: {report['markdown']}")
    print(f"报告: {report['report']}")


def run_single(args, forced_engine: str | None = None) -> int:
    try:
        brain_host = brain_mod.host_key_from_url(args.url)
    except ValueError:
        return _run_single_impl(args, forced_engine, None, "")
    active_brain = brain_mod.SiteBrain(db_path=getattr(args, "brain_db", None))
    try:
        return _run_single_impl(args, forced_engine, active_brain, brain_host)
    finally:
        active_brain.close()


def _run_single_impl(args, forced_engine: str | None, active_brain, brain_host: str) -> int:
    engine_arg = forced_engine or args.engine
    selector = getattr(args, "selector", None)
    wait_selector = getattr(args, "wait_selector", None)
    active_policy = expert.policy_for(
        bool(getattr(args, "allow_private", False)), proxy_policy=getattr(args, "proxy_policy", None),
    )
    try:
        active_policy.check_url(args.url, resolve=True)
    except Exception as exc:  # noqa: BLE001 - CLI boundary reports validation failures and exits 2
        print(f"错误: {exc}", file=sys.stderr)
        return 2
    outdir = prepare_outdir(getattr(args, "out", None), slugify(args.url))
    started_at = datetime.now().astimezone().isoformat(timespec="seconds")
    t0 = time.perf_counter()
    usage_before = perf.usage_snapshot()
    robots_info = None
    if getattr(args, "respect_robots", False):
        policy = expert.robots_for(args.url, timeout=10.0, policy=active_policy, allow_private=active_policy.allow_private)
        robots_info = policy.summary(args.url)
        state = "允许" if robots_info["allowed"] else "禁止"
        print(f"robots.txt: {state}抓取（{robots_info['mode']}，HTTP {robots_info['status']}）", flush=True)
        if not robots_info["allowed"]:
            report = {
                "tool": "omnicrawl",
                "version": VERSION,
                "mode": "auto" if engine_arg == "auto" else f"engine:{engine_arg}",
                "url": expert.redact_url_safe(args.url),
                "allow_private": bool(active_policy.allow_private),
                "proxy_policy": active_policy.proxy_policy,
                "started_at": started_at,
                "elapsed_s": round(time.perf_counter() - t0, 2),
                "engine": None,
                "ok": False,
                "useful": False,
                "chars": 0,
                "markdown": None,
                "attempts": [],
                "note": "robots.txt 禁止抓取该 URL（如确认有权抓取可移除 --respect-robots）",
                "robots": robots_info,
                "performance": perf.build_performance(
                    time.perf_counter() - t0, usage_before, perf.usage_snapshot(), pages=1, successes=0,
                ),
            }
            _attach_fetch_brain(report, active_brain, brain_host)
            report["report"] = str(outdir / "report.json")
            write_report(outdir, report)
            print_fetch_summary(report)
            return 2
    use_memory = bool(getattr(args, "use_memory", False)) and engine_arg == "auto"
    plan, routing_info = expert.routing_plan(engine_arg, wait_selector=wait_selector, url=args.url, use_memory=use_memory)
    if routing_info.get("applied"):
        print(f"→ 路由记忆: 该站点优先尝试 {routing_info['preferred_engine']}", flush=True)
    retries = int(getattr(args, "retries", 0) or 0)
    attempts = []
    for index, engine in enumerate(plan, 1):
        if active_brain is not None:
            decision = active_brain.before_request(brain_host)
            if not decision.allowed:
                attempts.append({
                    "engine": engine, "ok": False, "useful": False, "blocked": True,
                    "chars": 0, "bytes": 0, "elapsed_s": 0.0, "reason": decision.reason,
                    "blocked_by_brain": True, "markdown": None,
                })
                break
        attempt = run_engine(
            engine, args.url, outdir, index, selector, wait_selector, retries=retries,
            allow_private=bool(active_policy.allow_private), proxy_policy=active_policy.proxy_policy,
            resource_profile=getattr(args, "resource_profile", "normal"),
            respect_robots=bool(getattr(args, "respect_robots", False)),
        )
        if active_brain is not None:
            _observe_fetch_attempt(active_brain, brain_host, args.url, engine, attempt)
        attempts.append(attempt)
        if attempt["useful"]:
            break
    if engine_arg == "auto":
        chosen, ok, note = choose_final(attempts)
    else:
        chosen = attempts[0]
        ok = chosen["ok"]
        note = "" if chosen["useful"] or not ok else f"质量提示: {chosen['reason']}"
    routing_record = None
    if use_memory:
        routing_record = expert.record_routing(args.url, plan=plan, attempts=attempts, chosen=chosen)
        if routing_record and "error" not in routing_record:
            routing_info = {**routing_info, "record": routing_record}
    final_md = None
    if chosen is not None and chosen.get("markdown"):
        final_path = outdir / "page.md"
        shutil.copyfile(chosen["markdown"], final_path)
        final_md = str(final_path)
    report = {
        "tool": "omnicrawl",
        "version": VERSION,
        "mode": "auto" if engine_arg == "auto" else f"engine:{engine_arg}",
        "url": expert.redact_url_safe(args.url),
        "selector": selector,
        "wait_selector": wait_selector,
        "started_at": started_at,
        "elapsed_s": round(time.perf_counter() - t0, 2),
        "engine": chosen["engine"] if chosen else None,
        "ok": ok,
        "useful": bool(chosen["useful"]) if chosen else False,
        "chars": chosen["chars"] if chosen else 0,
        "markdown": final_md,
        "attempts": attempts,
        "note": note,
        "retries": retries,
        "allow_private": bool(active_policy.allow_private),
        "proxy_policy": active_policy.proxy_policy,
        "security_note": (
            "stealth 与 markdown 引擎在子进程内通过 BrowserGuard 对每个浏览器请求（主文档、重定向每一跳、iframe、图片、CSS、JS、XHR/fetch、WebSocket）逐请求执行 OmniCrawl 策略校验并拦截，最终文档地址再次校验；"
            "fast 引擎为 HTTP 客户端直取，不经过浏览器路由拦截。浏览器自行解析 DNS，无法把校验过的 IP 钉到 socket，仍存在 DNS 重绑定时间窗等残余风险，详见 residual_risks 与 browser_guard"
        ),
        "browser_guard": _guard_summary(attempts),
        "residual_risks": _residual_risks(plan, proxy_policy=active_policy.proxy_policy),
        "routing": {**routing_info, "record": routing_record} if use_memory else {"applied": False},
        "resource_profile": getattr(args, "resource_profile", "normal"),
        "performance": perf.build_performance(
            time.perf_counter() - t0, usage_before, perf.usage_snapshot(),
            pages=len(attempts), successes=sum(1 for a in attempts if a.get("ok")),
        ),
    }
    if robots_info is not None:
        report["robots"] = robots_info
    _attach_fetch_brain(report, active_brain, brain_host)
    report["report"] = str(outdir / "report.json")
    write_report(outdir, report)
    print_fetch_summary(report)
    if ok:
        return 0
    if any(attempt.get("blocked_by_brain") for attempt in attempts):
        return 2
    return 2 if engine_arg == "auto" else 1


def _observe_fetch_attempt(active_brain, brain_host: str, url: str, engine: str, attempt: dict) -> None:
    text_value = ""
    markdown_path = attempt.get("markdown")
    if markdown_path:
        try:
            with open(markdown_path, "rb") as handle:
                text_value = handle.read(2_000_000).decode("utf-8", errors="replace")
        except OSError:
            text_value = ""
    chars = int(attempt.get("chars") or 0)
    assessment = None
    if text_value or chars > 0:
        assessment = signals.assess_page(
            text=text_value, meaningful_chars=chars, min_content_chars=MIN_USEFUL_CHARS,
        )
        blocked = bool(attempt.get("blocked"))
        if blocked and assessment.health not in (signals.SOFT_BLOCK, signals.LOGIN_WALL):
            assessment = replace(
                assessment, health=signals.SOFT_BLOCK, reasons=[*assessment.reasons, "采集引擎标记页面被拦截或命中挑战特征"],
            )
    error = None
    if attempt.get("timed_out"):
        error = str(attempt.get("reason") or "引擎超时")
    active_brain.observe(
        brain_host,
        brain_mod.HostObservation(
            elapsed_s=float(attempt.get("elapsed_s") or 0.0), assessment=assessment,
            network_error=error,
        ),
    )
    if assessment is not None and (attempt.get("ok") or attempt.get("markdown")):
        active_brain.record_page(
            brain_host, url=url, assessment=assessment, meaningful_chars=chars,
            near_duplicate=False, useful=bool(attempt.get("useful")),
            rendered=(engine != "fast") if attempt.get("ok") else None,
        )


def _attach_fetch_brain(report: dict, active_brain, brain_host: str) -> None:
    if active_brain is None:
        return
    payload = spider.brain_audit(active_brain)
    report["brain"] = payload
    report["audit"] = {"decision_log": list(payload.get("decisions") or []), "decision_count": len(payload.get("decisions") or [])}
    profile = active_brain.host_profile(brain_host) if brain_host else None
    report["site_state"] = profile.state if profile is not None else None


def cmd_fetch(args) -> int:
    if args.engine == "markdown" and (args.selector or args.wait_selector):
        print("错误: --engine markdown 不支持 --selector / --wait-selector；请用 fast、stealth 或 auto。", file=sys.stderr)
        return 2
    return run_single(args)


def cmd_md(args) -> int:
    return run_single(args, forced_engine="markdown")


def enrich_batch_pages(pages: list, summary_path: Path) -> dict:
    enriched = 0
    errors = []
    for page in pages:
        if not isinstance(page, dict) or "error" in page or not page.get("markdown"):
            continue
        md_path = Path(page["markdown"])
        html_path = md_path.with_suffix(".html")
        if not html_path.exists():
            continue
        try:
            html = html_path.read_text(encoding="utf-8", errors="replace")
            meta = expert.extract_html_metadata(html, page.get("url", ""))
            meta_path = md_path.with_suffix(".meta.json")
            meta_path.write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
            page["title"] = meta.get("title")
            page["description"] = meta.get("description")
            page["links_count"] = meta.get("links_count", len(meta.get("links", [])))
            page["schema_types"] = meta.get("schema_types", [])
            page["meta"] = str(meta_path)
            enriched += 1
        except Exception as exc:  # noqa: BLE001 - per-page enrichment failure is recorded without aborting the batch
            errors.append({"url": page.get("url"), "error": f"{type(exc).__name__}: {exc}"})
    if pages:
        try:
            summary_path.write_text(json.dumps(pages, ensure_ascii=False, indent=2), encoding="utf-8")
        except OSError as exc:
            errors.append({"url": None, "error": f"无法更新 summary.json: {exc}"})
    return {"enriched": enriched, "errors": errors}


def cmd_batch(args) -> int:
    active_policy = expert.policy_for(
        bool(getattr(args, "allow_private", False)), proxy_policy=getattr(args, "proxy_policy", None),
    )
    for url in args.urls:
        try:
            active_policy.check_url(url, resolve=True)
        except Exception as exc:  # noqa: BLE001 - reject the whole batch on any validation failure
            print(f"错误: {exc}", file=sys.stderr)
            return 2
    outdir = prepare_outdir(args.out, f"batch-{len(args.urls)}-{slugify(args.urls[0])}")
    guard_path = outdir / "guard-batch.json"
    cmd = [
        str(SCRAPLING_BATCH), "-o", str(outdir), "-c", str(args.concurrency),
        "--proxy-policy", active_policy.proxy_policy,
        "--guard-report", str(guard_path),
        "--resource-profile", getattr(args, "resource_profile", "normal"),
    ]
    if getattr(args, "task_timeout", 0):
        cmd += ["--task-timeout", str(args.task_timeout)]
    if active_policy.allow_private:
        cmd += ["--allow-private"]
    if args.wait_selector:
        cmd += ["--wait-selector", args.wait_selector]
    if args.delay > 0:
        cmd += ["--delay", str(args.delay)]
    if args.host_concurrency > 0:
        cmd += ["--host-concurrency", str(args.host_concurrency)]
    cmd += list(args.urls)
    timeout = max(300, 90 * len(args.urls))
    print(f"→ Scrapling 共享会话批量隐身抓取 {len(args.urls)} 页（并发 {args.concurrency}，间隔 {args.delay:g}s）...", flush=True)
    started_at = datetime.now().astimezone().isoformat(timespec="seconds")
    t0 = time.perf_counter()
    usage_before = perf.usage_snapshot()
    proc = run_process("scrapling-batch", cmd, outdir, timeout)
    guard_report = _load_json_file(guard_path)
    if guard_report is None:
        guard_report = {"engine": "scrapling-batch-stealth", "guard_applied": False, "protected": False, "error": "缺少浏览器拦截报告"}
    summary_path = outdir / "summary.json"
    pages = []
    if summary_path.exists():
        try:
            loaded = json.loads(summary_path.read_text(encoding="utf-8"))
            if isinstance(loaded, list):
                pages = loaded
        except json.JSONDecodeError:
            pages = []
    meta_result = enrich_batch_pages(pages, summary_path)
    ok_count = sum(1 for page in pages if isinstance(page, dict) and "error" not in page)
    guard_ok = bool(guard_report.get("protected"))
    ok = proc["returncode"] == 0 and len(pages) == len(args.urls) and ok_count == len(args.urls) and guard_ok
    safe_pages = []
    for page in pages:
        if isinstance(page, dict):
            item = dict(page)
            if isinstance(item.get("url"), str):
                item["url"] = expert.redact_url_safe(item["url"])
            safe_pages.append(item)
        else:
            safe_pages.append(page)
    report = {
        "tool": "omnicrawl",
        "version": VERSION,
        "mode": "batch",
        "engine": "scrapling-batch-stealth",
        "started_at": started_at,
        "elapsed_s": round(time.perf_counter() - t0, 2),
        "ok": ok,
        "concurrency": args.concurrency,
        "delay_s": args.delay,
        "host_concurrency": args.host_concurrency or args.concurrency,
        "urls": [expert.redact_url_safe(url) for url in args.urls],
        "allow_private": bool(active_policy.allow_private),
        "proxy_policy": active_policy.proxy_policy,
        "security_note": (
            "scrapling-batch 共享隐身会话通过 BrowserGuard 对每个浏览器请求（主文档、重定向每一跳、iframe、图片、CSS、JS、XHR/fetch、WebSocket）逐请求执行策略校验并拦截，最终文档地址再次校验；"
            "浏览器自行解析 DNS，无法把校验过的 IP 钉到 socket，仍存在 DNS 重绑定时间窗等残余风险，详见 residual_risks 与 browser_guard"
        ),
        "browser_guard": guard_report,
        "residual_risks": _residual_risks(["batch"], proxy_policy=active_policy.proxy_policy),
        "resource_profile": getattr(args, "resource_profile", "normal"),
        "performance": perf.build_performance(
            time.perf_counter() - t0, usage_before, perf.usage_snapshot(),
            pages=len(args.urls), successes=ok_count,
            children_peak_rss_bytes=proc.get("child_peak_rss_bytes", 0),
        ),
        "ok_count": ok_count,
        "total": len(args.urls),
        "pages": safe_pages,
        "meta_enriched": meta_result["enriched"],
        "meta_errors": [
            {"url": expert.redact_url_safe(item.get("url")), "error": security.redact_text(item.get("error"))}
            for item in meta_result.get("errors", []) if isinstance(item, dict)
        ],
        "summary": str(summary_path) if summary_path.exists() else None,
        "log": str(proc["log"]),
    }
    report_path = outdir / "report.json"
    report["report"] = str(report_path)
    write_report(outdir, report)
    print(f"批量结果: {ok_count}/{len(args.urls)} 页成功，耗时 {report['elapsed_s']:.2f}s")
    for page in pages:
        if isinstance(page, dict):
            safe_line = f"  {page.get('status', 'ERR')}  {expert.redact_url_safe(page.get('url', ''))}  {page.get('markdown') or page.get('error') or ''}"
            print(security.redact_text(safe_line))
    if not pages:
        print(f"  没有读到 summary.json，请查看日志: {proc['log']}")
    print(f"报告: {report_path}")
    return 0 if ok else 1


def cmd_site(args) -> int:
    outdir = prepare_outdir(args.out, f"site-{args.strategy}-{args.max_pages}-{slugify(args.url)}")
    md_path = outdir / "site.md"
    started_at = datetime.now().astimezone().isoformat(timespec="seconds")
    t0 = time.perf_counter()
    usage_before = perf.usage_snapshot()
    robots_enforced = not args.ignore_robots
    active_policy = expert.policy_for(
        bool(getattr(args, "allow_private", False)), proxy_policy=getattr(args, "proxy_policy", None),
    )
    try:
        active_policy.check_url(args.url, resolve=True)
    except Exception as exc:  # noqa: BLE001 - CLI boundary reports validation failures and exits 2
        print(f"错误: {exc}", file=sys.stderr)
        return 2
    robots_info = None
    if robots_enforced:
        policy = expert.robots_for(args.url, timeout=10.0, policy=active_policy, allow_private=active_policy.allow_private)
        robots_info = policy.summary(args.url)
        state = "允许" if robots_info["allowed"] else "禁止"
        print(f"robots.txt: {state}抓取（{robots_info['mode']}，HTTP {robots_info['status']}）", flush=True)
        if not robots_info["allowed"]:
            report = {
                "tool": "omnicrawl",
                "version": VERSION,
                "mode": "site",
                "engine": f"crawl4ai-deep-{args.strategy}",
                "url": expert.redact_url_safe(args.url),
                "allow_private": bool(active_policy.allow_private),
                "proxy_policy": active_policy.proxy_policy,
                "strategy": args.strategy,
                "max_pages": args.max_pages,
                "started_at": started_at,
                "elapsed_s": round(time.perf_counter() - t0, 2),
                "ok": False,
                "useful": False,
                "chars": 0,
                "reason": "robots.txt 禁止抓取入口页",
                "markdown": None,
                "log": None,
                "robots": robots_info,
                "robots_enforced": robots_enforced,
                "performance": perf.build_performance(
                    time.perf_counter() - t0, usage_before, perf.usage_snapshot(), pages=1, successes=0,
                ),
            }
            report_path = outdir / "report.json"
            report["report"] = str(report_path)
            write_report(outdir, report)
            print(f"深爬结果: 已按 robots.txt 停止（{report['reason']}）")
            print(f"报告: {report_path}")
            return 2
    guard_path = outdir / "guard-deep.json"
    cmd = [
        str(VENV_PYTHON["crawl4ai"]), str(BROWSER_RUNNER), "crawl4ai-site", args.url, str(md_path),
        "--max-pages", str(args.max_pages), "--strategy", args.strategy, "--proxy-policy", active_policy.proxy_policy,
        "--guard-report", str(guard_path),
        "--resource-profile", getattr(args, "resource_profile", "normal"),
    ]
    if not robots_enforced:
        cmd += ["--ignore-robots"]
    if active_policy.allow_private:
        cmd += ["--allow-private"]
    timeout = 180 + 90 * args.max_pages
    print(f"→ Crawl4AI 深爬 {args.strategy}，最多 {args.max_pages} 页（浏览器请求逐条策略拦截）...", flush=True)
    proc = run_process("crawl4ai-deep", cmd, outdir, timeout)
    assessment = assess_file(md_path)
    guard_report = _load_json_file(guard_path)
    if guard_report is None:
        guard_report = {"engine": "crawl4ai-deep", "guard_applied": False, "protected": False, "error": "缺少浏览器拦截报告"}
    guard_ok = bool(guard_report.get("protected"))
    robots_gate = guard_report.get("robots_gate") if isinstance(guard_report.get("robots_gate"), dict) else None
    if robots_enforced:
        robots_gate_ok = bool(robots_gate and robots_gate.get("enabled") and not robots_gate.get("error"))
    else:
        robots_gate_ok = True
    ok = proc["returncode"] == 0 and md_path.exists() and assessment["bytes"] > 0 and guard_ok and robots_gate_ok
    if proc["timed_out"]:
        reason = f"超时 {timeout}s"
    elif not guard_ok:
        reason = "浏览器网络拦截未生效或最终地址被拒绝，结果不可信"
    elif not robots_gate_ok:
        reason = "逐页 robots.txt 检查未安装或缺少报告，已按 fail-closed 判定失败"
    elif proc["returncode"] != 0:
        reason = f"引擎退出码 {proc['returncode']}（见日志）"
    else:
        reason = assessment["reason"]
    report = {
        "tool": "omnicrawl",
        "version": VERSION,
        "mode": "site",
        "engine": f"crawl4ai-deep-{args.strategy}",
        "url": expert.redact_url_safe(args.url),
        "allow_private": bool(active_policy.allow_private),
        "proxy_policy": active_policy.proxy_policy,
        "security_note": (
            "Crawl4AI 深爬的每个页面请求（主文档、重定向每一跳、iframe、图片、CSS、JS、XHR/fetch、WebSocket）经子进程内 BrowserGuard 逐请求执行策略校验并拦截，每个结果页的最终地址再次校验，被拒绝的页面内容不写入输出；"
            "robots.txt 逐页与重定向强制检查：入口页由 OmniCrawl 预检，之后每个主文档导航及 CDP 重定向目标由 BrowserGuard.navigation_gate（RobotsGate）通过受控 HTTP 客户端检查并缓存，结果出口再按最终 URL 复核；库自带的 aiohttp robots 抓取会绕过浏览器拦截层，保持禁用；"
            "浏览器自行解析 DNS，无法把校验过的 IP 钉到 socket，详见 residual_risks 与 browser_guard"
        ),
        "strategy": args.strategy,
        "max_pages": args.max_pages,
        "started_at": started_at,
        "elapsed_s": round(time.perf_counter() - t0, 2),
        "ok": ok,
        "useful": ok and assessment["useful"],
        "chars": assessment["chars"],
        "reason": reason,
        "markdown": str(md_path) if md_path.exists() else None,
        "log": str(proc["log"]),
        "robots_enforced": robots_enforced,
        "robots_gate": robots_gate,
        "resource_profile": getattr(args, "resource_profile", "normal"),
        "performance": perf.build_performance(
            time.perf_counter() - t0, usage_before, perf.usage_snapshot(),
            pages=int((guard_report.get("performance") or {}).get("pages") or (1 if md_path.exists() else 0)),
            successes=int((guard_report.get("performance") or {}).get("successes") or (1 if ok else 0)),
            children_peak_rss_bytes=proc.get("child_peak_rss_bytes", 0),
        ),
        "browser_guard": guard_report,
        "residual_risks": _residual_risks(["markdown"], proxy_policy=active_policy.proxy_policy),
    }
    if robots_info is not None:
        report["robots"] = robots_info
    report_path = outdir / "report.json"
    report["report"] = str(report_path)
    write_report(outdir, report)
    print()
    print(f"深爬结果: {'成功' if ok else '失败'} / {'内容可用' if report['useful'] else reason}")
    print(f"有效字符: {report['chars']}  总耗时: {report['elapsed_s']:.2f}s")
    if report["markdown"]:
        print(f"Markdown: {report['markdown']}")
    print(f"报告: {report_path}")
    return 0 if ok else 1


def build_raw_engine_cmd(
    engine: str,
    url: str,
    html_path: Path,
    wait_selector: str | None,
    *,
    guard_report: Path | None = None,
    allow_private: bool = False,
    proxy_policy: str = "trusted",
    resource_profile: str = "normal",
    respect_robots: bool = False,
) -> list[str]:
    if engine == "fast":
        return [str(SCRAPLING), "extract", "get", url, str(html_path)]
    cmd = [
        str(VENV_PYTHON["scrapling"]), str(BROWSER_RUNNER), "scrapling", url, str(html_path),
        "--timeout", "45000", "--proxy-policy", proxy_policy,
        "--resource-profile", resource_profile,
    ]
    if guard_report is not None:
        cmd += ["--guard-report", str(guard_report)]
    if allow_private:
        cmd += ["--allow-private"]
    if wait_selector:
        cmd += ["--wait-selector", wait_selector]
    if respect_robots and engine == "stealth":
        cmd += ["--respect-robots"]
    return cmd


def run_raw_engine(
    engine: str,
    url: str,
    outdir: Path,
    index: int,
    wait_selector: str | None = None,
    *,
    allow_private: bool = False,
    proxy_policy: str = "trusted",
    resource_profile: str = "normal",
    respect_robots: bool = False,
) -> dict:
    label = ENGINE_LABELS[engine]
    timeout = TIMEOUTS[engine]
    html_path = outdir / "attempts" / f"{index:02d}-{label}.html"
    guard_path = outdir / "attempts" / f"{index:02d}-{label}.guard.json" if engine == "stealth" else None
    active_policy = expert.policy_for(allow_private, proxy_policy=proxy_policy)
    try:
        active_policy.check_url(url, resolve=True)
    except Exception as exc:  # noqa: BLE001 - turn any validation failure into a failed engine attempt
        t0 = time.perf_counter()
        print(f"→ [{index}] {label} 安全策略拒绝: {exc}", flush=True)
        return {
            "engine": label, "ok": False, "useful": False, "blocked": False, "chars": 0, "bytes": 0,
            "elapsed_s": round(time.perf_counter() - t0, 2), "returncode": 2, "timed_out": False,
            "reason": f"安全策略拒绝: {exc}", "html": None, "log": None, "title": None, "signals": {},
            "allow_private": bool(allow_private), "proxy_policy": proxy_policy, "browser_guard": None,
            "performance": None,
        }
    cmd = build_raw_engine_cmd(
        engine, url, html_path, wait_selector,
        guard_report=guard_path, allow_private=allow_private, proxy_policy=proxy_policy,
        resource_profile=resource_profile, respect_robots=respect_robots,
    )
    print(f"→ [{index}] {label} 抓取原始 HTML...", flush=True)
    t0 = time.perf_counter()
    proc = run_process(f"{index:02d}-{label}", cmd, outdir, timeout)
    html = ""
    if html_path.exists():
        html = html_path.read_text(encoding="utf-8", errors="replace")
    html_exists = html_path.exists() and len(html.encode("utf-8")) > 0
    assessment = {"useful": False, "chars": 0, "bytes": len(html.encode("utf-8")), "blocked": False, "reason": "未生成 HTML 输出"}
    metadata: dict = {}
    if html_exists:
        metadata, visible = expert.parse_html(html, url)
        assessment = assess_text(visible)
    guard_report = _load_json_file(guard_path) if guard_path is not None else None
    guard_ok = True
    if engine == "stealth":
        guard_ok = bool(guard_report and guard_report.get("protected"))
        if guard_report is None:
            guard_report = {"engine": label, "guard_applied": False, "protected": False, "error": "缺少浏览器拦截报告"}
    process_ok = proc["returncode"] == 0 and html_exists and guard_ok
    if proc["timed_out"]:
        reason = f"超时 {timeout}s"
    elif not guard_ok:
        reason = "浏览器网络拦截未生效或最终地址被拒绝，结果不可信"
    elif proc["returncode"] != 0:
        reason = f"引擎退出码 {proc['returncode']}（见日志）"
    elif not html_exists:
        reason = "未生成 HTML 输出"
    else:
        reason = assessment["reason"]
    useful = process_ok and assessment["useful"]
    result = {
        "engine": label,
        "ok": process_ok,
        "useful": useful,
        "blocked": bool(assessment["blocked"]),
        "chars": assessment["chars"],
        "bytes": assessment["bytes"],
        "elapsed_s": round(time.perf_counter() - t0, 2),
        "returncode": proc["returncode"],
        "timed_out": proc["timed_out"],
        "reason": reason,
        "html": str(html_path) if (html_exists and process_ok) else None,
        "log": str(proc["log"]),
        "title": metadata.get("title"),
        "signals": metadata.get("signals", {}),
        "allow_private": bool(allow_private),
        "proxy_policy": proxy_policy,
        "browser_guard": guard_report,
        "performance": proc.get("performance"),
    }
    mark = "OK" if useful else "未通过"
    print(f"  {label}: {result['elapsed_s']:.2f}s, {result['chars']} 有效字符, {mark} ({reason})", flush=True)
    return result


def cmd_inspect(args) -> int:
    active_policy = expert.policy_for(
        bool(getattr(args, "allow_private", False)), proxy_policy=getattr(args, "proxy_policy", None),
    )
    try:
        active_policy.check_url(args.url, resolve=True)
    except Exception as exc:  # noqa: BLE001 - CLI boundary reports validation failures and exits 2
        print(f"错误: {exc}", file=sys.stderr)
        return 2
    outdir = prepare_outdir(getattr(args, "out", None), f"inspect-{slugify(args.url)}")
    started_at = datetime.now().astimezone().isoformat(timespec="seconds")
    t0 = time.perf_counter()
    usage_before = perf.usage_snapshot()
    wait_selector = getattr(args, "wait_selector", None)
    robots_info = None
    if getattr(args, "respect_robots", False):
        policy = expert.robots_for(args.url, timeout=10.0, policy=active_policy, allow_private=active_policy.allow_private)
        robots_info = policy.summary(args.url)
        state = "允许" if robots_info["allowed"] else "禁止"
        print(f"robots.txt: {state}抓取（{robots_info['mode']}，HTTP {robots_info['status']}）", flush=True)
        if not robots_info["allowed"]:
            report = {
                "tool": "omnicrawl", "version": VERSION, "mode": "inspect", "url": expert.redact_url_safe(args.url),
                "allow_private": bool(active_policy.allow_private),
                "proxy_policy": active_policy.proxy_policy,
                "started_at": started_at, "elapsed_s": round(time.perf_counter() - t0, 2),
                "engine": None, "ok": False, "useful": False, "chars": 0, "attempts": [],
                "note": "robots.txt 禁止抓取该 URL（如确认有权抓取可移除 --respect-robots）",
                "robots": robots_info,
                "performance": perf.build_performance(time.perf_counter() - t0, usage_before, perf.usage_snapshot(), pages=1, successes=0),
            }
            report_path = outdir / "report.json"
            report["report"] = str(report_path)
            write_report(outdir, report)
            print(f"结果: 已按 robots.txt 停止\n报告: {report_path}")
            return 2
    plan, _ = expert.routing_plan(args.engine, wait_selector=wait_selector)
    attempts = []
    for index, engine in enumerate(plan, 1):
        attempt = run_raw_engine(
            engine, args.url, outdir, index, wait_selector,
            allow_private=bool(active_policy.allow_private), proxy_policy=active_policy.proxy_policy,
            resource_profile=getattr(args, "resource_profile", "normal"),
            respect_robots=bool(getattr(args, "respect_robots", False)),
        )
        attempts.append(attempt)
        if attempt["useful"]:
            break
    if args.engine == "auto":
        chosen, ok, note = choose_final(attempts)
    else:
        chosen = attempts[0]
        ok = chosen["ok"]
        note = "" if chosen["useful"] or not ok else f"质量提示: {chosen['reason']}"
    final_html = None
    meta_path = None
    metadata: dict | None = None
    if chosen is not None and chosen.get("html"):
        final_path = outdir / "page.html"
        shutil.copyfile(chosen["html"], final_path)
        final_html = str(final_path)
        try:
            metadata = expert.extract_html_metadata(final_path.read_text(encoding="utf-8", errors="replace"), args.url)
            meta_path = outdir / "meta.json"
            meta_path.write_text(json.dumps(metadata, ensure_ascii=False, indent=2), encoding="utf-8")
        except Exception as exc:  # noqa: BLE001 - extraction error becomes a note while captured HTML is kept
            note = (note + "；" if note else "") + f"结构化提取失败: {type(exc).__name__}: {exc}"
    report = {
        "tool": "omnicrawl", "version": VERSION, "mode": "inspect", "url": expert.redact_url_safe(args.url),
        "allow_private": bool(active_policy.allow_private),
        "proxy_policy": active_policy.proxy_policy,
        "security_note": (
            "stealth 引擎在子进程内通过 BrowserGuard 对每个浏览器请求（主文档、重定向每一跳、iframe、图片、CSS、JS、XHR/fetch、WebSocket）逐请求执行策略校验并拦截，最终文档地址再次校验；"
            "fast 引擎为 HTTP 客户端直取，不经过浏览器路由拦截。浏览器自行解析 DNS，无法把校验过的 IP 钉到 socket，仍存在 DNS 重绑定时间窗等残余风险，详见 residual_risks 与 browser_guard"
        ),
        "browser_guard": _guard_summary(attempts),
        "residual_risks": _residual_risks(plan, proxy_policy=active_policy.proxy_policy),
        "wait_selector": wait_selector,
        "started_at": started_at, "elapsed_s": round(time.perf_counter() - t0, 2),
        "engine": chosen["engine"] if chosen else None,
        "ok": ok,
        "useful": bool(chosen["useful"]) if chosen else False,
        "chars": chosen["chars"] if chosen else 0,
        "title": metadata.get("title") if metadata else None,
        "canonical": metadata.get("canonical") if metadata else None,
        "schema_types": metadata.get("schema_types", []) if metadata else [],
        "links_count": metadata.get("links_count", 0) if metadata else 0,
        "images_count": metadata.get("images_count", 0) if metadata else 0,
        "tables_count": metadata.get("tables_count", 0) if metadata else 0,
        "html": final_html,
        "meta": str(meta_path) if meta_path else None,
        "attempts": attempts,
        "note": note,
        "report": str(outdir / "report.json"),
        "resource_profile": getattr(args, "resource_profile", "normal"),
    }
    _child_peak = max([int((a.get("performance") or {}).get("peak_rss_bytes") or 0) for a in attempts] or [0])
    report["performance"] = perf.build_performance(
        time.perf_counter() - t0, usage_before, perf.usage_snapshot(),
        pages=len(attempts), successes=sum(1 for a in attempts if a.get("ok")),
        children_peak_rss_bytes=_child_peak or None,
    )
    if robots_info is not None:
        report["robots"] = robots_info
    write_report(outdir, report)
    print()
    print(f"最终引擎: {report['engine'] or '无'}")
    print(f"结果: {'成功' if ok else '失败'} / {'内容可用' if report['useful'] else '内容偏少或疑似拦截'}")
    print(f"有效字符: {report['chars']}  总耗时: {report['elapsed_s']:.2f}s")
    if report.get("title"):
        print(f"标题: {report['title']}")
    if metadata:
        if metadata.get("description"):
            print(f"描述: {str(metadata['description'])[:160]}")
        if metadata.get("canonical"):
            print(f"Canonical: {metadata['canonical']}")
        print(
            f"结构化: JSON-LD 类型 {', '.join(metadata.get('schema_types') or []) or '无'}；"
            f"链接 {report['links_count']}，图片 {report['images_count']}，表格 {report['tables_count']}"
        )
    if report.get("note"):
        print(f"提示: {report['note']}")
    if final_html:
        print(f"HTML: {final_html}")
    if meta_path:
        print(f"元数据: {meta_path}")
    print(f"报告: {report['report']}")
    if ok:
        return 0
    return 2 if args.engine == "auto" else 1


def render_sitemap_markdown(data: dict) -> str:
    lines = [
        "# Sitemap 发现结果",
        "",
        f"- 入口: {data['input']}",
        f"- 源站: {data['origin']}",
        f"- 发现 URL: {data['urls_count']}",
        f"- 已处理 sitemap: {len(data['sitemaps_processed'])}",
        f"- 截断: {'是（达到上限）' if data['truncated'] else '否'}",
        "",
        "## Sitemap 文件",
        "",
    ]
    if data["sitemaps_processed"]:
        for item in data["sitemaps_processed"]:
            lines.append(f"- {item['kind']} · {item['entries']} 条 · HTTP {item['status']} · {item['url']}")
    else:
        lines.append("- （无）")
    robots = data.get("robots") or {}
    lines += [
        "",
        "## robots.txt 摘要",
        "",
        f"- 模式: {robots.get('mode')}（HTTP {robots.get('status')}）",
        f"- Crawl-delay: {robots.get('crawl_delay_s')}",
        f"- 声明的 Sitemap: {', '.join(robots.get('sitemaps') or []) or '无'}",
    ]
    if data.get("errors"):
        lines += ["", "## 错误", ""]
        for item in data["errors"]:
            lines.append(f"- {item.get('url')}: HTTP {item.get('status')} {item.get('error') or ''}".rstrip())
    if data.get("urls"):
        lines += ["", f"## URL（前 {min(100, len(data['urls']))} 条，完整清单见 urls.txt）", ""]
        for item in data["urls"][:100]:
            lastmod = item.get("lastmod")
            lines.append(f"- {item['url']}" + (f"  (lastmod {lastmod})" if lastmod else ""))
    return "\n".join(lines) + "\n"


def cmd_sitemap(args) -> int:
    outdir = prepare_outdir(getattr(args, "out", None), f"sitemap-{slugify(args.url)}")
    t0 = time.perf_counter()
    active_policy = expert.policy_for(
        bool(getattr(args, "allow_private", False)), proxy_policy=getattr(args, "proxy_policy", None),
    )
    print(f"→ 发现 sitemap：{expert.redact_url_safe(args.url)}（最多 {args.max_sitemaps} 个文件 / {args.max_urls} 条 URL）...", flush=True)
    data = expert.discover_sitemaps(
        args.url, max_sitemaps=args.max_sitemaps, max_urls=args.max_urls, timeout=args.timeout,
        policy=active_policy,
        allow_private=bool(getattr(args, "allow_private", False)),
    )
    sitemap_path = outdir / "sitemap.json"
    urls_path = outdir / "urls.txt"
    md_path = outdir / "report.md"
    urls = [item["url"] for item in data["urls"] if "\n" not in item["url"] and "\r" not in item["url"]]
    urls_path.write_text("\n".join(urls) + ("\n" if urls else ""), encoding="utf-8")
    robots_safe = dict(data.get("robots") or {})
    if robots_safe.get("error"):
        robots_safe["error"] = security.redact_text(str(robots_safe["error"]))
    robots_safe["sitemaps"] = [expert.redact_url_safe(u) for u in (robots_safe.get("sitemaps") or [])]
    raw_urls = set(urls)
    safe_data = {
        **data,
        "input": expert.redact_url_safe(data.get("input") or args.url),
        "robots": robots_safe,
        "sitemaps_processed": [
            {**item, "url": expert.redact_url_safe(item.get("url") or ""), "final_url": expert.redact_url_safe(item.get("final_url") or "")}
            for item in data["sitemaps_processed"]
        ],
        "errors": [
            {"url": expert.redact_url_safe(item["url"]) if item.get("url") else None, "status": item.get("status"),
             "error": security.redact_text(str(item.get("error") or "")) or None}
            for item in data["errors"]
        ],
        "urls": [
            {**item, "url": expert.redact_url_safe(item.get("url") or ""), "source": expert.redact_url_safe(item.get("source") or "")}
            for item in data["urls"] if item.get("url") in raw_urls
        ],
    }
    sitemap_path.write_text(json.dumps(safe_data, ensure_ascii=False, indent=2), encoding="utf-8")
    md_path.write_text(render_sitemap_markdown(safe_data), encoding="utf-8")
    report = {
        "tool": "omnicrawl", "version": VERSION, "mode": "sitemap",
        "ok": bool(data["urls_count"]),
        "input": safe_data["input"],
        "origin": data["origin"],
        "urls_count": data["urls_count"],
        "attempts": data.get("attempts"),
        "max_attempts": data.get("max_attempts"),
        "allow_private": bool(active_policy.allow_private),
        "proxy_policy": active_policy.proxy_policy,
        "sitemaps_processed": safe_data["sitemaps_processed"],
        "truncated": data["truncated"],
        "robots": safe_data["robots"],
        "errors": safe_data["errors"],
        "elapsed_s": round(time.perf_counter() - t0, 2),
        "files": {"sitemap": str(sitemap_path), "urls": str(urls_path), "markdown": str(md_path)},
    }
    report_path = outdir / "report.json"
    report["report"] = str(report_path)
    write_report(outdir, report)
    print(f"发现 {data['urls_count']} 条 URL；处理 sitemap {len(data['sitemaps_processed'])} 个，错误 {len(data['errors'])} 个"
          + ("（已达上限，结果被截断）" if data["truncated"] else ""))
    for item in safe_data["errors"][:5]:
        print(security.redact_text(f"  ! {item.get('url')}: {item.get('error')}"))
    print(f"URL 列表: {urls_path}")
    print(f"摘要: {md_path}")
    print(f"报告: {report_path}")
    return 0 if data["urls_count"] > 0 else 1


def _make_renderer(mode: str, outdir: Path, *, allow_private: bool = False, proxy_policy: str = "trusted", respect_robots: bool = False, resource_profile: str = "normal"):
    if mode == "off":
        return None
    engines = [mode] if mode in ("fast", "stealth") else ["stealth", "fast"]
    counter = {"n": 0}

    def render(url: str):
        for engine in engines:
            counter["n"] += 1
            try:
                attempt = run_raw_engine(
                    engine, url, outdir, 100 + counter["n"],
                    allow_private=allow_private, proxy_policy=proxy_policy,
                    resource_profile=resource_profile, respect_robots=respect_robots,
                )
            except Exception as exc:  # noqa: BLE001 - optional engines may fail unpredictably; try the next one
                print(f"  渲染引擎 {engine} 异常: {type(exc).__name__}: {exc}", flush=True)
                continue
            if not attempt.get("ok") or not attempt.get("html"):
                continue
            try:
                html = Path(attempt["html"]).read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if html.strip():
                return {"html": html, "engine": attempt["engine"], "browser_guard": attempt.get("browser_guard")}
        return None

    return render


def _write_article(outdir: Path, info: dict, report: dict, *, final_url: str, entry: dict, status: int) -> tuple[Path, Path]:
    markdown = readable.compose_markdown(info)
    if not str(info.get("markdown") or "").strip() and str(info.get("text") or "").strip():
        heading = f"# {info.get('title')}\n\n" if info.get("title") else ""
        markdown = heading + str(info.get("text")).strip() + "\n"
    md_path = outdir / "article.md"
    md_path.write_text(markdown + ("" if markdown.endswith("\n") else "\n"), encoding="utf-8")
    payload = {
        **info,
        "url": expert.redact_url_safe(final_url),
        "requested_url": report.get("url") if report.get("url") is not None else expert.redact_url_safe(final_url),
        "status": status,
        "content_sha256": report.get("content_sha256"),
        "simhash": report.get("simhash"),
        "change": report.get("change"),
        "not_modified": report.get("not_modified", False),
        "render": report.get("render", "http"),
        "fetched_at": entry.get("fetched_at"),
        "last_seen_at": entry.get("last_seen_at"),
    }
    json_path = outdir / "article.json"
    json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return md_path, json_path


def _print_read_summary(report: dict) -> None:
    print()
    print(f"结果: {'成功' if report.get('ok') else '失败'} / {'内容可用' if report.get('useful') else '内容偏少或未识别'}")
    if report.get("title"):
        print(f"标题: {report['title']}" + (f"  作者: {report['byline']}" if report.get("byline") else ""))
    print(
        f"正文: {report.get('meaningful_chars', 0)} 有效字符，中文 {report.get('cjk_chars', 0)} 字 / "
        f"英文 {report.get('latin_words', 0)} 词，预计阅读 {report.get('reading_minutes', 0)} 分钟"
    )
    print(f"状态: HTTP {report.get('status')}  变更: {report.get('change') or '-'}  渲染: {report.get('render') or 'http'}  耗时: {report.get('elapsed_s', 0)}s")
    if report.get("diff"):
        print(f"差异: {report['diff']}")
    if report.get("note"):
        print(f"提示: {report['note']}")
    if report.get("error"):
        print(f"错误: {report['error']}")
    if report.get("markdown"):
        print(f"Markdown: {report['markdown']}")
    if report.get("article_json"):
        print(f"JSON: {report['article_json']}")
    print(f"报告: {report['report']}")


def cmd_read(args) -> int:
    active_brain = brain_mod.SiteBrain(db_path=getattr(args, "brain_db", None))
    try:
        return _cmd_read_impl(args, active_brain, brain_mod.host_key_from_url(args.url))
    finally:
        active_brain.close()


def _cmd_read_impl(args, active_brain, brain_host: str) -> int:
    outdir = prepare_outdir(getattr(args, "out", None), f"read-{slugify(args.url)}")
    started_at = datetime.now().astimezone().isoformat(timespec="seconds")
    t0 = time.perf_counter()
    usage_before = perf.usage_snapshot()
    render_mode = getattr(args, "render", "auto") or "auto"
    active_policy = expert.policy_for(
        bool(getattr(args, "allow_private", False)), proxy_policy=getattr(args, "proxy_policy", None),
    )
    cache_obj = cache.HttpCache(enabled=not getattr(args, "no_cache", False))

    def finalize_read() -> None:
        wall = time.perf_counter() - t0
        if "brain" not in report:
            payload = spider.brain_audit(active_brain)
            report["brain"] = payload
            report["audit"] = {
                "decision_log": list(payload.get("decisions") or []),
                "decision_count": len(payload.get("decisions") or []),
            }
            profile = active_brain.host_profile(brain_host)
            report["site_state"] = profile.state if profile is not None else None
        report["elapsed_s"] = round(wall, 2)
        report["performance"] = perf.build_performance(
            wall, usage_before, perf.usage_snapshot(),
            pages=1, successes=1 if report.get("ok") else 0,
            cache_stats=cache_obj.stats(),
        )

    report: dict = {
        "tool": "omnicrawl", "version": VERSION, "mode": "read", "url": expert.redact_url_safe(args.url),
        "started_at": started_at, "elapsed_s": 0.0, "ok": False, "useful": False,
        "status": None, "content_type": None, "error": None, "note": "",
        "change": None, "not_modified": False, "render": "http", "render_error": None,
        "js_shell": False, "http_attempts": [], "diff": None,
        "allow_private": bool(active_policy.allow_private),
        "proxy_policy": active_policy.proxy_policy,
        "resource_profile": getattr(args, "resource_profile", "normal"),
        "security_boundary": None,
        "security_note": (
            "正文提取全部在本地完成，不调用第三方阅读服务。正文 HTTP 直取在进程内逐跳执行策略校验，直连时钉住已验证 IP；trusted 代理/fake-IP 路径的本地 DNS 校验不代表代理实际连接目标（egress_verified=false），strict 代理模式拒绝此类路径。"
            "若回退或指定浏览器渲染：stealth 引擎经 BrowserGuard 逐请求校验并拦截（主文档、重定向每一跳、iframe、图片、CSS、JS、XHR/fetch、WebSocket），fast 引擎为 HTTP 客户端直取不经过浏览器拦截；浏览器自行解析 DNS，仍存在 DNS 重绑定时间窗等残余风险"
        ),
        "browser_guard": None,
        "residual_risks": [],
        "robots": None, "report": str(outdir / "report.json"),
    }
    robots_info = None
    if getattr(args, "respect_robots", False):
        policy = expert.robots_for(args.url, timeout=10.0, policy=active_policy, allow_private=active_policy.allow_private)
        robots_info = policy.summary(args.url)
        report["robots"] = robots_info
        print(f"robots.txt: {'允许' if robots_info['allowed'] else '禁止'}抓取（{robots_info['mode']}，HTTP {robots_info['status']}）", flush=True)
        if not robots_info["allowed"]:
            report["error"] = "robots.txt 禁止抓取该 URL（如确认有权抓取可移除 --respect-robots）"
            finalize_read()
            write_report(outdir, report)
            _print_read_summary(report)
            return 2
    print(f"→ 读取正文: {expert.redact_url_safe(args.url)}（HTTP 直取 + 可读性提取，渲染 {render_mode}）", flush=True)
    try:
        extra_headers = config_export.resolve_env_headers(
            getattr(args, "header_env", None),
            bearer_env=getattr(args, "bearer_env", None),
        )
        field_rules = config_export.parse_field_specs(getattr(args, "field", None))
    except ValueError as exc:
        report["error"] = security.redact_text(str(exc))
        finalize_read()
        write_report(outdir, report)
        print(f"错误: {report['error']}", file=sys.stderr)
        return 2
    previous = cache_obj.load(args.url)
    req_headers = cache.conditional_headers(previous)
    if extra_headers:
        for hname, hval in extra_headers.items():
            req_headers.setdefault(hname, hval)
        report["extra_header_names"] = sorted(extra_headers)

    def read_page_assessor(res_obj):
        if res_obj.error is not None or not res_obj.status or not (200 <= int(res_obj.status) < 300):
            return None
        if not spider.is_html_response(res_obj):
            return None
        try:
            raw_html = res_obj.text()
            assess_url = res_obj.final_url or args.url
            raw_meta = expert.extract_html_metadata(raw_html, assess_url)
            raw_info = readable.extract_readable(raw_html, assess_url)
            res_obj._omni_initial_meta = raw_meta
            res_obj._omni_initial_info = raw_info
            prev_chars = int(previous.get("meaningful_chars") or 0) if previous else 0
            return signals.assess_page(
                raw_html, title=raw_meta.get("title"),
                meaningful_chars=int(raw_info.get("meaningful_chars") or 0),
                previous_chars=prev_chars or None,
            )
        except Exception:  # noqa: BLE001 - 页面评估失败不阻断抓取
            return None

    res, attempts = spider.fetch_with_retries(
        args.url, headers=req_headers, timeout=args.timeout, retries=args.retries,
        policy=active_policy, allow_private=active_policy.allow_private,
        brain=active_brain, brain_host=brain_host, page_assessor=read_page_assessor,
    )
    for att in attempts:
        if isinstance(att, dict) and att.get("error"):
            att["error"] = expert.redact_url_safe(str(att["error"]))
    report["http_attempts"] = attempts
    report["status"] = res.status
    report["security_boundary"] = _http_boundary(res)
    content_type = ((res.headers or {}).get("content-type") or "").split(";", 1)[0].strip().lower()
    report["content_type"] = content_type or None

    if res.status == 304:
        if previous is None:
            report["error"] = "收到 304 Not Modified，但本地没有可用缓存快照"
            finalize_read()
            write_report(outdir, report)
            _print_read_summary(report)
            return 1
        entry = cache.touch_entry(previous, status=304, now=time.time())
        new_etag = (res.headers or {}).get("etag")
        new_lm = (res.headers or {}).get("last-modified")
        if new_etag:
            entry["etag"] = str(new_etag).strip()
        if new_lm:
            entry["last_modified"] = str(new_lm).strip()
        cache_saved = False
        if cache_obj.enabled:
            try:
                cache_obj.save(args.url, entry)
                cache_saved = True
            except OSError as exc:
                report["cache_error"] = f"{type(exc).__name__}: {exc}"
                print(f"  缓存写回失败（继续使用内存快照）: {type(exc).__name__}", flush=True)
        report["cache"] = {"enabled": bool(cache_obj.enabled), "saved": cache_saved}
        cached_text = str(previous.get("text") or "")
        meaningful = int(previous.get("meaningful_chars") or 0)
        if not meaningful and cached_text:
            meaningful = len(re.findall(r"[^\W_]", cached_text))
        if previous.get("cjk_chars") is None or previous.get("latin_words") is None:
            cached_stats = readable._reading_stats(cached_text)
        else:
            cached_stats = {
                "cjk_chars": int(previous.get("cjk_chars") or 0),
                "latin_words": int(previous.get("latin_words") or 0),
            }
        report.update({
            "ok": True, "useful": meaningful >= spider.MIN_USEFUL_CHARS,
            "not_modified": True, "change": "unchanged",
            "title": previous.get("title"), "byline": previous.get("byline"),
            "description": previous.get("description"), "excerpt": previous.get("excerpt"),
            "word_count": int(previous.get("word_count") or 0),
            "cjk_chars": cached_stats.get("cjk_chars", 0), "latin_words": cached_stats.get("latin_words", 0),
            "reading_minutes": previous.get("reading_minutes") or 0.0,
            "meaningful_chars": meaningful, "text_chars": int(previous.get("text_chars") or len(cached_text)),
            "link_density": previous.get("link_density") or 0.0,
            "content_sha256": previous.get("content_sha256"), "simhash": previous.get("simhash"),
            "render": previous.get("render") or "http",
            "note": "304 Not Modified：正文与本地缓存一致，复用缓存快照",
        })
        active_brain.record_page(
            brain_host, url=args.url, meaningful_chars=meaningful,
            near_duplicate=False, useful=report["useful"],
            rendered=None if previous.get("render") is None else (previous.get("render") != "http"),
        )
        info = {
            "title": previous.get("title"), "byline": previous.get("byline"),
            "description": previous.get("description"), "excerpt": previous.get("excerpt"),
            "markdown": previous.get("markdown") or "", "text": cached_text,
            "word_count": report["word_count"], "cjk_chars": report["cjk_chars"],
            "latin_words": report["latin_words"], "reading_minutes": report["reading_minutes"],
            "meaningful_chars": meaningful, "text_chars": report["text_chars"],
            "link_density": report["link_density"], "truncated": False,
        }
        md_path, json_path = _write_article(outdir, info, report, final_url=previous.get("final_url") or args.url, entry=entry, status=304)
        report["markdown"] = str(md_path)
        report["article_json"] = str(json_path)
        finalize_read()
        write_report(outdir, report)
        _print_read_summary(report)
        return 0

    if res.error is not None or res.status is None or not (200 <= int(res.status) < 300):
        report["error"] = expert.redact_url_safe(str(res.error or f"HTTP {res.status}"))
        finalize_read()
        write_report(outdir, report)
        _print_read_summary(report)
        return 1
    if not spider.is_html_response(res):
        report["error"] = f"响应不是 HTML（{content_type or '未知类型'}）；如需解析 RSS/Atom/JSON Feed 请用 `omni feed URL`"
        finalize_read()
        write_report(outdir, report)
        _print_read_summary(report)
        return 1

    html = res.text()
    final_url = res.final_url or args.url
    if final_url != args.url:
        try:
            active_policy.check_url(final_url, resolve=True)
        except Exception as exc:  # noqa: BLE001 - reject the final redirect on any validation failure
            report["error"] = f"重定向后的地址被安全策略拒绝: {exc}"
            finalize_read()
            write_report(outdir, report)
            _print_read_summary(report)
            return 1
    if final_url != args.url and getattr(args, "respect_robots", False):
        final_robots_policy = expert.robots_for(
            final_url, timeout=10.0, policy=active_policy, allow_private=active_policy.allow_private,
        )
        final_robots = final_robots_policy.summary(final_url)
        report["robots_final"] = final_robots
        if not final_robots_policy.allows(final_url):
            report["error"] = "重定向后的最终地址被 robots.txt 禁止抓取"
            finalize_read()
            write_report(outdir, report)
            _print_read_summary(report)
            return 1
    report["final_url"] = expert.redact_url_safe(final_url)
    meta = getattr(res, "_omni_initial_meta", None)
    info = getattr(res, "_omni_initial_info", None)
    if not isinstance(meta, dict):
        meta = expert.extract_html_metadata(html, final_url)
    if not isinstance(info, dict):
        info = readable.extract_readable(html, final_url)
    render_label = "http"
    render_attempted = False
    forced = render_mode in ("fast", "stealth")
    if render_mode != "off" and (
        forced
        or (not info.get("ssr_fallback") and readable.looks_like_js_shell(html, info.get("meaningful_chars", 0)))
    ):
        print(f"→ {'按指定引擎渲染' if forced else '检测到 JS 空壳，尝试浏览器渲染'}（{render_mode}）...", flush=True)
        render_attempted = True
        renderer = _make_renderer(
            render_mode, outdir,
            allow_private=bool(active_policy.allow_private), proxy_policy=active_policy.proxy_policy,
            respect_robots=bool(getattr(args, "respect_robots", False)),
            resource_profile=getattr(args, "resource_profile", "normal"),
        )
        render_engines = [render_mode] if render_mode in ("fast", "stealth") else ["stealth", "fast"]
        report["residual_risks"] = _residual_risks(render_engines, proxy_policy=active_policy.proxy_policy)
        try:
            rendered = renderer(final_url) if renderer else None
            if isinstance(rendered, dict) and rendered.get("browser_guard") is not None:
                report["browser_guard"] = rendered.get("browser_guard")
            rendered_html, engine_label = spider._normalize_render(rendered)
        except Exception as exc:  # noqa: BLE001 - renderer failures are recorded and HTTP output is preserved
            rendered_html, engine_label = None, "error"
            report["render_error"] = expert.redact_url_safe(f"{type(exc).__name__}: {exc}")
        if rendered_html:
            rendered_info = readable.extract_readable(rendered_html, final_url)
            if forced or rendered_info.get("meaningful_chars", 0) >= info.get("meaningful_chars", 0):
                html = rendered_html
                meta = expert.extract_html_metadata(html, final_url)
                info = rendered_info
                render_label = engine_label
        elif forced and not report["render_error"]:
            report["render_error"] = "渲染引擎未返回可用 HTML，已保留 HTTP 直取结果"

    text_value = str(info.get("text") or "")
    meaningful = int(info.get("meaningful_chars") or 0)
    blocked_match = BLOCK_RE.search(text_value)
    js_shell = readable.looks_like_js_shell(html, meaningful)
    useful = meaningful >= spider.MIN_USEFUL_CHARS and not blocked_match
    links = [item for item in (meta.get("links") or []) if isinstance(item, dict) and item.get("url")]
    link_entries = [{"url": item["url"], "text": str(item.get("text") or "")[:200]} for item in links[:500]]
    etag = (res.headers or {}).get("etag", "")
    last_modified = (res.headers or {}).get("last-modified", "")
    entry = cache.build_entry(
        args.url, info, status=res.status, etag=etag, last_modified=last_modified,
        previous=previous, now=time.time(), extra={"links": link_entries, "render": render_label},
    )
    cacheable, cache_reason = cache.response_cache_policy(res.headers or {})
    snapshot_ok, snapshot_reason = cache.should_replace_snapshot(previous, info)
    cache_saved = False
    cache_skipped = None
    if not cache_obj.enabled:
        cache_skipped = "缓存已禁用"
    elif not cacheable:
        cache_skipped = cache_reason
    elif not snapshot_ok:
        cache_skipped = snapshot_reason
        report["cache_snapshot_kept"] = snapshot_reason
    if cache_obj.enabled and cacheable and snapshot_ok:
        try:
            cache_obj.save(args.url, entry)
            cache_saved = True
        except OSError as exc:
            report["cache_error"] = f"{type(exc).__name__}: {exc}"
    elif cache_skipped:
        report["cache_skipped"] = cache_skipped
    diff_path = None
    if previous is None:
        change = "new"
    elif previous.get("content_sha256") == entry["content_sha256"]:
        change = "unchanged"
    else:
        change = "changed"
        old_text = str(previous.get("text") or "")
        if old_text and text_value:
            diff_text = spider.unified_diff(old_text, text_value)
            if diff_text:
                diff_path = outdir / "changes.diff"
                diff_path.write_text(diff_text + "\n", encoding="utf-8")
    simhash = fingerprint.simhash64(text_value) if text_value else 0
    note = ""
    if blocked_match:
        note = f"正文命中拦截/挑战页特征: {blocked_match.group(0)[:48]!r}"
    elif not useful and js_shell:
        note = "疑似 JavaScript 空壳，HTTP 直取没有拿到正文；可加 --render stealth 或 --render fast"
    elif not useful:
        note = f"正文过短或未识别到主要内容（有效字符 < {spider.MIN_USEFUL_CHARS}）"
    if report.get("render_error"):
        note = (note + "；" if note else "") + f"渲染提示: {report['render_error']}"
    report.update({
        "ok": True, "useful": useful, "status": res.status, "final_url": expert.redact_url_safe(final_url),
        "change": change, "not_modified": False, "render": render_label,
        "js_shell": js_shell, "blocked": bool(blocked_match),
        "title": info.get("title") or meta.get("title"), "byline": info.get("byline"),
        "description": info.get("description"), "excerpt": info.get("excerpt"),
        "word_count": int(info.get("word_count") or 0),
        "cjk_chars": int(info.get("cjk_chars") or 0), "latin_words": int(info.get("latin_words") or 0),
        "reading_minutes": info.get("reading_minutes") or 0.0,
        "meaningful_chars": meaningful, "text_chars": len(text_value),
        "link_density": info.get("link_density") or 0.0,
        "content_sha256": entry["content_sha256"], "simhash": str(simhash),
        "etag": etag or None, "last_modified": last_modified or None,
        "diff": str(diff_path) if diff_path else None, "note": note,
        "links_found": len(links), "fetched_at": entry.get("fetched_at"),
    })
    if field_rules:
        ssr_payload = None
        if any(rule.startswith("ssr:") for rule in field_rules.values()):
            extracted_ssr = readable.extract_ssr_data(html)
            if extracted_ssr is not None:
                ssr_payload = extracted_ssr["data"]
        report["fields"] = config_export.extract_fields(
            html, field_rules, meta=meta, ssr_data=ssr_payload,
        )
    prev_chars = int(previous.get("meaningful_chars") or 0) if previous else 0
    final_assessment = signals.assess_page(
        html, title=meta.get("title") or info.get("title"), meaningful_chars=meaningful,
        previous_chars=prev_chars or None,
    )
    if blocked_match and final_assessment.health not in (signals.SOFT_BLOCK, signals.LOGIN_WALL):
        final_assessment = replace(
            final_assessment, health=signals.SOFT_BLOCK,
            reasons=[*final_assessment.reasons, f"正文命中拦截/挑战页特征: {blocked_match.group(0)[:48]!r}"],
        )
    active_brain.record_page(
        brain_host, url=args.url, assessment=final_assessment, meaningful_chars=meaningful,
        near_duplicate=False, useful=useful,
        rendered=None if not render_attempted else (render_label != "http"),
    )
    md_path, json_path = _write_article(outdir, info, report, final_url=final_url, entry=entry, status=res.status)
    report["markdown"] = str(md_path)
    report["article_json"] = str(json_path)
    report["cache"] = {"enabled": bool(cache_obj.enabled), "saved": cache_saved}
    finalize_read()
    write_report(outdir, report)
    print(f"  HTTP {res.status}，正文 {meaningful} 有效字符，变更 {change}，渲染 {render_label}", flush=True)
    _print_read_summary(report)
    return 0


def _render_feed_markdown(data: dict) -> str:
    lines = [f"# {data.get('title') or 'Feed'}", ""]
    if data.get("description"):
        lines += [f"> {data['description']}", ""]
    lines += [
        f"- 类型: {data.get('feed_type')}",
        f"- 来源: {data.get('resolved_feed_url') or data.get('feed_url') or ''}",
    ]
    if data.get("site_url"):
        lines.append(f"- 站点: {data['site_url']}")
    if data.get("language"):
        lines.append(f"- 语言: {data['language']}")
    if data.get("updated"):
        lines.append(f"- 更新: {data['updated']}")
    lines.append(f"- 条目: {data.get('entries_count', 0)}（共 {data.get('total_entries', data.get('entries_count', 0))} 条{'，已截断' if data.get('truncated') else ''}）")
    lines += ["", "## 条目", ""]
    for index, entry in enumerate(data.get("entries") or [], 1):
        lines.append(f"### {index}. {entry.get('title') or '(无标题)'}")
        if entry.get("url"):
            lines.append(f"- 链接: {entry['url']}")
        if entry.get("published"):
            lines.append(f"- 发布: {entry['published']}")
        if entry.get("updated"):
            lines.append(f"- 更新: {entry['updated']}")
        authors = entry.get("authors") or []
        if authors:
            lines.append(f"- 作者: {', '.join(str(a) for a in authors)}")
        categories = entry.get("categories") or []
        if categories:
            lines.append(f"- 分类: {', '.join(str(c) for c in categories)}")
        if entry.get("image"):
            lines.append(f"- 图片: {entry['image']}")
        summary = str(entry.get("summary") or entry.get("content") or "").strip()
        if summary:
            lines += ["", summary[:1500] + ("…" if len(summary) > 1500 else "")]
        lines.append("")
    if not data.get("entries"):
        lines.append("_Feed 有效，但没有任何条目。_")
    return "\n".join(lines).rstrip() + "\n"


def cmd_feed(args) -> int:
    outdir = prepare_outdir(getattr(args, "out", None), f"feed-{slugify(args.url)}")
    started_at = datetime.now().astimezone().isoformat(timespec="seconds")
    t0 = time.perf_counter()
    active_policy = expert.policy_for(
        bool(getattr(args, "allow_private", False)), proxy_policy=getattr(args, "proxy_policy", None),
    )
    limit = int(getattr(args, "limit", 50) or 50)
    report: dict = {
        "tool": "omnicrawl", "version": VERSION, "mode": "feed", "url": expert.redact_url_safe(args.url),
        "started_at": started_at, "elapsed_s": 0.0, "ok": False,
        "feed_url": None, "detected_by": None, "feed_type": None, "title": None,
        "site_url": None, "entries_count": 0, "total_entries": 0, "truncated": False,
        "discovered": [], "attempts": [], "errors": [], "note": "", "robots": None,
        "allow_private": bool(active_policy.allow_private),
        "proxy_policy": active_policy.proxy_policy,
        "max_feed_attempts": int(getattr(args, "max_feed_attempts", 12) or 12),
        "feed_deadline_s": float(getattr(args, "feed_deadline", 60.0) or 60.0),
        "allow_cross_origin_feeds": bool(getattr(args, "allow_cross_origin_feeds", False)),
        "feed_json": None, "feed_md": None, "report": str(outdir / "report.json"),
    }
    if getattr(args, "respect_robots", False):
        policy = expert.robots_for(args.url, timeout=10.0, policy=active_policy, allow_private=active_policy.allow_private)
        robots_info = policy.summary(args.url)
        report["robots"] = robots_info
        print(f"robots.txt: {'允许' if robots_info['allowed'] else '禁止'}抓取（{robots_info['mode']}，HTTP {robots_info['status']}）", flush=True)
        if not robots_info["allowed"]:
            report["errors"].append({"url": expert.redact_url_safe(args.url), "status": None, "error": "robots.txt 禁止抓取"})
            report["note"] = "robots.txt 禁止抓取该 URL"
            report["elapsed_s"] = round(time.perf_counter() - t0, 2)
            write_report(outdir, report)
            print(f"已按 robots.txt 停止\n报告: {report['report']}")
            return 2

    def finish(parsed: dict | None, feed_url: str | None, detected_by: str | None) -> int:
        report["elapsed_s"] = round(time.perf_counter() - t0, 2)
        if parsed is not None:
            safe_feed_url = expert.redact_url_safe(feed_url)
            parsed = {**parsed, "requested_url": expert.redact_url_safe(args.url), "resolved_feed_url": safe_feed_url}
            report.update({
                "ok": True, "feed_url": safe_feed_url, "detected_by": detected_by,
                "feed_type": parsed.get("feed_type"), "title": parsed.get("title"),
                "site_url": parsed.get("site_url"), "entries_count": parsed.get("entries_count", 0),
                "total_entries": parsed.get("total_entries", parsed.get("entries_count", 0)),
                "truncated": bool(parsed.get("truncated")),
            })
            if int(report["entries_count"]) == 0:
                report["note"] = "Feed 有效但没有任何条目"
            fj = outdir / "feed.json"
            fj.write_text(json.dumps(parsed, ensure_ascii=False, indent=2), encoding="utf-8")
            fm = outdir / "feed.md"
            fm.write_text(_render_feed_markdown(parsed), encoding="utf-8")
            report["feed_json"] = str(fj)
            report["feed_md"] = str(fm)
        else:
            if not report["note"]:
                report["note"] = "未能从该 URL 或页面声明的 Feed 地址中解析出 RSS/Atom/JSON Feed"
        write_report(outdir, report)
        print()
        if report["ok"]:
            print(f"结果: 成功（{report['feed_type']}，通过 {detected_by} 找到）")
            print(f"标题: {report['title'] or '(无标题)'}")
            print(f"来源: {report['feed_url']}")
            print(f"条目: {report['entries_count']}（共 {report['total_entries']} 条{'，已截断' if report['truncated'] else ''}）")
            if report["note"]:
                print(f"提示: {report['note']}")
            print(f"Feed JSON: {report['feed_json']}")
            print(f"Feed 摘要: {report['feed_md']}")
        else:
            print("结果: 失败")
            for item in report["errors"][:5]:
                print(f"  - {expert.redact_url_safe(item.get('url') or args.url)}: {item.get('error') or item.get('status')}")
            if report["note"]:
                print(f"提示: {report['note']}")
        print(f"耗时: {report['elapsed_s']}s")
        print(f"报告: {report['report']}")
        return 0 if report["ok"] else 1

    print(f"→ 解析 Feed: {expert.redact_url_safe(args.url)}（上限 {limit} 条）", flush=True)
    res = expert.http_get(
        args.url, timeout=args.timeout, max_bytes=feeds.MAX_FEED_BYTES, ua=expert.UA, retries=args.retries,
        policy=active_policy, allow_private=active_policy.allow_private,
    )
    report["attempts"].append({"url": expert.redact_url_safe(args.url), "status": res.status, "error": expert.redact_url_safe(res.error)})
    report["security_boundary"] = _http_boundary(res)
    if res.error is not None and res.status is None:
        report["errors"].append({"url": expert.redact_url_safe(args.url), "status": res.status, "error": expert.redact_url_safe(res.error)})
        return finish(None, None, None)
    final_url = res.final_url or args.url
    if res.status is not None and final_url != args.url:
        try:
            active_policy.check_url(final_url, resolve=True)
        except Exception as exc:  # noqa: BLE001 - reject the feed redirect on any validation failure
            report["errors"].append({"url": expert.redact_url_safe(final_url), "status": res.status, "error": f"重定向目标被拒绝: {exc}"})
            return finish(None, None, None)
    if res.status is None or res.error is not None or not (200 <= int(res.status) < 300):
        report["errors"].append({"url": expert.redact_url_safe(args.url), "status": res.status, "error": expert.redact_url_safe(res.error or f"HTTP {res.status}")})
        return finish(None, None, None)
    ctype = (res.headers or {}).get("content-type", "")
    body = res.body or b""
    if feeds.looks_like_feed(body, ctype):
        try:
            data = feeds.parse_feed(body, base_url=final_url, limit=limit)
        except feeds.FeedError as exc:
            report["errors"].append({"url": expert.redact_url_safe(args.url), "status": res.status, "error": expert.redact_url_safe(str(exc))})
        else:
            report["attempts"][-1]["kind"] = "parsed"
            print(f"  直接解析成功: {data.get('feed_type')}，《{data.get('title') or '无标题'}》，共 {data.get('total_entries', 0)} 条", flush=True)
            return finish(data, final_url, "direct")

    is_html = spider.is_html_response(res) or "html" in ctype.lower() or b"<html" in body[:2048].lower()
    candidates: list[tuple[str, str]] = []
    discovered: list[dict] = []
    probed = False
    if is_html:
        html = res.text()
        try:
            discovered = feeds.discover_feed_links(html, final_url, allow_cross_origin=bool(getattr(args, "allow_cross_origin_feeds", False)))
        except Exception as exc:  # noqa: BLE001 - record malformed HTML discovery failure and continue probing
            report["errors"].append({"url": expert.redact_url_safe(args.url), "status": res.status, "error": f"解析 HTML 中的 Feed 声明失败: {type(exc).__name__}"})
        report["discovered"] = [{**item, "url": expert.redact_url_safe(str(item.get("url") or ""))} for item in discovered if isinstance(item, dict)]
        candidates = [(item["url"], "discovered") for item in discovered if isinstance(item, dict) and item.get("url")]
        if not candidates and not getattr(args, "no_probe", False):
            probed = True
            candidates = [(url, "probe") for url in feeds.probe_feed_urls(final_url)]
    if not candidates:
        if not any(item.get("url") == expert.redact_url_safe(args.url) for item in report["errors"]):
            report["errors"].append({"url": expert.redact_url_safe(args.url), "status": res.status, "error": "不是 Feed，也没有发现可用的 Feed 候选地址"})
        return finish(None, None, None)

    max_attempts = max(1, int(getattr(args, "max_feed_attempts", 12) or 12))
    deadline_s = float(getattr(args, "feed_deadline", 60.0) or 60.0)
    feed_deadline = time.monotonic() + deadline_s
    initial_origin = expert.origin_of(final_url)
    print(f"  发现 {len(candidates)} 个 Feed 候选（{'页面声明 ' + str(len(discovered)) + ' 个' if discovered else '常见路径探测'}），逐个尝试（最多 {max_attempts} 个 / {deadline_s:g}s）...", flush=True)
    attempted = 0
    for cand_url, source in candidates[:max_attempts]:
        if attempted >= max_attempts or time.monotonic() >= feed_deadline:
            report["note"] = (report["note"] + "；" if report["note"] else "") + f"Feed 发现达到尝试/时间上限（已试 {attempted} 个），结果可能不完整"
            break
        if active_policy.validate_url(cand_url):
            continue
        if not bool(getattr(args, "allow_cross_origin_feeds", False)) and expert.origin_of(cand_url) != initial_origin:
            continue
        attempted += 1
        try:
            cand_res = expert.http_get(
                cand_url, timeout=min(args.timeout, 10.0, max(0.5, feed_deadline - time.monotonic())),
                max_bytes=feeds.MAX_FEED_BYTES, ua=expert.UA, retries=0,
                policy=active_policy, allow_private=active_policy.allow_private,
            )
        except Exception as exc:  # noqa: BLE001 - record per-candidate failure and keep probing
            safe_exc = expert.redact_url_safe(f"{type(exc).__name__}: {exc}")
            report["attempts"].append({"url": expert.redact_url_safe(cand_url), "source": source, "status": None, "error": safe_exc})
            report["errors"].append({"url": expert.redact_url_safe(cand_url), "status": None, "error": safe_exc})
            continue
        record = {"url": expert.redact_url_safe(cand_url), "source": source, "status": cand_res.status, "error": expert.redact_url_safe(cand_res.error), "content_type": (cand_res.headers or {}).get("content-type")}
        report["attempts"].append(record)
        if cand_res.status is None or cand_res.error is not None or not (200 <= int(cand_res.status) < 300):
            report["errors"].append({"url": expert.redact_url_safe(cand_url), "status": cand_res.status, "error": expert.redact_url_safe(cand_res.error or f"HTTP {cand_res.status}")})
            continue
        cand_final = cand_res.final_url or cand_url
        try:
            active_policy.check_url(cand_final, resolve=True)
        except Exception as exc:  # noqa: BLE001 - reject a candidate redirect on any validation failure
            record["error"] = f"重定向目标被拒绝: {exc}"
            report["errors"].append({"url": expert.redact_url_safe(cand_url), "status": cand_res.status, "error": record["error"]})
            continue
        if not bool(getattr(args, "allow_cross_origin_feeds", False)) and expert.origin_of(cand_final) != initial_origin:
            record["error"] = "Feed 重定向到其他源站，已拒绝（可用 --allow-cross-origin-feeds 显式放行）"
            report["errors"].append({"url": expert.redact_url_safe(cand_url), "status": cand_res.status, "error": record["error"]})
            continue
        try:
            data = feeds.parse_feed(cand_res.body or b"", base_url=cand_final, limit=limit)
        except feeds.FeedError as exc:
            record["parse_error"] = expert.redact_url_safe(str(exc))
            report["errors"].append({"url": expert.redact_url_safe(cand_url), "status": cand_res.status, "error": expert.redact_url_safe(str(exc))})
            continue
        record["kind"] = "parsed"
        print(f"  命中: {expert.redact_url_safe(cand_url)} → {data.get('feed_type')}，《{data.get('title') or '无标题'}》，共 {data.get('total_entries', 0)} 条", flush=True)
        detected = "discovered" if source == "discovered" else "probe"
        return finish(data, cand_final, detected)
    if probed:
        report["note"] = report["note"] or "页面未声明 Feed，常见路径探测也未发现有效 Feed"
    return finish(None, None, None)

def cmd_crawl(args) -> int:
    try:
        pace = spider.resolve_pace(
            getattr(args, "pace", spider.DEFAULT_PACE),
            workers=getattr(args, "workers", None),
            max_per_host=getattr(args, "max_per_host", None),
            delay=getattr(args, "delay", None),
            rps=getattr(args, "rps", None),
            jitter=False if getattr(args, "no_jitter", False) else None,
            adaptive=False if getattr(args, "no_adaptive", False) else None,
            circuit_breaker=False if getattr(args, "no_circuit_breaker", False) else None,
        )
    except ValueError as exc:
        print(f"错误: {exc}", file=sys.stderr)
        return 2
    try:
        extra_headers = config_export.resolve_env_headers(
            getattr(args, "header_env", None),
            bearer_env=getattr(args, "bearer_env", None),
        )
        field_rules = config_export.parse_field_specs(getattr(args, "field", None))
    except ValueError as exc:
        print(f"错误: {exc}", file=sys.stderr)
        return 2
    checkpoint_arg = getattr(args, "checkpoint", None)
    resume = bool(getattr(args, "resume", False))
    if resume and not checkpoint_arg and not getattr(args, "out", None):
        print("错误: 使用 --resume 时必须同时指定 --checkpoint PATH 或 -o/--out 目录。", file=sys.stderr)
        return 2
    outdir = prepare_outdir(getattr(args, "out", None), f"crawl-{slugify(args.urls[0])}")
    checkpoint_path: Path | None = None
    if checkpoint_arg:
        checkpoint_path = Path(checkpoint_arg).expanduser()
    elif resume:
        checkpoint_path = outdir / ".omnicrawl" / "checkpoint.sqlite3"
    active_policy = expert.policy_for(
        bool(getattr(args, "allow_private", False)), proxy_policy=getattr(args, "proxy_policy", None),
    )
    cache_obj = cache.HttpCache(enabled=not getattr(args, "no_cache", False))
    renderer = _make_renderer(
        args.render, outdir, allow_private=bool(active_policy.allow_private), proxy_policy=active_policy.proxy_policy,
        respect_robots=not args.ignore_robots, resource_profile=getattr(args, "resource_profile", "normal"),
    ) if args.render != "off" else None
    rate_text = "无固定上限" if pace["rps"] is None else f"{pace['rps']:g} 次/秒"
    print(
        f"→ 递归采集 {len(args.urls)} 个种子：最多 {args.max_pages} 页 / 深度 {args.max_depth} / "
        f"档位 {pace['pace']} / 并发 {pace['workers']}（每站 {pace['max_per_host']}） / "
        f"间隔 {pace['delay_s']:g}s（{rate_text}，抖动 {'开' if pace['jitter'] else '关'}，"
        f"自适应降速 {'开' if pace['adaptive'] else '关'}，熔断停发 {'开' if pace['circuit_breaker'] else '关'}） / "
        f"robots {'遵守' if not args.ignore_robots else '忽略'} / 缓存 {'开' if cache_obj.enabled else '关'}",
        flush=True,
    )
    if pace["risk_notice"]:
        print(pace["risk_notice"], flush=True)
    stop_event = threading.Event()
    prev_sigint = signal.getsignal(signal.SIGINT)
    prev_sigterm = signal.getsignal(signal.SIGTERM)
    installed_signals = False

    def _handle_stop(signum, _frame):
        if not stop_event.is_set():
            stop_event.set()
            print(f"\n→ 收到停止信号（{signum}），正在等待在途请求完成并落盘...", flush=True)
            signal.signal(signum, signal.SIG_DFL)

    try:
        if threading.current_thread() is threading.main_thread():
            signal.signal(signal.SIGINT, _handle_stop)
            signal.signal(signal.SIGTERM, _handle_stop)
            installed_signals = True
        report = spider.crawl(
            args.urls, outdir=outdir, max_pages=args.max_pages, max_depth=args.max_depth,
            allow_external=args.allow_external, include=args.include, exclude=args.exclude,
            delay=None if getattr(args, "rps", None) is not None else pace["delay_s"],
            rps=getattr(args, "rps", None), timeout=args.timeout, retries=args.retries,
            respect_robots=not args.ignore_robots, adaptive=pace["adaptive"],
            cache=cache_obj, renderer=renderer, render_mode=args.render,
            from_sitemap=args.sitemap, logger=print,
            allow_private=bool(active_policy.allow_private),
            policy=active_policy,
            max_queue=int(getattr(args, "max_queue", 50000)),
            max_seen=int(getattr(args, "max_seen", 200000)),
            max_duration_s=float(getattr(args, "max_duration", 1800.0)),
            brain_db=getattr(args, "brain_db", None),
            workers=pace["workers"],
            max_per_host=pace["max_per_host"],
            keepalive=not getattr(args, "no_keepalive", False),
            pace=pace["pace"],
            jitter=pace["jitter"],
            circuit_breaker=pace["circuit_breaker"],
            checkpoint_path=checkpoint_path,
            resume=resume,
            stop_event=stop_event,
            extra_headers=extra_headers,
            field_rules=field_rules,
            export_csv=bool(getattr(args, "export_csv", False)),
        )
    except ValueError as exc:
        print(f"错误: {exc}", file=sys.stderr)
        return 2
    finally:
        if installed_signals:
            signal.signal(signal.SIGINT, prev_sigint)
            signal.signal(signal.SIGTERM, prev_sigterm)
    report.update({
        "tool": "omnicrawl", "version": VERSION, "url": expert.redact_url_safe(args.urls[0]),
        "report": str(outdir / "report.json"),
        "allow_private": bool(active_policy.allow_private),
        "proxy_policy": active_policy.proxy_policy,
        "resource_profile": getattr(args, "resource_profile", "normal"),
        "security_note": (
            "正文抓取在进程内逐跳校验并拦截；直连时钉住已验证 IP，经环境代理或 fake-IP 时 egress_verified=false（本地 DNS 校验不代表代理实际连接目标），strict 代理模式拒绝此类路径。"
            "浏览器渲染回退：stealth 经 BrowserGuard 逐请求校验拦截并在遵守 robots 时复核渲染最终地址，fast 不经过浏览器拦截；浏览器自行解析 DNS，仍有 DNS 重绑定时间窗等残余风险"
        ),
        "residual_risks": _residual_risks(
            ["fast"] + (["stealth"] if getattr(args, "render", "off") != "off" else []),
            proxy_policy=active_policy.proxy_policy,
        ),
    })
    write_report(outdir, report)
    md_path = outdir / "report.md"
    md_path.write_text(spider.render_crawl_markdown(report), encoding="utf-8")
    stats = report["stats"]
    print()
    print(
        f"结果: {'成功' if report['ok'] else '失败'}"
        + ("（部分页面失败）" if report.get("partial") else "")
        + (f" — {report['reason']}" if report.get("reason") else "")
    )
    print(
        f"页面: 抓取 {stats['pages_fetched']} / 上限 {args.max_pages}，可用 {stats['useful_pages']}，失败 {stats['failed_pages']}"
    )
    print(
        f"变更: 新增 {stats['new']} / 变化 {stats['changed']} / 未变 {stats['unchanged']}"
        f"（304 未修改 {stats['not_modified_304']}）；近重复 {stats['near_duplicates']}；robots 跳过 {stats['robots_skipped']}"
        f"；模板剪枝 {stats.get('pruned_skipped', 0)}；停抓丢弃 {stats.get('stopped_skipped', 0)}"
    )
    cstats = report.get("concurrency") or {}
    print(
        f"并发: 全局峰值 {cstats.get('global_max_observed', 0)} / 上限 {cstats.get('workers', 0)}，"
        f"每站上限 {cstats.get('max_per_host', 1)}；连接复用 { (report.get('transport') or {}).get('tcp_reuse_rate', 0) * 100:.1f}%"
    )
    tstats = (report.get("throttle") or {}).get("stats") or {}
    print(
        f"限速: 等待 {tstats.get('waits', 0)} 次 / {tstats.get('slept_s', 0):.2f}s；"
        f"429/503 减速 {tstats.get('throttles', 0)} 次；Retry-After 等待 {tstats.get('retry_after_waits', 0)} 次"
    )
    print(f"耗时: {report['elapsed_s']}s")
    print(f"报告: {report['report']}")
    print(f"汇总: {md_path}")
    if report.get("files", {}).get("pages_dir"):
        print(f"页面 Markdown: {report['files']['pages_dir']}")
    if any(page.get("change") == "changed" for page in report.get("pages") or []):
        print(f"差异目录: {report['files'].get('changes_dir')}")
    if report.get("checkpoint"):
        print(f"检查点: {report['checkpoint']}")
    if report.get("files", {}).get("pages_csv"):
        print(f"CSV: {report['files']['pages_csv']}")
    if report.get("interrupted"):
        return 130
    return 0 if report["ok"] else 1


def cmd_brain(args) -> int:
    with brain_mod.SiteBrain(db_path=getattr(args, "brain_db", None)) as active_brain:
        action = getattr(args, "brain_command", "status")
        if action == "reset":
            target = getattr(args, "host", None)
            removed = active_brain.reset(target)
            payload = {
                "ok": True, "action": "reset", "host": target or "*", "removed": removed,
                "db_path": str(active_brain.store.path),
            }
            if getattr(args, "json_output", False):
                print(json.dumps(payload, ensure_ascii=False, indent=2))
            else:
                scope = f"主机 {target}" if target else "全部站点"
                print(f"已重置{scope}的站点记忆（移除 {removed} 个主机档案）")
                print(f"数据库: {payload['db_path']}")
            return 0
        payload = active_brain.status(host=getattr(args, "host", None), include_paths=True)
    if getattr(args, "json_output", False):
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0
    conc = payload.get("concurrency") or {}
    print(f"OmniCrawl 站点大脑 · 数据库 {payload.get('db_path')}")
    print(
        f"并发上限 {conc.get('current_concurrency')}/{conc.get('max_concurrency')}；"
        f"内存样本 {conc.get('last_rss_bytes')} bytes；内存压力 {'是' if conc.get('memory_pressure') else '否'}"
    )
    hosts = payload.get("hosts") or []
    if not hosts:
        print("暂无站点档案。")
    for row in hosts:
        latency = row.get("latency") or {}
        cooldown = float(row.get("cooldown_until_ts") or 0.0)
        print(
            f"- {row.get('host')}: {row.get('state')} | 安全间隔 {row.get('safe_delay_s')}s | "
            f"梯度 {latency.get('gradient')} | 连续 open {row.get('consecutive_opens')} | 冷却至 {cooldown:.3f}"
        )
    print(f"最近决策 ({len(payload.get('decisions') or [])} 条):")
    for entry in (payload.get("decisions") or [])[-20:]:
        print(f"  [{entry.get('kind')}] {entry.get('host') or '*'}: {entry.get('reason')}")
    return 0


def cmd_doctor(args) -> int:
    checks: list[dict] = []

    def add(name: str, status: str, detail: str) -> None:
        checks.append({"name": name, "status": status, "detail": detail})

    if sys.version_info >= (3, 11):  # noqa: UP036 - explicit runtime check in doctor
        add("python", "ok", f"{sys.version.split()[0]} ({sys.executable})")
    else:
        add("python", "fail", f"需要 Python >= 3.11，当前 {sys.version.split()[0]}")
    omni_bin = shutil.which("omni")
    if omni_bin:
        add("omni 入口", "ok", omni_bin)
    else:
        add("omni 入口", "warn", f"未在 PATH 中找到 omni（可用 {sys.executable} {APP_DIR / 'omnicrawl.py'} 运行，或 pip install -e .）")
    add("安全策略", "ok", "默认禁止本机/内网/链路本地/云元数据地址并校验每次 DNS 与重定向；--allow-private 仅显式放行私网，仍拦截元数据/链路本地/组播/未指定地址；浏览器引擎经 BrowserGuard 逐请求拦截（--proxy-policy trusted/strict）")
    for key, label in (("scrapling", "Scrapling（可选）"), ("crawl4ai", "Crawl4AI（可选）")):
        python = VENV_PYTHON[key]
        if not python.exists():
            add(label, "warn", f"未配置可选引擎环境: {python}")
            continue
        version = package_version(python, key)
        add(label, "ok" if version != "不可用" else "warn", version if version != "不可用" else "未安装（纯标准库核心可正常运行）")
    for path, label in ((SCRAPLING, "scrapling CLI（可选）"), (SCRAPLING_BATCH, "scrapling-batch（可选）"), (CRAWL4AI, "crawl4ai CLI（可选）")):
        if path.exists() and os.access(path, os.X_OK):
            add(label, "ok", str(path))
        else:
            add(label, "warn", f"未安装可选外部命令: {path}")
    ext = BATCH_EXTENSION
    if ext.exists():
        try:
            ext_text = ext.read_text(encoding="utf-8", errors="replace")
            if all(flag in ext_text for flag in ("--host-concurrency", "--delay", "--guard-report")):
                add("批量限速扩展（可选）", "ok", str(ext))
            else:
                add("批量限速扩展（可选）", "warn", f"{ext} 是旧版，缺少 --delay / --host-concurrency / --guard-report（无浏览器拦截）")
        except OSError as exc:
            add("批量限速扩展（可选）", "warn", f"无法读取: {exc}")
    else:
        add("批量限速扩展（可选）", "warn", f"未安装（可选）: {ext}")
    try:
        free = shutil.disk_usage(APP_DIR).free
        gib = free / 1024 ** 3
        status = "ok" if gib >= 2 else ("warn" if gib >= 0.5 else "fail")
        add("磁盘空间", status, f"可用 {gib:.1f} GiB")
    except OSError as exc:
        add("磁盘空间", "fail", f"无法读取: {exc}")
    try:
        DEFAULT_OUT_ROOT.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryFile(dir=DEFAULT_OUT_ROOT):
            pass
        add("输出目录可写", "ok", str(DEFAULT_OUT_ROOT))
    except OSError as exc:
        add("输出目录可写", "fail", f"{DEFAULT_OUT_ROOT}: {exc}")
    routing_path = Path(expert.ROUTING_FILE)
    if routing_path.exists():
        try:
            mode = stat.S_IMODE(routing_path.stat().st_mode)
            add("路由记忆", "warn" if mode & 0o077 else "ok", f"{routing_path}（权限 {oct(mode)}）")
        except OSError as exc:
            add("路由记忆", "warn", f"无法读取: {exc}")
    else:
        add("路由记忆", "ok", "尚未建立（首次 fetch 后自动生成）")
    try:
        cache_root = Path(cache.DEFAULT_CACHE_DIR)
        if cache_root.exists():
            mode = stat.S_IMODE(cache_root.stat().st_mode)
            stats = cache.HttpCache(root=cache_root).stats()
            detail = f"{cache_root}（{stats.get('entries', 0)} 条快照，{stats.get('bytes', 0)} 字节，权限 {oct(mode)}）"
            add("抓取缓存", "warn" if mode & 0o077 else "ok", detail + ("；目录权限过宽，建议 chmod 700" if mode & 0o077 else ""))
        else:
            add("抓取缓存", "ok", f"尚未建立（首次 read/crawl 后自动创建：{cache_root}）")
    except OSError as exc:
        add("抓取缓存", "warn", f"无法读取缓存目录: {exc}")
    proxy_names = [name for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "all_proxy", "no_proxy") if os.environ.get(name)]
    add("网络环境变量", "ok", "检测到: " + ", ".join(proxy_names) + "（只列名称，不显示值）" if proxy_names else "未设置代理环境变量")
    if args.no_network:
        add("外网连通性", "warn", "已跳过（--no-network）")
    else:
        res = expert.http_get("https://example.com/", timeout=8.0, retries=0)
        if res.status == 200 and res.error is None and res.body:
            add("外网连通性", "ok", f"https://example.com/ HTTP 200，{len(res.body)} 字节，{res.elapsed_s}s")
        else:
            add("外网连通性", "warn", f"https://example.com/ 访问失败: {res.error or res.status}（检查代理或网络）")
    fails = sum(1 for item in checks if item["status"] == "fail")
    warns = sum(1 for item in checks if item["status"] == "warn")
    if args.json:
        print(json.dumps({"tool": "omnicrawl", "version": VERSION, "ok": fails == 0, "fails": fails, "warns": warns, "checks": checks}, ensure_ascii=False, indent=2))
    else:
        print(f"OmniCrawl {VERSION} 体检")
        marks = {"ok": "✓", "warn": "!", "fail": "✗"}
        for item in checks:
            print(f"  {marks[item['status']]} {item['name']}: {item['detail']}")
        print(f"\n结果: {fails} 项故障，{warns} 项提醒")
    return 0 if fails == 0 else 1


def _find_latest_report(path_arg: str | None) -> Path | None:
    if path_arg:
        target = Path(path_arg).expanduser()
        if target.is_file():
            return target
        if target.is_dir():
            direct = target / "report.json"
            if direct.is_file():
                return direct
            candidates = list(target.rglob("report.json"))
            return max(candidates, key=lambda p: p.stat().st_mtime_ns) if candidates else None
        return None
    if not DEFAULT_OUT_ROOT.exists():
        return None
    candidates = [p for p in DEFAULT_OUT_ROOT.rglob("report.json") if p.is_file()]
    return max(candidates, key=lambda p: p.stat().st_mtime_ns) if candidates else None


def cmd_diagnose(args) -> int:
    path = _find_latest_report(getattr(args, "path", None))
    if path is None:
        print("未找到 report.json：请先运行抓取，或传入报告文件/输出目录路径。", file=sys.stderr)
        return 2
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"无法读取报告 {path}: {exc}", file=sys.stderr)
        return 2
    if not isinstance(report, dict):
        print(f"报告格式不对（顶层不是对象）: {path}", file=sys.stderr)
        return 2
    diagnosis = expert.diagnose_report(report)
    if args.json:
        print(json.dumps({"report": str(path), "diagnosis": diagnosis}, ensure_ascii=False, indent=2))
    else:
        print(f"报告: {path}")
        if report.get("url"):
            print(f"URL: {report['url']}")
        print(expert.format_diagnosis(diagnosis))
    return 0


def cmd_guide(args) -> int:
    path = Path(expert.GUIDE_PATH)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        print(f"未找到内嵌指南: {path}", file=sys.stderr)
        return 2
    topic = getattr(args, "topic", None)
    if not topic:
        print(text, end="" if text.endswith("\n") else "\n")
        return 0
    needle = topic.strip().lower()
    sections = expert.guide_sections(text)
    matched = [sec for sec in sections if needle in sec["title"].lower() or needle in sec["body"].lower()]
    if not matched:
        print(f"没有匹配「{topic}」的章节。可用主题：", file=sys.stderr)
        for sec in sections:
            print(f"  - {sec['title']}", file=sys.stderr)
        return 1
    for index, sec in enumerate(matched):
        if index:
            print("\n---\n")
        print(f"## {sec['title']}\n\n{sec['body']}")
    return 0


def package_version(python: Path, package: str) -> str:
    try:
        proc = subprocess.run(
            [str(python), "-c", f"import importlib.metadata as m; print(m.version({package!r}))"],
            capture_output=True, text=True, timeout=10, check=True,
        )
        lines = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
        return lines[-1] if lines else "未知版本"
    except (OSError, subprocess.SubprocessError):
        return "不可用"


def cmd_engines(_args) -> int:
    omni_bin = shutil.which("omni") or f"{sys.executable} {APP_DIR / 'omnicrawl.py'}"
    print(f"OmniCrawl {VERSION}  统一入口: {omni_bin}")
    rows = [
        ("Scrapling", "scrapling", "快抓 / 隐身浏览器 / 共享会话批量并发"),
        ("Crawl4AI", "crawl4ai", "干净 Markdown / 整站深爬"),
    ]
    for display, key, role in rows:
        version = package_version(VENV_PYTHON[key], key)
        print(f"  {display:<10} {version:<8} {role}")
    print(f"  {'可读层':<10} {'内置':<8} 主内容提取 read / RSS·Atom·JSON Feed 解析 feed")
    print(f"  {'增量层':<10} {'内置':<8} 递归采集 crawl / 条件缓存与变更 diff / 自适应限速 / SimHash 近重复去重")
    print(f"  {'专家层':<10} {'内置':<8} 重试退避 / robots / Sitemap / 元数据 / 路由记忆 / 诊断（omni guide）")
    print("参考快照：只保留通用层，不包含平台专用采集器或账号配置。")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="omni",
        description="OmniCrawl 通用核心参考快照：采集引擎编排、可读提取、增量抓取、安全策略与诊断。",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "示例:\n"
            "  omni fetch https://quotes.toscrape.com/\n"
            "  omni fetch https://quotes.toscrape.com/js/ --wait-selector '.quote'\n"
            "  omni fetch URL --engine markdown -o output/demo\n"
            "  omni fetch URL --retries 2 --respect-robots\n"
            "  omni md URL\n"
            "  omni inspect URL\n"
            "  omni batch URL1 URL2 URL3 -c 3 --delay 1.5 --host-concurrency 1 --wait-selector '.quote'\n"
            "  omni site URL --max-pages 5 --strategy bfs\n"
            "  omni sitemap https://example.com/ --max-urls 2000\n"
            "  omni read https://example.com/article\n"
            "  omni read URL --render stealth --no-cache\n"
            "  omni feed https://example.com/\n"
            "  omni feed https://example.com/feed.xml --limit 20\n"
            "  omni crawl https://example.com/ --max-pages 20 --max-depth 2 --delay 0.5 --include '/blog/'\n"
            "  omni crawl https://example.com/ --sitemap --render auto --exclude '/tag/'\n"
            "  omni doctor\n"
            "  omni diagnose\n"
            "  omni guide 安全\n"
            "  omni engines\n"
        ),
    )
    parser.add_argument("--version", action="version", version=f"omnicrawl {VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)

    fetch = sub.add_parser("fetch", help="抓单个 URL；auto 依次尝试 fast → stealth → Crawl4AI Markdown")
    fetch.add_argument("url")
    fetch.add_argument("-o", "--out", help="输出目录（默认在 omnicrawl/output 下自动建）")
    fetch.add_argument("--engine", choices=["auto", "fast", "stealth", "markdown"], default="auto")
    fetch.add_argument("-s", "--selector", help="CSS 选择器（Scrapling 引擎生效）")
    fetch.add_argument("--wait-selector", help="等待该 CSS 选择器出现（stealth 生效；auto 下会跳过 fast）")
    fetch.add_argument("--retries", type=int, default=1, help="超时/限流/5xx 等瞬时失败的额外重试次数（默认 1；0 关闭）")
    fetch.add_argument("--respect-robots", action="store_true", help="先读取 robots.txt，不允许则停止")
    fetch.add_argument("--resource-profile", choices=browser_guard.RESOURCE_PROFILES, default="normal", help="浏览器资源档位：normal 跳过图片/字体/媒体/广告（默认）；full 完整加载")
    fetch.add_argument("--no-memory", dest="use_memory", action="store_false", default=True, help="不读取也不写入按站点的引擎路由记忆")
    fetch.add_argument("--allow-private", action="store_true", help="显式允许访问本机/内网地址（仅本地测试或你信任的内网，报告中会标明）")
    fetch.set_defaults(func=cmd_fetch)

    md = sub.add_parser("md", help="用 Crawl4AI 输出干净的 fit Markdown")
    md.add_argument("url")
    md.add_argument("-o", "--out", help="输出目录")
    md.add_argument("--retries", type=int, default=1, help="瞬时失败的额外重试次数（默认 1；0 关闭）")
    md.add_argument("--respect-robots", action="store_true", help="先读取 robots.txt，不允许则停止")
    md.add_argument("--resource-profile", choices=browser_guard.RESOURCE_PROFILES, default="normal", help="浏览器资源档位：normal 跳过图片/字体/媒体/广告（默认）；full 完整加载")
    md.add_argument("--allow-private", action="store_true", help="显式允许访问本机/内网地址（报告中会标明）")
    md.set_defaults(func=cmd_md)

    batch = sub.add_parser("batch", help="Scrapling 共享隐身会话并发批量抓取（带礼貌限速与元数据提取）")
    batch.add_argument("urls", nargs="+")
    batch.add_argument("-o", "--out", help="输出目录")
    batch.add_argument("-c", "--concurrency", type=int, default=4)
    batch.add_argument("--wait-selector", help="等待该 CSS 选择器出现")
    batch.add_argument("--delay", type=float, default=0.0, help="每次请求启动之间的最小间隔秒数（默认 0）")
    batch.add_argument("--host-concurrency", type=int, default=0, help="同一主机最大并发（默认等于 -c）")
    batch.add_argument("--task-timeout", type=float, default=0.0, help="单个页面抓取超时秒数（默认 0 关闭；超时任务会被取消回收）")
    batch.add_argument("--resource-profile", choices=browser_guard.RESOURCE_PROFILES, default="normal", help="浏览器资源档位：normal 跳过图片/字体/媒体/广告（默认）；full 完整加载")
    batch.add_argument("--allow-private", action="store_true", help="显式允许访问本机/内网地址（报告中会标明）")
    batch.set_defaults(func=cmd_batch)

    site = sub.add_parser("site", help="用 Crawl4AI 从入口页深爬整站（默认遵守 robots.txt）")
    site.add_argument("url")
    site.add_argument("--max-pages", type=int, default=5)
    site.add_argument("--strategy", choices=["bfs", "dfs", "best-first"], default="bfs")
    site.add_argument("-o", "--out", help="输出目录")
    site.add_argument("--ignore-robots", action="store_true", help="跳过 robots.txt 检查（仅在你确认有权抓取时使用）")
    site.add_argument("--resource-profile", choices=browser_guard.RESOURCE_PROFILES, default="normal", help="浏览器资源档位：normal 跳过图片/字体/媒体/广告（默认）；full 完整加载")
    site.add_argument("--allow-private", action="store_true", help="显式允许访问本机/内网地址（报告中会标明）")
    site.set_defaults(func=cmd_site)

    inspect = sub.add_parser("inspect", help="抓原始 HTML 并提取结构化元数据（title/OG/JSON-LD/链接/图片/表格）")
    inspect.add_argument("url")
    inspect.add_argument("-o", "--out", help="输出目录")
    inspect.add_argument("--engine", choices=["auto", "fast", "stealth"], default="auto")
    inspect.add_argument("--wait-selector", help="等待该 CSS 选择器出现（stealth 生效；auto 下会跳过 fast）")
    inspect.add_argument("--respect-robots", action="store_true", help="先读取 robots.txt，不允许则停止")
    inspect.add_argument("--resource-profile", choices=browser_guard.RESOURCE_PROFILES, default="normal", help="浏览器资源档位：normal 跳过图片/字体/媒体/广告（默认）；full 完整加载")
    inspect.add_argument("--allow-private", action="store_true", help="显式允许访问本机/内网地址（报告中会标明）")
    inspect.set_defaults(func=cmd_inspect)

    sitemap = sub.add_parser("sitemap", help="读取 robots.txt 里的 Sitemap 并递归发现 URL（支持 sitemapindex 与 .gz）")
    sitemap.add_argument("url", help="站点任意入口 URL，用其源站查找 sitemap")
    sitemap.add_argument("-o", "--out", help="输出目录")
    sitemap.add_argument("--max-urls", type=int, default=5000)
    sitemap.add_argument("--max-sitemaps", type=int, default=20)
    sitemap.add_argument("--timeout", type=float, default=15.0, help="单个 HTTP 请求超时秒数（默认 15）")
    sitemap.add_argument("--allow-private", action="store_true", help="显式允许访问本机/内网地址（报告中会标明）")
    sitemap.set_defaults(func=cmd_sitemap)

    read = sub.add_parser("read", help="正文提取：HTTP 直取 + 可读性抽取 + Markdown；可选 JS 渲染回退、条件缓存与变化 diff")
    read.add_argument("url")
    read.add_argument("-o", "--out", help="输出目录")
    read.add_argument("--timeout", type=float, default=15.0, help="HTTP 超时秒数（默认 15）")
    read.add_argument("--retries", type=int, default=1, help="瞬时失败额外重试次数（默认 1；0 关闭）")
    read.add_argument("--render", choices=["auto", "off", "fast", "stealth"], default="auto", help="JS 渲染策略：auto 仅空壳页尝试 stealth→fast；off 纯 HTTP；fast/stealth 强制指定引擎")
    read.add_argument("--no-cache", action="store_true", help="不读也不写本地快照缓存")
    read.add_argument("--respect-robots", action="store_true", help="先读取 robots.txt，不允许则停止")
    read.add_argument("--resource-profile", choices=browser_guard.RESOURCE_PROFILES, default="normal", help="浏览器资源档位：normal 跳过图片/字体/媒体/广告（默认）；full 完整加载")
    read.add_argument("--allow-private", action="store_true", help="显式允许访问本机/内网地址（仅本地测试或你信任的内网）")
    read.set_defaults(func=cmd_read)

    feed = sub.add_parser("feed", help="解析 RSS 2.0 / Atom / JSON Feed；传入 HTML 时自动发现页面声明的 Feed 或探测常见路径")
    feed.add_argument("url")
    feed.add_argument("-o", "--out", help="输出目录")
    feed.add_argument("--limit", type=int, default=50, help="最多输出多少条（默认 50，最大 2000）")
    feed.add_argument("--timeout", type=float, default=15.0, help="单个 HTTP 请求超时秒数（默认 15）")
    feed.add_argument("--retries", type=int, default=1, help="入口请求的瞬时失败重试次数（默认 1）")
    feed.add_argument("--no-probe", action="store_true", help="页面没有声明 Feed 时，不探测 /feed、/rss.xml 等常见路径")
    feed.add_argument("--respect-robots", action="store_true", help="先读取 robots.txt，不允许则停止")
    feed.add_argument("--allow-private", action="store_true", help="显式允许访问本机/内网地址（仅本地测试或你信任的内网）")
    feed.add_argument("--max-feed-attempts", type=int, default=12, help="Feed 发现阶段最多尝试的候选地址数（默认 12）")
    feed.add_argument("--feed-deadline", type=float, default=60.0, help="Feed 发现阶段的总时间预算秒数（默认 60）")
    feed.add_argument("--allow-cross-origin-feeds", action="store_true", help="允许尝试/跟随跨源站的 Feed 地址（默认仅同源）")
    feed.set_defaults(func=cmd_feed)

    crawl = sub.add_parser("crawl", help="礼貌递归采集：robots/深度/过滤/Sitemap 播种 + 条件缓存/变更 diff + 自适应限速 + SimHash 近重复去重")
    crawl.add_argument("urls", nargs="+", help="一个或多个种子 URL")
    crawl.add_argument("-o", "--out", help="输出目录")
    crawl.add_argument("--max-pages", type=int, default=20, help="最多抓取页面数（默认 20，上限 10000）")
    crawl.add_argument("--max-depth", type=int, default=2, help="从种子算起的最大链接深度（默认 2；0 只抓种子和 sitemap 播种页）")
    crawl.add_argument("--include", action="append", default=[], metavar="REGEX", help="只入队 URL 匹配该正则的链接（可重复）")
    crawl.add_argument("--exclude", action="append", default=[], metavar="REGEX", help="跳过 URL 匹配该正则的链接（可重复）")
    crawl.add_argument("--allow-external", action="store_true", help="允许跟随站外链接（默认仅同站，www 前缀视为同站）")
    crawl.add_argument("--pace", choices=["polite", "balanced", "fast"], default=spider.DEFAULT_PACE, help="速度档位：polite 稳健（默认）/ balanced 均衡 / fast 高速（仍默认开启熔断等安全保护）")
    crawl.add_argument("--delay", type=float, default=None, help="每站点基础请求间隔秒数（覆盖档位默认值；与 robots crawl-delay 取较大值；与 --rps 二选一）")
    crawl.add_argument("--rps", type=float, default=None, help="每站点每秒最大请求数（覆盖档位间隔，delay=1/rps；与 --delay 二选一）")
    crawl.add_argument("--no-jitter", action="store_true", help="显式关闭自然随机抖动（调整请求间隔的随机波动）")
    crawl.add_argument("--no-circuit-breaker", action="store_true", help="显式关闭站点大脑的熔断停发（与 --no-adaptive 的自适应降速开关相互独立）")
    crawl.add_argument("--timeout", type=float, default=15.0, help="单个 HTTP 请求超时秒数（默认 15）")
    crawl.add_argument("--retries", type=int, default=1, help="瞬时失败额外重试次数（默认 1；0 关闭）")
    crawl.add_argument("--ignore-robots", action="store_true", help="不检查 robots.txt（仅在你确认有权抓取时使用）")
    crawl.add_argument("--no-cache", action="store_true", help="不使用条件缓存/变化检测（禁用 ETag/Last-Modified 与快照）")
    crawl.add_argument("--no-adaptive", action="store_true", help="关闭 429/503 自适应降速（仍遵守 Retry-After；不关闭独立熔断停发）")
    crawl.add_argument("--render", choices=["auto", "off", "fast", "stealth"], default="auto", help="JS 渲染策略：auto 仅空壳页渲染；off 关闭；fast/stealth 强制渲染")
    crawl.add_argument("--sitemap", action="store_true", help="先从种子站点的 robots/Sitemap 播种 URL 再递归")
    crawl.add_argument("--allow-private", action="store_true", help="显式允许访问本机/内网地址（仅本地测试或你信任的内网）")
    crawl.add_argument("--max-queue", type=int, default=50000, help="待抓队列上限（默认 50000）")
    crawl.add_argument("--max-seen", type=int, default=200000, help="已见 URL 集合上限（默认 200000）")
    crawl.add_argument("--max-duration", type=float, default=1800.0, help="整个递归任务的总时长上限秒数（默认 1800；0 表示不限）")
    crawl.add_argument("--resource-profile", choices=browser_guard.RESOURCE_PROFILES, default="normal", help="浏览器渲染资源档位：normal 跳过图片/字体/媒体/广告（默认）；full 完整加载")
    crawl.set_defaults(func=cmd_crawl)

    doctor = sub.add_parser("doctor", help="环境体检：Python、引擎、ffmpeg、磁盘、配置权限、代理与连通性")
    doctor.add_argument("--json", action="store_true", help="输出 JSON")
    doctor.add_argument("--no-network", action="store_true", help="跳过外网连通性检查")
    doctor.set_defaults(func=cmd_doctor)

    diagnose = sub.add_parser("diagnose", help="根据 report.json 给出中文故障诊断和下一步建议")
    diagnose.add_argument("path", nargs="?", help="报告文件或输出目录；省略则诊断最近一次抓取")
    diagnose.add_argument("--json", action="store_true", help="输出 JSON")
    diagnose.set_defaults(func=cmd_diagnose)

    guide = sub.add_parser("guide", help="查看内嵌的爬虫实战手册；可按主题过滤")
    guide.add_argument("topic", nargs="?", help="主题关键词，如 robots、批量、缓存、安全；省略显示全文")
    guide.set_defaults(func=cmd_guide)

    engines = sub.add_parser("engines", help="查看已接入的引擎")
    engines.set_defaults(func=cmd_engines)

    crawl.add_argument("--workers", type=int, default=None, help="全局并发工作线程上限（覆盖档位默认值，范围 1-64）")
    crawl.add_argument("--max-per-host", type=int, default=None, help="同一主机最大并发数（覆盖档位默认值，范围 1-64）")
    crawl.add_argument("--no-keepalive", action="store_true", help="禁用直连已验证 IP 的 Keep-Alive 连接复用")
    crawl.add_argument("--brain-db", default=None, help="站点大脑 SQLite 路径（默认 ~/.local/state/omnicrawl/brain.sqlite3）")
    crawl.add_argument("--checkpoint", default=None, help="检查点 SQLite 路径（保存待抓队列、已见 URL 与已完成结果，支持中断续跑）")
    crawl.add_argument("--resume", action="store_true", help="从检查点恢复未完成的采集任务（未传 --checkpoint 时默认使用输出目录/.omnicrawl/checkpoint.sqlite3）")
    crawl.add_argument("--config", default=None, help="TOML 任务配置文件路径（显式命令行参数优先于配置文件；禁止在配置文件写明文凭据）")
    crawl.add_argument("--header-env", action="append", default=[], metavar="NAME=ENV", help="从环境变量安全读取请求头（可重复；仅发往种子同源）")
    crawl.add_argument("--bearer-env", default=None, metavar="ENV", help="从环境变量安全读取 Bearer Token 作为 Authorization 头（仅发往种子同源）")
    crawl.add_argument("--field", action="append", default=[], metavar="KEY=RULE", help="提取结构化字段（支持 meta:/tag:/id:/class:/jsonld:/ssr:；可重复）")
    crawl.add_argument("--export-csv", action="store_true", help="将采集结果与提取字段导出为 UTF-8 pages.csv")

    brain_cmd = sub.add_parser("brain", help="查看或重置站点大脑（健康状态、冷却、限速、剪枝与决策审计）")
    brain_sub = brain_cmd.add_subparsers(dest="brain_command", required=True)
    brain_status = brain_sub.add_parser("status", help="查看站点记忆与最近决策")
    brain_status.add_argument("host", nargs="?", help="只看指定主机（可选）")
    brain_status.add_argument("--db", dest="brain_db", default=None, help="站点大脑 SQLite 路径")
    brain_status.add_argument("--json", dest="json_output", action="store_true", help="输出 JSON")
    brain_status.set_defaults(func=cmd_brain, command="brain")
    brain_reset = brain_sub.add_parser("reset", help="重置一个主机或全部站点记忆")
    brain_reset.add_argument("host", nargs="?", help="要重置的主机（省略则重置全部）")
    brain_reset.add_argument("--db", dest="brain_db", default=None, help="站点大脑 SQLite 路径")
    brain_reset.add_argument("--json", dest="json_output", action="store_true", help="输出 JSON")
    brain_reset.set_defaults(func=cmd_brain, command="brain")

    for _name in ("fetch", "md", "batch", "site", "inspect", "sitemap", "read", "feed", "crawl"):
        sub.choices[_name].add_argument(
            "--proxy-policy", choices=security.PROXY_POLICIES, default=None,
            help="代理安全边界：trusted（默认；经代理/fake-IP 的请求标记 egress_verified=false）/ strict（拒绝任何经环境代理或 fake-IP 的请求）",
        )
    for _name in ("fetch", "md", "read"):
        sub.choices[_name].add_argument("--brain-db", default=None, help="站点大脑 SQLite 路径（默认 ~/.local/state/omnicrawl/brain.sqlite3）")
    read.add_argument("--config", default=None, help="TOML 任务配置文件路径")
    read.add_argument("--header-env", action="append", default=[], metavar="NAME=ENV", help="从环境变量安全读取请求头（可重复）")
    read.add_argument("--bearer-env", default=None, metavar="ENV", help="从环境变量安全读取 Bearer Token")
    read.add_argument("--field", action="append", default=[], metavar="KEY=RULE", help="提取结构化字段（支持 meta:/tag:/id:/class:/jsonld:/ssr:；可重复）")
    return parser


def _expand_toml_config_argv(argv: list[str]) -> list[str]:
    """Expand ``--config job.toml`` into CLI defaults while letting explicit flags win."""
    if not argv or argv[0] not in ("crawl", "read"):
        return argv
    command = argv[0]
    cfg_path: str | None = None
    explicit_flags: set[str] = set()
    positionals: list[str] = []
    skip_next = False
    for idx, token in enumerate(argv[1:], start=1):
        if skip_next:
            skip_next = False
            continue
        if token == "--config":
            if idx + 1 >= len(argv):
                return argv
            cfg_path = argv[idx + 1]
            skip_next = True
            continue
        if token.startswith("--config="):
            cfg_path = token.split("=", 1)[1]
            continue
        if token == "--":
            positionals.extend(argv[idx + 1 :])
            break
        if token.startswith("-"):
            flag = token.split("=", 1)[0]
            explicit_flags.add(flag)
            if flag in (
                "-o", "--out", "--max-pages", "--max-depth", "--include", "--exclude",
                "--pace", "--delay", "--rps", "--timeout", "--retries", "--render",
                "--max-queue", "--max-seen", "--max-duration", "--resource-profile",
                "--workers", "--max-per-host", "--brain-db", "--checkpoint",
                "--proxy-policy", "--header-env", "--bearer-env", "--field",
            ) and "=" not in token:
                skip_next = True
            continue
        positionals.append(token)
    if not cfg_path:
        return argv
    cfg = config_export.load_job_config(cfg_path, section=command)
    injected: list[str] = []
    flag_map = {
        "out": "--out",
        "max_pages": "--max-pages",
        "max_depth": "--max-depth",
        "pace": "--pace",
        "delay": "--delay",
        "rps": "--rps",
        "timeout": "--timeout",
        "retries": "--retries",
        "render": "--render",
        "max_queue": "--max-queue",
        "max_seen": "--max-seen",
        "max_duration": "--max-duration",
        "resource_profile": "--resource-profile",
        "workers": "--workers",
        "max_per_host": "--max-per-host",
        "brain_db": "--brain-db",
        "checkpoint": "--checkpoint",
        "proxy_policy": "--proxy-policy",
        "bearer_env": "--bearer-env",
    }
    bool_map = {
        "allow_external": "--allow-external",
        "no_jitter": "--no-jitter",
        "no_adaptive": "--no-adaptive",
        "no_circuit_breaker": "--no-circuit-breaker",
        "ignore_robots": "--ignore-robots",
        "respect_robots": "--respect-robots",
        "no_cache": "--no-cache",
        "sitemap": "--sitemap",
        "allow_private": "--allow-private",
        "no_keepalive": "--no-keepalive",
        "resume": "--resume",
        "export_csv": "--export-csv",
    }
    list_map = {
        "include": "--include",
        "exclude": "--exclude",
        "header_env": "--header-env",
    }
    for key, flag in flag_map.items():
        if key not in cfg or flag in explicit_flags:
            continue
        if flag == "--out" and "-o" in explicit_flags:
            continue
        if key == "delay" and "--rps" in explicit_flags:
            continue
        if key == "rps" and "--delay" in explicit_flags:
            continue
        injected.extend([flag, str(cfg[key])])
    for key, flag in bool_map.items():
        if cfg.get(key) is True and flag not in explicit_flags:
            injected.append(flag)
    for key, flag in list_map.items():
        if key not in cfg or flag in explicit_flags:
            continue
        vals = cfg[key]
        if isinstance(vals, list):
            for item in vals:
                injected.extend([flag, str(item)])
        elif isinstance(vals, str):
            injected.extend([flag, vals])
    if "fields" in cfg and "--field" not in explicit_flags:
        fields_cfg = cfg["fields"]
        if isinstance(fields_cfg, dict):
            for fkey, frule in fields_cfg.items():
                injected.extend(["--field", f"{fkey}={frule}"])
    if not positionals:
        if command == "crawl" and isinstance(cfg.get("urls"), list):
            injected.extend(str(u) for u in cfg["urls"])
        elif command in ("crawl", "read") and isinstance(cfg.get("url"), str):
            injected.append(cfg["url"])
    return [command, *injected, *argv[1:]]


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    try:
        expanded_argv = _expand_toml_config_argv(raw_argv)
    except (OSError, ValueError, TypeError) as exc:
        print(f"错误: {exc}", file=sys.stderr)
        return 2
    parser = build_parser()
    args = parser.parse_args(expanded_argv)
    command = getattr(args, "command", None)
    cli_allow_private = bool(getattr(args, "allow_private", False))
    if command in ("fetch", "md", "site", "inspect", "sitemap", "read", "feed"):
        url_error = expert.policy_for(cli_allow_private).validate_url(args.url)
        if url_error:
            parser.error(f"URL 无效: {url_error}")
    if command in ("batch", "crawl"):
        for url in args.urls:
            url_error = expert.policy_for(cli_allow_private).validate_url(url)
            if url_error:
                parser.error(f"URL 无效（{url!r}）: {url_error}")
    if command in ("fetch", "md", "read", "feed", "crawl") and not 0 <= args.retries <= 5:
        parser.error("--retries 必须在 0 到 5 之间")
    if command in ("read", "feed", "crawl") and not 0.1 <= args.timeout <= 120.0:
        parser.error("--timeout 必须在 0.1 到 120 秒之间")
    if command == "feed" and not 1 <= args.limit <= 2000:
        parser.error("--limit 必须在 1 到 2000 之间")
    if command == "feed" and not 1 <= args.max_feed_attempts <= 100:
        parser.error("--max-feed-attempts 必须在 1 到 100 之间")
    if command == "feed" and not 0.5 <= args.feed_deadline <= 600.0:
        parser.error("--feed-deadline 必须在 0.5 到 600 秒之间")
    if command == "crawl":
        if not 1 <= args.max_pages <= 10000:
            parser.error("--max-pages 必须在 1 到 10000 之间")
        if not 0 <= args.max_depth <= 20:
            parser.error("--max-depth 必须在 0 到 20 之间")
        if args.delay is not None and args.rps is not None:
            parser.error("--rps 与 --delay 只能二选一，请只指定其中一个")
        if args.delay is not None and (not math.isfinite(args.delay) or not 0.0 <= args.delay <= 3600.0):
            parser.error("--delay 必须在 0 到 3600 秒之间的有限数值")
        if args.rps is not None:
            if not math.isfinite(args.rps) or args.rps <= 0.0:
                parser.error("--rps 必须是大于 0 的有限数值")
            if 1.0 / args.rps > 3600.0:
                parser.error("--rps 过小：对应请求间隔超过 3600 秒上限")
        if getattr(args, "workers", None) is not None and not 1 <= args.workers <= 64:
            parser.error("--workers 必须在 1 到 64 之间")
        if getattr(args, "max_per_host", None) is not None and not 1 <= args.max_per_host <= 64:
            parser.error("--max-per-host 必须在 1 到 64 之间")
        if args.max_queue < 1 or args.max_seen < 1:
            parser.error("--max-queue / --max-seen 必须是正整数")
        if args.max_duration < 0:
            parser.error("--max-duration 不能为负数")
        for pattern in list(args.include) + list(args.exclude):
            try:
                re.compile(pattern)
            except re.error as exc:
                parser.error(f"过滤正则无效 {pattern!r}: {exc}")
    if command == "site" and args.max_pages < 1:
        parser.error("--max-pages 必须是正整数")
    if command == "batch":
        if args.concurrency < 1:
            parser.error("-c/--concurrency 必须是正整数")
        if not 0.0 <= args.delay <= 3600.0:
            parser.error("--delay 必须在 0 到 3600 秒之间")
        if args.host_concurrency < 0:
            parser.error("--host-concurrency 不能为负数")
    if command == "sitemap":
        if args.max_urls < 1 or args.max_sitemaps < 1:
            parser.error("--max-urls / --max-sitemaps 必须是正整数")
        if not 0.1 <= args.timeout <= 120.0:
            parser.error("--timeout 必须在 0.1 到 120 秒之间")
    return args.func(args)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n已取消。", file=sys.stderr)
        sys.exit(130)
