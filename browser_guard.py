"""Browser-side network guard: enforce URLSecurityPolicy on every network request.

Playwright's request-stage route covers documents, subresources and XHR/fetch;
redirect hops are not re-dispatched to context.route in current Playwright, so
Chromium CDP Fetch response-stage interception validates each Location target
before the browser follows it. Residual risks are reported explicitly; this module
never claims the browser's DNS resolution / socket connection is pinned to the IP
validated here.
"""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import threading
from typing import Any
from urllib.parse import urljoin, urlsplit

import security

_REDIRECT_STATUSES = (301, 302, 303, 307, 308)

INTERCEPTED_RESOURCE_TYPES = (
    "document", "stylesheet", "image", "media", "font", "script",
    "texttrack", "xhr", "fetch", "eventsource", "manifest", "other",
)

RESOURCE_PROFILES = ("full", "normal")
OPTIMIZED_SKIP_TYPES = ("image", "media", "font", "texttrack")
AD_HOST_SUFFIXES = (
    "doubleclick.net", "googlesyndication.com", "googleadservices.com",
    "amazon-adsystem.com", "adservice.google.com", "taboola.com", "outbrain.com",
    "criteo.com", "scorecardresearch.com", "ads.twitter.com",
)

RESIDUAL_RISKS = (
    "浏览器 DNS 重绑定时间窗：浏览器自行解析 DNS 并建立连接，路由拦截仅在 URL/主机名层校验，无法把已验证 IP 钉到浏览器 socket 上。",
    "浏览器内部请求：拦截依赖 Playwright 路由事件；DNS 预取、预连接等浏览器内部请求不保证经过路由。",
    "重定向拦截依赖 Chromium CDP Fetch（Response 阶段）；非 Chromium 内核、CDP 被禁用或新页面会话挂载失败时按未保护处理并拒绝输出，不会静默放行。",
    "WebSocket 仅在握手 URL 层校验并放行连接；握手之后的数据帧、以及服务器握手阶段发起的协议升级/重定向不在 HTTP Fetch 拦截范围。",
    "Service Worker：仅通过 init script 在页面 JS 层禁用注册，并非浏览器级策略；脚本未注入或注册被其他途径绕过时可能绕过页面路由。",
    "fast 引擎（curl_cffi）不经过浏览器路由拦截，仅在 HTTP 客户端内校验入口与重定向。",
    "已放行站点自身发起的服务端请求不在本工具控制范围。",
    "trusted 代理模式下经代理或 fake-IP 的请求，本地 DNS 校验通过不代表代理实际解析/连接的目标安全。",
)

SERVICE_WORKER_BLOCK_SCRIPT = r"""
(() => {
  try {
    const deny = function () {
      return Promise.reject(new DOMException('Service Worker disabled by OmniCrawl security policy', 'NotAllowedError'));
    };
    if (typeof ServiceWorkerContainer !== 'undefined' && ServiceWorkerContainer.prototype) {
      try {
        Object.defineProperty(ServiceWorkerContainer.prototype, 'register', {
          value: deny, configurable: false, writable: false
        });
      } catch (e) {}
    }
    if (typeof Navigator !== 'undefined' && Navigator.prototype) {
      try {
        Object.defineProperty(Navigator.prototype, 'serviceWorker', {
          get: () => undefined, configurable: false
        });
      } catch (e) {}
    }
  } catch (e) {}
})();
"""


def _short(text: Any, limit: int = 300) -> str:
    cleaned = security.redact_text(str(text or ""))
    return cleaned if len(cleaned) <= limit else cleaned[: limit - 1] + "…"


class BrowserGuardError(RuntimeError):
    pass


class BrowserGuard:
    def __init__(
        self,
        policy: security.URLSecurityPolicy,
        *,
        engine: str = "browser",
        max_reasons: int = 50,
        resource_profile: str = "full",
        navigation_gate: Any = None,
    ):
        if resource_profile not in RESOURCE_PROFILES:
            raise ValueError(f"resource_profile 必须为 {'/'.join(RESOURCE_PROFILES)}")
        self.policy = policy
        self.engine = engine
        self.navigation_gate = navigation_gate
        self.navigation_blocked = 0
        self.navigation_blocked_reasons: dict[str, int] = {}
        self._lock = threading.Lock()
        self._max_reasons = max_reasons
        self.resource_profile = resource_profile
        self._blocked_counts: dict[tuple[str, str], int] = {}
        self.checked = 0
        self.allowed = 0
        self.blocked = 0
        self.optimized_skipped = 0
        self.optimized_skipped_by_type: dict[str, int] = {}
        self.optimized_skipped_by_reason: dict[str, int] = {}
        self.checked_by_type: dict[str, int] = {}
        self.allowed_by_type: dict[str, int] = {}
        self.blocked_by_type: dict[str, int] = {}
        self._async_pending: set[Any] = set()
        self._async_page_pending: set[Any] = set()
        self._async_task_labels: dict[Any, str] = {}
        self.websockets_checked = 0
        self.websockets_allowed = 0
        self.websockets_blocked = 0
        self.ws_errors: list[str] = []
        self.contexts_installed = 0
        self.install_errors: list[str] = []
        self._sync_contexts: set[int] = set()
        self._async_contexts: set[int] = set()
        self._sync_context_objects: dict[int, Any] = {}
        self._async_context_objects: dict[int, Any] = {}
        self._sync_cdp_pages: set[int] = set()
        self._async_cdp_pages: set[int] = set()
        self._sync_page_objects: dict[int, Any] = {}
        self._async_page_objects: dict[int, Any] = {}
        self._sync_sessions_by_page: dict[int, Any] = {}
        self._async_sessions_by_page: dict[int, Any] = {}
        self._cdp_sessions: list[Any] = []
        self.redirects_checked = 0
        self.redirects_blocked = 0
        self.final_url = ""
        self.final_url_ok = True

    # ---- policy evaluation -------------------------------------------------
    def _evaluate(self, url: str, resource_type: str, *, is_navigation: bool, websocket: bool) -> tuple[bool, str]:
        rt = (resource_type or "other").lower()
        raw = str(url or "").strip()
        try:
            scheme = urlsplit(raw).scheme.lower()
        except Exception:  # noqa: BLE001 - fail-closed browser/CDP guard boundary
            scheme = ""
        allowed = False
        reason = ""
        if websocket:
            if scheme in ("ws", "wss"):
                https_url = ("https://" if scheme == "wss" else "http://") + raw.split("://", 1)[1]
                try:
                    self.policy.check_url(https_url, resolve=True)
                    allowed, reason = True, ""
                except Exception as exc:  # noqa: BLE001 - fail-closed browser/CDP guard boundary
                    allowed, reason = False, _short(exc)
            else:
                allowed, reason = False, f"WebSocket 协议不允许: {scheme or '空'}"
        elif scheme in ("http", "https"):
            try:
                self.policy.check_url(raw, resolve=True)
                allowed, reason = True, ""
            except Exception as exc:  # noqa: BLE001 - fail-closed browser/CDP guard boundary
                allowed, reason = False, _short(exc)
        elif scheme in ("data", "blob"):
            allowed = not is_navigation
            reason = "" if allowed else "不允许顶层导航到内存/本地伪协议"
        elif scheme == "about":
            allowed = raw.lower().startswith("about:blank") and not is_navigation
            reason = "" if allowed else "about: 仅允许非导航 about:blank"
        else:
            allowed, reason = False, f"协议不允许: {scheme or '空'}"
        with self._lock:
            self.checked += 1
            self.checked_by_type[rt] = self.checked_by_type.get(rt, 0) + 1
            if allowed:
                self.allowed += 1
                self.allowed_by_type[rt] = self.allowed_by_type.get(rt, 0) + 1
            else:
                self.blocked += 1
                self.blocked_by_type[rt] = self.blocked_by_type.get(rt, 0) + 1
                key = (rt, reason or "blocked")
                self._blocked_counts[key] = self._blocked_counts.get(key, 0) + 1
                if len(self._blocked_counts) > self._max_reasons:
                    # drop the oldest insertion to bound memory
                    oldest = next(iter(self._blocked_counts))
                    self._blocked_counts.pop(oldest, None)
            if websocket:
                self.websockets_checked += 1
                if allowed:
                    self.websockets_allowed += 1
                else:
                    self.websockets_blocked += 1
        if allowed and not websocket:
            skip_reason = self._optimization_reason(raw, rt, is_navigation=is_navigation)
            if skip_reason is not None:
                with self._lock:
                    self.optimized_skipped += 1
                    self.optimized_skipped_by_type[rt] = self.optimized_skipped_by_type.get(rt, 0) + 1
                    self.optimized_skipped_by_reason[skip_reason] = (
                        self.optimized_skipped_by_reason.get(skip_reason, 0) + 1
                    )
                return False, f"资源优化跳过: {skip_reason}（已先通过安全策略校验）"
        return allowed, reason

    def _optimization_reason(self, url: str, resource_type: str, *, is_navigation: bool) -> str | None:
        """Return a skip label only for normal profile; full profile never skips."""
        if self.resource_profile != "normal" or is_navigation or resource_type == "document":
            return None
        if resource_type in OPTIMIZED_SKIP_TYPES:
            return f"type:{resource_type}"
        try:
            host = (urlsplit(url).hostname or "").lower().rstrip(".")
        except Exception:  # noqa: BLE001 - fail-closed browser/CDP guard boundary
            host = ""
        if host and resource_type in ("script", "xhr", "fetch", "eventsource", "other", "stylesheet"):
            for suffix in AD_HOST_SUFFIXES:
                if host == suffix or host.endswith("." + suffix):
                    return f"ad-host:{suffix}"
        return None

    def evaluate(self, url: str, resource_type: str = "other", *, is_navigation: bool = False) -> tuple[bool, str]:
        try:
            return self._evaluate(url, resource_type, is_navigation=is_navigation, websocket=False)
        except Exception as exc:  # fail closed  # noqa: BLE001 - fail-closed browser/CDP guard boundary
            with self._lock:
                self.checked += 1
                self.blocked += 1
                key = ("other", "拦截器内部错误: " + type(exc).__name__)
                self._blocked_counts[key] = self._blocked_counts.get(key, 0) + 1
            return False, "拦截器内部错误: " + type(exc).__name__

    def _mark_navigation_blocked(self, resource_type: str, reason: str) -> None:
        rt = (resource_type or "other").lower()
        with self._lock:
            if self.allowed > 0:
                self.allowed -= 1
            if self.allowed_by_type.get(rt, 0) > 0:
                self.allowed_by_type[rt] -= 1
            self.blocked += 1
            self.blocked_by_type[rt] = self.blocked_by_type.get(rt, 0) + 1
            key = (rt, reason or "robots.txt 拒绝")
            self._blocked_counts[key] = self._blocked_counts.get(key, 0) + 1
            if len(self._blocked_counts) > self._max_reasons:
                oldest = next(iter(self._blocked_counts))
                self._blocked_counts.pop(oldest, None)
            self.navigation_blocked += 1
            self.navigation_blocked_reasons[reason] = self.navigation_blocked_reasons.get(reason, 0) + 1

    @staticmethod
    def _gate_result(value: Any) -> tuple[bool, str]:
        if isinstance(value, tuple) and len(value) >= 2:
            return bool(value[0]), str(value[1] or "")
        return bool(value), ""

    def _check_navigation_gate_sync(self, url: str) -> tuple[bool, str]:
        try:
            value = self.navigation_gate(url)
        except Exception as exc:  # noqa: BLE001 - fail-closed browser/CDP guard boundary
            return False, f"导航守门失败: {type(exc).__name__}: {_short(exc)}"
        if inspect.isawaitable(value):
            close = getattr(value, "close", None)
            if callable(close):
                close()
            return False, "导航守门在同步模式返回异步结果，按未授权处理"
        return self._gate_result(value)

    async def _check_navigation_gate_async(self, url: str) -> tuple[bool, str]:
        try:
            value = self.navigation_gate(url)
            if inspect.isawaitable(value):
                value = await value
        except Exception as exc:  # noqa: BLE001 - fail-closed browser/CDP guard boundary
            return False, f"导航守门失败: {type(exc).__name__}: {_short(exc)}"
        return self._gate_result(value)

    def evaluate_websocket(self, url: str) -> tuple[bool, str]:
        try:
            return self._evaluate(url, "websocket", is_navigation=False, websocket=True)
        except Exception as exc:  # noqa: BLE001 - fail-closed browser/CDP guard boundary
            with self._lock:
                self.checked += 1
                self.blocked += 1
                self.websockets_checked += 1
                self.websockets_blocked += 1
                key = ("websocket", "拦截器内部错误: " + type(exc).__name__)
                self._blocked_counts[key] = self._blocked_counts.get(key, 0) + 1
            return False, "拦截器内部错误: " + type(exc).__name__

    def check_final_url(self, final_url: str) -> tuple[bool, str]:
        """Re-validate the document URL the browser actually settled on."""
        self.final_url = _short(final_url, 500)
        allowed, reason = self.evaluate(final_url, "document", is_navigation=True)
        self.final_url_ok = allowed
        return allowed, reason

    # ---- Playwright installation ------------------------------------------
    def _record_install_error(self, msg: str) -> None:
        cleaned = _short(msg, 300)
        with self._lock:
            if cleaned not in self.install_errors:
                self.install_errors.append(cleaned)
            del self.install_errors[:-100]

    def record_error(self, msg: str) -> None:
        """Public, redacted and bounded error recording for page-level guard failures."""
        self._record_install_error(msg)

    def is_page_protected(self, page: Any) -> bool:
        """Identity-checked protection status; strong references prevent id-reuse false positives."""
        key = id(page)
        with self._lock:
            if key in self._async_cdp_pages and self._async_page_objects.get(key) is page:
                return not bool(getattr(page, "closed", False))
            if key in self._sync_cdp_pages and self._sync_page_objects.get(key) is page:
                return not bool(getattr(page, "closed", False))
        return False

    def release_page(self, page: Any) -> bool:
        """Forget a page only after it is closed; removes its CDP session from diagnostics."""
        key = id(page)
        released = False
        with self._lock:
            if self._async_page_objects.get(key) is page:
                self._async_page_objects.pop(key, None)
                self._async_cdp_pages.discard(key)
                session = self._async_sessions_by_page.pop(key, None)
                if session is not None:
                    self._cdp_sessions = [item for item in self._cdp_sessions if item is not session]
                released = True
            if self._sync_page_objects.get(key) is page:
                self._sync_page_objects.pop(key, None)
                self._sync_cdp_pages.discard(key)
                session = self._sync_sessions_by_page.pop(key, None)
                if session is not None:
                    self._cdp_sessions = [item for item in self._cdp_sessions if item is not session]
                released = True
        return released

    def _track_async_task(self, coro: Any, label: str, *, page_task: bool = False) -> Any:
        """Register an async guard task before it can run; failures fail closed."""
        loop = asyncio.get_running_loop()
        task = loop.create_task(coro)
        with self._lock:
            self._async_pending.add(task)
            self._async_task_labels[task] = label
            if page_task:
                self._async_page_pending.add(task)

        def _on_done(done: Any) -> None:
            with self._lock:
                self._async_pending.discard(done)
                self._async_page_pending.discard(done)
                task_label = self._async_task_labels.pop(done, label)
            if done.cancelled():
                self._record_install_error(f"{task_label}被取消，按未保护处理")
                return
            try:
                exc = done.exception()
            except asyncio.CancelledError:
                self._record_install_error(f"{task_label}被取消，按未保护处理")
                return
            if exc is not None:
                self._record_install_error(f"{task_label}失败: {_short(exc)}")

        task.add_done_callback(_on_done)
        return task

    async def wait_pending_async(self, timeout: float = 10.0) -> bool:
        """Wait for all tracked async guard tasks; cancel and fail closed on timeout."""
        deadline = asyncio.get_running_loop().time() + max(0.0, float(timeout))
        while True:
            with self._lock:
                pending = [task for task in self._async_pending if not task.done()]
            if not pending:
                return True
            remaining = deadline - asyncio.get_running_loop().time()
            if remaining <= 0:
                for task in pending:
                    task.cancel()
                await asyncio.gather(*pending, return_exceptions=True)
                self._record_install_error(
                    f"异步守卫任务未在 {float(timeout):.1f}s 内完成，已取消并按未保护处理"
                )
                return False
            await asyncio.wait(pending, timeout=min(remaining, 0.25), return_when=asyncio.FIRST_COMPLETED)

    async def wait_ready_async(self, timeout: float = 10.0) -> bool:
        """Wait for install and new-page CDP attach tasks to settle.

        Per-response redirect handlers are runtime work of an already installed guard
        while Chromium holds the paused request; they are not awaited or cancelled here.
        Attach failures and timeouts still record an error and return False.
        """
        loop = asyncio.get_running_loop()
        deadline = loop.time() + max(0.0, float(timeout))
        while True:
            with self._lock:
                tracked_pages = list(self._async_page_pending)
            pending_pages = [task for task in tracked_pages if not task.done()]
            if tracked_pages and not pending_pages:
                # Done callbacks record errors and remove the task; let them run first.
                await asyncio.sleep(0)
                continue
            if not tracked_pages:
                with self._lock:
                    return self.contexts_installed > 0 and not self.install_errors
            remaining = deadline - loop.time()
            if remaining <= 0:
                for task in pending_pages:
                    task.cancel()
                if pending_pages:
                    await asyncio.gather(*pending_pages, return_exceptions=True)
                self._record_install_error(
                    f"新页面重定向响应拦截挂载未在 {float(timeout):.1f}s 内完成，已取消并按未保护处理"
                )
                return False
            await asyncio.wait(pending_pages, timeout=min(remaining, 0.25), return_when=asyncio.FIRST_COMPLETED)

    def _attach_page_sync(self, ctx: Any, page: Any) -> None:
        key = id(page)
        with self._lock:
            if key in self._sync_cdp_pages and self._sync_page_objects.get(key) is page:
                return
        try:
            session = ctx.new_cdp_session(page)
        except Exception as exc:
            raise BrowserGuardError(
                f"重定向响应拦截（CDP）不可用: {type(exc).__name__}: {_short(exc)}"
            ) from exc

        def on_paused(event: Any, _session: Any = session) -> None:
            self._handle_cdp_response_sync(_session, event)

        try:
            session.on("Fetch.requestPaused", on_paused)
            session.send("Fetch.enable", {"patterns": [{"urlPattern": "*", "requestStage": "Response"}]})
        except Exception as exc:
            with contextlib.suppress(Exception):
                session.detach()
            raise BrowserGuardError(
                f"安装重定向响应拦截失败: {type(exc).__name__}: {_short(exc)}"
            ) from exc
        with self._lock:
            self._sync_cdp_pages.add(key)
            self._sync_page_objects[key] = page
            self._sync_sessions_by_page[key] = session
            self._cdp_sessions.append(session)
        if hasattr(page, "on"):
            with contextlib.suppress(Exception):
                page.on("close", lambda: self.release_page(page))

    def _on_new_page_sync(self, ctx: Any, page: Any) -> None:
        try:
            self._attach_page_sync(ctx, page)
        except Exception as exc:  # noqa: BLE001 - fail-closed browser/CDP guard boundary
            self._record_install_error(f"新页面重定向响应拦截安装失败: {_short(exc)}")

    def install_sync(self, page_or_context: Any) -> None:
        ctx = getattr(page_or_context, "context", None) or page_or_context
        key = id(ctx)
        if key in self._sync_contexts and self._sync_context_objects.get(key) is ctx:
            return
        try:
            ctx.route("**/*", self.handle_sync)
            ctx.route_web_socket("**/*", self.handle_ws_sync)
            ctx.add_init_script(SERVICE_WORKER_BLOCK_SCRIPT)
            pages: list[Any] = []
            if getattr(page_or_context, "context", None) is not None:
                pages.append(page_or_context)
            try:
                pages.extend(list(getattr(ctx, "pages", None) or []))
            except Exception:  # noqa: BLE001, S110 - best-effort browser/CDP cleanup
                pass
            seen: set[int] = set()
            for page in pages:
                if id(page) in seen:
                    continue
                seen.add(id(page))
                self._attach_page_sync(ctx, page)
            if hasattr(ctx, "on"):
                ctx.on("page", lambda page: self._on_new_page_sync(ctx, page))
        except Exception as exc:
            msg = f"安装同步浏览器拦截失败: {type(exc).__name__}: {_short(exc)}"
            self._record_install_error(msg)
            raise BrowserGuardError(msg) from exc
        self._sync_contexts.add(key)
        self._sync_context_objects[key] = ctx
        with self._lock:
            self.contexts_installed += 1

    async def _reject_paused_request_async(self, session: Any, event: Any) -> None:
        request_id = event.get("requestId") if isinstance(event, dict) else None
        if not request_id:
            return
        try:
            await session.send("Fetch.failRequest", {"requestId": request_id, "errorReason": "BlockedByClient"})
        except Exception as exc:  # noqa: BLE001 - fail-closed browser/CDP guard boundary
            self._record_install_error(f"无法拒绝被暂停的重定向请求: {_short(exc)}")

    async def _attach_page_async(self, ctx: Any, page: Any) -> None:
        key = id(page)
        with self._lock:
            if key in self._async_cdp_pages and self._async_page_objects.get(key) is page:
                return
        try:
            session = await ctx.new_cdp_session(page)
        except Exception as exc:
            raise BrowserGuardError(
                f"重定向响应拦截（CDP）不可用: {type(exc).__name__}: {_short(exc)}"
            ) from exc

        def on_paused(event: Any, _session: Any = session) -> None:
            coro = self._handle_cdp_response_async(_session, event)
            try:
                self._track_async_task(coro, "重定向响应处理")
            except Exception as exc:  # noqa: BLE001 - fail-closed browser/CDP guard boundary
                # Never call asyncio.run inside a live loop: explicitly reject the paused request instead.
                coro.close()
                self._record_install_error(f"重定向响应处理调度失败: {_short(exc)}")
                try:
                    loop = asyncio.get_running_loop()
                except RuntimeError:
                    try:
                        asyncio.run(self._reject_paused_request_async(_session, event))
                    except Exception as reject_exc:  # noqa: BLE001 - fail-closed browser/CDP guard boundary
                        self._record_install_error(f"重定向响应拒绝失败: {_short(reject_exc)}")
                else:
                    try:
                        loop.create_task(self._reject_paused_request_async(_session, event))
                    except Exception as reject_exc:  # noqa: BLE001 - fail-closed browser/CDP guard boundary
                        self._record_install_error(f"重定向响应拒绝失败: {_short(reject_exc)}")

        try:
            session.on("Fetch.requestPaused", on_paused)
            await session.send("Fetch.enable", {"patterns": [{"urlPattern": "*", "requestStage": "Response"}]})
        except Exception as exc:
            with contextlib.suppress(Exception):
                await session.detach()
            raise BrowserGuardError(
                f"安装重定向响应拦截失败: {type(exc).__name__}: {_short(exc)}"
            ) from exc
        with self._lock:
            self._async_cdp_pages.add(key)
            self._async_page_objects[key] = page
            self._async_sessions_by_page[key] = session
            self._cdp_sessions.append(session)
        if hasattr(page, "on"):
            with contextlib.suppress(Exception):
                page.on("close", lambda: self.release_page(page))

    async def _attach_page_late_async(self, ctx: Any, page: Any) -> None:
        await self._attach_page_async(ctx, page)

    async def install_async(self, page_or_context: Any) -> None:
        ctx = getattr(page_or_context, "context", None) or page_or_context
        key = id(ctx)
        if key in self._async_contexts and self._async_context_objects.get(key) is ctx:
            return
        try:
            await ctx.route("**/*", self.handle_async)
            await ctx.route_web_socket("**/*", self.handle_ws_async)
            await ctx.add_init_script(SERVICE_WORKER_BLOCK_SCRIPT)
            pages: list[Any] = []
            if getattr(page_or_context, "context", None) is not None:
                pages.append(page_or_context)
            try:
                pages.extend(list(getattr(ctx, "pages", None) or []))
            except Exception:  # noqa: BLE001, S110 - best-effort browser/CDP cleanup
                pass
            seen: set[int] = set()
            for page in pages:
                if id(page) in seen:
                    continue
                seen.add(id(page))
                await self._attach_page_async(ctx, page)
            if hasattr(ctx, "on"):
                def on_new_page(page: Any, _ctx: Any = ctx) -> None:
                    try:
                        self._track_async_task(
                            self._attach_page_late_async(_ctx, page),
                            "新页面重定向响应拦截安装",
                            page_task=True,
                        )
                    except Exception as exc:  # noqa: BLE001 - fail-closed browser/CDP guard boundary
                        self._record_install_error(f"新页面重定向响应拦截调度失败: {_short(exc)}")

                ctx.on("page", on_new_page)
        except Exception as exc:
            msg = f"安装异步浏览器拦截失败: {type(exc).__name__}: {_short(exc)}"
            self._record_install_error(msg)
            raise BrowserGuardError(msg) from exc
        self._async_contexts.add(key)
        self._async_context_objects[key] = ctx
        with self._lock:
            self.contexts_installed += 1

    # ---- redirect response interception (CDP Fetch, Response stage) --------
    def _cdp_redirect_target(self, event: Any) -> tuple[str, str] | None:
        if not isinstance(event, dict):
            return None
        try:
            status = int(event.get("responseStatusCode") or 0)
        except (TypeError, ValueError):
            status = 0
        if status not in _REDIRECT_STATUSES:
            return None
        location = ""
        for header in event.get("responseHeaders") or []:
            if isinstance(header, dict):
                if str(header.get("name", "")).lower() == "location":
                    location = str(header.get("value", "") or "")
                    break
            elif isinstance(header, (list, tuple)) and len(header) >= 2 and str(header[0]).lower() == "location":
                location = str(header[1] or "")
                break
        location = location.strip()
        if not location:
            return None
        request = event.get("request") if isinstance(event.get("request"), dict) else {}
        current = str(request.get("url", "") or "")
        next_url = urljoin(current, location)
        rtype = str(event.get("resourceType") or "other").lower()
        return next_url, rtype

    def _cdp_redirect_decision(self, event: Any) -> tuple[str, str, bool, str] | None:
        target = self._cdp_redirect_target(event)
        if target is None:
            return None
        next_url, rtype = target
        allowed, reason = self.evaluate(next_url, rtype, is_navigation=(rtype == "document"))
        return next_url, rtype, allowed, reason

    async def _cdp_redirect_decision_async(self, event: Any) -> tuple[str, str, bool, str] | None:
        target = self._cdp_redirect_target(event)
        if target is None:
            return None
        next_url, rtype = target
        allowed, reason = await asyncio.to_thread(self.evaluate, next_url, rtype, is_navigation=(rtype == "document"))
        return next_url, rtype, allowed, reason

    def _finish_cdp_decision(self, decision: tuple[str, str, bool, str], *, allowed: bool) -> bool:
        _, _rtype, _, _ = decision
        with self._lock:
            self.redirects_checked += 1
            if not allowed:
                self.redirects_blocked += 1
        return not allowed

    def _cdp_redirect_blocked(self, event: Any) -> bool:
        decision = self._cdp_redirect_decision(event)
        if decision is None:
            return False
        next_url, rtype, allowed, _reason = decision
        if allowed and self.navigation_gate is not None and rtype == "document":
            allowed, gate_reason = self._check_navigation_gate_sync(next_url)
            if not allowed:
                self._mark_navigation_blocked(rtype, gate_reason)
        return self._finish_cdp_decision(decision, allowed=allowed)

    async def _cdp_redirect_blocked_async(self, event: Any) -> bool:
        decision = await self._cdp_redirect_decision_async(event)
        if decision is None:
            return False
        next_url, rtype, allowed, _reason = decision
        if allowed and self.navigation_gate is not None and rtype == "document":
            allowed, gate_reason = await self._check_navigation_gate_async(next_url)
            if not allowed:
                self._mark_navigation_blocked(rtype, gate_reason)
        return self._finish_cdp_decision(decision, allowed=allowed)

    def _handle_cdp_response_sync(self, session: Any, event: Any) -> None:
        request_id = event.get("requestId") if isinstance(event, dict) else None
        if not request_id:
            return
        try:
            if self._cdp_redirect_blocked(event):
                session.send("Fetch.failRequest", {"requestId": request_id, "errorReason": "BlockedByClient"})
            else:
                session.send("Fetch.continueRequest", {"requestId": request_id})
        except Exception:  # noqa: BLE001 - fail-closed browser/CDP guard boundary
            try:
                session.send("Fetch.failRequest", {"requestId": request_id, "errorReason": "BlockedByClient"})
            except Exception:  # noqa: BLE001, S110 - best-effort browser/CDP cleanup
                pass

    async def _handle_cdp_response_async(self, session: Any, event: Any) -> None:
        request_id = event.get("requestId") if isinstance(event, dict) else None
        if not request_id:
            return
        try:
            if await self._cdp_redirect_blocked_async(event):
                await session.send("Fetch.failRequest", {"requestId": request_id, "errorReason": "BlockedByClient"})
            else:
                await session.send("Fetch.continueRequest", {"requestId": request_id})
        except Exception:  # noqa: BLE001 - fail-closed browser/CDP guard boundary
            try:
                await session.send("Fetch.failRequest", {"requestId": request_id, "errorReason": "BlockedByClient"})
            except Exception:  # noqa: BLE001, S110 - best-effort browser/CDP cleanup
                pass

    # ---- sync handlers -----------------------------------------------------
    def handle_sync(self, route: Any, request: Any) -> None:
        try:
            url = str(getattr(request, "url", "") or "")
            rtype = str(getattr(request, "resource_type", "") or "other")
            is_nav = bool(request.is_navigation_request()) if hasattr(request, "is_navigation_request") else rtype == "document"
            allowed, _reason = self.evaluate(url, rtype, is_navigation=is_nav)
            if allowed and self.navigation_gate is not None and (is_nav or rtype.lower() == "document"):
                allowed, gate_reason = self._check_navigation_gate_sync(url)
                if not allowed:
                    self._mark_navigation_blocked(rtype, gate_reason)
        except Exception:  # noqa: BLE001 - fail-closed browser/CDP guard boundary
            allowed = False
        try:
            if allowed:
                route.continue_()
            else:
                route.abort("blockedbyclient")
        except Exception:  # noqa: BLE001, S110 - best-effort browser/CDP cleanup
            pass

    def handle_ws_sync(self, ws: Any) -> None:
        try:
            url = str(getattr(ws, "url", "") or "")
        except Exception:  # noqa: BLE001 - fail-closed browser/CDP guard boundary
            url = ""
        allowed, _reason = self.evaluate_websocket(url)
        if allowed:
            try:
                ws.connect_to_server()
            except Exception as exc:  # noqa: BLE001 - fail-closed browser/CDP guard boundary
                with self._lock:
                    self.ws_errors.append(_short(f"{type(exc).__name__}: {exc}", 200))
        else:
            try:
                ws.close(code=1008, reason="blocked by OmniCrawl security policy")
            except Exception:  # noqa: BLE001 - fail-closed browser/CDP guard boundary
                try:
                    ws.close()
                except Exception:  # noqa: BLE001, S110 - best-effort browser/CDP cleanup
                    pass

    # ---- async handlers ----------------------------------------------------
    async def handle_async(self, route: Any, request: Any) -> None:
        try:
            url = str(getattr(request, "url", "") or "")
            rtype = str(getattr(request, "resource_type", "") or "other")
            is_nav = bool(request.is_navigation_request()) if hasattr(request, "is_navigation_request") else rtype == "document"
            allowed, _reason = await asyncio.to_thread(self.evaluate, url, rtype, is_navigation=is_nav)
            if allowed and self.navigation_gate is not None and (is_nav or rtype.lower() == "document"):
                allowed, gate_reason = await self._check_navigation_gate_async(url)
                if not allowed:
                    self._mark_navigation_blocked(rtype, gate_reason)
        except Exception:  # noqa: BLE001 - fail-closed browser/CDP guard boundary
            allowed = False
        try:
            if allowed:
                await route.continue_()
            else:
                await route.abort("blockedbyclient")
        except Exception:  # noqa: BLE001, S110 - best-effort browser/CDP cleanup
            pass

    async def handle_ws_async(self, ws: Any) -> None:
        try:
            url = str(getattr(ws, "url", "") or "")
        except Exception:  # noqa: BLE001 - fail-closed browser/CDP guard boundary
            url = ""
        allowed, _reason = await asyncio.to_thread(self.evaluate_websocket, url)
        if allowed:
            try:
                ws.connect_to_server()
            except Exception as exc:  # noqa: BLE001 - fail-closed browser/CDP guard boundary
                with self._lock:
                    self.ws_errors.append(_short(f"{type(exc).__name__}: {exc}", 200))
        else:
            try:
                await ws.close(code=1008, reason="blocked by OmniCrawl security policy")
            except Exception:  # noqa: BLE001 - fail-closed browser/CDP guard boundary
                try:
                    await ws.close()
                except Exception:  # noqa: BLE001, S110 - best-effort browser/CDP cleanup
                    pass

    # ---- reporting ---------------------------------------------------------
    def report(self) -> dict[str, Any]:
        with self._lock:
            reasons = [
                {"resource_type": rt, "reason": reason, "count": count}
                for (rt, reason), count in sorted(self._blocked_counts.items(), key=lambda kv: -kv[1])
            ]
            pending = sum(1 for task in self._async_pending if not task.done())
            pending_pages = len(self._async_page_pending)
            pending_runtime = sum(
                1 for task in self._async_pending
                if not task.done() and task not in self._async_page_pending
            )
            applied = self.contexts_installed > 0 and not self.install_errors and pending == 0
            ready = self.contexts_installed > 0 and not self.install_errors and pending_pages == 0
            return {
                "engine": self.engine,
                "guard_applied": applied,
                "guard_ready": ready,
                "contexts_installed": self.contexts_installed,
                "install_errors": list(self.install_errors),
                "pending_tasks": pending,
                "pending_page_attaches": pending_pages,
                "pending_runtime_tasks": pending_runtime,
                "navigation_gate": bool(self.navigation_gate is not None),
                "navigation_blocked": self.navigation_blocked,
                "navigation_blocked_reasons": dict(self.navigation_blocked_reasons),
                "resource_profile": self.resource_profile,
                "checked": self.checked,
                "allowed": self.allowed,
                "blocked": self.blocked,
                "optimized_skipped": self.optimized_skipped,
                "optimized_skipped_by_type": dict(self.optimized_skipped_by_type),
                "optimized_skipped_by_reason": dict(self.optimized_skipped_by_reason),
                "checked_by_type": dict(self.checked_by_type),
                "allowed_by_type": dict(self.allowed_by_type),
                "blocked_by_type": dict(self.blocked_by_type),
                "blocked_reasons": reasons,
                "websockets_checked": self.websockets_checked,
                "websockets_allowed": self.websockets_allowed,
                "websockets_blocked": self.websockets_blocked,
                "ws_errors": list(self.ws_errors),
                "redirects_checked": self.redirects_checked,
                "redirects_blocked": self.redirects_blocked,
                "final_url": self.final_url,
                "final_url_ok": self.final_url_ok,
                "policy": {
                    "allow_private": bool(self.policy.allow_private),
                    "proxy_policy": getattr(self.policy, "proxy_policy", "trusted"),
                },
                "capabilities": {
                    "intercepted_resource_types": list(INTERCEPTED_RESOURCE_TYPES),
                    "websocket_route": True,
                    "service_worker_init_script": True,
                    "per_request_policy_check": True,
                    "redirect_hops_via_route": False,
                    "redirect_hops_via_cdp_response": True,
                    "dns_pinning": False,
                    "dns_rebinding_proof": False,
                    "resource_profiles": list(RESOURCE_PROFILES),
                    "optimized_skip_types": list(OPTIMIZED_SKIP_TYPES),
                },
                "residual_risks": list(RESIDUAL_RISKS),
                "protected": applied,
            }
