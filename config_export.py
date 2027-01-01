#!/usr/bin/env python3
"""TOML job configs, env-only auth headers, field extraction and CSV export (stdlib only)."""

from __future__ import annotations

import csv
import os
import re
import tomllib
from collections.abc import Mapping, Sequence
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

_FORBIDDEN_SECRET_KEYS = frozenset({
    "headers", "header", "token", "bearer", "bearer_token", "authorization",
    "cookie", "cookies", "api_key", "apikey", "password", "secret",
})
_ALLOWED_JOB_KEYS = frozenset({
    "urls", "url", "out", "max_pages", "max_depth", "include", "exclude",
    "allow_external", "pace", "delay", "rps", "no_jitter", "no_adaptive",
    "no_circuit_breaker", "timeout", "retries", "ignore_robots", "respect_robots",
    "no_cache", "render", "sitemap", "allow_private", "max_queue", "max_seen",
    "max_duration", "resource_profile", "workers", "max_per_host", "no_keepalive",
    "brain_db", "checkpoint", "resume", "proxy_policy", "header_env", "bearer_env",
    "fields", "export_csv",
})
_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_FIELD_PREFIXES = ("meta:", "tag:", "id:", "class:", "jsonld:", "ssr:")
CSV_CORE_COLUMNS = (
    "index", "url", "final_url", "status", "depth", "change", "title", "byline",
    "meaningful_chars", "word_count", "reading_minutes", "render", "elapsed_s", "error",
)


def load_job_config(path: str | os.PathLike[str], *, section: str = "crawl") -> dict[str, Any]:
    """Load a whitelisted TOML job config; reject plaintext secret keys and unknown keys."""
    cfg_path = Path(path).expanduser()
    raw_bytes = cfg_path.read_bytes()
    try:
        parsed = tomllib.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ValueError(f"配置文件解析失败 {cfg_path}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise TypeError("配置文件顶层必须是 TOML 表")

    merged: dict[str, Any] = {}
    for key, value in parsed.items():
        if key in ("crawl", "read"):
            continue
        merged[key] = value
    sub = parsed.get(section)
    if sub is not None:
        if not isinstance(sub, dict):
            raise ValueError(f"配置节 [{section}] 必须是 TOML 表")
        merged.update(sub)

    result: dict[str, Any] = {}
    for key, value in merged.items():
        lower = str(key).strip().lower()
        if lower in _FORBIDDEN_SECRET_KEYS:
            raise ValueError(
                f"安全策略拒绝: 配置文件不允许明文凭据键 {key!r}，请改用 header_env 或 bearer_env 引用环境变量"
            )
        if lower not in _ALLOWED_JOB_KEYS:
            raise ValueError(f"配置文件包含未知键: {key!r}")
        result[lower] = value
    return result


def parse_header_env_spec(spec: str) -> tuple[str, str]:
    """Parse ``Header-Name=ENV_VAR`` and validate syntax."""
    if not isinstance(spec, str) or "=" not in spec:
        raise ValueError(f"--header-env 格式必须为 Header-Name=ENV_VAR: {spec!r}")
    header_name, env_name = spec.split("=", 1)
    header_name = header_name.strip()
    env_name = env_name.strip()
    if not header_name or not _HEADER_NAME_RE.match(header_name):
        raise ValueError(f"非法的 HTTP 请求头名称: {header_name!r}")
    if any(ch in header_name for ch in "\r\n"):
        raise ValueError("HTTP 请求头名称不能包含换行符")
    if not env_name or not _ENV_NAME_RE.match(env_name):
        raise ValueError(f"非法的环境变量名称: {env_name!r}")
    return header_name, env_name


def resolve_env_headers(
    header_env_specs: Sequence[str] | None = None,
    *,
    bearer_env: str | None = None,
    environ: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Resolve HTTP headers strictly from environment variables (fail-closed)."""
    env = os.environ if environ is None else environ
    headers: dict[str, str] = {}
    for spec in header_env_specs or ():
        header_name, env_name = parse_header_env_spec(spec)
        value = env.get(env_name)
        if value is None or value == "":
            raise ValueError(f"环境变量 {env_name} 未设置或为空（无法构造请求头 {header_name}）")
        if any(ch in value for ch in ("\r", "\n", "\x00")):
            raise ValueError(f"环境变量 {env_name} 的值包含非法控制字符（拒绝请求头注入）")
        headers[header_name] = value
    if bearer_env is not None:
        env_name = str(bearer_env).strip()
        if not env_name or not _ENV_NAME_RE.match(env_name):
            raise ValueError(f"非法的环境变量名称: {env_name!r}")
        token = env.get(env_name)
        if token is None or token == "":
            raise ValueError(f"环境变量 {env_name} 未设置或为空（无法构造 Authorization Bearer）")
        if any(ch in token for ch in ("\r", "\n", "\x00")):
            raise ValueError(f"环境变量 {env_name} 的值包含非法控制字符（拒绝请求头注入）")
        headers["Authorization"] = f"Bearer {token}"
    return headers


def parse_field_specs(specs: Sequence[str] | None) -> dict[str, str]:
    """Parse repeatable ``key=rule`` field extraction specs."""
    rules: dict[str, str] = {}
    for spec in specs or ():
        if not isinstance(spec, str) or "=" not in spec:
            raise ValueError(f"--field 格式必须为 key=rule: {spec!r}")
        key, rule = spec.split("=", 1)
        key = key.strip()
        rule = rule.strip()
        if not key or not re.match(r"^[A-Za-z0-9_.\-]+$", key):
            raise ValueError(f"非法的字段名称: {key!r}")
        if not rule.startswith(_FIELD_PREFIXES) or not rule.split(":", 1)[1].strip():
            raise ValueError(
                f"不支持的字段规则 {rule!r}（支持前缀: {', '.join(_FIELD_PREFIXES)}）"
            )
        rules[key] = rule
    return rules


def _walk_dotted(obj: Any, path: str) -> Any:
    current = obj
    for part in path.split("."):
        if isinstance(current, dict):
            if part in current:
                current = current[part]
            else:
                return None
        elif isinstance(current, list):
            if part.isdigit():
                idx = int(part)
                if 0 <= idx < len(current):
                    current = current[idx]
                else:
                    return None
            else:
                return None
        else:
            return None
    return current


class _SimpleFieldParser(HTMLParser):
    """Minimal stdlib HTML selector collector for tag / id / class text extraction."""

    def __init__(
        self,
        *,
        wanted_tags: set[str],
        wanted_ids: set[str],
        wanted_classes: set[str],
    ) -> None:
        super().__init__(convert_charrefs=True)
        self.wanted_tags = wanted_tags
        self.wanted_ids = wanted_ids
        self.wanted_classes = wanted_classes
        self.tag_hits: dict[str, str] = {}
        self.id_hits: dict[str, str] = {}
        self.class_hits: dict[str, str] = {}
        self._stack: list[tuple[str, list[tuple[str, str]], list[str]]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        targets: list[tuple[str, str]] = []
        if tag_l in self.wanted_tags and tag_l not in self.tag_hits:
            targets.append(("tag", tag_l))
        el_id = attr_map.get("id", "").strip()
        if el_id in self.wanted_ids and el_id not in self.id_hits:
            targets.append(("id", el_id))
        classes = attr_map.get("class", "").split()
        for cls in classes:
            if cls in self.wanted_classes and cls not in self.class_hits:
                targets.append(("class", cls))
        self._stack.append((tag_l, targets, []))

    def handle_data(self, data: str) -> None:
        if not data:
            return
        for entry in self._stack:
            if entry[1]:
                entry[2].append(data)

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        for idx in range(len(self._stack) - 1, -1, -1):
            if self._stack[idx][0] == tag_l:
                for popped in self._stack[idx:]:
                    if not popped[1]:
                        continue
                    text = " ".join("".join(popped[2]).split())
                    if not text:
                        continue
                    for kind, name in popped[1]:
                        if kind == "tag":
                            self.tag_hits.setdefault(name, text)
                        elif kind == "id":
                            self.id_hits.setdefault(name, text)
                        elif kind == "class":
                            self.class_hits.setdefault(name, text)
                del self._stack[idx:]
                break


def extract_fields(
    html: str,
    rules: Mapping[str, str] | None,
    *,
    meta: Mapping[str, Any] | None = None,
    ssr_data: Any = None,
) -> dict[str, Any]:
    """Extract structured user-defined fields using lightweight stdlib rules."""
    if not rules:
        return {}
    wanted_tags: set[str] = set()
    wanted_ids: set[str] = set()
    wanted_classes: set[str] = set()
    parsed_rules: list[tuple[str, str, str]] = []
    for key, raw_rule in rules.items():
        if ":" not in raw_rule:
            continue
        prefix, expr = raw_rule.split(":", 1)
        prefix = prefix.strip().lower()
        expr = expr.strip()
        if prefix == "tag":
            wanted_tags.add(expr.lower())
        elif prefix == "id":
            wanted_ids.add(expr)
        elif prefix == "class":
            wanted_classes.add(expr)
        parsed_rules.append((key, prefix, expr))

    parser: _SimpleFieldParser | None = None
    if html and (wanted_tags or wanted_ids or wanted_classes):
        parser = _SimpleFieldParser(
            wanted_tags=wanted_tags, wanted_ids=wanted_ids, wanted_classes=wanted_classes,
        )
        parser.feed(html)
        parser.close()

    meta_map = meta or {}
    meta_lower = {str(k).lower(): v for k, v in (meta_map.get("meta") or {}).items()} if isinstance(meta_map, Mapping) else {}
    og_lower = {str(k).lower(): v for k, v in (meta_map.get("open_graph") or {}).items()} if isinstance(meta_map, Mapping) else {}
    json_ld_items = meta_map.get("json_ld") if isinstance(meta_map, Mapping) else None
    json_ld_list = json_ld_items if isinstance(json_ld_items, list) else []

    out: dict[str, Any] = {}
    for key, prefix, expr in parsed_rules:
        value: Any = None
        if prefix == "meta":
            lookup = expr.lower()
            if lookup.startswith("og:"):
                value = og_lower.get(lookup[3:])
            else:
                value = meta_lower.get(lookup)
                if value is None:
                    value = og_lower.get(lookup)
        elif prefix == "tag" and parser is not None:
            value = parser.tag_hits.get(expr.lower())
        elif prefix == "id" and parser is not None:
            value = parser.id_hits.get(expr)
        elif prefix == "class" and parser is not None:
            value = parser.class_hits.get(expr)
        elif prefix == "jsonld":
            for item in json_ld_list:
                found = _walk_dotted(item, expr)
                if found is not None:
                    value = found
                    break
        elif prefix == "ssr" and ssr_data is not None:
            value = _walk_dotted(ssr_data, expr)
        out[key] = value
    return out


def write_pages_csv(
    pages: Sequence[Mapping[str, Any]],
    path: str | os.PathLike[str],
    *,
    field_names: Sequence[str] = (),
) -> Path:
    """Write crawl page records (plus extracted fields) to UTF-8 CSV."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    extra_cols = [f"field:{name}" for name in field_names]
    columns = [*CSV_CORE_COLUMNS, *extra_cols]
    with target.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns)
        writer.writeheader()
        for page in pages:
            row: dict[str, Any] = {col: page.get(col, "") for col in CSV_CORE_COLUMNS}
            fields = page.get("fields")
            if isinstance(fields, Mapping):
                for name in field_names:
                    val = fields.get(name)
                    if isinstance(val, (dict, list)):
                        row[f"field:{name}"] = str(val)
                    else:
                        row[f"field:{name}"] = "" if val is None else val
            else:
                for name in field_names:
                    row[f"field:{name}"] = ""
            writer.writerow(row)
    return target
