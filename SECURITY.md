# Security Policy & Boundaries

OmniCrawl is designed around **security-by-default** and **polite, self-aware crawling**.

## Built-in Protections

- **SSRF blocking**: Blocks loopback, RFC 1918 private, CGNAT, link-local, multicast, unspecified, IPv6-embedded IPv4, legacy numeric IPv4 forms, Fake-IP ranges, and cloud metadata endpoints (`169.254.169.254`, `fd00:ec2::254`, `100.100.100.200`).
- **Direct IP pinning**: Verified direct HTTP/HTTPS connections pin resolved IPs (and share one total timeout budget across validated fallback addresses) without re-resolving DNS.
- **Redirect hardening**: Every redirect hop is re-validated against `URLSecurityPolicy`, HTTPS → HTTP downgrades are rejected, and sensitive headers (`Authorization`, `Cookie`, `X-Api-Key`, etc.) are stripped cross-origin.
- **Fail-closed `robots.txt`**: Network/parse/401/403/429/5xx failures on `robots.txt` default to `deny_all` when robots enforcement is enabled.
- **Env-only auth headers**: TOML configs explicitly reject plaintext `headers`, `token`, `authorization`, `cookie`, and similar keys. `--header-env` / `--bearer-env` read exclusively from environment variables, validate against CR/LF injection, attach headers only to seed origins, and never write values to logs, reports, checkpoints, or CSV output.
- **Local filesystem hardening**: SQLite state stores (`brain.sqlite3`, checkpoints) enforce `0o700` directories, `0o600` files/WAL sidecars, and reject symlinks. `HttpCache` walks POSIX ancestor directories with `O_DIRECTORY | O_NOFOLLOW` and pins the cache root inode.
- **Safe XML & SSR JSON parsing**: Feeds and sitemaps use hardened expat callbacks (`xmlsafe.py`) rejecting DTDs/entities/XXE with strict depth/size/time bounds. Public SSR JSON sniffing (`__NEXT_DATA__`, `__NUXT_DATA__`, hydration JSON) uses pure stdlib `json.loads` only — zero JavaScript execution.

## Explicit Non-Goals

OmniCrawl does **not** include:

- Anti-bot, CAPTCHA, WAF, or access-control bypasses
- Reverse-engineering or signature-forging utilities for third-party platforms
- Credential stuffing, session hijacking, or proxy-rotation evasion
- Source obfuscation

## Known Residual Risks

1. **Trusted proxy / Fake-IP mode (`--proxy-policy trusted`, default)**: When traffic goes through an environment proxy or local TUN/Fake-IP resolver, local DNS checks cannot verify where the proxy actually connects (`egress_verified=false`). Use `--proxy-policy strict` to reject proxied/Fake-IP paths.
2. **Optional browser engines (`browser_guard.py`)**: Browsers resolve DNS internally, so Playwright route interception and CDP Fetch response checks cannot pin the resolved IP to the browser socket. WebSocket checks cover handshake URLs only, and Service Worker blocking is JS-layer only.
3. **POSIX filesystem hardening**: `dir_fd` / `O_NOFOLLOW` / `flock` guarantees apply to POSIX systems (Linux/macOS). OmniCrawl v0.5.0 is tested and supported on Linux and macOS only; Windows is not currently tested, and its fallback path would run without full descriptor-level locking.
4. **Log redaction**: Pattern-based redaction covers standard keys and schemes (`Bearer`, `Basic`, URL userinfo, common token/secret query keys), but cannot recognize arbitrary custom secret formats.

## Reporting a Vulnerability

Please report security issues privately via GitHub Security Advisories on the repository rather than opening a public issue.
