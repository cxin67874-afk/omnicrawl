"""Regression tests for the v0.4.2 QA SSLContext reuse fix.

The cache must reuse contexts for identical security configuration, isolate
different trust/env/proxy/policy configurations, stay thread-safe and bounded,
never cache failed/unverified contexts, and still enforce real chain and
hostname verification against a local TLS server.
"""

from __future__ import annotations

import contextlib
import os
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import expert
import security


@contextlib.contextmanager
def _env(**changes):
    old = dict(os.environ)
    try:
        for key, value in changes.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        yield
    finally:
        os.environ.clear()
        os.environ.update(old)


def _get_context(opener):
    for handler in opener.handlers:
        if isinstance(handler, security.HTTPSHandler):
            return handler._context
    raise AssertionError("HTTPS handler not found")


def _proxy_env(https_url: str, ca_file: Path) -> dict[str, str | None]:
    changes: dict[str, str | None] = {
        key: None for key in list(os.environ)
        if key.lower() in ("http_proxy", "https_proxy", "all_proxy", "no_proxy", "ftp_proxy")
    }
    changes.update({
        "https_proxy": https_url, "HTTPS_PROXY": https_url,
        "http_proxy": https_url, "HTTP_PROXY": https_url,
        "no_proxy": "", "NO_PROXY": "",
        "SSL_CERT_FILE": str(ca_file), "SSL_CERT_DIR": None, "SSLKEYLOGFILE": None,
    })
    return changes


class TlsContextCacheTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory(prefix="omni-qa-tls-ca-")
        cls.base = Path(cls._tmp.name)
        default_cafile = ssl.get_default_verify_paths().cafile
        if default_cafile and Path(default_cafile).is_file():
            cls.ca_blob = Path(default_cafile).read_bytes()
        else:
            cert = cls.base / "fallback-ca.pem"
            key = cls.base / "fallback-ca.key"
            try:
                subprocess.run(
                    ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                     "-keyout", str(key), "-out", str(cert), "-days", "1",
                     "-subj", "/CN=omni-qa-fallback-ca"],
                    check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                )
            except Exception as exc:  # noqa: BLE001  # pragma: no cover - depends on host tooling
                raise unittest.SkipTest(f"no system CA bundle and openssl unavailable: {exc}")
            cls.ca_blob = cert.read_bytes()
        cls.ca_a = cls.base / "ca-a.pem"
        cls.ca_b = cls.base / "ca-b.pem"
        cls.ca_a.write_bytes(cls.ca_blob)
        cls.ca_b.write_bytes(cls.ca_blob + b"\n")

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def setUp(self):
        security.clear_ssl_context_cache()

    def tearDown(self):
        security.clear_ssl_context_cache()

    def test_same_security_configuration_reuses_one_verified_context(self):
        p1 = security.URLSecurityPolicy(allow_private=True, use_env_proxy=False)
        p2 = security.URLSecurityPolicy(allow_private=True, use_env_proxy=False)
        with _env(SSL_CERT_FILE=str(self.ca_a), SSL_CERT_DIR=None, SSLKEYLOGFILE=None):
            o1, _, _ = security._build_secure_opener(p1)
            o2, _, _ = security._build_secure_opener(p2)
            c1, c2 = _get_context(o1), _get_context(o2)
        self.assertIs(c1, c2)
        self.assertEqual(c1.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(c1.check_hostname)
        self.assertTrue(c1.post_handshake_auth)
        info = security.ssl_context_cache_info()
        self.assertEqual(info["size"], 1)
        self.assertEqual(info["creations"], 1)
        self.assertEqual(info["misses"], 1)
        self.assertEqual(info["hits"], 1)

    def test_tls_env_cert_dir_keylog_and_trust_file_changes_are_isolated(self):
        policy = security.URLSecurityPolicy(use_env_proxy=False)
        with _env(SSL_CERT_FILE=str(self.ca_a), SSL_CERT_DIR=None, SSLKEYLOGFILE=None,
                  REQUESTS_CA_BUNDLE=None, CURL_CA_BUNDLE=None, NODE_EXTRA_CA_CERTS=None):
            c_a = security._https_context_for(policy)
        with _env(SSL_CERT_FILE=str(self.ca_b), SSL_CERT_DIR=None, SSLKEYLOGFILE=None,
                  REQUESTS_CA_BUNDLE=None, CURL_CA_BUNDLE=None, NODE_EXTRA_CA_CERTS=None):
            c_b = security._https_context_for(policy)
        self.assertIsNot(c_a, c_b)

        dir1, dir2 = self.base / "certdir-1", self.base / "certdir-2"
        dir1.mkdir(exist_ok=True)
        dir2.mkdir(exist_ok=True)
        with _env(SSL_CERT_FILE=str(self.ca_a), SSL_CERT_DIR=str(dir1), SSLKEYLOGFILE=None):
            c_dir1 = security._https_context_for(policy)
        with _env(SSL_CERT_FILE=str(self.ca_a), SSL_CERT_DIR=str(dir2), SSLKEYLOGFILE=None):
            c_dir2 = security._https_context_for(policy)
        self.assertIsNot(c_dir1, c_dir2)

        keylog1, keylog2 = self.base / "keys-1.log", self.base / "keys-2.log"
        with _env(SSL_CERT_FILE=str(self.ca_a), SSL_CERT_DIR=None, SSLKEYLOGFILE=str(keylog1)):
            c_key1 = security._https_context_for(policy)
        with _env(SSL_CERT_FILE=str(self.ca_a), SSL_CERT_DIR=None, SSLKEYLOGFILE=str(keylog2)):
            c_key2 = security._https_context_for(policy)
        self.assertIsNot(c_key1, c_key2)

        with _env(SSL_CERT_FILE=str(self.ca_a), SSL_CERT_DIR=None, SSLKEYLOGFILE=None,
                  REQUESTS_CA_BUNDLE=str(self.ca_b)):
            c_bundle = security._https_context_for(policy)
        self.assertIsNot(c_bundle, c_a)

        # Same path, changed file metadata: context must not be reused blindly.
        with _env(SSL_CERT_FILE=str(self.ca_a), SSL_CERT_DIR=None, SSLKEYLOGFILE=None,
                  REQUESTS_CA_BUNDLE=None, CURL_CA_BUNDLE=None, NODE_EXTRA_CA_CERTS=None):
            before = security._https_context_for(policy)
            old = self.ca_a.stat()
            os.utime(self.ca_a, ns=(old.st_atime_ns, old.st_mtime_ns + 5_000_000_000))
            after = security._https_context_for(policy)
        self.assertIsNot(before, after)
        info = security.ssl_context_cache_info()
        self.assertEqual(info["creations"], info["size"])
        self.assertGreaterEqual(info["creations"], 7)

    def test_policy_and_proxy_configurations_are_isolated_without_storing_secrets(self):
        base = security.URLSecurityPolicy(use_env_proxy=False, allow_private=False, proxy_policy="trusted")
        with _env(SSL_CERT_FILE=str(self.ca_a), SSL_CERT_DIR=None, SSLKEYLOGFILE=None):
            c_base = security._https_context_for(base, bypass_proxy=False)
            c_bypass = security._https_context_for(base, bypass_proxy=True)
            c_private = security._https_context_for(
                security.URLSecurityPolicy(use_env_proxy=False, allow_private=True, proxy_policy="trusted"))
            c_strict = security._https_context_for(
                security.URLSecurityPolicy(use_env_proxy=False, allow_private=False, proxy_policy="strict"))
            c_envproxy = security._https_context_for(
                security.URLSecurityPolicy(use_env_proxy=True, allow_private=False, proxy_policy="trusted"))
        contexts = [c_base, c_bypass, c_private, c_strict, c_envproxy]
        self.assertEqual(len({id(c) for c in contexts}), 5)
        for c in contexts:
            self.assertEqual(c.verify_mode, ssl.CERT_REQUIRED)
            self.assertTrue(c.check_hostname)

        proxy_policy = security.URLSecurityPolicy(use_env_proxy=True, proxy_policy="trusted")
        with _env(**_proxy_env("http://proxy-user:super-secret-a@proxy-a.invalid:8080", self.ca_a)):
            c_proxy_a = security._https_context_for(proxy_policy)
        with _env(**_proxy_env("http://proxy-user:super-secret-b@proxy-b.invalid:8080", self.ca_a)):
            c_proxy_b = security._https_context_for(proxy_policy)
        self.assertIsNot(c_proxy_a, c_proxy_b)
        self.assertNotIn("super-secret", repr(security._SSL_CONTEXT_CACHE.keys()))
        self.assertNotIn("proxy-a", repr(security._SSL_CONTEXT_CACHE.keys()))

    def test_concurrent_first_use_builds_exactly_one_context(self):
        policy = security.URLSecurityPolicy(use_env_proxy=False)
        orig_create = ssl.create_default_context
        calls: list[float] = []
        calls_lock = threading.Lock()

        def slow_create(*args, **kwargs):
            with calls_lock:
                calls.append(time.perf_counter())
            time.sleep(0.02)
            return orig_create(*args, **kwargs)

        workers = 16
        barrier = threading.Barrier(workers)
        with _env(SSL_CERT_FILE=str(self.ca_a), SSL_CERT_DIR=None, SSLKEYLOGFILE=None), \
                patch.object(ssl, "create_default_context", side_effect=slow_create):
            def worker(_index):
                barrier.wait(timeout=5)
                return security._https_context_for(policy)

            with ThreadPoolExecutor(max_workers=workers) as pool:
                contexts = list(pool.map(worker, range(workers)))
        self.assertEqual(len(calls), 1)
        self.assertEqual(len({id(c) for c in contexts}), 1)
        self.assertEqual(contexts[0].verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(contexts[0].check_hostname)
        info = security.ssl_context_cache_info()
        self.assertEqual(info["creations"], 1)
        self.assertEqual(info["hits"], workers - 1)

    def test_failed_or_unverified_context_is_not_cached(self):
        policy = security.URLSecurityPolicy(use_env_proxy=False)
        orig_create = ssl.create_default_context
        attempts = {"count": 0}

        def flaky(*args, **kwargs):
            attempts["count"] += 1
            if attempts["count"] == 1:
                raise OSError("simulated CA bundle read failure")
            return orig_create(*args, **kwargs)

        with _env(SSL_CERT_FILE=str(self.ca_a), SSL_CERT_DIR=None, SSLKEYLOGFILE=None), \
                patch.object(ssl, "create_default_context", side_effect=flaky):
            with self.assertRaises(OSError):
                security._https_context_for(policy)
            self.assertEqual(security.ssl_context_cache_info()["size"], 0)
            context = security._https_context_for(policy)
        self.assertEqual(attempts["count"], 2)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(context.check_hostname)
        self.assertEqual(security.ssl_context_cache_info()["size"], 1)

        security.clear_ssl_context_cache()
        bad = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        bad.check_hostname = False
        bad.verify_mode = ssl.CERT_NONE
        with patch.object(ssl, "create_default_context", return_value=bad), self.assertRaises(security.URLSecurityError):
            security._https_context_for(policy)
        self.assertEqual(security.ssl_context_cache_info()["size"], 0)

        half_bad = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        half_bad.check_hostname = False
        half_bad.verify_mode = ssl.CERT_REQUIRED
        with patch.object(ssl, "create_default_context", return_value=half_bad), self.assertRaises(security.URLSecurityError):
            security._https_context_for(policy)
        self.assertEqual(security.ssl_context_cache_info()["size"], 0)

    def test_lru_bound_and_live_references_survive_eviction(self):
        policy = security.URLSecurityPolicy(use_env_proxy=False)
        third = self.base / "ca-c.pem"
        third.write_bytes(self.ca_blob + b"\n\n")
        with patch.object(security, "_SSL_CONTEXT_CACHE_MAX", 2):
            with _env(SSL_CERT_FILE=str(self.ca_a), SSL_CERT_DIR=None, SSLKEYLOGFILE=None):
                c1 = security._https_context_for(policy)
            with _env(SSL_CERT_FILE=str(self.ca_b), SSL_CERT_DIR=None, SSLKEYLOGFILE=None):
                c2 = security._https_context_for(policy)
            with _env(SSL_CERT_FILE=str(self.ca_a), SSL_CERT_DIR=None, SSLKEYLOGFILE=None):
                self.assertIs(security._https_context_for(policy), c1)
            with _env(SSL_CERT_FILE=str(third), SSL_CERT_DIR=None, SSLKEYLOGFILE=None):
                c3 = security._https_context_for(policy)
            info = security.ssl_context_cache_info()
            self.assertEqual(info["size"], 2)
            self.assertEqual(info["evictions"], 1)
            self.assertEqual(c2.verify_mode, ssl.CERT_REQUIRED)
            with _env(SSL_CERT_FILE=str(self.ca_b), SSL_CERT_DIR=None, SSLKEYLOGFILE=None):
                c2_again = security._https_context_for(policy)
            self.assertIsNot(c2_again, c2)
            self.assertIsNotNone(c3)
            self.assertIsNotNone(c1)


class _TlsHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    seen_alpn: list[str | None] = []  # noqa: RUF012 - shared test handler log

    def do_GET(self):
        selected = getattr(self.request, "selected_alpn_protocol", lambda: None)()
        type(self).seen_alpn.append(selected)
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class _TlsServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address, handler, cert: Path, key: Path):
        self.server_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.server_ssl.load_cert_chain(str(cert), str(key))
        self.server_ssl.set_alpn_protocols(["http/1.1"])
        super().__init__(server_address, handler)

    def finish_request(self, request, client_address):
        try:
            conn = self.server_ssl.wrap_socket(request, server_side=True)
        except Exception:  # noqa: BLE001 - TLS handshake failure closes socket in test server
            try:
                request.close()
            except OSError:
                pass
            return
        try:
            super().finish_request(conn, client_address)
        except Exception:  # noqa: BLE001, S110 - ignore aborted TLS client probes in test server
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass


def _make_openssl_cert(directory: Path, name: str, cn: str, san: str) -> tuple[Path, Path]:
    cert, key = directory / f"{name}.pem", directory / f"{name}.key"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", str(key), "-out", str(cert), "-days", "1",
         "-subj", f"/CN={cn}", "-addext", f"subjectAltName={san}"],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    return cert, key


class TlsEndToEndVerificationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory(prefix="omni-qa-tls-e2e-")
        base = Path(cls._tmp.name)
        try:
            cls.good_cert, good_key = _make_openssl_cert(
                base, "good", "localhost", "IP:127.0.0.1,DNS:localhost")
            cls.wrong_host_cert, wrong_key = _make_openssl_cert(
                base, "wronghost", "wronghost.local", "DNS:wronghost.local")
        except Exception as exc:  # noqa: BLE001  # pragma: no cover - depends on host tooling
            cls._tmp.cleanup()
            raise unittest.SkipTest(f"openssl unavailable for local TLS fixture: {exc}")
        cls.servers = []
        cls.good_port = cls._start(base, "good-srv", cls.good_cert, good_key)
        cls.wrong_port = cls._start(base, "wrong-srv", cls.wrong_host_cert, wrong_key)

    @classmethod
    def _start(cls, base: Path, name: str, cert: Path, key: Path) -> int:
        server = _TlsServer(("127.0.0.1", 0), _TlsHandler, cert, key)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        server._thread = thread
        cls.servers.append(server)
        return int(server.server_address[1])

    @classmethod
    def tearDownClass(cls):
        for server in getattr(cls, "servers", []):
            server.shutdown()
            server.server_close()
        cls._tmp.cleanup()

    def test_real_https_keeps_chain_and_hostname_verification_with_shared_context(self):
        policy = security.URLSecurityPolicy(allow_private=True, use_env_proxy=False)
        good_url = f"https://127.0.0.1:{self.good_port}/ok"
        bad_url = f"https://127.0.0.1:{self.wrong_port}/ok"
        with _env(SSL_CERT_FILE=str(self.good_cert), SSL_CERT_DIR=None, SSLKEYLOGFILE=None):
            _TlsHandler.seen_alpn.clear()
            first = expert.http_get(good_url, policy=policy, retries=0, timeout=5)
            self.assertEqual(first.status, 200, first.error)
            self.assertEqual(first.body, b"ok")
            second = expert.http_get(good_url, policy=policy, retries=0, timeout=5)
            self.assertEqual(second.status, 200, second.error)
            info = security.ssl_context_cache_info()
            self.assertEqual(info["creations"], 1)
            self.assertEqual(_TlsHandler.seen_alpn[:2], ["http/1.1", "http/1.1"])

        # Chain verification: trusting a different CA must make the handshake fail.
        with _env(SSL_CERT_FILE=str(self.wrong_host_cert), SSL_CERT_DIR=None, SSLKEYLOGFILE=None):
            untrusted = expert.http_get(good_url, policy=policy, retries=0, timeout=5)
        self.assertIsNone(untrusted.status)
        self.assertTrue(untrusted.error)
        err = untrusted.error.lower()
        self.assertTrue("certificate" in err or "verify" in err, untrusted.error)

        # Hostname verification: chain is trusted, cert SAN does not cover 127.0.0.1.
        with _env(SSL_CERT_FILE=str(self.wrong_host_cert), SSL_CERT_DIR=None, SSLKEYLOGFILE=None):
            mismatch = expert.http_get(bad_url, policy=policy, retries=0, timeout=5)
        self.assertIsNone(mismatch.status)
        self.assertTrue(mismatch.error)
        err2 = mismatch.error.lower()
        self.assertTrue(any(word in err2 for word in ("mismatch", "hostname", "certificate")), mismatch.error)


if __name__ == "__main__":
    unittest.main()
