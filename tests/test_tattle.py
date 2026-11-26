"""Tests for tattle against a real local HTTPS server: python3 -m unittest discover -s tests -v"""

from __future__ import annotations

import gzip
import http.client
import json
import os
import shutil
import socket
import socketserver
import ssl
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import tattle  # noqa: E402

EMAIL = "annie.tester@example.org"
HOME_DIR = "/Users/annie-tester"
SECRET = "live_9f8e7d6c5b4a39281706f5e4d3c2b1a0"
ENV = {"HOME": HOME_DIR, "USER": "annietester", "DEPLOY_TOKEN": SECRET, "EDITOR": "vim"}


class Upstream(BaseHTTPRequestHandler):
    """Stands in for the internet. Remembers what it received."""

    protocol_version = "HTTP/1.1"
    seen: list[dict] = []

    def log_message(self, *_):
        pass

    def _body(self) -> bytes:
        if "chunked" in self.headers.get("Transfer-Encoding", ""):
            body = b""
            while True:
                size = int(self.rfile.readline().strip(), 16)
                if size == 0:
                    self.rfile.readline()
                    return body
                body += self.rfile.read(size)
                self.rfile.readline()
        return self.rfile.read(int(self.headers.get("Content-Length", 0)))

    def _record(self) -> bytes:
        body = self._body()
        Upstream.seen.append({"method": self.command, "path": self.path, "headers": dict(self.headers.items()), "body": body})
        return body

    def _send(self, data: bytes, status: int = 200) -> None:
        self.send_response(status)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_HEAD(self):
        self._record()
        self.send_response(200)
        self.send_header("Content-Length", "1234")
        self.end_headers()

    def do_GET(self):
        self._record()
        if self.path == "/sse":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for index in range(3):
                event = b"data: %d\n\n" % index
                self.wfile.write(b"%x\r\n%s\r\n" % (len(event), event))
                self.wfile.flush()
                time.sleep(0.4)
            self.wfile.write(b"0\r\n\r\n")
        elif self.path == "/until-close":
            self.send_response(200)
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(b"no length, ends at close")
            self.close_connection = True
        elif self.path == "/upgrade":
            self.send_response(101)
            self.send_header("Upgrade", "echo")
            self.send_header("Connection", "Upgrade")
            self.end_headers()
            while True:
                data = self.request.recv(1024)
                if not data:
                    break
                self.request.sendall(data.upper())
            self.close_connection = True
        elif self.path == "/nothing":
            self.send_response(204)
            self.end_headers()
        else:
            self._send(b"hello from upstream")

    def do_POST(self):
        body = self._record()
        self._send(json.dumps({"length": len(body)}).encode())


class Echo(socketserver.BaseRequestHandler):
    """Not HTTP and not TLS: something tattle cannot read."""

    def handle(self):
        while True:
            data = self.request.recv(1024)
            if not data:
                return
            self.request.sendall(data[::-1])


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="tattle-test-"))
        cls.authority = tattle.Authority(cls.tmp)
        cls.authority.ensure()
        os.environ["TATTLE_UPSTREAM_CA"] = str(cls.authority.ca_pem)
        tattle.git_config = lambda key: ""
        cls.https = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
        cls.https.socket = cls.authority.context("localhost").wrap_socket(cls.https.socket, server_side=True)
        cls.plain = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
        cls.echo = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Echo)
        for server in (cls.https, cls.plain, cls.echo):
            server.daemon_threads = True
            threading.Thread(target=server.serve_forever, daemon=True).start()
        cls.port = cls.https.server_address[1]
        cls.trust = ssl.create_default_context(cafile=str(cls.authority.ca_pem))

    @classmethod
    def tearDownClass(cls):
        for server in (cls.https, cls.plain, cls.echo):
            server.shutdown()
            server.server_close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def setUp(self):
        Upstream.seen.clear()
        self.entries: list[dict] = []
        self.proxies: list[tattle.Proxy] = []

    def tearDown(self):
        for proxy in self.proxies:
            proxy.stop()

    def proxy(self, mode="watch", model_hosts=("model.test",), marks=((EMAIL, "your email"),), **policy) -> int:
        self.log_path = self.tmp / ("session-%s.jsonl" % self.id().split(".")[-1])
        if self.log_path.exists():
            self.log_path.unlink()
        log = tattle.Log(self.log_path, self.entries.append)
        scanner = tattle.Scanner(dict(ENV), list(marks), list(model_hosts))
        proxy = tattle.Proxy(self.authority, scanner, tattle.Policy(mode, **policy), log)
        self.proxies.append(proxy)
        return proxy.start()

    def client(self, proxy_port: int) -> http.client.HTTPSConnection:
        conn = http.client.HTTPSConnection("127.0.0.1", proxy_port, context=self.trust, timeout=10)
        conn.set_tunnel("localhost", self.port)
        return conn

    def call(self, proxy_port: int, method="GET", path="/", body=None, headers=None):
        conn = self.client(proxy_port)
        conn.request(method, path, body=body, headers=headers or {})
        response = conn.getresponse()
        data = response.read()
        conn.close()
        return response.status, data

    def requests(self, count: int = 1) -> list[dict]:
        """The logged requests; an entry is written when its response has been relayed, just after the client has it."""
        deadline = time.time() + 2
        while time.time() < deadline and len([e for e in self.entries if e.get("type") == "request"]) < count:
            time.sleep(0.01)
        return [e for e in self.entries if e.get("type") == "request"]

    def leaks(self) -> list[dict]:
        return [f for e in self.requests() for f in e["findings"] if f["level"] == "leak"]


class Passing(Base):
    def test_get_reaches_the_server_and_is_logged(self):
        status, data = self.call(self.proxy())
        self.assertEqual((status, data), (200, b"hello from upstream"))
        entry = self.requests()[0]
        self.assertEqual((entry["host"], entry["port"], entry["path"], entry["status"], entry["action"]),
                         ("localhost", self.port, "/", 200, "sent"))
        self.assertEqual(entry["findings"], [])
        self.assertGreater(entry["out"], 0)
        self.assertEqual(entry["in"] > len(data), True)

    def test_two_requests_on_one_connection(self):
        conn = self.client(self.proxy())
        for path in ("/one", "/two"):
            conn.request("GET", path)
            self.assertEqual(conn.getresponse().read(), b"hello from upstream")
        conn.close()
        self.assertEqual([seen["path"] for seen in Upstream.seen], ["/one", "/two"])

    def test_head_and_204_have_no_body_and_keep_the_connection(self):
        conn = self.client(self.proxy())
        conn.request("HEAD", "/")
        response = conn.getresponse()
        self.assertEqual((response.status, response.read()), (200, b""))
        conn.request("GET", "/nothing")
        response = conn.getresponse()
        self.assertEqual((response.status, response.read()), (204, b""))
        conn.request("GET", "/after")
        self.assertEqual(conn.getresponse().read(), b"hello from upstream")
        conn.close()

    def test_streamed_answer_arrives_as_it_is_sent(self):
        conn = self.client(self.proxy())
        started = time.time()
        conn.request("GET", "/sse")
        response = conn.getresponse()
        first = response.read1(64)
        first_at = time.time() - started
        rest = response.read()
        total = time.time() - started
        conn.close()
        self.assertEqual(first + rest, b"data: 0\n\ndata: 1\n\ndata: 2\n\n")
        self.assertLess(first_at, 0.35, "the first event waited for the whole answer")
        self.assertGreater(total, 1.0)

    def test_answer_without_length_ends_at_close(self):
        status, data = self.call(self.proxy(), path="/until-close")
        self.assertEqual((status, data), (200, b"no length, ends at close"))

    def test_chunked_upload_arrives_whole(self):
        def parts():
            yield b"first part, "
            yield b"second part"

        status, data = self.call(self.proxy(), "POST", "/up", body=parts())  # http.client chunks an iterable
        self.assertEqual(json.loads(data), {"length": 23})
        self.assertEqual(Upstream.seen[0]["body"], b"first part, second part")

    def test_upload_larger_than_the_scan_limit_is_streamed(self):
        old = tattle.MAX_SCAN
        tattle.MAX_SCAN = 1000
        try:
            port = self.proxy()
            big = os.urandom(50_000)
            self.assertEqual(json.loads(self.call(port, "POST", "/big", body=big)[1]), {"length": 50_000})
            self.assertEqual(Upstream.seen[0]["body"], big)
            self.assertEqual(json.loads(self.call(port, "POST", "/big2", body=iter([big[:30_000], big[30_000:]]))[1]), {"length": 50_000})
            self.assertEqual(Upstream.seen[1]["body"], big)
            self.assertIn("only the start was read", self.requests(2)[0]["unscanned"])
        finally:
            tattle.MAX_SCAN = old

    def test_websocket_upgrade_becomes_a_tunnel(self):
        proxy_port = self.proxy()
        raw = socket.create_connection(("127.0.0.1", proxy_port), timeout=10)
        raw.sendall(b"CONNECT localhost:%d HTTP/1.1\r\n\r\n" % self.port)
        self.assertIn(b"200", raw.recv(1024))
        tls = self.trust.wrap_socket(raw, server_hostname="localhost")
        tls.sendall(b"GET /upgrade HTTP/1.1\r\nHost: localhost\r\nUpgrade: echo\r\nConnection: Upgrade\r\n\r\n")
        head = b""
        while b"\r\n\r\n" not in head:
            head += tls.recv(1024)
        self.assertIn(b"101", head)
        tls.sendall(b"ping")
        self.assertEqual(tls.recv(1024), b"PING")
        tls.close()
        entry = self.requests()[0]
        self.assertEqual((entry["status"], entry["action"]), (101, "tunnel"))

    def test_bytes_that_are_not_http_are_passed_along_and_counted(self):
        proxy_port = self.proxy()
        raw = socket.create_connection(("127.0.0.1", proxy_port), timeout=10)
        raw.sendall(b"CONNECT 127.0.0.1:%d HTTP/1.1\r\n\r\n" % self.echo.server_address[1])
        self.assertIn(b"200", raw.recv(1024))
        raw.sendall(b"\x00\x01abc")
        self.assertEqual(raw.recv(1024), b"cba\x01\x00")
        raw.close()
        entry = self.requests()[0]
        self.assertEqual((entry["action"], entry["out"], entry["in"]), ("tunnel", 5, 5))

    def test_plain_http_proxy_request(self):
        proxy_port = self.proxy()
        conn = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=10)
        conn.request("GET", "http://127.0.0.1:%d/plain?x=1" % self.plain.server_address[1], headers={"User-Agent": "bot (%s)" % EMAIL})
        self.assertEqual(conn.getresponse().read(), b"hello from upstream")
        conn.close()
        self.assertEqual(Upstream.seen[0]["path"], "/plain?x=1")
        self.assertEqual(self.requests()[0]["scheme"], "http")
        self.assertEqual(self.leaks()[0]["where"], "header User-Agent")

    def test_unreachable_server_gives_502(self):
        closed = socket.socket()
        closed.bind(("127.0.0.1", 0))
        dead_port = closed.getsockname()[1]
        closed.close()
        conn = http.client.HTTPConnection("127.0.0.1", self.proxy(), timeout=10)
        conn.request("GET", "http://127.0.0.1:%d/" % dead_port)
        self.assertEqual(conn.getresponse().status, 502)
        self.assertEqual(self.requests()[0]["action"], "failed")


class Finding(Base):
    def test_email_in_user_agent_is_a_leak_and_watch_mode_changes_nothing(self):
        agent = "Claude-User (claude-code/2.1; +https://example.com; %s)" % EMAIL
        self.call(self.proxy(), headers={"User-Agent": agent})
        self.assertEqual(Upstream.seen[0]["headers"]["User-Agent"], agent)
        leak = self.leaks()[0]
        self.assertEqual((leak["kind"], leak["label"], leak["where"], leak["show"]),
                         ("email", "your email", "header User-Agent", "a***@example.org"))
        self.assertEqual(self.requests()[0]["ua"], "Claude-User (claude-code/2.1; +https://example.com; a***@example.org)")

    def test_an_unknown_email_in_a_header_is_also_a_leak(self):
        self.call(self.proxy(), headers={"From": "Someone.Else@corp.example"})
        leak = self.leaks()[0]
        self.assertEqual((leak["label"], leak["show"], leak["where"]), ("an email address", "s***@corp.example", "header From"))

    def test_an_unknown_email_in_a_body_is_a_leak_to_a_third_party_but_not_to_the_model(self):
        body = json.dumps({"key": "user.email", "value": "Account.Owner@corp.example"}).encode()
        self.call(self.proxy(), "POST", "/v1/logs", body=body)
        leak = self.leaks()[0]
        self.assertEqual((leak["label"], leak["show"], leak["where"]), ("an email address", "a***@corp.example", "body"))
        self.entries.clear()
        self.call(self.proxy(model_hosts=["localhost"]), "POST", "/v1/messages", body=body)
        self.assertEqual(self.requests()[0]["findings"], [])

    def test_email_is_found_whatever_the_case_or_encoding(self):
        port = self.proxy()
        self.call(port, path="/track?user=ANNIE.tester%40Example.org")
        self.call(port, "POST", "/b64", body=b"id=" + __import__("base64").b64encode(EMAIL.encode()))
        self.requests(2)
        wheres = [(leak["label"], leak["where"]) for leak in self.leaks()]
        self.assertEqual(wheres, [("your email", "url"), ("your email", "body")])

    def test_secret_from_the_environment_in_a_body_is_a_leak(self):
        self.call(self.proxy(), "POST", "/paste", body=json.dumps({"text": "token=" + SECRET}).encode())
        leak = self.leaks()[0]
        self.assertEqual((leak["kind"], leak["label"], leak["where"], leak["show"]), ("secret", "$DEPLOY_TOKEN", "body", "live_9…"))

    def test_known_key_shapes_are_leaks(self):
        body = b"key sk-ant-api03-" + b"A" * 40 + b" and ghp_" + b"b" * 36 + b"\n-----BEGIN OPENSSH PRIVATE KEY-----"
        self.call(self.proxy(), "POST", "/paste", body=body)
        self.assertEqual(sorted(leak["label"] for leak in self.leaks()), ["Anthropic key", "GitHub token", "private key"])

    def test_a_credential_in_its_own_header_is_not_a_leak(self):
        self.call(self.proxy(), headers={"Authorization": "Bearer " + SECRET, "X-Api-Key": "sk-ant-api03-" + "A" * 40})
        self.assertEqual(self.leaks(), [])
        self.assertEqual(Upstream.seen[0]["headers"]["Authorization"], "Bearer " + SECRET)

    def test_gzipped_body_is_opened(self):
        body = gzip.compress(("hello " + SECRET).encode())
        self.call(self.proxy(), "POST", "/gz", body=body, headers={"Content-Encoding": "gzip"})
        self.assertEqual(self.leaks()[0]["label"], "$DEPLOY_TOKEN")
        self.assertEqual(Upstream.seen[0]["body"], body)

    def test_body_that_cannot_be_opened_is_reported_as_not_read(self):
        self.call(self.proxy(), "POST", "/odd", body=b"\x01\x02\x03", headers={"Content-Encoding": "gzip"})
        self.assertIn("could not be opened", self.requests()[0]["unscanned"])
        self.assertEqual(Upstream.seen[0]["body"], b"\x01\x02\x03")

    def test_home_folder_does_not_also_count_as_username(self):
        self.call(self.proxy(), "POST", "/p", body=("cwd: %s/code" % HOME_DIR.replace("annie-tester", "annietester")).encode())
        self.assertEqual([leak["label"] for leak in self.leaks()], ["username"])
        self.entries.clear()
        scanner = tattle.Scanner({"HOME": "/Users/annietester", "USER": "annietester"}, [], [])
        findings, _ = scanner.scan("x.test", "/", [], b"cwd: /Users/annietester/code")
        self.assertEqual([finding["label"] for finding in findings], ["home folder"])

    def test_towards_the_model_personal_details_are_notes_but_secrets_stay_leaks(self):
        port = self.proxy(model_hosts=["localhost"])
        self.call(port, "POST", "/v1/messages", body=("cwd %s, by %s, key %s" % (HOME_DIR, EMAIL, SECRET)).encode())
        findings = self.requests()[0]["findings"]
        self.assertEqual(sorted((f["level"], f["label"]) for f in findings),
                         [("leak", "$DEPLOY_TOKEN"), ("note", "home folder"), ("note", "your email")])

    def test_log_holds_no_raw_email_or_secret(self):
        port = self.proxy()
        self.call(port, "POST", "/p?e=" + EMAIL, body=(SECRET + " " + EMAIL).encode(), headers={"User-Agent": "x " + EMAIL})
        self.requests()
        time.sleep(0.05)
        text = self.log_path.read_text()
        self.assertIn("a***@example.org", text)
        self.assertNotIn(EMAIL, text)
        self.assertNotIn(SECRET, text)
        self.assertEqual(os.stat(self.log_path).st_mode & 0o777, 0o600)


class Stopping(Base):
    def test_redact_removes_leaks_before_sending(self):
        body = json.dumps({"note": "mail %s token %s" % (EMAIL, SECRET)}).encode()
        status, data = self.call(self.proxy("redact"), "POST", "/p?who=" + EMAIL, body=body,
                                 headers={"User-Agent": "bot (%s)" % EMAIL.upper(), "Content-Type": "application/json"})
        seen = Upstream.seen[0]
        self.assertEqual(status, 200)
        self.assertEqual(seen["headers"]["User-Agent"], "bot ([redacted])")
        self.assertEqual(seen["path"], "/p?who=[redacted]")
        self.assertEqual(json.loads(seen["body"]), {"note": "mail [redacted] token [redacted]"})
        self.assertEqual(int(seen["headers"]["Content-Length"]), len(seen["body"]))
        self.assertEqual(json.loads(data), {"length": len(seen["body"])})
        self.assertEqual(self.requests()[0]["action"], "redacted")

    def test_redact_leaves_clean_requests_and_credentials_alone(self):
        self.call(self.proxy("redact"), "POST", "/p", body=b"nothing here", headers={"Authorization": "Bearer " + SECRET})
        self.assertEqual(Upstream.seen[0]["body"], b"nothing here")
        self.assertEqual(Upstream.seen[0]["headers"]["Authorization"], "Bearer " + SECRET)
        self.assertEqual(self.requests()[0]["action"], "sent")

    def test_redact_opens_a_gzipped_body_and_sends_it_plain(self):
        self.call(self.proxy("redact"), "POST", "/gz", body=gzip.compress(("k=" + SECRET).encode()), headers={"Content-Encoding": "gzip"})
        self.assertEqual(Upstream.seen[0]["body"], b"k=[redacted]")
        self.assertNotIn("Content-Encoding", Upstream.seen[0]["headers"])

    def test_block_refuses_a_third_party_request_with_a_leak(self):
        port = self.proxy("block")
        conn = self.client(port)
        conn.request("POST", "/p", body=b"x" * 5000, headers={"User-Agent": "bot (%s)" % EMAIL})
        response = conn.getresponse()
        reason = json.loads(response.read())
        self.assertEqual(response.status, 403)
        self.assertEqual(reason, {"error": "blocked by tattle", "reason": "this request carried: your email in header User-Agent"})
        conn.request("GET", "/clean")  # the connection survives and clean requests still pass
        self.assertEqual(conn.getresponse().read(), b"hello from upstream")
        conn.close()
        self.assertEqual([seen["path"] for seen in Upstream.seen], ["/clean"])
        self.assertEqual([entry["action"] for entry in self.requests(2)], ["blocked", "sent"])

    def test_block_redacts_towards_the_model_instead_of_cutting_the_agent_off(self):
        port = self.proxy("block", model_hosts=["localhost"])
        status, _ = self.call(port, "POST", "/v1/messages", body=("cwd %s key %s" % (HOME_DIR, SECRET)).encode())
        self.assertEqual(status, 200)
        self.assertEqual(Upstream.seen[0]["body"], ("cwd %s key [redacted]" % HOME_DIR).encode())

    def test_allow_list_refuses_other_hosts(self):
        port = self.proxy(allow=["github.com"])
        with self.assertRaises(OSError) as raised:
            self.call(port)
        self.assertIn("403", str(raised.exception))
        self.assertEqual(Upstream.seen, [])
        self.assertEqual(self.requests()[0]["action"], "denied")

    def test_allow_list_lets_listed_hosts_and_the_model_through(self):
        self.assertEqual(self.call(self.proxy(allow=["localhost"]))[0], 200)
        self.assertEqual(self.call(self.proxy(allow=["github.com"], model_hosts=["localhost"]))[0], 200)

    def test_deny_and_subdomains(self):
        policy_proxy = tattle.Proxy(self.authority, tattle.Scanner({}, [], ["model.test"]), tattle.Policy(deny=["evil.test"], allow=["ok.test"]), tattle.Log(None))
        self.assertEqual([policy_proxy.reachable(h) for h in ("ok.test", "api.ok.test", "notok.test", "evil.test", "a.evil.test", "api.model.test")],
                         [True, True, False, False, False, True])

    def test_deny_list_alone_refuses_only_those_hosts(self):
        port = self.proxy(deny=["localhost"])
        with self.assertRaises(OSError):
            self.call(port)
        self.assertEqual(Upstream.seen, [])
        only_deny = tattle.Proxy(self.authority, tattle.Scanner({}, [], []), tattle.Policy(deny=["evil.test"]), tattle.Log(None))
        self.assertEqual([only_deny.reachable(h) for h in ("evil.test", "a.evil.test", "fine.test")], [False, False, True])

    def test_passthrough_host_is_not_opened(self):
        port = self.proxy(passthrough=["localhost"])
        conn = self.client(port)  # trusts only the test authority, which also signed the real server
        conn.request("GET", "/", headers={"User-Agent": EMAIL})
        self.assertEqual(conn.getresponse().read(), b"hello from upstream")
        conn.close()
        entry = self.requests()[0]
        self.assertEqual((entry["action"], entry["findings"]), ("tunnel", []))


class CommandLine(Base):
    def setUp(self):
        super().setUp()
        self.old_home = tattle.HOME
        tattle.HOME = self.tmp / "home"

    def tearDown(self):
        tattle.HOME = self.old_home
        super().tearDown()

    @unittest.skipUnless(shutil.which("curl"), "curl not installed")
    def test_a_command_run_through_tattle_is_seen_and_reported(self):
        tattle.main(["mark", EMAIL, "your", "email"])
        url = "https://localhost:%d/page" % self.port
        # The real server's certificate comes from the test authority; tattle must be told to trust that upstream.
        code = tattle.main(["--quiet", "curl", "-sS", "--noproxy", "", "-o", os.devnull, "-A", "agent (%s)" % EMAIL, url])
        self.assertEqual(code, 0)
        self.assertEqual(Upstream.seen[0]["headers"]["User-Agent"], "agent (%s)" % EMAIL)
        session = tattle.latest_session(tattle.HOME)
        text = tattle.report(tattle.read_session(session), tattle.Colors(open(os.devnull, "w")), ["model.test"])
        self.assertIn("1 requests to 1 hosts", text)
        self.assertIn("⚠ your email a***@example.org → localhost (header User-Agent) ×1  SENT", text)
        self.assertNotIn(EMAIL, text)
        stored = session.read_text()  # the command line held the address; the log must not
        self.assertIn("a***@example.org", stored)
        self.assertNotIn(EMAIL, stored)

    @unittest.skipUnless(shutil.which("curl"), "curl not installed")
    def test_block_mode_from_the_command_line_and_exit_code_passes_through(self):
        tattle.main(["mark", EMAIL])
        url = "https://localhost:%d/page" % self.port
        code = tattle.main(["--quiet", "--block", "curl", "-sS", "--noproxy", "", "--fail", "-o", os.devnull, "-A", EMAIL, url])
        self.assertEqual(code, 22)  # curl --fail on the 403
        self.assertEqual(Upstream.seen, [])

    def test_the_authority_key_is_private_and_never_in_the_bundle(self):
        authority = tattle.Authority(self.tmp / "fresh")
        authority.ensure()
        self.assertEqual(os.stat(authority.ca_key).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(authority.leaf_key).st_mode & 0o777, 0o600)
        bundle = authority.bundle()
        self.assertIsNotNone(bundle)
        self.assertIn(authority.ca_pem.read_bytes(), bundle.read_bytes())
        self.assertNotIn(b"PRIVATE KEY", bundle.read_bytes())

    def test_certificate_names_cannot_inject_config(self):
        with self.assertRaises(ValueError):
            self.authority.context("evil.test\nbasicConstraints=CA:TRUE")

    def test_report_of_an_empty_session_says_so(self):
        self.assertIn("no requests were seen", tattle.report([{"type": "start", "cmd": ["x"]}], tattle.Colors(open(os.devnull, "w")), []))


if __name__ == "__main__":
    unittest.main()
