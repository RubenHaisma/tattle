#!/usr/bin/env python3
"""tattle: see what your coding agent sends out, and stop what it should not.

    tattle claude                 run an agent through tattle; report when it exits
    tattle --redact claude        strip personal data and secrets from requests before they leave
    tattle --block claude         refuse third-party requests that carry them (and redact towards the model)
    tattle --allow github.com,npmjs.org claude    only these hosts (plus the model provider) are reachable
    tattle --trust logs.mycompany.com claude      a host of your own: personal details sent there are not leaks
    tattle --passthrough host claude              do not open this host's TLS (for clients that pin certificates)
    tattle --keep claude          also keep what each request carried, on this machine, for `tattle show`
    tattle watch                  live view of the running session (use a second terminal)
    tattle report                 report of the last session
    tattle report --paths         the same, per endpoint instead of per host
    tattle show                   list what the last --keep session kept
    tattle show prompt            the largest request to the model, readable (or a number from the list; --raw, --full)
    tattle mark you@example.com   add something personal to look for
    tattle proxy                  only run the proxy and print the environment to use it

tattle is a local proxy. It starts on 127.0.0.1, runs your command with HTTPS_PROXY pointing at itself and reads
every request the command (and its child processes) makes. TLS is opened with a certificate authority that is created
on this machine on first run and handed to the command through environment variables only. It is never added to the
system keychain, so nothing else on the machine trusts it.

One file, Python 3.9+, standard library only. Needs the `openssl` command for certificates.
"""

from __future__ import annotations

import base64
import gzip
import ipaddress
import json
import os
import re
import select
import signal
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import zlib
from pathlib import Path
from urllib.parse import quote, urlsplit

VERSION = "0.2.0"
HOME = Path(os.environ.get("TATTLE_HOME", "~/.tattle")).expanduser()

MAX_HEAD = 256 * 1024  # request or response head
MAX_SCAN = 64 * 1024 * 1024  # larger request bodies are streamed through; only the first part is scanned
IDLE_TIMEOUT = 900  # seconds without a byte before a connection is dropped (long model answers stream, so data flows)
CONNECT_TIMEOUT = 30
PEEK_TIMEOUT = 3  # how long to wait for the client's first byte after CONNECT before treating it as an opaque tunnel

# The agent's own model provider. Personal details in a prompt to these hosts are expected (the working directory is
# in every prompt), so they are listed as notes. Secrets are always leaks, wherever they go.
MODEL_HOSTS = [
    "anthropic.com", "claude.ai", "claude.com", "openai.com", "chatgpt.com", "openrouter.ai", "x.ai", "mistral.ai",
    "groq.com", "generativelanguage.googleapis.com", "aiplatform.googleapis.com", "cloudcode-pa.googleapis.com",
]

# Headers that carry a credential to the service it belongs to. Not scanned for secrets (that is their job), still
# scanned for personal identifiers.
AUTH_HEADERS = {"authorization", "proxy-authorization", "x-api-key", "api-key", "x-goog-api-key", "cookie", "x-auth-token"}
HOP_HEADERS = {"proxy-connection", "proxy-authorization", "expect"}

SECRET_ENV_NAME = re.compile(r"KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL", re.I)
SECRET_PATTERNS = [
    ("Anthropic key", rb"sk-ant-[A-Za-z0-9_-]{24,}"),
    ("OpenAI key", rb"sk-(?:proj-)?[A-Za-z0-9_-]{40,}"),
    ("GitHub token", rb"gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,}"),
    ("AWS access key", rb"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("Slack token", rb"xox[baprs]-[A-Za-z0-9-]{20,}"),
    ("Google API key", rb"\bAIza[0-9A-Za-z_-]{35}\b"),
    ("Stripe key", rb"\b[sr]k_live_[0-9A-Za-z]{24,}"),
    ("private key", rb"-----BEGIN [A-Z ]{0,20}PRIVATE KEY-----"),
]
SECRET_RE = re.compile(b"|".join(b"(?P<p%d>%s)" % (i, pattern) for i, (_, pattern) in enumerate(SECRET_PATTERNS)))
EMAIL_RE = re.compile(rb"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})+")
REDACTED = b"[redacted]"

# What a request was for, judged by where it went. A guess from the address, good enough to split a session into
# "the conversation" and "the rest"; `tattle report --paths` shows every endpoint so the guess can be checked.
CONVERSATION_PATH = re.compile(
    r"(?:/(?:messages|chat/completions|completions|responses|complete)|/api/(?:chat|generate))$|:(?:stream)?generatecontent$", re.I)
TELEMETRY_HOSTS = [
    "datadoghq.com", "datadoghq.eu", "sentry.io", "statsig.com", "statsigapi.net", "segment.io", "segment.com",
    "posthog.com", "amplitude.com", "mixpanel.com", "honeycomb.io", "growthbook.io", "newrelic.com", "nr-data.net",
    "google-analytics.com", "app-measurement.com", "bugsnag.com", "rollbar.com", "logrocket.io",
]
TELEMETRY_PATH = re.compile(r"/v1/(?:logs|metrics|traces)$|event_logging|telemetry|analytics|/otlp|/rgstr$|/envelope/?$", re.I)
KINDS = [("conversation", "conversation with the model"), ("telemetry", "telemetry and logs"), ("other", "everything else")]


def kind_of(host: str, path: str) -> str:
    if CONVERSATION_PATH.search(path):
        return "conversation"
    if host_matches(host, TELEMETRY_HOSTS) or TELEMETRY_PATH.search(path):
        return "telemetry"
    return "other"


# ── Small helpers ─────────────────────────────────────────────────────────────


def human(n: int) -> str:
    for unit in ("B", "kB", "MB", "GB"):
        if n < 1000 or unit == "GB":
            return ("%d %s" % (n, unit)) if unit == "B" else ("%.1f %s" % (n, unit))
        n /= 1000.0
    return "%d B" % n


def mask(value: str, kind: str) -> str:
    """Enough of a value to recognise it, never enough to use it."""
    if kind == "email" and "@" in value:
        local, domain = value.split("@", 1)
        return local[:1] + "***@" + domain
    if kind == "secret":
        return value[:6] + "…" if len(value) > 12 else "…"
    if kind == "path":
        return value
    return value[:3] + "…" + value[-2:] if len(value) > 8 else value[:2] + "…"


def host_matches(host: str, suffixes: list[str]) -> bool:
    host = host.lower().rstrip(".")
    return any(host == s or host.endswith("." + s) for s in suffixes)


class Colors:
    def __init__(self, stream) -> None:
        on = stream.isatty() and not os.environ.get("NO_COLOR")
        self.red, self.yellow, self.dim, self.bold, self.green, self.off = (
            ("\033[31m", "\033[33m", "\033[2m", "\033[1m", "\033[32m", "\033[0m") if on else ("",) * 6
        )


# ── Certificates ──────────────────────────────────────────────────────────────


def openssl(args: list[str]) -> None:
    try:
        result = subprocess.run(["openssl", *args], capture_output=True, timeout=60)
    except FileNotFoundError:
        raise SystemExit("tattle needs the `openssl` command to make certificates; it was not found on PATH.")
    if result.returncode:
        raise RuntimeError("openssl %s failed: %s" % (args[0], result.stderr.decode(errors="replace")[-400:]))


class Authority:
    """A certificate authority that exists only on this machine, plus one certificate per host the agent talks to."""

    def __init__(self, home: Path) -> None:
        self.home = home
        self.ca_pem = home / "ca.pem"
        self.ca_key = home / "ca.key"
        self.leaf_key = home / "leaf.key"
        self.certs = home / "certs"
        self._contexts: dict[str, ssl.SSLContext] = {}
        self._lock = threading.Lock()

    def ensure(self) -> None:
        self.home.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.certs.mkdir(mode=0o700, exist_ok=True)
        old_mask = os.umask(0o077)  # keys are readable by the owner only
        try:
            if not (self.ca_pem.exists() and self.ca_key.exists()):
                with tempfile.NamedTemporaryFile("w", suffix=".cnf", delete=False) as config:
                    config.write(
                        "[req]\ndistinguished_name=dn\nx509_extensions=v3\nprompt=no\n"
                        "[dn]\nCN=tattle local CA %s\nO=tattle (this machine only)\n"
                        "[v3]\nbasicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n"
                        "subjectKeyIdentifier=hash\n" % socket.gethostname().split(".")[0][:30]
                    )
                try:
                    openssl(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "3650",
                             "-keyout", str(self.ca_key), "-out", str(self.ca_pem), "-config", config.name])
                finally:
                    os.unlink(config.name)
                for stale in self.certs.glob("*.pem"):  # signed by a previous authority
                    stale.unlink()
            if not self.leaf_key.exists():
                openssl(["genrsa", "-out", str(self.leaf_key), "2048"])
        finally:
            os.umask(old_mask)

    def context(self, host: str) -> ssl.SSLContext:
        with self._lock:
            if host not in self._contexts:
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.load_cert_chain(str(self._leaf(host)), str(self.leaf_key))
                context.set_alpn_protocols(["http/1.1"])
                self._contexts[host] = context
            return self._contexts[host]

    def _leaf(self, host: str) -> Path:
        if not re.fullmatch(r"[A-Za-z0-9._:-]{1,253}", host):  # the name goes into an openssl config file
            raise ValueError("refusing to make a certificate for %r" % host)
        path = self.certs / (host.replace(":", "_") + ".pem")
        if path.exists() and time.time() - path.stat().st_mtime < 300 * 86400:
            return path
        try:
            ipaddress.ip_address(host)
            san = "IP:" + host
        except ValueError:
            san = "DNS:" + host
        with tempfile.TemporaryDirectory() as tmp:
            config, ext, csr = (os.path.join(tmp, name) for name in ("req.cnf", "ext.cnf", "leaf.csr"))
            Path(config).write_text("[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=tattle\n")
            Path(ext).write_text("basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\n"
                                 "extendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\n"
                                 "authorityKeyIdentifier=keyid,issuer\nsubjectAltName=%s\n" % san)
            openssl(["req", "-new", "-key", str(self.leaf_key), "-out", csr, "-config", config])
            openssl(["x509", "-req", "-in", csr, "-CA", str(self.ca_pem), "-CAkey", str(self.ca_key), "-sha256",
                     "-set_serial", "0x" + os.urandom(12).hex(), "-days", "365", "-extfile", ext, "-out", str(path)])
        return path

    def bundle(self) -> Path | None:
        """The system's trusted roots plus our authority, for tools that take one file instead of an extra one."""
        system = system_roots()
        if system is None:
            return None
        path = self.home / "bundle.pem"
        path.write_bytes(system.read_bytes().rstrip() + b"\n" + self.ca_pem.read_bytes())
        return path


def system_roots() -> Path | None:
    candidates = [os.environ.get("SSL_CERT_FILE"), ssl.get_default_verify_paths().cafile, "/etc/ssl/cert.pem",
                  "/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt"]
    for candidate in candidates:
        if candidate and os.path.isfile(candidate) and Path(candidate).name != "bundle.pem":
            return Path(candidate)
    return None


def upstream_context() -> ssl.SSLContext:
    """How tattle itself checks the real servers: the normal trusted roots. Never our own authority."""
    context = ssl.create_default_context()
    roots = system_roots()
    if roots:
        context.load_verify_locations(str(roots))
    extra = os.environ.get("TATTLE_UPSTREAM_CA")  # tests point this at their own server's authority
    if extra:
        context.load_verify_locations(extra)
    context.set_alpn_protocols(["http/1.1"])
    return context


# ── What counts as personal or secret ─────────────────────────────────────────


class Needle:
    def __init__(self, kind: str, label: str, value: str, exact: bool = False) -> None:
        self.kind, self.label, self.value, self.exact = kind, label, value, exact
        raw = value.encode()
        variants = {raw, quote(value, safe="").encode(), base64.b64encode(raw)}
        self.variants = sorted(variants if exact else {v.lower() for v in variants}, key=len, reverse=True)
        self.show = mask(value, kind)


def git_config(key: str) -> str:
    try:
        result = subprocess.run(["git", "config", "--global", key], capture_output=True, timeout=5)
        return result.stdout.decode(errors="replace").strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def load_marks(home: Path) -> list[tuple[str, str]]:
    path = home / "marks"
    if not path.exists():
        return []
    marks = []
    for line in path.read_text().splitlines():
        value, _, label = line.partition("\t")
        if value.strip():
            marks.append((value.strip(), label.strip() or "marked"))
    return marks


class Scanner:
    """Finds personal identifiers and secrets in a request. Values are compared, never stored: a finding carries a
    masked form only."""

    def __init__(self, env: dict[str, str], marks: list[tuple[str, str]], model_hosts: list[str], auto: bool = True) -> None:
        self.model_hosts = model_hosts
        idents: list[Needle] = []
        secrets: list[Needle] = []
        if auto:
            email, name = git_config("user.email"), git_config("user.name")
            if "@" in email:
                idents.append(Needle("email", "your email", email))
            if len(name) >= 6 and " " in name:
                idents.append(Needle("name", "your name", name))
            home = env.get("HOME") or os.path.expanduser("~")
            if len(home) >= 8:
                idents.append(Needle("path", "home folder", home))
            user = env.get("USER") or env.get("LOGNAME") or ""
            if len(user) >= 5:
                idents.append(Needle("user", "username", user))
            host = socket.gethostname().split(".")[0]
            if len(host) >= 6:
                idents.append(Needle("hostname", "computer name", host))
            for key, value in env.items():
                if SECRET_ENV_NAME.search(key) and len(value) >= 16 and not re.search(r"\s", value) and not os.path.exists(value):
                    secrets.append(Needle("secret", "$" + key, value, exact=True))
        for value, label in marks:
            idents.append(Needle("email" if EMAIL_RE.fullmatch(value.encode()) else "marked", label, value))
        # Longest first: a match is blanked before shorter needles run, so /Users/ann does not also count as "ann".
        self.idents = sorted(idents, key=lambda needle: len(needle.value), reverse=True)
        self.secrets = sorted(secrets, key=lambda needle: len(needle.value), reverse=True)

    def is_model(self, host: str) -> bool:
        return host_matches(host, self.model_hosts)

    def scan(self, host: str, target: str, headers: list[tuple[str, str]], body: bytes):
        """Returns (findings, hits). A hit is (place, variant, exact) for a leak, used by redact()."""
        third_party = not self.is_model(host)
        findings: list[dict] = []
        hits: list[tuple[str, bytes, bool]] = []

        def add(needle_kind: str, label: str, show: str, where: str, place: str, variant: bytes, exact: bool, secret: bool) -> None:
            level = "leak" if secret or third_party else "note"
            findings.append({"level": level, "kind": needle_kind, "label": label, "show": show, "where": where})
            if level == "leak":
                hits.append((place, variant, exact))

        def look(data: bytes, where: str, place: str, secrets: bool, emails: bool) -> None:
            if not data:
                return
            lowered = data.lower()
            if secrets:
                for needle in self.secrets:
                    for variant in needle.variants:
                        if variant in data:
                            add("secret", needle.label, needle.show, where, place, variant, True, True)
                            data = data.replace(variant, b"\0")
                for match in SECRET_RE.finditer(data):
                    label = SECRET_PATTERNS[int(match.lastgroup[1:])][0]
                    add("secret", label, mask(match.group().decode(errors="replace"), "secret"), where, place, match.group(), True, True)
            for needle in self.idents:
                for variant in needle.variants:
                    if variant in lowered:
                        add(needle.kind, needle.label, needle.show, where, place, variant, False, False)
                        lowered = lowered.replace(variant, b"\0")
            if emails:
                for found in sorted(set(EMAIL_RE.findall(lowered)))[:5]:
                    add("email", "an email address", mask(found.decode(), "email"), where, place, found, False, False)

        look(target.encode("latin-1", "replace"), "url", "url", True, True)
        for index, (name, value) in enumerate(headers):
            lower = name.lower()
            if lower in ("host", "content-length"):
                continue
            look(value.encode("latin-1", "replace"), "header " + name, "h%d" % index, lower not in AUTH_HEADERS, lower not in AUTH_HEADERS)
        # An address in a header or URL is somebody's. In a body it is flagged towards third parties only: a prompt
        # to the model is full of addresses that are just code.
        look(body, "body", "body", True, third_party)
        # One line per thing per place, however often it occurs.
        unique = {(f["level"], f["kind"], f["label"], f["where"]): f for f in findings}
        return list(unique.values()), hits

    def mask_text(self, text: str) -> str:
        """Text that is about to be stored or shown (a header value, the command line) with personal parts and
        secrets masked, so it still shows where they sat."""
        data = text.encode("utf-8", "replace")
        for needle in self.secrets:
            data = data.replace(needle.value.encode(), needle.show.encode())
        data = SECRET_RE.sub(lambda m: mask(m.group().decode(errors="replace"), "secret").encode(), data)
        for needle in self.idents:
            if needle.kind != "path":
                data = re.sub(re.escape(needle.value.encode()), needle.show.encode(), data, flags=re.I)
        data = EMAIL_RE.sub(lambda m: mask(m.group().decode(), "email").encode(), data)
        return data.decode("utf-8", "replace")

    @staticmethod
    def redact(hits, target: str, headers: list[tuple[str, str]], body: bytes):
        def clean(data: bytes, place: str) -> bytes:
            for hit_place, variant, exact in hits:
                if hit_place == place:
                    data = re.sub(re.escape(variant), REDACTED, data, flags=0 if exact else re.I)
            return data

        target = clean(target.encode("latin-1", "replace"), "url").decode("latin-1")
        headers = [(name, clean(value.encode("latin-1", "replace"), "h%d" % index).decode("latin-1"))
                   for index, (name, value) in enumerate(headers)]
        return target, headers, clean(body, "body")


def decode_body(body: bytes, encoding: str):
    """The body as the server will read it, or None when it cannot be opened here."""
    encoding = encoding.strip().lower()
    if not encoding or encoding == "identity":
        return body
    try:
        if encoding in ("gzip", "x-gzip"):
            return gzip.decompress(body)
        if encoding == "deflate":
            return zlib.decompress(body)
        if encoding == "zstd":
            try:
                from compression import zstd  # Python 3.14+
            except ImportError:
                import zstandard as zstd  # type: ignore
            return zstd.decompress(body)
    except Exception:  # noqa: BLE001 - not what it claims to be, or no decoder on this Python
        return None
    return None


# ── Session log ───────────────────────────────────────────────────────────────


class Log:
    def __init__(self, path: Path | None, echo=None) -> None:
        self.path, self.echo = path, echo
        self._lock = threading.Lock()
        self._next = 0
        if path:
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            self._file = os.fdopen(os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600), "a", encoding="utf-8")

    def write(self, entry: dict) -> None:
        with self._lock:
            self._next += 1
            entry = {"t": round(time.time(), 3), "n": self._next, **entry}
            if self.path:
                self._file.write(json.dumps(entry, ensure_ascii=False) + "\n")
                self._file.flush()
            if self.echo:
                self.echo(entry)


class Keep:
    """--keep: what each request carried, as it was sent, in a folder only the owner can read. Unlike the log this
    holds real content, which is the point: it is how you read your own prompt. Credentials in auth headers are
    left out."""

    def __init__(self, folder: Path) -> None:
        self.folder = folder
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._next = 0

    def store(self, method: str, scheme: str, host: str, target: str, headers: list[tuple[str, str]], body: bytes) -> int:
        with self._lock:
            self._next += 1
            number = self._next
        head = ["%s %s://%s%s" % (method, scheme, host, target)]
        head += ["%s: %s" % (name, "[credential, not kept]" if name.lower() in AUTH_HEADERS else value) for name, value in headers]
        with os.fdopen(os.open(str(self.folder / str(number)), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as handle:
            handle.write("\n".join(head).encode("utf-8", "replace") + b"\n\n" + body)
        return number


# ── The proxy ─────────────────────────────────────────────────────────────────


class Closed(Exception):
    pass


class Conn:
    """A socket with a read buffer: read a head, a line, an exact count, or whatever is there."""

    def __init__(self, sock: socket.socket) -> None:
        self.sock, self.buf = sock, b""

    def _fill(self) -> bool:
        data = self.sock.recv(65536)
        self.buf += data
        return bool(data)

    def head(self):
        """Bytes up to the blank line (exclusive). None when the peer closed before sending anything."""
        while b"\r\n\r\n" not in self.buf:
            if len(self.buf) > MAX_HEAD:
                raise Closed("head too large")
            if not self._fill():
                if self.buf:
                    raise Closed("closed inside a head")
                return None
        head, self.buf = self.buf.split(b"\r\n\r\n", 1)
        return head

    def line(self) -> bytes:
        while b"\n" not in self.buf:
            if len(self.buf) > MAX_HEAD or not self._fill():
                raise Closed("closed inside a line")
        line, self.buf = self.buf.split(b"\n", 1)
        return line + b"\n"

    def some(self, limit: int = 65536) -> bytes:
        if not self.buf and not self._fill():
            return b""
        data, self.buf = self.buf[:limit], self.buf[limit:]
        return data

    def exactly(self, count: int):
        while count > 0:
            data = self.some(min(count, 65536))
            if not data:
                raise Closed("closed inside a body")
            count -= len(data)
            yield data

    def chunks(self, raw: bool):
        """A chunked body. raw=True yields the bytes as framed (to relay); raw=False yields the decoded data."""
        while True:
            size_line = self.line()
            try:
                size = int(size_line.split(b";")[0].strip() or b"0", 16)
            except ValueError:
                raise Closed("bad chunk size")
            if raw:
                yield size_line
            if size == 0:
                while True:  # trailers, then the blank line
                    trailer = self.line()
                    if raw:
                        yield trailer
                    if trailer in (b"\r\n", b"\n"):
                        return
            for piece in self.exactly(size):
                yield piece
            end = self.line()
            if raw:
                yield end


def parse_head(head: bytes):
    lines = head.decode("latin-1").split("\r\n")
    headers = []
    for line in lines[1:]:
        name, sep, value = line.partition(":")
        if sep:
            headers.append((name.strip(), value.strip()))
    return lines[0], headers


def header(headers: list[tuple[str, str]], name: str) -> str:
    return next((value for key, value in headers if key.lower() == name), "")


class Policy:
    def __init__(self, mode: str = "watch", allow: list[str] | None = None, deny: list[str] | None = None,
                 passthrough: list[str] | None = None) -> None:
        self.mode, self.allow, self.deny, self.passthrough = mode, allow or [], deny or [], passthrough or []


class Proxy:
    def __init__(self, authority: Authority, scanner: Scanner, policy: Policy, log: Log, keep: Keep | None = None) -> None:
        self.authority, self.scanner, self.policy, self.log, self.keep = authority, scanner, policy, log, keep
        self.upstream_tls = upstream_context()
        self.server: socketserver.ThreadingTCPServer | None = None

    def start(self, port: int = 0) -> int:
        proxy = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                proxy.handle(self.request)

        class Server(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True
            request_queue_size = 128

        self.server = Server(("127.0.0.1", port), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True, name="tattle-proxy").start()
        return self.server.server_address[1]

    def stop(self) -> None:
        if self.server:
            self.server.shutdown()
            self.server.server_close()

    # A connection from the agent: either CONNECT (TLS or something opaque) or a plain http:// request.

    def handle(self, sock: socket.socket) -> None:
        sock.settimeout(IDLE_TIMEOUT)
        client = Conn(sock)
        try:
            head = client.head()
            if head is None:
                return
            first, _ = parse_head(head)
            parts = first.split(" ")
            if len(parts) < 2:
                return
            if parts[0].upper() != "CONNECT":
                client.buf = head + b"\r\n\r\n" + client.buf
                self.http(client, None, "", 0)
                return
            host, _, port_text = parts[1].rpartition(":")
            host, port = host.strip("[]").lower(), int(port_text or 443)
            if not self.reachable(host):
                sock.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                self.log.write({"type": "request", "action": "denied", "method": "CONNECT", "host": host, "port": port,
                                "path": "", "status": 403, "out": 0, "in": 0, "findings": []})
                return
            sock.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            first_byte = client.buf[:1] or self.peek(sock)
            if first_byte == b"\x16" and not host_matches(host, self.policy.passthrough):
                try:
                    tls = self.authority.context(host).wrap_socket(sock, server_side=True)
                except (ssl.SSLError, OSError) as error:
                    self.log.write({"type": "note", "host": host, "port": port, "message":
                                    "the client did not accept tattle's certificate (%s). If it pins certificates, "
                                    "let it through unread with --passthrough %s" % (getattr(error, "reason", None) or error, host)})
                    return
                sock = tls  # the wrapped socket owns the connection now; it is the one to close
                tls.settimeout(IDLE_TIMEOUT)
                self.http(Conn(tls), "https", host, port)
            elif first_byte[:1].isalpha() and not host_matches(host, self.policy.passthrough):
                self.http(client, "http", host, port)  # plain HTTP inside a tunnel
            else:
                self.tunnel(client, host, port)
        except (Closed, OSError, ValueError):
            pass
        finally:
            try:
                sock.close()
            except OSError:
                pass

    def peek(self, sock: socket.socket) -> bytes:
        """The client's first byte without consuming it; empty when the server is expected to speak first (ssh)."""
        sock.settimeout(PEEK_TIMEOUT)
        try:
            return sock.recv(1, socket.MSG_PEEK)
        except (socket.timeout, OSError):
            return b""
        finally:
            sock.settimeout(IDLE_TIMEOUT)

    def reachable(self, host: str) -> bool:
        if host_matches(host, self.policy.deny):
            return False
        if self.policy.allow:
            return host_matches(host, self.policy.allow) or self.scanner.is_model(host)
        return True

    def tunnel(self, client: Conn, host: str, port: int) -> None:
        """Bytes we cannot read (ssh, pinned TLS, a websocket after its handshake): passed along and counted."""
        started = time.time()
        try:
            upstream = socket.create_connection((host, port), timeout=CONNECT_TIMEOUT)
        except OSError as error:
            self.log.write({"type": "request", "action": "failed", "method": "TUNNEL", "host": host, "port": port, "path": "",
                            "status": 502, "out": 0, "in": 0, "findings": [], "error": str(error)})
            return
        sent, received = self.pipe(client, Conn(upstream))
        self.log.write({"type": "request", "action": "tunnel", "method": "TUNNEL", "host": host, "port": port, "path": "",
                        "status": 0, "out": sent, "in": received, "findings": [], "ms": int((time.time() - started) * 1000)})

    @staticmethod
    def pipe(client: Conn, upstream: Conn) -> tuple[int, int]:
        sent = received = 0
        try:
            if client.buf:
                upstream.sock.sendall(client.buf)
                sent += len(client.buf)
            if upstream.buf:
                client.sock.sendall(upstream.buf)
                received += len(upstream.buf)
            sockets = [client.sock, upstream.sock]
            while True:
                # A TLS socket can hold decrypted bytes that select() does not see.
                ready = [s for s in sockets if isinstance(s, ssl.SSLSocket) and s.pending()]
                if not ready:
                    ready, _, _ = select.select(sockets, [], [], IDLE_TIMEOUT)
                if not ready:
                    break
                for source in ready:
                    try:
                        data = source.recv(65536)
                    except ssl.SSLWantReadError:
                        continue
                    if not data:
                        return sent, received
                    if source is client.sock:
                        upstream.sock.sendall(data)
                        sent += len(data)
                    else:
                        client.sock.sendall(data)
                        received += len(data)
        except OSError:
            pass
        finally:
            try:
                upstream.sock.close()
            except OSError:
                pass
        return sent, received

    # HTTP/1.1 requests on one client connection, one after another.

    def http(self, client: Conn, scheme, host: str, port: int) -> None:
        upstream = None
        upstream_key = None
        try:
            while True:
                head = client.head()
                if head is None:
                    return
                first, headers = parse_head(head)
                parts = first.split(" ")
                if len(parts) != 3:
                    return
                method, target = parts[0].upper(), parts[1]
                req_scheme, req_host, req_port = scheme, host, port
                if scheme is None:  # a plain proxy request: GET http://host/path
                    url = urlsplit(target)
                    if url.scheme != "http" or not url.hostname:
                        client.sock.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nContent-Length: 55\r\n"
                                            b"Connection: close\r\n\r\ntattle is a proxy. Run your agent with: tattle <command>\n")
                        return
                    req_scheme, req_host, req_port = "http", url.hostname.lower(), url.port or 80
                    target = (url.path or "/") + ("?" + url.query if url.query else "")
                    if not self.reachable(req_host):
                        self.discard(client, headers)
                        client.sock.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                        self.log.write({"type": "request", "action": "denied", "method": method, "host": req_host, "port": req_port,
                                        "path": target.split("?")[0], "status": 403, "out": 0, "in": 0, "findings": []})
                        continue
                key = (req_scheme, req_host, req_port)
                if upstream is not None and key != upstream_key:
                    upstream.sock.close()
                    upstream = None
                upstream_key = key
                upstream, keep = self.exchange(client, upstream, method, target, headers, req_scheme, req_host, req_port)
                if not keep:
                    return
        finally:
            if upstream is not None:
                try:
                    upstream.sock.close()
                except OSError:
                    pass

    @staticmethod
    def discard(client: Conn, headers) -> None:
        if "chunked" in header(headers, "transfer-encoding").lower():
            for _ in client.chunks(raw=False):
                pass
        else:
            for _ in client.exactly(int(header(headers, "content-length") or 0)):
                pass

    def connect(self, scheme: str, host: str, port: int) -> Conn:
        sock = socket.create_connection((host, port), timeout=CONNECT_TIMEOUT)
        if scheme == "https":
            sock = self.upstream_tls.wrap_socket(sock, server_hostname=host)
        sock.settimeout(IDLE_TIMEOUT)
        return Conn(sock)

    def exchange(self, client: Conn, upstream, method: str, target: str, headers, scheme: str, host: str, port: int):
        """One request and its response. Returns (upstream connection or None, keep the client connection)."""
        started = time.time()
        entry = {"type": "request", "action": "sent", "method": method, "scheme": scheme, "host": host, "port": port,
                 "path": target.split("?")[0][:300], "status": 0, "out": 0, "in": 0, "findings": []}
        if "100-continue" in header(headers, "expect").lower():
            client.sock.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")

        # Read the body. Up to MAX_SCAN is held and scanned; anything beyond that is streamed through unread.
        chunked = "chunked" in header(headers, "transfer-encoding").lower()
        length = int(header(headers, "content-length") or 0)
        pieces = client.chunks(raw=False) if chunked else client.exactly(length)
        held, held_size, streaming = [], 0, False
        for piece in pieces:
            held.append(piece)
            held_size += len(piece)
            if held_size > MAX_SCAN:
                streaming = True
                break
        body = b"".join(held)

        encoding = header(headers, "content-encoding")
        readable = decode_body(body, encoding) if not streaming else None
        if streaming:
            entry["unscanned"] = "body larger than %s, only the start was read" % human(MAX_SCAN)
        elif readable is None:
            entry["unscanned"] = "body is %s-encoded and could not be opened" % encoding
        findings, hits = self.scanner.scan(host, target, headers, readable if readable is not None else body)
        entry["findings"] = findings
        leaks = [finding for finding in findings if finding["level"] == "leak"]
        user_agent = header(headers, "user-agent")

        if leaks and self.policy.mode == "block" and not self.scanner.is_model(host):
            if streaming:
                for _ in pieces:
                    pass
            reason = json.dumps({"error": "blocked by tattle", "reason": "this request carried: " + ", ".join(
                sorted({"%s in %s" % (leak["label"], leak["where"]) for leak in leaks}))}).encode()
            client.sock.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n" % len(reason) + reason)
            entry.update(action="blocked", status=403, ms=int((time.time() - started) * 1000))
            self.log.write(entry)
            return upstream, True
        if leaks and self.policy.mode in ("redact", "block") and not streaming:
            target, headers, cleaned = self.scanner.redact(hits, target, headers, readable if readable is not None else body)
            if readable is not None and encoding and cleaned != readable:
                headers = [(k, v) for k, v in headers if k.lower() != "content-encoding"]  # sent opened, since it changed
                body = cleaned
            elif readable is not None and not encoding:
                body = cleaned
            entry["action"] = "redacted"
            user_agent = header(headers, "user-agent")
        if user_agent:
            entry["ua"] = self.scanner.mask_text(user_agent)[:200]
        if self.keep:  # after redaction: what is kept is what was sent
            opened = decode_body(body, header(headers, "content-encoding"))
            entry["kept"] = self.keep.store(method, scheme, host, target, headers, body if opened is None else opened)

        # Send it on.
        out_headers = [(k, v) for k, v in headers if k.lower() not in HOP_HEADERS]
        if not streaming:
            out_headers = [(k, v) for k, v in out_headers if k.lower() not in ("content-length", "transfer-encoding")]
            if body or chunked or header(headers, "content-length"):
                out_headers.append(("Content-Length", str(len(body))))
        request = ("%s %s HTTP/1.1\r\n" % (method, target) + "".join("%s: %s\r\n" % pair for pair in out_headers) + "\r\n").encode("latin-1")
        entry["out"] = len(request) + len(body)
        response_head = None
        try:
            for attempt in (0, 1):
                reused = upstream is not None
                if upstream is None:
                    upstream = self.connect(scheme, host, port)
                try:
                    first = (b"%x\r\n" % len(body) + body + b"\r\n") if streaming and chunked else body
                    upstream.sock.sendall(request + first)
                    if streaming:
                        for piece in pieces:
                            framed = (b"%x\r\n" % len(piece) + piece + b"\r\n") if chunked else piece
                            upstream.sock.sendall(framed)
                            entry["out"] += len(piece)
                        if chunked:
                            upstream.sock.sendall(b"0\r\n\r\n")
                    response_head = upstream.head()
                except (OSError, Closed):
                    response_head = None
                if response_head is not None or not reused or streaming or attempt:
                    break
                upstream.sock.close()  # a kept-alive connection the server had already dropped: once more on a new one
                upstream = None
            if response_head is None:
                raise OSError("the server closed the connection without answering")
        except (OSError, ssl.SSLError) as error:
            message = ("tattle could not reach %s: %s\n" % (host, error)).encode()
            try:
                client.sock.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n"
                                    b"Connection: close\r\n\r\n" % len(message) + message)
            except OSError:
                pass
            entry.update(action="failed", status=502, error=str(error), ms=int((time.time() - started) * 1000))
            self.log.write(entry)
            if upstream is not None:
                upstream.sock.close()
            return None, False

        # Relay the response as it arrives, so streamed answers stay streamed.
        keep = "close" not in header(headers, "connection").lower()
        try:
            while True:
                status_line, response_headers = parse_head(response_head)
                status = int(status_line.split(" ")[1])
                client.sock.sendall(response_head + b"\r\n\r\n")
                entry["in"] += len(response_head) + 4
                if status == 101:  # websocket: from here on bytes we do not read
                    entry["status"] = status
                    sent, received = self.pipe(client, upstream)
                    entry["out"] += sent
                    entry["in"] += received
                    entry["action"] = "tunnel" if entry["action"] == "sent" else entry["action"]
                    upstream, keep = None, False
                    return None, False
                if 100 <= status < 200:
                    response_head = upstream.head()
                    if response_head is None:
                        raise Closed("closed after an interim response")
                    continue
                break
            entry["status"] = status
            if "close" in header(response_headers, "connection").lower():
                keep = False
            if method == "HEAD" or status in (204, 304):
                parts = iter(())
            elif "chunked" in header(response_headers, "transfer-encoding").lower():
                parts = upstream.chunks(raw=True)
            elif header(response_headers, "content-length"):
                parts = upstream.exactly(int(header(response_headers, "content-length")))
            else:
                keep = False  # the body ends when the server closes

                def until_close():
                    while True:
                        data = upstream.some()
                        if not data:
                            return
                        yield data

                parts = until_close()
            for data in parts:
                client.sock.sendall(data)
                entry["in"] += len(data)
        except (OSError, Closed, ValueError, IndexError) as error:
            entry["error"] = str(error) or error.__class__.__name__
            keep = False
        finally:
            entry["ms"] = int((time.time() - started) * 1000)
            self.log.write(entry)
        if not keep and upstream is not None:
            upstream.sock.close()
            upstream = None
        return upstream, keep


# ── Reading a session back ────────────────────────────────────────────────────


def read_session(path: Path) -> list[dict]:
    entries = []
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            try:
                entries.append(json.loads(line))
            except ValueError:
                continue
    return entries


def format_line(entry: dict, colors: Colors) -> str:
    stamp = time.strftime("%H:%M:%S", time.localtime(entry.get("t", 0)))
    if entry.get("type") == "note":
        return "%s  %s%s: %s%s" % (stamp, colors.yellow, entry.get("host", ""), entry.get("message", ""), colors.off)
    if entry.get("type") != "request":
        return ""
    leaks = [f for f in entry.get("findings", []) if f["level"] == "leak"]
    action = entry.get("action", "sent")
    tag = {"blocked": colors.red + "BLOCKED" + colors.off, "denied": colors.red + "DENIED " + colors.off,
           "redacted": colors.green + "redacted" + colors.off, "failed": colors.yellow + "failed" + colors.off,
           "tunnel": colors.dim + "unread" + colors.off}.get(action, "")
    line = "%s  %-7s %s%s  %s%s %s↑ %s↓%s  %s" % (
        stamp, entry.get("method", ""), entry.get("host", ""), entry.get("path", "")[:60], colors.dim,
        entry.get("status") or "-", human(entry.get("out", 0)), human(entry.get("in", 0)), colors.off, tag)
    for leak in leaks:
        line += "\n          %s⚠ %s %s in %s%s" % (colors.red, leak["label"], leak["show"], leak["where"], colors.off)
    if entry.get("ua") and any(f["where"].lower() == "header user-agent" for f in entry.get("findings", [])):
        line += "\n          %sUser-Agent: %s%s" % (colors.dim, entry["ua"], colors.off)
    if entry.get("unscanned"):
        line += "\n          %snot read: %s%s" % (colors.yellow, entry["unscanned"], colors.off)
    return line.rstrip()


def endpoint(path: str) -> str:
    """A path with the parts that differ per call (ids) replaced, so calls to one endpoint add up."""
    path = re.sub(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F-]{20,}", "<id>", path)
    return re.sub(r"(?<=/)(?=[^/]*\d)[A-Za-z0-9_.~-]{16,}(?=/|$)", "<id>", path)


def endpoints(requests: list[dict], colors: Colors) -> list[str]:
    rows: dict[tuple, list[int]] = {}
    for e in requests:
        row = rows.setdefault((e["host"], endpoint(e.get("path", "")), e.get("method", "")), [0, 0, 0])
        row[0] += 1
        row[1] += e.get("out", 0)
        row[2] += e.get("in", 0)
    names = {key: (key[0] + key[1])[:72] for key in rows}
    width = max([len(name) for name in names.values()] + [8])
    lines = ["  %s%-7s %-*s  %5s  %9s  %9s%s" % (colors.dim, "", width, "ENDPOINT", "REQ", "SENT", "RECEIVED", colors.off)]
    for key, (count, sent, received) in sorted(rows.items(), key=lambda item: -item[1][1]):
        kind = kind_of(key[0], key[1])
        lines.append("  %-7s %-*s  %5d  %9s  %9s  %s%s%s" % (
            key[2], width, names[key], count, human(sent), human(received), colors.dim, "" if kind == "other" else kind, colors.off))
    return lines


def report(entries: list[dict], colors: Colors, model_hosts: list[str], paths: bool = False) -> str:
    start = next((e for e in entries if e.get("type") == "start"), {})
    requests = [e for e in entries if e.get("type") == "request"]
    notes = [e for e in entries if e.get("type") == "note"]
    if not requests and not notes:
        return "tattle: no requests were seen. Does the command honour HTTPS_PROXY?"
    hosts: dict[str, dict] = {}
    leaks: dict[tuple, int] = {}
    context: dict[tuple, int] = {}
    for e in requests:
        row = hosts.setdefault(e["host"], {"n": 0, "out": 0, "in": 0, "leaks": 0, "stopped": 0, "unread": 0})
        row["n"] += 1
        row["out"] += e.get("out", 0)
        row["in"] += e.get("in", 0)
        row["stopped"] += e.get("action") in ("blocked", "denied")
        row["unread"] += e.get("action") == "tunnel" or bool(e.get("unscanned"))
        for f in e.get("findings", []):
            key = (f["label"], f["show"], e["host"], f["where"], e.get("action", "sent"))
            if f["level"] == "leak":
                row["leaks"] += 1
                leaks[key] = leaks.get(key, 0) + 1
            else:
                context[key[:4]] = context.get(key[:4], 0) + 1
    span = (entries[-1].get("t", 0) - entries[0].get("t", 0)) if entries else 0
    command = start.get("cmd") or ["session"]
    title = " ".join([os.path.basename(command[0])] + command[1:])
    title = title if len(title) <= 48 else title[:47] + "…"
    lines = ["", "%stattle%s  %s  %dm%02ds  %d requests to %d hosts  %s sent" % (
        colors.bold, colors.off, title, span // 60, span % 60, len(requests),
        len(hosts), human(sum(row["out"] for row in hosts.values()))), ""]
    width = max([len(h) for h in hosts] + [4])
    lines.append("  %s%-*s  %5s  %9s  %9s%s" % (colors.dim, width, "HOST", "REQ", "SENT", "RECEIVED", colors.off))
    for host, row in sorted(hosts.items(), key=lambda item: -item[1]["out"]):
        remark = []
        if host_matches(host, model_hosts):
            remark.append(colors.dim + ("model provider" if host_matches(host, MODEL_HOSTS) else "trusted") + colors.off)
        if row["leaks"]:
            remark.append(colors.red + "⚠ leak" + colors.off)
        if row["stopped"]:
            remark.append(colors.red + "%d stopped" % row["stopped"] + colors.off)
        if row["unread"]:
            remark.append(colors.dim + "%d not read" % row["unread"] + colors.off)
        lines.append("  %-*s  %5d  %9s  %9s  %s" % (width, host, row["n"], human(row["out"]), human(row["in"]), "  ".join(remark)))
    lines.append("")
    if paths:
        lines += endpoints(requests, colors) + [""]
    sent = {key: sum(e.get("out", 0) for e in requests if kind_of(e["host"], e.get("path", "")) == key) for key, _ in KINDS}
    total = sum(sent.values())
    if total:
        lines.append("  %sWHAT WAS SENT%s" % (colors.bold, colors.off))
        for key, label in KINDS:
            share = sent[key] / total
            lines.append("  %-27s  %9s  %3d%%  %s" % (label, human(sent[key]), round(share * 100), "█" * round(share * 24)))
        lines.append("")
    if leaks:
        lines.append("  %sLEAKS%s" % (colors.bold, colors.off))
        outcome = {"blocked": "blocked", "redacted": "removed before sending", "sent": "SENT"}
        for (label, show, host, where, action), count in sorted(leaks.items(), key=lambda item: -item[1]):
            colour = colors.red if action == "sent" else colors.green
            lines.append("  %s⚠ %s %s → %s (%s) ×%d  %s%s" % (colour, label, show, host, where, count, outcome.get(action, action), colors.off))
    else:
        lines.append("  %sNo leaks: nothing personal went to a third party and no secret left this machine.%s" % (colors.green, colors.off))
    if context:
        lines.append("")
        lines.append("  %sTO THE MODEL PROVIDER AND HOSTS YOU TRUST (expected: your prompt names your folders)%s" % (colors.dim, colors.off))
        for (label, show, host, where), count in sorted(context.items(), key=lambda item: -item[1])[:8]:
            lines.append("  %s· %s %s → %s (%s) ×%d%s" % (colors.dim, label, show, host, where, count, colors.off))
    for note in notes[:5]:
        lines.append("")
        lines.append("  %s! %s: %s%s" % (colors.yellow, note.get("host", ""), note.get("message", ""), colors.off))
    lines.append("")
    return "\n".join(lines)


def latest_session(home: Path) -> Path | None:
    sessions = sorted((home / "sessions").glob("*.jsonl"))
    return sessions[-1] if sessions else None


# ── Reading a kept request ────────────────────────────────────────────────────


def part_text(content) -> str:
    """The readable text of a message in any of the common shapes (Anthropic, OpenAI, Gemini)."""
    if isinstance(content, str):
        return content
    if isinstance(content, dict):
        content = content.get("parts") or content.get("content") or [content]
    if not isinstance(content, list):
        return ""
    out = []
    for part in content:
        if isinstance(part, str):
            out.append(part)
        elif isinstance(part, dict):
            kind = part.get("type") or ""
            if isinstance(part.get("text"), str):
                out.append(part["text"])
            elif kind in ("tool_use", "function_call") or "functionCall" in part:
                out.append("[tool call: %s]" % (part.get("name") or (part.get("functionCall") or {}).get("name") or ""))
            elif kind in ("tool_result", "function_call_output") or "functionResponse" in part:
                result = part.get("content", part.get("output", part.get("functionResponse", "")))
                out.append("[tool result, %s]" % human(len(json.dumps(result, ensure_ascii=False).encode())))
            else:
                out.append("[%s]" % (kind or "part"))
    return "\n".join(out)


def render_prompt(data: dict, limit: int) -> str:
    """A request to a model as a person would read it: the system prompt, the tools on offer, each message."""

    def clip(text: str) -> str:
        if not limit or len(text) <= limit:
            return text
        return text[:limit] + "\n… %s more (--full shows everything)" % human(len(text[limit:].encode()))

    lines = []
    if data.get("model"):
        lines.append("model: %s" % data["model"])
    system = data.get("system") or data.get("instructions") or data.get("systemInstruction") or data.get("system_instruction")
    if system:
        text = part_text(system)
        lines += ["", "── system prompt (%s)" % human(len(text.encode())), clip(text)]
    tools = data.get("tools")
    if isinstance(tools, list) and tools:
        names = [str(t.get("name") or (t.get("function") or {}).get("name") or t.get("type") or "?") for t in tools if isinstance(t, dict)]
        lines += ["", "── %d tools (%s of definitions)" % (len(names), human(len(json.dumps(tools).encode()))), ", ".join(names)]
    messages = data.get("messages") or data.get("input") or data.get("contents") or []
    if isinstance(messages, str):
        messages = [{"role": "user", "content": messages}]
    for message in messages:
        if isinstance(message, dict):
            text = part_text(message.get("content", message.get("parts", message)))
            lines += ["", "── %s (%s)" % (message.get("role") or message.get("type") or "message", human(len(text.encode()))), clip(text)]
    return "\n".join(lines)


def show(home: Path, args: list[str]) -> int:
    raw, full = "--raw" in args, "--full" in args
    wanted = next((arg for arg in args if not arg.startswith("--")), None)
    session = latest_session(home)
    folder = session.with_suffix("") if session else None
    kept = [e for e in read_session(session) if e.get("kept")] if session else []
    if not kept or not folder.is_dir():
        print("tattle: the last session kept nothing. Run it with --keep: tattle --keep <command>", file=sys.stderr)
        return 1
    if wanted is None:
        for e in kept:
            kind = kind_of(e["host"], e.get("path", ""))
            print("%5d  %-7s %-64s  %9s  %s" % (e["kept"], e.get("method", ""), (e["host"] + e.get("path", ""))[:64],
                                               human(e.get("out", 0)), "" if kind == "other" else kind))
        print("\ntattle show <number>   or   tattle show prompt")
        return 0
    if wanted == "prompt":
        # The largest one: agents also send small follow-ups, and the big request is the one that holds the conversation.
        chosen = max((e for e in kept if kind_of(e["host"], e.get("path", "")) == "conversation"), key=lambda e: e.get("out", 0), default=None)
    else:
        chosen = next((e for e in kept if str(e["kept"]) == wanted), None)
    path = folder / str(chosen["kept"]) if chosen else None
    if not path or not path.is_file():
        print("tattle: nothing kept under %r. `tattle show` lists what there is." % wanted, file=sys.stderr)
        return 1
    head, _, body = path.read_bytes().partition(b"\n\n")
    head_text = head.decode("utf-8", "replace")
    print(head_text if raw else head_text.split("\n", 1)[0])  # the headers too with --raw
    print()
    text = body.decode("utf-8", "replace")
    if not raw:
        try:
            data = json.loads(text)
        except ValueError:
            data = None
        if isinstance(data, dict) and any(key in data for key in ("messages", "contents", "input")):
            text = render_prompt(data, 0 if full else 2000)
        elif data is not None:
            text = json.dumps(data, indent=2, ensure_ascii=False)
    print(text)
    return 0


# ── Command line ──────────────────────────────────────────────────────────────


def child_env(port: int, authority: Authority) -> dict[str, str]:
    proxy = "http://127.0.0.1:%d" % port
    env = {"HTTPS_PROXY": proxy, "HTTP_PROXY": proxy, "https_proxy": proxy, "http_proxy": proxy,
           "NO_PROXY": "localhost,127.0.0.1,::1", "no_proxy": "localhost,127.0.0.1,::1",
           "NODE_EXTRA_CA_CERTS": str(authority.ca_pem), "DENO_CERT": str(authority.ca_pem),
           "NODE_USE_ENV_PROXY": "1", "TATTLE": "1"}
    bundle = authority.bundle()
    if bundle:
        for name in ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "GIT_SSL_CAINFO", "AWS_CA_BUNDLE",
                     "CARGO_HTTP_CAINFO", "PIP_CERT"):
            env[name] = str(bundle)
    return env


USAGE = __doc__.split("\n\n")[1]


def split_list(value: str) -> list[str]:
    return [item.strip().lower() for item in value.split(",") if item.strip()]


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    policy = Policy()
    model_hosts = list(MODEL_HOSTS) + split_list(os.environ.get("TATTLE_MODEL_HOSTS", ""))
    port, quiet, keep = 0, False, False
    while args and args[0].startswith("-"):
        flag = args.pop(0)
        if flag in ("-h", "--help"):
            print(__doc__.strip())
            return 0
        if flag == "--version":
            print("tattle " + VERSION)
            return 0
        if flag == "--redact":
            policy.mode = "redact"
        elif flag == "--block":
            policy.mode = "block"
        elif flag == "--quiet":
            quiet = True
        elif flag == "--keep":
            keep = True
        elif flag in ("--allow", "--deny", "--passthrough", "--model-host", "--trust", "--port") and args:
            value = args.pop(0)
            if flag == "--port":
                port = int(value)
            elif flag in ("--model-host", "--trust"):
                model_hosts += split_list(value)
            else:
                getattr(policy, flag[2:]).extend(split_list(value))
        elif flag == "--":
            break
        else:
            print("tattle: unknown option %s\n\n%s" % (flag, USAGE), file=sys.stderr)
            return 2
    if not args:
        print(__doc__.strip())
        return 2

    command = args[0]
    out = Colors(sys.stdout)
    if command == "report":
        named = [arg for arg in args[1:] if arg != "--paths"]
        path = Path(named[0]) if named else latest_session(HOME)
        if not path or not path.exists():
            print("tattle: no session yet. Run: tattle <command>", file=sys.stderr)
            return 1
        print(report(read_session(path), out, model_hosts, paths="--paths" in args))
        return 0
    if command == "show":
        return show(HOME, args[1:])
    if command == "watch":
        return watch(out)
    if command == "mark":
        if len(args) < 2:
            print("usage: tattle mark <text to look for> [label]", file=sys.stderr)
            return 2
        HOME.mkdir(mode=0o700, parents=True, exist_ok=True)
        with os.fdopen(os.open(str(HOME / "marks"), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600), "a") as marks:
            marks.write("%s\t%s\n" % (args[1], " ".join(args[2:])))
        print("tattle now looks for %s" % mask(args[1], "marked"))
        return 0

    authority = Authority(HOME)
    authority.ensure()
    session = HOME / "sessions" / ("%s-%d.jsonl" % (time.strftime("%Y%m%d-%H%M%S"), os.getpid()))
    err = Colors(sys.stderr)
    only_proxy = command == "proxy"
    echo = (lambda entry: print(format_line(entry, err), file=sys.stderr)) if only_proxy else None
    log = Log(session, echo)
    scanner = Scanner(dict(os.environ), load_marks(HOME), model_hosts)
    proxy = Proxy(authority, scanner, policy, log, Keep(session.with_suffix("")) if keep else None)
    port = proxy.start(port)
    env = child_env(port, authority)
    log.write({"type": "start", "cmd": [scanner.mask_text(arg) for arg in args], "mode": policy.mode, "port": port, "version": VERSION})

    if only_proxy:
        for name, value in env.items():
            print("export %s=%s" % (name, value))
        sys.stdout.flush()
        print("tattle is listening on 127.0.0.1:%d. Ctrl-C to stop." % port, file=sys.stderr)
        try:
            while True:  # not signal.pause(): making a certificate runs openssl, and its exit signal would end the wait
                time.sleep(3600)
        except KeyboardInterrupt:
            pass
        print(report(read_session(session), err, model_hosts), file=sys.stderr)
        return 0

    try:
        child = subprocess.Popen(args, env={**os.environ, **env})
    except OSError as error:
        print("tattle: cannot run %s: %s" % (command, error), file=sys.stderr)
        return 127
    previous = signal.signal(signal.SIGINT, signal.SIG_IGN)  # Ctrl-C belongs to the agent; we wait for it
    try:
        code = child.wait()
    finally:
        signal.signal(signal.SIGINT, previous)
    time.sleep(0.2)  # let the last responses finish logging
    log.write({"type": "end", "code": code})
    proxy.stop()
    if not quiet:
        print(report(read_session(session), err, model_hosts), file=sys.stderr)
        print("  %sfull log: %s%s" % (err.dim, session, err.off), file=sys.stderr)
        if keep:
            print("  %swhat was sent is kept on this machine: tattle show prompt%s" % (err.dim, err.off), file=sys.stderr)
        print("", file=sys.stderr)
    return code


def watch(colors: Colors) -> int:
    path = latest_session(HOME)
    if not path:
        print("tattle: no session yet. Run: tattle <command>", file=sys.stderr)
        return 1
    print("%swatching %s%s" % (colors.dim, path, colors.off))
    try:
        with open(path, encoding="utf-8") as handle:
            while True:
                line = handle.readline()
                if not line:
                    newer = latest_session(HOME)
                    if newer and newer != path:
                        return watch(colors)
                    time.sleep(0.3)
                    continue
                try:
                    entry = json.loads(line)
                except ValueError:
                    continue
                text = format_line(entry, colors)
                if text:
                    print(text, flush=True)
                if entry.get("type") == "end":
                    print("%ssession ended%s" % (colors.dim, colors.off))
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
