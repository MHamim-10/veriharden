"""A deliberately small HTTP/1.1 client: one GET, response headers only.

Why not a general HTTP library? The scanner needs exactly one thing (status
and headers) under tight rules: connect to a pre-validated IP, present the
real hostname for TLS, never auto-follow redirects, never read a body, and
stop at a hard time and size limit. Writing those rules out directly keeps
every one of them visible and testable.

The one exception to "never read a body" is /.well-known/security.txt, whose
check needs the text: callers can ask for at most ``max_body`` bytes of it.
"""

from __future__ import annotations

import http.client
import io
import re
import socket
import ssl
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

from .context import Deadline, ScanContext
from .tlsctx import ssl_reason, unverified_context, verified_context

REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_STATUS_LINE = re.compile(r"^HTTP/(\d)\.(\d) (\d{3})(?: (.*))?$")
_SAFE_PATH = re.compile(r"^/[\x21-\x7e]*$")
_MAX_PATH = 2048
_DEFAULT_PORTS = {"http": 80, "https": 443}


class HttpFetchError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class HttpResponse:
    url: str
    status: int
    reason: str
    headers: tuple[tuple[str, str], ...]
    ip: str
    tls_verified: bool | None = None  # None for plain HTTP
    body: bytes = b""  # only read when the caller asked for it (max_body > 0)
    body_truncated: bool = False

    def header_all(self, name: str) -> list[str]:
        wanted = name.lower()
        return [value for key, value in self.headers if key.lower() == wanted]

    def header(self, name: str) -> str | None:
        values = self.header_all(name)
        return values[0] if values else None

    @property
    def is_redirect(self) -> bool:
        return self.status in REDIRECT_STATUSES


@dataclass(frozen=True)
class RedirectDecision:
    follow: bool
    reason: str
    target: str
    scheme: str = ""
    path: str = ""


@dataclass
class FetchChain:
    scheme: str
    responses: list[HttpResponse] = field(default_factory=list)
    stop_reason: str | None = None
    unfollowed_location: str | None = None
    error: HttpFetchError | None = None

    @property
    def final(self) -> HttpResponse | None:
        return self.responses[-1] if self.responses else None


def evaluate_redirect(current_url: str, location: str, host: str) -> RedirectDecision:
    """Decide whether a redirect may be followed. Only the same hostname, http or
    https, on the default port, with a plain path."""
    raw = location.strip()
    if not raw or len(raw) > _MAX_PATH or any(ch in raw for ch in "\r\n\t\x00"):
        return RedirectDecision(False, "invalid_location", raw[:200])
    target = urljoin(current_url, raw)
    parts = urlsplit(target)
    if parts.scheme not in _DEFAULT_PORTS:
        return RedirectDecision(False, "unsupported_scheme", target)
    if parts.username is not None or parts.password is not None:
        return RedirectDecision(False, "userinfo_in_location", target)
    if (parts.hostname or "") != host:
        return RedirectDecision(False, "cross_host", target)
    try:
        port = parts.port
    except ValueError:
        return RedirectDecision(False, "invalid_location", target)
    if port is not None and port != _DEFAULT_PORTS[parts.scheme]:
        return RedirectDecision(False, "non_default_port", target)
    path = parts.path or "/"
    if parts.query:
        path = f"{path}?{parts.query}"
    if not _SAFE_PATH.match(path) or len(path) > _MAX_PATH:
        return RedirectDecision(False, "invalid_location", target)
    return RedirectDecision(True, "same_host", target, scheme=parts.scheme, path=path)


def fetch_chain(
    ctx: ScanContext,
    host: str,
    ips: tuple[str, ...],
    scheme: str,
    deadline: Deadline,
    *,
    path: str = "/",
    max_body: int = 0,
) -> FetchChain:
    """GET ``path`` (default /) and follow same-host redirects, recording every hop."""
    chain = FetchChain(scheme=scheme)
    current_scheme = scheme
    seen: set[tuple[str, str]] = set()
    for _ in range(ctx.max_redirects + 1):
        if (current_scheme, path) in seen:
            chain.stop_reason = "redirect_loop"
            return chain
        seen.add((current_scheme, path))
        try:
            response = fetch_once(ctx, host, ips, current_scheme, path, deadline, max_body=max_body)
        except HttpFetchError as exc:
            chain.error = exc
            return chain
        chain.responses.append(response)
        if not response.is_redirect:
            return chain
        location = response.header("location")
        if not location:
            chain.stop_reason = "redirect_without_location"
            return chain
        decision = evaluate_redirect(response.url, location, host)
        if not decision.follow:
            chain.stop_reason = decision.reason
            chain.unfollowed_location = decision.target[:500]
            return chain
        current_scheme, path = decision.scheme, decision.path
    chain.stop_reason = "too_many_redirects"
    return chain


def fetch_once(
    ctx: ScanContext,
    host: str,
    ips: tuple[str, ...],
    scheme: str,
    path: str,
    deadline: Deadline,
    *,
    max_body: int = 0,
) -> HttpResponse:
    if scheme not in _DEFAULT_PORTS:
        raise HttpFetchError("unsupported_scheme", f"Scheme {scheme!r} is not allowed.")
    if not _SAFE_PATH.match(path):
        raise HttpFetchError("invalid_path", "Refusing to request an unsafe path.")
    port = ctx.https_port if scheme == "https" else ctx.http_port
    url = f"{scheme}://{host}{path}"
    request_deadline = deadline.child(ctx.timeouts.request)
    last_error = HttpFetchError("connect_failed", "No address accepted the connection.")
    for ip in ips:
        try:
            raw = _connect(ctx, ip, port, request_deadline)
        except HttpFetchError as exc:
            last_error = exc
            continue
        sock: socket.socket = raw
        verified: bool | None = None
        try:
            if scheme == "https":
                try:
                    sock = _wrap(raw, verified_context(ctx.ca_file), host, ctx, request_deadline)
                    verified = True
                except ssl.SSLCertVerificationError:
                    raw.close()
                    raw = _connect(ctx, ip, port, request_deadline)
                    sock = _wrap(raw, unverified_context(), host, ctx, request_deadline)
                    verified = False
            _send_request(sock, ctx, host, path, request_deadline)
            status, reason, headers, rest = _read_head(sock, ctx, request_deadline)
            body, truncated = b"", False
            if max_body > 0 and status not in REDIRECT_STATUSES:
                body, truncated = _read_body(sock, ctx, request_deadline, rest, headers, max_body)
            return HttpResponse(url, status, reason, headers, ip, verified, body, truncated)
        finally:
            sock.close()
            raw.close()
    raise last_error


def _connect(ctx: ScanContext, ip: str, port: int, deadline: Deadline) -> socket.socket:
    ctx.policy.check(ip)  # re-checked immediately before every connection
    if deadline.expired:
        raise HttpFetchError("timeout", "The time budget for this request ran out.")
    timeout = max(min(ctx.timeouts.connect, deadline.remaining()), 0.05)
    try:
        return socket.create_connection((ip, port), timeout=timeout)
    except ConnectionRefusedError:
        raise HttpFetchError("connection_refused", f"{ip} port {port} refused the connection.") from None
    except TimeoutError:
        raise HttpFetchError("timeout", f"Connecting to {ip} port {port} timed out.") from None
    except OSError as exc:
        raise HttpFetchError(
            "connect_failed", f"Could not connect to {ip} port {port} ({exc.__class__.__name__})."
        ) from None


def _wrap(
    raw: socket.socket, context: ssl.SSLContext, host: str, ctx: ScanContext, deadline: Deadline
) -> ssl.SSLSocket:
    raw.settimeout(max(min(ctx.timeouts.connect, deadline.remaining()), 0.05))
    try:
        return context.wrap_socket(raw, server_hostname=host)
    except ssl.SSLCertVerificationError:
        raise
    except TimeoutError:
        raise HttpFetchError("timeout", "The TLS handshake timed out.") from None
    except ssl.SSLError as exc:
        raise HttpFetchError("tls_error", f"The TLS handshake failed ({ssl_reason(exc)}).") from None
    except OSError as exc:
        raise HttpFetchError(
            "connection_error", f"The connection failed during TLS setup ({exc.__class__.__name__})."
        ) from None


def _send_request(sock: socket.socket, ctx: ScanContext, host: str, path: str, deadline: Deadline) -> None:
    request = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"User-Agent: {ctx.user_agent}\r\n"
        "Accept: text/html,application/xhtml+xml;q=0.9,*/*;q=0.8\r\n"
        "Accept-Encoding: identity\r\n"
        "Connection: close\r\n\r\n"
    )
    sock.settimeout(max(min(ctx.timeouts.read, deadline.remaining()), 0.05))
    try:
        sock.sendall(request.encode("ascii"))
    except TimeoutError:
        raise HttpFetchError("timeout", "Sending the request timed out.") from None
    except OSError as exc:
        raise HttpFetchError("connection_error", f"Sending the request failed ({exc.__class__.__name__}).") from None


def _read_head(
    sock: socket.socket, ctx: ScanContext, deadline: Deadline
) -> tuple[int, str, tuple[tuple[str, str], ...], bytes]:
    buffer = bytearray()
    while True:
        end = buffer.find(b"\r\n\r\n")
        if end != -1:
            if end > ctx.max_header_bytes:
                raise _too_large(ctx)
            block, rest = bytes(buffer[:end]), buffer[end + 4 :]
            status, reason, headers = _parse_head(block)
            if 100 <= status < 200 and status != 101:
                buffer = bytearray(rest)  # informational (e.g. 103 Early Hints): keep reading
                continue
            return status, reason, headers, bytes(rest)
        if len(buffer) > ctx.max_header_bytes:
            raise _too_large(ctx)
        remaining = deadline.remaining()
        if remaining <= 0:
            raise HttpFetchError("timeout", "The server did not finish sending headers in time.")
        sock.settimeout(min(ctx.timeouts.read, remaining))
        try:
            chunk = sock.recv(8192)
        except TimeoutError:
            raise HttpFetchError("timeout", "The server stopped responding while sending headers.") from None
        except ssl.SSLError as exc:
            raise HttpFetchError("tls_error", f"TLS error while reading ({ssl_reason(exc)}).") from None
        except OSError as exc:
            raise HttpFetchError("connection_error", f"Reading the response failed ({exc.__class__.__name__}).") from None
        if not chunk:
            if not buffer:
                raise HttpFetchError("empty_response", "The server closed the connection without responding.")
            raise HttpFetchError("malformed_response", "The connection closed before the headers ended.")
        buffer += chunk


def _read_body(
    sock: socket.socket,
    ctx: ScanContext,
    deadline: Deadline,
    already: bytes,
    headers: tuple[tuple[str, str], ...],
    limit: int,
) -> tuple[bytes, bool]:
    """Read at most ``limit`` bytes of body (after de-chunking). Never raises for
    a short or slow body: whatever arrived in time is returned."""
    chunked = any(k.lower() == "transfer-encoding" and "chunked" in v.lower() for k, v in headers)
    raw_limit = limit * 2 + 4096 if chunked else limit  # chunk framing adds a little
    data = bytearray(already[: raw_limit + 1])
    while len(data) <= raw_limit:
        remaining = deadline.remaining()
        if remaining <= 0:
            break
        sock.settimeout(min(ctx.timeouts.read, remaining))
        try:
            chunk = sock.recv(8192)
        except (TimeoutError, ssl.SSLError, OSError):
            break
        if not chunk:
            break
        data += chunk
    body = _dechunk(bytes(data)) if chunked else bytes(data)
    return body[:limit], len(body) > limit


def _dechunk(data: bytes) -> bytes:
    out, pos = bytearray(), 0
    while pos < len(data):
        line_end = data.find(b"\r\n", pos)
        if line_end == -1:
            break
        size_text = data[pos:line_end].split(b";", 1)[0].strip()
        try:
            size = int(size_text, 16)
        except ValueError:
            break
        if size == 0:
            break
        start = line_end + 2
        out += data[start : start + size]
        pos = start + size + 2
    return bytes(out)


def _too_large(ctx: ScanContext) -> HttpFetchError:
    return HttpFetchError(
        "headers_too_large", f"The response headers were larger than {ctx.max_header_bytes} bytes."
    )


def _parse_head(block: bytes) -> tuple[int, str, tuple[tuple[str, str], ...]]:
    first, _, rest = block.partition(b"\r\n")
    match = _STATUS_LINE.match(first.decode("latin-1"))
    if not match:
        raise HttpFetchError("malformed_response", "The response did not start with an HTTP status line.")
    status = int(match.group(3))
    reason = (match.group(4) or "")[:200]
    try:
        message = http.client.parse_headers(io.BytesIO(rest + b"\r\n\r\n"))
    except http.client.HTTPException:
        raise HttpFetchError("malformed_response", "The response had too many or malformed headers.") from None
    headers = tuple(
        (str(name), re.sub(r"\r?\n[ \t]+", " ", str(value)).strip()) for name, value in message.items()
    )
    return status, reason, headers
