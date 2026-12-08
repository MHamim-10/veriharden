"""Test helpers: a throwaway CA, local HTTP/TLS servers and a fake resolver.

Nothing here contacts the internet. Servers bind to 127.0.0.1 and tests use
AddressPolicy.for_tests_allow_loopback() to reach them.
"""

from __future__ import annotations

import datetime as dt
import socket
import ssl
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from veriharden_scanner.net.dns import DnsAnswer, NoAnswer, NXDomain

UTC = dt.timezone.utc


# --- Certificates -----------------------------------------------------------


@dataclass
class Authority:
    cert: x509.Certificate
    key: ec.EllipticCurvePrivateKey
    path: Path


def _name(common_name: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def make_authority(directory: Path, name: str = "VeriHarden Test Root") -> Authority:
    key = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(name))
        .issuer_name(_name(name))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    path = directory / f"{name.replace(' ', '_')}.pem"
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return Authority(cert, key, path)


def make_leaf(
    directory: Path,
    authority: Authority | None,
    names: Iterable[str],
    *,
    not_before: dt.datetime | None = None,
    not_after: dt.datetime | None = None,
    label: str = "leaf",
) -> tuple[Path, Path]:
    """Return (cert_path, key_path). ``authority=None`` makes it self-signed."""
    names = list(names)
    key = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(UTC)
    subject = _name(names[0])
    issuer_name = authority.cert.subject if authority else subject
    signing_key = authority.key if authority else key
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before or now - dt.timedelta(days=1))
        .not_valid_after(not_after or now + dt.timedelta(days=90))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
    )
    if authority:
        builder = builder.add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(authority.key.public_key()), critical=False
        )
    cert = builder.sign(signing_key, hashes.SHA256())
    cert_path = directory / f"{label}.crt"
    key_path = directory / f"{label}.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


def server_tls_context(cert_path: Path, key_path: Path) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_path, key_path)
    return context


# --- Servers ----------------------------------------------------------------

# A responder gets (path, request_headers) and returns either bytes, or a list
# of (bytes, delay_seconds) chunks to send slowly.
Responder = Callable[[str, dict[str, str]], "bytes | list[tuple[bytes, float]]"]


def http_response(status: int = 200, headers: Iterable[tuple[str, str]] = (), reason: str = "OK") -> bytes:
    lines = [f"HTTP/1.1 {status} {reason}"] + [f"{k}: {v}" for k, v in headers]
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + b"<html>body is never read</html>"


@dataclass
class LocalServer:
    responder: Responder
    tls: ssl.SSLContext | None = None
    respond_immediately: bool = False  # reply without reading a request (like a non-HTTP-aware peer)
    requests: list[tuple[str, dict[str, str]]] = field(default_factory=list)

    def __post_init__(self) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(16)
        self._sock.settimeout(0.2)
        self.port = self._sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except (TimeoutError, OSError):
                continue
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(3)
            if self.tls is not None:
                try:
                    conn = self.tls.wrap_socket(conn, server_side=True)
                except (ssl.SSLError, OSError):
                    return
            data = b"GET / HTTP/1.1\r\n\r\n" if self.respond_immediately else b""
            while b"\r\n\r\n" not in data and len(data) < 65536:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                data += chunk
            head = data.split(b"\r\n\r\n", 1)[0].decode("latin-1").split("\r\n")
            path = head[0].split(" ")[1] if len(head[0].split(" ")) > 1 else "/"
            headers = {}
            for line in head[1:]:
                key, _, value = line.partition(":")
                headers[key.strip().lower()] = value.strip()
            self.requests.append((path, headers))
            reply = self.responder(path, headers)
            if isinstance(reply, bytes):
                conn.sendall(reply)
            else:
                for chunk, delay in reply:
                    if delay:
                        time.sleep(delay)
                    conn.sendall(chunk)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self) -> None:
        self._stop.set()
        self._sock.close()
        self._thread.join(timeout=2)


def closed_port() -> int:
    """A local port with nothing listening (connections are refused)."""
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


# --- DNS ----------------------------------------------------------------------


class FakeResolver:
    """Answers from a fixed table. Missing names raise NXDOMAIN; a name present
    with other types raises NoAnswer; Exception values are raised."""

    def __init__(self, records: dict[tuple[str, str], object], *, authenticated: Iterable[str] = ()):
        self.records = {(name.lower(), rdtype.upper()): value for (name, rdtype), value in records.items()}
        self.authenticated = {name.lower() for name in authenticated}
        self.calls: list[tuple[str, str]] = []

    def query(self, name: str, rdtype: str, *, timeout: float, want_dnssec: bool = False) -> DnsAnswer:
        key = (name.lower().rstrip("."), rdtype.upper())
        self.calls.append(key)
        if key not in self.records:
            if any(existing == key[0] for existing, _ in self.records):
                raise NoAnswer(name)
            raise NXDomain(name)
        value = self.records[key]
        if isinstance(value, Exception):
            raise value
        return DnsAnswer(records=tuple(value), authenticated=key[0] in self.authenticated)
