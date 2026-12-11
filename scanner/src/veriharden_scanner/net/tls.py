"""Collect TLS facts about a host: handshake, verification outcome and certificate."""

from __future__ import annotations

import socket
import ssl
from dataclasses import dataclass
from datetime import datetime

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa

from .context import Deadline, ScanContext
from .tlsctx import ssl_reason, unverified_context, verified_context

# OpenSSL verification error codes we interpret.
CERT_NOT_YET_VALID = 9
CERT_HAS_EXPIRED = 10
HOSTNAME_MISMATCH = 62
TIME_ERRORS = frozenset({CERT_NOT_YET_VALID, CERT_HAS_EXPIRED})


@dataclass(frozen=True)
class CertificateInfo:
    subject: str
    issuer: str
    serial_hex: str
    not_before: datetime
    not_after: datetime
    san_dns: tuple[str, ...]
    self_signed: bool
    sha256: str
    public_key: str
    signature_hash: str

    def to_evidence(self) -> dict:
        return {
            "subject": self.subject,
            "issuer": self.issuer,
            "serial": self.serial_hex,
            "not_before": self.not_before.isoformat(),
            "not_after": self.not_after.isoformat(),
            "subject_alt_names": list(self.san_dns),
            "self_signed": self.self_signed,
            "sha256_fingerprint": self.sha256,
            "public_key": self.public_key,
            "signature_hash": self.signature_hash,
        }


@dataclass(frozen=True)
class TlsInspection:
    ip: str | None
    handshake_ok: bool
    verified: bool
    verify_code: int | None = None
    verify_message: str | None = None
    protocol: str | None = None
    cipher: str | None = None
    certificate: CertificateInfo | None = None
    error_code: str | None = None
    error_message: str | None = None


def parse_certificate(der: bytes) -> CertificateInfo:
    cert = x509.load_der_x509_certificate(der)
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        names = tuple(san.value.get_values_for_type(x509.DNSName))
    except x509.ExtensionNotFound:
        names = ()
    key = cert.public_key()
    if isinstance(key, rsa.RSAPublicKey):
        key_text = f"RSA {key.key_size}"
    elif isinstance(key, ec.EllipticCurvePublicKey):
        key_text = f"EC {key.curve.name}"
    elif isinstance(key, ed25519.Ed25519PublicKey):
        key_text = "Ed25519"
    elif isinstance(key, ed448.Ed448PublicKey):
        key_text = "Ed448"
    else:
        key_text = key.__class__.__name__
    hash_algorithm = cert.signature_hash_algorithm
    return CertificateInfo(
        subject=cert.subject.rfc4514_string(),
        issuer=cert.issuer.rfc4514_string(),
        serial_hex=format(cert.serial_number, "x"),
        not_before=cert.not_valid_before_utc,
        not_after=cert.not_valid_after_utc,
        san_dns=names,
        self_signed=cert.issuer == cert.subject,
        sha256=cert.fingerprint(hashes.SHA256()).hex(),
        public_key=key_text,
        signature_hash=hash_algorithm.name if hash_algorithm else "none",
    )


def hostname_matches(hostname: str, names: tuple[str, ...] | list[str]) -> bool:
    """RFC 6125 style matching against DNS subjectAltNames.

    A wildcard is only accepted as the whole left-most label and matches
    exactly one label. The subject common name is ignored, as browsers do.
    """
    host = hostname.lower().rstrip(".")
    for name in names:
        candidate = name.lower().rstrip(".")
        if candidate == host:
            return True
        if candidate.startswith("*."):
            suffix = candidate[2:]
            if "*" in suffix or "." not in suffix:
                continue
            if host.endswith("." + suffix):
                first_label = host[: -(len(suffix) + 1)]
                if first_label and "." not in first_label:
                    return True
    return False


def inspect_tls(ctx: ScanContext, host: str, ips: tuple[str, ...], deadline: Deadline) -> TlsInspection:
    last = TlsInspection(None, False, False, error_code="connect_failed", error_message="No address accepted a connection on port 443.")
    for ip in ips:
        ctx.policy.check(ip)
        try:
            raw = _connect(ctx, ip, deadline)
        except ConnectionRefusedError:
            last = TlsInspection(ip, False, False, error_code="connection_refused", error_message=f"{ip} refused connections on port {ctx.https_port}.")
            continue
        except TimeoutError:
            last = TlsInspection(ip, False, False, error_code="timeout", error_message=f"Connecting to {ip} on port {ctx.https_port} timed out.")
            continue
        except OSError as exc:
            last = TlsInspection(ip, False, False, error_code="connect_failed", error_message=f"Could not connect to {ip} ({exc.__class__.__name__}).")
            continue
        try:
            raw.settimeout(max(min(ctx.timeouts.connect, deadline.remaining()), 0.05))
            try:
                with verified_context(ctx.ca_file).wrap_socket(raw, server_hostname=host) as tls:
                    der = tls.getpeercert(binary_form=True)
                    return TlsInspection(
                        ip=ip,
                        handshake_ok=True,
                        verified=True,
                        protocol=tls.version(),
                        cipher=(tls.cipher() or (None,))[0],
                        certificate=parse_certificate(der) if der else None,
                    )
            except ssl.SSLCertVerificationError as exc:
                code = getattr(exc, "verify_code", None)
                message = getattr(exc, "verify_message", None) or ssl_reason(exc)
                evidence = _unverified_handshake(ctx, host, ip, deadline)
                if evidence is None:
                    return TlsInspection(ip, True, False, verify_code=code, verify_message=message)
                der, protocol, cipher = evidence
                return TlsInspection(
                    ip=ip,
                    handshake_ok=True,
                    verified=False,
                    verify_code=code,
                    verify_message=message,
                    protocol=protocol,
                    cipher=cipher,
                    certificate=parse_certificate(der) if der else None,
                )
            except TimeoutError:
                return TlsInspection(ip, False, False, error_code="timeout", error_message="The TLS handshake timed out.")
            except ssl.SSLError as exc:
                return TlsInspection(ip, False, False, error_code="handshake_failed", error_message=f"The TLS handshake failed ({ssl_reason(exc)}).")
            except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
                # A server that does not speak TLS often just drops the connection
                # (this is how it shows up on Windows): that is a failed handshake.
                return TlsInspection(ip, False, False, error_code="handshake_failed", error_message="The server closed the connection during the TLS handshake.")
            except OSError as exc:
                return TlsInspection(ip, False, False, error_code="connection_error", error_message=f"The connection failed during the TLS handshake ({exc.__class__.__name__}).")
        finally:
            raw.close()
    return last


def _connect(ctx: ScanContext, ip: str, deadline: Deadline) -> socket.socket:
    if deadline.expired:
        raise TimeoutError
    return socket.create_connection(
        (ip, ctx.https_port), timeout=max(min(ctx.timeouts.connect, deadline.remaining()), 0.05)
    )


def _unverified_handshake(
    ctx: ScanContext, host: str, ip: str, deadline: Deadline
) -> tuple[bytes | None, str | None, str | None] | None:
    try:
        raw = _connect(ctx, ip, deadline)
    except OSError:
        return None
    try:
        raw.settimeout(max(min(ctx.timeouts.connect, deadline.remaining()), 0.05))
        with unverified_context().wrap_socket(raw, server_hostname=host) as tls:
            return tls.getpeercert(binary_form=True), tls.version(), (tls.cipher() or (None,))[0]
    except (ssl.SSLError, OSError):
        return None
    finally:
        raw.close()


# --- Legacy protocol probe -----------------------------------------------------

LEGACY_VERSIONS = (("TLSv1", "TLSv1"), ("TLSv1.1", "TLSv1_1"))


@dataclass(frozen=True)
class LegacyProbe:
    """Which old TLS versions the server accepted. ``untestable`` lists the
    versions this scanner's TLS library cannot offer; ``errors`` the versions
    whose test failed for network reasons (timeout, connection failure)."""

    ip: str
    accepted: tuple[str, ...] = ()
    refused: tuple[str, ...] = ()
    untestable: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()


def _legacy_context(attribute: str) -> ssl.SSLContext | None:
    import warnings

    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            version = getattr(ssl.TLSVersion, attribute)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE  # only the protocol is tested here
            context.minimum_version = version
            context.maximum_version = version
            # Old protocols need old cipher suites, which OpenSSL hides at its
            # default security level. This context is never used for data.
            context.set_ciphers("ALL:@SECLEVEL=0")
            return context
    except (AttributeError, ValueError, ssl.SSLError):
        return None


def probe_legacy_tls(ctx: ScanContext, host: str, ip: str, deadline: Deadline) -> LegacyProbe:
    """Try one handshake per legacy version against one already-validated IP."""
    accepted: list[str] = []
    refused: list[str] = []
    untestable: list[str] = []
    errors: list[str] = []
    for label, attribute in LEGACY_VERSIONS:
        context = _legacy_context(attribute)
        if context is None:
            untestable.append(label)
            continue
        ctx.policy.check(ip)
        try:
            raw = _connect(ctx, ip, deadline)
        except OSError:
            errors.append(label)
            continue
        try:
            raw.settimeout(max(min(ctx.timeouts.connect, deadline.remaining()), 0.05))
            with context.wrap_socket(raw, server_hostname=host) as tls:
                if tls.version() == label:
                    accepted.append(label)
                else:
                    refused.append(label)
        except TimeoutError:
            errors.append(label)
        except ssl.SSLError as exc:
            reason = ssl_reason(exc).lower()
            # The client library refusing to send the hello (no usable cipher or
            # protocol on our side) is not an answer from the server.
            if "no ciphers available" in reason or "no protocols available" in reason:
                untestable.append(label)
            else:
                refused.append(label)
        except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
            refused.append(label)  # many servers just drop an unwanted old hello
        except OSError:
            errors.append(label)
        finally:
            raw.close()
    return LegacyProbe(ip, tuple(accepted), tuple(refused), tuple(untestable), tuple(errors))
