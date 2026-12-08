"""TLS client contexts used by the scanner."""

from __future__ import annotations

import ssl


def verified_context(ca_file: str | None) -> ssl.SSLContext:
    """Full verification: trusted chain and the certificate must match the hostname.

    TLS 1.2 is the minimum because current browsers refuse older versions.
    """
    context = ssl.create_default_context(cafile=ca_file) if ca_file else ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def unverified_context() -> ssl.SSLContext:
    """Used only to collect evidence after verification has already failed.

    The connection still goes to the same validated, pinned IP address, so this
    does not weaken SSRF protection; it only lets us record what the server
    presented and which headers it sends.
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def ssl_reason(exc: ssl.SSLError) -> str:
    reason = getattr(exc, "reason", None) or exc.__class__.__name__
    return str(reason).replace("_", " ").lower()
