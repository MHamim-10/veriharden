"""Hostname validation and normalisation.

VeriHarden only ever assesses hostnames, never URLs or IP addresses. This is
the first SSRF control: anything that is not a plain public DNS name is
rejected before it reaches the database or the network.
"""

from __future__ import annotations

import ipaddress
import re

import idna

_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_FORBIDDEN_CHARS = set("/\\:@?#[]%<>\"' \t\r\n{}|^`")
_NUMERIC_LIKE = re.compile(r"^(0x[0-9a-f]+|[0-9]+)(\.(0x[0-9a-f]+|[0-9]+))*$", re.IGNORECASE)

# Special-use and private-use names that never identify a public website.
_SPECIAL_USE_SUFFIXES = (
    "localhost",
    "local",
    "localdomain",
    "internal",
    "intranet",
    "lan",
    "home",
    "corp",
    "private",
    "test",
    "invalid",
    "example",
    "onion",
    "alt",
    "arpa",
)


class HostnameError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def normalize_hostname(raw: str) -> str:
    """Return the lower-case ASCII (punycode) form of ``raw`` or raise HostnameError."""
    if not isinstance(raw, str):
        raise HostnameError("invalid", "The hostname must be text.")
    value = raw.strip()
    if not value:
        raise HostnameError("empty", "Enter a hostname such as www.example.com.")
    if len(value) > 300:
        raise HostnameError("too_long", "That hostname is too long.")
    if any(ch in _FORBIDDEN_CHARS for ch in value):
        raise HostnameError(
            "not_a_hostname",
            "Enter only the hostname, without http://, paths, ports or spaces.",
        )
    if value.endswith("."):
        value = value[:-1]

    try:
        ipaddress.ip_address(value)
    except ValueError:
        pass
    else:
        raise HostnameError("ip_address", "IP addresses are not accepted. Enter a domain name.")
    if _NUMERIC_LIKE.match(value):
        raise HostnameError("ip_address", "Numeric addresses are not accepted. Enter a domain name.")

    try:
        ascii_name = idna.encode(value, uts46=True).decode("ascii").lower()
    except (idna.IDNAError, UnicodeError):
        raise HostnameError("invalid", "That is not a valid hostname.") from None

    if len(ascii_name) > 253:
        raise HostnameError("too_long", "That hostname is too long.")
    labels = ascii_name.split(".")
    if len(labels) < 2:
        raise HostnameError(
            "single_label", "Enter a full hostname such as example.com or www.example.com."
        )
    for label in labels:
        if not _LABEL.match(label):
            raise HostnameError("invalid", "That is not a valid hostname.")
    if labels[-1].isdigit():
        raise HostnameError("invalid", "That is not a valid hostname.")
    if labels[-1] in _SPECIAL_USE_SUFFIXES or ascii_name.endswith(".home.arpa"):
        raise HostnameError(
            "special_use", "That name is reserved for private or test use and cannot be assessed."
        )
    return ascii_name


def parent_domains(hostname: str, minimum_labels: int = 2) -> list[str]:
    """``a.b.example.com`` -> ``[a.b.example.com, b.example.com, example.com]``."""
    labels = hostname.split(".")
    return [".".join(labels[i:]) for i in range(0, max(len(labels) - minimum_labels + 1, 1))]
