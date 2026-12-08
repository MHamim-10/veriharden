"""DNS lookups through explicitly configured public resolvers.

Using public resolvers instead of the host's resolver means internal DNS
names on the hosting provider's network cannot be looked up through us. The
address policy is still the main control; this is defence in depth.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol


class DnsLookupError(Exception):
    code = "dns_error"

    def __init__(self, name: str, message: str = ""):
        super().__init__(message or f"DNS lookup failed for {name}")
        self.name = name


class NXDomain(DnsLookupError):
    code = "nxdomain"


class NoAnswer(DnsLookupError):
    code = "no_answer"


class DnsTimeout(DnsLookupError):
    code = "dns_timeout"


class DnsFailure(DnsLookupError):
    code = "dns_failure"


@dataclass(frozen=True)
class DnsAnswer:
    records: tuple[str, ...]
    authenticated: bool = False  # the resolver set the AD (DNSSEC-validated) flag


class Resolver(Protocol):
    def query(
        self, name: str, rdtype: str, *, timeout: float, want_dnssec: bool = False
    ) -> DnsAnswer: ...


class DnsPythonResolver:
    """Adapter over dnspython. Imported lazily so the rest of the package can be
    used (and tested) without it."""

    def __init__(self, nameservers: Sequence[str]):
        import dns.resolver

        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = list(nameservers)
        resolver.cache = None
        self._resolver = resolver

    def query(
        self, name: str, rdtype: str, *, timeout: float, want_dnssec: bool = False
    ) -> DnsAnswer:
        import dns.exception
        import dns.flags
        import dns.resolver

        resolver = self._resolver
        resolver.lifetime = max(timeout, 0.5)
        resolver.timeout = min(resolver.lifetime, 3.0)
        if want_dnssec:
            resolver.use_edns(0, dns.flags.DO, 1232)
        else:
            resolver.use_edns(0, 0, 1232)
        try:
            answer = resolver.resolve(name, rdtype, search=False, raise_on_no_answer=True)
        except dns.resolver.NXDOMAIN:
            raise NXDomain(name) from None
        except dns.resolver.NoAnswer:
            raise NoAnswer(name) from None
        except dns.exception.Timeout:
            raise DnsTimeout(name, f"DNS lookup for {name} timed out") from None
        except (dns.resolver.NoNameservers, dns.exception.DNSException) as exc:
            raise DnsFailure(name, f"DNS lookup for {name} failed ({exc.__class__.__name__})") from None
        records = tuple(_rdata_text(rdtype, rdata) for rdata in answer)
        authenticated = bool(answer.response.flags & dns.flags.AD)
        return DnsAnswer(records=records, authenticated=authenticated)


def _rdata_text(rdtype: str, rdata) -> str:
    kind = rdtype.upper()
    if kind == "TXT":
        return b"".join(rdata.strings).decode("utf-8", "replace")
    if kind in ("A", "AAAA"):
        return rdata.address
    if kind == "CAA":
        return f'{rdata.flags} {rdata.tag.decode("ascii", "replace")} "{rdata.value.decode("utf-8", "replace")}"'
    if kind == "MX":
        return f"{rdata.preference} {rdata.exchange.to_text()}"
    return rdata.to_text()


@dataclass(frozen=True)
class ResolvedAddresses:
    ipv4: tuple[str, ...]
    ipv6: tuple[str, ...]

    @property
    def all(self) -> tuple[str, ...]:
        # IPv4 first: many hosting platforms have no IPv6 egress.
        return self.ipv4 + self.ipv6


def resolve_addresses(resolver: Resolver, hostname: str, timeout: float) -> ResolvedAddresses:
    """Resolve A and AAAA once. Raises DnsLookupError if neither exists."""
    found: dict[str, tuple[str, ...]] = {"A": (), "AAAA": ()}
    failures: list[DnsLookupError] = []
    for rdtype in ("A", "AAAA"):
        try:
            found[rdtype] = tuple(dict.fromkeys(resolver.query(hostname, rdtype, timeout=timeout).records))
        except (NXDomain, NoAnswer):
            continue
        except DnsLookupError as exc:
            failures.append(exc)
    if not found["A"] and not found["AAAA"]:
        if failures:
            raise failures[0]
        raise NXDomain(hostname, f"{hostname} has no A or AAAA records")
    return ResolvedAddresses(ipv4=found["A"], ipv6=found["AAAA"])
