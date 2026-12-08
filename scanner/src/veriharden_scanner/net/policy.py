"""Which IP addresses the scanner may connect to.

Every address a hostname resolves to is checked here before any connection,
and again immediately before each connection. One non-public address makes
the whole scan fail: a hostname that points even partly at private
infrastructure is not assessed.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass

_BLOCKED_NETWORKS = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        # IPv4
        "0.0.0.0/8",  # "this network"
        "10.0.0.0/8",  # private
        "100.64.0.0/10",  # carrier-grade NAT (also Alibaba metadata 100.100.100.200)
        "127.0.0.0/8",  # loopback
        "169.254.0.0/16",  # link-local, incl. cloud metadata 169.254.169.254
        "172.16.0.0/12",  # private
        "192.0.0.0/24",  # IETF protocol assignments
        "192.0.2.0/24",  # documentation
        "192.88.99.0/24",  # 6to4 relay anycast
        "192.168.0.0/16",  # private
        "198.18.0.0/15",  # benchmarking
        "198.51.100.0/24",  # documentation
        "203.0.113.0/24",  # documentation
        "224.0.0.0/4",  # multicast
        "240.0.0.0/4",  # reserved, incl. broadcast
        # IPv6
        "::/128",  # unspecified
        "::1/128",  # loopback
        "::ffff:0:0/96",  # IPv4-mapped: blocked outright rather than unwrapped
        "::/96",  # deprecated IPv4-compatible
        "64:ff9b::/96",  # NAT64
        "64:ff9b:1::/48",  # local-use NAT64
        "100::/64",  # discard
        "2001::/23",  # IETF protocol assignments, incl. Teredo 2001::/32
        "2001:db8::/32",  # documentation
        "2002::/16",  # 6to4
        "3fff::/20",  # documentation
        "5f00::/16",  # SRv6 SIDs
        "fc00::/7",  # unique local (incl. AWS metadata fd00:ec2::254)
        "fe80::/10",  # link-local
        "fec0::/10",  # deprecated site-local
        "ff00::/8",  # multicast
    )
)


class BlockedAddressError(Exception):
    def __init__(self, address: str, reason: str):
        super().__init__(f"{address}: {reason}")
        self.address = address
        self.reason = reason


@dataclass(frozen=True)
class AddressPolicy:
    """Production policy: public unicast addresses only.

    ``allow_loopback`` exists solely so tests can run local fixture servers.
    Production code builds the policy with no arguments and nothing reads
    this flag from configuration.
    """

    allow_loopback: bool = False

    @classmethod
    def for_tests_allow_loopback(cls) -> AddressPolicy:
        return cls(allow_loopback=True)

    def check(self, address: str) -> None:
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            raise BlockedAddressError(address, "not a valid IP address") from None
        if self.allow_loopback and ip.is_loopback:
            return
        if getattr(ip, "scope_id", None):
            raise BlockedAddressError(address, "scoped (zone) addresses are not allowed")
        for network in _BLOCKED_NETWORKS:
            if ip.version == network.version and ip in network:
                raise BlockedAddressError(address, f"inside reserved range {network}")
        if not ip.is_global:
            raise BlockedAddressError(address, "not a public address")

    def is_allowed(self, address: str) -> bool:
        try:
            self.check(address)
        except BlockedAddressError:
            return False
        return True
