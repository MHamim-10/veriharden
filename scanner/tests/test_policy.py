import pytest

from veriharden_scanner.net.policy import AddressPolicy, BlockedAddressError

BLOCKED = [
    "127.0.0.1",
    "127.255.255.254",
    "10.1.2.3",
    "172.16.0.1",
    "172.31.255.255",
    "192.168.1.1",
    "169.254.169.254",  # cloud metadata
    "100.100.100.200",  # Alibaba metadata (CGNAT range)
    "100.64.0.1",
    "0.0.0.0",
    "0.1.2.3",
    "192.0.0.170",
    "192.0.2.10",
    "198.18.0.1",
    "198.51.100.7",
    "203.0.113.9",
    "224.0.0.1",
    "239.255.255.250",
    "240.0.0.1",
    "255.255.255.255",
    "::",
    "::1",
    "::ffff:127.0.0.1",  # IPv4-mapped loopback
    "::ffff:8.8.8.8",  # IPv4-mapped public: still refused (never needed)
    "::127.0.0.1",  # IPv4-compatible (deprecated)
    "64:ff9b::a00:1",  # NAT64 of 10.0.0.1
    "64:ff9b::808:808",  # NAT64 of a public address: refused too
    "2001::1",  # Teredo
    "2001:db8::1",
    "2002:7f00:1::1",  # 6to4 wrapping 127.0.0.1
    "fc00::1",
    "fd00:ec2::254",  # AWS IPv6 metadata
    "fe80::1",
    "fe80::1%eth0",
    "fec0::1",
    "ff02::1",
    "not-an-ip",
    "",
]

ALLOWED = ["8.8.8.8", "1.1.1.1", "93.184.215.14", "2606:4700:4700::1111", "2a00:1450:4001:80b::200e"]


@pytest.mark.parametrize("address", BLOCKED)
def test_blocked(address):
    with pytest.raises(BlockedAddressError):
        AddressPolicy().check(address)


@pytest.mark.parametrize("address", ALLOWED)
def test_allowed(address):
    AddressPolicy().check(address)


def test_test_policy_only_relaxes_loopback():
    policy = AddressPolicy.for_tests_allow_loopback()
    policy.check("127.0.0.1")
    policy.check("::1")
    for address in ("10.0.0.1", "169.254.169.254", "192.168.0.1", "fd00::1"):
        assert not policy.is_allowed(address)
