import pytest

from veriharden_scanner.hostnames import HostnameError, normalize_hostname, parent_domains


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("example.com", "example.com"),
        ("  WWW.Example.COM  ", "www.example.com"),
        ("example.com.", "example.com"),
        ("bücher.example.com", "xn--bcher-kva.example.com"),
        ("a-b.c-d.example.co.uk", "a-b.c-d.example.co.uk"),
    ],
)
def test_valid_hostnames(raw, expected):
    assert normalize_hostname(raw) == expected


@pytest.mark.parametrize(
    "raw, code",
    [
        ("", "empty"),
        ("https://example.com", "not_a_hostname"),
        ("example.com/path", "not_a_hostname"),
        ("example.com:8080", "not_a_hostname"),
        ("user@example.com", "not_a_hostname"),
        ("127.0.0.1", "ip_address"),
        ("10.0.0.1", "ip_address"),
        ("2130706433", "ip_address"),
        ("0x7f.1", "ip_address"),
        ("[::1]", "not_a_hostname"),
        ("::1", "not_a_hostname"),
        ("localhost", "single_label"),
        ("intranet", "single_label"),
        ("printer.local", "special_use"),
        ("db.internal", "special_use"),
        ("app.localhost", "special_use"),
        ("router.home.arpa", "special_use"),
        ("x.test", "special_use"),
        ("-bad.example.com", "invalid"),
        ("bad-.example.com", "invalid"),
        ("a..example.com", "invalid"),
        ("under_score.example.com", "invalid"),
        ("example.123", "invalid"),
        ("a" * 64 + ".com", "invalid"),
        ("evil.com\r\nHost: x", "not_a_hostname"),
    ],
)
def test_rejected_hostnames(raw, code):
    with pytest.raises(HostnameError) as info:
        normalize_hostname(raw)
    assert info.value.code == code


def test_parent_domains():
    assert parent_domains("a.b.example.com") == ["a.b.example.com", "b.example.com", "example.com"]
    assert parent_domains("example.com") == ["example.com"]
