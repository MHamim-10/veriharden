"""DNS checks: addresses, CAA, SPF, DMARC, DNSSEC."""

from __future__ import annotations

import re

from ..catalog import result
from ..hostnames import parent_domains
from ..net.context import Deadline
from ..net.dns import DnsLookupError, NoAnswer, NXDomain, ResolvedAddresses, Resolver
from ..results import CheckResult, Severity, Status

CHECK_IDS = ("dns-addresses", "dns-caa", "dns-spf", "dns-dmarc", "dns-dnssec")


class _Lookup:
    """Small wrapper: absent records become an empty tuple, real failures raise."""

    def __init__(self, resolver: Resolver, deadline: Deadline, per_query: float):
        self.resolver = resolver
        self.deadline = deadline
        self.per_query = per_query

    def records(self, name: str, rdtype: str) -> tuple[str, ...]:
        timeout = min(self.per_query, self.deadline.remaining())
        if timeout <= 0:
            raise DnsLookupError(name, "the scan time budget ran out")
        try:
            return self.resolver.query(name, rdtype, timeout=timeout).records
        except (NXDomain, NoAnswer):
            return ()

    def authenticated(self, name: str, rdtype: str) -> bool:
        timeout = min(self.per_query, self.deadline.remaining())
        if timeout <= 0:
            raise DnsLookupError(name, "the scan time budget ran out")
        try:
            return self.resolver.query(name, rdtype, timeout=timeout, want_dnssec=True).authenticated
        except (NXDomain, NoAnswer):
            return False


def evaluate(
    resolver: Resolver, host: str, addresses: ResolvedAddresses, deadline: Deadline, per_query: float
) -> list[CheckResult]:
    lookup = _Lookup(resolver, deadline, per_query)
    results = [
        result(
            "dns-addresses",
            Status.PASS,
            f"{host} resolves to {len(addresses.ipv4)} IPv4 and {len(addresses.ipv6)} IPv6 address(es).",
            evidence={"a": list(addresses.ipv4), "aaaa": list(addresses.ipv6)},
        )
    ]
    for check_id, func in (("dns-caa", _caa), ("dns-spf", _spf), ("dns-dmarc", _dmarc), ("dns-dnssec", _dnssec)):
        try:
            results.append(func(lookup, host))
        except DnsLookupError as exc:
            results.append(result(check_id, Status.ERROR, f"The DNS lookup failed: {exc}.", evidence={"error": exc.code}))
    return results


def _caa(lookup: _Lookup, host: str) -> CheckResult:
    # RFC 8659: use the closest CAA record set walking up the tree.
    for name in parent_domains(host):
        records = [r for r in lookup.records(name, "CAA")]
        if records:
            return result(
                "dns-caa",
                Status.PASS,
                f"CAA records at {name} restrict which certificate authorities may issue certificates.",
                evidence={"found_at": name, "records": records},
            )
    return result(
        "dns-caa",
        Status.WARN,
        "No CAA records: any certificate authority may issue certificates for this name. CAA is optional hardening.",
        severity=Severity.INFO,
        evidence={"checked": parent_domains(host)},
    )


def _receives_mail(lookup: _Lookup, host: str) -> bool:
    return bool(lookup.records(host, "MX"))


def _spf(lookup: _Lookup, host: str) -> CheckResult:
    txt = lookup.records(host, "TXT")
    spf = [r for r in txt if r.lower().startswith("v=spf1")]
    has_mx = _receives_mail(lookup, host)
    evidence = {"name": host, "spf_records": spf, "has_mx": has_mx}
    if not spf:
        if has_mx:
            return result(
                "dns-spf",
                Status.FAIL,
                f"{host} receives mail (it has MX records) but publishes no SPF record, making it easier to spoof email from it.",
                severity=Severity.LOW,
                evidence=evidence,
            )
        return result(
            "dns-spf",
            Status.WARN,
            f"{host} has no SPF record. If it never sends email, publishing 'v=spf1 -all' stops others from sending mail as it.",
            severity=Severity.INFO,
            evidence=evidence,
        )
    if len(spf) > 1:
        return result(
            "dns-spf",
            Status.FAIL,
            "There is more than one SPF record. Receivers treat this as an error and SPF stops working.",
            severity=Severity.LOW,
            evidence=evidence,
        )
    record = spf[0]
    terms = record.split()[1:]
    all_terms = [t.lower() for t in terms if re.fullmatch(r"[+\-~?]?all", t, re.IGNORECASE)]
    evidence["all"] = all_terms[-1] if all_terms else None
    if not all_terms:
        if any(t.lower().startswith("redirect=") for t in terms):
            return result("dns-spf", Status.PASS, "SPF is published and delegates its policy with redirect=.", evidence=evidence)
        return result(
            "dns-spf",
            Status.WARN,
            "The SPF record has no 'all' mechanism, so mail from unlisted servers is not rejected.",
            severity=Severity.LOW,
            evidence=evidence,
        )
    qualifier = all_terms[-1]
    if qualifier in ("all", "+all"):
        return result(
            "dns-spf",
            Status.FAIL,
            "The SPF record ends in '+all', which authorises every server on the internet to send mail for this domain.",
            severity=Severity.MEDIUM,
            evidence=evidence,
        )
    if qualifier == "?all":
        return result(
            "dns-spf",
            Status.WARN,
            "The SPF record ends in '?all' (neutral), which gives receivers no instruction about unlisted servers.",
            severity=Severity.LOW,
            evidence=evidence,
        )
    word = "rejects" if qualifier == "-all" else "soft-fails"
    return result("dns-spf", Status.PASS, f"SPF is published and {word} mail from unlisted servers ({qualifier}).", evidence=evidence)


def _parse_tags(record: str) -> dict[str, str]:
    tags = {}
    for part in record.split(";"):
        key, sep, value = part.strip().partition("=")
        if sep:
            tags.setdefault(key.strip().lower(), value.strip())
    return tags


def _dmarc(lookup: _Lookup, host: str) -> CheckResult:
    has_mx = _receives_mail(lookup, host)
    for name in parent_domains(host):
        records = [r for r in lookup.records(f"_dmarc.{name}", "TXT") if r.lower().startswith("v=dmarc1")]
        if not records:
            continue
        evidence = {"found_at": f"_dmarc.{name}", "records": records, "has_mx": has_mx}
        if len(records) > 1:
            return result("dns-dmarc", Status.FAIL, "There is more than one DMARC record, so receivers ignore DMARC.", severity=Severity.LOW, evidence=evidence)
        tags = _parse_tags(records[0])
        policy = tags.get("p", "").lower()
        if name != host and tags.get("sp"):
            policy = tags["sp"].lower()  # subdomain policy applies to this host
        evidence["effective_policy"] = policy or None
        if policy in ("reject", "quarantine"):
            return result("dns-dmarc", Status.PASS, f"DMARC is published with policy {policy}.", evidence=evidence)
        if policy == "none":
            return result(
                "dns-dmarc",
                Status.WARN,
                "DMARC is published with p=none: failures are reported but spoofed mail is still delivered.",
                severity=Severity.INFO,
                evidence=evidence,
            )
        return result("dns-dmarc", Status.FAIL, "The DMARC record has no valid p= policy, so receivers ignore it.", severity=Severity.LOW, evidence=evidence)
    evidence = {"checked": [f"_dmarc.{n}" for n in parent_domains(host)], "has_mx": has_mx}
    if has_mx:
        return result(
            "dns-dmarc",
            Status.FAIL,
            "This domain receives mail but publishes no DMARC policy, so receivers cannot reliably reject spoofed mail.",
            severity=Severity.LOW,
            evidence=evidence,
        )
    return result(
        "dns-dmarc",
        Status.WARN,
        "No DMARC record found. If the domain sends or receives email, publish one (start with p=none and reporting).",
        severity=Severity.INFO,
        evidence=evidence,
    )


def _dnssec(lookup: _Lookup, host: str) -> CheckResult:
    validated = lookup.authenticated(host, "A") or lookup.authenticated(host, "AAAA")
    evidence = {"resolver_authenticated": validated}
    if validated:
        return result("dns-dnssec", Status.PASS, "Answers for this name are DNSSEC-validated by the resolver.", evidence=evidence)
    return result(
        "dns-dnssec",
        Status.WARN,
        "Answers for this name were not DNSSEC-validated. DNSSEC protects against forged DNS answers; it is optional and enabled at the DNS provider and registrar.",
        severity=Severity.INFO,
        evidence=evidence,
    )
