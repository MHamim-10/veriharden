"""Run one assessment of one hostname."""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone

from . import catalog
from .checks import cookies, disclosure, dns_records, headers, redirects, reputation, security_txt, tls_protocols
from .checks import tls as tls_checks
from .hostnames import HostnameError, normalize_hostname
from .net.context import Deadline, ScanContext
from .net.dns import DnsLookupError, NoAnswer, NXDomain, ResolvedAddresses, resolve_addresses
from .net.http import FetchChain, fetch_chain
from .net.policy import BlockedAddressError
from .net.tls import LegacyProbe, TlsInspection, inspect_tls, probe_legacy_tls
from .results import CheckResult
from .scoring import ScoreResult, calculate_score
from .version import ENGINE_VERSION, RULESET_VERSION

log = logging.getLogger(__name__)


class AssessmentError(Exception):
    """The scan could not run at all. ``message`` is safe to show to users."""

    def __init__(self, code: str, message: str, evidence: dict | None = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.evidence = evidence or {}


@dataclass(frozen=True)
class AssessmentReport:
    hostname: str
    started_at: datetime
    completed_at: datetime
    addresses: ResolvedAddresses
    results: tuple[CheckResult, ...]
    score: ScoreResult
    engine_version: str = ENGINE_VERSION
    ruleset_version: str = RULESET_VERSION
    connections: dict = field(default_factory=dict)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def run_assessment(
    hostname: str, ctx: ScanContext, *, clock: Callable[[], datetime] = _utcnow
) -> AssessmentReport:
    started = clock()
    try:
        host = normalize_hostname(hostname)
    except HostnameError as exc:
        raise AssessmentError("invalid_hostname", exc.message) from None

    deadline = Deadline(ctx.timeouts.scan)

    # 1. Resolve once. Every later connection uses exactly these addresses.
    try:
        addresses = resolve_addresses(ctx.resolver, host, timeout=ctx.timeouts.dns)
    except (NXDomain, NoAnswer):
        raise AssessmentError("dns_no_addresses", f"{host} has no A or AAAA records.") from None
    except DnsLookupError as exc:
        raise AssessmentError("dns_error", f"Looking up {host} failed: {exc}.") from None

    # 2. Validate every address. One non-public address stops the scan.
    for address in addresses.all:
        try:
            ctx.policy.check(address)
        except BlockedAddressError as exc:
            raise AssessmentError(
                "blocked_address",
                f"{host} resolves to {exc.address}, which is not a public internet address. "
                "VeriHarden only assesses hostnames that point entirely to public addresses.",
                evidence={"address": exc.address, "reason": exc.reason, "addresses": list(addresses.all)},
            ) from None

    ips = addresses.all
    now = clock()
    results: list[CheckResult] = []

    # 3. TLS facts.
    inspection = _guard(
        lambda: inspect_tls(ctx, host, ips, deadline),
        lambda reason: TlsInspection(None, False, False, error_code="internal", error_message=reason),
    )
    results += _run_checks(tls_checks.CHECK_IDS, lambda: tls_checks.evaluate(inspection, host, now))

    # 3b. Old TLS versions, tested against the address that answered above.
    legacy: LegacyProbe | None = None
    if inspection.handshake_ok and inspection.ip:
        legacy = _guard(
            lambda: probe_legacy_tls(ctx, host, inspection.ip, deadline),
            lambda _: LegacyProbe(inspection.ip, errors=("TLSv1", "TLSv1.1")),
        )
    results += _run_checks(tls_protocols.CHECK_IDS, lambda: tls_protocols.evaluate(legacy))

    # 4. HTTP(S) fetches.
    https_chain: FetchChain | None = None
    if inspection.handshake_ok:
        https_chain = _guard(lambda: fetch_chain(ctx, host, ips, "https", deadline), lambda _: FetchChain("https"))
    http_chain = _guard(lambda: fetch_chain(ctx, host, ips, "http", deadline), lambda _: FetchChain("http"))

    results += _run_checks(redirects.CHECK_IDS, lambda: redirects.evaluate(http_chain))

    # 5. Headers and cookies come from the HTTPS response when there is one.
    # If HTTPS works at the TLS level, the HTTPS page is the one assessed; a
    # failure to fetch it is an error, not a reason to fall back to HTTP.
    if https_chain is not None:
        source_chain, is_https = https_chain, True
    else:
        source_chain, is_https = http_chain, False
    final = source_chain.final
    if final is None:
        error = source_chain.error
        reason = error.message if error else "no HTTP response was received"
        results += catalog.error_results(headers.CHECK_IDS, reason)
        results += catalog.error_results(disclosure.CHECK_IDS, reason)
        results += catalog.error_results(cookies.CHECK_IDS[:1], reason)
    else:
        redirect_page = final.is_redirect and source_chain.stop_reason is not None
        results += _run_checks(
            headers.CHECK_IDS,
            lambda: headers.evaluate(final, is_https=is_https, is_redirect_page=redirect_page),
        )
        results += _run_checks(disclosure.CHECK_IDS, lambda: disclosure.evaluate(final))
        results += _run_checks(
            cookies.CHECK_IDS[:1], lambda: cookies.evaluate(source_chain, is_https=is_https, now=now)
        )

    # 5b. security.txt: the only request for a path other than /, and the only
    # response body the scanner reads (capped at 16 KB).
    security_chain: FetchChain | None = None
    if inspection.handshake_ok:
        security_chain = _guard(
            lambda: fetch_chain(
                ctx, host, ips, "https", deadline, path=security_txt.PATH, max_body=security_txt.MAX_BYTES
            ),
            lambda _: FetchChain("https"),
        )
    results += _run_checks(security_txt.CHECK_IDS, lambda: security_txt.evaluate(security_chain, now))

    # 6. DNS records.
    results += _run_checks(
        dns_records.CHECK_IDS,
        lambda: dns_records.evaluate(ctx.resolver, host, addresses, deadline, ctx.timeouts.dns),
    )

    # 7. Third-party reputation (never contacts the site; never scored).
    results += _run_checks(
        reputation.CHECK_IDS,
        lambda: reputation.evaluate(host, ctx.reputation, deadline, ctx.reputation_transport),
    )

    connections = {
        "tls_ip": inspection.ip,
        "https_hops": [r.url for r in (https_chain.responses if https_chain else [])],
        "http_hops": [r.url for r in http_chain.responses],
        "https_stop_reason": https_chain.stop_reason if https_chain else None,
        "http_stop_reason": http_chain.stop_reason,
    }
    return AssessmentReport(
        hostname=host,
        started_at=started,
        completed_at=clock(),
        addresses=addresses,
        results=tuple(results),
        score=calculate_score(results),
        connections=connections,
    )


def _guard(func, fallback):
    try:
        return func()
    except BlockedAddressError:
        raise
    except Exception as exc:  # a bug in one stage must not lose the whole scan
        log.exception("Scanner stage failed")
        return fallback(f"internal error ({exc.__class__.__name__})")


def _run_checks(check_ids, func) -> list[CheckResult]:
    try:
        return list(func())
    except BlockedAddressError:
        raise
    except Exception as exc:
        log.exception("Check evaluation failed for %s", check_ids)
        return catalog.error_results(check_ids, f"internal error ({exc.__class__.__name__})")
