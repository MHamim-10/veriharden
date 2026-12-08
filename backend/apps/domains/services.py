"""Domain registration and DNS TXT ownership verification."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import timedelta

from django.conf import settings
from django.db import transaction
from django.utils import timezone

from api.errors import ApiProblem
from veriharden_scanner import HostnameError, normalize_hostname
from veriharden_scanner.net.dns import DnsLookupError, DnsPythonResolver, NoAnswer, NXDomain

from .models import Domain, VerificationChallenge
from .verification import expected_value, record_name, value_present


def get_resolver():
    """Public resolvers only. Replaced with a fake in tests."""
    return DnsPythonResolver(settings.SCANNER_DNS_RESOLVERS)


def active_domains(user):
    return Domain.objects.filter(user=user, deleted_at__isnull=True)


def get_domain_for_user(user, domain_id) -> Domain:
    """Ownership check in one place. Someone else's domain is 'not found'."""
    domain = active_domains(user).filter(pk=domain_id).first()
    if domain is None:
        raise ApiProblem(404, "not_found", "Domain not found")
    return domain


def challenge_value(challenge: VerificationChallenge) -> str:
    return expected_value(settings.VERIFICATION_HMAC_KEY, str(challenge.id))


def instructions(domain: Domain, challenge: VerificationChallenge | None) -> dict | None:
    if challenge is None:
        return None
    return {
        "record_type": "TXT",
        "record_name": record_name(domain.hostname),
        "record_value": challenge_value(challenge),
        "expires_at": challenge.expires_at,
        "verified_at": challenge.verified_at,
        "expired": challenge.is_expired,
    }


def latest_challenge(domain: Domain) -> VerificationChallenge | None:
    return domain.challenges.order_by("-created_at").first()


def issue_challenge(domain: Domain) -> VerificationChallenge:
    ttl = timedelta(days=settings.VERIHARDEN["CHALLENGE_TTL_DAYS"])
    return VerificationChallenge.objects.create(domain=domain, expires_at=timezone.now() + ttl)


def create_domain(user, raw_hostname: str, attested: bool) -> Domain:
    if not user.email_verified:
        raise ApiProblem(403, "email_not_verified", "Confirm your email address first", "Use the link we emailed you, or request a new one.")
    if not attested:
        raise ApiProblem(
            422,
            "attestation_required",
            "Confirm you are authorised to assess this hostname",
            errors=[{"field": "authorization_confirmed", "message": "Required."}],
        )
    try:
        hostname = normalize_hostname(raw_hostname)
    except HostnameError as exc:
        raise ApiProblem(422, "invalid_hostname", "That hostname can't be assessed", exc.message, errors=[{"field": "hostname", "message": exc.message}]) from None
    domains = active_domains(user)
    if domains.filter(hostname=hostname).exists():
        raise ApiProblem(409, "domain_exists", "You have already added this hostname.")
    if domains.count() >= settings.VERIHARDEN["MAX_DOMAINS_PER_USER"]:
        raise ApiProblem(409, "domain_limit", "Domain limit reached", "Remove a domain you no longer need to add another.")
    with transaction.atomic():
        domain = Domain.objects.create(user=user, hostname=hostname, authorization_attested_at=timezone.now())
        issue_challenge(domain)
    return domain


def lookup_txt(name: str) -> list[str]:
    try:
        return list(get_resolver().query(name, "TXT", timeout=5.0).records)
    except (NXDomain, NoAnswer):
        return []


@dataclass
class VerificationResult:
    verified: bool
    record_name: str
    expected_value: str
    observed_values: list[str] = field(default_factory=list)


def verify_domain(domain: Domain) -> VerificationResult:
    challenge = latest_challenge(domain)
    if challenge is None:
        raise ApiProblem(409, "no_challenge", "Request a verification record first.")
    if challenge.is_expired:
        raise ApiProblem(410, "challenge_expired", "This verification record has expired", "Request a new one and update your DNS record.")
    name = record_name(domain.hostname)
    expected = challenge_value(challenge)
    try:
        observed = lookup_txt(name)
    except DnsLookupError:
        raise ApiProblem(503, "dns_lookup_failed", "DNS lookup failed", "We couldn't query DNS just now. Try again in a minute.") from None
    now = timezone.now()
    verified = value_present(observed, expected)
    challenge.attempts += 1
    challenge.last_checked_at = now
    challenge_fields = ["attempts", "last_checked_at"]
    if verified:
        if challenge.verified_at is None:
            challenge.verified_at = now
            challenge_fields.append("verified_at")
        domain.status = Domain.Status.VERIFIED
        domain.verified_at = domain.verified_at or now
        domain.last_verified_at = now
        domain.save(update_fields=["status", "verified_at", "last_verified_at"])
    challenge.save(update_fields=challenge_fields)
    return VerificationResult(verified, name, expected, [value[:300] for value in observed[:10]])


def recheck_ownership(domain: Domain) -> bool:
    """Run before every scan. Raises DnsLookupError if DNS cannot be queried."""
    challenge = domain.challenges.filter(verified_at__isnull=False).order_by("-verified_at").first()
    if challenge is None:
        return False
    observed = lookup_txt(record_name(domain.hostname))
    if value_present(observed, challenge_value(challenge)):
        domain.last_verified_at = timezone.now()
        domain.save(update_fields=["last_verified_at"])
        return True
    domain.status = Domain.Status.LAPSED
    domain.save(update_fields=["status"])
    return False
