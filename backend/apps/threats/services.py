"""Threat watch: refresh feed snapshots and match KEV entries to your sites."""

from __future__ import annotations

import logging
import re
from datetime import timedelta

from django.conf import settings
from django.db.models import Q
from django.utils import timezone

from apps.domains.services import active_domains
from apps.scans.models import CheckResult, Scan

from . import feeds
from .models import FeedSnapshot

log = logging.getLogger("veriharden.threats")


def feed_config() -> list[dict]:
    return settings.THREAT_FEEDS


def refresh_feed(config: dict, now=None) -> FeedSnapshot:
    """Fetch one feed (trying each URL in turn). Keeps the old items on failure."""
    now = now or timezone.now()
    snapshot, _ = FeedSnapshot.objects.get_or_create(source=config["id"])
    snapshot.attempted_at = now
    error = "no URL configured"
    for url in config["urls"]:
        try:
            data = feeds.fetch(url)
            if config["kind"] == "kev":
                items, extra = feeds.parse_kev(data)
            else:
                items, extra = feeds.parse_news(data), {}
        except feeds.FeedError as exc:
            error = exc.message
            continue
        snapshot.items, snapshot.extra = items, extra
        snapshot.ok, snapshot.error, snapshot.fetched_at = True, "", now
        snapshot.save()
        log.info("Threat feed %s refreshed: %d items", config["id"], len(items))
        return snapshot
    snapshot.ok, snapshot.error = False, error
    snapshot.save(update_fields=["attempted_at", "ok", "error"])
    log.warning("Threat feed %s failed: %s", config["id"], error)
    return snapshot


def refresh_due_feeds(now=None) -> int:
    """Refresh feeds whose last attempt is older than the refresh interval."""
    now = now or timezone.now()
    interval = timedelta(seconds=settings.VERIHARDEN.get("FEED_REFRESH_SECONDS", 3 * 3600))
    attempted = dict(FeedSnapshot.objects.values_list("source", "attempted_at"))
    refreshed = 0
    for config in feed_config():
        last = attempted.get(config["id"])
        if last is None or last <= now - interval:
            refresh_feed(config, now)
            refreshed += 1
    return refreshed


def threat_overview() -> dict:
    snapshots = {s.source: s for s in FeedSnapshot.objects.all()}
    sources, news, kev, advisories = [], [], None, None
    for config in feed_config():
        snap = snapshots.get(config["id"])
        source = {
            "id": config["id"],
            "name": config["name"],
            "home": config["home"],
            "kind": config["kind"],
            "ok": bool(snap and snap.ok),
            "fetched_at": snap.fetched_at if snap else None,
        }
        sources.append(source)
        if snap is None:
            continue
        if config["kind"] == "kev":
            kev = {
                "total": snap.extra.get("total", 0),
                "catalog_version": snap.extra.get("catalog_version", ""),
                "fetched_at": snap.fetched_at,
                "items": snap.items,
            }
        elif config.get("section") == "advisories":
            advisories = {"name": config["name"], "home": config["home"], "fetched_at": snap.fetched_at, "items": snap.items[:10]}
        else:
            news.append({"id": config["id"], "name": config["name"], "home": config["home"], "fetched_at": snap.fetched_at, "items": snap.items[:8]})
    updated = [s["fetched_at"] for s in sources if s["fetched_at"]]
    return {"updated_at": max(updated) if updated else None, "sources": sources, "kev": kev, "advisories": advisories, "news": news}


# --- "relevant to your sites" ---------------------------------------------------------

# Software names seen in response headers, mapped to how CISA names them in KEV.
PRODUCTS = [
    (re.compile(r"apache-coyote|\btomcat\b", re.I), "Apache Tomcat", "apache", "tomcat"),
    (re.compile(r"\bapache\b", re.I), "Apache HTTP Server", "apache", "http server"),
    (re.compile(r"\bnginx\b", re.I), "NGINX", "", "nginx"),
    (re.compile(r"microsoft-iis", re.I), "Microsoft IIS", "microsoft", "internet information services"),
    (re.compile(r"\bphp\b", re.I), "PHP", "php", "php"),
    (re.compile(r"openssl", re.I), "OpenSSL", "openssl", "openssl"),
    (re.compile(r"asp\.net", re.I), "Microsoft .NET / ASP.NET", "microsoft", ".net"),
    (re.compile(r"wordpress", re.I), "WordPress", "wordpress", ""),
    (re.compile(r"drupal", re.I), "Drupal", "drupal", ""),
    (re.compile(r"joomla", re.I), "Joomla!", "joomla", ""),
    (re.compile(r"jetty", re.I), "Eclipse Jetty", "eclipse", "jetty"),
    (re.compile(r"weblogic", re.I), "Oracle WebLogic Server", "oracle", "weblogic"),
    (re.compile(r"litespeed", re.I), "LiteSpeed", "litespeed", ""),
]


def software_seen(evidence: dict) -> list[str]:
    values = list(evidence.get("software") or [])
    values += [v for v in (evidence.get("headers") or {}).values() if v not in values]
    return [str(v)[:200] for v in values][:10]


def _has_word(text: str, word: str) -> bool:
    return re.search(rf"(?<![a-z0-9]){re.escape(word)}(?![a-z0-9])", text) is not None


def kev_matches(index: list, vendor_kw: str, product_kw: str) -> list[list]:
    """KEV rows whose vendor and product contain the keywords as whole words
    (so "PHP" does not match "PHPMailer")."""
    hits = []
    for row in index:
        vendor, product = str(row[1]).lower(), str(row[2]).lower()
        if vendor_kw and not _has_word(vendor, vendor_kw):
            continue
        if product_kw and not _has_word(product, product_kw):
            continue
        hits.append(row)
    return hits


def relevant_for_user(user) -> list[dict]:
    """One entry per product seen on the user's sites, with the sites that reveal it."""
    snap = FeedSnapshot.objects.filter(source="kev").first()
    index = (snap.extra.get("index") if snap else None) or []
    if not index:
        return []
    products: dict[str, dict] = {}
    for domain in active_domains(user).order_by("hostname"):
        scan = domain.scans.filter(status=Scan.Status.COMPLETED).order_by("-completed_at").first()
        if scan is None:
            continue
        row = CheckResult.objects.filter(Q(scan=scan) & Q(check_id="software-version-disclosure")).first()
        if row is None:
            continue
        seen = software_seen(row.evidence or {})
        reported: set[str] = set()
        for value in seen:
            for pattern, label, vendor_kw, product_kw in PRODUCTS:
                if label in reported or not pattern.search(value):
                    continue
                reported.add(label)
                if label not in products:
                    hits = kev_matches(index, vendor_kw, product_kw)
                    products[label] = {
                        "product": label,
                        "kev_count": len(hits),
                        "ransomware_count": sum(1 for h in hits if h[4]),
                        "newest": [{"cve": h[0], "name": h[5], "added": h[3], "ransomware": bool(h[4])} for h in hits[:5]],
                        "sites": [],
                    }
                products[label]["sites"].append(
                    {"domain_id": domain.id, "hostname": domain.hostname, "scan_id": scan.id, "software": value}
                )
                break
    return sorted(products.values(), key=lambda p: (-p["kev_count"], p["product"]))
