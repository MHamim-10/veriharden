"""Fetch and parse public threat feeds: CISA KEV (JSON) and RSS/Atom news.

Only fixed HTTPS URLs from settings are fetched. XML is parsed with
defusedxml (no DTDs, no entity expansion). Only titles, links and dates are
kept from news feeds: article text is never copied.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

from defusedxml import ElementTree as SafeET
from defusedxml.common import DefusedXmlException

MAX_BYTES = 12 * 1024 * 1024
TIMEOUT = 20.0
USER_AGENT = "VeriHarden/0.3 threat-watch (+https://github.com/MHamim-10/veriharden)"
NEWS_ITEMS = 15
KEV_RECENT = 30
ATOM = "{http://www.w3.org/2005/Atom}"


class FeedError(Exception):
    def __init__(self, message: str):
        super().__init__(message)
        self.message = message[:200]


def fetch(url: str, *, timeout: float = TIMEOUT, max_bytes: int = MAX_BYTES) -> bytes:
    if not url.startswith("https://"):
        raise FeedError("only HTTPS feeds are fetched")
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})  # noqa: S310
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310 - fixed HTTPS URLs from settings
            data = response.read(max_bytes + 1)
    except urllib.error.HTTPError as exc:
        raise FeedError(f"HTTP {exc.code}") from None
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise FeedError(f"could not connect ({exc.__class__.__name__})") from None
    if len(data) > max_bytes:
        raise FeedError("the feed was larger than allowed")
    return data


def _clean_text(value: str | None, limit: int) -> str:
    return " ".join((value or "").split())[:limit]


def _safe_link(value: str | None) -> str | None:
    link = (value or "").strip()
    return link[:500] if link.startswith(("https://", "http://")) else None


def _iso(value: str | None) -> str | None:
    if not value:
        return None
    text = value.strip()
    try:
        parsed = parsedate_to_datetime(text)
    except (TypeError, ValueError, IndexError):
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).isoformat()


def parse_news(data: bytes, limit: int = NEWS_ITEMS) -> list[dict]:
    """Title, link and date of the newest items of an RSS 2.0 or Atom feed."""
    try:
        root = SafeET.fromstring(data)
    except (SafeET.ParseError, DefusedXmlException, ValueError) as exc:
        raise FeedError(f"the feed is not valid XML ({exc.__class__.__name__})") from None
    items: list[dict] = []
    for item in root.iter("item"):  # RSS 2.0
        title = _clean_text(item.findtext("title"), 300)
        link = _safe_link(item.findtext("link"))
        if title and link:
            items.append({"title": title, "link": link, "published": _iso(item.findtext("pubDate"))})
    if not items:
        for entry in root.iter(f"{ATOM}entry"):  # Atom
            title = _clean_text(entry.findtext(f"{ATOM}title"), 300)
            link_el = entry.find(f"{ATOM}link[@rel='alternate']")
            if link_el is None:
                link_el = entry.find(f"{ATOM}link")
            link = _safe_link(link_el.get("href") if link_el is not None else None)
            published = entry.findtext(f"{ATOM}published") or entry.findtext(f"{ATOM}updated")
            if title and link:
                items.append({"title": title, "link": link, "published": _iso(published)})
    items.sort(key=lambda i: i["published"] or "", reverse=True)
    return items[:limit]


def parse_kev(data: bytes, recent: int = KEV_RECENT) -> tuple[list[dict], dict]:
    """The most recently added KEV entries, plus a compact index of all of them."""
    try:
        catalog = json.loads(data.decode("utf-8"))
        vulnerabilities = catalog["vulnerabilities"]
        if not isinstance(vulnerabilities, list):
            raise TypeError
    except (UnicodeDecodeError, ValueError, KeyError, TypeError):
        raise FeedError("the KEV catalog was not in the expected format") from None
    rows = []
    for v in vulnerabilities:
        if not isinstance(v, dict) or not str(v.get("cveID", "")).startswith("CVE-"):
            continue
        rows.append(
            {
                "cve": _clean_text(v.get("cveID"), 30),
                "vendor": _clean_text(v.get("vendorProject"), 100),
                "product": _clean_text(v.get("product"), 120),
                "name": _clean_text(v.get("vulnerabilityName"), 200),
                "added": _clean_text(v.get("dateAdded"), 10),
                "due": _clean_text(v.get("dueDate"), 10),
                "ransomware": str(v.get("knownRansomwareCampaignUse", "")).lower() == "known",
                "description": _clean_text(v.get("shortDescription"), 400),
                "action": _clean_text(v.get("requiredAction"), 300),
            }
        )
    rows.sort(key=lambda r: (r["added"], r["cve"]), reverse=True)
    index = [[r["cve"], r["vendor"], r["product"], r["added"], r["ransomware"], r["name"]] for r in rows]
    extra = {
        "total": len(rows),
        "catalog_version": _clean_text(str(catalog.get("catalogVersion", "")), 40),
        "released": _clean_text(str(catalog.get("dateReleased", "")), 40),
        "index": index,
    }
    return rows[:recent], extra
