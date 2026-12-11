"""Reputation checks: Google Safe Browsing, VirusTotal and URLhaus.

They are reported and tracked like other findings (so a delisting can be
proven by a later assessment) but never change the configuration score.
"""

from __future__ import annotations

from datetime import datetime, timezone

from ..catalog import result
from ..net.context import Deadline
from ..reputation import (
    ReputationConfig,
    ReputationError,
    Transport,
    safe_browsing_lookup,
    urlhaus_lookup,
    urllib_transport,
    virustotal_lookup,
)
from ..results import CheckResult, Severity, Status

CHECK_IDS = ("rep-safe-browsing", "rep-virustotal", "rep-urlhaus")
NOT_CONFIGURED = "This lookup is not configured on this VeriHarden instance, so it was skipped."
THREAT_WORDS = {
    "MALWARE": "malware",
    "SOCIAL_ENGINEERING": "phishing or deceptive content",
    "UNWANTED_SOFTWARE": "unwanted software",
    "POTENTIALLY_HARMFUL_APPLICATION": "potentially harmful apps",
}


def evaluate(host: str, config: ReputationConfig | None, deadline: Deadline, transport: Transport | None = None) -> list[CheckResult]:
    config = config or ReputationConfig()
    transport = transport or urllib_transport
    return [
        _run("rep-safe-browsing", config.safe_browsing_key, lambda t: _safe_browsing(host, config.safe_browsing_key, transport, t), config, deadline),
        _run("rep-virustotal", config.virustotal_key, lambda t: _virustotal(host, config.virustotal_key, transport, t), config, deadline),
        _run("rep-urlhaus", config.urlhaus_key, lambda t: _urlhaus(host, config.urlhaus_key, transport, t), config, deadline),
    ]


def _run(check_id, key, func, config: ReputationConfig, deadline: Deadline) -> CheckResult:
    if not key:
        return result(check_id, Status.NOT_APPLICABLE, NOT_CONFIGURED)
    timeout = min(config.timeout, deadline.remaining())
    if timeout <= 0.5:
        return result(check_id, Status.ERROR, "This lookup could not be completed: the assessment ran out of time.")
    try:
        return func(timeout)
    except ReputationError as exc:
        return result(check_id, Status.ERROR, f"This lookup could not be completed: {exc.message}.")


def _safe_browsing(host: str, key: str, transport: Transport, timeout: float) -> CheckResult:
    matches = safe_browsing_lookup(host, key, transport, timeout)
    evidence = {
        "matches": [
            {"threat_type": m.get("threatType"), "platform": m.get("platformType"), "url": (m.get("threat") or {}).get("url")}
            for m in matches[:20]
        ],
        "transparency_report": f"https://transparencyreport.google.com/safe-browsing/search?url={host}",
        "attribution": "Advisory provided by Google",
    }
    if matches:
        kinds = sorted({THREAT_WORDS.get(str(m.get("threatType")), str(m.get("threatType")).lower()) for m in matches})
        return result(
            "rep-safe-browsing",
            Status.FAIL,
            f"Google Safe Browsing lists this site for {', '.join(kinds)}. Browsers such as Chrome and Firefox may show visitors a "
            "full-page warning. Advisory provided by Google.",
            severity=Severity.CRITICAL,
            evidence=evidence,
        )
    return result("rep-safe-browsing", Status.PASS, "Google Safe Browsing does not list this site. Advisory provided by Google.", evidence=evidence)


def _virustotal(host: str, key: str, transport: Transport, timeout: float) -> CheckResult:
    attributes = virustotal_lookup(host, key, transport, timeout)
    report = f"https://www.virustotal.com/gui/domain/{host}"
    if attributes is None:
        return result(
            "rep-virustotal",
            Status.NOT_APPLICABLE,
            "VirusTotal has no record of this hostname yet, so there is no verdict to report.",
            evidence={"report": report},
        )
    stats = attributes.get("last_analysis_stats") or {}
    malicious = int(stats.get("malicious") or 0)
    suspicious = int(stats.get("suspicious") or 0)
    total = sum(int(v or 0) for v in stats.values() if isinstance(v, int | float))
    flagged = []
    for engine, verdict in sorted((attributes.get("last_analysis_results") or {}).items()):
        if isinstance(verdict, dict) and verdict.get("category") in ("malicious", "suspicious"):
            flagged.append({"vendor": str(engine)[:80], "category": verdict.get("category"), "result": str(verdict.get("result") or "")[:80]})
    analysed = attributes.get("last_analysis_date")
    evidence = {
        "stats": {k: stats.get(k) for k in ("malicious", "suspicious", "harmless", "undetected", "timeout")},
        "flagged_by": flagged[:20],
        "community_reputation": attributes.get("reputation"),
        "last_analysis": datetime.fromtimestamp(analysed, timezone.utc).isoformat() if isinstance(analysed, int) else None,
        "report": report,
    }
    names = ", ".join(f["vendor"] for f in flagged[:5])
    if malicious >= 2:
        return result(
            "rep-virustotal",
            Status.FAIL,
            f"{malicious} of {total} security vendors on VirusTotal flag this hostname as malicious ({names}).",
            severity=Severity.HIGH,
            evidence=evidence,
        )
    if malicious == 1 or suspicious >= 1:
        what = "malicious" if malicious else "suspicious"
        return result(
            "rep-virustotal",
            Status.WARN,
            f"One or more security vendors on VirusTotal flag this hostname as {what} ({names}). A single flag is often a false "
            "positive, but check it: some browsers, mail filters and firewalls use these verdicts.",
            severity=Severity.MEDIUM,
            evidence=evidence,
        )
    return result("rep-virustotal", Status.PASS, f"None of the {total} security vendors on VirusTotal flag this hostname.", evidence=evidence)


def _defang(url: str) -> str:
    return url.replace("http://", "hxxp://").replace("https://", "hxxps://")[:300]


def _urlhaus(host: str, key: str, transport: Transport, timeout: float) -> CheckResult:
    data = urlhaus_lookup(host, key, transport, timeout)
    urls = [u for u in (data.get("urls") or []) if isinstance(u, dict)]
    online = [u for u in urls if u.get("url_status") == "online"]
    blocklists = data.get("blacklists") if isinstance(data.get("blacklists"), dict) else {}
    listed = {name: value for name, value in blocklists.items() if value and value != "not listed"}
    evidence = {
        "url_count": int(data.get("url_count") or len(urls)) if data.get("query_status") == "ok" else 0,
        "online": len(online),
        "recent_urls": [
            {
                "url": _defang(str(u.get("url") or "")),
                "status": u.get("url_status"),
                "threat": u.get("threat"),
                "added": u.get("date_added"),
            }
            for u in urls[:10]
        ],
        "domain_blocklists": blocklists,
        "reference": data.get("urlhaus_reference"),
    }
    if online:
        return result(
            "rep-urlhaus",
            Status.FAIL,
            f"URLhaus lists {len(online)} URL(s) on this host that are serving malware right now. The site is likely compromised: "
            "remove the files, find how they were uploaded, and request removal.",
            severity=Severity.CRITICAL,
            evidence=evidence,
        )
    if listed:
        which = ", ".join(f"{name.replace('_', ' ')}: {value}" for name, value in listed.items())
        return result(
            "rep-urlhaus",
            Status.FAIL,
            f"The hostname is on a domain blocklist reported by URLhaus ({which}). Mail and web filters may block it.",
            severity=Severity.HIGH,
            evidence=evidence,
        )
    if urls:
        return result(
            "rep-urlhaus",
            Status.WARN,
            f"URLhaus recorded {len(urls)} malware URL(s) on this host in the past; none are online now. Make sure the cleanup was complete.",
            severity=Severity.INFO,
            evidence=evidence,
        )
    return result("rep-urlhaus", Status.PASS, "URLhaus has no malware URLs recorded on this host.", evidence=evidence)
