"""Third-party reputation lookups: is this hostname on a malware or phishing list?

These calls never touch the assessed site. They send only the (already
validated) hostname to fixed, well-known services over HTTPS:

- Google Safe Browsing Lookup API v4 (non-commercial use; advisory provided by Google)
- VirusTotal API v3 domain report (public API: non-commercial, 4 requests/minute)
- URLhaus host lookup by abuse.ch (free Auth-Key)

Each service is optional: without its key the check reports "not configured".
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass

MAX_RESPONSE_BYTES = 2 * 1024 * 1024
DEFAULT_TIMEOUT = 10.0
CLIENT_ID = "veriharden"
CLIENT_VERSION = "0.3.0"
USER_AGENT = "VeriHarden/0.3 (+https://github.com/MHamim-10/veriharden)"

SAFE_BROWSING_URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
VIRUSTOTAL_URL = "https://www.virustotal.com/api/v3/domains/{host}"
URLHAUS_URL = "https://urlhaus-api.abuse.ch/v1/host/"


@dataclass(frozen=True)
class ReputationConfig:
    safe_browsing_key: str = ""
    virustotal_key: str = ""
    urlhaus_key: str = ""
    timeout: float = DEFAULT_TIMEOUT

    @property
    def any_configured(self) -> bool:
        return bool(self.safe_browsing_key or self.virustotal_key or self.urlhaus_key)


class ReputationError(Exception):
    """A lookup failed. ``message`` is safe to show (never contains a key)."""

    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


@dataclass(frozen=True)
class HttpResult:
    status: int
    body: bytes

    def json(self) -> dict:
        try:
            data = json.loads(self.body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise ReputationError("the service returned a response that is not valid JSON") from None
        if not isinstance(data, dict):
            raise ReputationError("the service returned an unexpected response")
        return data


# (method, url, headers, body, timeout) -> HttpResult. Replaced in tests.
Transport = Callable[[str, str, dict[str, str], bytes | None, float], HttpResult]


def urllib_transport(method: str, url: str, headers: dict[str, str], body: bytes | None, timeout: float) -> HttpResult:
    if not url.startswith("https://"):  # only the fixed service URLs above are ever requested
        raise ReputationError("refusing a non-HTTPS service URL")
    request = urllib.request.Request(url, data=body, method=method, headers={"User-Agent": USER_AGENT, **headers})  # noqa: S310
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310 - fixed https URLs only
            data = response.read(MAX_RESPONSE_BYTES + 1)
            status = response.status
    except urllib.error.HTTPError as exc:
        data = exc.read(64 * 1024) if exc.fp else b""
        status = exc.code
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise ReputationError(f"the service could not be reached ({exc.__class__.__name__})") from None
    if len(data) > MAX_RESPONSE_BYTES:
        raise ReputationError("the service's response was too large")
    return HttpResult(status, data)


def _check_status(result: HttpResult, service: str) -> None:
    if result.status in (401, 403):
        raise ReputationError(f"{service} rejected the API key configured on this VeriHarden instance")
    if result.status == 429:
        raise ReputationError(f"{service}'s rate limit was reached; assess again in a few minutes")
    if result.status >= 400:
        raise ReputationError(f"{service} answered HTTP {result.status}")


def safe_browsing_lookup(host: str, key: str, transport: Transport, timeout: float) -> list[dict]:
    """Matches for http:// and https:// on the host, as returned by Google."""
    body = {
        "client": {"clientId": CLIENT_ID, "clientVersion": CLIENT_VERSION},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": f"http://{host}/"}, {"url": f"https://{host}/"}],
        },
    }
    url = f"{SAFE_BROWSING_URL}?{urllib.parse.urlencode({'key': key})}"
    result = transport("POST", url, {"Content-Type": "application/json"}, json.dumps(body).encode(), timeout)
    _check_status(result, "Google Safe Browsing")
    matches = result.json().get("matches") or []
    return [m for m in matches if isinstance(m, dict)]


def virustotal_lookup(host: str, key: str, transport: Transport, timeout: float) -> dict | None:
    """The domain object's attributes, or None when VirusTotal has no record."""
    result = transport("GET", VIRUSTOTAL_URL.format(host=urllib.parse.quote(host, safe="")), {"x-apikey": key, "Accept": "application/json"}, None, timeout)
    if result.status == 404:
        return None
    _check_status(result, "VirusTotal")
    data = result.json().get("data") or {}
    attributes = data.get("attributes") if isinstance(data, dict) else None
    if not isinstance(attributes, dict):
        raise ReputationError("VirusTotal returned an unexpected response")
    return attributes


def urlhaus_lookup(host: str, key: str, transport: Transport, timeout: float) -> dict:
    body = urllib.parse.urlencode({"host": host}).encode()
    headers = {"Auth-Key": key, "Content-Type": "application/x-www-form-urlencoded"}
    result = transport("POST", URLHAUS_URL, headers, body, timeout)
    _check_status(result, "URLhaus")
    data = result.json()
    status = data.get("query_status")
    if status in ("ok", "no_results"):
        return data
    if status == "unknown_auth_key":
        raise ReputationError("URLhaus rejected the Auth-Key configured on this VeriHarden instance")
    raise ReputationError(f"URLhaus could not look up this host ({str(status)[:40]})")
