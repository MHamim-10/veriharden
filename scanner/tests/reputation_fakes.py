"""A fake HTTP transport for the reputation services."""

from __future__ import annotations

import json

from veriharden_scanner.reputation import HttpResult, ReputationError

CLEAN_VT = {
    "data": {
        "attributes": {
            "last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 62, "undetected": 30, "timeout": 0},
            "last_analysis_results": {"Engine A": {"category": "harmless", "result": "clean"}},
            "reputation": 0,
            "last_analysis_date": 1796900000,
        }
    }
}


class FakeServices:
    def __init__(self, safe_browsing=None, virustotal=None, urlhaus=None, statuses=None, fail=None):
        self.responses = {
            "safebrowsing": safe_browsing if safe_browsing is not None else {},
            "virustotal": virustotal if virustotal is not None else CLEAN_VT,
            "urlhaus": urlhaus if urlhaus is not None else {"query_status": "no_results"},
        }
        self.statuses = statuses or {}
        self.fail = fail or set()
        self.calls: list[tuple[str, str, dict, bytes | None]] = []

    def __call__(self, method, url, headers, body, timeout):
        self.calls.append((method, url, headers, body))
        service = "safebrowsing" if "safebrowsing" in url else "virustotal" if "virustotal" in url else "urlhaus"
        if service in self.fail:
            raise ReputationError("the service could not be reached (TimeoutError)")
        return HttpResult(self.statuses.get(service, 200), json.dumps(self.responses[service]).encode())
