# ADR-0005: Malware reputation lookups and Threat watch

- Status: Accepted
- Date: 2026-12-11

## Reputation lookups (ruleset 2026.12.3, engine 0.3.0)

| Decision | Why | Consequence |
| --- | --- | --- |
| Each assessment asks three services whether they list the hostname: Google Safe Browsing (Lookup API v4), VirusTotal (API v3 domain report) and URLhaus (abuse.ch host lookup). | A hacked site that serves malware or phishing is the most urgent thing an owner can learn, and these three are widely used, free for non-commercial use and cover different data (browser warnings, 90+ vendor verdicts, malware distribution URLs plus the Spamhaus DBL and SURBL blocklists that URLhaus reports). | Three new checks in a new **reputation** category: 27 checks in total. |
| The checks are **unscored** (`CheckDefinition.scored = False`) and shown in their own panel. | The score measures configuration. A listing is a different kind of signal, can be a false positive, and depends on a third party's data at that moment. | A listed site keeps its configuration score; the panel says the lookups never change it. Listings still count in the severity totals, open findings, alert emails and before-and-after proofs, so a delisting can be proven like any other fix. |
| Only the hostname is sent, never a path, IP, account or email. Lookups read existing reports and never submit anything for scanning. | Data minimisation; submitting a URL to VirusTotal would make it public. | VirusTotal returns "not applicable" for a hostname it has never seen. |
| Keys come from environment variables (`SAFE_BROWSING_API_KEY`, `VIRUSTOTAL_API_KEY`, `URLHAUS_AUTH_KEY`). Without a key the check is "not applicable" and says the service is not configured. | No secrets in Git; the app must work without them. | Each key can be added or removed independently; nothing else changes. |
| Keys travel in headers where the service allows (`x-apikey`, `Auth-Key`); Safe Browsing only accepts `?key=`. Error messages are fixed strings ("rejected the API key", "rate limit reached", "answered HTTP 503") and never include the URL or response text. | Keys must never appear in stored evidence, logs or the UI. | Tested by asserting the key text is absent from every error result. |
| HTTPS only, 10 s per request, 2 MB response cap, checked against the scan's 90 s deadline. Service failures are **error** results, which leave the finding lifecycle unchanged. | A slow or broken third party must not hang a scan or "resolve" a finding. | Errors in these unscored checks do not mark the score incomplete. |
| Verdicts: Safe Browsing match = critical fail. VirusTotal: 2 or more engines say malicious = high fail; one malicious or any suspicious = medium warning (single-engine detections are often false positives). URLhaus: live malware URLs = critical fail; listed by Spamhaus DBL or SURBL = high fail; only past (offline) URLs = info warning. URLs in evidence are defanged (`hxxp://`). | Severity follows how visible and current the problem is. | Remediation guidance covers cleaning up, then requesting review or delisting from each service. |

## Threat watch

| Decision | Why | Consequence |
| --- | --- | --- |
| A Threat watch page shows CISA's Known Exploited Vulnerabilities catalogue (newest 30, with ransomware use and federal fix-by dates), CISA advisories, and BleepingComputer and The Hacker News headlines. | Owners asked for "recent cyber attacks"; KEV is the authoritative list of what attackers are exploiting now. | The page is public; signed-in users also see a "Relevant to your sites" section. |
| Feeds are fetched by the worker every 3 hours (`FEED_REFRESH_SECONDS`) from a fixed list in settings and stored in `FeedSnapshot` rows. Page requests only read the database. | No request-time fetching: a visitor cannot make the server call out, and a slow source cannot slow the page. | Data can be up to a few hours old (the page says when each source was updated). A failed refresh keeps the last good items and records the error. |
| KEV is fetched from CISA's official GitHub mirror (`cisagov/kev-data`), with cisa.gov as fallback. | The GitHub copy is the same data and is reachable from more networks. | Both are HTTPS and fixed in code. |
| RSS and Atom are parsed with `defusedxml` (no entities, no external references), capped at 12 MB, and reduced to title, link (http/https only) and date. Article text is never stored or shown. | Feed XML is untrusted input; publishers' articles are copyrighted. | Headlines link to the original articles. |
| "Relevant to your sites" matches the software names that a site's last assessment saw in its response headers (for example `Apache/2.4.49`, `PHP/8.1.2`) against KEV vendor and product names, as whole words, grouped by product. | A practical bridge from news to the owner's own risk, using evidence VeriHarden already has. | It is a hint, not a vulnerability test: the page says a header name does not prove a version is affected, and recommends updating and hiding versions. |

## Terms

The free VirusTotal API and the Safe Browsing Lookup API are for non-commercial
use. A commercial deployment needs VirusTotal's premium API and Google's Web Risk
API instead. Safe Browsing results carry the required "Advisory provided by
Google" attribution.
