# API (v1)

Base path: `/api/v1`. JSON in and out. Every endpoint needs a signed-in session
unless marked **public**. State-changing requests need the CSRF token from the
`vh_csrf` cookie (`__Host-vh_csrf` in production) in an `X-CSRFToken` header.
Interactive docs are served at `/api/v1/docs` when `DEBUG` is on.

Errors use RFC 9457 problem details (`application/problem+json`):

```json
{"type": "urn:veriharden:problem:scan_cooldown", "title": "Please wait before assessing this domain again",
 "status": 429, "code": "scan_cooldown", "detail": "...", "request_id": "3f9c1a2b7d4e5f60"}
```

Another user's resources always return **404**, never 403.

## Auth

| Method | Path | Notes |
| --- | --- | --- |
| GET | `/auth/csrf` | **public**. Sets the CSRF cookie |
| POST | `/auth/register` | **public**. `{email, password}` -> 202, same response whether or not the email exists |
| POST | `/auth/verify-email` | **public**. `{uid, token}` from the email link |
| POST | `/auth/resend-verification` | 3 per hour |
| POST | `/auth/login` | **public**. `{email, password}`; 5 failures per account per 15 min -> 429 |
| POST | `/auth/logout` | |
| GET | `/auth/me` | Current user |
| POST | `/auth/password-reset/request` | **public**. `{email}` -> always 202 |
| POST | `/auth/password-reset/confirm` | **public**. `{uid, token, new_password}`; signs out all sessions |
| POST | `/auth/change-password` | `{current_password, new_password}`; keeps this session, ends others |
| POST | `/auth/account/delete` | `{password}`; hard-deletes the account and its data |

## Domains

| Method | Path | Notes |
| --- | --- | --- |
| GET | `/domains` | Your active domains with latest scan and open-finding counts |
| POST | `/domains` | `{hostname, authorization_confirmed: true}` -> 201 with DNS instructions; requires a confirmed email |
| GET | `/domains/{id}` | Detail, including the current TXT challenge |
| DELETE | `/domains/{id}` | Soft delete -> 204 |
| POST | `/domains/{id}/challenge` | Issue a new TXT value |
| POST | `/domains/{id}/verify` | Check DNS now; returns observed TXT values when not matched |
| GET | `/domains/{id}/scans` | Scan history (`?limit=`, max 100) |
| POST | `/domains/{id}/scans` | Queue an assessment -> 202 |
| GET | `/domains/{id}/findings` | Finding lifecycle states |
| PATCH | `/domains/{id}/findings/{fingerprint}` | `{state: "accepted_risk", note}` or `{state: "open"}` |
| PUT | `/domains/{id}/monitoring` | `{frequency: "off" \| "daily" \| "weekly" \| "monthly", alerts: bool}`; verified domains only |
| GET | `/domains/{id}/compare?base=&target=` | Compare two completed scans (always older -> newer) |
| GET | `/domains/{id}/compare/report.pdf?base=&target=` | Before-and-after proof report |

## Share links

| Method | Path | Notes |
| --- | --- | --- |
| POST | `/shares` | `{domain_id, kind: "scan", scan_id}` or `{domain_id, kind: "comparison", base_id, target_id}`, plus `expires_in_days` (1, 7, 30 or 90) and an optional private `label` -> 201 with `token` and `path`. The token is returned **only here**; the server stores a SHA-256 hash. 20 active links per domain, 50 creations per hour |
| GET | `/shares?domain_id=` | Your links (no tokens), with expiry, revocation and view counts |
| DELETE | `/shares/{id}` | Revoke -> 204 (idempotent) |
| GET | `/shared/{token}` | **public**. Read-only report or comparison. Unknown, expired and revoked links all return the same 404. Sent with `Cache-Control: no-store`, `X-Robots-Tag: noindex` and `Referrer-Policy: no-referrer`; 300 views per hour per IP |
| GET | `/shared/{token}/report.pdf` | **public**. The matching PDF |

The public payload never includes the owner's email, the domain or scan ids, or the owner's private label.

## Threat watch

| Method | Path | Notes |
| --- | --- | --- |
| GET | `/threats` | **public**. `{updated_at, sources, kev, advisories, news}` from the last feed refresh (the server fetches feeds every 3 hours, never during a request). `kev` has the 30 newest Known Exploited Vulnerabilities plus the catalogue size and version; `news` is keyed by source; headlines are `{title, link, published}` only. 240 requests per hour per IP |
| GET | `/threats/relevant` | Products your sites reveal in response headers, each with the sites that reveal it, the number of matching exploited vulnerabilities, ransomware use and the 5 newest. Empty until the KEV feed has loaded |

## Scans and other endpoints

| Method | Path | Notes |
| --- | --- | --- |
| GET | `/scans/{id}` | Status, score, severity counts, addresses, scope statement; `trigger` is `manual` or `scheduled` |
| GET | `/scans/{id}/results` | All results with evidence and remediation (`?status=`, `?severity=`). Reputation results have `category: "reputation"`; their evidence can include `report`, `transparency_report` or `reference` links to the service |
| GET | `/scans/{id}/report.pdf` | PDF report (completed scans only) |
| GET | `/dashboard` | Totals, severity distribution, score history, recent scans |
| GET | `/checks` | The check catalogue |
| GET | `/remediation/{check_id}` | Guidance for one check |
| GET | `/health` | **public** liveness (answered before host validation) |
| GET | `/health/ready` | **public** readiness (database query) |
