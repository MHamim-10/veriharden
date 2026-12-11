# Security

VeriHarden makes outbound connections to hostnames chosen by its users, so
the scanner itself is the main attack surface. This page lists each control,
where it is implemented and which tests cover it.

Status legend: **Tested** = implemented with automated tests in this repo.
**Implemented** = in code, covered indirectly. **Gap** = known limitation.

## Scanner (SSRF and abuse)

| # | Requirement | Status | Where | Tests |
| --- | --- | --- | --- | --- |
| 1 | Accept domain names only | Tested | `scanner/.../hostnames.py` | `test_hostnames.py`, `test_domains.py` |
| 2 | Reject URLs, IP literals (incl. `2130706433`, `0x7f.1`), ports, paths, special-use names (`.local`, `.internal`, `localhost`, ...) | Tested | `hostnames.py` | `test_hostnames.py` |
| 3 | DNS TXT ownership verification, re-checked before every scan | Tested | `apps/domains/services.py`, `apps/scans/services.py` | `test_domains.py`, `test_scans.py::test_ownership_is_rechecked_before_every_scan` |
| 4 | HTTP/HTTPS on ports 80/443 only | Tested | `net/http.py`, `net/context.py` | `test_http_client.py` (non-default ports refused) |
| 5 | Resolve once, validate **every** A/AAAA address; one non-public address stops the scan | Tested | `engine.py`, `net/policy.py` | `test_engine.py`, `test_policy.py` |
| 6 | Block loopback, private, CGNAT, link-local (cloud metadata), multicast, reserved, documentation, NAT64, 6to4, Teredo, IPv4-mapped, ULA, zone-scoped addresses | Tested | `net/policy.py` | `test_policy.py` (38 cases) |
| 7 | DNS rebinding: addresses resolved once per scan and every connection pinned to them; policy re-checked before each connect | Tested | `engine.py`, `net/http.py`, `net/tls.py` | `test_engine.py`, `test_http_client.py::test_policy_is_rechecked_before_connecting` |
| 8 | Pinned connections keep correct TLS: real hostname as SNI and for certificate verification | Tested | `net/http.py`, `net/tls.py` | `test_tls.py`, `test_http_client.py::test_pinned_ip_with_sni_and_verified_certificate` |
| 9 | Redirects never auto-followed; each `Location` validated; same host only | Tested | `net/http.py::evaluate_redirect` | `test_http_client.py` (13 redirect cases incl. `//169.254.169.254`, CRLF injection) |
| 10 | Cross-domain redirects disabled | Tested | as above | as above |
| 11 | Timeouts: connect 5 s, read 10 s, 20 s per request, 90 s per scan | Tested | `net/context.py` | `test_http_client.py::test_slow_header_drip_hits_the_deadline` |
| 12 | Response size limits: headers capped at 64 KB / 100 headers; no decompression. The only body ever read is `/.well-known/security.txt`, capped at 16 KB and parsed as plain text | Tested | `net/http.py`, `checks/security_txt.py` | `test_header_size_cap`, `test_too_many_headers_is_malformed`, `test_new_checks.py::test_body_is_read_and_capped`, `test_landing_page_body_is_never_read` |
| 13 | Content types: the landing page body is never read; security.txt must be `text/plain` and is only split into `Field: value` lines | Tested | `checks/security_txt.py` | `test_new_checks.py` |
| 13a | Legacy TLS probe (one TLS 1.0 and one TLS 1.1 handshake) goes to the same validated, pinned address, with the address policy re-checked first; no data is sent | Tested | `net/tls.py::probe_legacy_tls` | `test_new_checks.py::test_legacy_probe_respects_the_address_policy` |
| 14 | Per-user and per-domain limits: 10 manual scans/user/24 h, 1 scan/domain/10 min, one active scan per domain. Scheduled (monitoring) scans run at most once per domain per day and never while another scan of the domain is active | Tested | `apps/scans/services.py`, `apps/scans/monitoring.py` | `test_scans.py::test_limits_cooldown_and_single_active_scan`, `test_monitoring.py` |
| 14a | Monitoring stops when ownership lapses: a scheduled scan that finds the TXT record missing switches monitoring off and emails the owner | Tested | `apps/scans/monitoring.py` | `test_monitoring.py::test_lapsed_ownership_pauses_monitoring` |
| 15 | Abuse prevention: verified email required, authorisation attestation logged, scanner identifies itself in its User-Agent | Tested | `apps/domains/services.py` | `test_domains.py` |
| 16 | Audit log (append-only) | Implemented | `apps/audit` | indirectly in `test_domains.py` |
| 17 | Public resolvers instead of the host resolver | Implemented | `net/dns.py` | |
| 18 | Downloaded content never executed or evaluated | Implemented | by design: no body is read | |
| 19 | Reputation lookups send only the hostname, over HTTPS, to three fixed service URLs; 10 s timeout, 2 MB cap, inside the scan deadline; nothing is submitted for scanning | Tested | `scanner/.../reputation/`, `checks/reputation.py` | `test_reputation.py` (19 cases incl. non-HTTPS refused, oversized responses, out-of-time) |
| 20 | API keys never reach results, logs or the UI: header authentication where the service allows; failures become fixed messages without URLs or response text | Tested | `reputation/__init__.py::_check_status` | `test_reputation.py::test_service_problems_are_errors_and_never_leak_keys` |
| 21 | Threat feeds are fetched only by the worker, from URLs fixed in settings (HTTPS only, 20 s, 12 MB cap); no user input reaches a feed request and pages only read the database | Tested | `apps/threats/feeds.py`, `services.py` | `test_threats.py` |
| 22 | Feed XML parsed with `defusedxml` (entity expansion and external entities refused); only title, http(s) link and date kept; React renders them as text | Tested | `apps/threats/feeds.py` | `test_threats.py::test_hostile_or_broken_xml_is_rejected` |

## Web application

| Control | Status | Where / tests |
| --- | --- | --- |
| Argon2id password hashing, 12+ character passwords, common-password check | Tested | settings, `test_auth.py::test_weak_passwords_rejected` |
| Server-side sessions; `HttpOnly`, `Secure`, `SameSite=Lax`, `__Host-` cookies in production; session rotated at login | Implemented | `config/settings.py` |
| Password change or reset ends other sessions | Tested | `test_auth.py::test_password_reset_signs_out_other_sessions` |
| CSRF on every state-changing request, including login | Tested | `api/security.py`, `test_auth.py::test_csrf_is_enforced_for_cookie_sessions` |
| Login rate limit (5 failures per account per 15 min) and IP limits | Tested | `test_auth.py::test_login_failures_are_generic_and_rate_limited` |
| No account enumeration on register and password reset | Tested | `test_auth.py` |
| Ownership checks in one place; other users' resources return 404 | Tested | `test_isolation.py` (12 endpoints) |
| SQL injection: ORM only, no raw SQL with user input | Implemented | |
| XSS: scanned-site data is untrusted. React escapes it; PDFs escape it and render evidence with a non-markup flowable | Tested (PDF) | `tests/unit/test_pure_logic.py::test_scan_report_renders_hostile_text_safely` |
| Errors as problem+json with a request id; no stack traces | Tested | `test_auth.py::test_unauthenticated_requests_get_problem_details` |
| Unknown request fields rejected | Tested | `test_auth.py::test_invalid_email_and_unknown_fields_rejected` |
| Security headers on the app itself (CSP, HSTS, frame-ancestors, nosniff, Referrer- and Permissions-Policy) | Implemented | `frontend/next.config.ts`, Django `SecurityMiddleware` |
| Evidence and audit records cannot be edited through the app | Tested | `test_scans.py::test_check_results_are_immutable` |
| Secrets only in environment variables; secret scanning in CI | Implemented | `.github/workflows/ci.yml` (gitleaks) |
| Open-redirect protection on `?next=` after login | Implemented | `frontend/src/lib/api.ts::safeNextPath` |
| Share links: 192-bit random tokens, stored only as SHA-256 hashes; expiry of at most 90 days; revocable; one generic 404 for unknown, expired, revoked and deleted links | Tested | `apps/sharing`, `test_sharing.py` |
| Shared pages leak nothing about the owner: no email, account, domain or scan ids, or private label in the public payload | Tested | `test_sharing.py::test_scan_share_link_is_public_and_read_only` |
| Share-link secrecy in transit: `Referrer-Policy: no-referrer`, `X-Robots-Tag: noindex`, `Cache-Control: no-store` on the share page and API | Tested | `frontend/next.config.ts`, `apps/sharing/api.py`, `test_sharing.py` |

## Known gaps

- **No network-layer egress firewall.** The free hosting tier offers none, so
  SSRF protection is application-layer only (tested above). Mitigation if
  usage grows: move the scanner to a host where outbound private ranges can be
  blocked with firewall rules.
- **Frontend CSP:** scripts use a per-request nonce with `'strict-dynamic'`
  (`frontend/src/proxy.ts`), so pages render dynamically. Styles still allow
  `'unsafe-inline'` because some components set inline style attributes.
- **Per-IP rate limits depend on `X-Forwarded-For`.** Requests sent directly
  to the backend's onrender.com address can spoof it. Per-account limits are
  unaffected.
- **Reputation results depend on third parties.** A service can be slow, rate
  limited (VirusTotal's free API allows 4 lookups a minute and 500 a day) or
  wrong; failures show as errors and never resolve a finding. The hostname of
  every assessed site is shared with Google, VirusTotal and abuse.ch when their
  keys are configured.
- **Threat watch relevance is a hint, not a test.** It matches product names
  from response headers; it cannot see versions that are hidden, and a header
  name does not prove a version is vulnerable.
- **Cookies set after login are not assessed**, because the scanner does not log in.
- **Anyone holding a share link can read that one report until it expires or is
  revoked.** That is the feature; it is why links expire, can be revoked, and
  only ever expose a single report.
- **Scheduled scans depend on the service being awake.** On the free tier the
  API sleeps when idle; a GitHub Actions workflow wakes it every three hours,
  so a scheduled assessment can start a few hours late.
- **PDF reports use built-in fonts**: non-Latin characters in evidence render
  as boxes. Readable data is still in the app and the JSON API.
- **Postgres-level immutability (database grants)** is not configured; the
  application refuses updates, but a database administrator could still change rows.

## Reporting a vulnerability

Report it privately through GitHub:
https://github.com/MHamim-10/veriharden/security/advisories/new
Please do not open a public issue for security problems. The site publishes the
same contact at `/.well-known/security.txt` (RFC 9116).
