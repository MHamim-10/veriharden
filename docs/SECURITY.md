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
| 12 | Response size limits: headers capped at 64 KB / 100 headers; bodies never read; no decompression | Tested | `net/http.py` | `test_header_size_cap`, `test_too_many_headers_is_malformed` |
| 13 | Content types: not needed, because bodies are never read or parsed | Implemented | `net/http.py` | |
| 14 | Per-user and per-domain limits: 10 scans/user/24 h, 1 scan/domain/10 min, one active scan per domain | Tested | `apps/scans/services.py` | `test_scans.py::test_limits_cooldown_and_single_active_scan` |
| 15 | Abuse prevention: verified email required, authorisation attestation logged, scanner identifies itself in its User-Agent | Tested | `apps/domains/services.py` | `test_domains.py` |
| 16 | Audit log (append-only) | Implemented | `apps/audit` | indirectly in `test_domains.py` |
| 17 | Public resolvers instead of the host resolver | Implemented | `net/dns.py` | |
| 18 | Downloaded content never executed or evaluated | Implemented | by design: no body is read | |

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
- **Cookies set after login are not assessed**, because the scanner does not log in.
- **PDF reports use built-in fonts**: non-Latin characters in evidence render
  as boxes. Readable data is still in the app and the JSON API.
- **Postgres-level immutability (database grants)** is not configured; the
  application refuses updates, but a database administrator could still change rows.

## Reporting a vulnerability

Contact the repository owner through GitHub. Please do not open a public issue
for security problems.
