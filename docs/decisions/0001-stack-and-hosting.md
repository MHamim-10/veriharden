# ADR-0001: Stack, hosting and core design decisions

- Status: Accepted (D1 and D11 partly superseded by [ADR-0002](0002-implementation-choices.md))
- Date: 2026-12-07
- Context: Phase 0 review. Owner delegated decisions with a $0 budget constraint.

| ID | Decision | Reason |
| --- | --- | --- |
| D1 | Next.js + TS + Tailwind; Django 5 + Django Ninja; Postgres; standalone scanner package (HTTPX, dnspython, ssl, cryptography); ReportLab; Pytest; Playwright. No Redis/Celery. | Django provides tested auth, sessions, CSRF and migrations, removing the riskiest hand-written code. Ninja keeps Pydantic schemas. |
| D2 | (Website moved to Render by ADR-0003.) Vercel Hobby + Render free web service + Neon free Postgres. | $0. Neon's free plan has no expiry; Supabase free pauses after a week idle; Render free Postgres expires after 30 days. |
| D3 | No custom domain; Vercel rewrites `/api/*` to Render. | Same origin keeps the session cookie first-party. Vercel's CDN waits up to 120 s for a proxied origin, covering Render's ~1 min spin-up. To verify in Phase 1. |
| D4 | Django built-in auth, Argon2 hasher, server-side sessions, HttpOnly/Secure/SameSite=Lax cookies, Django CSRF, login rate limits. | Proven implementation; no JWTs in the browser; no vendor lock-in. |
| D5 | TXT token = HMAC(secret, challenge id); not stored. | The token is public in DNS; HMAC avoids storing it while allowing re-display. |
| D6 | Brevo free HTTP API (300 emails/day) for verification and reset only. | Render free blocks SMTP ports. Sending without an owned domain is unverified (Phase 2). |
| D7 | Rate limits in Postgres: 10 scans/user/day, 1 scan/domain/10 min, 5 logins/15 min. | No Redis on the free tier. |
| D8 | SSRF defense application-layer only for the MVP. | Free PaaS offers no egress firewall. Documented in SECURITY.md. |
| D9 | `check_results` for every check on every scan + `finding_states` lifecycle; severity matrix; score = 100 − deductions with category caps; incomplete if any check errors. | "Resolved" must be backed by a passing result, not a missing failure. |
| D10 | Public repo, all rights reserved (no open-source license). | Keeps the commercial path open. |
| D11 | Deploy a skeleton at the end of Phase 1; pinned-IP TLS spike in Phase 1. | Surface hosting and SSRF-design risks early. |

## Consequences

- Free backend sleeps after 15 min idle; first request takes ~1 min.
- Vercel Hobby is non-commercial; move to paid hosting before charging users.
