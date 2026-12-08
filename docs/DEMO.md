# Demo script and project description

## Five-minute demo

1. **The problem (30 s).** Scanners tell you what is wrong. Nobody proves it
   was fixed. VeriHarden assesses a site's HTTPS, headers, cookies and DNS, and
   then proves each fix with a before-and-after report.
2. **Ownership first (1 min).** Add a hostname. VeriHarden refuses to scan until
   a DNS TXT record proves you control it, and re-checks that record before every
   scan. Show the verified domain.
3. **Assessment (1 min).** Run a scan. Show the score with its scope statement
   (it never claims "secure"), the passed checks, and one finding with its
   evidence (the real header value), why it matters, how to fix it, and the caution.
4. **Fix (1 min).** Publish SPF (`v=spf1 -all`) and DMARC (`v=DMARC1; p=reject`)
   records for the hostname.
5. **Proof (1 min).** Scan again, open Compare, and download the Remediation
   Proof Report: SPF and DMARC show Warning -> Pass, **Resolved**, with 0 regressions.
6. **Safety (30 s).** Mention the SSRF controls (resolve once, block private and
   metadata ranges, pin the IP), headers-only requests, and the 184 scanner tests.

## Resume description

**VeriHarden: website security configuration assessment and remediation proof platform** (Python, Django, Next.js, PostgreSQL)

- Built and deployed a full-stack SaaS MVP at $0 hosting cost (Render, Neon, Cloudflare DNS) that assesses a website's TLS, HTTP security headers, cookies and DNS email records across 20 checks.
- Designed a remediation proof engine: findings are tracked across assessments and marked resolved only when a later scan records passing evidence, producing before-and-after PDF reports.
- Implemented SSRF defences for an outbound scanner: single DNS resolution, blocking of private, reserved, metadata and IPv6 transition ranges, IP pinning with SNI, same-host redirects only, and strict time and size limits.
- Enforced authorisation with DNS TXT ownership verification (HMAC-derived tokens, re-checked before every scan), session auth with CSRF protection, Argon2 passwords, per-user isolation and database-backed rate limits.
- Wrote 254 automated tests (184 scanner, 70 backend) and a GitHub Actions pipeline with Postgres integration tests, frontend build and full-history secret scanning.

## Short version (one line)

VeriHarden: a deployed Django + Next.js platform that verifies domain ownership via DNS, assesses HTTPS/header/DNS security configuration, and proves fixes with before-and-after evidence reports.
