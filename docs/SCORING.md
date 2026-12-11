# Scoring

The score is deterministic and implemented in
`scanner/src/veriharden_scanner/scoring.py`.

1. Start at 100.
2. Each **fail** deducts points by severity: Critical 40, High 20, Medium 8,
   Low 3, Info 0. A **warning** deducts half.
3. Deductions are capped per category: HTTPS & certificate 50, HTTP headers and
   redirects 30, cookies 10, DNS 10.
4. The result is rounded (half up) and never goes below 0.
5. If any non-informational check returned **error** (could not run), the score
   is marked **incomplete**. Incomplete scores are shown with an asterisk and
   are never used for before/after score comparisons.

The three reputation checks (Google Safe Browsing, VirusTotal, URLhaus) are
**never scored**: a listing is shown in its own panel, counted in the severity
totals and tracked as a finding, but it does not change the score, and a
reputation lookup that fails does not mark the score incomplete. See ADR-0005.

Passes, "not applicable" results and informational checks (Permissions-Policy,
Cross-Origin-Opener-Policy, security.txt, CAA, DNSSEC, address records, cookies
observed) never lower the score.

## What the score measures

How well one hostname's HTTPS, header, cookie and DNS configuration matches
VeriHarden's checks at the time of the scan.

## What it does not measure

Overall website security. It does not test application vulnerabilities,
outdated software or plugins, server hardening, or anything behind a login.
This statement is shown next to every score in the app and in every PDF.

## Severity matrix

| Severity | Meaning | Examples |
| --- | --- | --- |
| Critical | Users are exposed now and browsers will warn or fail | Expired certificate, hostname mismatch, untrusted chain |
| High | A main protection is absent | No HTTPS (port 443 closed or TLS broken) |
| Medium | Missing control with a realistic attack path | No HSTS, plain HTTP served without redirect, session-like cookie without Secure or HttpOnly, certificate expiring within 14 days, SPF `+all`, TLS 1.0 or 1.1 still accepted |
| Low | Defence-in-depth hardening | No nosniff, no clickjacking protection, CSP missing or weak (warning), unsafe Referrer-Policy, missing SPF/DMARC on a mail domain, software versions in response headers (warning) |
| Reputation (unscored) | Severity says how urgent a listing is | Safe Browsing match or live URLhaus malware URLs: critical. Two or more VirusTotal engines, or a Spamhaus DBL / SURBL listing: high. One VirusTotal engine or a "suspicious" verdict: medium warning. Only past URLhaus URLs: info warning |
| Info | Good practice; never deducts | Missing Referrer-Policy (browser default is safe), Permissions-Policy, Cross-Origin-Opener-Policy, security.txt, CAA, DNSSEC, DMARC `p=none` |

## Ruleset history

| Ruleset | Engine | Change |
| --- | --- | --- |
| `2026.12.1` | 0.1.0 | First version: 20 checks |
| `2026.12.2` | 0.2.0 | Four checks added: legacy TLS versions (medium when TLS 1.0/1.1 is accepted), software version disclosure (low warning), Cross-Origin-Opener-Policy (info), security.txt (info). A site that accepted TLS 1.0/1.1 or advertised versions scores lower than before; comparisons across the two rulesets show the new checks as new findings |

| `2026.12.3` | 0.3.0 | Three unscored reputation checks: Google Safe Browsing, VirusTotal, URLhaus. Scores of the other 24 checks are unchanged |

Changing any check, severity or weight bumps `RULESET_VERSION`, which every
scan stores, so old scans can always be told apart from new ones.
