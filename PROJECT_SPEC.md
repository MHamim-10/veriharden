# VeriHarden — Project Specification

## Product

A web platform that lets website owners assess their site's security
configuration, understand findings, apply fixes and **prove** remediation with
stored before-and-after evidence (the Remediation Proof Engine).

## MVP scope

1. Accounts: register, verify email, login/logout, password reset, change password, delete account.
2. Domains: add a hostname, verify ownership with a DNS TXT record
   (`_veriharden.<hostname>`), re-checked before every scan.
3. Assessment modules: HTTP security headers, HTTP→HTTPS redirect, TLS
   certificate, DNS records (A, AAAA, CAA, SPF, DMARC, DNSSEC informational),
   cookie attributes. 20 checks in total.
4. Findings: every check stores a result (pass/fail/warn/error/not applicable)
   with evidence; severity matrix; documented deterministic score.
5. Remediation guidance per check (Nginx, Apache, Cloudflare, DNS, common stacks).
6. Remediation Proof Engine: history, comparison, resolved/reopened tracking.
   A finding is resolved only when a later scan's evidence shows the check passing.
7. Dashboard, PDF reports (single scan and comparison).

## Out of scope for the MVP

Continuous monitoring, scheduled scans, notifications, workspaces, billing,
public API, threat intelligence, AI explanations, vulnerability or port scanning.

## Constraints

- $0 hosting budget: Render free (website + API), Neon free (Vercel dropped, ADR-0003).
- Only verified hostnames are assessed; ports 80 and 443 only.
- Never claim a score represents complete website security.

## Acceptance criteria

Status as of 2026-12-08. "Built" means implemented with automated tests
written; it becomes "Verified" once those tests pass on the owner's machine and in CI.

- [ ] Users can register, verify email and log in. *(built)*
- [ ] Users can add and verify domain ownership. *(built)*
- [ ] Verified domains can be assessed; all checks return structured results. *(built; scanner tests passing)*
- [ ] Findings contain real supporting evidence; severities are consistent. *(built; scanner tests passing)*
- [ ] Remediation guidance is available for every failing check. *(built; coverage test passing)*
- [ ] Users can rerun and compare assessments; resolved findings are backed by new evidence. *(built)*
- [ ] PDF reports work. *(built; rendering tests passing)*
- [ ] Users cannot access other users' data (automated tests). *(built)*
- [ ] SSRF protections are tested. *(scanner SSRF tests passing)*
- [ ] Automated tests pass in CI.
- [ ] Application deployed and publicly accessible.
- [ ] Documentation complete; no secrets committed; known limitations documented. *(docs written)*
