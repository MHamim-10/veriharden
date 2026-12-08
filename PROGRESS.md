# Progress

## Current checkpoint

**MVP code complete and verified locally (2026-12-08). Next: push, CI, deployment.**

## Verified (with real test output)

- Scanner package: **184 tests passing** (Python 3.13, cloud workspace) —
  hostname validation, IP policy (SSRF), pinned HTTP client against local
  servers (redirect rules, slow-header timeout, header size caps, 103 Early
  Hints), real TLS handshakes (valid, expired, hostname mismatch, self-signed,
  unknown CA, plain HTTP on 443), all check logic, scoring, remediation coverage,
  end-to-end engine runs including private-address refusal. Lint clean (ruff).
- Backend pure logic: **30 tests passing** — finding lifecycle, scan comparison,
  TXT verification values, PDF rendering with hostile input.
- Frontend: strict TypeScript check of all application code (against stand-in
  React/Next types; real types are checked by `next build`).

## Verified on the owner's Windows machine (scripts/dev-setup.ps1, 2026-12-08)

- Python 3.12.10, Django 5.2.20, Next.js 16.5.1.
- Lint (ruff): clean. Django system check: clean. Migrations generated and applied.
- Backend: **70 tests passing** (auth, CSRF, rate limits, domain verification,
  cross-user isolation on 12 endpoints, scan lifecycle with resolution proof,
  PDFs, dashboard, plus the 30 pure-logic tests).
- Frontend: production build and type check passing.
- Scanner: 183/184 on first run. The failure revealed a real Windows difference
  (a non-TLS server on port 443 shows up as a connection reset, not an SSL
  error); fixed in `net/tls.py` so it is reported as a failed handshake.

## Done earlier

- 2026-12-07 — Phase 0 architecture review; decisions D1–D11 (ADR-0001).
- 2026-12-07 — Dev machine: Git 2.56.1, Node 26.14.0, npm 11.21.3, Python 3.12.10.
- 2026-12-07 — Repository created with initial docs.

## Next

1. Re-run the scanner tests on Windows to confirm the fix; commit everything (including migrations and package-lock.json).
2. Push to GitHub and confirm CI is green.
3. Deploy (docs/DEPLOYMENT.md): Neon, then Render, then Vercel.
4. Smoke test in production with a hostname you control; record screenshots.
5. Phase 10: README screenshots, demo script, resume description.

## Decisions log

- ADR-0001: stack, hosting, core design (Phase 0).
- ADR-0002: implementation choices (standard-library HTTP client for the
  scanner, SQLite for local dev, migrations at container start, and others).
