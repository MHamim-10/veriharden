# Progress

## Current checkpoint

**Phase 1 — Project foundation (in progress)**

## Done

- 2026-12-07 — Phase 0 architecture review complete; decisions D1–D11 recorded
  in [docs/decisions/0001-stack-and-hosting.md](docs/decisions/0001-stack-and-hosting.md).
- 2026-12-07 — Dev machine: Git 2.56.1, Node 26.14.0, npm 11.21.3, Python 3.12.10.
- 2026-12-07 — Repository starter files created.

## Next

1. Create the GitHub repository and push the first commit.
2. Initialize the Django backend with a `/api/v1/health` endpoint.
3. Initialize the Next.js frontend with the `/api` rewrite.
4. CI workflow (lint + tests + secret scan).
5. Deploy the skeleton (Neon, Render, Vercel) and verify over HTTPS.
6. Spike: pinned-IP HTTPS request with correct SNI and certificate verification.

## Deferred

- Docker Desktop / WSL2: install at Phase 4 (SSRF fixture servers).
