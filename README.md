# VeriHarden

**Verify. Understand. Harden.**

VeriHarden is a website security assessment and remediation platform. Website
owners verify a hostname through DNS, run a passive configuration assessment
(HTTP security headers, redirects, TLS, DNS records, cookies), get evidence-backed
findings with fix instructions, then rescan to **prove** the fix worked.

> Status: **Phase 1 — project foundation.** Nothing is deployed yet. See
> [PROGRESS.md](PROGRESS.md) for the current checkpoint.

## What it is not

Not a vulnerability scanner or penetration-testing tool. It sends a small number
of ordinary requests to hostnames the user has proven they control. It never
probes paths, fuzzes inputs or scans ports.

## Planned stack

| Part | Technology |
| --- | --- |
| Frontend | Next.js, TypeScript, Tailwind CSS |
| Backend | Django 5 + Django Ninja |
| Database | PostgreSQL |
| Scanner | Standalone Python package (HTTPX, dnspython, ssl, cryptography) |
| Reports | ReportLab |
| Tests | Pytest, Playwright |

## Repository layout (target)

```
frontend/   Next.js app
backend/    Django project (API, auth, scans, reports)
scanner/    veriharden_scanner package — the only code that touches the network
infra/      docker-compose and local test fixtures
docs/       architecture, security, decisions (ADRs)
```

## Documentation

- [PROJECT_SPEC.md](PROJECT_SPEC.md) — scope and acceptance criteria
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — components and scan flow
- [docs/SECURITY.md](docs/SECURITY.md) — threat model and SSRF controls
- [docs/decisions/](docs/decisions/) — architecture decision records

## License

Copyright (c) 2026 MHamim-10. All rights reserved. No license is granted to
use, copy, modify or distribute this code.
