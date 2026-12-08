# Architecture

Modular monolith: one Django container serves the API and runs the scan worker.
The scanner is a separate Python package; every socket it opens goes through
`scanner/.../net/`.

```
Browser ──HTTPS──> Next.js (Vercel, *.vercel.app)
                      │  /api/*  rewrite (same origin → first-party session cookie)
                      ▼
            Render web service (one container)
            ├── Django + Django Ninja API   ──SQL──> Neon Postgres
            │     queues scans, never runs them          (data + job queue)
            ├── scan worker command (SKIP LOCKED)
            │     re-checks DNS TXT ownership first
            └── veriharden_scanner
                  └── net/ guarded client ──> public DNS resolvers
                        resolve → validate every IP → pin   ──> target :80/:443
            Email: Brevo HTTP API (verification + reset only)
```

## Scan flow

1. API checks ownership, quota and cooldown, inserts `scans` row `queued`, returns `202`.
2. Worker claims the row (`select_for_update(skip_locked=True)`), sets `running` with a lease.
3. Worker re-resolves `_veriharden.<host>` TXT; missing → scan fails `ownership_lapsed`.
4. Scanner resolves and validates IPs once, stores them as evidence, runs checks against pinned IPs.
5. All check results + score written in one transaction; `finding_states` updated.
6. Frontend polls `GET /api/v1/scans/{id}`.

## Data model (summary)

`users` (Django auth) · `sessions` (Django) · `domains` · `verification_challenges`
· `scans` · `check_results` (immutable, every check on every scan, with fingerprint)
· `finding_states` (per-domain lifecycle) · `audit_logs` (insert-only) · rate-limit records.

Details will move to `docs/DATABASE.md` when the models are implemented (Phase 2).
