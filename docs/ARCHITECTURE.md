# Architecture

VeriHarden is a modular monolith: one Django container serves the API and runs
the scan worker. The scanner is a separate Python package (`scanner/`) with no
Django imports, and the only code in it that opens sockets is `net/`.

```
Browser --HTTPS--> Next.js frontend (Render web service, *.onrender.com)
                      |  /api/*  rewrite: same origin -> first-party session cookie
                      v
            Render API web service (one container: bin/start.sh)
            |-- gunicorn: Django + Django Ninja API (/api/v1)   --SQL-->  Neon Postgres
            |     queues scans, never runs them                           (data + job queue)
            |-- manage.py run_worker (claims queued scans)
            |     re-checks DNS TXT ownership first
            |     refreshes threat feeds every 3 h  --> CISA KEV (GitHub mirror), CISA advisories,
            |                                           BleepingComputer, The Hacker News (RSS)
            `-- veriharden_scanner
                  |-- net/: resolve once -> validate every IP -> pin  --> public DNS resolvers
                  |                                                    --> target :80 / :443
                  `-- reputation/: hostname only, HTTPS             --> Google Safe Browsing,
                                                                        VirusTotal, URLhaus
            Email: Brevo HTTP API (verification, password reset, monitoring alerts)

GitHub Actions (.github/workflows/wake.yml) --every 3 h--> GET /api/v1/health
            wakes the sleeping free-tier container so the worker can queue
            and run scheduled (monitoring) assessments
```

## Repository layout

| Path | What lives there |
| --- | --- |
| `scanner/src/veriharden_scanner/` | `hostnames.py` (input validation), `net/` (address policy, DNS, pinned HTTP client, TLS inspection), `checks/` (header, redirect, TLS, cookie, DNS, reputation logic: no sockets), `reputation/` (the three service clients), `scoring.py`, `catalog.py` (the 27 checks), `remediation/*.toml` (fix guidance), `engine.py` (one assessment) |
| `backend/config/` | Settings (driven by environment variables), URLs, WSGI |
| `backend/api/` | Ninja API instance, session auth + CSRF, problem+json error handling, dashboard/readiness endpoints |
| `backend/apps/accounts` | Custom user (email login), auth endpoints, email tokens, Brevo sending |
| `backend/apps/domains` | Domains, DNS TXT challenges, ownership checks |
| `backend/apps/scans` | Scan queue, worker command, results, finding lifecycle, comparison, `monitoring.py` (scheduled scans and alert emails) |
| `backend/apps/sharing` | Read-only share links: hashed tokens, expiry, revocation, the public endpoints |
| `backend/apps/threats` | Threat watch: feed fetching and parsing (`feeds.py`), `FeedSnapshot`, refresh and per-user relevance (`services.py`), `/threats` endpoints |
| `backend/apps/reports` | PDF rendering (ReportLab) and payload builders |
| `backend/apps/audit`, `apps/core` | Append-only audit log; rate limits, middleware, client IP |
| `frontend/src/app` | Next.js App Router pages: landing, auth, dashboard, domains, scan results, comparison, settings, and the public `share/[token]` and `threats` pages |
| `frontend/src/components` | Shared UI: results and comparison views (used by signed-in and shared pages), share panel, proof seal |

## How a scan runs

1. `POST /api/v1/domains/{id}/scans`: the API checks ownership, verification
   status, the per-domain cooldown, the daily quota and that no scan is active,
   then inserts a `queued` scan and returns `202`.
2. The worker claims it with `SELECT ... FOR UPDATE SKIP LOCKED`, marks it
   `running` with a 5-minute lease (`locked_until`), and increments `attempts`.
3. The worker re-resolves `_veriharden.<host>` TXT. If the value is gone, the
   scan fails with `ownership_lapsed` and the domain becomes `lapsed`. The
   target is never contacted.
4. The scanner normalises the hostname, resolves A/AAAA once, rejects the scan
   if any address is non-public, then runs every check against those pinned
   addresses within a 90-second budget. Last, it asks the configured reputation
   services about the hostname (only the name is sent).
5. All 27 results and the score are written in one transaction, and the
   per-domain finding lifecycle is updated (see DATABASE.md).
6. The frontend polls `GET /api/v1/scans/{id}` every 2 seconds.

Scheduled assessments take the same path. About once a minute the worker
queues a `scheduled` scan for each monitored domain whose `next_scheduled_at`
has passed (and moves that time one interval on). After a scheduled scan, the
worker compares it with the previous completed scan and emails the owner if a
check newly fails, a new non-informational finding appears, or a finding gets
more severe; a failed scheduled scan is reported once, and a lapsed ownership
record switches monitoring off.

The worker also refreshes the Threat watch feeds when they are more than three
hours old. A failed source keeps its previous items; the public page only reads
the stored snapshots.

## Sessions and requests

The browser only talks to the frontend's origin. Next.js rewrites `/api/*` to
the backend, so Django's session and CSRF cookies are first-party cookies on
the frontend host (`__Host-` prefixed in production). Unsafe requests carry
the CSRF token in `X-CSRFToken`; Django's own CSRF checks (token and Origin)
are enforced for every state-changing API call, including login.

See also: [DATABASE.md](DATABASE.md), [SECURITY.md](SECURITY.md),
[SCORING.md](SCORING.md), [API.md](API.md), [DEPLOYMENT.md](DEPLOYMENT.md).
