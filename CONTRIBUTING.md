# Contributing

This is currently a single-owner project. These rules keep it consistent.

## Workflow

1. Work on a branch; open a pull request into `main`. CI must be green.
2. Add or update tests with every change. Security-relevant code (anything in
   `scanner/src/veriharden_scanner/net/`, authentication, ownership checks)
   needs a test that fails without the change.
3. Record architectural changes as a new ADR in `docs/decisions/` and update
   `PROGRESS.md`.
4. Changing a check, severity or score weight requires bumping
   `RULESET_VERSION` in `scanner/src/veriharden_scanner/version.py`, and
   updating `docs/SCORING.md` and the remediation knowledge base entry's `version`.

## Rules

- Only `scanner/.../net/` may open sockets. Check modules receive data, never connections.
- Every database query for user data goes through an ownership-scoped helper
  (`get_domain_for_user`, `get_scan_for_user`). Another user's resource is a 404.
- Never store cookie values, passwords, tokens or secrets in evidence, logs or the audit log.
- Treat everything received from a scanned site as untrusted when rendering it.
- No secrets in Git: use environment variables (`.env` locally, dashboards in production).

## Commands

```bash
ruff check --config ruff.toml scanner backend
cd scanner && pytest
cd backend && pytest
cd frontend && npm run build
```
