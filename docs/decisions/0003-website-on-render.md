# ADR-0003: Host the website on Render instead of Vercel

- Status: Accepted
- Date: 2026-12-08
- Supersedes: the Vercel part of ADR-0001 D2

## Context

ADR-0001 chose Vercel Hobby for the Next.js frontend. During deployment the
owner's Vercel account was held for "further verification", with no date for
release. The budget is $0.

## Decision

Run the website as a second free Render web service, `veriharden-web`
(`runtime: node`, `rootDir: frontend`, `npm ci && npm run build`, `npm run start`),
defined in `render.yaml` next to `veriharden-api`. The `/api/*` rewrite to the
API is unchanged, so the session cookie stays first-party.

## Consequences

- Still $0, and both services are managed by one Blueprint.
- Two free services sleep independently; a cold visit can wait for both to wake.
- No Vercel non-commercial clause, but Render free limits apply.
- `BACKEND_ORIGIN` must be set on the web service before its build, and
  `FRONTEND_ORIGIN` on the API must be the Render website URL.
- Measured on 2026-12-08: requests that come through the website arrive at the
  API with 6 `X-Forwarded-For` entries (the API logs the count only, never the
  addresses). `TRUSTED_PROXY_COUNT` is therefore 6 (was 2, chosen for Vercel).
  If Render changes its proxy chain, the API logs a different count: re-check
  after platform changes. Requests sent straight to the API URL can still
  spoof the value, so per-IP limits remain a soft control (ADR-0002 #10).
