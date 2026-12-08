# ADR-0002: Implementation choices made while building the MVP

- Status: Accepted
- Date: 2026-12-08

| # | Decision | Why | Consequence |
| --- | --- | --- | --- |
| 1 | The scanner's HTTP client is built on Python's standard `socket` + `ssl` (with `http.client.parse_headers`), not HTTPX. | The scanner needs one thing: status and headers from one GET, sent to a pre-validated IP with the real hostname as TLS SNI, no automatic redirects, no body, hard time and size limits. Writing that directly keeps every rule visible and testable, and removes a dependency. | The "pinned TLS" spike from ADR-0001 D11 is answered by real tests: local TLS servers with valid, expired, mismatched, self-signed and unknown-CA certificates (`scanner/tests/test_tls.py`, `test_http_client.py`). |
| 2 | IPv4-mapped, NAT64, 6to4 and Teredo IPv6 ranges are blocked outright rather than unwrapped. | No public website needs them, and blocking is simpler to get right than unwrapping. | A site reachable only through those ranges cannot be assessed. |
| 3 | SSRF test servers run inside pytest on 127.0.0.1 (with a test-only address policy), not in Docker. | Same coverage without needing Docker on the developer machine. | Docker is only used for the production image (and an optional `docker-compose.yml`). |
| 4 | Local development uses SQLite; CI runs the backend tests against Postgres 16. | Zero-install local setup on Windows. | Postgres-only behaviour (`SELECT ... FOR UPDATE SKIP LOCKED`) is exercised in CI. |
| 5 | Email-verification and password-reset links use Django's signed token generator; there is no `auth_tokens` table. | Proven, expiring, single-use tokens with nothing secret stored. | Links expire after 2 hours (`PASSWORD_RESET_TIMEOUT`). |
| 6 | Migrations run when the container starts (`bin/start.sh`), before the server. | One instance on the free tier, so there is no concurrent-migration risk, and no pre-deploy hook is needed. | Revisit when running more than one instance. |
| 7 | The scan worker runs in the same container as the API, restarted by the start script if it exits. | Render's free tier offers one web service; background workers are paid. | A crash in either restarts only that process; heavy scan load would slow the API. |
| 8 | (Superseded 2026-12-08: scripts now use a nonce, see SECURITY.md.) The frontend's CSP allows `'unsafe-inline'` scripts. | Next.js emits inline bootstrap scripts; nonce-based CSP needs middleware and dynamic rendering. | Tracked as a follow-up in SECURITY.md. Everything else (frame-ancestors, object-src, connect-src) is locked down. |
| 9 | API HSTS has no `includeSubDomains` or `preload`. | The API is served through hosting providers' shared domains that we do not own. | Add them only with an owned custom domain. |
| 10 | Client IPs for rate limits come from `X-Forwarded-For` at position `TRUSTED_PROXY_COUNT` (2, chosen for Vercel -> Render; to be re-checked for Render -> Render, see ADR-0003). | Behind two proxies the socket address is a proxy's. | Requests sent directly to the Render URL can spoof this value, so per-IP limits are a soft control; per-account limits are the main one. |
