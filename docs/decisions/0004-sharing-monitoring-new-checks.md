# ADR-0004: Share links, scheduled monitoring, four new checks, visual design

- Status: Accepted
- Date: 2026-12-10

## Share links

| Decision | Why | Consequence |
| --- | --- | --- |
| A link is a 192-bit random token (`secrets.token_urlsafe(24)`); only its SHA-256 hash and last 4 characters are stored. | A database leak must not hand out working links. | The full link is shown once, at creation. Owners can revoke a lost link and create a new one, but cannot display it again. |
| Links expire after 1, 7, 30 or 90 days, can be revoked, and each exposes exactly one report or one comparison. | Limit what a forwarded link can reveal, and for how long. | At most 20 active links per domain; 50 creations per hour per user. |
| Public endpoints live on their own router (`/api/v1/shared/{token}`, no auth) and return one generic 404 for every kind of unusable link. | No oracle telling an attacker whether a token existed, expired or was revoked. | Viewers of a dead link see "This link does not work" and must ask for a new one. |
| The public payload is built separately from the owner's: no email, account, domain id, scan ids or private label. | The owner shares a report, not their account. | Tested by asserting those values are absent from the response body. |
| Share pages and responses send `Referrer-Policy: no-referrer`, `X-Robots-Tag: noindex, nofollow`, `Cache-Control: no-store`. | The secret is in the URL path; it must not leak to linked sites, search engines or shared caches. | The `/share/*` header rule in `next.config.ts` overrides the site-wide Referrer-Policy (later rules win). |

## Monitoring

| Decision | Why | Consequence |
| --- | --- | --- |
| Monitoring settings live on `Domain` (`monitoring_frequency`, `monitoring_alerts`, `next_scheduled_at`); scans get a `trigger` field (manual or scheduled). | One schedule per hostname; no new table needed. | Scheduled scans are excluded from the 10-per-day manual quota, but still respect "one active scan per domain". |
| The existing worker queues due scans about once a minute (`SELECT ... FOR UPDATE SKIP LOCKED OF domain`), at most 20 per pass, moving `next_scheduled_at` one interval on before queueing. | No extra process or paid cron on the free tier; safe if two workers ever run. | A missed window is not "caught up" several times: the next run is one interval after the late run. |
| Alerts only for scheduled scans, and only when a check newly fails, a new non-informational finding appears, or a finding gets more severe. A failed scheduled scan is reported once per error code; a lapsed ownership record switches monitoring off and says so. | Alert fatigue makes people ignore alerts. | Informational suggestions never trigger email. The first scheduled scan is the baseline and sends nothing. |
| A GitHub Actions workflow (`wake.yml`) requests the public health endpoint every 3 hours. | Render's free API sleeps after 15 idle minutes, and the worker sleeps with it. | Scheduled scans can start up to about 3 hours late. The container is awake roughly 2 hours a day for this, well inside free-tier hours. GitHub disables scheduled workflows in repositories with no activity for 60 days. |

## Scanner: ruleset 2026.12.2 (engine 0.2.0)

| Decision | Why | Consequence |
| --- | --- | --- |
| New checks: legacy TLS versions (medium), software version disclosure (low warning), Cross-Origin-Opener-Policy (info), security.txt (info). | Common, well-understood configuration problems that need no intrusive traffic. | 24 checks. Older scans keep ruleset 2026.12.1; comparisons across rulesets show the new checks as new. |
| The legacy-TLS probe makes one TLS 1.0 and one TLS 1.1 handshake to the already validated, pinned address, using a client context with `@SECLEVEL=0` that is never used for data. | Detecting old protocols requires offering them. | If the scanner's own OpenSSL cannot offer them, the check reports "not applicable" instead of a false pass. |
| security.txt is the only extra path requested and the only response body read (16 KB cap, `text/plain` only, parsed into `Field: value` lines). | RFC 9116 defines this exact location; it is public by design. | The README's "never probes paths" statement is now "never guesses paths". |

## Visual design

| Decision | Why | Consequence |
| --- | --- | --- |
| Self-hosted fonts from npm (`@fontsource-variable/archivo` with its width axis, `jetbrains-mono`). | `font-src 'self'` in the CSP, and no third-party font requests. | Headings use Archivo's expanded width; mono is used only for literal protocol text. |
| Palette: mineral paper, spruce ink, verdigris for actions, brass reserved for proof (things confirmed by a later assessment). | The product's claim is proof; giving proof its own colour and seal makes it recognisable everywhere it appears. | Brass appears only on resolved findings, the dashboard's "resolved with evidence" figure, and comparison results. |
