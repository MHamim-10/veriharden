# Security

Status: design only. **No control below is implemented or tested yet.** This file
will record test evidence as each control lands.

## Main risks

1. SSRF — the scanner contacts hosts named by users.
2. Abuse — using the platform to send traffic to sites the user doesn't control.
3. IDOR — one user reading another user's data.
4. Stored XSS — scanned sites control the header values, cookie names and
   certificate fields we display and put into PDFs.

## Planned SSRF controls (scanner `net/` module)

1. Input is a normalized hostname from a verified domain only (no URLs, IPs, ports).
2. Resolve A/AAAA with configured public resolvers, not the host resolver.
3. Reject the scan if any address is non-public (private, loopback, link-local,
   CGNAT, reserved, multicast, documentation, metadata; IPv4-mapped, NAT64 and
   6to4 IPv6 forms unwrapped and checked).
4. Connect to the validated IP; send the hostname as SNI and verify the
   certificate against it.
5. Ports 80 and 443 only.
6. No automatic redirects; same-host redirects only, each re-validated; max 5.
7. Timeouts (connect 5 s, read 10 s, 20 s per request, 90 s per scan); 64 KB
   header cap; body not read; no decompression.
8. No execution or parsing of remote content beyond what a check needs.

## Known limitations

- No network-layer egress firewall on the free hosting tier; SSRF defense is
  application-layer only.
- Cookie checks see only cookies set on the unauthenticated landing response.

## Reporting a vulnerability

Contact the repository owner through GitHub. Please do not open a public issue.
