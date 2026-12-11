import type { NextConfig } from "next";

// The browser only ever talks to this app's own origin. Requests to /api/* are
// forwarded to the Django backend, so session cookies stay first-party.
const backend = (process.env.BACKEND_ORIGIN || "http://localhost:8000").replace(/\/+$/, "");

// The Content-Security-Policy is set per request with a nonce in src/proxy.ts.

const securityHeaders = [
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "X-Frame-Options", value: "DENY" },
  { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
  { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=(), payment=(), usb=()" },
  { key: "Strict-Transport-Security", value: "max-age=31536000" },
  { key: "Cross-Origin-Opener-Policy", value: "same-origin" },
];

const nextConfig: NextConfig = {
  poweredByHeader: false,
  reactStrictMode: true,
  async rewrites() {
    return [{ source: "/api/:path*", destination: `${backend}/api/:path*` }];
  },
  async headers() {
    return [
      { source: "/:path*", headers: securityHeaders },
      // Shared report links carry a secret in the URL: never leak it in the
      // Referer header, and keep the pages out of search engines. (When two
      // rules set the same header, the later rule wins.)
      {
        source: "/share/:path*",
        headers: [
          { key: "Referrer-Policy", value: "no-referrer" },
          { key: "X-Robots-Tag", value: "noindex, nofollow" },
          { key: "Cache-Control", value: "no-store" },
        ],
      },
    ];
  },
};

export default nextConfig;
