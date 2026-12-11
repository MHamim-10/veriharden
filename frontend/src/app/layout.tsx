import type { Metadata } from "next";
import { connection } from "next/server";
import type { ReactNode } from "react";

import { WakeBanner } from "@/components/wake-banner";

import "@fontsource-variable/archivo/wdth.css";
import "@fontsource-variable/jetbrains-mono/wght.css";
import "./globals.css";

export const metadata: Metadata = {
  title: { default: "VeriHarden - Verify. Understand. Harden.", template: "%s | VeriHarden" },
  description:
    "Assess your website's HTTPS, security headers, cookies and DNS configuration, get clear fixes, and prove each fix with before-and-after evidence.",
};

// Render every page per request so Next.js can attach the CSP nonce from
// src/proxy.ts to its scripts. Statically prerendered pages would carry no
// nonce and their scripts would be blocked.
export default async function RootLayout({ children }: { children: ReactNode }) {
  await connection();
  return (
    <html lang="en">
      <body className="min-h-screen font-sans">
        {children}
        <WakeBanner />
      </body>
    </html>
  );
}
