import type { Metadata } from "next";
import type { ReactNode } from "react";

import { WakeBanner } from "@/components/wake-banner";

import "./globals.css";

export const metadata: Metadata = {
  title: { default: "VeriHarden - Verify. Understand. Harden.", template: "%s | VeriHarden" },
  description:
    "Assess your website's HTTPS, security headers, cookies and DNS configuration, get clear fixes, and prove each fix with before-and-after evidence.",
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <body className="min-h-screen font-sans">
        {children}
        <WakeBanner />
      </body>
    </html>
  );
}
