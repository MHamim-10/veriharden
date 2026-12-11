import type { Metadata } from "next";
import type { ReactNode } from "react";

// Shared reports are private by default: keep them out of search engines and
// never send the secret link to other sites in the Referer header.
export const metadata: Metadata = {
  title: "Shared report",
  robots: { index: false, follow: false },
  referrer: "no-referrer",
};

export default function SharedLayout({ children }: { children: ReactNode }) {
  return children;
}
