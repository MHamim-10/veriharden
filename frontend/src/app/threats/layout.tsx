import type { Metadata } from "next";
import type { ReactNode } from "react";

export const metadata: Metadata = {
  title: "Threat watch",
  description: "Vulnerabilities attackers are exploiting right now, CISA advisories and security headlines, refreshed every few hours.",
};

export default function ThreatsLayout({ children }: { children: ReactNode }) {
  return children;
}
