import Link from "next/link";

import { cx } from "./ui";

export function LogoMark({ className = "h-7 w-7", inverted = false }: { className?: string; inverted?: boolean }) {
  return (
    <svg viewBox="0 0 32 32" className={className} aria-hidden="true">
      <path d="M16 2.5 4.5 7v8.2c0 7.3 4.9 12.4 11.5 14.3 6.6-1.9 11.5-7 11.5-14.3V7L16 2.5Z" fill={inverted ? "#d3eae4" : "#186a5f"} />
      <path d="m10.5 16.2 3.8 3.8 7.4-8" fill="none" stroke={inverted ? "#132a25" : "#edf6f3"} strokeWidth="2.6" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

export function Logo({ href = "/", inverted = false }: { href?: string; inverted?: boolean }) {
  return (
    <Link href={href} className={cx("inline-flex items-center gap-2", inverted ? "text-white" : "text-ink")}>
      <LogoMark inverted={inverted} />
      <span className="display text-[19px] leading-none">VeriHarden</span>
    </Link>
  );
}
