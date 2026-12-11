import { useId } from "react";

import { cx } from "./ui";

/**
 * The proof seal: VeriHarden's mark for something confirmed by a later
 * assessment. Used only where a fix has been proven, never as decoration.
 */
export function ProofSeal({ className, label = "Verified by reassessment" }: { className?: string; label?: string }) {
  const id = useId().replace(/:/g, "");
  const ring = `seal-ring-${id}`;
  return (
    <svg viewBox="0 0 120 120" className={cx("text-seal-600", className)} role="img" aria-label={label}>
      <defs>
        <path id={ring} d="M60,60 m-41,0 a41,41 0 1,1 82,0 a41,41 0 1,1 -82,0" />
      </defs>
      <circle cx="60" cy="60" r="56" fill="#fbf5e7" stroke="currentColor" strokeWidth="2" />
      <circle cx="60" cy="60" r="50" fill="none" stroke="currentColor" strokeWidth="0.8" strokeDasharray="1.6 2.4" />
      <text fontSize="8.6" fontWeight="650" fill="currentColor" style={{ fontStretch: "110%" }}>
        {/* textLength makes the ring text close exactly around the circle (2 x pi x 41). */}
        <textPath href={`#${ring}`} startOffset="0" textLength="255" lengthAdjust="spacing">
          VERIFIED BY REASSESSMENT {"\u2022"} VERIHARDEN {"\u2022"}
        </textPath>
      </text>
      <circle cx="60" cy="60" r="27" fill="currentColor" />
      <path d="m48 60.5 8 8 16-17" fill="none" stroke="#fbf5e7" strokeWidth="5" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

/** Small inline version of the seal, for lists and badges. */
export function SealGlyph({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 20 20" className={cx("h-4 w-4 shrink-0 text-seal-600", className)} aria-hidden="true">
      <path
        d="M10 1.5 12 3l2.5-.2.9 2.3 2.3.9L17.5 8.5 19 10l-1.5 1.5.2 2.5-2.3.9-.9 2.3-2.5-.2L10 18.5 8 17l-2.5.2-.9-2.3-2.3-.9.2-2.5L1 10l1.5-1.5L2.3 6l2.3-.9.9-2.3L8 3Z"
        fill="currentColor"
      />
      <path d="m6.6 10.2 2.3 2.3 4.6-4.8" fill="none" stroke="#fbf5e7" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}
