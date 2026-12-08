"use client";

import { useEffect, useState } from "react";

import { SLOW_EVENT } from "@/lib/api";

import { Spinner } from "./ui";

/** Free hosting puts the backend to sleep when idle; the first request can take up to a minute. */
export function WakeBanner() {
  const [slow, setSlow] = useState(0);

  useEffect(() => {
    const handler = (event: Event) => setSlow((event as CustomEvent<number>).detail);
    window.addEventListener(SLOW_EVENT, handler);
    return () => window.removeEventListener(SLOW_EVENT, handler);
  }, []);

  if (slow <= 0) return null;
  return (
    <div role="status" className="fixed inset-x-0 bottom-4 z-50 mx-auto flex w-fit max-w-[92vw] items-center gap-3 rounded-full bg-slate-900 px-4 py-2 text-sm text-white shadow-lg">
      <Spinner className="h-4 w-4" />
      Waking up the server. On free hosting this can take up to a minute after a quiet period.
    </div>
  );
}
