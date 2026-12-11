import type { ReactNode } from "react";

import { Logo } from "@/components/logo";

export default function AuthLayout({ children }: { children: ReactNode }) {
  return (
    <div className="flex min-h-screen flex-col items-center justify-center px-4 py-12">
      <div className="mb-8">
        <Logo />
      </div>
      <div className="w-full max-w-md rounded-2xl bg-white p-8 ring-1 ring-line">{children}</div>
      <p className="mt-6 max-w-md text-center text-xs text-slate-500">
        VeriHarden only assesses hostnames you prove you control, with passive checks.
      </p>
    </div>
  );
}
