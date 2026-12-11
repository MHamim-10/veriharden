"use client";

import Link from "next/link";

import { AppShell } from "@/components/app-shell";
import { Logo } from "@/components/logo";
import { ThreatWatch } from "@/components/threat-watch";
import { Loading } from "@/components/ui";
import { AuthProvider, useAuth } from "@/lib/auth";

function ThreatsPage() {
  const { user, loading } = useAuth();
  if (loading) {
    return (
      <div className="mx-auto max-w-lg px-4 py-16">
        <Loading label="Loading" />
      </div>
    );
  }
  if (user) {
    return (
      <AppShell>
        <ThreatWatch signedIn />
      </AppShell>
    );
  }
  return (
    <div className="min-h-screen">
      <header className="bg-ink">
        <div className="mx-auto flex h-14 max-w-6xl items-center justify-between gap-4 px-4">
          <Logo inverted />
          <Link href="/register" className="text-sm font-medium text-brand-100 hover:text-white hover:underline">
            Check your own site, free
          </Link>
        </div>
      </header>
      <main className="mx-auto max-w-6xl px-4 py-8">
        <ThreatWatch signedIn={false} />
      </main>
    </div>
  );
}

export default function ThreatsRoute() {
  return (
    <AuthProvider>
      <ThreatsPage />
    </AuthProvider>
  );
}
