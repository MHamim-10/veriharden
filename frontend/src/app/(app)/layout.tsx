"use client";

import { usePathname, useRouter } from "next/navigation";
import { useEffect, type ReactNode } from "react";

import { AppShell } from "@/components/app-shell";
import { Alert, Loading } from "@/components/ui";
import { AuthProvider, useAuth } from "@/lib/auth";

function RequireAuth({ children }: { children: ReactNode }) {
  const { user, loading, error } = useAuth();
  const router = useRouter();
  const pathname = usePathname();

  useEffect(() => {
    if (!loading && !user && !error) {
      router.replace(`/login?next=${encodeURIComponent(pathname)}`);
    }
  }, [loading, user, error, pathname, router]);

  if (error) {
    return (
      <div className="mx-auto max-w-lg px-4 py-16">
        <Alert tone="error" title="VeriHarden is unavailable right now">
          {error} Refresh the page in a minute.
        </Alert>
      </div>
    );
  }
  if (loading || !user) {
    return (
      <div className="mx-auto max-w-lg px-4 py-16">
        <Loading label="Loading your account" />
      </div>
    );
  }
  return <AppShell>{children}</AppShell>;
}

export default function AppLayout({ children }: { children: ReactNode }) {
  return (
    <AuthProvider>
      <RequireAuth>{children}</RequireAuth>
    </AuthProvider>
  );
}
