"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useState, type ReactNode } from "react";

import { useAuth } from "@/lib/auth";

import { Logo } from "./logo";
import { cx } from "./ui";

const NAV = [
  { href: "/dashboard", label: "Dashboard" },
  { href: "/domains", label: "Domains" },
  { href: "/settings", label: "Settings" },
];

export function AppShell({ children }: { children: ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const { user, signOut } = useAuth();
  const [menuOpen, setMenuOpen] = useState(false);

  async function handleSignOut() {
    await signOut();
    router.replace("/login");
  }

  const links = NAV.map((item) => {
    const active = pathname === item.href || pathname.startsWith(`${item.href}/`) || (item.href === "/domains" && pathname.startsWith("/scans/"));
    return (
      <Link
        key={item.href}
        href={item.href}
        onClick={() => setMenuOpen(false)}
        aria-current={active ? "page" : undefined}
        className={cx(
          "rounded-md px-3 py-2 text-sm font-medium",
          active ? "bg-brand-50 text-brand-800" : "text-slate-700 hover:bg-slate-100",
        )}
      >
        {item.label}
      </Link>
    );
  });

  return (
    <div className="min-h-screen">
      <header className="sticky top-0 z-40 border-b border-slate-200 bg-white/95 backdrop-blur">
        <div className="mx-auto flex h-14 max-w-6xl items-center justify-between gap-4 px-4">
          <div className="flex items-center gap-6">
            <Logo href="/dashboard" />
            <nav className="hidden items-center gap-1 md:flex" aria-label="Main">
              {links}
            </nav>
          </div>
          <div className="hidden items-center gap-3 md:flex">
            <span className="max-w-56 truncate text-sm text-slate-600">{user?.email}</span>
            <button type="button" onClick={handleSignOut} className="rounded-md px-3 py-1.5 text-sm text-slate-700 ring-1 ring-inset ring-slate-300 hover:bg-slate-50">
              Sign out
            </button>
          </div>
          <button
            type="button"
            className="rounded-md p-2 text-slate-700 ring-1 ring-inset ring-slate-300 md:hidden"
            aria-expanded={menuOpen}
            aria-controls="mobile-menu"
            onClick={() => setMenuOpen((open) => !open)}
          >
            <span className="sr-only">Menu</span>
            <svg viewBox="0 0 20 20" className="h-5 w-5" aria-hidden="true">
              <path d="M3 5h14M3 10h14M3 15h14" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" />
            </svg>
          </button>
        </div>
        {menuOpen && (
          <div id="mobile-menu" className="border-t border-slate-200 px-4 py-3 md:hidden">
            <nav className="flex flex-col gap-1" aria-label="Main">
              {links}
            </nav>
            <div className="mt-3 flex items-center justify-between border-t border-slate-200 pt-3">
              <span className="truncate text-sm text-slate-600">{user?.email}</span>
              <button type="button" onClick={handleSignOut} className="text-sm font-medium text-slate-800">
                Sign out
              </button>
            </div>
          </div>
        )}
      </header>
      <main className="mx-auto max-w-6xl px-4 py-8">{children}</main>
    </div>
  );
}
