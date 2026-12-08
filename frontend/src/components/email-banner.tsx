"use client";

import { useState } from "react";

import { api, errorMessage } from "@/lib/api";
import { useAuth } from "@/lib/auth";

import { Alert, Button } from "./ui";

export function EmailVerificationBanner() {
  const { user } = useAuth();
  const [message, setMessage] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  if (!user || user.email_verified) return null;

  async function resend() {
    setBusy(true);
    try {
      const res = await api<{ detail: string }>("/auth/resend-verification", { method: "POST" });
      setMessage(res.detail);
    } catch (err) {
      setMessage(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="mb-6">
      <Alert tone="warning" title="Confirm your email address">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <span>We sent a confirmation link to {user.email}. You can add domains once it is confirmed.</span>
          <Button variant="secondary" busy={busy} onClick={resend} type="button">
            Resend link
          </Button>
        </div>
        {message && <p className="mt-2">{message}</p>}
      </Alert>
    </div>
  );
}
