"use client";

import Link from "next/link";
import { useState, type FormEvent } from "react";

import { Alert, Button, Field } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";

export default function ForgotPasswordPage() {
  const [email, setEmail] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState(false);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api("/auth/password-reset/request", { method: "POST", body: { email } });
      setDone(true);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <h1 className="display text-[24px] leading-tight text-ink">Reset your password</h1>
      {done ? (
        <div className="mt-4 space-y-4">
          <Alert tone="success">If an account exists for {email}, we sent a reset link. It is valid for 2 hours.</Alert>
          <Link href="/login" className="text-sm font-medium text-brand-700 hover:underline">
            Back to sign in
          </Link>
        </div>
      ) : (
        <form onSubmit={submit} className="mt-6 space-y-4" noValidate>
          {error && <Alert tone="error">{error}</Alert>}
          <Field id="email" label="Email" type="email" autoComplete="email" required value={email} onChange={(e) => setEmail(e.target.value)} />
          <Button type="submit" busy={busy} className="w-full">
            Send reset link
          </Button>
          <p className="text-center text-sm">
            <Link href="/login" className="text-slate-600 hover:underline">
              Back to sign in
            </Link>
          </p>
        </form>
      )}
    </>
  );
}
