"use client";

import Link from "next/link";
import { useState, type FormEvent } from "react";

import { Alert, Button, Field } from "@/components/ui";
import { ApiError, api, errorMessage } from "@/lib/api";

export default function RegisterPage() {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [done, setDone] = useState(false);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    setFieldErrors({});
    if (password !== confirm) {
      setFieldErrors({ confirm: "The passwords do not match." });
      return;
    }
    setBusy(true);
    try {
      await api("/auth/register", { method: "POST", body: { email, password } });
      setDone(true);
    } catch (err) {
      if (err instanceof ApiError && Object.keys(err.fieldErrors).length) setFieldErrors(err.fieldErrors);
      else setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  if (done) {
    return (
      <div className="space-y-4">
        <h1 className="display text-[24px] leading-tight text-ink">Check your inbox</h1>
        <p className="text-sm text-slate-600">
          If <strong>{email}</strong> can be registered, we sent a link to confirm it. The link is valid for 2 hours.
          You can sign in now; adding domains unlocks once your email is confirmed.
        </p>
        <Link href="/login" className="inline-block text-sm font-medium text-brand-700 hover:underline">
          Go to sign in
        </Link>
      </div>
    );
  }

  return (
    <>
      <h1 className="display text-[24px] leading-tight text-ink">Create your account</h1>
      <p className="mt-1 text-sm text-slate-600">
        Already registered?{" "}
        <Link href="/login" className="font-medium text-brand-700 hover:underline">
          Sign in
        </Link>
      </p>
      <form onSubmit={submit} className="mt-6 space-y-4" noValidate>
        {error && <Alert tone="error">{error}</Alert>}
        <Field id="email" label="Email" type="email" autoComplete="email" required value={email} onChange={(e) => setEmail(e.target.value)} error={fieldErrors.email} />
        <Field
          id="password"
          label="Password"
          type="password"
          autoComplete="new-password"
          required
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          error={fieldErrors.password}
          hint="At least 12 characters. A short phrase of unrelated words works well."
        />
        <Field
          id="confirm"
          label="Confirm password"
          type="password"
          autoComplete="new-password"
          required
          value={confirm}
          onChange={(e) => setConfirm(e.target.value)}
          error={fieldErrors.confirm}
        />
        <Button type="submit" busy={busy} className="w-full">
          Create account
        </Button>
      </form>
    </>
  );
}
