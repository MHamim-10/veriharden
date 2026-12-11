"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useState, type FormEvent } from "react";

import { Alert, Button, Field, Loading } from "@/components/ui";
import { ApiError, api, errorMessage } from "@/lib/api";

function ResetForm() {
  const params = useSearchParams();
  const uid = params.get("uid") ?? "";
  const token = params.get("token") ?? "";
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
      await api("/auth/password-reset/confirm", { method: "POST", body: { uid, token, new_password: password } });
      setDone(true);
    } catch (err) {
      if (err instanceof ApiError && err.fieldErrors.password) setFieldErrors({ password: err.fieldErrors.password });
      else setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  if (!uid || !token) {
    return <Alert tone="error">This reset link is incomplete. Open the link from the email again.</Alert>;
  }
  if (done) {
    return (
      <div className="space-y-4">
        <Alert tone="success">Your password has been changed and other sessions were signed out.</Alert>
        <Link href="/login" className="text-sm font-medium text-brand-700 hover:underline">
          Sign in with your new password
        </Link>
      </div>
    );
  }
  return (
    <>
      <h1 className="display text-[24px] leading-tight text-ink">Choose a new password</h1>
      <form onSubmit={submit} className="mt-6 space-y-4" noValidate>
        {error && <Alert tone="error">{error}</Alert>}
        <Field
          id="password"
          label="New password"
          type="password"
          autoComplete="new-password"
          required
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          error={fieldErrors.password}
          hint="At least 12 characters."
        />
        <Field
          id="confirm"
          label="Confirm new password"
          type="password"
          autoComplete="new-password"
          required
          value={confirm}
          onChange={(e) => setConfirm(e.target.value)}
          error={fieldErrors.confirm}
        />
        <Button type="submit" busy={busy} className="w-full">
          Change password
        </Button>
      </form>
    </>
  );
}

export default function ResetPasswordPage() {
  return (
    <Suspense fallback={<Loading />}>
      <ResetForm />
    </Suspense>
  );
}
