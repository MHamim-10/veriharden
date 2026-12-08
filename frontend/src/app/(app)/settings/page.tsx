"use client";

import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";

import { Alert, Button, Card, CardHeader, Field, PageHeader } from "@/components/ui";
import { ApiError, api, errorMessage } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { formatDate } from "@/lib/format";

function ChangePassword() {
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<{ tone: "success" | "error"; text: string } | null>(null);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setMessage(null);
    setFieldErrors({});
    try {
      const res = await api<{ detail: string }>("/auth/change-password", {
        method: "POST",
        body: { current_password: current, new_password: next },
      });
      setMessage({ tone: "success", text: res.detail });
      setCurrent("");
      setNext("");
    } catch (err) {
      if (err instanceof ApiError && err.fieldErrors.password) setFieldErrors({ next: err.fieldErrors.password });
      else setMessage({ tone: "error", text: errorMessage(err) });
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card>
      <CardHeader title="Change password" description="Changing your password signs out your other sessions." />
      <form onSubmit={submit} className="max-w-md space-y-4 p-5" noValidate>
        {message && <Alert tone={message.tone}>{message.text}</Alert>}
        <Field id="current" label="Current password" type="password" autoComplete="current-password" value={current} onChange={(e) => setCurrent(e.target.value)} />
        <Field
          id="new"
          label="New password"
          type="password"
          autoComplete="new-password"
          value={next}
          onChange={(e) => setNext(e.target.value)}
          error={fieldErrors.next}
          hint="At least 12 characters."
        />
        <Button type="submit" busy={busy} disabled={!current || !next}>
          Change password
        </Button>
      </form>
    </Card>
  );
}

function DeleteAccount() {
  const router = useRouter();
  const { setUser } = useAuth();
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api("/auth/account/delete", { method: "POST", body: { password } });
      setUser(null);
      router.replace("/");
    } catch (err) {
      setError(errorMessage(err));
      setBusy(false);
    }
  }

  return (
    <Card>
      <CardHeader title="Delete account" description="Permanently deletes your account, domains, assessments and reports. This cannot be undone." />
      <form onSubmit={submit} className="max-w-md space-y-4 p-5" noValidate>
        {error && <Alert tone="error">{error}</Alert>}
        <Field id="delete-password" label="Confirm with your password" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} />
        <Button type="submit" variant="danger" busy={busy} disabled={!password}>
          Delete my account
        </Button>
      </form>
    </Card>
  );
}

export default function SettingsPage() {
  const { user } = useAuth();
  if (!user) return null;
  return (
    <>
      <PageHeader title="Settings" />
      <div className="space-y-6">
        <Card>
          <CardHeader title="Account" />
          <dl className="grid gap-4 p-5 text-sm sm:grid-cols-3">
            <div>
              <dt className="text-slate-500">Email</dt>
              <dd className="mt-1 break-all text-slate-900">{user.email}</dd>
            </div>
            <div>
              <dt className="text-slate-500">Email confirmed</dt>
              <dd className="mt-1 text-slate-900">{user.email_verified ? "Yes" : "Not yet"}</dd>
            </div>
            <div>
              <dt className="text-slate-500">Member since</dt>
              <dd className="mt-1 text-slate-900">{formatDate(user.date_joined)}</dd>
            </div>
          </dl>
        </Card>
        <ChangePassword />
        <DeleteAccount />
      </div>
    </>
  );
}
