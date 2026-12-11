"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useEffect, useRef, useState } from "react";

import { Alert, Loading } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";

function VerifyEmail() {
  const params = useSearchParams();
  const uid = params.get("uid");
  const token = params.get("token");
  const sent = useRef(false);
  const [state, setState] = useState<"working" | "done" | "error">("working");
  const [message, setMessage] = useState("");

  useEffect(() => {
    if (sent.current) return; // links are single use; never send twice
    sent.current = true;
    if (!uid || !token) {
      setState("error");
      setMessage("This link is incomplete. Open the link from the email again.");
      return;
    }
    api<{ detail: string }>("/auth/verify-email", { method: "POST", body: { uid, token } })
      .then((res) => {
        setState("done");
        setMessage(res.detail);
      })
      .catch((err) => {
        setState("error");
        setMessage(errorMessage(err));
      });
  }, [uid, token]);

  if (state === "working") return <Loading label="Confirming your email address" />;
  return (
    <div className="space-y-4">
      <h1 className="display text-[24px] leading-tight text-ink">Email confirmation</h1>
      <Alert tone={state === "done" ? "success" : "error"}>{message}</Alert>
      <Link href="/dashboard" className="inline-block text-sm font-medium text-brand-700 hover:underline">
        Continue to your dashboard
      </Link>
    </div>
  );
}

export default function VerifyEmailPage() {
  return (
    <Suspense fallback={<Loading />}>
      <VerifyEmail />
    </Suspense>
  );
}
