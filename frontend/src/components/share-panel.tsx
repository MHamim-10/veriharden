"use client";

// "Share" button: creates a read-only, expiring link to a report.
// The full link is shown once; only a hash of its secret is stored.

import { useState } from "react";

import { api, errorMessage } from "@/lib/api";
import { formatDate } from "@/lib/format";
import type { ShareCreated } from "@/lib/types";

import { CopyButton } from "./copy-button";
import { Alert, Button, cx } from "./ui";

const EXPIRY_OPTIONS = [
  { days: 1, label: "1 day" },
  { days: 7, label: "7 days" },
  { days: 30, label: "30 days" },
  { days: 90, label: "90 days" },
];

type Target =
  | { kind: "scan"; domainId: string; scanId: string }
  | { kind: "comparison"; domainId: string; baseId: string; targetId: string };

export function SharePanel({ target, buttonLabel = "Share" }: { target: Target; buttonLabel?: string }) {
  const [open, setOpen] = useState(false);
  const [days, setDays] = useState(30);
  const [label, setLabel] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [created, setCreated] = useState<ShareCreated | null>(null);

  async function create() {
    setBusy(true);
    setError(null);
    try {
      const body =
        target.kind === "scan"
          ? { domain_id: target.domainId, kind: "scan", scan_id: target.scanId, expires_in_days: days, label }
          : { domain_id: target.domainId, kind: "comparison", base_id: target.baseId, target_id: target.targetId, expires_in_days: days, label };
      setCreated(await api<ShareCreated>("/shares", { method: "POST", body }));
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  function close() {
    setOpen(false);
    setCreated(null);
    setError(null);
    setLabel("");
  }

  const url = created && typeof window !== "undefined" ? `${window.location.origin}${created.path}` : "";

  return (
    <div className="relative">
      <Button variant="secondary" onClick={() => (open ? close() : setOpen(true))} aria-expanded={open}>
        <svg viewBox="0 0 20 20" className="h-4 w-4" aria-hidden="true">
          <path d="M8 12 12 8M7 9.5 5.6 10.9a2.5 2.5 0 0 0 3.5 3.5l1.4-1.4M13 10.5l1.4-1.4a2.5 2.5 0 0 0-3.5-3.5L9.5 7" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" />
        </svg>
        {buttonLabel}
      </Button>
      {open && (
        <div
          role="dialog"
          aria-label="Share a read-only link"
          className="absolute right-0 z-30 mt-2 w-[min(26rem,calc(100vw-2rem))] space-y-4 rounded-xl bg-white p-5 text-left shadow-[0_18px_40px_-12px_rgba(19,42,37,0.35)] ring-1 ring-line"
        >
          {!created ? (
            <>
              <div>
                <p className="font-medium text-slate-900">Share a read-only link</p>
                <p className="mt-1 text-sm text-slate-600">
                  Anyone with the link can view this {target.kind === "scan" ? "report" : "before-and-after proof"} and download its PDF until it
                  expires. They cannot see your account, other domains or other assessments.
                </p>
              </div>
              <fieldset>
                <legend className="text-sm font-medium text-slate-800">Link expires after</legend>
                <div className="mt-2 grid grid-cols-4 gap-1.5">
                  {EXPIRY_OPTIONS.map((option) => (
                    <button
                      key={option.days}
                      type="button"
                      aria-pressed={days === option.days}
                      onClick={() => setDays(option.days)}
                      className={cx(
                        "rounded-md px-2 py-1.5 text-sm ring-1 ring-inset",
                        days === option.days ? "bg-brand-700 text-white ring-brand-700" : "text-slate-700 ring-slate-300 hover:bg-slate-50",
                      )}
                    >
                      {option.label}
                    </button>
                  ))}
                </div>
              </fieldset>
              <div>
                <label htmlFor="share-label" className="text-sm font-medium text-slate-800">
                  Note for yourself <span className="font-normal text-slate-500">(optional, never shown to viewers)</span>
                </label>
                <input
                  id="share-label"
                  value={label}
                  maxLength={100}
                  onChange={(e) => setLabel(e.target.value)}
                  placeholder="For example: sent to the auditor"
                  className="mt-1 block w-full rounded-md border-0 px-3 py-2 text-sm ring-1 ring-inset ring-line focus:ring-2 focus:ring-brand-600"
                />
              </div>
              {error && <Alert tone="error">{error}</Alert>}
              <div className="flex justify-end gap-2">
                <Button variant="ghost" onClick={close}>
                  Cancel
                </Button>
                <Button onClick={create} busy={busy}>
                  Create link
                </Button>
              </div>
            </>
          ) : (
            <>
              <p className="font-medium text-slate-900">Link created</p>
              <div className="flex items-center gap-2 rounded-lg bg-slate-50 p-2 ring-1 ring-line">
                <code className="min-w-0 flex-1 truncate font-mono text-xs text-slate-800" title={url}>
                  {url}
                </code>
                <CopyButton text={url} label="Copy link" />
              </div>
              <Alert tone="warning">
                Copy it now: for security, only a fingerprint of the link is stored, so it cannot be shown again. It expires{" "}
                {formatDate(created.expires_at)}. You can revoke it any time from the domain page.
              </Alert>
              <div className="flex justify-end">
                <Button variant="secondary" onClick={close}>
                  Done
                </Button>
              </div>
            </>
          )}
        </div>
      )}
    </div>
  );
}
