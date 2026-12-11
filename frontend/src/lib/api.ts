// Same-origin API client. Requests go to /api/v1 on this site and are
// forwarded to the backend, so the session cookie is first-party.

import type { Problem } from "./types";

const CSRF_COOKIES = ["__Host-vh_csrf", "vh_csrf"];
const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);
const SLOW_AFTER_MS = 4000;

export class ApiError extends Error {
  status: number;
  code: string;
  detail: string;
  fieldErrors: Record<string, string>;
  retryAfter?: number;
  requestId?: string | null;

  constructor(status: number, problem: Partial<Problem>) {
    super(problem.title || `Request failed (${status})`);
    this.status = status;
    this.code = problem.code || "error";
    this.detail = problem.detail || "";
    this.retryAfter = problem.retry_after;
    this.requestId = problem.request_id;
    this.fieldErrors = {};
    for (const error of problem.errors ?? []) {
      if (error.field && !this.fieldErrors[error.field]) this.fieldErrors[error.field] = error.message;
    }
  }
}

// --- "the server is waking up" notifications ------------------------------

let slowRequests = 0;
export const SLOW_EVENT = "veriharden:slow-requests";

function setSlow(delta: number) {
  slowRequests = Math.max(0, slowRequests + delta);
  if (typeof window !== "undefined") {
    window.dispatchEvent(new CustomEvent(SLOW_EVENT, { detail: slowRequests }));
  }
}

// --- CSRF ---------------------------------------------------------------------

function readCookie(names: string[]): string | null {
  if (typeof document === "undefined") return null;
  const cookies = document.cookie.split(";").map((part) => part.trim());
  for (const name of names) {
    const match = cookies.find((cookie) => cookie.startsWith(`${name}=`));
    if (match) return decodeURIComponent(match.slice(name.length + 1));
  }
  return null;
}

async function csrfToken(): Promise<string | null> {
  const existing = readCookie(CSRF_COOKIES);
  if (existing) return existing;
  const response = await fetch("/api/v1/auth/csrf", { credentials: "same-origin", cache: "no-store" });
  if (!response.ok) return null;
  const body = (await response.json()) as { csrf_token?: string };
  return readCookie(CSRF_COOKIES) ?? body.csrf_token ?? null;
}

// --- requests -------------------------------------------------------------------

interface RequestOptions {
  method?: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  body?: unknown;
  signal?: AbortSignal;
}

export async function api<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const method = options.method ?? "GET";
  const headers: Record<string, string> = { Accept: "application/json" };
  if (options.body !== undefined) headers["Content-Type"] = "application/json";
  if (!SAFE_METHODS.has(method)) {
    const token = await csrfToken();
    if (token) headers["X-CSRFToken"] = token;
  }

  let markedSlow = false;
  const timer = setTimeout(() => {
    markedSlow = true;
    setSlow(1);
  }, SLOW_AFTER_MS);

  let response: Response;
  try {
    response = await fetch(`/api/v1${path}`, {
      method,
      headers,
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
      credentials: "same-origin",
      cache: "no-store",
      signal: options.signal,
    });
  } catch (error) {
    if (error instanceof DOMException && error.name === "AbortError") throw error;
    throw new ApiError(0, {
      code: "network_error",
      title: "Could not reach VeriHarden",
      detail: "Check your connection and try again.",
    });
  } finally {
    clearTimeout(timer);
    if (markedSlow) setSlow(-1);
  }

  if (response.status === 204) return undefined as T;
  const text = await response.text();
  let data: unknown = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = null;
    }
  }
  if (!response.ok) {
    const problem = (data && typeof data === "object" ? data : {}) as Partial<Problem>;
    if (!problem.title) {
      problem.title =
        response.status >= 502 && response.status <= 504
          ? "The server is starting up or unavailable"
          : `Request failed (${response.status})`;
      problem.detail = problem.detail || "Please try again in a minute.";
    }
    throw new ApiError(response.status, problem);
  }
  return data as T;
}

export function errorMessage(error: unknown): string {
  if (error instanceof ApiError) return error.detail ? `${error.message} ${error.detail}` : error.message;
  if (error instanceof Error) return error.message;
  return "Something went wrong.";
}

// Only allow redirects to paths on this site (prevents open redirects).
export function safeNextPath(value: string | null | undefined, fallback = "/dashboard"): string {
  if (!value || !value.startsWith("/") || value.startsWith("//") || value.startsWith("/\\")) return fallback;
  return value;
}
