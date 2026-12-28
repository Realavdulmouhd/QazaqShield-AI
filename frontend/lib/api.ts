import "server-only";

/** Server-side client for the QazaqShield API. The browser never talks to the API directly. */
const BASE = process.env.QS_API_URL ?? "http://127.0.0.1:8000";

export class ApiError extends Error {
  constructor(public status: number, public title: string) {
    super(`${status} ${title}`);
  }
}

export async function apiFetch<T>(
  path: string,
  init: RequestInit & { clientIp?: string | null; timeoutMs?: number; token?: string | null } = {},
): Promise<T> {
  const { clientIp, timeoutMs = 8000, token, ...rest } = init;
  const headers = new Headers(rest.headers);
  headers.set("Accept", "application/json");
  // The API trusts exactly one proxy hop (this server) when QS_TRUSTED_PROXY_HOPS=1.
  if (clientIp) headers.set("X-Forwarded-For", clientIp);
  // Only a sign-in token the user obtained themselves; this server holds no key of its own.
  if (token) headers.set("Authorization", `Bearer ${token}`);
  const res = await fetch(`${BASE}${path}`, {
    ...rest,
    headers,
    cache: "no-store",
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!res.ok) {
    let title = res.statusText;
    try {
      title = ((await res.json()) as { title?: string }).title ?? title;
    } catch {
      /* non-JSON error body */
    }
    throw new ApiError(res.status, title);
  }
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}
