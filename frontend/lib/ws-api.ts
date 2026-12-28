import "server-only";
import { cookies } from "next/headers";
import { ApiError, apiFetch } from "./api";
import { LOGIN_COOKIE } from "./auth";

export type Loaded<T> = { ok: true; data: T } | { ok: false; reason: "signin" | "forbidden" | "notfound" | "unavailable" };

/** A workspace read made as the signed-in user. Pages render the failure; they never
 * fall back to another identity, because this server holds no key of its own. */
export async function wsGet<T>(path: string, query?: Record<string, string | string[] | undefined>): Promise<Loaded<T>> {
  const token = (await cookies()).get(LOGIN_COOKIE)?.value;
  if (!token) return { ok: false, reason: "signin" };
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(query ?? {})) {
    for (const one of Array.isArray(v) ? v : [v]) if (one) q.append(k, one);
  }
  try {
    const data = await apiFetch<T>(q.size ? `${path}?${q}` : path, { token });
    return { ok: true, data };
  } catch (e) {
    if (e instanceof ApiError) {
      if (e.status === 401) return { ok: false, reason: "signin" };
      if (e.status === 403) return { ok: false, reason: "forbidden" };
      if (e.status === 404 || e.status === 422) return { ok: false, reason: "notfound" };
    }
    return { ok: false, reason: "unavailable" };
  }
}

/** Search params as plain strings, the first value of each. */
export function firstParams(sp: Record<string, string | string[] | undefined>): Record<string, string | undefined> {
  return Object.fromEntries(Object.entries(sp).map(([k, v]) => [k, Array.isArray(v) ? v[0] : v]));
}
