import "server-only";
import { cookies } from "next/headers";
import { redirect } from "next/navigation";
import { ApiError, apiFetch } from "./api";
import { accessFor, type Account, type Role } from "./access";

export const LOGIN_COOKIE = "qs_login";

export function loginCookie(token: string, expires: Date) {
  return { name: LOGIN_COOKIE, value: token, httpOnly: true, secure: true, sameSite: "strict" as const, path: "/", expires };
}

/** The signed-in account, checked against the API on every request, or null when
 * there is no cookie or the API refuses it (expired, signed out, key revoked). */
export async function currentAccount(): Promise<Account | null> {
  const token = (await cookies()).get(LOGIN_COOKIE)?.value;
  if (!token) return null;
  try {
    return await apiFetch<Account>("/v1/auth/me", { token });
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) return null;
    throw e;
  }
}

export async function hasLoginCookie(): Promise<boolean> {
  return (await cookies()).has(LOGIN_COOKIE);
}

/** Server-side gate for a page. Redirects to sign-in, or returns "forbidden" or
 * "unavailable" (API not reachable) for the page to render. */
export async function requireAccount(
  locale: string,
  path: string,
  allowed: readonly Role[],
): Promise<Account | "forbidden" | "unavailable"> {
  const hadCookie = await hasLoginCookie();
  let account: Account | null;
  try {
    account = await currentAccount();
  } catch {
    return "unavailable";
  }
  const decision = accessFor(account, allowed);
  if (decision === "signin") {
    const q = new URLSearchParams({ next: path });
    if (hadCookie) q.set("error", "expired");
    redirect(`/${locale}/signin?${q}`);
  }
  return decision === "forbidden" ? "forbidden" : account!;
}
