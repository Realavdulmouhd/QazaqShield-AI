export type Role = "admin" | "analyst" | "member";

export interface Account {
  user: { id: string; email: string; role: Role };
  expires_at: string | null;
}

export const ANY_ROLE: readonly Role[] = ["admin", "analyst", "member"];
export const ANALYST_ROLES: readonly Role[] = ["admin", "analyst"];

/** What a page does with the current visitor: show itself, send them to sign in,
 * or refuse. The API checks roles again on every call; this decides the page. */
export function accessFor(account: Account | null, allowed: readonly Role[]): "ok" | "signin" | "forbidden" {
  if (!account) return "signin";
  return allowed.includes(account.user.role) ? "ok" : "forbidden";
}

/** Only same-site paths in the current locale are allowed as a post-sign-in target. */
export function safeNext(next: string | null | undefined, locale: string): string {
  const fallback = `/${locale}/account`;
  if (!next || !next.startsWith(`/${locale}/`) || next.startsWith("//") || next.includes("\\")) return fallback;
  return next;
}
