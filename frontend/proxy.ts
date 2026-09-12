import { NextResponse, type NextRequest } from "next/server";
import { isLocale } from "@/lib/i18n";
import { LOCALE_COOKIE, PREF_MAX_AGE, localeFrom } from "@/lib/prefs";

/**
 * Per-request nonce-based Content Security Policy, and the locale redirect for "/".
 * "/" goes to the last language the visitor opened, or Kazakh.
 * Next.js reads the nonce from the request CSP header and applies it to its own scripts.
 */
export function proxy(request: NextRequest) {
  const { pathname } = request.nextUrl;
  if (pathname === "/") {
    const locale = localeFrom(request.cookies.get(LOCALE_COOKIE)?.value);
    const redirect = NextResponse.redirect(new URL(`/${locale}`, request.url));
    redirect.headers.set("Cache-Control", "no-store");
    return redirect;
  }
  const nonce = btoa(crypto.randomUUID());
  const dev = process.env.NODE_ENV !== "production";
  const csp: string[] = [
    "default-src 'self'",
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'${dev ? " 'unsafe-eval'" : ""}`,
    `style-src 'self'${dev ? " 'unsafe-inline'" : ` 'nonce-${nonce}'`}`,
    // Data-driven widths (bars, scale marker) use style attributes. Attributes cannot
    // execute script; allowing them is a deliberate, documented trade-off.
    "style-src-attr 'unsafe-inline'",
    "img-src 'self' data:",
    "font-src 'self'",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ];
  const https = request.nextUrl.protocol === "https:" || request.headers.get("x-forwarded-proto") === "https";
  if (https) csp.push("upgrade-insecure-requests");
  const policy = csp.join("; ");

  const headers = new Headers(request.headers);
  headers.set("x-nonce", nonce);
  headers.set("Content-Security-Policy", policy);
  const response = NextResponse.next({ request: { headers } });
  response.headers.set("Content-Security-Policy", policy);
  const first = pathname.split("/")[1] ?? "";
  // Prefetches and RSC fetches still in flight from the previous page would overwrite
  // the language the visitor just picked. The language switch is a plain link, a full
  // page load, so only document requests update it.
  const background =
    request.headers.has("rsc") ||
    request.headers.has("next-router-prefetch") ||
    request.headers.get("purpose") === "prefetch";
  if (isLocale(first) && !background && request.cookies.get(LOCALE_COOKIE)?.value !== first) {
    response.cookies.set({ name: LOCALE_COOKIE, value: first, path: "/", maxAge: PREF_MAX_AGE, sameSite: "lax" });
  }
  return response;
}

export const config = {
  matcher: [{ source: "/((?!_next/static|_next/image|favicon.svg|favicon.ico|site.webmanifest|brand/).*)" }],
};
