import type { NextRequest } from "next/server";
import { ApiError, apiFetch } from "@/lib/api";
import { safeNext } from "@/lib/access";
import { loginCookie } from "@/lib/auth";
import { isLocale } from "@/lib/i18n";
import { MAX_BODY, clientIp, problem, sameOrigin, seeOther } from "@/lib/proxy-utils";

interface SignInOut {
  token: string;
  expires_at: string;
}

/** Plain form POST, so sign-in works without page scripts. The API key goes to the
 * API once; only the short-lived token it returns is kept, in an HttpOnly cookie. */
export async function POST(req: NextRequest) {
  if (!sameOrigin(req)) return problem(403, "Forbidden");
  if (!req.headers.get("content-type")?.startsWith("application/x-www-form-urlencoded")) {
    return problem(415, "Unsupported Media Type");
  }
  const raw = await req.text();
  if (raw.length > MAX_BODY) return problem(413, "Payload Too Large");
  const form = new URLSearchParams(raw);
  const localeField = form.get("locale") ?? "";
  const locale = isLocale(localeField) ? localeField : "kk";
  const back = (error: string) => {
    const q = new URLSearchParams({ error });
    const next = form.get("next");
    if (next) q.set("next", next);
    return seeOther(`/${locale}/signin?${q}`);
  };
  const apiKey = (form.get("api_key") ?? "").trim();
  if (!apiKey || apiKey.length > 80) return back("invalid");
  try {
    const out = await apiFetch<SignInOut>("/v1/auth/sessions", {
      method: "POST",
      body: JSON.stringify({ api_key: apiKey }),
      headers: { "Content-Type": "application/json" },
      clientIp: clientIp(req),
    });
    const res = seeOther(safeNext(form.get("next"), locale));
    res.cookies.set(loginCookie(out.token, new Date(out.expires_at)));
    return res;
  } catch (e) {
    if (e instanceof ApiError && (e.status === 401 || e.status === 422)) return back("invalid");
    if (e instanceof ApiError && e.status === 429) return back("rate");
    return back("unavailable");
  }
}
