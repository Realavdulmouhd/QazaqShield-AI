import type { NextRequest } from "next/server";
import { apiFetch } from "@/lib/api";
import { LOGIN_COOKIE } from "@/lib/auth";
import { isLocale } from "@/lib/i18n";
import { MAX_BODY, clientIp, problem, sameOrigin, seeOther } from "@/lib/proxy-utils";

export async function POST(req: NextRequest) {
  if (!sameOrigin(req)) return problem(403, "Forbidden");
  const raw = await req.text();
  if (raw.length > MAX_BODY) return problem(413, "Payload Too Large");
  const localeField = new URLSearchParams(raw).get("locale") ?? "";
  const locale = isLocale(localeField) ? localeField : "kk";
  const token = req.cookies.get(LOGIN_COOKIE)?.value;
  if (token) {
    try {
      await apiFetch<void>("/v1/auth/sessions/current", { method: "DELETE", token, clientIp: clientIp(req) });
    } catch {
      // The cookie is removed below either way; an expired token needs no revoking.
    }
  }
  const res = seeOther(`/${locale}/signin?signedout=1`);
  res.cookies.set({ name: LOGIN_COOKIE, value: "", httpOnly: true, secure: true, sameSite: "strict", path: "/", maxAge: 0 });
  return res;
}
