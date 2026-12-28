import { NextResponse, type NextRequest } from "next/server";
import { apiFetch } from "@/lib/api";
import { LOGIN_COOKIE } from "@/lib/auth";
import { clientIp, fromError, problem, readJson, sameOrigin } from "@/lib/proxy-utils";
import type { Assessment } from "@/lib/types";

export async function POST(req: NextRequest, ctx: { params: Promise<{ kind: string }> }) {
  const { kind } = await ctx.params;
  if (kind !== "message" && kind !== "url") return problem(404, "Not Found");
  if (!sameOrigin(req)) return problem(403, "Forbidden");
  const body = await readJson(req);
  if (body instanceof NextResponse) return body;
  try {
    const out = await apiFetch<Assessment>(`/v1/scans/${kind}`, {
      method: "POST",
      body: JSON.stringify(body),
      headers: { "Content-Type": "application/json" },
      clientIp: clientIp(req),
      // A signed-in visitor's scan is made as them, so it is theirs, not anonymous.
      token: req.cookies.get(LOGIN_COOKIE)?.value ?? null,
    });
    return NextResponse.json(out, { status: 201, headers: { "Cache-Control": "no-store" } });
  } catch (e) {
    return fromError(e);
  }
}
