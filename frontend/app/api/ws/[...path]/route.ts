import { NextResponse, type NextRequest } from "next/server";
import { LOGIN_COOKIE } from "@/lib/auth";
import { MAX_BODY, clientIp, problem, sameOrigin } from "@/lib/proxy-utils";
import { wsAllowed } from "@/lib/ws-allow";

const BASE = process.env.QS_API_URL ?? "http://127.0.0.1:8000";
const PASS_HEADERS = ["content-type", "content-disposition", "cache-control"];

async function forward(req: NextRequest, ctx: { params: Promise<{ path: string[] }> }): Promise<NextResponse> {
  const path = (await ctx.params).path.join("/");
  if (!wsAllowed(req.method, path)) return problem(404, "Not Found");
  if (!sameOrigin(req)) return problem(403, "Forbidden");
  const token = req.cookies.get(LOGIN_COOKIE)?.value;
  if (!token) return problem(401, "Unauthorized");
  const headers = new Headers({ Authorization: `Bearer ${token}`, Accept: "application/json" });
  const ip = clientIp(req);
  if (ip) headers.set("X-Forwarded-For", ip);
  let body: string | undefined;
  if (req.method !== "GET" && req.method !== "DELETE") {
    if (!req.headers.get("content-type")?.startsWith("application/json")) return problem(415, "Unsupported Media Type");
    body = await req.text();
    if (body.length > MAX_BODY) return problem(413, "Payload Too Large");
    headers.set("Content-Type", "application/json");
  }
  const search = req.nextUrl.search;
  let res: Response;
  try {
    res = await fetch(`${BASE}/v1/${path}${search}`, { method: req.method, headers, body, cache: "no-store", signal: AbortSignal.timeout(10000) });
  } catch {
    return problem(502, "Bad Gateway");
  }
  const out = new NextResponse(res.status === 204 ? null : await res.arrayBuffer(), { status: res.status });
  for (const h of PASS_HEADERS) {
    const v = res.headers.get(h);
    if (v) out.headers.set(h, v);
  }
  if (!out.headers.has("cache-control")) out.headers.set("Cache-Control", "no-store");
  return out;
}

export const GET = forward;
export const POST = forward;
export const PATCH = forward;
export const DELETE = forward;
