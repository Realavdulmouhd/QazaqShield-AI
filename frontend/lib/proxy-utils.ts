import "server-only";
import { NextResponse, type NextRequest } from "next/server";
import { ApiError } from "./api";
import { clientIpFrom } from "./client-ip";
import { isSameOrigin } from "./origin";

export const MAX_BODY = 64 * 1024;

export function sameOrigin(req: NextRequest): boolean {
  return isSameOrigin(req.headers.get("origin"), req.headers.get("host"), req.headers.get("sec-fetch-site"));
}

export function clientIp(req: NextRequest): string | null {
  return clientIpFrom(req.headers.get("x-forwarded-for"), process.env.QS_TRUST_FORWARDED_FOR === "1");
}

export async function readJson(req: NextRequest): Promise<unknown | NextResponse> {
  if (!req.headers.get("content-type")?.startsWith("application/json")) {
    return problem(415, "Unsupported Media Type");
  }
  const raw = await req.text();
  if (raw.length > MAX_BODY) return problem(413, "Payload Too Large");
  try {
    return JSON.parse(raw) as unknown;
  } catch {
    return problem(400, "Bad Request");
  }
}

export function problem(status: number, title: string): NextResponse {
  return NextResponse.json({ type: "about:blank", title, status }, { status, headers: { "Content-Type": "application/problem+json", "Cache-Control": "no-store" } });
}

export function fromError(e: unknown): NextResponse {
  if (e instanceof ApiError) return problem(e.status, e.title);
  return problem(502, "Bad Gateway");
}

/** 303 to a path on this site. A relative Location keeps the browser on the origin
 * it used; req.url carries the server's bind address, which may differ. */
export function seeOther(path: string): NextResponse {
  return new NextResponse(null, { status: 303, headers: { Location: path, "Cache-Control": "no-store" } });
}
