import { NextResponse, type NextRequest } from "next/server";
import { apiFetch } from "@/lib/api";
import { clientIp, fromError, problem, readJson, sameOrigin } from "@/lib/proxy-utils";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export async function POST(req: NextRequest, ctx: { params: Promise<{ id: string }> }) {
  const { id } = await ctx.params;
  if (!UUID.test(id)) return problem(404, "Not Found");
  if (!sameOrigin(req)) return problem(403, "Forbidden");
  const body = await readJson(req);
  if (body instanceof NextResponse) return body;
  try {
    const out = await apiFetch<unknown>(`/v1/scans/${id}/feedback`, {
      method: "POST",
      body: JSON.stringify(body),
      headers: { "Content-Type": "application/json" },
      clientIp: clientIp(req),
    });
    return NextResponse.json(out, { status: 201 });
  } catch (e) {
    return fromError(e);
  }
}
