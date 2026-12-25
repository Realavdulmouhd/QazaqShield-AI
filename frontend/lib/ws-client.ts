/** Browser-side calls to the workspace proxy. The proxy adds the sign-in token. */
export async function wsSend<T>(path: string, method: "POST" | "PATCH" | "DELETE" | "GET", body?: unknown): Promise<{ ok: true; data: T } | { ok: false; status: number; title: string }> {
  let res: Response;
  try {
    res = await fetch(`/api/ws/${path}`, {
      method,
      headers: body === undefined ? undefined : { "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    return { ok: false, status: 0, title: "network" };
  }
  if (!res.ok) {
    let title = res.statusText;
    try {
      title = ((await res.json()) as { title?: string; detail?: string }).title ?? title;
    } catch {
      /* non-JSON error body */
    }
    return { ok: false, status: res.status, title };
  }
  return { ok: true, data: (res.status === 204 ? undefined : await res.json()) as T };
}
