/**
 * Client address for rate limiting, taken from X-Forwarded-For.
 *
 * Only the last entry is trusted: the edge proxy appends the address it saw, while
 * every earlier entry came from the client and can be forged. With trust off, the
 * function returns null and the API sees every anonymous visitor as the web server,
 * so they all share one rate limit.
 */
export function clientIpFrom(forwardedFor: string | null, trustForwarded: boolean): string | null {
  if (!trustForwarded || !forwardedFor) return null;
  const parts = forwardedFor.split(",").map((p) => p.trim()).filter(Boolean);
  return parts.at(-1) ?? null;
}
