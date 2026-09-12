/**
 * Reject cross-site POSTs. JSON bodies already force a CORS preflight; this is a
 * second line, and the only one for plain form posts.
 *
 * With Referrer-Policy: no-referrer, Chrome sends "Origin: null" on form posts, so
 * a null origin is judged by Sec-Fetch-Site instead. A request with neither header
 * comes from a non-browser client, which a cross-site page cannot use.
 */
export function isSameOrigin(origin: string | null, host: string | null, fetchSite: string | null): boolean {
  if (origin === null) return fetchSite !== "cross-site" && fetchSite !== "same-site";
  if (origin === "null") return fetchSite === "same-origin";
  try {
    return new URL(origin).host === host;
  } catch {
    return false;
  }
}
