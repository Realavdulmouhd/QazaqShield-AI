"use client";

import { usePathname } from "next/navigation";
import { isLocale } from "@/lib/i18n";
import { WS } from "@/lib/i18n-ws";

/** Shown while a workspace page waits for the API. Loading files receive no params, so
 * the locale comes from the address. */
export default function Loading() {
  const seg = (usePathname() ?? "").split("/")[1] ?? "";
  const w = WS[isLocale(seg) ? seg : "en"];
  return (
    <p className="ws-loading" role="status" aria-live="polite">
      {w.states.loading}
    </p>
  );
}
