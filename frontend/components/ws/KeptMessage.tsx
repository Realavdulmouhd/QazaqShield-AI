"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { segment } from "@/lib/highlight";
import type { Locale } from "@/lib/i18n";
import { fill, type WsDict } from "@/lib/i18n-ws";
import { wsSend } from "@/lib/ws-client";
import type { KeptMessage as Kept } from "@/lib/ws-types";

/** Opens a kept message on demand. Nothing is fetched until the analyst asks, because
 * every opening is audited. */
export function KeptMessage({ caseId, scanId, locale, w }: { caseId: string; scanId: string; locale: Locale; w: WsDict }) {
  const router = useRouter();
  const [msg, setMsg] = useState<Kept | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(false);

  async function open() {
    setBusy(true);
    setError(false);
    const res = await wsSend<Kept>(`cases/${caseId}/scans/${scanId}/message?locale=${locale}`, "GET");
    setBusy(false);
    if (!res.ok) {
      setError(true);
      return;
    }
    setMsg(res.data);
    router.refresh();
  }

  if (msg) {
    const spans = msg.indicators.filter((i) => i.span).map((i) => ({ code: i.code, span: i.span! }));
    const parts = segment(msg.analysed_text, spans);
    const fmt = new Intl.DateTimeFormat(locale, { dateStyle: "medium", timeZone: "UTC" });
    return (
      <div className="block">
        <div className="specimen" tabIndex={0} aria-label={w.cases.matched}>
          {parts.map((p, i) => (p.marks.length ? <mark key={i} title={p.marks.join(", ")}>{p.text}</mark> : <span key={i}>{p.text}</span>))}
        </div>
        <p className="detail">{fill(w.cases.keptUntil, { date: fmt.format(new Date(msg.kept_until)) })}</p>
        {msg.indicators.length ? (
          <ul className="limits">
            {msg.indicators.map((i) => <li key={`${i.code}-${i.span?.[0] ?? 0}`}><span className="code">{i.code}</span> {i.title}{i.evidence ? `: ${i.evidence}` : ""}</li>)}
          </ul>
        ) : null}
        <button type="button" className="btn btn--quiet btn--small" onClick={() => setMsg(null)}>{w.cases.hide}</button>
      </div>
    );
  }
  return (
    <div className="block">
      <p className="detail">{w.cases.readNote}</p>
      <button type="button" className="btn btn--quiet btn--small" onClick={open} disabled={busy} aria-busy={busy}>{busy ? w.cases.reading : w.cases.read}</button>
      {error ? <p className="alert" role="alert">{w.states.unavailable}</p> : null}
    </div>
  );
}
