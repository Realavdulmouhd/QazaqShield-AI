"use client";

import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import type { Locale } from "@/lib/i18n";
import { fill, type WsDict } from "@/lib/i18n-ws";
import { wsSend } from "@/lib/ws-client";
import type { CaseDetail } from "@/lib/ws-types";

/** Opens a case from fixed scan ids, or from the checkboxes in the scans table that
 * name this form (form="open-case"). */
export function OpenCase({ locale, w, scanIds, defaultTitle }: { locale: Locale; w: WsDict; scanIds?: string[]; defaultTitle: string }) {
  const router = useRouter();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [count, setCount] = useState(scanIds?.length ?? 0);

  // The table's checkboxes sit outside this form, so their change events do not
  // bubble here; count them from the document instead.
  useEffect(() => {
    if (scanIds) return;
    const recount = () => setCount(document.querySelectorAll('input[name="scan_ids"][form="open-case"]:checked').length);
    document.addEventListener("change", recount);
    return () => document.removeEventListener("change", recount);
  }, [scanIds]);

  async function submit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    const ids = scanIds ?? form.getAll("scan_ids").map(String);
    const title = String(form.get("title") ?? "").trim();
    if (!ids.length || !title) return;
    setBusy(true);
    setError(null);
    const res = await wsSend<CaseDetail>("cases", "POST", { title, scan_ids: ids });
    setBusy(false);
    if (!res.ok) {
      setError(w.common.failed);
      return;
    }
    router.push(`/${locale}/workspace/cases/${res.data.id}`);
  }

  return (
    <form id="open-case" className="inline-form" onSubmit={submit}>
      <div className="field">
        <label htmlFor="case-title" className="label">{w.scans.caseTitle}</label>
        <input id="case-title" name="title" className="input" defaultValue={defaultTitle} maxLength={200} required />
      </div>
      <button className="btn" type="submit" disabled={busy || count === 0} aria-busy={busy}>
        {busy ? w.cases.creating : scanIds ? w.detail.openCase : w.scans.openCase}
      </button>
      {scanIds ? null : <span className="detail" aria-live="polite">{fill(w.scans.selected, { n: count })}</span>}
      {error ? <p className="alert" role="alert">{error}</p> : null}
    </form>
  );
}
