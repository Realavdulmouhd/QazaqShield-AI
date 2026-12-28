"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import type { Dict } from "@/lib/i18n";
import type { WsDict } from "@/lib/i18n-ws";
import type { RiskLevel } from "@/lib/types";
import { wsSend } from "@/lib/ws-client";
import { CASE_STATUSES, type CaseDetail, type SearchHit } from "@/lib/ws-types";

const RISKS: RiskLevel[] = ["low", "medium", "high", "critical"];
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

type Status = { kind: "idle" } | { kind: "busy" } | { kind: "saved" } | { kind: "error"; text: string };

function useAction(w: WsDict) {
  const router = useRouter();
  const [status, setStatus] = useState<Status>({ kind: "idle" });
  async function run(call: () => Promise<{ ok: boolean }>, after?: () => void) {
    setStatus({ kind: "busy" });
    const res = await call();
    if (!res.ok) {
      setStatus({ kind: "error", text: w.common.failed });
      return;
    }
    setStatus({ kind: "saved" });
    after?.();
    router.refresh();
  }
  return { status, setStatus, run };
}

function Note({ s, w }: { s: Status; w: WsDict }) {
  if (s.kind === "error") return <p className="alert" role="alert">{s.text}</p>;
  return <span className="detail" role="status">{s.kind === "saved" ? w.common.saved : s.kind === "busy" ? w.common.saving : ""}</span>;
}

export function CaseControls({ c, people, t, w }: { c: CaseDetail; people: SearchHit[]; t: Dict; w: WsDict }) {
  const triage = useAction(w);
  const note = useAction(w);
  const scans = useAction(w);
  const current = people.find((p) => p.label === c.assignee)?.id ?? "";

  function save(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const f = new FormData(e.currentTarget);
    const assignee = String(f.get("assignee") ?? "");
    const body: Record<string, unknown> = { status: f.get("status"), severity: f.get("severity") };
    if (assignee) body.assignee_id = assignee;
    else if (c.assignee) body.unassign = true;
    void triage.run(() => wsSend(`cases/${c.id}`, "PATCH", body));
  }

  function addNote(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = e.currentTarget;
    const body = String(new FormData(form).get("body") ?? "").trim();
    if (!body) return;
    void note.run(() => wsSend(`cases/${c.id}/notes`, "POST", { body }), () => form.reset());
  }

  function addScans(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = e.currentTarget;
    const ids = String(new FormData(form).get("ids") ?? "").split(/\s+/).filter(Boolean);
    if (!ids.length) return;
    if (!ids.every((x) => UUID.test(x))) {
      scans.setStatus({ kind: "error", text: w.cases.badIds });
      return;
    }
    void scans.run(() => wsSend(`cases/${c.id}/scans`, "POST", { scan_ids: ids }), () => form.reset());
  }

  return (
    <div className="panel-grid">
      <form className="panel" onSubmit={save} aria-labelledby="tri-h">
        <h2 id="tri-h">{w.cases.triage}</h2>
        <div className="field">
          <label htmlFor="c-status">{w.cases.status}</label>
          <select id="c-status" name="status" className="input" defaultValue={c.status}>
            {CASE_STATUSES.map((s) => <option key={s} value={s}>{w.cases.statuses[s]}</option>)}
          </select>
        </div>
        <div className="field">
          <label htmlFor="c-sev">{w.cases.severity}</label>
          <select id="c-sev" name="severity" className="input" defaultValue={c.severity}>
            {RISKS.map((r) => <option key={r} value={r}>{t.risk[r]}</option>)}
          </select>
        </div>
        <div className="field">
          <label htmlFor="c-who">{w.cases.assignee}</label>
          <select id="c-who" name="assignee" className="input" defaultValue={current}>
            <option value="">{w.cases.unassigned}</option>
            {people.map((p) => <option key={p.id} value={p.id}>{p.label}</option>)}
          </select>
        </div>
        <div className="actions">
          <button className="btn btn--small" type="submit" disabled={triage.status.kind === "busy"}>{w.common.save}</button>
          <Note s={triage.status} w={w} />
        </div>
      </form>
      <form className="panel" onSubmit={addNote} aria-labelledby="note-h">
        <h2 id="note-h">{w.cases.note}</h2>
        <div className="field">
          <label htmlFor="c-note" className="visually-hidden">{w.cases.note}</label>
          <p className="hint" id="c-note-hint">{w.cases.noteHint}</p>
          <textarea id="c-note" name="body" className="input" rows={4} maxLength={4000} aria-describedby="c-note-hint" style={{ minHeight: "6rem" }} />
        </div>
        <div className="actions">
          <button className="btn btn--small" type="submit" disabled={note.status.kind === "busy"}>{w.cases.addNote}</button>
          <Note s={note.status} w={w} />
        </div>
      </form>
      <form className="panel" onSubmit={addScans} aria-labelledby="add-h">
        <h2 id="add-h">{w.cases.addScans}</h2>
        <div className="field">
          <label htmlFor="c-ids" className="visually-hidden">{w.cases.addScans}</label>
          <p className="hint" id="c-ids-hint">{w.cases.addScansHint}</p>
          <textarea id="c-ids" name="ids" className="input mono" rows={3} aria-describedby="c-ids-hint" spellCheck={false} style={{ minHeight: "5rem" }} />
        </div>
        <div className="actions">
          <button className="btn btn--small" type="submit" disabled={scans.status.kind === "busy"}>{w.cases.add}</button>
          <Note s={scans.status} w={w} />
        </div>
      </form>
    </div>
  );
}
