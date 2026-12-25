"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { fill, type WsDict } from "@/lib/i18n-ws";
import { wsSend } from "@/lib/ws-client";
import type { ApiKeyRow } from "@/lib/ws-types";

export type KeyView = ApiKeyRow & { createdText: string; lastUsedText: string | null };

/** Dates arrive already formatted by the server: Node and the browser can format the same
 * date differently for kk, which would break hydration. */
export function KeysPanel({ keys, w }: { keys: KeyView[]; w: WsDict }) {
  const router = useRouter();
  const [secret, setSecret] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<"failed" | "wrongKey" | null>(null);

  async function create(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = e.currentTarget;
    const fields = new FormData(form);
    const label = String(fields.get("label") ?? "").trim();
    const current = String(fields.get("current") ?? "").trim();
    if (!label || !current) return;
    setBusy(true);
    setError(null);
    const res = await wsSend<ApiKeyRow & { token: string }>("me/keys", "POST", { label, current_key: current });
    setBusy(false);
    if (!res.ok) {
      setError(res.status === 403 ? "wrongKey" : "failed");
      return;
    }
    form.reset();
    setSecret(res.data.token);
    router.refresh();
  }

  async function revoke(k: ApiKeyRow) {
    if (!window.confirm(fill(w.settings.confirmRevoke, { prefix: k.prefix }))) return;
    setError(null);
    const res = await wsSend(`me/keys/${k.id}`, "DELETE");
    if (!res.ok) setError("failed");
    router.refresh();
  }

  return (
    <section className="panel" aria-labelledby="k-h">
      <h2 id="k-h">{w.settings.keys}</h2>
      <p className="detail">{w.settings.keysIntro}</p>
      <form className="inline-form" onSubmit={create}>
        <div className="field">
          <label htmlFor="k-label" className="label">{w.settings.label}</label>
          <input id="k-label" name="label" className="input" maxLength={100} required autoComplete="off" />
        </div>
        <div className="field">
          <label htmlFor="k-current" className="label">{w.settings.currentKey}</label>
          <input id="k-current" name="current" type="password" className="input" maxLength={200} required autoComplete="off" aria-describedby="k-current-hint" />
          <p id="k-current-hint" className="hint">{w.settings.currentKeyHint}</p>
        </div>
        <button className="btn btn--small" type="submit" disabled={busy} aria-busy={busy}>{busy ? w.settings.creating : w.settings.create}</button>
      </form>
      {secret ? (
        <div className="secret" role="status">
          <p>{w.settings.newKey}</p>
          <code className="mono wrap" tabIndex={0}>{secret}</code>
        </div>
      ) : null}
      {error ? <p className="alert" role="alert">{error === "wrongKey" ? w.settings.wrongKey : w.common.failed}</p> : null}
      {keys.length === 0 ? <p className="empty">{w.settings.noKeys}</p> : (
        <div className="table-wrap" role="region" aria-label={w.settings.keys} tabIndex={0}>
          <table className="data ws-table">
            <thead>
              <tr>
                <th scope="col">{w.settings.label}</th>
                <th scope="col">{w.settings.prefix}</th>
                <th scope="col" className="only-wide">{w.settings.created}</th>
                <th scope="col">{w.settings.lastUsed}</th>
                <th scope="col">{w.settings.state}</th>
                <th scope="col"><span className="visually-hidden">{w.settings.revoke}</span></th>
              </tr>
            </thead>
            <tbody>
              {keys.map((k) => (
                <tr key={k.id}>
                  <td className="wrap">{k.label}</td>
                  <td className="code">{k.prefix}</td>
                  <td className="only-wide num">{k.createdText}</td>
                  <td className="num">{k.lastUsedText ?? w.settings.never}</td>
                  <td>{k.revoked_at ? w.settings.revoked : w.settings.active}</td>
                  <td>{k.revoked_at ? null : <button type="button" className="btn btn--quiet btn--small" onClick={() => revoke(k)} aria-label={`${w.settings.revoke} ${k.prefix}`}>{w.settings.revoke}</button>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
