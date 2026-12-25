"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import type { Dict } from "@/lib/i18n";
import type { WsDict } from "@/lib/i18n-ws";
import { wsSend } from "@/lib/ws-client";
import type { UserRow } from "@/lib/ws-types";

const ROLES = ["admin", "analyst", "member"] as const;

export function UsersPanel({ users, me, t, w }: { users: UserRow[]; me: string; t: Dict; w: WsDict }) {
  const router = useRouter();
  const [error, setError] = useState<string | null>(null);

  async function change(u: UserRow, body: { role?: string; is_active?: boolean }) {
    setError(null);
    const res = await wsSend(`admin/users/${u.id}`, "PATCH", body);
    if (!res.ok) setError(`${u.email}: ${w.common.failed}`);
    router.refresh();
  }

  return (
    <section className="panel" aria-labelledby="u-h">
      <h2 id="u-h">{w.settings.users}</h2>
      <p className="detail">{w.settings.usersIntro}</p>
      {error ? <p className="alert" role="alert">{error}</p> : null}
      <div className="table-wrap" role="region" aria-label={w.settings.users} tabIndex={0}>
        <table className="data ws-table">
          <thead>
            <tr>
              <th scope="col">{w.settings.email}</th>
              <th scope="col">{w.settings.role}</th>
              <th scope="col">{w.settings.state}</th>
              <th scope="col" className="r only-wide">{w.settings.activeKeys}</th>
            </tr>
          </thead>
          <tbody>
            {users.map((u) => {
              const self = u.id === me;
              return (
                <tr key={u.id}>
                  <td className="wrap">{u.email}</td>
                  <td>
                    <label className="visually-hidden" htmlFor={`role-${u.id}`}>{`${w.settings.role} ${u.email}`}</label>
                    <select id={`role-${u.id}`} className="input" defaultValue={u.role} disabled={self} onChange={(e) => change(u, { role: e.target.value })}>
                      {ROLES.map((r) => <option key={r} value={r}>{t.auth.roles[r]}</option>)}
                    </select>
                  </td>
                  <td>
                    {u.is_active ? w.settings.enabled : w.settings.disabled}{" "}
                    {self ? null : (
                      <button type="button" className="btn btn--quiet btn--small" onClick={() => change(u, { is_active: !u.is_active })} aria-label={`${u.is_active ? w.settings.disable : w.settings.enable} ${u.email}`}>
                        {u.is_active ? w.settings.disable : w.settings.enable}
                      </button>
                    )}
                  </td>
                  <td className="r num only-wide">{u.active_keys}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </section>
  );
}
