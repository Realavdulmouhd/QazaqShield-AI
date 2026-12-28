"use client";

import { useEffect, useState } from "react";
import type { Dict, Locale } from "@/lib/i18n";
import { clearHistory, readHistory, type HistoryItem } from "@/lib/history";
import { Severity, isLevel } from "./Severity";
import { TableWrap } from "./TableWrap";

export function History({ t, locale }: { t: Dict; locale: Locale }) {
  const [items, setItems] = useState<HistoryItem[] | null>(null);
  useEffect(() => setItems(readHistory()), []);
  if (items === null) return null;
  if (items.length === 0) return <p className="empty">{t.history.empty}</p>;
  const fmt = new Intl.DateTimeFormat(locale, { dateStyle: "medium", timeStyle: "short" });
  return (
    <div className="block">
      <TableWrap label={t.history.title}>
        <table className="data">
          <thead>
            <tr>
              <th scope="col">{t.history.when}</th>
              <th scope="col">{t.history.what}</th>
              <th scope="col">{t.report.risk}</th>
              <th scope="col">{t.history.result}</th>
              <th scope="col">{t.report.language}</th>
            </tr>
          </thead>
          <tbody>
            {items.map((i) => (
              <tr key={i.id}>
                <td className="num">{fmt.format(new Date(i.created_at))}</td>
                <td>{i.kind === "url" ? t.scan.tabUrl : t.scan.tabMessage}</td>
                <td>{isLevel(i.risk_level) ? <Severity level={i.risk_level} t={t} /> : i.risk_level}</td>
                <td>{t.categories[i.category] ?? i.category}</td>
                <td>{t.langs[i.language] ?? i.language}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </TableWrap>
      <div><button className="btn btn--quiet" onClick={() => { clearHistory(); setItems([]); }}>{t.history.clear}</button></div>
    </div>
  );
}
