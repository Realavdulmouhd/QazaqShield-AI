import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import { TableWrap } from "@/components/TableWrap";
import { Failed, PageHead, Pager, dateTime, pageNumber } from "@/components/ws/parts";
import { isLocale } from "@/lib/i18n";
import { WS } from "@/lib/i18n-ws";
import { firstParams, wsGet } from "@/lib/ws-api";
import type { AuditEntry, NumberedPage } from "@/lib/ws-types";

export const metadata: Metadata = { title: "Audit log", robots: { index: false } };

const DAY = /^\d{4}-\d{2}-\d{2}$/;

export default async function AuditPage({ params, searchParams }: { params: Promise<{ locale: string }>; searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  const w = WS[locale];
  const q = firstParams(await searchParams);
  const page = pageNumber(q.page);
  const since = q.since && DAY.test(q.since) ? q.since : undefined;
  const filters = { action: q.action?.trim().slice(0, 64) || undefined, actor: q.actor?.trim().slice(0, 320) || undefined, since: since ? `${since}T00:00:00Z` : undefined };
  const res = await wsGet<NumberedPage<AuditEntry>>("/v1/admin/audit", { ...filters, page: String(page), page_size: "50" });
  const base = `/${locale}/workspace/audit`;
  const keep = new URLSearchParams(Object.entries({ action: filters.action, actor: filters.actor, since }).filter(([, v]) => v) as [string, string][]);
  const fmt = dateTime(locale);
  return (
    <>
      <PageHead title={w.audit.title} intro={w.audit.intro} w={w} locale={locale} crumbs={[[w.nav.admin, null], [w.audit.title, null]]} />
      <form className="panel" method="get" action={base} aria-labelledby="af-h">
        <h2 id="af-h">{w.scans.filters}</h2>
        <div className="filters">
          <div className="field">
            <label htmlFor="a-action">{w.audit.filterAction}</label>
            <input id="a-action" name="action" className="input mono" defaultValue={filters.action ?? ""} maxLength={64} spellCheck={false} />
          </div>
          <div className="field">
            <label htmlFor="a-actor">{w.audit.filterActor}</label>
            <input id="a-actor" name="actor" type="email" className="input" defaultValue={filters.actor ?? ""} maxLength={320} />
          </div>
          <div className="field">
            <label htmlFor="a-since">{w.audit.since}</label>
            <input id="a-since" name="since" type="date" className="input" defaultValue={since ?? ""} />
          </div>
          <div className="actions">
            <button className="btn btn--small" type="submit">{w.common.apply}</button>
            <Link href={base}>{w.common.reset}</Link>
          </div>
        </div>
      </form>
      {!res.ok ? <Failed reason={res.reason} w={w} locale={locale} path={base} /> : res.data.items.length === 0 ? <p className="empty">{w.audit.empty}</p> : (
        <section className="panel" aria-label={w.audit.title}>
          <TableWrap label={w.audit.title}>
            <table className="data ws-table">
              <thead>
                <tr>
                  <th scope="col">{w.common.when}</th>
                  <th scope="col">{w.audit.action}</th>
                  <th scope="col">{w.audit.actor}</th>
                  <th scope="col" className="only-wide">{w.audit.target}</th>
                  <th scope="col" className="only-wide">{w.audit.details}</th>
                </tr>
              </thead>
              <tbody>
                {res.data.items.map((e) => (
                  <tr key={e.id}>
                    <td className="num">{fmt.format(new Date(e.created_at))}</td>
                    <td className="code">{e.action}</td>
                    <td className="wrap">{e.actor ?? <span className="detail">{w.audit.system}</span>}</td>
                    <td className="only-wide mono wrap">{e.target ?? ""}</td>
                    <td className="only-wide mono wrap">{Object.keys(e.details).length ? JSON.stringify(e.details) : ""}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
          <Pager page={res.data.page} pageSize={res.data.page_size} total={res.data.total} w={w} href={(n) => `${base}?${new URLSearchParams([...keep, ["page", String(n)]])}`} />
        </section>
      )}
    </>
  );
}
