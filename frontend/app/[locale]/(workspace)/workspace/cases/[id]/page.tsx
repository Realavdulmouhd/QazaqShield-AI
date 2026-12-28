import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import { Severity } from "@/components/Severity";
import { TableWrap } from "@/components/TableWrap";
import { CaseControls } from "@/components/ws/CaseControls";
import { KeptMessage } from "@/components/ws/KeptMessage";
import { DemoTag, Failed, PageHead, dateTime } from "@/components/ws/parts";
import { DICTS, isLocale } from "@/lib/i18n";
import { WS } from "@/lib/i18n-ws";
import { wsGet } from "@/lib/ws-api";
import type { CaseDetail, CaseEvent, SearchHit } from "@/lib/ws-types";

export const metadata: Metadata = { title: "Case", robots: { index: false } };

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

function detailText(e: CaseEvent, labels: Record<string, string>): string {
  const d = e.details;
  if ((e.kind === "status" || e.kind === "severity") && typeof d.before === "string" && typeof d.after === "string") {
    return `${labels[d.before] ?? d.before} -> ${labels[d.after] ?? d.after}`;
  }
  if (typeof d.scan_id === "string") return d.scan_id.slice(0, 8);
  return "";
}

export default async function CasePage({ params }: { params: Promise<{ locale: string; id: string }> }) {
  const { locale, id } = await params;
  if (!isLocale(locale) || !UUID.test(id)) notFound();
  const t = DICTS[locale];
  const w = WS[locale];
  const crumbs: [string, string | null][] = [[w.nav.cases, `/${locale}/workspace/cases`], [id.slice(0, 8), null]];
  const [res, people] = await Promise.all([wsGet<CaseDetail>(`/v1/cases/${id}`), wsGet<SearchHit[]>("/v1/workspace/assignees")]);
  if (!res.ok) return <><PageHead title={w.cases.title} w={w} locale={locale} crumbs={crumbs} /><Failed reason={res.reason} w={w} locale={locale} path={`/${locale}/workspace/cases/${id}`} /></>;
  const c = res.data;
  const fmt = dateTime(locale);
  const labels = { ...w.cases.statuses, ...t.risk } as Record<string, string>;
  return (
    <>
      <PageHead title={c.title} w={w} locale={locale} crumbs={[[w.nav.cases, `/${locale}/workspace/cases`], [c.title, null]]} actions={c.is_demo ? <DemoTag w={w} /> : undefined} />
      <dl className="kv">
        <dt>{w.cases.status}</dt><dd>{w.cases.statuses[c.status] ?? c.status}</dd>
        <dt>{w.cases.severity}</dt><dd><Severity level={c.severity} t={t} /></dd>
        <dt>{w.cases.assignee}</dt><dd>{c.assignee ?? w.cases.unassigned}</dd>
        <dt>{w.cases.opened}</dt><dd className="num">{fmt.format(new Date(c.created_at))} UTC</dd>
      </dl>

      <section className="panel" aria-labelledby="cs-h">
        <h2 id="cs-h">{w.cases.scans} <span className="code">{c.scan_count}</span></h2>
        <TableWrap label={w.cases.scans}>
          <table className="data ws-table">
            <thead>
              <tr>
                <th scope="col">{w.common.when}</th>
                <th scope="col">{w.common.risk}</th>
                <th scope="col">{w.common.category}</th>
                <th scope="col">{w.scans.kept}</th>
              </tr>
            </thead>
            <tbody>
              {c.scans.map((s) => (
                <tr key={s.id}>
                  <td className="num"><Link href={`/${locale}/workspace/scans/${s.id}`}>{fmt.format(new Date(s.created_at))}</Link><br /><span className="code">{s.id.slice(0, 8)}</span></td>
                  <td><Severity level={s.risk_level} t={t} /></td>
                  <td>{t.categories[s.category] ?? s.category}</td>
                  <td>{s.kept ? <KeptMessage caseId={c.id} scanId={s.id} locale={locale} w={w} /> : <span className="detail">{w.cases.notKept}</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableWrap>
      </section>

      <CaseControls c={c} people={people.ok ? people.data : []} t={t} w={w} />

      <section className="panel" aria-labelledby="ct-h">
        <h2 id="ct-h">{w.cases.timeline}</h2>
        <ol className="timeline">
          {c.events.map((e) => (
            <li key={e.id}>
              <time dateTime={e.created_at}>{fmt.format(new Date(e.created_at))} UTC</time>
              <span><span className="mono wrap">{e.actor ?? w.cases.system}</span> {w.cases.events[e.kind] ?? e.kind} <span className="code">{detailText(e, labels)}</span></span>
              {e.body ? <p className="body">{e.body}</p> : null}
            </li>
          ))}
        </ol>
      </section>
    </>
  );
}
