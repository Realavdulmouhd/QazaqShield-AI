import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import { Severity } from "@/components/Severity";
import { TableWrap } from "@/components/TableWrap";
import { DemoTag, Failed, PageHead, Pager, dateTime, pageNumber } from "@/components/ws/parts";
import { DICTS, isLocale } from "@/lib/i18n";
import { WS } from "@/lib/i18n-ws";
import { firstParams, wsGet } from "@/lib/ws-api";
import { CASE_STATUSES, type CaseSummary, type NumberedPage } from "@/lib/ws-types";

export const metadata: Metadata = { title: "Cases", robots: { index: false } };

export default async function CasesPage({ params, searchParams }: { params: Promise<{ locale: string }>; searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  const t = DICTS[locale];
  const w = WS[locale];
  const q = firstParams(await searchParams);
  const status = (CASE_STATUSES as readonly string[]).includes(q.status ?? "") ? q.status : undefined;
  const mine = q.mine === "1";
  const page = pageNumber(q.page);
  const base = `/${locale}/workspace/cases`;
  const res = await wsGet<NumberedPage<CaseSummary>>("/v1/cases", { status, mine: mine ? "true" : undefined, page: String(page), page_size: "25" });
  const head = <PageHead title={w.cases.title} intro={w.cases.intro} w={w} locale={locale} />;
  const tabs: [string, string, boolean][] = [
    [base, w.cases.all, !status && !mine],
    [`${base}?mine=1`, w.cases.mine, mine],
    ...CASE_STATUSES.map((s): [string, string, boolean] => [`${base}?status=${s}`, w.cases.statuses[s] ?? s, status === s]),
  ];
  const filter = (
    <nav className="pager" aria-label={w.cases.filter}>
      {tabs.map(([href, label, on]) => <Link key={href} href={href} aria-current={on ? "page" : undefined}>{label}</Link>)}
    </nav>
  );
  if (!res.ok) return <>{head}{filter}<Failed reason={res.reason} w={w} locale={locale} path={base} /></>;
  const p = res.data;
  const fmt = dateTime(locale);
  const keep = new URLSearchParams([...(status ? [["status", status]] : []), ...(mine ? [["mine", "1"]] : [])]);
  return (
    <>
      {head}
      {filter}
      {p.items.length === 0 ? <p className="empty">{w.cases.empty}</p> : (
        <section className="panel" aria-label={w.cases.title}>
          <TableWrap label={w.cases.title}>
            <table className="data ws-table">
              <thead>
                <tr>
                  <th scope="col">{w.cases.titleLabel}</th>
                  <th scope="col">{w.cases.status}</th>
                  <th scope="col">{w.cases.severity}</th>
                  <th scope="col">{w.cases.assignee}</th>
                  <th scope="col" className="r">{w.cases.scans}</th>
                  <th scope="col" className="only-wide">{w.cases.updated}</th>
                </tr>
              </thead>
              <tbody>
                {p.items.map((c) => (
                  <tr key={c.id}>
                    <td><Link href={`${base}/${c.id}`}>{c.title}</Link>{c.is_demo ? <DemoTag w={w} /> : null}<br /><span className="code">{c.id.slice(0, 8)}</span></td>
                    <td>{w.cases.statuses[c.status] ?? c.status}</td>
                    <td><Severity level={c.severity} t={t} /></td>
                    <td className="wrap">{c.assignee ?? <span className="detail">{w.cases.unassigned}</span>}</td>
                    <td className="r num">{c.scan_count}</td>
                    <td className="only-wide num">{fmt.format(new Date(c.updated_at))}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
          <Pager page={p.page} pageSize={p.page_size} total={p.total} w={w} href={(n) => `${base}?${new URLSearchParams([...keep, ["page", String(n)]])}`} />
        </section>
      )}
    </>
  );
}
