import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import { Severity } from "@/components/Severity";
import { TableWrap } from "@/components/TableWrap";
import { OpenCase } from "@/components/ws/OpenCase";
import { DemoTag, Failed, PageHead, Pager, dateTime, langName, pageNumber } from "@/components/ws/parts";
import { DICTS, isLocale } from "@/lib/i18n";
import { WS, fill } from "@/lib/i18n-ws";
import type { RiskLevel } from "@/lib/types";
import { firstParams, wsGet } from "@/lib/ws-api";
import type { NumberedPage, WorkspaceScan } from "@/lib/ws-types";

export const metadata: Metadata = { title: "Scans", robots: { index: false } };

const RISKS: RiskLevel[] = ["low", "medium", "high", "critical"];
const SORTS = ["created_at:desc", "created_at:asc", "risk_score:desc", "risk_score:asc"];
const FILTERS = ["risk", "kind", "language", "category", "code", "domain", "demo", "kept", "sort"] as const;

export default async function ScansPage({ params, searchParams }: { params: Promise<{ locale: string }>; searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  const t = DICTS[locale];
  const w = WS[locale];
  const q = firstParams(await searchParams);
  const page = pageNumber(q.page);
  const [sort, order] = (SORTS.includes(q.sort ?? "") ? q.sort! : SORTS[0]!).split(":") as [string, string];
  const res = await wsGet<NumberedPage<WorkspaceScan>>("/v1/workspace/scans", {
    page: String(page), page_size: "25", sort, order,
    risk: RISKS.includes(q.risk as RiskLevel) ? q.risk : undefined,
    kind: q.kind === "message" || q.kind === "url" ? q.kind : undefined,
    language: q.language, category: q.category, code: q.code, domain: q.domain,
    demo: q.demo === "true" || q.demo === "false" ? q.demo : undefined,
    kept: q.kept === "true" ? "true" : undefined,
  });
  const base = `/${locale}/workspace/scans`;
  const keep = new URLSearchParams(Object.entries(q).filter(([k, v]) => (FILTERS as readonly string[]).includes(k) && v) as [string, string][]);
  const href = (p: number) => `${base}?${new URLSearchParams([...keep, ["page", String(p)]])}`;
  const fmt = dateTime(locale);
  const head = <PageHead title={w.scans.title} intro={w.scans.intro} w={w} locale={locale} />;

  const filters = (
    <form className="panel" method="get" action={base} aria-labelledby="f-h">
      <h2 id="f-h">{w.scans.filters}</h2>
      <div className="filters">
        <div className="field">
          <label htmlFor="f-risk">{w.common.risk}</label>
          <select id="f-risk" name="risk" className="input" defaultValue={q.risk ?? ""}>
            <option value="">{w.common.any}</option>
            {RISKS.map((r) => <option key={r} value={r}>{t.risk[r]}</option>)}
          </select>
        </div>
        <div className="field">
          <label htmlFor="f-kind">{w.scans.kind}</label>
          <select id="f-kind" name="kind" className="input" defaultValue={q.kind ?? ""}>
            <option value="">{w.common.any}</option>
            <option value="message">{w.scans.kinds.message}</option>
            <option value="url">{w.scans.kinds.url}</option>
          </select>
        </div>
        <div className="field">
          <label htmlFor="f-lang">{w.common.language}</label>
          <select id="f-lang" name="language" className="input" defaultValue={q.language ?? ""}>
            <option value="">{w.common.any}</option>
            {["kk", "ru", "en", "mixed", "unknown", "n/a"].map((l) => <option key={l} value={l}>{langName(t, l)}</option>)}
          </select>
        </div>
        <div className="field">
          <label htmlFor="f-cat">{w.common.category}</label>
          <select id="f-cat" name="category" className="input" defaultValue={q.category ?? ""}>
            <option value="">{w.common.any}</option>
            {Object.entries(t.categories).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
          </select>
        </div>
        <div className="field">
          <label htmlFor="f-code">{w.scans.code}</label>
          <input id="f-code" name="code" className="input" defaultValue={q.code ?? ""} maxLength={64} spellCheck={false} />
        </div>
        <div className="field">
          <label htmlFor="f-domain">{w.scans.domain}</label>
          <input id="f-domain" name="domain" className="input" defaultValue={q.domain ?? ""} maxLength={253} spellCheck={false} />
        </div>
        <div className="field">
          <label htmlFor="f-demo">{w.scans.demo}</label>
          <select id="f-demo" name="demo" className="input" defaultValue={q.demo ?? ""}>
            <option value="">{w.common.any}</option>
            <option value="true">{w.scans.demoOnly}</option>
            <option value="false">{w.scans.demoNone}</option>
          </select>
        </div>
        <div className="field">
          <label htmlFor="f-kept">{w.scans.kept}</label>
          <select id="f-kept" name="kept" className="input" defaultValue={q.kept ?? ""}>
            <option value="">{w.common.any}</option>
            <option value="true">{w.scans.keptOnly}</option>
          </select>
        </div>
        <div className="field">
          <label htmlFor="f-sort">{w.scans.sort}</label>
          <select id="f-sort" name="sort" className="input" defaultValue={q.sort ?? SORTS[0]}>
            {SORTS.map((s) => <option key={s} value={s}>{w.scans.sorts[s]}</option>)}
          </select>
        </div>
        <div className="actions">
          <button className="btn btn--small" type="submit">{w.common.apply}</button>
          <Link href={base}>{w.common.reset}</Link>
        </div>
      </div>
    </form>
  );

  if (!res.ok) return <>{head}{filters}<Failed reason={res.reason} w={w} locale={locale} path={base} /></>;
  const p = res.data;
  return (
    <>
      {head}
      {filters}
      {p.items.length === 0 ? <p className="empty">{w.scans.empty}</p> : (
        <section className="panel" aria-labelledby="s-h">
          <h2 id="s-h" className="visually-hidden">{w.scans.title}</h2>
          <OpenCase locale={locale} w={w} defaultTitle={w.cases.defaultTitle} />
          <TableWrap label={w.scans.title}>
            <table className="data ws-table">
              <thead>
                <tr>
                  <th scope="col" className="sel"><span className="visually-hidden">{w.cases.add}</span></th>
                  <th scope="col">{w.common.when}</th>
                  <th scope="col">{w.common.risk}</th>
                  <th scope="col" className="r">{w.scans.score}</th>
                  <th scope="col">{w.common.category}</th>
                  <th scope="col" className="only-wide">{w.common.language}</th>
                  <th scope="col" className="only-wide">{w.scans.domains}</th>
                  <th scope="col" className="only-wide">{w.scans.codes}</th>
                  <th scope="col" className="only-wide">{w.scans.cases}</th>
                </tr>
              </thead>
              <tbody>
                {p.items.map((s) => (
                  <tr key={s.id}>
                    <td className="sel">
                      <input type="checkbox" name="scan_ids" value={s.id} form="open-case" aria-label={fill(w.scans.select, { id: s.id.slice(0, 8) })} />
                    </td>
                    <td className="num">
                      <Link href={`${base}/${s.id}`}>{fmt.format(new Date(s.created_at))}</Link>
                      {s.is_demo ? <DemoTag w={w} /> : null}
                    </td>
                    <td><Severity level={s.risk_level} t={t} /></td>
                    <td className="r num">{s.risk_score.toFixed(2)}</td>
                    <td>{t.categories[s.category] ?? s.category}{s.kept ? <span className="tag">{w.scans.keptTag}</span> : null}</td>
                    <td className="only-wide">{langName(t, s.language)}</td>
                    <td className="only-wide"><div className="chips">{s.registrable_domains.map((d) => <span key={d} className="chip">{d}</span>)}</div></td>
                    <td className="only-wide"><div className="chips">{s.indicator_codes.slice(0, 4).map((c) => <span key={c} className="chip">{c}</span>)}{s.indicator_codes.length > 4 ? <span className="chip">+{s.indicator_codes.length - 4}</span> : null}</div></td>
                    <td className="only-wide">{s.case_ids.map((c) => <Link key={c} className="mono" href={`/${locale}/workspace/cases/${c}`}>{c.slice(0, 8)}</Link>)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
          <Pager page={p.page} pageSize={p.page_size} total={p.total} href={href} w={w} />
        </section>
      )}
    </>
  );
}
