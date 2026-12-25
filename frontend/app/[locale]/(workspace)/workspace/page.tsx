import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import { Severity } from "@/components/Severity";
import { TableWrap } from "@/components/TableWrap";
import { DayChart } from "@/components/ws/DayChart";
import { Code, Failed, PageHead, langName } from "@/components/ws/parts";
import { DICTS, isLocale, type Dict } from "@/lib/i18n";
import { WS, fill, type WsDict } from "@/lib/i18n-ws";
import type { RiskLevel } from "@/lib/types";
import { wsGet } from "@/lib/ws-api";
import type { Count, Overview } from "@/lib/ws-types";

const ORDER = ["critical", "high", "medium", "low"];

/** The name an analyst reads first, with the code they filter and search by under it. */
function named(r: Count) {
  return r.label ? <><span className="count-name">{r.label}</span> <Code value={r.key} /></> : <Code value={r.key} />;
}

export const metadata: Metadata = { title: "Overview", robots: { index: false } };

function Counts({ rows, label, empty, name, link }: { rows: Count[]; label: string; empty: string; name: (r: Count) => React.ReactNode; link?: (k: string) => string }) {
  if (!rows.length) return <p className="detail">{empty}</p>;
  const max = Math.max(...rows.map((r) => r.count));
  return (
    <table className="data counts">
      <caption className="visually-hidden">{label}</caption>
      <tbody>
        {rows.map((r) => (
          <tr key={r.key}>
            <th scope="row" className="rowhead">{link ? <Link href={link(r.key)}>{name(r)}</Link> : name(r)}</th>
            <td className="half">
              <div className="bar"><div className="bar__track"><div className="bar__fill" style={{ width: `${(r.count / max) * 100}%` }} /></div><span className="bar__val">{r.count}</span></div>
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function DayTable({ o, t, w }: { o: Overview; t: Dict; w: WsDict }) {
  const levels: RiskLevel[] = ["low", "medium", "high", "critical"];
  return (
    <TableWrap label={w.overview.perDay}>
      <table className="data">
        <thead>
          <tr><th scope="col">{w.overview.day}</th>{levels.map((l) => <th key={l} scope="col" className="r">{t.risk[l]}</th>)}</tr>
        </thead>
        <tbody>
          {o.scans_per_day.map((d) => (
            <tr key={d.date}><th scope="row" className="rowhead num">{d.date}</th>{levels.map((l) => <td key={l} className="r num">{d[l]}</td>)}</tr>
          ))}
        </tbody>
      </table>
    </TableWrap>
  );
}

export default async function OverviewPage({ params }: { params: Promise<{ locale: string }> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  const t = DICTS[locale];
  const w = WS[locale];
  const res = await wsGet<Overview>("/v1/workspace/overview", { locale });
  const head = <PageHead title={w.overview.title} intro={w.overview.intro} w={w} locale={locale} crumbs={[[w.overview.title, null]]} />;
  if (!res.ok) return <>{head}<Failed reason={res.reason} w={w} locale={locale} path={`/${locale}/workspace`} /></>;
  const o = res.data;
  const scans = `/${locale}/workspace/scans`;
  return (
    <>
      {head}
      <div className="panel-grid panel-grid--wide">
        <section className="panel" aria-labelledby="ov-day">
          <h2 id="ov-day">{fill(w.overview.perDayTotal, { n: o.total_scans })}</h2>
          {o.total_scans ? (
            <DayChart rows={o.scans_per_day} title={w.overview.perDay} titleHidden labels={{ risk: t.risk, loading: t.model.chartLoading, showTable: t.model.showTable, axisDate: w.overview.axisDate, axisScans: w.overview.axisScans }} table={<DayTable o={o} t={t} w={w} />} />
          ) : <p className="empty">{w.overview.empty}</p>}
        </section>
        <section className="panel" aria-labelledby="ov-model">
          <h2 id="ov-model">{w.overview.model}</h2>
          {o.model_version ? (
            <dl className="kv">
              <dt>{w.overview.version}</dt><dd className="mono">{o.model_version}</dd>
              <dt>{w.overview.trained}</dt><dd className="num">{o.model_trained ?? "n/a"}</dd>
              <dt>{w.overview.evaluation}</dt><dd><Link href={`/${locale}/workspace/model`}>{w.nav.performance}</Link></dd>
            </dl>
          ) : <p className="detail">{w.overview.rulesOnly}</p>}
          <h2>{w.overview.openCases}</h2>
          <Counts rows={o.open_cases} label={w.overview.openCases} empty={w.overview.emptyCases} name={(r) => w.cases.statuses[r.key] ?? r.key} link={(k) => `/${locale}/workspace/cases?status=${k}`} />
        </section>
      </div>
      <div className="panel-grid">
        <section className="panel" aria-labelledby="ov-risk">
          <h2 id="ov-risk">{w.overview.risk}</h2>
          <Counts rows={[...o.risk_levels].sort((a, b) => ORDER.indexOf(a.key) - ORDER.indexOf(b.key))} label={w.overview.risk} empty={w.overview.emptyList} name={(r) => <Severity level={r.key as RiskLevel} t={t} />} link={(k) => `${scans}?risk=${k}`} />
        </section>
        <section className="panel" aria-labelledby="ov-lang">
          <h2 id="ov-lang">{w.overview.languages}</h2>
          <Counts rows={o.languages} label={w.overview.languages} empty={w.overview.emptyList} name={(r) => langName(t, r.key)} link={(k) => `${scans}?language=${k}`} />
        </section>
        <section className="panel" aria-labelledby="ov-rules">
          <h2 id="ov-rules">{w.overview.topRules}</h2>
          <Counts rows={o.top_rules} label={w.overview.topRules} empty={w.overview.emptyList} name={named} link={(k) => `${scans}?code=${k}`} />
        </section>
        <section className="panel" aria-labelledby="ov-links">
          <h2 id="ov-links">{w.overview.topLinks}</h2>
          <Counts rows={o.top_link_findings} label={w.overview.topLinks} empty={w.overview.emptyList} name={named} link={(k) => `${scans}?code=${k}`} />
        </section>
      </div>
    </>
  );
}
