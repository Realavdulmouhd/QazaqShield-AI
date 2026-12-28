import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import { Severity } from "@/components/Severity";
import { TableWrap } from "@/components/TableWrap";
import { Failed, PageHead, dateTime } from "@/components/ws/parts";
import { DICTS, isLocale } from "@/lib/i18n";
import { WS } from "@/lib/i18n-ws";
import type { RiskLevel } from "@/lib/types";
import { firstParams, wsGet } from "@/lib/ws-api";
import type { IndicatorRow } from "@/lib/ws-types";

export const metadata: Metadata = { title: "Indicators", robots: { index: false } };

const RISKS: RiskLevel[] = ["low", "medium", "high", "critical"];

export default async function IndicatorsPage({ params, searchParams }: { params: Promise<{ locale: string }>; searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  const t = DICTS[locale];
  const w = WS[locale];
  const q = firstParams(await searchParams);
  const days = ["7", "30", "90", "365"].includes(q.days ?? "") ? q.days! : "30";
  const query = {
    days,
    domain: q.domain?.trim().toLowerCase() || undefined,
    min_risk: RISKS.includes(q.min_risk as RiskLevel) ? q.min_risk : undefined,
    feeds: q.feeds === "false" ? "false" : "true",
  };
  const res = await wsGet<IndicatorRow[]>("/v1/workspace/indicators", query);
  const base = `/${locale}/workspace/indicators`;
  const stix = (extra: Record<string, string | undefined>) =>
    `/api/ws/workspace/indicators/stix?${new URLSearchParams(Object.entries({ ...query, ...extra }).filter(([, v]) => v) as [string, string][])}`;
  const fmt = dateTime(locale);
  return (
    <>
      <PageHead title={w.indicators.title} intro={w.indicators.intro} w={w} locale={locale}
        actions={<a className="btn btn--small" href={stix({})} download>{w.indicators.export}</a>} />
      <form className="panel" method="get" action={base} aria-labelledby="if-h">
        <h2 id="if-h">{w.scans.filters}</h2>
        <div className="filters">
          <div className="field">
            <label htmlFor="i-domain">{w.scans.domain}</label>
            <input id="i-domain" name="domain" className="input" defaultValue={q.domain ?? ""} maxLength={253} spellCheck={false} />
          </div>
          <div className="field">
            <label htmlFor="i-risk">{w.indicators.minRisk}</label>
            <select id="i-risk" name="min_risk" className="input" defaultValue={q.min_risk ?? ""}>
              <option value="">{w.common.any}</option>
              {RISKS.map((r) => <option key={r} value={r}>{t.risk[r]}</option>)}
            </select>
          </div>
          <div className="field">
            <label htmlFor="i-days">{w.indicators.window}</label>
            <select id="i-days" name="days" className="input" defaultValue={days}>
              {["7", "30", "90", "365"].map((d) => <option key={d} value={d}>{d}</option>)}
            </select>
          </div>
          <div className="field">
            <label htmlFor="i-feeds">{w.indicators.feeds}</label>
            <select id="i-feeds" name="feeds" className="input" defaultValue={query.feeds}>
              <option value="true">{w.common.yes}</option>
              <option value="false">{w.common.no}</option>
            </select>
          </div>
          <div className="actions">
            <button className="btn btn--small" type="submit">{w.common.apply}</button>
            <Link href={base}>{w.common.reset}</Link>
          </div>
        </div>
        <p className="detail">{w.indicators.exportNote}</p>
      </form>
      {!res.ok ? <Failed reason={res.reason} w={w} locale={locale} path={base} /> : res.data.length === 0 ? <p className="empty">{w.indicators.empty}</p> : (
        <section className="panel" aria-label={w.indicators.title}>
          <TableWrap label={w.indicators.title}>
            <table className="data ws-table">
              <thead>
                <tr>
                  <th scope="col">{w.indicators.value}</th>
                  <th scope="col">{w.indicators.origin}</th>
                  <th scope="col" className="r">{w.indicators.count}</th>
                  <th scope="col">{w.indicators.maxRisk}</th>
                  <th scope="col" className="only-wide">{w.indicators.first}</th>
                  <th scope="col" className="only-wide">{w.indicators.last}</th>
                  <th scope="col" className="only-wide">{w.indicators.findings}</th>
                  <th scope="col"><span className="visually-hidden">{w.common.download}</span></th>
                </tr>
              </thead>
              <tbody>
                {res.data.map((r) => (
                  <tr key={`${r.origin}-${r.kind}-${r.value}`}>
                    <td className="value">
                      {r.origin === "scans" ? <Link className="mono" href={`/${locale}/workspace/scans?domain=${encodeURIComponent(r.value)}`}>{r.value}</Link> : <span className="mono">{r.value}</span>}
                      <br /><span className="code">{r.kind}</span>
                    </td>
                    <td>{w.indicators.origins[r.origin] ?? r.origin}{r.origin === "threat_intel" ? <><br /><span className="code">{r.sources.join(", ")}</span></> : null}</td>
                    <td className="r num">{r.origin === "scans" ? r.count : ""}</td>
                    <td>{r.max_risk ? <Severity level={r.max_risk} t={t} /> : ""}</td>
                    <td className="only-wide num">{fmt.format(new Date(r.first_seen))}</td>
                    <td className="only-wide num">{fmt.format(new Date(r.last_seen))}</td>
                    <td className="only-wide"><div className="chips">{r.findings.map((f) => <span key={f} className="chip">{f}</span>)}</div></td>
                    <td>{r.origin === "scans" ? <a href={stix({ domain: r.value, feeds: "false" })} download aria-label={`${w.indicators.exportOne} ${r.value}`}>{w.indicators.exportOne}</a> : null}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
        </section>
      )}
    </>
  );
}
