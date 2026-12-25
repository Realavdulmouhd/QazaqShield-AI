import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import { Severity, isLevel } from "@/components/Severity";
import { TableWrap } from "@/components/TableWrap";
import { Failed, PageHead, dateTime, langName } from "@/components/ws/parts";
import { DICTS, isLocale } from "@/lib/i18n";
import { WS } from "@/lib/i18n-ws";
import { firstParams, wsGet } from "@/lib/ws-api";
import type { Campaign } from "@/lib/ws-types";

export const metadata: Metadata = { title: "Campaigns", robots: { index: false } };

const WINDOWS = ["24", "72", "168", "720"];

export default async function CampaignsPage({ params, searchParams }: { params: Promise<{ locale: string }>; searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  const t = DICTS[locale];
  const w = WS[locale];
  const q = firstParams(await searchParams);
  const windowHours = WINDOWS.includes(q.window ?? "") ? q.window! : "72";
  const res = await wsGet<Campaign[]>("/v1/workspace/campaigns", { window_hours: windowHours, days: "30" });
  const base = `/${locale}/workspace/campaigns`;
  const fmt = dateTime(locale);
  return (
    <>
      <PageHead title={w.campaigns.title} w={w} locale={locale} />
      <p className="notice" role="note">{w.campaigns.notice}</p>
      <form className="inline-form" method="get" action={base}>
        <div className="field">
          <label htmlFor="c-window" className="label">{w.campaigns.window}</label>
          <select id="c-window" name="window" className="input" defaultValue={windowHours}>
            {WINDOWS.map((h) => <option key={h} value={h}>{h}</option>)}
          </select>
        </div>
        <button className="btn btn--small" type="submit">{w.common.apply}</button>
      </form>
      {!res.ok ? <Failed reason={res.reason} w={w} locale={locale} path={base} /> : res.data.length === 0 ? <p className="empty">{w.campaigns.empty}</p> : (
        <section className="panel" aria-label={w.campaigns.title}>
          <TableWrap label={w.campaigns.title}>
            <table className="data ws-table">
              <thead>
                <tr>
                  <th scope="col">{w.campaigns.key}</th>
                  <th scope="col">{w.campaigns.basis}</th>
                  <th scope="col" className="r">{w.campaigns.size}</th>
                  <th scope="col">{w.common.risk}</th>
                  <th scope="col" className="only-wide">{w.common.language}</th>
                  <th scope="col" className="only-wide">{w.campaigns.span}</th>
                </tr>
              </thead>
              <tbody>
                {res.data.map((c) => (
                  <tr key={`${c.basis}-${c.key}-${c.first_seen}`}>
                    <td className="wrap">
                      <span className="mono">{c.basis === "same_rules" ? c.key.split("+").join(" + ") : c.key}</span>
                      <br />
                      <Link href={c.basis === "shared_domain" ? `/${locale}/workspace/scans?domain=${encodeURIComponent(c.key)}` : `/${locale}/workspace/scans?code=${encodeURIComponent(c.key.split("+")[0]!)}`}>{w.campaigns.scansLink}</Link>
                    </td>
                    <td>{w.campaigns.bases[c.basis] ?? c.basis}</td>
                    <td className="r num">{c.scans}</td>
                    <td><div className="chips">{Object.entries(c.risk_levels).map(([lvl, n]) => <span key={lvl}>{isLevel(lvl) ? <Severity level={lvl} t={t} /> : lvl} <span className="num">{n}</span></span>)}</div></td>
                    <td className="only-wide">{Object.entries(c.languages).map(([lg, n]) => `${langName(t, lg)} ${n}`).join(", ")}</td>
                    <td className="only-wide num">{fmt.format(new Date(c.first_seen))}<br />{fmt.format(new Date(c.last_seen))}</td>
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
