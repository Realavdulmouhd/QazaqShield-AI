import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { TableWrap } from "@/components/TableWrap";
import { Failed, PageHead, dateTime } from "@/components/ws/parts";
import { isLocale } from "@/lib/i18n";
import { WS } from "@/lib/i18n-ws";
import { wsGet } from "@/lib/ws-api";
import type { Health } from "@/lib/ws-types";

export const metadata: Metadata = { title: "System health", robots: { index: false } };

export default async function HealthPage({ params }: { params: Promise<{ locale: string }> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  const w = WS[locale];
  const res = await wsGet<Health>("/v1/admin/health");
  const head = <PageHead title={w.health.title} intro={w.health.intro} w={w} locale={locale} crumbs={[[w.nav.admin, null], [w.health.title, null]]} />;
  if (!res.ok) return <>{head}<Failed reason={res.reason} w={w} locale={locale} path={`/${locale}/workspace/health`} /></>;
  const h = res.data;
  const fmt = dateTime(locale);
  const version = typeof h.model.version === "string" ? h.model.version : null;
  return (
    <>
      {head}
      <div className="panel-grid">
        <section className="panel" aria-labelledby="h-svc">
          <h2 id="h-svc">{w.health.title}</h2>
          <dl className="kv">
            <dt>{w.health.database}</dt><dd className="code" data-ok={h.database === "ok"}>{h.database}</dd>
            <dt>{w.health.redis}</dt><dd className="code" data-ok={h.redis === "ok"}>{h.redis}</dd>
            <dt>{w.health.model}</dt><dd>{version ? <><span>{w.health.loaded}</span> <span className="mono">{version}</span></> : w.health.rulesOnly}</dd>
            <dt>{w.health.migration}</dt><dd className="mono">{h.migration ?? "n/a"}</dd>
            <dt>{w.health.storage}</dt><dd>{h.storage.enabled ? w.health.enabled : w.health.disabled}</dd>
            {h.storage.next_expiry ? <><dt>{w.health.nextExpiry}</dt><dd className="num">{fmt.format(new Date(h.storage.next_expiry))} UTC</dd></> : null}
          </dl>
        </section>
        <section className="panel" aria-labelledby="h-ret">
          <h2 id="h-ret">{w.health.retention}</h2>
          <dl className="kv">
            <dt>{w.health.scanDays}</dt><dd className="num">{h.retention.scan_days}</dd>
            <dt>{w.health.contentDays}</dt><dd className="num">{h.retention.content_days}</dd>
            <dt>{w.health.auditDays}</dt><dd className="num">{h.retention.audit_days}</dd>
          </dl>
        </section>
      </div>
      <section className="panel" aria-labelledby="h-rows">
        <h2 id="h-rows">{w.health.rows}</h2>
        <TableWrap label={w.health.rows}>
          <table className="data">
            <tbody>
              {Object.entries(h.rows).map(([k, v]) => <tr key={k}><th scope="row" className="rowhead code">{k}</th><td className="r num">{v}</td></tr>)}
            </tbody>
          </table>
        </TableWrap>
      </section>
    </>
  );
}
