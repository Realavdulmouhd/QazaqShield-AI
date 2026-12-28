import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import { Severity, isLevel } from "@/components/Severity";
import { TableWrap } from "@/components/TableWrap";
import { OpenCase } from "@/components/ws/OpenCase";
import { Code, DemoTag, Failed, PageHead, dateTime, langName } from "@/components/ws/parts";
import { apiFetch } from "@/lib/api";
import { DICTS, isLocale, type Dict } from "@/lib/i18n";
import { WS, type WsDict } from "@/lib/i18n-ws";
import type { ModelInfo } from "@/lib/types";
import { wsGet } from "@/lib/ws-api";
import type { CaseDetail, Evidence, ScanDetail } from "@/lib/ws-types";

export const metadata: Metadata = { title: "Scan", robots: { index: false } };

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const n2 = (v: number | undefined) => (v === undefined || v < 0 ? "n/a" : v.toFixed(2));

function EvidenceTable({ rows, empty, label, t, w }: { rows: Evidence[]; empty: string; label: string; t: Dict; w: WsDict }) {
  if (!rows.length) return <p className="detail">{empty}</p>;
  return (
    <TableWrap label={label}>
      <table className="data ws-table">
        <thead>
          <tr>
            <th scope="col">{w.detail.code}</th>
            <th scope="col">{w.detail.severity}</th>
            <th scope="col" className="r">{w.detail.weight}</th>
            <th scope="col">{w.detail.technique}</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((e) => (
            <tr key={`${e.source}-${e.code}`}>
              <td>{e.title}<br /><Code value={e.code} /></td>
              <td>{isLevel(e.severity) ? <Severity level={e.severity} t={t} /> : e.severity}</td>
              <td className="r num">{e.weight.toFixed(2)}</td>
              <td>{e.techniques.map((x) => <a key={x.id} className="chip" href={x.url} rel="noreferrer noopener" target="_blank">{x.id}</a>)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </TableWrap>
  );
}

function Formula({ d, w, fusion }: { d: ScanDetail; w: WsDict; fusion: ModelInfo["fusion"] }) {
  const c = d.components;
  const a = d.model_weight;
  const lines = a === null
    ? [`text = tactics = ${n2(c.tactic_rules)}`, w.detail.noModel]
    : [`text = a * model + (1 - a) * tactics`, `     = ${a.toFixed(2)} * ${n2(c.model_p_non_benign)} + ${(1 - a).toFixed(2)} * ${n2(c.tactic_rules)} = ${n2(c.text)}`];
  lines.push(
    `risk = 1 - (1 - text) * (1 - links) * (1 - hidden)`,
    `     = 1 - (1 - ${n2(c.text)}) * (1 - ${n2(c.url)}) * (1 - ${n2(c.obfuscation)}) = ${d.scan.risk_score.toFixed(3)}`,
  );
  if (fusion) lines.push(`medium >= ${fusion.medium.toFixed(3)}  high >= ${fusion.high.toFixed(3)}  critical >= ${fusion.critical.toFixed(3)}`);
  return <pre className="formula-block" tabIndex={0} aria-label={w.detail.formula}>{lines.join("\n")}</pre>;
}

export default async function ScanPage({ params }: { params: Promise<{ locale: string; id: string }> }) {
  const { locale, id } = await params;
  if (!isLocale(locale) || !UUID.test(id)) notFound();
  const t = DICTS[locale];
  const w = WS[locale];
  const path = `/${locale}/workspace/scans/${id}`;
  const res = await wsGet<ScanDetail>(`/v1/workspace/scans/${id}`, { locale });
  const crumbs: [string, string | null][] = [[w.nav.scans, `/${locale}/workspace/scans`], [id.slice(0, 8), null]];
  if (!res.ok) return <><PageHead title={w.detail.title} w={w} locale={locale} crumbs={crumbs} /><Failed reason={res.reason} w={w} locale={locale} path={path} /></>;
  const d = res.data;
  const s = d.scan;
  let fusion: ModelInfo["fusion"] = null;
  try {
    fusion = (await apiFetch<ModelInfo>("/v1/model")).fusion;
  } catch {
    fusion = null;
  }
  const cases = (await Promise.all(s.case_ids.slice(0, 10).map((c) => wsGet<CaseDetail>(`/v1/cases/${c}`)))).flatMap((r) => (r.ok ? [r.data] : []));
  const fmt = dateTime(locale);

  return (
    <>
      <PageHead title={`${w.detail.title} ${id.slice(0, 8)}`} w={w} locale={locale} crumbs={crumbs}
        actions={s.is_demo ? <DemoTag w={w} /> : undefined} />

      <section className="panel verdict-panel" data-risk={s.risk_level} aria-labelledby="v-h">
        <div className="block">
          <h2 id="v-h">{w.detail.verdict}</h2>
          <div className="verdict__line">
            <Severity level={s.risk_level} t={t} large />
            <span className="verdict__category">{t.categories[s.category] ?? s.category}</span>
          </div>
          <dl className="kv">
            <dt>{t.report.score}</dt><dd className="num">{s.risk_score.toFixed(3)}</dd>
            <dt>{w.common.when}</dt><dd className="num">{fmt.format(new Date(s.created_at))} UTC</dd>
            <dt>{w.scans.kind}</dt><dd>{w.scans.kinds[s.kind] ?? s.kind}</dd>
            <dt>{w.detail.model}</dt><dd className="mono">{d.model_version ?? t.report.rulesOnly}</dd>
            <dt>{w.detail.expires}</dt><dd className="num">{fmt.format(new Date(d.expires_at))} UTC</dd>
            {d.kept_until ? <><dt>{w.detail.keptUntil}</dt><dd className="num">{fmt.format(new Date(d.kept_until))} UTC</dd></> : null}
          </dl>
        </div>
      </section>

      <h2 className="label">{w.detail.why}</h2>
      <section className="claim" data-kind="observed" aria-labelledby="o-h">
        <header>
          <h2 id="o-h">{w.detail.observed}</h2>
          <p>{w.detail.observedNote}</p>
        </header>
        <h3>{w.detail.rules}</h3>
        <EvidenceTable rows={d.rules} empty={w.detail.rulesNone} label={w.detail.rules} t={t} w={w} />
        {d.rules.length ? <p className="detail">{s.kept ? w.detail.phrasesKept : w.detail.phrasesGone}</p> : null}
        <h3>{w.detail.links}</h3>
        <EvidenceTable rows={d.link_findings} empty={w.detail.linksNone} label={w.detail.links} t={t} w={w} />
        <h3>{w.detail.obfuscation}</h3>
        <EvidenceTable rows={d.obfuscation} empty={w.detail.obfuscationNone} label={w.detail.obfuscation} t={t} w={w} />
        {d.other.length ? <><h3>{w.detail.other}</h3><EvidenceTable rows={d.other} empty="" label={w.detail.other} t={t} w={w} /></> : null}
      </section>

      <section className="claim" data-kind="prediction" aria-labelledby="p-h">
        <header>
          <h2 id="p-h">{w.detail.prediction}</h2>
          <p>{w.detail.predictionNote}</p>
        </header>
        {d.model_signals.length ? <><h3>{w.detail.modelSignal}</h3><EvidenceTable rows={d.model_signals} empty="" label={w.detail.modelSignal} t={t} w={w} /></> : null}
        <h3>{w.detail.formula}</h3>
        <Formula d={d} w={w} fusion={fusion} />
      </section>

      <div className="panel-grid">
        <section className="panel" aria-labelledby="l-h">
          <h2 id="l-h">{w.detail.domains}</h2>
        {s.registrable_domains.length ? (
          <ul className="chips" aria-label={w.detail.domains}>
            {s.registrable_domains.map((dom) => (
              <li key={dom} className="chip"><Link href={`/${locale}/workspace/indicators?domain=${encodeURIComponent(dom)}`}>{dom}</Link></li>
            ))}
          </ul>
        ) : <p className="detail">{w.detail.domainsNone}</p>}
        </section>
        <section className="panel" aria-labelledby="lg-h">
          <h2 id="lg-h">{w.common.language}</h2>
        <p>{langName(t, s.language)} <span className="detail">{w.detail.languageNote}</span></p>
        </section>
        <section className="panel" aria-labelledby="a-h">
          <h2 id="a-h">{w.detail.attack}</h2>
        {d.techniques.length ? (
          <ul className="limits">
            {d.techniques.map((x) => <li key={x.id}><a href={x.url} rel="noreferrer noopener" target="_blank"><span className="mono">{x.id}</span> {x.name}</a></li>)}
          </ul>
        ) : <p className="detail">{w.detail.attackNone}</p>}
        </section>
      </div>

      <section className="claim" data-kind="conclusion" aria-labelledby="c-h">
        <header>
          <h2 id="c-h">{w.detail.conclusion}</h2>
          <p>{w.detail.conclusionNote}</p>
        </header>
        {cases.length ? (
          <ul className="limits">
            {cases.map((c) => (
              <li key={c.id}><Link href={`/${locale}/workspace/cases/${c.id}`}>{c.title}</Link>: {w.cases.statuses[c.status] ?? c.status}</li>
            ))}
          </ul>
        ) : <p className="detail">{w.detail.noCases}</p>}
        <OpenCase locale={locale} w={w} scanIds={[s.id]} defaultTitle={`${t.categories[s.category] ?? s.category} ${id.slice(0, 8)}`} />
        <h3>{w.detail.feedback}</h3>
        <p className="detail">{d.feedback ? w.detail.feedbackValues[d.feedback] ?? d.feedback : w.common.none}</p>
      </section>

      <section className="panel" aria-labelledby="t-h">
        <h2 id="t-h">{w.detail.timeline}</h2>
        <ol className="timeline">
          {d.timeline.map((e, i) => (
            <li key={`${e.kind}-${i}`}>
              <time dateTime={e.at}>{fmt.format(new Date(e.at))} UTC</time>
              <span>{w.detail.events[e.kind] ?? e.kind}{e.kind === "added_to_case" && typeof e.detail.case_id === "string" ? <> <Link className="mono" href={`/${locale}/workspace/cases/${e.detail.case_id}`}>{e.detail.case_id.slice(0, 8)}</Link></> : null}</span>
            </li>
          ))}
        </ol>
      </section>
    </>
  );
}
