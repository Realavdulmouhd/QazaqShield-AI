import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { TableWrap } from "@/components/TableWrap";
import { PageHead } from "@/components/ws/parts";
import { apiFetch } from "@/lib/api";
import { DICTS, isLocale } from "@/lib/i18n";
import { WS, fill } from "@/lib/i18n-ws";
import type { ModelInfo, SealedCounts } from "@/lib/types";

export const metadata: Metadata = { title: "Languages", robots: { index: false } };

const LANGS = ["kk", "ru", "en", "mixed"];
const two = (v: number | null | undefined) => (v == null ? "n/a" : v.toFixed(2));
const counts = (c: SealedCounts | undefined) => (c ? `${c.caught}/${c.malicious} · ${c.false_alarms}/${c.benign}` : "n/a");

export default async function LanguagesPage({ params }: { params: Promise<{ locale: string }> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  const t = DICTS[locale];
  const w = WS[locale];
  let m: ModelInfo | null = null;
  try {
    m = await apiFetch<ModelInfo>("/v1/model");
  } catch {
    m = null;
  }
  const head = <PageHead title={w.langs.title} intro={w.langs.intro} w={w} locale={locale} crumbs={[[w.nav.model, null], [w.nav.languages, null]]} />;
  if (!m) return <>{head}<p className="empty">{t.model.unavailable}</p></>;
  const primary = m.system ? m.evaluation.results[m.system] : undefined;
  const fused = m.evaluation.fused_risk?.medium_or_above;
  const sealed = m.evaluation.sealed?.counts;
  // Names the weakest language from the published counts, so the page never reads as if
  // every language were served equally.
  const weakest = sealed
    ? LANGS.map((lg) => ({ lg, c: sealed.fused_medium_or_above[lg] })).filter((x) => x.c && x.c.malicious > 0)
        .sort((a, b) => a.c!.caught / a.c!.malicious - b.c!.caught / b.c!.malicious)[0]
    : undefined;
  return (
    <>
      {head}
      <div className="notice" role="note">
        <p>{t.model.warningText}</p>
        {weakest ? <p>{fill(w.langs.weakest, { lang: t.langs[weakest.lg] ?? weakest.lg, caught: weakest.c!.caught, total: weakest.c!.malicious })}</p> : <p>{w.langs.noSealed}</p>}
      </div>
      <section className="panel" aria-label={w.langs.title}>
        <TableWrap label={w.langs.title}>
          <table className="data ws-table">
            <thead>
              <tr>
                <th scope="col">{w.common.language}</th>
                <th scope="col" className="r">{w.langs.train}</th>
                <th scope="col" className="r">{w.langs.f1}</th>
                <th scope="col" className="r">{w.langs.recall}</th>
                <th scope="col" className="r">{w.langs.fa}</th>
                <th scope="col">{w.langs.sealedRules}</th>
                <th scope="col">{w.langs.sealed}</th>
              </tr>
            </thead>
            <tbody>
              {LANGS.map((lg) => (
                <tr key={lg}>
                  <th scope="row" className="rowhead">{t.langs[lg] ?? lg}</th>
                  <td className="r num">{m.data.language_counts[lg] ?? "n/a"}</td>
                  <td className="r num">{two(primary?.per_language_binary_f1[lg])}</td>
                  <td className="r num">{two(fused?.per_language[lg]?.recall)}</td>
                  <td className="r num">{two(fused?.per_language[lg]?.false_alarm_rate)}</td>
                  <td className="num">{counts(sealed?.rules_only[lg])}</td>
                  <td className="num">{counts(sealed?.fused_medium_or_above[lg])}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableWrap>
        <p className="formula">{t.model.caughtOf} · {t.model.falseOf}</p>
      </section>
    </>
  );
}
