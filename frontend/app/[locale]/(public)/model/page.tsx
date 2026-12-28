import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { apiFetch } from "@/lib/api";
import { FalseAlarmChart, ReliabilityChart } from "@/components/charts/ModelCharts";
import { TableWrap } from "@/components/TableWrap";
import { DICTS, isLocale } from "@/lib/i18n";
import type { FusedLevel, ModelInfo, Rates, SystemResult } from "@/lib/types";

export const metadata: Metadata = { title: "Model" };
export const dynamic = "force-dynamic";

const fmt = (m?: { mean: number; std: number }) => (m ? `${m.mean.toFixed(3)} ± ${m.std.toFixed(3)}` : "n/a");
const rate = (v: number | null | undefined) => (v == null ? "n/a" : v.toFixed(2));

function FusedTable({ med, high, m, t }: { med: FusedLevel; high: FusedLevel; m: ModelInfo; t: (typeof DICTS)["en"] }) {
  const rows: [string, Rates | undefined, Rates | undefined][] = [
    [t.model.overall, med.overall, high.overall],
    ...["kk", "ru", "en", "mixed"].map((lg): [string, Rates | undefined, Rates | undefined] => [t.langs[lg] ?? lg, med.per_language[lg], high.per_language[lg]]),
  ];
  return (
    <TableWrap label={t.model.fusedTitle}>
      <table className="data">
        <thead>
          <tr>
            <td />
            <th scope="colgroup" colSpan={2} className="r">{t.model.fusedLevelMedium}</th>
            <th scope="colgroup" colSpan={2} className="r">{t.model.fusedLevelHigh}</th>
          </tr>
          <tr>
            <td />
            <th scope="col" className="r">{t.model.recall}</th>
            <th scope="col" className="r">{t.model.falseAlarms}</th>
            <th scope="col" className="r">{t.model.recall}</th>
            <th scope="col" className="r">{t.model.falseAlarms}</th>
          </tr>
        </thead>
        <tbody>
          {rows.map(([label, a, b], i) => (
            <tr key={label} data-primary={i === 0}>
              <th scope="row" className="rowhead">{label} <span className="code">{a ? `${a.malicious}/${a.benign}` : ""}</span></th>
              <td className="r num">{rate(a?.recall)}</td>
              <td className="r num">{rate(a?.false_alarm_rate)}</td>
              <td className="r num">{rate(b?.recall)}</td>
              <td className="r num">{rate(b?.false_alarm_rate)}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {m.fusion ? (
        <p className="formula">
          {t.model.thresholds}: {t.risk.medium} {">="} {m.fusion.medium.toFixed(3)} · {t.risk.high} {">="} {m.fusion.high.toFixed(3)} · {t.risk.critical} {">="} {m.fusion.critical.toFixed(3)} · a = {m.fusion.model_weight.toFixed(1)}
        </p>
      ) : null}
    </TableWrap>
  );
}

function Matrix({ r, t }: { r: SystemResult; t: (typeof DICTS)["en"] }) {
  const cm = r.confusion_matrix;
  if (!cm) return null;
  const rowMax = cm.matrix.map((row) => Math.max(1, row.reduce((a, b) => a + b, 0)));
  return (
    <TableWrap label={t.model.confusion}>
      <table className="matrix">
        <caption className="label">{t.model.actual} ↓ · {t.model.predicted} →</caption>
        <thead>
          <tr>
            <td />
            {cm.labels.map((l) => <th key={l} scope="col">{l}</th>)}
          </tr>
        </thead>
        <tbody>
          {cm.matrix.map((row, i) => (
            <tr key={cm.labels[i]}>
              <th scope="row">{cm.labels[i]}</th>
              {row.map((v, j) => {
                const share = v / rowMax[i]!;
                const diag = i === j;
                // Row-normalised shading: correct cells in the brand colour, errors in amber.
                // Capped at 35% so ink text keeps at least 4.5:1 on every cell in both themes.
                const bg = v === 0 ? "transparent" : `color-mix(in srgb, ${diag ? "var(--brand)" : "var(--medium)"} ${Math.round(8 + share * 27)}%, var(--surface))`;
                return <td key={j} style={{ background: bg }} title={`${cm.labels[i]} -> ${cm.labels[j]}: ${v}`} className={v ? undefined : "zero"}>{v}</td>;
              })}
            </tr>
          ))}
        </tbody>
      </table>
    </TableWrap>
  );
}

export default async function ModelPage({ params }: { params: Promise<{ locale: string }> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  const t = DICTS[locale];
  let m: ModelInfo | null = null;
  try {
    m = await apiFetch<ModelInfo>("/v1/model");
  } catch {
    m = null;
  }
  return (
    <>
      <header className="page-head">
        <h1>{t.model.title}</h1>
        <p>{t.model.intro}</p>
      </header>
      {!m ? <p className="empty">{t.model.unavailable}</p> : (
        <div className="block" style={{ gap: "var(--s7)" }}>
          <div className="notice" role="note">
            <strong>{t.model.warningTitle}</strong>
            <p>{t.model.warningText}</p>
            <p className="formula">{m.name} {m.version} · sha256 {m.sha256.slice(0, 16)}</p>
          </div>
          {m.evaluation.fused_risk ? (
            <section className="block" aria-labelledby="fused-h">
              <h2 id="fused-h">{t.model.fusedTitle}</h2>
              <p>{t.model.fusedIntro}</p>
              <FusedTable med={m.evaluation.fused_risk.medium_or_above} high={m.evaluation.fused_risk.high_or_above} m={m} t={t} />
            </section>
          ) : null}
          <section className="block" aria-labelledby="sys-h">
            <h2 id="sys-h">{t.model.systems}</h2>
            <p>{t.model.protocolText}</p>
            <p className="formula">{t.model.protocol}: {m.evaluation.protocol}</p>
            <TableWrap label={t.model.systems}>
              <table className="data">
                <thead>
                  <tr>
                    <th scope="col">{t.model.colSystem}</th>
                    <th scope="col" className="r">Macro-F1</th>
                    <th scope="col" className="r">{t.model.colPrecision}</th>
                    <th scope="col" className="r">{t.model.colRecall}</th>
                    <th scope="col" className="r">FPR</th>
                    <th scope="col" className="r">PR-AUC</th>
                    <th scope="col" className="r">{t.model.colEce}</th>
                  </tr>
                </thead>
                <tbody>
                  {Object.entries(m.evaluation.results).map(([name, r]) => (
                    <tr key={name} data-primary={name === m.system}>
                      <td className="code">{name}{name === m.system ? <span className="tag">{t.model.active}</span> : null}</td>
                      <td className="r num">{fmt(r.macro_f1)}</td>
                      <td className="r num">{fmt(r.binary_precision)}</td>
                      <td className="r num">{fmt(r.binary_recall)}</td>
                      <td className="r num">{fmt(r.false_positive_rate)}</td>
                      <td className="r num">{fmt(r.pr_auc)}</td>
                      <td className="r num">{fmt(r.ece_top_label)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </TableWrap>
          </section>
          {m.system && m.evaluation.results[m.system] ? (
            <section className="block" aria-labelledby="rel-h">
              <h2 id="rel-h">{t.model.reliabilityTitle}</h2>
              <p>{t.model.reliabilityIntro}</p>
              <ReliabilityChart bins={m.evaluation.results[m.system]!.reliability_binary} labels={t.model} />
            </section>
          ) : null}
          {m.evaluation.fused_risk ? (
            <section className="block" aria-labelledby="fa-h">
              <h2 id="fa-h" className="visually-hidden">{t.model.faTitle}</h2>
              <FalseAlarmChart
                labels={t.model}
                rows={["kk", "ru", "en", "mixed"].map((lg) => {
                  const r = m!.evaluation.fused_risk!.medium_or_above.per_language[lg];
                  return { lang: lg, label: t.langs[lg] ?? lg, rate: r?.false_alarm_rate ?? null, benign: r?.benign ?? 0 };
                })}
              />
            </section>
          ) : null}
          <div className="grid-2">
            <section className="block" aria-labelledby="cm-h">
              <h2 id="cm-h">{t.model.confusion}</h2>
              {m.system && m.evaluation.results[m.system] ? <Matrix r={m.evaluation.results[m.system]!} t={t} /> : null}
            </section>
            <section className="block" aria-labelledby="pl-h">
              <h2 id="pl-h">{t.model.perLang}</h2>
              <table className="data">
                <tbody>
                  {m.system && Object.entries(m.evaluation.results[m.system]?.per_language_binary_f1 ?? {}).map(([lang, v]) => (
                    <tr key={lang}>
                      <th scope="row" className="rowhead">{t.langs[lang] ?? lang} <span className="code">n={m.data.language_counts[lang] ?? "?"}</span></th>
                      <td className="half"><div className="bar"><div className="bar__track"><div className="bar__fill" style={{ width: `${v * 100}%` }} /></div><span className="bar__val">{v.toFixed(2)}</span></div></td>
                    </tr>
                  ))}
                </tbody>
              </table>
              <h2>{t.model.data}</h2>
              <p className="formula">
                {m.data.kind} · {m.data.examples} {t.model.examples} · {m.data.campaigns} {t.model.campaigns} · sha256 {m.data.sha256.slice(0, 12)}
              </p>
            </section>
          </div>
        </div>
      )}
    </>
  );
}
