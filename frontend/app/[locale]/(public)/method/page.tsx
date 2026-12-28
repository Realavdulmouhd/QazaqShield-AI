import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { apiFetch } from "@/lib/api";
import { DICTS, isLocale } from "@/lib/i18n";
import type { ModelInfo } from "@/lib/types";
import type { AttackMap } from "@/lib/ws-types";

export const metadata: Metadata = { title: "Method" };

export default async function MethodPage({ params }: { params: Promise<{ locale: string }> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  const t = DICTS[locale];
  const m = t.method;
  let fusion: ModelInfo["fusion"] = null;
  try {
    fusion = (await apiFetch<ModelInfo>("/v1/model")).fusion;
  } catch {
    fusion = null;
  }
  let attack: AttackMap | null = null;
  try {
    attack = await apiFetch<AttackMap>("/v1/attack");
  } catch {
    attack = null;
  }
  const evidence = (id: string) =>
    Object.entries({ ...(attack?.rules ?? {}), ...(attack?.link_findings ?? {}) }).filter(([, ids]) => ids.includes(id)).map(([code]) => code);
  return (
    <>
      <header className="page-head">
        <h1>{m.title}</h1>
        <p>{m.intro}</p>
      </header>
      <div className="doc">
        <ol className="pipeline">
          {m.steps.map(([h, p]) => (
            <li key={h}>
              <h2>{h}</h2>
              <p>{p}</p>
            </li>
          ))}
        </ol>
        <section className="block" aria-labelledby="fusion-h">
          <h2 id="fusion-h">{m.fusionTitle}</h2>
          <p>{m.fusionText}</p>
          <pre className="formula-block" tabIndex={0} aria-label={m.fusionTitle}>
            {"text = a * model + (1 - a) * tactics\nrisk = 1 - (1 - text) * (1 - links) * (1 - hidden)"}
          </pre>
          <p>{m.thresholdsText}</p>
          {fusion ? (
            <table className="data data--narrow">
              <caption className="label">{m.current}</caption>
              <tbody>
                <tr><th scope="row" className="rowhead mono">a</th><td className="r num">{fusion.model_weight.toFixed(2)}</td></tr>
                <tr><th scope="row" className="rowhead">{t.risk.medium}</th><td className="r num">{fusion.medium.toFixed(3)}</td></tr>
                <tr><th scope="row" className="rowhead">{t.risk.high}</th><td className="r num">{fusion.high.toFixed(3)}</td></tr>
                <tr><th scope="row" className="rowhead">{t.risk.critical}</th><td className="r num">{fusion.critical.toFixed(3)}</td></tr>
              </tbody>
            </table>
          ) : (
            <p className="empty">{m.noValues}</p>
          )}
        </section>
        <section className="block" aria-labelledby="attack-h">
          <h2 id="attack-h">{m.attackTitle}</h2>
          <p>{m.attackIntro}</p>
          {attack ? (
            <div className="table-wrap" role="region" aria-label={m.attackTitle} tabIndex={0}>
              <table className="data">
                <caption className="label">{m.attackVersion} {attack.attack_version}</caption>
                <thead>
                  <tr><th scope="col">{m.colTechnique}</th><th scope="col">{m.colEvidence}</th></tr>
                </thead>
                <tbody>
                  {attack.techniques.map((x) => (
                    <tr key={x.id}>
                      <th scope="row" className="rowhead"><a href={x.url} rel="noreferrer noopener" target="_blank"><span className="mono">{x.id}</span> {x.name}</a></th>
                      <td><span className="code wrap">{evidence(x.id).join(", ")}</span></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <p className="empty">{m.attackNone}</p>
          )}
        </section>
        <section className="block" aria-labelledby="limits-h">
          <h2 id="limits-h">{m.limitsTitle}</h2>
          <ul className="limits">{m.limits.map((l) => <li key={l}>{l}</li>)}</ul>
        </section>
      </div>
    </>
  );
}
