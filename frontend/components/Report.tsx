"use client";

import { useState } from "react";
import type { Dict } from "@/lib/i18n";
import { pct, segment } from "@/lib/highlight";
import type { Assessment, RiskLevel } from "@/lib/types";
import { Severity, isLevel } from "./Severity";
import { TableWrap } from "./TableWrap";

const LEVELS: RiskLevel[] = ["low", "medium", "high", "critical"];
const DEFAULT_THRESHOLDS = { medium: 0.25, high: 0.5, critical: 0.8 };

export function Bar({ value, label }: { value: number; label?: string }) {
  const v = Math.max(0, Math.min(1, value));
  return (
    <div className="bar" role="img" aria-label={`${label ? `${label}: ` : ""}${v.toFixed(2)}`}>
      <div className="bar__track"><div className="bar__fill" style={{ width: `${v * 100}%` }} /></div>
      <span className="bar__val">{v.toFixed(2)}</span>
    </div>
  );
}

function RiskScale({ score, level, thresholds, t }: { score: number; level: RiskLevel; thresholds: Assessment["thresholds"]; t: Dict }) {
  // Bands are drawn at the thresholds that produced this result, so the marker
  // always sits inside the band whose name the verdict shows.
  const th = thresholds?.medium ? thresholds : DEFAULT_THRESHOLDS;
  const starts = [0, th.medium, th.high, th.critical];
  const widths = starts.map((x, i) => (i < 3 ? starts[i + 1]! - x : 1 - x));
  const columns = widths.map((w) => `${Math.max(w, 0.001) * 100}fr`).join(" ");
  const idx = LEVELS.indexOf(level);
  return (
    <div className="scale">
      <div className="scale__track" aria-hidden="true" style={{ gridTemplateColumns: columns }}>
        {LEVELS.map((l, i) => <div key={l} className="scale__band" data-on={i <= idx} />)}
        <div className="scale__marker" style={{ left: `${score * 100}%` }} />
      </div>
      <div className="scale__ticks" aria-hidden="true" style={{ gridTemplateColumns: columns }}>
        {/* Narrow bands get the number only, so labels never run together. */}
        {LEVELS.map((l, i) => (
          <span key={l} className="scale__tick" data-narrow={i > 0 && widths[i - 1]! < 0.1}>
            {starts[i]!.toFixed(2)}
            {widths[i]! >= 0.15 ? <span className="scale__word"> {t.risk[l]}</span> : null}
          </span>
        ))}
      </div>
    </div>
  );
}

function Evidence({ a, t }: { a: Assessment; t: Dict }) {
  const spanned = a.indicators.filter((i): i is typeof i & { span: [number, number] } => i.span !== null && i.source === "rule");
  if (!a.analysed_text) return null;
  const order = [...new Set(spanned.map((s) => s.code))];
  const segs = segment(a.analysed_text, spanned.map((s) => ({ code: s.code, span: s.span })));
  return (
    <section className="report__section" aria-labelledby="ev-h">
      <h2 id="ev-h">{t.report.evidence}</h2>
      {spanned.length === 0 ? (
        <p>{t.report.evidenceNone}</p>
      ) : null}
      <div className="specimen" tabIndex={0} aria-label={t.report.evidence}>
        {segs.map((s, i) =>
          s.marks.length ? (
            <mark key={i} title={s.marks.map((c) => a.indicators.find((x) => x.code === c)?.title).join("; ")}>
              {s.text}
              <sup>{s.marks.map((c) => order.indexOf(c) + 1).join(",")}</sup>
            </mark>
          ) : (
            <span key={i}>{s.text}</span>
          ),
        )}
      </div>
    </section>
  );
}

function Signals({ a, t }: { a: Assessment; t: Dict }) {
  const rows = a.indicators.filter((i) => i.weight > 0 || i.code === "PROTECTIVE_ADVICE");
  if (!rows.length) return null;
  const order = [...new Set(a.indicators.filter((i) => i.span && i.source === "rule").map((i) => i.code))];
  // One row per signal; several matches of the same rule are shown as marks in the text.
  const seen = new Set<string>();
  const unique = rows.filter((r) => (seen.has(r.code) ? false : (seen.add(r.code), true)));
  return (
    <section className="report__section" aria-labelledby="sig-h">
      <h2 id="sig-h">{t.report.signals}</h2>
      <TableWrap label={t.report.signals}>
        <table className="data">
          <thead>
            <tr>
              <th scope="col"><span className="visually-hidden">#</span></th>
              <th scope="col">{t.report.finding}</th>
              <th scope="col">{t.report.severity}</th>
              <th scope="col" className="only-wide">{t.report.source}</th>
              <th scope="col" className="only-wide">{t.report.weight}</th>
            </tr>
          </thead>
          <tbody>
            {unique.map((i, n) => {
              const ref = order.indexOf(i.code);
              return (
                <tr key={`${i.code}-${n}`}>
                  <td className="idx">{ref >= 0 ? ref + 1 : ""}</td>
                  <td>
                    <div>{i.title}</div>
                    <div className="code">
                      {i.code}
                      {i.attack_techniques.length ? ` · ATT&CK ${i.attack_techniques.join(", ")}` : ""}
                      {i.source !== "rule" && i.evidence ? ` · ${i.evidence}` : ""}
                    </div>
                    {/* Phones have no room for the last two columns, so their values move here. */}
                    <div className="code only-narrow">{t.report.sources[i.source]} · {t.report.weight} {i.weight.toFixed(2)}</div>
                  </td>
                  <td><Severity level={i.severity} t={t} /></td>
                  <td className="code only-wide">{t.report.sources[i.source]}</td>
                  <td className="only-wide"><Bar value={i.weight} /></td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </TableWrap>
    </section>
  );
}

function Links({ a, t }: { a: Assessment; t: Dict }) {
  if (a.kind === "message" && a.urls.length === 0) return null;
  return (
    <section className="report__section" aria-labelledby="url-h">
      <h2 id="url-h">{t.report.links}</h2>
      {a.urls.length === 0 ? <p>{t.report.noLinks}</p> : (
        <TableWrap label={t.report.links}>
          <table className="data">
            <thead>
              <tr>
                <th scope="col">{t.report.host}</th>
                <th scope="col">{t.report.finding}</th>
                <th scope="col" className="r only-wide">{t.report.risk}</th>
              </tr>
            </thead>
            <tbody>
              {a.urls.map((u, n) => (
                <tr key={n}>
                  <td>
                    <div className="mono wrap">{u.host_unicode ?? u.input}</div>
                    {u.host && u.host_unicode && u.host !== u.host_unicode ? <div className="code">{u.host}</div> : null}
                    {u.official_brand ? <div className="code">{t.report.official} {u.official_brand}</div> : null}
                    {u.impersonated_brand ? <div className="code imitates">{t.report.imitates} {u.impersonated_brand}</div> : null}
                    <div className="code only-narrow">{t.report.risk} {u.score.toFixed(2)}</div>
                  </td>
                  <td>
                    {u.findings.filter((f) => f.weight > 0).map((f) => (
                      <div key={f.code}>
                        {isLevel(f.severity) ? <Severity level={f.severity} t={t} /> : null}{" "}
                        <span className="code">{f.code}</span>{" "}
                        <span className="detail">{f.detail}{f.evidence ? ` (${f.evidence})` : ""}</span>
                      </div>
                    ))}
                  </td>
                  <td className="r only-wide"><Bar value={u.score} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableWrap>
      )}
    </section>
  );
}

function Breakdown({ a, t }: { a: Assessment; t: Dict }) {
  const keys = (["text", "tactic_rules", "model_p_non_benign", "url", "obfuscation"] as const).filter((k) => k in a.components && (a.components[k] ?? -1) >= 0);
  return (
    <section className="report__section" aria-labelledby="bd-h">
      <h2 id="bd-h">{t.report.breakdown}</h2>
      <table className="data">
        <tbody>
          {keys.map((k) => (
            <tr key={k}>
              <th scope="row" className="rowhead">{t.components[k]}</th>
              <td className="half"><Bar value={a.components[k] ?? 0} label={t.components[k]} /></td>
            </tr>
          ))}
        </tbody>
      </table>
      <p className="formula">
        risk = 1 - (1 - text)(1 - links)(1 - hidden); text = {textFormula(a.model_weight)}
      </p>
    </section>
  );
}

function textFormula(w: number | null | undefined): string {
  if (w === null || w === undefined) return "tactics";
  if (w >= 1) return "model";
  if (w <= 0) return "tactics";
  return `${w.toFixed(1)}·model + ${(1 - w).toFixed(1)}·tactics`;
}

function Feedback({ a, t }: { a: Assessment; t: Dict }) {
  const [state, setState] = useState<"idle" | "sending" | "done" | "error">("idle");
  if (!a.scan_id) return null;
  async function send(verdict: string) {
    setState("sending");
    try {
      const res = await fetch(`/api/feedback/${a.scan_id}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ verdict, receipt: a.receipt }),
      });
      setState(res.ok || res.status === 409 ? "done" : "error");
    } catch {
      setState("error");
    }
  }
  const benign = a.risk_level === "low";
  return (
    <section className="report__section" aria-labelledby="fb-h">
      <h2 id="fb-h" className="label">{t.report.feedbackQ}</h2>
      {state === "done" ? <p role="status">{t.report.feedbackThanks}</p> : (
        <div className="feedback">
          <button className="btn btn--quiet" disabled={state === "sending"} onClick={() => send("correct")}>{t.report.feedbackRight}</button>
          {benign ? (
            <button className="btn btn--quiet" disabled={state === "sending"} onClick={() => send("false_negative")}>{t.report.feedbackFN}</button>
          ) : (
            <button className="btn btn--quiet" disabled={state === "sending"} onClick={() => send("false_positive")}>{t.report.feedbackFP}</button>
          )}
          {state === "error" ? <span role="alert">{t.report.feedbackError}</span> : null}
        </div>
      )}
    </section>
  );
}

export function Report({ a, t }: { a: Assessment; t: Dict }) {
  const lang = a.language;
  const dist = lang ? Object.entries(lang.distribution).sort((x, y) => y[1] - x[1]) : [];
  return (
    <div className="report__body">
      <section className="report__section verdict" aria-labelledby="verdict-h">
        <div className="report__head">
          <span className="label">{t.report.heading}</span>
          {a.kind === "message" ? (
            <span className="label">
              {t.report.modelVersion}: {a.model_version ?? t.report.rulesOnly}
            </span>
          ) : null}
        </div>
        <h2 id="verdict-h" className="verdict__line" aria-live="polite">
          <span className="verdict__level"><Severity level={a.risk_level} t={t} large /></span>
          <span className="verdict__category">{t.categories[a.category] ?? a.category}</span>
        </h2>
        <RiskScale score={a.risk_score} level={a.risk_level} thresholds={a.thresholds} t={t} />
        <dl className="facts">
          <div>
            <dt className="label">{t.report.score}</dt>
            <dd>{a.risk_score.toFixed(2)}<small>{t.report.scoreNote}</small></dd>
          </div>
          {a.model_confidence !== null ? (
            <div>
              <dt className="label">{t.report.confidence}</dt>
              <dd>{a.model_confidence > 0.99 ? ">99%" : pct(a.model_confidence)}<small>{t.report.confidenceNote}</small></dd>
            </div>
          ) : null}
          {lang ? (
            <div>
              <dt className="label">{t.report.language}</dt>
              <dd>
                {t.langs[lang.detected] ?? lang.detected}
                {dist.length ? (
                  <small>
                    <span className="lang-split" aria-hidden="true">
                      {dist.map(([k, v]) => <span key={k} style={{ flexGrow: v }} />)}
                    </span>
                    {dist.map(([k, v]) => `${k} ${pct(v)}`).join(" · ")}
                  </small>
                ) : null}
              </dd>
            </div>
          ) : null}
        </dl>
      </section>
      <section className="report__section report__section--todo" aria-labelledby="todo-h">
        <h2 id="todo-h">{t.report.whatToDo}</h2>
        <ol className="steps">{a.recommendations.map((r) => <li key={r.code}>{r.text}</li>)}</ol>
      </section>
      {a.kind === "message" ? <Evidence a={a} t={t} /> : null}
      {a.kind === "message" ? <Signals a={a} t={t} /> : null}
      <Links a={a} t={t} />
      {a.kind === "message" ? <Breakdown a={a} t={t} /> : null}
      <section className="report__section" aria-labelledby="lim-h">
        <h2 id="lim-h">{t.report.limits}</h2>
        <ul className="limits">{a.limitations.map((l) => <li key={l.code}>{l.text}</li>)}</ul>
      </section>
      <Feedback key={a.scan_id} a={a} t={t} />
    </div>
  );
}
