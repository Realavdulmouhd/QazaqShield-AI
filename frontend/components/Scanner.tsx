"use client";

import Link from "next/link";
import { useRef, useState } from "react";
import type { Dict, Locale } from "@/lib/i18n";
import { addHistory } from "@/lib/history";
import { groupDigits } from "@/lib/highlight";
import type { Assessment } from "@/lib/types";
import { Report } from "./Report";

const MAX = 20_000;

const EXAMPLES: Record<Locale, { label: string; kind: "message" | "url"; value: string }[]> = {
  kk: [
    { label: "SMS код", kind: "message", value: "Құрметті клиент! Kaspi қауіпсіздік қызметі. Аккаунтыңызға бөгде кіру байқалды. Операцияны тоқтату үшін SMS кодты операторға айтыңыз." },
    { label: "Грант", kind: "message", value: "Құттықтаймыз! Сіз шетелде оқуға толық грант иегері болдыңыз. Тіркеу жарнасын жұмаға дейін төлеңіз: grant-abroad.top/pay" },
    { label: "Сілтеме", kind: "url", value: "http://k\u0430spi.kz/bonus/login" },
  ],
  ru: [
    { label: "Безопасный счёт", kind: "message", value: "Вас беспокоит служба безопасности банка. На ваше имя оформляют кредит. Срочно переведите средства на безопасный счёт и никому не говорите о звонке." },
    { label: "Работа", kind: "message", value: "Удалённая работа 2 часа в день, без опыта! Оплата за лайки до 40 000 тг в неделю. Для старта внесите депозит 5 000 тг." },
    { label: "Ссылка", kind: "url", value: "https://halykbank.kz.secure-login.icu/auth" },
  ],
  en: [
    { label: "OTP request", kind: "message", value: "Kaspi alert: unusual sign-in detected. To cancel it, tell the operator the verification code we sent by SMS." },
    { label: "Legit OTP", kind: "message", value: "Your verification code is 4821. Do not share this code with anyone, including bank staff." },
    { label: "Link", kind: "url", value: "https://xn--80ak6aa92e.com/id/verify" },
  ],
};

type State = { status: "idle" } | { status: "loading" } | { status: "done"; a: Assessment } | { status: "error"; msg: string };

export function Scanner({ locale, t }: { locale: Locale; t: Dict }) {
  const [kind, setKind] = useState<"message" | "url">("message");
  const [text, setText] = useState("");
  const [url, setUrl] = useState("");
  const [state, setState] = useState<State>({ status: "idle" });
  const [last, setLast] = useState<Assessment | null>(null);
  // Off on every page load: keeping text is a choice made for one message at a time.
  const [keep, setKeep] = useState(false);
  const reportRef = useRef<HTMLDivElement>(null);
  const value = kind === "message" ? text : url;
  const over = kind === "message" && text.length > MAX;

  async function submit(e?: React.FormEvent) {
    e?.preventDefault();
    if (!value.trim() || over || state.status === "loading") return;
    setState({ status: "loading" });
    try {
      const res = await fetch(`/api/scan/${kind}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(kind === "message" ? { text: value, locale, keep_for_review: keep } : { url: value.trim(), locale }),
      });
      if (!res.ok) {
        const msg =
          res.status === 429 ? t.errors.rate
          : res.status === 413 ? t.errors.tooLong
          : res.status === 422 ? t.errors.invalid
          : res.status === 401 ? t.auth.expired
          : res.status === 503 && keep ? t.errors.keepUnavailable
          : res.status >= 502 ? t.errors.unavailable
          : t.errors.generic;
        setState({ status: "error", msg });
        return;
      }
      const a = (await res.json()) as Assessment;
      setLast(a);
      setState({ status: "done", a });
      setKeep(false);
      if (a.scan_id) {
        addHistory({ id: a.scan_id, kind: a.kind, risk_level: a.risk_level, category: a.category, language: a.language?.detected ?? "n/a", created_at: a.created_at });
      }
      if (window.matchMedia("(max-width: 900px)").matches) reportRef.current?.scrollIntoView({ block: "start" });
    } catch {
      setState({ status: "error", msg: t.errors.unavailable });
    }
  }

  const tabs: ["message" | "url", string][] = [["message", t.scan.tabMessage], ["url", t.scan.tabUrl]];
  const shown = state.status === "done" ? state.a : last;

  return (
    <div className="workbench">
      <form className="intake" onSubmit={submit} aria-labelledby="scan-h">
        <h1 id="scan-h" className="visually-hidden">{t.scan.title}</h1>
        <div className="tabs" role="tablist" aria-label={t.scan.title}>
          {tabs.map(([k, label]) => (
            <button key={k} type="button" role="tab" id={`tab-${k}`} aria-controls="panel" aria-selected={kind === k}
              tabIndex={kind === k ? 0 : -1}
              onClick={() => setKind(k)}
              onKeyDown={(e) => {
                if (e.key === "ArrowRight" || e.key === "ArrowLeft") {
                  const next = kind === "message" ? "url" : "message";
                  setKind(next);
                  document.getElementById(`tab-${next}`)?.focus();
                }
              }}>
              {label}
            </button>
          ))}
        </div>
        <div id="panel" role="tabpanel" aria-labelledby={`tab-${kind}`} className="field">
          {kind === "message" ? (
            <>
              <label htmlFor="msg">{t.scan.messageLabel}</label>
              <p className="hint" id="msg-hint">{t.scan.messageHint}</p>
              <textarea id="msg" className="input" value={text} onChange={(e) => setText(e.target.value)}
                aria-describedby="msg-hint msg-count" aria-invalid={over} spellCheck={false}
                onKeyDown={(e) => { if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) void submit(); }} />
              <span id="msg-count" className="counter" data-over={over}>{groupDigits(text.length)} / {groupDigits(MAX)} {t.scan.chars}</span>
              <div className="check">
                <input id="keep" type="checkbox" checked={keep} onChange={(e) => setKeep(e.target.checked)} aria-describedby="keep-hint" />
                <label htmlFor="keep">{t.scan.keep}</label>
                <p className="hint" id="keep-hint">{t.scan.keepHint}</p>
              </div>
            </>
          ) : (
            <>
              <label htmlFor="url">{t.scan.urlLabel}</label>
              <p className="hint" id="url-hint">{t.scan.urlHint}</p>
              <input id="url" className="input" value={url} onChange={(e) => setUrl(e.target.value)} aria-describedby="url-hint"
                inputMode="url" autoComplete="off" autoCapitalize="off" spellCheck={false} maxLength={2048} placeholder="https://" />
            </>
          )}
        </div>
        <div className="actions">
          <button className="btn" type="submit" aria-busy={state.status === "loading"} disabled={state.status === "loading" || !value.trim() || over}>
            {state.status === "loading" ? t.scan.checking : t.scan.submit}
          </button>
          {value ? <button className="btn btn--quiet" type="button" onClick={() => (kind === "message" ? setText("") : setUrl(""))}>{t.scan.clear}</button> : null}
        </div>
        <div className="examples">
          <span>{t.scan.example}:</span>
          {EXAMPLES[locale].map((ex) => (
            <button key={ex.label} type="button" onClick={() => { setKind(ex.kind); if (ex.kind === "message") setText(ex.value); else setUrl(ex.value); }}>
              {ex.label}
            </button>
          ))}
        </div>
        {state.status === "error" ? <p className="alert" role="alert">{state.msg}</p> : null}
        <p className="aside"><Link href={`/${locale}/history`}>{t.ui.recent}</Link></p>
      </form>

      <div ref={reportRef} className="report" data-risk={shown?.risk_level} aria-busy={state.status === "loading"} aria-label={t.report.heading}>
        {state.status === "loading" ? <div className="progress" role="progressbar" aria-label={t.scan.checking} /> : null}
        {shown ? <Report key={shown.scan_id ?? shown.created_at} a={shown} t={t} /> : <Idle t={t} locale={locale} />}
      </div>
    </div>
  );
}

function Idle({ t, locale }: { t: Dict; locale: Locale }) {
  const items: Record<Locale, [string, string][]> = {
    en: [
      ["Tactic phrases", "Requests for codes, card data, \"safe accounts\", fees, secrecy, in Kazakh, Russian and English."],
      ["Links", "Look-alike domains, Cyrillic letters in Latin names, shorteners, executables. Links are never opened."],
      ["Hidden characters", "Invisible and direction-changing characters used to slip past filters."],
      ["Text model", "A calibrated classifier that weighs the wording as a whole."],
    ],
    ru: [
      ["Фразы-уловки", "Просьбы назвать код, данные карты, \"безопасный счёт\", комиссии, секретность. На казахском, русском и английском."],
      ["Ссылки", "Похожие домены, кириллица в латинских именах, сокращатели, исполняемые файлы. Ссылки не открываются."],
      ["Скрытые символы", "Невидимые символы и символы смены направления, которыми обходят фильтры."],
      ["Текстовая модель", "Откалиброванный классификатор, который оценивает формулировки целиком."],
    ],
    kk: [
      ["Айла тіркестері", "Код, карта деректерін, \"қауіпсіз шотты\", комиссияны сұрау, құпия сақтау. Қазақ, орыс және ағылшын тілдерінде."],
      ["Сілтемелер", "Ұқсас домендер, латын атаудағы кирилл әріптері, қысқартқыштар, орындалатын файлдар. Сілтемелер ашылмайды."],
      ["Жасырын таңбалар", "Сүзгіден өту үшін қолданылатын көрінбейтін және бағыт өзгертетін таңбалар."],
      ["Мәтіндік модель", "Тұжырымдарды тұтас бағалайтын калибрленген классификатор."],
    ],
  };
  return (
    <div className="idle">
      <h2>{t.tagline}</h2>
      <dl>
        {items[locale].map(([dt, dd]) => (
          <div key={dt}>
            <dt>{dt}</dt>
            <dd>{dd}</dd>
          </div>
        ))}
      </dl>
    </div>
  );
}
