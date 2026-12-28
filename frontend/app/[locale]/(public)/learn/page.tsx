import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { DICTS, isLocale } from "@/lib/i18n";
import { tactics } from "@/lib/learn";

export const metadata: Metadata = { title: "Learn" };

const L = {
  en: { how: "How it works", tell: "How to tell", ex: "Example (invented)" },
  ru: { how: "Как это работает", tell: "Как распознать", ex: "Пример (вымышленный)" },
  kk: { how: "Қалай жұмыс істейді", tell: "Қалай тануға болады", ex: "Мысал (ойдан алынған)" },
};

export default async function LearnPage({ params }: { params: Promise<{ locale: string }> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  const t = DICTS[locale];
  const l = L[locale];
  return (
    <>
      <header className="page-head">
        <h1>{t.learn.title}</h1>
        <p>{t.tagline}</p>
      </header>
      <div className="tactics">
        {tactics(locale).map((x) => (
          <article className="tactic" key={x.code} id={x.code.toLowerCase()}>
            <div>
              <p className="label">{x.code}</p>
              <h2>{x.title}</h2>
            </div>
            <dl>
              <div><dt className="label">{l.how}</dt><dd>{x.how}</dd></div>
              <div><dt className="label">{l.tell}</dt><dd>{x.tell}</dd></div>
              <div><dt className="label">{l.ex}</dt><dd><blockquote>{x.example}</blockquote></dd></div>
            </dl>
          </article>
        ))}
      </div>
    </>
  );
}
