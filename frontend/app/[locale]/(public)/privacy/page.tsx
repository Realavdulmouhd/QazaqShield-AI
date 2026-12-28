import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { DICTS, isLocale } from "@/lib/i18n";

export const metadata: Metadata = { title: "Privacy" };

export default async function PrivacyPage({ params }: { params: Promise<{ locale: string }> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  const p = DICTS[locale].privacy;
  return (
    <>
      <header className="page-head">
        <h1>{p.title}</h1>
        <p>{p.intro}</p>
      </header>
      <div className="doc">
        <dl className="ledger">
          {p.sections.map(([h, items]) => (
            <div key={h}>
              <dt>{h}</dt>
              <dd>
                <ul>{items.map((i) => <li key={i}>{i}</li>)}</ul>
              </dd>
            </div>
          ))}
        </dl>
        <p className="note">{p.contact}</p>
      </div>
    </>
  );
}
