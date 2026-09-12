import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { History } from "@/components/History";
import { DICTS, isLocale } from "@/lib/i18n";

export const metadata: Metadata = { title: "History" };

export default async function HistoryPage({ params }: { params: Promise<{ locale: string }> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  const t = DICTS[locale];
  return (
    <>
      <header className="page-head">
        <h1>{t.history.title}</h1>
        <p>{t.history.note}</p>
      </header>
      <History t={t} locale={locale} />
    </>
  );
}
