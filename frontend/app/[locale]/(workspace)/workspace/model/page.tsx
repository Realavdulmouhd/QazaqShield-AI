import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { ModelReport } from "@/components/ModelReport";
import { PageHead } from "@/components/ws/parts";
import { apiFetch } from "@/lib/api";
import { DICTS, isLocale } from "@/lib/i18n";
import { WS } from "@/lib/i18n-ws";
import type { ModelInfo } from "@/lib/types";

export const metadata: Metadata = { title: "Model performance", robots: { index: false } };

export default async function PerformancePage({ params }: { params: Promise<{ locale: string }> }) {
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
  return (
    <>
      <PageHead title={w.perf.title} intro={w.perf.intro} w={w} locale={locale} crumbs={[[w.nav.model, null], [w.nav.performance, null]]} />
      {m ? <ModelReport m={m} t={t} /> : <p className="empty">{t.model.unavailable}</p>}
    </>
  );
}
