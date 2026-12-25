import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { apiFetch } from "@/lib/api";
import { ModelReport } from "@/components/ModelReport";
import { DICTS, isLocale } from "@/lib/i18n";
import type { ModelInfo } from "@/lib/types";

export const metadata: Metadata = { title: "Model" };
export const dynamic = "force-dynamic";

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
        <ModelReport m={m} t={t} />
      )}
    </>
  );
}
