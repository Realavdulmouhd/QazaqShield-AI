import { Scanner } from "@/components/Scanner";
import { DICTS, isLocale } from "@/lib/i18n";
import { notFound } from "next/navigation";

export default async function ScanPage({ params }: { params: Promise<{ locale: string }> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  return <Scanner locale={locale} t={DICTS[locale]} />;
}
