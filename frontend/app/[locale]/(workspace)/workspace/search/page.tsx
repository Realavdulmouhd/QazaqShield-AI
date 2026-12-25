import type { Metadata } from "next";
import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { Failed, PageHead } from "@/components/ws/parts";
import { isLocale } from "@/lib/i18n";
import { WS } from "@/lib/i18n-ws";
import { firstParams, wsGet } from "@/lib/ws-api";
import type { SearchHit } from "@/lib/ws-types";

export const metadata: Metadata = { title: "Search", robots: { index: false } };

export default async function SearchPage({ params, searchParams }: { params: Promise<{ locale: string }>; searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  const w = WS[locale];
  const q = (firstParams(await searchParams).q ?? "").trim().slice(0, 253);
  const base = `/${locale}/workspace`;
  const href = (h: SearchHit) => (h.kind === "scan" ? `${base}/scans/${h.id}` : h.kind === "case" ? `${base}/cases/${h.id}` : `${base}/indicators?domain=${encodeURIComponent(h.id)}`);
  const res = q ? await wsGet<SearchHit[]>("/v1/workspace/search", { q }) : null;
  // One exact hit, such as a pasted id, goes straight to its page.
  if (res?.ok && res.data.length === 1 && res.data[0]!.kind !== "domain") redirect(href(res.data[0]!));
  return (
    <>
      <PageHead title={w.search.title} intro={q ? `"${q}"` : w.search.label} w={w} locale={locale} />
      {res && !res.ok ? <Failed reason={res.reason} w={w} locale={locale} path={`${base}/search`} /> : null}
      {res?.ok && res.data.length === 0 ? <p className="empty">{w.search.none}</p> : null}
      {res?.ok && res.data.length ? (
        <ul className="limits">
          {res.data.map((h) => <li key={`${h.kind}-${h.id}`}>{w.search.kinds[h.kind]}: <Link className="mono" href={href(h)}>{h.label}</Link></li>)}
        </ul>
      ) : null}
    </>
  );
}
