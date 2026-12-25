import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { KeysPanel } from "@/components/ws/KeysPanel";
import { UsersPanel } from "@/components/ws/UsersPanel";
import { Failed, PageHead, dateTime } from "@/components/ws/parts";
import type { Account } from "@/lib/access";
import { DICTS, isLocale } from "@/lib/i18n";
import { WS } from "@/lib/i18n-ws";
import { wsGet } from "@/lib/ws-api";
import type { ApiKeyRow, UserRow } from "@/lib/ws-types";

export const metadata: Metadata = { title: "Settings", robots: { index: false } };

export default async function SettingsPage({ params }: { params: Promise<{ locale: string }> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  const t = DICTS[locale];
  const w = WS[locale];
  const me = await wsGet<Account>("/v1/auth/me");
  const self = me.ok ? me.data.user : null;
  const admin = self?.role === "admin";
  const [keys, retention, users] = await Promise.all([
    wsGet<ApiKeyRow[]>("/v1/me/keys"),
    wsGet<{ scan_days: number; content_days: number; audit_days: number }>("/v1/settings/retention"),
    admin ? wsGet<UserRow[]>("/v1/admin/users") : Promise.resolve(null),
  ]);
  const path = `/${locale}/workspace/settings`;
  const fmt = dateTime(locale);
  return (
    <>
      <PageHead title={w.settings.title} intro={w.settings.intro} w={w} locale={locale} crumbs={[[w.nav.admin, null], [w.settings.title, null]]} />
      {keys.ok ? <KeysPanel w={w} keys={keys.data.map((k) => ({ ...k, createdText: fmt.format(new Date(k.created_at)), lastUsedText: k.last_used_at ? fmt.format(new Date(k.last_used_at)) : null }))} /> : <Failed reason={keys.reason} w={w} locale={locale} path={path} />}
      {users ? (users.ok ? <UsersPanel users={users.data} me={self?.id ?? ""} t={t} w={w} /> : <Failed reason={users.reason} w={w} locale={locale} path={path} />) : null}
      <section className="panel" aria-labelledby="r-h">
        <h2 id="r-h">{w.settings.retention}</h2>
        <p className="detail">{w.settings.retentionIntro}</p>
        {retention.ok ? (
          <dl className="kv">
            <dt>{w.health.scanDays}</dt><dd className="num">{retention.data.scan_days}</dd>
            <dt>{w.health.contentDays}</dt><dd className="num">{retention.data.content_days}</dd>
            <dt>{w.health.auditDays}</dt><dd className="num">{retention.data.audit_days}</dd>
          </dl>
        ) : <Failed reason={retention.reason} w={w} locale={locale} path={path} />}
      </section>
    </>
  );
}
