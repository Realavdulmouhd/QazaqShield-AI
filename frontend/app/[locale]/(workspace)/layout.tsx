import { LogOut, UserRound } from "lucide-react";
import Link from "next/link";
import { cookies } from "next/headers";
import { notFound } from "next/navigation";
import { Suspense } from "react";
import { localeParams, shellMetadata, shellViewport } from "@/components/Shell";
import { Lockup } from "@/components/Logo";
import { ThemeSwitch } from "@/components/ThemeSwitch";
import { LocaleLinks } from "@/components/ws/LocaleLinks";
import { UserMenu } from "@/components/ws/UserMenu";
import { WsFrame } from "@/components/ws/WsFrame";
import "@/styles/workspace.css";
import { ANALYST_ROLES, type Account } from "@/lib/access";
import { requireAccount } from "@/lib/auth";
import { DICTS, isLocale, type Dict, type Locale } from "@/lib/i18n";
import { WS, type WsDict } from "@/lib/i18n-ws";
import { SIDEBAR_COOKIE, THEME_COOKIE, themeFrom, type Theme } from "@/lib/prefs";
import { wsGet } from "@/lib/ws-api";
import type { WorkspaceStatus } from "@/lib/ws-types";

// Every page reads the sign-in cookie and needs a fresh CSP nonce.
export const dynamic = "force-dynamic";
export const generateStaticParams = localeParams;
export const generateMetadata = shellMetadata;
export const viewport = shellViewport;

function Top({ locale, t, w, theme, account }: { locale: Locale; t: Dict; w: WsDict; theme: Theme; account: Account }) {
  return (
    <>
      <form className="ws-search" role="search" action={`/${locale}/workspace/search`} method="get">
        <label htmlFor="ws-q" className="visually-hidden">{w.search.label}</label>
        <input id="ws-q" name="q" className="input" placeholder={w.search.placeholder} maxLength={253} autoComplete="off" spellCheck={false} required />
        <button className="btn btn--quiet" type="submit">{w.search.submit}</button>
      </form>
      <div className="tools">
        <ThemeSwitch area="account" initial={theme} labels={t.ui} />
        <Suspense fallback={null}>
          <LocaleLinks locale={locale} label={t.ui.language} />
        </Suspense>
        <UserMenu>
          <summary>
            <UserRound aria-hidden="true" focusable="false" size={14} strokeWidth={2.25} />
            <span className="label-text">{t.auth.roles[account.user.role]}</span>
            <span className="visually-hidden">, {w.user.menu}</span>
          </summary>
          <div className="ws-user__panel">
            <p className="label">{w.user.signedInAs}</p>
            <p className="mono wrap">{account.user.email}</p>
            <Link href={`/${locale}/account`}>{w.user.account}</Link>
            <Link href={`/${locale}/workspace/settings`}>{w.user.settings}</Link>
            <Link href={`/${locale}`}>{w.user.publicSite}</Link>
            <form method="post" action="/api/auth/signout">
              <input type="hidden" name="locale" value={locale} />
              <button className="btn btn--quiet btn--small" type="submit">
                <LogOut aria-hidden="true" focusable="false" size={14} /> {w.user.signout}
              </button>
            </form>
          </div>
        </UserMenu>
      </div>
    </>
  );
}

export default async function WorkspaceLayout({ children, params }: { children: React.ReactNode; params: Promise<{ locale: string }> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  const t = DICTS[locale];
  const w = WS[locale];
  const jar = await cookies();
  const theme = themeFrom(jar.get(THEME_COOKIE.account)?.value, "account");
  const account = await requireAccount(locale, `/${locale}/workspace`, ANALYST_ROLES);
  if (account === "forbidden" || account === "unavailable") {
    return (
      <html lang={locale} data-theme={theme} data-area="account">
        <body>
          <header className="ws-top"><Link href={`/${locale}`}><Lockup /></Link></header>
          <main id="main" className="ws-content">
            <p className="alert" role="alert">{account === "forbidden" ? w.states.forbidden : w.states.unavailable}</p>
          </main>
        </body>
      </html>
    );
  }
  const status = await wsGet<WorkspaceStatus>("/v1/workspace/status");
  const demo = status.ok && status.data.demo_scans + status.data.demo_cases > 0;
  return (
    <html lang={locale} data-theme={theme} data-area="account">
      <body>
        <a className="skip-link" href="#main">{t.ui.skip}</a>
        <WsFrame locale={locale} t={w} role={account.user.role} collapsed={jar.get(SIDEBAR_COOKIE)?.value === "1"} top={<Top locale={locale} t={t} w={w} theme={theme} account={account} />}>
          <main id="main" className="ws-content">
            {demo ? <p className="demo-banner" role="note">{w.demo.banner}</p> : null}
            {children}
          </main>
        </WsFrame>
      </body>
    </html>
  );
}
