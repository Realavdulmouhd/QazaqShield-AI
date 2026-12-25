import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { ANY_ROLE } from "@/lib/access";
import { requireAccount } from "@/lib/auth";
import { DICTS, isLocale } from "@/lib/i18n";

export const metadata: Metadata = { title: "Account", robots: { index: false } };

export default async function AccountPage({ params }: { params: Promise<{ locale: string }> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  const t = DICTS[locale];
  const a = t.auth;
  const account = await requireAccount(locale, `/${locale}/account`, ANY_ROLE);
  if (account === "forbidden") return <p className="alert" role="alert">{a.forbidden}</p>;
  if (account === "unavailable") return <p className="alert" role="alert">{a.errUnavailable}</p>;
  const fmt = new Intl.DateTimeFormat(locale, { dateStyle: "medium", timeStyle: "short" });
  return (
    <div className="narrow">
      <header className="page-head">
        <h1>{a.accountTitle}</h1>
        <p>{a.accountIntro}</p>
      </header>
      <table className="data data--narrow">
        <tbody>
          <tr><th scope="row" className="rowhead">{a.email}</th><td className="mono wrap">{account.user.email}</td></tr>
          <tr><th scope="row" className="rowhead">{a.role}</th><td>{a.roles[account.user.role]}</td></tr>
          {account.expires_at ? (
            <tr><th scope="row" className="rowhead">{a.expires}</th><td className="num">{fmt.format(new Date(account.expires_at))}</td></tr>
          ) : null}
        </tbody>
      </table>
      {account.user.role === "member" ? null : (
        <p><a className="btn" href={`/${locale}/workspace`}>{a.openWorkspace}</a></p>
      )}
      <form method="post" action="/api/auth/signout" className="actions">
        <input type="hidden" name="locale" value={locale} />
        <button className="btn btn--quiet" type="submit">{a.signout}</button>
      </form>
    </div>
  );
}
