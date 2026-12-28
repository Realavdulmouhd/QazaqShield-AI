import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { DICTS, isLocale } from "@/lib/i18n";

export const metadata: Metadata = { title: "Sign in", robots: { index: false } };

export default async function SignInPage({
  params,
  searchParams,
}: {
  params: Promise<{ locale: string }>;
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  const a = DICTS[locale].auth;
  const q = await searchParams;
  const one = (v: string | string[] | undefined) => (Array.isArray(v) ? v[0] : v);
  const error = one(q.error);
  const message =
    error === "invalid" ? a.errInvalid : error === "rate" ? a.errRate : error === "unavailable" ? a.errUnavailable : error === "expired" ? a.expired : null;
  const next = one(q.next);
  return (
    <div className="narrow">
      <header className="page-head">
        <h1>{a.signinTitle}</h1>
        <p>{a.signinIntro}</p>
      </header>
      {one(q.signedout) ? <p className="status" role="status">{a.signedOut}</p> : null}
      {message ? <p className="alert" role="alert">{message}</p> : null}
      <form className="form" method="post" action="/api/auth/signin">
        <input type="hidden" name="locale" value={locale} />
        {next ? <input type="hidden" name="next" value={next} /> : null}
        <div className="field">
          <label htmlFor="api_key">{a.keyLabel}</label>
          <p className="hint" id="key-hint">{a.keyHint}</p>
          <input id="api_key" name="api_key" className="input mono" type="password" required maxLength={80}
            autoComplete="off" spellCheck={false} aria-describedby="key-hint" aria-invalid={error === "invalid" || undefined} />
        </div>
        <div className="actions">
          <button className="btn" type="submit">{a.submit}</button>
        </div>
      </form>
    </div>
  );
}
