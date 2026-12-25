import Link from "next/link";
import { redirect } from "next/navigation";
import type { Dict, Locale } from "@/lib/i18n";
import { fill, type WsDict } from "@/lib/i18n-ws";
import type { Loaded } from "@/lib/ws-api";

export function Crumbs({ items, label }: { items: [string, string | null][]; label: string }) {
  return (
    <nav className="crumbs" aria-label={label}>
      <ol>
        {items.map(([text, href], i) => (
          <li key={`${i}-${text}`}>
            {href && i < items.length - 1 ? <Link href={href}>{text}</Link> : <span aria-current={i === items.length - 1 ? "page" : undefined}>{text}</span>}
          </li>
        ))}
      </ol>
    </nav>
  );
}

/** The one page-header pattern: breadcrumbs, title, a line of context, actions. */
export function PageHead({ title, intro, crumbs, actions, w, locale }: {
  title: string; intro?: string; crumbs?: [string, string | null][]; actions?: React.ReactNode; w: WsDict; locale: Locale;
}) {
  const trail: [string, string | null][] = [[w.title, `/${locale}/workspace`], ...(crumbs ?? [[title, null]])];
  return (
    <>
      <Crumbs items={trail} label={w.breadcrumb} />
      <header className="ws-head">
        <div>
          <h1>{title}</h1>
          {intro ? <p>{intro}</p> : null}
        </div>
        {actions ? <div className="actions">{actions}</div> : null}
      </header>
    </>
  );
}

/** What a page shows when its data did not load. Signed-out visitors go to sign-in. */
export function Failed({ reason, w, locale, path }: { reason: Exclude<Loaded<unknown>, { ok: true }>["reason"]; w: WsDict; locale: Locale; path: string }) {
  if (reason === "signin") redirect(`/${locale}/signin?${new URLSearchParams({ next: path, error: "expired" })}`);
  const text = reason === "forbidden" ? w.states.forbidden : reason === "notfound" ? w.states.notfound : w.states.unavailable;
  return (
    <div className="alert" role="alert">
      <p>{text}</p>
      {reason === "unavailable" ? <p><a href={path}>{w.states.retry}</a></p> : null}
    </div>
  );
}

export function Pager({ page, pageSize, total, href, w }: { page: number; pageSize: number; total: number; href: (page: number) => string; w: WsDict }) {
  const pages = Math.max(1, Math.ceil(total / pageSize));
  return (
    <nav className="pager" aria-label={fill(w.common.page, { page, pages })}>
      {page > 1 ? <Link href={href(page - 1)} rel="prev">{w.common.prev}</Link> : <span aria-disabled="true">{w.common.prev}</span>}
      <span>{fill(w.common.page, { page, pages })} · {fill(w.common.total, { total })}</span>
      {page < pages ? <Link href={href(page + 1)} rel="next">{w.common.next}</Link> : <span aria-disabled="true">{w.common.next}</span>}
    </nav>
  );
}

/** Rule codes may break after an underscore, never inside a word. */
export function Code({ value }: { value: string }) {
  const parts = value.split("_");
  return <span className="code">{parts.map((p, i) => <span key={i}>{p}{i < parts.length - 1 ? <>_<wbr /></> : null}</span>)}</span>;
}

export function DemoTag({ w }: { w: WsDict }) {
  return <span className="demo-tag">{w.demo.tag}</span>;
}

export function langName(t: Dict, code: string): string {
  return t.langs[code] ?? code;
}

export function dateTime(locale: Locale) {
  return new Intl.DateTimeFormat(locale, { dateStyle: "medium", timeStyle: "short", timeZone: "UTC" });
}

export function dateOnly(locale: Locale) {
  return new Intl.DateTimeFormat(locale, { dateStyle: "medium", timeZone: "UTC" });
}

export function pageNumber(v: string | undefined): number {
  const n = Number(v);
  return Number.isInteger(n) && n >= 1 && n <= 10_000 ? n : 1;
}
