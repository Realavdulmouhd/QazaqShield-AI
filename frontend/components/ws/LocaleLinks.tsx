"use client";

import { usePathname, useSearchParams } from "next/navigation";
import { LOCALES, type Locale } from "@/lib/i18n";

/** Language switch that keeps the current page and its filters. */
export function LocaleLinks({ locale, label }: { locale: Locale; label: string }) {
  const path = usePathname() ?? `/${locale}`;
  const query = useSearchParams()?.toString();
  const rest = path.split("/").slice(2).join("/");
  return (
    <nav className="locales" aria-label={label}>
      {LOCALES.map((l) => (
        <a key={l} href={`/${l}${rest ? `/${rest}` : ""}${query ? `?${query}` : ""}`} hrefLang={l} lang={l} aria-current={l === locale ? "true" : undefined}>
          {l.toUpperCase()}
        </a>
      ))}
    </nav>
  );
}
