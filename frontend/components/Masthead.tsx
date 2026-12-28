"use client";

import { LogIn, UserRound } from "lucide-react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { LOCALES, type Dict, type Locale } from "@/lib/i18n";
import type { Area, Theme } from "@/lib/prefs";
import { LogoMark } from "./Logo";
import { ThemeSwitch } from "./ThemeSwitch";

export function Masthead({ locale, t, area, theme, signedIn }: { locale: Locale; t: Dict; area: Area; theme: Theme; signedIn: boolean }) {
  const path = usePathname() ?? `/${locale}`;
  const rest = path.split("/").slice(2).join("/");
  const items: [string, string][] = [
    ["", t.nav.scan],
    ["learn", t.nav.learn],
    ["method", t.nav.method],
    ["model", t.nav.model],
    ["privacy", t.nav.privacy],
  ];
  const account: [string, string, typeof LogIn] = signedIn ? ["account", t.nav.account, UserRound] : ["signin", t.nav.signin, LogIn];
  const AccountIcon = account[2];
  return (
    <header className="masthead">
      <div className="masthead__inner">
        <Link href={`/${locale}`} className="brand" aria-label="QazaqShield AI">
          <LogoMark className="brand__mark" />
          <span className="brand__word">
            QazaqShield <span>AI</span>
          </span>
        </Link>
        <nav className="nav" aria-label={t.ui.mainNav}>
          {items.map(([seg, label]) => (
            <Link key={seg} href={`/${locale}${seg ? `/${seg}` : ""}`} aria-current={rest === seg ? "page" : undefined}>
              {label}
            </Link>
          ))}
        </nav>
        <div className="tools">
          <ThemeSwitch area={area} initial={theme} labels={t.ui} />
          <nav className="locales" aria-label={t.ui.language}>
            {LOCALES.map((l) => (
              <a key={l} href={`/${l}${rest ? `/${rest}` : ""}`} hrefLang={l} lang={l} aria-current={l === locale ? "true" : undefined}>
                {l.toUpperCase()}
              </a>
            ))}
          </nav>
          <Link className="account-link" href={`/${locale}/${account[0]}`} aria-current={rest === account[0] ? "page" : undefined}>
            <AccountIcon aria-hidden="true" focusable="false" size={14} strokeWidth={2.25} />
            <span className="label-text">{account[1]}</span>
          </Link>
        </div>
      </div>
    </header>
  );
}
