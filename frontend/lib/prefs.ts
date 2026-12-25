import { isLocale, type Locale } from "./i18n";

export type Theme = "light" | "dark";
export type Area = "public" | "account";

/** Each area keeps its own theme choice: the public pages default to light, the
 * signed-in pages to dark. */
export const THEME_COOKIE: Record<Area, string> = { public: "qs_theme", account: "qs_theme_account" };
export const DEFAULT_THEME: Record<Area, Theme> = { public: "light", account: "dark" };
export const LOCALE_COOKIE = "qs_locale";
/** "1" when the workspace sidebar is collapsed to icons. */
export const SIDEBAR_COOKIE = "qs_ws_side";
export const DEFAULT_LOCALE: Locale = "kk";
export const PREF_MAX_AGE = 60 * 60 * 24 * 365;

export function themeFrom(value: string | undefined, area: Area): Theme {
  return value === "light" || value === "dark" ? value : DEFAULT_THEME[area];
}

export function localeFrom(value: string | undefined): Locale {
  return value && isLocale(value) ? value : DEFAULT_LOCALE;
}
