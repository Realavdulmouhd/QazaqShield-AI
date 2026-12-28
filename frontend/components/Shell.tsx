import type { Metadata, Viewport } from "next";
import { cookies } from "next/headers";
import { notFound } from "next/navigation";
import "@fontsource/ibm-plex-sans/400.css";
import "@fontsource/ibm-plex-sans/500.css";
import "@fontsource/ibm-plex-sans/600.css";
import "@fontsource/ibm-plex-mono/400.css";
import "@fontsource/ibm-plex-mono/500.css";
import "@fontsource/ibm-plex-mono/600.css";
import "@/styles/app.css";
import { LOGIN_COOKIE } from "@/lib/auth";
import { DICTS, LOCALES, isLocale } from "@/lib/i18n";
import { THEME_COOKIE, themeFrom, type Area } from "@/lib/prefs";
import { Masthead } from "./Masthead";

export function localeParams() {
  return LOCALES.map((locale) => ({ locale }));
}

export async function shellMetadata({ params }: { params: Promise<{ locale: string }> }): Promise<Metadata> {
  const { locale } = await params;
  const t = DICTS[isLocale(locale) ? locale : "kk"];
  return {
    title: { default: "QazaqShield", template: "%s | QazaqShield" },
    description: t.tagline,
    icons: {
      icon: [{ url: "/brand/favicon.svg", type: "image/svg+xml" }, { url: "/brand/favicon.ico", sizes: "16x16 32x32 48x48" }],
      apple: "/brand/app-icon-180.png",
    },
    manifest: "/site.webmanifest",
    openGraph: { title: "QazaqShield", description: t.tagline, images: [{ url: "/brand/og.png", width: 1200, height: 630 }] },
    alternates: { languages: Object.fromEntries(LOCALES.map((l) => [l, `/${l}`])) },
  };
}

export const shellViewport: Viewport = { width: "device-width", initialScale: 1 };

/** The document frame. The public pages and the signed-in pages each have their own
 * root layout, so moving between them reloads the page with that area's theme. */
export async function Shell({ area, params, children }: { area: Area; params: Promise<{ locale: string }>; children: React.ReactNode }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  const t = DICTS[locale];
  const jar = await cookies();
  const theme = themeFrom(jar.get(THEME_COOKIE[area])?.value, area);
  return (
    <html lang={locale} data-theme={theme} data-area={area}>
      <body>
        <a className="skip-link" href="#main">{t.ui.skip}</a>
        <Masthead locale={locale} t={t} area={area} theme={theme} signedIn={jar.has(LOGIN_COOKIE)} />
        <main id="main" className="page">
          {children}
        </main>
        <footer className="footer">
          <div className="footer__inner">
            <p>{t.disclaimer}</p>
            <p>{t.footer.privacy}</p>
          </div>
        </footer>
      </body>
    </html>
  );
}
