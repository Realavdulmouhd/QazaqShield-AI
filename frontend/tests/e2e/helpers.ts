import AxeBuilder from "@axe-core/playwright";
import { expect, type BrowserContext, type Page } from "@playwright/test";

export const BASE = process.env.QS_WEB_URL ?? "http://localhost:3000";
export const ANALYST_KEY = process.env.QS_E2E_ANALYST_KEY ?? "";
export const MEMBER_KEY = process.env.QS_E2E_MEMBER_KEY ?? "";
export const ADMIN_KEY = process.env.QS_E2E_ADMIN_KEY ?? "";

export function collectErrors(page: Page): string[] {
  const errors: string[] = [];
  page.on("console", (m) => m.type() === "error" && errors.push(m.text()));
  page.on("pageerror", (e) => errors.push(String(e)));
  return errors;
}

/** Every request the page makes must go to the app's own origin. */
export function collectOutsideHosts(page: Page): string[] {
  const own = new URL(BASE).host;
  const outside: string[] = [];
  page.on("request", (r) => {
    const u = new URL(r.url());
    if ((u.protocol === "http:" || u.protocol === "https:") && u.host !== own) outside.push(u.host);
  });
  return outside;
}

export async function axe(page: Page): Promise<string[]> {
  const r = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze();
  return r.violations.filter((v) => v.impact === "serious" || v.impact === "critical").map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(" ")).join(", ")}`);
}

export async function setTheme(ctx: BrowserContext, theme: "light" | "dark") {
  await ctx.addCookies(
    ["qs_theme", "qs_theme_account"].map((name) => ({ name, value: theme, url: BASE })),
  );
}

export async function signIn(page: Page, key: string, locale = "en") {
  await page.goto(`/${locale}/signin`);
  await page.locator("#api_key").fill(key);
  await page.locator("form.form button[type=submit]").click();
  await expect(page).toHaveURL(new RegExp(`/${locale}/account$`));
}
