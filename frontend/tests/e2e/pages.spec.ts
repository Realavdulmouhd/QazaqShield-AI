import { expect, test } from "@playwright/test";
import { ANALYST_KEY, axe, collectErrors, collectOutsideHosts, setTheme, signIn } from "./helpers";

const PUBLIC = ["", "/learn", "/method", "/model", "/privacy", "/history", "/signin"];
const LOCALES = ["kk", "ru", "en"] as const;
const THEMES = ["light", "dark"] as const;
const WIDTHS = [1280, 390];

for (const signedIn of [false, true]) {
  test.describe(signedIn ? "signed in" : "signed out", () => {
    test.skip(signedIn && !ANALYST_KEY, "QS_E2E_ANALYST_KEY is not set");
    const pages = signedIn ? [...PUBLIC, "/account"] : PUBLIC;
    for (const locale of LOCALES) {
      for (const theme of THEMES) {
        for (const width of WIDTHS) {
          test(`${locale} ${theme} ${width}px`, async ({ browser }) => {
            test.setTimeout(120_000);
            const ctx = await browser.newContext({ viewport: { width, height: 900 } });
            await setTheme(ctx, theme);
            const page = await ctx.newPage();
            if (signedIn) await signIn(page, ANALYST_KEY, locale);
            const errors = collectErrors(page);
            const outside = collectOutsideHosts(page);
            for (const p of pages) {
              await page.goto(`/${locale}${p}`, { waitUntil: "networkidle" });
              await expect(page.locator("html")).toHaveAttribute("lang", locale);
              await expect(page.locator("html")).toHaveAttribute("data-theme", theme);
              await expect(page.locator("h1").first()).toBeAttached();
              expect(await axe(page), `${locale}${p}`).toEqual([]);
              const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
              expect(overflow, `horizontal overflow on ${locale}${p}`).toBeLessThanOrEqual(0);
            }
            expect(errors).toEqual([]);
            expect(outside).toEqual([]);
            await ctx.close();
          });
        }
      }
    }
  });
}

test("every Kazakh letter renders in both Plex faces", async ({ page }) => {
  await page.goto("/kk", { waitUntil: "networkidle" });
  const letters = "ӘҒҚҢӨҰҮҺІәғқңөұүһі";
  const result = await page.evaluate(async (text) => {
    const faces = ['400 16px "IBM Plex Sans"', '600 16px "IBM Plex Sans"', '400 16px "IBM Plex Mono"'];
    const out: Record<string, boolean> = {};
    for (const f of faces) {
      const loaded = await document.fonts.load(f, text);
      // A face whose unicode-range covers the letters must be among those loaded,
      // otherwise the browser would fall back to a system font.
      out[f] = loaded.length > 0 && document.fonts.check(f, text);
    }
    return out;
  }, letters);
  expect(Object.values(result).every(Boolean), JSON.stringify(result)).toBe(true);
});

test("keyboard alone reaches the checker with a visible focus ring", async ({ page }) => {
  await page.goto("/kk", { waitUntil: "networkidle" });
  await page.keyboard.press("Tab");
  await expect(page.locator(".skip-link")).toBeFocused();
  await page.keyboard.press("Enter");
  let reached = false;
  for (let i = 0; i < 30 && !reached; i++) {
    await page.keyboard.press("Tab");
    const focus = await page.evaluate(() => {
      const el = document.activeElement as HTMLElement | null;
      if (!el || el === document.body) return null;
      const s = getComputedStyle(el);
      return { id: el.id, visible: s.outlineStyle !== "none" || s.boxShadow !== "none" };
    });
    expect(focus?.visible, `focus ring on #${focus?.id}`).toBe(true);
    reached = focus?.id === "msg";
  }
  expect(reached).toBe(true);
  await page.keyboard.type("Назовите код из СМС оператору");
  await page.keyboard.press("Control+Enter");
  await expect(page.locator(".verdict__level")).toBeVisible();
});

test("theme switch changes the page and keeps the choice", async ({ page }) => {
  await page.goto("/en", { waitUntil: "networkidle" });
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
  await page.getByRole("group", { name: "Theme" }).getByRole("button", { name: "Dark" }).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await page.reload();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  // The signed-in area keeps its own setting, dark by default.
  await page.goto("/en/signin");
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
});

test("model page compares the systems on the sealed templates", async ({ page }) => {
  await page.goto("/en/model");
  const sealed = page.locator("section[aria-labelledby='sealed-h']");
  await expect(sealed.getByRole("heading", { level: 2 })).toHaveText("Templates written after the rules were frozen");
  await expect(sealed.locator("tr", { hasText: "rules_only" })).toHaveCount(1);
  await expect(sealed.locator("tr[data-primary='true']").first()).toContainText("hybrid_text_rules_lr_calibrated");
  await expect(sealed.getByRole("heading", { level: 3 })).toHaveText(["Scams caught and false alarms, by language", "Fused risk level on these templates"]);
  // The counts come straight from evaluation.json; the verdict names both scores.
  await expect(sealed.getByRole("region", { name: "Scams caught and false alarms, by language" }).locator("tr[data-primary='true']")).toContainText("293/336");
  await expect(sealed.getByText("Macro-F1 on these templates: rules only 0.552, shipped model 0.705.")).toBeVisible();
});
