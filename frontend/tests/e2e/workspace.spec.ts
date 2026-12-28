import { expect, test, type Page } from "@playwright/test";
import { ADMIN_KEY, ANALYST_KEY, MEMBER_KEY, axe, collectErrors, collectOutsideHosts, setTheme, signIn } from "./helpers";

// Needs the demo rows from `make demo-data` and a content key, so that cases, kept
// messages and indicators exist (see docs/TESTING.md).
const PAGES = ["", "/scans", "/cases", "/indicators", "/campaigns", "/model", "/languages", "/audit", "/health", "/settings", "/search?q=kz"];
const LOCALES = ["kk", "ru", "en"] as const;
const THEMES = ["light", "dark"] as const;
const WIDTHS = [1280, 390];

async function firstLink(page: Page, locale: string, list: string, pattern: RegExp): Promise<string> {
  await page.goto(`/${locale}/workspace/${list}`, { waitUntil: "networkidle" });
  const href = await page.locator("main a").evaluateAll((as, src) => {
    const re = new RegExp(src);
    return (as as HTMLAnchorElement[]).map((a) => a.getAttribute("href") ?? "").find((h) => re.test(h)) ?? "";
  }, pattern.source);
  expect(href, `a link matching ${pattern} on ${list}`).not.toBe("");
  return href;
}

test.describe("workspace pages", () => {
  test.skip(!ADMIN_KEY, "QS_E2E_ADMIN_KEY is not set");
  for (const locale of LOCALES) {
    for (const theme of THEMES) {
      for (const width of WIDTHS) {
        test(`${locale} ${theme} ${width}px`, async ({ browser }) => {
          test.setTimeout(240_000);
          const ctx = await browser.newContext({ viewport: { width, height: 900 } });
          await setTheme(ctx, theme);
          const page = await ctx.newPage();
          await signIn(page, ADMIN_KEY, locale);
          const errors = collectErrors(page);
          const outside = collectOutsideHosts(page);
          const scan = await firstLink(page, locale, "scans", /\/workspace\/scans\/[0-9a-f-]{36}$/);
          const kase = await firstLink(page, locale, "cases", /\/workspace\/cases\/[0-9a-f-]{36}$/);
          for (const p of [...PAGES.map((x) => `/${locale}/workspace${x}`), scan, kase]) {
            await page.goto(p, { waitUntil: "networkidle" });
            await expect(page.locator("html")).toHaveAttribute("lang", locale);
            await expect(page.locator("html")).toHaveAttribute("data-theme", theme);
            await expect(page.locator("h1").first()).toBeVisible();
            await expect(page.locator(".demo-banner")).toBeVisible();
            await expect(page.locator(".alert")).toHaveCount(0);
            expect(await axe(page), p).toEqual([]);
            const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
            expect(overflow, `horizontal overflow on ${p}`).toBeLessThanOrEqual(0);
          }
          expect(errors).toEqual([]);
          expect(outside).toEqual([]);
          await ctx.close();
        });
      }
    }
  }
});

test.describe("workspace access", () => {
  test("signed out: the workspace sends you to sign in", async ({ page }) => {
    await page.goto("/en/workspace/cases");
    await expect(page).toHaveURL(/\/en\/signin\?next=%2Fen%2Fworkspace/);
  });

  test("a member is refused", async ({ page }) => {
    test.skip(!MEMBER_KEY, "QS_E2E_MEMBER_KEY is not set");
    await signIn(page, MEMBER_KEY);
    await expect(page.getByRole("link", { name: "Open the analyst workspace" })).toHaveCount(0);
    await page.goto("/en/workspace");
    await expect(page.locator(".alert")).toContainText("Your role does not give access");
    await expect(page.locator(".ws-nav")).toHaveCount(0);
  });

  test("an analyst sees no admin pages and is refused on them", async ({ page }) => {
    test.skip(!ANALYST_KEY, "QS_E2E_ANALYST_KEY is not set");
    await signIn(page, ANALYST_KEY);
    await page.getByRole("link", { name: "Open the analyst workspace" }).click();
    await expect(page.getByRole("heading", { level: 1 })).toHaveText("Overview");
    await expect(page.locator(".ws-nav").getByRole("link", { name: "Audit log" })).toHaveCount(0);
    await page.goto("/en/workspace/audit");
    await expect(page.locator(".alert")).toContainText("Your role does not give access");
    await page.goto("/en/workspace/settings");
    await expect(page.getByRole("heading", { name: "Users and roles" })).toHaveCount(0);
  });

  test("the proxy refuses paths outside its list and other origins", async ({ page }) => {
    test.skip(!ADMIN_KEY, "QS_E2E_ADMIN_KEY is not set");
    await signIn(page, ADMIN_KEY);
    expect((await page.request.get("/api/ws/admin/audit")).status()).toBe(404);
    expect((await page.request.post("/api/ws/cases", { headers: { Origin: "https://elsewhere.test" }, data: { title: "x", scan_ids: [] } })).status()).toBe(403);
  });
});

test.describe("workspace use", () => {
  test.skip(!ADMIN_KEY, "QS_E2E_ADMIN_KEY is not set");

  test("overview names rules and link findings in each language, with the code under the name", async ({ page }) => {
    await signIn(page, ADMIN_KEY);
    const first: string[] = [];
    for (const locale of LOCALES) {
      await page.goto(`/${locale}/workspace`, { waitUntil: "networkidle" });
      for (const panel of ["ov-rules", "ov-links"]) {
        const rows = page.locator(`section[aria-labelledby='${panel}'] th.rowhead`);
        expect(await rows.count(), `${locale} ${panel}`).toBeGreaterThan(0);
        for (const row of await rows.all()) {
          const name = (await row.locator(".count-name").innerText()).trim();
          const code = (await row.locator(".code").innerText()).trim();
          expect(code).toMatch(/^[A-Z_]+$/);
          expect(name).not.toBe(code);
          expect(name).not.toContain("{");
        }
      }
      first.push(await page.locator("section[aria-labelledby='ov-rules'] .count-name").first().innerText());
    }
    expect(new Set(first).size).toBe(LOCALES.length);
    await page.goto("/en/workspace", { waitUntil: "networkidle" });
    const otp = page.locator("section[aria-labelledby='ov-rules'] th.rowhead", { hasText: "ASK_OTP_CODE" });
    await expect(otp.locator(".count-name")).toHaveText("Asks you to share a one-time code or PIN");
  });

  test("empty and not-found states", async ({ page }) => {
    await signIn(page, ADMIN_KEY);
    await page.goto("/en/workspace/scans?domain=nothing-matches.invalid");
    await expect(page.locator("p.empty")).toContainText("No scans match");
    await page.goto("/en/workspace/scans/00000000-0000-4000-8000-000000000000");
    await expect(page.locator(".alert")).toContainText("Not found");
    await page.goto("/en/workspace/search?q=nothing-matches.invalid");
    await expect(page.locator("p.empty")).toBeVisible();
  });

  test("keyboard alone: skip link, sidebar, search by scan id", async ({ page }) => {
    await signIn(page, ADMIN_KEY);
    const scan = await firstLink(page, "en", "scans", /\/workspace\/scans\/[0-9a-f-]{36}$/);
    const id = scan.split("/").pop()!;
    await page.goto("/en/workspace", { waitUntil: "networkidle" });
    await page.keyboard.press("Tab");
    await expect(page.locator(".skip-link")).toBeFocused();
    let reached = false;
    for (let i = 0; i < 40 && !reached; i++) {
      await page.keyboard.press("Tab");
      const focus = await page.evaluate(() => {
        const el = document.activeElement as HTMLElement | null;
        if (!el || el === document.body) return null;
        const s = getComputedStyle(el);
        return { id: el.id, visible: s.outlineStyle !== "none" || s.boxShadow !== "none" };
      });
      expect(focus?.visible, `focus ring on #${focus?.id}`).toBe(true);
      reached = focus?.id === "ws-q";
    }
    expect(reached).toBe(true);
    await page.keyboard.type(id);
    await page.keyboard.press("Enter");
    await expect(page).toHaveURL(new RegExp(`/en/workspace/scans/${id}$`));
    await expect(page.getByRole("heading", { name: "Observed evidence" })).toBeVisible();
    await expect(page.getByRole("heading", { name: "Model prediction" })).toBeVisible();
    await expect(page.getByRole("heading", { name: "Analyst conclusion" })).toBeVisible();
  });

  test("phone drawer opens, closes on Escape and returns focus", async ({ browser }) => {
    const ctx = await browser.newContext({ viewport: { width: 390, height: 800 } });
    const page = await ctx.newPage();
    await signIn(page, ADMIN_KEY);
    await page.goto("/en/workspace", { waitUntil: "networkidle" });
    const menu = page.getByRole("button", { name: "Open menu" });
    await expect(page.locator(".ws-side")).not.toBeInViewport();
    await menu.click();
    await expect(menu).toHaveAttribute("aria-expanded", "true");
    await expect(page.locator(".ws-side")).toBeInViewport();
    await page.keyboard.press("Escape");
    await expect(menu).toHaveAttribute("aria-expanded", "false");
    await expect(menu).toBeFocused();
    await ctx.close();
  });

  test("the sidebar collapses to the mark and stays collapsed", async ({ page, context }) => {
    await signIn(page, ADMIN_KEY);
    await page.goto("/en/workspace", { waitUntil: "networkidle" });
    await page.getByRole("button", { name: "Collapse menu" }).click();
    await expect(page.locator(".ws")).toHaveAttribute("data-collapsed", "true");
    expect((await context.cookies()).find((c) => c.name === "qs_ws_side")?.value).toBe("1");
    await page.reload();
    await expect(page.locator(".ws")).toHaveAttribute("data-collapsed", "true");
    await expect(page.locator(".ws-side__brand .mono-mark").first()).toBeAttached();
    await page.getByRole("button", { name: "Expand menu" }).click();
  });

  test("open a case from a scan, triage it and add a note", async ({ page }) => {
    await signIn(page, ADMIN_KEY);
    const scan = await firstLink(page, "en", "scans", /\/workspace\/scans\/[0-9a-f-]{36}$/);
    await page.goto(scan, { waitUntil: "networkidle" });
    const title = `Check ${Date.now()}`;
    await page.locator("#case-title").fill(title);
    await page.getByRole("button", { name: "Open a case from this scan" }).click();
    await expect(page).toHaveURL(/\/en\/workspace\/cases\/[0-9a-f-]{36}$/);
    await expect(page.getByRole("heading", { level: 1 })).toHaveText(title);
    await page.locator("#c-status").selectOption("triaging");
    await page.getByRole("button", { name: "Save" }).click();
    await expect(page.locator(".timeline")).toContainText("changed the status New -> Triaging");
    await page.locator("#c-note").fill("Same sender as last week.");
    await page.getByRole("button", { name: "Add note" }).click();
    await expect(page.locator(".timeline")).toContainText("Same sender as last week.");
  });

  test("reading a kept message is audited", async ({ page }) => {
    await signIn(page, ADMIN_KEY);
    await page.goto("/en/workspace/cases", { waitUntil: "networkidle" });
    const cases = await page.locator("main tbody a").evaluateAll((as) => (as as HTMLAnchorElement[]).map((a) => a.getAttribute("href") ?? ""));
    let opened = false;
    for (const c of cases) {
      await page.goto(c, { waitUntil: "networkidle" });
      const read = page.getByRole("button", { name: "Read kept text" });
      if ((await read.count()) === 0) continue;
      await read.first().click();
      await expect(page.locator(".specimen")).toBeVisible();
      opened = true;
      break;
    }
    expect(opened, "a demo case with a kept message").toBe(true);
    await page.goto("/en/workspace/audit?action=stored_message.view", { waitUntil: "networkidle" });
    await expect(page.locator("main tbody tr").first()).toContainText("stored_message.view");
  });

  test("STIX and Navigator downloads", async ({ page }) => {
    await signIn(page, ADMIN_KEY);
    const stix = await page.request.get("/api/ws/workspace/indicators/stix?days=30");
    expect(stix.status()).toBe(200);
    expect(stix.headers()["content-type"]).toContain("application/stix+json");
    const bundle = await stix.json();
    expect(bundle.type).toBe("bundle");
    const layer = await page.request.get("/api/ws/workspace/attack-layer");
    expect(layer.status()).toBe(200);
    expect((await layer.json()).domain).toBe("enterprise-attack");
  });

  test("an API key is shown once and can be revoked", async ({ page }) => {
    await signIn(page, ADMIN_KEY);
    await page.goto("/en/workspace/settings", { waitUntil: "networkidle" });
    const label = `e2e ${Date.now()}`;
    await page.locator("#k-label").fill(label);
    await page.locator("#k-current").fill("qs_00000000_not-a-key");
    await page.getByRole("button", { name: "Create key" }).click();
    await expect(page.locator("p.alert")).toHaveText("That is not one of your active keys.");
    await page.locator("#k-current").fill(ADMIN_KEY);
    await page.getByRole("button", { name: "Create key" }).click();
    await expect(page.locator(".secret code")).toHaveText(/^qs_[0-9a-f]{8}_/);
    const row = page.locator("tr", { hasText: label });
    await expect(row).toContainText("Active");
    page.once("dialog", (d) => d.accept());
    await row.getByRole("button", { name: /^Revoke/ }).click();
    await expect(row).toContainText("Revoked");
    await page.reload();
    await expect(page.locator(".secret")).toHaveCount(0);
  });
});
