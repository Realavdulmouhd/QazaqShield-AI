import { expect, test } from "@playwright/test";
import { ANALYST_KEY, BASE, MEMBER_KEY, signIn } from "./helpers";

test.describe("sign-in", () => {
  test.skip(!ANALYST_KEY || !MEMBER_KEY, "QS_E2E_ANALYST_KEY and QS_E2E_MEMBER_KEY are not set");

  test("no cookie: the account page sends you to sign in", async ({ page }) => {
    await page.goto("/en/account");
    await expect(page).toHaveURL(/\/en\/signin\?next=%2Fen%2Faccount$/);
    await expect(page.locator("p.alert")).toHaveCount(0);
  });

  test("signing in sets an HttpOnly, Secure, SameSite=Strict cookie and shows the account", async ({ page, context }) => {
    await signIn(page, ANALYST_KEY);
    const cookie = (await context.cookies()).find((c) => c.name === "qs_login");
    expect(cookie).toBeDefined();
    expect(cookie!.httpOnly).toBe(true);
    expect(cookie!.secure).toBe(true);
    expect(cookie!.sameSite).toBe("Strict");
    expect(cookie!.path).toBe("/");
    expect(cookie!.value.startsWith("qsw_")).toBe(true);
    expect(await page.evaluate(() => document.cookie)).not.toContain("qs_login");
    await expect(page.getByRole("cell", { name: "Analyst", exact: true })).toBeVisible();
    // The key is never stored in the browser.
    expect(JSON.stringify(await context.storageState())).not.toContain(ANALYST_KEY);
  });

  test("a wrong key is refused with a message", async ({ page }) => {
    await page.goto("/ru/signin");
    await page.locator("#api_key").fill("qs_0123abcd_wrongwrongwrong");
    await page.locator("form.form button[type=submit]").click();
    await expect(page).toHaveURL(/\/ru\/signin\?error=invalid/);
    await expect(page.locator("p.alert")).toContainText("Ключ не принят");
  });

  test("an unknown or expired token is refused", async ({ page, context }) => {
    await context.addCookies([{ name: "qs_login", value: "qsw_" + "x".repeat(43), url: BASE, httpOnly: true, secure: true, sameSite: "Strict" }]);
    await page.goto("/kk/account");
    await expect(page).toHaveURL(/\/kk\/signin\?.*error=expired/);
    await expect(page.locator("p.alert")).toContainText("Кіру мерзімі аяқталды");
  });

  test("sign-out revokes the token on the server, not only in the browser", async ({ page, context }) => {
    await signIn(page, ANALYST_KEY);
    const token = (await context.cookies()).find((c) => c.name === "qs_login")!.value;
    await page.getByRole("button", { name: "Sign out" }).click();
    await expect(page).toHaveURL(/\/en\/signin\?signedout=1$/);
    expect((await context.cookies()).find((c) => c.name === "qs_login")).toBeUndefined();
    // Put the old token back: the API must refuse it.
    await context.addCookies([{ name: "qs_login", value: token, url: BASE, httpOnly: true, secure: true, sameSite: "Strict" }]);
    await page.goto("/en/account");
    await expect(page).toHaveURL(/\/en\/signin\?.*error=expired/);
  });

  test("a member can sign in and open the account page", async ({ page }) => {
    await signIn(page, MEMBER_KEY);
    await expect(page.getByRole("cell", { name: "Member", exact: true })).toBeVisible();
  });

  test("sign-in from another site is refused", async ({ request }) => {
    const r = await request.post("/api/auth/signin", {
      headers: { Origin: "https://elsewhere.test", "Content-Type": "application/x-www-form-urlencoded" },
      data: `api_key=${encodeURIComponent(ANALYST_KEY)}&locale=en`,
      maxRedirects: 0,
    });
    expect(r.status()).toBe(403);
  });

  test("a sign-in target outside the site is ignored", async ({ page }) => {
    await page.goto("/en/signin?next=//elsewhere.test/");
    await page.locator("#api_key").fill(ANALYST_KEY);
    await page.locator("form.form button[type=submit]").click();
    await expect(page).toHaveURL(/\/en\/account$/);
  });
});
