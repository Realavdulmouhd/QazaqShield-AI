import { expect, test } from "@playwright/test";
import { axe, collectErrors } from "./helpers";

test("root opens Kazakh first, then the last language used", async ({ browser }) => {
  const ctx = await browser.newContext({ extraHTTPHeaders: { "Accept-Language": "ru-RU,ru;q=0.9" } });
  const page = await ctx.newPage();
  await page.goto("/", { waitUntil: "networkidle" });
  await expect(page).toHaveURL(/\/kk$/);
  // Waiting for the network to settle keeps late requests from the first page out of
  // the measurement, as they would be on a real visit.
  await page.goto("/en/learn", { waitUntil: "networkidle" });
  const saved = (await ctx.cookies()).find((c) => c.name === "qs_locale")?.value;
  expect(saved).toBe("en");
  await page.goto("/");
  await expect(page).toHaveURL(/\/en$/);
  await ctx.close();
});

test("message scan explains a safe-account scam", async ({ page }) => {
  const errors = collectErrors(page);
  await page.goto("/ru", { waitUntil: "networkidle" });
  await page.getByLabel("Вставьте полученное сообщение").fill(
    "Вас беспокоит служба безопасности банка. Срочно переведите средства на безопасный счёт и никому не говорите о звонке.",
  );
  await page.getByRole("button", { name: "Проверить", exact: true }).click();
  await expect(page.locator(".verdict__level")).toHaveText(/Критический|Высокий/);
  await expect(page.locator(".specimen mark").first()).toBeVisible();
  await expect(page.getByRole("heading", { name: "Что делать" })).toBeVisible();
  await expect(page.locator("ol.steps li").first()).toContainText("позвоните");
  expect(await axe(page)).toEqual([]);
  expect(errors).toEqual([]);
});

test("legitimate OTP notice is low risk", async ({ page }) => {
  await page.goto("/en", { waitUntil: "networkidle" });
  await page.getByRole("button", { name: "Legit OTP" }).click();
  await page.getByRole("button", { name: "Check", exact: true }).click();
  await expect(page.locator(".verdict__level")).toHaveText("Low");
});

test("url scan flags a Cyrillic homograph without opening it", async ({ page }) => {
  await page.goto("/en", { waitUntil: "networkidle" });
  await page.getByRole("tab", { name: "Link" }).click();
  await page.getByLabel("Paste a link").fill("http://k\u0430spi.kz/login");
  await page.getByRole("button", { name: "Check", exact: true }).click();
  await expect(page.locator(".verdict__level")).toHaveText("Critical");
  await expect(page.getByText("HOMOGRAPH_OF_BRAND").first()).toBeVisible();
});

test("tabs switch with arrow keys", async ({ page }) => {
  await page.goto("/en", { waitUntil: "networkidle" });
  await page.getByRole("tab", { name: "Message" }).focus();
  await page.keyboard.press("ArrowRight");
  await expect(page.getByRole("tab", { name: "Link" })).toHaveAttribute("aria-selected", "true");
  await expect(page.getByRole("tab", { name: "Link" })).toBeFocused();
});

test("history keeps summaries only, never message text", async ({ page }) => {
  await page.goto("/en", { waitUntil: "networkidle" });
  const secret = "Tell the operator the verification code we sent by SMS, unique-marker-7731";
  await page.getByLabel("Paste the message you received").fill(secret);
  await page.getByRole("button", { name: "Check", exact: true }).click();
  await expect(page.locator(".verdict__level")).toBeVisible();
  const stored = await page.evaluate(() => localStorage.getItem("qs.history.v1") ?? "");
  expect(stored).not.toContain("unique-marker-7731");
  await page.goto("/en/history");
  await expect(page.locator("table.data tbody tr")).not.toHaveCount(0);
});

test("feedback can be sent once", async ({ page }) => {
  await page.goto("/en", { waitUntil: "networkidle" });
  await page.getByRole("button", { name: "OTP request" }).click();
  await page.getByRole("button", { name: "Check", exact: true }).click();
  await page.getByRole("button", { name: "Yes", exact: true }).click();
  await expect(page.getByRole("status")).toContainText("Thank you");
});

test("security headers and same-origin enforcement", async ({ request }) => {
  const res = await request.get("/en");
  const csp = res.headers()["content-security-policy"] ?? "";
  expect(csp).toMatch(/script-src 'self' 'nonce-[A-Za-z0-9+/=]+' 'strict-dynamic'/);
  expect(csp).toContain("frame-ancestors 'none'");
  expect(res.headers()["x-content-type-options"]).toBe("nosniff");
  const cross = await request.post("/api/scan/message", {
    headers: { Origin: "https://evil.example", "Content-Type": "application/json" },
    data: { text: "hello" },
  });
  expect(cross.status()).toBe(403);
  const wrongType = await request.post("/api/scan/message", { headers: { "Content-Type": "text/plain" }, data: "x" });
  expect(wrongType.status()).toBe(415);
  const badKind = await request.post("/api/scan/other", { headers: { "Content-Type": "application/json" }, data: {} });
  expect(badKind.status()).toBe(404);
});
