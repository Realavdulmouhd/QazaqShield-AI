import { expect, test } from "@playwright/test";

const SAMPLE = "Назовите код из СМС оператору";

async function fill(page: import("@playwright/test").Page) {
  await page.goto("/ru", { waitUntil: "networkidle" });
  await page.getByLabel("Вставьте полученное сообщение").fill(SAMPLE);
}

test("loading: the button says so and the report is marked busy", async ({ page }) => {
  await page.route("**/api/scan/message", async (route) => {
    await new Promise((r) => setTimeout(r, 1500));
    await route.continue();
  });
  await fill(page);
  await page.getByRole("button", { name: "Проверить", exact: true }).click();
  await expect(page.getByRole("button", { name: "Проверяем…" })).toBeDisabled();
  await expect(page.locator(".report")).toHaveAttribute("aria-busy", "true");
  await expect(page.getByRole("progressbar")).toBeVisible();
  await expect(page.locator(".verdict__level")).toBeVisible();
  await expect(page.locator(".report")).toHaveAttribute("aria-busy", "false");
});

test("empty: before any check the report explains what is checked", async ({ page }) => {
  await page.goto("/kk", { waitUntil: "networkidle" });
  await expect(page.locator(".idle dt")).toHaveCount(4);
  await expect(page.getByRole("button", { name: "Тексеру", exact: true })).toBeDisabled();
});

test("empty: history with no checks says so", async ({ page }) => {
  await page.goto("/en/history", { waitUntil: "networkidle" });
  await expect(page.locator(".empty")).toContainText("Nothing here yet");
});

for (const [status, text] of [
  [429, "Слишком много проверок"],
  [500, "Что-то пошло не так"],
  [502, "Сервис анализа сейчас недоступен"],
] as const) {
  test(`error ${status} shows a plain message`, async ({ page }) => {
    await page.route("**/api/scan/message", (route) =>
      route.fulfill({ status, contentType: "application/problem+json", body: JSON.stringify({ title: "x", status }) }),
    );
    await fill(page);
    await page.getByRole("button", { name: "Проверить", exact: true }).click();
    await expect(page.locator("p.alert")).toContainText(text);
  });
}

test("network down between browser and server shows the unavailable message", async ({ page }) => {
  await page.route("**/api/scan/message", (route) => route.abort("connectionrefused"));
  await fill(page);
  await page.getByRole("button", { name: "Проверить", exact: true }).click();
  await expect(page.locator("p.alert")).toContainText("Сервис анализа сейчас недоступен");
});

test("feedback failure is reported", async ({ page }) => {
  await page.route("**/api/feedback/**", (route) => route.fulfill({ status: 502, body: "" }));
  await page.goto("/en", { waitUntil: "networkidle" });
  await page.getByRole("button", { name: "OTP request" }).click();
  await page.getByRole("button", { name: "Check", exact: true }).click();
  await page.getByRole("button", { name: "Yes", exact: true }).click();
  await expect(page.locator(".feedback [role=alert]")).toContainText("Could not send feedback");
});
