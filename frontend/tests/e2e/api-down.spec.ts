import { expect, test } from "@playwright/test";

// Runs against a second web server whose API address points nowhere
// (see docs/TESTING.md). Pages that read the API on the server must say it is down.
const DOWN = process.env.QS_WEB_URL_API_DOWN;

test.describe("API down", () => {
  test.skip(!DOWN, "QS_WEB_URL_API_DOWN is not set");
  test.use({ baseURL: DOWN });

  test("model page shows the unavailable state", async ({ page }) => {
    await page.goto("/en/model");
    await expect(page.locator(".empty")).toContainText("Model information is not available.");
  });

  test("method page still explains the method without live values", async ({ page }) => {
    await page.goto("/ru/method");
    await expect(page.locator("ol.pipeline li")).toHaveCount(5);
    // The fusion values and the ATT&CK table both come from the API.
    await expect(page.locator(".empty")).toHaveCount(2);
    await expect(page.locator(".empty").first()).toContainText("не удалось загрузить");
    await expect(page.locator(".empty").last()).toContainText("Не удалось загрузить сопоставление");
  });

  test("checker reports the service as unavailable", async ({ page }) => {
    await page.goto("/kk");
    await page.getByRole("button", { name: "SMS код" }).click();
    await page.getByRole("button", { name: "Тексеру", exact: true }).click();
    await expect(page.locator("p.alert")).toContainText("Талдау қызметі қазір қолжетімсіз");
  });

  test("the workspace says the API is down instead of failing", async ({ page, context }) => {
    await context.addCookies([{ name: "qs_login", value: "qsw_unreachable", url: DOWN!, httpOnly: true }]);
    await page.goto("/en/workspace");
    await expect(page.locator("p.alert")).toContainText("The API is not reachable");
  });

  test("sign-in reports the service as unavailable", async ({ page }) => {
    await page.goto("/en/signin");
    await page.locator("#api_key").fill("qs_0123abcd_anything");
    await page.locator("form.form button[type=submit]").click();
    await expect(page.locator("p.alert")).toContainText("not reachable");
  });
});
