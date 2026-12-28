import { expect, test } from "@playwright/test";

test("mobile: every nav item is on screen and the report is reachable", async ({ page }) => {
  await page.goto("/kk", { waitUntil: "networkidle" });
  const nav = page.getByRole("navigation", { name: "Негізгі мәзір" });
  const width = page.viewportSize()!.width;
  for (const link of await nav.getByRole("link").all()) {
    const box = await link.boundingBox();
    expect(box && box.x >= 0 && box.x + box.width <= width, await link.innerText()).toBe(true);
  }
  await page.getByRole("button", { name: "SMS код" }).click();
  await page.getByRole("button", { name: "Тексеру", exact: true }).click();
  await expect(page.locator(".verdict__level")).toBeInViewport();
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth);
  expect(overflow).toBe(false);
});
