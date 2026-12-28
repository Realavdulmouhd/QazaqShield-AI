import { defineConfig, devices } from "@playwright/test";

/** Expects the web app on QS_WEB_URL and the API behind it (see docs/TESTING.md). */
export default defineConfig({
  testDir: "tests/e2e",
  timeout: 30_000,
  retries: process.env.CI ? 1 : 0,
  reporter: [["list"]],
  use: {
    baseURL: process.env.QS_WEB_URL ?? "http://localhost:3000",
    trace: "off",
    // PW_CHROMIUM_PATH points Playwright at a Chromium already on the machine.
    launchOptions: process.env.PW_CHROMIUM_PATH ? { executablePath: process.env.PW_CHROMIUM_PATH } : {},
  },
  projects: [
    { name: "desktop", use: { ...devices["Desktop Chrome"] }, testIgnore: /responsive/ },
    { name: "mobile", use: { ...devices["Pixel 7"] }, testMatch: /responsive/ },
  ],
});
