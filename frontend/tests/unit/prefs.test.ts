import { describe, expect, it } from "vitest";
import { localeFrom, themeFrom } from "../../lib/prefs";

describe("localeFrom", () => {
  it.each([
    [undefined, "kk"],
    ["", "kk"],
    ["ru", "ru"],
    ["en", "en"],
    ["de", "kk"],
    ["RU", "kk"],
  ])("%s -> %s", (v, want) => {
    expect(localeFrom(v)).toBe(want);
  });
});

describe("themeFrom", () => {
  it("defaults to light in public and dark when signed in", () => {
    expect(themeFrom(undefined, "public")).toBe("light");
    expect(themeFrom(undefined, "account")).toBe("dark");
  });
  it("keeps a valid choice and ignores anything else", () => {
    expect(themeFrom("dark", "public")).toBe("dark");
    expect(themeFrom("light", "account")).toBe("light");
    expect(themeFrom("blue", "account")).toBe("dark");
  });
});
