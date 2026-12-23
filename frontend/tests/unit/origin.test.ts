import { describe, expect, it } from "vitest";
import { isSameOrigin } from "../../lib/origin";

describe("isSameOrigin", () => {
  it.each([
    ["http://localhost:3000", "localhost:3000", "same-origin", true],
    ["https://elsewhere.test", "localhost:3000", "cross-site", false],
    ["https://elsewhere.test", "localhost:3000", null, false],
    ["http://localhost:3001", "localhost:3000", "same-site", false],
    ["null", "localhost:3000", "same-origin", true],
    ["null", "localhost:3000", "cross-site", false],
    ["null", "localhost:3000", null, false],
    [null, "localhost:3000", null, true],
    [null, "localhost:3000", "cross-site", false],
    [null, "localhost:3000", "same-site", false],
    ["not a url", "localhost:3000", "same-origin", false],
  ] as const)("origin %s host %s site %s -> %s", (origin, host, site, want) => {
    expect(isSameOrigin(origin, host, site)).toBe(want);
  });
});
