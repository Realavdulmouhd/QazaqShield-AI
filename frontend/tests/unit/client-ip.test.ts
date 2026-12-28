import { describe, expect, it } from "vitest";
import { clientIpFrom } from "../../lib/client-ip";

describe("clientIpFrom", () => {
  it("ignores the header when trust is off", () => {
    expect(clientIpFrom("203.0.113.7", false)).toBeNull();
  });

  it("uses the last entry, which the edge proxy appended", () => {
    expect(clientIpFrom("198.51.100.1, 203.0.113.7", true)).toBe("203.0.113.7");
  });

  it("is not fooled by a forged first entry", () => {
    const forged = Array.from({ length: 30 }, (_, i) => clientIpFrom(`10.0.0.${i}, 203.0.113.7`, true));
    expect(new Set(forged)).toEqual(new Set(["203.0.113.7"]));
  });

  it("handles a missing or empty header", () => {
    expect(clientIpFrom(null, true)).toBeNull();
    expect(clientIpFrom(" , ", true)).toBeNull();
  });
});
