import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { PAIRS, contrast, tokens } from "../../lib/contrast";

const css = readFileSync(new URL("../../styles/app.css", import.meta.url), "utf8");

describe("contrast", () => {
  it("matches published reference values", () => {
    expect(contrast("#000000", "#ffffff")).toBeCloseTo(21, 5);
    expect(contrast("#777777", "#ffffff")).toBeCloseTo(4.48, 2);
  });

  for (const theme of ["light", "dark"] as const) {
    const t = tokens(css, theme);
    it(`${theme}: every token in the table is defined`, () => {
      for (const [fg, bg] of PAIRS) {
        expect(t[fg], fg).toMatch(/^#[0-9a-f]{6}$/);
        expect(t[bg], bg).toMatch(/^#[0-9a-f]{6}$/);
      }
    });
    it.each(PAIRS)(`${theme}: %s on %s reaches %s:1`, (fg, bg, min) => {
      expect(contrast(t[fg]!, t[bg]!)).toBeGreaterThanOrEqual(min);
    });
  }
});
