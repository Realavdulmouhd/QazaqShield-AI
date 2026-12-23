import { describe, expect, it } from "vitest";
import { segment } from "../../lib/highlight";

describe("segment", () => {
  it("returns whole text when no spans", () => {
    expect(segment("hello", [])).toEqual([{ text: "hello", marks: [] }]);
  });
  it("splits overlapping spans into flat segments", () => {
    const s = segment("abcdefgh", [
      { code: "A", span: [1, 5] },
      { code: "B", span: [3, 7] },
    ]);
    expect(s.map((x) => [x.text, x.marks.join("+")])).toEqual([
      ["a", ""], ["bc", "A"], ["de", "A+B"], ["fg", "B"], ["h", ""],
    ]);
    expect(s.map((x) => x.text).join("")).toBe("abcdefgh");
  });
  it("clips out-of-range and drops empty spans", () => {
    const s = segment("abc", [{ code: "X", span: [-5, 1] }, { code: "Y", span: [2, 99] }, { code: "Z", span: [2, 2] }]);
    expect(s).toEqual([{ text: "a", marks: ["X"] }, { text: "b", marks: [] }, { text: "c", marks: ["Y"] }]);
  });
  it("uses code-point offsets so emoji do not shift highlights", () => {
    const t = "Kaspi 🎁 бонус"; // "бонус" starts at code point 8 (UTF-16 index 9)
    const s = segment(t, [{ code: "P", span: [8, 13] }]);
    expect(s.find((x) => x.marks.length)?.text).toBe("бонус");
    expect(s.map((x) => x.text).join("")).toBe(t);
  });
});
