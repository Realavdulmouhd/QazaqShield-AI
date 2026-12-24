/** WCAG 2.2 relative luminance and contrast ratio for #rrggbb colours. */
export function luminance(hex: string): number {
  const n = Number.parseInt(hex.slice(1), 16);
  const channel = (c: number) => {
    const s = c / 255;
    return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * channel((n >> 16) & 255) + 0.7152 * channel((n >> 8) & 255) + 0.0722 * channel(n & 255);
}

export function contrast(a: string, b: string): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x) as [number, number];
  return (hi + 0.05) / (lo + 0.05);
}

/** Pairs the interface actually draws, with the minimum each must meet:
 * 4.5 for text, 3 for control borders and the large verdict word. */
export const PAIRS: [fg: string, bg: string, min: number][] = [
  ...["ink", "ink-2", "ink-3", "brand", "critical", "high", "medium", "low", "resolved"].flatMap((fg) =>
    ["canvas", "surface", "raised"].map((bg): [string, string, number] => [fg, bg, 4.5]),
  ),
  ...["critical", "high", "medium", "low", "resolved"].map((s): [string, string, number] => [s, `${s}-wash`, 4.5]),
  ...["critical", "high", "medium", "low", "resolved"].map((s): [string, string, number] => ["ink", `${s}-wash`, 4.5]),
  ["on-brand", "brand", 4.5],
  ["on-brand", "brand-strong", 4.5],
  ["canvas", "ink", 4.5],
  ["ink-3", "surface", 3],
  ["ink-3", "canvas", 3],
  ["edge", "surface", 3],
  ["edge", "canvas", 3],
  ["edge", "raised", 3],
];

/** Reads the token blocks for one theme out of app.css. */
export function tokens(css: string, theme: "light" | "dark"): Record<string, string> {
  const head = theme === "light" ? ':root, [data-theme="light"] {' : '[data-theme="dark"] {';
  const start = css.indexOf(head);
  const block = css.slice(start, css.indexOf("}", start));
  return Object.fromEntries([...block.matchAll(/--([a-z0-9-]+):\s*(#[0-9a-f]{6});/g)].map((m) => [m[1]!, m[2]!]));
}
