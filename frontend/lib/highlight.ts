export interface Segment {
  text: string;
  marks: string[]; // indicator codes covering this segment
}

/**
 * Split text into segments so overlapping evidence spans can be rendered as
 * non-nested <mark> elements. Spans outside the text are clipped; empty spans dropped.
 *
 * Offsets are Unicode code points (what the Python API returns), not UTF-16 units,
 * so emoji and other astral characters do not shift the highlights.
 */
export function segment(input: string, spans: { code: string; span: [number, number] }[]): Segment[] {
  const cps = Array.from(input);
  const text = { length: cps.length, slice: (a: number, b: number) => cps.slice(a, b).join("") };
  const valid = spans
    .map(({ code, span: [a, b] }) => ({ code, a: Math.max(0, a), b: Math.min(text.length, b) }))
    .filter((s) => s.b > s.a);
  if (valid.length === 0) return input ? [{ text: input, marks: [] }] : [];
  const cuts = new Set<number>([0, text.length]);
  for (const s of valid) {
    cuts.add(s.a);
    cuts.add(s.b);
  }
  const points = [...cuts].sort((x, y) => x - y);
  const out: Segment[] = [];
  for (let i = 0; i < points.length - 1; i++) {
    const a = points[i]!;
    const b = points[i + 1]!;
    const marks = [...new Set(valid.filter((s) => s.a <= a && s.b >= b).map((s) => s.code))];
    const prev = out[out.length - 1];
    if (prev && prev.marks.join() === marks.join()) prev.text += text.slice(a, b);
    else out.push({ text: text.slice(a, b), marks });
  }
  return out;
}

export function pct(x: number, digits = 0): string {
  return `${(x * 100).toFixed(digits)}%`;
}

/** Locale-independent digit grouping (narrow no-break space), identical on server and client. */
export function groupDigits(n: number): string {
  return String(Math.trunc(n)).replace(/\B(?=(\d{3})+(?!\d))/g, "\u202f");
}
