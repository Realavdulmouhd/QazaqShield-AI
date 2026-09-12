"use client";

import type { EChartsCoreOption } from "echarts/core";
import { useEffect, useRef, useState } from "react";

export interface Palette {
  ink: string;
  ink2: string;
  ink3: string;
  rule: string;
  brand: string;
  surface: string;
  font: string;
}

function palette(): Palette {
  const css = getComputedStyle(document.documentElement);
  const v = (name: string) => css.getPropertyValue(name).trim();
  return { ink: v("--ink"), ink2: v("--ink-2"), ink3: v("--ink-3"), rule: v("--rule"), brand: v("--brand"), surface: v("--surface"), font: v("--font-sans") };
}

/**
 * A chart drawn from tokens of the current theme. The drawing is hidden from screen
 * readers; the same numbers are always in the table below it, which sighted users
 * can open with the button.
 */
export function Chart({
  id,
  title,
  build,
  table,
  labels,
  height = 320,
  titleHidden,
}: {
  id: string;
  title: string;
  build: (p: Palette) => EChartsCoreOption;
  table: React.ReactNode;
  labels: { loading: string; showTable: string };
  height?: number;
  titleHidden?: boolean;
}) {
  const box = useRef<HTMLDivElement>(null);
  const [ready, setReady] = useState(false);
  const [open, setOpen] = useState(false);

  useEffect(() => {
    let disposed = false;
    let cleanup = () => {};
    void import("./echarts").then(({ init }) => {
      if (disposed || !box.current) return;
      const chart = init(box.current, null, { renderer: "svg" });
      const draw = () => chart.setOption({ animation: false, ...build(palette()) }, true);
      draw();
      setReady(true);
      const resize = new ResizeObserver(() => chart.resize());
      resize.observe(box.current);
      // Redraw with the other theme's tokens when the theme switch changes them.
      const theme = new MutationObserver(draw);
      theme.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
      cleanup = () => {
        resize.disconnect();
        theme.disconnect();
        chart.dispose();
      };
    });
    return () => {
      disposed = true;
      cleanup();
    };
  }, [build]);

  return (
    <figure className="chart" aria-labelledby={`${id}-t`}>
      <figcaption id={`${id}-t`} className={titleHidden ? "visually-hidden" : "chart__title"}>{title}</figcaption>
      <div className="chart__canvas" ref={box} aria-hidden="true" style={{ height }}>
        {ready ? null : <span className="chart__loading">{labels.loading}</span>}
      </div>
      <button type="button" className="btn btn--quiet btn--small" aria-expanded={open} aria-controls={`${id}-table`} onClick={() => setOpen(!open)}>
        {labels.showTable}
      </button>
      <div id={`${id}-table`} className={open ? "chart__table" : "visually-hidden"}>
        {table}
      </div>
    </figure>
  );
}
