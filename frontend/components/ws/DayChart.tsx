"use client";

import { useCallback } from "react";
import { Chart, type Palette } from "@/components/charts/Chart";
import type { RiskLevel } from "@/lib/types";

// Bars stack from low at the bottom; the legend lists them critical first.
const LEVELS: RiskLevel[] = ["low", "medium", "high", "critical"];
// Legend marks follow the severity shapes used everywhere else: square, diamond,
// triangle, octagon.
const SHAPE: Record<RiskLevel, string> = {
  low: "rect",
  medium: "diamond",
  high: "triangle",
  critical: "path://M3 0H7L10 3V7L7 10H3L0 7V3Z",
};

export function DayChart({ rows, labels, title, titleHidden, table }: {
  rows: ({ date: string } & Record<RiskLevel, number>)[];
  labels: { risk: Record<RiskLevel, string>; loading: string; showTable: string; axisDate: string; axisScans: string };
  title: string;
  titleHidden?: boolean;
  table: React.ReactNode;
}) {
  const build = useCallback(
    (p: Palette) => {
      const css = getComputedStyle(document.documentElement);
      const colour = (lvl: RiskLevel) => css.getPropertyValue(`--${lvl}`).trim();
      const text = { color: p.ink2, fontFamily: p.font, fontSize: 12 };
      const named = (name: string, gap: number) => ({ name, nameLocation: "middle", nameGap: gap, nameTextStyle: text });
      return {
        textStyle: { fontFamily: p.font },
        grid: { left: 52, right: 12, top: 36, bottom: 48 },
        legend: { top: 0, left: 0, textStyle: text, itemWidth: 12, itemHeight: 12, data: [...LEVELS].reverse().map((l) => ({ name: labels.risk[l], icon: SHAPE[l] })) },
        tooltip: { trigger: "axis", axisPointer: { type: "shadow" } },
        xAxis: { ...named(labels.axisDate, 30), type: "category", data: rows.map((r) => r.date.slice(5)), axisLabel: { ...text, interval: 4 }, axisLine: { lineStyle: { color: p.ink3 } }, axisTick: { show: false } },
        yAxis: { ...named(labels.axisScans, 36), type: "value", minInterval: 1, axisLabel: text, splitLine: { lineStyle: { color: p.rule } } },
        series: LEVELS.map((l) => ({
          name: labels.risk[l],
          type: "bar",
          stack: "risk",
          barMaxWidth: 18,
          data: rows.map((r) => r[l]),
          itemStyle: { color: colour(l), borderColor: p.surface, borderWidth: 1 },
          emphasis: { disabled: true },
        })),
      };
    },
    [rows, labels],
  );
  return <Chart id="per-day" title={title} titleHidden={titleHidden} build={build} table={table} labels={labels} height={260} />;
}
