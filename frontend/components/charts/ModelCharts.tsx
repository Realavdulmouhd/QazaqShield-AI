"use client";

import { useCallback, useMemo } from "react";
import type { ReliabilityBin } from "@/lib/types";
import { Chart, type Palette } from "./Chart";

interface Labels {
  reliabilityTitle: string;
  axisPredicted: string;
  axisObserved: string;
  seriesModel: string;
  seriesIdeal: string;
  binCount: string;
  tableCaption: string;
  range: string;
  noCalibration: string;
  faTitle: string;
  faAxis: string;
  faEmpty: string;
  axisLanguage: string;
  chartLoading: string;
  showTable: string;
}

const pct = (v: number) => Math.round(v * 1000) / 10;

function axis(p: Palette, name: string, extra: object = {}) {
  return {
    name,
    nameLocation: "middle",
    nameGap: 32,
    nameTextStyle: { color: p.ink2, fontFamily: p.font, fontSize: 12 },
    axisLine: { show: true, lineStyle: { color: p.ink3 } },
    axisTick: { lineStyle: { color: p.ink3 } },
    axisLabel: { color: p.ink2, fontFamily: p.font, fontSize: 12 },
    splitLine: { lineStyle: { color: p.rule } },
    ...extra,
  };
}

export function ReliabilityChart({ bins, labels }: { bins: ReliabilityBin[] | undefined; labels: Labels }) {
  const used = useMemo(() => (bins ?? []).filter((b) => b.n > 0 && b.mean_predicted !== null && b.observed_malicious !== null), [bins]);
  const build = useCallback(
    (p: Palette) => ({
      textStyle: { fontFamily: p.font },
      grid: { left: 56, right: 16, top: 40, bottom: 56 },
      legend: {
        top: 0,
        left: 0,
        textStyle: { color: p.ink2, fontFamily: p.font },
        itemWidth: 18,
        data: [{ name: labels.seriesIdeal, icon: "path://M0 0H4V1H0ZM6 0H10V1H6ZM12 0H16V1H12Z" }, { name: labels.seriesModel }],
      },
      tooltip: {
        trigger: "item",
        // Bins differ a lot in size, so the tooltip says how many messages each point holds.
        formatter: (item: { dataIndex: number; seriesName: string }) => {
          const b = used[item.dataIndex];
          return b ? `${item.seriesName}<br/>${labels.axisPredicted}: ${pct(b.mean_predicted!)}%<br/>${labels.axisObserved}: ${pct(b.observed_malicious!)}%<br/>${labels.binCount}: ${b.n}` : "";
        },
      },
      xAxis: axis(p, labels.axisPredicted, { type: "value", min: 0, max: 100, interval: 10 }),
      yAxis: axis(p, labels.axisObserved, { type: "value", min: 0, max: 100, interval: 20, nameGap: 40 }),
      series: [
        {
          name: labels.seriesIdeal,
          type: "line",
          data: [[0, 0], [100, 100]],
          symbol: "none",
          lineStyle: { color: p.ink3, type: "dashed", width: 1.5 },
          itemStyle: { color: p.ink3 },
          tooltip: { show: false },
        },
        {
          name: labels.seriesModel,
          type: "line",
          data: used.map((b) => [pct(b.mean_predicted!), pct(b.observed_malicious!)]),
          symbol: "circle",
          symbolSize: 7,
          lineStyle: { color: p.brand, width: 2 },
          itemStyle: { color: p.brand },
        },
      ],
    }),
    [used, labels],
  );
  if (used.length === 0) return <p className="empty">{labels.noCalibration}</p>;
  const table = (
    <table className="data">
      <caption className="label">{labels.tableCaption}</caption>
      <thead>
        <tr>
          <th scope="col">{labels.range}</th>
          <th scope="col" className="r">{labels.binCount}</th>
          <th scope="col" className="r">{labels.axisPredicted}</th>
          <th scope="col" className="r">{labels.axisObserved}</th>
        </tr>
      </thead>
      <tbody>
        {used.map((b) => (
          <tr key={b.lower}>
            <td className="num">{pct(b.lower)}-{pct(b.upper)}%</td>
            <td className="r num">{b.n}</td>
            <td className="r num">{pct(b.mean_predicted!)}</td>
            <td className="r num">{pct(b.observed_malicious!)}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
  return <Chart id="reliability" title={labels.reliabilityTitle} titleHidden build={build} table={table} labels={{ loading: labels.chartLoading, showTable: labels.showTable }} />;
}

export function FalseAlarmChart({ rows, labels }: { rows: { lang: string; label: string; rate: number | null; benign: number }[]; labels: Labels }) {
  const shown = useMemo(() => rows.filter((r) => r.rate !== null && r.benign > 0), [rows]);
  const build = useCallback(
    (p: Palette) => ({
      textStyle: { fontFamily: p.font },
      grid: { left: 48, right: 16, top: 32, bottom: 48 },
      tooltip: { trigger: "axis", axisPointer: { type: "shadow" }, valueFormatter: (v: number) => `${v}%` },
      xAxis: axis(p, labels.axisLanguage, { type: "category", data: shown.map((r) => r.label), splitLine: { show: false } }),
      // The full measure is in the chart title and the table; the axis names the unit.
      yAxis: axis(p, "%", { type: "value", min: 0, nameLocation: "end", nameGap: 12 }),
      series: [{ name: labels.faAxis, type: "bar", data: shown.map((r) => pct(r.rate!)), barMaxWidth: 48, itemStyle: { color: p.brand } }],
    }),
    [shown, labels],
  );
  if (shown.length === 0) return <p className="empty">{labels.faEmpty}</p>;
  const table = (
    <table className="data">
      <thead>
        <tr>
          <th scope="col"><span className="visually-hidden">{labels.axisLanguage}</span></th>
          <th scope="col" className="r">{labels.faAxis}</th>
        </tr>
      </thead>
      <tbody>
        {shown.map((r) => (
          <tr key={r.lang}>
            <th scope="row" className="rowhead">{r.label} <span className="code">n={r.benign}</span></th>
            <td className="r num">{pct(r.rate!)}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
  return <Chart id="false-alarms" title={labels.faTitle} build={build} table={table} labels={{ loading: labels.chartLoading, showTable: labels.showTable }} height={260} />;
}
