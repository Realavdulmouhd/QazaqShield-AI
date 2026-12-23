# 9. ECharts through `echarts/core`, loaded only on chart pages

Date: 2026-12-19. Status: accepted.

## Context

The Model page shows a calibration plot and false-alarm rates per language. The charts must have titles, axis names with units, a zero baseline, legends, an accessible table and an empty state, and they must follow the light and dark themes. Hand-written SVG would need its own axes, ticks and tooltips; a full charting bundle would load on every page.

## Decision

Use ECharts 6 through `echarts/core`, registering only the line and bar charts, grid, legend, tooltip and the SVG renderer. `components/charts/Chart.tsx` loads it with a dynamic import, so only pages that draw a chart download it. Colours come from the CSS tokens and are re-read when the theme changes. The chart itself is hidden from screen readers; the same figures sit in a table beside it that anyone can open.

## Consequences

One new dependency, pinned to an exact version and covered by `npm audit`. Pages without charts carry none of its code. Charts render in the browser only, so the data table is what search engines and screen readers see.
