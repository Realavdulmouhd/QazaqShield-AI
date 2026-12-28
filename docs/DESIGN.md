# Design notes

## Direction

Pages open on the tool or the table they exist for: the checker on `/`, the evidence under each verdict, the numbers on the Model page. Tables are dense, aligned and labelled; prose is short and sits next to the thing it explains. Colour carries meaning. The brand teal marks navigation, links, buttons and the mark; the severity colours appear only next to a severity word.

What the interface leaves out on purpose: hero blocks, slogans, call-to-action buttons, uniform card grids, gradients, glow, glass, decorative icons, illustrations, numbered step badges, eyebrow labels and any number that does not come from the API or `evaluation.json`. Corners are 2 px; only pills and avatars may be rounder, and there are none yet.

## Themes

Two themes share one set of token names. Light is the default on public pages; dark is the default in the signed-in area. The switch in the masthead stores the choice per area in a cookie (`qs_theme`, `qs_theme_account`), and the server renders the chosen theme into `<html data-theme>`, so the page never flashes the wrong one. The two areas use separate root layouts, so moving between them is a full page load with the right theme. The sign-in page belongs to the signed-in area, so it opens dark too.

## Colour

Tokens live in `frontend/styles/app.css`. The table below is measured from that file: `frontend/tests/unit/contrast.test.ts` parses it, computes WCAG 2.2 contrast for every pair, and fails if any pair drops below what it needs. Text pairs need 4.5:1. The last two rows are control borders, which need 3:1 (WCAG 1.4.11); controls use `ink-3` for that reason, and `rule` is kept for dividers only.

| Pair | Needs | Light | Dark |
| --- | --- | --- | --- |
| `ink` on `canvas` | 4.5:1 | 14.77 | 15.25 |
| `ink` on `surface` | 4.5:1 | 16.04 | 13.93 |
| `ink` on `raised` | 4.5:1 | 13.29 | 12.20 |
| `ink-2` on `canvas` | 4.5:1 | 9.18 | 9.78 |
| `ink-2` on `surface` | 4.5:1 | 9.97 | 8.93 |
| `ink-2` on `raised` | 4.5:1 | 8.26 | 7.82 |
| `ink-3` on `canvas` | 4.5:1 | 6.02 | 6.29 |
| `ink-3` on `surface` | 4.5:1 | 6.54 | 5.74 |
| `ink-3` on `raised` | 4.5:1 | 5.42 | 5.03 |
| `brand` on `canvas` | 4.5:1 | 7.72 | 7.58 |
| `brand` on `surface` | 4.5:1 | 8.38 | 6.93 |
| `brand` on `raised` | 4.5:1 | 6.95 | 6.07 |
| `critical` on `canvas` | 4.5:1 | 10.71 | 6.27 |
| `critical` on `surface` | 4.5:1 | 11.63 | 5.73 |
| `critical` on `raised` | 4.5:1 | 9.64 | 5.01 |
| `high` on `canvas` | 4.5:1 | 6.29 | 7.90 |
| `high` on `surface` | 4.5:1 | 6.83 | 7.22 |
| `high` on `raised` | 4.5:1 | 5.66 | 6.32 |
| `medium` on `canvas` | 4.5:1 | 6.28 | 9.27 |
| `medium` on `surface` | 4.5:1 | 6.82 | 8.47 |
| `medium` on `raised` | 4.5:1 | 5.65 | 7.42 |
| `low` on `canvas` | 4.5:1 | 6.33 | 8.10 |
| `low` on `surface` | 4.5:1 | 6.88 | 7.40 |
| `low` on `raised` | 4.5:1 | 5.70 | 6.48 |
| `resolved` on `canvas` | 4.5:1 | 6.37 | 8.11 |
| `resolved` on `surface` | 4.5:1 | 6.92 | 7.41 |
| `resolved` on `raised` | 4.5:1 | 5.73 | 6.49 |
| `critical` on `critical-wash` | 4.5:1 | 9.30 | 5.52 |
| `high` on `high-wash` | 4.5:1 | 5.58 | 6.70 |
| `medium` on `medium-wash` | 4.5:1 | 5.81 | 7.68 |
| `low` on `low-wash` | 4.5:1 | 5.72 | 6.81 |
| `resolved` on `resolved-wash` | 4.5:1 | 5.83 | 6.89 |
| `ink` on `critical-wash` | 4.5:1 | 12.83 | 13.43 |
| `ink` on `high-wash` | 4.5:1 | 13.10 | 12.94 |
| `ink` on `medium-wash` | 4.5:1 | 13.66 | 12.63 |
| `ink` on `low-wash` | 4.5:1 | 13.33 | 12.81 |
| `ink` on `resolved-wash` | 4.5:1 | 13.51 | 12.94 |
| `on-brand` on `brand` | 4.5:1 | 8.38 | 7.58 |
| `on-brand` on `brand-strong` | 4.5:1 | 11.19 | 9.75 |
| `canvas` on `ink` | 4.5:1 | 14.77 | 15.25 |
| `ink-3` on `surface` | 3:1 | 6.54 | 5.74 |
| `ink-3` on `canvas` | 3:1 | 6.02 | 6.29 |

The lowest text pair is `critical` on `raised` in the dark theme (5.01); the lowest border is `ink-3` on `surface` in the dark theme (5.74).

## Severity

Order, from most to least severe: critical (red), high (orange), medium (amber), low (muted blue), and resolved (green). Each level is a word and a shape, so it reads without colour:

| Level | Shape (Lucide) |
| --- | --- |
| Critical | `OctagonAlert` |
| High | `TriangleAlert` |
| Medium | `Diamond` |
| Low | `Square` |
| Resolved | `CircleCheck` |
| Info | `Info` |

Info marks indicators that carry no risk level. `components/Severity.tsx` is the only place these are drawn. The risk scale in a report shows the bands the API returns for the model in use, so the picture matches the thresholds.

## Type

IBM Plex Sans and IBM Plex Mono (SIL Open Font License 1.1), self-hosted through Fontsource, so the browser makes no third-party font requests. Sans carries the interface; Mono carries codes, domains, scores and the fusion formula. Both cover every Kazakh letter (ә ғ қ ң ө ұ ү һ і, upper and lower case); a browser test loads each face and checks every letter. One type scale (`--step--2` to `--step-3`), sentence case, normal letter spacing.

## Layout and long strings

Kazakh is the default language, and its strings run 20 to 40% longer than English. Navigation, buttons and table headers wrap instead of truncating, tables scroll inside a focusable region on narrow screens. Below 760 px the report's tables move their last columns (source, weight, link risk) into the first cell, and the risk scale shows threshold numbers without level words. The browser tests check every page at 390 px and 1280 px in all three languages for horizontal overflow.

## Icons

Lucide only, each icon imported by name (`import { Square } from "lucide-react"`), used for severity shapes, the theme switch and sign-in. No icon appears for decoration.

## Charts

ECharts through `echarts/core`, with only the line and bar charts, grid, legend, tooltip and the SVG renderer registered. It loads by dynamic import on the Model page only. Every chart has a title, axis names with units, a y axis that starts at zero, a legend when there is more than one series, a data table that a screen reader can reach (and anyone can open), and an empty state when `evaluation.json` lacks the figures. Colours come from the CSS tokens and update when the theme changes. Charts do not animate.

## Motion

State changes only, 150 to 200 ms (`--t: 180ms`, strong ease-out): a new report fades in with a 4 px rise, the risk marker moves to its place, buttons dip on press, and the theme colours cross-fade. Keyboard actions such as tab changes do not animate, and nothing loops while a request runs. `prefers-reduced-motion` drops all movement and keeps short opacity fades.

## Accessibility

Skip link, landmarks, one `h1` per page, labelled controls, tabs with arrow-key support and `aria-selected`, a polite live region on the verdict, a visible focus ring, evidence highlights as `<mark>` with the indicator name as title, and the same evidence repeated as text in the signals table. axe runs on every page in every language, theme, width and sign-in state in the browser tests, and fails on any serious or critical issue. Manual screen-reader testing is still to do.

## Language

Kazakh is the default UI language. Every string exists in kk, ru and en, and TypeScript refuses a build where one is missing. No native speaker has reviewed the Kazakh yet.

## Brand

See [BRAND](BRAND.md).
