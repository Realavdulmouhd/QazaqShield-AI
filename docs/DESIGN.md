# Design notes

## Direction

Pages open on the tool or the table they exist for: the checker on `/`, the evidence under each verdict, the numbers on the Model page. Tables are dense, aligned and labelled; prose is short and sits next to the thing it explains. Colour carries meaning. Facet blue marks navigation, links and buttons; the severity colours appear only next to a severity word.

What the interface leaves out on purpose: hero blocks, slogans, call-to-action buttons, uniform card grids, gradients, glow, glass, decorative icons, illustrations, numbered step badges, eyebrow labels and any number that does not come from the API or `evaluation.json`. Corners are 2 px; only pills and avatars may be rounder, and there are none yet.

## Themes

Two themes share one set of token names. Light is the default on public pages; dark is the default in the signed-in area. The switch in the masthead stores the choice per area in a cookie (`qs_theme`, `qs_theme_account`), and the server renders the chosen theme into `<html data-theme>`, so the page never flashes the wrong one. The two areas use separate root layouts, so moving between them is a full page load with the right theme. The sign-in page belongs to the signed-in area, so it opens dark too.

## Colour

The brand palette from [BRAND](BRAND.md) supplies every neutral and the accent: paper `#F5F7F9`, mist `#EEF2F6` and navy `#0B1A2E` in the light theme; night `#0A1424` and navy in the dark theme; facet blue `#3A6FB8` on light and a lighter facet blue `#7FA8E0` on dark, measured below. Silver `#AEB8C4` is the `edge` token, used for control borders in the dark theme and never for text. The severity colours are separate from the brand, and the brand never uses red. The light-theme critical colour moved from `#b8123f` to the brighter `#c8102e`, which still measures 5.88 on white. It stays apart from high `#a82e1c`: the CIE76 colour difference between them is 18.1 (it was 23.1), and every level also carries its word and shape. In the dark theme critical `#f0706a` and high `#f0954f` differ by 31.8.

Tokens live in `frontend/styles/app.css`. The table below is measured from that file: `frontend/tests/unit/contrast.test.ts` parses it, computes WCAG 2.2 contrast for every pair, and fails if any pair drops below what it needs. Text pairs need 4.5:1. The last five rows are control borders, which need 3:1 (WCAG 1.4.11); controls use `edge`, and `rule` is kept for dividers only.

| Pair | Needs | Light | Dark |
| --- | --- | --- | --- |
| `ink` on `canvas` | 4.5:1 | 16.28 | 15.50 |
| `ink` on `surface` | 4.5:1 | 17.48 | 14.69 |
| `ink` on `raised` | 4.5:1 | 15.54 | 13.14 |
| `ink-2` on `canvas` | 4.5:1 | 12.56 | 10.32 |
| `ink-2` on `surface` | 4.5:1 | 13.49 | 9.78 |
| `ink-2` on `raised` | 4.5:1 | 11.99 | 8.74 |
| `ink-3` on `canvas` | 4.5:1 | 5.98 | 6.60 |
| `ink-3` on `surface` | 4.5:1 | 6.42 | 6.25 |
| `ink-3` on `raised` | 4.5:1 | 5.71 | 5.59 |
| `brand` on `canvas` | 4.5:1 | 4.72 | 7.54 |
| `brand` on `surface` | 4.5:1 | 5.07 | 7.14 |
| `brand` on `raised` | 4.5:1 | 4.50 | 6.39 |
| `critical` on `canvas` | 4.5:1 | 5.48 | 6.35 |
| `critical` on `surface` | 4.5:1 | 5.88 | 6.02 |
| `critical` on `raised` | 4.5:1 | 5.23 | 5.38 |
| `high` on `canvas` | 4.5:1 | 6.36 | 8.01 |
| `high` on `surface` | 4.5:1 | 6.83 | 7.59 |
| `high` on `raised` | 4.5:1 | 6.08 | 6.79 |
| `medium` on `canvas` | 4.5:1 | 6.35 | 9.39 |
| `medium` on `surface` | 4.5:1 | 6.82 | 8.90 |
| `medium` on `raised` | 4.5:1 | 6.06 | 7.96 |
| `low` on `canvas` | 4.5:1 | 6.40 | 8.21 |
| `low` on `surface` | 4.5:1 | 6.88 | 7.78 |
| `low` on `raised` | 4.5:1 | 6.11 | 6.96 |
| `resolved` on `canvas` | 4.5:1 | 6.44 | 8.22 |
| `resolved` on `surface` | 4.5:1 | 6.92 | 7.79 |
| `resolved` on `raised` | 4.5:1 | 6.15 | 6.97 |
| `critical` on `critical-wash` | 4.5:1 | 4.96 | 5.65 |
| `high` on `high-wash` | 4.5:1 | 5.58 | 6.85 |
| `medium` on `medium-wash` | 4.5:1 | 5.81 | 7.81 |
| `low` on `low-wash` | 4.5:1 | 5.72 | 6.89 |
| `resolved` on `resolved-wash` | 4.5:1 | 5.83 | 7.01 |
| `ink` on `critical-wash` | 4.5:1 | 14.75 | 13.78 |
| `ink` on `high-wash` | 4.5:1 | 14.28 | 13.27 |
| `ink` on `medium-wash` | 4.5:1 | 14.89 | 12.89 |
| `ink` on `low-wash` | 4.5:1 | 14.53 | 13.00 |
| `ink` on `resolved-wash` | 4.5:1 | 14.72 | 13.20 |
| `on-brand` on `brand` | 4.5:1 | 5.07 | 7.54 |
| `on-brand` on `brand-strong` | 4.5:1 | 6.75 | 9.99 |
| `canvas` on `ink` | 4.5:1 | 16.28 | 15.50 |
| `ink-3` on `surface` | 3:1 | 6.42 | 6.25 |
| `ink-3` on `canvas` | 3:1 | 5.98 | 6.60 |
| `edge` on `surface` | 3:1 | 6.42 | 8.70 |
| `edge` on `canvas` | 3:1 | 5.98 | 9.18 |
| `edge` on `raised` | 3:1 | 5.71 | 7.78 |

The lowest text pair is `brand` on `raised` in the light theme (4.50), right at the limit, so links on mist panels must not get any lighter. The lowest border is `edge` on `raised` in the light theme (5.71).

## Severity

Order, from most to least severe: critical (crimson), high (orange-red), medium (amber), low (muted blue), and resolved (green). Each level is a word and a shape, so it reads without colour:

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

ECharts through `echarts/core`, with only the line and bar charts, grid, legend, tooltip and the SVG renderer registered. It loads by dynamic import on the Model pages and the workspace overview only. The overview's per-day chart stacks the four risk levels in the severity colours, and its legend uses the severity shapes. Every chart has a title, axis names with units, a y axis that starts at zero, a legend when there is more than one series, a data table that a screen reader can reach (and anyone can open), and an empty state when `evaluation.json` lacks the figures. Colours come from the CSS tokens and update when the theme changes. Charts do not animate.

## Motion

State changes only, 150 to 200 ms (`--t: 180ms`, strong ease-out): a new report fades in with a 4 px rise, the risk marker moves to its place, buttons dip on press, and the theme colours cross-fade. Keyboard actions such as tab changes do not animate, and nothing loops while a request runs. `prefers-reduced-motion` drops all movement and keeps short opacity fades.

## Accessibility

Skip link, landmarks, one `h1` per page, labelled controls, tabs with arrow-key support and `aria-selected`, a polite live region on the verdict, a visible focus ring, evidence highlights as `<mark>` with the indicator name as title, and the same evidence repeated as text in the signals table. axe runs on every page in every language, theme, width and sign-in state in the browser tests, and fails on any serious or critical issue. Manual screen-reader testing is still to do.

## Language

Kazakh is the default UI language. Every string exists in kk, ru and en, and TypeScript refuses a build where one is missing. No native speaker has reviewed the Kazakh yet.

## Workspace

The analyst workspace is a working tool, so it is denser than the public pages and dark by default.

- Frame: a sidebar of four groups (Overview; Investigate: Scans, Cases, Indicators, Campaigns; Model: Performance, Languages; Admin: Audit log, System health, Settings). It collapses to icons and the one-colour mark on wide screens, and the choice is kept in a cookie. Below 900 px it becomes a drawer that closes on Escape or a tap outside and returns focus to the menu button. Analysts do not see the audit log or system health.
- Header: search by scan id, case id or domain start (one exact hit opens directly), theme switch, language links that keep the current page and filters, and a user menu.
- Every page starts the same way: breadcrumbs, `h1`, one line of context, actions on the right.
- Scan detail keeps three kinds of statement apart, each labelled and drawn differently: observed evidence (solid rule, what the rules and link checks found), the model prediction (dashed brand rule, the fusion formula with the real weight and thresholds) and the analyst conclusion (double rule, cases and feedback). Colour is not the only difference.
- Tables are server-paginated with filters in a plain GET form, so every view has a URL. Rule codes break after underscores, never inside a word.
- The demo banner sits above every page while demo rows exist, and each demo row carries a dashed "demo" tag.
- Campaigns are called heuristic on the page, and nothing names a sender.

## Brand

See [BRAND](BRAND.md).
