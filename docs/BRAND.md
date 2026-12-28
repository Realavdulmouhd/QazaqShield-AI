# Brand

## The mark

A shield with a Q inside it. The shield outline is the Q's bowl, and the Q's tail cuts through the lower right edge and out of the shield: a message checked, and the one thing in it that does not belong pulled out where it can be seen.

It is drawn on a 32-unit grid with one 3-unit stroke, mitred corners and flat stroke ends: a straight top and sides, and two curves that meet at the point. The shield is `M7 5.5H25V15C25 21 21 25.5 16 27.5C11 25.5 7 21 7 15Z`; the tail is `M17.5 18.5L26.5 27.5`. The mark uses no flag, no state emblem, no bank symbol and no national ornament, because QazaqShield is independent of all of them.

![Construction on the 32-unit grid](brand/construction.svg)

## Wordmark and lockups

The wordmark is "QazaqShield" in IBM Plex Sans SemiBold followed by "AI" in Plex Sans Regular, converted to outlines so it renders the same without the font. In the horizontal lockup the wordmark's cap height is 15 units against the mark's 32, and the gap between mark and word is 9 units. The stacked lockup puts the wordmark under a 48-unit mark, for square spaces.

## Clear space and minimum size

Keep 8 units (a quarter of the mark's height) clear on every side. Do not show the mark below 16 px. The size sheet shows it at 16, 24, 32 and 48 px.

![Clear space](brand/clear-space.svg)

![Minimum sizes](brand/minimum-size.svg)

## Colour

| Use | Light background | Dark background |
| --- | --- | --- |
| Mark | brand `#0b5566` | brand `#5fb3c6` |
| Wordmark | ink `#10242b` | ink `#e6ecee` |
| Background | canvas `#f3f6f7` or white | canvas `#121618` |

One-colour versions exist in black (`-mono`) and white (`-mono-white`) for print and for photos. The app icon is the white mark on a brand square. Severity colours never colour the mark: red, orange and amber mean risk everywhere else in the product.

## Type

IBM Plex Sans for the interface and headings, IBM Plex Mono for codes, domains and figures. See [DESIGN](DESIGN.md).

## Use

![The default lockup on a light background](brand/do-default.svg)

![The dark lockup on a dark background](brand/do-dark.svg)

Do not stretch the mark, rotate it, recolour it, or place it where it loses contrast:

![Do not stretch](brand/dont-stretch.svg) ![Do not rotate](brand/dont-rotate.svg) ![Do not recolour](brand/dont-recolour.svg) ![Do not use on low contrast](brand/dont-low-contrast.svg)

## Files

All in `frontend/public/brand/` unless noted.

| File | What it is |
| --- | --- |
| `mark.svg`, `mark-dark.svg`, `mark-mono.svg`, `mark-mono-white.svg` | The mark alone |
| `wordmark.svg`, `wordmark-dark.svg`, `wordmark-mono.svg`, `wordmark-mono-white.svg` | The wordmark alone |
| `lockup.svg`, `lockup-dark.svg`, `lockup-mono.svg`, `lockup-mono-white.svg` | Horizontal lockup |
| `lockup-stacked.svg`, `lockup-stacked-dark.svg`, `lockup-stacked-mono.svg`, `lockup-stacked-mono-white.svg` | Stacked lockup |
| `app-icon.svg`, `icon-192.png`, `icon-512.png`, `apple-touch-icon.png` (180 px) | App and home-screen icons |
| `og.png` | Link preview, 1200 × 630 |
| `frontend/public/favicon.svg` | Favicon that follows the system light or dark setting |
| `frontend/public/favicon.ico` | 16 and 32 px favicon for older browsers |
| `frontend/public/site.webmanifest` | Web app manifest |
| `docs/brand/*.svg` | The construction, clear-space, size and usage images on this page |

The interface draws the mark from `frontend/components/Logo.tsx`, which uses the same paths.

## Independence

Every page footer says that QazaqShield is an independent project, not a government service, and not affiliated with the banks or bodies it names. Keep that line wherever the brand appears.
