# Brand

The product is called QazaqShield. The repository and package names keep their old form; every title, header, manifest and link preview uses the short name.

## The mark

A shield with a faceted Q inside it. The silver rim is the shield; the Q sits in a navy field, and its tail runs out over the rim at the lower right. The mark was drawn for this project. It uses no flag, no state emblem, no bank symbol and no national ornament, because QazaqShield is independent of all of them.

Gradients appear only inside the mark. Nothing else in the interface uses one.

## Lockup

The lockup sets the mark beside the name "QazaqShield" in Inter Bold (SIL Open Font License 1.1), turned into outlines, so it renders the same without the font. The interface itself uses IBM Plex Sans and IBM Plex Mono; Inter appears only inside the logo files.

## Clear space and minimum size

Keep clear space equal to the height of the shield's rim on every side: 4.7 units on the mark's 48-unit grid, about a tenth of the mark's height.

![Clear space](brand/clear-space.svg)

| Version | Smallest size |
| --- | --- |
| Lockup | 140 px wide |
| Full-colour mark | 32 px |
| One-colour mark | Below 32 px, down to 16 px |

![Minimum sizes](brand/minimum-size.svg)

## Colour

| Name | Value | Use |
| --- | --- | --- |
| Night | `#0A1424` | Dark canvas, OG image background, app icon |
| Navy | `#0B1A2E` | Dark surface; text colour in the light theme; one-colour mark on light |
| Facet blue | `#3A6FB8` | Links, buttons and focus in the light theme |
| Light facet blue | `#7FA8E0` | The same roles in the dark theme, measured at 7.54:1 on night |
| Silver | `#AEB8C4` | Control borders in the dark theme only, never text |
| Graphite | `#2A2F35` | Secondary text in the light theme; one-colour mark for print |
| Mist | `#EEF2F6` | Raised panels in the light theme |
| Paper | `#F5F7F9` | Light canvas |

The brand never uses red. Red, orange and amber mean risk in this product, and they stay with the severity levels. Every measured pair is in [DESIGN](DESIGN.md).

## Use

![The light lockup on paper](brand/do-light.svg) ![The dark lockup on night](brand/do-dark.svg)

Four things not to do:

1. Stretch or squash it.
2. Recolour it.
3. Add a shadow, glow, outline or other effect.
4. Set it on a busy picture.

![Do not stretch](brand/dont-stretch.svg) ![Do not recolour](brand/dont-recolour.svg)

![Do not add effects](brand/dont-effects.svg) ![Do not use on a busy picture](brand/dont-busy.svg)

## Where each file goes

All in `frontend/public/brand/`. The files are used as they are; no path in them is edited.

| File | Where it is used |
| --- | --- |
| `lockup-on-light.svg` | Header and sign-in page in the light theme |
| `lockup-on-dark.svg` | Header and sign-in page in the dark theme; source of `og.png` |
| `mark.svg` | Full-colour mark on dark backgrounds |
| `mark-on-light.svg` | Full-colour mark on light backgrounds |
| `mark-mono-white.svg` | Collapsed sidebar and sizes under 24 px on dark |
| `mark-mono-navy.svg` | Collapsed sidebar and sizes under 24 px on light |
| `mark-mono-graphite.svg` | One-colour print |
| `favicon.svg`, `favicon.ico` | Favicon (the ICO holds 16, 32 and 48 px) |
| `app-icon.svg` | Source of the app icons |
| `app-icon-180.png` | `apple-touch-icon` |
| `app-icon-192.png`, `app-icon-512.png` | Web app manifest |
| `og.png` | Link preview, 1200 × 630: `lockup-on-dark.svg` on night |

`frontend/components/Logo.tsx` draws the lockup and the one-colour mark from these files. The images on this page are in `docs/brand/`.

## Independence

The footer of every public and account page says that QazaqShield is an independent project, not a government service, and not affiliated with the banks or bodies it names. Keep that line wherever the brand appears.
