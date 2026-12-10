# Branding

Initial brand assets for the customer portal (Phase 9f) and any customer-facing pages.
Product name: **AL Security**.

| File | Use |
|---|---|
| `logo.png` | Original artwork, 1774×887, transparent background. Keep as the source. |
| `logo-trimmed.png` | Full logo (mark + wordmark) cropped to content: portal header, login page. |
| `logo-mark.png` | Shield mark only, square, transparent: app icon, small headers. |
| `logo-mark-512.png` | Mark at 512×512: PWA / touch icon. |
| `favicon.ico` | Mark at 16/32/48/64 px. |

The derived files are generated from `logo.png` (crop to the alpha bounding box; the mark is
the left 620 px). Regenerate them rather than editing by hand.

## Colours (sampled from the logo)

| Token | Hex | Where |
|---|---|---|
| Navy (wordmark, deep shield) | `#01224F` | Text, primary dark |
| Deep navy | `#021841` | Shield shadow, dark backgrounds |
| Brand blue | `#0166C9` | Primary actions (Fluent `brand` 80) |
| Mid blue | `#0152A6` | Pressed / hover |
| Bright blue (highlight) | `#0197FB` | Accents, focus |

The 9f Fluent UI `BrandVariants` ramp (10–160) should be built from these, with `#0166C9` as
the primary step.

The mark has thin details that blur below 32 px; check the 16 px favicon before relying on it.
