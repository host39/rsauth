# RSAuth Brand Kit

v1.0, December 2026. The brand for RSAuth (host39/rsauth, formerly lib-rustauth), the library for sign-in and roles in Rust apps. It builds on the Host39 brand kit in host39/.github `brandkit/`: same tile, palette and fonts, with a keyhole in place of the "39".

## The Mark

A keyhole on the Host39 rounded tile, with the Ember dot from the Host39 badge in the top right. It says "sign-in" at any size and sits next to the Host39 badge as family.

## What's Inside

- `logo/svg` and `logo/png`
  - `rsauth-lockup`: icon plus wordmark. Use this wherever there is room.
  - `rsauth-icon`: the keyhole tile on its own, for avatars and app icons.
  - `rsauth-wordmark`: "RSAuth" text only, "RS" in Ember.
  - `rsauth-mark-ink` / `rsauth-mark-white`: the keyhole and dot with no tile, one colour.
  - Files ending in `-white` / `-light` are for dark backgrounds.
- `icons`: `icon-16` to `icon-1024` PNGs, `favicon.ico` (16, 32, 48), `favicon.svg`, `apple-touch-icon-180.png`, `android-chrome-192.png` and `-512.png`, `maskable-192.png` and `-512.png` with `maskable.svg`, and `monochrome.svg`.
- `social`: `github-avatar-500.png` (repo or package avatar) and `banner-1280x640.png` / `.svg` (repo social preview, README header).
- `colors`: `palette.css` (CSS variables, light and dark), `tokens.json` and `palette.png`.
- `samples`: the six first-round marks. The keyhole (option 1) was chosen.
- `scripts`: the Python scripts that build every file here from the Outfit and Inter fonts.

## Quick Use

Repo social preview: Settings, General, Social preview, upload `social/banner-1280x640.png`.

README header:

```html
<img src="docs/brand/logo/svg/rsauth-lockup.svg" alt="RSAuth" height="72">
```

Docs site `<head>`:

```html
<link rel="icon" href="/favicon.ico" sizes="any">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="apple-touch-icon" href="/apple-touch-icon-180.png">
<link rel="manifest" href="/site.webmanifest">
<meta name="theme-color" content="#23303A">
```

`site.webmanifest` icons:

```json
"icons": [
  { "src": "/android-chrome-192.png", "sizes": "192x192", "type": "image/png" },
  { "src": "/android-chrome-512.png", "sizes": "512x512", "type": "image/png" },
  { "src": "/maskable-512.png", "sizes": "512x512", "type": "image/png", "purpose": "maskable" },
  { "src": "/monochrome.svg", "sizes": "any", "type": "image/svg+xml", "purpose": "monochrome" }
]
```

## Icon Sizes

| File | Size | Notes |
|---|---|---|
| `icon-16`, `icon-32`, `icon-48`, `favicon.ico`, `favicon.svg` | 16 to 48 px | Small-size drawing: keyhole and dot drawn larger so both survive at 16 px |
| `icon-64` to `icon-1024` | 64 to 1024 px | Standard drawing on the rounded tile |
| `apple-touch-icon-180` | 180 px | Full square, no rounded corners: iOS rounds it, and transparent corners turn black there |
| `android-chrome-192`, `-512` | 192, 512 px | Rounded tile, transparent corners |
| `maskable-192`, `-512`, `maskable.svg` | 192, 512 px | Full-bleed Ink square; the keyhole and dot sit inside the central 80% safe circle |
| `github-avatar-500` | 500 px | Full square, keyhole sized to stay clear of GitHub's circle crop |

## Colors

Host39 core, for the logo and artwork:

| Name | Hex | Use |
|---|---|---|
| Ink | #23303A | Tile, keyhole on light tiles, "Auth" |
| Paper | #F7F5F0 | Keyhole on the dark tile, backgrounds |
| Ember | #E07A5F | The dot; "RS" on dark backgrounds. Shapes only on light grounds (2.71:1 on Paper) |
| Ember Deep | #A94F33 | "RS" and any Ember text on light grounds (5.0:1 on Paper) |
| Sage | #6FA287 | Status dots |
| Mist | #DCE3E8 | Dividers, quiet fills |

The org's Ember Text (#B4573A) measures 4.42:1 on Paper, just under the 4.5:1 that normal-size text needs, so this kit uses Ember Deep for text instead.

Product tokens (`colors/palette.css`, light / dark). Contrast is measured on the theme's canvas and surface:

| Token | Light | Dark | Light on canvas / surface | Dark on canvas / surface |
|---|---|---|---|---|
| `--ra-fg` | #23303A | #ECE9E2 | 12.39 / 13.5 | 12.99 / 11.14 |
| `--ra-muted` | #5E6B75 | #A7B2BA | 5.02 / 5.47 | 7.29 / 6.25 |
| `--ra-accent` | #A94F33 | #E8957F | 5.0 / 5.45 | 6.77 / 5.81 |
| `--ra-accent-hover` | #8F4229 | #F0AD9A | 6.47 / 7.05 | 8.36 / 7.17 |
| `--ra-success` | #3F6E56 | #8CC4A6 | 5.39 / 5.87 | 7.92 / 6.79 |
| `--ra-danger` | #B3261E | #F2948C | 6.0 / 6.54 | 7.04 / 6.04 |
| `--ra-on-accent` on accent | #FFFFFF | #1B242B | 5.45 | 6.77 |

Every text token passes WCAG AA (4.5:1) in both themes.

## Typography

- Outfit SemiBold (600) for the wordmark and headings. Tracking slightly tight (-6/1000 in the wordmark).
- Inter Regular and Medium for body text and UI.
- Code samples: the system monospace stack in `--ra-font-code`.
- Both fonts are free on Google Fonts. All logo files have the text converted to outlines, so they need no fonts installed.

## Usage Rules

- Leave clear space around the logo equal to the dot's distance from the tile's corner (about a quarter of the tile).
- Smallest sizes: the icon down to 16 px (use the favicon files below 64 px); the lockup at least 24 px tall.
- Use the dark tile on light backgrounds and the light tile (`-white` / `-light` files) on dark ones.
- Keep the dot Ember and in the top right. It ties RSAuth to the Host39 badge.
- Don't recolor the keyhole, rotate it, add shadows or outlines, or put it on busy photos.
- Don't set "RSAuth" in another font or split it into "RS Auth" or write it RsAuth. In running text write RSAuth; the crate and repo stay `rsauth`, and the Rust facade type stays `RsAuth`.
- Next to the Host39 logo, give each its own space; don't merge the two tiles.

## License

The files in this folder are covered by the repository's [MIT license](../../LICENSE), like the code.
