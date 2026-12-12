"""RSAuth brand kit builder (Host39). Usage: python3 kit.py OUT_DIR Outfit[wght].ttf Inter-Medium.otf Inter-Regular.otf"""
import io, json, os, sys
import cairosvg
from PIL import Image
from fontTools.ttLib import TTFont
from fontTools.varLib import instancer
from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen
from fontTools.pens.boundsPen import BoundsPen

OUT, OUTFIT, INTER_M, INTER_R = sys.argv[1:5]
for d in ("logo/svg", "logo/png", "icons", "social", "colors"):
    os.makedirs(os.path.join(OUT, d), exist_ok=True)

INK = '#23303A'; PAPER = '#F7F5F0'; EMBER = '#E07A5F'; SAGE = '#6FA287'; MIST = '#DCE3E8'
NIGHT = '#1B242B'; MUTED_L = '#5E6B75'; MUTED_D = '#A7B2BA'
EMBER_DEEP = '#A94F33'   # Ember for words on light grounds (org ember-text #B4573A is just under 4.5:1)

outfit = instancer.instantiateVariableFont(TTFont(OUTFIT), {"wght": 600})
inter_m = TTFont(INTER_M); inter_r = TTFont(INTER_R)


def text_path(font, s, size, x=0, y=0, tracking=0):
    gs = font.getGlyphSet(); cmap = font.getBestCmap(); upm = font['head'].unitsPerEm
    sc = size / upm; pen = SVGPathPen(gs); bp = BoundsPen(gs); cx = 0
    for ch in s:
        g = cmap[ord(ch)]
        gs[g].draw(TransformPen(pen, (sc, 0, 0, -sc, x + cx * sc, y)))
        gs[g].draw(TransformPen(bp, (sc, 0, 0, -sc, x + cx * sc, y)))
        cx += gs[g].width + tracking
    return pen.getCommands(), cx * sc - tracking * sc, bp.bounds


def svg(body, w, h, title="RSAuth"):
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w:g} {h:g}" width="{w:g}" height="{h:g}" '
            f'role="img" aria-label="{title}"><title>{title}</title>{body}</svg>\n')


def save(rel, text):
    open(os.path.join(OUT, rel), 'w').write(text)


def png(svgtext, rel, w, h=None):
    cairosvg.svg2png(bytestring=svgtext.encode(), write_to=os.path.join(OUT, rel), output_width=w, output_height=h or w)


# ---------- the mark: keyhole with the Host39 ember dot
def keyhole(fill, dot, s=1.0, cx=256, cy=256, dot_r=26):
    """Keyhole drawn in a 512 box. s scales about (cx, cy). Dot sits top-right like the Host39 badge's."""
    t = lambda x, y: (cx + (x - 256) * s, cy + (y - 256) * s)
    c = t(256, 214); a = t(224, 250); b = t(202, 380); q1 = t(200, 394); q2 = t(214, 394)
    e = t(298, 394); q3 = t(312, 394); f = t(310, 380); g = t(288, 250); d = t(372, 140)
    P = lambda p: f'{p[0]:.1f} {p[1]:.1f}'
    out = (f'<circle cx="{c[0]:.1f}" cy="{c[1]:.1f}" r="{70 * s:.1f}" fill="{fill}"/>'
           f'<path d="M{P(a)} L{P(b)} Q{P(q1)} {P(q2)} H{e[0]:.1f} Q{P(q3)} {P(f)} L{P(g)} Z" fill="{fill}"/>')
    if dot:
        out += f'<circle cx="{d[0]:.1f}" cy="{d[1]:.1f}" r="{dot_r * s:.1f}" fill="{dot}"/>'
    return out


TILE = lambda fill: f'<rect width="512" height="512" rx="128" fill="{fill}"/>'
SQUARE = lambda fill: f'<rect width="512" height="512" fill="{fill}"/>'

icon = TILE(INK) + keyhole(PAPER, EMBER)
icon_light = TILE(PAPER) + keyhole(INK, EMBER)
# Small sizes: bigger keyhole and dot so both survive at 16 px
icon_small = TILE(INK) + keyhole(PAPER, EMBER, s=1.16, cy=262, dot_r=38)
mark_ink = keyhole(INK, INK, s=1.3, cy=262)
mark_white = keyhole(PAPER, PAPER, s=1.3, cy=262)
mark_mono = keyhole('#000000', '#000000', s=1.3, cy=262)
maskable = SQUARE(INK) + keyhole(PAPER, EMBER, s=0.8, cy=262)   # inside the 80% safe circle
apple = SQUARE(INK) + keyhole(PAPER, EMBER, s=0.92, cy=260)     # iOS rounds the corners itself
avatar = SQUARE(INK) + keyhole(PAPER, EMBER, s=0.86, cy=262)    # GitHub crops to a circle

save('logo/svg/rsauth-icon.svg', svg(icon, 512, 512))
save('logo/svg/rsauth-icon-light.svg', svg(icon_light, 512, 512))
save('logo/svg/rsauth-mark-ink.svg', svg(mark_ink, 512, 512))
save('logo/svg/rsauth-mark-white.svg', svg(mark_white, 512, 512))
save('icons/favicon.svg', svg(icon_small, 512, 512))
save('icons/maskable.svg', svg(maskable, 512, 512))
save('icons/monochrome.svg', svg(mark_mono, 512, 512))

# ---------- wordmark: "RS" in Ember, "Auth" in Ink, echoing Host + 39
FS = 104; TR = -6
rs_d, rs_w, _ = text_path(outfit, "RS", FS, tracking=TR)
gs = outfit.getGlyphSet(); sc = FS / outfit['head'].unitsPerEm
au_x = rs_w + TR * sc
au_d, au_w, _ = text_path(outfit, "Auth", FS, x=au_x, tracking=TR)
_, wm_w, wm_b = text_path(outfit, "RSAuth", FS, tracking=TR)
cap = -wm_b[1]


def words(main, accent, x, y):
    return (f'<g transform="translate({x:.1f} {y:.1f})"><path d="{rs_d}" fill="{accent}"/>'
            f'<path d="{au_d}" fill="{main}"/></g>')


def wordmark(main, accent):
    pad = 6
    return svg(words(main, accent, pad, cap + pad), round(wm_w + 2 * pad), round(cap + 2 * pad + 22))




def lockup(ic_body, main, accent):
    ic = 144; gap = 36; s = ic / 512
    ty = ic / 2 + cap / 2
    body = f'<g transform="scale({s:.4f})">{ic_body}</g>' + words(main, accent, ic + gap, ty)
    return svg(body, round(ic + gap + wm_w + 8), ic)


variants = {
    'rsauth-wordmark': wordmark(INK, EMBER_DEEP),
    'rsauth-wordmark-white': wordmark(PAPER, EMBER),
    'rsauth-lockup': lockup(icon, INK, EMBER_DEEP),
    'rsauth-lockup-white': lockup(icon_light, PAPER, EMBER),
}
for name, text in variants.items():
    save(f'logo/svg/{name}.svg', text)
    w, h = [float(v) for v in text.split('viewBox="0 0 ')[1].split('"')[0].split()]
    png(text, f'logo/png/{name}.png', round(w * 2), round(h * 2))
for name in ('rsauth-icon', 'rsauth-icon-light', 'rsauth-mark-ink', 'rsauth-mark-white'):
    png(open(os.path.join(OUT, f'logo/svg/{name}.svg')).read(), f'logo/png/{name}.png', 512)

# ---------- icons
for n in (16, 32, 48):
    png(svg(icon_small, 512, 512), f'icons/icon-{n}.png', n)
for n in (64, 128, 256, 512, 1024):
    png(svg(icon, 512, 512), f'icons/icon-{n}.png', n)
png(svg(apple, 512, 512), 'icons/apple-touch-icon-180.png', 180)
png(svg(icon, 512, 512), 'icons/android-chrome-192.png', 192)
png(svg(icon, 512, 512), 'icons/android-chrome-512.png', 512)
png(svg(maskable, 512, 512), 'icons/maskable-512.png', 512)
png(svg(maskable, 512, 512), 'icons/maskable-192.png', 192)
ims = [Image.open(os.path.join(OUT, f'icons/icon-{n}.png')) for n in (16, 32, 48)]
ims[2].save(os.path.join(OUT, 'icons/favicon.ico'), sizes=[(16, 16), (32, 32), (48, 48)], append_images=ims[:2])

# ---------- social
png(svg(avatar, 512, 512), 'social/github-avatar-500.png', 500)
big_fs = 132
b_rs, b_rsw, _ = text_path(outfit, "RS", big_fs, tracking=-8)
b_au, b_auw, b_bb = text_path(outfit, "Auth", big_fs, x=b_rsw - 8 * big_fs / 1000, tracking=-8)
t1, t1w, _ = text_path(inter_r, "Sign-in and roles for Rust apps on Postgres.", 28)
t2, t2w, _ = text_path(inter_r, "Password, Microsoft, OpenID and email sign-in.", 28)
assert max(t1w, t2w) < 680, (t1w, t2w)
t3, _, _ = text_path(inter_m, "github.com/host39/rsauth", 22)
banner = (f'<rect width="1280" height="640" fill="{PAPER}"/>'
          f'<g transform="translate(128 296)"><path d="{b_rs}" fill="{EMBER_DEEP}"/><path d="{b_au}" fill="{INK}"/></g>'
          f'<path transform="translate(132 362)" d="{t1}" fill="{INK}"/>'
          f'<path transform="translate(132 404)" d="{t2}" fill="{INK}"/>'
          f'<circle cx="138" cy="459" r="6" fill="{SAGE}"/>'
          f'<path transform="translate(154 467)" d="{t3}" fill="{MUTED_L}"/>'
          f'<g transform="translate(852 172) scale({296 / 512:.4f})">{icon}</g>')
banner_svg = svg(banner, 1280, 640, title="RSAuth")
save('social/banner-1280x640.svg', banner_svg)
png(banner_svg, 'social/banner-1280x640.png', 1280, 640)


# ---------- colours and contrast
def lum(h):
    c = [int(h[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    c = [v / 12.92 if v <= 0.03928 else ((v + 0.055) / 1.055) ** 2.4 for v in c]
    return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]


def cr(a, b):
    la, lb = sorted((lum(a), lum(b)), reverse=True)
    return round((la + 0.05) / (lb + 0.05), 2)


tokens = {
    "canvas": ("#F7F5F0", "#1B242B", "Page background: Host39 Paper / deep Ink"),
    "surface": ("#FFFFFF", "#23303A", "Cards and dialogs: white / Host39 Ink"),
    "line": ("#DCE3E8", "#34424D", "Dividers and borders: Host39 Mist"),
    "fg": ("#23303A", "#ECE9E2", "Body text"),
    "muted": ("#5E6B75", "#A7B2BA", "Secondary text"),
    "accent": (EMBER_DEEP, "#E8957F", "Keyhole Ember: links, primary buttons, focus"),
    "accent-hover": ("#8F4229", "#F0AD9A", "Hover and pressed"),
    "on-accent": ("#FFFFFF", "#1B242B", "Text on an accent fill"),
    "success": ("#3F6E56", "#8CC4A6", "Signed in, verified: deeper and lighter Host39 Sage"),
    "danger": ("#B3261E", "#F2948C", "Locked out, failed sign-in"),
}
checks = []
for k in ("fg", "muted", "accent", "accent-hover", "success", "danger"):
    lt, dk, _ = tokens[k]
    checks.append((k, cr(lt, "#F7F5F0"), cr(lt, "#FFFFFF"), cr(dk, "#1B242B"), cr(dk, "#23303A")))
checks.append(("on-accent on accent", cr("#FFFFFF", EMBER_DEEP), None, cr("#1B242B", "#E8957F"), None))
brand = [("Ember #E07A5F on Paper", cr(EMBER, PAPER)), ("Org Ember Text #B4573A on Paper", cr('#B4573A', PAPER)),
         ("Ember #E07A5F on Ink", cr(EMBER, INK)), ("Paper on Ink", cr(PAPER, INK)),
         ("Ember Deep #A94F33 on Paper", cr(EMBER_DEEP, PAPER))]

css = ["/* RSAuth brand kit v1 (December 2026). Builds on the Host39 palette (host39/.github brandkit/colors).",
       "   Every text token is 4.5:1 or more (WCAG AA) on canvas and surface in its theme; see README. */",
       ":root {", "  color-scheme: light dark;"]
for k, (lt, dk, use) in tokens.items():
    css.append(f"  --ra-{k}: light-dark({lt}, {dk}); /* {use} */")
css += ["", "  /* Brand core: logo and artwork only. Ember is for shapes, never small text on Paper. */",
        f"  --ra-brand-ink: {INK};", f"  --ra-brand-paper: {PAPER};", f"  --ra-brand-ember: {EMBER};",
        f"  --ra-brand-ember-deep: {EMBER_DEEP};", "",
        '  --ra-font-heading: "Outfit", "Inter", system-ui, sans-serif;',
        '  --ra-font-body: "Inter", system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;',
        '  --ra-font-code: ui-monospace, "SF Mono", "JetBrains Mono", Menlo, Consolas, monospace;', "}",
        ':root[data-theme="light"] { color-scheme: light; }', ':root[data-theme="dark"]  { color-scheme: dark; }', ""]
save('colors/palette.css', "\n".join(css))
tj = {"name": "RSAuth", "version": "1.0",
      "color": {k: {"light": lt, "dark": dk, "usage": u} for k, (lt, dk, u) in tokens.items()},
      "brand": {"ink": INK, "paper": PAPER, "ember": EMBER, "ember-deep": EMBER_DEEP, "sage": SAGE, "mist": MIST},
      "font": {"heading": "Outfit 600", "body": "Inter 400/500", "code": "ui-monospace stack"},
      "contrast": {c[0]: {"light_on_canvas": c[1], "light_on_surface": c[2], "dark_on_canvas": c[3], "dark_on_surface": c[4]} for c in checks}}
save('colors/tokens.json', json.dumps(tj, indent=2) + "\n")

# palette swatch image
sw = ''.join(f'<rect x="{40 + i * 200}" y="40" width="180" height="180" rx="24" fill="{c}" stroke="#DCE3E8"/>'
             for i, c in enumerate([INK, PAPER, EMBER, EMBER_DEEP, SAGE, MIST]))
png(svg(f'<rect width="1260" height="260" fill="#FFFFFF"/>{sw}', 1260, 260), 'colors/palette.png', 1260, 260)

json.dump({"checks": checks, "brand": brand, "tokens": tokens}, open('/tmp/kit-contrast.json', 'w'), indent=1)
print(json.dumps({"checks": checks, "brand": brand}, indent=1))
