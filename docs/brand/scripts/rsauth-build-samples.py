import os, sys
from fontTools.ttLib import TTFont
from fontTools.varLib import instancer
from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen
from fontTools.pens.boundsPen import BoundsPen

OUT = sys.argv[1]; OUTFIT = sys.argv[2]; INTER = sys.argv[3]
os.makedirs(OUT, exist_ok=True)
INK = '#23303A'; PAPER = '#F7F5F0'; EMBER = '#E07A5F'; SAGE = '#6FA287'; MIST = '#DCE3E8'
NIGHT = '#1B242B'; MUTED_L = '#5E6B75'; MUTED_D = '#A7B2BA'

outfit = instancer.instantiateVariableFont(TTFont(OUTFIT), {"wght": 600})
inter = TTFont(INTER)


def text_path(font, s, size, x=0, y=0, tracking=0):
    gs = font.getGlyphSet(); cmap = font.getBestCmap(); upm = font['head'].unitsPerEm
    sc = size / upm; pen = SVGPathPen(gs); bp = BoundsPen(gs); cx = 0
    for ch in s:
        g = cmap[ord(ch)]
        gs[g].draw(TransformPen(pen, (sc, 0, 0, -sc, x + cx * sc, y)))
        gs[g].draw(TransformPen(bp, (sc, 0, 0, -sc, x + cx * sc, y)))
        cx += gs[g].width + tracking
    return pen.getCommands(), cx * sc - tracking * sc, bp.bounds


def svg(body, w=512, h=512, title="RsAuth"):
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w:g} {h:g}" width="{w:g}" height="{h:g}" '
            f'role="img" aria-label="{title}"><title>{title}</title>{body}</svg>\n')


def tile(fill, stroke=None):
    if stroke:
        return f'<rect x="4" y="4" width="504" height="504" rx="124" fill="{fill}" stroke="{stroke}" stroke-width="8"/>'
    return f'<rect width="512" height="512" rx="128" fill="{fill}"/>'


SHIELD = 'M256 92 L396 144 V246 C396 338 334 396 256 426 C178 396 116 338 116 246 V144 Z'

# A: keyhole
def keyhole(fill, dot=None):
    out = (f'<circle cx="256" cy="214" r="70" fill="{fill}"/>'
           f'<path d="M224 250 L202 380 Q200 394 214 394 H298 Q312 394 310 380 L288 250 Z" fill="{fill}"/>')
    if dot:
        out += f'<circle cx="372" cy="140" r="26" fill="{dot}"/>'
    return out

# B: shield with a check
def shield_check(line, check):
    return (f'<path d="{SHIELD}" fill="none" stroke="{line}" stroke-width="32" stroke-linejoin="round"/>'
            f'<path d="M194 258 L238 302 L320 210" fill="none" stroke="{check}" stroke-width="36" '
            f'stroke-linecap="round" stroke-linejoin="round"/>')

# C: padlock
def padlock(body, hole):
    return (f'<path d="M192 238 V196 A64 64 0 0 1 320 196 V238" fill="none" stroke="{body}" stroke-width="36" stroke-linecap="round"/>'
            f'<rect x="146" y="226" width="220" height="176" rx="40" fill="{body}"/>'
            f'<circle cx="256" cy="298" r="24" fill="{hole}"/>'
            f'<rect x="246" y="300" width="20" height="54" rx="10" fill="{hole}"/>')

# D: key
def key(line, center):
    return (f'<g transform="rotate(-45 256 256)">'
            f'<circle cx="166" cy="256" r="68" fill="none" stroke="{line}" stroke-width="36"/>'
            f'<circle cx="166" cy="256" r="24" fill="{center}"/>'
            f'<rect x="226" y="238" width="196" height="36" rx="18" fill="{line}"/>'
            f'<rect x="338" y="256" width="32" height="70" rx="12" fill="{line}"/>'
            f'<rect x="390" y="256" width="32" height="52" rx="12" fill="{line}"/></g>')

# E: "rs" monogram with an ember dot
rs_d, rs_w, rs_b = text_path(outfit, "rs", 300, tracking=-10)
def monogram(color, dot):
    dot_r = 26; gap = 14
    total = rs_w + gap + 2 * dot_r
    x0 = 256 - total / 2
    xh = -rs_b[1]  # x-height above baseline for lowercase
    y = 256 + xh / 2
    return (f'<path transform="translate({x0:.1f} {y:.1f})" d="{rs_d}" fill="{color}"/>'
            f'<circle cx="{x0 + rs_w + gap + dot_r:.1f}" cy="{y - dot_r:.1f}" r="{dot_r}" fill="{dot}"/>')

# F: solid shield with a keyhole, light tile
def shield_keyhole(shield, hole):
    return (f'<path d="{SHIELD}" fill="{shield}" stroke="{shield}" stroke-width="16" stroke-linejoin="round"/>'
            f'<circle cx="256" cy="226" r="46" fill="{hole}"/>'
            f'<path d="M236 250 L222 330 Q220 342 232 342 H280 Q292 342 290 330 L276 250 Z" fill="{hole}"/>')


options = [
    ("a-keyhole", "Keyhole", tile(INK) + keyhole(PAPER, EMBER)),
    ("b-shield-check", "Shield check", tile(INK) + shield_check(PAPER, SAGE)),
    ("c-padlock", "Padlock", tile(INK) + padlock(PAPER, EMBER)),
    ("d-key", "Key", tile(INK) + key(PAPER, EMBER)),
    ("e-monogram", "rs monogram", tile(INK) + monogram(PAPER, EMBER)),
    ("f-shield-keyhole", "Shield keyhole", tile(PAPER, INK) + shield_keyhole(INK, EMBER)),
]

wm_d, wm_w, wm_b = text_path(outfit, "RsAuth", 104, tracking=-6)
cap = -wm_b[1]


def lockup(icon, color):
    ic = 144; gap = 36; sc = ic / 512
    body = f'<g transform="scale({sc:.4f})">{icon}</g>'
    body += f'<path transform="translate({ic + gap} {ic / 2 + cap / 2:.1f})" d="{wm_d}" fill="{color}"/>'
    return svg(body, round(ic + gap + wm_w + 6), ic, title="RsAuth")


for slug, name, icon in options:
    open(os.path.join(OUT, f'rsauth-sample-{slug}.svg'), 'w').write(svg(icon, title=f"RSAuth {name}"))
    open(os.path.join(OUT, f'rsauth-sample-{slug}-lockup.svg'), 'w').write(lockup(icon, INK))
print("ok", wm_w, cap, rs_w)
