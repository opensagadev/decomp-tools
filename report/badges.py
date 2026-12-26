"""The badges at the top of a game's README: SVG files in the repository, in one style.

    from report import badges
    shown = [badges.percent("exact", "exact match", 60.5), badges.count("functions", "functions matched", 1164, 14000)]
    texts = badges.files(shown)                          # {"docs/badges/exact.svg": SVG text, ...}
    readme = badges.replace(readme, "progress", badges.images(shown))

The game says which badges it has and what the numbers are. The names in use, for the same number in every game:
"fuzzy match" and "exact match" (shares of all code, by size), "functions matched" and "layout match" (by count).
The look is shields.io's for-the-badge, so a build badge from there fits beside them with style=for-the-badge.
"""
import functools
import math
import re
from typing import NamedTuple

FOLDER = "docs/badges"


class Badge(NamedTuple):
    name: str       # of the file, without .svg
    label: str
    message: str
    share: float    # percent: the colour


def percent(name, label, value):
    return Badge(name, label, f"{shown_percent(value):.3f}%", value)


def count(name, label, done, total):
    """A badge that says `done / total`."""
    return Badge(name, label, f"{done:,} / {total:,}", 100 * done / total if total else 0)


def files(badges):
    """{path in the repository: SVG text}"""
    return {f"{FOLDER}/{b.name}.svg": svg(b.label, b.message, color(b.share)) for b in badges}


def image(badge):
    """The badge in a README."""
    width = re.match(r'<svg [^>]*width="([^"]+)"', svg(badge.label, badge.message, "")).group(1)
    return f'<img src="{FOLDER}/{badge.name}.svg" alt="{badge.label}: {badge.message}" width="{width}" height="28">'


def images(badges):
    return " ".join(map(image, badges))


def replace(text, marker, block):
    """`text` with `block` between <!-- marker --> and <!-- /marker -->, which it must have once."""
    text, found = re.subn(f"(<!-- {marker} -->\n?).*?(<!-- /{marker} -->)", lambda m: m[1] + block + m[2], text, flags=re.S)
    if found != 1:
        raise ValueError(f"README must have one {marker} marker pair")
    return text


def write(root, texts):
    """Write {path in the repository: text}; the paths that changed."""
    changed = [name for name in stale(root, texts) if name in texts]
    for name in changed:
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(texts[name], encoding="utf-8")
    return changed


def stale(root, texts):
    """The paths whose file differs from `texts`, and the badges of the folder that are not in it."""
    old = [name for name, text in texts.items()
           if not (root / name).is_file() or (root / name).read_text(encoding="utf-8") != text]
    return old + [name for path in sorted((root / FOLDER).glob("*.svg"))
                  if (name := path.relative_to(root).as_posix()) not in texts]


def srgb_linear(channel):
    channel /= 255
    return channel / 12.92 if channel <= 0.04045 else ((channel + 0.055) / 1.055) ** 2.4


def oklch_to_srgb(lightness, chroma, hue):
    """(r, g, b) of 0..255 channels for an OKLCH colour, or None outside the sRGB gamut."""
    a, b = chroma * math.cos(math.radians(hue)), chroma * math.sin(math.radians(hue))
    l = (lightness + 0.3963377774 * a + 0.2158037573 * b) ** 3
    m = (lightness - 0.1055613458 * a - 0.0638541728 * b) ** 3
    s = (lightness - 0.0894841775 * a - 1.2914855480 * b) ** 3
    linear = (4.0767416621 * l - 3.3077115913 * m + 0.2309699292 * s,
              -1.2684380046 * l + 2.6097574011 * m - 0.3413193965 * s,
              -0.0041960863 * l - 0.7034186147 * m + 1.7076147010 * s)
    if min(linear) < -1e-9 or max(linear) > 1 + 1e-9:
        return None
    return tuple(round(255 * (12.92 * c if c <= 0.0031308 else 1.055 * max(c, 0) ** (1 / 2.4) - 0.055))
                 for c in linear)


# One text colour on every message (shields forces white text on darker colours).
TEXT = (0x1a, 0x1a, 0x1a)
# A perceptual gradient over shields' named colours: (percent, colour) stops, red up to
# 50 %, orange at 80 %, brightgreen at 100 % (97ca00 for shields' plain green), linear in
# the percentage between them and interpolated in OKLCH along the shorter hue arc, so
# orange runs to green through yellow rather than through olive.
STOPS = ((50, "e05d44"), (80, "fe7d37"), (100, "44cc11"))


def srgb_to_oklch(rgb):
    """(lightness, chroma, hue in degrees) of an (r, g, b) colour of 0..255 channels."""
    r, g, b = (srgb_linear(channel) for channel in rgb)
    l, m, s = (value ** (1 / 3) for value in (0.4122214708 * r + 0.5363325363 * g + 0.0514459929 * b,
                                             0.2119034982 * r + 0.6806995451 * g + 0.1073969566 * b,
                                             0.0883024619 * r + 0.2817188376 * g + 0.6299787005 * b))
    a = 1.9779984951 * l - 2.4285922050 * m + 0.4505937099 * s
    b = 0.0259040371 * l + 0.7827717662 * m - 0.8086757660 * s
    return (0.2104542553 * l + 0.7936177850 * m - 0.0040720468 * s, math.hypot(a, b),
            math.degrees(math.atan2(b, a)) % 360)


@functools.lru_cache(maxsize=None)
def color(value):
    """Hex colour (RRGGBB, no '#') for a percentage badge, from the value as the badge displays it.

    The colour runs through STOPS (flat before the first and after the last), with
    the chroma reduced where the interpolation leaves the sRGB gamut.
    """
    shown = min(max(shown_percent(value), 0), 100)
    if shown <= STOPS[0][0]:
        return STOPS[0][1]
    for (low, low_color), (high, high_color) in zip(STOPS, STOPS[1:]):
        if shown <= high:
            t = (shown - low) / (high - low)
            first, second = (srgb_to_oklch(bytes.fromhex(color)) for color in (low_color, high_color))
            hue_step = (second[2] - first[2] + 180) % 360 - 180
            lightness, chroma = (a + (b - a) * t for a, b in zip(first[:2], second[:2]))
            hue = first[2] + hue_step * t
            while (rgb := oklch_to_srgb(lightness, chroma, hue)) is None:
                chroma -= 0.001
            return bytes(rgb).hex()
    return STOPS[-1][1]


# Character widths of Verdana 10px from anafanafo 2.0.0 (the table shields' badge-maker
# measures with), for the characters the badges use.
VERDANA_10PX_WIDTHS = {
    "bold": dict(zip(" %.,/0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ", (
        3.42, 12.72, 3.61, 3.61, 6.9, *[7.11] * 10,
        7.76, 7.62, 7.24, 8.3, 6.83, 6.5, 8.11, 8.37, 5.46, 5.55, 7.71, 6.37, 9.48,
        8.47, 8.5, 7.33, 8.5, 7.82, 7.1, 6.82, 8.12, 7.64, 11.28, 7.64, 7.37, 6.92))),
    "normal": dict(zip(" %.,/0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ", (
        3.52, 10.76, 3.64, 3.64, 4.54, *[6.36] * 10,
        6.84, 6.86, 6.98, 7.71, 6.32, 5.75, 7.75, 7.51, 4.21, 4.55, 6.93, 5.57, 8.43,
        7.48, 7.87, 6.03, 7.87, 6.95, 6.84, 6.16, 7.32, 6.84, 9.89, 6.85, 6.15, 6.85))),
}


def shown_percent(value):
    """A percentage as the badges show it: three decimals, and 100.000 only when nothing is missing
    (99.9996 reads 99.999, not 100.000)."""
    return min(float(f"{value:.3f}"), 99.999) if value < 100 else 100.0


def svg_number(value):
    return f"{round(value, 2):g}"


def svg(label, message, fill):
    """SVG text of a for-the-badge style badge, laid out as shields' badge-maker 6.0.0 does it.

    Widths come from VERDANA_10PX_WIDTHS (truncated to whole pixels, plus 1.25 letter
    spacing per character) and each text carries textLength, so the result does not
    depend on the viewer's fonts. The message is TEXT on `fill`; the label sits in
    white on shields' grey.
    """
    label, message = label.upper(), message.upper()

    def width(text, weight):
        return int(sum(VERDANA_10PX_WIDTHS[weight][char] for char in text)) + 1.25 * len(text)
    # Whole-pixel rectangles (shields keeps the fraction) so the README can give the size.
    label_width = math.ceil(24 + width(label, "normal"))
    message_width = math.ceil(24 + width(message, "bold"))
    accessible = f"{label}: {message}"
    texts = (f'<text transform="scale(.1)" x="{svg_number(10 * label_width / 2)}" y="175" '
             f'textLength="{svg_number(10 * width(label, "normal"))}">{label}</text>'
             f'<text transform="scale(.1)" x="{svg_number(10 * (label_width + message_width / 2))}" y="175" '
             f'textLength="{svg_number(10 * width(message, "bold"))}" fill="#{bytes(TEXT).hex()}" '
             f'font-weight="bold">{message}</text>')
    rects = (f'<rect width="{label_width}" height="28" fill="#555"/>'
             f'<rect x="{label_width}" width="{message_width}" height="28" fill="#{fill}"/>')
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{label_width + message_width}" '
            f'height="28" role="img" aria-label="{accessible}"><title>{accessible}</title>'
            f'<g shape-rendering="crispEdges">{rects}</g>'
            '<g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" '
            f'text-rendering="geometricPrecision" font-size="100">{texts}</g></svg>\n')
