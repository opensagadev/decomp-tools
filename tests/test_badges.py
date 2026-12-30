import colorsys
from pathlib import Path
import tempfile
import unittest
from xml.etree import ElementTree

from report import badges, readme

NS = "{http://www.w3.org/2000/svg}"


def contrast(background, text):
    """WCAG contrast ratio between two (r, g, b) colours of 0..255 channels."""
    def luminance(rgb):
        r, g, b = (badges.srgb_linear(channel) for channel in rgb)
        return 0.2126 * r + 0.7152 * g + 0.0722 * b
    lighter, darker = sorted((luminance(background), luminance(text)), reverse=True)
    return (lighter + 0.05) / (darker + 0.05)


class ColourTests(unittest.TestCase):
    @staticmethod
    def hue(value):
        return colorsys.rgb_to_hls(*(channel / 255 for channel in bytes.fromhex(badges.color(value))))[0] * 360

    def test_stops_are_shields_named_colours(self):
        for value, color in ((0, "e05d44"), (50, "e05d44"), (80, "fe7d37"), (100, "44cc11"),
                             (99.9996, badges.color(99.999))):  # displayed as 99.999
            with self.subTest(value=value):
                self.assertEqual(badges.color(value), color)
        self.assertEqual({badges.color(step / 10) for step in range(501)}, {"e05d44"})

    def test_hue_rises_from_50(self):
        hues = [self.hue(step / 10) for step in range(500, 1001)]
        # Rounding to 8-bit channels moves a hue by a fraction of a degree, no more.
        for lower, higher in zip(hues, hues[1:]):
            self.assertGreater(higher, lower - 0.5)
        key = [self.hue(value) for value in (50, 65, 80, 90, 95, 100)]
        self.assertEqual(key, sorted(set(key)))

    def test_orange_to_green_passes_through_yellow(self):
        # OKLCH along the shorter hue arc keeps the chroma up; OKLab would go through olive.
        r, g, b = bytes.fromhex(badges.color(90))
        self.assertTrue(r > 0xb0 and g > 0x90 and b < 0x20, badges.color(90))

    def test_text_stays_readable(self):
        for step in range(1001):
            with self.subTest(value=step / 10):
                self.assertGreaterEqual(contrast(bytes.fromhex(badges.color(step / 10)), badges.TEXT), 4.5)
        self.assertEqual(contrast((255, 255, 255), (0, 0, 0)), 21)


class SvgTests(unittest.TestCase):
    def test_layout_follows_shields_for_the_badge(self):
        root = ElementTree.fromstring(badges.svg("fuzzy code match", "94.207%", "ffc200"))
        self.assertEqual((root.get("width"), root.get("height")), ("232", "28"))
        self.assertEqual(root.get("aria-label"), "FUZZY CODE MATCH: 94.207%")
        self.assertEqual(root.find(NS + "title").text, "FUZZY CODE MATCH: 94.207%")
        label_rect, message_rect = root.iter(NS + "rect")
        self.assertEqual((label_rect.get("width"), label_rect.get("fill")), ("148", "#555"))
        self.assertEqual((message_rect.get("x"), message_rect.get("width"), message_rect.get("fill")),
                         ("148", "84", "#ffc200"))
        label, message = root.iter(NS + "text")
        # badge-maker: (anafanafo width | 0) + 1.25 per character, centred, at ten times the scale.
        self.assertEqual((label.text, label.get("textLength"), label.get("x"), label.get("fill")),
                         ("FUZZY CODE MATCH", "1240", "740", None))
        self.assertEqual((message.text, message.get("textLength"), message.get("x"), message.get("fill"),
                          message.get("font-weight")), ("94.207%", "597.5", "1900", "#1a1a1a", "bold"))


class ReadmeTests(unittest.TestCase):
    shown = [badges.percent("exact", "exact match", 99.9996), badges.count("functions", "functions matched", 1164, 14000)]

    def test_messages(self):
        # 100.000 is shown only when nothing is missing.
        self.assertEqual([b.message for b in self.shown], ["99.999%", "1,164 / 14,000"])
        self.assertEqual(badges.percent("exact", "exact match", 100).message, "100.000%")

    def test_readme_has_the_size_of_the_file(self):
        image = badges.image(self.shown[0])
        root = ElementTree.fromstring(badges.files(self.shown)["docs/badges/exact.svg"])
        self.assertEqual(image, '<img src="docs/badges/exact.svg" alt="exact match: 99.999%" '
                                f'width="{root.get("width")}" height="28">')

    def test_replace_needs_one_pair_of_markers(self):
        text = "a\n<!-- x -->\nold\n<!-- /x --> b\n"
        self.assertEqual(badges.replace(text, "x", "new"), "a\n<!-- x -->\nnew<!-- /x --> b\n")
        for broken in ("a", text + text):
            with self.assertRaisesRegex(ValueError, "one x marker"):
                badges.replace(broken, "x", "new")

    def test_write_and_stale(self):
        with tempfile.TemporaryDirectory() as folder:
            root, texts = Path(folder), badges.files(self.shown)
            self.assertEqual(badges.write(root, texts), list(texts))
            self.assertEqual(badges.stale(root, texts), [])
            extra = root / "docs/badges/old.svg"
            extra.write_text("")
            self.assertEqual(badges.stale(root, texts), ["docs/badges/old.svg"])
            self.assertEqual(badges.write(root, texts), [])


class NumbersTests(unittest.TestCase):
    NUMBERS = {"fuzzy_coverage_percent": 100.0, "exact_match_percent": 99.9999, "exact_match_bytes": 9, "total_bytes": 10,
               "exact_code_bytes": 5, "code_bytes": 5, "exact_data_bytes": 4, "data_bytes": 5, "functions": 3, "exact_functions": 2,
               "different_functions": 1, "unwritten_functions": 0, "library_functions": 1, "exact_library_functions": 1}

    def test_a_readme_gets_the_numbers_that_the_game_has(self):
        text = "# Game\n<!-- progress -->\n<!-- /progress -->\nmore\n"
        files = readme.files(text, self.NUMBERS, "[build]")
        self.assertEqual(sorted(files), ["README.md", *(f"docs/badges/{name}.svg" for name in ("exact", "functions", "fuzzy"))])
        self.assertIn("99.999%", files["README.md"])  # never more than there is
        self.assertIn("> [build]\n", files["README.md"])
        self.assertIn("1 are written but not exact.", files["README.md"])
        self.assertNotIn("Whole exe", files["README.md"])
        whole = self.NUMBERS | {"exact_functions": 3, "executable_bytes": 4, "executable_matched_bytes": 4,
                                "executable_match_percent": 100.0}
        self.assertEqual(sorted(readme.files(text, whole))[1:], [f"docs/badges/{name}.svg" for name in ("exact", "executable", "fuzzy")])
        self.assertIn("identity of the PDB file.\n", readme.files(text, whole)["README.md"])
        self.assertNotIn("PDB", readme.files(text, whole, stamped=False)["README.md"])
        self.assertIn("low until the end", readme.files(text, whole | {"exact_functions": 2})["README.md"])


if __name__ == "__main__":
    unittest.main()
