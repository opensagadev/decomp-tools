"""The parts of annotated/ that need neither a compiler nor an original. Its modules import the game's own."""
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

import annotated


def game_modules(root):
    """Stand-ins for the modules that a game has in tools/."""
    match = types.ModuleType("match")
    match.ROOT, match.SRC, match.BUILD, match.MODULE = root, root / "src", root / "build", "GAME"
    names = ("brief", "coff", "fuzzy", "manifest", "reloccheck", "targets")
    return {"match": match, **{name: types.ModuleType(name) for name in names}}


class AnnotatedTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        before = {name for name in sys.modules if name.startswith("annotated.")}
        modules = patch.dict(sys.modules, game_modules(Path(folder.name)))
        modules.start()
        self.addCleanup(modules.stop)
        self.assertFalse(before, "a module of annotated/ was imported without the stand-ins")

    def test_unknown_tool_lists_the_tools_of_all_packages(self):
        with self.assertRaises(SystemExit) as stop:
            annotated.run(None, ["nothing"])
        for name in ("permute", "whyline", "oddscan"):
            self.assertIn(name, str(stop.exception))

    def test_a_retyped_local_may_not_lose_bits_or_its_sign(self):
        from annotated import permute
        site = lambda note, kind="int_type": types.SimpleNamespace(note=note, kind=kind)
        self.assertTrue(permute.loses_bits(site("count i32->i16"), "count = 1;"))
        self.assertTrue(permute.loses_bits(site("count i32->u32", "signedness"), "if (count < 0) return;"))
        self.assertFalse(permute.loses_bits(site("count i16->i32"), "if (count < 0) return;"))
        self.assertFalse(permute.loses_bits(site("count i32->i16", "commute"), "count = 1;"))

    def test_cookie_is_the_helper_of_that_name(self):
        from annotated import game
        sample = type("Sample", (game.Game,), {"helpers": {0x401000: "_memset", 0x402000: "@__security_check_cookie@4"}})
        self.assertEqual(sample().cookie, 0x402000)

    def test_code_chars_skips_comments_and_literals(self):
        from annotated import attempt
        text = 'a /* { */ "}" b // {\n;'
        self.assertEqual("".join(c for _, c in attempt.code_chars(text)).split(), ["a", "b", ";"])


if __name__ == "__main__":
    unittest.main()
