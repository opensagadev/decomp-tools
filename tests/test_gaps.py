"""The object that stands in for what a program still lacks (vc8/gaps.py)."""
from pathlib import Path
import tempfile
import unittest

from vc8 import coff, gaps

VARIABLE, POINTER, CALLED = "?count@@3HA", "?hook@@3P6AXH@ZA", "?Draw@@YAXXZ"


class GapsTests(unittest.TestCase):
    def test_names_the_linker_did_not_find(self):
        said = ('a.obj : error LNK2019: unresolved external symbol "void __cdecl Draw(void)" (?Draw@@YAXXZ) referenced in '
                'function _main\nb.obj : error LNK2001: unresolved external symbol _count\n'
                'c.obj : error LNK2001: unresolved external symbol _count\n')
        self.assertEqual(gaps.unresolved(said), [CALLED, "_count"])

    def test_each_name_gets_the_stand_in_of_its_kind(self):
        rows = [(0x1000, "_old"), (0x1000, "_new"), (0x1010, "_unwritten"), (0x9000, "_data")]
        missing = ["_old", "_unwritten", "_data", VARIABLE, POINTER, CALLED, "_called", "_other", "?Sleep@@YGXK@Z",
                   "__imp_?Beep@@YGHKK@Z", "__imp__Lost@4"]
        self.assertEqual(
            gaps.sort_out(missing, rows, {"_new"}, {"_called"}, 0x8000, {"_Sleep@4", "__imp__Beep@8"}),
            ({"_old": "_new", "?Sleep@@YGXK@Z": "_Sleep@4", "__imp_?Beep@@YGHKK@Z": "__imp__Beep@8"},
             ["_unwritten", CALLED, "_called"], {"_data": 0x9000, VARIABLE: None, POINTER: None, "_other": None}))

    def test_the_object_has_every_name(self):
        variables = {"_a": 0x9004, "_same": 0x9004, "_b": 0x9010, "_c": None}
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "gaps.obj"
            path.write_bytes(gaps.stand_ins({"_old": "_new"}, [CALLED, "_f"], variables))
            made = coff.parse(path)
        found = {s.name: s for s in made.symbols}
        code = made.sections[0]
        self.assertEqual((found["@feat.00"].value, found["@feat.00"].section_idx, found["@feat.00"].storage_class), (1, -1, 3))
        self.assertEqual([found[name].section_idx for name in (CALLED, "_f", "_a", "_c", "_old", "_new")], [1, 1, 3, 3, 0, 0])
        self.assertEqual(found["_a"].value, found["_same"].value)
        self.assertEqual(found["_b"].value - found["_a"].value, 12)
        self.assertGreater(found["_c"].value, found["_b"].value)
        self.assertEqual(found["_old"].storage_class, 105)
        self.assertEqual([r.symbol.name for r in code.relocations], [gaps.REPORT, "$names", "$names"])
        at = found["_f"].value  # push NAME; jmp the code that reports it
        self.assertEqual(code.content[at], 0x68)
        self.assertEqual(at + 10 + int.from_bytes(code.content[at + 6:at + 10], "little", signed=True), 0)
        text = made.sections[1].content[int.from_bytes(code.content[at + 1:at + 5], "little"):]
        self.assertTrue(text.startswith(b"not written yet: _f\n\0"))


if __name__ == "__main__":
    unittest.main()
