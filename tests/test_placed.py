"""Our code at its address in the original (vc8/placed.py), and its hash (compare/recorded.py)."""
from pathlib import Path
import struct
import tempfile
from types import SimpleNamespace
import unittest

from compare import recorded
from vc8 import coff
from vc8.placed import Addresses, Piece, is_constant, is_published, thunk

F = coff.Symbol("_f", 4, 1, 32, coff.EXTERNAL)
LABEL = coff.Symbol("$L1", 6, 1, 0, coff.STATIC)
CALLED = coff.Symbol("_called", 0, 0, 32, coff.EXTERNAL)
OWN = coff.Symbol("_own", 0, 2, 0, coff.STATIC)
FLOAT = coff.Symbol("__real@3f800000", 0, 3, 0, coff.EXTERNAL)


def piece(*relocations):
    """A function 4 bytes into its section, with an operand for each (symbol, type, addend)."""
    code = b"".join(b"\x90" + struct.pack("<i", addend) for _, _, addend in relocations)
    relocs = [coff.Reloc(4 + 5 * i + 1, symbol, kind) for i, (symbol, kind, _) in enumerate(relocations)]
    section = coff.Section(".text", bytes(4) + code, relocs, 0, 0)
    return Piece(SimpleNamespace(secs=[section]), "a.cpp", F, 0x1000, len(code))


def rows(*entries):
    return [{"address": address, "symbol": symbol} for address, symbol in entries]


class PlacedTests(unittest.TestCase):
    MAP = Addresses(rows((0x2000, "_called"), (0x3000, "a.cpp:_own"), (0x4000, "b.cpp:_own"), (0x5000, "__real@3f800000")))

    def operands(self, code):
        return [struct.unpack_from("<I", code, i + 1)[0] for i in range(0, len(code), 5)]

    def test_every_address_is_filled_in(self):
        ours = piece((CALLED, coff.REL32, 0), (OWN, coff.DIR32, 8), (FLOAT, coff.DIR32, 0), (LABEL, coff.DIR32, 0))
        filled = ours.filled(self.MAP.find)
        self.assertEqual(self.operands(filled), [0x2000 - 0x1005, 0x3008, 0x5000, 0x1002])
        self.assertEqual(ours.named_by(filled), {"_called": 0x2000, "a.cpp:_own": 0x3000, "__real@3f800000": 0x5000})
        self.assertIsNone(ours.named_by(b"\xcc" + filled[1:]))

    def test_an_anonymous_namespace_is_named_alike_in_every_checkout(self):
        known = Addresses(rows((0x2000, "?f@?A0x@@YAXXZ")))
        for path in ("0123abcd", "89abcdef"):
            called = coff.Symbol(f"?f@?A0x{path}@@YAXXZ", 0, 0, 32, coff.EXTERNAL)
            self.assertEqual(known.find("a.cpp", called), 0x2000)

    def test_the_exception_list_stands_at_zero(self):
        self.assertEqual(self.MAP.find("a.cpp", coff.Symbol("__except_list", 0, 0, 0, coff.EXTERNAL)), 0)

    def test_a_call_goes_through_the_thunk(self):
        thunk = Addresses(rows((0x2000, "_called"), (0x100a, "@ILT+5(_called)")))
        self.assertEqual(self.operands(piece((CALLED, coff.DIR32, 0)).filled(thunk.find)), [0x100a])

    def test_a_function_calls_itself_through_its_thunk_if_it_has_one(self):
        ours = piece((F, coff.REL32, 0))
        direct, through = rows((0x1000, F.name)), rows((0x1000, F.name), (0x100a, f"@ILT+5({F.name})"))
        self.assertEqual(self.operands(ours.filled(Addresses(direct).find)), [0x1000 - 0x1005 & 0xffffffff])
        self.assertEqual(self.operands(ours.filled(Addresses(through).find)), [0x100a - 0x1005])

    def test_a_librarys_copy_of_a_literal_is_not_ours(self):
        text = coff.Symbol("??_C@_02@ab?$AA@", 0, 2, 0, coff.EXTERNAL)
        ours, theirs = ({"address": a, "symbol": text.name, "unit": unit} for a, unit in ((0x2000, ""), (0x3000, "x.lib:a.obj")))
        self.assertEqual(Addresses([ours, theirs]).find("a.cpp", text), 0x2000)
        self.assertEqual(Addresses([theirs]).find("a.cpp", text), 0x3000)

    def test_a_thunk_jumps_to_its_function(self):
        self.assertEqual(thunk(0x100a, 0x2000), b"\xe9\xf1\x0f\0\0")
        self.assertEqual(thunk(0x2000, 0x100a), b"\xe9\x05\xf0\xff\xff")

    def test_a_name_needs_one_address(self):
        for at in ((), (0x2000, 0x6000)):
            with self.assertRaises(LookupError):
                piece((CALLED, coff.DIR32, 0)).filled(Addresses(rows(*((a, "_called") for a in at))).find)

    def test_the_compilers_second_name_of_a_destructor(self):
        destructor = coff.Symbol("??_EThing@@UAEPAXI@Z", 0, 0, 32, coff.EXTERNAL)
        self.assertEqual(Addresses(rows((0x2000, "??_GThing@@UAEPAXI@Z"))).find("a.cpp", destructor), 0x2000)

    def test_a_literal_without_pooling_belongs_to_its_file(self):
        text = coff.Symbol("$SG12345678.0", 0, 2, 0, coff.STATIC)
        known = Addresses(rows((0x2000, "a.cpp:$SG12345678.0"), (0x3000, "b.cpp:$SG12345678.0")))
        self.assertEqual(known.find("a.cpp", text), 0x2000)
        for name in ("$SG12345678.0", "a.cpp:$SG12345678.0", "??_C@_02@ab?$AA@", "__real@3f800000"):
            self.assertTrue(is_constant(name) and is_published(name))
        self.assertTrue(is_published("@ILT+5(_f)"))
        self.assertFalse(is_published("a.cpp:_own") or is_constant("__imp__f"))

    def test_the_lengths_of_both_files(self):
        with tempfile.TemporaryDirectory() as folder:
            for text in ("address,size,sha256\n0x00001000,8,ab\n0x00001000,12,cd\n", "# addr\tlen\n1000\t8\tab\t\t\n1000\t12\tcd\t\t\n"):
                path = Path(folder) / "hashes"
                path.write_text(text)
                self.assertEqual(recorded.lengths(path), {0x1000: [8, 12]})


if __name__ == "__main__":
    unittest.main()
