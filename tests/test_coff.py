import struct
from pathlib import Path
import tempfile
import unittest

from compare import samples
from vc8 import coff


class CoffTests(unittest.TestCase):
    def parse(self, data):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "a.obj"
            path.write_bytes(data)
            return coff.parse(path)

    def test_reads_sections_symbols_and_relocations(self):
        code = b"\xe8\0\0\0\0\xc3"
        parsed = self.parse(samples.coff_bytes(code, [(1, "_g", coff.REL32)]))
        section = parsed.sections[0]
        self.assertEqual((section.name, bytes(section.content[:6])), (".text", code))
        self.assertEqual([(r.address, r.type) for r in section.relocations], [(1, coff.REL32)])
        self.assertEqual(section.relocations[0].symbol.name, "_g")

    def test_pointer_without_a_size_is_four_bytes(self):
        pointer = struct.pack("<HII", 0x1002, 0x74, 0)
        self.assertEqual(coff._type(0x1000, {0x1000: pointer}, {}), (4, None))

    def test_visual_cpp_2003_keeps_the_lines_among_the_symbols(self):
        def symbol(name, section, kind, storage, *more):
            return struct.pack("<8sIhHBB", name, 0, section, kind, storage, len(more)) + b"".join(more)
        table = b"".join((
            symbol(b".file", -2, 0, coff.FILE, b"a.cpp".ljust(18, b"\0")),
            symbol(b"_f", 1, coff.FUNCTION, coff.EXTERNAL),
            symbol(b"$L1", 1, coff.FUNCTION, coff.STATIC),
            symbol(b"_handler", 2, coff.FUNCTION, coff.STATIC),
            symbol(b".bf", 1, 0, coff.BLOCK, struct.pack("<IH12x", 0, 7))))
        parsed = self.parse(struct.pack("<HHIIIHH", 0x14c, 0, 0, 20, len(table) // 18, 0, 0) + table + struct.pack("<I", 4))
        self.assertEqual({s.name: at for s, at in coff.source_lines(parsed).items()}, {"_f": ("a.cpp", 7)})

    def test_unpooled_literals_are_named_by_what_they_hold(self):
        symbols = [coff.Symbol(f"$SG{number}", at, 1, 0, coff.STATIC) for number, at in ((90, 8), (89, 4), (88, 0))]
        names = coff.literal_names(symbols, [b"ab\0\0cd\0\0ab\0"])
        first, second, third = (names[s] for s in symbols)
        self.assertEqual((first[:3], first[-2:], third[-2:]), ("$SG", ".0", ".1"))
        self.assertEqual(first[:-2], third[:-2])
        self.assertNotEqual(first[:-2], second[:-2])
        renumbered = [s._replace(name="$SG7" + s.name[3:]) for s in symbols]
        self.assertEqual(list(coff.literal_names(renumbered, [b"ab\0\0cd\0\0ab\0"]).values()), [first, second, third])

    def test_unwind_code_of_visual_cpp_2003_is_named_after_its_function(self):
        rows = (("$L90", 8, 1), ("$L88", 0, 1), ("__ehhandler$_f", 16, 1), ("$L70", 0, 2),
                ("$L95", 24, 1), ("__ehhandler$_g", 32, 1))
        symbols = [coff.Symbol(name, at, section, coff.FUNCTION, coff.STATIC) for name, at, section in rows]
        named = {s.name: name for s, name in coff.funclet_names(symbols).items()}
        self.assertEqual(named, {"$L88": "__unwindfunclet$_f$0", "$L90": "__unwindfunclet$_f$1",
                                 "$L95": "__unwindfunclet$_g$0"})

    def test_exception_tables_of_visual_cpp_2003_are_named_after_their_function(self):
        rows = (("_f", 0, 1, coff.FUNCTION), ("__ehhandler$_g", 21, 2, coff.FUNCTION), ("$T9", 8, 3, 0), ("$T8", 0, 3, 0),
                ("$T7", 0, 4, 0))
        symbols = {name: coff.Symbol(name, at, section, kind, coff.STATIC) for name, at, section, kind in rows}
        uses = {1: [(3, symbols["$T7"])], 2: [(22, symbols["$T9"])]}
        named = {s.name: name for s, name in coff.table_names(symbols.values(), lambda section: uses.get(section, [])).items()}
        self.assertEqual(named, {"$T7": "__sehtable$_f", "$T9": "__ehfuncinfo$_g", "$T8": "__unwindtable$_g"})

    def test_symbol_records_without_a_length_fill_the_section(self):
        glob = coff.Symbol("_glob", 0, 1, 0, coff.EXTERNAL)
        record = struct.pack("<HHIIH", 17, 0x110D, 0x40, 0, 0) + b"glob\0"
        for length in (0, len(record)):
            data = struct.pack("<III", 4, 0xF1, length) + record
            section = coff.Section(".debug$S", data, [coff.Reloc(4 + 8 + 8, glob, coff.SECREL)], 0, 0)
            self.assertEqual(coff.data_types(coff.Object([section], [glob])), {glob: (4, coff.REAL32)})


if __name__ == "__main__":
    unittest.main()
