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


if __name__ == "__main__":
    unittest.main()
