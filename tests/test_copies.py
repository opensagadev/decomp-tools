import importlib
import struct
import sys
import types
import unittest
from unittest.mock import patch

try:
    import capstone
except ImportError:
    capstone = None


def function(address, target, variable=0x812340):
    """mov eax, [variable]; call target; ret"""
    return b"\xa1" + struct.pack("<I", variable) + b"\xe8" + struct.pack("<i", target - address - 10) + b"\xc3"


@unittest.skipUnless(capstone, "capstone is missing")
class CopiesTests(unittest.TestCase):
    def setUp(self):
        match = types.ModuleType("match")
        match.MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        modules = patch.dict(sys.modules, {"match": match})
        modules.start()
        self.addCleanup(modules.stop)
        sys.modules.pop("annotated.copies", None)
        self.copies = importlib.import_module("annotated.copies")
        self.addCleanup(sys.modules.pop, "annotated.copies", None)

    def test_copies_may_call_different_functions_but_not_read_different_globals(self):
        code = {0x401000: function(0x401000, 0x402000), 0x401100: function(0x401100, 0x403000),
                0x401200: function(0x401200, 0x402000, 0x812344)}
        self.assertEqual(self.copies.groups(code, {0x401000}), [(11, 11, [0x401000, 0x401100])])
        self.assertEqual(self.copies.groups(code, {0x401000}, addresses=True), [(22, 11, [0x401000, 0x401100, 0x401200])])

    def test_a_group_that_is_written_is_left_out(self):
        code = {address: function(address, 0x402000) for address in (0x401000, 0x401100)}
        self.assertEqual(self.copies.groups(code, set(code)), [])


if __name__ == "__main__":
    unittest.main()
