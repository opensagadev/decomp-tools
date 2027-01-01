import collections
import importlib
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import patch

try:
    import capstone
except ImportError:
    capstone = None


@unittest.skipUnless(capstone, "capstone is missing")
class MacTests(unittest.TestCase):
    def setUp(self):
        match = types.ModuleType("match")
        match.ROOT = Path("game")
        modules = patch.dict(sys.modules, {"match": match, "annotated.identity": types.ModuleType("annotated.identity")})
        modules.start()
        self.addCleanup(modules.stop)
        sys.modules.pop("annotated.mac", None)
        self.mac = importlib.import_module("annotated.mac")

    def test_names(self):
        mac = self.mac
        self.assertEqual(mac.plain("_NuVecAdd"), "NuVecAdd")
        self.assertEqual(mac.plain("__Z8NuVecAddP7nuvec_sS0_"), "NuVecAdd")
        self.assertEqual(mac.plain("__ZN9NetClient6UpdateEf"), "NetClient::Update")
        self.assertEqual(mac.plain("__ZNK3Net6Client4SizeEv"), "Net::Client::Size")
        self.assertEqual(mac.plain("__ZN9NetClientC1Ev"), "NetClient::NetClient")
        self.assertEqual(mac.plain("__ZN9NetClientD0Ev"), "NetClient::~NetClient")
        shown = mac.name_of(lambda key: key)
        self.assertEqual(shown("int __cdecl Class::Method(struct a *, int)"), "Class::Method")
        self.assertEqual(shown("_memset (0x00401000)"), "memset")
        self.assertEqual(shown("[Sleep]"), "Sleep")

    def test_counts_and_marks(self):
        mac = self.mac
        features = {"calls": {"Draw": 2, ("indirect", "[reg+0x4]"): 1},
                    "globals": {("World", 4, "read", False): 1, (("const", b"\0\0\0\x3f"), 4, "read", False): 1},
                    "fields": {(0x10, 4, "write"): 1, ("lea", 8): 3}}
        found = mac.counted(features, str)
        self.assertEqual(found, {("calls", "Draw"): 2, ("calls", "a pointer"): 1, ("uses", "World"): 1, ("uses", "0.5"): 1,
                                 ("writes", "field +0x10"): 1})
        original, ours = (collections.Counter({("calls", "Draw"): n}) for n in (3, 1))
        self.assertIn((True, "calls Draw: Mac 2, original 3, ours 1"), mac.rows(found, original, ours))
        self.assertIn((False, "calls a pointer: Mac 1, original 0, ours 0"), mac.rows(found, original, ours))
        self.assertIn((False, "calls Draw: Mac 2, original 3"), mac.rows(found, original, None))


if __name__ == "__main__":
    unittest.main()
