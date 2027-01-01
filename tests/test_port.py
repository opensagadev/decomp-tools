"""How annotated/port.py cuts a source file up and which address it gives each function. Neither needs a compiler."""
import importlib
import json
import sys
from unittest.mock import patch

from tests.test_marked import WithGame

SOURCE = """#include "a.h"
#define TWICE(x) \\
    ((x) * 2)

extern "C" {
typedef struct POINT {
    f32 x; // the first; of two
    f32 y;
} POINT;
static i32 table[2] = {1, 2};
}
// what it does { is said here
static i32 Add(i32 a, i32 b) {
    return a + b; /* } */
}
i32 Point::Sum(char c) { return c == '}' ? table[0] : Add(1, 2); }
void (*callback)(i32);
"""


class PortTests(WithGame):
    def setUp(self):
        super().setUp()
        reloccheck = sys.modules["reloccheck"]
        reloccheck.ILT_LO, reloccheck.ILT_HI = 0x401000, 0x402000
        self.match = sys.modules["match"]
        self.match.demangle = lambda names: {}
        self.match.DECLSPEC, self.match.IDENT = self.patterns()
        self.port = importlib.import_module("annotated.port")
        self.addCleanup(self.port.order_there.cache_clear)

    def patterns(self):
        matching = importlib.import_module("annotated.matching")
        return matching.DECLSPEC, matching.IDENT

    def there(self, *functions):
        folder = self.root / "saga-pc"
        folder.mkdir()
        (folder / "matching.json").write_text(json.dumps({"functions": [
            {"symbol": name, "address": hex(address)} for name, address in functions]}))
        held = patch.object(self.port, "SAGA", folder)
        held.start()
        self.addCleanup(held.stop)
        self.port.order_there.cache_clear()

    def test_a_file_is_cut_at_its_declarations_and_nothing_is_lost(self):
        found = self.port.pieces(SOURCE)
        self.assertEqual("".join(p.text for p in found), SOURCE)
        self.assertEqual([(p.kind, p.name) for p in found if p.kind not in ("cpp", "other")],
                         [("type", "POINT"), ("variable", "table"), ("function", "Add"), ("function", "Point::Sum"),
                          ("variable", "callback")])
        self.assertEqual([p.static for p in found if p.kind == "function"], [True, False])

    def test_only_rising_addresses_are_kept_and_the_heaviest_ones(self):
        self.assertEqual(self.port.rising([(1, 10, 5), (2, 40, 1), (3, 20, 5), (4, 30, 5)]), [(1, 10, 5), (3, 20, 5), (4, 30, 5)])
        self.assertEqual(self.port.rising([]), [])

    def test_a_repeated_match_is_paired_by_its_place_between_two_certain_ones(self):
        self.there(("A", 1), ("B", 2), ("C", 3), ("D", 4))
        twice = [(0x410010, 8, False), (0x410020, 8, False), (0x420000, 8, False)]
        found = {"A": [(0x410000, 32, True)], "B": twice, "C": twice, "D": [(0x410030, 32, True)]}
        self.assertEqual(self.port.pair(found, set()), {"A": 0x410000, "B": 0x410010, "C": 0x410020, "D": 0x410030})
        self.assertEqual(self.port.pair(found, {0x410020}), {"A": 0x410000, "D": 0x410030})  # two functions, one place left

    def test_a_proven_address_wins_over_a_unique_match(self):
        self.there(("A", 1), ("B", 2))
        found = {"A": [(0x410000, 32, True)], "B": [(0x410100, 32, True)]}
        self.assertEqual(self.port.pair(found, set(), {"B": 0x40f000}), {"B": 0x40f000})
