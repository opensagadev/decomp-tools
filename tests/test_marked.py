"""The address lines that annotated/marked.py puts back, and matching.json. Neither needs a compiler here."""
import contextlib
import importlib
import io
import json
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

from tests.test_annotated import game_modules

SOURCE = """#include "a.h"

extern "C" {
i32 g_count;
}

// from saga-pc a.cpp
static i32
Add(i32 a,
    i32 b) {
    return a + b + g_count;
}

i32 Twice(i32 a) { return Add(a, a); }
"""


class WithGame(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        modules = patch.dict(sys.modules, game_modules(self.root))
        modules.start()
        self.addCleanup(modules.stop)
        self.symbols = types.ModuleType("annotated.symbols")
        self.symbols.in_use = lambda: types.SimpleNamespace(rows=self.rows)
        self.symbols.kept_file = lambda: self.root / "symbols.csv"
        self.rows = []
        stand_in = patch.dict(sys.modules, {"annotated.symbols": self.symbols})
        stand_in.start()
        self.addCleanup(stand_in.stop)
        import annotated
        held = patch.object(annotated, "symbols", self.symbols, create=True)
        held.start()
        self.addCleanup(held.stop)


class MarkTests(WithGame):
    def setUp(self):
        super().setUp()
        self.marked = importlib.import_module("annotated.marked")
        self.lines = SOURCE.split("\n")

    def test_the_definition_starts_above_the_line_its_code_starts_on(self):
        self.assertEqual(self.marked.signature(self.lines, 9), 7)  # below the comment on where it is from
        self.assertEqual(self.marked.signature(self.lines, 13), 13)

    def test_a_declaration_is_no_use_of_the_name(self):
        self.assertEqual(self.marked.declaration(self.lines, "g_count", False), 3)
        self.assertEqual(self.marked.declaration(self.lines, "Add", True), 7)
        self.assertIsNone(self.marked.declaration(self.lines, "a", False))

    def test_the_lines_go_in_and_out_again(self):
        text = self.marked.insert(SOURCE, [(13, "// FUNCTION: GAME 0x00402000"), (7, "// STUB: GAME 0x00401000")])
        lines = text.split("\n")
        self.assertEqual(lines[7:9], ["// STUB: GAME 0x00401000", "static i32"])
        self.assertEqual(self.marked.strip(text), SOURCE)
        for word in ("static i32", "i32 Twice"):
            at = next(i for i, line in enumerate(lines) if line.startswith(word))
            self.assertTrue(self.lines[self.marked.line(text, at + 1) - 1].startswith(word))


class ResultTests(WithGame):
    def setUp(self):
        super().setUp()
        progress = sys.modules["progress"]
        progress.MATCHED, progress.EXE = "matched", self.root / "game.exe"
        self.symbols.placed = lambda: self.places
        self.places = {0x401000: ("src/a.cpp", "?Add@@YAHHH@Z"), 0x401010: ("src/a.cpp", "_Twice")}
        self.results = importlib.import_module("annotated.results")
        funcs = {a: (16, "") for a in (0x401000, 0x401010, 0x401020, 0x401030)}
        progress.marks = types.SimpleNamespace(cache_clear=lambda: None)
        progress.load = lambda: (funcs, {0x401030}, {}, {a: "stub" if a in self.results.unfinished() else
                                                         "matched" if a < 0x401020 else "unknown" for a in funcs})
        self.differ, sys.modules["manifest"].verify = [], self.verify
        sys.modules["manifest"].defined, sys.modules["manifest"].differing = {}, {}
        self.symbols.in_use = lambda: types.SimpleNamespace(rows=[])
        self.results.whole = dict
        self.results.program = lambda: {"code": [["0x00401000", "0x00401040"]], "data": [], "linker": []}

    def verify(self, args):
        self.assertEqual(self.results.unfinished(), frozenset())  # every function is compared
        for address in self.differ:
            print(f"DIFF  {address:08x} f: bytes differ   [src/a.cpp]")

    def run_tool(self, *args):
        self.results._instead = None
        self.results.recorded.cache_clear()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.results.main(list(args))
        return {row["address"]: row["status"] for row in json.loads(self.results.FILE.read_text())["functions"]
                if row["address"] != "0x00401030"}  # a library's

    def test_a_lost_function_is_only_recorded_when_it_is_named(self):
        exact = {"0x00401000": "exact", "0x00401010": "exact", "0x00401020": "unwritten"}
        self.assertEqual(self.run_tool(), exact)
        self.differ = [0x401010]
        with self.assertRaisesRegex(SystemExit, "LOST  00401010 Twice"):
            self.run_tool()
        self.assertEqual(self.run_tool("0x401010"), exact | {"0x00401010": "different"})
        self.assertEqual(self.run_tool(), exact | {"0x00401010": "different"})  # known now
        self.differ = []
        self.assertEqual(self.run_tool(), exact)

    def test_check_sees_a_function_that_is_not_in_the_file(self):
        self.run_tool()
        self.run_tool("--check")
        self.places.pop(0x401000)
        with self.assertRaisesRegex(SystemExit, "not up to date"):
            self.run_tool("--check")

    def test_other_problems_leave_the_file_alone(self):
        sys.modules["manifest"].verify = lambda args: print("LINT  src/a.cpp:1: no")
        with self.assertRaisesRegex(SystemExit, "fix these first"):
            self.run_tool()
        self.assertFalse(self.results.FILE.exists())


class LinkerNameTests(unittest.TestCase):
    SRC = {"_Start", "?Greet@@YAXPBD@Z", "?Draw@Menu@Ui@@QAEXXZ", "??0Menu@Ui@@QAE@XZ", "a.cpp:_Twice", "b.cpp:_Twice", "a.cpp:?g_on@@3HA"}

    def test_the_name_in_the_source_is_enough_when_it_is_the_only_one(self):
        from annotated.symbols import linker_name
        for name, key in (("Start", "_Start"), ("Greet", "?Greet@@YAXPBD@Z"), ("Ui::Menu::Draw", "?Draw@Menu@Ui@@QAEXXZ"),
                          ("g_on", "a.cpp:?g_on@@3HA")):
            self.assertEqual(linker_name(name, self.SRC), key)

    def test_what_is_not_clear_is_said(self):
        from annotated.symbols import linker_name
        for name, message in (("Twice", "a.cpp:_Twice\n  b.cpp:_Twice"), ("Ui::Menu::Menu", r"\?\?0Menu@Ui"), ("Gone", "Write it first")):
            with self.assertRaisesRegex(SystemExit, message):
                linker_name(name, self.SRC)

    def test_a_linker_name_is_told_from_one_of_the_source(self):
        from annotated.symbols import from_source
        self.assertFalse(any(map(from_source, self.SRC)))
        self.assertTrue(all(map(from_source, ("Start", "Ui::Menu::Draw", "Ui::Menu::~Menu"))))


if __name__ == "__main__":
    unittest.main()
