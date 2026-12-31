"""The symbol file by name, checked, and written."""
from pathlib import Path
import tempfile
import unittest

from annotated.symbols import rethunked
from compare.recorded import digest
from mapped import symbols
from vc8.placed import thunk


def rows(*entries):
    return [{"address": address, "symbol": symbol, "size": size, "ctype": ""} for address, symbol, size in entries]


class MapTests(unittest.TestCase):
    MAP = symbols.Map(rows((0x1000, "a.cpp:_helper", 16), (0x2000, "b.cpp:_helper", 16), (0x3000, "_shared", 8),
                           (0x4000, "a.cpp:_count", 4), (0x5000, "c.cpp:_shared", None)))

    def test_a_static_variable_is_only_its_own_files(self):
        self.assertEqual(self.MAP.candidates("a.cpp", "_count", True, False), {0x4000})
        self.assertEqual(self.MAP.candidates("b.cpp", "_count", True, False), set())

    def test_a_call_may_mean_any_copy_of_a_static_function(self):
        self.assertEqual(self.MAP.candidates("a.cpp", "_helper", True, True), {0x1000, 0x2000})
        self.assertEqual(self.MAP.candidates("c.cpp", "_helper", False, True), {0x1000, 0x2000})

    def test_a_row_without_a_size_is_no_function_of_the_file(self):
        self.assertEqual(self.MAP.addresses("c.cpp", "_shared", True), {0x5000})
        self.assertEqual(self.MAP.code("c.cpp", "_shared", True), set())
        self.assertEqual(self.MAP.code("a.cpp", "_shared", False), {0x3000})

    def test_a_headers_function_counts_for_the_file_whose_code_is_beside_it(self):
        units = {"a.cpp": [("_helper", True), ("_shared", False)], "b.cpp": [("_helper", True), ("_shared", False)],
                 "c.cpp": [("_shared", True)]}
        self.assertEqual(self.MAP.owners(units), {"_shared": "b.cpp"})
        named = rows((0x3000, "_shared", 8), (0x1000, "a.cpp:_helper", 16), (0x2000, "b.cpp:_helper", 16))
        named[0]["unit"] = "a.cpp"
        self.assertEqual(symbols.Map(named).owners(units), {"_shared": "a.cpp"})


class CheckTests(unittest.TestCase):
    def test_problems(self):
        found = symbols.problems(rows((0x1000, "_a", 8), (0x1000, "_b", 8), (0x1004, "_c", 4), (0x1008, "_c", 4)))
        self.assertEqual([kind for kind, _ in found], ["two names", "two addresses", "overlap"])
        self.assertEqual(symbols.problems(rows((0x1000, "_a", 8), (0x1008, "_b", None), (0x100c, "_c", 4))), [])

    def test_differences_name_every_row_that_is_out_of_date(self):
        wanted = rows((0x1000, "_a", 8), (0x2000, "_b", 4), (0x3000, "_c", 4))
        have = rows((0x1000, "_a", 9), (0x2004, "_b", 4), (0x3000, "_c", 4))
        self.assertEqual(symbols.differences(have, wanted), [
            (0x1000, "_a", "has 8 bytes, the file says 9"),
            (0x2000, "_b", "the file has it at 0x00002004"),
            (0x2004, "_b", "src/ does not give this name to this address")])
        self.assertEqual(symbols.differences(wanted, wanted), [])

    def test_what_is_written_is_read_back(self):
        wanted = rows((0x1000, "a.cpp:?f@@YAXHH@Z", 8), (0x1000, "_a,b", None))
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "build/symbols.csv"
            symbols.write(path, wanted)
            self.assertEqual(symbols.differences(symbols.load(path), wanted), [])
            wanted[1]["unit"] = "b.cpp"
            symbols.write(path, wanted)
            self.assertEqual(symbols.differences(symbols.load(path, units=True), wanted), [])
            with self.assertRaisesRegex(ValueError, "required columns"):
                symbols.load(path)


class ThunkTests(unittest.TestCase):
    PUBLISHED = rows((0x100, "@ILT+0(_old)", 5), (0x105, "@ILT+5(_other)", 5), (0x9000, "__real@3f800000", None))

    def names(self, functions, before, used, hashes):
        return {(r["address"], r["symbol"]) for r in rethunked(self.PUBLISHED, functions, before, used, hashes)}

    def test_a_thunk_follows_its_function_to_a_new_name(self):
        functions = rows((0x1000, "_new", 16), (0x2000, "_other", 16))
        self.assertEqual(self.names(functions, {"_old", "_other"}, {"_new", "_other"}, {0x100: digest(thunk(0x100, 0x1000))}),
                         {(0x100, "@ILT+0(_new)"), (0x105, "@ILT+5(_other)"), (0x9000, "__real@3f800000")})

    def test_a_new_second_name_that_is_called_has_the_thunk_too(self):
        functions = rows((0x1000, "_old", 16), (0x2000, "_other", 16), (0x2000, "_alias", None), (0x2000, "_unused", None))
        self.assertEqual(self.names(functions, {"_old", "_other"}, {"_alias"}, {}),
                         {(0x100, "@ILT+0(_old)"), (0x105, "@ILT+5(_other)"), (0x105, "@ILT+5(_alias)"), (0x9000, "__real@3f800000")})

    def test_a_thunk_stays_when_nothing_fits(self):
        self.assertIn((0x100, "@ILT+0(_old)"), self.names(rows((0x2000, "_other", 16)), set(), set(), {}))


if __name__ == "__main__":
    unittest.main()
