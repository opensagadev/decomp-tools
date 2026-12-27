"""The tables of a game with a symbol map: its original source files (unitmap) and the link order (linkorder)."""
from contextlib import redirect_stdout
import csv
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from compare.samples import coff_bytes
from mapped import linkorder, unitmap
from mapped.game import Game
from vc8 import project


class Sample(Game):
    vendored = ("lib/ogg-vorbis",)

    def object_path(self, unit):
        path = Path(unit)
        path = Path("vendored", path.relative_to("lib/ogg-vorbis")) if unit.startswith("lib/") else path.relative_to("src")
        return self.root / "build/obj" / path.with_suffix(".obj")

    def area_of(self, address):
        return "legogame"

    def unity_start(self, unit, low, start):
        return 0x5b2da0, "high"


class MappedCase(unittest.TestCase):
    def setUp(self):
        change = patch.object(project, "game", Sample())
        change.start()
        self.addCleanup(change.stop)


class UnitMapTests(MappedCase):
    def test_source_name(self):
        self.assertEqual(unitmap.source_name("_Bolt_Add"), ("Bolt_Add", None))
        self.assertEqual(unitmap.source_name("_DirectInputCreate@20"), ("DirectInputCreate", None))
        self.assertEqual(unitmap.source_name("?Push_Reset@@YAXPAX00@Z"), ("Push_Reset", None))
        self.assertEqual(unitmap.source_name("?Read@NETMESSAGE@@QAEXPAXHH@Z"), ("Read", "NETMESSAGE"))

    def test_definitions_in(self):
        text = ("static int helper(int x) {\n  return x;\n}\n"
                "void Foo::Bar(int a,\n             int b)\n{\n}\n"
                "int decl(void);\n"
                "int table[] = { f(1) };\n")
        self.assertEqual(unitmap.definitions_in(text), ["helper", "Foo::Bar"])

    def layout(self):
        def row(start, end, compiland="", inner="", evidence="batman", confidence="medium"):
            return {"start": start, "end": end, "compiland": compiland, "inner_file": inner,
                    "evidence": evidence, "confidence": confidence}
        return [row("0x401000", "0x401800", "legogame/pcbatman.cpp", evidence="file", confidence="high"),
                row("0x401810", "0x401860", evidence="marker+android", confidence="none"),
                # unity: rows start at the first function, the game knows an earlier start
                row("0x5b2e20", "0x5b3000", "nu2api/numath_includes.cpp", "nuvec_gen.cpp", "batman-sol", "low"),
                row("0x5b3000", "0x5b4000", "nu2api/numath_includes.cpp", "?", "none", "none"),
                row("0x5b4000", "0x5b5000", "nu2api/numath_includes.cpp", "nugraph.c", "file", "high"),
                row("0x74fbf0", "0x75076a", evidence="section", confidence="high")]

    def test_compilands_one_row_per_compiland(self):
        comps = unitmap.compilands(self.layout())
        self.assertEqual([unitmap.identity(c) for c in comps], [
            {"start": "0x401000", "end": "0x401800", "unit": "src/legogame/pcbatman.cpp", "inner_files": "",
             "area": "legogame", "evidence": "file", "confidence": "high"},
            {"start": "0x401810", "end": "0x401860", "unit": "src/legogame/?0x401810", "inner_files": "",
             "area": "legogame", "evidence": "marker+android", "confidence": "none"},
            {"start": "0x5b2da0", "end": "0x5b5000", "unit": "src/nu2api/numath_includes.cpp",
             "inner_files": "nuvec_gen.cpp ? nugraph.c", "area": "nu2api", "evidence": "review",
             "confidence": "high"}])
        self.assertTrue(unitmap.is_placeholder(comps[1]["unit"]))
        self.assertFalse(unitmap.is_placeholder(comps[0]["unit"]))

    def test_measure_and_placement(self):
        def f(va, ours, size=16, percent=100.0, library=False):
            return {"va": va, "size": size, "symbol": "_F", "ours": [ours] if ours else [], "exact": percent == 100.0,
                    "percent": percent, "library": library, "funclet": False}
        comps = unitmap.assign(unitmap.compilands(self.layout()), [
            f(0x401000, "legogame/pcbatman.cpp"), f(0x401100, "legoapi/hub.cpp", percent=50.0),
            f(0x401810, "legoapi/gamepads.c"), f(0x5b2e20, "nu2api/numath_includes.c"),
            f(0x5b4000, None, percent=None), f(0x74fbf0, "data.cpp", library=True)])
        row = unitmap.measure(comps[0], {0x401000: "ret 28"})
        self.assertEqual((row["marker"], row["functions"], row["exact_bytes"], row["lost"], row["foreign"],
                          row["our_files"]), ("ret 28", 2, 16, 8, 8, "legogame/pcbatman.cpp:16 legoapi/hub.cpp:16"))
        self.assertEqual([unitmap.placement(c) for c in comps], ["split", "undetermined", "target-ext"])
        stats = unitmap.progress(comps)
        self.assertEqual(stats["by_placement"]["target-ext"]["compilands"], 1)
        self.assertEqual(stats["functions_in_target_file"], {"functions": 2, "bytes": 32})
        self.assertEqual(stats["implemented"], {"functions": 4, "bytes": 64})

    def test_check_reports_stale_names(self):
        with tempfile.TemporaryDirectory() as directory:
            layout, units = Path(directory, "layout.csv"), Path(directory, "units.csv")
            rows = self.layout()
            with layout.open("w", newline="") as stream:
                writer = csv.DictWriter(stream, list(rows[0]), lineterminator="\n")
                writer.writeheader()
                writer.writerows(rows)
            fresh = [{**unitmap.identity(c), "marker": "", "functions": 0, "bytes": 0, "implemented": 0,
                      "exact_bytes": 0, "lost": 0, "foreign": 0, "our_files": ""}
                     for c in unitmap.compilands(rows)]
            for table, expected in ((fresh, 0), ([{**fresh[0], "unit": "src/legoapi/androidbatman.cpp"}] + fresh[1:], 1)):
                with units.open("w", newline="") as stream:
                    writer = csv.DictWriter(stream, unitmap.CSV_FIELDS, lineterminator="\n")
                    writer.writeheader()
                    writer.writerows(table)
                self.assertEqual(len(unitmap.check(layout, units)), expected)


class LinkOrderTests(MappedCase):
    def test_vendored_objects_link_where_the_report_places_them(self):
        with tempfile.TemporaryDirectory() as temp:
            units, report = Path(temp) / "units.csv", Path(temp) / "matching.json"
            units.write_text("start,our_files\n0x401000,x/one.cpp:16\n0x403000,x/two.cpp:16\n")
            report.write_text(json.dumps({"functions": [
                {"address": "0x00402010", "units": ["lib/ogg-vorbis/vorbis/info.c"]},
                {"address": "0x00402000", "units": ["lib/ogg-vorbis/vorbis/info.c"]}], "data": []}))
            keys = linkorder.source_keys(units, report)
        objects = [f"build/obj/{name}.obj" for name in ("x/two", "vendored/vorbis/info", "none", "x/one")]
        self.assertEqual(linkorder.ordered(objects, keys), [objects[3], objects[1], objects[0], objects[2]])

    def test_a_unit_with_only_data_links_behind_the_owner_of_the_data_in_front(self):
        def row(address, unit):
            return {"address": hex(address), "units": [unit]}
        data = [row(0x500000, "src/x/one.cpp"), row(0x500010, "src/x/table.c"), row(0x500020, "src/x/table.c"),
                row(0x500030, "lib/libcmt.lib/00001:a.obj"), row(0x500040, "src/x/two.cpp"),
                row(0x500050, "src/x/table.c"), row(0x500060, "src/x/spread.c"), row(0x500070, "src/x/one.cpp"),
                row(0x500080, "src/x/spread.c")]
        self.assertEqual(linkorder.data_neighbours(data, {"x/one": 0x401000, "x/two": 0x402000}), {"x/table": "x/one"})

    def test_the_units_go_into_the_library_that_covers_their_address(self):
        libraries = {"engine": 0x405000, "shader": 0x409000}
        keys = {"x/game": 0x401000, "x/shader": 0x409010, "x/engine": 0x405000}
        objects = [f"build/obj/{name}.obj" for name in ("x/shader", "x/other", "x/engine", "x/game")]
        with patch.object(linkorder, "source_keys", return_value=keys), \
                patch.object(project.game, "libraries", libraries):
            for part, expected in ((["--program"], [objects[3], objects[1]]), (["--library", "engine"], [objects[2]]),
                                   (["--library", "shader"], [objects[0]]), (["--libraries"], ["engine", "shader"])):
                with self.subTest(part=part), redirect_stdout(io.StringIO()) as output:
                    linkorder.main([*part, *objects])
                    self.assertEqual(output.getvalue().split(), expected)


class BuiltUnitsTests(MappedCase):
    def test_objects_carry_the_names_the_map_gives_their_unit(self):
        with tempfile.TemporaryDirectory() as temp:
            root, game = Path(temp), project.game
            game.root, game.not_linked = root, ("src/debug/",)
            for folder in ("src/debug", "config", "build/obj"):
                (root / folder).mkdir(parents=True)
            for name in ("one.c", "two.c", "debug/log.c"):
                (root / "src" / name).write_text("")
            (root / "config/symbols.csv").write_text("address,symbol,size,ctype\n0x401000,one.c:_f,1,\n")
            obj = coff_bytes(b"\xc3")
            (root / "build/obj/one.obj").write_bytes(obj)
            with patch("source.project.current", game):
                objects, missing = game.built_units()
        self.assertEqual((list(objects), missing), (["src/one.c"], ["src/two.c"]))


if __name__ == "__main__":
    unittest.main()
