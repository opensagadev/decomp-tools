"""The link of a game's program (annotated/link.py, linkreport.py), without a compiler."""
import importlib
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

from tests.test_annotated import game_modules


def symbol(name, section=0, value=0, kind=32, storage=2):
    return types.SimpleNamespace(name=name, section_idx=section, value=value, type=kind, storage_class=storage)


def parsed(*symbols, content=b"\xc3", selection=2):
    return types.SimpleNamespace(symbols=symbols, sections=[types.SimpleNamespace(content=content, relocations=(), selection=selection)])


class LinkTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        modules = game_modules(self.root)
        game, progress = modules["match"], modules["progress"]
        game.VC8, game.DXSDK, game.WINSDK6 = self.root / "vc8", self.root / "dxsdk", self.root / "sdk"
        game.cflags, game.demangle = lambda src: ["/O2"], lambda names: {}
        progress.TOOLCHAIN = "build/tools"
        settings = types.ModuleType("settings")
        settings.LIBRARIES, settings.SUBSYSTEM = ["msvc8-runtime"], "windows"
        settings.LINK = {"complete": True, "flags": ["/DEBUG"]}
        settings.BUILDS = {"Debug": {"flags": ["/subsystem:console"], "exe": "Game_debug.exe"}}
        linkstat = types.ModuleType("annotated.linkstat")
        linkstat.library_symbols = lambda: {"_Sleep@4"}
        modules = patch.dict(sys.modules, {**modules, "settings": settings, "annotated.linkstat": linkstat})
        modules.start()
        self.addCleanup(modules.stop)
        shared = patch("annotated.linkstat", linkstat, create=True)
        shared.start()
        self.addCleanup(shared.stop)
        self.matching = importlib.import_module("annotated.matching")
        self.link = importlib.import_module("annotated.link")

    def test_a_build_changes_what_it_names(self):
        self.assertEqual(self.link.choices("Debug"), {"complete": True, "flags": ["/subsystem:console"], "exe": "Game_debug.exe"})

    def test_a_build_has_its_own_objects(self):
        game = sys.modules["match"]
        self.matching.use_build("Debug", ["/DDEBUG"])
        self.assertEqual((self.matching.obj_path(game.SRC / "a/b.c"), game.cflags(None)), (self.root / "build/Debug/a__b.c.obj", ["/O2", "/DDEBUG"]))

    def linker(self, *answers):
        """Runs link.run() with what link.exe says each time; the arguments it got."""
        calls, answers = [], iter(answers)

        def tool(arguments, *runner):
            calls.append((arguments, runner))
            (self.root / "a.exe").write_bytes(b"MZ")
            return next(answers), 0
        with patch.object(self.link, "tool", tool), patch.object(self.link.wine, "runner", lambda _: ("wine", {})):
            done = self.link.run([self.root / "a.obj"], self.root / "a.exe", ["kernel32", self.root / "own.lib"], ["/DEBUG", "/PDBALTPATH:x"])
        return calls, done

    def test_a_pdb_needs_wine(self):
        with patch.object(self.link.wine, "installed", lambda: True):
            calls, done = self.linker("")
            self.assertEqual(done, ("", True))
            self.assertIn("/PDBALTPATH:x", calls[0][0])
            self.assertEqual(calls[0][1], ("wine", {}))
            self.assertEqual([word.rpartition("\\")[2] for word in calls[0][0][-3:]], ["a.obj", "kernel32.lib", "own.lib"])
            self.assertIn("msvc8-runtime", next(word for word in calls[0][0] if word.startswith("/libpath:")))
            calls, _ = self.linker("LINK : fatal error LNK1101: incorrect MSPDB80.DLL version", "")
            self.assertEqual([runner for _, runner in calls], [("wine", {}), ()])
        with patch.object(self.link.wine, "installed", lambda: False):
            calls, _ = self.linker("")
            self.assertFalse([word for word in calls[0][0] if word.startswith(("/DEBUG", "/PDB"))])

    def test_only_wibo_gets_the_folder_for_temporary_files(self):
        sys.modules["match"].VC8 = self.root / "vc8"
        seen = []
        done = types.SimpleNamespace(returncode=0)
        with patch.object(self.link.subprocess, "run", lambda command, **options: seen.append(options["env"]) or done):
            self.link.tool(["/nologo"])
            self.link.tool(["/nologo"], "wine", {"WINEPREFIX": "x"})
        self.assertEqual(seen[0]["TMPDIR"], str(self.root / "build/tmp"))
        self.assertEqual(seen[1], {"WINEPREFIX": "x"})

    def test_an_option_that_the_linker_ignores_is_an_error(self):
        with patch.object(self.link.wine, "installed", lambda: False):
            self.assertFalse(self.linker("LINK : warning LNK4044: unrecognized option '/x'; ignored")[1][1])

    def test_the_report_says_what_is_missing_and_what_is_there_twice(self):
        report = importlib.import_module("annotated.linkreport")
        rows = [{"address": 0x1000, "symbol": "_old"}, {"address": 0x1000, "symbol": "_new"}]
        objects = [("a.c", parsed(symbol("_new", 1), symbol("_old"), symbol("_same", 1), symbol("?Sleep@@YGXK@Z"))),
                   ("b.c", parsed(symbol("_same", 1), symbol("_two", 1), selection=1)),
                   ("c.c", parsed(symbol("_two", 1), content=b"\x90", selection=1))]
        said = ("a.obj : error LNK2019: unresolved external symbol _old referenced in function _f\n"
                "a.obj : error LNK2001: unresolved external symbol \"void __stdcall Sleep(unsigned long)\" (?Sleep@@YGXK@Z)\n"
                "c.obj : error LNK2005: _two already defined in b.obj\n")
        with patch.object(report.symbols, "in_use", lambda: types.SimpleNamespace(rows=rows)):
            self.assertEqual(dict(report.undefined(["?Sleep@@YGXK@Z", "_old"], objects, report.definitions(objects))), {
                "function, defined under another name or type": [("_old", ["a.c"], "_new in a.c")],
                "library symbol, declared with another name or type": [("?Sleep@@YGXK@Z", ["a.c"], "")]})
            path = self.root / "build/link.txt"
            path.parent.mkdir()
            with patch("sys.stderr"):
                report.write(objects, said, path)
        text = path.read_text()
        self.assertIn("== refused: function, content differs: 1\n_two\n    in b.c, c.c\n", text)
        self.assertIn("== first one kept: inline function, same content: 1\n_same\n    in a.c, b.c\n", text)


if __name__ == "__main__":
    unittest.main()
