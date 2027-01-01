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

    def linker(self, said, code=0):
        """Runs link.run() with what link.exe says; the arguments it got, and the result."""
        calls = []

        def linker(arguments):
            calls.append(arguments)
            (self.root / "a.exe").write_bytes(b"MZ")
            return said, code
        with patch.object(self.link, "linker", linker):
            done = self.link.run([self.root / "a.obj"], self.root / "a.exe", ["kernel32", self.root / "own.lib"], ["/DEBUG", "/PDBALTPATH:x"])
        return *calls, done

    def test_the_arguments_of_the_linker(self):
        arguments, done = self.linker("")
        self.assertEqual(done, ("", True))
        self.assertLess({"/DEBUG", "/PDBALTPATH:x", "/subsystem:windows"}, set(arguments))
        self.assertEqual([word.rpartition("\\")[2] for word in arguments[-3:]], ["a.obj", "kernel32.lib", "own.lib"])
        self.assertIn("msvc8-runtime", next(word for word in arguments if word.startswith("/libpath:")))

    def test_temporary_files_go_below_build(self):
        seen = []
        done = types.SimpleNamespace(returncode=0, stdout=b"a\r\n")
        with patch.object(self.link.subprocess, "run", lambda command, **options: seen.append((command, options["env"])) or done):
            self.assertEqual(self.link.linker(["/lib", "/nologo"]), ("a\n", 0))
        command, environment = seen[0]
        self.assertEqual(command[:3], ["wibo", str(self.root / "vc8/bin/link.exe"), "/lib"])
        self.assertEqual(environment["TMPDIR"], str(self.root / "build/tmp"))

    def test_an_option_that_the_linker_ignores_is_an_error(self):
        self.assertFalse(self.linker("LINK : warning LNK4044: unrecognized option '/x'; ignored")[1][1])

    def test_a_linker_that_wibo_stops_is_an_error(self):
        self.assertFalse(self.linker("wibo: call reached missing import", -6)[1][1])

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
