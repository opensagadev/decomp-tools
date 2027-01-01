"""The parts of annotated/ that need neither a compiler nor an original. Its modules import the game's own."""
import hashlib
import importlib
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

import annotated
from compare.binary import PE


def game_modules(root):
    """Stand-ins for the modules that a game has in tools/."""
    match = types.ModuleType("match")
    match.ROOT, match.SRC, match.BUILD, match.MODULE = root, root / "src", root / "build", "GAME"
    match.__file__ = __file__
    progress = types.ModuleType("progress")
    progress.ROOT, progress.MODULE, progress.THUNKS = root, "GAME", (0x401000, 0x402000)
    names = ("manifest", "reloccheck")
    return {"match": match, "progress": progress, **{name: types.ModuleType(name) for name in names}}


class AnnotatedTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        before = {name for name in sys.modules if name.startswith("annotated.")}
        modules = patch.dict(sys.modules, game_modules(Path(folder.name)))
        modules.start()
        self.addCleanup(modules.stop)
        self.assertFalse(before, "a module of annotated/ was imported without the stand-ins")

    def test_counting_takes_the_longest_proof_of_a_size_and_counts_no_byte_twice(self):
        progress = sys.modules["progress"]
        root = progress.ROOT
        (root / "src").mkdir()
        (root / "src/a.cpp").write_text("// FUNCTION: GAME 0x00401000\n// STUB: GAME 0x00401020\n"
                                        "// FUNCTION: OTHER 0x00401040\n")
        progress.FUNCS, progress.SIZES, progress.FUZZY = root / "functions.tsv", root / "sizes.tsv", root / "fuzzy.tsv"
        progress.MANIFEST, progress.LINKMAP, progress.LIBRARY = root / "manifest.tsv", root / "linkmap.md", {0x401060}
        progress.GAME, progress.METHOD, progress.WEAK = ((0x401000, 0x402000),), {}, ()
        progress.read_names = lambda: {0x401040: "NuStrLen"}
        # the first stops early, a start lies inside it, and the stub runs into the function behind it
        progress.FUNCS.write_text("# addr\tsize\tname\n00401000\t4\tFUN_00401000\n00401008\t8\tFUN_00401008\n"
                                  "00401020\t64\tFUN_00401020\n00401040\t16\tFUN_00401040\n00401050\t16\tFUN_00401050\n"
                                  "00401060\t16\tFUN_00401060\n00401070\t16\t_memset\n")
        progress.MANIFEST.write_text("# addr\tsize\n00401000\t16\thash\n00401000\t24\thash\n")
        counting = importlib.import_module("annotated.counting")
        funcs, library, names, state = counting.load()
        self.assertEqual({a: size for a, (size, _) in funcs.items()},
                         {0x401000: 16, 0x401020: 32, 0x401040: 16, 0x401050: 16, 0x401060: 16, 0x401070: 16})
        self.assertEqual(library, {0x401060, 0x401070})
        total, by, percent = counting.summary(funcs, library, state)
        self.assertEqual((total, by["matched"], by["stub"], by["named"], by["unknown"], percent),
                         (80, [1, 16], [1, 32], [1, 16], [1, 16], 20.0))
        self.assertEqual(counting.unmatched(state), [0x401008, 0x401020, 0x401040, 0x401050])
        self.assertEqual({group: [name for _, _, name, _, _ in items]
                          for group, items in counting.todo(funcs, state, names, {}).items()},
                         {"start of .text": ["FUN_00401020"], "NuStr": ["NuStrLen"]})

    def test_the_stand_in_is_an_executable_with_each_piece_at_its_address(self):
        progress = sys.modules["progress"]
        progress.DATA_LO = 0x403000
        for name in ("results", "retail", "symbols"):  # they need more of the game than this test has
            sys.modules[f"annotated.{name}"] = types.ModuleType(name)
        with patch.multiple(annotated, create=True, **{n: sys.modules[f"annotated.{n}"] for n in ("results", "retail", "symbols")}):
            selfcheck = importlib.import_module("annotated.selfcheck")
        found = [(0x401010, b"\x8b\xc1\xc3"), (0x403004, b"text\0")]
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "game.exe"
            path.write_bytes(selfcheck.executable(found, [(0x403010, b"ExitProcess")]))
            exe = PE(path)
        self.assertEqual([exe.read_va(address, len(data)) for address, data in found], [data for _, data in found])
        self.assertEqual(exe.read_va(0x401013, 1), b"\xcc")
        self.assertEqual([section["name"] for section in exe.sections], [".text", ".rdata"])
        self.assertEqual(selfcheck.spread(range(9)), {0, 3, 6})
        self.assertEqual(selfcheck.differing("DIFF  00401010   3 B  f\nMATCH 00402000   3 B  g\n"), {0x401010})

    def test_a_symbol_file_counts_like_comments(self):
        progress = sys.modules["progress"]
        root = progress.ROOT
        progress.GAME, progress.FUNCS = ((0x401000, 0x402000),), root / "functions.tsv"
        progress.SYMBOL_FILE = root / "symbols.csv"
        progress.SYMBOL_FILE.write_text("address,symbol,size,ctype,unit\n0x00401000,?Set@Box@@QAEXH@Z,16,,a.cpp\n"
                                        "0x00401010,b.cpp:_helper,8,,\n0x00401020,_memset,32,,\n"
                                        "0x00401040,b.cpp:_other,,,\n0x00500000,_table,4,,a.cpp\n")
        counting = importlib.import_module("annotated.counting")
        self.assertEqual(counting.marks(), [("FUNCTION", 0x401000, "src/a.cpp", "Box::Set"),
                                            ("FUNCTION", 0x401010, "src/b.cpp", "helper")])
        self.assertEqual(counting.read_funcs(), {0x401000: (16, "FUN_00401000"), 0x401010: (8, "FUN_00401010"),
                                                 0x401020: (32, "_memset")})

    def test_a_new_function_counts_only_among_those_of_its_file(self):
        from annotated import symbols
        home = {0x1000: "a.cpp", 0x2000: "a.cpp", 0x3000: "b.cpp"}
        self.assertTrue(symbols.fits_between(0x1800, {"a.cpp"}, home))
        self.assertTrue(symbols.fits_between(0x2800, {"b.cpp", "c.cpp"}, home))
        self.assertTrue(symbols.fits_between(0x2800, {"c.cpp"}, home))
        self.assertFalse(symbols.fits_between(0x1800, {"c.cpp"}, home))
        self.assertFalse(symbols.fits_between(0x1800, {"b.cpp"}, home))

    def test_counting_says_100_only_when_nothing_is_left(self):
        counting = importlib.import_module("annotated.counting")
        almost = {1: (999999, ""), 2: (1, "")}
        self.assertEqual(counting.summary(almost, set(), {1: "matched", 2: "unknown"})[2], 99.99)
        self.assertEqual(counting.summary(almost, set(), {1: "matched", 2: "matched"})[2], 100)

    def test_unknown_tool_lists_the_tools_of_all_packages(self):
        with self.assertRaises(SystemExit) as stop:
            annotated.run(None, ["nothing"])
        for name in ("permute", "whyline", "oddscan"):
            self.assertIn(name, str(stop.exception))

    def test_a_retyped_local_may_not_lose_bits_or_its_sign(self):
        from annotated import permute
        site = lambda note, kind="int_type": types.SimpleNamespace(note=note, kind=kind)
        self.assertTrue(permute.loses_bits(site("count i32->i16"), "count = 1;"))
        self.assertTrue(permute.loses_bits(site("count i32->u32", "signedness"), "if (count < 0) return;"))
        self.assertFalse(permute.loses_bits(site("count i16->i32"), "if (count < 0) return;"))
        self.assertFalse(permute.loses_bits(site("count i32->i16", "commute"), "count = 1;"))

    def test_cookie_is_the_helper_of_that_name(self):
        from annotated import game
        sample = type("Sample", (game.Game,), {"helpers": {0x401000: "_memset", 0x402000: "@__security_check_cookie@4"}})
        self.assertEqual(sample().cookie, 0x402000)

    def test_short_keeps_addresses_only_where_a_jump_lands(self):
        with patch.dict(sys.modules, {"annotated.disasm": types.ModuleType("annotated.disasm")}):
            from annotated import short
        lines = ["=== 00401000  9 B  Sample", "00401000  85c0                 test eax, eax",
                 "00401002  7403                 je 0x401007",
                 "00401004  8b4608               mov eax, dword ptr [esi + 8]", "00401007  c3                   ret "]
        self.assertEqual(list(short.compact(lines)),
                         [lines[0], " test eax,eax", " je 0x401007", " mov eax,[esi+8]", "401007: ret"])

    def test_a_hashed_function_accepts_only_its_own_code(self):
        reloccheck = sys.modules["reloccheck"]
        reloccheck.Exe, reloccheck.ILT_LO, reloccheck.ILT_HI = object, 0, 0
        from annotated import hashes
        code = bytes.fromhex("a100005000" "83c005" "e8f3ff0f00" "c3")  # mov eax,[500000h]; add eax,5; call 501000h; ret
        entry = hashes.entry(code, hashes.decode(code, 0x401000), 0x401000, (0x400000, 0x600000))
        self.assertEqual(entry[1:], ({9: 0x501000}, {1: 0x500000}))
        entries, linked = {len(code): entry}, code[:9] + bytes(4) + code[13:]
        self.assertIsNone(hashes.check(entries, linked, [1, 9]))
        self.assertIsNone(hashes.check(entries, linked, [9]))
        self.assertIn("bytes differ", hashes.check(entries, linked.replace(b"\x05", b"\x06"), [1, 9]))
        self.assertIn("yours doesn't", hashes.check(entries, code, [1]))
        self.assertIn("could be 14 B", hashes.check(entries, code[:-1], [1, 9]))

    def test_a_made_variable_is_compared_only_where_it_can_be_made(self):
        from annotated import made
        from compare import recorded
        hashes = {(0x2000, 4): recorded.digest(b"abcd")}
        self.assertIsNone(made.why_not(made.Made(0x2000, "?a@@3PAIA", "a.hlsl", b"abcd"), hashes))
        self.assertIsNone(made.why_not(made.Made(0x2000, "?a@@3PAIA", "a.hlsl", None), hashes))
        self.assertIn("not the original's", made.why_not(made.Made(0x2000, "?a@@3PAIA", "a.hlsl", b"abce"), hashes))
        self.assertIn("no hash", made.why_not(made.Made(0x2000, "?a@@3PAIA", "a.hlsl", b"abc"), hashes))

    def test_branches_no_build_takes_are_found(self):
        sys.modules["reloccheck"].match = sys.modules["match"]
        sys.modules["manifest"].OTHER_BUILDS, sys.modules["manifest"].PRAGMAS = {"OTHER_BUILD"}, set()
        from annotated import surface
        guarded = "#ifndef A_H\n#define A_H\n#ifdef OTHER_BUILD\nint a;\n#else\nint b;\n#endif\n#endif"
        self.assertEqual(surface.branches(guarded, True), [])
        self.assertEqual([found[2] for found in surface.branches("int a;\n#if 0\nint b;\n#endif", True)], ["if 0"])
        self.assertIn("push_macro", surface.pragma('#pragma push_macro("a")'))

    def test_only_a_pinned_license_is_let_in_beside_the_source(self):
        sys.modules["reloccheck"].match = sys.modules["match"]
        root, manifest = sys.modules["match"].ROOT, sys.modules["manifest"]
        manifest.ONLY_NOTES, manifest.ALLOWED = root / "notes", {"src/COPYING": hashlib.sha256(b"terms").hexdigest()}
        from annotated import surface
        (root / "src").mkdir()
        (root / "src/a.cpp").write_text("int a;")
        with patch.multiple(surface, match=sys.modules["match"], manifest=manifest):
            self.assertIsNone(surface.stray(root / "src/a.cpp"))
            for name, text, refused in (("COPYING", "terms", False), ("COPYING", "other", True), ("LICENSE", "terms", True)):
                (root / "src" / name).write_text(text)
                self.assertEqual(surface.stray(root / "src" / name) is not None, refused, (name, text))
            fetched = (root / "src/LICENSE").resolve()
            with patch.dict(surface.setup.FETCHED, {fetched: hashlib.sha256(b"terms").hexdigest()}):
                self.assertIsNone(surface.stray(fetched))
                fetched.write_text("changed")
                self.assertIsNotNone(surface.stray(fetched))

    def test_only_pinned_functions_use_the_asm_macros(self):
        sys.modules["reloccheck"].match = sys.modules["match"]
        root, manifest = sys.modules["match"].ROOT, sys.modules["manifest"]
        digest = lambda text: hashlib.sha256(text.encode()).hexdigest()  # noqa: E731
        header = "#define MARK(n) \\\n    __asm { __emit n }\n"
        pinned, loose = "void A()\n{\n    MARK(1);\n}", "void B()\n{\n    MARK(1);\n}"
        sys.modules["reloccheck"].Exe = object
        from annotated import verifying
        (root / "src").mkdir()
        manifest.ASM, manifest.ASM_MACROS = {0x401000: digest(pinned)}, {"src/mark.h": digest(header)}
        with (patch.multiple(verifying, match=sys.modules["match"], manifest=manifest),
              patch.multiple(verifying.surface, match=sys.modules["match"], manifest=manifest, known=lambda src: False),
              patch.object(verifying.symbols, "kept_file", lambda: None)):
            for name, text, why in (("mark.h", header, None), ("a.cpp", pinned + "\n", None),
                                    ("a.cpp", pinned + "\n" + loose + "\n", "only a function that ASM pins"),
                                    ("a.cpp", "#define M MARK(1)\n" + pinned + "\n", "only a function that ASM pins"),
                                    ("a.cpp", pinned.replace("1", "2") + "\n", "only a function that ASM pins"),
                                    ("mark.h", header + "\n", "inline asm")):
                with self.subTest(text):
                    (root / "src" / name).write_text(text)
                    found = verifying.lint(root / "src" / name, set())
                    self.assertTrue(found is None if why is None else why in (found or ""), found)

    def test_annotations_name_the_function_below(self):
        from annotated import matching
        text = ("// FUNCTION: GAME 0x00401000\n__declspec(noinline)\nint Thing::Get(int a, char *b) { return 0; }\n"
                "// SYNTHETIC: GAME 0x00402000 Thing::`scalar deleting destructor'\n"
                "// STUB: GAME 0x00403000\n#if 0\nvoid Later() {}\n#endif\n"
                "// FUNCTION: OTHER 0x00404000\nvoid Elsewhere() {}\n")
        found, parameters, lost = matching.parse_annotations(text, False)
        self.assertEqual(found, [(0x401000, "Thing::Get"), (0x402000, "Thing::`scalar deleting dtor'")])
        self.assertEqual(parameters, [(0x401000, [("int", 0), ("char", 1)])])
        self.assertEqual((matching.parse_annotations(text, True)[0], lost), ([(0x403000, "Later")], []))

    def test_find_picks_the_overload_by_its_parameters(self):
        from annotated import matching
        functions = {"int __cdecl Get(int)": 1, "int __cdecl Get(char *)": 2, "int __cdecl GetAll(int)": 3, "_Plain": 4}
        self.assertEqual(matching.find(functions, "Get", [("char", 1)])[0], 2)
        self.assertEqual(matching.find(functions, "Plain")[0], 4)
        with self.assertRaises(LookupError):
            matching.find(functions, "Get")

    def test_find_tells_signed_from_unsigned_overloads(self):
        from annotated import matching
        functions = {"void __thiscall A::Read(int &)": 1, "void __thiscall A::Read(unsigned int &)": 2,
                     "void __thiscall A::Put(int)": 3, "void __thiscall A::Put(unsigned int)": 4}
        for name, text, found in (("A::Read", "(i32 &value)", 1), ("A::Read", "(u32 &value)", 2),
                                  ("A::Put", "(int value)", 3), ("A::Put", "(unsigned int value)", 4),
                                  ("A::Put", "(signed value)", 3), ("A::Put", "(unsigned value)", 4)):
            self.assertEqual(matching.find(functions, name, matching.params_of(text))[0], found)

    def test_find_takes_a_name_that_spells_out_its_template_or_parameters(self):
        from annotated import matching
        functions = {"void __cdecl Free<char>(char *)": 1, "void __cdecl Free<int>(int *)": 2,
                     "public: __thiscall A::A(int)": 3, "public: __thiscall A::A(char const *)": 4}
        self.assertEqual(matching.find(functions, "Free<int>")[0], 2)
        self.assertEqual(matching.find(functions, "A::A(char const *)")[0], 4)

    def test_masked_bytes_are_the_only_ones_ignored(self):
        from annotated import matching
        call = b"\xe8\x01\x02\x03\x04\xc3"
        original = types.SimpleNamespace(
            get_data=lambda at, size: (b"\xe8\x09\x09\x09\x09\xc3\xcc\xcc" + b"\x90" * 9)[:size])
        self.assertTrue(matching.verdict(original, 0, 0, call, {1: "f"}, 8)[2])
        self.assertFalse(matching.verdict(original, 0, 0, call, {}, 8)[2])

    def test_code_chars_skips_comments_and_literals(self):
        from vc8 import reduced
        text = 'a /* { */ "}" b // {\n;'
        self.assertEqual("".join(c for _, c in reduced.code_chars(text)).split(), ["a", "b", ";"])


if __name__ == "__main__":
    unittest.main()
