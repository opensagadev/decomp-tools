import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from compare import units

VECTOR_SET = units.VUVECMAKE
BODY = b"\x55" * 40 + b"\xc3"


def layout(*blobs, base=0x1000):
    """The byte strings at 16-byte boundaries, padded with int3."""
    return b"".join(blob + b"\xcc" * (-len(blob) % 16) for blob in blobs), base


class StartTests(unittest.TestCase):
    def test_a_gap_is_cut_after_a_return_and_loses_its_padding(self):
        text, base = layout(b"\xc3", units.FABS, b"\x55\x8b\xec\x5d\xc3")
        self.assertEqual(units.split_gap(text, base, base, base + len(text)),
                         [(0x1000, 0x1001), (0x1010, 0x1010 + len(units.FABS)), (0x1030, 0x1035)])

    def test_a_marker_needs_fabs_or_an_empty_function_in_front(self):
        text, base = layout(b"\xc3", VECTOR_SET, BODY, VECTOR_SET, BODY, units.FABS, BODY)
        found = units.marker_clusters(text, base, units.text_pieces(text, base, []), {units.FABS, units.EMPTY, VECTOR_SET})
        self.assertEqual(sorted(found.items()), [(0x1000, "ret 28"), (0x10b0, "fabs")])

    def test_calls_are_the_same_wherever_they_go(self):
        text, base = layout(b"\x51\xe8\x01\x02\x03\x04\x59\xc3", b"\x51\xe8\x10\x20\x30\x40\x59\xc3")
        first, second = units.text_pieces(text, base, [])
        self.assertEqual(units.piece_bytes(text, base, first), units.piece_bytes(text, base, second))


class ProgramTests(unittest.TestCase):
    """A program of two files; the code of the second names it."""
    def setUp(self):
        text, base = layout(units.FABS, BODY, units.FABS, b"\x68" + (0x403000).to_bytes(4, "little") + BODY, base=0x401000)
        path = b"c:\\game\\code\\second.cpp\0"
        self.pe = SimpleNamespace(data=text + path, image_base=0x400000, sections=[
            {"name": ".text", "raw_offset": 0, "raw_size": len(text), "virtual_address": 0x1000},
            {"name": ".rdata", "raw_offset": len(text), "raw_size": len(path), "virtual_address": 0x3000}])
        self.functions = [(0x401020, 41, "first"), (0x401070, 46, "second")]

    def test_a_path_belongs_to_the_function_that_refers_to_it(self):
        self.assertEqual(units.source_paths(self.pe, self.functions), {0x401070: {"c:\\game\\code\\second.cpp"}})

    def test_the_command_says_what_we_have_on_both_sides_of_a_start(self):
        with tempfile.TemporaryDirectory() as temp:
            functions = Path(temp) / "functions.tsv"
            functions.write_text("".join(f"{a:08x}\t{size}\t{name}\n" for a, size, name in self.functions))
            sources = [("src/all.cpp", "// FUNCTION: GAME 0x00401020\n// FUNCTION: GAME 0x00401070\n")]
            import re
            progress = SimpleNamespace(FUNCS=functions, EXE="", GAME=((0x401000, 0x402000),), BUILT_AT="c:\\game\\",
                                       ANNOT=re.compile(r"// (FUNCTION): GAME 0x(\w+)"), sources=lambda: sources)
            sys.modules.pop("annotated.units", None)
            with patch.dict(sys.modules, progress=progress):
                from annotated import units as command
            self.addCleanup(sys.modules.pop, "annotated.units", None)
            with patch.object(command, "PE", lambda path: self.pe):
                def run(*argv):
                    with contextlib.redirect_stdout(io.StringIO()) as out:
                        command.main(argv)
                    return out.getvalue()
                self.assertIn("src/all.cpp: 1 from 00401000, 1 from 00401050", run("--across"))
                self.assertRegex(run("0x401070"), r"^00401050  fabs +  ?= code/second.cpp\n +1 in src/all.cpp\n$")


if __name__ == "__main__":
    unittest.main()
