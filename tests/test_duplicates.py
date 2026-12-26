"""Types defined more than once (source/duplicates.py) and compiler hints (source/hints.py)."""
import contextlib
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from source import duplicates, hints


def quiet(function, *arguments):
    with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(out):
        return function(*arguments), out.getvalue()


class SourceTree(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        (self.root / "src").mkdir()

    def write(self, **files):
        for name, text in files.items():
            (self.root / "src" / f"{name}.h").write_text(text)


class DuplicateTests(SourceTree):
    def found(self):
        return quiet(duplicates.main, [str(self.root / "src")])

    def test_a_second_definition_fails(self):
        self.write(a="struct Foo { int x; };\n", b="typedef struct { int y; } Foo;\n")
        status, text = self.found()
        self.assertEqual(status, 1)
        self.assertIn("struct Foo  (2 definitions)", text)

    def test_an_empty_body_is_a_definition(self):
        self.write(a="struct Foo { int x; };\n", b="struct Foo {};\n")
        self.assertIn("[empty placeholder(s)]", self.found()[1])

    def test_declarations_scopes_and_comments_do_not_count(self):
        self.write(a="struct Foo { int x; };\nnamespace A { struct Bar { int x; }; }\n",
                   b="struct Foo;\nnamespace B { struct Bar { int x; }; }\n// struct Foo { int x; };\n")
        self.assertEqual(self.found()[0], 0)

    def test_an_annotated_type_has_its_own_name(self):
        self.write(a="struct GAME_PACKED Foo { int x; };\n", b="struct GAME_PACKED Bar { int x; };\n")
        self.assertEqual(self.found()[0], 0)
        self.write(b="struct Foo { int x; };\n")
        self.assertIn("struct Foo", self.found()[1])


class HintTests(SourceTree):
    def found(self):
        with patch.object(hints, "ROOT", self.root):
            return quiet(hints.main, [])

    def test_hints_are_named_with_their_line(self):
        self.write(a="int a;\nif (__builtin_expect(a, 0)) {}\n",
                   b='#pragma GCC optimize("O3")\n__attribute__((optimize("O2"))) void F();\n__attribute__((cold)) void G();\n')
        status, text = self.found()
        self.assertEqual(status, 1)
        for line in ("src/a.h:2: __builtin_expect", "src/b.h:1: #pragma GCC optimize", "src/b.h:2: optimize attribute",
                     "src/b.h:3: hot/cold attribute"):
            self.assertIn(line, text)

    def test_other_attributes_pass(self):
        self.write(a="__attribute__((packed)) struct A { int cold; };\nvoid Optimize();\n")
        self.assertEqual(self.found()[0], 0)
