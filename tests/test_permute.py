"""The permuter: the minimiser of a change, and which definitions a reduced unit sees."""
import types
import unittest
from pathlib import Path

try:
    from vc8 import mutate, permute, reduced
except ImportError as error:
    raise unittest.SkipTest(f"needs libclang: {error}")

RIGHT, WRONG = {"exact": True, "score": 100.0, "hunks": 0}, {"exact": False, "score": 90.0, "hunks": 1}


class MinimiseTest(unittest.TestCase):
    def test_rebuild_round_trip(self):
        original = "int f(int a) {\n    return a + 1;\n}\n"
        changed = "int f(int a) {\n    int t = a;\n    return 1 + t;\n}\n"
        a, b, ops = permute.hunks_of(original, changed)
        self.assertEqual(permute.rebuild(a, b, ops, set(range(len(ops)))), changed)
        self.assertEqual(permute.rebuild(a, b, ops, set()), original)

    def test_new_identifier_groups(self):
        original = "void f(S *o) {\n    g(o->x);\n    h(o->y);\n}\n"
        changed = "void f(S *o) {\n    int temp4;\n    temp4 = o->x;\n    g(temp4);\n    h(o->y);\n}\n"
        a, b, ops = permute.hunks_of(original, changed)
        groups = permute.hunk_groups(a, b, ops, original)
        self.assertEqual(len(groups), 1)  # declaration, assignment and use go together

    def test_moved_declaration_groups(self):
        original = "int f(int c) {\n    int v;\n    if (c) {\n        v = 1;\n        return v;\n    }\n    return 0;\n}\n"
        changed = ("int f(int c) {\n    if (c) {\n        int v;\n        v = 1;"
                   "\n        return v;\n    }\n    return 0;\n}\n")
        a, b, ops = permute.hunks_of(original, changed)
        self.assertEqual(len(ops), 2)
        groups = permute.hunk_groups(a, b, ops, original)
        self.assertEqual(groups, [{0, 1}])  # never keep half of a move (a shadowing copy)

    def test_minimise_drops_unneeded_groups(self):
        original = "int f(int a, int b) {\n    return a + b;\n}\n"
        changed = "int f(int a, int b) {\n    return b + a;\n}\n// extra\n"
        minimal = permute.minimise(lambda text: RIGHT if "b + a" in text else WRONG, original, changed, lambda r: r["exact"])
        self.assertIn("b + a", minimal)
        self.assertNotIn("extra", minimal)
        self.assertEqual(len(permute.hunks_of(original, minimal)[2]), 2)  # the swap is two token hunks, kept together

    def test_minimise_reverts_paired_tokens_and_whole_lines(self):
        original = "int f(int a, int b) {\n    int c = a * b;\n    return c + a;\n}\n"
        changed = "int f(int a, int b) {\n    int c = (a * b);\n    return a + c;\n}\n"

        def score(text):
            if text.count("(") != text.count(")"):
                return None
            return RIGHT if "a + c" in text else WRONG

        minimal = permute.minimise(score, original, changed, lambda r: r["exact"])
        self.assertEqual(minimal, original.replace("c + a", "a + c"))


class ReducedTest(unittest.TestCase):
    def test_functions_a_macro_writes_are_left_alone(self):
        text = "#define TWO int a() { return 1; } int b() { return 2; }\nTWO\nint c() { return 3; }\n"
        tu = mutate.Parser("unit.cpp", []).parse(text)
        found = reduced.definitions(tu, "unit.cpp", text)
        self.assertEqual([d.name for d in found], ["c"])
        before, after = reduced.hollow(tu, "unit.cpp", text, 0, 0)
        self.assertEqual(before + after, text.replace(" return 3; ", " " * 11))

    def test_a_result_that_beats_the_best_is_measured_in_the_whole_file(self):
        measured = []
        subject = types.SimpleNamespace(fast=lambda unit, codes: [RIGHT if c == "good" else WRONG for c in codes],
                                        full=lambda code, work: measured.append(code) or WRONG)
        scorer = permute.Scorer(subject, None, Path("work"))
        scorer.unit = object()
        self.assertEqual(scorer.batch(["bad", "good"], permute.key(WRONG)), [WRONG, WRONG])
        self.assertEqual(measured, ["good"])


if __name__ == "__main__":
    unittest.main()
