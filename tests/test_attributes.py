"""A removed attribute must not still be read in a branch that only one game reaches."""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class AttributesTest(unittest.TestCase):
    def test_whatever_is_read_from_self_is_set_somewhere(self):
        known, read = {"__dict__", "__class__"}, {}
        for path in ROOT.rglob("*.py"):
            if {"tests", "templates"} & set(path.relative_to(ROOT).parts):
                continue
            for node in ast.walk(ast.parse(path.read_text())):
                if isinstance(node, ast.FunctionDef):
                    known.add(node.name)
                elif isinstance(node, ast.ClassDef):
                    known.update(name.id for line in node.body for name in ast.walk(line)
                                 if isinstance(line, (ast.Assign, ast.AnnAssign)) and isinstance(name, ast.Name))
                elif isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Store):
                    known.add(node.attr)
                elif isinstance(node, ast.Call) and getattr(node.func, "attr", "") == "__setattr__":
                    known.update(arg.value for arg in node.args if isinstance(arg, ast.Constant))
                elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "self":
                    read.setdefault(node.attr, f"{path.relative_to(ROOT)}:{node.lineno}")
        self.assertEqual({name: where for name, where in read.items() if name not in known}, {})


if __name__ == "__main__":
    unittest.main()
