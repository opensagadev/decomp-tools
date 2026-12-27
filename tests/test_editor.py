import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from source import editor, project


class Game(project.Project):
    vendored = ("src/lib",)

    def __init__(self, root):
        self.root = root

    def analysis_flags(self):
        return ["-Ifolder"]


class EditorTests(unittest.TestCase):
    def test_own_files_with_the_flags_of_their_language(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "src/lib").mkdir(parents=True)
            for name in ("a.c", "b.cpp", "lib/zlib.c"):
                (root / "src" / name).touch()
            game = Game(root)
            with (mock.patch.object(editor, "GAME", game), mock.patch.object(editor, "ROOT", root),
                  mock.patch.object(project, "current", game), mock.patch("builtins.print")):
                self.assertEqual(editor.main([]), 0)
            found = {Path(c["file"]).name: c["arguments"] for c in json.loads((root / "build/compile_commands.json").read_text())}
        self.assertEqual(list(found), ["a.c", "b.cpp"])
        self.assertIn("-Ifolder", found["a.c"])
        self.assertIn("-std=c89", found["a.c"])
        self.assertIn("-std=c++98", found["b.cpp"])


if __name__ == "__main__":
    unittest.main()
