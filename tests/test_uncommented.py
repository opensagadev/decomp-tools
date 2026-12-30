"""The copy without address comments that `results` counts in. No compiler here."""
import importlib
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tests.test_annotated import game_modules

SOURCE = b"""// FUNCTION: GAME 0x00401000
int Add(int a, int b) { return a + b; }

int g_count = 0; // GLOBAL: GAME 0x00500000
// a caf\xe9, seen in GAME 0x00401000
"""


class Copy(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.tree = self.root / "build/numbers"
        modules = patch.dict(sys.modules, game_modules(self.root))
        modules.start()
        self.addCleanup(modules.stop)
        self.uncommented = importlib.import_module("annotated.uncommented")
        for name, content in (("src/a.cpp", SOURCE), ("tools/b.py", SOURCE), ("README.md", b"read"), ("orig/game.exe", b"MZ"),
                              ("build/a.obj", b"obj")):
            (self.root / name).parent.mkdir(parents=True, exist_ok=True)
            (self.root / name).write_bytes(content)
        self.mirror()

    def mirror(self):
        self.uncommented.mirror(self.root, self.tree, self.root / "src", self.uncommented.mark("GAME"))

    def test_only_the_address_comments_of_the_source_go(self):
        self.assertEqual((self.tree / "src/a.cpp").read_bytes(), b"int Add(int a, int b) { return a + b; }\n\nint g_count = 0;\n"
                         b"// a caf\xe9, seen in GAME 0x00401000\n")
        self.assertEqual((self.tree / "tools/b.py").read_bytes(), SOURCE)
        self.assertTrue((self.tree / "orig").is_symlink())
        self.assertFalse((self.tree / "build").exists())

    def test_a_second_copy_writes_only_what_changed(self):
        (self.tree / "build").mkdir()
        (self.tree / "build/a.obj").write_bytes(b"ours")
        before = (self.tree / "src/a.cpp").stat().st_mtime_ns
        (self.root / "README.md").unlink()
        self.mirror()
        self.assertEqual((self.tree / "src/a.cpp").stat().st_mtime_ns, before)
        self.assertFalse((self.tree / "README.md").exists())
        self.assertTrue((self.tree / "build/a.obj").exists())
        self.assertEqual((self.root / "orig/game.exe").read_bytes(), b"MZ")


if __name__ == "__main__":
    unittest.main()
