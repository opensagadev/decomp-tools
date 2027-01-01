"""annotated/hooks/pre-commit: which new files it refuses."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

HOOK = Path(__file__).resolve().parents[1] / "annotated/hooks/pre-commit"
LARGE = b"x" * 1_000_001


class NewFiles(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.git("init", "-q")
        # the rest of the hook needs these; no file of these tests is in src/, so they never run
        tools = self.root / "bin"
        tools.mkdir()
        for name in ("python3", "clang-format"):
            (tools / name).write_text("#!/bin/sh\nexit 0\n")
            (tools / name).chmod(0o755)
        self.env = {**os.environ, "PATH": f"{tools}:{os.environ['PATH']}"}
        self.env.pop("ALLOW_LARGE", None)

    def git(self, *args):
        identity = ("-c", "user.name=t", "-c", "user.email=t@t")
        subprocess.run(["git", *identity, *args], cwd=self.root, check=True, capture_output=True)

    def hook(self, files, **env):
        for name, data in files.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            self.git("add", "-f", name)
        return subprocess.run([HOOK], cwd=self.root, env={**self.env, **env}, capture_output=True, text=True)

    def test_refuses_the_original(self):
        done = self.hook({"orig/the game.exe": b"MZ\x90\0", "docs/a.md": b"a"})
        self.assertEqual(done.returncode, 1)
        self.assertIn("orig/the game.exe is new", done.stderr)
        self.assertNotIn("a.md", done.stderr)

    def test_refuses_a_large_file(self):
        self.assertEqual(self.hook({"data.bin": LARGE}).returncode, 1)

    def test_takes_the_tables_small_files_and_what_is_allowed(self):
        done = self.hook({"matching.json": LARGE, "config/symbols.csv": LARGE, "docs/a.png": b"\x89PNG", "empty": b""})
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(self.hook({"data.bin": LARGE}, ALLOW_LARGE="1").returncode, 0)

    def test_takes_a_tracked_file(self):
        self.hook({"data.bin": LARGE})
        self.git("commit", "-q", "-m", "a")
        self.assertEqual(self.hook({"data.bin": LARGE + b"y"}).returncode, 0)


if __name__ == "__main__":
    unittest.main()
