import contextlib
import hashlib
import io
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import urllib.error

from vc8 import setup


def digest(data):
    return hashlib.sha256(data).hexdigest()


class SetupTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.target = self.root / "target"
        self.pins = {}
        for replaced in (patch.object(setup, "pins", lambda: self.pins),
                         contextlib.redirect_stdout(io.StringIO())):
            replaced.__enter__()
            self.addCleanup(replaced.__exit__, None, None, None)

    def compiler(self):
        """A pinned part from a small git repository."""
        source = self.root / "source"
        files = {"VC/bin/cl.exe": b"compiler", "VC/bin/other.exe": b"not wanted", "VC/include/a.h": b"line\r\n",
                 "VC/include/sys/b.h": b"b"}
        for name, data in files.items():
            (source / name).parent.mkdir(parents=True, exist_ok=True)
            (source / name).write_bytes(data)

        def git(*words):
            return subprocess.run(["git", "-C", source, "-c", "user.name=a", "-c", "user.email=a@example.invalid",
                                   "-c", "core.autocrlf=false", *words],
                                  check=True, capture_output=True, text=True).stdout.strip()
        git("init", "-q")
        git("add", ".")
        git("commit", "-qm", "files")
        self.pins["msvc8"] = {
            "name": "compiler", "git": {"url": source.as_uri(), "commit": git("rev-parse", "HEAD")},
            "files": {"bin/cl.exe": {"from": "VC/bin/cl.exe", "sha256": digest(b"compiler")}},
            "trees": {"include": {"from": "VC/include", "sha256": setup.tree_digest(source / "VC/include")}}}

    def found(self):
        return {p.relative_to(self.target).as_posix() for p in self.target.rglob("*") if p.is_file()}

    def test_git_part_holds_only_what_is_pinned(self):
        self.compiler()
        setup.install("msvc8", self.target)
        self.assertEqual(self.found(), {"msvc8/bin/cl.exe", "msvc8/include/a.h", "msvc8/include/sys/b.h"})
        self.assertEqual((self.target / "msvc8/include/a.h").read_bytes(), b"line\r\n")

    def test_installed_part_needs_no_download_and_a_changed_one_is_repaired(self):
        self.compiler()
        setup.install("msvc8", self.target)
        with patch.object(setup, "from_git") as fetch:
            setup.install("msvc8", self.target)
        fetch.assert_not_called()
        (self.target / "msvc8/include/extra.h").write_bytes(b"not pinned")
        (self.target / "msvc8/bin/cl.exe").write_bytes(b"broken")
        setup.install("msvc8", self.target)
        self.assertFalse((self.target / "msvc8/include/extra.h").exists())
        self.assertEqual((self.target / "msvc8/bin/cl.exe").read_bytes(), b"compiler")

    def test_sources_fetches_what_is_missing_and_then_says_nothing(self):
        self.compiler()
        self.pins["msvc8"]["source"] = True
        said = io.StringIO()
        with contextlib.redirect_stderr(said):
            setup.sources(self.target, "msvc8")
            first = said.getvalue()
            setup.sources(self.target, "msvc8")
        self.assertIn("Installed compiler", first)
        self.assertEqual(said.getvalue(), first)
        self.assertEqual(self.found(), {"msvc8/bin/cl.exe", "msvc8/include/a.h", "msvc8/include/sys/b.h"})

    def test_sources_replaces_another_version_in_the_same_folder(self):
        self.compiler()
        self.pins["lib-1"] = self.pins.pop("msvc8") | {"folder": "lib", "source": True}
        self.pins["lib-2"] = {**self.pins["lib-1"], "trees": {}, "files": {
            "b.c": {"from": "VC/bin/other.exe", "sha256": digest(b"not wanted")}}}
        with contextlib.redirect_stderr(io.StringIO()):
            setup.sources(self.target, "lib-1")
            self.assertEqual(setup.sources(self.target, "lib-2"), self.target)
        self.assertEqual(self.found(), {"lib/b.c"})

    def test_a_game_gets_its_compiler_and_the_sources_of_its_libraries(self):
        self.compiler()
        self.pins["lib-1"] = {**self.pins["msvc8"], "folder": "lib", "source": True}
        game = self.target.parent / "game"
        (game / "tools").mkdir(parents=True)
        (game / "tools/settings.py").write_text('COMPILER = "vc8-sp1"\nLIBRARIES = ["lib-1"]\n')
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            setup.main([str(self.target), "--game", str(game)])
        self.assertEqual({path.name for path in self.target.iterdir()}, {"msvc8"})
        self.assertTrue((game / "src/lib/lib/bin/cl.exe").is_file())

    def test_wrong_content_leaves_the_installed_part_alone(self):
        self.compiler()
        setup.install("msvc8", self.target)
        self.pins["msvc8"]["files"]["bin/cl.exe"]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "not the pinned content: bin/cl.exe"):
            setup.install("msvc8", self.target)
        self.assertEqual((self.target / "msvc8/bin/cl.exe").read_bytes(), b"compiler")
        self.assertEqual([p.name for p in self.target.iterdir()], ["msvc8"])

    def test_program_keeps_its_neighbours(self):
        self.pins["wibo"] = {"name": "wibo", "folder": "bin",
                             "files": {"wibo": {"from": "https://example.invalid/wibo", "sha256": digest(b"program")}}}
        (self.target / "bin").mkdir(parents=True)
        (self.target / "bin/other").write_bytes(b"mine")
        with patch.object(setup, "download", lambda url, path: path.write_bytes(b"program")):
            setup.install("wibo", self.target)
        self.assertEqual(self.found(), {"bin/wibo", "bin/other"})
        self.assertTrue((self.target / "bin/wibo").stat().st_mode & 0o100)

    @unittest.skipUnless(shutil.which("7zz") or shutil.which("7z"), "needs 7-Zip")
    def test_files_from_a_layered_package(self):
        seven = shutil.which("7zz") or shutil.which("7z")

        def pack(archive, name, data):
            (self.root / name).write_bytes(data)
            subprocess.run([seven, "a", "-bd", archive, name], cwd=self.root, check=True, capture_output=True)
            return (self.root / archive).read_bytes()
        package = pack("package.7z", "CAB", pack("inner.7z", "member", b"library"))
        self.pins["msvc8-runtime"] = {
            "name": "runtime", "package": {"url": "https://example.invalid/update.exe", "sha256": digest(package),
                                           "layers": ["CAB"]},
            "files": {"lib/libcmt.lib": {"from": "member", "sha256": digest(b"library")}}}
        with patch.object(setup, "download", lambda url, path: path.write_bytes(package)):
            setup.install("msvc8-runtime", self.target)
        self.assertEqual((self.target / "msvc8-runtime/lib/libcmt.lib").read_bytes(), b"library")
        shutil.rmtree(self.target)
        with patch.object(setup, "download", lambda url, path: path.write_bytes(package + b"x")), \
                self.assertRaisesRegex(ValueError, "not the pinned file"):
            setup.install("msvc8-runtime", self.target)

    def test_alias_of_a_header_leaves_the_tree_as_pinned(self):
        (self.root / "tree").mkdir()
        (self.root / "tree/Windows.h").write_text("x")
        pinned = setup.tree_digest(self.root / "tree")
        (self.root / "tree/windows.h").symlink_to("Windows.h")
        self.assertEqual(setup.tree_digest(self.root / "tree"), pinned)
        (self.root / "tree/WINDOWS.H").symlink_to("../windows.h")
        self.assertIsNone(setup.tree_digest(self.root / "tree"))

    def test_link_in_a_tree_is_not_the_pinned_tree(self):
        (self.root / "tree").mkdir()
        (self.root / "tree/a").write_bytes(b"a")
        self.assertIsNotNone(setup.tree_digest(self.root / "tree"))
        (self.root / "tree/link").symlink_to("a")
        self.assertIsNone(setup.tree_digest(self.root / "tree"))

    def test_download_tries_again_when_the_server_is_busy(self):
        def error(code):
            return urllib.error.HTTPError("https://example.invalid", code, "", None, None)
        with patch.object(setup.time, "sleep"), patch("urllib.request.urlopen") as urlopen:
            urlopen.side_effect = [error(503), io.BytesIO(b"data")]
            setup.download("https://example.invalid", self.root / "file")
            self.assertEqual((self.root / "file").read_bytes(), b"data")
            urlopen.side_effect = [error(404)]
            with self.assertRaises(urllib.error.HTTPError):
                setup.download("https://example.invalid", self.root / "file")


class PinTests(unittest.TestCase):
    def test_every_pin_is_complete(self):
        pins = json.loads(setup.PINS.read_text())
        self.assertLessEqual(set(setup.DEFAULT), set(pins))
        for name, part in pins.items():
            with self.subTest(name):
                self.assertTrue(part["name"])
                for pin in [*part.get("files", {}).values(), *part.get("trees", {}).values()]:
                    self.assertRegex(pin["sha256"], r"^[0-9a-f]{64}$")
                    self.assertTrue(pin["from"])
                if "git" in part:
                    self.assertRegex(part["git"]["commit"], r"^[0-9a-f]{40}$")


if __name__ == "__main__":
    unittest.main()
