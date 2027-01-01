"""Hashes of the original stand in for it."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from compare import recorded
from compare.binary import PE
from compare.samples import BASE, image

DATA = BASE


class RecordedTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "hashes.csv"
        self.exe = Path(folder.name) / "game.exe"
        self.exe.write_bytes(image(b"\1\2\3\4", virtual_size=64))
        self.pe = PE(self.exe)

    def test_a_recorded_hash_is_that_of_the_bytes_and_of_the_zero_filled_tail(self):
        recorded.record(self.path, self.pe, [(DATA + 2, 2), (DATA, 4), (DATA, 4), (DATA + 48, 8)])
        self.assertEqual(recorded.load(self.path), {
            (DATA, 4): recorded.digest(b"\1\2\3\4"), (DATA + 2, 2): recorded.digest(b"\3\4"),
            (DATA + 48, 8): recorded.digest(bytes(8))})

    def test_only_a_changed_hash_is_altered(self):
        old = {(1, 4): "a", (2, 4): "b", (3, 4): "c"}
        self.assertEqual(recorded.altered(old, {(1, 4): "a", (2, 4): "x", (2, 8): "d"}), [(2, 4)])

    def test_a_hash_that_the_file_has_is_not_overwritten_by_another(self):
        recorded.record(self.path, self.pe, [(DATA, 4)])
        recorded.record(self.path, self.pe, [(DATA, 4), (DATA + 2, 2)])
        wrong = self.path.read_text().replace(recorded.digest(b"\1\2\3\4"), "0" * 32)
        self.path.write_text(wrong)
        with self.assertRaisesRegex(ValueError, "1 hashes are not those of this original"):
            recorded.record(self.path, self.pe, [(DATA, 4)])
        self.assertEqual(self.path.read_text(), wrong)

    def test_what_comes_from_a_stand_in_is_kept_beside_it(self):
        path = Path("build/manifest.tsv")
        with mock.patch.dict("os.environ"):
            os.environ.pop("DERIVED", None)
            self.assertEqual(recorded.derived(path), path)
            os.environ["DERIVED"] = "build/selfcheck/standin"
            self.assertEqual(recorded.derived(path), Path("build/selfcheck/standin/manifest.tsv"))

    def test_other_columns_are_refused(self):
        self.path.write_text("address,sha256\n")
        with self.assertRaisesRegex(ValueError, "expected the columns"):
            recorded.load(self.path)


if __name__ == "__main__":
    unittest.main()
