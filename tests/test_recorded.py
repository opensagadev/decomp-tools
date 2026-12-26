"""Hashes of the original stand in for it."""
import tempfile
import unittest
from pathlib import Path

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

    def test_other_columns_are_refused(self):
        self.path.write_text("address,sha256\n")
        with self.assertRaisesRegex(ValueError, "expected the columns"):
            recorded.load(self.path)


if __name__ == "__main__":
    unittest.main()
