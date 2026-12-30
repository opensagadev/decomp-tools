import struct
import unittest

from compare import layout


class LayoutTests(unittest.TestCase):
    def test_executable_match_counts_bytes_at_the_same_place(self):
        def image(stamp, body, identity=b"\x01"):
            """A program with one section at 0x200 of the file: its debug directory, the record that names, and `body`."""
            header = bytearray(0x200)
            struct.pack_into("<I", header, 0x3c, 0x80)
            struct.pack_into("<HHIIIH", header, 0x84, 0x14c, 1, stamp, 0, 0, 0xe0)
            struct.pack_into("<I", header, 0xd8, stamp + 1)  # The checksum depends on the time of the build.
            struct.pack_into("<II", header, 0x80 + 24 + 96 + 48, 0x1000, 28)
            struct.pack_into("<4I", header, 0x80 + 24 + 0xe0 + 8, 0x1000, 0x1000, 0x1000, 0x200)
            record = b"RSDS" + identity * 20 + b"a.pdb\0"
            return bytes(header) + struct.pack("<IIHHIIII", 0, stamp, 0, 0, 2, len(record), 0x101c, 0x21c) + record + body
        original = image(0x11111111, b"abcdefgh")
        self.assertEqual([size for _, size, _ in layout.build_marks(original)], [4, 4, 4, 20])
        total = len(original) - 32
        # When and by whom it was linked does not count, but another copy of the time does.
        self.assertEqual(layout.executable_match(original, image(0x22222222, b"abcdefgh", b"\x02")), (total, total))
        self.assertEqual(layout.executable_match(image(0x11111111, b"abcd" + b"\x11" * 4),
                                                 image(0x22222222, b"abcd" + b"\x22" * 4)), (total - 4, total))
        self.assertEqual(layout.executable_match(original, image(0x22222222, b"abXdefg")), (total - 2, total))

    def test_a_library_of_linux_has_no_such_fields(self):
        original, ours = b"\x7fELF" + b"abcd" * 100, b"\x7fELF" + b"abcd" * 50
        self.assertEqual(layout.executable(original, ours), {
            "executable_bytes": 404, "executable_matched_bytes": 204, "executable_match_percent": 100 * 204 / 404})


if __name__ == "__main__":
    unittest.main()
