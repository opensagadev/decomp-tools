import struct
import unittest

from compare import layout


class LayoutTests(unittest.TestCase):
    def test_layout_match_counts_functions_followed_as_in_the_original(self):
        rows = [{"address": hex(address), "target_size": 16, "symbol": symbol, "units": [unit]} for address, symbol, unit in (
            (0x401000, "_a", "src/x/one.cpp"), (0x401010, "one.cpp:_s", "src/x/one.cpp"),
            (0x401020, "_b", "src/x/two.cpp"), (0x401030, "lib#1:_s", "lib/lib.lib/00001:three.obj"))]
        line = " 0001:{:08x}       {}                 {:08x} f   {}\n".format

        def kept(*placed):
            return layout.layout_match(rows, "".join(line(0, name, address, owner) for name, address, owner in placed))
        ours = [("_a", 0x501000, "one.obj"), ("_s", 0x501010, "one.obj"), ("_b", 0x501020, "two.obj"),
                ("_s", 0x501030, "LIB:three.obj")]
        self.assertEqual(kept(*ours), (3, 3))
        # An extra function between two moves the second away; so does another order, and a missing one.
        self.assertEqual(kept(*ours[:2], ("_b", 0x501030, "two.obj"), ("_s", 0x501040, "LIB:three.obj")), (2, 3))
        self.assertEqual(kept(ours[0], ("_b", 0x501010, "two.obj"), ("_s", 0x501020, "one.obj"), ours[3]), (0, 3))
        self.assertEqual(kept(ours[0], *ours[2:]), (1, 3))

    def test_executable_match_counts_bytes_at_the_same_place(self):
        def image(stamp, body):
            header = bytearray(0x100)
            struct.pack_into("<I", header, 0x3c, 0x80)
            struct.pack_into("<I", header, 0x88, stamp)
            struct.pack_into("<I", header, 0xd8, stamp + 1)  # The checksum depends on the time of the build.
            return bytes(header) + body
        original = image(0x11111111, b"abcdefgh")
        # The build time and the checksum do not count, also not a second copy of the time.
        self.assertEqual(layout.executable_match(original, image(0x22222222, b"abcdefgh")), (0x100, 0x100))
        self.assertEqual(layout.executable_match(image(0x11111111, b"abcd" + b"\x11" * 4),
                                                    image(0x22222222, b"abcd" + b"\x22" * 4)), (0xfc, 0xfc))
        self.assertEqual(layout.executable_match(original, image(0x22222222, b"abXdefg")), (0xfe, 0x100))


if __name__ == "__main__":
    unittest.main()
