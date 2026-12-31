"""The shares of a program that are matched (compare/share.py)."""
import struct
import types
import unittest

from compare import share


def row(address, size, exact=True, score=None):
    return {"address": hex(address), "target_size": size, "exact_match": exact, "objdiff_percent": 100.0 if exact else score or 0.0}


class ShareTests(unittest.TestCase):
    PROGRAM = {"code": [["0x1000", "0x1100"]], "data": [["0x2000", "0x2040"]], "linker": [["0x2020", "0x2030"]]}

    def test_padding_ends_where_the_next_thing_is_aligned(self):
        self.assertEqual(share.padding([(0x1000, 0x1009), (0x1010, 0x1018), (0x1030, 0x1040)], True), [(0x1009, 0x1010)])
        # Six bytes up to a multiple of 4 may be a variable nobody knows; up to a multiple of 8 they align the next one.
        self.assertEqual(share.padding([(0x2000, 0x2006), (0x200c, 0x2012), (0x2018, 0x2020)], False), [(0x2012, 0x2018)])

    def test_code_and_data_count_and_what_the_linker_makes_does_not(self):
        functions = [row(0x1000, 0x79), row(0x1080, 0x40, False, 50.0)]
        done = share.share(self.PROGRAM, functions, [row(0x2000, 0x10), row(0x2010, 0x10, False), row(0x2020, 0x10)])
        self.assertEqual((done["code_bytes"], done["code_padding_bytes"], done["data_bytes"]), (0x100 - 7, 7, 0x30))
        self.assertEqual((done["exact_code_bytes"], done["exact_data_bytes"]), (0x79, 0x10))
        self.assertEqual(done["total_bytes"], 0xf9 + 0x30)
        self.assertAlmostEqual(done["fuzzy_coverage_percent"], 100 * (0x89 + 0x20) / 0x129)

    def test_the_zeros_that_fill_the_file_do_not_count(self):
        data = bytes([1]) * 0x210 + bytes(0x1f0)  # its last block starts at 0x200
        pe = types.SimpleNamespace(image_base=0x400000, optional=bytes(36) + (512).to_bytes(4, "little"), read_va=lambda va, size: data[va - 0x402000:][:size], sections=[
            {"name": ".data", "virtual_address": 0x2000, "raw_size": 0x400, "virtual_size": 0x9000, "characteristics": 0x40}])
        self.assertEqual(share.of_exe(pe, [])["data"], [["0x00402000", "0x00402210"]])
        data = bytes([1]) * 0x100 + bytes(0x300)
        self.assertEqual(share.of_exe(pe, [])["data"], [["0x00402000", "0x00402200"]])

    def test_the_room_between_incrementally_linked_functions_does_not_count(self):
        data = b"\x90" * 0x10 + b"\xcc" * 0x20 + b"\x90" * 0x1d + b"\xcc" * 3
        pe = types.SimpleNamespace(image_base=0x400000, directories=[], optional=bytes(36) + (512).to_bytes(4, "little"), read_va=lambda va, size: data[va - 0x401000:][:size], sections=[
            {"name": ".text", "virtual_address": 0x1000, "raw_size": 0x50, "virtual_size": 0x50, "characteristics": 0x20}])
        self.assertEqual(share.of_exe(pe, [])["linker"], [["0x00401010", "0x00401030"]])

    def test_the_room_in_the_data_of_an_incremental_link_ends_at_the_debug_record(self):
        used, room, record = b"text" * 100 + b"end\0", b"\0" * 76, b"RSDS"
        data = used + room + record
        directory = struct.pack("<IIHHIIII", 0, 0, 0, 0, 2, 4, 0x1000 + len(used + room), 0)
        pe = types.SimpleNamespace(
            image_base=0x400000, directories=[(0, 0)] * share.DEBUG + [(0x2000, 28)],
            sections=[{"name": ".rdata", "virtual_address": 0x1000, "raw_size": len(data)}],
            read_va=lambda va, size: (data + b"\0" * (0x1000 - len(data)) + directory)[va - 0x401000:][:size])
        self.assertEqual(share.data_room(pe), [(0x401000 + 416, 0x401000 + len(used + room))])

    def test_the_room_at_the_end_of_data_does_not_count(self):
        def room(zeros):
            data = b"text" * 100 + b"\0" * zeros
            return share.data_room(types.SimpleNamespace(image_base=0x400000, directories=[], sections=[
                {"name": ".data", "virtual_address": 0x3000, "raw_size": len(data), "virtual_size": 0x9000}],
                read_va=lambda va, size: data[va - 0x403000:][:size]))
        self.assertEqual(room(96), [(0x403000 + 416, 0x403000 + 496)])
        self.assertEqual(room(48), [])

    def test_a_byte_counts_once(self):
        done = share.share(self.PROGRAM, [row(0x1000, 0x20), row(0x1010, 0x10), row(0x1000, 0x20, False, 90.0)], [])
        self.assertEqual(done["exact_match_bytes"], 0x20)
        self.assertAlmostEqual(done["fuzzy_coverage_percent"], done["exact_match_percent"])


if __name__ == "__main__":
    unittest.main()
