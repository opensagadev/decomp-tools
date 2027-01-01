import importlib
import struct
import sys
import unittest

CODE, DATA = 0x1000, 0x2000


def program():
    """Functions at +0x10 and +0x20, a jump to the second at +0, and the table of class Box at DATA + 0x34."""
    code = bytearray(b"\x90" * 0x40)
    code[0:5] = b"\xe9" + struct.pack("<i", 0x20 - 5)
    data = bytearray(0x50)
    data[0x8:0x8 + 11] = b".?AVBox@@\0\0"
    struct.pack_into("<IIII", data, 0x20, 0, 0, 0, DATA)
    struct.pack_into("<IIII", data, 0x30, DATA + 0x20, CODE + 0x10, CODE, 0)
    return importlib.import_module("annotated.vtable").Program([(CODE, bytes(code)), (DATA, bytes(data))], (CODE, CODE + 0x40))


class VtableTests(unittest.TestCase):
    def setUp(self):
        self.addCleanup(sys.modules.pop, "annotated.vtable", None)

    def test_a_class_is_found_by_its_type_information(self):
        self.assertEqual(list(program().of_class("Box")), [DATA + 0x34])
        self.assertEqual(list(program().of_class("ox")), [])

    def test_slots_follow_the_jumps_of_an_incremental_link(self):
        self.assertEqual(program().slots(DATA + 0x34), [CODE + 0x10, CODE + 0x20])

    def test_a_function_is_found_directly_and_behind_a_jump(self):
        self.assertEqual(program().holding(CODE + 0x10), [DATA + 0x34])
        self.assertEqual(program().holding(CODE + 0x20), [DATA + 0x34])
        self.assertEqual(program().holding(CODE + 0x30), [])


if __name__ == "__main__":
    unittest.main()
