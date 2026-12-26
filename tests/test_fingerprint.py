"""Structural differences of a function that register allocation and instruction order cannot change."""
import collections
import unittest

from vc8 import fingerprint

VA = 0x401000
CALL_A = b"\xe8\xfb\x0f\x00\x00\xc3"                          # call 0x402000; ret
CALL_B = b"\xe8\xfb\x1f\x00\x00\xc3"                          # call 0x403000; ret
TAIL = b"\x85\xc0\x74\x05\xe9\xf7\x0f\x00\x00\xeb\x00\xc3"     # test; je; jmp 0x402000; jmp short (inside); ret
BRANCH = b"\x85\xc0\x74\x01\xc3\xc3"                          # test; je; ret; ret
FIELD_TWICE = b"\x0f\xb7\x41\x58\x0f\xb7\x51\x58\xc3"          # movzx eax/edx, word ptr [ecx+0x58] twice
FIELD_ONCE = b"\x0f\xb7\x41\x58\x89\xc2\xc3"                  # movzx eax, word ptr [ecx+0x58]; mov edx, eax
STORES = (b"\xd9\x59\x08"                                     # fstp dword ptr [ecx+8]
          b"\x89\x46\xfc"                                     # mov [esi-4], eax
          b"\x8d\x41\x10"                                     # lea eax, [ecx+0x10]
          b"\xa1\x04\x00\x80\x00\xc3")                        # mov eax, [0x800004]
LOADS = (b"\xd9\x41\x08"                                      # fld dword ptr [ecx+8]
         b"\x89\x46\xfc"
         b"\xa1\x04\x00\x80\x00"
         b"\xa3\x04\x00\x80\x00\xc3")                         # mov [0x800004], eax
FRAME_30 = b"\x56\x83\xec\x30\x89\xce\x56\xe8\xf4\x0f\x00\x00\x83\xc4\x30\x5e\xc3"  # push esi; sub esp, 0x30; ...
FRAME_18 = b"\x57\x83\xec\x18\x89\xcf\x57\xe8\xf4\x0f\x00\x00\x83\xc4\x18\x5f\xc3"  # push edi; sub esp, 0x18; ...
XOR = b"\x31\xc0\xc3"                                         # xor eax, eax
MOV = b"\xb8\x00\x00\x00\x00\xc3"                             # mov eax, 0
ORDER_1 = b"\x8b\x01\x8b\x51\x04\xc3"                         # mov eax, [ecx]; mov edx, [ecx+4]
ORDER_2 = b"\x8b\x51\x04\x8b\x01\xc3"                         # the same, swapped
INDIRECT_10 = b"\xff\x50\x10\xff\xd0\xc3"                     # call [eax+0x10]; call eax
INDIRECT_14 = b"\xff\x50\x14\xff\xd0\xc3"                     # call [eax+0x14]; call eax
SWITCH = (b"\x8b\x44\x24\x04\x83\xf8\x02\x77\x13"             # mov eax, [esp+4]; cmp eax, 2; ja default
          b"\xff\x24\x85\x20\x10\x40\x00"                     # jmp [eax*4+table]
          b"\xb8\x01\x00\x00\x00\xc3\xb8\x02\x00\x00\x00\xc3\x31\xc0\xc3\x90"
          b"\x10\x10\x40\x00\x16\x10\x40\x00\x1c\x10\x40\x00")  # the table inside the function
IMAGE = range(0x400000, 0x900000)
NAMES = {0x402000: "DrawGameMessages", 0x403000: "DrawCoinTotal", 0x800004: "g_state"}

SHOW = fingerprint.shower(NAMES.get)


def linked(code):
    return fingerprint.linked(code, VA, IMAGE)


class FingerprintTests(unittest.TestCase):
    def compare(self, original, ours):
        return fingerprint.compare(linked(original), linked(ours), SHOW)

    def test_exact_input_has_distance_zero(self):
        for code in (CALL_A, STORES, FRAME_30, SWITCH):
            with self.subTest(code=code):
                self.assertEqual(self.compare(code, code), ("D", 0, []))

    def test_calls_are_named(self):
        self.assertEqual(self.compare(CALL_A, CALL_B),
                         ("A", 2, ["only original calls DrawGameMessages", "only ours calls DrawCoinTotal"]))

    def test_tail_jump_is_a_call_and_a_jump_inside_is_not(self):
        features = linked(TAIL)
        self.assertEqual(dict(features["calls"]), {0x402000: 1})
        self.assertEqual((features["branches"], features["returns"]), (1, 1))

    def test_branch_and_return_counts(self):
        self.assertEqual(self.compare(BRANCH, XOR)[:2], ("A", 2))
        self.assertEqual(self.compare(BRANCH, XOR)[2][:2], ["conditional branches: original 1, ours 0",
                                                             "returns: original 2, ours 1"])

    def test_indirect_calls_count_by_form(self):
        self.assertEqual(self.compare(INDIRECT_10, INDIRECT_14),
                         ("A", 2, ["only original calls indirect [reg+0x10]", "only ours calls indirect [reg+0x14]"]))

    def test_field_reads(self):
        group, distance, differences = self.compare(FIELD_TWICE, FIELD_ONCE)
        self.assertEqual((group, distance), ("B", 1))
        self.assertEqual(differences[0], "only original reads field +0x58 word")

    def test_writes_lea_and_globals(self):
        group, distance, differences = self.compare(STORES, LOADS)
        self.assertEqual((group, distance), ("B", 4))
        self.assertEqual(set(differences[:4]), {"only original takes &field +0x10", "only ours reads field +0x8 dword",
                                                "only original writes field +0x8 dword",
                                                "only ours writes global g_state dword"})

    def test_frame_and_saved_registers(self):
        self.assertEqual(self.compare(FRAME_30, FRAME_18),
                         ("C", 3, ["frame: original 0x30, ours 0x18", "only original saves esi", "only ours saves edi"]))
        self.assertEqual(linked(FRAME_30)["saved"], ["esi"])  # the second push is an argument

    def test_instruction_mix(self):
        self.assertEqual(self.compare(XOR, MOV), ("C", 0, ["mnemonics: only original xor; only ours mov"]))

    def test_a_symbol_without_an_address_pairs_with_a_leftover_of_the_original(self):
        original, ours = linked(CALL_A), linked(CALL_A)
        ours["calls"] = collections.Counter({("?", "DrawIt"): 1})
        self.assertEqual(fingerprint.compare(original, ours, SHOW), ("D", 0, []))

    def test_order_and_registers_only(self):
        self.assertEqual(self.compare(ORDER_1, ORDER_2), ("D", 0, []))

    def test_jump_table_is_not_decoded(self):
        features = linked(SWITCH)
        self.assertEqual((features["branches"], features["returns"], dict(features["calls"])), (1, 3, {}))
        self.assertEqual(self.compare(SWITCH, ORDER_1)[0], "A")

    def test_report_fields_cap_the_hints(self):
        many = b"".join(bytes([0x8b, 0x41, offset]) for offset in range(0, 40, 4)) + b"\xc3"  # mov eax, [ecx+N]
        result = fingerprint.fields(linked(many), linked(XOR), SHOW)
        self.assertEqual(result["structure"], {"group": "B", "distance": 10})
        self.assertEqual(len(result["hints"]), fingerprint.HINTS)


if __name__ == "__main__":
    unittest.main()
