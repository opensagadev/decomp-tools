"""Tag the differing spots of a function with the idiom signatures of notes/idioms.md."""
import re
import unittest

from vc8 import diffclass, idiomscan

VA = 0x401000


class SignatureTests(unittest.TestCase):
    def tags(self, target, base):
        return idiomscan.signatures(*(diffclass.plain(diffclass.disassemble(code, VA)) for code in (target, base)))

    def test_each_signature_names_its_idiom(self):
        cases = [
            (["I3"], b"\x3b\x05\x00\x10\x40\x00\xc3", b"\x39\x05\x00\x10\x40\x00\xc3"),  # cmp eax,[m] / cmp [m],eax
            (["I17"], b"\x85\xc0\x74\x01\x40\xc3", b"\x85\xc0\x74\x01\xc3\x40\xc3"),      # extra ret on our side
            (["I20"], b"\x3b\xc1\xc3", b"\x3b\xc1\x1b\xc0\xc3"),                          # sbb on our side
            (["I22"], b"\x85\xc0\x74\x00\xc3", b"\x85\xc0\x75\x00\xc3"),                  # je / jne
            (["I23"], b"\x83\xf8\x10\x77\x00\xc3", b"\x83\xf8\x11\x73\x00\xc3"),          # <= 16 / < 17
            (["C"], b"\xb8\x01\x00\x00\x00\xc3", b"\xb8\x02\x00\x00\x00\xc3"),            # mov eax, 1 / 2
            (["I8"], b"\x83\xec\x08\xc3", b"\x83\xec\x0c\xc3"),                           # frame size
            (["U1"], b"\x8b\x04\x03\xc3", b"\x8b\x04\x18\xc3"),                           # [ebx+eax] / [eax+ebx]
            (["U3"], b"\x8b\x01\xc3", b"\x8b\x11\xc3"),                                   # eax / edx
            (["U7"], b"\x8b\x44\x24\x04\xc3", b"\x8b\x44\x24\x08\xc3"),                   # [esp+4] / [esp+8]
            (["U3"], b"\xc3", b"\x56\x5e\xc3"),                                           # extra saved register
            (["?"], b"\xc3", b"\x40\xc3"),                                                # inc eax: nothing known
            ([], b"\x8d\x49\x00\xc3", b"\xc3"),                                           # alignment filler only
        ]
        for expected, target, base in cases:
            with self.subTest(expected=expected, base=base.hex()):
                self.assertEqual(self.tags(target, base), expected)

    def test_loop_and_guard_signatures(self):
        cases = [
            # mov [esi+0x18], cl before `cmp ecx, 6` / after it
            ("I27", "7400884e1883f9067500c3", "740083f9067500884e18c3"),
            # stores to two arrays interleaved / one array after the other
            ("I28", "a300104000a300204000a304104000a304204000c3", "a300104000a304104000a300204000a304204000c3"),
            ("I28", "33c0c3", "33c0f3abc3"),                                       # rep stosd on our side only
            # jne .next; xor eax, eax; ret  vs  je .ret0 shared with the next test
            ("I29", "85c9750333c0c3833900c3", "85c9740383390033c0c3"),
            ("I30", "83e801740083e8017400c3", "83f801740083f8027400c3"),           # sub/je chain / cmp/je
            # fld a; fmul b; fld c; fmul d  vs  fld c; fmul d; fld a; fmul b
            ("I31", "d901d84904d94108d8490cdee9c3", "d94108d8490cd901d84904dee1c3"),
        ]
        for expected, target, base in cases:
            with self.subTest(expected=expected, base=base):
                self.assertIn(expected, self.tags(bytes.fromhex(target), bytes.fromhex(base)))

    def test_new_signatures_stay_off_unrelated_spots(self):
        for target, base in (("8b01c3", "8b11c3"), ("83f8107700c3", "83f8117300c3"), ("c3", "40c3")):
            with self.subTest(base=base):
                tags = self.tags(bytes.fromhex(target), bytes.fromhex(base))
                self.assertFalse({"I27", "I28", "I29", "I30", "I31"} & set(tags))

    def test_moved_instructions_are_statement_order(self):
        # mov eax,[m]; mov edx,[ecx+4]; inc eax  vs  mov edx,[ecx+4]; mov eax,[m]; inc eax
        target = b"\xa1\x00\x10\x40\x00\x8b\x51\x04\x40\xc3"
        base = b"\x8b\x51\x04\xa1\x00\x10\x40\x00\x40\xc3"
        self.assertIn("I4", self.tags(target, base))


class TierTests(unittest.TestCase):
    def test_tiers(self):
        self.assertEqual(idiomscan.tier(["I3", "C"]), "I")
        self.assertEqual(idiomscan.tier(["I17", "U3"]), "mixed")
        self.assertEqual(idiomscan.tier(["I17", "?"]), "mixed")
        self.assertEqual(idiomscan.tier(["U3", "?"]), "unexplained")
        self.assertEqual(idiomscan.tier(["U3", "U7"]), "U")


class CatalogueTests(unittest.TestCase):
    def test_every_tag_has_an_entry(self):
        entries = idiomscan.entries()
        tags = re.findall(r"^  ([IU]\d+) ", idiomscan.__doc__, re.M)
        self.assertGreater(len(tags), 20)
        self.assertEqual([tag for tag in tags if tag not in entries], [])
        self.assertEqual(idiomscan.tag_text("I3")[0], "compare operand order follows the source")


if __name__ == "__main__":
    unittest.main()
