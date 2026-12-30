"""Finding a static library's functions in a program (compare/libmatch.py, compare/archive.py)."""
from pathlib import Path
import re
import struct
import tempfile
from types import SimpleNamespace
import unittest

from compare import archive, libmatch
from compare.binary import BinaryError, COFF


def assembler_coff(code, labels, section=".text"):
    """One code section; `labels` are (name, value, type, storage class) without auxiliaries."""
    symptr = 60 + len(code)
    strings = bytearray(b"\0\0\0\0")
    result = bytearray(struct.pack("<HHIIIHH", 0x14c, 1, 0, symptr, 1 + len(labels), 0, 0))
    result += struct.pack("<8sIIIIIIHHI", section.encode(), 0, 0, len(code), 60, 0, 0, 0, 0, 0x60500020)
    result += code
    result += struct.pack("<8sIhHBB", section.encode(), 0, 1, 0, 3, 0)
    for name, value, typ, storage in labels:
        raw = name.encode()
        if len(raw) > 8:
            field = struct.pack("<II", 0, len(strings))
            strings += raw + b"\0"
        else:
            field = raw.ljust(8, b"\0")
        result += field + struct.pack("<IhHBB", value, 1, typ, storage, 0)
    struct.pack_into("<I", strings, 0, len(strings))
    return bytes(result + strings)


class AssemblerExtentTests(unittest.TestCase):
    def load(self, code, labels, section=".text"):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        path = Path(temporary.name) / "member.obj"
        path.write_bytes(assembler_coff(code, labels, section))
        return archive.prepare_member(COFF(path), "libtest.lib", 7)

    def test_procedures_and_public_labels_extend_to_the_next_one(self):
        code = bytes(range(1, 13))
        obj = self.load(code, [("_a", 0, 0x20, 2), ("inner", 3, 0, 3), ("_b", 6, 0, 2), ("_c", 9, 0x20, 2)])
        self.assertEqual(obj.extract_function("_a")["bytes"], code[:6])
        self.assertEqual(obj.extract_function("_b")["bytes"], code[6:9])
        self.assertEqual(obj.extract_function("_c")["bytes"], code[9:])
        # A static non-procedure label stays a label inside its procedure.
        self.assertFalse(any(s["name"] == "libtest#00007:inner" and s["type"] & 0x20 for s in obj.symbols))

    def test_static_procedures_split_and_aliases_share_an_extent(self):
        code = bytes(12)
        obj = self.load(code, [("_a", 0, 0x20, 2), ("_alias", 0, 0, 2), ("helper", 8, 0x20, 3)])
        self.assertEqual(obj.extract_function("_a")["size"], 8)
        self.assertEqual(obj.extract_function("_alias")["size"], 8)
        self.assertEqual(obj.extract_function("libtest#00007:helper")["size"], 4)

    def test_sole_procedure_keeps_its_section_end_extent(self):
        code = bytes(range(1, 11))
        obj = self.load(code, [("_a", 0, 0x20, 2), ("_entry", 6, 0, 2)])
        self.assertEqual(obj.extract_function("_a")["bytes"], code)
        # Labels alone (no procedure) are split at each public label.
        obj = self.load(code, [("_x", 0, 0, 2), ("_y", 4, 0, 2)])
        self.assertEqual(obj.extract_function("_y")["bytes"], code[4:])

    def test_code_before_the_first_procedure_belongs_to_the_segment_start(self):
        # strchr.asm: an exit path and alignment fill before `_strchr`, with an interior public label.
        code = bytes(range(1, 21))
        obj = self.load(code, [("$$000000", 0, 0, 3), ("_strchr", 8, 0x20, 2), ("_entry", 12, 0, 2)])
        self.assertEqual(obj.extract_function("libtest#00007:$$000000")["bytes"], code[:8])
        self.assertEqual(obj.extract_function("_strchr")["bytes"], code[8:])
        # Without leading code the segment-start symbol stays a label.
        obj = self.load(code, [("$$000000", 0, 0, 3), ("_a", 0, 0x20, 2), ("_b", 8, 0x20, 2)])
        self.assertFalse(any(s["name"] == "libtest#00007:$$000000" and s["type"] & 0x20 for s in obj.symbols))

    def test_catch_blocks_stay_inside_their_function(self):
        code = bytes(range(1, 13))
        obj = self.load(code, [("_f", 0, 0x20, 2), ("__catch$_f$0", 8, 0x20, 3)])
        # The function owns its whole section, catch blocks included; they get no extent.
        self.assertEqual(obj.extract_function("_f")["bytes"], code)
        with self.assertRaisesRegex(BinaryError, "TotalSize"):
            obj.extract_function("libtest#00007:__catch$_f$0")
        # Several non-funclet functions with catch blocks are not split by guesswork.
        obj = self.load(code, [("_f", 0, 0x20, 2), ("_g", 4, 0x20, 2), ("__catch$_f$0", 8, 0x20, 3)])
        with self.assertRaisesRegex(BinaryError, "TotalSize"):
            obj.extract_function("_f")

    def test_unwind_funclets_and_eh_handler_split_at_each_label(self):
        code = bytes(range(1, 41))
        obj = self.load(code, [("__unwindfunclet$_f$0", 0, 0x20, 3), ("__unwindfunclet$_f$1", 8, 0x20, 3),
                               ("__ehhandler$_f", 16, 0x20, 3)])
        self.assertEqual(obj.extract_function("libtest#00007:__unwindfunclet$_f$0")["bytes"], code[:8])
        self.assertEqual(obj.extract_function("libtest#00007:__unwindfunclet$_f$1")["bytes"], code[8:16])
        self.assertEqual(obj.extract_function("libtest#00007:__ehhandler$_f")["bytes"], code[16:])

    def test_funclets_of_2003_are_split_from_their_handler(self):
        code = bytes(range(1, 19))
        obj = self.load(code, [("$L11876", 0, 0x20, 3), ("__ehhandler$_f", 8, 0x20, 3)], section=".text$x")
        self.assertEqual(obj.extract_function("libtest#00007:$L11876")["bytes"], code[:8])
        self.assertEqual(obj.extract_function("libtest#00007:__ehhandler$_f")["bytes"], code[8:])

    def test_the_signature_in_front_of_the_exception_handler_has_a_name(self):
        code = b"VC20XC00" + bytes(range(1, 9))
        obj = self.load(code, [("__except_handler3", 8, 0x20, 2)])
        self.assertEqual(obj.extract_function("libtest#00007:$$000000")["bytes"], code[:8])
        self.assertEqual(obj.extract_function("__except_handler3")["bytes"], code[8:])


class ObjectOrderPlacementTests(unittest.TestCase):
    TEXT = 0x1000

    def place(self, code, *sizes_hits):
        sequence = [{"size": size, "hits": hits} for size, hits in sizes_hits]
        placed = libmatch.place_by_order([sequence], code, self.TEXT)
        return [placed.get(id(item)) for item in sequence]

    def test_twin_functions_are_placed_after_their_unique_neighbour(self):
        code = bytes(64)
        # A unique 16-byte function, then two 8-byte twins matching at both places.
        self.assertEqual(self.place(code, (16, [0x1000]), (8, [0x1010, 0x1018]), (8, [0x1010, 0x1018])),
                         [0x1000, 0x1010, 0x1018])

    def test_int3_alignment_gap_is_adjacent_but_other_bytes_are_not(self):
        code = bytearray(64)
        code[0x0c:0x10] = b"\xcc" * 4
        self.assertEqual(self.place(bytes(code), (12, [0x1000]), (8, [0x1010, 0x1030])), [0x1000, 0x1010])
        code[0x0c] = 0x90
        self.assertEqual(self.place(bytes(code), (12, [0x1000]), (8, [0x1010, 0x1030])), [0x1000, None])

    def test_map_anchor_places_twins_and_short_functions_need_one(self):
        code = bytes(64)
        twin, other = {"symbol": "_memcpy", "size": 8, "hits": [0x1000, 0x1020]}, \
            {"symbol": "_memmove", "size": 8, "hits": [0x1000, 0x1020]}
        tiny = {"symbol": "_tiny", "size": 4, "hits": [0x1030]}
        placed = libmatch.place_by_order([[twin], [other], [tiny]], code, self.TEXT, {"_memmove": 0x1020})
        self.assertEqual((placed.get(id(twin)), placed.get(id(other)), placed.get(id(tiny))),
                         (None, 0x1020, None))
        placed = libmatch.place_by_order([[tiny]], code, self.TEXT, {"_tiny": 0x1030})
        self.assertEqual(placed.get(id(tiny)), 0x1030)
        # An anchor that is not one of the masked hits proves nothing.
        self.assertEqual(libmatch.place_by_order([[tiny]], code, self.TEXT, {"_tiny": 0x1000}), {})

    def test_short_functions_between_placed_neighbours_are_tiled(self):
        # 0x1000: 8-byte placed function; 0x1008: `jmp` tail (masked rel32), absent
        # setter, 4-byte getter after int3 fill; 0x1010: placed function.
        code = bytearray(b"\x90" * 8 + b"\xe9\x01\x02\x03\x04\xcc\xcc\xcc" + b"\x8b\x41\x04\xc3" + bytes(12))
        code[0x0d:0x10] = b"\xcc\xcc\xcc"
        code[0x10:0x14] = b"\x8b\x41\x04\xc3"

        def item(raw, relocations=()):
            return {"size": len(raw), "region": {"bytes": raw, "relocations": [{"offset": o} for o in relocations]}}
        first, tail, absent, getter, last = (item(b"\x90" * 8), item(b"\xe9\0\0\0\0", [1]),
                                             item(b"\xa1\0\0\0\0\xc3", [1]), item(b"\x8b\x41\x04\xc3"),
                                             item(b"\0" * 4))
        placed = {id(first): 0x1000, id(last): 0x1014}
        result = libmatch.place_between([[first, tail, absent, getter, last]], placed, bytes(code), self.TEXT)
        self.assertEqual((result.get(id(tail)), result.get(id(absent)), result.get(id(getter))),
                         (0x1008, None, 0x1010))
        # Two ways to tile the same bytes prove nothing.
        twin = item(b"\x8b\x41\x04\xc3")
        result = libmatch.place_between([[first, tail, twin, getter, last]], placed, bytes(code), self.TEXT)
        self.assertNotIn(id(getter), result)

    def test_trailing_functions_of_a_member_tile_up_to_the_next_mapped_start(self):
        # 0x1000: placed 2-byte function; 0x1002: lone `ret`; 0x1003: other mapped code.
        code = b"\xff\xd0\xc3\x55"

        def item(raw):
            return {"size": len(raw), "region": {"bytes": raw, "relocations": []}}
        call, ret = item(b"\xff\xd0"), item(b"\xc3")
        self.assertEqual(libmatch.place_between([[call, ret]], {id(call): 0x1000}, code, self.TEXT, [0x1003]),
                         {id(ret): 0x1002})
        self.assertEqual(libmatch.place_between([[call, ret]], {id(call): 0x1000}, code, self.TEXT), {})

    def test_leading_functions_of_a_member_tile_from_the_last_mapped_end(self):
        # 0x1000: other mapped code; 0x1002: lone `ret`; 0x1003: placed function of the member.
        code = b"\x55\x5d\xc3\xff\xd0"

        def item(raw, **extra):
            return {"size": len(raw), "region": {"bytes": raw, "relocations": []}, **extra}
        ret, call = item(b"\xc3"), item(b"\xff\xd0")
        self.assertEqual(libmatch.place_between([[ret, call]], {id(call): 0x1003}, code, self.TEXT, None, [0x1002]),
                         {id(ret): 0x1002})
        self.assertEqual(libmatch.place_between([[ret, call]], {id(call): 0x1003}, code, self.TEXT), {})
        # A COMDAT several members define, laid out elsewhere, is no left neighbour.
        shared = item(b"\x90" * 4, shared=True)
        self.assertEqual(libmatch.place_between([[shared, ret, call]], {id(shared): 0x2000, id(call): 0x1003}, code,
                                       self.TEXT, None, [0x1002]), {id(ret): 0x1002})

    def test_twins_at_one_address_are_told_apart_by_a_settled_neighbour(self):
        # __CIsin and its asin twin both claim 0x1000; the map binds __CIsin there.
        # Their `_default` twins both claim 0x1008, beside their own member's first function.
        empty = {"bytes": b"", "relocations": [], "symbol": {"section": 1}}

        def candidate(symbol, va, item, beside=()):
            return {"symbol": symbol, "va": va, "item": item, "beside": list(beside), "region": empty}
        sin, asin = candidate("__CIsin", 0x1000, 1), candidate("__CIasin", 0x1000, 2)
        sin_default, asin_default = candidate("__CIsin_default", 0x1008, 3, [1]), \
            candidate("__CIasin_default", 0x1008, 4, [2])
        kept = libmatch.resolve_claims([sin, asin, sin_default, asin_default], {"__CIsin": 0x1000}, b"", self.TEXT)
        self.assertEqual([c["symbol"] for c in kept], ["__CIsin", "__CIsin_default"])
        self.assertEqual(libmatch.resolve_claims([sin, asin, sin_default, asin_default], {}, b"", self.TEXT), [])

    def test_open_rows_are_renamed_resized_or_contradict(self):
        records = [{"address": 0x1000, "symbol": "_printf", "size": 40},     # holds _printf_l after it
                   {"address": 0x1030, "symbol": "__CIsqrt", "size": 8},
                   {"address": 0x1038, "symbol": "_fun_00001038", "size": 8},  # its interior `_sqrt`
                   {"address": 0x1040, "symbol": "_fun_00001040", "size": 4},
                   {"address": 0x1050, "symbol": "_ours", "size": 4},
                   {"address": 0x1060, "symbol": "_fun_00002000", "size": 4}]  # not its own address
        rows = libmatch.open_rows(records, {"_ours"}, {"_printf", "__CIsqrt", "_ours"})
        self.assertEqual([r["address"] for r in rows], [0x1000, 0x1030, 0x1038, 0x1040])

        def c(symbol, va, size):
            return {"symbol": symbol, "va": va, "size": size}
        printf, printf_l, sqrt, getter = c("_printf", 0x1000, 24), c("__printf_l", 0x1018, 16), \
            c("__CIsqrt", 0x1030, 16), c("____setlc_active_func", 0x1040, 4)
        kept, replaced = libmatch.settle_rows([printf, printf_l, sqrt, getter], rows)
        self.assertEqual(kept, [printf, printf_l, sqrt, getter])
        self.assertEqual({key: value["symbol"] for key, value in replaced.items()},
                         {(0x1000, "_printf"): "_printf", (0x1030, "__CIsqrt"): "__CIsqrt",
                          (0x1038, "_fun_00001038"): "__CIsqrt", (0x1040, "_fun_00001040"): "____setlc_active_func"})
        # Without its own function the long row still covers __printf_l; a function running
        # past an address name contradicts it.
        self.assertEqual(libmatch.settle_rows([printf_l], rows)[0], [])
        self.assertEqual(libmatch.settle_rows([c("_long", 0x1038, 10)], rows)[0], [])

    def test_short_function_is_placed_where_its_relocations_point_at_bound_names(self):
        # mov eax, [__crtheap]; ret at 0x1000 and at 0x1010 (another global).
        code = b"\xa1\x00\x90\x00\x00\xc3" + b"\xcc" * 10 + b"\xa1\x04\x90\x00\x00\xc3"

        class Obj:
            symbol_by_index = {0: {"section": 3}}

        def item(symbol, target):
            relocation = {"symbol": target, "symbol_index": 0, "type": 6, "offset": 1}
            return {"symbol": symbol, "size": 6, "obj": Obj(),
                    "region": {"bytes": b"\xa1\0\0\0\0\xc3", "relocations": [relocation],
                               "symbol": {"section": 1}}}
        heap, app = item("__get_heap_handle", "__crtheap"), item("___get_app_type", "___app_type")
        bindings = {"__crtheap": 0x9000}
        result = libmatch.place_by_references([[heap], [app]], {}, code, self.TEXT, bindings,
                                              [(0x1000, 0x1006), (0x1010, 0x1016)])
        self.assertEqual(result, {id(heap): 0x1000})
        # A target the map does not bind proves nothing; a bound name is never placed again.
        self.assertEqual(libmatch.place_by_references([[app]], {}, code, self.TEXT, bindings, [(0x1010, 0x1016)]), {})
        bindings["__get_heap_handle"] = 0x2000
        self.assertEqual(libmatch.place_by_references([[heap]], {}, code, self.TEXT, bindings, [(0x1000, 0x1006)]), {})

    def test_alternative_definitions_bind_only_through_one_linked_member(self):
        defined = {"___app_type": {("libcmt.lib", 448, False), ("libcmt.lib", 467, False)},
                   "_folded": {("libcmt.lib", 1, True), ("libcmt.lib", 2, True)}}
        self.assertEqual(libmatch.linked_owners(defined, defined, {("libcmt.lib", 467)}), {"___app_type"})
        self.assertEqual(libmatch.linked_owners(defined, defined, set()), set())
        self.assertEqual(libmatch.linked_owners(defined, defined, {("libcmt.lib", 448), ("libcmt.lib", 467)}), set())

    def test_neighbours_step_over_absent_and_elsewhere_linked_functions(self):
        code = bytes(96)
        # One member's static twins sit before its unique function, with the shared
        # COMDAT helper (defined by both members) in between; the other member's
        # twins sit directly before its own unique function, its helper copy dropped.
        def member(start, unique):
            return [{"symbol": "_twin", "size": 8, "hits": [0x1000, 0x1030]},
                    {"symbol": "_gone", "size": 8, "hits": []},
                    {"symbol": "_shared", "size": 8, "hits": [0x1008], "shared": True},
                    {"symbol": unique, "size": 16, "hits": [start]}]
        first, second = member(0x1010, "_a"), member(0x1038, "_b")
        placed = libmatch.place_by_order([first, second], code, self.TEXT)
        self.assertEqual((placed.get(id(first[0])), placed.get(id(second[0]))), (0x1000, 0x1030))
        # A shared function never anchors: the second member's twin is not put before its copy.
        second[3]["hits"] = []
        placed = libmatch.place_by_order([first, second], code, self.TEXT)
        self.assertIsNone(placed.get(id(second[0])))

    def test_mapped_near_miss_anchors_its_neighbours_only(self):
        code = bytes(64)
        twin = {"symbol": "_twin", "size": 8, "hits": [0x1000, 0x1020]}
        mapped = {"symbol": "_near", "size": 16, "hits": [], "anchor_only": True}
        placed = libmatch.place_by_order([[twin, mapped]], code, self.TEXT, {"_near": 0x1028})
        self.assertEqual((placed[id(twin)], placed[id(mapped)]), (0x1020, 0x1028))
        self.assertEqual(libmatch.place_by_order([[twin, mapped]], code, self.TEXT), {})
        raw = bytes(range(32))
        # At most one changed byte in 16 outside relocations.
        self.assertTrue(libmatch.near_miss(raw, set(), raw[:30] + b"\xff\xff", 0))
        self.assertFalse(libmatch.near_miss(raw, set(), raw[:29] + b"\xff\xff\xff", 0))
        self.assertTrue(libmatch.near_miss(raw, {29}, raw[:29] + b"\xff\xff\xff", 0))
        self.assertFalse(libmatch.near_miss(raw, set(), raw, 1))

    def test_twin_whose_call_lands_on_another_mapped_function_is_rejected(self):
        # call rel32 to 0x1010 from a candidate placed at 0x1000.
        code = bytes([0xe8]) + struct.pack("<i", 0x1010 - 0x1005) + bytes(27)
        symbols = {1: {"name": "_helper", "section": 0}, 2: {"name": "_whelper", "section": 0}}
        records = [{"address": 0x1010, "symbol": "_helper", "size": 16},
                   {"address": 0x1020, "symbol": "_unsized", "size": None}]

        def candidate(callee):
            region = {"bytes": bytes([0xe8, 0, 0, 0, 0]), "symbol": {"section": 1},
                      "relocations": [{"offset": 1, "type": 20, "symbol": symbols[callee]["name"],
                                       "symbol_index": callee}]}
            return {"va": 0x1000, "region": region, "obj": SimpleNamespace(symbol_by_index=symbols)}
        occupants = libmatch.functions_at(records)
        self.assertEqual(occupants, {0x1010: {"_helper"}})
        self.assertEqual(list(libmatch.displaced_calls(candidate(1), occupants, code, self.TEXT)), [])
        self.assertEqual(list(libmatch.displaced_calls(candidate(2), occupants, code, self.TEXT)), [("_whelper", 0x1010)])
        # An address the map holds without an extent is no evidence.
        self.assertEqual(list(libmatch.displaced_calls(candidate(2), libmatch.functions_at(records[1:]), code, self.TEXT)), [])

    def test_backward_placement_and_unresolvable_runs(self):
        code = bytes(64)
        self.assertEqual(self.place(code, (8, [0x1000, 0x1020]), (8, [0x1008])), [0x1000, 0x1008])
        self.assertEqual(self.place(code, (8, [0x1000, 0x1020]), (8, [0x1008, 0x1028])), [None, None])


class OccurrenceTests(unittest.TestCase):
    def test_the_same_places_as_the_plain_pattern_finds(self):
        code = b"\0\0\x8b\x44\x24\x04\xe8\1\2\3\4\xc3\x8b\x44\x24\x04\xe8\5\6\7\x08\xc3" + b"\0" * 9
        for raw, masked in ((b"\x8b\x44\x24\x04\xe8\0\0\0\0\xc3", {5, 6, 7, 8}), (b"\0\0\0", set()),
                            (b"\0\0", {0, 1})):
            pattern = b"".join(b"." if i in masked else re.escape(raw[i:i + 1]) for i in range(len(raw)))
            self.assertEqual(libmatch.occurrences(raw, masked, code),
                             [m.start() for m in re.finditer(pattern, code, re.S)])


if __name__ == "__main__":
    unittest.main()
