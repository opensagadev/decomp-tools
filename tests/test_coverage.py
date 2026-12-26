"""Keep native objdiff similarity separate from exact original code coverage."""
import re
import unittest

from compare import coverage

CLASSES = tuple((name, "") for name in ("exact", "library", "linker", "different_padding", "different", "undefined",
                                        "padding", "unidentified"))


class ProgressTests(unittest.TestCase):
    target = {"text_va": "0x401000", "text_size": "0x1000"}

    def row(self, address=0x401000, size=16, exact=True):
        return {"name": "f", "address": hex(address), "target_size": size,
                "exact_match": exact, "objdiff_percent": 100.0}

    def test_unmapped_code_stays_in_denominator(self):
        stats = coverage.progress([self.row()], self.target)
        self.assertEqual(stats["matched_code_bytes"], 16)
        self.assertEqual(stats["text_bytes"], 4096)
        self.assertEqual(stats["matching_percent"], 100 * 16 / 4096)

    def test_similarity_does_not_count_as_matching(self):
        stats = coverage.progress([self.row(exact=False)], self.target)
        self.assertEqual(stats["matching_percent"], 0)
        self.assertEqual(stats["mapped_code_bytes"], 16)

    def test_fuzzy_coverage_without_padding_uses_original_text_denominator(self):
        row = self.row(exact=False)
        row["objects"] = [{"objdiff_percent": 50.0}]
        stats = coverage.progress([row], self.target)
        self.assertEqual(stats["fuzzy_coverage_percent"], 100 * 8 / 4096)
        self.assertEqual(stats["matching_percent"], 0)

    def test_fuzzy_denominator_excludes_only_padding_text_data_and_import_thunks(self):
        row = self.row(exact=False)
        row["objects"] = [{"objdiff_percent": 50.0}]
        padding = [{"address": 0x401010, "size": 6, "exact": False}]
        data = [{"address": "0x401100", "target_size": 90}, {"address": "0x403000", "target_size": 50}]
        externals = [{"kind": "import thunk", "address": "0x401200", "size": 6},
                     {"kind": "import slot", "address": "0x403100", "size": 4}]
        stats = coverage.progress([row], self.target, padding, data, externals)
        self.assertEqual(stats["fuzzy_denominator_bytes"], 4096 - 6 - 90 - 6)
        self.assertEqual(stats["fuzzy_text_data_bytes"], 90)
        self.assertEqual(stats["fuzzy_coverage_percent"], 100 * 8 / (4096 - 6 - 90 - 6))
        self.assertEqual(stats["matching_with_padding_percent"], 100 * 0 / 4096)

    def test_fuzzy_aliases_count_once_at_least_similar_score(self):
        first = self.row(exact=False)
        first["objects"] = [{"objdiff_percent": 80.0}]
        alias = self.row(exact=False)
        alias["objects"] = [{"objdiff_percent": 60.0}]
        overlap = self.row(address=0x401008, exact=False)
        overlap["objects"] = [{"objdiff_percent": 40.0}]
        stats = coverage.progress([first, alias, overlap], self.target)
        self.assertAlmostEqual(stats["fuzzy_coverage_percent"],
                               100 * (8 * .6 + 8 * .4 + 8 * .4) / 4096)

    def test_fuzzy_match_scores_the_copy_the_linker_keeps(self):
        row = self.row(exact=False)
        row["objects"] = [{"objdiff_percent": 75.0}, {"objdiff_percent": 25.0}]
        stats = coverage.progress([row], self.target)
        self.assertEqual(stats["fuzzy_coverage_percent"], 100 * 12 / 4096)

    def test_aliases_and_overlaps_are_counted_once(self):
        stats = coverage.progress([self.row(), self.row(), self.row(0x401008)], self.target)
        self.assertEqual(stats["mapped_code_bytes"], 24)
        self.assertEqual(stats["matched_code_bytes"], 24)

    def test_functions_count_once_per_address_and_split_game_from_library(self):
        def named(address, size=8, exact=True, units=("src/a.cpp",)):
            return {**self.row(address, size, exact), "units": list(units)}
        rows = [named(0x401000), named(0x401000, None, False, ()),          # a function and its unsized alias
                named(0x401010, exact=False), named(0x401020, exact=False, units=()),
                named(0x401030, units=("lib/libcmt.lib/a.obj",)),
                named(0x401040, None, False, ())]                           # a label without an extent
        self.assertEqual(coverage.function_counts(rows),
                         {"functions": 4, "exact_functions": 2, "game_functions": 3, "exact_game_functions": 1,
                          "differing_game_functions": 1, "unwritten_game_functions": 1,
                          "library_functions": 1, "exact_library_functions": 1})
        stats = coverage.progress(rows, self.target)
        self.assertEqual((stats["mapped_functions"], stats["matched_functions"]), (6, 2))

    def test_unknown_boundaries_do_not_contribute(self):
        stats = coverage.progress([self.row(size=None, exact=False)], self.target)
        self.assertEqual(stats["mapped_code_bytes"], 0)
        self.assertEqual(stats["matched_functions"], 0)

    def test_outside_code_section_is_rejected(self):
        for address in (0x400fff, 0x401fff, 0x402000):
            with self.subTest(address=address), self.assertRaisesRegex(ValueError, "outside original"):
                coverage.progress([self.row(address)], self.target)


class TextCoverageTests(unittest.TestCase):
    target = {"text_va": "0x401000", "text_size": "0x1000"}

    def row(self, address=0x401000, size=16, exact=True):
        return {"name": "f", "address": hex(address), "target_size": size,
                "exact_match": exact, "objects": []}

    def test_categories_partition_original_text_and_preserve_strict_denominator(self):
        rows = [self.row(), self.row(0x401008, exact=False)]
        glue = [{"kind": "import thunk", "address": "0x401040", "size": 6}]
        stats = coverage.text_coverage(rows, self.target, glue)
        self.assertEqual(stats["exact_reconstruction_bytes"], 16)
        self.assertEqual(stats["mapped_not_exact_bytes"], 8)
        self.assertEqual(stats["excluded_import_glue_bytes"], 6)
        self.assertEqual(stats["unclassified_text_bytes"], 4096 - 24 - 6)
        self.assertEqual(stats["strict_original_text_exact_percent"],
                         coverage.progress(rows, self.target)["matching_percent"])
        self.assertEqual(stats["strict_original_text_denominator_bytes"], 4096)
        self.assertEqual(stats["reconstruction_scope_denominator_bytes"], 4090)
        self.assertEqual(stats["mapped_scope_denominator_bytes"], 24)

    def test_duplicate_aliases_and_import_slots_do_not_inflate_categories(self):
        row = self.row()
        thunk = {"kind": "import thunk", "address": "0x401040", "size": 6}
        slot = {"kind": "import slot", "address": "0x405000", "size": 4}
        stats = coverage.text_coverage([row, row], self.target, [thunk, thunk, slot])
        self.assertEqual(stats["mapped_reconstruction_bytes"], 16)
        self.assertEqual(stats["excluded_import_glue_bytes"], 6)

    def test_unknown_boundaries_and_padding_stay_unclassified(self):
        stats = coverage.text_coverage([self.row(size=None, exact=False)], self.target)
        self.assertEqual(stats["unclassified_text_bytes"], 4096)
        self.assertEqual(stats["mapped_scope_exact_percent"], 0)
        self.assertIn("unproven padding", stats["qualification"])

    def test_data_inside_text_is_classified_without_function_credit(self):
        rows = [self.row()]
        tables = [self.row(0x401100, 64), self.row(0x401200, 32, exact=False), self.row(0x405000, 8)]
        stats = coverage.text_coverage(rows, self.target, (), (), tables)
        self.assertEqual(stats["text_data_bytes"], 96)
        self.assertEqual(stats["exact_text_data_bytes"], 64)
        self.assertEqual(stats["unclassified_text_bytes"], 4096 - 16 - 96)
        self.assertEqual(stats["exact_reconstruction_bytes"], 16)
        with self.assertRaisesRegex(ValueError, "overlaps"):
            coverage.text_coverage(rows, self.target, (), (), [self.row(0x401008, 16)])

    def test_invalid_or_overlapping_categories_are_rejected(self):
        for address in (0x400fff, 0x401fff, 0x402000):
            with self.subTest(address=address), self.assertRaisesRegex(ValueError, "outside original"):
                coverage.text_coverage([self.row(address)], self.target)
        with self.assertRaisesRegex(ValueError, "overlap"):
            coverage.text_coverage([self.row()], self.target,
                                [{"kind": "import thunk", "address": "0x401008", "size": 6}])


class PaddingTests(unittest.TestCase):
    target = {"text_va": "0x401000", "text_size": "0x1000"}

    def row(self, address, size, exact=True):
        return {"name": "f", "address": hex(address), "target_size": size, "exact_match": exact}

    def reader(self, image):
        return lambda va, size: bytes(image[va - 0x401000:va - 0x401000 + size])

    def test_int3_and_nop_fill_between_functions_is_padding_exact_after_exact_function(self):
        image = bytearray(b"\xc3" * 0x1000)
        image[0x0c:0x10] = b"\xcc" * 4
        image[0x1d:0x20] = b"\x8d\x49\x00"
        rows = [self.row(0x401000, 12), self.row(0x401010, 13, exact=False), self.row(0x401020, 16)]
        runs = coverage.padding_runs(rows, self.target, self.reader(image))
        self.assertEqual(runs, [{"address": 0x40100c, "size": 4, "exact": True},
                                {"address": 0x40101d, "size": 3, "exact": False}])
        stats = coverage.progress(rows, self.target, runs)
        self.assertEqual(stats["matched_code_bytes"], 28)
        self.assertEqual(stats["matched_padding_bytes"], 4)
        self.assertEqual(stats["matched_code_with_padding_bytes"], 32)
        self.assertEqual(stats["padding_bytes"], 7)
        self.assertEqual(stats["matching_percent"], 100 * 28 / 4096)
        self.assertEqual(stats["matching_with_padding_percent"], 100 * 32 / 4096)
        text = coverage.text_coverage(rows, self.target, (), runs)
        self.assertEqual(text["alignment_padding_bytes"], 7)
        self.assertEqual(text["exact_alignment_padding_bytes"], 4)
        self.assertEqual(text["unclassified_text_bytes"], 4096 - 41)
        self.assertEqual(text["unclassified_non_padding_text_bytes"], 4096 - 48)
        self.assertEqual(text["strict_original_text_exact_percent"], stats["matching_percent"])

    def test_code_long_unaligned_or_unbounded_gaps_are_not_padding(self):
        image = bytearray(b"\xcc" * 0x1000)
        image[0x0d] = 0xc3  # a byte of code in the gap
        cases = [
            [self.row(0x401000, 12), self.row(0x401010, 16)],         # code inside the fill
            [self.row(0x401020, 4), self.row(0x401040, 16)],          # 28 bytes: longer than alignment
            [self.row(0x401050, 4), self.row(0x401057, 16)],          # next start not aligned
            [self.row(0x401050, 4), self.row(0x40105c, 16)],          # 8 bytes: not shorter than 4-alignment
            [self.row(0x401070, 4)],                                  # no following extent
        ]
        for rows in cases:
            with self.subTest(rows=rows):
                self.assertEqual(coverage.padding_runs(rows, self.target, self.reader(image)), [])

    def test_fill_before_a_less_aligned_start_is_padding_shorter_than_its_alignment(self):
        image = bytearray(b"\xcc" * 0x100)
        rows = [self.row(0x401000, 0x51), self.row(0x401054, 16)]  # 3 bytes before a 4-aligned start
        self.assertEqual(coverage.padding_runs(rows, self.target, self.reader(image)),
                         [{"address": 0x401051, "size": 3, "exact": True}])

    def test_padding_after_import_glue_or_mixed_aliases_is_not_exact(self):
        image = bytearray(b"\xcc" * 0x1000)
        thunk = {"kind": "import thunk", "address": "0x401000", "size": 6}
        runs = coverage.padding_runs([self.row(0x401010, 16)], self.target, self.reader(image), [thunk])
        self.assertEqual(runs, [{"address": 0x401006, "size": 10, "exact": False, "glue": True}])
        rows = [self.row(0x401000, 12), self.row(0x401004, 8, exact=False), self.row(0x401010, 4)]
        self.assertEqual(coverage.padding_runs(rows, self.target, self.reader(image)),
                         [{"address": 0x40100c, "size": 4, "exact": False}])

    def test_fill_before_data_in_text_is_padding_and_data_elsewhere_is_ignored(self):
        image = bytearray(b"\xcc" * 0x1000)
        thunk = {"kind": "import thunk", "address": "0x401006", "size": 6}
        table = self.row(0x401010, 28)
        runs = coverage.padding_runs([], self.target, self.reader(image), [thunk], [table, self.row(0x501000, 4)])
        self.assertEqual(runs, [{"address": 0x40100c, "size": 4, "exact": False, "glue": True}])
        runs = coverage.padding_runs([self.row(0x401030, 4)], self.target, self.reader(image), (), [table])
        self.assertEqual(runs, [{"address": 0x40102c, "size": 4, "exact": True}])

    def test_fillers_must_be_whole(self):
        self.assertTrue(coverage.is_padding(b"\xcc\x8b\xff\x8d\xa4\x24\x00\x00\x00\x00"))
        self.assertFalse(coverage.is_padding(b"\x8d\x49"))
        self.assertFalse(coverage.is_padding(b""))

    def test_exact_match_credits_text_data_and_leaves_import_glue_out(self):
        rows = [self.row(0x401010, 16), self.row(0x401020, 16, exact=False)]
        thunk = {"kind": "import thunk", "address": "0x401000", "size": 6}
        padding = [{"address": 0x401006, "size": 10, "exact": False, "glue": True}]
        data = [{"address": "0x401100", "target_size": 32, "exact_match": True},
                {"address": "0x401200", "target_size": 8, "exact_match": False}]
        stats = coverage.progress(rows, self.target, padding, data, [thunk, {"kind": "import slot", "size": 4}])
        self.assertEqual(stats["import_thunk_bytes"], 16)
        self.assertEqual(stats["exact_match_bytes"], 16 + 32)
        self.assertEqual(stats["exact_match_total_bytes"], 4096 - 16)
        self.assertEqual(stats["exact_match_percent"], 100 * 48 / (4096 - 16))
        self.assertEqual(stats["matching_with_padding_percent"], 100 * 16 / 4096)

    def test_exact_match_reads_100_when_nothing_differs(self):
        thunk = {"kind": "import thunk", "address": "0x401000", "size": 6}
        padding = [{"address": 0x401006, "size": 10, "exact": False, "glue": True}]
        target = {"text_va": "0x401000", "text_size": 64}
        data = [{"address": "0x401020", "target_size": 32, "exact_match": True}]
        stats = coverage.progress([self.row(0x401010, 16)], target, padding, data, [thunk])
        self.assertEqual(stats["exact_match_percent"], 100)


class DataPaddingTests(unittest.TestCase):
    sections = [{"name": ".text", "virtual_address": 0x1000, "virtual_size": 0x1000, "raw_size": 0x1000,
                 "characteristics": 0x60000020},
                {"name": ".rdata", "virtual_address": 0x2000, "virtual_size": 0x100, "raw_size": 0x100,
                 "characteristics": 0x40000040},
                {"name": ".data", "virtual_address": 0x3000, "virtual_size": 0x1000, "raw_size": 0x100,
                 "characteristics": 0xc0000040}]

    def reader(self, image):
        return lambda va, size: bytes(image.get(va + i, 0) for i in range(size))

    def test_zero_fill_before_an_aligned_extent_is_padding(self):
        rows = [(0x402000, 5), (0x402008, 4), (0x40200c, 2), (0x402010, 4)]
        runs = coverage.data_padding_runs(rows, self.sections, 0x400000, self.reader({}))
        self.assertEqual(runs, [{"address": 0x402005, "size": 3}, {"address": 0x40200e, "size": 2}])
        runs = coverage.data_padding_runs([(0x403200, 5), (0x403208, 4)], self.sections, 0x400000, self.reader({}))
        self.assertEqual(runs, [{"address": 0x403205, "size": 3}])  # zero-fill storage has the same gaps

    def test_a_longer_gap_needs_the_alignment_of_the_section_behind_it(self):
        rows = [(0x402000, 4), (0x402010, 4)]
        for alignments, expected in (({}, []), ({0x402010: 8}, []),
                                     ({0x402010: 16}, [{"address": 0x402004, "size": 12}])):
            with self.subTest(alignments=alignments):
                self.assertEqual(coverage.data_padding_runs(rows, self.sections, 0x400000, self.reader({}),
                                                         alignments), expected)

    def test_nonzero_long_or_unbounded_storage_is_not_padding(self):
        cases = [
            ([(0x402000, 5), (0x402008, 4)], {0x402006: 1}),   # a nonzero byte in the gap
            ([(0x402000, 4), (0x402008, 4)], {}),              # four bytes: could be an object
            ([(0x402000, 5), (0x402007, 4)], {}),              # next start not aligned
            ([(0x402000, 5)], {}),                             # nothing follows
            ([(0x401000, 5), (0x401008, 4)], {}),              # code
        ]
        for rows, image in cases:
            with self.subTest(rows=rows):
                self.assertEqual(coverage.data_padding_runs(rows, self.sections, 0x400000, self.reader(image)), [])


class ReproducedDataTests(unittest.TestCase):
    def test_each_byte_counts_in_its_strongest_class(self):
        storage = {"file_backed_data": [(0x100, 0x140)], "zero_fill_data": [(0x140, 0x180)]}
        classes = {"exact": [(0x100, 8)], "library": [(0x104, 12)], "linker": [(0x10c, 6)],
                   "different_padding": [(0x110, 4)],
                   "different": [(0x114, 4)], "undefined": [(0x100, 0x20), (0x140, 0x10)],
                   "padding": [(0x120, 2)]}
        result = coverage.reproduced_data(storage, classes, CLASSES)
        self.assertEqual([result[f"reproduced_file_backed_data_{name}_bytes"] for name, _ in CLASSES],
                         [8, 8, 2, 2, 4, 8, 2, 30])
        self.assertEqual(result["reproduced_file_backed_data_bytes"], 18)
        # The 2 gap bytes are left out of the total: 18 of 62 scored bytes.
        self.assertEqual(result["reproduced_file_backed_data_gap_bytes"], 2)
        self.assertEqual(result["reproduced_file_backed_data_total_bytes"], 62)
        self.assertAlmostEqual(result["reproduced_file_backed_data_percent"], 100 * 18 / 62)
        self.assertEqual(result["reproduced_zero_fill_data_undefined_bytes"], 16)
        self.assertEqual(result["reproduced_zero_fill_data_unidentified_bytes"], 48)

    def test_address_named_code_is_reported_apart(self):
        target = {"text_va": "0x401000", "text_size": "0x100"}
        records = [{"address": 0x401000, "size": 0x40, "symbol": "_NuRand"},
                   {"address": 0x401040, "size": 0x20, "symbol": "_fun_00401040"},
                   {"address": 0x500000, "size": 4, "symbol": "_dat_00500000"}]
        result = coverage.code_name_progress(records, target, re.compile(r"_?fun_[0-9a-f]{8}"))
        self.assertEqual((result["mapping_code_named_bytes"], result["mapping_code_address_named_bytes"],
                          result["mapping_code_address_named_functions"]), (0x40, 0x20, 1))


class ObjdiffProgressTests(unittest.TestCase):
    def functions(self, copies=1):
        return [{"target_size": 16, "objects": [{} for _ in range(copies)]},
                {"target_size": 1000, "objects": []},
                {"target_size": None, "objects": []}]

    def test_native_metric_is_preserved_with_its_compared_code_denominator(self):
        for total in (16, "16"):
            with self.subTest(total=total):
                report = {"measures": {"fuzzy_match_percent": 64.125, "total_code": total}}
                self.assertEqual(coverage.objdiff_progress(report, self.functions()),
                                 {"objdiff_fuzzy_percent": 64.125, "objdiff_total_code": 16})

    def test_each_comparison_copy_counts_toward_native_denominator(self):
        report = {"measures": {"fuzzy_match_percent": 75.0, "total_code": "32"}}
        self.assertEqual(coverage.objdiff_progress(report, self.functions(copies=2))["objdiff_total_code"], 32)
        with self.assertRaisesRegex(ValueError, "differs from compared original extents 16"):
            coverage.objdiff_progress(report, self.functions())

    def test_omitted_proto_scalar_means_zero_for_aggregate_and_function(self):
        self.assertEqual(coverage.objdiff_percent({"name": "_different"}), 0.0)
        report = {"measures": {"total_code": "16"}}
        self.assertEqual(coverage.objdiff_progress(report, self.functions())["objdiff_fuzzy_percent"], 0.0)

    def test_no_comparison_objects_has_zero_fuzzy_progress(self):
        expected = {"objdiff_fuzzy_percent": 0.0, "objdiff_total_code": 0}
        self.assertEqual(coverage.objdiff_progress(None, self.functions(copies=0)), expected)
        self.assertEqual(coverage.objdiff_progress({"measures": {}}, []), expected)

    def test_missing_or_invalid_measures_are_rejected_when_comparisons_exist(self):
        for report in (None, {}, [], {"measures": None}, {"measures": []}, {"measures": 1}):
            with self.subTest(report=report), self.assertRaisesRegex(ValueError, "contain measures"):
                coverage.objdiff_progress(report, self.functions())

    def test_invalid_native_percentages_are_rejected(self):
        for value in (None, True, "75", -1, 101, 10 ** 1000, float("nan"), float("inf")):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "finite percentage"):
                coverage.objdiff_progress({"measures": {"total_code": "16", "fuzzy_match_percent": value}},
                                       self.functions())

    def test_invalid_or_inconsistent_native_totals_are_rejected(self):
        for total in (None, True, -1, 16.0, "", "-16", "0x10", "16.0", [], " 16"):
            with self.subTest(total=total), self.assertRaisesRegex(ValueError, "nonnegative integer"):
                coverage.objdiff_progress({"measures": {"total_code": total}}, self.functions())
        for measures in ({}, {"total_code": "15"}, {"total_code": "17"}):
            with self.subTest(measures=measures), self.assertRaisesRegex(ValueError, "compared original extents"):
                coverage.objdiff_progress({"measures": measures}, self.functions())


if __name__ == "__main__":
    unittest.main()
