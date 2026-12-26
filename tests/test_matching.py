"""The committed matching.json."""
import json
from pathlib import Path
import tempfile
import unittest

from report import matching


class CommittedReportTests(unittest.TestCase):
    def test_matching_json_drops_hashes_and_copies_and_writes_one_row_per_line(self):
        copy = {"unit": "src/a.cpp", "exact_match": True, "target_sha256": "a" * 64, "base_sha256": "a" * 64,
                "comparison_unit": "00401000-0123456789ab", "objdiff_percent": 100.0}
        rows = [{"name": name, "symbol": "_" + name, "address": f"0x{va:08x}", "units": ["src/a.cpp"],
                 "target_size": 16, "exact_match": True, "objects": [copy], "status": "exact",
                 "objdiff_percent": 100.0} for name, va in (("a", 0x401000), ("b", 0x401010))]
        report = {"format_version": 3, "inputs": {"Makefile": "b" * 64}, "objects": {"build/a.obj": "c" * 64},
                  "functions": rows, "data": [dict(rows[0], objects=[])], "externals": [],
                  "data_member_proof": {"inputs": {}}, "progress": {"matched_functions": 2}}
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "matching.json"
            matching.write_committed(path, report)
            text = path.read_text()
        written = json.loads(text)
        self.assertEqual(written, matching.committed(report))
        self.assertEqual(list(written), ["format_version", "functions", "data", "externals", "progress"])
        self.assertNotIn("sha256", text)
        self.assertEqual(written["functions"][0], {k: v for k, v in rows[0].items() if k != "objects"})
        self.assertEqual(report["functions"][0]["objects"], [copy])  # the full report is not changed
        lines = text.splitlines()
        self.assertIn("    " + json.dumps(written["functions"][1]), lines)
        self.assertEqual(sum(line.lstrip().startswith('{"name"') for line in lines), 3)


if __name__ == "__main__":
    unittest.main()
