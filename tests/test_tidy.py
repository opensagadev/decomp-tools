import unittest

from source import tidy

FINDING = """/game/src/a.h:3:5: error: do not use 'x' [some-check,-warnings-as-errors]
    3 |     x();
      |     ^
/game/src/b.cpp:1:10: note: included from here
"""


class TidyTests(unittest.TestCase):
    def test_a_finding_keeps_its_notes_and_drops_the_totals(self):
        output = "12 warnings generated.\n" + FINDING + "1 warning treated as error\n"
        self.assertEqual(tidy.findings(output), [FINDING.rstrip("\n")])

    def test_no_finding(self):
        self.assertEqual(tidy.findings("12 warnings generated.\nSuppressed 12 warnings.\n"), [])
