"""report/repos.py: what differs between the repositories."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from report import repos


class Repositories(unittest.TestCase):
    def test_a_difference_shows_with_its_reason(self):
        found = repos.differences({"wiki": False, "checks": ["build"], "same": True}, {"wiki": True, "checks": ["build", "init"], "same": True},
                                  {"checks": "tries more"})
        self.assertEqual(found, (["  checks: build + init (the others: build) (meant: tries more)", "  wiki: on (the others: off)"], {"checks", "wiki"}))

    def test_files_compare_as_git_has_them(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "tools").mkdir()
            (root / "tools/run").write_text("x\n")
            (root / "tools/run").chmod(0o755)
            (root / ".style").symlink_to("x")
            wanted = repos.templates(root)
        self.assertEqual(wanted["tools/run"], ("100755", "587be6b4c3f93f93c489c0111bba5596147a26cb"))
        self.assertEqual(wanted[".style"][0], "120000")
        lines, _ = repos.differences(wanted, {"tools/run": ("100644", wanted["tools/run"][1])}, {})
        self.assertEqual(lines, ["  .style: missing", "  tools/run: differs"])

    def test_a_reason_without_a_difference_shows(self):
        same = {"settings": lambda _: repos.SETTINGS, "rules": lambda _: repos.RULES}
        with patch.multiple(repos, MEANT={"saga": {"has_wiki": "why"}}, **same):
            self.assertEqual(repos.report("saga", {}), ["  has_wiki: no difference any more, take it out of MEANT"])


if __name__ == "__main__":
    unittest.main()
