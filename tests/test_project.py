"""The commands and settings every source tool shares (source/project.py, the runners)."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import source
from source import project
import vc8


class ProjectTests(unittest.TestCase):
    def test_a_message_names_the_command_and_the_page(self):
        self.assertEqual(project.command("oddscan", "--list"), "python3 tools/decomp-tools/decomp.py oddscan --list")
        self.assertEqual(project.page("oddscan"), "")
        with patch.object(project.current, "pages", {"oddscan": "docs/odd.md"}):
            self.assertEqual(project.page("oddscan"), " (docs/odd.md)")

    def test_vendored_source_in_src_is_not_the_games_own(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(project.current, "vendored", ("src/lib",)):
            root = Path(folder)
            for name in ("src/game.c", "src/library.cpp", "src/lib/theirs.c", "src/game.h"):
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                (root / name).touch()
            self.assertEqual([path.name for path in project.source_files(root, (".c", ".cpp"))], ["game.c", "library.cpp"])

    def test_settings_come_from_the_environment(self):
        with patch.dict("os.environ", {"DECOMP_CLANG_JOBS": "7"}):
            self.assertEqual((project.jobs(), project.jobs(2)), (7, 2))

    def test_vc8_runs_the_source_tools_too(self):
        with patch.object(source, "start") as start, patch.object(vc8.sys, "argv", ["decomp.py"]):
            before = project.current
            from vc8 import project as vc8_project
            old = vc8_project.game
            try:
                vc8.run(vc8_project.Game(), ["oddscan", "--check"])
                vc8.run(vc8_project.Game(), ["whyline", "Main"])
            finally:
                vc8_project.game = old
                project.setup(before)
        self.assertEqual([call.args for call in start.call_args_list],
                         [("source", "oddscan", ["--check"]), ("vc8", "whyline", ["Main"])])

