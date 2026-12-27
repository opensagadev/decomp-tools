import json
from pathlib import Path
import unittest

from vc8 import compilers, project


class CompilersTests(unittest.TestCase):
    def test_setup_installs_each_of_them_with_its_sdk(self):
        pins = json.loads((Path(compilers.__file__).with_name("toolchain.json")).read_text())
        for compiler in compilers.COMPILERS.values():
            self.assertIn("bin/cl.exe", pins[compiler.folder]["files"])
            self.assertIn("PlatformSDK/Include", pins[compiler.folder]["trees"])

    def test_a_game_that_names_none_has_visual_cpp_2005(self):
        class Other(project.Game):
            compiler_name = "vc71"
        self.assertEqual(project.Game().built_with.folder, "msvc8")
        self.assertEqual(Other().built_with.folder, "msvc71")

    def test_unknown_name(self):
        with self.assertRaisesRegex(SystemExit, "unknown compiler vc6; there are vc8-sp1"):
            compilers.get("vc6")


if __name__ == "__main__":
    unittest.main()
