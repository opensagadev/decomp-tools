"""casefold.py makes headers findable in the spelling that the code uses."""
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import tempfile
import unittest

from vc8 import casefold


class CasefoldTests(unittest.TestCase):
    def test_links_the_spellings_in_use_once(self):
        with tempfile.TemporaryDirectory() as name:
            toolchain, source = Path(name, "toolchain"), Path(name, "src")
            sdk = toolchain / "dxsdk/Include"
            sdk.mkdir(parents=True)
            source.mkdir()
            (sdk / "D3D9.h").write_text("sample")
            (source / "a.cpp").write_text("#include <D3d9.h>\n")
            for made in (2, 0):
                with redirect_stdout(StringIO()) as said:
                    casefold.main([str(toolchain), str(source)])
                self.assertIn(f"casefold: {made} case-alias", said.getvalue())
            self.assertEqual({p.name: p.read_text() for p in sdk.iterdir()},
                             {"D3D9.h": "sample", "d3d9.h": "sample", "D3d9.h": "sample"})


if __name__ == "__main__":
    unittest.main()
