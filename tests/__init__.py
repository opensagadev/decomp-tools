"""The stand-in for a game that the tests of source/ run with; its modules read it when they are imported."""
from pathlib import Path
import shutil
import tempfile

from source import project


class Sample(project.Project):
    root = Path(__file__).resolve().parent / "sample"
    build = Path(tempfile.gettempdir()) / "decomp-tools-tests"
    vendored = ("lib/other",)
    include_folders = ("src", "lib/other/include")
    debug_define = "GAME_DEBUG"
    debug_macros = r"\b(?:LOG|GAME_DEBUG)\b"
    own_names = ("game_assert_",)
    type_annotations = ("GAME_PACKED",)
    other_platforms = r"(?i:android)|\biOS\b|OpenGL|\bGLES\d*\b"
    worklists = {"config/sibling-names.csv": "our_name"}

    def analysis_flags(self):
        return ["--target=i686-pc-windows-msvc"]

    def clang_format(self):
        return shutil.which("clang-format-18") or "clang-format"


project.setup(Sample())
