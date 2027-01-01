#!/usr/bin/env python3
"""The tools, for the game that has this repository as tools/decomp-tools: tools/decomp-tools/decomp.py TOOL ARGUMENTS...

    tools/decomp-tools/decomp.py match 0x0041de50      # a function compared with the original: an address, or its name in src/
    tools/decomp-tools/decomp.py func row 0x0041de50   # one call per step of matching a function
    tools/decomp-tools/decomp.py TOOL --help

It works from any directory. What the tools have to know about the game is in its tools/settings.py. A game that needs its own
class for them has a tools/decomp.py, which this command then runs.
"""
from pathlib import Path
import runpy
import sys

SHARED = Path(__file__).absolute().parent
TOOLS = SHARED.parent
if __name__ == "__main__" and (TOOLS / "decomp.py").is_file():
    sys.path[0] = str(TOOLS)
    runpy.run_path(str(TOOLS / "decomp.py"), run_name="__main__")
    sys.exit()
if not (TOOLS / "settings.py").is_file():
    sys.exit(f"{TOOLS / 'settings.py'} is missing: these are the tools of a game that has this repository as tools/decomp-tools")
# A game's own match.py in tools/ comes before the one in commands/. Run as a command, the folder of this file is there already.
sys.path[:1 if __name__ == "__main__" else 0] = map(str, (TOOLS, SHARED, SHARED / "annotated/commands"))

import annotated  # noqa: E402
from annotated import game  # noqa: E402
import match  # noqa: E402
import progress  # noqa: E402
import settings  # noqa: E402
from vc8 import project  # noqa: E402


class ThisGame(game.Game):
    helpers = settings.HELPERS
    notes = progress.NOTES
    # ghidra's dump also names library code; without one, the committed list
    listings = (match.ROOT / f"ghidra/{settings.EXE}.stats.tsv", progress.FUNCS)
    function_tool = "tools/decomp-tools/decomp.py func"
    executable = match.BUILD / settings.EXE
    vendored = ("src/lib",)
    include_folders = ("src", *(path.relative_to(match.ROOT).as_posix() for path in sorted(match.SRC.glob("lib/*/include"))))
    analysis_defines = ("_MT", *(("_DLL",) if settings.CRT == "/MD" else ()), *(flag[2:] for flag in settings.CFLAGS if flag.startswith("/D")))
    libraries = getattr(settings, "STATIC_LIBRARIES", {})
    library_of_unit = getattr(settings, "LIBRARY_OF_UNIT", {})
    not_linked = tuple(f"src/{folder}/" for folder in getattr(settings, "NOT_BUILT", ()))
    debug_define = next(iter(getattr(settings, "OTHER_BUILDS", ())), None)
    debug_macros = getattr(settings, "DEBUG_MACROS", None)

    def known(self):
        sizes, names = super().known()
        return sizes, names | progress.read_names()


GAME = ThisGame()
project.setup(GAME)

if __name__ == "__main__":
    sys.exit(annotated.run(GAME))
