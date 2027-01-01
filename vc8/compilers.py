"""The compilers that a game can have been built with, and what is different between them.

    python3 vc8/compilers.py SETTINGS    # the folder of the compiler that a game's tools/settings.py names

A game names its own once: `compiler_name` of its project.Game, or COMPILER in the tools/progress.py of a game with
address comments. Without that it is Visual C++ 2005 SP1.
"""
from typing import NamedTuple


class Compiler(NamedTuple):
    title: str
    folder: str                 # below the toolchain folder; the part of toolchain.json that setup.py installs
    analysis_flags: tuple = ()  # what makes clang read a source as this compiler does
    c2_sha256: str = None       # of the c2.dll that c2trace.py has the addresses of; None: it cannot trace this compiler

    @property
    def sdk(self):
        return f"{self.folder}/PlatformSDK"


DEFAULT = "vc8-sp1"
# Visual C++ 2003 takes wchar_t for a type of its own only with /Zc:wchar_t.
VC71 = ("-fms-compatibility-version=13.10", "/Zc:wchar_t-")
COMPILERS = {
    "vc8-sp1": Compiler("Visual C++ 2005 SP1", "msvc8",
                        c2_sha256="497d1ffe57f75db8b458167bdea475f3962829e139b355a2672a4ef51c716413"),
    "vc71": Compiler("Visual C++ 2003", "msvc71", VC71),
    "vc71-sp1": Compiler("Visual C++ 2003 SP1", "msvc71-sp1", VC71),
}


def get(name):
    if name not in COMPILERS:
        raise SystemExit(f"unknown compiler {name}; there are {', '.join(COMPILERS)}")
    return COMPILERS[name]


if __name__ == "__main__":
    import runpy
    import sys
    print(get(runpy.run_path(sys.argv[1])["COMPILER"]).folder)
