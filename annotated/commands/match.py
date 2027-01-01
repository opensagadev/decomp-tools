"""Compile src/ and compare each function's bytes with the original.

    tools/decomp-tools/decomp.py match [-v] [ADDR|NAME ...] [src/path/file.cpp ...]
    (a diff's listing cuts long runs of identical instructions; -v prints all)
    (ADDR with or without 0x; NAME = function name. Colour unless piped or NO_COLOR.)

config/symbols.csv says which address each function in src/**/*.c, *.cpp has. The ones that
matching.json calls `different` are left out. Each TU is compiled with the flag set (cflags() below) under wibo into
build/, on all cores, and reused until something it was built from changes
(compile_tu). The function is located in the .obj by its linker name, its bytes
are compared against the original at its address, with the 4
bytes at every relocation masked (the .obj does not know final addresses). What the
mask hides is then checked for each function whose bytes match
(tools/decomp-tools/decomp.py reloccheck): a wrong global or callee is a DIFF too. That needs the
object of every file, so it is left out, and said so, until a full run built them.
Exit code is the number of mismatching functions.
"""
import os
from pathlib import Path

import pefile

import progress  # puts wibo on its path
import settings
from vc8 import compilers, setup

ROOT = progress.ROOT
EXE = progress.EXE
SRC = ROOT / "src"
BUILD = ROOT / "build"
COMPILER = compilers.get(settings.COMPILER)
VC8 = Path(os.environ.get("VC8", ROOT / progress.TOOLCHAIN / COMPILER.folder))
WINSDK6 = Path(os.environ.get("WINSDK6", ROOT / progress.TOOLCHAIN / COMPILER.sdk))
DXSDK = Path(os.environ.get("DXSDK", ROOT / progress.TOOLCHAIN / "dxsdk"))
MODULE = settings.NAME
FUNCTIONS, ENDS = ROOT / "config/functions.tsv", ROOT / "config/retail-hashes.csv"
COMPLETE = getattr(settings, "COMPLETE", False)
NOT_BUILT = getattr(settings, "NOT_BUILT", ())  # folders of src/ that only another build has (BUILDS)
LABEL = ""

LIBRARIES = setup.sources(SRC / "lib", *settings.LIBRARIES)


def vc8_of(src):
    """The folder of the compiler that builds src: COMPILERS in tools/settings.py names those that are not COMPILER."""
    others = [folder for place, folder in getattr(settings, "COMPILERS", {}).items() if src.is_relative_to((SRC / place).resolve())]
    return VC8.with_name(others[-1]) if others else VC8


def vc8_bin(src):
    return vc8_of(Path(src).resolve()) / "bin"


def cflags(src):
    """The flag set for one TU (C has no /EHsc; see EXCEPTIONS in tools/settings.py), and the include folders."""
    src = Path(src).resolve()
    flags = [x for x in settings.CFLAGS if not (src.suffix == ".c" and x == "/EHsc")]
    for place, other in settings.EXCEPTIONS.items():
        if src.is_relative_to((SRC / place).resolve()):
            flags = [new for x in flags for new in other.get(x, x).split()]
    if any(flag.startswith("/Yc") for flag in flags):  # each file makes its own precompiled header, which nothing else reads
        flags.append(f"/FpZ:{BUILD / src.stem}.pch")
    own, kit = (*sorted(LIBRARIES.glob("*/include")), SRC), vc8_of(src)
    sdk = WINSDK6 if kit == VC8 else kit / "PlatformSDK"
    return flags + [f"/IZ:{d}" for d in (*own, kit / "include", DXSDK / "Include", sdk / "Include")]


def open_exe():
    return pefile.PE(str(EXE), fast_load=True)  # a full parse counts every byte of the exe


def game_names():
    """{address: name} of the functions whose name something in config/ knows"""
    return progress.read_names()


def corrected(sizes):
    pass


def also_wrong(pe, addr, code, relocs):
    return []


def made():
    """The compiled shaders of src/: tables that no C++ file defines (annotated/made.py)."""
    from annotated import shaders
    return shaders.made()


from annotated.matching import *  # noqa: E402,F403
