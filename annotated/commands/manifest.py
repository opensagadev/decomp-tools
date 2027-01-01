"""Check matches without the exe (CI, or anyone without one).

    tools/decomp-tools/decomp.py manifest verify [-s] [file...] compile src/ and compare every function and
                                            variable with config/retail-hashes.csv
                                            (needs the compiler, not the exe); -s also reports
                                            the inexact ones. Exit code = number of
                                            problems.
    tools/decomp-tools/decomp.py manifest generate              the same as tools/decomp-tools/decomp.py retail: write
                                            that file (needs the exe and the compiler)
    tools/decomp-tools/decomp.py manifest allow                 rewrite config/unchecked.tsv: a
                                            maintainer's word for what src/ compiles
                                            unchecked

A function passes when it has the hash of the original's bytes with every
address filled in from config/symbols.csv (tools/decomp-tools/annotated/retail.py).
tools/decomp-tools/docs/manifest.md says what that proves and what the file publishes.

A full verify also checks that no address has two functions
(duplicate_addresses), that no two files' matched address ranges interleave
(verify_layout), and that src/ compiles nothing that escapes all of this
(tools/decomp-tools/annotated/surface.py).

MANIFEST is written from the exe for the tools that search for a match. It
says where each operand of the original points.
"""
import match
import settings

ROOT = match.ROOT
HASHES = ROOT / "config/retail-hashes.csv"
MANIFEST = ROOT / "build/manifest.tsv"
STARTS = ROOT / "config/starts.txt"
UNCHECKED = ROOT / "config/unchecked.tsv"
NOTES = ONLY_NOTES = ROOT / "docs/functions"
ALLOWED, ASM, ASM_MACROS, LAYOUT_EXEMPT = settings.ALLOWED, settings.ASM, settings.ASM_MACROS, settings.LAYOUT_EXEMPT
PRAGMAS = getattr(settings, "PRAGMAS", set())
OTHER_FILES, OTHER_BUILDS = getattr(settings, "OTHER_FILES", ()), getattr(settings, "OTHER_BUILDS", set())

from annotated.verifying import *  # noqa: E402,F403
