"""Compile a source file with other compiler options, and see which of its functions come closer to the original.

    flags src/path/file.cpp OPTION ...      for example /Oy- or /GS-, or /TP to compile a C file as C++

The options come after those of the build, and cl.exe lets the last one win. Nothing in build/ changes.
"""
import shutil
import sys

import match
from . import fuzzy, game


def scores(original, obj, src, marked):
    """{(address, name): score in percent, None when the object does not have the function}."""
    compiled, found = match.functions_in_obj(obj), {}
    for address, name in marked:
        try:
            found[address, name] = fuzzy.measure(original, compiled, src, address, name)[0]
        except LookupError:
            found[address, name] = None
    return found


def main(argv):
    if len(argv) < 2 or argv[0].startswith("-") or not all(a.startswith(("/", "-")) for a in argv[1:]):
        sys.exit(__doc__)
    src = match.Path(argv[0]).resolve()
    marked = [f for stubs in (False, True) for f in match.annotations(src, stubs=stubs)]
    if not marked:
        sys.exit(f"{argv[0]} has no function of the original")
    original, work = game.Original(), match.BUILD / "flags"
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    obj = work / "out.obj"
    done = match.cl(src, *argv[1:], f"/FoZ:{obj}")
    if done.returncode:
        sys.exit(done.stdout)
    before, after = (scores(original, o, src, marked) for o in (match.compile_tu(src), obj))
    for key in sorted(before, key=lambda key: (before[key] or 0) - (after[key] or 0)):
        if before[key] != after[key]:
            shown = ("missing" if side[key] is None else f"{side[key]:.1f}" for side in (before, after))
            print(f"{key[0]:08x}  {' -> '.join(shown)}  {key[1]}")
    exact = [sum(score == 100 for score in side.values()) for side in (before, after)]
    print(f"{len(marked)} functions, exact: {exact[0]} -> {exact[1]} with {' '.join(argv[1:])}")
    return 0
