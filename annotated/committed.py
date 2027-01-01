"""How close the committed body of a function comes: tools/decomp-tools/decomp.py committed 0xADDR|NAME"""
import os
import shutil
import subprocess

import match
from . import attempt, fuzzy, game, marked
from vc8 import fingerprint, project


def main(argv):
    """Print `committed DISTANCE SCORE` (fuzzy's score) of the body HEAD has for a function,
    compiled in today's file; nothing when the function still reads the same, HEAD has no body of it, or
    that body no longer compiles here. The game's function tool holds each round against it."""
    if len(argv) != 1 or argv[0].startswith("-"):
        raise SystemExit(__doc__)
    (src, addr, name, _), = game.targets(argv)
    old = subprocess.run(["git", "show", f"HEAD:{src.relative_to(match.ROOT).as_posix()}"], cwd=match.ROOT,
                         capture_output=True)
    if old.returncode:
        return 0
    old, now = old.stdout.decode("latin-1"), marked.read(src, encoding="latin-1")
    try:
        a, _, b = attempt.span(old, addr)
    except (ValueError, LookupError):
        return 0
    c, _, d = attempt.span(now, addr)
    if old[a:b] == now[c:d]:
        return 0
    work = match.BUILD / "committed" / str(os.getpid())
    work.mkdir(parents=True, exist_ok=True)
    copy, obj = work / src.name, work / "out.obj"
    try:
        copy.write_text(now[:c] + old[a:b] + now[d:], encoding="latin-1")
        if attempt.cl(src, copy, f"/FoZ:{obj}").returncode:
            return 0
        match.compile_all([src])
        found = project.game.facts(project.Function(src, addr, name, name), obj)
        distance = 0 if found.exact else fingerprint.compare(found.original, found.ours, found.show)[1]
        score = fuzzy.measure(project.game.original, match.functions_in_obj(obj), src, addr, name)[0]
        print(f"committed {distance} {score:.1f}")
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return 0
