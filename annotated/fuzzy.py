"""Fuzzy match scores for STUBs: how close a stub's compiled code is to the
original, as a percentage.

    fuzzy [--force]              print "addr pct name" for every stub
    fuzzy ADDR                   one function, a stub or not: its score, the class of its difference and its idioms

Each stub is compiled as in tools/decomp-tools/decomp.py match and both sides are disassembled
with the same masking as `make match`'s display; the score is difflib's
ratio over the instruction keys (mnemonic + masked bytes), i.e.
2*matching / (ours + original). A stub that doesn't compile (#if 0) is 0.

Scores are kept in build/fuzzy-cache.json under the key of the object they
were measured on (match.tu_key: the source and everything it includes), of the original and of the sizes, so
only stubs whose code could have changed are scored again; `--force` scores
all.
"""
import difflib
import hashlib
import json
import sys

import match
import progress
from vc8 import diffclass, idiomscan

PAD = b"\xcc\x90"  # between two functions; the size of a function can include it
CACHE = match.ROOT / "build/fuzzy-cache.json"


def score(code, relocs, orig, addr, names):
    return ratio(match.insns(orig, addr, len(orig), names=names), match.insns(code, addr, len(code), relocs=relocs))


def ratio(orig, ours):
    """The score of two instruction lists from match.insns()."""
    a, b = [i["key"] for i in orig], [i["key"] for i in ours]
    if not a or not b:
        return 0.0
    return 100.0 * difflib.SequenceMatcher(None, a, b, autojunk=False).ratio()


def stub_scores(orig_size, force=False):
    """{addr: pct} for every STUB in src/. orig_size(addr) -> original size."""
    try:
        cache = {} if force else json.loads(CACHE.read_text())
    except (OSError, ValueError):
        cache = {}
    pe = match.open_exe()
    base = pe.OPTIONAL_HEADER.ImageBase
    names = match.load_names()
    out, fresh = {}, {}
    original = hashlib.sha1(progress.EXE.read_bytes()).hexdigest()  # selfcheck has another one
    todo = [(src, stubs) for src in sorted(list(match.SRC.rglob("*.c")) + list(match.SRC.rglob("*.cpp")))
            if (stubs := match.annotations(src, stubs=True))]
    match.compile_all([src for src, _ in todo])
    for src, stubs in todo:
        rel = src.relative_to(match.ROOT).as_posix()
        obj, _ = match.build(src)  # doesn't compile: every stub in it scores 0
        key = obj and f"{match.obj_key(obj)} {original} {[orig_size(addr) for addr, _ in stubs]}"
        hit = cache.get(rel)
        if key and hit and hit.get("key") == key:
            scores = {int(a): p for a, p in hit["scores"].items()}
        else:
            scores = {}
            funcs = match.functions_in_obj(obj) if obj else {}
            for addr, name in stubs:
                try:
                    (code, relocs), _ = match.find(funcs, name, match.SIG.get((src, addr)))
                except LookupError:  # still in #if 0, or never emitted
                    scores[addr] = 0.0
                    continue
                size = orig_size(addr) or len(code)
                orig = pe.get_data(addr - base, size).rstrip(PAD)
                scores[addr] = round(score(code, relocs, orig, addr, names), 1)
        if key:
            fresh[rel] = {"key": key, "scores": {str(a): p for a, p in scores.items()}}
        out.update(scores)
    CACHE.parent.mkdir(exist_ok=True)
    CACHE.write_text(json.dumps(fresh))
    return out


def measure(original, funcs, src, addr, name):
    """(score, class, idiom tags) of one function of a compiled file, funcs = match.functions_in_obj() of it;
    LookupError when it is not there. original: game.Original()."""
    (code, relocs), _ = match.find(funcs, name, match.SIG.get((src, addr)))
    target, base, exact = original.sides(addr, code, relocs)
    if exact:
        return 100.0, "exact", []
    raw = original.pe.get_data(addr - original.base, original.size(addr, len(code))).rstrip(PAD)
    return (score(code, relocs, raw, addr, original.names), diffclass.describe(target, base)["diff_class"],
            idiomscan.signatures(diffclass.plain(target), diffclass.plain(base)))


def one(selector):
    from . import game
    original = game.Original()
    for src, addr, name, _ in game.targets([selector]) or sys.exit(f"no annotated function matches {selector}"):
        try:
            pct, kind, tags = measure(original, match.functions_in_obj(match.compile_tu(src)), src, addr, name)
        except SystemExit:
            print(f"{addr:08x}  {'-':>6}  {'not compiled':16} {name}: file does not compile")
        except LookupError as e:
            print(f"{addr:08x}  {'-':>6}  {'not compiled':16} {name}: {str(e).split(': ', 1)[-1]}")
        else:
            print(f"{addr:08x}  {pct:6.1f}  {kind:16} {' '.join(tags) or '-' if kind != 'exact' else ''}  {name}")


def main(argv):
    if len(argv) == 1 and not argv[0].startswith("-"):
        return one(argv[0])
    if set(argv) - {"--force"}:
        sys.exit(__doc__)
    sizes = match.orig_sizes()
    scores = stub_scores(sizes.get, force="--force" in argv)
    names = match.load_names()
    for a in sorted(scores):
        print(f"{a:08x} {scores[a]:5.1f} {names.get(a, '')}")
    if not scores:
        print("no // STUB: in src/: nothing to score")
